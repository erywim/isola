//! Keeps Antigravity (the `agy` CLI and the desktop app's language server) on its node while
//! "Antigravity 走节点" is on, with or without Clash TUN / system proxy:
//! - both are started through `bin/isola-ag-launch` (kernel-enforced split profile);
//! - a managed `~/.zshrc` block gives the desktop app the proxy right after it updates itself,
//!   before the wrapper is back;
//! - a server process that is still connecting to the web directly is ended.
//! Turning the toggle off restores the original files.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::accounts::{shell_quote, WRAPPER_MARKER};
use crate::models::AppState;
use crate::storage::{atomic_write, home_dir, hub_root};
use crate::sys_fast;

const APP_BIN_DIR: &str = "/Applications/Antigravity.app/Contents/Resources/bin";
const LS_NAME: &str = "language_server";
const LS_ORIGINAL: &str = "language_server.hub-original";
pub const ZSHRC_BEGIN: &str = "# >>> isola antigravity >>>";
pub const ZSHRC_END: &str = "# <<< isola antigravity <<<";
/// Closed local port: the block's proxy while the account has no node (no network, never direct).
const SINKHOLE_PORT: u16 = 9;

fn is_wrapper(path: &Path) -> bool {
    let mut head = [0u8; 160];
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let n = f.read(&mut head).unwrap_or(0);
    String::from_utf8_lossy(&head[..n]).contains(WRAPPER_MARKER)
}

fn wrapper(hub: &Path, target: &Path) -> String {
    format!(
        "#!/bin/bash\n{WRAPPER_MARKER}\nexec {} {} \"$@\"\n",
        shell_quote(&hub.join("bin").join("isola-ag-launch").to_string_lossy()),
        shell_quote(&target.to_string_lossy()),
    )
}

fn app_bin_dirs(home: &Path) -> Vec<PathBuf> {
    vec![
        PathBuf::from(APP_BIN_DIR),
        home.join("Applications")
            .join("Antigravity.app")
            .join("Contents")
            .join("Resources")
            .join("bin"),
    ]
}

fn move_file(from: &Path, to: &Path) -> Result<(), String> {
    // If `from` is a relative symlink, resolve to an absolute symlink target before relocating
    // so moving it into another directory never turns it into a dangling symlink.
    if let Ok(meta) = fs::symlink_metadata(from) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::canonicalize(from) {
                let _ = fs::remove_file(to);
                std::os::unix::fs::symlink(&target, to)
                    .map_err(|e| format!("复制符号链接 {} 失败: {e}", from.display()))?;
                fs::remove_file(from)
                    .map_err(|e| format!("移除原符号链接 {} 失败: {e}", from.display()))?;
                return Ok(());
            }
        }
    }
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(18) => {
            // EXDEV (cross-filesystem move, e.g. CLAUDE_HUB_HOME on another volume): copy + remove.
            fs::copy(from, to).map_err(|ce| format!("跨卷复制 {} 失败: {ce}", from.display()))?;
            if let Ok(meta) = fs::metadata(from) {
                let _ = fs::set_permissions(to, meta.permissions());
            }
            fs::remove_file(from).map_err(|re| format!("删除源文件 {} 失败: {re}", from.display()))
        }
        Err(e) => Err(format!("移动 {} 失败: {e}", from.display())),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    None,
    /// The wrapper was written back or the original was restored.
    Updated,
    /// A program that had been running unprotected was just taken over.
    Adopted,
}

/// Put `wrapper` at `entry` and keep the real binary at `real` (or undo that when `!protect`).
/// A new binary found at `entry` (first install, self-update, app update) is adopted.
fn reconcile_binary(entry: &Path, real: &Path, hub: &Path, protect: bool) -> Result<Change, String> {
    if !protect {
        if entry.is_file() && is_wrapper(entry) && real.is_file() {
            move_file(real, entry)?;
            return Ok(Change::Updated);
        }
        return Ok(Change::None);
    }
    let present = fs::symlink_metadata(entry).is_ok();
    // An empty or unreadable file is a half-written install: leave it and the kept binary alone.
    let adopt = present && !is_wrapper(entry) && fs::metadata(entry).is_ok_and(|m| m.len() > 0);
    if adopt {
        if let Some(dir) = real.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("创建 {} 失败: {e}", dir.display()))?;
        }
        if real.is_file() {
            // Keep the previous binary in case the new file turns out not to be the program.
            let mut prev = real.as_os_str().to_owned();
            prev.push(".prev");
            move_file(real, Path::new(&prev))?;
        }
        move_file(entry, real)?;
    } else if present {
        // Already wrapped: refresh only if the launcher changed.
        if !is_wrapper(entry) || fs::read_to_string(entry).is_ok_and(|c| c == wrapper(hub, real)) {
            return Ok(Change::None);
        }
    } else if !real.is_file() {
        return Ok(Change::None);
    }
    if let Err(e) = atomic_write(entry, wrapper(hub, real).as_bytes(), 0o755) {
        // Never leave the program missing: put the binary that was just moved back.
        if adopt {
            let _ = fs::rename(real, entry);
        }
        return Err(e);
    }
    Ok(if adopt { Change::Adopted } else { Change::Updated })
}

/// End processes whose program file is `exe`.
fn terminate_running(exe: &Path) {
    let pids: Vec<u32> = sys_fast::process_snapshot_fresh()
        .into_iter()
        .map(|(pid, _)| pid)
        .filter(|p| sys_fast::pid_exe_path(*p).is_some_and(|e| e == exe))
        .collect();
    sys_fast::terminate_pids_gracefully(&pids, Duration::from_secs(1));
}

fn agy_paths(home: &Path, hub: &Path) -> (PathBuf, PathBuf) {
    (home.join(".local/bin/agy"), hub.join("antigravity/agy"))
}

/// The managed block: only the desktop app's login-shell probe sees these variables.
fn zshrc_block(port: u16) -> String {
    let p = format!("http://127.0.0.1:{port}");
    format!(
        "{ZSHRC_BEGIN}\nif [ -n \"${{ANTIGRAVITY_RESOLVING_ENVIRONMENT:-}}\" ]; then\n  export HTTP_PROXY={p} HTTPS_PROXY={p} ALL_PROXY={p}\n  export http_proxy={p} https_proxy={p} all_proxy={p}\n  export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1\nfi\n{ZSHRC_END}\n"
    )
}

fn without_block(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut skipping = false;
    let mut held = String::new();
    for line in content.split_inclusive('\n') {
        match line.trim() {
            ZSHRC_BEGIN => {
                out.push_str(&held);
                held.clear();
                skipping = true;
            }
            ZSHRC_END if skipping => {
                skipping = false;
                held.clear();
                continue;
            }
            _ => {}
        }
        if skipping {
            held.push_str(line);
        } else {
            out.push_str(line);
        }
    }
    // An unterminated block is the user's text: keep it.
    out.push_str(&held);
    out
}

/// Add / refresh (`Some(port)`) or remove (`None`) the managed block. `backup` receives the file as
/// it was before the first change.
pub fn sync_zshrc_block(zshrc: &Path, port: Option<u16>, backup: &Path) -> Result<bool, String> {
    let target = fs::canonicalize(zshrc).unwrap_or_else(|_| zshrc.to_path_buf());
    let content = match fs::read_to_string(&target) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("读取 {} 失败: {e}", target.display())),
    };
    let mut next = without_block(&content);
    if let Some(port) = port {
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(&zshrc_block(port));
    }
    if next == content {
        return Ok(false);
    }
    if !content.is_empty() && !backup.exists() {
        atomic_write(backup, content.as_bytes(), 0o600)?;
    }
    let mode = fs::metadata(&target)
        .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777)
        .unwrap_or(0o644);
    atomic_write(&target, next.as_bytes(), mode)?;
    Ok(true)
}

/// Install, repair or undo the protection to match the current settings. Returns problems only.
pub fn reconcile(state: &AppState) -> Vec<String> {
    // The startup thread and the watchdog may both call this; renames must not interleave.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let protect = state.antigravity.clash_routing_enabled;
    let (home, hub) = (home_dir(), hub_root());
    let mut notes = Vec::new();
    // Without the launcher script a wrapper could only fail; sync_runtime_scripts writes it first.
    if protect && !hub.join("bin/isola-ag-launch").is_file() {
        return notes;
    }

    let (agy, real_agy) = agy_paths(&home, &hub);
    let mut targets = vec![("命令行 (agy)", agy, real_agy, "")];
    for app in app_bin_dirs(&home) {
        if app.is_dir() {
            targets.push((
                "桌面版",
                app.join(LS_NAME),
                app.join(LS_ORIGINAL),
                "（请确认 Isola 已获「App 管理」权限）",
            ));
        }
    }
    for (what, entry, real, hint) in targets {
        match reconcile_binary(&entry, &real, &hub, protect) {
            Ok(Change::Adopted) => {
                // What is still running from this program started without protection.
                terminate_running(&real);
                // Success is not a problem to fix: log it, keep it out of the warning banner.
                eprintln!("[Isola] Antigravity {what}已改为经 Isola 启动器运行");
            }
            Ok(_) => {}
            Err(e) => {
                // Cannot protect it: no network is the only acceptable outcome, so it may not run.
                if protect {
                    terminate_running(&entry);
                }
                notes.push(format!("Antigravity {what}保护失败，已阻止它运行{hint}：{e}"));
            }
        }
    }

    let port = protect.then(|| crate::singbox::antigravity_split_port(state).unwrap_or(SINKHOLE_PORT));
    let zdir = std::env::var("ZDOTDIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| home.clone());
    if let Err(e) = sync_zshrc_block(&zdir.join(".zshrc"), port, &hub.join("backups/zshrc.before-isola")) {
        notes.push(format!("写入 .zshrc 失败: {e}"));
    }
    // Also sync bash profile if the user's login shell is bash (POSIX syntax is identical).
    let is_bash_user = std::env::var("SHELL")
        .ok()
        .is_some_and(|s| s.ends_with("/bash") || s == "bash");
    if is_bash_user {
        let bash_rc = if home.join(".bash_profile").exists() {
            home.join(".bash_profile")
        } else if home.join(".profile").exists() {
            home.join(".profile")
        } else {
            home.join(".bash_profile")
        };
        if let Err(e) = sync_zshrc_block(&bash_rc, port, &hub.join("backups/bash_profile.before-isola")) {
            notes.push(format!("写入 {} 失败: {e}", bash_rc.display()));
        }
    }
    notes
}

/// PIDs with an established web connection (80/443) that does not go to this machine, parsed from
/// `lsof -Fpn`. A process inside a split profile can never have one.
fn pids_with_direct_web(lsof: &str) -> Vec<u32> {
    let mut pid = 0u32;
    let mut out: Vec<u32> = Vec::new();
    for line in lsof.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().unwrap_or(0);
        } else if let Some((_, remote)) = line.strip_prefix('n').and_then(|n| n.split_once("->")) {
            let Some((host, port)) = remote.rsplit_once(':') else {
                continue;
            };
            let loopback = host.starts_with("127.") || host == "[::1]" || host.starts_with("[::ffff:127.");
            if pid != 0 && !loopback && (port == "443" || port == "80") && !out.contains(&pid) {
                out.push(pid);
            }
        }
    }
    out
}

/// Only Antigravity's own server binaries: the agy CLI and the app's language server.
fn is_antigravity_server(exe: &Path, home: &Path, hub: &Path) -> bool {
    let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let agy_home = exe.parent() == Some(&home.join(".local/bin"))
        || exe.parent() == Some(&hub.join("antigravity"));
    let app_server = app_bin_dirs(home)
        .iter()
        .any(|d| exe.parent() == Some(d.as_path()));
    (agy_home && (name == "agy" || name.starts_with("agy."))) || (app_server && name.starts_with(LS_NAME))
}

/// End Antigravity server processes that reach the web directly (started before the protection, or
/// right after an update replaced it). They come back through the launcher.
pub fn kill_unprotected(state: &AppState) -> Vec<String> {
    if !state.antigravity.clash_routing_enabled {
        return Vec::new();
    }
    let Ok(out) = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"])
        .output()
    else {
        return Vec::new();
    };
    let (home, hub) = (home_dir(), hub_root());
    let pids: Vec<u32> = pids_with_direct_web(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .filter(|p| {
            sys_fast::pid_exe_path(*p).is_some_and(|exe| is_antigravity_server(&exe, &home, &hub))
        })
        .collect();
    if pids.is_empty() {
        return Vec::new();
    }
    sys_fast::terminate_pids_gracefully(&pids, Duration::from_secs(1));
    vec![format!(
        "看门狗：发现 {} 个 Antigravity 进程在直连外网（没有走节点），已结束。请重新打开。",
        pids.len()
    )]
}

/// End every running Antigravity server: their proxy port is no longer ours (moved or taken).
pub fn terminate_all() {
    let (home, hub) = (home_dir(), hub_root());
    let pids: Vec<u32> = sys_fast::process_snapshot_fresh()
        .into_iter()
        .map(|(pid, _)| pid)
        .filter(|p| {
            sys_fast::pid_exe_path(*p).is_some_and(|exe| is_antigravity_server(&exe, &home, &hub))
        })
        .collect();
    sys_fast::terminate_pids_gracefully(&pids, Duration::from_secs(1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("cph-ag-{}", Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_wrapper_adopts_new_binaries_and_restores_them() {
        let d = scratch();
        let (hub, entry) = (d.join("hub dir"), d.join("bin/agy"));
        let real = hub.join("antigravity/agy");
        fs::create_dir_all(entry.parent().unwrap()).unwrap();
        let run = |protect| reconcile_binary(&entry, &real, &hub, protect).unwrap();
        assert_eq!(run(true), Change::None, "nothing installed");

        fs::write(&entry, "version-1").unwrap();
        assert_eq!(run(true), Change::Adopted);
        assert!(is_wrapper(&entry));
        assert_eq!(fs::read_to_string(&real).unwrap(), "version-1");
        assert_eq!(run(true), Change::None, "idempotent");

        // A self-update replaces the wrapper: the new binary is adopted, the old one is kept.
        fs::write(&entry, "version-2").unwrap();
        assert_eq!(run(true), Change::Adopted);
        assert_eq!(fs::read_to_string(&real).unwrap(), "version-2");
        let prev = hub.join("antigravity/agy.prev");
        assert_eq!(fs::read_to_string(&prev).unwrap(), "version-1");

        // A half-written (empty) file never replaces the kept binary.
        fs::write(&entry, "").unwrap();
        assert_eq!(run(true), Change::None);
        assert_eq!(fs::read_to_string(&real).unwrap(), "version-2");

        // A deleted wrapper comes back.
        fs::remove_file(&entry).unwrap();
        assert_eq!(run(true), Change::Updated);
        assert!(is_wrapper(&entry));

        assert_eq!(run(false), Change::Updated);
        assert_eq!(fs::read_to_string(&entry).unwrap(), "version-2");
        assert!(!real.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn test_zshrc_block_is_idempotent_removable_and_scoped() {
        let d = scratch();
        let (rc, backup) = (d.join(".zshrc"), d.join("backup"));
        fs::write(&rc, "export PATH=a").unwrap();
        assert!(sync_zshrc_block(&rc, Some(22200), &backup).unwrap());
        assert!(!sync_zshrc_block(&rc, Some(22200), &backup).unwrap());
        assert!(sync_zshrc_block(&rc, Some(22201), &backup).unwrap());
        let body = fs::read_to_string(&rc).unwrap();
        assert_eq!(body.matches(ZSHRC_BEGIN).count(), 1);
        assert!(body.contains("22201") && !body.contains("22200"));

        // Only the app's probe gets the proxy; a normal shell does not.
        let run = |probe: &str| {
            let out = Command::new("/bin/bash")
                .args(["-c", &format!("{probe}. {}; echo \"${{HTTPS_PROXY:-none}}\"", shell_quote(&rc.to_string_lossy()))])
                .env_remove("HTTPS_PROXY")
                .env_remove("ANTIGRAVITY_RESOLVING_ENVIRONMENT")
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        assert_eq!(run(""), "none");
        assert_eq!(run("ANTIGRAVITY_RESOLVING_ENVIRONMENT=1; "), "http://127.0.0.1:22201");

        assert!(sync_zshrc_block(&rc, None, &backup).unwrap());
        assert_eq!(fs::read_to_string(&rc).unwrap(), "export PATH=a\n");
        // A dangling begin marker and the lines after it are the user's own.
        let dangling = format!("{ZSHRC_BEGIN}\nkeep me\n{ZSHRC_BEGIN}\nold\n{ZSHRC_END}\n");
        assert_eq!(without_block(&dangling), format!("{ZSHRC_BEGIN}\nkeep me\n"));
        assert_eq!(fs::read_to_string(&backup).unwrap(), "export PATH=a");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn test_only_direct_web_connections_of_antigravity_servers_count() {
        let lsof = "p10\nn172.16.0.2:5000->142.250.1.1:443\np11\nn127.0.0.1:5001->127.0.0.1:22200\nn[::1]:1->[::1]:443\np12\nn172.16.0.2:5002->10.0.0.1:22\np13\nn[fd00::1]:5->[2001:db8::1]:80\n";
        assert_eq!(pids_with_direct_web(lsof), vec![10, 13]);

        let (home, hub) = (Path::new("/Users/x"), Path::new("/Users/x/hub"));
        for yes in [
            "/Users/x/.local/bin/agy",
            "/Users/x/hub/antigravity/agy",
            "/Users/x/hub/antigravity/agy.123.old",
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server.hub-original",
        ] {
            assert!(is_antigravity_server(Path::new(yes), home, hub), "{yes}");
        }
        for no in [
            "/usr/bin/curl",
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            "/Applications/Windsurf.app/Contents/Resources/bin/language_server",
            "/Users/x/.local/bin/claude",
        ] {
            assert!(!is_antigravity_server(Path::new(no), home, hub), "{no}");
        }
    }
}
