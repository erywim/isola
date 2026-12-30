//! Single-instance handoff, automatic Move-to-Applications replacement, and in-app atomic updater.
//!
//! Solves the macOS update deadlock where an already-running `Isola.app` blocks Finder replacement:
//! - Single-instance Unix socket (`guard-staging/i.sock`) verified via `getpeereid` + `LOCAL_PEERPID`
//!   so duplicate launches focus the existing window and newer bundles can gracefully terminate older
//!   instances (with `SIGTERM` fallback for pre-fix Isola builds that intercepted `ExitRequested`).
//! - Proactive detection when launched from a DMG (`/Volumes/`), App Translocation, Downloads, or
//!   Desktop so users can replace `/Applications/Isola.app` in one click without toggling background
//!   settings or interrupting `sing-box`.
//! - In-app GitHub Releases updater (mandatory `SHA256SUMS.txt` check) + local `.app`/`.zip`/`.dmg`
//!   package installer using a detached atomic swap helper with automatic rollback on error.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

use crate::guard_spec::APP_BUNDLE_ID;
use crate::installer::{
    build_streaming_http_client, detect_clash_local, validate_github_asset_url,
};
use crate::models::ActionFeedback;
use crate::singbox::{is_macho_compatible_with_host, normal_clash_port};
use crate::storage::{atomic_write, ensure_hub_dirs, home_dir, hub_root, is_port_listening};
use crate::sys_fast::{
    current_uid_str, host_cpu_arch, pid_exe_path, pid_exists, process_snapshot_fresh, send_signal,
    wait_pids_exit, SIGKILL, SIGTERM,
};
use crate::window_mgmt::{
    activate_pid_appkit, resolve_macos_app_bundle_root, show_and_focus_main_window,
    terminate_pid_appkit,
};
use crate::ManagedState;

pub const GITHUB_REPO: &str = "erywim/isola";
pub const DEFAULT_APPLICATIONS_BUNDLE: &str = "/Applications/Isola.app";
const MAX_UPDATE_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES: usize = 256 * 1024;

static SOCKET_OWNED_BY_US: AtomicBool = AtomicBool::new(false);
static ACTIVE_SOCKET_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static UPDATE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct UpdateFlightGuard;
impl UpdateFlightGuard {
    fn try_acquire() -> Result<Self, String> {
        if UPDATE_IN_FLIGHT
            .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
            .is_err()
        {
            return Err("已有更新任务正在进行，请稍候完成。".to_string());
        }
        Ok(Self)
    }
}
impl Drop for UpdateFlightGuard {
    fn drop(&mut self) {
        UPDATE_IN_FLIGHT.store(false, AtomicOrdering::Release);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningPeerInfo {
    pub pid: u32,
    pub bundle_path: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInstallContext {
    pub current_version: String,
    pub current_bundle_path: Option<String>,
    pub target_install_path: String,
    pub running_in_bundle: bool,
    pub running_from_target: bool,
    pub running_from_transient_location: bool,
    pub target_exists: bool,
    pub target_version: Option<String>,
    pub other_running_instances: Vec<RunningPeerInfo>,
    pub should_prompt_install: bool,
    pub host_arch: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub latest_tag: Option<String>,
    pub has_update: bool,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub asset_name: String,
    pub download_url: Option<String>,
    pub sha256_url: Option<String>,
    pub route_used: Option<String>,
    pub proxy_used: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateProgressEvent {
    pub phase: String,
    pub stage: String,
    pub message: String,
}

fn emit_update_progress(
    app: Option<&AppHandle>,
    phase: &str,
    stage: &str,
    message: impl Into<String>,
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "app-update-progress",
            AppUpdateProgressEvent {
                phase: phase.to_string(),
                stage: stage.to_string(),
                message: message.into(),
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedBundle {
    version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerPong {
    pid: u32,
    bin_id: String,
}

// ============================================================================
// POSIX / macOS peer credential verification for single-instance Unix socket
// ============================================================================

#[cfg(target_os = "macos")]
mod macos_peer {
    use std::ffi::c_void;

    const SOL_LOCAL: i32 = 0;
    const LOCAL_PEERPID: i32 = 0x002;

    extern "C" {
        fn getuid() -> u32;
        fn getgid() -> u32;
        fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
        fn getsockopt(
            socket: i32,
            level: i32,
            option_name: i32,
            option_value: *mut c_void,
            option_len: *mut u32,
        ) -> i32;
        pub(super) fn setsid() -> i32;
    }

    pub(super) fn current_uid() -> u32 {
        unsafe { getuid() }
    }

    pub(super) fn current_gid() -> u32 {
        unsafe { getgid() }
    }

    pub(super) fn peer_uid_and_pid(fd: i32) -> Option<(u32, u32)> {
        let mut euid: u32 = u32::MAX;
        let mut egid: u32 = u32::MAX;
        if unsafe { getpeereid(fd, &mut euid, &mut egid) } != 0 {
            return None;
        }
        let mut pid: i32 = 0;
        let mut len: u32 = std::mem::size_of::<i32>() as u32;
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                &mut pid as *mut i32 as *mut c_void,
                &mut len,
            )
        };
        if rc != 0 || pid <= 0 {
            return None;
        }
        Some((euid, pid as u32))
    }
}

fn current_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn guard_staging_dir() -> PathBuf {
    hub_root().join("guard-staging")
}

fn single_instance_socket_path() -> PathBuf {
    let preferred = guard_staging_dir().join("i.sock");
    // macOS `sockaddr_un.sun_path` is strictly 104 bytes including NUL terminator.
    if preferred.as_os_str().len() < 98 {
        preferred
    } else {
        PathBuf::from(format!("/tmp/isola-{}.sock", current_uid_str()))
    }
}

fn binary_identity(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(m) => format!("{}:{}:{}:{}", m.dev(), m.ino(), m.mtime(), m.len()),
        Err(_) => "unknown".to_string(),
    }
}

fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn is_isola_executable_path(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    name == "claude-proxy-hub"
}

fn verify_peer_is_isola(stream: &UnixStream) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Some((euid, peer_pid)) = macos_peer::peer_uid_and_pid(stream.as_raw_fd()) else {
            return false;
        };
        if euid != macos_peer::current_uid() {
            return false;
        }
        let Some(exe) = pid_exe_path(peer_pid) else {
            return false;
        };
        is_isola_executable_path(&exe)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stream;
        true
    }
}

fn send_socket_command(cmd: &str) -> Option<String> {
    let sock_path = single_instance_socket_path();
    #[cfg(target_os = "macos")]
    {
        let meta = fs::symlink_metadata(&sock_path).ok()?;
        if meta.uid() != macos_peer::current_uid() {
            return None;
        }
    }
    let mut stream = UnixStream::connect(&sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    stream.write_all(cmd.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    let _ = stream.flush();
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line).ok()?;
    Some(line.trim().to_string())
}

fn ping_running_socket() -> Option<PeerPong> {
    let resp = send_socket_command("PING")?;
    let parts: Vec<&str> = resp.split('\t').collect();
    if parts.len() < 5 || parts[0] != "PONG" {
        return None;
    }
    let pid = parts[1].parse::<u32>().ok()?;
    if pid == 0 || !pid_exists(pid) {
        return None;
    }
    Some(PeerPong {
        pid,
        bin_id: parts[3].to_string(),
    })
}

/// Extract a string value for `key` from a macOS XML `Info.plist` (with `plutil` fallback for binary plists).
pub(crate) fn read_info_plist_string(bundle_root: &Path, key: &str) -> Option<String> {
    let plist_path = bundle_root.join("Contents").join("Info.plist");
    if !plist_path.is_file() {
        return None;
    }
    let raw = match fs::read_to_string(&plist_path) {
        Ok(s) if s.contains("<plist") => s,
        _ => {
            let out = Command::new("/usr/bin/plutil")
                .args(["-convert", "xml1", "-o", "-"])
                .arg(&plist_path)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            String::from_utf8_lossy(&out.stdout).into_owned()
        }
    };
    extract_xml_plist_string(&raw, key)
}

fn extract_xml_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let (_, after_key) = xml.split_once(&needle)?;
    let (_, after_open) = after_key.split_once("<string>")?;
    let (val, _) = after_open.split_once("</string>")?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_split_relay_cmdline(cmd: &str) -> bool {
    cmd.split_whitespace().any(|arg| arg == "--split-relay")
}

/// Find all OTHER live Isola GUI processes owned by the current user (works even for pre-fix builds
/// that do not expose `i.sock`). Excludes headless `--split-relay` helper daemons.
pub fn find_other_isola_processes() -> Vec<RunningPeerInfo> {
    let self_pid = std::process::id();
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for (pid, cmd) in process_snapshot_fresh() {
        if pid == self_pid || pid == 0 || !seen.insert(pid) {
            continue;
        }
        if is_split_relay_cmdline(&cmd) {
            continue;
        }
        let exe = pid_exe_path(pid);
        let matches = exe
            .as_deref()
            .is_some_and(is_isola_executable_path)
            || cmd.contains("/Isola.app/Contents/MacOS/claude-proxy-hub");
        if !matches {
            continue;
        }
        let bundle = exe
            .as_deref()
            .and_then(resolve_macos_app_bundle_root);
        let version = bundle
            .as_deref()
            .and_then(|b| read_info_plist_string(b, "CFBundleShortVersionString"));
        found.push(RunningPeerInfo {
            pid,
            bundle_path: bundle.map(|b| b.to_string_lossy().to_string()),
            version,
        });
    }
    found
}

fn parse_wait_pid_from_args() -> Option<u32> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--wait-pid" {
            if let Some(val) = args.next() {
                if let Ok(pid) = val.parse::<u32>() {
                    return Some(pid);
                }
            }
        } else if let Some(rest) = arg.strip_prefix("--wait-pid=") {
            if let Ok(pid) = rest.parse::<u32>() {
                return Some(pid);
            }
        }
    }
    None
}

/// Gracefully terminate other running Isola GUI instances (leaving `sing-box` untouched).
/// Escalation ladder handles both new builds (IPC `QUIT` / AppKit `terminate`) and already-shipped
/// old builds whose `ExitRequested` blocked normal termination (`SIGTERM` -> `SIGKILL`).
pub fn terminate_other_isola_pids(pids: &[u32]) -> Result<(), String> {
    let self_pid = std::process::id();
    let targets: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|&p| p != 0 && p != self_pid && pid_exists(p))
        .collect();
    if targets.is_empty() {
        return Ok(());
    }

    // 1. Cooperative IPC QUIT if the active socket belongs to one of these targets.
    if let Some(pong) = ping_running_socket() {
        if targets.contains(&pong.pid) {
            let _ = send_socket_command("QUIT");
        }
    }

    // 2. Standard macOS AppKit graceful terminate for all target PIDs.
    for &pid in &targets {
        if pid_exists(pid) {
            let _ = terminate_pid_appkit(pid);
        }
    }

    // Wait up to 1.8s for cooperative exit (enough for traffic flush + clean exit).
    let mut survivors = wait_pids_exit(&targets, Duration::from_millis(1800));
    if survivors.is_empty() {
        return Ok(());
    }

    // 3. Fallback SIGTERM for pre-fix Isola versions whose `RunEvent::ExitRequested` called `prevent_exit()`.
    for &pid in &survivors {
        let _ = send_signal(pid, SIGTERM);
    }
    survivors = wait_pids_exit(&survivors, Duration::from_millis(2500));
    if survivors.is_empty() {
        return Ok(());
    }

    // 4. Final SIGKILL so a frozen old instance never deadlocks an update.
    for &pid in &survivors {
        let _ = send_signal(pid, SIGKILL);
    }
    survivors = wait_pids_exit(&survivors, Duration::from_millis(1200));
    if !survivors.is_empty() {
        let list = survivors
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!("无法结束旧版 Isola 进程（PID: {list}），请手动退出后重试。"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupPeerAction {
    Focus,
    Terminate,
    Continue,
}

/// Decide how an incoming Isola startup should handle an already-running Isola GUI peer.
///
/// Crucially, an installed `/Applications/Isola.app` (or `~/Applications/Isola.app`) must never
/// run alongside another `.app` copy: both share `io.github.erywim.isola` and (when ad-hoc signed)
/// carry different CDHashes, so coexisting copies repeatedly overwrite each other's macOS TCC
/// "App Management" authorization.
pub(crate) fn decide_startup_peer_action(
    self_is_bundle: bool,
    self_is_installed: bool,
    self_version: &str,
    same_location: bool,
    same_binary: bool,
    peer_is_installed: bool,
    peer_version: Option<&str>,
) -> StartupPeerAction {
    if same_location {
        return if same_binary {
            StartupPeerAction::Focus
        } else {
            StartupPeerAction::Terminate
        };
    }

    // Unbundled `pnpm tauri dev` binary: don't interfere with an installed `.app` at another path.
    if !self_is_bundle {
        return StartupPeerAction::Continue;
    }

    let peer_is_strictly_newer = peer_version
        .map(|pv| compare_semver(pv, self_version) == Ordering::Greater)
        .unwrap_or(false);

    if self_is_installed {
        // Installed copy launched while another copy is already running:
        // - If the running peer is strictly newer (or also installed and >= our version),
        //   focus it so we never downgrade or double-run.
        // - Otherwise terminate the stray non-installed peer so the canonical installed copy
        //   takes over cleanly as the sole GUI instance.
        let peer_installed_not_older = peer_is_installed
            && peer_version.is_some_and(|pv| compare_semver(pv, self_version) != Ordering::Less);
        if peer_is_strictly_newer || peer_installed_not_older {
            StartupPeerAction::Focus
        } else {
            StartupPeerAction::Terminate
        }
    } else if peer_is_installed {
        // Non-installed `.app` bundle (DMG / Downloads / `target/release`) launched while
        // `/Applications/Isola.app` is running: continue startup so the UI immediately presents
        // the one-click "更新并替换「应用程序」中的 Isola" modal above the permission gate.
        StartupPeerAction::Continue
    } else if peer_is_strictly_newer {
        // Two different non-installed `.app` copies: never coexist.
        StartupPeerAction::Focus
    } else {
        StartupPeerAction::Terminate
    }
}

/// Early startup single-instance handoff (called before building the Tauri app / tray / split relay).
///
/// - Waits for `--wait-pid` when launched via restart or atomic update.
/// - Duplicate launch of the exact same running binary -> focuses the existing window and exits.
/// - Same install path with a newer/different binary -> terminates the stale process and takes over.
/// - Installed `/Applications/Isola.app` launched while another copy runs -> focuses strictly newer
///   peer or terminates stray non-installed peer so two ad-hoc copies never fight over macOS TCC.
/// - Non-installed `.app` bundle (DMG / Downloads / `target/release`) launched while installed
///   `/Applications/Isola.app` runs -> continues startup so the UI shows the one-click replace prompt.
pub fn handle_startup_single_instance() {
    if let Some(wait_pid) = parse_wait_pid_from_args() {
        if wait_pid != std::process::id() && pid_exists(wait_pid) {
            let _ = wait_pids_exit(&[wait_pid], Duration::from_secs(5));
        }
    }

    let Ok(self_exe) = std::env::current_exe() else {
        return;
    };
    let self_bundle = resolve_macos_app_bundle_root(&self_exe);
    let self_is_bundle = self_bundle.is_some();
    let self_is_installed = self_bundle
        .as_deref()
        .is_some_and(is_installed_applications_location);
    let self_version = current_app_version();
    let self_loc = self_bundle
        .as_deref()
        .map(canonical_or_self)
        .unwrap_or_else(|| canonical_or_self(&self_exe));
    let self_bin_id = binary_identity(&self_exe);

    let sock_pong = ping_running_socket();
    let peers = find_other_isola_processes();
    if peers.is_empty() {
        return;
    }

    let mut focus_pid: Option<u32> = None;
    let mut stale_pids = Vec::new();
    for peer in &peers {
        let peer_exe = pid_exe_path(peer.pid);
        let peer_bundle_path = peer.bundle_path.as_deref().map(Path::new);
        let peer_is_installed = peer_bundle_path.is_some_and(is_installed_applications_location);
        let peer_loc = peer_bundle_path
            .map(canonical_or_self)
            .or_else(|| peer_exe.as_deref().map(canonical_or_self));

        let same_location = peer_loc.as_ref().is_some_and(|p| p == &self_loc);
        let same_binary = if same_location {
            if let Some(ref pong) = sock_pong {
                if pong.pid == peer.pid {
                    pong.bin_id == self_bin_id
                } else {
                    peer_exe
                        .as_deref()
                        .is_some_and(|p| binary_identity(p) == self_bin_id)
                }
            } else {
                peer_exe
                    .as_deref()
                    .is_some_and(|p| binary_identity(p) == self_bin_id)
            }
        } else {
            false
        };

        match decide_startup_peer_action(
            self_is_bundle,
            self_is_installed,
            self_version,
            same_location,
            same_binary,
            peer_is_installed,
            peer.version.as_deref(),
        ) {
            StartupPeerAction::Focus => {
                // Prefer focusing a same-location peer or the active socket owner if multiple exist.
                if focus_pid.is_none()
                    || same_location
                    || sock_pong.as_ref().is_some_and(|p| p.pid == peer.pid)
                {
                    focus_pid = Some(peer.pid);
                }
            }
            StartupPeerAction::Terminate => {
                stale_pids.push(peer.pid);
            }
            StartupPeerAction::Continue => {}
        }
    }

    if let Some(pid) = focus_pid {
        let focused = sock_pong.as_ref().is_some_and(|p| p.pid == pid)
            && send_socket_command("FOCUS").is_some();
        if !focused {
            let _ = activate_pid_appkit(pid);
        }
        std::process::exit(0);
    }

    if !stale_pids.is_empty() {
        let _ = terminate_other_isola_pids(&stale_pids);
    }
}

/// Start listening on the single-instance Unix socket unless another live Isola instance already owns it.
pub fn start_single_instance_listener(app: AppHandle) {
    if let Some(pong) = ping_running_socket() {
        if pong.pid != std::process::id() {
            // Another instance (e.g., existing `/Applications/Isola.app` while we are opened from DMG)
            // currently owns the socket. Do not steal or unlink it.
            return;
        }
    }

    let stage_dir = guard_staging_dir();
    let _ = fs::create_dir_all(&stage_dir);
    let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));

    let sock_path = single_instance_socket_path();
    let _ = fs::remove_file(&sock_path);

    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "[Isola] 绑定单实例通信套接字 {} 失败: {err}",
                sock_path.display()
            );
            return;
        }
    };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    SOCKET_OWNED_BY_US.store(true, AtomicOrdering::Release);
    if let Ok(mut g) = ACTIVE_SOCKET_PATH.get_or_init(|| Mutex::new(None)).lock() {
        *g = Some(sock_path);
    }

    let self_pid = std::process::id();
    let self_version = current_app_version().to_string();
    let self_exe = std::env::current_exe().unwrap_or_default();
    let self_bin_id = binary_identity(&self_exe);
    let self_loc = resolve_macos_app_bundle_root(&self_exe)
        .unwrap_or(self_exe)
        .to_string_lossy()
        .to_string();

    std::thread::spawn(move || {
        for stream_res in listener.incoming() {
            let Ok(mut stream) = stream_res else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            if !verify_peer_is_isola(&stream) {
                continue;
            }
            let mut line = String::new();
            {
                let mut reader = BufReader::new(&stream);
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
            }
            match line.trim() {
                "PING" => {
                    let reply =
                        format!("PONG\t{self_pid}\t{self_version}\t{self_bin_id}\t{self_loc}\n");
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.flush();
                }
                "FOCUS" => {
                    show_and_focus_main_window(&app);
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                }
                "QUIT" => {
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                    let h = app.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(40));
                        h.exit(0);
                    });
                }
                _ => {
                    let _ = stream.write_all(b"ERR\n");
                    let _ = stream.flush();
                }
            }
        }
    });
}

/// Remove the single-instance socket if (and only if) this process owns it.
pub fn cleanup_single_instance_socket() {
    if !SOCKET_OWNED_BY_US.swap(false, AtomicOrdering::AcqRel) {
        return;
    }
    if let Some(lock) = ACTIVE_SOCKET_PATH.get() {
        if let Ok(mut g) = lock.lock() {
            if let Some(path) = g.take() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Clean up abandoned update staging folders older than 1 hour.
pub fn cleanup_stale_update_staging() {
    let stage_root = guard_staging_dir();
    let Ok(entries) = fs::read_dir(&stage_root) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(3600))
        .unwrap_or(UNIX_EPOCH);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("update-") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        if modified < cutoff {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

// ============================================================================
// Install location inspection (Layer 2)
// ============================================================================

fn is_installed_applications_location(bundle: &Path) -> bool {
    let canon = canonical_or_self(bundle);
    let sys_target = canonical_or_self(Path::new(DEFAULT_APPLICATIONS_BUNDLE));
    let user_target = canonical_or_self(&home_dir().join("Applications").join("Isola.app"));
    canon == sys_target || canon == user_target
}

pub(crate) fn is_transient_app_location(bundle: &Path) -> bool {
    let raw = bundle.to_string_lossy();
    let canon = canonical_or_self(bundle);
    let canon_s = canon.to_string_lossy();
    let downloads = home_dir().join("Downloads");
    let desktop = home_dir().join("Desktop");
    let downloads_c = canonical_or_self(&downloads);
    let desktop_c = canonical_or_self(&desktop);

    raw.starts_with("/Volumes/")
        || canon_s.starts_with("/Volumes/")
        || raw.contains("/AppTranslocation/")
        || canon_s.contains("/AppTranslocation/")
        || raw.starts_with("/tmp/")
        || canon_s.starts_with("/private/tmp/")
        || raw.starts_with("/var/folders/")
        || canon_s.starts_with("/private/var/folders/")
        || raw.contains("/target/release/")
        || canon_s.contains("/target/release/")
        || raw.contains("/target/debug/")
        || canon_s.contains("/target/debug/")
        || bundle.starts_with(&downloads)
        || canon.starts_with(&downloads_c)
        || bundle.starts_with(&desktop)
        || canon.starts_with(&desktop_c)
}

pub(crate) fn should_prompt_install_for_context(
    running_in_bundle: bool,
    running_from_target: bool,
    running_from_transient_location: bool,
    target_exists: bool,
    has_other_running_instances: bool,
) -> bool {
    running_in_bundle
        && !running_from_target
        && (running_from_transient_location || target_exists || has_other_running_instances)
}

fn preferred_update_target_path(current_bundle: Option<&Path>) -> PathBuf {
    if let Some(cur) = current_bundle {
        let user_target = canonical_or_self(&home_dir().join("Applications").join("Isola.app"));
        if canonical_or_self(cur) == user_target {
            return home_dir().join("Applications").join("Isola.app");
        }
    }
    PathBuf::from(DEFAULT_APPLICATIONS_BUNDLE)
}

pub fn inspect_app_install_context() -> AppInstallContext {
    let current_bundle = std::env::current_exe()
        .ok()
        .and_then(|exe| resolve_macos_app_bundle_root(&exe));
    let running_in_bundle = current_bundle.is_some();
    let running_from_target = current_bundle
        .as_deref()
        .is_some_and(is_installed_applications_location);
    let running_from_transient_location = current_bundle
        .as_deref()
        .is_some_and(is_transient_app_location);

    let target_path = preferred_update_target_path(current_bundle.as_deref());
    let target_exists = target_path.is_dir();
    let target_version = if target_exists {
        read_info_plist_string(&target_path, "CFBundleShortVersionString")
    } else {
        None
    };

    let other_running_instances = find_other_isola_processes();
    let should_prompt_install = should_prompt_install_for_context(
        running_in_bundle,
        running_from_target,
        running_from_transient_location,
        target_exists,
        !other_running_instances.is_empty(),
    );

    let host_arch = match host_cpu_arch() {
        "x86_64" => "intel".to_string(),
        _ => "apple-silicon".to_string(),
    };

    AppInstallContext {
        current_version: current_app_version().to_string(),
        current_bundle_path: current_bundle.map(|p| p.to_string_lossy().to_string()),
        target_install_path: target_path.to_string_lossy().to_string(),
        running_in_bundle,
        running_from_target,
        running_from_transient_location,
        target_exists,
        target_version,
        other_running_instances,
        should_prompt_install,
        host_arch,
    }
}

// ============================================================================
// Version comparison & SHA-256 verification (Layer 3)
// ============================================================================

/// Compare two version strings (e.g. `v0.2.0` vs `0.1.9`, handling optional `-prerelease` suffix).
pub(crate) fn compare_semver(a: &str, b: &str) -> Ordering {
    fn parse_parts(s: &str) -> (Vec<u64>, Option<String>) {
        let clean = s.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = match clean.split_once('-') {
            Some((c, p)) => (c, Some(p.to_string())),
            None => (clean, None),
        };
        let nums = core
            .split('.')
            .map(|seg| seg.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>();
        (nums, pre)
    }

    let (an, ap) = parse_parts(a);
    let (bn, bp) = parse_parts(b);
    let len = an.len().max(bn.len());
    for i in 0..len {
        let av = an.get(i).copied().unwrap_or(0);
        let bv = bn.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    match (ap, bp) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => x.cmp(&y),
    }
}

/// Parse a standard `shasum -a 256` / `sha256sum` manifest for an exact asset filename.
pub(crate) fn parse_sha256sums_for_asset(manifest: &str, asset_name: &str) -> Option<String> {
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let file_raw = parts.next()?.trim().trim_start_matches('*');
        let base = Path::new(file_raw)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(file_raw);
        if base == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn release_asset_name() -> Result<&'static str, String> {
    match host_cpu_arch() {
        "aarch64" => Ok("Isola-macos-apple-silicon.app.zip"),
        "x86_64" => Ok("Isola-macos-intel.app.zip"),
        other => Err(format!("不支持的 CPU 架构: {other}")),
    }
}

fn detect_local_clash_proxy_port(preferred_clash_port: Option<u16>) -> Option<u16> {
    if let Some(port) = detect_clash_local() {
        return Some(port);
    }
    preferred_clash_port
        .filter(|p| *p != 0 && is_port_listening(*p))
}

fn preferred_clash_port_from_state(mgr: &State<'_, ManagedState>) -> Option<u16> {
    mgr.app_state
        .lock()
        .ok()
        .map(|st| normal_clash_port(&st))
        .filter(|p| *p != 0)
}

#[derive(Debug)]
enum LatestTagOutcome {
    Found(String),
    NoReleasesYet,
}

#[derive(Debug)]
enum DownloadAttemptError {
    Retryable(String),
    Fatal(String),
}

async fn probe_isola_latest_tag(
    client: &reqwest::Client,
    fail_fast_on_connect_error: bool,
) -> Result<LatestTagOutcome, String> {
    let latest_web = format!("https://github.com/{GITHUB_REPO}/releases/latest");
    match client.get(&latest_web).send().await {
        Ok(resp) => {
            let status = resp.status();
            let path = resp.url().path().to_string();
            if let Some((_, tag)) = path.split_once("/releases/tag/") {
                let clean = tag.trim().trim_end_matches('/');
                if !clean.is_empty() && !clean.contains('/') {
                    return Ok(LatestTagOutcome::Found(clean.to_string()));
                }
            }
            if status.is_success() && path.trim_end_matches('/').ends_with("/releases") {
                return Ok(LatestTagOutcome::NoReleasesYet);
            }
        }
        Err(e) if fail_fast_on_connect_error && (e.is_timeout() || e.is_connect()) => {
            return Err(format!("连接 GitHub 超时或被阻断: {e}"));
        }
        Err(_) => {}
    }

    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let resp = client
        .get(&api_url)
        .send()
        .await
        .map_err(|e| format!("查询 GitHub Release 失败: {e}"))?;
    if resp.status().as_u16() == 404 {
        return Ok(LatestTagOutcome::NoReleasesYet);
    }
    let release: Value = resp
        .error_for_status()
        .map_err(|e| format!("GitHub Release 接口返回错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 Release JSON 失败: {e}"))?;
    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Release 响应缺少 tag_name".to_string())?;
    Ok(LatestTagOutcome::Found(tag.to_string()))
}

async fn build_update_check_result(
    current: String,
    asset_name: String,
    outcome: LatestTagOutcome,
    proxy_opt: Option<&str>,
    route_label: String,
    via_proxy_suffix: bool,
) -> AppUpdateCheckResult {
    match outcome {
        LatestTagOutcome::NoReleasesYet => AppUpdateCheckResult {
            current_version: current,
            latest_version: None,
            latest_tag: None,
            has_update: false,
            release_url: Some(format!("https://github.com/{GITHUB_REPO}/releases")),
            release_notes: None,
            published_at: None,
            asset_name,
            download_url: None,
            sha256_url: None,
            route_used: Some(route_label),
            proxy_used: proxy_opt.map(str::to_string),
            message: "暂未发现已发布的 GitHub 版本（可使用本地安装包更新）".to_string(),
        },
        LatestTagOutcome::Found(tag) => {
            let latest_ver = tag.trim_start_matches(['v', 'V']).to_string();
            let has_update = compare_semver(&latest_ver, &current) == Ordering::Greater;
            let release_url = format!("https://github.com/{GITHUB_REPO}/releases/tag/{tag}");
            let download_url = format!(
                "https://github.com/{GITHUB_REPO}/releases/download/{tag}/{asset_name}"
            );
            let sha256_url = format!(
                "https://github.com/{GITHUB_REPO}/releases/download/{tag}/SHA256SUMS.txt"
            );

            // Best-effort release notes (never fail update check if api.github.com is rate-limited).
            let mut release_notes = None;
            let mut published_at = None;
            let meta_url =
                format!("https://api.github.com/repos/{GITHUB_REPO}/releases/tags/{tag}");
            if let Ok(meta_client) = build_streaming_http_client(proxy_opt, 5, 8) {
                if let Ok(r) = meta_client.get(&meta_url).send().await {
                    if r.status().is_success() {
                        if let Ok(v) = r.json::<Value>().await {
                            release_notes = v
                                .get("body")
                                .and_then(|b| b.as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                            published_at = v
                                .get("published_at")
                                .and_then(|p| p.as_str())
                                .map(|s| s.to_string());
                        }
                    }
                }
            }

            let suffix = if via_proxy_suffix { "，经 Clash 代理" } else { "" };
            let message = if has_update {
                format!("发现新版本 v{latest_ver}（当前 v{current}{suffix}）")
            } else {
                format!("当前已是最新版本（v{current}{suffix}）")
            };

            AppUpdateCheckResult {
                current_version: current,
                latest_version: Some(latest_ver),
                latest_tag: Some(tag),
                has_update,
                release_url: Some(release_url),
                release_notes,
                published_at,
                asset_name,
                download_url: Some(download_url),
                sha256_url: Some(sha256_url),
                route_used: Some(route_label),
                proxy_used: proxy_opt.map(str::to_string),
                message,
            }
        }
    }
}

/// Strategy: explicit proxy if provided; otherwise **try direct first**, and on failure emit a
/// progress hint to detect local Clash and automatically retry through Clash's proxy.
pub async fn check_app_update_inner(
    download_proxy: Option<&str>,
    preferred_clash_port: Option<u16>,
    app: Option<&AppHandle>,
) -> Result<AppUpdateCheckResult, String> {
    let current = current_app_version().to_string();
    let asset_name = release_asset_name()?.to_string();

    if let Some(explicit) = download_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        emit_update_progress(
            app,
            "check",
            "proxy",
            format!("正在通过代理 ({explicit}) 检查更新..."),
        );
        let client = build_streaming_http_client(Some(explicit), 10, 20)?;
        let outcome = probe_isola_latest_tag(&client, false)
            .await
            .map_err(|e| format!("通过代理 ({explicit}) 检查更新失败: {e}"))?;
        return Ok(build_update_check_result(
            current,
            asset_name,
            outcome,
            Some(explicit),
            format!("代理 {explicit}"),
            false,
        )
        .await);
    }

    // Step 1: Try direct connection first with a fast failover timeout.
    emit_update_progress(app, "check", "direct", "正在直连 GitHub 检查更新...");
    let direct_err = match build_streaming_http_client(None, 4, 8) {
        Ok(client) => match probe_isola_latest_tag(&client, true).await {
            Ok(outcome) => {
                return Ok(build_update_check_result(
                    current,
                    asset_name,
                    outcome,
                    None,
                    "直连".to_string(),
                    false,
                )
                .await);
            }
            Err(e) => e,
        },
        Err(e) => e,
    };

    // Step 2: Direct failed -> notify UI that we are detecting local Clash proxy.
    emit_update_progress(
        app,
        "check",
        "detecting_proxy",
        "直连 GitHub 失败，正在检测本机 Clash 代理...",
    );
    let clash_port = tokio::task::spawn_blocking(move || {
        detect_local_clash_proxy_port(preferred_clash_port)
    })
    .await
    .ok()
    .flatten();

    let Some(port) = clash_port else {
        emit_update_progress(
            app,
            "check",
            "no_proxy",
            "直连 GitHub 失败，未检测到本机 Clash 代理",
        );
        return Err(format!(
            "直连 GitHub 失败，且未检测到运行中的 Clash / 本机代理（请先开启 Clash 后重试）: {direct_err}"
        ));
    };

    // Step 3: Automatically retry via detected Clash proxy.
    let proxy_url = format!("http://127.0.0.1:{port}");
    emit_update_progress(
        app,
        "check",
        "proxy",
        format!("已检测到本机 Clash (127.0.0.1:{port})，正在通过代理检查更新..."),
    );
    let proxy_client = build_streaming_http_client(Some(&proxy_url), 10, 20)?;
    match probe_isola_latest_tag(&proxy_client, false).await {
        Ok(outcome) => Ok(build_update_check_result(
            current,
            asset_name,
            outcome,
            Some(&proxy_url),
            format!("Clash 代理 ({proxy_url})"),
            true,
        )
        .await),
        Err(proxy_err) => Err(format!(
            "直连 GitHub 失败，已自动尝试本机 Clash 代理 (127.0.0.1:{port}) 仍无法访问（请确认 Clash 节点可用）: {proxy_err}"
        )),
    }
}

async fn download_and_verify_release_zip(
    proxy_opt: Option<&str>,
    route_label: &str,
    connect_secs: u64,
    read_secs: u64,
    safe_sha_url: &url::Url,
    safe_zip_url: &url::Url,
    asset_name: &str,
    resolved_tag: &str,
    zip_path: &Path,
) -> Result<(), DownloadAttemptError> {
    let client = build_streaming_http_client(proxy_opt, connect_secs, read_secs)
        .map_err(DownloadAttemptError::Retryable)?;

    // 1. Fetch & parse mandatory SHA256SUMS.txt
    let sha_resp = match client.get(safe_sha_url.clone()).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return Err(DownloadAttemptError::Retryable(format!(
                "下载校验清单失败 ({route_label}): HTTP {}",
                r.status()
            )));
        }
        Err(e) => {
            return Err(DownloadAttemptError::Retryable(format!(
                "下载校验清单失败 ({route_label}): {e}"
            )));
        }
    };
    let sha_bytes = match sha_resp.bytes().await {
        Ok(b) if b.len() <= MAX_SHA256SUMS_BYTES => b,
        Ok(_) => {
            return Err(DownloadAttemptError::Fatal(
                "SHA256SUMS.txt 体积异常".to_string(),
            ));
        }
        Err(e) => {
            return Err(DownloadAttemptError::Retryable(format!(
                "读取校验清单失败 ({route_label}): {e}"
            )));
        }
    };
    let sha_text = String::from_utf8_lossy(&sha_bytes);
    let expected_sha = parse_sha256sums_for_asset(&sha_text, asset_name).ok_or_else(|| {
        DownloadAttemptError::Fatal(format!(
            "Release {resolved_tag} 的 SHA256SUMS.txt 缺少 {asset_name} 校验值，已中止更新"
        ))
    })?;

    // 2. Stream-download `.app.zip` while computing SHA-256
    let mut zip_resp = match client.get(safe_zip_url.clone()).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return Err(DownloadAttemptError::Retryable(format!(
                "下载安装包失败 ({route_label}): HTTP {}",
                r.status()
            )));
        }
        Err(e) => {
            return Err(DownloadAttemptError::Retryable(format!(
                "下载安装包失败 ({route_label}): {e}"
            )));
        }
    };

    let mut file = fs::File::create(zip_path)
        .map_err(|e| DownloadAttemptError::Fatal(format!("创建临时下载文件失败: {e}")))?;
    let mut hasher = Sha256::new();
    let mut total = 0usize;
    while let Some(chunk_res) = zip_resp.chunk().await.transpose() {
        match chunk_res {
            Ok(chunk) => {
                total += chunk.len();
                if total > MAX_UPDATE_ARCHIVE_BYTES {
                    drop(file);
                    let _ = fs::remove_file(zip_path);
                    return Err(DownloadAttemptError::Fatal(
                        "安装包大小超过安全上限（256 MB）".to_string(),
                    ));
                }
                if let Err(e) = file.write_all(&chunk) {
                    drop(file);
                    let _ = fs::remove_file(zip_path);
                    return Err(DownloadAttemptError::Fatal(format!("写入下载文件失败: {e}")));
                }
                hasher.update(&chunk);
            }
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(zip_path);
                return Err(DownloadAttemptError::Retryable(format!(
                    "读取安装包数据流失败 ({route_label}): {e}"
                )));
            }
        }
    }
    drop(file);

    if total == 0 {
        let _ = fs::remove_file(zip_path);
        return Err(DownloadAttemptError::Retryable(format!(
            "下载的安装包为空 ({route_label})"
        )));
    }

    let actual_sha = format!("{:x}", hasher.finalize());
    if actual_sha != expected_sha {
        let _ = fs::remove_file(zip_path);
        return Err(DownloadAttemptError::Fatal(format!(
            "安全拦截：安装包 SHA-256 校验不匹配（期望 {}…，实际 {}…），已丢弃文件",
            &expected_sha[..12],
            &actual_sha[..12]
        )));
    }
    Ok(())
}

// ============================================================================
// Staging, Bundle Validation & Detached Atomic Self-Replacement
// ============================================================================

fn create_update_stage_dir() -> Result<PathBuf, String> {
    ensure_hub_dirs()?;
    let base = guard_staging_dir();
    fs::create_dir_all(&base).map_err(|e| format!("创建更新暂存根目录失败: {e}"))?;
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("设置暂存根目录权限失败: {e}"))?;
    let dir = base.join(format!("update-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).map_err(|e| format!("创建更新暂存目录失败: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("设置更新暂存目录权限失败: {e}"))?;
    Ok(dir)
}

fn validate_app_bundle(bundle_path: &Path) -> Result<ValidatedBundle, String> {
    if !bundle_path.is_dir()
        || !bundle_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        return Err(format!(
            "无效的应用包路径（需要 .app 目录）: {}",
            bundle_path.display()
        ));
    }
    let bundle_id = read_info_plist_string(bundle_path, "CFBundleIdentifier")
        .ok_or_else(|| "安装包缺少 Contents/Info.plist 或 CFBundleIdentifier".to_string())?;
    if bundle_id != APP_BUNDLE_ID {
        return Err(format!(
            "安装包签名标识不匹配（期望 {APP_BUNDLE_ID}，实际 {bundle_id}），已拒绝替换"
        ));
    }
    let bin = bundle_path
        .join("Contents")
        .join("MacOS")
        .join("claude-proxy-hub");
    if !bin.is_file() {
        return Err("安装包缺少主程序 Contents/MacOS/claude-proxy-hub".to_string());
    }
    if !is_macho_compatible_with_host(&bin) {
        return Err(format!(
            "安装包 CPU 架构与当前 Mac（{}）不匹配，已拒绝替换",
            host_cpu_arch()
        ));
    }
    let version = read_info_plist_string(bundle_path, "CFBundleShortVersionString");
    Ok(ValidatedBundle { version })
}

fn find_app_bundle_in_dir(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("Isola.app");
    if direct.is_dir() {
        return Some(direct);
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")) {
            return Some(p);
        }
        if p.is_dir() {
            let nested = p.join("Isola.app");
            if nested.is_dir() {
                return Some(nested);
            }
        }
    }
    None
}

fn stage_from_app_bundle(src_app: &Path, stage_root: &Path) -> Result<PathBuf, String> {
    let dest = stage_root.join("Isola.app");
    let out = Command::new("/usr/bin/ditto")
        .arg(src_app)
        .arg(&dest)
        .output()
        .map_err(|e| format!("复制应用包失败: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "复制应用包失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(dest)
}

fn stage_from_zip_archive(zip_path: &Path, stage_root: &Path) -> Result<PathBuf, String> {
    let unzip_dir = stage_root.join("unzipped");
    fs::create_dir_all(&unzip_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    let out = Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(zip_path)
        .arg(&unzip_dir)
        .output()
        .map_err(|e| format!("解压 .zip 安装包失败: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "解压 .zip 安装包失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let found = find_app_bundle_in_dir(&unzip_dir)
        .ok_or_else(|| "压缩包内未找到 Isola.app".to_string())?;
    let dest = stage_root.join("Isola.app");
    fs::rename(&found, &dest).or_else(|_| stage_from_app_bundle(&found, stage_root).map(|_| ()))?;
    let _ = fs::remove_dir_all(&unzip_dir);
    Ok(dest)
}

struct DmgMountGuard(PathBuf);
impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-force"])
            .arg(&self.0)
            .output();
    }
}

fn stage_from_dmg_image(dmg_path: &Path, stage_root: &Path) -> Result<PathBuf, String> {
    let mount_dir = stage_root.join("dmg-mount");
    fs::create_dir_all(&mount_dir).map_err(|e| format!("创建挂载点失败: {e}"))?;
    let attach = Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
        .arg(&mount_dir)
        .arg(dmg_path)
        .output()
        .map_err(|e| format!("挂载 DMG 镜像失败: {e}"))?;
    if !attach.status.success() {
        return Err(format!(
            "挂载 DMG 镜像失败: {}",
            String::from_utf8_lossy(&attach.stderr).trim()
        ));
    }
    let _guard = DmgMountGuard(mount_dir.clone());
    let found = find_app_bundle_in_dir(&mount_dir)
        .ok_or_else(|| "DMG 镜像内未找到 Isola.app".to_string())?;
    stage_from_app_bundle(&found, stage_root)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn probe_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".isola-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Check whether replacing `target_app` requires macOS administrator privileges.
fn target_replacement_needs_admin(target_app: &Path) -> bool {
    let Some(parent) = target_app.parent() else {
        return true;
    };
    if !probe_dir_writable(parent) {
        return true;
    }
    if target_app.exists() {
        let contents = target_app.join("Contents");
        if contents.is_dir() && !probe_dir_writable(&contents) {
            return true;
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(meta) = fs::symlink_metadata(target_app) {
                if meta.uid() != macos_peer::current_uid() && !probe_dir_writable(target_app) {
                    return true;
                }
            }
        }
    }
    false
}

/// Generate a self-contained POSIX `/bin/sh` atomic swap script that runs completely outside
/// `Isola.app`, waits for the old process to exit, atomically swaps the bundle with rollback on
/// error, clears quarantine xattrs, and launches the new `Isola.app` in the foreground.
pub(crate) fn build_atomic_swap_script(
    staged_app: &Path,
    stage_root: &Path,
    target_app: &Path,
    log_path: &Path,
    self_pid: u32,
    as_root_for_uid_gid: Option<(u32, u32)>,
) -> Result<String, String> {
    let parent = target_app
        .parent()
        .ok_or_else(|| format!("目标路径缺少父目录: {}", target_app.display()))?;
    if !target_app
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        return Err(format!("拒绝非 .app 目标路径: {}", target_app.display()));
    }

    let q_staged = sh_quote(&staged_app.to_string_lossy());
    let q_stage_root = sh_quote(&stage_root.to_string_lossy());
    let q_target = sh_quote(&target_app.to_string_lossy());
    let q_parent = sh_quote(&parent.to_string_lossy());
    let q_log = sh_quote(&log_path.to_string_lossy());

    let chown_line = match as_root_for_uid_gid {
        Some((uid, gid)) => format!("/usr/sbin/chown -R {uid}:{gid} \"$NEW_TMP\" || true"),
        None => ":".to_string(),
    };
    let launch_cmd = match as_root_for_uid_gid {
        Some((uid, _)) => format!(
            "/bin/launchctl asuser {uid} /usr/bin/open -n \"$TARGET_APP\" --args --wait-pid {self_pid}"
        ),
        None => format!("/usr/bin/open -n \"$TARGET_APP\" --args --wait-pid {self_pid}"),
    };

    Ok(format!(
        r#"#!/bin/sh
set -eu

STAGED_APP={q_staged}
STAGE_ROOT={q_stage_root}
TARGET_APP={q_target}
TARGET_PARENT={q_parent}
LOG_FILE={q_log}
SELF_PID={self_pid}

log() {{
  printf '[%s] [updater] %s\n' "$(/bin/date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG_FILE" 2>/dev/null || true
}}

log "start swap -> $TARGET_APP (waiting for pid $SELF_PID)"

# Wait up to 8s for the current Isola process to finish clean exit.
i=0
while [ "$i" -lt 80 ]; do
  if ! /bin/kill -0 "$SELF_PID" 2>/dev/null; then
    break
  fi
  /bin/sleep 0.1
  i=$((i + 1))
done

NEW_TMP="$TARGET_PARENT/.Isola.app.new.$$"
BAK_TMP="$TARGET_PARENT/.Isola.app.backup.$$"

cleanup_new() {{
  /bin/rm -rf "$NEW_TMP" 2>/dev/null || true
}}

/bin/rm -rf "$NEW_TMP" "$BAK_TMP" 2>/dev/null || true

if ! /usr/bin/ditto "$STAGED_APP" "$NEW_TMP" >> "$LOG_FILE" 2>&1; then
  log "ERROR: ditto staged app failed"
  cleanup_new
  exit 1
fi

/usr/bin/xattr -cr "$NEW_TMP" 2>/dev/null || true
{chown_line}

HAD_OLD=0
if [ -e "$TARGET_APP" ]; then
  HAD_OLD=1
  if ! /bin/mv "$TARGET_APP" "$BAK_TMP" >> "$LOG_FILE" 2>&1; then
    log "ERROR: moving old app to backup failed"
    cleanup_new
    exit 1
  fi
fi

if ! /bin/mv "$NEW_TMP" "$TARGET_APP" >> "$LOG_FILE" 2>&1; then
  log "ERROR: moving new app into place failed; rolling back"
  cleanup_new
  if [ "$HAD_OLD" -eq 1 ] && [ -e "$BAK_TMP" ]; then
    /bin/mv "$BAK_TMP" "$TARGET_APP" 2>/dev/null || true
  fi
  {launch_cmd} >> "$LOG_FILE" 2>&1 || true
  exit 1
fi

/bin/rm -rf "$BAK_TMP" "$STAGE_ROOT" 2>/dev/null || true
log "swap succeeded; launching new Isola"
/bin/sleep 0.15
{launch_cmd} >> "$LOG_FILE" 2>&1 || true
log "launch dispatched"
"#
    ))
}

fn spawn_detached_swap_script(script_path: &Path, need_admin: bool) -> Result<(), String> {
    if need_admin {
        let mut child = Command::new("/usr/bin/osascript")
            .arg("-")
            .arg(script_path)
            .arg("Isola 需要管理员权限以替换「应用程序」中的 Isola.app。")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("拉起管理员授权弹窗失败: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let applescript = "on run argv\nset scriptPath to quoted form of (item 1 of argv)\nset promptText to item 2 of argv\ndo shell script \"/bin/sh \" & scriptPath & \" >/dev/null 2>&1 </dev/null &\" with prompt promptText with administrator privileges\nend run\n";
            let _ = stdin.write_all(applescript.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("等待管理员授权失败: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
                return Err("已取消管理员授权，未替换应用。".to_string());
            }
            return Err(format!("管理员替换授权失败: {stderr}"));
        }
        return Ok(());
    }

    let mut cmd = Command::new("/bin/sh");
    cmd.arg(script_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "macos")]
    unsafe {
        cmd.pre_exec(|| {
            let _ = macos_peer::setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| format!("启动更新替换脚本失败: {e}"))?;
    Ok(())
}

fn apply_staged_bundle_and_relaunch(
    app: &AppHandle,
    mgr: &ManagedState,
    staged_app: &Path,
    stage_root: &Path,
    target_app: &Path,
) -> Result<ActionFeedback, String> {
    let validated = validate_app_bundle(staged_app)?;

    // Strip quarantine before staging swap so the replaced bundle opens cleanly.
    let _ = Command::new("/usr/bin/xattr")
        .args(["-cr"])
        .arg(staged_app)
        .output();

    // Terminate any OTHER running Isola GUI instances (e.g. old `/Applications/Isola.app`)
    // before spawning the swap helper. `sing-box` LaunchAgent stays alive throughout.
    let other_pids: Vec<u32> = find_other_isola_processes()
        .into_iter()
        .map(|p| p.pid)
        .collect();
    if !other_pids.is_empty() {
        terminate_other_isola_pids(&other_pids)?;
    }

    let logs_dir = hub_root().join("logs");
    let _ = fs::create_dir_all(&logs_dir);
    let log_path = logs_dir.join("updater.log");

    let need_admin = target_replacement_needs_admin(target_app);
    #[cfg(target_os = "macos")]
    let root_uid_gid = if need_admin {
        Some((macos_peer::current_uid(), macos_peer::current_gid()))
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let root_uid_gid = None;

    let self_pid = std::process::id();
    let script_text = build_atomic_swap_script(
        staged_app,
        stage_root,
        target_app,
        &log_path,
        self_pid,
        root_uid_gid,
    )?;
    let script_path = stage_root.join("apply-update.sh");
    atomic_write(&script_path, script_text.as_bytes(), 0o700)?;

    spawn_detached_swap_script(&script_path, need_admin)?;

    // Mark restarting so `RunEvent::Exit` leaves `sing-box` running uninterrupted across the 1s swap.
    mgr.is_restarting.store(true, AtomicOrdering::Release);
    mgr.traffic.flush_now();

    let ver_label = validated
        .version
        .as_deref()
        .map(|v| format!(" v{v}"))
        .unwrap_or_default();
    let handle = app.clone();
    std::thread::spawn(move || {
        // Give IPC response a brief moment to reach the frontend before exiting cleanly.
        std::thread::sleep(Duration::from_millis(120));
        handle.exit(0);
    });

    Ok(ActionFeedback {
        ok: true,
        message: format!("正在替换为 Isola{ver_label} 并重启…"),
        detail: Some(format!(
            "目标路径：{}（后台代理内核保持运行，替换完成后将自动打开新版）",
            target_app.display()
        )),
    })
}

fn pick_local_update_file_via_osascript() -> Result<Option<PathBuf>, String> {
    let script = r#"try
set chosenFile to choose file with prompt "选择新版 Isola 安装包（Isola.app / .app.zip / .dmg）" of type {"app", "zip", "dmg"}
return POSIX path of chosenFile
on error number -128
return ""
end try"#;
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", script])
        .output()
        .map_err(|e| format!("打开文件选择器失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            return Ok(None);
        }
        return Err(format!("文件选择器异常: {stderr}"));
    }
    let path_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path_str.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(path_str.trim_end_matches('/'))))
    }
}

// ============================================================================
// Tauri IPC Commands
// ============================================================================

#[tauri::command]
pub async fn get_app_install_context() -> Result<AppInstallContext, String> {
    tokio::task::spawn_blocking(inspect_app_install_context)
        .await
        .map_err(|e| format!("检查安装位置线程异常: {e}"))
}

#[tauri::command]
pub async fn install_current_app_to_applications(
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let _flight = UpdateFlightGuard::try_acquire()?;
    let current_bundle = std::env::current_exe()
        .ok()
        .and_then(|exe| resolve_macos_app_bundle_root(&exe))
        .ok_or_else(|| "当前处于开发模式，无法将非 .app 构建安装到「应用程序」".to_string())?;

    let target = PathBuf::from(DEFAULT_APPLICATIONS_BUNDLE);
    if canonical_or_self(&current_bundle) == canonical_or_self(&target) {
        return Ok(ActionFeedback {
            ok: true,
            message: "Isola 已位于「应用程序」中".into(),
            detail: None,
        });
    }

    let (staged_app, stage_root) = tokio::task::spawn_blocking(move || -> Result<(PathBuf, PathBuf), String> {
        let stage_root = create_update_stage_dir()?;
        match stage_from_app_bundle(&current_bundle, &stage_root) {
            Ok(staged) => Ok((staged, stage_root)),
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_root);
                Err(e)
            }
        }
    })
    .await
    .map_err(|e| format!("准备应用副本线程异常: {e}"))??;

    let res = apply_staged_bundle_and_relaunch(&app, &mgr, &staged_app, &stage_root, &target);
    if res.is_err() {
        let _ = fs::remove_dir_all(&stage_root);
    }
    res
}

#[tauri::command]
pub async fn check_app_update(
    download_proxy: Option<String>,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<AppUpdateCheckResult, String> {
    let preferred_clash = preferred_clash_port_from_state(&mgr);
    check_app_update_inner(download_proxy.as_deref(), preferred_clash, Some(&app)).await
}

#[tauri::command]
pub async fn download_and_install_app_update(
    tag: Option<String>,
    download_proxy: Option<String>,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let _flight = UpdateFlightGuard::try_acquire()?;
    let asset_name = release_asset_name()?.to_string();
    let preferred_clash = preferred_clash_port_from_state(&mgr);

    let (resolved_tag, mut effective_proxy) =
        match tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => (
                t.to_string(),
                download_proxy
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            ),
            None => {
                let check =
                    check_app_update_inner(download_proxy.as_deref(), preferred_clash, Some(&app))
                        .await?;
                let t = check.latest_tag.ok_or_else(|| check.message)?;
                (t, check.proxy_used)
            }
        };

    let download_url_str = format!(
        "https://github.com/{GITHUB_REPO}/releases/download/{resolved_tag}/{asset_name}"
    );
    let sha256_url_str = format!(
        "https://github.com/{GITHUB_REPO}/releases/download/{resolved_tag}/SHA256SUMS.txt"
    );
    let safe_zip_url = validate_github_asset_url(&download_url_str)?;
    let safe_sha_url = validate_github_asset_url(&sha256_url_str)?;

    let stage_root = create_update_stage_dir()?;
    let zip_path = stage_root.join(&asset_name);

    let download_res: Result<(), String> = if let Some(ref explicit) = effective_proxy {
        emit_update_progress(
            Some(&app),
            "download",
            "proxy",
            format!("正在通过本机代理 ({explicit}) 下载安装包..."),
        );
        download_and_verify_release_zip(
            Some(explicit.as_str()),
            &format!("代理 {explicit}"),
            15,
            60,
            &safe_sha_url,
            &safe_zip_url,
            &asset_name,
            &resolved_tag,
            &zip_path,
        )
        .await
        .map_err(|e| match e {
            DownloadAttemptError::Fatal(m) | DownloadAttemptError::Retryable(m) => {
                format!("下载新版 Isola 失败: {m}")
            }
        })
    } else {
        // Step 1: Try direct download first.
        emit_update_progress(
            Some(&app),
            "download",
            "direct",
            "正在直连 GitHub 下载安装包...",
        );
        match download_and_verify_release_zip(
            None,
            "直连",
            5,
            60,
            &safe_sha_url,
            &safe_zip_url,
            &asset_name,
            &resolved_tag,
            &zip_path,
        )
        .await
        {
            Ok(()) => Ok(()),
            Err(DownloadAttemptError::Fatal(m)) => Err(m),
            Err(DownloadAttemptError::Retryable(direct_err)) => {
                // Step 2: Direct failed -> detect Clash and retry through Clash proxy.
                emit_update_progress(
                    Some(&app),
                    "download",
                    "detecting_proxy",
                    "直连下载失败，正在检测本机 Clash 代理...",
                );
                let clash_port = tokio::task::spawn_blocking(move || {
                    detect_local_clash_proxy_port(preferred_clash)
                })
                .await
                .ok()
                .flatten();

                if let Some(port) = clash_port {
                    let proxy_url = format!("http://127.0.0.1:{port}");
                    effective_proxy = Some(proxy_url.clone());
                    emit_update_progress(
                        Some(&app),
                        "download",
                        "proxy",
                        format!("已检测到本机 Clash (127.0.0.1:{port})，正在通过代理下载安装包..."),
                    );
                    download_and_verify_release_zip(
                        Some(&proxy_url),
                        &format!("Clash 代理 ({proxy_url})"),
                        15,
                        60,
                        &safe_sha_url,
                        &safe_zip_url,
                        &asset_name,
                        &resolved_tag,
                        &zip_path,
                    )
                    .await
                    .map_err(|e| match e {
                        DownloadAttemptError::Fatal(m) => m,
                        DownloadAttemptError::Retryable(proxy_err) => format!(
                            "直连下载失败，已自动尝试本机 Clash 代理 (127.0.0.1:{port}) 仍失败: {proxy_err}"
                        ),
                    })
                } else {
                    emit_update_progress(
                        Some(&app),
                        "download",
                        "no_proxy",
                        "直连下载失败，未检测到本机 Clash 代理",
                    );
                    Err(format!(
                        "直连下载失败，且未检测到运行中的 Clash / 本机代理（请先开启 Clash 后重试）: {direct_err}"
                    ))
                }
            }
        }
    };
    let _ = effective_proxy;

    if let Err(err) = download_res {
        let _ = fs::remove_dir_all(&stage_root);
        return Err(err);
    }

    let stage_root_bg = stage_root.clone();
    let zip_path_bg = zip_path.clone();
    let staged_app = tokio::task::spawn_blocking(move || {
        let res = stage_from_zip_archive(&zip_path_bg, &stage_root_bg);
        let _ = fs::remove_file(&zip_path_bg);
        res
    })
    .await
    .map_err(|e| format!("解压更新包线程异常: {e}"))?;

    let staged_app = match staged_app {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(e);
        }
    };

    let current_bundle = std::env::current_exe()
        .ok()
        .and_then(|exe| resolve_macos_app_bundle_root(&exe));
    let target = preferred_update_target_path(current_bundle.as_deref());

    let res = apply_staged_bundle_and_relaunch(&app, &mgr, &staged_app, &stage_root, &target);
    if res.is_err() {
        let _ = fs::remove_dir_all(&stage_root);
    }
    res
}

#[tauri::command]
pub async fn pick_and_install_local_app_update(
    path: Option<String>,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let _flight = UpdateFlightGuard::try_acquire()?;

    let selected: PathBuf = match path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => {
            let picked = tokio::task::spawn_blocking(pick_local_update_file_via_osascript)
                .await
                .map_err(|e| format!("文件选择线程异常: {e}"))??;
            match picked {
                Some(p) => p,
                None => {
                    return Ok(ActionFeedback {
                        ok: true,
                        message: "已取消选择安装包".into(),
                        detail: None,
                    });
                }
            }
        }
    };

    let current_bundle = std::env::current_exe()
        .ok()
        .and_then(|exe| resolve_macos_app_bundle_root(&exe));
    let target = preferred_update_target_path(current_bundle.as_deref());

    // Refuse selecting the exact currently-installed target `.app` onto itself.
    if canonical_or_self(&selected) == canonical_or_self(&target) {
        return Err("所选文件就是当前已安装的 Isola.app，请选择新版安装包。".to_string());
    }

    let selected_bg = selected.clone();
    let (staged_app, stage_root) = tokio::task::spawn_blocking(move || -> Result<(PathBuf, PathBuf), String> {
        let stage_root = create_update_stage_dir()?;
        let ext = selected_bg
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let stage_res = match ext.as_str() {
            "app" => stage_from_app_bundle(&selected_bg, &stage_root),
            "zip" => stage_from_zip_archive(&selected_bg, &stage_root),
            "dmg" => stage_from_dmg_image(&selected_bg, &stage_root),
            _ => Err("仅支持 .app、.zip 或 .dmg 格式的 Isola 安装包".to_string()),
        };
        match stage_res {
            Ok(staged) => Ok((staged, stage_root)),
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_root);
                Err(e)
            }
        }
    })
    .await
    .map_err(|e| format!("准备本地安装包线程异常: {e}"))??;

    let res = apply_staged_bundle_and_relaunch(&app, &mgr, &staged_app, &stage_root, &target);
    if res.is_err() {
        let _ = fs::remove_dir_all(&stage_root);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_tags_and_prereleases() {
        assert_eq!(compare_semver("v0.2.0", "0.1.0"), Ordering::Greater);
        assert_eq!(compare_semver("0.1.10", "0.1.9"), Ordering::Greater);
        assert_eq!(compare_semver("v0.1.0", "0.1.0"), Ordering::Equal);
        assert_eq!(compare_semver("0.1.0-beta.1", "0.1.0"), Ordering::Less);
        assert_eq!(compare_semver("0.1.0", "0.1.0-rc.1"), Ordering::Greater);
        assert_eq!(compare_semver("1.0.0", "0.99.99"), Ordering::Greater);
    }

    #[test]
    fn sha256sums_parser_matches_exact_asset_and_rejects_bad_hashes() {
        let manifest = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Isola-macos-apple-silicon.app.zip
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *Isola-macos-intel.app.zip
not-a-valid-hash  broken.zip
";
        assert_eq!(
            parse_sha256sums_for_asset(manifest, "Isola-macos-apple-silicon.app.zip").as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            parse_sha256sums_for_asset(manifest, "Isola-macos-intel.app.zip").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert!(parse_sha256sums_for_asset(manifest, "broken.zip").is_none());
        assert!(parse_sha256sums_for_asset(manifest, "missing.zip").is_none());
    }

    #[test]
    fn xml_plist_extractor_parses_bundle_id_and_version() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key>
  <string>io.github.erywim.isola</string>
  <key>CFBundleShortVersionString</key>
  <string>0.2.3</string>
</dict></plist>"#;
        assert_eq!(
            extract_xml_plist_string(xml, "CFBundleIdentifier").as_deref(),
            Some("io.github.erywim.isola")
        );
        assert_eq!(
            extract_xml_plist_string(xml, "CFBundleShortVersionString").as_deref(),
            Some("0.2.3")
        );
        assert!(extract_xml_plist_string(xml, "MissingKey").is_none());
    }

    #[test]
    fn transient_location_detection_covers_dmg_translocation_downloads_and_build_outputs() {
        assert!(is_transient_app_location(Path::new("/Volumes/Isola/Isola.app")));
        assert!(is_transient_app_location(Path::new(
            "/private/var/folders/ab/cd/T/AppTranslocation/1234/d/Isola.app"
        )));
        assert!(is_transient_app_location(&home_dir().join("Downloads/Isola.app")));
        assert!(is_transient_app_location(&home_dir().join("Desktop/Isola.app")));
        assert!(is_transient_app_location(Path::new(
            "/Users/dev/claude-hub/src-tauri/target/release/bundle/macos/Isola.app"
        )));
        assert!(is_transient_app_location(Path::new(
            "/Users/dev/claude-hub/src-tauri/target/debug/bundle/macos/Isola.app"
        )));
        assert!(!is_transient_app_location(Path::new("/Applications/Isola.app")));
    }

    #[test]
    fn startup_peer_decision_prevents_cross_path_tcc_ping_pong() {
        // Same path, same binary -> focus existing window.
        assert_eq!(
            decide_startup_peer_action(true, true, "0.1.2", true, true, true, Some("0.1.2")),
            StartupPeerAction::Focus
        );
        // Same path, replaced binary -> terminate stale peer and take over.
        assert_eq!(
            decide_startup_peer_action(true, true, "0.1.2", true, false, true, Some("0.1.1")),
            StartupPeerAction::Terminate
        );
        // Installed `/Applications/Isola.app` (0.1.1) opened while newer build-dir copy (0.1.2)
        // is running in background -> focus the newer running peer instead of double-running.
        assert_eq!(
            decide_startup_peer_action(true, true, "0.1.1", false, false, false, Some("0.1.2")),
            StartupPeerAction::Focus
        );
        // Installed `/Applications/Isola.app` (0.1.2) opened while stray same/older build-dir copy
        // is running -> terminate stray copy so installed `/Applications/Isola.app` is sole owner.
        assert_eq!(
            decide_startup_peer_action(true, true, "0.1.2", false, false, false, Some("0.1.2")),
            StartupPeerAction::Terminate
        );
        assert_eq!(
            decide_startup_peer_action(true, true, "0.1.2", false, false, false, Some("0.1.1")),
            StartupPeerAction::Terminate
        );
        // Non-installed bundle (DMG / Downloads / target/release) launched while installed
        // `/Applications/Isola.app` runs -> continue so UI presents one-click replace prompt.
        assert_eq!(
            decide_startup_peer_action(true, false, "0.1.2", false, false, true, Some("0.1.1")),
            StartupPeerAction::Continue
        );
        // Two different non-installed bundles -> never coexist.
        assert_eq!(
            decide_startup_peer_action(true, false, "0.1.1", false, false, false, Some("0.1.2")),
            StartupPeerAction::Focus
        );
        assert_eq!(
            decide_startup_peer_action(true, false, "0.1.2", false, false, false, Some("0.1.1")),
            StartupPeerAction::Terminate
        );
        // Unbundled `pnpm tauri dev` binary does not disturb installed copy at another path.
        assert_eq!(
            decide_startup_peer_action(false, false, "0.1.2", false, false, true, Some("0.1.2")),
            StartupPeerAction::Continue
        );
    }

    #[test]
    fn install_prompt_triggers_when_duplicate_target_exists_or_in_transient_location() {
        // Running from `/Applications/Isola.app` never prompts.
        assert!(!should_prompt_install_for_context(true, true, false, true, false));
        // Unbundled dev build never prompts.
        assert!(!should_prompt_install_for_context(false, false, true, true, true));
        // Build output or Downloads always prompts even if `/Applications/Isola.app` is absent.
        assert!(should_prompt_install_for_context(true, false, true, false, false));
        // Any non-target `.app` prompts if `/Applications/Isola.app` already exists (avoids dual-bundle TCC conflicts).
        assert!(should_prompt_install_for_context(true, false, false, true, false));
        // Custom standalone folder on a clean machine with no `/Applications/Isola.app` and no peers does not prompt.
        assert!(!should_prompt_install_for_context(true, false, false, false, false));
    }

    #[test]
    fn atomic_swap_script_rejects_non_app_and_includes_rollback() {
        let bad = build_atomic_swap_script(
            Path::new("/tmp/stage/Isola.app"),
            Path::new("/tmp/stage"),
            Path::new("/Applications/not-a-bundle"),
            Path::new("/tmp/updater.log"),
            1234,
            None,
        );
        assert!(bad.is_err());

        let ok = build_atomic_swap_script(
            Path::new("/tmp/stage/Isola.app"),
            Path::new("/tmp/stage"),
            Path::new("/Applications/Isola.app"),
            Path::new("/tmp/updater.log"),
            1234,
            None,
        )
        .expect("script should build");
        assert!(ok.contains("/usr/bin/ditto"));
        assert!(ok.contains("/usr/bin/xattr -cr"));
        assert!(ok.contains("rolling back"));
        assert!(ok.contains("/usr/bin/open -n \"$TARGET_APP\" --args --wait-pid 1234"));

        let root_ok = build_atomic_swap_script(
            Path::new("/tmp/stage/Isola.app"),
            Path::new("/tmp/stage"),
            Path::new("/Applications/Isola.app"),
            Path::new("/tmp/updater.log"),
            1234,
            Some((501, 20)),
        )
        .expect("root script should build");
        assert!(root_ok.contains("/usr/sbin/chown -R 501:20"));
        assert!(root_ok.contains("/bin/launchctl asuser 501 /usr/bin/open -n"));

        // Verify generated scripts pass POSIX `/bin/sh -n` syntax validation (including spaces/quotes in paths).
        let tricky = build_atomic_swap_script(
            Path::new("/tmp/stage dir/Isola.app"),
            Path::new("/tmp/stage dir"),
            Path::new("/Applications/Isola.app"),
            Path::new("/tmp/my 'log' file.log"),
            999999,
            None,
        )
        .expect("tricky script should build");
        for script in [&ok, &root_ok, &tricky] {
            let mut child = Command::new("/bin/sh")
                .arg("-n")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn /bin/sh -n");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "swap script failed /bin/sh -n: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn validate_app_bundle_rejects_mismatched_bundle_id_and_missing_binary() {
        let tmp = std::env::temp_dir().join(format!("isola-updater-test-{}", Uuid::new_v4().simple()));
        let bad_bundle = tmp.join("Fake.app");
        let contents = bad_bundle.join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::write(
            contents.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key>
  <string>com.example.other</string>
</dict></plist>"#,
        )
        .unwrap();
        let err = validate_app_bundle(&bad_bundle).unwrap_err();
        assert!(err.contains("签名标识不匹配"), "unexpected err: {err}");

        // Right bundle ID, missing executable
        fs::write(
            contents.join("Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key>
  <string>{APP_BUNDLE_ID}</string>
</dict></plist>"#
            ),
        )
        .unwrap();
        let err2 = validate_app_bundle(&bad_bundle).unwrap_err();
        assert!(err2.contains("缺少主程序"), "unexpected err: {err2}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn split_relay_helper_cmdline_is_excluded_from_gui_peer_detection() {
        assert!(is_split_relay_cmdline(
            "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub --split-relay"
        ));
        assert!(is_split_relay_cmdline(
            "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub --split-relay --port 22089"
        ));
        assert!(!is_split_relay_cmdline(
            "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub"
        ));
        assert!(!is_split_relay_cmdline(
            "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub --wait-pid 1234"
        ));
    }

    #[test]
    fn detect_local_clash_proxy_port_falls_back_to_listening_custom_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let detected = detect_local_clash_proxy_port(Some(port));
        // If host already runs Clash/system proxy, detect_clash_local() returns that port first;
        // otherwise it must detect our listening preferred Clash port.
        assert!(detected.is_some());
        if detect_clash_local().is_none() {
            assert_eq!(detected, Some(port));
        }
        drop(listener);
    }
}
