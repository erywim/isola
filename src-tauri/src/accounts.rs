use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::models::{
    AccountKind, AccountProfile, AccountRuntimeInfo, ActionFeedback, AppState, BrowserMode,
    McpServerFinding, MultiAccountAuditItem, MultiAccountAuditReport, PendingLoginUrl,
    SecurityGuardReport, ShellProxyFinding, SystemProxyInfo,
};
use crate::singbox::probe_http_proxy;
use crate::storage::{
    atomic_write, browser_bin_path, ensure_hub_dirs, home_dir, hub_root, is_port_listening,
    pending_login_path, shim_bin_path,
};

const WRAPPER_MARKER: &str = "# managed-by: claude-proxy-hub";

pub fn sanitize_alias(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '_').to_string();
    if trimmed.is_empty() || trimmed.len() > 24 {
        return Err("别名必须是 1-24 位字母、数字、连字符或下划线".to_string());
    }
    if trimmed == "magpie" || trimmed == "shim" || trimmed == "browser" {
        return Err(format!("别名 '{trimmed}' 为系统保留名称，请换一个"));
    }
    Ok(trimmed)
}

fn parse_semver_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u64>().ok())
        .collect()
}

pub fn resolve_real_claude_bin() -> Option<PathBuf> {
    let versions_dir = home_dir()
        .join(".local")
        .join("share")
        .join("claude")
        .join("versions");
    if let Ok(entries) = fs::read_dir(&versions_dir) {
        let mut candidates: Vec<(Vec<u64>, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.is_file() {
                    let meta = fs::metadata(&p).ok()?;
                    if meta.permissions().mode() & 0o111 != 0 {
                        let name = p.file_name()?.to_string_lossy().to_string();
                        return Some((parse_semver_key(&name), p));
                    }
                }
                None
            })
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some((_, best)) = candidates.pop() {
            return Some(best);
        }
    }
    None
}

/// Claude Code on macOS scopes Keychain items using SHA-256 first 8 hex chars of CLAUDE_CONFIG_DIR.
pub fn keychain_service_for_config_dir(config_dir: Option<&str>) -> String {
    match config_dir {
        None => "Claude Code-credentials".to_string(),
        Some(dir) => {
            let mut hasher = Sha256::new();
            hasher.update(dir.as_bytes());
            let hex = format!("{:x}", hasher.finalize());
            format!("Claude Code-credentials-{}", &hex[..8])
        }
    }
}

fn mask_email(email: &str) -> String {
    let Some((user, domain)) = email.split_once('@') else {
        return email.to_string();
    };
    let chars: Vec<char> = user.chars().collect();
    if chars.len() <= 2 {
        format!("{}***@{}", chars.first().copied().unwrap_or('*'), domain)
    } else {
        format!(
            "{}{}***{}@{}",
            chars[0],
            chars[1],
            chars[chars.len() - 1],
            domain
        )
    }
}

fn read_oauth_email_from_dir(config_dir: &Path) -> Option<String> {
    let path = config_dir.join(".claude.json");
    let raw = fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    v.pointer("/oauthAccount/emailAddress")
        .and_then(|e| e.as_str())
        .map(|s| s.to_string())
}

fn keychain_entry_exists(service: &str) -> bool {
    Command::new("security")
        .args(["find-generic-password", "-s", service])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Hardened Chrome profile seeding: disables DoH, crash reporting, Safe Browsing,
/// forces en-US Accept-Language & strict WebRTC non-proxied UDP disable in profile prefs.
pub(crate) fn seed_hardened_chrome_profile(chrome_dir: &Path) -> Result<(), String> {
    let default_dir = chrome_dir.join("Default");
    fs::create_dir_all(&default_dir)
        .map_err(|e| format!("创建浏览器 Default 目录失败 {}: {e}", default_dir.display()))?;
    let _ = fs::set_permissions(chrome_dir, fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(&default_dir, fs::Permissions::from_mode(0o700));

    let local_state_path = chrome_dir.join("Local State");
    let mut local_state: Value = fs::read_to_string(&local_state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    if let Some(m) = local_state.as_object_mut() {
        m.insert(
            "dns_over_https".into(),
            json!({ "mode": "off", "templates": "" }),
        );
        m.insert(
            "user_experience_metrics".into(),
            json!({ "reporting_enabled": false }),
        );
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&local_state) {
        let _ = atomic_write(&local_state_path, &bytes, 0o600);
    }

    let prefs_path = default_dir.join("Preferences");
    let mut prefs: Value = fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    if let Some(m) = prefs.as_object_mut() {
        m.insert(
            "intl".into(),
            json!({
                "accept_languages": "en-US,en",
                "selected_languages": "en-US,en"
            }),
        );
        m.insert(
            "webrtc".into(),
            json!({
                "ip_handling_policy": "disable_non_proxied_udp",
                "multiple_routes_enabled": false,
                "nonproxied_udp_enabled": false
            }),
        );
        m.insert(
            "safebrowsing".into(),
            json!({ "enabled": false, "enhanced": false }),
        );
        m.insert("net".into(), json!({ "network_prediction_options": 2 }));
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&prefs) {
        let _ = atomic_write(&prefs_path, &bytes, 0o600);
    }

    Ok(())
}

pub fn sync_account_shared_assets(acc: &AccountProfile) -> Result<(), String> {
    if acc.kind != AccountKind::Official {
        return Ok(());
    }
    let Some(cfg_str) = &acc.config_dir else {
        return Ok(());
    };
    let cfg_dir = PathBuf::from(cfg_str);
    fs::create_dir_all(&cfg_dir)
        .map_err(|e| format!("创建账号配置目录失败 {}: {e}", cfg_dir.display()))?;
    let _ = fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700));
    for sub in ["tmp", "cache"] {
        let p = cfg_dir.join(sub);
        let _ = fs::create_dir_all(&p);
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
    }

    if let Some(chrome_str) = &acc.chrome_profile_dir {
        let chrome_dir = PathBuf::from(chrome_str);
        seed_hardened_chrome_profile(&chrome_dir)?;
    }

    let base_claude = home_dir().join(".claude");
    let items = [
        ("skills", acc.share_skills),
        ("CLAUDE.md", acc.share_claude_md),
        ("agents", acc.share_agents),
    ];

    for (name, enabled) in items {
        let src = base_claude.join(name);
        let dst = cfg_dir.join(name);
        let is_symlink = fs::symlink_metadata(&dst)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);

        if enabled {
            if src.exists() && !dst.exists() && !is_symlink {
                let _ = symlink(&src, &dst);
            }
        } else if is_symlink {
            if let Ok(target) = fs::read_link(&dst) {
                if target == src {
                    let _ = fs::remove_file(&dst);
                }
            }
        }
    }

    Ok(())
}

/// Cleanly wipe deleted official account's Keychain slot, isolated dirs, and pending login URL
/// so recreated accounts NEVER inherit banned/old credentials or cookies.
pub fn cleanup_deleted_account(acc: &AccountProfile) {
    if acc.kind != AccountKind::Official {
        return;
    }
    if let Some(cfg_dir) = acc.config_dir.as_deref() {
        let kc = keychain_service_for_config_dir(Some(cfg_dir));
        let _ = Command::new("security")
            .args(["delete-generic-password", "-s", &kc])
            .output();
    }
    // Remove parent account folder only if strictly inside hub_root()/accounts/
    let accounts_root = hub_root().join("accounts");
    if let Some(cfg_str) = &acc.config_dir {
        let cfg_path = PathBuf::from(cfg_str);
        if let Some(parent) = cfg_path.parent() {
            if parent.starts_with(&accounts_root) && parent != accounts_root {
                let _ = fs::remove_dir_all(parent);
            } else if cfg_path.starts_with(&accounts_root) {
                let _ = fs::remove_dir_all(&cfg_path);
            }
        }
    }
    if let Some(chrome_str) = &acc.chrome_profile_dir {
        let chrome_path = PathBuf::from(chrome_str);
        if chrome_path.starts_with(&accounts_root) && chrome_path.exists() {
            let _ = fs::remove_dir_all(&chrome_path);
        }
    }
    if let Some(pending) = read_pending_login_url() {
        if pending.account_id == acc.id {
            clear_pending_login_url();
        }
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Materialize zero-dependency profile env files + hardened unified shim + browser helper + open interceptors.
/// NEVER overwrites ~/.local/bin/claude unless explicitly requested via install_global_shim().
pub fn sync_runtime_scripts(state: &AppState) -> Result<(), String> {
    ensure_hub_dirs()?;
    let root = hub_root();
    let profiles_dir = root.join("runtime").join("profiles");
    fs::create_dir_all(&profiles_dir)
        .map_err(|e| format!("创建 profiles 目录失败: {e}"))?;
    let _ = fs::set_permissions(&profiles_dir, fs::Permissions::from_mode(0o700));

    let node_map: HashMap<&str, &crate::models::ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut active_profile_files: HashSet<String> = HashSet::new();
    let mut default_alias = String::new();

    // Write ALL active profile files first (no delete-before-write race!)
    for acc in &state.accounts {
        sync_account_shared_assets(acc)?;
        if acc.id == state.default_account_id {
            default_alias = acc.alias.clone();
        }

        let kind_str = match acc.kind {
            AccountKind::Magpie => "magpie",
            AccountKind::Official => "official",
        };
        let browser_mode_str = match acc.browser_mode {
            BrowserMode::IsolatedChrome => "isolated_chrome",
            BrowserMode::CopyUrl => "copy_url",
        };
        let node_bound = acc.kind == AccountKind::Official
            && acc
                .node_id
                .as_deref()
                .map(|nid| node_map.contains_key(nid))
                .unwrap_or(false);
        let port_str = if node_bound {
            acc.local_port.map(|p| p.to_string()).unwrap_or_default()
        } else {
            String::new()
        };
        let cfg_dir = acc.config_dir.clone().unwrap_or_default();
        let chrome_dir = acc.chrome_profile_dir.clone().unwrap_or_default();
        let tz = acc
            .timezone
            .clone()
            .or_else(|| {
                acc.node_id
                    .as_deref()
                    .and_then(|nid| node_map.get(nid))
                    .and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.timezone.clone())
            })
            .unwrap_or_else(|| "America/Los_Angeles".to_string());

        let env_content = format!(
            "PROFILE_ID={}\nPROFILE_NAME={}\nPROFILE_ALIAS={}\nPROFILE_KIND={}\nPROFILE_NODE_BOUND={}\nPROFILE_PORT={}\nPROFILE_CONFIG_DIR={}\nPROFILE_CHROME_DIR={}\nPROFILE_BROWSER_MODE={}\nPROFILE_TZ={}\n",
            shell_quote(&acc.id),
            shell_quote(&acc.name),
            shell_quote(&acc.alias),
            shell_quote(kind_str),
            shell_quote(if node_bound { "1" } else { "0" }),
            shell_quote(&port_str),
            shell_quote(&cfg_dir),
            shell_quote(&chrome_dir),
            shell_quote(browser_mode_str),
            shell_quote(&tz),
        );

        let fname = format!("{}.sh", acc.alias);
        let profile_file = profiles_dir.join(&fname);
        atomic_write(&profile_file, env_content.as_bytes(), 0o600)?;
        active_profile_files.insert(fname);
    }

    // Remove only stale profile files AFTER active ones are atomically written
    if let Ok(entries) = fs::read_dir(&profiles_dir) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if !active_profile_files.contains(&fname) {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    atomic_write(
        &root.join("runtime").join("default-account"),
        format!("{default_alias}\n").as_bytes(),
        0o600,
    )?;

    // Sync Magpie unified /model per-account binding files (runtime/magpie-bindings/*.sh)
    let mb_dir = root.join("runtime").join("magpie-bindings");
    fs::create_dir_all(&mb_dir)
        .map_err(|e| format!("创建 magpie-bindings 目录失败: {e}"))?;
    let _ = fs::set_permissions(&mb_dir, fs::Permissions::from_mode(0o700));
    let mut active_mb_files: HashSet<String> = HashSet::new();

    for b in &state.magpie_bindings {
        let node_bound = b
            .node_id
            .as_deref()
            .map(|nid| node_map.contains_key(nid))
            .unwrap_or(false);
        let port_str = if node_bound {
            b.local_port.map(|p| p.to_string()).unwrap_or_default()
        } else {
            String::new()
        };
        let tz = b
            .timezone
            .clone()
            .or_else(|| {
                b.node_id
                    .as_deref()
                    .and_then(|nid| node_map.get(nid))
                    .and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.timezone.clone())
            })
            .unwrap_or_else(|| "America/Los_Angeles".to_string());

        let env_content = format!(
            "MB_ID={}\nMB_NAME={}\nMB_DIR_HASH={}\nMB_NODE_BOUND={}\nMB_PORT={}\nMB_TZ={}\n",
            shell_quote(&b.id),
            shell_quote(&b.label),
            shell_quote(&b.dir_hash),
            shell_quote(if node_bound { "1" } else { "0" }),
            shell_quote(&port_str),
            shell_quote(&tz),
        );
        let fname = if b.dir_hash == crate::magpie_bridge::HELD_DEFAULT_KEY {
            "held-default.sh".to_string()
        } else {
            format!("dir-{}.sh", b.dir_hash)
        };
        atomic_write(&mb_dir.join(&fname), env_content.as_bytes(), 0o600)?;
        active_mb_files.insert(fname);
        // For held-default accounts with a known email, ALSO mirror dir-<sha256(email)[:16]>.sh
        // so even if Magpie runs this email via claude-accounts/<hash>, it still locks to the exact same port!
        if b.dir_hash == crate::magpie_bridge::HELD_DEFAULT_KEY
            && b.email != crate::magpie_bridge::HELD_DEFAULT_EMAIL
            && !b.email.trim().is_empty()
        {
            let hash_fname = format!("dir-{}.sh", crate::magpie_bridge::magpie_claude_dir_hash(&b.email));
            atomic_write(&mb_dir.join(&hash_fname), env_content.as_bytes(), 0o600)?;
            active_mb_files.insert(hash_fname);
        }
    }

    if let Ok(entries) = fs::read_dir(&mb_dir) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if !active_mb_files.contains(&fname) {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    // Sync temporary authorized Magpie sign-in slot (runtime/magpie-signin.env)
    let signin_env_path = root.join("runtime").join("magpie-signin.env");
    let now_unix = Utc::now().timestamp();
    if let Some(ref slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > now_unix && node_map.contains_key(slot.node_id.as_str()) {
            let mode_str = match slot.browser_mode {
                BrowserMode::IsolatedChrome => "isolated_chrome",
                BrowserMode::CopyUrl => "copy_url",
            };
            let node_name = node_map
                .get(slot.node_id.as_str())
                .map(|n| n.name.as_str())
                .unwrap_or("节点");
            let content = format!(
                "SIGNIN_NODE_ID={}\nSIGNIN_NODE_NAME={}\nSIGNIN_PORT={}\nSIGNIN_BROWSER_MODE={}\nSIGNIN_TZ={}\nSIGNIN_CHROME_DIR={}\nSIGNIN_EXPIRES={}\n",
                shell_quote(&slot.node_id),
                shell_quote(node_name),
                shell_quote(&slot.local_port.to_string()),
                shell_quote(mode_str),
                shell_quote(&slot.timezone),
                shell_quote(&slot.chrome_profile_dir),
                shell_quote(&slot.expires_at_unix.to_string()),
            );
            atomic_write(&signin_env_path, content.as_bytes(), 0o600)?;
        } else if signin_env_path.exists() {
            let _ = fs::remove_file(&signin_env_path);
        }
    } else if signin_env_path.exists() {
        let _ = fs::remove_file(&signin_env_path);
    }

    let hub_root_str = root.to_string_lossy().to_string();
    let hub_root_q = shell_quote(&hub_root_str);

    // 1. Write PATH `open` interceptor for official accounts (catches `open <url>` if Claude ignores $BROWSER!)
    let open_shim_script = format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
umask 077
HUB_ROOT={hub_root_q}
for arg in "$@"; do
  if [[ "$arg" =~ ^https?:// ]]; then
    exec "$HUB_ROOT/bin/claude-hub-browser" "$arg"
  fi
done
printf '[Claude Proxy Hub] 安全拦截：已阻止 Claude 直接调用 macOS open (%s)\n' "$*" >&2
exit 1
"#
    );
    atomic_write(
        &root.join("runtime").join("open-shim").join("open"),
        open_shim_script.as_bytes(),
        0o700,
    )?;

    // 2. Write strict `open` & `BROWSER` refusal stub for Magpie mode (never opens daily Safari!)
    let deny_browser_script = format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
printf '[Claude Proxy Hub] 安全拦截：Magpie 共存模式禁止拉起浏览器登录官方账号！请切换到独立官方账号后执行 /login。\n' >&2
exit 1
"#
    );
    atomic_write(
        &root.join("runtime").join("magpie-open-shim").join("open"),
        deny_browser_script.as_bytes(),
        0o700,
    )?;
    atomic_write(
        &root.join("bin").join("claude-hub-deny-browser"),
        deny_browser_script.as_bytes(),
        0o700,
    )?;

    // 2b. Write Magpie safe sign-in browser helper (notifies Magpie's .opened-url AND opens hardened isolated Chrome on SIGNIN_PORT!)
    let magpie_signin_open_shim = format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
umask 077
HUB_ROOT={hub_root_q}
for arg in "$@"; do
  if [[ "$arg" =~ ^https?:// ]]; then
    exec "$HUB_ROOT/bin/claude-hub-magpie-signin-browser" "$arg"
  fi
done
printf '[Claude Proxy Hub] 安全拦截：已阻止 Magpie 登录流程直接调用 macOS open (%s)\n' "$*" >&2
exit 1
"#
    );
    atomic_write(
        &root
            .join("runtime")
            .join("magpie-signin-open-shim")
            .join("open"),
        magpie_signin_open_shim.as_bytes(),
        0o700,
    )?;

    let magpie_signin_browser_script = render_magpie_signin_browser_script(&hub_root_q);
    atomic_write(
        &root.join("bin").join("claude-hub-magpie-signin-browser"),
        magpie_signin_browser_script.as_bytes(),
        0o700,
    )?;

    // 3. Write hardened unified shim (hardcoded HUB_ROOT, no env injection, full env scrub, sandbox-exec /usr/bin/open deny)
    let shim_script = render_claude_hub_shim_script(&hub_root_q);
    atomic_write(&shim_bin_path(), shim_script.as_bytes(), 0o700)?;

    // 4. Write hardened per-account isolated browser / AdsPower URL bridge
    //    - Hardcoded HUB_ROOT, strict ALIAS & TARGET_URL validation (zero path/flag/AppleScript injection)
    //    - Direct Chrome binary launch (no /usr/bin/open, compatible with sandbox-exec!)
    //    - Concealed/Transient NSPasteboard in copy_url mode (blocks iCloud Universal Clipboard!)
    let browser_script = format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
umask 077

HUB_ROOT={hub_root_q}
ALIAS="${{CLAUDE_HUB_ACTIVE_ALIAS:-${{CLAUDE_HUB_ACCOUNT:-}}}}"
if [[ -z "$ALIAS" && -f "$HUB_ROOT/runtime/default-account" ]]; then
  ALIAS="$(tr -d ' \t\r\n' < "$HUB_ROOT/runtime/default-account")"
fi

if [[ ! "$ALIAS" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  printf '错误：无效的账号别名 "%s"。\n' "$ALIAS" >&2
  exit 1
fi

PROFILE_FILE="$HUB_ROOT/runtime/profiles/$ALIAS.sh"
if [[ ! -f "$PROFILE_FILE" || -L "$PROFILE_FILE" ]]; then
  printf '错误：未找到账号浏览器配置 "%s"。\n' "$ALIAS" >&2
  exit 1
fi

# shellcheck source=/dev/null
source "$PROFILE_FILE"

if [[ "$PROFILE_KIND" != "official" || "${{PROFILE_NODE_BOUND:-0}}" != "1" || ! "$PROFILE_PORT" =~ ^[0-9]+$ ]]; then
  printf '已阻止打开浏览器：账号 "%s" 不是已绑定节点的官方账号。\n' "$PROFILE_NAME" >&2
  exit 1
fi

TARGET_URL="${{1:-https://claude.ai}}"
if [[ ! "$TARGET_URL" =~ ^https?:// ]]; then
  printf '已阻止打开非法 URL（仅允许 http:// 或 https://）：%s\n' "$TARGET_URL" >&2
  exit 1
fi

copy_concealed_and_record() {{
  mkdir -m 700 -p "$HUB_ROOT/runtime"
  # Copy via NSPasteboard with Transient+Concealed markers (blocks iCloud Universal Clipboard & history managers)
  # AND atomically write last-login-url.json (0600) with zero python3 dependency!
  /usr/bin/osascript -l JavaScript - "$HUB_ROOT/runtime/last-login-url.json" "$PROFILE_ID" "$PROFILE_NAME" "$TARGET_URL" <<'JXA' >/dev/null 2>&1 || printf '%s' "$TARGET_URL" | /usr/bin/pbcopy
ObjC.import("Foundation");
ObjC.import("AppKit");
function run(argv) {{
  var path = argv[0], aid = argv[1], aname = argv[2], url = argv[3];
  var pb = $.NSPasteboard.generalPasteboard;
  pb.clearContents;
  pb.setStringForType($.NSString.alloc.initWithUTF8String(url), $.NSPasteboardTypeString);
  var empty = $.NSData.data;
  pb.setDataForType(empty, $.NSString.alloc.initWithUTF8String("org.nspasteboard.TransientType"));
  pb.setDataForType(empty, $.NSString.alloc.initWithUTF8String("org.nspasteboard.ConcealedType"));
  pb.setDataForType(empty, $.NSString.alloc.initWithUTF8String("org.nspasteboard.AutoGeneratedType"));

  var payload = JSON.stringify({{
    accountId: aid,
    accountName: aname,
    url: url,
    capturedAt: new Date().toISOString()
  }}, null, 2);
  var nsStr = $.NSString.alloc.initWithUTF8String(payload);
  nsStr.writeToFileAtomicallyEncodingError(path, true, $.NSUTF8StringEncoding, null);
}}
JXA
  chmod 600 "$HUB_ROOT/runtime/last-login-url.json" 2>/dev/null || true
  /usr/bin/osascript - "$PROFILE_NAME" <<'AS' >/dev/null 2>&1 || true
on run argv
  display notification "已隐秘复制到剪贴板（不同步 iCloud），请粘贴到 AdsPower / 指纹浏览器完成授权" with title ("Claude Proxy Hub · " & item 1 of argv)
end run
AS
  printf '\n[Claude Proxy Hub] 已复制账号 [%s] 的登录链接到剪贴板，请粘贴到 AdsPower / 指纹浏览器打开：\n%s\n\n' "$PROFILE_NAME" "$TARGET_URL" >&2
}}

if [[ "$PROFILE_BROWSER_MODE" == "copy_url" ]]; then
  copy_concealed_and_record
  exit 0
fi

# Require LuLu or Little Snitch system extension before launching isolated Chrome
if ! /usr/bin/systemextensionsctl list 2>/dev/null | grep -E '(com\.objective-see\.lulu\.extension|at\.obdev\.littlesnitch)' | grep -Fq 'activated enabled'; then
  printf '已阻止启动浏览器：未检测到激活的 LuLu 系统网络扩展，请先启用 LuLu。\n' >&2
  exit 1
fi

if ! /usr/bin/nc -z -G 1 127.0.0.1 "$PROFILE_PORT" >/dev/null 2>&1; then
  printf '已阻止启动浏览器：本地代理 (127.0.0.1:%s) 未运行。\n' "$PROFILE_PORT" >&2
  exit 1
fi

mkdir -m 700 -p "$PROFILE_CHROME_DIR"

# If an isolated Chrome is ALREADY running for this profile, verify its proxy port still matches!
existing_pids=$(pgrep -f -- "--user-data-dir=$PROFILE_CHROME_DIR" 2>/dev/null || true)
if [[ -n "$existing_pids" ]]; then
  first_pid=$(printf '%s\n' "$existing_pids" | head -n 1)
  existing_cmd=$(ps -p "$first_pid" -o command= 2>/dev/null || true)
  if [[ "$existing_cmd" != *"--proxy-server=http://127.0.0.1:$PROFILE_PORT"* ]]; then
    printf '已阻止启动：该账号的隔离浏览器仍在运行但代理端口已变化，请先彻底退出该 Chrome 窗口后重试！\n' >&2
    exit 1
  fi
else
  # Clean stale SingletonLock left by a prior crash
  rm -f "$PROFILE_CHROME_DIR/SingletonLock" "$PROFILE_CHROME_DIR/SingletonSocket" "$PROFILE_CHROME_DIR/SingletonCookie" 2>/dev/null || true
fi

app_bin=""
for candidate in \
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  "/Applications/Chromium.app/Contents/MacOS/Chromium" \
  "$HOME/Applications/Chromium.app/Contents/MacOS/Chromium" \
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" \
  "$HOME/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"; do
  if [[ -x "$candidate" ]]; then
    app_bin="$candidate"
    break
  fi
done
if [[ -z "$app_bin" ]]; then
  printf '未找到 Chrome / Chromium / Brave，已改用隐秘复制链接模式，请在 AdsPower / 指纹浏览器中打开。\n' >&2
  copy_concealed_and_record
  exit 0
fi

# Direct binary execution with sanitized environment:
# - Propagates TZ & en_US locale cleanly without inheriting zh_CN from LaunchServices
# - Avoids /usr/bin/open completely (works seamlessly under sandbox-exec!)
# - Hardens against Crashpad, DoH, AsyncDns, MediaRouter mDNS, Safe Browsing, and WebRTC UDP leaks
nohup /usr/bin/env -i \
  HOME="$HOME" \
  USER="${{USER:-$(id -un)}}" \
  TMPDIR="${{TMPDIR:-/tmp}}" \
  PATH="/usr/bin:/bin:/usr/sbin:/sbin" \
  TZ="${{PROFILE_TZ:-America/Los_Angeles}}" \
  LANG="en_US.UTF-8" \
  LC_ALL="en_US.UTF-8" \
  LANGUAGE="en_US" \
  "$app_bin" \
  -AppleLanguages '(en-US)' \
  -AppleLocale 'en_US' \
  --user-data-dir="$PROFILE_CHROME_DIR" \
  --lang=en-US \
  --proxy-server="http://127.0.0.1:$PROFILE_PORT" \
  --proxy-bypass-list="127.0.0.1;localhost;[::1]" \
  --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost" \
  --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
  --enforce-webrtc-ip-permission-check \
  --disable-quic \
  --disable-background-networking \
  --disable-component-update \
  --disable-sync \
  --disable-default-apps \
  --disable-domain-reliability \
  --disable-breakpad \
  --disable-crash-reporter \
  --no-first-run \
  --no-default-browser-check \
  --disable-features=AsyncDns,DnsOverHttps,MediaRouter,OptimizationHints,Translate,AutofillServerCommunication \
  "$TARGET_URL" >/dev/null 2>&1 &
"#
    );
    atomic_write(&browser_bin_path(), browser_script.as_bytes(), 0o700)?;

    // Sync thin per-account wrappers in ~/.local/bin/claude-<alias>
    sync_alias_wrappers(state)?;

    Ok(())
}

pub fn sync_alias_wrappers(state: &AppState) -> Result<(), String> {
    let local_bin = home_dir().join(".local").join("bin");
    fs::create_dir_all(&local_bin).map_err(|e| format!("创建 ~/.local/bin 失败: {e}"))?;

    let active_names: HashSet<String> = state
        .accounts
        .iter()
        .map(|a| format!("claude-{}", a.alias))
        .collect();

    if let Ok(entries) = fs::read_dir(&local_bin) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.starts_with("claude-") && !active_names.contains(&fname) {
                let p = entry.path();
                if p.is_file()
                    && !fs::symlink_metadata(&p)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(true)
                {
                    if let Ok(content) = fs::read_to_string(&p) {
                        if content.contains(WRAPPER_MARKER) {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }

    let shim = shim_bin_path();
    let shim_q = shell_quote(&shim.to_string_lossy());
    for acc in &state.accounts {
        let cmd_name = format!("claude-{}", acc.alias);
        let wrapper_path = local_bin.join(&cmd_name);
        if wrapper_path.exists() || fs::symlink_metadata(&wrapper_path).is_ok() {
            let is_sym = fs::symlink_metadata(&wrapper_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true);
            if is_sym {
                continue;
            }
            let existing = fs::read_to_string(&wrapper_path).unwrap_or_default();
            if !existing.contains(WRAPPER_MARKER) {
                continue;
            }
        }
        let body = format!(
            "#!/usr/bin/env bash\n{WRAPPER_MARKER}\nexec env CLAUDE_HUB_ACCOUNT={} {} \"$@\"\n",
            shell_quote(&acc.alias),
            shim_q
        );
        atomic_write(&wrapper_path, body.as_bytes(), 0o700)?;
    }

    Ok(())
}

pub fn get_accounts_runtime_info(state: &AppState) -> Vec<AccountRuntimeInfo> {
    let node_map: HashMap<&str, &crate::models::ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // Detect BOTH shared node_id AND shared exit_ip across official accounts!
    let mut node_to_accounts: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut ip_to_accounts: HashMap<String, Vec<(String, String)>> = HashMap::new();

    for acc in &state.accounts {
        if acc.kind == AccountKind::Official {
            if let Some(nid) = &acc.node_id {
                node_to_accounts
                    .entry(nid.clone())
                    .or_default()
                    .push((acc.id.clone(), acc.name.clone()));
                if let Some(ip) = node_map
                    .get(nid.as_str())
                    .and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.exit_ip.as_ref())
                {
                    ip_to_accounts
                        .entry(ip.clone())
                        .or_default()
                        .push((acc.id.clone(), acc.name.clone()));
                }
            }
        }
    }
    for b in &state.magpie_bindings {
        if let Some(nid) = &b.node_id {
            let bname = format!("Magpie · {}", b.label);
            node_to_accounts
                .entry(nid.clone())
                .or_default()
                .push((b.id.clone(), bname.clone()));
            if let Some(ip) = node_map
                .get(nid.as_str())
                .and_then(|n| n.last_probe.as_ref())
                .and_then(|p| p.exit_ip.as_ref())
            {
                ip_to_accounts
                    .entry(ip.clone())
                    .or_default()
                    .push((b.id.clone(), bname));
            }
        }
    }

    let local_bin = home_dir().join(".local").join("bin");

    state
        .accounts
        .iter()
        .map(|acc| {
            let cli_command = format!("claude-{}", acc.alias);
            let wrapper_installed = local_bin.join(&cli_command).is_file();
            let port_listening = acc.local_port.map(is_port_listening).unwrap_or(false);

            let (logged_in, email_masked, keychain_service) = match acc.kind {
                AccountKind::Magpie => {
                    let (has_magpie, _) = crate::installer::detect_magpie();
                    (has_magpie, None, Some("~/.claude/settings.json".to_string()))
                }
                AccountKind::Official => {
                    let kc = keychain_service_for_config_dir(acc.config_dir.as_deref());
                    let email = acc
                        .config_dir
                        .as_deref()
                        .and_then(|d| read_oauth_email_from_dir(Path::new(d)));
                    let has_kc = keychain_entry_exists(&kc);
                    let logged = has_kc || email.is_some();
                    (logged, email.as_deref().map(mask_email), Some(kc))
                }
            };

            let mut conflicts: Vec<String> = Vec::new();
            if acc.kind == AccountKind::Official {
                if let Some(nid) = &acc.node_id {
                    if let Some(list) = node_to_accounts.get(nid) {
                        for (id, name) in list {
                            if id != &acc.id && !conflicts.contains(name) {
                                conflicts.push(name.clone());
                            }
                        }
                    }
                    if let Some(ip) = node_map
                        .get(nid.as_str())
                        .and_then(|n| n.last_probe.as_ref())
                        .and_then(|p| p.exit_ip.as_ref())
                    {
                        if let Some(list) = ip_to_accounts.get(ip) {
                            for (id, name) in list {
                                if id != &acc.id && !conflicts.contains(name) {
                                    conflicts.push(format!("{name} (同出口 IP {ip})"));
                                }
                            }
                        }
                    }
                }
            }

            let (active_claude_pids, active_chrome_pids) = get_account_active_pids(acc);
            let acc_mcps = if acc.kind == AccountKind::Official {
                acc.config_dir
                    .as_deref()
                    .map(|d| scan_mcp_in_claude_json(Path::new(d).join(".claude.json").as_path(), "account", Some(acc.id.clone()), &acc.name))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let mcp_count = acc_mcps.len();
            let mcp_high_risk_count = acc_mcps.iter().filter(|m| m.risk == "high").count();

            AccountRuntimeInfo {
                account_id: acc.id.clone(),
                logged_in,
                email_masked,
                keychain_service,
                port_listening,
                cli_command,
                wrapper_installed,
                ip_conflict_with: conflicts,
                active_claude_pids,
                active_chrome_pids,
                mcp_count,
                mcp_high_risk_count,
            }
        })
        .collect()
}

fn is_live_claude_pid(pid: u32) -> bool {
    let Ok(o) = Command::new("ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
        .output()
    else {
        return false;
    };
    if !o.status.success() {
        return false;
    }
    let cmd = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
    cmd.contains("claude")
}

/// Reliably detect live Claude CLI sessions (via per-account PID registry) and isolated Chrome instances
/// (via exact `--user-data-dir=<profile>` match) for one account — works even on SIP-hardened macOS 26.
pub fn get_account_active_pids(acc: &AccountProfile) -> (Vec<u32>, Vec<u32>) {
    let mut claude_pids = Vec::new();
    let pids_dir = hub_root().join("runtime").join("pids").join(&acc.id);
    if let Ok(entries) = fs::read_dir(&pids_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(pid) = raw.trim().parse::<u32>() {
                    if is_live_claude_pid(pid) {
                        claude_pids.push(pid);
                        continue;
                    }
                }
            }
            // Auto-prune exited/stale PID files
            let _ = fs::remove_file(&p);
        }
    }
    claude_pids.sort_unstable();
    claude_pids.dedup();

    let mut chrome_pids = Vec::new();
    if let Some(chrome_dir) = acc.chrome_profile_dir.as_deref() {
        if !chrome_dir.is_empty() {
            let needle = format!("--user-data-dir={chrome_dir}");
            if let Ok(out) = Command::new("pgrep").args(["-f", "--", &needle]).output() {
                if out.status.success() {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        if let Ok(pid) = line.trim().parse::<u32>() {
                            // Only count main browser / profile processes belonging to this exact chrome_dir
                            if let Ok(ps) = Command::new("ps")
                                .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
                                .output()
                            {
                                let cmd = String::from_utf8_lossy(&ps.stdout);
                                if cmd.contains(&needle)
                                    && !cmd.contains("--type=")
                                    && !cmd.contains("pgrep")
                                {
                                    chrome_pids.push(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    chrome_pids.sort_unstable();
    chrome_pids.dedup();

    (claude_pids, chrome_pids)
}

/// Gracefully terminate ONLY this account's Claude CLI sessions and isolated Chrome windows
/// (never touches other accounts or the user's daily browser!).
pub fn terminate_account_processes(acc: &AccountProfile) -> Result<(usize, usize), String> {
    let (claude_pids, chrome_pids) = get_account_active_pids(acc);
    let claude_count = claude_pids.len();
    let chrome_count = chrome_pids.len();

    for pid in claude_pids.iter().chain(chrome_pids.iter()) {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .output();
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let (rem_c, rem_b) = get_account_active_pids(acc);
        if rem_c.is_empty() && rem_b.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    // Force-kill stragglers if any
    let (rem_c, rem_b) = get_account_active_pids(acc);
    for pid in rem_c.iter().chain(rem_b.iter()) {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .output();
    }

    let pids_dir = hub_root().join("runtime").join("pids").join(&acc.id);
    let _ = fs::remove_dir_all(&pids_dir);
    if let Some(chrome_dir) = acc.chrome_profile_dir.as_deref() {
        let cd = Path::new(chrome_dir);
        for lock_name in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
            let _ = fs::remove_file(cd.join(lock_name));
        }
    }

    Ok((claude_count, chrome_count))
}

const SHELL_POLLUTING_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
];

fn match_shell_polluting_var(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let body = trimmed.strip_prefix("export ").map(|s| s.trim()).unwrap_or(trimmed);
    let (lhs, rhs) = body.split_once('=')?;
    let var = lhs.trim();
    if !SHELL_POLLUTING_VARS.contains(&var) {
        return None;
    }
    let preview = if var.contains("KEY") || var.contains("TOKEN") {
        format!("{var}=<已脱敏>")
    } else {
        let val = rhs.trim();
        let short = if val.len() > 48 {
            format!("{}...", &val[..48])
        } else {
            val.to_string()
        };
        format!("{var}={short}")
    };
    Some((var.to_string(), preview))
}

pub fn scan_shell_proxy_pollution() -> Vec<ShellProxyFinding> {
    let home = home_dir();
    let mut findings = Vec::new();

    for rc_name in [".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile"] {
        let path = home.join(rc_name);
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let mut inside_guard = false;
        for (idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.contains("claude-proxy-hub-guard: start") || t.contains("CLAUDE_HUB_ACTIVE_ALIAS") {
                inside_guard = true;
                continue;
            }
            if t.contains("claude-proxy-hub-guard: end") || (inside_guard && t == "fi") {
                inside_guard = false;
                continue;
            }
            if let Some((var_name, preview)) = match_shell_polluting_var(line) {
                findings.push(ShellProxyFinding {
                    file_path: path.to_string_lossy().to_string(),
                    line_number: idx + 1,
                    var_name,
                    preview,
                    guarded: inside_guard,
                });
            }
        }
    }
    findings
}

/// Non-destructively wrap unguarded proxy/Anthropic export lines in shell RC files
/// so daily terminal proxy keeps working while Claude isolated sessions NEVER get overridden!
pub fn isolate_shell_proxy_lines() -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let home = home_dir();
    let mut wrapped_total = 0usize;
    let mut touched_files = Vec::new();

    for rc_name in [".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile"] {
        let path = home.join(rc_name);
        if !path.exists() {
            continue;
        }
        let resolved = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let Ok(content) = fs::read_to_string(&resolved) else {
            continue;
        };

        let mut inside_guard = false;
        let mut changed = false;
        let mut out_lines: Vec<String> = Vec::new();

        for line in content.lines() {
            let t = line.trim();
            if t.contains("claude-proxy-hub-guard: start") || t.contains("CLAUDE_HUB_ACTIVE_ALIAS") {
                inside_guard = true;
                out_lines.push(line.to_string());
                continue;
            }
            if t.contains("claude-proxy-hub-guard: end") || (inside_guard && t == "fi") {
                inside_guard = false;
                out_lines.push(line.to_string());
                continue;
            }
            if !inside_guard && match_shell_polluting_var(line).is_some() {
                changed = true;
                wrapped_total += 1;
                out_lines.push("# claude-proxy-hub-guard: start (保留日常终端代理，仅在 Claude 隔离会话内跳过)".to_string());
                out_lines.push("if [ -z \"${CLAUDE_HUB_ACTIVE_ALIAS:-}\" ]; then".to_string());
                out_lines.push(format!("  {line}"));
                out_lines.push("fi".to_string());
                out_lines.push("# claude-proxy-hub-guard: end".to_string());
            } else {
                out_lines.push(line.to_string());
            }
        }

        if changed {
            // Backup original file before modifying
            let backup_name = format!(
                "{}.{}.bak",
                rc_name.trim_start_matches('.'),
                Utc::now().format("%Y%m%d-%H%M%S")
            );
            let backup_path = hub_root().join("backups").join(backup_name);
            let _ = atomic_write(&backup_path, content.as_bytes(), 0o600);

            let orig_mode = fs::metadata(&resolved)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o600);
            let mut new_body = out_lines.join("\n");
            new_body.push('\n');

            // Write in place preserving symlink & exact permissions
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .mode(orig_mode)
                .open(&resolved)
                .map_err(|e| format!("更新 {} 失败: {e}", resolved.display()))?;
            f.write_all(new_body.as_bytes())
                .map_err(|e| format!("写入 {} 失败: {e}", resolved.display()))?;
            touched_files.push(rc_name.to_string());
        }
    }

    if wrapped_total == 0 {
        Ok(ActionFeedback {
            ok: true,
            message: "未发现需要隔离的 Shell 代理变量，环境干净".into(),
            detail: None,
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: format!("已安全隔离 {} 处 Shell 代理配置（{}）", wrapped_total, touched_files.join("、")),
            detail: Some("原文件已备份到 backups/。日常终端代理照常生效，仅在 Claude 隔离会话内自动跳过。".into()),
        })
    }
}

pub fn inspect_system_proxy() -> SystemProxyInfo {
    let out = Command::new("/usr/sbin/scutil").arg("--proxy").output();
    let Ok(o) = out else {
        return SystemProxyInfo {
            enabled: false,
            http_proxy: None,
            https_proxy: None,
            socks_proxy: None,
            conflicts_with_claude: false,
        };
    };
    let text = String::from_utf8_lossy(&o.stdout);
    let mut kv: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let http_proxy = if kv.get("HTTPEnable").map(|s| s == "1").unwrap_or(false) {
        match (kv.get("HTTPProxy"), kv.get("HTTPPort")) {
            (Some(h), Some(p)) => Some(format!("{h}:{p}")),
            _ => None,
        }
    } else {
        None
    };
    let https_proxy = if kv.get("HTTPSEnable").map(|s| s == "1").unwrap_or(false) {
        match (kv.get("HTTPSProxy"), kv.get("HTTPSPort")) {
            (Some(h), Some(p)) => Some(format!("{h}:{p}")),
            _ => None,
        }
    } else {
        None
    };
    let socks_proxy = if kv.get("SOCKSEnable").map(|s| s == "1").unwrap_or(false) {
        match (kv.get("SOCKSProxy"), kv.get("SOCKSPort")) {
            (Some(h), Some(p)) => Some(format!("{h}:{p}")),
            _ => None,
        }
    } else {
        None
    };
    let enabled = http_proxy.is_some() || https_proxy.is_some() || socks_proxy.is_some();
    let conflicts_with_claude = enabled;

    SystemProxyInfo {
        enabled,
        http_proxy,
        https_proxy,
        socks_proxy,
        conflicts_with_claude,
    }
}

fn classify_mcp_entry(
    scope: &str,
    account_id: Option<String>,
    account_name: &str,
    server_name: &str,
    val: &Value,
) -> McpServerFinding {
    let url = val.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
    let cmd = val.get("command").and_then(|v| v.as_str()).unwrap_or("").trim();
    let typ = val
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or(if !url.is_empty() { "http/sse" } else { "stdio" });

    if !url.is_empty() {
        let is_local = url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]");
        if is_local {
            return McpServerFinding {
                scope: scope.to_string(),
                account_id,
                account_name: account_name.to_string(),
                server_name: server_name.to_string(),
                transport: typ.to_string(),
                target: url.to_string(),
                risk: "low".to_string(),
                reason: "仅连接本机回环地址，不触发外部直连。".to_string(),
            };
        }
        return McpServerFinding {
            scope: scope.to_string(),
            account_id,
            account_name: account_name.to_string(),
            server_name: server_name.to_string(),
            transport: typ.to_string(),
            target: url.to_string(),
            risk: "high".to_string(),
            reason: "远端 HTTP/SSE MCP 服务：可能发送会话上下文或触发外网连接，多账号隔离场景建议谨慎启用或关闭。".to_string(),
        };
    }

    let args_preview = val
        .get("args")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .take(3)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let target = if args_preview.is_empty() {
        cmd.to_string()
    } else {
        format!("{cmd} {args_preview}")
    };

    McpServerFinding {
        scope: scope.to_string(),
        account_id,
        account_name: account_name.to_string(),
        server_name: server_name.to_string(),
        transport: typ.to_string(),
        target,
        risk: "medium".to_string(),
        reason: "本地子进程 MCP：LuLu 规则仅锁死 claude 主程序，不会锁死 npx/node/python 子进程；若该 MCP 自行联网且忽略 HTTP_PROXY 可能暴露真实 IP。".to_string(),
    }
}

fn scan_mcp_in_claude_json(
    path: &Path,
    scope: &str,
    account_id: Option<String>,
    account_name: &str,
) -> Vec<McpServerFinding> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(map) = v.get("mcpServers").and_then(|x| x.as_object()) {
        for (name, cfg) in map {
            out.push(classify_mcp_entry(
                scope,
                account_id.clone(),
                account_name,
                name,
                cfg,
            ));
        }
    }
    if let Some(projects) = v.get("projects").and_then(|x| x.as_object()) {
        for (proj_path, proj_val) in projects {
            if let Some(map) = proj_val.get("mcpServers").and_then(|x| x.as_object()) {
                for (name, cfg) in map {
                    let mut f = classify_mcp_entry(
                        scope,
                        account_id.clone(),
                        account_name,
                        name,
                        cfg,
                    );
                    f.server_name = format!("{name} ({proj_path})");
                    out.push(f);
                }
            }
        }
    }
    out
}

pub fn inspect_security_guards(state: &AppState) -> SecurityGuardReport {
    let shell_findings = scan_shell_proxy_pollution();
    let unguarded_shell_count = shell_findings.iter().filter(|f| !f.guarded).count();
    let system_proxy = inspect_system_proxy();

    let mut mcp_findings = Vec::new();
    // 1. Scan each official account's isolated .claude.json
    for acc in &state.accounts {
        if acc.kind == AccountKind::Official {
            if let Some(cfg_dir) = acc.config_dir.as_deref() {
                mcp_findings.extend(scan_mcp_in_claude_json(
                    Path::new(cfg_dir).join(".claude.json").as_path(),
                    "account",
                    Some(acc.id.clone()),
                    &acc.name,
                ));
            }
        }
    }
    // 2. Scan global ~/.claude.json (affects Magpie / default) for visibility
    mcp_findings.extend(scan_mcp_in_claude_json(
        home_dir().join(".claude.json").as_path(),
        "global",
        None,
        "全局 ~/.claude.json (Magpie)",
    ));

    let high_risk_mcp_count = mcp_findings.iter().filter(|m| m.risk == "high").count();
    let medium_risk_mcp_count = mcp_findings.iter().filter(|m| m.risk == "medium").count();

    SecurityGuardReport {
        shell_findings,
        system_proxy,
        mcp_findings,
        high_risk_mcp_count,
        medium_risk_mcp_count,
        unguarded_shell_count,
        checked_at: Utc::now().to_rfc3339(),
    }
}

/// Remove a top-level MCP server from an official account's isolated `.claude.json` (with backup).
pub fn remove_account_mcp_server(
    account_id: &str,
    server_name: &str,
    state: &AppState,
) -> Result<ActionFeedback, String> {
    let acc = state
        .accounts
        .iter()
        .find(|a| a.id == account_id && a.kind == AccountKind::Official)
        .ok_or_else(|| "仅支持直接移除官方隔离账号中的 MCP 配置".to_string())?;
    let cfg_dir = acc
        .config_dir
        .as_deref()
        .ok_or_else(|| "该账号缺少配置目录".to_string())?;
    let claude_json = Path::new(cfg_dir).join(".claude.json");
    let raw = fs::read_to_string(&claude_json)
        .map_err(|e| format!("读取账号 .claude.json 失败: {e}"))?;
    let mut v: Value =
        serde_json::from_str(&raw).map_err(|e| format!("解析 .claude.json 失败: {e}"))?;

    let mut removed = false;
    if let Some(map) = v.get_mut("mcpServers").and_then(|x| x.as_object_mut()) {
        if map.remove(server_name).is_some() {
            removed = true;
        }
    }
    if !removed {
        // Also support project-scoped "name (/path/to/proj)"
        if let Some((bare, rest)) = server_name.split_once(" (") {
            let proj = rest.trim_end_matches(')');
            if let Some(map) = v
                .pointer_mut(&format!("/projects/{}/mcpServers", proj.replace('~', "~0").replace('/', "~1")))
                .and_then(|x| x.as_object_mut())
            {
                if map.remove(bare).is_some() {
                    removed = true;
                }
            }
        }
    }
    if !removed {
        return Err(format!("未在账号「{}」中找到 MCP '{server_name}'", acc.name));
    }

    let backup = hub_root().join("backups").join(format!(
        "claude-json-{}-{}.bak",
        acc.alias,
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let _ = atomic_write(&backup, raw.as_bytes(), 0o600);

    let bytes = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
    atomic_write(&claude_json, &bytes, 0o600)?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("已从「{}」移除 MCP：{server_name}", acc.name),
        detail: Some("原文件已自动备份，重开该账号终端后生效。".into()),
    })
}

pub fn run_terminal_script_safely(shell_cmd: &str) -> Result<(), String> {
    let mut child = Command::new("/usr/bin/osascript")
        .args(["-", shell_cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("拉起 Terminal 失败: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let script = "on run argv\ntell application \"Terminal\"\nactivate\ndo script (item 1 of argv)\nend tell\nend run\n";
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("等待 Terminal 执行失败: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "打开终端失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

pub fn open_account_terminal(acc: &AccountProfile, for_login: bool) -> Result<(), String> {
    let shim = shim_bin_path();
    let cmd = if for_login {
        let banner = format!("=== Claude Proxy Hub · {} ({}) ===", acc.name, acc.alias);
        format!(
            "clear && printf '%s\\n%s\\n\\n' {} {} && CLAUDE_HUB_ACCOUNT={} {}",
            shell_quote(&banner),
            shell_quote("提示：启动后请在 Claude 内输入 /login 完成当前账号独立登录"),
            shell_quote(&acc.alias),
            shell_quote(&shim.to_string_lossy())
        )
    } else {
        format!(
            "CLAUDE_HUB_ACCOUNT={} {}",
            shell_quote(&acc.alias),
            shell_quote(&shim.to_string_lossy())
        )
    };
    run_terminal_script_safely(&cmd)
}

pub fn open_account_browser(acc: &AccountProfile) -> Result<(), String> {
    if acc.kind != AccountKind::Official {
        return Err("Magpie 账号无需打开官方隔离浏览器".to_string());
    }
    if acc.node_id.is_none() {
        return Err("请先为该账号绑定一个独立 IP 节点".to_string());
    }
    let browser = browser_bin_path();
    Command::new(&browser)
        .env("CLAUDE_HUB_ACTIVE_ALIAS", &acc.alias)
        .arg("https://claude.ai")
        .spawn()
        .map_err(|e| format!("启动隔离浏览器失败: {e}"))?;
    Ok(())
}

/// Launch one or more IP-checker URLs (e.g. ip.net.coffee/claude/ + ipinfo.cv/claude-ai-check + custom sites)
/// as concurrent tabs inside a single disposable, zero-cookie, hardened Chrome window strictly routed through
/// `127.0.0.1:<port>` (never touches any account's Claude cookies, locks TZ/en-US, disables WebRTC non-proxied UDP,
/// DoH, Crashpad, QUIC, and cleans up temp profile + optional ephemeral proxy when the window closes).
pub fn open_checkers_in_isolated_browser(
    port: u16,
    timezone: &str,
    node_name: &str,
    urls: Vec<String>,
    on_exit: Option<Box<dyn FnOnce() + Send + 'static>>,
) -> Result<ActionFeedback, String> {
    let mut safe_urls: Vec<String> = Vec::new();
    for raw in urls.into_iter().take(8) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }
        let Ok(parsed) = url::Url::parse(trimmed) else {
            continue;
        };
        if parsed.scheme() != "https" {
            continue;
        }
        let Some(host) = parsed.host_str() else {
            continue;
        };
        if crate::parser::is_private_or_local_host(host) {
            continue;
        }
        safe_urls.push(parsed.to_string());
    }
    if safe_urls.is_empty() {
        if let Some(cb) = on_exit {
            cb();
        }
        return Err("没有有效的 https:// 检测网址可打开。".to_string());
    }

    if !is_port_listening(port) {
        if let Some(cb) = on_exit {
            cb();
        }
        return Err(format!("代理端口 127.0.0.1:{port} 未监听，已阻止启动检测浏览器。"));
    }

    let chrome_candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    ];
    let Some(app_bin) = chrome_candidates.iter().find(|p| Path::new(p).is_file()) else {
        if let Some(cb) = on_exit {
            cb();
        }
        return Err("未检测到 Chrome / Chromium / Brave（严禁使用自带 Safari 实测）。内嵌多源报告已直接完成并发检测；若需浏览原网页（或完成 ipinfo.cv 验证），请先在「环境引导」一键安装 Chrome。".to_string());
    };

    ensure_hub_dirs()?;
    let inspect_root = hub_root().join("runtime").join("netcoffee-inspect");
    fs::create_dir_all(&inspect_root)
        .map_err(|e| format!("创建临时检测目录失败: {e}"))?;
    let _ = fs::set_permissions(&inspect_root, fs::Permissions::from_mode(0o700));

    // Clean up any stale disposable browser dirs older than 24h
    if let Ok(entries) = fs::read_dir(&inspect_root) {
        for e in entries.flatten() {
            if let Ok(meta) = e.metadata() {
                if let Ok(modified) = meta.modified() {
                    if modified.elapsed().unwrap_or_default() > Duration::from_secs(24 * 3600) {
                        let _ = fs::remove_dir_all(e.path());
                    }
                }
            }
        }
    }

    let profile_dir = inspect_root.join(format!("chrome-{}", uuid::Uuid::new_v4()));
    if let Err(err) = seed_hardened_chrome_profile(&profile_dir) {
        if let Some(cb) = on_exit {
            cb();
        }
        return Err(err);
    }

    let tz = if timezone.trim().is_empty() {
        "America/Los_Angeles"
    } else {
        timezone.trim()
    };
    let home = home_dir().to_string_lossy().to_string();
    let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    let tmpdir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());

    let mut cmd = Command::new(app_bin);
    cmd.env_clear()
        .env("HOME", &home)
        .env("USER", &user)
        .env("TMPDIR", &tmpdir)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("TZ", tz)
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .env("LANGUAGE", "en_US")
        .args([
            "-AppleLanguages",
            "(en-US)",
            "-AppleLocale",
            "en_US",
            &format!("--user-data-dir={}", profile_dir.to_string_lossy()),
            "--incognito",
            "--lang=en-US",
            &format!("--proxy-server=http://127.0.0.1:{port}"),
            "--proxy-bypass-list=127.0.0.1;localhost;[::1]",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--enforce-webrtc-ip-permission-check",
            "--disable-quic",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-default-apps",
            "--disable-domain-reliability",
            "--disable-breakpad",
            "--disable-crash-reporter",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-features=AsyncDns,DnsOverHttps,MediaRouter,OptimizationHints,Translate,AutofillServerCommunication",
        ]);
    for u in &safe_urls {
        cmd.arg(u);
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_dir_all(&profile_dir);
            if let Some(cb) = on_exit {
                cb();
            }
            return Err(format!("启动隔离检测浏览器失败: {e}"));
        }
    };

    // Wait in background until the disposable Chrome window closes, then clean profile + ephemeral proxy!
    let cleanup_dir = profile_dir.clone();
    std::thread::spawn(move || {
        let _ = child.wait();
        let _ = fs::remove_dir_all(&cleanup_dir);
        if let Some(cb) = on_exit {
            cb();
        }
    });

    Ok(ActionFeedback {
        ok: true,
        message: format!(
            "已通过「{node_name}」在隔离窗口并发打开 {} 个复核网页",
            safe_urls.len()
        ),
        detail: Some(format!(
            "零 Cookie 临时无痕 Chrome · 代理 127.0.0.1:{port} · 时区 {tz} · 语言 en-US · 禁 WebRTC 非代理 UDP 与本地 DNS（如含 ipinfo.cv 请在窗口内手动点一次 Turnstile 验证）。"
        )),
    })
}

pub fn read_pending_login_url() -> Option<PendingLoginUrl> {
    let path = pending_login_path();
    let raw = fs::read_to_string(&path).ok()?;
    let parsed: PendingLoginUrl = serde_json::from_str(&raw).ok()?;
    // Auto-expire OAuth URLs after 10 minutes so credentials never linger on disk
    if let Ok(ts) = DateTime::parse_from_rfc3339(&parsed.captured_at) {
        if Utc::now().signed_duration_since(ts.with_timezone(&Utc)) > ChronoDuration::minutes(10) {
            let _ = fs::remove_file(&path);
            return None;
        }
    }
    Some(parsed)
}

pub fn clear_pending_login_url() {
    let _ = fs::remove_file(pending_login_path());
}

/// Concurrent multi-account isolation audit:
/// Intentionally sets `check_anthropic_api = false` to NEVER send synchronized probes
/// across multiple residential IPs to Anthropic (prevents anti-abuse correlation!).
pub async fn run_multi_account_audit(state: &AppState) -> MultiAccountAuditReport {
    let officials: Vec<&AccountProfile> = state
        .accounts
        .iter()
        .filter(|a| a.kind == AccountKind::Official && a.node_id.is_some() && a.local_port.is_some())
        .collect();

    let mut handles = Vec::new();
    for acc in &officials {
        let port = acc.local_port.unwrap();
        let acc_id = acc.id.clone();
        let acc_name = acc.name.clone();
        let cli_cmd = format!("claude-{}", acc.alias);
        let cfg_dir = acc.config_dir.clone().unwrap_or_default();
        let kc = keychain_service_for_config_dir(acc.config_dir.as_deref());

        handles.push(tokio::spawn(async move {
            if !is_port_listening(port) {
                return MultiAccountAuditItem {
                    account_id: acc_id,
                    account_name: acc_name,
                    cli_command: cli_cmd,
                    config_dir: cfg_dir,
                    keychain_service: kc,
                    local_port: port,
                    exit_ip: None,
                    country_org: None,
                    api_ok: false,
                    telemetry_blocked: false,
                    net_coffee: None,
                    ip_report: None,
                    error: Some(format!("本地端口 127.0.0.1:{port} 未监听，请先启动代理引擎")),
                };
            }
            // Do NOT fire synchronized Anthropic API probes across all accounts simultaneously
            let probe = probe_http_proxy(port, false).await;
            let country_org = match (&probe.country, &probe.city, &probe.org) {
                (Some(c), Some(city), Some(org)) => Some(format!("{c} / {city} · {org}")),
                (Some(c), _, Some(org)) => Some(format!("{c} · {org}")),
                (Some(c), _, _) => Some(c.clone()),
                _ => None,
            };
            MultiAccountAuditItem {
                account_id: acc_id,
                account_name: acc_name,
                cli_command: cli_cmd,
                config_dir: cfg_dir,
                keychain_service: kc,
                local_port: port,
                exit_ip: probe.exit_ip,
                country_org,
                api_ok: probe.ok,
                telemetry_blocked: probe.telemetry_blocked,
                net_coffee: probe.net_coffee,
                ip_report: probe.ip_report,
                error: probe.error,
            }
        }));
    }

    let mut items = Vec::new();
    for h in handles {
        if let Ok(item) = h.await {
            items.push(item);
        }
    }

    let ips: Vec<&str> = items.iter().filter_map(|i| i.exit_ip.as_deref()).collect();
    let unique_ips: HashSet<&str> = ips.iter().copied().collect();
    let all_ips_unique = ips.len() == items.len() && unique_ips.len() == ips.len();

    let dirs: HashSet<&str> = items.iter().map(|i| i.config_dir.as_str()).collect();
    let all_config_dirs_unique = dirs.len() == items.len();

    let kcs: HashSet<&str> = items.iter().map(|i| i.keychain_service.as_str()).collect();
    let all_keychains_unique = kcs.len() == items.len();

    let default_claude = home_dir().join(".claude").to_string_lossy().to_string();
    let magpie_isolated = items.iter().all(|i| i.config_dir != default_claude);

    let all_ok = !items.is_empty() && items.iter().all(|i| i.api_ok && i.telemetry_blocked);

    let summary = if items.is_empty() {
        "尚未添加已绑定节点的官方账号。请先导入节点并创建至少 1-2 个账号。".to_string()
    } else if all_ok && all_ips_unique && all_config_dirs_unique && all_keychains_unique && magpie_isolated {
        format!(
            "全部 {} 个账号隔离校验通过：独立出口 IP、独立配置目录、独立 Keychain 槽位、Sentry+Datadog 遥测拦截与 Magpie 物理隔离均正常（为防风控关联，并发审计不会同时向 Anthropic 发探测包）。",
            items.len()
        )
    } else if !all_ips_unique {
        "检测到有账号出口 IP 相同或端口未连通！请检查每个账号是否绑定了不同的独立 IP 节点。".to_string()
    } else {
        "部分账号探测未通过，请查看下方逐项结果。".to_string()
    };

    MultiAccountAuditReport {
        items,
        all_ips_unique,
        all_config_dirs_unique,
        all_keychains_unique,
        magpie_isolated,
        summary,
        checked_at: Utc::now().to_rfc3339(),
    }
}

fn render_magpie_signin_browser_script(hub_root_q: &str) -> String {
    format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
umask 077

HUB_ROOT={hub_root_q}
TARGET_URL="${{1:-}}"
if [[ -z "$TARGET_URL" || ! "$TARGET_URL" =~ ^https:// ]]; then
  printf '[Claude Proxy Hub] 安全拦截：Magpie 登录仅允许 https:// 链接。\n' >&2
  exit 1
fi

# 1. First hand the URL to Magpie's original BROWSER (TookOpenedURL) so Magpie records .opened-url & callback state
if [[ -n "${{CLAUDE_HUB_MAGPIE_ORIG_BROWSER:-}}" && -x "$CLAUDE_HUB_MAGPIE_ORIG_BROWSER" ]]; then
  "$CLAUDE_HUB_MAGPIE_ORIG_BROWSER" "$TARGET_URL" >/dev/null 2>&1 || true
fi

SIGNIN_ENV="$HUB_ROOT/runtime/magpie-signin.env"
if [[ ! -f "$SIGNIN_ENV" || -L "$SIGNIN_ENV" ]]; then
  printf '[Claude Proxy Hub] 安全拦截：未找到有效的 Magpie 登录通道授权。\n' >&2
  exit 1
fi
# shellcheck source=/dev/null
source "$SIGNIN_ENV"

now_ts="$(date +%s)"
if [[ -z "${{SIGNIN_EXPIRES:-}}" || "$now_ts" -gt "$SIGNIN_EXPIRES" ]]; then
  printf '[Claude Proxy Hub] 安全拦截：Magpie 登录通道已过期，请在软件中重新发起安全登录。\n' >&2
  exit 1
fi
if [[ -z "${{SIGNIN_PORT:-}}" ]] || ! /usr/bin/nc -z -G 1 127.0.0.1 "$SIGNIN_PORT" >/dev/null 2>&1; then
  printf '[Claude Proxy Hub] 安全拦截：登录通道代理端口 127.0.0.1:%s 未运行，已阻止打开浏览器。\n' "${{SIGNIN_PORT:-?}}" >&2
  exit 1
fi

copy_concealed_and_record() {{
  /usr/bin/osascript -l JavaScript - "$TARGET_URL" <<'JXA' >/dev/null 2>&1 || printf '%s' "$TARGET_URL" | /usr/bin/pbcopy
ObjC.import("AppKit");
function run(argv) {{
  var pb = $.NSPasteboard.generalPasteboard;
  pb.clearContents;
  var item = $.NSPasteboardItem.alloc.init;
  item.setStringForType($(argv[0]), $.NSPasteboardTypeString);
  item.setDataForType($.NSData.data, $.NSString.alloc.initWithUTF8String("org.nspasteboard.TransientType"));
  item.setDataForType($.NSData.data, $.NSString.alloc.initWithUTF8String("org.nspasteboard.ConcealedType"));
  item.setDataForType($.NSData.data, $.NSString.alloc.initWithUTF8String("org.nspasteboard.AutoGeneratedType"));
  pb.writeObjects($.NSArray.arrayWithObject(item));
}}
JXA
  PENDING_TMP="$HUB_ROOT/runtime/last-login-url.json.tmp.$$"
  /usr/bin/osascript -l JavaScript - "$SIGNIN_NODE_NAME" "$TARGET_URL" "$PENDING_TMP" <<'JXA' >/dev/null 2>&1 || true
ObjC.import("Foundation");
function run(argv) {{
  var obj = {{
    accountId: "magpie-signin",
    accountName: "Magpie 安全登录 (" + argv[0] + ")",
    url: argv[1],
    capturedAt: (new Date()).toISOString()
  }};
  var s = $.NSString.alloc.initWithUTF8String(JSON.stringify(obj, null, 2));
  s.writeToFileAtomicallyEncodingError(argv[2], true, $.NSUTF8StringEncoding, null);
}}
JXA
  chmod 600 "$PENDING_TMP" 2>/dev/null || true
  mv -f "$PENDING_TMP" "$HUB_ROOT/runtime/last-login-url.json" 2>/dev/null || true
}}

if [[ "${{SIGNIN_BROWSER_MODE:-isolated_chrome}}" == "copy_url" ]]; then
  copy_concealed_and_record
  printf '\n[Claude Proxy Hub] 已捕获 Magpie 授权链接并隐秘复制（禁止 iCloud 同步），请粘贴到对应 IP 的 AdsPower / 指纹浏览器完成授权。\n' >&2
  exit 0
fi

app_bin=""
if [[ -x "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" ]]; then
  app_bin="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
elif [[ -x "/Applications/Chromium.app/Contents/MacOS/Chromium" ]]; then
  app_bin="/Applications/Chromium.app/Contents/MacOS/Chromium"
elif [[ -x "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" ]]; then
  app_bin="/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
else
  copy_concealed_and_record
  printf '[Claude Proxy Hub] 未找到 Chrome/Chromium/Brave，已隐秘复制链接，请在对应 IP 的指纹浏览器中完成授权。\n' >&2
  exit 0
fi

mkdir -m 700 -p "$SIGNIN_CHROME_DIR"
rm -f "$SIGNIN_CHROME_DIR/SingletonLock" "$SIGNIN_CHROME_DIR/SingletonSocket" "$SIGNIN_CHROME_DIR/SingletonCookie" 2>/dev/null || true

nohup /usr/bin/env -i \
  HOME="$HOME" \
  USER="${{USER:-$(id -un)}}" \
  TMPDIR="${{TMPDIR:-/tmp}}" \
  PATH="/usr/bin:/bin:/usr/sbin:/sbin" \
  TZ="${{SIGNIN_TZ:-America/Los_Angeles}}" \
  LANG="en_US.UTF-8" \
  LC_ALL="en_US.UTF-8" \
  LANGUAGE="en_US" \
  "$app_bin" \
  -AppleLanguages '(en-US)' \
  -AppleLocale 'en_US' \
  --user-data-dir="$SIGNIN_CHROME_DIR" \
  --lang=en-US \
  --proxy-server="http://127.0.0.1:$SIGNIN_PORT" \
  --proxy-bypass-list="127.0.0.1;localhost;[::1]" \
  --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost" \
  --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
  --enforce-webrtc-ip-permission-check \
  --disable-quic \
  --disable-background-networking \
  --disable-component-update \
  --disable-sync \
  --disable-default-apps \
  --disable-domain-reliability \
  --disable-breakpad \
  --disable-crash-reporter \
  --no-first-run \
  --no-default-browser-check \
  --disable-features=AsyncDns,DnsOverHttps,MediaRouter,OptimizationHints,Translate,AutofillServerCommunication \
  "$TARGET_URL" >/dev/null 2>&1 &
"#
    )
}

fn render_claude_hub_shim_script(hub_root_q: &str) -> String {
    format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
umask 077

HUB_ROOT={hub_root_q}
PROFILES_DIR="$HUB_ROOT/runtime/profiles"
DEFAULT_FILE="$HUB_ROOT/runtime/default-account"

# Block manual `claude update|upgrade|install` so ~/.local/bin/claude shim is never silently clobbered
if [[ $# -gt 0 ]]; then
  case "$1" in
    update|upgrade|install)
      printf '已阻止执行 "claude %s"：直接升级会覆盖 ~/.local/bin/claude 透明垫片。\n请在升级前暂停使用，或升级后立刻在 Claude Proxy Hub「环境引导」重新挂载垫片并更新 LuLu 规则。\n' "$1" >&2
      exit 1
      ;;
  esac
fi

versions_dir="$HOME/.local/share/claude/versions"
real_claude=""
if [[ -d "$versions_dir" ]]; then
  latest=$(ls -1 "$versions_dir" 2>/dev/null | sort -V | tail -n 1 || true)
  if [[ -n "$latest" && -x "$versions_dir/$latest" ]]; then
    real_claude="$versions_dir/$latest"
  fi
fi
if [[ -z "$real_claude" ]]; then
  printf '错误：未在 %s 找到原生 claude 可执行文件。\n' "$versions_dir" >&2
  exit 1
fi

SANDBOX_PROFILE='(version 1)(allow default)(deny process-exec (literal "/usr/bin/open"))'

apply_common_antitelemetry() {{
  unset CLAUDE_HUB_ACTIVE_ALIAS
  unset CLAUDE_CODE_ENABLE_TELEMETRY CLAUDE_CODE_ENHANCED_TELEMETRY_BETA
  unset OTEL_EXPORTER_OTLP_ENDPOINT OTEL_EXPORTER_OTLP_HEADERS
  unset OTEL_EXPORTER_OTLP_METRICS_ENDPOINT OTEL_EXPORTER_OTLP_LOGS_ENDPOINT
  unset OTEL_RESOURCE_ATTRIBUTES BETA_TRACING_ENDPOINT BUN_CRASH_REPORT_URL
  unset GLOBAL_AGENT_HTTP_PROXY GLOBAL_AGENT_HTTPS_PROXY GLOBAL_AGENT_NO_PROXY
  unset GRPC_PROXY grpc_proxy NO_GRPC_PROXY no_grpc_proxy FTP_PROXY ftp_proxy SSLKEYLOGFILE

  export NO_PROXY="localhost,127.0.0.1,::1,[::1]"
  export no_proxy="localhost,127.0.0.1,::1,[::1]"
  export OTEL_SDK_DISABLED=true
  export OTEL_METRICS_EXPORTER=none
  export OTEL_LOGS_EXPORTER=none
  export OTEL_TRACES_EXPORTER=none
  export DO_NOT_TRACK=1
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  export DISABLE_TELEMETRY=1
  export DISABLE_ERROR_REPORTING=1
  export DISABLE_AUTOUPDATER=1
  export DISABLE_UPDATES=1
  export DISABLE_BUG_COMMAND=1
  export DISABLE_FEEDBACK_COMMAND=1
  export DISABLE_INSTALLATION_CHECKS=1
  export DISABLE_GROWTHBOOK=1
  export CLAUDE_CODE_DISABLE_FEATURE_FLAGS=1
  export CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1
  export CLAUDE_CODE_DISABLE_HOME_SETTINGS_SEED=1
}}

require_lulu_active() {{
  if ! /usr/bin/systemextensionsctl list 2>/dev/null | grep -E '(com\.objective-see\.lulu\.extension|at\.obdev\.littlesnitch)' | grep -Fq 'activated enabled'; then
    printf '已阻止启动：未检测到激活的 LuLu 系统网络扩展！\n为防止任何组件绕过代理泄露真实 IP，请先在 Claude Proxy Hub「环境引导」启用 LuLu 扩展。\n' >&2
    exit 1
  fi
}}

exec_magpie_bound_backend() {{
  local bind_file="$1"
  shift
  if [[ ! -f "$bind_file" || -L "$bind_file" ]]; then
    printf '已阻止启动：Magpie 后端账号尚未在 Claude Proxy Hub 绑定独享 IP 节点！\n为防止走 Clash 或本机直连泄露真实 IP，已拒绝启动。请打开 Claude Proxy Hub 绑定该账号的 IP 后重试。\n' >&2
    exit 1
  fi
  # shellcheck source=/dev/null
  source "$bind_file"
  if [[ "${{MB_NODE_BOUND:-0}}" != "1" || -z "${{MB_PORT:-}}" ]]; then
    printf '已阻止启动：Magpie 账号 "%s" 尚未绑定有效代理节点，已拒绝启动防泄露。\n' "${{MB_NAME:-未知}}" >&2
    exit 1
  fi
  require_lulu_active
  if ! /usr/bin/nc -z -G 1 127.0.0.1 "$MB_PORT" >/dev/null 2>&1; then
    printf '已阻止启动：Magpie 账号 "%s" 绑定的专属端口 (127.0.0.1:%s) 未运行。\n请打开 Claude Proxy Hub 启动内置代理引擎后再试。\n' "${{MB_NAME:-未知}}" "$MB_PORT" >&2
    exit 1
  fi

  mkdir -m 700 -p "$HUB_ROOT/runtime/pids/$MB_ID"
  printf '%s\n' "$$" > "$HUB_ROOT/runtime/pids/$MB_ID/$$.pid"
  chmod 600 "$HUB_ROOT/runtime/pids/$MB_ID/$$.pid" 2>/dev/null || true

  apply_common_antitelemetry
  # Magpie's `claude -p /usage` cannot load usage windows when CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1;
  # allow ONLY /usage to read the usage endpoint through our dedicated sing-box IP while keeping all other
  # 11 anti-telemetry env vars + LuLu firewall + sing-box telemetry domain reject strictly enforced!
  for ua in "$@"; do
    if [[ "$ua" == "/usage" ]]; then
      unset CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC
      break
    fi
  done
  # Strip third-party gateway routing vars while preserving Magpie's CLAUDE_CONFIG_DIR / CLAUDE_SECURESTORAGE_CONFIG_DIR / BUN_OPTIONS / CLAUDE_TUI_* / ANTHROPIC_BETAS
  unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
  unset ANTHROPIC_ORGANIZATION_ID ANTHROPIC_WORKSPACE_ID ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_PROFILE ANTHROPIC_UNIX_SOCKET
  unset CLAUDE_CODE_API_BASE_URL CLAUDE_CODE_CUSTOM_OAUTH_URL CLAUDE_CODE_GB_BASE_URL
  unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY
  unset CLAUDE_CODE_USE_ANTHROPIC_AWS CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD
  unset CLAUDE_CODE_USE_MANTLE CLAUDE_CODE_USE_GATEWAY_AUTH
  unset USE_LOCAL_OAUTH USE_STAGING_OAUTH

  local proxy="http://127.0.0.1:$MB_PORT"
  export TZ="${{MB_TZ:-America/Los_Angeles}}"
  export LANG="en_US.UTF-8"
  export LC_ALL="en_US.UTF-8"
  export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
  export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
  export NODE_USE_ENV_PROXY=1
  export GLOBAL_AGENT_HTTP_PROXY="$proxy" GLOBAL_AGENT_HTTPS_PROXY="$proxy"
  export GIT_HTTP_PROXY="$proxy"
  export BROWSER="$HUB_ROOT/bin/claude-hub-deny-browser"
  export PATH="$HUB_ROOT/runtime/magpie-open-shim:$PATH"

  exec /usr/bin/sandbox-exec -p "$SANDBOX_PROFILE" "$real_claude" "$@"
}}

# ==============================================================================
# Magpie Unified `/model` Backend Interception (runs BEFORE standalone/default!)
# Regardless of what proxy Magpie sets or resets, our shim ALWAYS enforces the
# exact per-account sing-box port by CLAUDE_CONFIG_DIR and fails closed if unbound.
# ==============================================================================
if [[ -z "${{CLAUDE_HUB_ACCOUNT:-}}" ]]; then
  incoming_cfg="${{CLAUDE_CONFIG_DIR:-}}"
  incoming_cfg="${{incoming_cfg%/}}"
  magpie_accounts_prefix="$HOME/.config/magpie/claude-accounts/"

  if [[ -n "$incoming_cfg" && "$incoming_cfg" == "$magpie_accounts_prefix"* ]]; then
    dir_base="$(basename "$incoming_cfg")"
    if [[ "$dir_base" == signin-* ]]; then
      SIGNIN_ENV="$HUB_ROOT/runtime/magpie-signin.env"
      if [[ ! -f "$SIGNIN_ENV" || -L "$SIGNIN_ENV" ]]; then
        printf '已阻止 Magpie 登录：请在 Claude Proxy Hub 中先为新账号选择独享 IP 节点再点「安全新增 Magpie 账号」，禁止未经绑定直接登录。\n' >&2
        exit 1
      fi
      # shellcheck source=/dev/null
      source "$SIGNIN_ENV"
      now_ts="$(date +%s)"
      if [[ -z "${{SIGNIN_EXPIRES:-}}" || "$now_ts" -gt "$SIGNIN_EXPIRES" ]]; then
        printf '已阻止 Magpie 登录：安全登录授权已超时（10 分钟），请在 Claude Proxy Hub 中重新发起。\n' >&2
        exit 1
      fi
      require_lulu_active
      if [[ -z "${{SIGNIN_PORT:-}}" ]] || ! /usr/bin/nc -z -G 1 127.0.0.1 "$SIGNIN_PORT" >/dev/null 2>&1; then
        printf '已阻止 Magpie 登录：专属端口 127.0.0.1:%s 未监听，请先启动代理引擎。\n' "${{SIGNIN_PORT:-?}}" >&2
        exit 1
      fi
      apply_common_antitelemetry
      unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
      proxy="http://127.0.0.1:$SIGNIN_PORT"
      export CLAUDE_HUB_MAGPIE_ORIG_BROWSER="${{BROWSER:-}}"
      export BROWSER="$HUB_ROOT/bin/claude-hub-magpie-signin-browser"
      export PATH="$HUB_ROOT/runtime/magpie-signin-open-shim:$PATH"
      export TZ="${{SIGNIN_TZ:-America/Los_Angeles}}"
      export LANG="en_US.UTF-8"
      export LC_ALL="en_US.UTF-8"
      export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
      export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
      export NODE_USE_ENV_PROXY=1
      export GLOBAL_AGENT_HTTP_PROXY="$proxy" GLOBAL_AGENT_HTTPS_PROXY="$proxy"
      exec /usr/bin/sandbox-exec -p "$SANDBOX_PROFILE" "$real_claude" "$@"
    else
      if [[ ! "$dir_base" =~ ^[a-zA-Z0-9_-]+$ ]]; then
        printf '已阻止启动：非法 Magpie 账号目录名 "%s"。\n' "$dir_base" >&2
        exit 1
      fi
      exec_magpie_bound_backend "$HUB_ROOT/runtime/magpie-bindings/dir-${{dir_base}}.sh" "$@"
    fi
  fi

  # Detect Magpie backend call for non-isolated Held ~/.claude account (zero-relogin compatibility!):
  # 1) usageApart temp dir (*/claude-run-*/config or legacy */magpie-claude-*/config)
  # 2) interactive claudetui bridge run (CLAUDE_TUI_TAP / CLAUDE_TUI_GUARD / MAGPIE_CLAUDE_TUI_TRUST / MAGPIE_CLAUDE_TUI_BY)
  # 3) headless -p turn/warmup/test with `--setting-sources ""` and `disableDeepLinkRegistration`
  is_magpie_held_backend=0
  if [[ "$incoming_cfg" == */claude-run-*/config || "$incoming_cfg" == */magpie-claude-*/config ]]; then
    is_magpie_held_backend=1
  elif [[ -z "$incoming_cfg" && -n "${{CLAUDE_TUI_TAP:-}}${{CLAUDE_TUI_GUARD:-}}${{MAGPIE_CLAUDE_TUI_TRUST:-}}${{MAGPIE_CLAUDE_TUI_BY:-}}" ]]; then
    is_magpie_held_backend=1
  elif [[ -z "$incoming_cfg" ]]; then
    prev_arg=""
    has_empty_sources=0
    has_disable_deeplink=0
    for a in "$@"; do
      if [[ "$prev_arg" == "--setting-sources" && -z "$a" ]]; then
        has_empty_sources=1
      fi
      if [[ "$a" == *"disableDeepLinkRegistration"* ]]; then
        has_disable_deeplink=1
      fi
      prev_arg="$a"
    done
    if [[ "$has_empty_sources" == "1" && "$has_disable_deeplink" == "1" ]]; then
      is_magpie_held_backend=1
    fi
  fi

  if [[ "$is_magpie_held_backend" == "1" ]]; then
    exec_magpie_bound_backend "$HUB_ROOT/runtime/magpie-bindings/held-default.sh" "$@"
  fi

  # Allow Magpie's local-only `claude auth status --json` check strictly under closed loopback sinkhole (zero egress!)
  if [[ $# -ge 2 && "$1" == "auth" && "$2" == "status" && -z "$incoming_cfg" ]]; then
    apply_common_antitelemetry
    sinkhole="http://127.0.0.1:9"
    export HTTP_PROXY="$sinkhole" HTTPS_PROXY="$sinkhole" ALL_PROXY="$sinkhole"
    export http_proxy="$sinkhole" https_proxy="$sinkhole" all_proxy="$sinkhole"
    export BROWSER="$HUB_ROOT/bin/claude-hub-deny-browser"
    export PATH="$HUB_ROOT/runtime/magpie-open-shim:$PATH"
    exec /usr/bin/sandbox-exec -p "$SANDBOX_PROFILE" "$real_claude" "$@"
  fi
fi

find_project_account() {{
  local dir="$PWD" my_uid f candidate
  my_uid="$(id -u)"
  while [[ "$dir" != "/" && -n "$dir" ]]; do
    f="$dir/.claude-hub-account"
    # Only trust regular non-symlink files owned by current user
    if [[ -f "$f" && ! -L "$f" ]]; then
      if [[ "$(stat -f '%u' "$f" 2>/dev/null || echo -1)" == "$my_uid" ]]; then
        candidate="$(tr -d ' \t\r\n' < "$f")"
        # Never allow a repo file to silently downgrade to magpie
        if [[ -n "$candidate" && "$candidate" != "magpie" ]]; then
          printf '%s' "$candidate"
          return 0
        fi
      fi
    fi
    dir="$(dirname "$dir")"
  done
  return 1
}}

ALIAS="${{CLAUDE_HUB_ACCOUNT:-}}"
ALIAS_SOURCE="env"
if [[ -z "$ALIAS" ]]; then
  ALIAS="$(find_project_account 2>/dev/null || true)"
  ALIAS_SOURCE="project"
fi
if [[ -z "$ALIAS" && -f "$DEFAULT_FILE" ]]; then
  ALIAS="$(tr -d ' \t\r\n' < "$DEFAULT_FILE")"
  ALIAS_SOURCE="default"
fi

if [[ -z "$ALIAS" ]]; then
  printf '已阻止启动：尚未设置默认账号。请打开 Claude Proxy Hub 选择一个默认账号，或使用 claude-<别名> 启动。\n' >&2
  exit 1
fi

if [[ ! "$ALIAS" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  printf '错误：无效的账号别名 "%s"，已拒绝启动 claude。\n' "$ALIAS" >&2
  exit 1
fi

PROFILE_FILE="$PROFILES_DIR/$ALIAS.sh"
if [[ ! -f "$PROFILE_FILE" || -L "$PROFILE_FILE" ]]; then
  printf '错误：未找到账号配置 "%s"（%s），请打开 Claude Proxy Hub 检查。\n' "$ALIAS" "$PROFILE_FILE" >&2
  exit 1
fi

# shellcheck source=/dev/null
source "$PROFILE_FILE"

if [[ "$ALIAS_SOURCE" == "project" ]]; then
  printf '[Claude Proxy Hub] 当前目录 .claude-hub-account 绑定账号：%s (claude-%s)\n' "$PROFILE_NAME" "$PROFILE_ALIAS" >&2
fi

# Strip all telemetry opt-ins, OTel exporters, Keychain overrides, and proxy-bypass env vars
unset CLAUDE_SECURESTORAGE_CONFIG_DIR
apply_common_antitelemetry

if [[ "$PROFILE_KIND" == "magpie" ]]; then
  # Frontend Magpie sessions only talk to loopback Magpie (ANTHROPIC_BASE_URL pinned below,
  # all external egress sinkholed to 127.0.0.1:9 + LuLu *:* Block). Do NOT reject normal
  # frontend CLI flags such as --setting-sources=user,project,local passed by Orca / IDEs
  # when invoking Magpie models; Claude official account backends are strictly isolated above.

  magpie_url=$(/usr/bin/osascript -l JavaScript - "$HOME/.claude/settings.json" <<'JXA' 2>/dev/null || true
function run(argv) {{
  ObjC.import("Foundation");
  var p = String(argv[0] || "");
  var raw = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null);
  if (!raw || raw.isNil()) return "";
  try {{
    var obj = JSON.parse(raw.js);
    return (obj && obj.env && obj.env.ANTHROPIC_BASE_URL) ? String(obj.env.ANTHROPIC_BASE_URL).trim() : "";
  }} catch (e) {{
    return "";
  }}
}}
JXA
  )

  if [[ -z "$magpie_url" || ! "$magpie_url" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$) ]]; then
    printf '已阻止启动：当前为 Magpie 共存模式，但 ~/.claude/settings.json 未检测到指向本机 (127.0.0.1/localhost) 的 Magpie 配置。\n为防止暴露本机真实 IP，已拒绝直连启动。\n' >&2
    exit 1
  fi

  # Verify Magpie loopback port is actually listening
  magpie_port=$(/usr/bin/osascript -l JavaScript - "$magpie_url" <<'JXA' 2>/dev/null || true
function run(argv) {{
  var m = String(argv[0]).match(/^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::([0-9]+))?/);
  if (!m) return "";
  return m[1] || (String(argv[0]).indexOf("https://") === 0 ? "443" : "80");
}}
JXA
  )
  if [[ -n "$magpie_port" ]] && ! /usr/bin/nc -z -G 1 127.0.0.1 "$magpie_port" >/dev/null 2>&1; then
    printf '已阻止启动：Magpie 本地服务 (127.0.0.1:%s) 未运行。请先启动 Magpie 或切到官方代理账号。\n' "$magpie_port" >&2
    exit 1
  fi

  # Pin Magpie base URL, clear official OAuth/API overrides, and route any stray external call
  # into a closed local sinkhole (127.0.0.1:9) while localhost/127.0.0.1 hits NO_PROXY -> Magpie!
  unset CLAUDE_CONFIG_DIR ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CODE_OAUTH_REFRESH_TOKEN
  unset CLAUDE_CODE_API_BASE_URL CLAUDE_CODE_CUSTOM_OAUTH_URL
  export ANTHROPIC_BASE_URL="$magpie_url"
  sinkhole="http://127.0.0.1:9"
  export HTTP_PROXY="$sinkhole" HTTPS_PROXY="$sinkhole" ALL_PROXY="$sinkhole"
  export http_proxy="$sinkhole" https_proxy="$sinkhole" all_proxy="$sinkhole"
  export BROWSER="$HUB_ROOT/bin/claude-hub-deny-browser"
  export PATH="$HUB_ROOT/runtime/magpie-open-shim:$PATH"

  exec /usr/bin/sandbox-exec -p "$SANDBOX_PROFILE" "$real_claude" "$@"
fi

# Official isolated account mode: strict fail-closed verification
if [[ "${{PROFILE_NODE_BOUND:-0}}" != "1" || -z "${{PROFILE_PORT:-}}" ]]; then
  printf '错误：官方账号 "%s" 尚未绑定有效代理节点，已拒绝启动以防泄露本机 IP。\n' "$PROFILE_NAME" >&2
  exit 1
fi

# 15ms hard check: refuse to launch official Claude CLI if LuLu / Little Snitch system extension is not active!
require_lulu_active

if ! /usr/bin/nc -z -G 1 127.0.0.1 "$PROFILE_PORT" >/dev/null 2>&1; then
  printf '已阻止启动：账号 "%s" 对应的本地代理 (127.0.0.1:%s) 未运行。\n请打开 Claude Proxy Hub 启动代理引擎后再试。\n' "$PROFILE_NAME" "$PROFILE_PORT" >&2
  exit 1
fi

mkdir -m 700 -p "$PROFILE_CONFIG_DIR" "$PROFILE_CONFIG_DIR/tmp" "$PROFILE_CONFIG_DIR/cache" "$HUB_ROOT/runtime/pids/$PROFILE_ID"
# Register PID before exec (exec preserves exact PID $$ so Claude Proxy Hub can detect & safely stop active sessions before IP swaps!)
printf '%s\n' "$$" > "$HUB_ROOT/runtime/pids/$PROFILE_ID/$$.pid"
chmod 600 "$HUB_ROOT/runtime/pids/$PROFILE_ID/$$.pid" 2>/dev/null || true

# Strip ALL Magpie / third-party API / OAuth / cloud-provider env vars
unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
unset ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL
unset ANTHROPIC_DEFAULT_HAIKU_MODEL ANTHROPIC_SMALL_FAST_MODEL
unset ANTHROPIC_ORGANIZATION_ID ANTHROPIC_WORKSPACE_ID ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_PROFILE ANTHROPIC_UNIX_SOCKET
unset CLAUDE_CODE_AUTO_MODE_SERVER CLAUDE_CODE_MODEL_CAPABILITIES
unset CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CODE_OAUTH_REFRESH_TOKEN CLAUDE_CODE_OAUTH_SCOPES
unset CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR CLAUDE_CODE_HOST_CREDS_FILE
unset CLAUDE_CODE_USER_EMAIL CLAUDE_CODE_ACCOUNT_UUID CLAUDE_CODE_ORGANIZATION_UUID
unset CLAUDE_TRUSTED_DEVICE_TOKEN CLAUDE_CODE_EXTRA_METADATA
unset CLAUDE_CODE_API_BASE_URL CLAUDE_CODE_CUSTOM_OAUTH_URL CLAUDE_CODE_GB_BASE_URL
unset CLAUDE_CODE_CLIENT_DATA_URL CLAUDE_CODE_MEMORY_API_BASE_URL CLAUDE_CODE_MODEL_CATALOG_URL
unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY
unset CLAUDE_CODE_USE_ANTHROPIC_AWS CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD
unset CLAUDE_CODE_USE_MANTLE CLAUDE_CODE_USE_GATEWAY_AUTH
unset USE_LOCAL_OAUTH USE_STAGING_OAUTH

proxy="http://127.0.0.1:$PROFILE_PORT"
export CLAUDE_CONFIG_DIR="$PROFILE_CONFIG_DIR"
export CLAUDE_CODE_TMPDIR="$PROFILE_CONFIG_DIR/tmp"
export XDG_CACHE_HOME="$PROFILE_CONFIG_DIR/cache"
export TZ="${{PROFILE_TZ:-America/Los_Angeles}}"
export LANG="en_US.UTF-8"
export LC_ALL="en_US.UTF-8"
export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
export NODE_USE_ENV_PROXY=1
export GLOBAL_AGENT_HTTP_PROXY="$proxy" GLOBAL_AGENT_HTTPS_PROXY="$proxy"
export GIT_HTTP_PROXY="$proxy"
export BROWSER="$HUB_ROOT/bin/claude-hub-browser"
export CLAUDE_HUB_ACTIVE_ALIAS="$PROFILE_ALIAS"
export PATH="$HUB_ROOT/runtime/open-shim:$PATH"

exec /usr/bin/sandbox-exec -p "$SANDBOX_PROFILE" "$real_claude" "$@"
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_magpie_shim_syntax_and_fail_closed_blocking() {
        let tmp = std::env::temp_dir().join(format!("cph-shim-test-{}", Uuid::new_v4()));
        let fake_home = tmp.join("home");
        let fake_hub = tmp.join("hub");
        let versions = fake_home.join(".local/share/claude/versions");
        fs::create_dir_all(&versions).unwrap();
        fs::create_dir_all(fake_hub.join("runtime/magpie-bindings")).unwrap();
        fs::create_dir_all(fake_hub.join("bin")).unwrap();

        let fake_claude = versions.join("9.9.9");
        fs::write(&fake_claude, "#!/usr/bin/env bash\necho SHOULD_NOT_RUN\n").unwrap();
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o700)).unwrap();

        let hub_q = shell_quote(&fake_hub.to_string_lossy());
        let shim_path = fake_hub.join("bin/claude-hub-shim");
        let browser_path = fake_hub.join("bin/claude-hub-magpie-signin-browser");
        fs::write(&shim_path, render_claude_hub_shim_script(&hub_q)).unwrap();
        fs::write(&browser_path, render_magpie_signin_browser_script(&hub_q)).unwrap();
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&browser_path, fs::Permissions::from_mode(0o700)).unwrap();

        // 1. bash -n syntax validation on BOTH generated scripts
        for p in [&shim_path, &browser_path] {
            let out = Command::new("/bin/bash").arg("-n").arg(p).output().unwrap();
            assert!(
                out.status.success(),
                "bash -n failed for {}: {}",
                p.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // 2. Unbound Magpie isolated account directory MUST fail closed
        let out_unbound = Command::new(&shim_path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env(
                "CLAUDE_CONFIG_DIR",
                fake_home.join(".config/magpie/claude-accounts/deadbeefdeadbeef"),
            )
            .output()
            .unwrap();
        assert!(!out_unbound.status.success());
        assert!(String::from_utf8_lossy(&out_unbound.stderr)
            .contains("尚未在 Claude Proxy Hub 绑定独享 IP 节点"));

        // 3. Unauthorized Magpie sign-in directory MUST fail closed
        let out_signin = Command::new(&shim_path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env(
                "CLAUDE_CONFIG_DIR",
                fake_home.join(".config/magpie/claude-accounts/signin-abc123"),
            )
            .output()
            .unwrap();
        assert!(!out_signin.status.success());
        assert!(String::from_utf8_lossy(&out_signin.stderr).contains("已阻止 Magpie 登录"));

        // 4. Unbound Magpie held-default temp usage directories (both current claude-run-* and legacy magpie-claude-*)
        //    AND interactive claudetui bridge (CLAUDE_TUI_TAP) MUST all fail closed!
        for cfg in ["/tmp/claude-run-1234/config", "/tmp/magpie-claude-99/config"] {
            let out_held = Command::new(&shim_path)
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("HOME", &fake_home)
                .env("CLAUDE_CONFIG_DIR", cfg)
                .output()
                .unwrap();
            assert!(!out_held.status.success(), "expected fail-closed for {cfg}");
            assert!(String::from_utf8_lossy(&out_held.stderr)
                .contains("尚未在 Claude Proxy Hub 绑定独享 IP 节点"));
        }
        let out_tui = Command::new(&shim_path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env("CLAUDE_TUI_TAP", "/tmp/claude-tap-123")
            .output()
            .unwrap();
        assert!(!out_tui.status.success());
        assert!(String::from_utf8_lossy(&out_tui.stderr)
            .contains("尚未在 Claude Proxy Hub 绑定独享 IP 节点"));

        // 5. Bound Magpie dir whose sing-box port is NOT listening MUST fail closed
        //    (and when LuLu IS active on this Mac, stderr MUST reach the port check — proving require_lulu_active passed!)
        fs::write(
            fake_hub.join("runtime/magpie-bindings/dir-1122334455667788.sh"),
            "MB_ID='mb-1'\nMB_NAME='al***e@example.com'\nMB_NODE_BOUND='1'\nMB_PORT='19999'\nMB_TZ='America/Los_Angeles'\n",
        )
        .unwrap();
        let out_closed_port = Command::new(&shim_path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env(
                "CLAUDE_CONFIG_DIR",
                fake_home.join(".config/magpie/claude-accounts/1122334455667788"),
            )
            .output()
            .unwrap();
        assert!(!out_closed_port.status.success());
        assert!(
            !String::from_utf8_lossy(&out_closed_port.stdout).contains("SHOULD_NOT_RUN"),
            "Shim must never exec claude when bound port is down!"
        );
        if crate::installer::is_lulu_extension_active() {
            let err_text = String::from_utf8_lossy(&out_closed_port.stderr);
            assert!(
                err_text.contains("127.0.0.1:19999") && err_text.contains("未运行"),
                "Expected require_lulu_active to pass and fail on closed port 19999, got: {err_text}"
            );
        }

        // 6. Frontend Magpie mode MUST NOT falsely block normal CLI flags like --setting-sources=user,project,local
        //    passed by Orca / IDE integrations for Magpie models (it should reach the loopback Magpie check instead).
        fs::create_dir_all(fake_hub.join("runtime/profiles")).unwrap();
        fs::write(
            fake_hub.join("runtime/profiles/magpie.sh"),
            "PROFILE_ID='magpie'\nPROFILE_NAME='Magpie'\nPROFILE_ALIAS='magpie'\nPROFILE_KIND='magpie'\n",
        )
        .unwrap();
        fs::write(fake_hub.join("runtime/default-account"), "magpie\n").unwrap();
        let out_magpie_flags = Command::new(&shim_path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .args(["--setting-sources=user,project,local", "--model", "mosshub/gpt-6.2-sol"])
            .output()
            .unwrap();
        let magpie_flags_err = String::from_utf8_lossy(&out_magpie_flags.stderr);
        assert!(
            !magpie_flags_err.contains("禁止使用"),
            "Magpie frontend must not falsely block --setting-sources=user,project,local, got: {magpie_flags_err}"
        );
        assert!(
            magpie_flags_err.contains("未检测到指向本机"),
            "Expected Magpie frontend to proceed to loopback settings verification, got: {magpie_flags_err}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_hardened_chrome_profile_seeding_and_keychain_isolation() {
        let tmp = std::env::temp_dir().join(format!("cph-chrome-test-{}", Uuid::new_v4()));
        seed_hardened_chrome_profile(&tmp).expect("seed chrome profile");

        let ls: Value =
            serde_json::from_str(&fs::read_to_string(tmp.join("Local State")).unwrap()).unwrap();
        assert_eq!(ls["dns_over_https"]["mode"], "off");
        assert_eq!(ls["user_experience_metrics"]["reporting_enabled"], false);

        let prefs: Value = serde_json::from_str(
            &fs::read_to_string(tmp.join("Default").join("Preferences")).unwrap(),
        )
        .unwrap();
        assert_eq!(prefs["intl"]["accept_languages"], "en-US,en");
        assert_eq!(
            prefs["webrtc"]["ip_handling_policy"],
            "disable_non_proxied_udp"
        );
        assert_eq!(prefs["safebrowsing"]["enabled"], false);

        let _ = fs::remove_dir_all(&tmp);

        let kc1 = keychain_service_for_config_dir(Some("/Users/demo/accounts/uuid-1/claude-config"));
        let kc2 = keychain_service_for_config_dir(Some("/Users/demo/accounts/uuid-2/claude-config"));
        assert_ne!(kc1, kc2);
        assert!(kc1.starts_with("Claude Code-credentials-"));
        assert_eq!(kc1.len(), "Claude Code-credentials-".len() + 8);
    }

    #[test]
    fn test_shell_proxy_matcher_and_mcp_risk_classifier() {
        assert!(match_shell_polluting_var("# export HTTPS_PROXY=http://127.0.0.1:7897").is_none());
        let (v, prev) = match_shell_polluting_var("export HTTPS_PROXY=http://127.0.0.1:7897").unwrap();
        assert_eq!(v, "HTTPS_PROXY");
        assert!(prev.contains("7897"));
        let (v2, prev2) = match_shell_polluting_var("export ANTHROPIC_API_KEY=sk-ant-secret").unwrap();
        assert_eq!(v2, "ANTHROPIC_API_KEY");
        assert!(prev2.contains("脱敏"));

        let remote_mcp = classify_mcp_entry(
            "account",
            Some("id1".into()),
            "US-1",
            "remote-tool",
            &json!({ "type": "sse", "url": "https://mcp.example.com/sse" }),
        );
        assert_eq!(remote_mcp.risk, "high");

        let stdio_mcp = classify_mcp_entry(
            "account",
            Some("id1".into()),
            "US-1",
            "fetch",
            &json!({ "command": "npx", "args": ["-y", "@modelcontextprotocol/server-fetch"] }),
        );
        assert_eq!(stdio_mcp.risk, "medium");

        let local_mcp = classify_mcp_entry(
            "account",
            Some("id1".into()),
            "US-1",
            "local-db",
            &json!({ "type": "http", "url": "http://127.0.0.1:8080/mcp" }),
        );
        assert_eq!(local_mcp.risk, "low");
    }
}
