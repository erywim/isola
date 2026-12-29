use chrono::Utc;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::accounts::{
    run_terminal_script_safely, seed_hardened_chrome_profile,
};
use crate::models::{
    AccountKind, ActionFeedback, AppState, BrowserMode, MagpieAccountBinding, MagpieBridgeStatus,
    MagpieDiscoveredAccount, MagpieSigninSessionInfo, MagpieSigninSlot, MagpieSigninSlotStatus,
    ProxyNode, ServiceProvider,
};
use crate::storage::{
    allocate_port, atomic_write, ensure_hub_dirs, home_dir, hub_root, is_port_listening,
    shim_bin_path,
};
use crate::sys_fast::{self, file_stamp, FileStamp};

pub const HELD_DEFAULT_KEY: &str = "held-default";
pub const HELD_DEFAULT_EMAIL: &str = "__held__";

/// Locate installed Magpie CLI executable (supports `/Applications`, `~/Applications`, case-sensitive APFS,
/// Homebrew `/opt/homebrew` & `/usr/local`, `~/.local/bin`, and `~/go/bin`).
pub fn magpie_binary_path() -> Option<PathBuf> {
    let home = home_dir();
    let mut candidates = vec![
        PathBuf::from("/Applications/magpie.app/Contents/MacOS/magpie"),
        home.join("Applications/magpie.app/Contents/MacOS/magpie"),
        PathBuf::from("/Applications/Magpie.app/Contents/MacOS/magpie"),
        home.join("Applications/Magpie.app/Contents/MacOS/magpie"),
    ];
    if sys_fast::host_cpu_arch() == "x86_64" {
        candidates.push(PathBuf::from("/usr/local/bin/magpie"));
        candidates.push(PathBuf::from("/opt/homebrew/bin/magpie"));
    } else {
        candidates.push(PathBuf::from("/opt/homebrew/bin/magpie"));
        candidates.push(PathBuf::from("/usr/local/bin/magpie"));
    }
    candidates.push(home.join(".local/bin/magpie"));
    candidates.push(home.join("go/bin/magpie"));
    candidates.into_iter().find(|c| c.is_file())
}

pub fn magpie_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed).join("magpie");
            if p.is_dir() {
                return p;
            }
        }
    }
    home_dir().join(".config").join("magpie")
}

/// Exact match for `yetone/magpie/internal/provider/claude_dirs.go`:
/// `sha256(strings.ToLower(strings.TrimSpace(user)))[:16]` (hex).
pub fn magpie_claude_dir_hash(email: &str) -> String {
    let normalized = email.trim().to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    let hex_full = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    hex_full[..16].to_string()
}

pub fn mask_email(email: &str) -> String {
    let trimmed = email.trim();
    if trimmed == HELD_DEFAULT_EMAIL || trimmed.is_empty() {
        return "本机 ~/.claude 默认账号".to_string();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let chars: Vec<char> = local.chars().collect();
        let masked_local = if chars.len() <= 2 {
            format!("{}*", chars.first().copied().unwrap_or('*'))
        } else {
            format!(
                "{}{}***{}",
                chars[0],
                chars[1],
                chars.last().copied().unwrap_or('*')
            )
        };
        format!("{masked_local}@{domain}")
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Clone)]
pub struct RawMagpieClaudeLogin {
    pub email: String,
    pub dir_hash: String,
    pub plan: Option<String>,
    pub held: bool,
    pub lapsed: bool,
    pub lapsed_reason: Option<String>,
}

/// Read-only parser for `~/.config/magpie/logins.json`. Never reads or exposes `auth` tokens.
pub fn read_magpie_claude_logins() -> Vec<RawMagpieClaudeLogin> {
    let path = magpie_config_dir().join("logins.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if item.get("agent").and_then(|v| v.as_str()) != Some("claude") {
            continue;
        }
        let Some(user) = item
            .get("user")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let plan = item
            .get("plan")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let held = item.get("held").and_then(|v| v.as_bool()).unwrap_or(false);
        let lapsed_reason = item
            .get("lapsed")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let lapsed = lapsed_reason.is_some();
        let dir_hash = magpie_claude_dir_hash(&user);
        out.push(RawMagpieClaudeLogin {
            email: user,
            dir_hash,
            plan,
            held,
            lapsed,
            lapsed_reason,
        });
    }
    out
}

/// Fallback read-only check for an existing `~/.claude.json` + default Keychain login
/// so already-logged-in Claude Code accounts are auto-discovered with ZERO re-login even
/// before Magpie refreshes `logins.json`.
pub fn read_default_claude_oauth_email() -> Option<String> {
    let claude_json = home_dir().join(".claude.json");
    let stamp = file_stamp(&claude_json)?;
    static EMAIL_CACHE: OnceLock<Mutex<Option<(FileStamp, Option<String>)>>> = OnceLock::new();
    let lock = EMAIL_CACHE.get_or_init(|| Mutex::new(None));
    let cached_email = lock
        .lock()
        .ok()
        .and_then(|g| g.as_ref().filter(|(st, _)| *st == stamp).map(|(_, em)| em.clone()));
    let email = match cached_email {
        Some(em) => em?,
        None => {
            let parsed = fs::read_to_string(&claude_json)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|v| {
                    v.pointer("/oauthAccount/emailAddress")
                        .and_then(|e| e.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                });
            if let Ok(mut g) = lock.lock() {
                *g = Some((stamp, parsed.clone()));
            }
            parsed?
        }
    };
    // Check cheap local credentials file FIRST before hitting macOS Keychain (cached by login.keychain-db stamp)!
    let has_file = home_dir().join(".claude").join(".credentials.json").is_file();
    if has_file || sys_fast::keychain_generic_password_exists("Claude Code-credentials") {
        Some(email)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct MagpieClaudeProviderConfig {
    pub exists: bool,
    pub enabled: bool,
    pub isolated: bool,
    pub proxy: String,
    pub account_proxies: HashMap<String, String>,
}

/// Read-only parser for `claude` entry in `~/.config/magpie/providers.json`.
pub fn read_magpie_claude_provider_config() -> MagpieClaudeProviderConfig {
    let path = magpie_config_dir().join("providers.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return MagpieClaudeProviderConfig::default();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return MagpieClaudeProviderConfig::default();
    };
    let Some(providers) = v.get("providers").and_then(|p| p.as_array()) else {
        return MagpieClaudeProviderConfig::default();
    };
    for p in providers {
        if p.get("id").and_then(|x| x.as_str()) == Some("claude") {
            let off = p.get("off").and_then(|x| x.as_bool()).unwrap_or(false);
            let isolated = p.get("isolated").and_then(|x| x.as_bool()).unwrap_or(false);
            let proxy = p
                .get("proxy")
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mut account_proxies = HashMap::new();
            if let Some(map) = p.get("accountProxies").and_then(|x| x.as_object()) {
                for (k, val) in map {
                    if let Some(s) = val.as_str() {
                        account_proxies
                            .insert(k.trim().to_ascii_lowercase(), s.trim().to_string());
                    }
                }
            }
            return MagpieClaudeProviderConfig {
                exists: true,
                enabled: !off,
                isolated,
                proxy,
                account_proxies,
            };
        }
    }
    MagpieClaudeProviderConfig::default()
}

#[derive(Debug, Clone, Default)]
pub struct MagpieSettingsFlags {
    pub claude_code_no_download: bool,
    pub sign_in_link_only: bool,
}

pub fn read_magpie_settings_flags() -> MagpieSettingsFlags {
    let path = magpie_config_dir().join("settings.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return MagpieSettingsFlags::default();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return MagpieSettingsFlags::default();
    };
    MagpieSettingsFlags {
        claude_code_no_download: v
            .get("claudeCodeNoDownload")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        sign_in_link_only: v
            .get("signInLinkOnly")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
    }
}

pub fn has_magpie_cached_claude_binary() -> bool {
    let candidates = [
        home_dir()
            .join("Library")
            .join("Caches")
            .join("magpie")
            .join("claude-code"),
        home_dir().join(".cache").join("magpie").join("claude-code"),
    ];
    for dir in candidates {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                if e.path().join("claude").is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn is_live_claude_pid(pid: u32) -> bool {
    sys_fast::pid_command_line(pid).is_some_and(|cmd| {
        let trimmed = cmd.trim();
        !trimmed.is_empty()
            && (trimmed.contains("claude") || trimmed.contains(".local/share/claude/versions"))
    })
}

pub(crate) fn get_binding_active_claude_pids_with_snapshot(
    binding_id: &str,
    proc_snap: &[(u32, String)],
) -> Vec<u32> {
    let pid_dir = hub_root().join("runtime").join("pids").join(binding_id);
    let mut pids = Vec::new();
    if let Ok(entries) = fs::read_dir(&pid_dir) {
        for e in entries.flatten() {
            let path = e.path();
            let raw = fs::read_to_string(&path).unwrap_or_default();
            if let Ok(pid) = raw.trim().parse::<u32>() {
                let live = proc_snap
                    .iter()
                    .find(|(pp, _)| *pp == pid)
                    .map(|(_, cmd)| {
                        let t = cmd.trim();
                        !t.is_empty()
                            && (t.contains("claude") || t.contains(".local/share/claude/versions"))
                    })
                    .unwrap_or_else(|| is_live_claude_pid(pid));
                if live {
                    pids.push(pid);
                } else {
                    let _ = fs::remove_file(&path);
                }
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

pub fn get_binding_active_claude_pids(binding_id: &str) -> Vec<u32> {
    let snap = sys_fast::process_snapshot();
    get_binding_active_claude_pids_with_snapshot(binding_id, &snap)
}

pub fn terminate_magpie_binding_processes(binding_id: &str) -> Result<usize, String> {
    let snap = sys_fast::process_snapshot_fresh();
    let pids = get_binding_active_claude_pids_with_snapshot(binding_id, &snap);
    if !pids.is_empty() {
        sys_fast::terminate_pids_gracefully(&pids, Duration::from_millis(600));
    }
    let pid_dir = hub_root().join("runtime").join("pids").join(binding_id);
    if let Ok(entries) = fs::read_dir(&pid_dir) {
        for e in entries.flatten() {
            let _ = fs::remove_file(e.path());
        }
    }
    Ok(pids.len())
}

fn redact_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(mut u) = url::Url::parse(trimmed) {
        let _ = u.set_username("");
        let _ = u.set_password(None);
        return u.to_string().trim_end_matches('/').to_string();
    }
    trimmed.to_string()
}

/// Pure read-only status & drift inspector for Magpie unified `/model` bridge mode.
pub fn inspect_magpie_bridge_status(state: &AppState) -> MagpieBridgeStatus {
    let magpie_installed = magpie_binary_path().is_some();
    let magpie_port = crate::accounts::magpie_gateway_port().unwrap_or(3425);
    let magpie_running = is_port_listening(magpie_port);
    let prov = read_magpie_claude_provider_config();
    let flags = read_magpie_settings_flags();
    let magpie_cached_claude_exists = has_magpie_cached_claude_binary();
    let mut logins = read_magpie_claude_logins();
    // Auto-discover existing `~/.claude.json` + Keychain login even if Magpie hasn't recorded it in logins.json yet!
    if !prov.isolated && !logins.iter().any(|l| l.held) {
        if let Some(default_email) = read_default_claude_oauth_email() {
            let dir_hash = magpie_claude_dir_hash(&default_email);
            if !logins.iter().any(|l| l.email == default_email) {
                logins.insert(
                    0,
                    RawMagpieClaudeLogin {
                        email: default_email,
                        dir_hash,
                        plan: None,
                        held: true,
                        lapsed: false,
                        lapsed_reason: None,
                    },
                );
            }
        }
    }

    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let shim_active = fs::read_link(&cli_link)
        .ok()
        .map(|t| t == shim_bin_path())
        .unwrap_or(false);
    let default_is_magpie = state.default_account_id == "magpie";

    let node_map: HashMap<&str, &ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let binding_by_hash: HashMap<&str, &MagpieAccountBinding> = state
        .magpie_bindings
        .iter()
        .map(|b| (b.dir_hash.as_str(), b))
        .collect();

    // Build global IP / node / /24 subnet usage map across standalone official accounts,
    // Magpie bindings, and active hardware slots.
    let mut node_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut ip_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut subnet_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut record_claude_user = |nid: &str, key: String, label: String| {
        node_users
            .entry(nid.to_string())
            .or_default()
            .push((key.clone(), label.clone()));
        if let Some(ip) = node_map
            .get(nid)
            .and_then(|n| n.last_probe.as_ref())
            .and_then(|p| p.exit_ip.as_ref())
        {
            ip_users
                .entry(ip.clone())
                .or_default()
                .push((key.clone(), label.clone()));
            if let Some(sub) = crate::ip_checkers::ipv4_slash24(ip) {
                subnet_users.entry(sub).or_default().push((key, label));
            }
        }
    };
    for acc in &state.accounts {
        if acc.kind == AccountKind::Official {
            if let Some(nid) = &acc.node_id {
                record_claude_user(nid, acc.id.clone(), format!("独立账号 {}", acc.name));
            }
        }
    }
    for b in &state.magpie_bindings {
        if let Some(nid) = &b.node_id {
            record_claude_user(nid, b.id.clone(), format!("Magpie 账号 {}", mask_email(&b.email)));
        }
    }
    for s in &state.hardware_slots {
        if s.enabled {
            if let Some(nid) = &s.node_id {
                // Skip flagging conflict on the exact local Magpie binding this slot was upgraded from
                let key = s
                    .source_magpie_dir_hash
                    .as_ref()
                    .and_then(|h| {
                        state
                            .magpie_bindings
                            .iter()
                            .find(|mb| &mb.dir_hash == h)
                            .map(|mb| mb.id.clone())
                    })
                    .unwrap_or_else(|| s.id.clone());
                record_claude_user(nid, key, format!("硬件槽 {}", s.name));
            }
        }
    }

    // Cross-platform shared IP tracking (Antigravity / future OpenAI sharing the same node or exit IP is ALLOWED!)
    let mut other_provider_by_node: HashMap<String, Vec<String>> = HashMap::new();
    let mut other_provider_by_ip: HashMap<String, Vec<String>> = HashMap::new();
    for sa in &state.service_accounts {
        if sa.provider == ServiceProvider::Claude {
            continue;
        }
        if let Some(nid) = &sa.node_id {
            let tag = format!("{} · {}", sa.provider.label(), sa.name);
            other_provider_by_node
                .entry(nid.clone())
                .or_default()
                .push(tag.clone());
            if let Some(ip) = node_map
                .get(nid.as_str())
                .and_then(|n| n.last_probe.as_ref())
                .and_then(|p| p.exit_ip.as_ref())
            {
                other_provider_by_ip
                    .entry(ip.clone())
                    .or_default()
                    .push(tag);
            }
        }
    }

    let mut discovered: Vec<MagpieDiscoveredAccount> = Vec::new();
    let mut drift_items: Vec<String> = Vec::new();
    let mut unbound_count = 0usize;

    let accounts_root = magpie_config_dir().join("claude-accounts");

    for login in &logins {
        let effective_key = if login.held && !prov.isolated {
            HELD_DEFAULT_KEY.to_string()
        } else {
            login.dir_hash.clone()
        };
        let config_dir = if login.held && !prov.isolated {
            home_dir().join(".claude").to_string_lossy().to_string()
        } else {
            accounts_root
                .join(&login.dir_hash)
                .to_string_lossy()
                .to_string()
        };

        // Match binding by exact dir_hash first, fallback to held-default if held & not isolated
        let binding = binding_by_hash
            .get(login.dir_hash.as_str())
            .copied()
            .or_else(|| {
                if login.held && !prov.isolated {
                    binding_by_hash.get(HELD_DEFAULT_KEY).copied()
                } else {
                    None
                }
            });

        let node_id = binding.and_then(|b| b.node_id.clone());
        let node = node_id
            .as_deref()
            .and_then(|nid| node_map.get(nid).copied());
        let local_port = binding.and_then(|b| b.local_port);
        let port_listening = local_port.map(is_port_listening).unwrap_or(false);
        let active_claude_pids = binding
            .map(|b| get_binding_active_claude_pids(&b.id))
            .unwrap_or_default();

        // Check what proxy Magpie itself has configured for this account (used by egress.go)
        let magpie_effective_proxy = prov
            .account_proxies
            .get(&login.email)
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if !prov.proxy.is_empty() {
                    Some(prov.proxy.clone())
                } else {
                    None
                }
            });

        let expected_proxy = local_port.map(|p| format!("http://127.0.0.1:{p}"));
        let magpie_proxy_synced = match (&expected_proxy, &magpie_effective_proxy) {
            (Some(exp), Some(cur)) => cur.trim_end_matches('/') == exp.as_str(),
            _ => false,
        };

        // Compute IP conflicts (same-provider Claude only) & cross-platform sharing info
        let mut ip_conflict_with = Vec::new();
        let mut seen_conflict_ids: HashSet<String> = HashSet::new();
        let mut shared_with_other_providers = Vec::new();
        if let (Some(b), Some(nid)) = (binding, &node_id) {
            if let Some(list) = node_users.get(nid) {
                for (uid, uname) in list {
                    if uid != &b.id && seen_conflict_ids.insert(uid.clone()) && !ip_conflict_with.contains(uname) {
                        ip_conflict_with.push(uname.clone());
                    }
                }
            }
            if let Some(list) = other_provider_by_node.get(nid) {
                for tag in list {
                    if !shared_with_other_providers.contains(tag) {
                        shared_with_other_providers.push(tag.clone());
                    }
                }
            }
            if let Some(ip) = node
                .and_then(|n| n.last_probe.as_ref())
                .and_then(|p| p.exit_ip.as_ref())
            {
                if let Some(list) = ip_users.get(ip) {
                    for (uid, uname) in list {
                        if uid != &b.id && seen_conflict_ids.insert(uid.clone()) {
                            ip_conflict_with.push(format!("{uname} (同出口 IP {ip})"));
                        }
                    }
                }
                if let Some(sub) = crate::ip_checkers::ipv4_slash24(ip) {
                    if let Some(list) = subnet_users.get(&sub) {
                        for (uid, uname) in list {
                            if uid != &b.id && seen_conflict_ids.insert(uid.clone()) {
                                ip_conflict_with.push(format!("{uname} (同 /24 网段 {sub})"));
                            }
                        }
                    }
                }
                if let Some(list) = other_provider_by_ip.get(ip) {
                    for tag in list {
                        if !shared_with_other_providers.contains(tag) {
                            shared_with_other_providers.push(tag.clone());
                        }
                    }
                }
            }
        }

        let email_masked = mask_email(&login.email);
        let is_bound = node.is_some() && local_port.is_some();

        // Note: if isolated is true and login.held is true, Magpie treats this login as lapsed until re-signed-in
        let effective_lapsed = login.lapsed || (prov.isolated && login.held);
        let effective_lapsed_reason = login.lapsed_reason.clone().or_else(|| {
            if prov.isolated && login.held {
                Some("已开启独立目录隔离 (apart)，需在上方点「安全新增 Magpie 账号」在隔离目录中重新登录一次".to_string())
            } else {
                None
            }
        });

        if !is_bound && !effective_lapsed {
            unbound_count += 1;
            drift_items.push(format!(
                "Magpie 账号 {email_masked} 尚未绑定独享 IP 节点（垫片将自动拒绝其启动以防泄露）"
            ));
        } else if is_bound && !magpie_proxy_synced && !effective_lapsed {
            let cur_desc = magpie_effective_proxy
                .as_deref()
                .map(redact_proxy_url)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "未设置（将跟系统代理/Clash）".to_string());
            drift_items.push(format!(
                "账号 {email_masked} 在 Magpie 中的代理当前为「{cur_desc}」而非 {}（Claude 流量已被垫片强制接管，但建议一键同步防止 Magpie 自身探针漂移）",
                expected_proxy.as_deref().unwrap_or("")
            ));
        }

        discovered.push(MagpieDiscoveredAccount {
            dir_hash: effective_key,
            email_masked,
            config_dir,
            plan: login.plan.clone(),
            held: login.held,
            lapsed: effective_lapsed,
            lapsed_reason: effective_lapsed_reason,
            binding_id: binding.map(|b| b.id.clone()),
            node_id,
            node_name: node.map(|n| n.name.clone()),
            exit_ip: node
                .and_then(|n| n.last_probe.as_ref())
                .and_then(|p| p.exit_ip.clone()),
            local_port,
            port_listening,
            timezone: binding
                .and_then(|b| b.timezone.clone())
                .or_else(|| node.and_then(|n| n.last_probe.as_ref()).and_then(|p| p.timezone.clone())),
            magpie_proxy_synced,
            magpie_current_proxy: magpie_effective_proxy.as_deref().map(redact_proxy_url),
            active_claude_pids,
            ip_conflict_with,
            shared_with_other_providers,
        });
    }

    if magpie_installed {
        if !flags.claude_code_no_download {
            drift_items.push(
                "Magpie 未关闭自动下载私有 Claude Code（claudeCodeNoDownload=false）：若 ~/.local/bin/claude 暂时缺失可能绕过垫片".to_string(),
            );
        }
        if magpie_cached_claude_exists {
            drift_items.push(
                "检测到 Magpie 缓存目录中存在其自行下载的私有 claude 二进制，建议一键清理避免绕过垫片".to_string(),
            );
        }
        if !flags.sign_in_link_only {
            drift_items.push(
                "Magpie 未开启仅显示登录链接（signInLinkOnly=false）：在 Magpie 界面点登录时可能会拉起你的日常浏览器".to_string(),
            );
        }
        if prov.exists && !prov.enabled {
            drift_items.push(
                "Magpie 的 Claude Code 供应商当前为关闭状态，导致终端与 IDE / 第三方客户端的 /model 列表不显示官方 Claude 模型".to_string(),
            );
        }
    }

    // Active temporary sign-in slot status
    let now_unix = Utc::now().timestamp();
    let active_signin_slot = state.magpie_signin_slot.as_ref().and_then(|slot| {
        let remaining = slot.expires_at_unix - now_unix;
        if remaining <= 0 {
            return None;
        }
        let node_name = node_map
            .get(slot.node_id.as_str())
            .map(|n| n.name.clone())
            .unwrap_or_else(|| slot.node_id.clone());
        Some(MagpieSigninSlotStatus {
            node_id: slot.node_id.clone(),
            node_name,
            local_port: slot.local_port,
            port_listening: is_port_listening(slot.local_port),
            browser_mode: slot.browser_mode.clone(),
            timezone: slot.timezone.clone(),
            remaining_secs: remaining,
        })
    });

    let drift_count = drift_items.len();

    MagpieBridgeStatus {
        magpie_installed,
        magpie_running,
        claude_provider_enabled: prov.exists && prov.enabled,
        claude_isolated: prov.isolated,
        claude_code_no_download: flags.claude_code_no_download,
        magpie_cached_claude_exists,
        sign_in_link_only: flags.sign_in_link_only,
        shim_active,
        default_is_magpie,
        auto_guard_enabled: state.magpie_auto_guard,
        active_signin_slot,
        accounts: discovered,
        drift_items,
        unbound_count,
        drift_count,
        checked_at: Utc::now().to_rfc3339(),
    }
}

fn run_magpie_cli(args: &[&str]) -> Result<String, String> {
    let bin = magpie_binary_path().ok_or_else(|| "未检测到 Magpie 安装（/Applications/magpie.app）".to_string())?;
    let out = Command::new(&bin)
        .args(args)
        .output()
        .map_err(|e| format!("执行 magpie {} 失败: {e}", args.join(" ")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(format!(
            "magpie {} 执行失败: {}{}",
            args.join(" "),
            err,
            stdout
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_unsupported_magpie_subcommand_err(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("unknown \"auto\"")
        || lower.contains("unknown command")
        || lower.contains("no setting ")
        || lower.contains("usage: magpie claude-code")
}

/// Atomically persist a boolean flag into Magpie's `settings.json`, preserving all existing keys.
/// Used as a compatibility fallback when the installed Magpie CLI version does not expose
/// `magpie claude-code auto off` (or `magpie settings set signInLinkOnly on`).
fn set_magpie_settings_bool_at(settings_path: &Path, key: &str, value: bool) -> Result<(), String> {
    let mut doc = if settings_path.is_file() {
        let raw = fs::read_to_string(settings_path)
            .map_err(|e| format!("读取 Magpie settings.json 失败: {e}"))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Value::Object(Map::new())
        } else {
            let parsed: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("解析 Magpie settings.json 失败: {e}"))?;
            if !parsed.is_object() {
                return Err("Magpie settings.json 根节点不是 JSON 对象".to_string());
            }
            parsed
        }
    } else {
        Value::Object(Map::new())
    };
    if let Value::Object(ref mut map) = doc {
        map.insert(key.to_string(), json!(value));
    }
    let bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("序列化 Magpie settings.json 失败: {e}"))?;
    atomic_write(settings_path, &bytes, 0o600)
}

fn disable_magpie_claude_auto_download() -> Result<(), String> {
    match run_magpie_cli(&["claude-code", "auto", "off"]) {
        Ok(_) => Ok(()),
        Err(err) if is_unsupported_magpie_subcommand_err(&err) => {
            // Older/newer Magpie builds without `claude-code auto` only download on explicit
            // `claude-code install`; write `claudeCodeNoDownload: true` directly so settings stay
            // forward-compatible without emitting spurious startup warnings.
            set_magpie_settings_bool_at(
                &magpie_config_dir().join("settings.json"),
                "claudeCodeNoDownload",
                true,
            )
        }
        Err(err) => Err(err),
    }
}

fn enable_magpie_signin_link_only() -> Result<(), String> {
    match run_magpie_cli(&["settings", "set", "signInLinkOnly", "on"]) {
        Ok(_) => Ok(()),
        Err(err) if is_unsupported_magpie_subcommand_err(&err) => set_magpie_settings_bool_at(
            &magpie_config_dir().join("settings.json"),
            "signInLinkOnly",
            true,
        ),
        Err(err) => Err(err),
    }
}

/// Atomically sync ONLY `claude` provider's `proxy` & `accountProxies` (and optionally `isolated: true`)
/// in `~/.config/magpie/providers.json`.
/// Preserves every other provider (OpenAI, DeepSeek, etc.) and every other field intact!
pub fn sync_magpie_providers_proxies_at(
    providers_path: &Path,
    state: &AppState,
    enforce_isolated: bool,
) -> Result<usize, String> {
    if !providers_path.is_file() {
        return Err(format!(
            "未找到 Magpie 供应商配置文件 {}",
            providers_path.display()
        ));
    }

    let raw = fs::read_to_string(providers_path)
        .map_err(|e| format!("读取 Magpie providers.json 失败: {e}"))?;
    let mut doc: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("解析 Magpie providers.json 失败: {e}"))?;

    // One-time safety backup before first modification
    let bak_path = providers_path.with_extension("json.cph-bak");
    if !bak_path.exists() {
        let _ = atomic_write(&bak_path, raw.as_bytes(), 0o600);
    }

    let node_ids: std::collections::HashSet<&str> =
        state.nodes.iter().map(|n| n.id.as_str()).collect();

    let mut account_proxies = Map::new();

    for b in &state.magpie_bindings {
        let Some(nid) = b.node_id.as_deref() else {
            continue;
        };
        if !node_ids.contains(nid) {
            continue;
        }
        let Some(port) = b.local_port else {
            continue;
        };
        let proxy_url = format!("http://127.0.0.1:{port}");
        if b.email != HELD_DEFAULT_EMAIL && !b.email.trim().is_empty() {
            account_proxies.insert(b.email.trim().to_ascii_lowercase(), json!(proxy_url));
        }
    }

    let providers = doc
        .get_mut("providers")
        .and_then(|v| v.as_array_mut())
        .ok_or_else(|| "Magpie providers.json 缺少 providers 数组".to_string())?;

    let mut claude_entry = providers
        .iter_mut()
        .find(|p| p.get("id").and_then(|x| x.as_str()) == Some("claude"));

    if claude_entry.is_none() {
        providers.push(json!({ "id": "claude", "name": "" }));
        claude_entry = providers.last_mut();
    }

    let synced_count = account_proxies.len();
    if let Some(Value::Object(map)) = claude_entry {
        if enforce_isolated {
            map.insert("isolated".to_string(), json!(true));
        }
        // Default proxy is ALWAYS the dead port 9: any login without its own `accountProxies` entry
        // (unbound / node deleted / held without known email) fails closed instead of borrowing
        // another account's IP, Clash (7897) or a direct connection.
        map.insert("proxy".to_string(), json!("http://127.0.0.1:9"));
        if account_proxies.is_empty() {
            map.remove("accountProxies");
        } else {
            map.insert("accountProxies".to_string(), Value::Object(account_proxies));
        }
    }

    let bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("序列化 Magpie providers.json 失败: {e}"))?;
    atomic_write(providers_path, &bytes, 0o600)?;

    Ok(synced_count)
}

pub fn sync_magpie_providers_proxies(state: &AppState) -> Result<ActionFeedback, String> {
    let path = magpie_config_dir().join("providers.json");
    let count = sync_magpie_providers_proxies_at(&path, state, false)?;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已将 {count} 个 Magpie 账号代理端口同步至 Magpie 配置"),
        detail: Some(
            "同时垫片层仍按目录强制覆写出口端口，即使 Magpie 后续改回配置也不会发生泄露。".into(),
        ),
    })
}

/// Explicit 1-click user action to harden Magpie & enable unified `/model` coexistence safely.
pub fn harden_magpie_for_bridge(state: &AppState) -> Result<ActionFeedback, String> {
    if magpie_binary_path().is_none() {
        return Err("本机未检测到 /Applications/magpie.app".to_string());
    }
    let flags = read_magpie_settings_flags();
    let mut actions = Vec::new();

    // 1. Disable Magpie auto-downloading private Claude Code binary (prevents shim bypass!)
    if !flags.claude_code_no_download {
        disable_magpie_claude_auto_download()?;
    }
    actions.push("关闭 Magpie 自动下载私有 claude");

    // 2. Remove any already-cached private Claude Code binary in Magpie cache
    if has_magpie_cached_claude_binary() {
        let _ = run_magpie_cli(&["claude-code", "remove"]);
        actions.push("清理 Magpie 缓存的私有 claude");
    }

    // 3. Force signInLinkOnly=on so Magpie GUI/CLI never auto-opens daily browser
    if !flags.sign_in_link_only {
        enable_magpie_signin_link_only()?;
    }
    actions.push("禁止 Magpie 自动拉起日常浏览器登录");

    // 4. Re-enable Claude provider so `/model` shows BOTH official Claude & third-party providers!
    //    NOTE: Deliberately do NOT force `apart claude on` so any already-logged-in `~/.claude` (held)
    //    account is automatically discovered and reused with ZERO re-login risk!
    let prov = read_magpie_claude_provider_config();
    if prov.exists && !prov.enabled {
        let _ = run_magpie_cli(&["provider", "on", "claude"]);
        actions.push("开启 /model 统一展示官方 Claude 与第三方模型");
    }

    // 5. Sync bound sing-box ports into Magpie providers.json (preserving existing `isolated` flag!)
    let providers_path = magpie_config_dir().join("providers.json");
    if providers_path.is_file() {
        sync_magpie_providers_proxies_at(&providers_path, state, false)?;
        actions.push("同步独享端口到 Magpie");
    }

    Ok(ActionFeedback {
        ok: true,
        message: "已完成 Magpie 统一 /model 防泄露加固（保留现有已登录账号，免重登）！".to_string(),
        detail: Some(actions.join(" · ")),
    })
}

/// Auto-reconcile drifted Magpie settings using an already-inspected status (zero duplicate inspection!).
pub fn reconcile_magpie_drift_from_status(
    state: &AppState,
    status: &MagpieBridgeStatus,
) -> Vec<String> {
    if !state.magpie_auto_guard || !status.magpie_installed {
        return Vec::new();
    }
    let mut repaired = Vec::new();

    if !status.claude_code_no_download {
        if disable_magpie_claude_auto_download().is_ok() {
            repaired.push("重新锁定 Magpie 禁止下载私有 claude".to_string());
        }
    }
    if status.magpie_cached_claude_exists {
        if run_magpie_cli(&["claude-code", "remove"]).is_ok() {
            repaired.push("清理 Magpie 新缓存的私有 claude".to_string());
        }
    }
    if !status.sign_in_link_only {
        if enable_magpie_signin_link_only().is_ok() {
            repaired.push("重新锁定 signInLinkOnly=on".to_string());
        }
    }

    let any_proxy_unsynced = status
        .accounts
        .iter()
        .any(|a| a.node_id.is_some() && !a.lapsed && !a.magpie_proxy_synced);
    if any_proxy_unsynced {
        let providers_path = magpie_config_dir().join("providers.json");
        if providers_path.is_file()
            && sync_magpie_providers_proxies_at(&providers_path, state, false).is_ok()
        {
            repaired.push("覆写修复 Magpie 账号代理配置漂移".to_string());
        }
    }

    repaired
}

/// Auto-reconcile drifted Magpie settings ONLY when user opted into `state.magpie_auto_guard == true`.
/// Deliberately never flips `isolated` (`apart`) so existing held accounts never get forced to re-login.
pub fn reconcile_magpie_drift_if_enabled(state: &AppState) -> Vec<String> {
    if !state.magpie_auto_guard || magpie_binary_path().is_none() {
        return Vec::new();
    }
    let status = inspect_magpie_bridge_status(state);
    reconcile_magpie_drift_from_status(state, &status)
}

/// Always-on (toggle-independent) Magpie repairs that never touch accounts or providers.json:
/// no private claude download, no cached private claude, sign-in link only. No-op when Magpie is
/// not installed. Returns warnings for repairs that failed.
pub fn enforce_magpie_safe_settings() -> Vec<String> {
    if magpie_binary_path().is_none() {
        return Vec::new();
    }
    let flags = read_magpie_settings_flags();
    let mut warnings = Vec::new();
    if !flags.claude_code_no_download {
        if let Err(e) = disable_magpie_claude_auto_download() {
            warnings.push(format!("无法关闭 Magpie 自动下载私有 claude：{e}"));
        }
    }
    if has_magpie_cached_claude_binary() {
        if let Err(e) = run_magpie_cli(&["claude-code", "remove"]) {
            warnings.push(format!("无法清理 Magpie 缓存的私有 claude：{e}"));
        }
    }
    if !flags.sign_in_link_only {
        if let Err(e) = enable_magpie_signin_link_only() {
            warnings.push(format!("无法锁定 Magpie signInLinkOnly=on：{e}"));
        }
    }
    warnings
}

/// Kill the isolated sign-in Chrome of this slot (exact `--user-data-dir=<slot dir>` match only).
/// Pid files the shim's sign-in branch writes for the sign-in `claude` CLI (one slot at a time).
fn signin_pids_dir() -> PathBuf {
    hub_root().join("runtime").join("pids").join("signin")
}

/// Kill the sign-in `claude` CLI processes recorded by the shim (only pids still running a claude).
fn kill_signin_cli_processes() {
    let dir = signin_pids_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let me = std::process::id();
    for e in entries.flatten() {
        let Some(pid) = fs::read_to_string(e.path())
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
        else {
            continue;
        };
        if pid != me && is_live_claude_pid(pid) {
            let _ = sys_fast::send_signal(pid, sys_fast::SIGTERM);
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

pub fn kill_signin_slot_browser(slot: &MagpieSigninSlot) {
    kill_signin_cli_processes();
    let dir = slot.chrome_profile_dir.trim();
    if dir.is_empty() {
        return;
    }
    let needle = format!("--user-data-dir={dir}");
    let me = std::process::id();
    let pids: Vec<u32> = sys_fast::process_snapshot_fresh()
        .into_iter()
        .filter(|(pid, cmd)| *pid != me && cmd.contains(&needle))
        .map(|(pid, _)| pid)
        .collect();
    if pids.is_empty() {
        return;
    }
    sys_fast::terminate_pids_gracefully(&pids, Duration::from_millis(800));
}

/// If a safe sign-in slot is active and a brand-new unbound isolated account appeared in Magpie's
/// `logins.json`, automatically bind it to the slot's IP node & port and clear the temporary slot!
pub fn try_auto_bind_completed_signin(state: &mut AppState) -> Option<String> {
    let slot = state.magpie_signin_slot.clone()?;
    let now = Utc::now().timestamp();
    if slot.expires_at_unix <= now {
        kill_signin_slot_browser(&slot);
        state.magpie_signin_slot = None;
        return None;
    }

    let logins = read_magpie_claude_logins();

    // Find a newly signed-in isolated account (not held, not lapsed) that has no node binding yet.
    // Logins that already existed when the slot was created are never auto-bound to this slot.
    let newly_ready = logins.into_iter().find(|l| {
        if l.held || l.lapsed || slot.preexisting_login_hashes.contains(&l.dir_hash) {
            return false;
        }
        match state.magpie_bindings.iter().find(|b| b.dir_hash == l.dir_hash) {
            None => true,
            Some(existing) => existing.node_id.is_none(),
        }
    })?;

    let email_masked = mask_email(&newly_ready.email);
    if let Some(existing) = state
        .magpie_bindings
        .iter_mut()
        .find(|b| b.dir_hash == newly_ready.dir_hash)
    {
        existing.email = newly_ready.email.clone();
        existing.label = email_masked.clone();
        existing.node_id = Some(slot.node_id.clone());
        existing.local_port = Some(slot.local_port);
        existing.timezone = Some(slot.timezone.clone());
    } else {
        state.magpie_bindings.push(MagpieAccountBinding {
            id: format!("mb-{}", Uuid::new_v4()),
            email: newly_ready.email.clone(),
            dir_hash: newly_ready.dir_hash.clone(),
            label: email_masked.clone(),
            node_id: Some(slot.node_id.clone()),
            local_port: Some(slot.local_port),
            timezone: Some(slot.timezone.clone()),
            created_at: Utc::now().to_rfc3339(),
        });
    }
    state.magpie_signin_slot = None;
    cancel_magpie_signin_hidden_session();
    // Clear any stale pending OAuth URL from a previous attempt so the background banner never
    // shows an outdated link behind the sign-in modal.
    crate::accounts::clear_pending_login_url();
    Some(email_masked)
}

/// Prepare a 10-minute authorized sign-in slot and launch `magpie accounts add claude`
/// inside macOS `sandbox-exec` (denying `/usr/bin/open` so Magpie can NEVER open the daily browser!).
pub fn prepare_and_launch_magpie_signin(
    state: &mut AppState,
    node_id: &str,
    _browser_mode: BrowserMode,
    timezone: Option<String>,
) -> Result<MagpieSigninSlot, String> {
    if magpie_binary_path().is_none() {
        return Err("未检测到 Magpie 安装（/Applications/magpie.app）".to_string());
    }

    let node = state
        .nodes
        .iter()
        .find(|n| n.id == node_id)
        .cloned()
        .ok_or_else(|| "未找到目标代理节点".to_string())?;

    // Safety check: refuse restricted country nodes (CN/HK/etc.)
    if let Some(ref probe) = node.last_probe {
        if let Some(ref cc) = probe.country {
            if let Some(name) = crate::singbox::restricted_region_name(cc) {
                return Err(format!(
                    "安全拦截：节点「{}」出口位于受限地区（{name}），禁止用于登录 Claude 账号！",
                    node.name
                ));
            }
        }
    }

    ensure_hub_dirs()?;

    // Ensure signInLinkOnly=on & claudeCodeNoDownload=on BEFORE starting login.
    // Deliberately keep `isolated` as-is so an already-logged-in `~/.claude` (held) account stays active!
    // Magpie automatically stores every additional account in `~/.config/magpie/claude-accounts/<16hex>`.
    // Skip redundant CLI invocations when `settings.json` already enforces both flags.
    let flags = read_magpie_settings_flags();
    if !flags.claude_code_no_download {
        let _ = disable_magpie_claude_auto_download();
    }
    // Must succeed: otherwise Magpie may auto-open the daily browser for the OAuth link.
    if !flags.sign_in_link_only {
        enable_magpie_signin_link_only()
            .map_err(|e| format!("无法锁定 Magpie signInLinkOnly=on，已拒绝发起登录: {e}"))?;
    }

    let port = allocate_port(state)?;
    let tz = timezone
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| node.last_probe.as_ref().and_then(|p| p.timezone.clone()))
        .unwrap_or_else(|| "America/Los_Angeles".to_string());

    let chrome_dir = hub_root()
        .join("runtime")
        .join("magpie-signin-chrome")
        .join(Uuid::new_v4().simple().to_string());
    fs::create_dir_all(&chrome_dir)
        .map_err(|e| format!("创建登录隔离浏览器目录失败: {e}"))?;
    let _ = fs::set_permissions(&chrome_dir, fs::Permissions::from_mode(0o700));
    seed_hardened_chrome_profile(&chrome_dir)?;

    let slot = MagpieSigninSlot {
        node_id: node.id.clone(),
        local_port: port,
        // Claude login strictly uses fingerprint-browser copy-URL mode.
        browser_mode: BrowserMode::CopyUrl,
        timezone: tz,
        chrome_profile_dir: chrome_dir.to_string_lossy().to_string(),
        expires_at_unix: Utc::now().timestamp() + 600,
        preexisting_login_hashes: read_magpie_claude_logins()
            .into_iter()
            .map(|l| l.dir_hash)
            .collect(),
    };

    // Every check passed. Replacing a pending sign-in: close its browser and CLI first, or the old
    // window keeps using a port that may later carry another account.
    if let Some(old) = state.magpie_signin_slot.take() {
        kill_signin_slot_browser(&old);
    }
    // Fresh slot: forget pid files of any earlier sign-in (avoids killing a reused pid later).
    let _ = fs::remove_dir_all(signin_pids_dir());
    state.magpie_signin_slot = Some(slot.clone());

    Ok(slot)
}

fn sbpl_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Same rule as the shim: DNS is only allowed when Magpie's gateway URL uses the `localhost` name.
fn magpie_gateway_uses_localhost_name() -> bool {
    fs::read_to_string(home_dir().join(".claude").join("settings.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| {
            v.pointer("/env/ANTHROPIC_BASE_URL")
                .and_then(|x| x.as_str())
                .map(|s| s.contains("://localhost"))
        })
        .unwrap_or(false)
}

/// L1 profile for the Magpie sign-in Terminal. Same rules as the shim's `build_sandbox_profile`
/// (accounts.rs) plus the shared extra denies; ports in KNOWN_LOCAL_PROXY_PORTS are never allowed.
fn build_signin_sandbox_profile(
    port: u16,
    gateway: Option<u16>,
    gateway_dns: bool,
    hub: &Path,
    home: &Path,
) -> Result<String, String> {
    let known = crate::guard_spec::KNOWN_LOCAL_PROXY_PORTS;
    if port == 0 || known.contains(&port) {
        return Err(format!(
            "安全拦截：登录通道端口 {port} 属于本机常见代理端口或非法端口，已拒绝发起登录。"
        ));
    }
    let gateway = gateway.filter(|gw| *gw != 0 && *gw != port && !known.contains(gw));
    let mut p = String::from("(version 1)(allow default)");
    p.push_str("(deny process-exec (literal \"/usr/bin/open\") (literal \"/usr/bin/osascript\") (literal \"/bin/launchctl\") (literal \"/usr/bin/automator\") (literal \"/usr/bin/shortcuts\"))");
    p.push_str("(deny appleevent-send)");
    p.push_str("(deny network-outbound)");
    p.push_str("(allow network-outbound (remote unix-socket))");
    if !(gateway.is_some() && gateway_dns) {
        p.push_str("(deny network-outbound (literal \"/private/var/run/mDNSResponder\"))");
    }
    p.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))"));
    if let Some(gw) = gateway {
        p.push_str(&format!("(allow network-outbound (remote ip \"localhost:{gw}\"))"));
    }
    // Emit rules for both the logical path and (when symlinked) its canonical vnode path so SBPL
    // protects both the symlink itself and its resolved target (e.g. /tmp -> /private/tmp).
    let home_raw = home.to_string_lossy().trim_end_matches('/').to_string();
    let hub_raw = hub.to_string_lossy().trim_end_matches('/').to_string();
    if home_raw.contains('"') {
        return Err("安全拦截：HOME 路径含双引号，无法生成登录沙箱规则。".into());
    }
    let home_canon = fs::canonicalize(home)
        .map(|x| x.to_string_lossy().trim_end_matches('/').to_string())
        .unwrap_or_else(|_| home_raw.clone());
    let hub_canon = fs::canonicalize(hub)
        .map(|x| x.to_string_lossy().trim_end_matches('/').to_string())
        .unwrap_or_else(|_| hub_raw.clone());

    let mut pairs = vec![(hub_raw.clone(), home_raw.clone())];
    if hub_canon != hub_raw || home_canon != home_raw {
        pairs.push((hub_canon, home_canon));
    }
    for (hub_v, home_v) in pairs {
        let home_re: String = home_v
            .chars()
            .flat_map(|c| {
                let special = "[]\\.*^$+?(){}|".contains(c);
                special.then_some('\\').into_iter().chain(std::iter::once(c))
            })
            .collect();
        let hub_e = sbpl_escape(&hub_v);
        let home_e = sbpl_escape(&home_v);
        p.push_str(&format!(
            "(deny file-write* (subpath \"{hub_e}/bin\") (subpath \"{hub_e}/runtime/profiles\") (subpath \"{hub_e}/runtime/enforced\") (subpath \"{hub_e}/runtime/magpie-bindings\") (literal \"{hub_e}/runtime/magpie-signin.env\") (literal \"{hub_e}/runtime/split.env\") (subpath \"{hub_e}/sing-box\") (literal \"{hub_e}/state.json\") (subpath \"{hub_e}/guard-staging\") (subpath \"{home_e}/Library/LaunchAgents\") (literal \"{home_e}/.local/bin/claude\") (literal \"{home_e}/.local/bin/agy\") (subpath \"{hub_e}/backups\") (literal \"{hub_e}/runtime/default-account\") (subpath \"{hub_e}/runtime/open-shim\") (subpath \"{hub_e}/runtime/magpie-open-shim\") (subpath \"{hub_e}/runtime/magpie-signin-open-shim\"))"
        ));
        p.push_str(&format!(
            "(deny file-write* (regex #\"^{home_re}/\\.[^/]+/extensions(/anthropic\\.claude-code[^/]*(/.*)?)?$\"))"
        ));
        // Nor by renaming ~/.<ide> (or its extensions dir) and putting a fresh copy there.
        for entry in fs::read_dir(&home_v).into_iter().flatten().flatten() {
            let has_claude = entry.file_name().to_string_lossy().starts_with('.')
                && fs::read_dir(entry.path().join("extensions")).is_ok_and(|exts| {
                    exts.flatten().any(|x| {
                        x.file_name()
                            .to_string_lossy()
                            .starts_with("anthropic.claude-code")
                    })
                });
            if has_claude {
                let dot = sbpl_escape(&entry.path().to_string_lossy());
                p.push_str(&format!(
                    "(deny file-write* (literal \"{dot}\") (literal \"{dot}/extensions\"))"
                ));
            }
        }
        p.push_str(&format!(
            "(deny file-write* (literal \"{hub_e}\") (literal \"{hub_e}/runtime\") (literal \"{home_e}\") (literal \"{home_e}/Library\") (literal \"{home_e}/Library/Application Support\") (literal \"{home_e}/.local\") (literal \"{home_e}/.local/bin\"))"
        ));
    }
    p.push_str("(deny lsopen)");
    p.push_str("(deny network-outbound (remote unix-socket (path-regex #\"/SingletonSocket$\")))");
    p.push_str("(deny network-outbound (remote unix-socket (path-regex #\"/[^/]*(docker|podman)[^/]*\\.sock$\")))");
    p.push_str("(deny network-outbound (remote unix-socket (path-regex #\"/\\.(lima|colima|orbstack)/\")))");
    p.push_str("(deny network-outbound (remote unix-socket (path-regex #\"/[^/]*mihomo[^/]*\\.sock$\")))");
    Ok(p)
}

/// Spawn Terminal running sandboxed `magpie accounts add claude` (after sing-box & shim scripts are synced!).
pub fn spawn_magpie_signin_terminal(slot: &MagpieSigninSlot, node_name: &str) -> Result<(), String> {
    let magpie_bin = magpie_binary_path()
        .ok_or_else(|| "未检测到 Magpie 安装（/Applications/magpie.app）".to_string())?;
    let magpie_q = format!(
        "'{}'",
        magpie_bin.to_string_lossy().replace('\'', "'\\''")
    );
    let node_q = format!("'{}'", node_name.replace('\'', "'\\''"));
    let port = slot.local_port;
    // L1 sandbox for the whole `magpie accounts add` process tree: only this slot's sing-box port and
    // Magpie's own loopback gateway are reachable; osascript/open/launchctl browser escapes denied.
    let profile = build_signin_sandbox_profile(
        port,
        crate::accounts::magpie_gateway_port(),
        magpie_gateway_uses_localhost_name(),
        &hub_root(),
        &home_dir(),
    )?;
    let profile_q = format!("'{}'", profile.replace('\'', "'\\''"));

    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
proxy="http://127.0.0.1:{port}"
export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
export NO_PROXY="localhost,127.0.0.1,::1" no_proxy="localhost,127.0.0.1,::1"
export CC_SANDBOX_PORT="{port}"
printf '============================================================\n'
printf '  Isola · Magpie 安全登录通道（10 分钟有效）\n'
printf '  绑定节点：%s  |  专属端口：127.0.0.1:%s\n' {node_q} {port}
printf '  安全防护：内核沙箱仅放行专属端口 · 隔离 Chrome 强制走专属 IP\n'
printf '============================================================\n\n'
printf '正在启动 magpie accounts add claude...\n'
printf '提示：若下方提示 "Sign in anyway? [y/N]"，输入 y 并回车；随后隔离浏览器将自动经专属 IP 弹出。\n\n'
/usr/bin/sandbox-exec -p {profile_q} \
  {magpie_q} accounts add claude
"#,
    );

    let script_path = hub_root().join("runtime").join("magpie-safe-signin.sh");
    atomic_write(&script_path, script.as_bytes(), 0o700)?;
    let cmd = format!("'{}'", script_path.to_string_lossy().replace('\'', "'\\''"));
    run_terminal_script_safely(&cmd)
}

const MAGPIE_SIGNIN_SESSION_MAX_AGE_SECS: u64 = 600;

struct ActiveMagpieSigninSession {
    node_name: String,
    created_at: Instant,
    child: Child,
    stdin: Option<ChildStdin>,
    output_rx: mpsc::Receiver<String>,
}

static MAGPIE_SIGNIN_SESSION: OnceLock<Mutex<Option<ActiveMagpieSigninSession>>> = OnceLock::new();

fn magpie_signin_session_slot() -> &'static Mutex<Option<ActiveMagpieSigninSession>> {
    MAGPIE_SIGNIN_SESSION.get_or_init(|| Mutex::new(None))
}

fn teardown_magpie_signin_session(mut sess: ActiveMagpieSigninSession) {
    drop(sess.stdin.take());
    let _ = sess.child.kill();
    let _ = sess.child.wait();
}

pub fn cancel_magpie_signin_hidden_session() {
    let removed = magpie_signin_session_slot()
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(sess) = removed {
        teardown_magpie_signin_session(sess);
    }
}

/// Start a hidden, L1-sandboxed `magpie accounts add claude` process in the background (ZERO
/// Terminal.app popup!). Automatically answers `Sign in anyway? [y/N]`, captures the official
/// Claude OAuth authorization URL for pasting into a fingerprint browser, and keeps the process
/// alive waiting for `submit_magpie_signin_callback` (or direct localhost callback completion).
pub fn start_magpie_signin_hidden_session(
    slot: &MagpieSigninSlot,
    node_name: &str,
) -> Result<MagpieSigninSessionInfo, String> {
    let magpie_bin = magpie_binary_path()
        .ok_or_else(|| "未检测到 Magpie 安装（/Applications/magpie.app）".to_string())?;
    let port = slot.local_port;
    let profile = build_signin_sandbox_profile(
        port,
        crate::accounts::magpie_gateway_port(),
        magpie_gateway_uses_localhost_name(),
        &hub_root(),
        &home_dir(),
    )?;

    cancel_magpie_signin_hidden_session();
    // Clear any stale pending OAuth URL from a previous attempt so the background banner never
    // shows an outdated link behind the sign-in modal.
    crate::accounts::clear_pending_login_url();

    let home = home_dir();
    let path_env = format!(
        "{}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        home.to_string_lossy().trim_end_matches('/')
    );
    let proxy = format!("http://127.0.0.1:{port}");

    let mut child = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &profile])
        .arg(&magpie_bin)
        .args(["accounts", "add", "claude"])
        .env("HOME", &home)
        .env("PATH", &path_env)
        .env("HTTP_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("ALL_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env("https_proxy", &proxy)
        .env("all_proxy", &proxy)
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("no_proxy", "localhost,127.0.0.1,::1")
        .env("CC_SANDBOX_PORT", port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("后台启动 Magpie 安全登录进程失败: {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "无法打开 Magpie 登录进程标准输入".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法打开 Magpie 登录进程标准输出".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "无法打开 Magpie 登录进程标准错误".to_string())?;

    if let Err(e) = stdin.write_all(b"y\n").and_then(|_| stdin.flush()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("向后台 Magpie 发送登录确认失败: {e}"));
    }

    let (tx, rx) = mpsc::channel::<String>();
    let spawn_reader = |mut pipe: Box<dyn Read + Send>, sender: mpsc::Sender<String>| {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let s = String::from_utf8_lossy(&buf[..n]).to_string();
                        if sender.send(s).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    };
    spawn_reader(Box::new(stdout), tx.clone());
    spawn_reader(Box::new(stderr), tx);

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut collected = String::new();
    let mut found_url: Option<String> = None;
    let mut url_found_at: Option<Instant> = None;

    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(chunk) => {
                collected.push_str(&chunk);
                if found_url.is_none() {
                    if let Some(u) = crate::hardware_slots::extract_oauth_authorize_url(&collected)
                    {
                        found_url = Some(u);
                        url_found_at = Some(Instant::now());
                    }
                }
                if found_url.is_some()
                    && (collected.contains("press Enter")
                        || collected.contains("paste its whole address"))
                {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if found_url.is_none() {
                    if let Some(pending) = crate::accounts::read_pending_login_url() {
                        if pending.account_id == "magpie-signin"
                            && pending.url.starts_with("https://")
                        {
                            found_url = Some(pending.url);
                            url_found_at = Some(Instant::now());
                            crate::accounts::clear_pending_login_url();
                        }
                    }
                }
                if let Some(t) = url_found_at {
                    if t.elapsed() >= Duration::from_millis(500) {
                        break;
                    }
                }
                if let Ok(Some(st)) = child.try_wait() {
                    let clean = crate::hardware_slots::strip_ansi_escapes(&collected)
                        .trim()
                        .to_string();
                    return Err(format!(
                        "后台 Magpie 登录进程提前退出 ({st})：{}",
                        if clean.is_empty() { "无输出" } else { &clean }
                    ));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let Some(oauth_url) = found_url else {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        let clean = crate::hardware_slots::strip_ansi_escapes(&collected)
            .trim()
            .to_string();
        return Err(format!(
            "15 秒内未能从 Magpie 获取官方 OAuth 登录链接：{}",
            if clean.is_empty() { "进程无输出" } else { &clean }
        ));
    };

    let sess = ActiveMagpieSigninSession {
        node_name: node_name.to_string(),
        created_at: Instant::now(),
        child,
        stdin: Some(stdin),
        output_rx: rx,
    };
    if let Ok(mut guard) = magpie_signin_session_slot().lock() {
        if let Some(old) = guard.replace(sess) {
            teardown_magpie_signin_session(old);
        }
    } else {
        teardown_magpie_signin_session(sess);
        return Err("内部状态锁异常，无法保存 Magpie 登录会话".to_string());
    }

    // Consume any matching `magpie-signin` pending-login file so the link isn't duplicated behind
    // the in-app modal.
    if crate::accounts::read_pending_login_url()
        .is_some_and(|p| p.account_id == "magpie-signin")
    {
        crate::accounts::clear_pending_login_url();
    }

    Ok(MagpieSigninSessionInfo {
        node_id: slot.node_id.clone(),
        node_name: node_name.to_string(),
        local_port: slot.local_port,
        oauth_url,
        created_at_unix: Utc::now().timestamp(),
    })
}

/// Submit the OAuth callback URL (e.g. `http://localhost:xxxxx/callback?code=...&state=...`)
/// or authorization code back to the hidden background `magpie accounts add claude` session.
pub fn submit_magpie_signin_callback(raw_input: &str) -> Result<ActionFeedback, String> {
    let cleaned: String = raw_input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("");
    if cleaned.is_empty() {
        return Err("请粘贴指纹浏览器授权完成后跳转的完整回调链接（或授权码）。".to_string());
    }

    let mut sess = {
        let mut guard = magpie_signin_session_slot()
            .lock()
            .map_err(|_| "Magpie 登录会话锁异常".to_string())?;
        let taken = guard.take().ok_or_else(|| {
            "当前登录会话已过期或已关闭，请点击「重新生成」后再试。".to_string()
        })?;
        if taken.created_at.elapsed().as_secs() >= MAGPIE_SIGNIN_SESSION_MAX_AGE_SECS {
            teardown_magpie_signin_session(taken);
            return Err("当前登录会话已超过 10 分钟有效期，请重新发起登录。".to_string());
        }
        taken
    };

    // If the user's local fingerprint browser already hit Magpie's localhost callback directly
    // and magpie exited cleanly, treat it as success immediately!
    if let Ok(Some(status)) = sess.child.try_wait() {
        let mut tail = String::new();
        while let Ok(chunk) = sess.output_rx.try_recv() {
            tail.push_str(&chunk);
        }
        let node_name = sess.node_name.clone();
        drop(sess.stdin.take());
        if status.success() {
            return Ok(ActionFeedback {
                ok: true,
                message: format!("已通过节点「{node_name}」完成 Magpie OAuth 登录 ✓"),
                detail: None,
            });
        }
        let clean = crate::hardware_slots::strip_ansi_escapes(&tail)
            .trim()
            .to_string();
        return Err(format!(
            "后台登录会话已提前结束 ({status})：{}",
            if clean.is_empty() { "请重新生成链接后再试" } else { &clean }
        ));
    }

    while sess.output_rx.try_recv().is_ok() {}

    if let Some(ref mut stdin) = sess.stdin {
        if let Err(e) = stdin
            .write_all(format!("{cleaned}\n").as_bytes())
            .and_then(|_| stdin.flush())
        {
            teardown_magpie_signin_session(sess);
            return Err(format!("提交回调地址失败 ({e})，请重新生成登录链接。"));
        }
    } else {
        teardown_magpie_signin_session(sess);
        return Err("后台登录输入通道已关闭，请重新生成登录链接。".to_string());
    }

    let deadline = Instant::now() + Duration::from_secs(28);
    let mut reply = String::new();
    let mut last_chunk_at: Option<Instant> = None;

    while Instant::now() < deadline {
        match sess.output_rx.recv_timeout(Duration::from_millis(150)) {
            Ok(chunk) => {
                reply.push_str(&chunk);
                last_chunk_at = Some(Instant::now());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
        }

        if let Ok(Some(status)) = sess.child.try_wait() {
            while let Ok(chunk) = sess.output_rx.recv_timeout(Duration::from_millis(80)) {
                reply.push_str(&chunk);
            }
            let node_name = sess.node_name.clone();
            drop(sess.stdin.take());
            let clean_reply = crate::hardware_slots::strip_ansi_escapes(&reply)
                .trim()
                .to_string();
            if status.success() {
                return Ok(ActionFeedback {
                    ok: true,
                    message: format!("已通过节点「{node_name}」完成 Magpie OAuth 登录 ✓"),
                    detail: (!clean_reply.is_empty()).then_some(clean_reply),
                });
            }
            return Err(format!(
                "换取 OAuth 令牌失败 ({status})：{}",
                if clean_reply.is_empty() {
                    "请检查所选代理节点连通性后重试"
                } else {
                    &clean_reply
                }
            ));
        }

        if let Some(t) = last_chunk_at {
            let clean_now = crate::hardware_slots::strip_ansi_escapes(&reply)
                .trim()
                .to_string();
            if !clean_now.is_empty() && t.elapsed() >= Duration::from_millis(1200) {
                if let Ok(mut guard) = magpie_signin_session_slot().lock() {
                    *guard = Some(sess);
                } else {
                    teardown_magpie_signin_session(sess);
                }
                return Ok(ActionFeedback {
                    ok: false,
                    message: "回调地址校验未通过，请重新粘贴正确的回调链接".into(),
                    detail: Some(clean_now),
                });
            }
        }
    }

    let clean_now = crate::hardware_slots::strip_ansi_escapes(&reply)
        .trim()
        .to_string();
    if let Ok(mut guard) = magpie_signin_session_slot().lock() {
        *guard = Some(sess);
    } else {
        teardown_magpie_signin_session(sess);
    }
    Err(format!(
        "提交回调后 28 秒仍未完成换票（可能是代理节点响应慢或网络中断）{}。可稍等片刻或点击「重新生成」重试。",
        if clean_now.is_empty() {
            String::new()
        } else {
            format!("：{clean_now}")
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, ProxyNode};

    #[test]
    fn test_magpie_dir_hash_matches_go_sha256_prefix() {
        // Matches sha256("test@example.com")[:16]
        let h1 = magpie_claude_dir_hash("  Test@Example.COM ");
        let h2 = magpie_claude_dir_hash("test@example.com");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 16);
        assert_eq!(h1, "973dfe463ec85785");
    }

    #[test]
    fn test_sync_magpie_providers_preserves_other_providers_and_sets_claude_proxies() {
        let tmp = std::env::temp_dir().join(format!("magpie-prov-{}.json", Uuid::new_v4()));
        let orig = json!({
            "providers": [
                { "id": "custom-provider", "name": "CustomProvider", "key": "sk-keep-me" },
                { "id": "claude", "name": "", "isolated": true, "models": ["claude-sonnet-5-5"] }
            ],
            "groups": []
        });
        fs::write(&tmp, serde_json::to_vec_pretty(&orig).unwrap()).unwrap();

        let mut st = crate::storage::default_state();
        st.nodes.push(ProxyNode {
            id: "node-1".into(),
            name: "Node-01".into(),
            protocol: Protocol::Vmess,
            server: "198.51.100.11".into(),
            server_port: 443,
            raw_link: String::new(),
            outbound_json: json!({ "type": "vmess", "server": "198.51.100.11", "server_port": 443 }),
            detour_enabled: false,
            detour_host: "127.0.0.1".into(),
            detour_port: 7897,
            local_socks_enabled: false,
            local_socks_port: None,
            last_probe: None,
            created_at: Utc::now().to_rfc3339(),
            updated_at: None,
        });
        st.magpie_bindings.push(MagpieAccountBinding {
            id: "mb-1".into(),
            email: "alice@example.com".into(),
            dir_hash: magpie_claude_dir_hash("alice@example.com"),
            label: "al***e@example.com".into(),
            node_id: Some("node-1".into()),
            local_port: Some(2081),
            timezone: Some("America/Los_Angeles".into()),
            created_at: Utc::now().to_rfc3339(),
        });
        // Binding whose node was deleted: must NOT get a proxy entry (stays on the dead default).
        st.magpie_bindings.push(MagpieAccountBinding {
            id: "mb-2".into(),
            email: "bob@example.com".into(),
            dir_hash: magpie_claude_dir_hash("bob@example.com"),
            label: "bo***b@example.com".into(),
            node_id: Some("node-deleted".into()),
            local_port: Some(2082),
            timezone: None,
            created_at: Utc::now().to_rfc3339(),
        });

        let synced = sync_magpie_providers_proxies_at(&tmp, &st, true).unwrap();
        assert_eq!(synced, 1);

        let updated: Value = serde_json::from_str(&fs::read_to_string(&tmp).unwrap()).unwrap();
        let provs = updated["providers"].as_array().unwrap();
        assert_eq!(provs.len(), 2);
        assert_eq!(provs[0]["id"], "custom-provider");
        assert_eq!(provs[0]["key"], "sk-keep-me");
        assert_eq!(provs[1]["id"], "claude");
        assert_eq!(provs[1]["isolated"], true);
        // Default proxy is always the dead port: unbound logins fail closed, never borrow alice's IP.
        assert_eq!(provs[1]["proxy"], "http://127.0.0.1:9");
        assert_eq!(
            provs[1]["accountProxies"]["alice@example.com"],
            "http://127.0.0.1:2081"
        );
        assert!(provs[1]["accountProxies"].get("bob@example.com").is_none());

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(tmp.with_extension("json.cph-bak"));
    }

    #[test]
    fn test_signin_sandbox_profile_protects_ide_dirs_from_rename() {
        let home = std::env::temp_dir().join(format!("cph-signin-home-{}", Uuid::new_v4()));
        fs::create_dir_all(home.join(".vscode/extensions/anthropic.claude-code-1.0.0")).unwrap();
        fs::create_dir_all(home.join(".other/extensions/some.other-ext")).unwrap();
        let prof =
            build_signin_sandbox_profile(2081, None, false, Path::new("/tmp/cph-hub"), &home).unwrap();
        let _ = fs::remove_dir_all(&home);

        let h = home.to_string_lossy();
        let want = format!("(literal \"{h}/.vscode\") (literal \"{h}/.vscode/extensions\")");
        assert!(prof.contains(&want), "{prof}");
        assert!(!prof.contains(&format!("{h}/.other")), "{prof}");
    }

    #[test]
    fn test_signin_sandbox_profile_rules_and_compiles() {
        let hub = PathBuf::from("/tmp/cph test \"hub\"");
        let home = PathBuf::from("/Users/some one");
        // Known local proxy ports are never allowed: as slot port -> refused, as gateway -> dropped.
        assert!(build_signin_sandbox_profile(7897, None, false, &hub, &home).is_err());
        let prof = build_signin_sandbox_profile(2081, Some(7890), true, &hub, &home).unwrap();
        assert!(prof.contains("localhost:2081"));
        assert!(!prof.contains("localhost:7890"));
        assert!(prof.contains("mDNSResponder"));
        assert!(prof.contains("/usr/bin/automator") && prof.contains("/usr/bin/shortcuts"));
        assert!(prof.contains("(deny lsopen)"));
        assert!(prof.contains("SingletonSocket"));
        assert!(prof.contains("(subpath \"/tmp/cph test \\\"hub\\\"/runtime/enforced\")"));
        assert!(prof.contains("(literal \"/Users/some one/.local/bin/claude\")"));
        assert!(prof.contains("(subpath \"/tmp/cph test \\\"hub\\\"/backups\")"));
        assert!(prof.contains(
            "(regex #\"^/Users/some one/\\.[^/]+/extensions(/anthropic\\.claude-code[^/]*(/.*)?)?$\")"
        ));
        assert!(prof.contains("(lima|colima|orbstack)") && prof.contains("(docker|podman)"));
        let dotted = build_signin_sandbox_profile(2081, None, false, &hub, Path::new("/Users/a.b/")).unwrap();
        assert!(dotted.contains("#\"^/Users/a\\.b/\\.[^/]+/extensions"));
        assert!(build_signin_sandbox_profile(2081, None, false, &hub, Path::new("/Users/a\"b")).is_err());
        // Extra denies come after the allows they narrow.
        assert!(prof.find("(deny file-write*").unwrap() > prof.find("localhost:2081").unwrap());
        // localhost-named gateway keeps DNS (same as the shim).
        let prof_gw = build_signin_sandbox_profile(2081, Some(3425), true, &hub, &home).unwrap();
        assert!(prof_gw.contains("localhost:3425") && !prof_gw.contains("mDNSResponder"));

        // sandbox-exec compiles the profile before applying it: exit 65 = syntax error. Inside an
        // existing sandbox apply fails with 71 + "sandbox_apply" (syntax OK); outside it runs (0).
        for p in [&prof, &prof_gw] {
            let out = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", p, "/usr/bin/true"])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            let code = out.status.code();
            assert!(
                code == Some(0) || (code == Some(71) && err.contains("sandbox_apply")),
                "profile rejected: {code:?} {err}"
            );
        }
    }

    #[test]
    fn test_magpie_settings_bool_fallback_preserves_other_keys_and_detects_unknown_subcommand() {
        assert!(is_unsupported_magpie_subcommand_err(
            r#"magpie claude-code auto off 执行失败: magpie: magpie claude-code: unknown "auto" usage: magpie claude-code"#
        ));
        assert!(is_unsupported_magpie_subcommand_err(
            r#"magpie settings set signInLinkOnly on 执行失败: magpie: no setting "signInLinkOnly""#
        ));
        assert!(!is_unsupported_magpie_subcommand_err(
            "执行 magpie claude-code auto off 失败: Permission denied"
        ));

        let dir = std::env::temp_dir().join(format!("cph-mg-settings-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let settings_path = dir.join("settings.json");

        // Works when settings.json does not exist yet
        set_magpie_settings_bool_at(&settings_path, "claudeCodeNoDownload", true).unwrap();
        let v1: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(v1["claudeCodeNoDownload"], json!(true));

        // Preserves existing keys when updating an existing settings.json
        fs::write(
            &settings_path,
            r#"{"theme":"system","lang":"zh","signInLinkOnly":false}"#,
        )
        .unwrap();
        set_magpie_settings_bool_at(&settings_path, "claudeCodeNoDownload", true).unwrap();
        set_magpie_settings_bool_at(&settings_path, "signInLinkOnly", true).unwrap();
        let v2: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(v2["theme"], json!("system"));
        assert_eq!(v2["lang"], json!("zh"));
        assert_eq!(v2["claudeCodeNoDownload"], json!(true));
        assert_eq!(v2["signInLinkOnly"], json!(true));

        let _ = fs::remove_dir_all(&dir);
    }
}
