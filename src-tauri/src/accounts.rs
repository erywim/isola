use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::models::{
    AccountKind, AccountProfile, AccountRuntimeInfo, ActionFeedback, AppState, McpServerFinding,
    MultiAccountAuditItem, MultiAccountAuditReport, PendingLoginUrl, SecurityGuardReport,
    ServiceProvider, ShellProxyFinding, SystemProxyInfo,
};
use crate::singbox::probe_http_proxy;
use crate::storage::{
    atomic_write, atomic_write_if_changed, browser_bin_path, ensure_hub_dirs, home_dir, hub_root,
    is_port_listening, pending_login_path, shim_bin_path,
};
use crate::sys_fast::{self, file_stamp, FileStamp};

pub(crate) const WRAPPER_MARKER: &str = "# managed-by: claude-proxy-hub";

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

fn is_not_our_shim(path: &Path) -> bool {
    let shim = shim_bin_path();
    if path == shim {
        return false;
    }
    if fs::read_link(path).ok().as_deref() == Some(shim.as_path()) {
        return false;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if let Ok(shim_canon) = fs::canonicalize(&shim) {
            if canon == shim_canon {
                return false;
            }
        }
    }
    true
}

pub fn resolve_real_claude_bin() -> Option<PathBuf> {
    static CACHE: OnceLock<Mutex<Option<(PathBuf, Option<sys_fast::FileStamp>, Option<PathBuf>)>>> =
        OnceLock::new();
    let home = home_dir();
    let versions_dir = home
        .join(".local")
        .join("share")
        .join("claude")
        .join("versions");
    let stamp = sys_fast::file_stamp(&versions_dir);
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref dir, cached_stamp, ref best)) = *guard {
            if *dir == versions_dir && cached_stamp == stamp {
                if best.as_ref().is_some_and(|p| p.is_file() && is_not_our_shim(p)) {
                    return best.clone();
                }
            }
        }
    }
    let mut best = if let Ok(entries) = fs::read_dir(&versions_dir) {
        let mut candidates: Vec<(Vec<u64>, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let meta = fs::metadata(&p).ok()?;
                if meta.is_file() && meta.permissions().mode() & 0o111 != 0 && is_not_our_shim(&p) {
                    let name = p.file_name()?.to_string_lossy().to_string();
                    return Some((parse_semver_key(&name), p));
                }
                None
            })
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        candidates.pop().map(|(_, p)| p)
    } else {
        None
    };
    // Fallback for Macs that installed Claude Code via Homebrew / npm / pnpm / bun / volta / asdf / mise
    if best.is_none() {
        let mut fallbacks = Vec::new();
        if sys_fast::host_cpu_arch() == "x86_64" {
            fallbacks.push(PathBuf::from("/usr/local/bin/claude"));
            fallbacks.push(PathBuf::from("/opt/homebrew/bin/claude"));
        } else {
            fallbacks.push(PathBuf::from("/opt/homebrew/bin/claude"));
            fallbacks.push(PathBuf::from("/usr/local/bin/claude"));
        }
        fallbacks.extend([
            home.join(".volta").join("bin").join("claude"),
            home.join(".asdf").join("shims").join("claude"),
            home.join(".local").join("share").join("mise").join("shims").join("claude"),
            home.join(".npm-global").join("bin").join("claude"),
            home.join(".bun").join("bin").join("claude"),
            home.join("Library").join("pnpm").join("claude"),
            home.join(".local").join("share").join("pnpm").join("claude"),
        ]);
        best = fallbacks.into_iter().find(|p| {
            fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                && is_not_our_shim(p)
        });
    }
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((versions_dir, stamp, best.clone()));
    }
    best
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

#[derive(Clone)]
struct CachedMcpRaw {
    server_name: String,
    transport: String,
    target: String,
    risk: String,
    reason: String,
}

#[derive(Clone, Default)]
struct CachedClaudeJson {
    email: Option<String>,
    mcps: Vec<CachedMcpRaw>,
}

fn read_cached_claude_json(path: &Path) -> CachedClaudeJson {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, (FileStamp, CachedClaudeJson)>>> = OnceLock::new();
    let Some(stamp) = file_stamp(path) else {
        return CachedClaudeJson::default();
    };
    let lock = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = lock.lock() {
        if let Some((st, summary)) = g.get(path) {
            if *st == stamp {
                return summary.clone();
            }
        }
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return CachedClaudeJson::default();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return CachedClaudeJson::default();
    };
    let email = v
        .pointer("/oauthAccount/emailAddress")
        .and_then(|e| e.as_str())
        .map(|s| s.to_string());
    let mut mcps = Vec::new();
    if let Some(map) = v.get("mcpServers").and_then(|x| x.as_object()) {
        for (name, cfg) in map {
            let f = classify_mcp_entry("", None, "", name, cfg);
            mcps.push(CachedMcpRaw {
                server_name: f.server_name,
                transport: f.transport,
                target: f.target,
                risk: f.risk,
                reason: f.reason,
            });
        }
    }
    if let Some(projects) = v.get("projects").and_then(|x| x.as_object()) {
        for (proj_path, proj_val) in projects {
            if let Some(map) = proj_val.get("mcpServers").and_then(|x| x.as_object()) {
                for (name, cfg) in map {
                    let f = classify_mcp_entry("", None, "", name, cfg);
                    mcps.push(CachedMcpRaw {
                        server_name: format!("{name} ({proj_path})"),
                        transport: f.transport,
                        target: f.target,
                        risk: f.risk,
                        reason: f.reason,
                    });
                }
            }
        }
    }
    let summary = CachedClaudeJson { email, mcps };
    if let Ok(mut g) = lock.lock() {
        g.insert(path.to_path_buf(), (stamp, summary.clone()));
    }
    summary
}

fn keychain_entry_exists(service: &str) -> bool {
    sys_fast::keychain_generic_password_exists(service)
}

/// Region-aligned timezone and browser locale defaults for non-restricted exit countries.
/// Keeps CLI `LANG`/`LC_ALL` on `en_US.UTF-8` (installed on every macOS / minimal Linux image)
/// and keeps browser UI in readable English for non-English countries while aligning native
/// English locales (`en-GB`, `en-CA`, `en-AU`, `en-NZ`, `en-IE`, `en-SG`) and IANA timezones
/// to the node's country. Restricted regions always fall back to neutral US defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionLocaleSpec {
    pub default_tz: &'static str,
    pub bcp47: &'static str,
    pub apple_locale: &'static str,
    pub accept_languages: &'static str,
}

const DEFAULT_REGION_LOCALE: RegionLocaleSpec = RegionLocaleSpec {
    default_tz: "America/Los_Angeles",
    bcp47: "en-US",
    apple_locale: "en_US",
    accept_languages: "en-US,en",
};

pub fn region_locale_for_country(country_code: Option<&str>) -> RegionLocaleSpec {
    let Some(raw) = country_code else {
        return DEFAULT_REGION_LOCALE;
    };
    let cc = raw.trim().to_ascii_uppercase();
    if cc.is_empty() || crate::singbox::restricted_region_name(&cc).is_some() {
        return DEFAULT_REGION_LOCALE;
    }
    match cc.as_str() {
        "US" => DEFAULT_REGION_LOCALE,
        "GB" | "UK" => RegionLocaleSpec {
            default_tz: "Europe/London",
            bcp47: "en-GB",
            apple_locale: "en_GB",
            accept_languages: "en-GB,en;q=0.9",
        },
        "CA" => RegionLocaleSpec {
            default_tz: "America/Toronto",
            bcp47: "en-CA",
            apple_locale: "en_CA",
            accept_languages: "en-CA,en;q=0.9",
        },
        "AU" => RegionLocaleSpec {
            default_tz: "Australia/Sydney",
            bcp47: "en-AU",
            apple_locale: "en_AU",
            accept_languages: "en-AU,en;q=0.9",
        },
        "NZ" => RegionLocaleSpec {
            default_tz: "Pacific/Auckland",
            bcp47: "en-NZ",
            apple_locale: "en_NZ",
            accept_languages: "en-NZ,en;q=0.9",
        },
        "IE" => RegionLocaleSpec {
            default_tz: "Europe/Dublin",
            bcp47: "en-IE",
            apple_locale: "en_IE",
            accept_languages: "en-IE,en;q=0.9",
        },
        "SG" => RegionLocaleSpec {
            default_tz: "Asia/Singapore",
            bcp47: "en-SG",
            apple_locale: "en_SG",
            accept_languages: "en-SG,en;q=0.9",
        },
        "JP" => RegionLocaleSpec {
            default_tz: "Asia/Tokyo",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,ja;q=0.8",
        },
        "KR" => RegionLocaleSpec {
            default_tz: "Asia/Seoul",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,ko;q=0.8",
        },
        "DE" => RegionLocaleSpec {
            default_tz: "Europe/Berlin",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,de;q=0.8",
        },
        "FR" => RegionLocaleSpec {
            default_tz: "Europe/Paris",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,fr;q=0.8",
        },
        "NL" => RegionLocaleSpec {
            default_tz: "Europe/Amsterdam",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,nl;q=0.8",
        },
        "CH" => RegionLocaleSpec {
            default_tz: "Europe/Zurich",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,de;q=0.8",
        },
        "SE" => RegionLocaleSpec {
            default_tz: "Europe/Stockholm",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,sv;q=0.8",
        },
        "NO" => RegionLocaleSpec {
            default_tz: "Europe/Oslo",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "DK" => RegionLocaleSpec {
            default_tz: "Europe/Copenhagen",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "FI" => RegionLocaleSpec {
            default_tz: "Europe/Helsinki",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "ES" => RegionLocaleSpec {
            default_tz: "Europe/Madrid",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,es;q=0.8",
        },
        "IT" => RegionLocaleSpec {
            default_tz: "Europe/Rome",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9,it;q=0.8",
        },
        "PL" => RegionLocaleSpec {
            default_tz: "Europe/Warsaw",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "TW" => RegionLocaleSpec {
            default_tz: "Asia/Taipei",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "IN" => RegionLocaleSpec {
            default_tz: "Asia/Kolkata",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "BR" => RegionLocaleSpec {
            default_tz: "America/Sao_Paulo",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        "MX" => RegionLocaleSpec {
            default_tz: "America/Mexico_City",
            bcp47: "en-US",
            apple_locale: "en_US",
            accept_languages: "en-US,en;q=0.9",
        },
        _ => DEFAULT_REGION_LOCALE,
    }
}

/// Resolve an optional timezone suitable for persisting in `state.json`:
/// returns `Some(...)` ONLY when explicitly specified or backed by an existing node probe
/// (`probe.timezone` or non-restricted `probe.country`), keeping `None` for unprobed nodes so
/// later probes auto-populate the right timezone without getting stuck on a hardcoded US fallback.
pub fn resolve_persisted_node_timezone(
    explicit_tz: Option<&str>,
    node: Option<&crate::models::ProxyNode>,
) -> Option<String> {
    if let Some(tz) = explicit_tz.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(tz.to_string());
    }
    let probe = node.and_then(|n| n.last_probe.as_ref())?;
    if let Some(tz) = probe.timezone.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(tz.to_string());
    }
    let cc = probe.country.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
    if crate::singbox::restricted_region_name(cc).is_some() {
        return None;
    }
    Some(region_locale_for_country(Some(cc)).default_tz.to_string())
}

/// Resolve the effective IANA timezone for a node-bound account/slot at runtime:
/// explicit override -> probed timezone -> country-aligned default -> `America/Los_Angeles`.
pub fn resolve_node_timezone(
    explicit_tz: Option<&str>,
    node: Option<&crate::models::ProxyNode>,
) -> String {
    resolve_persisted_node_timezone(explicit_tz, node)
        .unwrap_or_else(|| DEFAULT_REGION_LOCALE.default_tz.to_string())
}

/// Hardened Chrome profile seeding: disables DoH, crash reporting, Safe Browsing,
/// forces region-aligned Accept-Language & strict WebRTC non-proxied UDP disable in profile prefs.
pub(crate) fn seed_hardened_chrome_profile(chrome_dir: &Path) -> Result<(), String> {
    seed_hardened_chrome_profile_with_locale(chrome_dir, DEFAULT_REGION_LOCALE.accept_languages)
}

pub(crate) fn seed_hardened_chrome_profile_with_locale(
    chrome_dir: &Path,
    accept_languages: &str,
) -> Result<(), String> {
    let default_dir = chrome_dir.join("Default");
    if !default_dir.is_dir() {
        fs::create_dir_all(&default_dir)
            .map_err(|e| format!("创建浏览器 Default 目录失败 {}: {e}", default_dir.display()))?;
        let _ = fs::set_permissions(chrome_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&default_dir, fs::Permissions::from_mode(0o700));
    }

    let local_state_path = chrome_dir.join("Local State");
    let expected_doh = json!({ "mode": "off", "templates": "" });
    let expected_uem = json!({ "reporting_enabled": false });
    let mut local_state: Value = fs::read_to_string(&local_state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    let ls_needs_write = !local_state_path.is_file()
        || local_state.get("dns_over_https") != Some(&expected_doh)
        || local_state.get("user_experience_metrics") != Some(&expected_uem);
    if ls_needs_write {
        if let Some(m) = local_state.as_object_mut() {
            m.insert("dns_over_https".into(), expected_doh);
            m.insert("user_experience_metrics".into(), expected_uem);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&local_state) {
            let _ = atomic_write(&local_state_path, &bytes, 0o600);
        }
    }

    let lang_value = if accept_languages.trim().is_empty() {
        DEFAULT_REGION_LOCALE.accept_languages
    } else {
        accept_languages.trim()
    };
    let prefs_path = default_dir.join("Preferences");
    let expected_intl = json!({
        "accept_languages": lang_value,
        "selected_languages": lang_value
    });
    let expected_webrtc = json!({
        "ip_handling_policy": "disable_non_proxied_udp",
        "multiple_routes_enabled": false,
        "nonproxied_udp_enabled": false
    });
    let expected_sb = json!({ "enabled": false, "enhanced": false });
    let expected_net = json!({ "network_prediction_options": 2 });
    let mut prefs: Value = fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    let prefs_needs_write = !prefs_path.is_file()
        || prefs.get("intl") != Some(&expected_intl)
        || prefs.get("webrtc") != Some(&expected_webrtc)
        || prefs.get("safebrowsing") != Some(&expected_sb)
        || prefs.get("net") != Some(&expected_net);
    if prefs_needs_write {
        if let Some(m) = prefs.as_object_mut() {
            m.insert("intl".into(), expected_intl);
            m.insert("webrtc".into(), expected_webrtc);
            m.insert("safebrowsing".into(), expected_sb);
            m.insert("net".into(), expected_net);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&prefs) {
            let _ = atomic_write(&prefs_path, &bytes, 0o600);
        }
    }

    Ok(())
}

pub fn sync_account_shared_assets(acc: &AccountProfile) -> Result<(), String> {
    sync_account_shared_assets_with_locale(acc, DEFAULT_REGION_LOCALE.accept_languages)
}

fn sync_account_shared_assets_with_locale(
    acc: &AccountProfile,
    accept_languages: &str,
) -> Result<(), String> {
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
        seed_hardened_chrome_profile_with_locale(&chrome_dir, accept_languages)?;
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
        // Loop up to 5 times in case multiple Keychain entries share the same service name.
        for _ in 0..5 {
            let ok = Command::new("/usr/bin/security")
                .args(["delete-generic-password", "-s", &kc])
                .output()
                .is_ok_and(|o| o.status.success());
            if !ok {
                break;
            }
        }
        sys_fast::invalidate_keychain_cache();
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

pub(crate) fn shell_quote(s: &str) -> String {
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
        let bound_node = acc
            .node_id
            .as_deref()
            .and_then(|nid| node_map.get(nid).copied());
        let region_spec = region_locale_for_country(
            bound_node
                .and_then(|n| n.last_probe.as_ref())
                .and_then(|p| p.country.as_deref()),
        );
        // Seed Chrome profile ONCE with the region-aligned locale (avoids transient en-US flip).
        sync_account_shared_assets_with_locale(acc, region_spec.accept_languages)?;
        if acc.id == state.default_account_id {
            default_alias = acc.alias.clone();
        }

        let kind_str = match acc.kind {
            AccountKind::Magpie => "magpie",
            AccountKind::Official => "official",
        };
        // Claude official accounts strictly use fingerprint-browser copy-URL mode so the host
        // Mac's Chrome fingerprint is never exposed during Claude OAuth login.
        let browser_mode_str = "copy_url";
        let node_bound = acc.kind == AccountKind::Official && bound_node.is_some();
        let port_str = if node_bound {
            acc.local_port.map(|p| p.to_string()).unwrap_or_default()
        } else {
            String::new()
        };
        let cfg_dir = acc.config_dir.clone().unwrap_or_default();
        let chrome_dir = acc.chrome_profile_dir.clone().unwrap_or_default();
        // Only official accounts talk to Anthropic directly and need a node-matched timezone/locale.
        // Magpie frontend sessions never contact Anthropic directly (bound backends set MB_TZ).
        let tz = if acc.kind == AccountKind::Official {
            resolve_node_timezone(acc.timezone.as_deref(), bound_node)
        } else {
            String::new()
        };

        let split_str = port_str
            .parse::<u16>()
            .ok()
            .and_then(crate::guard_spec::split_port)
            .map(|p| p.to_string())
            .unwrap_or_default();
        let detour_port_str = bound_node
            .filter(|n| n.detour_enabled && n.detour_port != 0)
            .map(|n| n.detour_port.to_string())
            .unwrap_or_default();
        let env_content = format!(
            "PROFILE_ID={}\nPROFILE_NAME={}\nPROFILE_ALIAS={}\nPROFILE_KIND={}\nPROFILE_NODE_BOUND={}\nPROFILE_PORT={}\nPROFILE_SPLIT_PORT={}\nPROFILE_DETOUR_PORT={}\nPROFILE_CONFIG_DIR={}\nPROFILE_CHROME_DIR={}\nPROFILE_BROWSER_MODE={}\nPROFILE_TZ={}\nPROFILE_LANG={}\nPROFILE_APPLE_LOCALE={}\n",
            shell_quote(&acc.id),
            shell_quote(&acc.name),
            shell_quote(&acc.alias),
            shell_quote(kind_str),
            shell_quote(if node_bound { "1" } else { "0" }),
            shell_quote(&port_str),
            shell_quote(&split_str),
            shell_quote(&detour_port_str),
            shell_quote(&cfg_dir),
            shell_quote(&chrome_dir),
            shell_quote(browser_mode_str),
            shell_quote(&tz),
            shell_quote(region_spec.bcp47),
            shell_quote(region_spec.apple_locale),
        );

        let fname = format!("{}.sh", acc.alias);
        let profile_file = profiles_dir.join(&fname);
        atomic_write_if_changed(&profile_file, env_content.as_bytes(), 0o600, false)?;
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

    atomic_write_if_changed(
        &root.join("runtime").join("default-account"),
        format!("{default_alias}\n").as_bytes(),
        0o600,
        false,
    )?;

    // Sync Magpie unified /model per-account binding files (runtime/magpie-bindings/*.sh)
    let mb_dir = root.join("runtime").join("magpie-bindings");
    if !mb_dir.is_dir() {
        fs::create_dir_all(&mb_dir)
            .map_err(|e| format!("创建 magpie-bindings 目录失败: {e}"))?;
        let _ = fs::set_permissions(&mb_dir, fs::Permissions::from_mode(0o700));
    }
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
        let bound_node = b
            .node_id
            .as_deref()
            .and_then(|nid| node_map.get(nid).copied());
        let tz = resolve_node_timezone(b.timezone.as_deref(), bound_node);

        let detour_port_str = bound_node
            .filter(|n| n.detour_enabled && n.detour_port != 0)
            .map(|n| n.detour_port.to_string())
            .unwrap_or_default();
        let env_content = format!(
            "MB_ID={}\nMB_NAME={}\nMB_DIR_HASH={}\nMB_NODE_BOUND={}\nMB_PORT={}\nMB_DETOUR_PORT={}\nMB_TZ={}\n",
            shell_quote(&b.id),
            shell_quote(&b.label),
            shell_quote(&b.dir_hash),
            shell_quote(if node_bound { "1" } else { "0" }),
            shell_quote(&port_str),
            shell_quote(&detour_port_str),
            shell_quote(&tz),
        );
        let fname = if b.dir_hash == crate::magpie_bridge::HELD_DEFAULT_KEY {
            "held-default.sh".to_string()
        } else {
            format!("dir-{}.sh", b.dir_hash)
        };
        atomic_write_if_changed(&mb_dir.join(&fname), env_content.as_bytes(), 0o600, false)?;
        active_mb_files.insert(fname);
        // For held-default accounts with a known email, ALSO mirror dir-<sha256(email)[:16]>.sh
        // so even if Magpie runs this email via claude-accounts/<hash>, it still locks to the exact same port!
        if b.dir_hash == crate::magpie_bridge::HELD_DEFAULT_KEY
            && b.email != crate::magpie_bridge::HELD_DEFAULT_EMAIL
            && !b.email.trim().is_empty()
        {
            let hash_fname = format!("dir-{}.sh", crate::magpie_bridge::magpie_claude_dir_hash(&b.email));
            atomic_write_if_changed(&mb_dir.join(&hash_fname), env_content.as_bytes(), 0o600, false)?;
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
            // Magpie Claude sign-in strictly uses fingerprint-browser copy-URL mode.
            let mode_str = "copy_url";
            let node = node_map.get(slot.node_id.as_str()).copied();
            let node_name = node.map(|n| n.name.as_str()).unwrap_or("节点");
            let region_spec = region_locale_for_country(
                node.and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.country.as_deref()),
            );
            let effective_tz = resolve_node_timezone(Some(slot.timezone.as_str()), node);
            if !slot.chrome_profile_dir.trim().is_empty() {
                let _ = seed_hardened_chrome_profile_with_locale(
                    Path::new(&slot.chrome_profile_dir),
                    region_spec.accept_languages,
                );
            }
            let content = format!(
                "SIGNIN_NODE_ID={}\nSIGNIN_NODE_NAME={}\nSIGNIN_PORT={}\nSIGNIN_BROWSER_MODE={}\nSIGNIN_TZ={}\nSIGNIN_LANG={}\nSIGNIN_APPLE_LOCALE={}\nSIGNIN_CHROME_DIR={}\nSIGNIN_EXPIRES={}\n",
                shell_quote(&slot.node_id),
                shell_quote(node_name),
                shell_quote(&slot.local_port.to_string()),
                shell_quote(mode_str),
                shell_quote(&effective_tz),
                shell_quote(region_spec.bcp47),
                shell_quote(region_spec.apple_locale),
                shell_quote(&slot.chrome_profile_dir),
                shell_quote(&slot.expires_at_unix.to_string()),
            );
            atomic_write_if_changed(&signin_env_path, content.as_bytes(), 0o600, false)?;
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
printf '[Isola] 安全拦截：已阻止 Claude 直接调用 macOS open (%s)\n' "$*" >&2
exit 1
"#
    );
    atomic_write_if_changed(
        &root.join("runtime").join("open-shim").join("open"),
        open_shim_script.as_bytes(),
        0o700,
        false,
    )?;

    // 2. Write strict `open` & `BROWSER` refusal stub for Magpie mode (never opens daily Safari!)
    let deny_browser_script = format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
printf '[Isola] 安全拦截：Magpie 共存模式禁止拉起浏览器登录官方账号！请切换到独立官方账号后执行 /login。\n' >&2
exit 1
"#
    );
    atomic_write_if_changed(
        &root.join("runtime").join("magpie-open-shim").join("open"),
        deny_browser_script.as_bytes(),
        0o700,
        false,
    )?;
    atomic_write_if_changed(
        &root.join("bin").join("claude-hub-deny-browser"),
        deny_browser_script.as_bytes(),
        0o700,
        false,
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
printf '[Isola] 安全拦截：已阻止 Magpie 登录流程直接调用 macOS open (%s)\n' "$*" >&2
exit 1
"#
    );
    atomic_write_if_changed(
        &root
            .join("runtime")
            .join("magpie-signin-open-shim")
            .join("open"),
        magpie_signin_open_shim.as_bytes(),
        0o700,
        false,
    )?;

    let magpie_signin_browser_script = render_magpie_signin_browser_script(&hub_root_q);
    atomic_write_if_changed(
        &root.join("bin").join("claude-hub-magpie-signin-browser"),
        magpie_signin_browser_script.as_bytes(),
        0o700,
        false,
    )?;

    // 3. Write hardened unified shim (hardcoded HUB_ROOT, no env injection, full env scrub, sandbox-exec /usr/bin/open deny)
    let shim_script = render_claude_hub_shim_script(&hub_root_q);
    atomic_write_if_changed(&shim_bin_path(), shim_script.as_bytes(), 0o700, false)?;

    // 4. Write hardened per-account isolated browser bridge + out-of-sandbox broker
    //    (sandboxed Claude only enqueues; the broker LaunchAgent launches Chrome through the account port)
    atomic_write_if_changed(
        &browser_bin_path(),
        render_browser_script(&hub_root_q).as_bytes(),
        0o700,
        false,
    )?;

    atomic_write_if_changed(
        &root.join("runtime").join("split.env"),
        split_env_content(state).as_bytes(),
        0o600,
        false,
    )?;
    atomic_write_if_changed(
        &root.join("bin").join("isola-ag-launch"),
        render_antigravity_launch_script(&hub_root_q).as_bytes(),
        0o700,
        false,
    )?;

    // 5. Per-port pinned settings consumed by the shim via `--settings` (flag settings outrank
    //    user/project/local settings `env`, so no repo or ~/.claude/settings.json can re-point proxies).
    sync_enforced_settings(state)?;

    // Sync thin per-account wrappers in ~/.local/bin/claude-<alias>
    sync_alias_wrappers(state)?;

    // Out-of-sandbox browser broker (idempotent). Non-fatal: without it login browsers simply
    // never open (fail-closed); preflight surfaces the problem. Respects user's persistence toggle.
    if state.persistence.browser_broker_enabled {
        if let Err(e) = ensure_browser_broker_agent() {
            eprintln!("[claude-proxy-hub] 浏览器启动器 LaunchAgent 同步失败: {e}");
        }
    }

    Ok(())
}

/// Env pinned for every Claude process through `--settings runtime/enforced/port-<port>.json`.
fn enforced_settings_json(port: u16, official: bool) -> Value {
    let proxy = format!("http://127.0.0.1:{port}");
    let no_proxy = "localhost,127.0.0.1,::1,[::1]";
    let mut env = serde_json::Map::new();
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "GLOBAL_AGENT_HTTP_PROXY",
        "GLOBAL_AGENT_HTTPS_PROXY",
    ] {
        env.insert(k.to_string(), json!(proxy));
    }
    env.insert("NO_PROXY".into(), json!(no_proxy));
    env.insert("no_proxy".into(), json!(no_proxy));
    env.insert("NODE_USE_ENV_PROXY".into(), json!("1"));
    for k in [
        "DISABLE_TELEMETRY",
        "DISABLE_ERROR_REPORTING",
        "DISABLE_AUTOUPDATER",
        "DISABLE_UPDATES",
        "DISABLE_BUG_COMMAND",
        "DISABLE_FEEDBACK_COMMAND",
        "DISABLE_GROWTHBOOK",
        "DISABLE_INSTALLATION_CHECKS",
        "CLAUDE_CODE_DISABLE_FEATURE_FLAGS",
        "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
        "DO_NOT_TRACK",
    ] {
        env.insert(k.to_string(), json!("1"));
    }
    env.insert("OTEL_SDK_DISABLED".into(), json!("true"));
    for k in [
        "OTEL_METRICS_EXPORTER",
        "OTEL_LOGS_EXPORTER",
        "OTEL_TRACES_EXPORTER",
    ] {
        env.insert(k.to_string(), json!("none"));
    }
    // Magpie's `/usage` backend needs nonessential traffic (still through this port only).
    if official {
        env.insert(
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(),
            json!("1"),
        );
    }
    json!({ "env": Value::Object(env) })
}

fn sync_enforced_settings(state: &AppState) -> Result<(), String> {
    let dir = hub_root().join("runtime").join("enforced");
    fs::create_dir_all(&dir).map_err(|e| format!("创建 enforced 目录失败: {e}"))?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));

    let node_ids: HashSet<&str> = state.nodes.iter().map(|n| n.id.as_str()).collect();
    let mut wanted: HashMap<u16, bool> = HashMap::new();
    for acc in &state.accounts {
        if acc.kind != AccountKind::Official {
            continue;
        }
        if let (Some(nid), Some(port)) = (acc.node_id.as_deref(), acc.local_port) {
            if node_ids.contains(nid) {
                wanted.insert(port, true);
                if let Some(split) = crate::guard_spec::split_port(port) {
                    wanted.insert(split, true);
                }
            }
        }
    }
    wanted.insert(crate::guard_spec::SHELL_SPLIT_PORT, true);
    for b in &state.magpie_bindings {
        if let (Some(nid), Some(port)) = (b.node_id.as_deref(), b.local_port) {
            if node_ids.contains(nid) {
                wanted.entry(port).or_insert(false);
            }
        }
    }
    if let Some(ref slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > Utc::now().timestamp() && node_ids.contains(slot.node_id.as_str()) {
            wanted.entry(slot.local_port).or_insert(false);
        }
    }

    let mut keep: HashSet<String> = HashSet::new();
    for (port, official) in &wanted {
        let fname = format!("port-{port}.json");
        let body = serde_json::to_vec_pretty(&enforced_settings_json(*port, *official))
            .map_err(|e| format!("序列化强制配置失败: {e}"))?;
        atomic_write_if_changed(&dir.join(&fname), &body, 0o600, false)?;
        keep.insert(fname);
        // Official split ports also get a `/usage`-scoped variant (identical proxy & all 11
        // anti-telemetry vars, omitting only CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC).
        if *official {
            let usage_fname = format!("port-{port}-usage.json");
            let usage_body = serde_json::to_vec_pretty(&enforced_settings_json(*port, false))
                .map_err(|e| format!("序列化强制配置失败: {e}"))?;
            atomic_write_if_changed(&dir.join(&usage_fname), &usage_body, 0o600, false)?;
            keep.insert(usage_fname);
        }
    }
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if !keep.contains(&fname) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

fn current_uid() -> &'static str {
    sys_fast::current_uid_str()
}

fn xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn browser_broker_plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{}.plist", crate::guard_spec::BROWSER_BROKER_LABEL))
}

/// True when the browser broker LaunchAgent is loaded in the user's GUI domain.
pub fn browser_broker_loaded() -> bool {
    sys_fast::launchctl_service_info(crate::guard_spec::BROWSER_BROKER_LABEL, false).0
}

/// Install / refresh the out-of-sandbox browser broker LaunchAgent (WatchPaths on the queue dir).
/// Chrome cannot run inside the L1 sandbox, so sandboxed Claude sessions only enqueue login URLs.
pub fn ensure_browser_broker_agent() -> Result<(), String> {
    let root = hub_root();
    let queue = root.join("runtime").join("browser-queue");
    fs::create_dir_all(&queue).map_err(|e| format!("创建浏览器队列目录失败: {e}"))?;
    let _ = fs::set_permissions(&queue, fs::Permissions::from_mode(0o700));
    let logs = root.join("logs");
    let _ = fs::create_dir_all(&logs);

    let label = crate::guard_spec::BROWSER_BROKER_LABEL;
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>{browser}</string>
    <string>--broker</string>
  </array>
  <key>WatchPaths</key>
  <array>
    <string>{queue}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>AbandonProcessGroup</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>1</integer>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardErrorPath</key>
  <string>{errlog}</string>
</dict>
</plist>
"#,
        browser = xml_text(&browser_bin_path().to_string_lossy()),
        queue = xml_text(&queue.to_string_lossy()),
        errlog = xml_text(&logs.join("browser-broker.log").to_string_lossy()),
    );

    let plist_path = browser_broker_plist_path();
    if let Some(parent) = plist_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let changed = fs::read_to_string(&plist_path).ok().as_deref() != Some(plist.as_str());
    if changed {
        atomic_write(&plist_path, plist.as_bytes(), 0o644)?;
    }
    if changed || !browser_broker_loaded() {
        let domain = format!("gui/{}", current_uid());
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("{domain}/{label}")])
            .output();
        let out = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain])
            .arg(&plist_path)
            .output()
            .map_err(|e| format!("加载浏览器启动器失败: {e}"))?;
        sys_fast::invalidate_launchctl_cache();
        if !out.status.success()
            && !sys_fast::launchctl_service_info(crate::guard_spec::BROWSER_BROKER_LABEL, true).0
        {
            return Err(format!(
                "加载浏览器启动器失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(())
}

/// Unload and remove the out-of-sandbox browser broker LaunchAgent.
pub fn uninstall_browser_broker_agent() -> Result<(), String> {
    let label = crate::guard_spec::BROWSER_BROKER_LABEL;
    let domain = format!("gui/{}", current_uid());
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &format!("{domain}/{label}")])
        .output();
    sys_fast::invalidate_launchctl_cache();
    let plist_path = browser_broker_plist_path();
    if plist_path.exists() {
        fs::remove_file(&plist_path)
            .map_err(|e| format!("移除浏览器中转 LaunchAgent 配置失败: {e}"))?;
    }
    Ok(())
}

/// Loopback port of Magpie's gateway from ~/.claude/settings.json `env.ANTHROPIC_BASE_URL`.
pub fn magpie_gateway_port() -> Option<u16> {
    let raw = fs::read_to_string(home_dir().join(".claude").join("settings.json")).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    let url_s = v.pointer("/env/ANTHROPIC_BASE_URL")?.as_str()?.trim().to_string();
    let u = url::Url::parse(&url_s).ok()?;
    let host = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    if host != "127.0.0.1" && host != "localhost" && host != "::1" {
        return None;
    }
    // Clash / Surge / v2rayN / legacy docker ports are never allowed in any sandbox profile.
    u.port_or_known_default()
        .filter(|p| !crate::guard_spec::KNOWN_LOCAL_PROXY_PORTS.contains(p))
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
        atomic_write_if_changed(&wrapper_path, body.as_bytes(), 0o700, false)?;
    }

    Ok(())
}

pub fn get_accounts_runtime_info(state: &AppState) -> Vec<AccountRuntimeInfo> {
    let node_map: HashMap<&str, &crate::models::ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // Detect shared node_id, shared exact exit_ip, AND shared IPv4 /24 subnet across Claude accounts!
    let mut node_to_accounts: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut ip_to_accounts: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut subnet_to_accounts: HashMap<String, Vec<(String, String)>> = HashMap::new();

    let mut record_claude_user = |nid: &str, id: String, name: String| {
        node_to_accounts
            .entry(nid.to_string())
            .or_default()
            .push((id.clone(), name.clone()));
        if let Some(ip) = node_map
            .get(nid)
            .and_then(|n| n.last_probe.as_ref())
            .and_then(|p| p.exit_ip.as_ref())
        {
            ip_to_accounts
                .entry(ip.clone())
                .or_default()
                .push((id.clone(), name.clone()));
            if let Some(sub) = crate::ip_checkers::ipv4_slash24(ip) {
                subnet_to_accounts
                    .entry(sub)
                    .or_default()
                    .push((id, name));
            }
        }
    };

    for acc in &state.accounts {
        if acc.kind == AccountKind::Official {
            if let Some(nid) = &acc.node_id {
                record_claude_user(nid, acc.id.clone(), acc.name.clone());
            }
        }
    }
    for b in &state.magpie_bindings {
        if let Some(nid) = &b.node_id {
            record_claude_user(nid, b.id.clone(), format!("Magpie · {}", b.label));
        }
    }
    for s in &state.hardware_slots {
        if s.enabled {
            if let Some(nid) = &s.node_id {
                record_claude_user(nid, s.id.clone(), format!("硬件槽 · {}", s.name));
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

    let local_bin = home_dir().join(".local").join("bin");
    // Shared short-TTL process snapshot (zero pgrep/ps subprocess forks across all accounts!)
    let proc_snap = sys_fast::process_snapshot();

    state
        .accounts
        .iter()
        .map(|acc| {
            let cli_command = format!("claude-{}", acc.alias);
            let wrapper_installed = local_bin.join(&cli_command).is_file();
            let port_listening = acc.local_port.map(is_port_listening).unwrap_or(false);

            let claude_json_summary = if acc.kind == AccountKind::Official {
                acc.config_dir
                    .as_deref()
                    .map(|d| read_cached_claude_json(Path::new(d).join(".claude.json").as_path()))
                    .unwrap_or_default()
            } else {
                CachedClaudeJson::default()
            };

            let (logged_in, email_masked, keychain_service) = match acc.kind {
                AccountKind::Magpie => {
                    let (has_magpie, _) = crate::installer::detect_magpie();
                    (has_magpie, None, Some("~/.claude/settings.json".to_string()))
                }
                AccountKind::Official => {
                    let kc = keychain_service_for_config_dir(acc.config_dir.as_deref());
                    let email = claude_json_summary.email.as_deref();
                    // Short-circuit: skip Keychain lookup when .claude.json already confirms login!
                    let logged = email.is_some() || keychain_entry_exists(&kc);
                    (logged, email.map(mask_email), Some(kc))
                }
            };

            let mut conflicts: Vec<String> = Vec::new();
            let mut seen_conflict_ids: HashSet<String> = HashSet::new();
            let mut shared_others: Vec<String> = Vec::new();
            if acc.kind == AccountKind::Official {
                if let Some(nid) = &acc.node_id {
                    if let Some(list) = node_to_accounts.get(nid) {
                        for (id, name) in list {
                            if id != &acc.id && seen_conflict_ids.insert(id.clone()) && !conflicts.contains(name) {
                                conflicts.push(name.clone());
                            }
                        }
                    }
                    if let Some(list) = other_provider_by_node.get(nid) {
                        for tag in list {
                            if !shared_others.contains(tag) {
                                shared_others.push(tag.clone());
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
                                if id != &acc.id && seen_conflict_ids.insert(id.clone()) {
                                    conflicts.push(format!("{name} (同出口 IP {ip})"));
                                }
                            }
                        }
                        if let Some(sub) = crate::ip_checkers::ipv4_slash24(ip) {
                            if let Some(list) = subnet_to_accounts.get(&sub) {
                                for (id, name) in list {
                                    if id != &acc.id && seen_conflict_ids.insert(id.clone()) {
                                        conflicts.push(format!("{name} (同 /24 网段 {sub})"));
                                    }
                                }
                            }
                        }
                        if let Some(list) = other_provider_by_ip.get(ip) {
                            for tag in list {
                                if !shared_others.contains(tag) {
                                    shared_others.push(tag.clone());
                                }
                            }
                        }
                    }
                }
            }

            let (active_claude_pids, active_chrome_pids) =
                get_account_active_pids_with_snapshot(acc, &proc_snap);
            let mcp_count = claude_json_summary.mcps.len();
            let mcp_high_risk_count = claude_json_summary
                .mcps
                .iter()
                .filter(|m| m.risk == "high")
                .count();

            AccountRuntimeInfo {
                account_id: acc.id.clone(),
                logged_in,
                email_masked,
                keychain_service,
                port_listening,
                cli_command,
                wrapper_installed,
                ip_conflict_with: conflicts,
                shared_with_other_providers: shared_others,
                active_claude_pids,
                active_chrome_pids,
                mcp_count,
                mcp_high_risk_count,
            }
        })
        .collect()
}

fn is_live_claude_pid(pid: u32) -> bool {
    sys_fast::pid_command_line(pid)
        .is_some_and(|cmd| cmd.to_ascii_lowercase().contains("claude"))
}

pub(crate) fn get_account_active_pids_with_snapshot(
    acc: &AccountProfile,
    proc_snap: &[(u32, String)],
) -> (Vec<u32>, Vec<u32>) {
    let mut claude_pids = Vec::new();
    let pids_dir = hub_root().join("runtime").join("pids").join(&acc.id);
    if let Ok(entries) = fs::read_dir(&pids_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(pid) = raw.trim().parse::<u32>() {
                    let live = proc_snap
                        .iter()
                        .find(|(pp, _)| *pp == pid)
                        .map(|(_, cmd)| cmd.to_ascii_lowercase().contains("claude"))
                        .unwrap_or_else(|| is_live_claude_pid(pid));
                    if live {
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
            for (pid, cmd) in proc_snap {
                if cmd.contains(&needle) && !cmd.contains("--type=") && !cmd.contains("pgrep") {
                    chrome_pids.push(*pid);
                }
            }
        }
    }
    chrome_pids.sort_unstable();
    chrome_pids.dedup();

    (claude_pids, chrome_pids)
}

/// Reliably detect live Claude CLI sessions (via per-account PID registry) and isolated Chrome instances
/// (via exact `--user-data-dir=<profile>` match) for one account — works even on SIP-hardened macOS 26.
pub fn get_account_active_pids(acc: &AccountProfile) -> (Vec<u32>, Vec<u32>) {
    let snap = sys_fast::process_snapshot();
    get_account_active_pids_with_snapshot(acc, &snap)
}

/// Gracefully terminate ONLY this account's Claude CLI sessions and isolated Chrome windows
/// (never touches other accounts or the user's daily browser!).
pub fn terminate_account_processes(acc: &AccountProfile) -> Result<(usize, usize), String> {
    let snap = sys_fast::process_snapshot_fresh();
    let (claude_pids, chrome_pids) = get_account_active_pids_with_snapshot(acc, &snap);
    let claude_count = claude_pids.len();
    let chrome_count = chrome_pids.len();

    let mut all_pids = Vec::with_capacity(claude_count + chrome_count);
    all_pids.extend_from_slice(&claude_pids);
    all_pids.extend_from_slice(&chrome_pids);
    if !all_pids.is_empty() {
        sys_fast::terminate_pids_gracefully(&all_pids, Duration::from_secs(3));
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
    // Fish shell syntax: `set -gx HTTP_PROXY http://...` or `set -x HTTP_PROXY ...`
    if let Some(rest) = trimmed.strip_prefix("set ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let mut idx = 0;
        let mut is_exported = false;
        while idx < tokens.len() && tokens[idx].starts_with('-') {
            if tokens[idx].contains('x') || tokens[idx] == "--export" {
                is_exported = true;
            }
            idx += 1;
        }
        if is_exported && idx + 1 < tokens.len() {
            let var = tokens[idx];
            if SHELL_POLLUTING_VARS.contains(&var) {
                let val = tokens[idx + 1..].join(" ");
                let preview = if var.contains("KEY") || var.contains("TOKEN") {
                    format!("{var}=<已脱敏>")
                } else if val.len() > 48 {
                    format!("{var}={}...", &val[..48])
                } else {
                    format!("{var}={val}")
                };
                return Some((var.to_string(), preview));
            }
        }
        return None;
    }
    let body = trimmed
        .strip_prefix("export ")
        .or_else(|| trimmed.strip_prefix("typeset -x "))
        .or_else(|| trimmed.strip_prefix("declare -x "))
        .map(|s| s.trim())
        .unwrap_or(trimmed);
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
    const RC_FILES: [&str; 7] = [
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".config/fish/config.fish",
    ];
    static CACHE: OnceLock<Mutex<Option<(PathBuf, [Option<sys_fast::FileStamp>; 7], Vec<ShellProxyFinding>)>>> =
        OnceLock::new();
    let home = home_dir();
    let paths = RC_FILES.map(|rc| home.join(rc));
    let stamps = std::array::from_fn(|i| sys_fast::file_stamp(&paths[i]));
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref cached_home, ref cached_stamps, ref findings)) = *guard {
            if *cached_home == home && *cached_stamps == stamps {
                return findings.clone();
            }
        }
    }
    let mut findings = Vec::new();
    for path in &paths {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let is_fish = path.ends_with("config.fish");
        let mut inside_guard = false;
        let mut managed = false;
        for (idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if t == crate::ag_guard::ZSHRC_BEGIN {
                managed = true;
            } else if t == crate::ag_guard::ZSHRC_END {
                managed = false;
            }
            if managed {
                continue;
            }
            if t.contains("claude-proxy-hub-guard: start") || t.contains("CLAUDE_HUB_ACTIVE_ALIAS") {
                inside_guard = true;
                continue;
            }
            if t.contains("claude-proxy-hub-guard: end")
                || (inside_guard && ((!is_fish && t == "fi") || (is_fish && t == "end")))
            {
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
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((home, stamps, findings.clone()));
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

    for rc_name in [
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".config/fish/config.fish",
    ] {
        let path = home.join(rc_name);
        if !path.exists() {
            continue;
        }
        let is_fish = rc_name.ends_with("config.fish");
        let resolved = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let Ok(content) = fs::read_to_string(&resolved) else {
            continue;
        };

        let mut inside_guard = false;
        let mut managed = false;
        let mut changed = false;
        let mut out_lines: Vec<String> = Vec::new();

        for line in content.lines() {
            let t = line.trim();
            if t == crate::ag_guard::ZSHRC_BEGIN {
                managed = true;
            }
            if managed {
                managed = t != crate::ag_guard::ZSHRC_END;
                out_lines.push(line.to_string());
                continue;
            }
            if t.contains("claude-proxy-hub-guard: start") || t.contains("CLAUDE_HUB_ACTIVE_ALIAS") {
                inside_guard = true;
                out_lines.push(line.to_string());
                continue;
            }
            if t.contains("claude-proxy-hub-guard: end")
                || (inside_guard && ((!is_fish && t == "fi") || (is_fish && t == "end")))
            {
                inside_guard = false;
                out_lines.push(line.to_string());
                continue;
            }
            if !inside_guard && match_shell_polluting_var(line).is_some() {
                changed = true;
                wrapped_total += 1;
                out_lines.push("# claude-proxy-hub-guard: start (保留日常终端代理，仅在 Claude 隔离会话内跳过)".to_string());
                if is_fish {
                    out_lines.push("if not set -q CLAUDE_HUB_ACTIVE_ALIAS".to_string());
                    out_lines.push(format!("  {line}"));
                    out_lines.push("end".to_string());
                } else {
                    out_lines.push("if [ -z \"${CLAUDE_HUB_ACTIVE_ALIAS:-}\" ]; then".to_string());
                    out_lines.push(format!("  {line}"));
                    out_lines.push("fi".to_string());
                }
                out_lines.push("# claude-proxy-hub-guard: end".to_string());
            } else {
                out_lines.push(line.to_string());
            }
        }

        if changed {
            // Backup original file before modifying
            let safe_rc = rc_name.trim_start_matches('.').replace('/', "_");
            let backup_name = format!(
                "{}.{}.bak",
                safe_rc,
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
    let Some(text) = sys_fast::scutil_proxy_output() else {
        return SystemProxyInfo {
            enabled: false,
            http_proxy: None,
            https_proxy: None,
            socks_proxy: None,
            conflicts_with_claude: false,
        };
    };
    let mut kv: HashMap<&str, &str> = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            kv.insert(k.trim(), v.trim());
        }
    }

    let http_proxy = if kv.get("HTTPEnable").copied() == Some("1") {
        match (kv.get("HTTPProxy"), kv.get("HTTPPort")) {
            (Some(h), Some(p)) => Some(format!("{h}:{p}")),
            _ => None,
        }
    } else {
        None
    };
    let https_proxy = if kv.get("HTTPSEnable").copied() == Some("1") {
        match (kv.get("HTTPSProxy"), kv.get("HTTPSPort")) {
            (Some(h), Some(p)) => Some(format!("{h}:{p}")),
            _ => None,
        }
    } else {
        None
    };
    let socks_proxy = if kv.get("SOCKSEnable").copied() == Some("1") {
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
        reason: "本地子进程 MCP：若脱离 L1 沙箱垫片运行或自行连接非 Anthropic 域名，不受 L2 pf / L3 Clash 拦截且可能忽略 HTTP_PROXY 暴露真实 IP。".to_string(),
    }
}

fn scan_mcp_in_claude_json(
    path: &Path,
    scope: &str,
    account_id: Option<String>,
    account_name: &str,
) -> Vec<McpServerFinding> {
    let summary = read_cached_claude_json(path);
    summary
        .mcps
        .into_iter()
        .map(|m| McpServerFinding {
            scope: scope.to_string(),
            account_id: account_id.clone(),
            account_name: account_name.to_string(),
            server_name: m.server_name,
            transport: m.transport,
            target: m.target,
            risk: m.risk,
            reason: m.reason,
        })
        .collect()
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
        let banner = format!("=== Isola · {} ({}) ===", acc.name, acc.alias);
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
    // The Hub app is not sandboxed: launch directly (the script still re-checks the pf guard and
    // that the account port is held by our sing-box before Chrome starts).
    // Claude login strictly uses copy-link mode for fingerprint browsers (never opens host Chrome).
    let urls: &[&str] = &["https://claude.ai"];
    let out = Command::new(&browser)
        .args(["--now", &acc.alias])
        .args(urls)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("启动隔离浏览器失败: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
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
    inspector_pid: Option<u32>,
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

    // pf guard must be live, and the port must be held ONLY by the Hub's own sing-box
    // (a squatter / Clash / docker listener on it would carry the checker pages instead).
    // A temporary inspector sing-box is matched by its own pid instead.
    let gate = crate::installer::verify_firewall_ready_for_launch().and_then(|_| {
        let owned = match inspector_pid {
            Some(pid) => crate::singbox::port_held_only_by_pid(port, pid),
            None => crate::singbox::hub_owns_port(port),
        };
        if owned {
            Ok(())
        } else {
            Err(format!(
                "代理端口 127.0.0.1:{port} 未由 Isola 内置代理引擎独占监听，已阻止启动检测浏览器。"
            ))
        }
    });
    if let Err(err) = gate {
        if let Some(cb) = on_exit {
            cb();
        }
        return Err(err);
    }

    let home_path = home_dir();
    let chrome_candidates = [
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        home_path.join("Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        home_path.join("Applications/Chromium.app/Contents/MacOS/Chromium"),
        PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        home_path.join("Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
    ];
    let Some(app_bin) = chrome_candidates.into_iter().find(|p| p.is_file()) else {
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
            // XML values: Chrome opens a bare "(en-US)" / "en_US" as a web page.
            "-AppleLanguages",
            "<array><string>en-US</string></array>",
            "-AppleLocale",
            "<string>en_US</string>",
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
            let listening = tokio::time::timeout(
                Duration::from_millis(200),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .is_ok_and(|r| r.is_ok());
            if !listening {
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

    let mut subnet_groups: HashMap<String, Vec<String>> = HashMap::new();
    for item in &items {
        if let Some(sub) = item
            .exit_ip
            .as_deref()
            .and_then(crate::ip_checkers::ipv4_slash24)
        {
            subnet_groups
                .entry(sub)
                .or_default()
                .push(item.account_name.clone());
        }
    }
    let mut shared_subnets: Vec<String> = subnet_groups
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(sub, names)| format!("{sub}: {}", names.join(" / ")))
        .collect();
    shared_subnets.sort();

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
        if shared_subnets.is_empty() {
            format!(
                "全部 {} 个账号隔离校验通过：独立出口 IP（无同 /24 网段碰撞）、独立配置目录、独立 Keychain 槽位、Sentry+Datadog 遥测拦截与 Magpie 物理隔离均正常（为防风控关联，并发审计不会同时向 Anthropic 发探测包）。",
                items.len()
            )
        } else {
            format!(
                "全部 {} 个账号独立出口 IP 与隔离项通过，但检测到同 /24 网段碰撞（{}），建议分散到不同网段节点以降低跨号关联风险。",
                items.len(),
                shared_subnets.join("；")
            )
        }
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

fn render_template(tpl: &str, hub_root_q: &str) -> String {
    tpl.replace("@@MARKER@@", WRAPPER_MARKER)
        .replace("@@HUB_ROOT_Q@@", hub_root_q)
        .replace("@@GUARD_FNS@@", &guard_bash_functions())
}

fn render_magpie_signin_browser_script(hub_root_q: &str) -> String {
    render_template(
        include_str!("templates/claude-hub-magpie-signin-browser.sh"),
        hub_root_q,
    )
}

fn render_browser_script(hub_root_q: &str) -> String {
    render_template(include_str!("templates/claude-hub-browser.sh"), hub_root_q)
}

/// Bash functions shared by the shim and the browser broker (L2 pf guard check + listener ownership).
fn guard_bash_functions() -> String {
    let guard_status_q = shell_quote(crate::guard_spec::PF_GUARD_STATUS_FILE);
    let guard_max_age = crate::guard_spec::PF_GUARD_STATUS_MAX_AGE_SECS;
    let canary_ip = crate::guard_spec::PF_CANARY_IP;
    let canary_port = crate::guard_spec::PF_CANARY_PORT;
    format!(
        r#"# L2 system pf guard (root LaunchDaemon) must be live: fresh root-owned status file AND
# the TEST-NET canary must be actively REFUSED by pf right now.
require_network_guard() {{
  local st={guard_status_q} k v ok="" ts="" now out
  local hint='请打开 Isola「环境引导」一键安装/修复「系统级断网护栏」。'
  if [[ ! -f "$st" || -L "$st" || "$(/usr/bin/stat -f '%u' "$st" 2>/dev/null || echo x)" != "0" ]]; then
    printf '已阻止启动：未检测到系统级断网护栏（pf）。\n%s\n' "$hint" >&2
    exit 1
  fi
  while IFS='=' read -r k v; do
    case "$k" in
      ok) ok="$v" ;;
      ts) ts="$v" ;;
    esac
  done < "$st"
  now="$(/bin/date +%s)"
  if [[ "$ok" != "1" || ! "$ts" =~ ^[0-9]+$ ]] || (( now - ts > {guard_max_age} )); then
    printf '已阻止启动：系统级断网护栏状态异常或已过期。\n%s\n' "$hint" >&2
    exit 1
  fi
  local src_ip="" def_if="" cand_if="" cand_ip=""
  # Under Clash/VPN TUN (utun* 198.18.0.0), XNU pf still blocks the SYN, but its synthesized RST
  # to 198.18.0.0 lacks a lo0 host route and times out. Bind the probe source IP to a local
  # non-TUN interface so XNU delivers pf's RST locally while still traversing the live pf ruleset.
  def_if="$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/interface:/ {{print $2; exit}}' || true)"
  if [[ -n "$def_if" && "$def_if" != utun* && "$def_if" != lo* ]]; then
    cand_ip="$(/usr/sbin/ipconfig getifaddr "$def_if" 2>/dev/null || true)"
    case "$cand_ip" in
      ""|127.*|169.254.*|198.18.*|198.19.*) ;;
      *) src_ip="$cand_ip" ;;
    esac
  fi
  if [[ -z "$src_ip" ]]; then
    for cand_if in en0 en1 en2 en3 en4 en5 en6 en7 en8; do
      cand_ip="$(/usr/sbin/ipconfig getifaddr "$cand_if" 2>/dev/null || true)"
      case "$cand_ip" in
        ""|127.*|169.254.*|198.18.*|198.19.*) continue ;;
        *) src_ip="$cand_ip"; break ;;
      esac
    done
  fi
  if [[ -n "$src_ip" ]]; then
    out="$(/usr/bin/nc -s "$src_ip" -z -v -G 2 {canary_ip} {canary_port} 2>&1 || true)"
  else
    out="$(/usr/bin/nc -z -v -G 2 {canary_ip} {canary_port} 2>&1 || true)"
  fi
  if [[ "$out" == *"refused"* ]]; then
    return 0
  fi
  # Nested claude inside our L1 sandbox: non-loopback egress is kernel-denied (the parent already
  # passed this check and the sandbox is inherited, it can only get stricter).
  if [[ -n "${{CC_SANDBOX_PORT:-}}" && "$out" == *"not permitted"* ]]; then
    return 0
  fi
  printf '已阻止启动：系统级断网护栏未生效（pf 金丝雀探测失败）。\n%s\n' "$hint" >&2
  exit 1
}}

# The port must be held ONLY by OUR sing-box binary: every listener on it (127.0.0.1, ::1 or
# wildcard) must be $HUB_ROOT/bin/sing-box (no Clash, Docker, squatter sharing the port).
require_hub_listener() {{
  local port="$1" pids pid exe expected_bin
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  expected_bin="$HUB_ROOT/bin/sing-box"
  if [[ -d "$HUB_ROOT/bin" ]]; then
    expected_bin="$(cd -P "$HUB_ROOT/bin" 2>/dev/null && /bin/pwd -P || printf '%s' "$HUB_ROOT/bin")/sing-box"
  fi
  pids="$(/usr/sbin/lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null || true)"
  [[ -n "$pids" ]] || return 1
  for pid in $pids; do
    # lsof, not ps: ps is setuid and cannot run inside a sandbox (nested launches).
    # LC_ALL=en_US.UTF-8 prevents lsof from hex-escaping non-ASCII UTF-8 usernames/paths.
    exe="$(LC_ALL=en_US.UTF-8 /usr/sbin/lsof -a -p "$pid" -d txt -Fn 2>/dev/null | /usr/bin/awk '/^n/ && !seen {{print substr($0,2); seen=1}}' || true)"
    [[ "$exe" == "$expected_bin" || "$exe" == "$HUB_ROOT/bin/sing-box" ]] || return 1
  done
  return 0
}}
"#
    )
}

fn port_list(ports: &[u16]) -> String {
    ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")
}

/// Sandbox profile builders shared by the claude shim and the Antigravity launcher.
fn sandbox_bash_functions() -> String {
    include_str!("templates/isola-sandbox.sh").replace(
        "@@KNOWN_PROXY_PORTS@@",
        &port_list(crate::guard_spec::KNOWN_LOCAL_PROXY_PORTS),
    )
}

/// Ports and Clash settings the split profiles are built from (`runtime/split.env`).
fn split_env_content(state: &AppState) -> String {
    let splits = crate::singbox::split_ports(state);
    let clash = crate::singbox::normal_clash_port(state);
    let ag = crate::singbox::antigravity_split_port(state);
    let ag_detour_port = state
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| {
            state
                .service_accounts
                .iter()
                .find(|a| a.id == aid && a.provider == ServiceProvider::Antigravity)
        })
        .and_then(|sa| sa.node_id.as_deref())
        .and_then(|nid| state.nodes.iter().find(|n| n.id == nid))
        .filter(|n| n.detour_enabled && n.detour_port != 0)
        .map(|n| n.detour_port.to_string())
        .unwrap_or_default();
    let account_splits: Vec<u16> = splits
        .iter()
        .copied()
        .filter(|p| *p != crate::guard_spec::SHELL_SPLIT_PORT && Some(*p) != ag)
        .collect();
    // Residential / other-account inbounds, known proxies, browser control ports and Clash itself
    // (the launcher re-allows Clash only while its guard rules are live).
    let mut blocked: Vec<u16> = crate::storage::hub_used_ports(state)
        .into_iter()
        .filter(|p| !splits.contains(p))
        .chain(crate::guard_spec::KNOWN_LOCAL_PROXY_PORTS.iter().copied())
        .chain(crate::guard_spec::BLOCKED_LOCAL_CONTROL_PORTS.iter().copied())
        .chain(std::iter::once(clash))
        .filter(|p| *p != 0)
        .collect();
    blocked.sort_unstable();
    blocked.dedup();
    let relay_port = crate::split_relay::active_split_relay_port()
        .map(|p| p.to_string())
        .unwrap_or_default();
    format!(
        "SPLIT_SHELL_PORT={}\nSPLIT_AG_PORT={}\nAG_DETOUR_PORT={}\nSPLIT_ACCOUNT_PORTS={}\nSPLIT_RELAY_PORT={}\nCLASH_PORT={}\nBLOCKED_PORTS={}\n",
        crate::guard_spec::SHELL_SPLIT_PORT,
        shell_quote(&ag.map(|p| p.to_string()).unwrap_or_default()),
        shell_quote(&ag_detour_port),
        shell_quote(&port_list(&account_splits)),
        shell_quote(&relay_port),
        clash,
        shell_quote(&port_list(&blocked)),
    )
}

/// The Antigravity launcher (`bin/isola-ag-launch <real-binary> args...`).
fn render_antigravity_launch_script(hub_root_q: &str) -> String {
    render_template(include_str!("templates/isola-ag-launch.sh"), hub_root_q)
        .replace("@@SANDBOX_FNS@@", &sandbox_bash_functions())
}

fn render_claude_hub_shim_script(hub_root_q: &str) -> String {
    let guard_fns = guard_bash_functions();
    let sandbox_fns = sandbox_bash_functions();
    let canary_ip = crate::guard_spec::PF_CANARY_IP;
    let canary_port = crate::guard_spec::PF_CANARY_PORT;
    format!(
        r#"#!/usr/bin/env bash
{WRAPPER_MARKER}
set -Eeuo pipefail
umask 077

HUB_ROOT={hub_root_q}
PROFILES_DIR="$HUB_ROOT/runtime/profiles"
DEFAULT_FILE="$HUB_ROOT/runtime/default-account"

versions_dir="$HOME/.local/share/claude/versions"
real_claude=""
if [[ -d "$versions_dir" ]]; then
  # Filter to executable regular files BEFORE version-sorting so stray temp files never break launch.
  latest=""
  while IFS= read -r ver_name; do
    [[ -n "$ver_name" && -f "$versions_dir/$ver_name" && -x "$versions_dir/$ver_name" ]] && latest="$ver_name"
  done < <(/bin/ls -1 "$versions_dir" 2>/dev/null | /usr/bin/sort -V || true)
  if [[ -n "$latest" ]]; then
    real_claude="$versions_dir/$latest"
  fi
fi
# Fallback to Homebrew / npm / version-manager installs (never recursing back into our own shim).
if [[ -z "$real_claude" ]]; then
  shim_self="$HUB_ROOT/bin/claude-hub-shim"
  for cand in \
    "/opt/homebrew/bin/claude" \
    "/usr/local/bin/claude" \
    "$HOME/.volta/bin/claude" \
    "$HOME/.asdf/shims/claude" \
    "$HOME/.local/share/mise/shims/claude" \
    "$HOME/.npm-global/bin/claude" \
    "$HOME/.bun/bin/claude" \
    "$HOME/Library/pnpm/claude" \
    "$HOME/.local/share/pnpm/claude"; do
    if [[ -f "$cand" && -x "$cand" ]]; then
      link_target="$(/usr/bin/readlink "$cand" 2>/dev/null || true)"
      if [[ "$cand" != "$shim_self" && "$link_target" != "$shim_self" ]]; then
        real_claude="$cand"
        break
      fi
    fi
  done
fi
# Invoked through a redirected IDE-bundled claude (symlink to this shim): run that extension's own
# version-matched binary. Every branch below still wraps it in sandbox-exec.
case "$0" in
  */anthropic.claude-code-*/resources/native-binar*/claude)
    ide_orig="$(/usr/bin/dirname "$0")/claude.hub-original"
    if [[ -f "$ide_orig" && ! -L "$ide_orig" && -x "$ide_orig" ]]; then
      real_claude="$ide_orig"
    fi
    ;;
esac
if [[ -z "$real_claude" ]]; then
  printf '错误：未在 %s 或常见安装目录找到可用的 claude 可执行文件。\n' "$versions_dir" >&2
  exit 1
fi

{sandbox_fns}
{guard_fns}

# Per-port pinned settings (flag settings outrank user/project/local settings `env`).
enforced_settings_file() {{
  local f="$HUB_ROOT/runtime/enforced/port-$1.json"
  if [[ ! -f "$f" || -L "$f" ]]; then
    printf '已阻止启动：缺少端口 %s 的强制配置文件，请打开 Isola 同步一次。\n' "$1" >&2
    return 1
  fi
  printf '%s' "$f"
}}

# Build final claude CLI args in CLAUDE_ARGS, merging any caller-supplied --settings (e.g. from
# Orca or Magpie) with our enforced per-port JSON so enforced `env` keys ALWAYS take precedence
# while preserving caller flags (fastMode, statusLine, disableDeepLinkRegistration, etc.).
# Without merging, a trailing `--settings {{...}}` from the caller overrides an earlier `--settings`.
prepare_enforced_claude_args() {{
  local enf="$1"
  shift
  local filtered=() caller_settings=() end_of_opts=0 a merged_json
  while [[ $# -gt 0 ]]; do
    a="$1"
    shift
    if [[ "$end_of_opts" == "1" ]]; then
      filtered+=("$a")
      continue
    fi
    if [[ "$a" == "--" ]]; then
      end_of_opts=1
      filtered+=("$a")
    elif [[ "$a" == "--settings" && $# -gt 0 ]]; then
      caller_settings+=("$1")
      shift
    elif [[ "$a" == --settings=* ]]; then
      caller_settings+=("${{a#--settings=}}")
    else
      filtered+=("$a")
    fi
  done

  if [[ "${{#caller_settings[@]}}" -eq 0 ]]; then
    CLAUDE_ARGS=(--settings "$enf" ${{filtered[@]+"${{filtered[@]}}"}})
    return 0
  fi

  merged_json="$(/usr/bin/perl -MJSON::PP -e '
    use strict;
    use warnings;
    my $enf_path = shift @ARGV;
    my $codec = JSON::PP->new->utf8;
    my $read_file = sub {{
      my ($p) = @_;
      open my $fh, "<:raw", $p or return undef;
      local $/;
      my $data = <$fh>;
      close $fh;
      return $data;
    }};
    my $enf_raw = $read_file->($enf_path);
    die "unreadable enforced settings\n" unless defined $enf_raw;
    my $enf = eval {{ $codec->decode($enf_raw) }};
    die "invalid enforced settings\n" if $@ || ref($enf) ne "HASH";

    my %merged;
    for my $raw (@ARGV) {{
      my $s = $raw;
      $s =~ s/\A\s+//;
      my $json_bytes;
      if ($s =~ /\A\{{/) {{
        $json_bytes = $raw;
      }} elsif (-f $raw && -r $raw) {{
        $json_bytes = $read_file->($raw);
      }}
      next unless defined $json_bytes;
      my $obj = eval {{ $codec->decode($json_bytes) }};
      if ($@ || ref($obj) ne "HASH") {{
        warn "[Isola] warning: ignoring malformed caller --settings\n";
        next;
      }}
      for my $k (keys %$obj) {{
        if ($k eq "env" && ref($obj->{{env}}) eq "HASH") {{
          $merged{{env}} = {{}} unless ref($merged{{env}}) eq "HASH";
          $merged{{env}}{{$_}} = $obj->{{env}}{{$_}} for keys %{{$obj->{{env}}}};
        }} else {{
          $merged{{$k}} = $obj->{{$k}};
        }}
      }}
    }}
    for my $k (keys %$enf) {{
      if ($k eq "env" && ref($enf->{{env}}) eq "HASH") {{
        $merged{{env}} = {{}} unless ref($merged{{env}}) eq "HASH";
        $merged{{env}}{{$_}} = $enf->{{env}}{{$_}} for keys %{{$enf->{{env}}}};
      }} else {{
        $merged{{$k}} = $enf->{{$k}};
      }}
    }}
    print $codec->canonical->encode(\%merged);
  ' "$enf" "${{caller_settings[@]}}")" || {{
    printf '已阻止启动：合并强制配置文件失败，请检查 %s。\n' "$enf" >&2
    return 1
  }}
  CLAUDE_ARGS=(--settings "$merged_json" ${{filtered[@]+"${{filtered[@]}}"}})
}}

read_magpie_url() {{
  # plutil, not osascript: osascript is denied inside a sandbox (nested launches).
  /usr/bin/plutil -extract env.ANTHROPIC_BASE_URL raw -o - "$HOME/.claude/settings.json" 2>/dev/null || true
}}

# Prints the loopback port of a loopback Magpie base URL (empty otherwise).
loopback_url_port() {{
  local url="$1"
  if [[ "$url" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:([0-9]+))?(/|$) ]]; then
    if [[ -n "${{BASH_REMATCH[3]}}" ]]; then
      printf '%s' "${{BASH_REMATCH[3]}}"
    elif [[ "$url" == https://* ]]; then
      printf '443'
    else
      printf '80'
    fi
  fi
}}

check_local_clash_port() {{
  local p="$1"
  [[ "$p" =~ ^[1-9][0-9]*$ ]] || return 1
  /usr/bin/nc -z -G 1 127.0.0.1 "$p" >/dev/null 2>&1
}}

record_middleware_demand() {{
  local mw="$1" port="${{2:-0}}" reason="${{3:-}}"
  local dir="$HUB_ROOT/runtime/demand"
  [[ -d "$dir" ]] || /bin/mkdir -m 700 -p "$dir" 2>/dev/null || true
  local tmp="$dir/$mw.tmp.$$"
  if printf '%s\t%s\t%s\n' "$(/bin/date +%s)" "$port" "$reason" > "$tmp" 2>/dev/null; then
    /bin/chmod 600 "$tmp" 2>/dev/null || true
    /bin/mv -f "$tmp" "$dir/$mw" 2>/dev/null || /bin/rm -f "$tmp" 2>/dev/null || true
  fi
}}

apply_common_antitelemetry() {{
  unset CLAUDE_HUB_ACTIVE_ALIAS
  unset CLAUDE_CODE_ENABLE_TELEMETRY CLAUDE_CODE_ENHANCED_TELEMETRY_BETA
  unset OTEL_EXPORTER_OTLP_ENDPOINT OTEL_EXPORTER_OTLP_HEADERS
  unset OTEL_EXPORTER_OTLP_METRICS_ENDPOINT OTEL_EXPORTER_OTLP_LOGS_ENDPOINT
  unset OTEL_RESOURCE_ATTRIBUTES BETA_TRACING_ENDPOINT BUN_CRASH_REPORT_URL
  unset GLOBAL_AGENT_HTTP_PROXY GLOBAL_AGENT_HTTPS_PROXY GLOBAL_AGENT_NO_PROXY
  unset GRPC_PROXY grpc_proxy NO_GRPC_PROXY no_grpc_proxy FTP_PROXY ftp_proxy SSLKEYLOGFILE
  # Strip CI/remote/eval/container fingerprint env vars that Claude Code 2.1+ reads into headers/telemetry
  unset GITHUB_ACTIONS GITHUB_EVENT_NAME RUNNER_ENVIRONMENT RUNNER_OS
  unset CLAUDE_CODE_REMOTE CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE
  unset CLAUDE_CODE_CONTAINER_ID CLAUDE_CODE_REMOTE_SESSION_ID CLAUDE_CODE_SESSION_ORIGIN
  unset CLAUDE_CODE_ENTRYPOINT_ON_REQUESTS CLAUDE_CODE_ADDITIONAL_PROTECTION
  unset KUBERNETES_SERVICE_HOST SWE_BENCH_RUN_ID SWE_BENCH_INSTANCE_ID SWE_BENCH_TASK_ID CLAUBBIT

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
  export CLAUDE_CODE_IDE_SKIP_AUTO_INSTALL=1
}}

find_project_account() {{
  local dir="$PWD" my_uid f candidate
  my_uid="$(/usr/bin/id -u)"
  while [[ "$dir" != "/" && -n "$dir" ]]; do
    f="$dir/.claude-hub-account"
    # Only trust regular non-symlink files owned by current user (explicit /usr/bin/stat avoids GNU coreutils conflict)
    if [[ -f "$f" && ! -L "$f" ]]; then
      if [[ "$(/usr/bin/stat -f '%u' "$f" 2>/dev/null || echo -1)" == "$my_uid" ]]; then
        candidate="$(/usr/bin/tr -d ' \t\r\n' < "$f")"
        # Never allow a repo file to silently downgrade to magpie
        if [[ -n "$candidate" && "$candidate" != "magpie" ]]; then
          printf '%s' "$candidate"
          return 0
        fi
      fi
    fi
    dir="$(/usr/bin/dirname "$dir")"
  done
  return 1
}}

try_profile_update_candidate() {{
  local f="$1"
  [[ -f "$f" && ! -L "$f" ]] || return 1
  local PROFILE_ID="" PROFILE_NAME="" PROFILE_ALIAS="" PROFILE_KIND="" PROFILE_NODE_BOUND="" PROFILE_PORT="" PROFILE_DETOUR_PORT="" PROFILE_TZ=""
  # shellcheck source=/dev/null
  source "$f"
  [[ "$PROFILE_KIND" == "official" && "${{PROFILE_NODE_BOUND:-0}}" == "1" ]] || return 1
  [[ "${{PROFILE_PORT:-}}" =~ ^[1-9][0-9]{{0,4}}$ ]] && (( PROFILE_PORT <= 65535 )) || return 1
  if [[ -z "$FIRST_BOUND_PORT" ]]; then
    FIRST_BOUND_PORT="$PROFILE_PORT"
    FIRST_BOUND_LABEL="官方账号「${{PROFILE_NAME:-$PROFILE_ALIAS}}」"
  fi
  if require_hub_listener "$PROFILE_PORT"; then
    UPDATE_PORT="$PROFILE_PORT"
    UPDATE_DETOUR_PORT="${{PROFILE_DETOUR_PORT:-}}"
    UPDATE_TZ="${{PROFILE_TZ:-America/Los_Angeles}}"
    UPDATE_LABEL="官方账号「${{PROFILE_NAME:-$PROFILE_ALIAS}}」"
    return 0
  fi
  return 1
}}

try_magpie_binding_update_candidate() {{
  local f="$1"
  [[ -f "$f" && ! -L "$f" ]] || return 1
  local MB_ID="" MB_NAME="" MB_DIR_HASH="" MB_NODE_BOUND="" MB_PORT="" MB_DETOUR_PORT="" MB_TZ=""
  # shellcheck source=/dev/null
  source "$f"
  [[ "${{MB_NODE_BOUND:-0}}" == "1" ]] || return 1
  [[ "${{MB_PORT:-}}" =~ ^[1-9][0-9]{{0,4}}$ ]] && (( MB_PORT <= 65535 )) || return 1
  if [[ -z "$FIRST_BOUND_PORT" ]]; then
    FIRST_BOUND_PORT="$MB_PORT"
    FIRST_BOUND_LABEL="Magpie 账号「${{MB_NAME:-默认}}」"
  fi
  if require_hub_listener "$MB_PORT"; then
    UPDATE_PORT="$MB_PORT"
    UPDATE_DETOUR_PORT="${{MB_DETOUR_PORT:-}}"
    UPDATE_TZ="${{MB_TZ:-America/Los_Angeles}}"
    UPDATE_LABEL="Magpie 账号「${{MB_NAME:-默认}}」"
    return 0
  fi
  return 1
}}

# Safely take over `claude update|upgrade|install` through an already-bound Claude sing-box node
# port inside a strict single-port L1 sandbox:
# - Reuses a live bound Claude node port (explicit account -> project/default official -> any bound
#   official/Magpie node); strictly fail-closed when unbound or engine is stopped.
# - Uses a credential-free temporary CLAUDE_CONFIG_DIR so ~/.claude/settings.json and OAuth tokens
#   are never exposed during binary download.
# - Keeps ~/.local/bin/claude shim untouched (both by native updater check and L1 sandbox file-write deny).
exec_claude_update() {{
  local subcmd="$1"
  case "$0" in
    */anthropic.claude-code-*/resources/native-binar*/claude)
      printf '已阻止执行 "claude %s"：IDE 内置 Claude 扩展二进制请随 IDE 扩展升级。\n' "$subcmd" >&2
      exit 1
      ;;
  esac
  if [[ "$real_claude" != "$versions_dir/"* ]]; then
    printf '已阻止执行 "claude %s"：当前命中的是非原生版 claude（%s），不支持原生更新。\n请先在 Isola「环境引导」安装原生 Claude Code CLI。\n' "$subcmd" "$real_claude" >&2
    exit 1
  fi

  local UPDATE_PORT="" UPDATE_DETOUR_PORT="" UPDATE_TZ="" UPDATE_LABEL=""
  local FIRST_BOUND_PORT="" FIRST_BOUND_LABEL=""
  local explicit_alias="${{CLAUDE_HUB_ACCOUNT:-${{CC_PROFILE_ALIAS:-}}}}"
  local preferred_alias="" f=""

  if [[ -n "$explicit_alias" ]]; then
    if [[ ! "$explicit_alias" =~ ^[a-zA-Z0-9_-]+$ ]]; then
      printf '错误：无效的账号别名 "%s"，已拒绝执行 "claude %s"。\n' "$explicit_alias" "$subcmd" >&2
      exit 1
    fi
    f="$PROFILES_DIR/$explicit_alias.sh"
    if [[ ! -f "$f" || -L "$f" ]]; then
      printf '已阻止执行 "claude %s"：未找到账号配置 "%s"。\n' "$subcmd" "$explicit_alias" >&2
      exit 1
    fi
    local PROFILE_ID="" PROFILE_NAME="" PROFILE_ALIAS="" PROFILE_KIND="" PROFILE_NODE_BOUND="" PROFILE_PORT="" PROFILE_DETOUR_PORT="" PROFILE_TZ=""
    # shellcheck source=/dev/null
    source "$f"
    if [[ "$PROFILE_KIND" == "official" ]]; then
      if [[ "${{PROFILE_NODE_BOUND:-0}}" != "1" || ! "${{PROFILE_PORT:-}}" =~ ^[1-9][0-9]{{0,4}}$ ]] || (( PROFILE_PORT > 65535 )); then
        printf '已阻止执行 "claude %s"：官方账号 "%s" 尚未绑定有效代理节点，已拒绝更新以防泄露本机 IP。\n' "$subcmd" "${{PROFILE_NAME:-$explicit_alias}}" >&2
        exit 1
      fi
      FIRST_BOUND_PORT="$PROFILE_PORT"
      FIRST_BOUND_LABEL="官方账号「${{PROFILE_NAME:-$explicit_alias}}」"
      if require_hub_listener "$PROFILE_PORT"; then
        UPDATE_PORT="$PROFILE_PORT"
        UPDATE_DETOUR_PORT="${{PROFILE_DETOUR_PORT:-}}"
        UPDATE_TZ="${{PROFILE_TZ:-America/Los_Angeles}}"
        UPDATE_LABEL="$FIRST_BOUND_LABEL"
      else
        printf '已阻止执行 "claude %s"：%s绑定的专属端口 (127.0.0.1:%s) 未由 Isola 内置代理引擎监听。\n请打开 Isola 启动内置代理引擎后再试。\n' "$subcmd" "$FIRST_BOUND_LABEL" "$PROFILE_PORT" >&2
        exit 1
      fi
    fi
  fi

  if [[ -z "$UPDATE_PORT" ]]; then
    preferred_alias="$(find_project_account 2>/dev/null || true)"
    if [[ -z "$preferred_alias" && -f "$DEFAULT_FILE" && ! -L "$DEFAULT_FILE" ]]; then
      preferred_alias="$(/usr/bin/tr -d ' \t\r\n' < "$DEFAULT_FILE")"
    fi
    if [[ -n "$preferred_alias" && "$preferred_alias" =~ ^[a-zA-Z0-9_-]+$ ]]; then
      try_profile_update_candidate "$PROFILES_DIR/$preferred_alias.sh" || true
    fi
  fi

  if [[ -z "$UPDATE_PORT" ]]; then
    for f in "$PROFILES_DIR"/*.sh; do
      try_profile_update_candidate "$f" && break || true
    done
  fi

  if [[ -z "$UPDATE_PORT" ]]; then
    try_magpie_binding_update_candidate "$HUB_ROOT/runtime/magpie-bindings/held-default.sh" || true
  fi

  if [[ -z "$UPDATE_PORT" ]]; then
    for f in "$HUB_ROOT/runtime/magpie-bindings"/dir-*.sh; do
      try_magpie_binding_update_candidate "$f" && break || true
    done
  fi

  if [[ -z "$UPDATE_PORT" ]]; then
    if [[ -n "$FIRST_BOUND_PORT" ]]; then
      printf '已阻止执行 "claude %s"：%s绑定的专属端口 (127.0.0.1:%s) 未由 Isola 内置代理引擎监听。\n请打开 Isola 启动内置代理引擎后再试。\n' "$subcmd" "$FIRST_BOUND_LABEL" "$FIRST_BOUND_PORT" >&2
    else
      printf '已阻止执行 "claude %s"：未找到已绑定独享 IP 节点的 Claude 账号。\n请先在 Isola 为 Claude 或 Magpie 账号绑定节点并启动代理引擎后再试。\n' "$subcmd" >&2
    fi
    exit 1
  fi

  require_network_guard
  if [[ -n "${{UPDATE_DETOUR_PORT:-}}" ]] && ! check_local_clash_port "$UPDATE_DETOUR_PORT"; then
    record_middleware_demand "clash" "$UPDATE_DETOUR_PORT" "Claude Code CLI 更新需要 Clash 跳板"
    printf '已阻止执行 "claude %s"：%s绑定的节点已开启 Clash 跳板，但本机 Clash (127.0.0.1:%s) 未运行。\n请先启动 Clash Verge（规则模式）后再试。\n' "$subcmd" "$UPDATE_LABEL" "$UPDATE_DETOUR_PORT" >&2
    exit 1
  fi

  # Nested sandboxes on macOS cannot widen to the bound Claude update port.
  if ! /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1; then
    printf '已阻止执行 "claude %s"：当前终端已处于会话沙箱中，无法切换到更新节点端口 (127.0.0.1:%s)。\n请在系统普通终端（或 Orca 更新入口）执行 "claude %s"。\n' "$subcmd" "$UPDATE_PORT" "$subcmd" >&2
    exit 1
  fi

  local sb proxy tmp_base rc
  sb="$(build_sandbox_profile 0 "$UPDATE_PORT")" || exit 1
  proxy="http://127.0.0.1:$UPDATE_PORT"

  tmp_base="${{TMPDIR:-/tmp}}"
  tmp_base="${{tmp_base%/}}"
  ISOLA_UPDATE_TMP="$(/usr/bin/mktemp -d "$tmp_base/isola-claude-update.XXXXXX")"
  cleanup_isola_update_tmp() {{
    [[ -n "${{ISOLA_UPDATE_TMP:-}}" ]] && /bin/rm -rf "$ISOLA_UPDATE_TMP" 2>/dev/null || true
  }}
  trap cleanup_isola_update_tmp EXIT
  trap 'cleanup_isola_update_tmp; exit 130' INT
  trap 'cleanup_isola_update_tmp; exit 143' TERM
  /bin/chmod 700 "$ISOLA_UPDATE_TMP"
  /bin/mkdir -m 700 -p "$ISOLA_UPDATE_TMP/tmp" "$ISOLA_UPDATE_TMP/cache"
  /bin/mkdir -p "$HOME/.local/share/claude/versions" "$HOME/.local/state/claude/locks" 2>/dev/null || true

  printf '{{"installMethod":"native"}}\n' > "$ISOLA_UPDATE_TMP/.claude.json"
  cat > "$ISOLA_UPDATE_TMP/settings.json" <<EOF
{{
  "env": {{
    "HTTP_PROXY": "$proxy",
    "HTTPS_PROXY": "$proxy",
    "ALL_PROXY": "$proxy",
    "http_proxy": "$proxy",
    "https_proxy": "$proxy",
    "all_proxy": "$proxy",
    "GLOBAL_AGENT_HTTP_PROXY": "$proxy",
    "GLOBAL_AGENT_HTTPS_PROXY": "$proxy",
    "NO_PROXY": "localhost,127.0.0.1,::1,[::1]",
    "no_proxy": "localhost,127.0.0.1,::1,[::1]",
    "NODE_USE_ENV_PROXY": "1",
    "OTEL_SDK_DISABLED": "true",
    "OTEL_METRICS_EXPORTER": "none",
    "OTEL_LOGS_EXPORTER": "none",
    "OTEL_TRACES_EXPORTER": "none",
    "DO_NOT_TRACK": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1"
  }}
}}
EOF

  apply_common_antitelemetry
  # Allow native updater to fetch releases through the bound Claude node while keeping telemetry off.
  unset DISABLE_UPDATES DISABLE_AUTOUPDATER CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC DISABLE_INSTALLATION_CHECKS
  unset CLAUDE_HUB_ACCOUNT CLAUDE_HUB_ACTIVE_ALIAS CC_PROFILE_ALIAS CLAUDE_SECURESTORAGE_CONFIG_DIR
  unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
  unset ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL ANTHROPIC_SMALL_FAST_MODEL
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

  export CLAUDE_CONFIG_DIR="$ISOLA_UPDATE_TMP"
  export CURL_HOME="$ISOLA_UPDATE_TMP"
  export TMPDIR="$ISOLA_UPDATE_TMP/tmp"
  export CLAUDE_CODE_TMPDIR="$ISOLA_UPDATE_TMP/tmp"
  export XDG_CACHE_HOME="$ISOLA_UPDATE_TMP/cache"
  export XDG_DATA_HOME="$HOME/.local/share"
  export XDG_STATE_HOME="$HOME/.local/state"
  export TZ="${{UPDATE_TZ:-America/Los_Angeles}}"
  export LANG="en_US.UTF-8"
  export LC_ALL="en_US.UTF-8"
  export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
  export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
  export NODE_USE_ENV_PROXY=1
  export GLOBAL_AGENT_HTTP_PROXY="$proxy" GLOBAL_AGENT_HTTPS_PROXY="$proxy"
  export BROWSER="$HUB_ROOT/bin/claude-hub-deny-browser"
  export PATH="$HUB_ROOT/runtime/magpie-open-shim:$PATH"
  export CC_SANDBOX_PORT="$UPDATE_PORT"

  printf '[Isola] 正在通过已绑定的 Claude 节点（%s · 127.0.0.1:%s）安全执行 "claude %s"...\n' "$UPDATE_LABEL" "$UPDATE_PORT" "$subcmd" >&2
  cd "$ISOLA_UPDATE_TMP"
  set +e
  /usr/bin/sandbox-exec -p "$sb" "$real_claude" "$@"
  rc=$?
  set -e
  exit "$rc"
}}

if [[ $# -gt 0 ]]; then
  case "$1" in
    update|upgrade|install)
      exec_claude_update "$@"
      ;;
  esac
fi

exec_magpie_bound_backend() {{
  local bind_file="$1"
  shift
  if [[ ! -f "$bind_file" || -L "$bind_file" ]]; then
    printf '已阻止启动：Magpie 后端账号尚未在 Isola 绑定独享 IP 节点！\n为防止走 Clash 或本机直连泄露真实 IP，已拒绝启动。请打开 Isola 绑定该账号的 IP 后重试。\n' >&2
    exit 1
  fi
  # shellcheck source=/dev/null
  source "$bind_file"
  if [[ "${{MB_NODE_BOUND:-0}}" != "1" || -z "${{MB_PORT:-}}" ]]; then
    printf '已阻止启动：Magpie 账号 "%s" 尚未绑定有效代理节点，已拒绝启动防泄露。\n' "${{MB_NAME:-未知}}" >&2
    exit 1
  fi
  require_network_guard
  if ! require_hub_listener "$MB_PORT"; then
    printf '已阻止启动：Magpie 账号 "%s" 绑定的专属端口 (127.0.0.1:%s) 未由 Isola 内置代理引擎监听。\n请打开 Isola 启动内置代理引擎后再试。\n' "${{MB_NAME:-未知}}" "$MB_PORT" >&2
    exit 1
  fi
  if [[ -n "${{MB_DETOUR_PORT:-}}" ]] && ! check_local_clash_port "$MB_DETOUR_PORT"; then
    record_middleware_demand "clash" "$MB_DETOUR_PORT" "Magpie 后端账号「${{MB_NAME:-未知}}」需要 Clash 跳板"
    printf '已阻止启动：Magpie 账号 "%s" 绑定的节点已开启 Clash 跳板，但本机 Clash (127.0.0.1:%s) 未运行。\n请先启动 Clash Verge（规则模式）后再试。\n' "${{MB_NAME:-未知}}" "$MB_DETOUR_PORT" >&2
    exit 1
  fi

  mkdir -m 700 -p "$HUB_ROOT/runtime/pids/$MB_ID"
  printf '%s\n' "$$" > "$HUB_ROOT/runtime/pids/$MB_ID/$$.pid"
  chmod 600 "$HUB_ROOT/runtime/pids/$MB_ID/$$.pid" 2>/dev/null || true

  apply_common_antitelemetry
  # Magpie's `claude -p /usage` cannot load usage windows when CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1;
  # allow ONLY /usage to read the usage endpoint through our dedicated sing-box IP while keeping all other
  # 11 anti-telemetry env vars + L1/L2/L3/L4 kernel guards + sing-box telemetry domain reject strictly enforced!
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

  # L1: only our sing-box port (+ Magpie's own loopback gateway, which Magpie TUI bridges talk to).
  local mg_url mg_port mg_dns=0 enf sb
  mg_url="$(read_magpie_url)"
  mg_port="$(loopback_url_port "$mg_url")"
  [[ "$mg_url" == *"://localhost"* ]] && mg_dns=1
  enf="$(enforced_settings_file "$MB_PORT")" || exit 1
  prepare_enforced_claude_args "$enf" "$@" || exit 1
  sb="$(build_sandbox_profile "$mg_dns" "$MB_PORT" "$mg_port")" || exit 1
  export CC_SANDBOX_PORT="$MB_PORT"
  unset CLAUDE_HUB_ACCOUNT CLAUDE_HUB_ACTIVE_ALIAS
  exec /usr/bin/sandbox-exec -p "$sb" "$real_claude" "${{CLAUDE_ARGS[@]}}"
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
        printf '已阻止 Magpie 登录：请在 Isola 中先为新账号选择独享 IP 节点再点「安全新增 Magpie 账号」，禁止未经绑定直接登录。\n' >&2
        exit 1
      fi
      # shellcheck source=/dev/null
      source "$SIGNIN_ENV"
      now_ts="$(date +%s)"
      if [[ -z "${{SIGNIN_EXPIRES:-}}" || "$now_ts" -gt "$SIGNIN_EXPIRES" ]]; then
        printf '已阻止 Magpie 登录：安全登录授权已超时（10 分钟），请在 Isola 中重新发起。\n' >&2
        exit 1
      fi
      require_network_guard
      if [[ -z "${{SIGNIN_PORT:-}}" ]] || ! require_hub_listener "$SIGNIN_PORT"; then
        printf '已阻止 Magpie 登录：专属端口 127.0.0.1:%s 未由内置代理引擎监听，请先启动代理引擎。\n' "${{SIGNIN_PORT:-?}}" >&2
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
      enf="$(enforced_settings_file "$SIGNIN_PORT")" || exit 1
      prepare_enforced_claude_args "$enf" "$@" || exit 1
      sb="$(build_sandbox_profile 0 "$SIGNIN_PORT")" || exit 1
      mkdir -m 700 -p "$HUB_ROOT/runtime/pids/signin"
      printf '%s\n' "$$" > "$HUB_ROOT/runtime/pids/signin/$$.pid"
      chmod 600 "$HUB_ROOT/runtime/pids/signin/$$.pid" 2>/dev/null || true
      # Started by the Hub's sign-in Terminal, which already runs `magpie accounts add` inside an
      # L1 sandbox for this same port: macOS refuses a nested sandbox-exec, so only when we are
      # provably already confined (sandbox-exec refused AND non-loopback egress kernel-denied)
      # exec claude directly under the inherited profile. Any other case wraps as usual.
      if [[ "${{CC_SANDBOX_PORT:-}}" == "$SIGNIN_PORT" ]] \
        && ! /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1 \
        && [[ "$(/usr/bin/nc -z -v -G 2 {canary_ip} {canary_port} 2>&1 || true)" == *"not permitted"* ]]; then
        exec "$real_claude" "${{CLAUDE_ARGS[@]}}"
      fi
      export CC_SANDBOX_PORT="$SIGNIN_PORT"
      exec /usr/bin/sandbox-exec -p "$sb" "$real_claude" "${{CLAUDE_ARGS[@]}}"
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
  if [[ $# -ge 2 && "$1" == "auth" && "$2" == "status" && -z "$incoming_cfg" && -z "${{CLAUDE_CODE_ENTRYPOINT:-}}" ]]; then
    apply_common_antitelemetry
    sinkhole="http://127.0.0.1:9"
    export HTTP_PROXY="$sinkhole" HTTPS_PROXY="$sinkhole" ALL_PROXY="$sinkhole"
    export http_proxy="$sinkhole" https_proxy="$sinkhole" all_proxy="$sinkhole"
    export BROWSER="$HUB_ROOT/bin/claude-hub-deny-browser"
    export PATH="$HUB_ROOT/runtime/magpie-open-shim:$PATH"
    # Local-only check: zero network egress at all (unix sockets only).
    sb="$(build_sandbox_profile 0)" || exit 1
    exec /usr/bin/sandbox-exec -p "$sb" "$real_claude" "$@"
  fi
fi

ALIAS="${{CLAUDE_HUB_ACCOUNT:-${{CC_PROFILE_ALIAS:-}}}}"
ALIAS_SOURCE="env"
if [[ -z "$ALIAS" ]]; then
  ALIAS="$(find_project_account 2>/dev/null || true)"
  ALIAS_SOURCE="project"
fi
if [[ -z "$ALIAS" && -f "$DEFAULT_FILE" ]]; then
  ALIAS="$(/usr/bin/tr -d ' \t\r\n' < "$DEFAULT_FILE")"
  ALIAS_SOURCE="default"
fi

if [[ -z "$ALIAS" ]]; then
  printf '已阻止启动：尚未设置默认账号。请打开 Isola 选择一个默认账号，或使用 claude-<别名> 启动。\n' >&2
  exit 1
fi

if [[ ! "$ALIAS" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  printf '错误：无效的账号别名 "%s"，已拒绝启动 claude。\n' "$ALIAS" >&2
  exit 1
fi

PROFILE_FILE="$PROFILES_DIR/$ALIAS.sh"
if [[ ! -f "$PROFILE_FILE" || -L "$PROFILE_FILE" ]]; then
  printf '错误：未找到账号配置 "%s"（%s），请打开 Isola 检查。\n' "$ALIAS" "$PROFILE_FILE" >&2
  exit 1
fi

# shellcheck source=/dev/null
source "$PROFILE_FILE"

if [[ "$ALIAS_SOURCE" == "project" ]]; then
  printf '[Isola] 当前目录 .claude-hub-account 绑定账号：%s (claude-%s)\n' "$PROFILE_NAME" "$PROFILE_ALIAS" >&2
fi

# Strip all telemetry opt-ins, OTel exporters, Keychain overrides, and proxy-bypass env vars
unset CLAUDE_SECURESTORAGE_CONFIG_DIR
apply_common_antitelemetry

if [[ "$PROFILE_KIND" == "magpie" ]]; then
  # Frontend Magpie sessions only talk to loopback Magpie (ANTHROPIC_BASE_URL pinned below,
  # all external egress sinkholed to 127.0.0.1:9 + L1/L2/L3 kernel guards). Do NOT reject normal
  # frontend CLI flags such as --setting-sources=user,project,local passed by IDEs / frontends
  # when invoking Magpie models; Claude official account backends are strictly isolated above.

  magpie_url="$(read_magpie_url)"

  if [[ -z "$magpie_url" || ! "$magpie_url" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$) ]]; then
    printf '已阻止启动：当前为 Magpie 共存模式，但 ~/.claude/settings.json 未检测到指向本机 (127.0.0.1/localhost) 的 Magpie 配置。\n为防止暴露本机真实 IP，已拒绝直连启动。\n' >&2
    exit 1
  fi

  # Verify Magpie loopback port is actually listening
  magpie_port="$(loopback_url_port "$magpie_url")"
  if [[ -z "$magpie_port" ]] || ! /usr/bin/nc -z -G 1 127.0.0.1 "$magpie_port" >/dev/null 2>&1; then
    record_middleware_demand "magpie" "${{magpie_port:-3425}}" "Claude CLI 正在请求连接 Magpie 服务"
    printf '已阻止启动：Magpie 本地服务 (127.0.0.1:%s) 未运行。请先启动 Magpie 或切到官方代理账号。\n' "$magpie_port" >&2
    exit 1
  fi

  # Register Magpie frontend Claude PID so Isola knows a live Claude session actively relies on Magpie.
  /bin/mkdir -m 700 -p "$HUB_ROOT/runtime/pids/magpie" 2>/dev/null || true
  printf '%s\n' "$$" > "$HUB_ROOT/runtime/pids/magpie/$$.pid" 2>/dev/null || true
  /bin/chmod 600 "$HUB_ROOT/runtime/pids/magpie/$$.pid" 2>/dev/null || true

  # Pin the Magpie base URL (model traffic) and clear official OAuth/API overrides.
  # Magpie frontend never contacts Anthropic directly (in-split-shell rejects Anthropic and real
  # Anthropic calls run inside Magpie's isolated backend processes); preserve the host timezone
  # and locale so local dev tools and tests are unaffected.
  unset CLAUDE_CONFIG_DIR ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CODE_OAUTH_REFRESH_TOKEN
  unset CLAUDE_CODE_API_BASE_URL CLAUDE_CODE_CUSTOM_OAUTH_URL
  export ANTHROPIC_BASE_URL="$magpie_url"
  export BROWSER="$HUB_ROOT/bin/claude-hub-deny-browser"
  export PATH="$HUB_ROOT/runtime/magpie-open-shim:$PATH"
  export CC_SANDBOX_PORT="$magpie_port"
  unset CLAUDE_HUB_ACCOUNT CLAUDE_HUB_ACTIVE_ALIAS CC_PROFILE_ALIAS
  require_network_guard

  # Tools use the split port: Claude is refused there, everything else goes through Clash.
  if load_split_env && {{ already_confined || require_hub_listener "$SPLIT_SHELL_PORT"; }}; then
    if ! already_confined && [[ -n "${{CLASH_PORT:-}}" ]] && ! check_local_clash_port "$CLASH_PORT" && ! {{ [[ -n "${{SPLIT_RELAY_PORT:-}}" ]] && check_local_clash_port "$SPLIT_RELAY_PORT"; }}; then
      printf '[Isola] 提示：未检测到本机 Clash (127.0.0.1:%s)；Magpie 对话不受影响，但本次会话内访问 GitHub / pnpm 等日常外网需要开启 Clash（规则模式）。\n' "$CLASH_PORT" >&2
    fi
    proxy="http://127.0.0.1:$SPLIT_SHELL_PORT"
    export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
    export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
    export NODE_USE_ENV_PROXY=1
    # ~/.claude/settings.json may name another proxy; merged flag settings outrank it even when
    # the caller (e.g. Orca) also passes its own --settings flag.
    enf="$(enforced_settings_file "$SPLIT_SHELL_PORT")" || exit 1
    prepare_enforced_claude_args "$enf" "$@" || exit 1
    if already_confined; then
      exec "$real_claude" "${{CLAUDE_ARGS[@]}}"
    fi
    deny="$(session_deny_ports "$magpie_port $SPLIT_SHELL_PORT ${{SPLIT_AG_PORT:-}}")"
    sb="$(build_session_profile "$deny")" || exit 1
    # Magpie frontend has no Anthropic credentials or account port (bound backends keep strict
    # build_sandbox_profile where container sockets remain denied); keep Docker/Podman usable.
    sb+='(allow network-outbound (remote unix-socket (path-regex #"/[^/]*(docker|podman)[^/]*\.sock$")) (remote unix-socket (path-regex #"/\.(lima|colima|orbstack)/")))'
    run_confined "$sb" "$deny" "$real_claude" "${{CLAUDE_ARGS[@]}}"
  fi

  # Engine not running: the Magpie gateway is the only reachable socket (tools are offline).
  printf '[Isola] 代理引擎未运行：本次会话里的命令行暂时无法联网。\n' >&2
  sinkhole="http://127.0.0.1:9"
  export HTTP_PROXY="$sinkhole" HTTPS_PROXY="$sinkhole" ALL_PROXY="$sinkhole"
  export http_proxy="$sinkhole" https_proxy="$sinkhole" all_proxy="$sinkhole"
  magpie_dns=0
  [[ "$magpie_url" == *"://localhost"* ]] && magpie_dns=1
  sb="$(build_sandbox_profile "$magpie_dns" "$magpie_port")" || exit 1
  exec /usr/bin/sandbox-exec -p "$sb" "$real_claude" "$@"
fi

# Official isolated account mode: strict fail-closed verification
if [[ "${{PROFILE_NODE_BOUND:-0}}" != "1" || -z "${{PROFILE_PORT:-}}" ]]; then
  printf '错误：官方账号 "%s" 尚未绑定有效代理节点，已拒绝启动以防泄露本机 IP。\n' "$PROFILE_NAME" >&2
  exit 1
fi

# L2: refuse unless the system-wide pf guard is live; port must be held by OUR sing-box.
require_network_guard

# Claude takes this account's node; everything else the session does goes through Clash.
split="${{PROFILE_SPLIT_PORT:-}}"
if [[ -z "$split" ]] || ! load_split_env; then
  printf '已阻止启动：账号 "%s" 缺少分流配置，请打开 Isola 同步一次。\n' "$PROFILE_NAME" >&2
  exit 1
fi
if ! already_confined && ! require_hub_listener "$split"; then
  printf '已阻止启动：账号 "%s" 对应的本地代理 (127.0.0.1:%s) 未由 Isola 内置代理引擎监听。\n请打开 Isola 启动代理引擎后再试。\n' "$PROFILE_NAME" "$split" >&2
  exit 1
fi
if ! already_confined && [[ -n "${{PROFILE_DETOUR_PORT:-}}" ]] && ! check_local_clash_port "$PROFILE_DETOUR_PORT"; then
  record_middleware_demand "clash" "$PROFILE_DETOUR_PORT" "官方账号「$PROFILE_NAME」需要 Clash 跳板"
  printf '已阻止启动：账号 "%s" 绑定的节点已开启 Clash 跳板，但本机 Clash (127.0.0.1:%s) 未运行。\n请先启动 Clash Verge（规则模式）后再试。\n' "$PROFILE_NAME" "$PROFILE_DETOUR_PORT" >&2
  exit 1
fi
if ! already_confined && [[ -z "${{PROFILE_DETOUR_PORT:-}}" && -n "${{CLASH_PORT:-}}" ]] && ! check_local_clash_port "$CLASH_PORT" && ! {{ [[ -n "${{SPLIT_RELAY_PORT:-}}" ]] && check_local_clash_port "$SPLIT_RELAY_PORT"; }}; then
  printf '[Isola] 提示：未检测到本机 Clash (127.0.0.1:%s)；Claude 对话不受影响，但本次会话内访问 GitHub / pnpm 等日常外网需要开启 Clash（规则模式）。\n' "$CLASH_PORT" >&2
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

proxy="http://127.0.0.1:$split"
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
export CC_PROFILE_ALIAS="$PROFILE_ALIAS"
export PATH="$HUB_ROOT/runtime/open-shim:$PATH"

enf="$(enforced_settings_file "$split")" || exit 1
# Allow explicit `/usage` checks on official accounts without disabling telemetry protection on
# normal sessions: switch ONLY for `/usage` to the matching `port-<split>-usage.json` (which still
# pins proxy + all 11 anti-telemetry vars + OTel disabled + L1/L2/L3/L4 + sing-box telemetry reject).
for ua in "$@"; do
  if [[ "$ua" == "/usage" ]]; then
    unset CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC
    usage_enf="$HUB_ROOT/runtime/enforced/port-${{split}}-usage.json"
    if [[ -f "$usage_enf" && ! -L "$usage_enf" ]]; then
      enf="$usage_enf"
    fi
    break
  fi
done
extra_args=()
# In $HOME, Claude Code would load ~/.claude/settings.json (Magpie's env: other port / gateway token)
# as PROJECT settings. Restrict to this account's own user settings unless the caller chose sources.
if [[ "$PWD" == "$HOME" ]]; then
  has_sources=0
  fixed_args=()
  next_is_sources=0
  for a in "$@"; do
    if [[ "$next_is_sources" == "1" ]]; then
      next_is_sources=0
      [[ -n "$a" ]] && a="user"
    elif [[ "$a" == "--setting-sources" ]]; then
      has_sources=1
      next_is_sources=1
    elif [[ "$a" == --setting-sources=* ]]; then
      has_sources=1
      [[ -n "${{a#--setting-sources=}}" ]] && a="--setting-sources=user"
    fi
    fixed_args+=("$a")
  done
  if [[ "${{#fixed_args[@]}}" -gt 0 ]]; then
    set -- "${{fixed_args[@]}}"
  fi
  if [[ "$has_sources" == "0" ]]; then
    extra_args+=(--setting-sources user)
  fi
fi
prepare_enforced_claude_args "$enf" "$@" || exit 1
if [[ "${{#extra_args[@]}}" -gt 0 ]]; then
  CLAUDE_ARGS=("${{extra_args[@]}}" "${{CLAUDE_ARGS[@]}}")
fi
export CC_SANDBOX_PORT="$split"
# Keep CLAUDE_HUB_ACTIVE_ALIAS: the isolated shell-rc guard skips user proxy exports when it is set.
export CLAUDE_HUB_ACTIVE_ALIAS="$PROFILE_ALIAS"
unset CLAUDE_HUB_ACCOUNT

if already_confined; then
  exec "$real_claude" "${{CLAUDE_ARGS[@]}}"
fi
mg_port="$(loopback_url_port "$(read_magpie_url)")"
deny="$(session_deny_ports "$split ${{SPLIT_AG_PORT:-}}" "$mg_port")"
sb="$(build_session_profile "$deny")" || exit 1
run_confined "$sb" "$deny" "$real_claude" "${{CLAUDE_ARGS[@]}}"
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
            .contains("尚未在 Isola 绑定独享 IP 节点"));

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
                .contains("尚未在 Isola 绑定独享 IP 节点"));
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
            .contains("尚未在 Isola 绑定独享 IP 节点"));

        // 5. Bound Magpie dir whose sing-box port is NOT listening MUST fail closed.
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
        {
            // Either the pf guard is missing (refused before the port check) or, if it is live on this
            // Mac, the port check must refuse because nothing (let alone our sing-box) holds 19999.
            let err_text = String::from_utf8_lossy(&out_closed_port.stderr);
            assert!(
                err_text.contains("断网护栏")
                    || (err_text.contains("127.0.0.1:19999") && err_text.contains("未由")),
                "Expected fail-closed on pf guard or port ownership, got: {err_text}"
            );
        }

        // 6. Frontend Magpie mode MUST NOT falsely block normal CLI flags like --setting-sources=user,project,local
        //    passed by IDE / third-party integrations for Magpie models (it should reach the loopback Magpie check instead).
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
    fn test_prepare_enforced_claude_args_merges_caller_settings_and_preserves_args() {
        let tmp = std::env::temp_dir().join(format!("cph-merge-args-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let enf_path = tmp.join("port-22080.json");
        fs::write(
            &enf_path,
            serde_json::to_vec_pretty(&enforced_settings_json(22080, true)).unwrap(),
        )
        .unwrap();
        let caller_file = tmp.join("caller.json");
        fs::write(
            &caller_file,
            r#"{"theme":"dark","env":{"HTTP_PROXY":"http://127.0.0.1:2082","CUSTOM_FROM_FILE":"yes"}}"#,
        )
        .unwrap();

        let shim = render_claude_hub_shim_script(&shell_quote(&tmp.to_string_lossy()));
        let start = shim
            .find("prepare_enforced_claude_args() {")
            .expect("prepare_enforced_claude_args present");
        let end = start + shim[start..].find("\n}\n").expect("fn end") + 3;
        let fn_body = &shim[start..end];

        let run_case = |args: &[&str]| -> Vec<String> {
            let script = format!(
                "set -Eeuo pipefail\n{fn_body}\nprepare_enforced_claude_args \"$@\"\nfor x in \"${{CLAUDE_ARGS[@]}}\"; do printf '%s\\0' \"$x\"; done\n"
            );
            let out = Command::new("/bin/bash")
                .arg("-c")
                .arg(&script)
                .arg("test-harness")
                .arg(&enf_path)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "prepare_enforced_claude_args failed for {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let mut parts: Vec<String> = out
                .stdout
                .split(|b| *b == 0)
                .map(|s| String::from_utf8(s.to_vec()).unwrap())
                .collect();
            assert_eq!(parts.pop(), Some(String::new()));
            parts
        };

        // 1. Fast path (no caller --settings, empty args): no crash under macOS bash 3.2 `set -u`.
        let empty = run_case(&[]);
        assert_eq!(empty, vec!["--settings".to_string(), enf_path.to_string_lossy().to_string()]);

        // 2. Orca-style trailing --settings: enforced env must survive alongside Orca flags.
        let orca = run_case(&[
            "--output-format",
            "stream-json",
            "--model=mosshub/deepseek-v4",
            "--settings",
            r#"{"fastMode":false,"precomputeCompactionEnabled":false}"#,
        ]);
        assert_eq!(orca[0], "--settings");
        assert_eq!(&orca[2..], &["--output-format", "stream-json", "--model=mosshub/deepseek-v4"]);
        let orca_json: Value = serde_json::from_str(&orca[1]).unwrap();
        assert_eq!(orca_json["fastMode"], json!(false));
        assert_eq!(orca_json["precomputeCompactionEnabled"], json!(false));
        assert_eq!(orca_json["env"]["HTTP_PROXY"], json!("http://127.0.0.1:22080"));
        assert_eq!(orca_json["env"]["HTTPS_PROXY"], json!("http://127.0.0.1:22080"));

        // 3. Magpie backend style: preserves `--setting-sources ""`, caller env, statusLine, UTF-8,
        //    while enforced proxy env overrides any conflicting caller proxy.
        let magpie = run_case(&[
            "--setting-sources",
            "",
            "--settings",
            r#"{"disableDeepLinkRegistration":"disable","env":{"ANTHROPIC_DEFAULT_MODEL":"","HTTP_PROXY":"http://127.0.0.1:7897"},"statusLine":{"command":"中文路径","padding":0}}"#,
            "--",
            "--settings",
            "literal-positional",
        ]);
        assert_eq!(magpie[0], "--settings");
        assert_eq!(
            &magpie[2..],
            &["--setting-sources", "", "--", "--settings", "literal-positional"]
        );
        let magpie_json: Value = serde_json::from_str(&magpie[1]).unwrap();
        assert_eq!(magpie_json["disableDeepLinkRegistration"], json!("disable"));
        assert_eq!(magpie_json["statusLine"]["command"], json!("中文路径"));
        assert_eq!(magpie_json["env"]["ANTHROPIC_DEFAULT_MODEL"], json!(""));
        assert_eq!(magpie_json["env"]["HTTP_PROXY"], json!("http://127.0.0.1:22080"));

        // 4. File path via --settings=<path> + malformed inline JSON: file merged, bad JSON ignored,
        //    enforced proxy still wins.
        let file_flag = format!("--settings={}", caller_file.display());
        let mixed = run_case(&[&file_flag, "--settings", "{not-json"]);
        assert_eq!(mixed.len(), 2);
        let mixed_json: Value = serde_json::from_str(&mixed[1]).unwrap();
        assert_eq!(mixed_json["theme"], json!("dark"));
        assert_eq!(mixed_json["env"]["CUSTOM_FROM_FILE"], json!("yes"));
        assert_eq!(mixed_json["env"]["HTTP_PROXY"], json!("http://127.0.0.1:22080"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_magpie_frontend_only_isolates_anthropic_not_host_tz_locale_or_docker() {
        let shim = render_claude_hub_shim_script(&shell_quote("/tmp/cph-hub"));
        let magpie_start = shim
            .find("if [[ \"$PROFILE_KIND\" == \"magpie\" ]]; then")
            .expect("magpie frontend branch");
        let official_start = shim
            .find("# Official isolated account mode:")
            .expect("official branch");
        let magpie_branch = &shim[magpie_start..official_start];
        let backend_start = shim
            .find("exec_magpie_bound_backend() {")
            .expect("magpie backend fn");
        let backend_end = shim
            .find("# Magpie Unified `/model` Backend Interception")
            .expect("backend end");
        let backend_branch = &shim[backend_start..backend_end];
        let official_branch = &shim[official_start..];

        // Magpie frontend never contacts Anthropic directly: must NOT override TZ / LANG / LC_ALL,
        // and MUST allow container Unix sockets on its split session profile.
        assert!(!magpie_branch.contains("export TZ="), "Magpie frontend must preserve host TZ");
        assert!(!magpie_branch.contains("export LANG="), "Magpie frontend must preserve host LANG");
        assert!(!magpie_branch.contains("export LC_ALL="), "Magpie frontend must preserve host LC_ALL");
        assert!(
            magpie_branch.contains("(allow network-outbound (remote unix-socket (path-regex #\"/[^/]*(docker|podman)[^/]*\\.sock$\"))"),
            "Magpie frontend split session must allow Docker/Podman sockets"
        );
        assert!(
            magpie_branch.contains("prepare_enforced_claude_args"),
            "Magpie frontend must merge caller --settings"
        );

        // Anthropic-exposed branches keep TZ/locale isolation, strict container deny, and merged --settings.
        assert!(backend_branch.contains("export TZ="));
        assert!(backend_branch.contains("prepare_enforced_claude_args"));
        assert!(!backend_branch.contains("(docker|podman)"));
        assert!(official_branch.contains("export TZ="));
        assert!(official_branch.contains("prepare_enforced_claude_args"));
        assert!(!official_branch.contains("(docker|podman)"));

        // Verify the Magpie frontend SBPL profile with container allow compiles under sandbox-exec.
        let sb_script = format!(
            "set -Eeuo pipefail\nHOME=/Users/demo\nHUB_ROOT=/tmp/cph-hub\n{}\nsb=\"$(build_session_profile '2082 9222')\"\nsb+='(allow network-outbound (remote unix-socket (path-regex #\"/[^/]*(docker|podman)[^/]*\\.sock$\")) (remote unix-socket (path-regex #\"/\\.(lima|colima|orbstack)/\")))'\nprintf '%s' \"$sb\"\n",
            sandbox_bash_functions(),
        );
        let out = Command::new("/bin/bash").arg("-c").arg(sb_script).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let prof = String::from_utf8_lossy(&out.stdout).to_string();
        let deny_idx = prof
            .find("(deny network-outbound (remote unix-socket (path-regex #\"/[^/]*(docker|podman)[^/]*\\.sock$\")))")
            .expect("base deny present");
        let allow_idx = prof
            .find("(allow network-outbound (remote unix-socket (path-regex #\"/[^/]*(docker|podman)[^/]*\\.sock$\"))")
            .expect("frontend allow present");
        assert!(allow_idx > deny_idx, "last-match-wins allow must follow deny");
        if Path::new("/usr/bin/sandbox-exec").exists() {
            let check = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &prof, "/usr/bin/true"])
                .output()
                .unwrap();
            assert_ne!(
                check.status.code(),
                Some(65),
                "SBPL syntax error: {}",
                String::from_utf8_lossy(&check.stderr)
            );
        }
    }

    /// Extract a bash function from the generated shim and run it standalone.
    fn run_shim_function(call: &str) -> std::process::Output {
        let shim = render_claude_hub_shim_script(&shell_quote("/tmp/cph-nonexistent-hub"));
        let start = shim.find("sandbox_file_rules() {").expect("fn present");
        let builder = shim.find("build_sandbox_profile() {").expect("fn present");
        let end = builder + shim[builder..].find("\n}\n").expect("fn end") + 3;
        // Hub path with a space and a double quote exercises the SBPL string escaping.
        let script = format!(
            "set -Eeuo pipefail\nHUB_ROOT={}\nHOME=/Users/demo\n{}\n{}\n",
            shell_quote("/tmp/cph test \"hub\""),
            &shim[start..end],
            call
        );
        Command::new("/bin/bash").arg("-c").arg(script).output().unwrap()
    }

    #[test]
    fn test_l1_sandbox_profile_protects_ide_dirs_from_rename() {
        let home = std::env::temp_dir().join(format!("cph-ide-home-{}", Uuid::new_v4()));
        fs::create_dir_all(home.join(".vscode/extensions/anthropic.claude-code-1.0.0")).unwrap();
        fs::create_dir_all(home.join(".other/extensions/some.other-ext")).unwrap();
        let h = home.to_string_lossy().trim_end_matches('/').to_string();

        let out = run_shim_function(&format!(
            "HOME={}; build_sandbox_profile 0 2081",
            shell_quote(&h)
        ));
        let prof = String::from_utf8_lossy(&out.stdout).to_string();
        let _ = fs::remove_dir_all(&home);

        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let want = format!("(literal \"{h}/.vscode\") (literal \"{h}/.vscode/extensions\")");
        assert!(prof.contains(&want), "{prof}");
        assert!(!prof.contains(&format!("{h}/.other")), "{prof}");
    }

    #[test]
    fn test_split_profile_only_forces_web_ports_and_listed_local_ports() {
        let tmp = std::env::temp_dir().join(format!("cph-split-{}", Uuid::new_v4()));
        let home = tmp.join("home");
        let hub = tmp.join("hub");
        let clash = home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev");
        fs::create_dir_all(&clash).unwrap();
        fs::create_dir_all(hub.join("runtime")).unwrap();
        fs::write(
            hub.join("runtime/split.env"),
            "SPLIT_SHELL_PORT=22080\nSPLIT_AG_PORT='22200'\nSPLIT_ACCOUNT_PORTS='22082 22083'\nCLASH_PORT=7897\nBLOCKED_PORTS='2080 2082 2083 7897 9222'\n",
        )
        .unwrap();
        let run = |yaml: &str, call: &str| {
            fs::write(clash.join("clash-verge.yaml"), yaml).unwrap();
            let script = format!(
                "set -Eeuo pipefail\nHOME={}\nHUB_ROOT={}\n{}\nload_split_env\n{call}\n",
                shell_quote(&home.to_string_lossy()),
                shell_quote(&hub.to_string_lossy()),
                sandbox_bash_functions(),
            );
            let out = Command::new("/bin/bash").arg("-c").arg(script).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        let guarded = "mode: rule\nrules:\n- DOMAIN-SUFFIX,anthropic.com,REJECT\n";
        let deny = |yaml: &str| -> Vec<String> {
            run(yaml, "session_deny_ports '22082 22200' 3425")
                .split_whitespace()
                .map(str::to_string)
                .collect()
        };
        // Own split + Antigravity split + Clash are reachable; other accounts and 9222 are not.
        let d = deny(guarded);
        for p in ["2080", "2082", "2083", "9222", "22080", "22083", "3425"] {
            assert!(d.iter().any(|x| x == p), "{p} must be denied: {d:?}");
        }
        for p in ["7897", "22082", "22200"] {
            assert!(!d.iter().any(|x| x == p), "{p} must be reachable: {d:?}");
        }
        // Clash loses its guard rules or goes direct: its port is denied too.
        assert!(deny("mode: rule\nrules:\n- MATCH,DIRECT\n").iter().any(|x| x == "7897"));
        for mode in ["direct", "global", "'Global'"] {
            let yaml = format!("mode: {mode}\nrules:\n- DOMAIN-SUFFIX,anthropic.com,REJECT\n");
            assert!(deny(&yaml).iter().any(|x| x == "7897"), "{mode}");
        }

        let prof = run(guarded, "build_session_profile '2082 9222'");
        let at = |needle: &str| prof.find(needle).unwrap_or_else(|| panic!("missing {needle}: {prof}"));
        // Later rules win: deny all, open every port, close web, open localhost, close listed ports.
        assert!(at("(deny network-outbound)(allow network-outbound (remote unix-socket))") < at("(remote tcp \"*:*\")"));
        assert!(at("(remote tcp \"*:*\")") < at("(remote tcp \"*:443\")"));
        assert!(at("(remote tcp \"*:443\")") < at("(remote tcp \"localhost:*\")"));
        assert!(at("(remote tcp \"localhost:*\")") < at("(deny network-outbound (remote tcp \"localhost:9222\")"));
        for needle in ["runtime/split.env", ".local/bin/agy", "/usr/bin/open", "mihomo"] {
            at(needle);
        }
        // Exit 65 = the profile does not compile (checked even from inside another sandbox).
        let out = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &prof, "/usr/bin/true"])
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(65), "{}", String::from_utf8_lossy(&out.stderr));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_generated_launchers_are_valid_bash() {
        let q = shell_quote("/tmp/cph hub");
        for script in [render_claude_hub_shim_script(&q), render_antigravity_launch_script(&q)] {
            assert!(!script.contains("@@"), "unfilled template placeholder");
            let path = std::env::temp_dir().join(format!("cph-syntax-{}.sh", Uuid::new_v4()));
            fs::write(&path, script).unwrap();
            let out = Command::new("/bin/bash").arg("-n").arg(&path).output().unwrap();
            let _ = fs::remove_file(&path);
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn test_l1_sandbox_profile_blocks_everything_but_own_port() {
        let out = run_shim_function("build_sandbox_profile 0 2081");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let prof = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(prof.contains("(deny network-outbound)"));
        assert!(prof.contains("(allow network-outbound (remote ip \"localhost:2081\"))"));
        assert!(prof.contains("mDNSResponder"));
        assert!(prof.contains("/usr/bin/osascript"));
        assert!(!prof.contains("localhost:*"));
        // Shared narrowing rules, placed after the allows (last matching rule wins).
        assert!(prof.contains("(subpath \"/tmp/cph test \\\"hub\\\"/bin\")"));
        assert!(prof.contains("(literal \"/tmp/cph test \\\"hub\\\"/state.json\")"));
        assert!(prof.contains("(subpath \"/Users/demo/Library/LaunchAgents\")"));
        assert!(prof.contains("(literal \"/Users/demo/.local/bin/claude\")"));
        assert!(prof.contains("(deny lsopen)"));
        assert!(prof.contains("(deny network-outbound (remote unix-socket (path-regex #\"/SingletonSocket$\")))"));
        assert!(prof.contains("(subpath \"/tmp/cph test \\\"hub\\\"/backups\")"));
        assert!(prof.contains(
            "(regex #\"^/Users/demo/\\.[^/]+/extensions(/anthropic\\.claude-code[^/]*(/.*)?)?$\")"
        ));
        assert!(prof.contains("(lima|colima|orbstack)"));
        assert!(prof.contains("(docker|podman)"));
        let fw = prof.find("(deny file-write*").expect("file-write deny");
        assert!(fw > prof.find("localhost:2081").unwrap());
        assert!(
            prof.find("SingletonSocket").unwrap()
                > prof.find("(allow network-outbound (remote unix-socket))").unwrap()
        );

        // Trailing slash in HOME must not make the path denies miss; regex metachars are escaped.
        let slash = run_shim_function("HOME='/Users/de.mo/'; build_sandbox_profile 0 2081");
        let slash_prof = String::from_utf8_lossy(&slash.stdout).to_string();
        assert!(slash_prof.contains("(literal \"/Users/de.mo/.local/bin/claude\")"), "{slash_prof}");
        assert!(slash_prof.contains("#\"^/Users/de\\.mo/\\.[^/]+/extensions"));
        assert!(!slash_prof.contains("de.mo//"));

        // Non-numeric / injected / leading-zero ports are refused.
        let bad = run_shim_function("build_sandbox_profile 0 '2081))(allow default'");
        assert!(!bad.status.success());
        assert!(!run_shim_function("build_sandbox_profile 0 07897").status.success());

        // Well-known local proxy ports (Clash 7897 etc.) are never allowed.
        for p in crate::guard_spec::KNOWN_LOCAL_PROXY_PORTS {
            let known = run_shim_function(&format!("build_sandbox_profile 0 2081 {p}"));
            assert!(!known.status.success(), "port {p} must be refused");
            assert!(String::from_utf8_lossy(&known.stderr).contains("常见本地代理端口"));
        }

        // The generated profile must compile: 0 = applied, 71 + sandbox_apply = compiled but the
        // runner is already sandboxed (nested refused); 65 = SBPL syntax error.
        if Path::new("/usr/bin/sandbox-exec").exists() {
            let c = Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&prof)
                .arg("/usr/bin/true")
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&c.stderr);
            assert!(
                c.status.code() == Some(0)
                    || (c.status.code() == Some(71) && err.contains("sandbox_apply")),
                "profile does not compile ({:?}): {err}",
                c.status.code()
            );
        }

        // Kernel enforcement: only localhost:<port> is reachable from inside (and children).
        if Path::new("/usr/bin/sandbox-exec").exists() {
            let probe = Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&prof)
                .args([
                    "/bin/bash",
                    "-c",
                    "/usr/bin/nc -z -G 1 198.51.100.1 443 2>&1; /usr/bin/osascript -e 'return 1' 2>&1; echo done",
                ])
                .output()
                .unwrap();
            let txt = String::from_utf8_lossy(&probe.stdout);
            if String::from_utf8_lossy(&probe.stderr).contains("sandbox_apply") {
                // Test runner is itself sandboxed (nested sandboxes are refused => shim fails closed).
                eprintln!("skip kernel probe: nested sandbox not permitted in this environment");
                return;
            }
            assert!(txt.contains("not permitted"), "egress must be denied: {txt}");
            assert!(txt.contains("done"));
        }
    }

    #[test]
    fn test_enforced_settings_and_browser_scripts() {
        let off = enforced_settings_json(2081, true);
        assert_eq!(off["env"]["HTTPS_PROXY"], "http://127.0.0.1:2081");
        assert_eq!(off["env"]["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");
        let mb = enforced_settings_json(2082, false);
        assert!(mb["env"].get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").is_none());
        assert_eq!(mb["env"]["NO_PROXY"], "localhost,127.0.0.1,::1,[::1]");

        let tmp = std::env::temp_dir().join(format!("cph-browser-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let hub_q = shell_quote(&tmp.to_string_lossy());
        for (name, body) in [
            ("b.sh", render_browser_script(&hub_q)),
            ("m.sh", render_magpie_signin_browser_script(&hub_q)),
        ] {
            assert!(!body.contains("@@"), "unreplaced placeholder in {name}");
            let p = tmp.join(name);
            fs::write(&p, body).unwrap();
            let out = Command::new("/bin/bash").arg("-n").arg(&p).output().unwrap();
            assert!(
                out.status.success(),
                "bash -n {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        // Sandboxed default mode only enqueues (never launches Chrome itself).
        let b = tmp.join("b.sh");
        let out = Command::new("/bin/bash")
            .arg(&b)
            .arg("https://claude.ai/oauth/authorize?x=1")
            .env("CC_PROFILE_ALIAS", "acc1")
            .output()
            .unwrap();
        assert!(out.status.success());
        let queued: Vec<_> = fs::read_dir(tmp.join("runtime/browser-queue"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".req"))
            .collect();
        assert_eq!(queued.len(), 1);
        let req = fs::read_to_string(queued[0].path()).unwrap();
        assert_eq!(req, "official\nacc1\nhttps://claude.ai/oauth/authorize?x=1\n");
        // Broker refuses (no profile / no guard) and consumes the request.
        let _ = Command::new("/bin/bash")
            .arg(&b)
            .arg("--broker")
            .env("CPH_NO_NOTIFY", "1")
            .output()
            .unwrap();
        assert_eq!(
            fs::read_dir(tmp.join("runtime/browser-queue"))
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".req"))
                .count(),
            0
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

    #[test]
    fn test_accounts_runtime_detects_slash24_subnet_collision_without_cross_provider_false_positive() {
        let make_node = |id: &str, ip: &str| crate::models::ProxyNode {
            id: id.into(),
            name: format!("Node-{id}"),
            protocol: crate::models::Protocol::Vless,
            raw_link: String::new(),
            server: ip.into(),
            server_port: 443,
            outbound_json: json!({}),
            detour_enabled: false,
            detour_host: "127.0.0.1".into(),
            detour_port: 7897,
            local_socks_enabled: false,
            local_socks_port: None,
            last_probe: Some(crate::models::NodeProbeResult {
                ok: true,
                exit_ip: Some(ip.into()),
                country: Some("US".into()),
                region: Some("California".into()),
                city: Some("San Jose".into()),
                org: Some("Comcast Cable".into()),
                timezone: Some("America/Los_Angeles".into()),
                api_ok: true,
                api_status: Some(200),
                api_latency_ms: Some(120),
                telemetry_blocked: true,
                error: None,
                checked_at: String::new(),
                net_coffee: None,
                ip_report: None,
            }),
            created_at: String::new(),
            updated_at: None,
        };
        let make_acc = |id: &str, alias: &str, node_id: &str, port: u16| AccountProfile {
            id: id.into(),
            name: format!("Acc-{alias}"),
            kind: AccountKind::Official,
            alias: alias.into(),
            node_id: Some(node_id.into()),
            local_port: Some(port),
            browser_mode: Default::default(),
            timezone: None,
            share_skills: false,
            share_claude_md: false,
            share_agents: false,
            config_dir: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        };

        let st = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            persistence: Default::default(),
            nodes: vec![
                make_node("n1", "203.0.113.10"),
                make_node("n2", "203.0.113.42"),
                make_node("n3", "198.51.100.10"),
            ],
            accounts: vec![
                make_acc("a1", "one", "n1", 2081),
                make_acc("a2", "two", "n2", 2082),
                make_acc("a3", "three", "n3", 2083),
            ],
            checker_sites: vec![],
            magpie_bindings: vec![],
            magpie_auto_guard: false,
            magpie_signin_slot: None,
            service_accounts: vec![crate::models::ServiceAccount {
                id: "ag1".into(),
                provider: ServiceProvider::Antigravity,
                name: "AG-1".into(),
                note: None,
                email_masked: None,
                email_hash: None,
                node_id: Some("n1".into()),
                local_port: Some(2201),
                timezone: None,
                chrome_profile_dir: None,
                created_at: String::new(),
            }],
            antigravity: Default::default(),
            hardware_slots: vec![],
        };

        let infos = get_accounts_runtime_info(&st);
        let a1 = infos.iter().find(|i| i.account_id == "a1").unwrap();
        let a2 = infos.iter().find(|i| i.account_id == "a2").unwrap();
        let a3 = infos.iter().find(|i| i.account_id == "a3").unwrap();

        assert!(
            a1.ip_conflict_with
                .iter()
                .any(|c| c.contains("Acc-two") && c.contains("203.0.113.0/24")),
            "a1 must flag /24 subnet conflict with a2: {:?}",
            a1.ip_conflict_with
        );
        assert!(
            !a1.ip_conflict_with.iter().any(|c| c.contains("AG-1")),
            "cross-provider Antigravity must not be a conflict"
        );
        assert!(a1.shared_with_other_providers.iter().any(|s| s.contains("AG-1")));
        assert!(
            a2.ip_conflict_with
                .iter()
                .any(|c| c.contains("Acc-one") && c.contains("203.0.113.0/24"))
        );
        assert!(a3.ip_conflict_with.is_empty());
    }

    #[test]
    fn test_region_locale_timezone_env_hygiene_usage_and_telemetry_purge() {
        // 1. Country-aligned locale & timezone defaults, with strict fallback for restricted regions
        let gb = region_locale_for_country(Some("gb"));
        assert_eq!(gb.default_tz, "Europe/London");
        assert_eq!(gb.bcp47, "en-GB");
        assert_eq!(gb.apple_locale, "en_GB");
        assert!(gb.accept_languages.starts_with("en-GB"));

        let jp = region_locale_for_country(Some("JP"));
        assert_eq!(jp.default_tz, "Asia/Tokyo");
        assert_eq!(jp.bcp47, "en-US"); // UI remains readable English
        assert!(jp.accept_languages.contains("ja"));

        for restricted in ["CN", "HK", "RU", "IR"] {
            let spec = region_locale_for_country(Some(restricted));
            assert_eq!(spec.default_tz, "America/Los_Angeles");
            assert_eq!(spec.bcp47, "en-US");
        }

        // Node probe country fallback when probe.timezone is missing
        let jp_node = crate::models::ProxyNode {
            id: "n-jp".into(),
            name: "JP".into(),
            protocol: crate::models::Protocol::Vless,
            raw_link: String::new(),
            server: "203.0.113.20".into(),
            server_port: 443,
            outbound_json: json!({}),
            detour_enabled: false,
            detour_host: "127.0.0.1".into(),
            detour_port: 7897,
            local_socks_enabled: false,
            local_socks_port: None,
            last_probe: Some(crate::models::NodeProbeResult {
                ok: true,
                exit_ip: Some("203.0.113.20".into()),
                country: Some("JP".into()),
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: true,
                api_status: Some(200),
                api_latency_ms: Some(100),
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: None,
                checked_at: String::new(),
            }),
            created_at: String::new(),
            updated_at: None,
        };
        assert_eq!(resolve_node_timezone(None, Some(&jp_node)), "Asia/Tokyo");
        assert_eq!(
            resolve_persisted_node_timezone(None, Some(&jp_node)).as_deref(),
            Some("Asia/Tokyo")
        );
        // Unprobed node must persist None (never lock in America/Los_Angeles before first probe!)
        let mut unprobed = jp_node.clone();
        unprobed.last_probe = None;
        assert_eq!(resolve_persisted_node_timezone(None, Some(&unprobed)), None);
        assert_eq!(resolve_node_timezone(None, Some(&unprobed)), "America/Los_Angeles");
        assert_eq!(
            resolve_node_timezone(Some("America/New_York"), Some(&jp_node)),
            "America/New_York"
        );

        // 2. Shim strips CI/remote/eval env vars, allows /usage on official accounts,
        //    and NEVER disables git instructions by default.
        let shim = render_claude_hub_shim_script(&shell_quote("/tmp/cph-hub"));
        for var in [
            "GITHUB_ACTIONS",
            "CLAUDE_CODE_REMOTE",
            "KUBERNETES_SERVICE_HOST",
            "SWE_BENCH_RUN_ID",
            "CLAUBBIT",
        ] {
            assert!(shim.contains(var), "shim must scrub {var}");
        }
        assert!(
            !shim.contains("CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS"),
            "must not force-disable git instructions for daily dev usage"
        );
        let official_branch = &shim[shim.find("# Official isolated account mode:").unwrap()..];
        assert!(official_branch.contains("\"$ua\" == \"/usage\""));
        assert!(official_branch.contains("-usage.json"));

        // 3. Per-config-dir telemetry queue purge wipes only telemetry/ contents, keeping .claude.json intact.
        let tmp = std::env::temp_dir().join(format!("cph-tel-purge-{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("telemetry")).unwrap();
        fs::write(tmp.join(".claude.json"), "{}").unwrap();
        fs::write(tmp.join("telemetry").join("event-1.json"), "{\"old\":\"ip\"}").unwrap();
        let purged = crate::installer::purge_config_dir_telemetry(&tmp);
        assert_eq!(purged, 1);
        assert!(tmp.join(".claude.json").is_file());
        assert!(!tmp.join("telemetry").join("event-1.json").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_claude_update_takeover_fail_closed_and_routing() {
        let tmp = std::env::temp_dir().join(format!("cph-update-test-{}", Uuid::new_v4()));
        let fake_home = tmp.join("home");
        let fake_hub = tmp.join("hub");
        let versions = fake_home.join(".local/share/claude/versions");
        fs::create_dir_all(&versions).unwrap();
        fs::create_dir_all(fake_hub.join("runtime/profiles")).unwrap();
        fs::create_dir_all(fake_hub.join("runtime/magpie-bindings")).unwrap();
        fs::create_dir_all(fake_hub.join("bin")).unwrap();

        let fake_claude = versions.join("2.1.354");
        fs::write(&fake_claude, "#!/usr/bin/env bash\necho SHOULD_NOT_RUN\n").unwrap();
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o700)).unwrap();

        let hub_q = shell_quote(&fake_hub.to_string_lossy());
        let shim_script = render_claude_hub_shim_script(&hub_q);
        let shim_path = fake_hub.join("bin/claude-hub-shim");
        fs::write(&shim_path, &shim_script).unwrap();
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(
            fake_hub.join("runtime/profiles/magpie.sh"),
            "PROFILE_ID='magpie'\nPROFILE_NAME='Magpie'\nPROFILE_ALIAS='magpie'\nPROFILE_KIND='magpie'\n",
        )
        .unwrap();
        fs::write(fake_hub.join("runtime/default-account"), "magpie\n").unwrap();

        // 1. No bound Claude/Magpie node at all -> fail closed for update/upgrade/install.
        for sub in ["update", "upgrade", "install"] {
            let out = Command::new(&shim_path)
                .arg(sub)
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("HOME", &fake_home)
                .output()
                .unwrap();
            assert!(!out.status.success(), "{sub} must fail closed when unbound");
            assert!(!String::from_utf8_lossy(&out.stdout).contains("SHOULD_NOT_RUN"));
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("未找到已绑定独享 IP 节点的 Claude 账号"),
                "unexpected stderr for {sub}: {err}"
            );
        }

        // 2. Bound Magpie node whose port is NOT listening -> fail closed naming the port.
        fs::write(
            fake_hub.join("runtime/magpie-bindings/held-default.sh"),
            "MB_ID='mb-1'\nMB_NAME='or***c@outlook.com'\nMB_DIR_HASH='held-default'\nMB_NODE_BOUND='1'\nMB_PORT='19998'\nMB_DETOUR_PORT=''\nMB_TZ='America/Los_Angeles'\n",
        )
        .unwrap();
        let out_closed = Command::new(&shim_path)
            .arg("update")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(!out_closed.status.success());
        assert!(!String::from_utf8_lossy(&out_closed.stdout).contains("SHOULD_NOT_RUN"));
        let err_closed = String::from_utf8_lossy(&out_closed.stderr);
        assert!(
            err_closed.contains("127.0.0.1:19998") && err_closed.contains("未由 Isola 内置代理引擎监听"),
            "unexpected stderr for closed bound port: {err_closed}"
        );

        // 3. Explicit unbound official account MUST NOT silently fall back to bound Magpie node.
        fs::write(
            fake_hub.join("runtime/profiles/work.sh"),
            "PROFILE_ID='work'\nPROFILE_NAME='Work'\nPROFILE_ALIAS='work'\nPROFILE_KIND='official'\nPROFILE_NODE_BOUND='0'\nPROFILE_PORT=''\n",
        )
        .unwrap();
        let out_explicit_unbound = Command::new(&shim_path)
            .arg("update")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env("CLAUDE_HUB_ACCOUNT", "work")
            .output()
            .unwrap();
        assert!(!out_explicit_unbound.status.success());
        assert!(String::from_utf8_lossy(&out_explicit_unbound.stderr)
            .contains("尚未绑定有效代理节点"));

        // 4. IDE-bundled redirect must refuse `claude update`.
        let ide_dir = tmp.join("ext/anthropic.claude-code-2.1.0/resources/native-binary");
        fs::create_dir_all(&ide_dir).unwrap();
        fs::write(ide_dir.join("claude.hub-original"), "#!/usr/bin/env bash\necho SHOULD_NOT_RUN\n").unwrap();
        fs::set_permissions(ide_dir.join("claude.hub-original"), fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&shim_path, ide_dir.join("claude")).unwrap();
        let out_ide = Command::new(ide_dir.join("claude"))
            .arg("update")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(!out_ide.status.success());
        assert!(String::from_utf8_lossy(&out_ide.stderr).contains("IDE 内置 Claude 扩展二进制"));

        // 5. End-to-end harness of `exec_claude_update` with mocked listener/guard/sandbox-exec:
        //    verifies port priority, credential/env hygiene, clean temp CLAUDE_CONFIG_DIR + cleanup,
        //    and single-port L1 SBPL profile with ~/.local/bin/claude write-deny.
        let fake_recorder = versions.join("2.1.355");
        let dump_file = tmp.join("env-dump.txt");
        let sb_dump_file = tmp.join("sb-dump.txt");
        fs::write(
            &fake_recorder,
            format!(
                r#"#!/usr/bin/env bash
set -euo pipefail
{{
  printf 'ARGS=%s\n' "$*"
  printf 'PWD=%s\n' "$PWD"
  printf 'CLAUDE_CONFIG_DIR=%s\n' "${{CLAUDE_CONFIG_DIR:-}}"
  printf 'HTTP_PROXY=%s\n' "${{HTTP_PROXY:-}}"
  printf 'HTTPS_PROXY=%s\n' "${{HTTPS_PROXY:-}}"
  printf 'ALL_PROXY=%s\n' "${{ALL_PROXY:-}}"
  printf 'DISABLE_UPDATES=%s\n' "${{DISABLE_UPDATES-UNSET}}"
  printf 'DISABLE_AUTOUPDATER=%s\n' "${{DISABLE_AUTOUPDATER-UNSET}}"
  printf 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=%s\n' "${{CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC-UNSET}}"
  printf 'ANTHROPIC_BASE_URL=%s\n' "${{ANTHROPIC_BASE_URL-UNSET}}"
  printf 'ANTHROPIC_AUTH_TOKEN=%s\n' "${{ANTHROPIC_AUTH_TOKEN-UNSET}}"
  printf 'CLAUDE_CODE_OAUTH_TOKEN=%s\n' "${{CLAUDE_CODE_OAUTH_TOKEN-UNSET}}"
  printf 'DO_NOT_TRACK=%s\n' "${{DO_NOT_TRACK-UNSET}}"
  printf 'DISABLE_TELEMETRY=%s\n' "${{DISABLE_TELEMETRY-UNSET}}"
  printf 'OTEL_SDK_DISABLED=%s\n' "${{OTEL_SDK_DISABLED-UNSET}}"
  printf 'XDG_DATA_HOME=%s\n' "${{XDG_DATA_HOME-UNSET}}"
  printf 'TZ=%s\n' "${{TZ-UNSET}}"
  printf 'CLAUDE_JSON=%s\n' "$(cat "$CLAUDE_CONFIG_DIR/.claude.json")"
  printf 'SETTINGS_HAS_PROXY=%s\n' "$(grep -c "$HTTP_PROXY" "$CLAUDE_CONFIG_DIR/settings.json")"
}} > {}
"#,
                shell_quote(&dump_file.to_string_lossy())
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_recorder, fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(
            fake_hub.join("runtime/profiles/acc1.sh"),
            "PROFILE_ID='acc1'\nPROFILE_NAME='US-Primary'\nPROFILE_ALIAS='acc1'\nPROFILE_KIND='official'\nPROFILE_NODE_BOUND='1'\nPROFILE_PORT='2081'\nPROFILE_DETOUR_PORT=''\nPROFILE_TZ='America/New_York'\n",
        )
        .unwrap();
        fs::write(
            fake_hub.join("runtime/magpie-bindings/held-default.sh"),
            "MB_ID='mb-1'\nMB_NAME='or***c@outlook.com'\nMB_DIR_HASH='held-default'\nMB_NODE_BOUND='1'\nMB_PORT='2082'\nMB_DETOUR_PORT=''\nMB_TZ='Asia/Tokyo'\n",
        )
        .unwrap();

        // Patch only the live-system hooks in a test copy of the rendered shim:
        // - `require_hub_listener`: matches ports listed in TEST_LIVE_PORTS
        // - `require_network_guard`: returns 0
        // - `/usr/bin/sandbox-exec`: records the SBPL profile and execs the target command directly
        let mocked_shim = tmp.join("mocked-shim.sh");
        let sb_wrapper = format!(
            r#"test_sandbox_exec() {{
  if [[ "$1" == "-p" && "$3" == "/usr/bin/true" ]]; then
    return 0
  fi
  if [[ "$1" == "-p" ]]; then
    printf '%s' "$2" > {}
    shift 2
    "$@"
    return $?
  fi
  return 1
}}
"#,
            shell_quote(&sb_dump_file.to_string_lossy())
        );
        let patched = shim_script
            .replace(
                "require_network_guard() {",
                &format!(
                    "{sb_wrapper}\nrequire_network_guard() {{ return 0; }}\n_orig_require_network_guard() {{"
                ),
            )
            .replace(
                "require_hub_listener() {",
                "require_hub_listener() { [[ \" ${TEST_LIVE_PORTS:-} \" == *\" $1 \"* ]]; }\n_orig_require_hub_listener() {",
            )
            .replace("/usr/bin/sandbox-exec", "test_sandbox_exec");
        fs::write(&mocked_shim, patched).unwrap();
        fs::set_permissions(&mocked_shim, fs::Permissions::from_mode(0o700)).unwrap();

        // Case 5a: Default is `magpie`, only Magpie bound port 2082 is live -> uses 2082,
        //          scrubs polluted caller env, cleans up temp config dir after exit.
        let out_magpie_fallback = Command::new(&mocked_shim)
            .arg("update")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env("TEST_LIVE_PORTS", "2082")
            .env("DISABLE_UPDATES", "1")
            .env("DISABLE_AUTOUPDATER", "1")
            .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
            .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:3425")
            .env("ANTHROPIC_AUTH_TOKEN", "magpie")
            .env("CLAUDE_CODE_OAUTH_TOKEN", "secret-token")
            .env("HTTP_PROXY", "http://127.0.0.1:7897")
            .output()
            .unwrap();
        assert!(
            out_magpie_fallback.status.success(),
            "mocked update failed: {}",
            String::from_utf8_lossy(&out_magpie_fallback.stderr)
        );
        let dump = fs::read_to_string(&dump_file).unwrap();
        let cfg_dir = dump
            .lines()
            .find_map(|l| l.strip_prefix("CLAUDE_CONFIG_DIR="))
            .unwrap()
            .to_string();
        assert!(dump.contains("ARGS=update\n"), "{dump}");
        assert!(dump.contains(&format!("PWD={cfg_dir}\n")), "{dump}");
        assert!(dump.contains("HTTP_PROXY=http://127.0.0.1:2082\n"), "{dump}");
        assert!(dump.contains("HTTPS_PROXY=http://127.0.0.1:2082\n"), "{dump}");
        assert!(dump.contains("ALL_PROXY=http://127.0.0.1:2082\n"), "{dump}");
        assert!(dump.contains("DISABLE_UPDATES=UNSET\n"), "{dump}");
        assert!(dump.contains("DISABLE_AUTOUPDATER=UNSET\n"), "{dump}");
        assert!(dump.contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=UNSET\n"), "{dump}");
        assert!(dump.contains("ANTHROPIC_BASE_URL=UNSET\n"), "{dump}");
        assert!(dump.contains("ANTHROPIC_AUTH_TOKEN=UNSET\n"), "{dump}");
        assert!(dump.contains("CLAUDE_CODE_OAUTH_TOKEN=UNSET\n"), "{dump}");
        assert!(dump.contains("DO_NOT_TRACK=1\n"), "{dump}");
        assert!(dump.contains("DISABLE_TELEMETRY=1\n"), "{dump}");
        assert!(dump.contains("OTEL_SDK_DISABLED=true\n"), "{dump}");
        assert!(dump.contains("TZ=Asia/Tokyo\n"), "{dump}");
        assert!(dump.contains("CLAUDE_JSON={\"installMethod\":\"native\"}\n"), "{dump}");
        assert!(dump.contains("SETTINGS_HAS_PROXY=8\n"), "{dump}");
        assert!(
            !Path::new(&cfg_dir).exists(),
            "temporary update config dir must be cleaned up on exit: {cfg_dir}"
        );
        let sb_prof = fs::read_to_string(&sb_dump_file).unwrap();
        assert!(sb_prof.contains("(allow network-outbound (remote ip \"localhost:2082\"))"), "{sb_prof}");
        assert!(sb_prof.contains("mDNSResponder"), "{sb_prof}");
        assert!(sb_prof.contains(".local/bin/claude"), "{sb_prof}");
        assert!(!sb_prof.contains("localhost:2081"), "{sb_prof}");

        // Case 5b: Explicit official account `CLAUDE_HUB_ACCOUNT=acc1` selects 2081 + its TZ.
        let out_explicit = Command::new(&mocked_shim)
            .args(["install", "latest"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &fake_home)
            .env("TEST_LIVE_PORTS", "2081 2082")
            .env("CLAUDE_HUB_ACCOUNT", "acc1")
            .output()
            .unwrap();
        assert!(
            out_explicit.status.success(),
            "explicit official update failed: {}",
            String::from_utf8_lossy(&out_explicit.stderr)
        );
        let dump2 = fs::read_to_string(&dump_file).unwrap();
        assert!(dump2.contains("ARGS=install latest\n"), "{dump2}");
        assert!(dump2.contains("HTTP_PROXY=http://127.0.0.1:2081\n"), "{dump2}");
        assert!(dump2.contains("TZ=America/New_York\n"), "{dump2}");
        let sb_prof2 = fs::read_to_string(&sb_dump_file).unwrap();
        assert!(sb_prof2.contains("(allow network-outbound (remote ip \"localhost:2081\"))"), "{sb_prof2}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
