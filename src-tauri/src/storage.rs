use chrono::Utc;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;

use crate::models::{
    default_checker_sites, AccountKind, AccountProfile, AppState, BrowserMode,
    LegacyEnvironmentInfo, LegacyImportResult, Protocol, ProxyNode,
};
use crate::parser::is_private_or_local_host;

pub fn hub_root() -> PathBuf {
    if let Ok(custom) = std::env::var("CLAUDE_HUB_HOME") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    home.join("Library")
        .join("Application Support")
        .join("ClaudeProxyHub")
}

pub fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn state_path() -> PathBuf {
    hub_root().join("state.json")
}

pub fn singbox_bin_path() -> PathBuf {
    hub_root().join("bin").join("sing-box")
}

pub fn singbox_config_path() -> PathBuf {
    hub_root().join("sing-box").join("config.json")
}

pub fn singbox_log_path() -> PathBuf {
    hub_root().join("logs").join("sing-box.log")
}

pub fn singbox_pid_path() -> PathBuf {
    hub_root().join("runtime").join("sing-box.pid")
}

pub fn lulu_rules_path() -> PathBuf {
    hub_root().join("lulu").join("lulu-rules.json")
}

pub fn shim_bin_path() -> PathBuf {
    hub_root().join("bin").join("claude-hub-shim")
}

pub fn browser_bin_path() -> PathBuf {
    hub_root().join("bin").join("claude-hub-browser")
}

pub fn pending_login_path() -> PathBuf {
    hub_root().join("runtime").join("last-login-url.json")
}

pub fn ensure_hub_dirs() -> Result<(), String> {
    let root = hub_root();
    for sub in [
        "",
        "bin",
        "sing-box",
        "logs",
        "runtime",
        "runtime/profiles",
        "runtime/open-shim",
        "runtime/magpie-open-shim",
        "lulu",
        "accounts",
        "backups",
    ] {
        let p = if sub.is_empty() {
            root.clone()
        } else {
            root.join(sub)
        };
        fs::create_dir_all(&p).map_err(|e| format!("创建目录失败 {}: {e}", p.display()))?;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Atomically create a temp file with exact permissions from birth (eliminating 0644 -> 0600 race)
/// and rename it over the destination path.
pub fn atomic_write(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建父目录失败 {}: {e}", parent.display()))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file"),
        Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|e| format!("创建临时文件失败: {e}"))?;
    if let Err(e) = file.write_all(content).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入临时文件失败: {e}"));
    }
    drop(file);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("设置文件权限失败: {e}"))?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("原子替换文件失败 {}: {e}", path.display())
    })?;
    Ok(())
}

pub fn default_state() -> AppState {
    AppState {
        version: 1,
        default_account_id: "magpie".to_string(),
        auto_start_engine: true,
        nodes: Vec::new(),
        accounts: vec![AccountProfile {
            id: "magpie".to_string(),
            name: "Magpie（本地直连共存）".to_string(),
            kind: AccountKind::Magpie,
            alias: "magpie".to_string(),
            node_id: None,
            local_port: None,
            browser_mode: BrowserMode::IsolatedChrome,
            timezone: None,
            share_skills: true,
            share_claude_md: true,
            share_agents: true,
            config_dir: None,
            chrome_profile_dir: None,
            created_at: Utc::now().to_rfc3339(),
        }],
        checker_sites: default_checker_sites(),
        magpie_bindings: Vec::new(),
        magpie_auto_guard: false,
        magpie_signin_slot: None,
    }
}

pub fn load_state() -> Result<AppState, String> {
    ensure_hub_dirs()?;
    let path = state_path();
    if !path.exists() {
        let st = default_state();
        save_state(&st)?;
        return Ok(st);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("读取 state.json 失败: {e}"))?;
    let mut state: AppState =
        serde_json::from_str(&raw).map_err(|e| format!("解析 state.json 失败: {e}"))?;
    if !state.accounts.iter().any(|a| a.kind == AccountKind::Magpie) {
        state.accounts.insert(0, default_state().accounts.remove(0));
    }
    if state.checker_sites.is_empty() {
        state.checker_sites = default_checker_sites();
    } else {
        for builtin in default_checker_sites() {
            if !state.checker_sites.iter().any(|s| s.id == builtin.id) {
                state.checker_sites.push(builtin);
            }
        }
    }
    Ok(state)
}

pub fn save_state(state: &AppState) -> Result<(), String> {
    ensure_hub_dirs()?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("序列化 state.json 失败: {e}"))?;
    atomic_write(&state_path(), &bytes, 0o600)
}

pub fn is_port_listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(180),
    )
    .is_ok()
}

pub fn allocate_port(state: &AppState) -> Result<u16, String> {
    let mut used: Vec<u16> = state
        .accounts
        .iter()
        .filter_map(|a| a.local_port)
        .collect();
    used.extend(state.magpie_bindings.iter().filter_map(|b| b.local_port));
    used.extend(state.nodes.iter().filter_map(|n| n.local_socks_port));
    if let Some(ref slot) = state.magpie_signin_slot {
        used.push(slot.local_port);
    }
    // Start at 2081 (avoids legacy Docker sing-box on 2080), fallback to 12081..12999 if crowded
    for port in (2081u16..=2199).chain(12081u16..=12999) {
        if !used.contains(&port) && !is_port_listening(port) {
            return Ok(port);
        }
    }
    Err("2081-2199 与 12081-12999 本地端口均被占用".to_string())
}

/// Allocate a dedicated loopback port (10801..10999) for exposing a node as a local SOCKS5/HTTP gateway
/// for fingerprint browsers (AdsPower / BitBrowser) or other local apps.
pub fn allocate_socks_port(state: &AppState) -> Result<u16, String> {
    let mut used: Vec<u16> = state
        .accounts
        .iter()
        .filter_map(|a| a.local_port)
        .collect();
    used.extend(state.magpie_bindings.iter().filter_map(|b| b.local_port));
    used.extend(state.nodes.iter().filter_map(|n| n.local_socks_port));
    if let Some(ref slot) = state.magpie_signin_slot {
        used.push(slot.local_port);
    }
    for port in (10801u16..=10999).chain(13801u16..=13999) {
        if !used.contains(&port) && !is_port_listening(port) {
            return Ok(port);
        }
    }
    Err("10801-10999 与 13801-13999 本地 SOCKS5 端口均被占用".to_string())
}

pub fn allocate_ephemeral_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("分配临时端口失败: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("获取临时端口失败: {e}"))?
        .port();
    Ok(port)
}

/// Inspect legacy ~/claude-proxy setup without mutating it.
pub fn find_legacy_config_path() -> Option<PathBuf> {
    let legacy_state = home_dir().join("claude-proxy").join("state.json");
    let raw = fs::read_to_string(&legacy_state).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    let compose = v.get("compose_file")?.as_str()?;
    let cfg = Path::new(compose)
        .parent()?
        .join("config")
        .join("config.json");
    if cfg.exists() {
        Some(cfg)
    } else {
        None
    }
}

fn node_dedup_key(node: &ProxyNode) -> String {
    let uuid = node
        .outbound_json
        .get("uuid")
        .and_then(|v| v.as_str())
        .or_else(|| node.outbound_json.get("username").and_then(|v| v.as_str()))
        .unwrap_or("");
    let path = node
        .outbound_json
        .pointer("/transport/path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    format!(
        "{:?}|{}|{}|{}|{}",
        node.protocol, node.server, node.server_port, uuid, path
    )
}

fn extract_legacy_nodes_from_config(cfg_path: &Path) -> Result<Vec<ProxyNode>, String> {
    let raw = fs::read_to_string(cfg_path)
        .map_err(|e| format!("读取旧版 sing-box 配置失败: {e}"))?;
    let cfg: Value =
        serde_json::from_str(&raw).map_err(|e| format!("解析旧版 sing-box 配置失败: {e}"))?;
    let outbounds = cfg
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "旧版配置缺少 outbounds".to_string())?;

    // Map any HTTP jump outbound tag -> port (for 6.5 Clash detour setups)
    let mut jump_ports: HashMap<String, u16> = HashMap::new();
    for ob in outbounds {
        if ob.get("type").and_then(|v| v.as_str()) == Some("http") {
            if let Some(tag) = ob.get("tag").and_then(|v| v.as_str()) {
                let port = ob
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(7897) as u16;
                jump_ports.insert(tag.to_string(), port);
            }
        }
    }

    // Collect all vless/vmess outbounds, merging -chain/-direct pairs for the same endpoint
    let mut by_key: HashMap<String, ProxyNode> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    for ob in outbounds {
        let typ = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if typ != "vless" && typ != "vmess" {
            continue;
        }
        let protocol = if typ == "vless" {
            Protocol::Vless
        } else {
            Protocol::Vmess
        };
        let server = ob
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if server.is_empty() || is_private_or_local_host(&server) {
            continue;
        }
        let server_port = ob
            .get("server_port")
            .and_then(|v| v.as_u64())
            .unwrap_or(443) as u16;
        if server_port == 0 {
            continue;
        }

        let raw_tag = ob
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let detour_tag = ob.get("detour").and_then(|v| v.as_str());
        let (detour_enabled, detour_port) = match detour_tag {
            Some(dt) => (true, *jump_ports.get(dt).unwrap_or(&7897)),
            None => (false, 7897),
        };

        let mut cleaned = ob.clone();
        if let Some(map) = cleaned.as_object_mut() {
            map.remove("detour");
            map.remove("domain_strategy");
            map.remove("domain_resolver");
            map.insert("tag".into(), Value::String("upstream".to_string()));
        }

        let clean_name = if !raw_tag.is_empty()
            && raw_tag != "upstream"
            && raw_tag != "vmess-direct"
            && raw_tag != "vmess-chain"
            && raw_tag != "vless-direct"
            && raw_tag != "vless-chain"
        {
            raw_tag
        } else {
            format!("旧版导入-{server}:{server_port}")
        };

        let candidate = ProxyNode {
            id: Uuid::new_v4().to_string(),
            name: clean_name,
            protocol,
            server,
            server_port,
            raw_link: String::new(),
            outbound_json: cleaned,
            detour_enabled,
            detour_host: "127.0.0.1".to_string(),
            detour_port,
            local_socks_enabled: false,
            local_socks_port: None,
            last_probe: None,
            created_at: Utc::now().to_rfc3339(),
        };

        let key = node_dedup_key(&candidate);
        if let Some(existing) = by_key.get_mut(&key) {
            // Merge detour info if the other half of a chain/direct pair had detour enabled
            if candidate.detour_enabled && !existing.detour_enabled {
                existing.detour_enabled = true;
                existing.detour_port = candidate.detour_port;
            }
        } else {
            order.push(key.clone());
            by_key.insert(key, candidate);
        }
    }

    let nodes: Vec<ProxyNode> = order
        .into_iter()
        .filter_map(|k| by_key.remove(&k))
        .collect();
    if nodes.is_empty() {
        return Err("旧版配置中未找到 vless 或 vmess 出站节点".to_string());
    }
    Ok(nodes)
}

/// Count how many nodes from legacy ~/claude-proxy/config.json are NOT yet imported into `existing`.
pub fn count_unimported_legacy_nodes(existing: &[ProxyNode]) -> usize {
    let Some(cfg_path) = find_legacy_config_path() else {
        return 0;
    };
    let Ok(extracted) = extract_legacy_nodes_from_config(&cfg_path) else {
        return 0;
    };
    let existing_keys: std::collections::HashSet<String> =
        existing.iter().map(node_dedup_key).collect();
    extracted
        .iter()
        .filter(|n| !existing_keys.contains(&node_dedup_key(n)))
        .count()
}

pub fn inspect_legacy_environment() -> LegacyEnvironmentInfo {
    let legacy_dir = home_dir().join("claude-proxy");
    let legacy_dir_exists = legacy_dir.is_dir();

    let legacy_port = fs::read_to_string(legacy_dir.join("state.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("port").and_then(|p| p.as_u64()))
        .map(|p| p as u16);

    let legacy_docker_running = legacy_port.map(is_port_listening).unwrap_or(false);

    let (legacy_node_count, legacy_node_names) = find_legacy_config_path()
        .and_then(|p| extract_legacy_nodes_from_config(&p).ok())
        .map(|list| {
            let names = list.iter().map(|n| n.name.clone()).collect::<Vec<_>>();
            (list.len(), names)
        })
        .unwrap_or((0, Vec::new()));

    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let legacy_shim_active = fs::read_link(&cli_link)
        .ok()
        .map(|p| p == legacy_dir.join("bin").join("claude-shim"))
        .unwrap_or(false);

    let legacy_autostart_exists = home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join("local.claude-proxy.docker.plist")
        .is_file();

    let default_keychain_logged_in = Command::new("security")
        .args(["find-generic-password", "-s", "Claude Code-credentials"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let detected = legacy_dir_exists
        || legacy_shim_active
        || legacy_autostart_exists
        || legacy_node_count > 0;

    LegacyEnvironmentInfo {
        detected,
        legacy_dir_exists,
        legacy_docker_running,
        legacy_port,
        legacy_node_count,
        legacy_node_names,
        legacy_shim_active,
        legacy_autostart_exists,
        default_keychain_logged_in,
    }
}

pub fn import_legacy_nodes_from_claude_proxy(
    existing_nodes: &[ProxyNode],
) -> Result<LegacyImportResult, String> {
    let cfg_path = find_legacy_config_path()
        .ok_or_else(|| "未检测到旧版 ~/claude-proxy 配置文件".to_string())?;
    let candidates = extract_legacy_nodes_from_config(&cfg_path)?;

    let existing_keys: HashSet<String> = existing_nodes.iter().map(node_dedup_key).collect();
    let mut imported = Vec::new();
    let mut skipped_duplicates = 0usize;

    for node in candidates {
        if existing_keys.contains(&node_dedup_key(&node)) {
            skipped_duplicates += 1;
        } else {
            imported.push(node);
        }
    }

    Ok(LegacyImportResult {
        imported,
        skipped_duplicates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_extract_multiple_legacy_nodes_preserves_names_and_merges_detour() {
        let tmp = std::env::temp_dir().join(format!("legacy-cfg-{}.json", Uuid::new_v4()));
        let cfg = json!({
            "inbounds": [{ "type": "http", "listen_port": 2080 }],
            "outbounds": [
                {
                    "type": "vmess",
                    "tag": "Node-01",
                    "server": "198.51.100.11",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000001",
                    "security": "auto",
                    "alter_id": 0
                },
                {
                    "type": "vmess",
                    "tag": "Node-02",
                    "server": "198.51.100.12",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000002",
                    "security": "auto",
                    "alter_id": 0,
                    "detour": "jump"
                },
                {
                    "type": "vmess",
                    "tag": "vmess-direct",
                    "server": "198.51.100.12",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000002",
                    "security": "auto",
                    "alter_id": 0
                },
                {
                    "type": "http",
                    "tag": "jump",
                    "server": "host.docker.internal",
                    "server_port": 7897
                },
                {
                    "type": "selector",
                    "tag": "upstream",
                    "outbounds": ["Node-01", "Node-02"]
                }
            ]
        });
        fs::write(&tmp, cfg.to_string()).unwrap();
        let nodes = extract_legacy_nodes_from_config(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);

        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "Node-01");
        assert!(!nodes[0].detour_enabled);
        assert_eq!(nodes[1].name, "Node-02");
        assert!(nodes[1].detour_enabled);
        assert_eq!(nodes[1].detour_port, 7897);
    }
}
