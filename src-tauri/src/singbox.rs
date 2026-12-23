use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::ip_checkers::{
    build_aggregated_report, run_browserleaks_dns_check, run_extra_risk_providers,
};
use crate::models::{
    AccountKind, AppState, EngineStatus, NetCoffeeCheckResult, NetCoffeeThreat, NodeProbeResult,
    PortBinding, Protocol, ProxyNode,
};
use crate::parser::is_private_or_local_host;
use crate::storage::{
    allocate_ephemeral_port, atomic_write, ensure_hub_dirs, hub_root, is_port_listening,
    singbox_bin_path, singbox_config_path, singbox_log_path, singbox_pid_path,
};

pub const TELEMETRY_DOMAINS: &[&str] = &[
    // Statsig (including official anti-adblock proxy domains)
    "statsig.anthropic.com",
    "statsig.com",
    "statsigapi.net",
    "featuregates.org",
    "prodregistryv2.org",
    "beyondwickedmapping.org",
    // Sentry
    "sentry.io",
    "sentry-cdn.com",
    "getsentry.net",
    "sentry.dev",
    // Segment
    "segment.io",
    "segment.com",
    "segment.net",
    // Datadog (including hyphenated browser-intake apex domains used by Claude Code!)
    "datadoghq.com",
    "datadoghq.eu",
    "ddog-gov.com",
    "browser-intake-datadoghq.com",
    "browser-intake-us3-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "browser-intake-ap1-datadoghq.com",
    "browser-intake-datadoghq.eu",
    "browser-intake-ddog-gov.com",
    // GrowthBook / feature flags
    "growthbook.io",
    "launchdarkly.com",
    // Intercom
    "intercom.io",
    "intercomcdn.com",
    "intercomassets.com",
    "intercom-clicks.com",
    "intercom-mail.com",
    // Analytics / Observability / Crash reporting
    "posthog.com",
    "cloudflareinsights.com",
    "honeycomb.io",
    "amplitude.com",
    "mixpanel.com",
    "fullstory.com",
    "bugsnag.com",
    "rudderlabs.com",
    "heapanalytics.com",
];

const RESTRICTED_COUNTRIES: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "CU", "SY", "VE"];
const LAUNCH_AGENT_LABEL: &str = "local.claude-proxy-hub.singbox";

pub fn restricted_region_name(cc: &str) -> Option<&'static str> {
    match cc.trim().to_ascii_uppercase().as_str() {
        "CN" => Some("中国大陆"),
        "HK" => Some("香港"),
        "MO" => Some("澳门"),
        "RU" => Some("俄罗斯"),
        "KP" => Some("朝鲜"),
        "IR" => Some("伊朗"),
        "SY" => Some("叙利亚"),
        "CU" => Some("古巴"),
        "BY" => Some("白俄罗斯"),
        "VE" => Some("委内瑞拉"),
        _ => None,
    }
}

pub fn trust_score_label(score: u32) -> &'static str {
    if score >= 95 {
        "极度纯净"
    } else if score >= 80 {
        "纯净"
    } else if score >= 50 {
        "良好"
    } else if score >= 25 {
        "中性"
    } else {
        "可疑"
    }
}

pub struct SingboxManager {
    lifecycle_lock: Mutex<()>,
    child: Mutex<Option<Child>>,
    last_error: Mutex<Option<String>>,
    inspector_procs: Arc<Mutex<Vec<(u32, PathBuf)>>>,
}

impl Default for SingboxManager {
    fn default() -> Self {
        Self {
            lifecycle_lock: Mutex::new(()),
            child: Mutex::new(None),
            last_error: Mutex::new(None),
            inspector_procs: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

pub fn find_bundled_singbox_resource() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(macos_dir) = exe.parent() {
            // macOS .app bundle: Contents/MacOS/<exe> -> Contents/Resources/resources/sing-box
            let bundle_res = macos_dir
                .join("..")
                .join("Resources")
                .join("resources")
                .join("sing-box");
            if bundle_res.is_file() {
                return Some(bundle_res);
            }
            let bundle_direct = macos_dir.join("..").join("Resources").join("sing-box");
            if bundle_direct.is_file() {
                return Some(bundle_direct);
            }
        }
    }
    // Dev mode fallback: Cargo manifest dir / resources/sing-box
    let dev_res = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("sing-box");
    if dev_res.is_file() {
        return Some(dev_res);
    }
    None
}

/// Locate sing-box binary, auto-provisioning from the bundled `.app` resource into
/// `hub_root()/bin/sing-box` with zero internet download needed!
pub fn find_singbox_binary() -> Option<PathBuf> {
    let managed = singbox_bin_path();
    if managed.is_file() {
        return Some(managed);
    }
    if let Some(bundled) = find_bundled_singbox_resource() {
        if ensure_hub_dirs().is_ok() {
            if let Ok(bytes) = fs::read(&bundled) {
                if atomic_write(&managed, &bytes, 0o755).is_ok() {
                    let _ = Command::new("xattr")
                        .args(["-d", "com.apple.quarantine"])
                        .arg(&managed)
                        .output();
                    if managed.is_file() {
                        return Some(managed);
                    }
                }
            }
        }
        return Some(bundled);
    }
    for candidate in ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Detect whether `port` is currently bound by an EXTERNAL process (e.g. user's Docker container)
/// rather than our own managed sing-box.
fn is_port_held_by_external_process(port: u16) -> bool {
    if !is_port_listening(port) {
        return false;
    }
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-Fp"])
        .output();
    let Ok(o) = out else {
        // Fallback: if our sing-box is not running at all, any listener is external
        return find_running_hub_singbox_pid().is_none();
    };
    let mut found_any_pid = false;
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            if let Ok(pid) = pid_str.trim().parse::<u32>() {
                found_any_pid = true;
                if !is_managed_singbox_pid(pid) {
                    return true;
                }
            }
        }
    }
    if !found_any_pid {
        return find_running_hub_singbox_pid().is_none();
    }
    false
}

/// Automatically reassign any official account or Magpie binding port that collided with another Docker container / local service!
pub fn auto_resolve_port_conflicts(state: &mut AppState) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let mut used: HashSet<u16> = state.accounts.iter().filter_map(|a| a.local_port).collect();
    used.extend(state.magpie_bindings.iter().filter_map(|b| b.local_port));
    used.extend(state.nodes.iter().filter_map(|n| n.local_socks_port));
    if let Some(ref slot) = state.magpie_signin_slot {
        used.insert(slot.local_port);
    }

    for acc in &mut state.accounts {
        if acc.kind != AccountKind::Official || acc.node_id.is_none() {
            continue;
        }
        let needs_new = match acc.local_port {
            None => true,
            Some(p) => is_port_held_by_external_process(p),
        };
        if needs_new {
            let old_port = acc.local_port;
            let new_port = (2081u16..=2199)
                .chain(12081u16..=12999)
                .find(|p| !used.contains(p) && !is_port_listening(*p))
                .ok_or_else(|| "无法找到空闲本地端口，请检查是否过多服务占用 2081-2199/12081-12999".to_string())?;
            if let Some(op) = old_port {
                used.remove(&op);
                notes.push(format!(
                    "检测到账号「{}」原端口 {} 被本机其他程序（如 Docker）占用，已自动改用空闲端口 {}",
                    acc.name, op, new_port
                ));
            }
            used.insert(new_port);
            acc.local_port = Some(new_port);
        }
    }

    for b in &mut state.magpie_bindings {
        if b.node_id.is_none() {
            continue;
        }
        let needs_new = match b.local_port {
            None => true,
            Some(p) => is_port_held_by_external_process(p),
        };
        if needs_new {
            let old_port = b.local_port;
            let new_port = (2081u16..=2199)
                .chain(12081u16..=12999)
                .find(|p| !used.contains(p) && !is_port_listening(*p))
                .ok_or_else(|| "无法找到空闲本地端口，请检查是否过多服务占用 2081-2199/12081-12999".to_string())?;
            if let Some(op) = old_port {
                used.remove(&op);
                notes.push(format!(
                    "检测到 Magpie 账号「{}」原端口 {} 被占用，已自动改用空闲端口 {}",
                    b.label, op, new_port
                ));
            }
            used.insert(new_port);
            b.local_port = Some(new_port);
        }
    }

    if let Some(ref mut slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > Utc::now().timestamp()
            && is_port_held_by_external_process(slot.local_port)
        {
            let old_port = slot.local_port;
            let new_port = (2081u16..=2199)
                .chain(12081u16..=12999)
                .find(|p| !used.contains(p) && !is_port_listening(*p))
                .ok_or_else(|| "无法找到空闲本地端口供 Magpie 登录通道使用".to_string())?;
            used.remove(&old_port);
            used.insert(new_port);
            slot.local_port = new_port;
        }
    }

    for node in &mut state.nodes {
        if !node.local_socks_enabled {
            continue;
        }
        let needs_new = match node.local_socks_port {
            None => true,
            Some(p) => is_port_held_by_external_process(p),
        };
        if needs_new {
            let old_port = node.local_socks_port;
            let new_port = (10801u16..=10999)
                .chain(13801u16..=13999)
                .find(|p| !used.contains(p) && !is_port_listening(*p))
                .ok_or_else(|| "无法找到空闲本地端口供 SOCKS5 节点出口使用 (10801-10999)".to_string())?;
            if let Some(op) = old_port {
                used.remove(&op);
                notes.push(format!(
                    "检测到节点「{}」本地 SOCKS5 端口 {} 被占用，已自动改用端口 {}",
                    node.name, op, new_port
                ));
            }
            used.insert(new_port);
            node.local_socks_port = Some(new_port);
        }
    }

    Ok(notes)
}

pub fn get_singbox_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next().map(|l| l.trim().to_string())
}

fn current_uid() -> String {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".to_string())
}

pub fn launch_agent_plist_path() -> PathBuf {
    crate::storage::home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
}

pub fn is_launch_agent_loaded() -> bool {
    let domain = format!("gui/{}/{LAUNCH_AGENT_LABEL}", current_uid());
    Command::new("launchctl")
        .args(["print", &domain])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Inspect macOS `launchctl print-disabled gui/<uid>` to detect whether the user or macOS BTM
/// (`System Settings -> General -> Login Items & Extensions`) disabled our LaunchAgent.
pub fn is_launch_agent_disabled_by_system() -> bool {
    let domain = format!("gui/{}", current_uid());
    let Ok(out) = Command::new("launchctl")
        .args(["print-disabled", &domain])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let needle = format!("\"{LAUNCH_AGENT_LABEL}\"");
    for line in text.lines() {
        if line.contains(&needle) && line.contains("disabled") {
            return true;
        }
    }
    false
}

fn build_node_outbounds(node: &ProxyNode, target_tag: &str) -> Result<Vec<Value>, String> {
    let typ = node
        .outbound_json
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !["vless", "vmess", "http", "socks"].contains(&typ) {
        return Err(format!(
            "拒绝非法的出站协议类型: '{typ}'（仅允许 vless / vmess / http / socks）"
        ));
    }
    if is_private_or_local_host(&node.server) {
        return Err(format!("拒绝指向内网/回环地址的节点: {}", node.server));
    }

    let mut base = node.outbound_json.clone();
    if !node.detour_enabled {
        if let Some(m) = base.as_object_mut() {
            m.insert("tag".into(), json!(target_tag));
            m.remove("detour");
        }
        return Ok(vec![base]);
    }

    let jump_tag = format!("{target_tag}-jump");
    let ob_jump = json!({
        "type": "http",
        "tag": jump_tag,
        "server": node.detour_host,
        "server_port": node.detour_port
    });

    // Homeport strict relay chain for HTTP/SOCKS5 residential exit proxies:
    // ALWAYS dial through local Clash jump (encrypted transport) -> remote residential exit proxy.
    // Never fall back to cleartext direct ISP handshake and never run urltest probes burning paid residential quota!
    if typ == "http" || typ == "socks" {
        if let Some(m) = base.as_object_mut() {
            m.insert("tag".into(), json!(target_tag));
            m.insert("detour".into(), json!(jump_tag));
        }
        return Ok(vec![ob_jump, base]);
    }

    let direct_tag = format!("{target_tag}-direct");
    let chain_tag = format!("{target_tag}-chain");

    let mut ob_direct = base.clone();
    if let Some(m) = ob_direct.as_object_mut() {
        m.insert("tag".into(), json!(direct_tag));
        m.remove("detour");
    }

    let mut ob_chain = base;
    if let Some(m) = ob_chain.as_object_mut() {
        m.insert("tag".into(), json!(chain_tag));
        m.insert("detour".into(), json!(jump_tag));
    }

    let ob_urltest = json!({
        "type": "urltest",
        "tag": target_tag,
        "outbounds": [chain_tag, direct_tag],
        "url": "https://www.gstatic.com/generate_204",
        "interval": "5m",
        "tolerance": 50
    });

    Ok(vec![ob_chain, ob_direct, ob_jump, ob_urltest])
}

/// Build strict fail-closed multi-inbound -> multi-outbound sing-box config.
/// Zero `direct` outbound; sniff enabled; 37 telemetry domains rejected; conditioned catch-all reject.
pub fn build_multi_account_config(
    state: &AppState,
    log_file: Option<&Path>,
) -> Result<Value, String> {
    let node_map: HashMap<&str, &ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut inbounds: Vec<Value> = Vec::new();
    let mut inbound_tags: Vec<String> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut account_rules: Vec<Value> = Vec::new();
    let mut seen_nodes: HashSet<String> = HashSet::new();

    let mut used_listen_ports: HashSet<u16> = HashSet::new();

    for acc in &state.accounts {
        if acc.kind != AccountKind::Official {
            continue;
        }
        let (Some(node_id), Some(port)) = (&acc.node_id, acc.local_port) else {
            continue;
        };
        let Some(node) = node_map.get(node_id.as_str()) else {
            continue;
        };
        if !used_listen_ports.insert(port) {
            continue;
        }

        let in_tag = format!("in-acc-{}", acc.alias);
        // Use full UUID to prevent any 8-char prefix collision
        let out_tag = format!("node-{}", node.id);

        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());

        if seen_nodes.insert(node.id.clone()) {
            outbounds.extend(build_node_outbounds(node, &out_tag)?);
        }

        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
    }

    // Magpie unified `/model` bound Claude accounts (each gets its own strict fail-closed loopback mixed HTTP+SOCKS5 port!)
    for b in &state.magpie_bindings {
        let (Some(node_id), Some(port)) = (&b.node_id, b.local_port) else {
            continue;
        };
        let Some(node) = node_map.get(node_id.as_str()) else {
            continue;
        };
        if !used_listen_ports.insert(port) {
            continue;
        }

        let in_tag = format!("in-magpie-{}", b.dir_hash);
        let out_tag = format!("node-{}", node.id);

        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());

        if seen_nodes.insert(node.id.clone()) {
            outbounds.extend(build_node_outbounds(node, &out_tag)?);
        }

        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
    }

    // Active temporary Magpie safe sign-in slot
    let now_unix = Utc::now().timestamp();
    if let Some(ref slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > now_unix {
            if let Some(node) = node_map.get(slot.node_id.as_str()) {
                if used_listen_ports.insert(slot.local_port) {
                    let in_tag = "in-magpie-signin".to_string();
                    let out_tag = format!("node-{}", node.id);
                    inbounds.push(json!({
                        "type": "mixed",
                        "tag": in_tag,
                        "listen": "127.0.0.1",
                        "listen_port": slot.local_port
                    }));
                    inbound_tags.push(in_tag.clone());
                    if seen_nodes.insert(node.id.clone()) {
                        outbounds.extend(build_node_outbounds(node, &out_tag)?);
                    }
                    account_rules.push(json!({
                        "inbound": [in_tag],
                        "network": ["tcp"],
                        "action": "route",
                        "outbound": out_tag
                    }));
                }
            }
        }
    }

    // Dedicated Node Local SOCKS5/HTTP Gateways (for AdsPower / fingerprint browsers / local apps)
    for node in &state.nodes {
        if !node.local_socks_enabled {
            continue;
        }
        let Some(port) = node.local_socks_port else {
            continue;
        };
        if !used_listen_ports.insert(port) {
            continue;
        }
        let in_tag = format!("in-socks-{}", node.id);
        let out_tag = format!("node-{}", node.id);
        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());
        if seen_nodes.insert(node.id.clone()) {
            outbounds.extend(build_node_outbounds(node, &out_tag)?);
        }
        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
    }

    if inbounds.is_empty() {
        return Err("尚未有绑定了代理节点的账号或已开放本地 SOCKS5 的节点，无需启动 sing-box".to_string());
    }

    let mut rules: Vec<Value> = Vec::new();
    // Rule 0: Sniff TLS SNI / HTTP Host so even IP-targeted CONNECT gets domain telemetry filtering
    rules.push(json!({
        "inbound": inbound_tags,
        "action": "sniff"
    }));
    // Rule 1: Global telemetry reject rule
    rules.push(json!({
        "domain_suffix": TELEMETRY_DOMAINS,
        "action": "reject"
    }));
    // Rule 2: Reject Anthropic IPv6 CIDRs (prevents 502 errors over IPv4-only residential proxies, per homeport)
    rules.push(json!({
        "ip_cidr": ["2607:6bc0::/48", "2607:6bc0:11::/48"],
        "action": "reject"
    }));
    // Rules 3..N: Strict 1:1 per-account / per-node-gateway routing
    rules.extend(account_rules);
    // Final conditioned fail-closed catch-all
    rules.push(json!({
        "network": ["tcp", "udp"],
        "action": "reject"
    }));

    let mut log_obj = json!({
        "level": "info",
        "timestamp": true
    });
    if let Some(lf) = log_file {
        if let Some(m) = log_obj.as_object_mut() {
            m.insert("output".into(), json!(lf.to_string_lossy()));
        }
    }

    Ok(json!({
        "log": log_obj,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules
        }
    }))
}

/// Build a strictly fail-closed 0-port standby sing-box config so macOS LaunchAgent
/// can be authorized & started BEFORE the user has imported their first proxy node.
/// Zero inbounds, zero outbounds, zero direct route, telemetry + catch-all reject.
pub fn build_standby_config(log_file: Option<&Path>) -> Value {
    let mut log_obj = json!({
        "level": "info",
        "timestamp": true
    });
    if let Some(lf) = log_file {
        if let Some(m) = log_obj.as_object_mut() {
            m.insert("output".into(), json!(lf.to_string_lossy()));
        }
    }
    json!({
        "log": log_obj,
        "inbounds": [],
        "outbounds": [],
        "route": {
            "rules": [
                {
                    "domain_suffix": TELEMETRY_DOMAINS,
                    "action": "reject"
                },
                {
                    "network": ["tcp", "udp"],
                    "action": "reject"
                }
            ]
        }
    })
}

pub fn build_multi_account_or_standby_config(
    state: &AppState,
    log_file: Option<&Path>,
) -> Result<(Value, bool), String> {
    let has_any_valid_binding = {
        let node_ids: HashSet<&str> = state.nodes.iter().map(|n| n.id.as_str()).collect();
        let now_unix = Utc::now().timestamp();
        state.accounts.iter().any(|a| {
            a.kind == AccountKind::Official
                && a.local_port.is_some()
                && a.node_id
                    .as_deref()
                    .map(|nid| node_ids.contains(nid))
                    .unwrap_or(false)
        }) || state.magpie_bindings.iter().any(|b| {
            b.local_port.is_some()
                && b.node_id
                    .as_deref()
                    .map(|nid| node_ids.contains(nid))
                    .unwrap_or(false)
        }) || state
            .magpie_signin_slot
            .as_ref()
            .map(|s| s.expires_at_unix > now_unix && node_ids.contains(s.node_id.as_str()))
            .unwrap_or(false)
            || state
                .nodes
                .iter()
                .any(|n| n.local_socks_enabled && n.local_socks_port.is_some())
    };

    if has_any_valid_binding {
        Ok((build_multi_account_config(state, log_file)?, false))
    } else {
        Ok((build_standby_config(log_file), true))
    }
}

pub fn verify_standby_fail_closed(config: &Value) -> bool {
    let inbounds_empty = config
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(false);
    let outbounds_empty = config
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(false);
    if !inbounds_empty || !outbounds_empty {
        return false;
    }
    let Some(rules) = config.pointer("/route/rules").and_then(|v| v.as_array()) else {
        return false;
    };
    let has_telemetry_reject = rules.iter().any(|r| {
        r.get("action").and_then(|a| a.as_str()) == Some("reject")
            && r.get("domain_suffix")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter().any(|x| x.as_str() == Some("sentry.io"))
                        && arr
                            .iter()
                            .any(|x| x.as_str() == Some("browser-intake-us5-datadoghq.com"))
                })
                .unwrap_or(false)
    });
    let has_catchall_reject = rules
        .last()
        .and_then(|r| r.get("action").and_then(|a| a.as_str()))
        == Some("reject");
    has_telemetry_reject && has_catchall_reject
}

pub fn build_single_node_probe_config(node: &ProxyNode, port: u16) -> Result<Value, String> {
    let outbounds = build_node_outbounds(node, "upstream")?;
    Ok(json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "listen_port": port
        }],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {
                    "inbound": ["probe-in"],
                    "action": "sniff"
                },
                {
                    "domain_suffix": TELEMETRY_DOMAINS,
                    "action": "reject"
                },
                {
                    "ip_cidr": ["2607:6bc0::/48", "2607:6bc0:11::/48"],
                    "action": "reject"
                },
                {
                    "inbound": ["probe-in"],
                    "network": ["tcp"],
                    "action": "route",
                    "outbound": "upstream"
                },
                {
                    "network": ["tcp", "udp"],
                    "action": "reject"
                }
            ]
        }
    }))
}

pub fn verify_fail_closed(config: &Value) -> bool {
    let Some(outbounds) = config.get("outbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    if outbounds.is_empty() {
        return false;
    }

    let mut jump_tags: HashSet<&str> = HashSet::new();
    for o in outbounds {
        let typ = o.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if typ == "direct" {
            return false;
        }
        if !["vless", "vmess", "http", "socks", "urltest"].contains(&typ) {
            return false;
        }
        let tag = o.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let server = o.get("server").and_then(|v| v.as_str()).unwrap_or("");
        let is_jump = tag.ends_with("-jump") || (!server.is_empty() && is_private_or_local_host(server));
        if is_jump {
            // Local jump relays may ONLY be HTTP loopback relays and must NEVER be routed directly
            if typ != "http" || tag.is_empty() {
                return false;
            }
            jump_tags.insert(tag);
        }
    }

    let Some(rules) = config.pointer("/route/rules").and_then(|v| v.as_array()) else {
        return false;
    };

    let has_sniff = rules
        .first()
        .and_then(|r| r.get("action").and_then(|a| a.as_str()))
        == Some("sniff");

    let has_telemetry_reject = rules.iter().any(|r| {
        r.get("action").and_then(|a| a.as_str()) == Some("reject")
            && r.get("domain_suffix")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter().any(|x| x.as_str() == Some("sentry.io"))
                        && arr
                            .iter()
                            .any(|x| x.as_str() == Some("browser-intake-us5-datadoghq.com"))
                })
                .unwrap_or(false)
    });

    let has_catchall_reject = rules
        .last()
        .and_then(|r| r.get("action").and_then(|a| a.as_str()))
        == Some("reject");

    // Ensure no route rule targets an HTTP detour-jump outbound directly
    let routes_to_jump = rules.iter().any(|r| {
        r.get("outbound")
            .and_then(|o| o.as_str())
            .map(|tag| jump_tags.contains(tag))
            .unwrap_or(false)
    });

    // Every route rule must strictly allow TCP only so UDP / QUIC / WebRTC STUN
    // falls through to the final catch-all reject rule (zero UDP/QUIC leaks!)
    let all_routes_tcp_only = rules
        .iter()
        .filter(|r| r.get("action").and_then(|a| a.as_str()) == Some("route"))
        .all(|r| {
            r.get("network")
                .and_then(|n| n.as_array())
                .map(|arr| arr.len() == 1 && arr[0].as_str() == Some("tcp"))
                .unwrap_or(false)
        });

    has_sniff && has_telemetry_reject && has_catchall_reject && !routes_to_jump && all_routes_tcp_only
}

pub fn check_config_with_singbox(bin: &Path, cfg_path: &Path) -> Result<(), String> {
    let out = Command::new(bin)
        .args(["check", "-c"])
        .arg(cfg_path)
        .output()
        .map_err(|e| format!("执行 sing-box check 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "sing-box 配置校验未通过: {}{}",
            stderr.trim(),
            stdout.trim()
        ));
    }
    Ok(())
}

fn ensure_secure_log_file(log_path: &Path) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() > 5 * 1024 * 1024 {
            let _ = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(log_path);
        }
        let _ = fs::set_permissions(log_path, fs::Permissions::from_mode(0o600));
    } else if let Ok(f) = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .open(log_path)
    {
        drop(f);
        let _ = fs::set_permissions(log_path, fs::Permissions::from_mode(0o600));
    }
}

fn is_managed_singbox_pid(pid: u32) -> bool {
    let expected_cfg = singbox_config_path().to_string_lossy().to_string();
    let out = Command::new("ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let cmd = String::from_utf8_lossy(&o.stdout);
            cmd.contains("sing-box") && cmd.contains(" run ") && cmd.contains(&expected_cfg)
        }
        _ => false,
    }
}

fn find_running_hub_singbox_pid() -> Option<u32> {
    let cfg_str = singbox_config_path().to_string_lossy().to_string();
    let out = Command::new("pgrep")
        .args(["-f", &cfg_str])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .find(|pid| is_managed_singbox_pid(*pid))
}

fn terminate_pid_gracefully(pid: u32) {
    if !is_managed_singbox_pid(pid) {
        return;
    }
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .output();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if !is_managed_singbox_pid(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .output();
}

fn is_managed_inspector_pid(pid: u32, cfg_path: &Path) -> bool {
    let expected = cfg_path.to_string_lossy().to_string();
    Command::new("ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
        .output()
        .map(|o| {
            o.status.success() && {
                let cmd = String::from_utf8_lossy(&o.stdout);
                cmd.contains("sing-box") && cmd.contains(&expected)
            }
        })
        .unwrap_or(false)
}

fn parse_ps_etime_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.trim().parse::<u64>().ok()?, r.trim()),
        None => (0, s),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [m, sec] => Some(days * 86_400 + m * 60 + sec),
        [h, m, sec] => Some(days * 86_400 + h * 3_600 + m * 60 + sec),
        _ => None,
    }
}

/// Returns `true` if `pid` has been running noticeably longer (> 5s) than `cfg_path` has been on disk,
/// meaning `config.json` was overwritten without restarting the running `sing-box` process.
fn is_pid_older_than_config(pid: u32, cfg_path: &Path) -> bool {
    let Ok(meta) = fs::metadata(cfg_path) else {
        return false;
    };
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let Ok(cfg_age) = mtime.elapsed() else {
        return false;
    };
    let Ok(out) = Command::new("ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "etime="])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Some(proc_secs) = parse_ps_etime_secs(&String::from_utf8_lossy(&out.stdout)) else {
        return false;
    };
    proc_secs > cfg_age.as_secs().saturating_add(5)
}

fn is_live_config_in_sync_with_pid(state: &AppState, running_pid: Option<u32>) -> bool {
    let cfg_path = singbox_config_path();
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return false;
    };
    let Ok(disk_val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let log_path = singbox_log_path();
    let Ok((expected_val, _)) = build_multi_account_or_standby_config(state, Some(&log_path)) else {
        return false;
    };
    if disk_val != expected_val {
        return false;
    }
    if let Some(pid) = running_pid {
        if is_pid_older_than_config(pid, &cfg_path) {
            return false;
        }
    }
    true
}

/// Compare the live `sing-box/config.json` on disk (and the running `sing-box` PID's age) against
/// what `state` expects, so the app can immediately detect & auto-heal any config drift (e.g. UI
/// shows SOCKS5 while sing-box is still running an older HTTP config!).
pub fn is_live_config_in_sync(state: &AppState) -> bool {
    is_live_config_in_sync_with_pid(state, find_running_hub_singbox_pid())
}

pub fn terminate_inspector_process(pid: u32, cfg_path: &Path) {
    if is_managed_inspector_pid(pid, cfg_path) {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .output();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !is_managed_inspector_pid(pid, cfg_path) {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        if is_managed_inspector_pid(pid, cfg_path) {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .output();
        }
    }
    let _ = fs::remove_file(cfg_path);
}

impl SingboxManager {
    pub fn cleanup_inspector_proxies(&self) {
        if let Ok(mut list) = self.inspector_procs.lock() {
            for (pid, cfg_path) in list.drain(..) {
                terminate_inspector_process(pid, &cfg_path);
            }
        }
    }

    pub fn inspector_registry(&self) -> Arc<Mutex<Vec<(u32, PathBuf)>>> {
        Arc::clone(&self.inspector_procs)
    }

    /// Spawn a temporary fail-closed single-node sing-box proxy for opening ip.net.coffee/claude/
    /// in a disposable isolated Chrome window when the node isn't bound to a running engine port.
    pub fn spawn_inspector_proxy(&self, node: &ProxyNode) -> Result<(u16, u32, PathBuf), String> {
        ensure_hub_dirs()?;
        let bin = find_singbox_binary()
            .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」中一键安装。".to_string())?;
        let port = allocate_ephemeral_port()?;
        let cfg = build_single_node_probe_config(node, port)?;
        if !verify_fail_closed(&cfg) {
            return Err("安全拦截：临时检测代理未通过 fail-closed 校验，已中止！".to_string());
        }

        let tmp_cfg = hub_root()
            .join("runtime")
            .join(format!("inspect-{}.json", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
        atomic_write(&tmp_cfg, &bytes, 0o600)?;

        if let Err(err) = check_config_with_singbox(&bin, &tmp_cfg) {
            let _ = fs::remove_file(&tmp_cfg);
            return Err(err);
        }

        let mut child = Command::new(&bin)
            .args(["run", "-c"])
            .arg(&tmp_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_cfg);
                format!("启动临时检测 sing-box 失败: {e}")
            })?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(st)) = child.try_wait() {
                let _ = fs::remove_file(&tmp_cfg);
                return Err(format!("临时检测 sing-box 异常退出 ({st})"));
            }
            if is_port_listening(port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }

        if !is_port_listening(port) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&tmp_cfg);
            return Err("临时检测 sing-box 未能正常监听端口".to_string());
        }

        // Reap child asynchronously once it is later terminated so it never lingers as a zombie
        std::thread::spawn(move || {
            let _ = child.wait();
        });

        if let Ok(mut list) = self.inspector_procs.lock() {
            list.push((pid, tmp_cfg.clone()));
        }

        Ok((port, pid, tmp_cfg))
    }

    fn stop_in_app_unlocked(&self) -> Result<(), String> {
        let mut guard = self.child.lock().map_err(|e| e.to_string())?;
        if let Some(mut child) = guard.take() {
            let pid = child.id();
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .output();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut exited = false;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let pid_file = singbox_pid_path();
        if let Ok(raw) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                if !is_launch_agent_loaded() {
                    terminate_pid_gracefully(pid);
                }
            }
            let _ = fs::remove_file(&pid_file);
        }
        Ok(())
    }

    pub fn stop_in_app_only(&self) -> Result<(), String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        self.cleanup_inspector_proxies();
        self.stop_in_app_unlocked()
    }

    /// Clean up ONLY disposable IP-checker inspector proxies when closing/quitting/restarting the GUI.
    /// NEVER kills the main `sing-box` daemon carrying active Claude traffic!
    pub fn cleanup_inspector_only(&self) {
        if let Ok(_lock) = self.lifecycle_lock.lock() {
            self.cleanup_inspector_proxies();
        }
    }

    pub fn stop(&self) -> Result<(), String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        self.cleanup_inspector_proxies();
        self.stop_in_app_unlocked()?;
        if is_launch_agent_loaded() {
            let domain = format!("gui/{}/{LAUNCH_AGENT_LABEL}", current_uid());
            let _ = Command::new("launchctl")
                .args(["bootout", &domain])
                .output();
        }
        if let Some(pid) = find_running_hub_singbox_pid() {
            terminate_pid_gracefully(pid);
        }
        Ok(())
    }

    fn spawn_detached_unlocked(&self, bin: &Path, live_cfg_path: &Path) -> Result<(), String> {
        self.stop_in_app_unlocked()?;
        if let Some(pid) = find_running_hub_singbox_pid() {
            terminate_pid_gracefully(pid);
        }

        // Spawn detached in its own process group (process_group(0)) so closing or quitting
        // Claude Proxy Hub GUI NEVER kills sing-box or disconnects active Claude sessions!
        let child = Command::new(bin)
            .args(["run", "-c"])
            .arg(live_cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("启动 sing-box 进程失败: {e}"))?;

        let pid = child.id();
        let _ = atomic_write(&singbox_pid_path(), pid.to_string().as_bytes(), 0o600);
        *self.child.lock().map_err(|e| e.to_string())? = Some(child);
        *self.last_error.lock().unwrap() = None;
        Ok(())
    }

    pub fn start_or_reload(&self, state: &AppState) -> Result<EngineStatus, String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        ensure_hub_dirs()?;
        let bin = find_singbox_binary()
            .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」点击一键下载。".to_string())?;

        let log_path = singbox_log_path();
        ensure_secure_log_file(&log_path);

        let plist_path = launch_agent_plist_path();
        let allow_standby = is_launch_agent_loaded() || plist_path.is_file();
        let (cfg, is_standby) = if allow_standby {
            build_multi_account_or_standby_config(state, Some(&log_path))?
        } else {
            (build_multi_account_config(state, Some(&log_path))?, false)
        };
        let verified = if is_standby {
            verify_standby_fail_closed(&cfg)
        } else {
            verify_fail_closed(&cfg)
        };
        if !verified {
            return Err("安全拦截：生成的配置未通过 fail-closed 校验！".to_string());
        }

        // Stage with unique filename & validate before touching running instance
        let staged_path = hub_root()
            .join("sing-box")
            .join(format!("config.staged.{}.json", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
        atomic_write(&staged_path, &bytes, 0o600)?;

        if let Err(err) = check_config_with_singbox(&bin, &staged_path) {
            let _ = fs::remove_file(&staged_path);
            *self.last_error.lock().unwrap() = Some(err.clone());
            return Err(err);
        }

        let live_cfg_path = singbox_config_path();
        atomic_write(&live_cfg_path, &bytes, 0o600)?;
        let _ = fs::remove_file(&staged_path);

        // If LaunchAgent is loaded (or plist exists and isn't disabled by macOS BTM), coordinate via launchctl.
        // If macOS Login Items temporarily blocks bootstrap, fall back cleanly to detached spawn so Claude never drops!

        let prev_pid = find_running_hub_singbox_pid();
        let mut awaited_new_pid = false;

        if is_launch_agent_loaded() {
            self.stop_in_app_unlocked()?;
            let service = format!("gui/{}/{LAUNCH_AGENT_LABEL}", current_uid());
            let out = Command::new("launchctl")
                .args(["kickstart", "-k", &service])
                .output()
                .map_err(|e| format!("重启 LaunchAgent sing-box 失败: {e}"))?;
            if !out.status.success() {
                let err = format!(
                    "launchctl kickstart 失败: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                *self.last_error.lock().unwrap() = Some(err.clone());
                return Err(err);
            }
            *self.last_error.lock().unwrap() = None;
            awaited_new_pid = prev_pid.is_some();
        } else if plist_path.is_file() && !is_launch_agent_disabled_by_system() {
            self.stop_in_app_unlocked()?;
            if let Some(pid) = find_running_hub_singbox_pid() {
                terminate_pid_gracefully(pid);
            }
            let domain = format!("gui/{}", current_uid());
            let service = format!("{domain}/{LAUNCH_AGENT_LABEL}");
            let _ = Command::new("launchctl")
                .args(["enable", &service])
                .output();
            let out = Command::new("launchctl")
                .args(["bootstrap", &domain])
                .arg(&plist_path)
                .output()
                .map_err(|e| format!("bootstrap LaunchAgent 失败: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let btm_blocked = is_launch_agent_disabled_by_system()
                    || stderr.contains("125")
                    || stderr.contains("126")
                    || stderr.to_ascii_lowercase().contains("not permitted");
                if btm_blocked {
                    // Fall back to detached background daemon so live Claude never disconnects while waiting for macOS BTM approval
                    self.spawn_detached_unlocked(&bin, &live_cfg_path)?;
                } else {
                    let err = format!("launchctl bootstrap 失败: {stderr}");
                    *self.last_error.lock().unwrap() = Some(err.clone());
                    return Err(err);
                }
            } else {
                *self.last_error.lock().unwrap() = None;
            }
        } else {
            self.spawn_detached_unlocked(&bin, &live_cfg_path)?;
        }

        // Wait up to 3.5 seconds for ALL expected ports (standalone + Magpie bindings + active signin slot) to come online
        let node_ids: HashSet<&str> = state.nodes.iter().map(|n| n.id.as_str()).collect();
        let mut expected_ports: Vec<u16> = state
            .accounts
            .iter()
            .filter(|a| {
                a.kind == AccountKind::Official
                    && a.node_id
                        .as_deref()
                        .map(|nid| node_ids.contains(nid))
                        .unwrap_or(false)
            })
            .filter_map(|a| a.local_port)
            .collect();
        expected_ports.extend(
            state
                .magpie_bindings
                .iter()
                .filter(|b| {
                    b.node_id
                        .as_deref()
                        .map(|nid| node_ids.contains(nid))
                        .unwrap_or(false)
                })
                .filter_map(|b| b.local_port),
        );
        if let Some(ref slot) = state.magpie_signin_slot {
            if slot.expires_at_unix > Utc::now().timestamp()
                && node_ids.contains(slot.node_id.as_str())
            {
                expected_ports.push(slot.local_port);
            }
        }
        expected_ports.extend(
            state
                .nodes
                .iter()
                .filter(|n| n.local_socks_enabled)
                .filter_map(|n| n.local_socks_port),
        );
        expected_ports.sort_unstable();
        expected_ports.dedup();

        let deadline = Instant::now() + Duration::from_millis(4000);
        while Instant::now() < deadline {
            let pid_ready = if awaited_new_pid {
                find_running_hub_singbox_pid().is_some_and(|p| Some(p) != prev_pid)
            } else {
                true
            };
            if pid_ready && expected_ports.iter().all(|p| is_port_listening(*p)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        // Verify in-app child process didn't immediately crash
        {
            let mut guard = self.child.lock().map_err(|e| e.to_string())?;
            if let Some(c) = guard.as_mut() {
                if let Ok(Some(exit_status)) = c.try_wait() {
                    *guard = None;
                    let tail = read_log_tail(20);
                    let msg = format!(
                        "sing-box 启动后异常退出 ({exit_status}): {}",
                        tail.last().cloned().unwrap_or_default()
                    );
                    *self.last_error.lock().unwrap() = Some(msg.clone());
                    return Err(msg);
                }
            }
        }

        let missing_ports: Vec<String> = expected_ports
            .iter()
            .filter(|p| !is_port_listening(**p))
            .map(|p| p.to_string())
            .collect();
        if !missing_ports.is_empty() {
            let tail = read_log_tail(10);
            let msg = format!(
                "sing-box 未能在端口 [{}] 正常监听：{}",
                missing_ports.join(", "),
                tail.last().cloned().unwrap_or_default()
            );
            *self.last_error.lock().unwrap() = Some(msg.clone());
            return Err(msg);
        }

        Ok(self.status(state))
    }

    pub fn status(&self, state: &AppState) -> EngineStatus {
        let bin = find_singbox_binary();
        let singbox_installed = bin.is_some();
        let singbox_version = bin.as_deref().and_then(get_singbox_version);
        let singbox_path = bin.map(|p| p.to_string_lossy().to_string());

        let mut running = false;
        let mut pid: Option<u32> = None;

        if let Ok(mut guard) = self.child.lock() {
            if let Some(c) = guard.as_mut() {
                match c.try_wait() {
                    Ok(None) => {
                        running = true;
                        pid = Some(c.id());
                    }
                    Ok(Some(st)) => {
                        *guard = None;
                        if let Ok(mut err) = self.last_error.lock() {
                            *err = Some(format!("sing-box 意外退出 ({st})"));
                        }
                    }
                    Err(_) => {
                        *guard = None;
                    }
                }
            }
        }

        if !running {
            if let Ok(raw) = fs::read_to_string(singbox_pid_path()) {
                if let Ok(p) = raw.trim().parse::<u32>() {
                    if is_managed_singbox_pid(p) {
                        running = true;
                        pid = Some(p);
                    }
                }
            }
        }
        if !running {
            if let Some(p) = find_running_hub_singbox_pid() {
                running = true;
                pid = Some(p);
            }
        }

        let node_map: HashMap<&str, &ProxyNode> =
            state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut active_ports: Vec<PortBinding> = state
            .accounts
            .iter()
            .filter(|a| a.kind == AccountKind::Official)
            .filter_map(|a| {
                let node_id = a.node_id.as_ref()?;
                let port = a.local_port?;
                let node = node_map.get(node_id.as_str())?;
                Some(PortBinding {
                    account_id: a.id.clone(),
                    account_name: a.name.clone(),
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    port,
                    listening: is_port_listening(port),
                })
            })
            .collect();
        for b in &state.magpie_bindings {
            if let (Some(node_id), Some(port)) = (&b.node_id, b.local_port) {
                if let Some(node) = node_map.get(node_id.as_str()) {
                    active_ports.push(PortBinding {
                        account_id: b.id.clone(),
                        account_name: format!("Magpie · {}", b.label),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port,
                        listening: is_port_listening(port),
                    });
                }
            }
        }
        if let Some(ref slot) = state.magpie_signin_slot {
            if slot.expires_at_unix > Utc::now().timestamp() {
                if let Some(node) = node_map.get(slot.node_id.as_str()) {
                    active_ports.push(PortBinding {
                        account_id: "magpie-signin".to_string(),
                        account_name: "Magpie 安全登录通道".to_string(),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port: slot.local_port,
                        listening: is_port_listening(slot.local_port),
                    });
                }
            }
        }
        for node in &state.nodes {
            if node.local_socks_enabled {
                if let Some(port) = node.local_socks_port {
                    active_ports.push(PortBinding {
                        account_id: format!("socks-{}", node.id),
                        account_name: format!("SOCKS5 · {}", node.name),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port,
                        listening: is_port_listening(port),
                    });
                }
            }
        }

        let cfg_path = singbox_config_path();
        let fail_closed_verified = fs::read_to_string(&cfg_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .map(|v| verify_fail_closed(&v) || verify_standby_fail_closed(&v))
            .unwrap_or(false);
        let config_in_sync = is_live_config_in_sync_with_pid(state, pid);

        let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
        let autostart_installed = launch_agent_plist_path().is_file();
        let autostart_loaded = is_launch_agent_loaded();
        let autostart_disabled_by_system = is_launch_agent_disabled_by_system();

        EngineStatus {
            running,
            pid,
            singbox_installed,
            singbox_bundled: find_bundled_singbox_resource().is_some(),
            singbox_version,
            singbox_path,
            config_path: cfg_path.to_string_lossy().to_string(),
            active_ports,
            fail_closed_verified,
            config_in_sync,
            last_error,
            auto_reassigned_notes: Vec::new(),
            autostart_installed,
            autostart_loaded,
            autostart_disabled_by_system,
        }
    }
}

pub fn read_log_tail(max_lines: usize) -> Vec<String> {
    let path = singbox_log_path();
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    if lines.len() <= max_lines {
        lines
    } else {
        lines[lines.len() - max_lines..].to_vec()
    }
}

const NETCOFFEE_BASE: &str = "https://ip.net.coffee";
const NEUTRAL_BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub fn parse_cf_trace(body: &str) -> (Option<String>, Option<String>) {
    let mut ip = None;
    let mut loc = None;
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if key == "ip" {
                ip = Some(val.to_string());
            } else if key == "loc" {
                loc = Some(val.to_ascii_uppercase());
            }
        }
    }
    (ip, loc)
}

fn json_string(v: &Value, key: &str) -> Option<String> {
    match v.get(key) {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

pub fn apply_netcoffee_iprisk(nc: &mut NetCoffeeCheckResult, ip: &str, v: &Value) {
    nc.ok = true;
    nc.checked_ip = Some(ip.to_string());
    if ip.contains(':') {
        nc.is_ipv6 = true;
    }

    nc.is_datacenter = v.get("is_datacenter").and_then(|x| x.as_bool());
    nc.is_residential = v
        .get("isResidential")
        .and_then(|x| x.as_bool())
        .or_else(|| nc.is_datacenter.map(|dc| !dc));
    nc.is_broadcast = v.get("isBroadcast").and_then(|x| x.as_bool());
    nc.is_mobile = v.get("is_mobile").and_then(|x| x.as_bool());
    nc.is_vpn = v.get("is_vpn").and_then(|x| x.as_bool());
    nc.is_proxy = v.get("is_proxy").and_then(|x| x.as_bool());
    nc.is_tor = v.get("is_tor").and_then(|x| x.as_bool());
    nc.is_crawler = v.get("is_crawler").and_then(|x| x.as_bool());
    nc.is_abuser = v.get("is_abuser").and_then(|x| x.as_bool());

    nc.company_type = json_string(v, "company_type");
    nc.company_name = json_string(v, "company_name");
    nc.abuser_score = json_string(v, "abuser_score");
    nc.as_organization = json_string(v, "asOrganization");
    nc.country = json_string(v, "country");
    nc.country_code = json_string(v, "countryCode").map(|c| c.to_ascii_uppercase());
    nc.region = json_string(v, "region");
    nc.city = json_string(v, "city");
    nc.timezone = json_string(v, "timezone");
    nc.rdns = json_string(v, "rdns");

    nc.asn = json_string(v, "asn").map(|raw| {
        if raw.to_ascii_uppercase().starts_with("AS") {
            raw.to_ascii_uppercase()
        } else {
            format!("AS{raw}")
        }
    });

    nc.rep_threat = v
        .get("rep_threat")
        .and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f.round() as u64)))
        .map(|n| n as u32);

    nc.threats.clear();
    if let Some(arr) = v.pointer("/intelligence/threats").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(label) = item.get("label").and_then(|x| x.as_str()) {
                let sev = item
                    .get("severity")
                    .and_then(|x| x.as_str())
                    .unwrap_or("warn");
                nc.threats.push(NetCoffeeThreat {
                    label: label.to_string(),
                    severity: sev.to_string(),
                });
            }
        }
    }

    if let Some(cc) = nc.country_code.as_deref() {
        if let Some(name) = restricted_region_name(cc) {
            nc.region_restricted = true;
            nc.restricted_region_name = Some(name.to_string());
            nc.trust_score = Some(0);
            nc.trust_label = Some("不可访问".to_string());
            return;
        }
    }

    nc.region_restricted = false;
    nc.restricted_region_name = None;
    let raw_score = v.get("trust_score").and_then(|x| {
        x.as_u64()
            .map(|n| n.min(100) as u32)
            .or_else(|| x.as_f64().map(|f| f.round().clamp(0.0, 100.0) as u32))
    });
    nc.trust_score = raw_score;
    nc.trust_label = raw_score.map(|s| trust_score_label(s).to_string());
}

async fn fetch_netcoffee_iprisk(client: &reqwest::Client, ip: &str) -> Result<Value, String> {
    let parsed: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("非法 IP 格式，无法查询 ip.net.coffee: {ip}"))?;
    let url = format!("{NETCOFFEE_BASE}/api/iprisk/{parsed}");
    let resp = client
        .get(&url)
        .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
        .header("Accept", "application/json")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .send()
        .await
        .map_err(|e| format!("请求 ip.net.coffee 风险接口失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("ip.net.coffee 风险接口返回 HTTP {}", resp.status()));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| format!("解析 ip.net.coffee 风险响应失败: {e}"))
}

async fn fetch_netcoffee_claude_status(client: &reqwest::Client) -> Option<(String, String)> {
    let resp = client
        .get(format!("{NETCOFFEE_BASE}/claude/status.json"))
        .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v = resp.json::<Value>().await.ok()?;
    let ind = v
        .get("overall_indicator")
        .and_then(|x| x.as_str())
        .unwrap_or("none")
        .to_string();
    let label = match ind.as_str() {
        "none" => "全部服务正常",
        "minor" => "轻微故障",
        "major" => "重大故障",
        "critical" => "严重故障",
        "maintenance" => "维护中",
        _ => "服务异常",
    }
    .to_string();
    Some((ind, label))
}

async fn trigger_netcoffee_dns_canary(client: &reqwest::Client, token: &str) {
    let u1 = format!("https://{token}-1.d.ip.net.coffee/pixel.gif");
    let u2 = format!("https://{token}-2.d.ip.net.coffee/pixel.gif");
    let r1 = client
        .get(&u1)
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .timeout(Duration::from_secs(3))
        .send();
    let r2 = client
        .get(&u2)
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .timeout(Duration::from_secs(3))
        .send();
    let _ = tokio::join!(r1, r2);
}

async fn poll_netcoffee_dns_result(
    client: &reqwest::Client,
    token: &str,
    exit_in_cn: bool,
    canary_started: Instant,
    nc: &mut NetCoffeeCheckResult,
) {
    let elapsed = canary_started.elapsed();
    if elapsed < Duration::from_millis(1200) {
        tokio::time::sleep(Duration::from_millis(1200) - elapsed).await;
    }

    let mut dns_servers: Vec<String> = Vec::new();
    for attempt in 0..2 {
        if let Ok(resp) = client
            .get(format!("{NETCOFFEE_BASE}/api/dns/result/{token}"))
            .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("User-Agent", NEUTRAL_BROWSER_UA)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(arr) = v.get("dns_servers").and_then(|x| x.as_array()) {
                        dns_servers = arr
                            .iter()
                            .filter_map(|x| x.as_str())
                            .filter(|s| s.trim().parse::<IpAddr>().is_ok())
                            .take(5)
                            .map(|s| s.trim().to_string())
                            .collect();
                        if !dns_servers.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }
    }

    if dns_servers.is_empty() {
        nc.dns_leaked = Some(false);
        nc.dns_status = Some("encrypted".to_string());
        return;
    }

    // Batch-fetch GeoIP for discovered DNS resolver IPs via ip.net.coffee
    let mut geo_map: HashMap<String, Value> = HashMap::new();
    if dns_servers.len() == 1 {
        let ip = &dns_servers[0];
        if let Ok(resp) = client
            .get(format!("{NETCOFFEE_BASE}/api/geoip/{ip}"))
            .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("User-Agent", NEUTRAL_BROWSER_UA)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(g) = resp.json::<Value>().await {
                    geo_map.insert(ip.clone(), g);
                }
            }
        }
    } else {
        let joined = dns_servers.join(",");
        if let Ok(resp) = client
            .get(format!("{NETCOFFEE_BASE}/api/geoip-batch?ips={joined}"))
            .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("User-Agent", NEUTRAL_BROWSER_UA)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(Value::Object(map)) = resp.json::<Value>().await {
                    for (k, v) in map {
                        geo_map.insert(k, v);
                    }
                }
            }
        }
    }

    let mut chosen: Option<(String, Option<String>, Option<String>, bool)> = None;
    for ip in &dns_servers {
        let g = geo_map.get(ip);
        let cc = g
            .and_then(|v| json_string(v, "country_code"))
            .map(|c| c.to_ascii_uppercase());
        let country = g.and_then(|v| json_string(v, "country")).or_else(|| cc.clone());
        let isp = g.and_then(|v| json_string(v, "isp"));
        let is_cn = cc.as_deref() == Some("CN");
        if is_cn && !exit_in_cn {
            chosen = Some((ip.clone(), country, isp, true));
            break;
        }
        if chosen.is_none() {
            chosen = Some((ip.clone(), country, isp, false));
        }
    }

    if let Some((ip, country, isp, leaked)) = chosen {
        nc.dns_leaked = Some(leaked);
        nc.dns_status = Some(if leaked { "leaked" } else { "safe" }.to_string());
        nc.dns_exit_ip = Some(ip);
        nc.dns_exit_country = country;
        nc.dns_exit_isp = isp;
    } else {
        nc.dns_leaked = Some(false);
        nc.dns_status = Some("unknown".to_string());
    }
}

/// Probe a local sing-box HTTP proxy port safely:
/// 1. FIRST run telemetry rejection canaries (sentry.io & browser-intake-us5-datadoghq.com).
///    Abort immediately if telemetry is NOT rejected (prevents hitting Anthropic over a non-singbox proxy!).
/// 2. Fetch exit IP (`api.ipify.org`). Abort if private/local.
/// 3. Fetch Geo/ASN/timezone (`ipinfo.io`) + embedded `ip.net.coffee/claude/` IP Risk & Trust Score
///    + Claude service status + DNS leak canary — ALL strictly through this node's fail-closed proxy.
/// 4. Circuit breaker: if EITHER ipinfo OR ip.net.coffee places exit IP in a restricted jurisdiction
///    (`CN/HK/MO/RU/BY/IR/KP/CU/SY/VE`), abort BEFORE touching Anthropic or claude.ai!
/// 5. ONLY if `check_anthropic_api == true`, probe `api.anthropic.com/v1/messages` (401),
///    `claude.ai/cdn-cgi/trace`, and `www.anthropic.com/cdn-cgi/trace`.
///    (Disabled during concurrent multi-account audits to avoid synchronized timing/JA4 correlation!)
pub async fn probe_http_proxy(port: u16, check_anthropic_api: bool) -> NodeProbeResult {
    let proxy_url = format!("http://127.0.0.1:{port}");
    let checked_at = Utc::now().to_rfc3339();

    let make_client = |connect_s: u64, total_s: u64| -> Result<reqwest::Client, String> {
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| format!("初始化代理失败: {e}"))?;
        reqwest::Client::builder()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(Duration::from_secs(connect_s))
            .timeout(Duration::from_secs(total_s))
            .build()
            .map_err(|e| format!("初始化代理客户端失败: {e}"))
    };

    let telemetry_client = match make_client(4, 6) {
        Ok(c) => c,
        Err(err) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: false,
                net_coffee: None,
                ip_report: None,
                error: Some(err),
                checked_at,
            }
        }
    };

    // 1. Telemetry rejection canaries FIRST (both Sentry and hyphenated Datadog intake)
    let sentry_blocked = telemetry_client.get("https://sentry.io").send().await.is_err();
    let dd_blocked = telemetry_client
        .get("https://browser-intake-us5-datadoghq.com")
        .send()
        .await
        .is_err();
    let telemetry_blocked = sentry_blocked && dd_blocked;
    if !telemetry_blocked {
        return NodeProbeResult {
            ok: false,
            exit_ip: None,
            country: None,
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: false,
            net_coffee: None,
            ip_report: None,
            error: Some(
                "安全终止：遥测拦截探针（sentry.io / browser-intake-us5-datadoghq.com）未被拒绝，已中止访问 Anthropic API！"
                    .to_string(),
            ),
            checked_at,
        };
    }

    let client = match make_client(10, 20) {
        Ok(c) => c,
        Err(err) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some(err),
                checked_at,
            }
        }
    };

    // 2. Exit IP
    let exit_ip = match client.get("https://api.ipify.org").send().await {
        Ok(resp) if resp.status().is_success() => {
            resp.text().await.ok().map(|s| s.trim().to_string())
        }
        Ok(resp) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some(format!("查询出口 IP 返回 HTTP {}", resp.status())),
                checked_at,
            }
        }
        Err(e) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some(format!(
                    "无法经节点访问外网（如入口被墙可开启 Clash 跳板）: {e}"
                )),
                checked_at,
            }
        }
    };

    if let Some(ref ip) = exit_ip {
        if is_private_or_local_host(ip) {
            return NodeProbeResult {
                ok: false,
                exit_ip,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some("安全终止：探测返回私网/回环 IP，已阻止访问 Anthropic。".to_string()),
                checked_at,
            };
        }
    }

    // 3. Stage A: Concurrent multi-source intelligence & DNS probes (ZERO Anthropic traffic yet!)
    //    Runs: ipinfo.io + ip.net.coffee + IPQuery.io + ProxyCheck.io + ip.net.coffee DNS + BrowserLeaks DNS
    let dns_token = format!("cph{}", &Uuid::new_v4().simple().to_string()[..14]);
    let canary_started = Instant::now();
    let exit_ip_str = exit_ip.as_deref().unwrap_or("");

    let (ipinfo_res, nc_risk_pair, nc_status_res, _, mut extra_providers, bl_dns_res) = tokio::join!(
        async {
            let resp = client.get("https://ipinfo.io/json").send().await.ok()?;
            resp.json::<Value>().await.ok()
        },
        async {
            let started = Instant::now();
            let res = if exit_ip_str.is_empty() {
                Err("未获取到出口 IP".to_string())
            } else {
                fetch_netcoffee_iprisk(&client, exit_ip_str).await
            };
            (res, started.elapsed().as_millis() as u64)
        },
        fetch_netcoffee_claude_status(&client),
        trigger_netcoffee_dns_canary(&client, &dns_token),
        run_extra_risk_providers(&client, exit_ip_str),
        run_browserleaks_dns_check(&client, false),
    );
    let (nc_risk_res, mut nc_latency_ms) = nc_risk_pair;

    let mut country = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("country").and_then(|x| x.as_str()).map(String::from));
    let mut region = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("region").and_then(|x| x.as_str()).map(String::from));
    let mut city = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("city").and_then(|x| x.as_str()).map(String::from));
    let mut org = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("org").and_then(|x| x.as_str()).map(String::from));
    let mut timezone = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("timezone").and_then(|x| x.as_str()).map(String::from));

    let mut nc = NetCoffeeCheckResult {
        checked_ip: exit_ip.clone(),
        is_ipv6: exit_ip.as_deref().map(|ip| ip.contains(':')).unwrap_or(false),
        checked_at: checked_at.clone(),
        ..Default::default()
    };

    if let Some((ind, label)) = nc_status_res {
        nc.claude_service_indicator = Some(ind);
        nc.claude_service_status = Some(label);
    }

    match nc_risk_res {
        Ok(val) => {
            apply_netcoffee_iprisk(&mut nc, exit_ip_str, &val);
            if country.is_none() {
                country = nc.country_code.clone().or_else(|| nc.country.clone());
            }
            if region.is_none() {
                region = nc.region.clone();
            }
            if city.is_none() {
                city = nc.city.clone();
            }
            if org.is_none() {
                org = nc.as_organization.clone().or_else(|| nc.company_name.clone());
            }
            if timezone.is_none() {
                timezone = nc.timezone.clone();
            }
        }
        Err(err) => {
            nc.error = Some(err);
        }
    }

    // Backfill any remaining missing Geo/Timezone fields from extra concurrent providers
    for p in &extra_providers {
        if p.status != "ok" {
            continue;
        }
        if country.is_none() {
            country = p.country_code.clone().or_else(|| p.country.clone());
        }
        if region.is_none() {
            region = p.region.clone();
        }
        if city.is_none() {
            city = p.city.clone();
        }
        if org.is_none() {
            org = p.org.clone();
        }
        if timezone.is_none() {
            timezone = p.timezone.clone();
        }
    }

    // Circuit breaker: refuse hitting Anthropic API or claude.ai if ANY provider flags a restricted region!
    let restricted_cc = country
        .as_deref()
        .filter(|cc| RESTRICTED_COUNTRIES.contains(&cc.to_ascii_uppercase().as_str()))
        .or_else(|| {
            nc.country_code
                .as_deref()
                .filter(|cc| RESTRICTED_COUNTRIES.contains(&cc.to_ascii_uppercase().as_str()))
        })
        .or_else(|| {
            extra_providers.iter().find_map(|p| {
                p.country_code
                    .as_deref()
                    .filter(|cc| RESTRICTED_COUNTRIES.contains(&cc.to_ascii_uppercase().as_str()))
            })
        })
        .map(|s| s.to_ascii_uppercase());

    if let Some(upper) = restricted_cc {
        let rname = restricted_region_name(&upper).unwrap_or("受限地区");
        nc.region_restricted = true;
        nc.restricted_region_name = Some(rname.to_string());
        nc.trust_score = Some(0);
        nc.trust_label = Some("不可访问".to_string());
        let agg = build_aggregated_report(
            exit_ip.clone(),
            &nc,
            Some(nc_latency_ms),
            extra_providers,
            vec![bl_dns_res],
            checked_at.clone(),
        );
        return NodeProbeResult {
            ok: false,
            exit_ip,
            country,
            region,
            city,
            org,
            timezone,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: true,
            net_coffee: Some(nc),
            ip_report: Some(agg),
            error: Some(format!(
                "安全终止：节点出口位于受限地区 ({upper} · {rname})，已阻止访问 Anthropic / Claude！"
            )),
            checked_at,
        };
    }

    // 4. Stage B: Optional single-node Anthropic API + claude.ai / anthropic.com trace checks
    let mut api_ok = !check_anthropic_api;
    let mut api_status = None;
    let mut api_latency_ms = None;
    let mut api_err = None;
    let mut evaluated_ip = exit_ip.clone();

    if check_anthropic_api {
        let (api_res, claude_trace_res, anthropic_trace_res) = tokio::join!(
            async {
                let started = Instant::now();
                let resp = client
                    .post("https://api.anthropic.com/v1/messages")
                    .header("Content-Type", "application/json")
                    .header("anthropic-version", "2023-06-01")
                    .body("{}")
                    .send()
                    .await;
                (resp, started.elapsed().as_millis() as u64)
            },
            async {
                let started = Instant::now();
                let resp = client
                    .get("https://claude.ai/cdn-cgi/trace")
                    .header("Accept-Language", "en-US,en;q=0.9")
                    .header("User-Agent", NEUTRAL_BROWSER_UA)
                    .timeout(Duration::from_secs(8))
                    .send()
                    .await;
                let ms = started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let txt = r.text().await.unwrap_or_default();
                        let (ip, loc) = parse_cf_trace(&txt);
                        (true, Some(ms), ip, loc)
                    }
                    Ok(_) => (false, Some(ms), None, None),
                    Err(_) => (false, None, None, None),
                }
            },
            async {
                let started = Instant::now();
                let resp = client
                    .get("https://www.anthropic.com/cdn-cgi/trace")
                    .header("Accept-Language", "en-US,en;q=0.9")
                    .header("User-Agent", NEUTRAL_BROWSER_UA)
                    .timeout(Duration::from_secs(8))
                    .send()
                    .await;
                let ms = started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) if r.status().is_success() => (true, Some(ms)),
                    Ok(_) => (false, Some(ms)),
                    Err(_) => (false, None),
                }
            }
        );

        match api_res.0 {
            Ok(resp) => {
                let status = resp.status().as_u16();
                api_status = Some(status);
                api_latency_ms = Some(api_res.1);
                let body = resp.json::<Value>().await.ok();
                let err_type = body
                    .as_ref()
                    .and_then(|b| b.pointer("/error/type"))
                    .and_then(|t| t.as_str());
                if status == 401 && err_type == Some("authentication_error") {
                    api_ok = true;
                } else {
                    api_err = Some(format!("Anthropic API 返回异常 HTTP {status}"));
                }
            }
            Err(e) => {
                api_err = Some(format!("Anthropic API 请求失败: {e}"));
            }
        }

        let (claude_ok, claude_ms, claude_ip, claude_loc) = claude_trace_res;
        nc.claude_ai_ok = Some(claude_ok);
        nc.claude_ai_latency_ms = claude_ms;
        nc.claude_trace_ip = claude_ip.clone();
        nc.claude_trace_loc = claude_loc;
        nc.anthropic_ok = Some(anthropic_trace_res.0);
        nc.anthropic_latency_ms = anthropic_trace_res.1;

        if let Some(ref cip) = claude_ip {
            if cip.contains(':') {
                nc.is_ipv6 = true;
            }
            if exit_ip.as_deref().map(|e| e != cip.as_str()).unwrap_or(false) {
                nc.ip_mismatch = true;
                evaluated_ip = Some(cip.clone());
                // Re-query ALL concurrent providers specifically for the actual IP seen by claude.ai!
                if !is_private_or_local_host(cip) {
                    let started_re = Instant::now();
                    let (nc_re, extra_re) = tokio::join!(
                        fetch_netcoffee_iprisk(&client, cip),
                        run_extra_risk_providers(&client, cip),
                    );
                    if let Ok(val) = nc_re {
                        nc_latency_ms = started_re.elapsed().as_millis() as u64;
                        apply_netcoffee_iprisk(&mut nc, cip, &val);
                        nc.error = None;
                    }
                    if !extra_re.is_empty() {
                        extra_providers = extra_re;
                    }
                }
            }
        }
    }

    // 5. Stage C: Collect ip.net.coffee DNS leak test result & aggregate all concurrent sources into ONE report!
    let exit_in_cn = country
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case("CN"))
        .unwrap_or(false)
        || nc
            .country_code
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case("CN"))
            .unwrap_or(false);
    poll_netcoffee_dns_result(&client, &dns_token, exit_in_cn, canary_started, &mut nc).await;

    let agg = build_aggregated_report(
        evaluated_ip,
        &nc,
        Some(nc_latency_ms),
        extra_providers,
        vec![bl_dns_res],
        checked_at.clone(),
    );

    let ok = exit_ip.is_some()
        && api_ok
        && telemetry_blocked
        && !nc.region_restricted
        && !agg.region_restricted;
    let final_err = if nc.region_restricted || agg.region_restricted {
        Some(format!(
            "安全终止：Claude 出口 IP 位于受限地区 ({})！",
            agg.restricted_region_name
                .as_deref()
                .or(nc.restricted_region_name.as_deref())
                .unwrap_or("受限地区")
        ))
    } else {
        api_err
    };

    NodeProbeResult {
        ok,
        exit_ip,
        country,
        region,
        city,
        org,
        timezone,
        api_ok,
        api_status,
        api_latency_ms,
        telemetry_blocked,
        net_coffee: Some(nc),
        ip_report: Some(agg),
        error: final_err,
        checked_at,
    }
}

struct EphemeralProbeGuard {
    child: Option<Child>,
    cfg_path: PathBuf,
}

impl Drop for EphemeralProbeGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_file(&self.cfg_path);
    }
}

/// Convert a residential exit proxy node between `Protocol::Http` and `Protocol::Socks`
/// (e.g. Webshare serves both HTTP and SOCKS5 on the exact same IP:port:user:pass, and SOCKS5
/// avoids HTTP CONNECT EOF failures on IPv6/Cloudflare-fronted sites like Anthropic & ip.net.coffee).
pub fn switch_residential_protocol(node: &ProxyNode, target: Protocol) -> Option<ProxyNode> {
    if !matches!(node.protocol, Protocol::Http | Protocol::Socks)
        || !matches!(target, Protocol::Http | Protocol::Socks)
    {
        return None;
    }
    let mut cloned = node.clone();
    cloned.protocol = target.clone();
    if let Some(m) = cloned.outbound_json.as_object_mut() {
        match target {
            Protocol::Socks => {
                m.insert("type".into(), json!("socks"));
                m.insert("version".into(), json!("5"));
                m.remove("tls");
            }
            Protocol::Http => {
                m.insert("type".into(), json!("http"));
                m.remove("version");
            }
            _ => unreachable!(),
        }
    }
    Some(cloned)
}

/// Fast pre-flight reachability check for an HTTPS URL through a local `sing-box` port so
/// embedded WKWebView never renders a silent white screen when the upstream proxy resets CONNECT.
pub async fn check_url_via_local_proxy(port: u16, target_url: &str) -> Result<u16, String> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
        .map_err(|e| format!("代理配置无效: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .https_only(true)
        .connect_timeout(Duration::from_secs(7))
        .timeout(Duration::from_secs(12))
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15")
        .build()
        .map_err(|e| format!("初始化探测客户端失败: {e}"))?;

    let resp = client
        .get(target_url)
        .send()
        .await
        .map_err(|e| format!("代理连接目标网页失败: {e}"))?;
    Ok(resp.status().as_u16())
}

/// Probe a single node in isolation using a temporary sing-box process inside 0o700 hub runtime dir.
pub async fn probe_node_ephemeral(node: &ProxyNode) -> Result<NodeProbeResult, String> {
    if node.detour_enabled
        && matches!(node.protocol, Protocol::Http | Protocol::Socks)
        && !is_port_listening(node.detour_port)
    {
        return Ok(NodeProbeResult {
            ok: false,
            exit_ip: None,
            country: None,
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: false,
            net_coffee: None,
            ip_report: None,
            error: Some(format!(
                "未检测到本地 Clash 跳板端口 {}:{}，请先启动你的 Clash/Mihomo（或在节点设置中修改跳板端口）。",
                node.detour_host, node.detour_port
            )),
            checked_at: Utc::now().to_rfc3339(),
        });
    }
    ensure_hub_dirs()?;
    let bin = find_singbox_binary()
        .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」中一键下载。".to_string())?;
    let port = allocate_ephemeral_port()?;
    let cfg = build_single_node_probe_config(node, port)?;
    if !verify_fail_closed(&cfg) {
        return Err("安全拦截：单节点探测配置未通过 fail-closed 校验，已中止！".to_string());
    }

    let tmp_cfg = hub_root()
        .join("runtime")
        .join(format!("probe-{}.json", Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    atomic_write(&tmp_cfg, &bytes, 0o600)?;

    let mut guard = EphemeralProbeGuard {
        child: None,
        cfg_path: tmp_cfg.clone(),
    };

    check_config_with_singbox(&bin, &tmp_cfg)?;

    let child = Command::new(&bin)
        .args(["run", "-c"])
        .arg(&tmp_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动临时探测 sing-box 失败: {e}"))?;
    guard.child = Some(child);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(c) = guard.child.as_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                return Ok(NodeProbeResult {
                    ok: false,
                    exit_ip: None,
                    country: None,
                    region: None,
                    city: None,
                    org: None,
                    timezone: None,
                    api_ok: false,
                    api_status: None,
                    api_latency_ms: None,
                    telemetry_blocked: false,
                    net_coffee: None,
                    ip_report: None,
                    error: Some(format!("临时探测 sing-box 异常退出 ({st})，已中止探测")),
                    checked_at: Utc::now().to_rfc3339(),
                });
            }
        }
        if is_port_listening(port) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Confirm our child is still alive (guards against ephemeral-port TOCTOU)
    let child_alive = guard
        .child
        .as_mut()
        .and_then(|c| c.try_wait().ok())
        .map(|s| s.is_none())
        .unwrap_or(false);

    let result = if child_alive && is_port_listening(port) {
        probe_http_proxy(port, true).await
    } else {
        NodeProbeResult {
            ok: false,
            exit_ip: None,
            country: None,
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: false,
            net_coffee: None,
            ip_report: None,
            error: Some("临时探测 sing-box 未能正常监听端口".to_string()),
            checked_at: Utc::now().to_rfc3339(),
        }
    };

    drop(guard);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{default_checker_sites, AccountProfile, BrowserMode};
    use crate::parser::parse_link;

    #[test]
    fn test_multi_account_config_is_strictly_isolated_and_fail_closed() {
        let n1 = parse_link("vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000001&fp=chrome&sni=www.example.com&sid=a1b2c3d4&flow=xtls-rprx-vision#NodeA").unwrap();
        let n2 = parse_link("vless://00000000-0000-4000-8000-000000000002@198.51.100.11:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000002&fp=chrome&sni=www.example.com&sid=e5f60708&flow=xtls-rprx-vision#NodeB").unwrap();

        let state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            nodes: vec![n1.clone(), n2.clone()],
            accounts: vec![
                AccountProfile {
                    id: "magpie".into(),
                    name: "Magpie".into(),
                    kind: AccountKind::Magpie,
                    alias: "magpie".into(),
                    node_id: None,
                    local_port: None,
                    browser_mode: BrowserMode::IsolatedChrome,
                    timezone: None,
                    share_skills: false,
                    share_claude_md: false,
                    share_agents: false,
                    config_dir: None,
                    chrome_profile_dir: None,
                    created_at: String::new(),
                },
                AccountProfile {
                    id: "acc1".into(),
                    name: "US-1".into(),
                    kind: AccountKind::Official,
                    alias: "us1".into(),
                    node_id: Some(n1.id.clone()),
                    local_port: Some(2081),
                    browser_mode: BrowserMode::IsolatedChrome,
                    timezone: Some("America/Los_Angeles".into()),
                    share_skills: false,
                    share_claude_md: false,
                    share_agents: false,
                    config_dir: Some("/tmp/acc1".into()),
                    chrome_profile_dir: Some("/tmp/acc1-chrome".into()),
                    created_at: String::new(),
                },
                AccountProfile {
                    id: "acc2".into(),
                    name: "US-2".into(),
                    kind: AccountKind::Official,
                    alias: "us2".into(),
                    node_id: Some(n2.id.clone()),
                    local_port: Some(2082),
                    browser_mode: BrowserMode::CopyUrl,
                    timezone: Some("America/New_York".into()),
                    share_skills: false,
                    share_claude_md: false,
                    share_agents: false,
                    config_dir: Some("/tmp/acc2".into()),
                    chrome_profile_dir: Some("/tmp/acc2-chrome".into()),
                    created_at: String::new(),
                },
            ],
            checker_sites: default_checker_sites(),
            magpie_bindings: Vec::new(),
            magpie_auto_guard: false,
            magpie_signin_slot: None,
        };

        let cfg = build_multi_account_config(&state, None).expect("config builds");
        assert!(verify_fail_closed(&cfg));
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 2081);
        assert_eq!(cfg["inbounds"][1]["listen_port"], 2082);
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 2);
        // sniff + telemetry reject + ipv6 reject + 2 account routes + catch-all reject = 6 rules
        assert_eq!(cfg["route"]["rules"].as_array().unwrap().len(), 6);
        assert_eq!(cfg["route"]["rules"][0]["action"], "sniff");
        assert!(TELEMETRY_DOMAINS.contains(&"browser-intake-us5-datadoghq.com"));

        // Also test Magpie-only bindings + temporary sign-in slot fail-closed generation
        let magpie_state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            nodes: vec![n1.clone(), n2.clone()],
            accounts: Vec::new(),
            checker_sites: default_checker_sites(),
            magpie_bindings: vec![crate::models::MagpieAccountBinding {
                id: "mb-1".into(),
                email: "alice@example.com".into(),
                dir_hash: "1122334455667788".into(),
                label: "al***e@example.com".into(),
                node_id: Some(n1.id.clone()),
                local_port: Some(2083),
                timezone: Some("America/Los_Angeles".into()),
                created_at: String::new(),
            }],
            magpie_auto_guard: false,
            magpie_signin_slot: Some(crate::models::MagpieSigninSlot {
                node_id: n2.id.clone(),
                local_port: 2084,
                browser_mode: BrowserMode::IsolatedChrome,
                timezone: "America/New_York".into(),
                chrome_profile_dir: "/tmp/signin-chrome".into(),
                expires_at_unix: Utc::now().timestamp() + 300,
            }),
        };
        let mcfg = build_multi_account_config(&magpie_state, None).expect("magpie config builds");
        assert!(verify_fail_closed(&mcfg));
        assert_eq!(mcfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(mcfg["inbounds"][0]["listen_port"], 2083);
        assert_eq!(mcfg["inbounds"][1]["listen_port"], 2084);
        assert_eq!(mcfg["outbounds"].as_array().unwrap().len(), 2);
        // sniff + telemetry reject + ipv6 reject + 2 magpie routes + catch-all reject = 6 rules
        assert_eq!(mcfg["route"]["rules"].as_array().unwrap().len(), 6);
    }

    #[test]
    fn test_homeport_residential_chain_and_local_socks_fail_closed() {
        let mut res_node = parse_link(
            r#"curl --proxy "http://demo_u:demo_p@198.51.100.88:7365/" https://ipv4.webshare.io/"#,
        )
        .unwrap();
        res_node.detour_enabled = true;
        res_node.detour_host = "127.0.0.1".into();
        res_node.detour_port = 7897;
        res_node.local_socks_enabled = true;
        res_node.local_socks_port = Some(10801);

        let state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: true,
            nodes: vec![res_node.clone()],
            accounts: Vec::new(),
            checker_sites: default_checker_sites(),
            magpie_bindings: Vec::new(),
            magpie_auto_guard: false,
            magpie_signin_slot: None,
        };

        let (cfg, is_standby) =
            build_multi_account_or_standby_config(&state, None).expect("builds homeport socks cfg");
        assert!(!is_standby);
        assert!(verify_fail_closed(&cfg));
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 10801);

        // Strict Homeport chain: jump (127.0.0.1:7897) + residential exit with detour -> jump (NO urltest, NO direct)
        let obs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0]["type"], "http");
        assert_eq!(obs[0]["server"], "127.0.0.1");
        assert_eq!(obs[0]["server_port"], 7897);
        assert!(obs[0]["tag"].as_str().unwrap().ends_with("-jump"));
        assert_eq!(obs[1]["type"], "http");
        assert_eq!(obs[1]["server"], "198.51.100.88");
        assert_eq!(obs[1]["detour"], obs[0]["tag"]);

        // Tampering a route rule to target the local Clash jump directly MUST fail verify_fail_closed!
        let mut tampered = cfg.clone();
        tampered["route"]["rules"][3]["outbound"] = obs[0]["tag"].clone();
        assert!(!verify_fail_closed(&tampered));
    }

    #[test]
    fn test_switch_residential_protocol_http_to_socks5() {
        let http_node = parse_link(
            r#"curl --proxy "http://demo_u:demo_p@198.51.100.88:7365/" https://ipv4.webshare.io/"#,
        )
        .unwrap();
        assert_eq!(http_node.protocol, Protocol::Http);
        let socks_node = switch_residential_protocol(&http_node, Protocol::Socks)
            .expect("should convert HTTP to SOCKS5");
        assert_eq!(socks_node.protocol, Protocol::Socks);
        assert_eq!(socks_node.outbound_json["type"], "socks");
        assert_eq!(socks_node.outbound_json["version"], "5");
        assert_eq!(socks_node.outbound_json["username"], "demo_u");
        assert_eq!(socks_node.outbound_json["password"], "demo_p");
        let back = switch_residential_protocol(&socks_node, Protocol::Http)
            .expect("should convert SOCKS5 back to HTTP");
        assert_eq!(back.protocol, Protocol::Http);
        assert_eq!(back.outbound_json["type"], "http");
        assert!(back.outbound_json.get("version").is_none());
    }

    #[test]
    fn test_netcoffee_iprisk_and_trace_parsing() {
        let trace = "fl=12f34\nh=claude.ai\nip=203.0.113.45\nts=1700000000\nloc=US\n";
        let (ip, loc) = parse_cf_trace(trace);
        assert_eq!(ip.as_deref(), Some("203.0.113.45"));
        assert_eq!(loc.as_deref(), Some("US"));

        let res_json = json!({
            "ip": "203.0.113.45",
            "is_datacenter": false,
            "isResidential": true,
            "is_vpn": false,
            "is_proxy": false,
            "is_tor": false,
            "is_crawler": false,
            "is_abuser": false,
            "company_type": "isp",
            "company_name": "Comcast Cable",
            "asn": 7922,
            "asOrganization": "Comcast Cable Communications",
            "country": "United States",
            "countryCode": "us",
            "region": "California",
            "city": "San Jose",
            "timezone": "America/Los_Angeles",
            "trust_score": 97,
            "intelligence": { "threats": [] }
        });
        let mut nc = NetCoffeeCheckResult::default();
        apply_netcoffee_iprisk(&mut nc, "203.0.113.45", &res_json);
        assert!(nc.ok);
        assert_eq!(nc.trust_score, Some(97));
        assert_eq!(nc.trust_label.as_deref(), Some("极度纯净"));
        assert_eq!(nc.is_residential, Some(true));
        assert_eq!(nc.asn.as_deref(), Some("AS7922"));
        assert!(!nc.region_restricted);

        // Restricted region must force trust_score = 0 regardless of raw score
        let hk_json = json!({
            "ip": "198.51.100.9",
            "country": "Hong Kong",
            "countryCode": "hk",
            "trust_score": 92,
            "is_datacenter": false
        });
        let mut nc_hk = NetCoffeeCheckResult::default();
        apply_netcoffee_iprisk(&mut nc_hk, "198.51.100.9", &hk_json);
        assert!(nc_hk.region_restricted);
        assert_eq!(nc_hk.restricted_region_name.as_deref(), Some("香港"));
        assert_eq!(nc_hk.trust_score, Some(0));
        assert_eq!(nc_hk.trust_label.as_deref(), Some("不可访问"));

        // Ensure old state.json NodeProbeResult (without netCoffee) deserializes cleanly
        let legacy_probe_json = json!({
            "ok": true,
            "exitIp": "203.0.113.45",
            "country": "US",
            "region": "CA",
            "city": "San Jose",
            "org": "AS7922",
            "timezone": "America/Los_Angeles",
            "apiOk": true,
            "apiStatus": 401,
            "apiLatencyMs": 180,
            "telemetryBlocked": true,
            "error": null,
            "checkedAt": "2026-12-23T00:00:00Z"
        });
        let parsed: NodeProbeResult =
            serde_json::from_value(legacy_probe_json).expect("legacy probe deserializes");
        assert!(parsed.ok);
        assert!(parsed.net_coffee.is_none());
    }

    #[test]
    fn test_standby_config_is_strictly_fail_closed() {
        let standby = build_standby_config(None);
        assert!(verify_standby_fail_closed(&standby));
        assert!(!verify_fail_closed(&standby));
        assert_eq!(standby["inbounds"].as_array().unwrap().len(), 0);
        assert_eq!(standby["outbounds"].as_array().unwrap().len(), 0);
        // Must reject if anyone tampers a direct outbound into standby config
        let mut tampered = standby.clone();
        tampered["outbounds"] = json!([{ "type": "direct", "tag": "direct" }]);
        assert!(!verify_standby_fail_closed(&tampered));
        assert!(!verify_fail_closed(&tampered));
    }

    #[test]
    fn test_verify_fail_closed_enforces_tcp_only_routes_and_etime_parser() {
        let mut res_node = parse_link(
            r#"curl --proxy "socks5://demo_u:demo_p@198.51.100.88:7365/" https://ipv4.webshare.io/"#,
        )
        .unwrap();
        res_node.detour_enabled = true;
        res_node.detour_host = "127.0.0.1".into();
        res_node.detour_port = 7897;
        res_node.local_socks_enabled = true;
        res_node.local_socks_port = Some(10801);

        let cfg = build_single_node_probe_config(&res_node, 18088).expect("builds probe cfg");
        assert!(verify_fail_closed(&cfg));

        // Tampering the route rule to allow UDP or omitting network MUST fail verify_fail_closed!
        let mut udp_tampered = cfg.clone();
        udp_tampered["route"]["rules"][3]["network"] = json!(["tcp", "udp"]);
        assert!(!verify_fail_closed(&udp_tampered));

        let mut no_net_tampered = cfg.clone();
        no_net_tampered["route"]["rules"][3]
            .as_object_mut()
            .unwrap()
            .remove("network");
        assert!(!verify_fail_closed(&no_net_tampered));

        // Verify macOS ps etime parsing across MM:SS, HH:MM:SS, and DD-HH:MM:SS formats
        assert_eq!(parse_ps_etime_secs("00:42"), Some(42));
        assert_eq!(parse_ps_etime_secs("12:34"), Some(12 * 60 + 34));
        assert_eq!(parse_ps_etime_secs("01:02:03"), Some(3600 + 120 + 3));
        assert_eq!(
            parse_ps_etime_secs("2-03:04:05"),
            Some(2 * 86400 + 3 * 3600 + 4 * 60 + 5)
        );
        assert_eq!(parse_ps_etime_secs("  "), None);
    }
}
