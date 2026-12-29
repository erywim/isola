use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::accounts::seed_hardened_chrome_profile;
use crate::installer::{
    clash_verge_dir, detect_clash_local, inject_clash_guard, parse_clash_mode, rewrite_const_main,
    verge_script_files, CLASH_GUARD_BEGIN, CLASH_GUARD_END,
};
use crate::magpie_bridge::{magpie_claude_dir_hash, magpie_config_dir, mask_email};
use crate::models::{
    AccountKind, ActionFeedback, AntigravityClashStatus, AppState, DiscoveredAntigravityLogin,
    DiscoveredClashAgProxy, ExistingAntigravityDiscovery, Protocol, ProxyNode, ServiceAccount,
    ServiceAccountRuntimeInfo, ServiceProvider,
};
use crate::singbox::{hub_owns_port, restricted_region_name};
use crate::storage::{
    allocate_service_port, atomic_write, ensure_hub_dirs, home_dir, hub_root, is_port_listening,
};
use crate::sys_fast::{self, file_stamp, FileStamp};
use uuid::Uuid;

pub const CLASH_AG_BEGIN: &str = "// >>> claude-proxy-hub antigravity";
pub const CLASH_AG_END: &str = "// <<< claude-proxy-hub antigravity";
pub const AG_PROXY_NAME: &str = "Antigravity-Hub";
pub const AG_GROUP_NAME: &str = "Antigravity";
const CLASH_DEFAULT_MAIN: &str =
    "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n";

pub const AG_BASE_RULES: &[&str] = &[
    "PROCESS-PATH-REGEX,^/.*Antigravity[.]app/Contents/.*,Antigravity",
    "PROCESS-NAME,Antigravity,Antigravity",
    "PROCESS-NAME,antigravity,Antigravity",
    "PROCESS-NAME,agy,Antigravity",
];

/// Validate and deduplicate user-supplied extra process names for Antigravity Clash routing.
pub fn sanitize_extra_process_names(raw: &[String]) -> Vec<String> {
    let builtin: HashSet<&str> = ["antigravity", "agy"].into_iter().collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            continue;
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if builtin.contains(lower.as_str()) || !seen.insert(lower) {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out
}

pub fn antigravity_rules(extra_process_names: &[String]) -> Vec<String> {
    let mut rules: Vec<String> = AG_BASE_RULES.iter().map(|r| (*r).to_string()).collect();
    for name in sanitize_extra_process_names(extra_process_names) {
        rules.push(format!("PROCESS-NAME,{name},{AG_GROUP_NAME}"));
    }
    rules
}

/// Collect `/32` or `/128` CIDRs for direct (non-detour) node server IP literals so Clash TUN
/// never hijacks sing-box's direct upstream dial.
pub fn direct_node_exclude_cidrs(state: &AppState) -> Vec<String> {
    let mut cidrs = Vec::new();
    let mut seen = HashSet::new();
    for node in &state.nodes {
        if node.detour_enabled {
            continue;
        }
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            let cidr = match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if seen.insert(cidr.clone()) {
                cidrs.push(cidr);
            }
        }
    }
    cidrs.sort();
    cidrs
}

/// Build the Clash Verge Rev JS block for Antigravity routing:
/// - Adds `Antigravity-Hub` local HTTP proxy pointing to `127.0.0.1:<gateway_port>` (zero creds in Clash!)
/// - Excludes `Antigravity-Hub` from any `include-all: true` proxy group (prevents dialer-proxy loops)
/// - Upserts fail-closed `Antigravity` select group: `["Antigravity-Hub", "REJECT"]`
/// - Deduplicates & prepends Antigravity/agy process rules
/// - Forces `find-process-mode: "strict"` if unset or `"off"`
/// - Appends direct-node IP CIDRs to `tun.route-exclude-address` when TUN config is present
pub fn build_clash_antigravity_block(
    gateway_port: u16,
    extra_process_names: &[String],
    direct_exclude_cidrs: &[String],
) -> String {
    let proxy_json = serde_json::to_string(&json!({
        "name": AG_PROXY_NAME,
        "type": "http",
        "server": "127.0.0.1",
        "port": gateway_port,
    }))
    .unwrap_or_else(|_| "{}".into());
    let rules_json =
        serde_json::to_string(&antigravity_rules(extra_process_names)).unwrap_or_else(|_| "[]".into());
    let cidrs_json = serde_json::to_string(direct_exclude_cidrs).unwrap_or_else(|_| "[]".into());

    format!(
        r#"{CLASH_AG_BEGIN}
// Managed by Claude Proxy Hub: route Antigravity.app and agy CLI exclusively via local sing-box gateway (fail-closed).
// Do not edit inside this block; disable Antigravity routing in the app or remove both marker lines to uninstall.
;(() => {{
  const hubAgProxy = {proxy_json};
  const hubAgGroupName = "{AG_GROUP_NAME}";
  const hubAgRules = {rules_json};
  const hubAgDirectExcludeCidrs = {cidrs_json};
  const hubAgPrevMain = typeof main === "function" ? main : (c) => c;
  main = function (config, profileName) {{
    const c = hubAgPrevMain(config, profileName) || config;
    if (!c || typeof c !== "object") return c;
    const proxies = Array.isArray(c.proxies) ? c.proxies : [];
    c.proxies = proxies.filter((p) => !(p && p.name === hubAgProxy.name)).concat([hubAgProxy]);
    const groups = Array.isArray(c["proxy-groups"]) ? c["proxy-groups"] : [];
    const cleanedGroups = groups
      .filter((g) => !(g && g.name === hubAgGroupName))
      .map((g) => {{
        if (g && g["include-all"]) {{
          const cur = typeof g["exclude-filter"] === "string" ? g["exclude-filter"] : "";
          if (!cur.includes(hubAgProxy.name)) {{
            const next = cur ? cur + "|" + hubAgProxy.name : hubAgProxy.name;
            return Object.assign({{}}, g, {{ "exclude-filter": next }});
          }}
        }}
        return g;
      }});
    cleanedGroups.push({{
      name: hubAgGroupName,
      type: "select",
      proxies: [hubAgProxy.name, "REJECT"]
    }});
    c["proxy-groups"] = cleanedGroups;
    const normRule = (r) => String(r).replace(/\s+/g, "").toLowerCase();
    const hubRuleSet = new Set(hubAgRules.map(normRule));
    const isStaleAgRule = (r) => {{
      if (typeof r !== "string") return false;
      const n = normRule(r);
      if (hubRuleSet.has(n)) return true;
      if (n.startsWith("process-path-regex,^/.*antigravity[.]app/contents/.*,")) return true;
      if (n.startsWith("process-name,antigravity,") || n.startsWith("process-name,agy,")) return true;
      return false;
    }};
    const existingRules = Array.isArray(c.rules) ? c.rules : [];
    c.rules = hubAgRules.concat(existingRules.filter((r) => !isStaleAgRule(r)));
    if (!c["find-process-mode"] || String(c["find-process-mode"]).toLowerCase() === "off") {{
      c["find-process-mode"] = "strict";
    }}
    if (hubAgDirectExcludeCidrs.length > 0 && c.tun && typeof c.tun === "object") {{
      const oldEx = Array.isArray(c.tun["route-exclude-address"]) ? c.tun["route-exclude-address"] : [];
      c.tun["route-exclude-address"] = Array.from(new Set(oldEx.concat(hubAgDirectExcludeCidrs)));
    }}
    return c;
  }};
}})();
{CLASH_AG_END}
"#
    )
}

fn strip_marker_block(
    content: &str,
    begin_marker: &str,
    end_marker: &str,
    err_msg: &str,
) -> Result<(String, Option<String>), String> {
    let mut out = String::with_capacity(content.len());
    let mut captured: Option<String> = None;
    let mut current_block = String::new();
    let mut skipping = false;
    for line in content.split_inclusive('\n') {
        let t = line.trim();
        if !skipping && t == begin_marker {
            skipping = true;
            current_block.clear();
            current_block.push_str(line);
            continue;
        }
        if skipping {
            current_block.push_str(line);
            if t == end_marker {
                skipping = false;
                captured = Some(current_block.clone());
            }
            continue;
        }
        out.push_str(line);
    }
    if skipping {
        return Err(err_msg.to_string());
    }
    Ok((out, captured))
}

pub fn strip_clash_antigravity(content: &str) -> Result<String, String> {
    strip_marker_block(
        content,
        CLASH_AG_BEGIN,
        CLASH_AG_END,
        "脚本中存在未闭合的 claude-proxy-hub antigravity 标记区块，已拒绝自动修改，请手动检查该文件。",
    )
    .map(|(s, _)| s)
}

/// Idempotently inject/update the Antigravity routing block into a Clash Verge enhancement script.
/// If the Claude L3 guard block (`CLASH_GUARD_BEGIN..END`) is present, it is preserved at the VERY END
/// so Claude/Anthropic REJECT rules ALWAYS execute last and land at indices 0..N of `c.rules`.
pub fn inject_clash_antigravity(content: &str, ag_block: &str) -> Result<String, String> {
    let (without_ag, _) = strip_marker_block(
        content,
        CLASH_AG_BEGIN,
        CLASH_AG_END,
        "脚本中存在未闭合的 claude-proxy-hub antigravity 标记区块，已拒绝自动修改，请手动检查该文件。",
    )?;
    let (without_guard, existing_guard) = strip_marker_block(
        &without_ag,
        CLASH_GUARD_BEGIN,
        CLASH_GUARD_END,
        "脚本中存在未闭合的 claude-proxy-hub guard 标记区块，已拒绝自动修改，请手动检查该文件。",
    )?;
    let cleaned = rewrite_const_main(&without_guard);
    let mut base = cleaned.trim_end().to_string();
    let has_main =
        base.contains("function main") || base.contains("main =") || base.contains("main=");
    if !has_main {
        base = if base.is_empty() {
            CLASH_DEFAULT_MAIN.trim_end().to_string()
        } else {
            format!("{}\n\n{}", CLASH_DEFAULT_MAIN.trim_end(), base)
        };
    }
    let mut combined = format!("{base}\n\n{}", ag_block.trim_end());
    if let Some(guard_blk) = existing_guard {
        combined.push_str("\n\n");
        combined.push_str(guard_blk.trim_end());
    }
    combined.push('\n');
    Ok(combined)
}

/// Remove ONLY the Antigravity block, preserving all user code and any Claude L3 guard block.
pub fn remove_clash_antigravity(content: &str) -> Result<String, String> {
    let (without_ag, _) = strip_marker_block(
        content,
        CLASH_AG_BEGIN,
        CLASH_AG_END,
        "脚本中存在未闭合的 claude-proxy-hub antigravity 标记区块，已拒绝自动修改，请手动检查该文件。",
    )?;
    let (without_guard, existing_guard) = strip_marker_block(
        &without_ag,
        CLASH_GUARD_BEGIN,
        CLASH_GUARD_END,
        "脚本中存在未闭合的 claude-proxy-hub guard 标记区块，已拒绝自动修改，请手动检查该文件。",
    )?;
    let mut out = without_guard.trim_end().to_string();
    if let Some(guard_blk) = existing_guard {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(guard_blk.trim_end());
    }
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

fn script_has_current_antigravity(content: &str, ag_block: &str) -> bool {
    inject_clash_antigravity(content, ag_block)
        .map(|next| next == content)
        .unwrap_or(false)
}

fn normalize_clash_rule(r: &str) -> String {
    r.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn parse_yaml_top_scalar(yaml: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for raw in yaml.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(v) = line.strip_prefix(&prefix) {
            let v = v.split(" #").next().unwrap_or("").trim();
            let v = v.trim_matches(|c| c == '"' || c == '\'').trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Parse Clash Verge Rev's `verge.yaml` to determine whether the user explicitly turned BOTH
/// System Proxy (`enable_system_proxy: false`) and TUN mode (`enable_tun_mode` not `true`) off.
pub fn parse_clash_verge_disabled(verge_yaml: &str) -> bool {
    let sys_proxy = parse_yaml_top_scalar(verge_yaml, "enable_system_proxy")
        .map(|v| v.eq_ignore_ascii_case("true"));
    let tun_mode = parse_yaml_top_scalar(verge_yaml, "enable_tun_mode")
        .map(|v| v.eq_ignore_ascii_case("true"));
    sys_proxy == Some(false) && tun_mode != Some(true)
}

/// True when Clash Verge Rev is installed and the user explicitly turned BOTH System Proxy and
/// TUN mode off in `verge.yaml` (even if the background `mihomo` process still listens on `:7897`).
/// When true, background monitors must treat Clash as turned off — never switching nodes in Clash
/// behind the user's back or spamming "Clash 节点离线 / 一键切换" alerts.
pub fn is_clash_verge_disabled_by_user() -> bool {
    if cfg!(test) {
        return false;
    }
    let path = crate::installer::clash_verge_dir().join("verge.yaml");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    parse_clash_verge_disabled(&raw)
}

fn parse_clash_tun_enabled_with_cfg(
    dir: &Path,
    config_yaml_override: Option<&str>,
    runtime_yaml: Option<&str>,
) -> Option<bool> {
    // Clash Verge UI persists TUN preference in verge.yaml (`enable_tun_mode: true|false`)
    // and config.yaml (`tun:\n  enable: true|false`).
    if let Ok(verge) = fs::read_to_string(dir.join("verge.yaml")) {
        if let Some(v) = parse_yaml_top_scalar(&verge, "enable_tun_mode") {
            match v.to_ascii_lowercase().as_str() {
                "true" => return Some(true),
                "false" => return Some(false),
                _ => {}
            }
        }
    }
    let parse_tun_block = |yaml: &str| -> Option<bool> {
        let mut in_tun = false;
        for raw in yaml.lines() {
            let line = raw.trim_end_matches('\r');
            if !in_tun {
                if line.trim_end() == "tun:" {
                    in_tun = true;
                }
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') && !line.trim().is_empty() {
                break;
            }
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("enable:") {
                match v.trim().to_ascii_lowercase().as_str() {
                    "true" => return Some(true),
                    "false" => return Some(false),
                    _ => {}
                }
            }
        }
        None
    };
    if let Some(cfg) = config_yaml_override {
        if let Some(v) = parse_tun_block(cfg) {
            return Some(v);
        }
    } else if let Ok(cfg) = fs::read_to_string(dir.join("config.yaml")) {
        if let Some(v) = parse_tun_block(&cfg) {
            return Some(v);
        }
    }
    runtime_yaml.and_then(parse_tun_block)
}

/// Check if runtime `clash-verge.yaml` contains our `Antigravity-Hub` proxy (on `gateway_port`),
/// our `Antigravity` group referencing `Antigravity-Hub`, and all required process rules.
pub fn runtime_yaml_has_antigravity(
    yaml: &str,
    gateway_port: Option<u16>,
    expected_rules: &[String],
) -> bool {
    if !yaml.contains(AG_PROXY_NAME) {
        return false;
    }
    if let Some(port) = gateway_port {
        // Verify the port number appears near `Antigravity-Hub` (within 6 lines of proxy definition)
        let port_needle = format!("port: {port}");
        let port_needle_alt = format!("port:{port}");
        let lines: Vec<&str> = yaml.lines().collect();
        let mut port_matched = false;
        for (i, line) in lines.iter().enumerate() {
            if line.contains(AG_PROXY_NAME) {
                let start = i.saturating_sub(2);
                let end = (i + 6).min(lines.len());
                if lines[start..end].iter().any(|l| {
                    let t = l.trim();
                    t == port_needle
                        || t == port_needle_alt
                        || t.ends_with(&port_needle)
                        || l.contains(&port_needle)
                }) {
                    port_matched = true;
                    break;
                }
            }
        }
        if !port_matched {
            return false;
        }
    }
    let grp1 = format!("- name: {AG_GROUP_NAME}");
    let grp2 = format!("name: {AG_GROUP_NAME}");
    let grp3 = format!("- name: '{AG_GROUP_NAME}'");
    let grp4 = format!("- name: \"{AG_GROUP_NAME}\"");
    let has_group = yaml.lines().any(|l| {
        let t = l.trim();
        t == grp1 || t == grp2 || t == grp3 || t == grp4
    });
    if !has_group {
        return false;
    }
    if expected_rules.is_empty() {
        return true;
    }
    let mut missing: HashSet<String> = expected_rules
        .iter()
        .map(|r| normalize_clash_rule(r))
        .collect();
    // Stream through `rules:` section directly with early exit once all expected rules are seen!
    let mut in_rules = false;
    for raw in yaml.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if !in_rules {
            if trimmed == "rules:" {
                in_rules = true;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.starts_with('-') {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix('-') {
            let item = rest.trim().trim_matches('\'').trim_matches('"').trim();
            if !item.is_empty() {
                let norm = normalize_clash_rule(item);
                if missing.remove(&norm) && missing.is_empty() {
                    return true;
                }
            }
        }
    }
    missing.is_empty()
}

fn current_uid() -> &'static str {
    sys_fast::current_uid_str()
}

#[derive(Clone)]
enum MihomoEndpoint {
    Unix(PathBuf),
    Tcp(String),
}

fn find_mihomo_endpoint_and_secret(
    dir: &Path,
    runtime_yaml: Option<&str>,
) -> (Option<MihomoEndpoint>, String) {
    static EP_CACHE: OnceLock<
        Mutex<Option<(PathBuf, Option<FileStamp>, Option<FileStamp>, Option<MihomoEndpoint>, String)>>,
    > = OnceLock::new();
    let cfg_path = dir.join("config.yaml");
    let rt_path = dir.join("clash-verge.yaml");
    let cfg_stamp = file_stamp(&cfg_path);
    let rt_stamp = file_stamp(&rt_path);
    let lock = EP_CACHE.get_or_init(|| Mutex::new(None));
    if runtime_yaml.is_none() {
        if let Ok(g) = lock.lock() {
            if let Some((ref d, cst, rst, ref ep, ref sec)) = *g {
                if d == dir && cst == cfg_stamp && rst == rt_stamp {
                    // Confirm Unix socket still exists if cached as Unix
                    let valid = match ep {
                        Some(MihomoEndpoint::Unix(p)) => p.exists(),
                        _ => true,
                    };
                    if valid {
                        return (ep.clone(), sec.clone());
                    }
                }
            }
        }
    }

    let uid = current_uid();
    let mut sock_candidates = vec![PathBuf::from(format!(
        "/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"
    ))];
    let cfg_text = fs::read_to_string(&cfg_path).ok();
    let owned_rt;
    let rt_ref = match runtime_yaml {
        Some(y) => Some(y),
        None => {
            owned_rt = fs::read_to_string(&rt_path).ok();
            owned_rt.as_deref()
        }
    };
    if let Some(yaml) = rt_ref {
        if let Some(p) = parse_yaml_top_scalar(yaml, "external-controller-unix") {
            sock_candidates.push(PathBuf::from(p));
        }
    }
    if let Some(ref cfg) = cfg_text {
        if let Some(p) = parse_yaml_top_scalar(cfg, "external-controller-unix") {
            sock_candidates.push(PathBuf::from(p));
        }
    }
    let secret = rt_ref
        .and_then(|y| parse_yaml_top_scalar(y, "secret"))
        .or_else(|| {
            cfg_text
                .as_deref()
                .and_then(|c| parse_yaml_top_scalar(c, "secret"))
        })
        .unwrap_or_default();

    let ep = if let Some(sock) = sock_candidates.into_iter().find(|p| p.exists()) {
        Some(MihomoEndpoint::Unix(sock))
    } else {
        // Loopback-only TCP external-controller fallback (e.g. 127.0.0.1:9097)
        let raw_ctrl = rt_ref
            .and_then(|y| parse_yaml_top_scalar(y, "external-controller"))
            .or_else(|| {
                cfg_text
                    .as_deref()
                    .and_then(|c| parse_yaml_top_scalar(c, "external-controller"))
            });
        raw_ctrl.and_then(|ctrl| {
            let cleaned = ctrl
                .trim()
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            let normalized = if let Some(port_part) = cleaned.strip_prefix(':') {
                format!("127.0.0.1:{port_part}")
            } else if let Some(port_part) = cleaned.strip_prefix("0.0.0.0:") {
                format!("127.0.0.1:{port_part}")
            } else {
                cleaned.to_string()
            };
            if normalized.starts_with("127.0.0.1:") || normalized.starts_with("localhost:") {
                Some(MihomoEndpoint::Tcp(normalized))
            } else {
                None
            }
        })
    };

    if let Ok(mut g) = lock.lock() {
        *g = Some((dir.to_path_buf(), cfg_stamp, rt_stamp, ep.clone(), secret.clone()));
    }
    (ep, secret)
}

fn mihomo_request(
    ep: &MihomoEndpoint,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Option<(u16, Vec<u8>)> {
    let auth_val;
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(2);
    if body.is_some() {
        headers.push(("Content-Type", "application/json"));
    }
    if !secret.is_empty() {
        auth_val = format!("Bearer {secret}");
        headers.push(("Authorization", &auth_val));
    }
    let res = match ep {
        MihomoEndpoint::Unix(sock) => {
            sys_fast::http_unix_request(sock, method, path, &headers, body, timeout)
        }
        MihomoEndpoint::Tcp(host_port) => {
            let hp = host_port
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            sys_fast::http_tcp_request(hp, method, path, &headers, body, timeout)
        }
    };
    res.ok()
}

fn query_mihomo_antigravity_group(
    ep: &MihomoEndpoint,
    secret: &str,
) -> Option<(Option<String>, Vec<String>)> {
    let path = format!("/proxies/{AG_GROUP_NAME}");
    let (status, body) = mihomo_request(ep, secret, "GET", &path, None, Duration::from_secs(1))?;
    if !(200..300).contains(&status) {
        return None;
    }
    let v: Value = serde_json::from_slice(&body).ok()?;
    if v.get("name").and_then(|n| n.as_str()).is_none() {
        return None;
    }
    let now = v
        .get("now")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let all = v
        .get("all")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    Some((now, all))
}

pub fn select_antigravity_hub_via_mihomo_api(dir: &Path) -> bool {
    let (Some(ep), secret) = find_mihomo_endpoint_and_secret(dir, None) else {
        return false;
    };
    let body = json!({ "name": AG_PROXY_NAME }).to_string();
    let path = format!("/proxies/{AG_GROUP_NAME}");
    let ok = mihomo_request(
        &ep,
        &secret,
        "PUT",
        &path,
        Some(body.as_bytes()),
        Duration::from_secs(2),
    )
    .is_some_and(|(st, _)| (200..300).contains(&st));
    if ok {
        invalidate_clash_detour_health_cache();
    }
    ok
}

fn mihomo_get_json(ep: &MihomoEndpoint, secret: &str, path: &str) -> Option<Value> {
    let (status, body) = mihomo_request(ep, secret, "GET", path, None, Duration::from_secs(1))?;
    if !(200..300).contains(&status) {
        return None;
    }
    serde_json::from_slice::<Value>(&body).ok()
}

fn is_non_relay_proxy_name(name: &str) -> bool {
    let u = name.trim().to_ascii_uppercase();
    if matches!(
        u.as_str(),
        "" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
    ) {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    lower.contains("traffic:")
        || lower.contains("expire:")
        || lower.contains("剩余流量")
        || lower.contains("套餐到期")
        || lower.contains("过期时间")
        || lower == "antigravity-hub"
        || lower == "claude-singbox"
        || lower.starts_with("antigravity-")
}

fn proxy_last_delay_ms(info: &Value) -> Option<u64> {
    info.get("history")
        .and_then(|h| h.as_array())
        .and_then(|arr| arr.last())
        .and_then(|entry| entry.get("delay"))
        .and_then(|d| d.as_u64())
}

fn is_group_proxy_type(typ: &str) -> bool {
    matches!(
        typ.to_ascii_lowercase().as_str(),
        "selector" | "urltest" | "url-test" | "fallback" | "loadbalance" | "load-balance" | "relay"
    )
}

fn resolve_proxy_leaf_alive_and_delay(
    proxies: &serde_json::Map<String, Value>,
    start: &str,
) -> (String, Option<bool>, Option<u64>) {
    let mut cur = start.to_string();
    let mut seen = HashSet::new();
    for _ in 0..12 {
        if !seen.insert(cur.clone()) {
            return (cur, Some(false), None);
        }
        let Some(info) = proxies.get(&cur) else {
            return (cur, None, None);
        };
        let typ = info.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if is_group_proxy_type(typ) {
            if let Some(next) = info.get("now").and_then(|v| v.as_str()) {
                if !next.is_empty() && next != cur {
                    cur = next.to_string();
                    continue;
                }
            }
        }
        let alive = info.get("alive").and_then(|v| v.as_bool());
        let delay = proxy_last_delay_ms(info);
        return (cur, alive, delay);
    }
    (cur, None, None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashFailoverStep {
    pub selector_group: String,
    pub proxy_name: String,
    pub delay_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ClashFailoverPlan {
    pub health: crate::models::ClashDetourHealth,
    pub selector_group: String,
    pub original_selection: String,
    pub original_leaf: String,
    pub candidates: Vec<(String, Option<u64>)>,
    pub steps: Vec<ClashFailoverStep>,
    pub original_selections: Vec<(String, String)>,
}

/// Extract a region/cluster prefix from a Clash proxy name (e.g. `"🇭🇰 Hong Kong | 01"` ->
/// `"🇭🇰 Hong Kong"`, `"TW-07"` -> `"TW"`, `"US 03"` -> `"US"`) so failover tries distinct
/// regions first instead of burning all retries on clones of the same broken cluster.
fn clash_proxy_region_key(name: &str) -> String {
    let trimmed = name.trim();
    if let Some((left, _)) = trimmed.split_once('|') {
        let k = left.trim();
        if !k.is_empty() {
            return k.to_ascii_lowercase();
        }
    }
    let stripped = trimmed.trim_end_matches(|c: char| {
        c.is_ascii_digit() || matches!(c, ' ' | '-' | '_' | '#' | '·' | '|' | '.')
    });
    if stripped.is_empty() {
        trimmed.to_ascii_lowercase()
    } else {
        stripped.to_ascii_lowercase()
    }
}

impl ClashFailoverPlan {
    /// Pick up to `max_total` failover steps while capping any single selector group to
    /// `max_per_group` on the first pass so multi-level Clash setups (e.g. `Proxies → TW → node`)
    /// try same-region peers first and then automatically escalate to parent groups (`Proxies`).
    pub fn pick_steps_for_failover(
        &self,
        max_total: usize,
        max_per_group: usize,
    ) -> Vec<ClashFailoverStep> {
        self.pick_steps_for_failover_diverse(max_total, max_per_group, &HashSet::new())
    }

    /// Region-diverse, failure-aware failover step picker:
    /// 1. Deprioritizes candidates in `recently_failed` so subsequent failover cycles explore fresh
    ///    nodes instead of looping on the same 3 broken peers forever.
    /// 2. Within each selector group (respecting `max_per_group` for multi-level escalation),
    ///    prefers one fastest candidate per distinct region/cluster before picking a second node
    ///    from the same region.
    /// 3. Falls back to same-region peers and then `recently_failed` nodes only if slots remain.
    pub fn pick_steps_for_failover_diverse(
        &self,
        max_total: usize,
        max_per_group: usize,
        recently_failed: &HashSet<String>,
    ) -> Vec<ClashFailoverStep> {
        if max_total == 0 || self.steps.is_empty() {
            return Vec::new();
        }
        let cap = max_per_group.max(1);

        // Preserve selector-group priority order (deepest -> parent, e.g. `TW` then `Proxies`),
        // while ordering each group's steps as:
        // 1) fresh candidates from distinct regions first (e.g. HK-01, JP-01, SG-01, US-01),
        // 2) remaining fresh candidates in the same regions,
        // 3) recently-failed candidates last (fallback only when fresh pool is exhausted).
        let mut group_order: Vec<&str> = Vec::new();
        let mut by_group: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, step) in self.steps.iter().enumerate() {
            let g = step.selector_group.as_str();
            if !by_group.contains_key(g) {
                group_order.push(g);
            }
            by_group.entry(g).or_default().push(i);
        }

        let mut ordered_by_group: Vec<(&str, Vec<usize>)> = Vec::with_capacity(group_order.len());
        for g in group_order {
            let indices = &by_group[g];
            let mut distinct_fresh = Vec::new();
            let mut extra_fresh = Vec::new();
            let mut failed_fallback = Vec::new();
            let mut seen_regions: HashSet<String> = HashSet::new();

            for &i in indices {
                let step = &self.steps[i];
                if recently_failed.contains(&step.proxy_name) {
                    failed_fallback.push(i);
                    continue;
                }
                let region = clash_proxy_region_key(&step.proxy_name);
                if seen_regions.insert(region) {
                    distinct_fresh.push(i);
                } else {
                    extra_fresh.push(i);
                }
            }
            let mut merged =
                Vec::with_capacity(distinct_fresh.len() + extra_fresh.len() + failed_fallback.len());
            merged.extend(distinct_fresh);
            merged.extend(extra_fresh);
            merged.extend(failed_fallback);
            ordered_by_group.push((g, merged));
        }

        let mut chosen_idx: Vec<usize> = Vec::with_capacity(max_total.min(self.steps.len()));
        // Pass 1: up to `cap` candidates per group so nested selectors try same-region peers
        // first and then escalate to parent selector groups.
        for (_, list) in &ordered_by_group {
            for &i in list.iter().take(cap) {
                if chosen_idx.len() >= max_total {
                    break;
                }
                chosen_idx.push(i);
            }
        }
        // Pass 2: fill any remaining slots with the rest of the diverse-ordered candidates.
        if chosen_idx.len() < max_total {
            for (_, list) in &ordered_by_group {
                for &i in list.iter().skip(cap) {
                    if chosen_idx.len() >= max_total {
                        break;
                    }
                    chosen_idx.push(i);
                }
            }
        }

        chosen_idx
            .into_iter()
            .map(|i| self.steps[i].clone())
            .collect()
    }
}

fn resolve_clash_entry_group(
    mode_norm: &str,
    proxies: &serde_json::Map<String, Value>,
    rules_root: Option<&Value>,
) -> Option<String> {
    if mode_norm == "global" {
        return Some("GLOBAL".to_string());
    }
    let match_target = rules_root
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().rev().find_map(|rule| {
                let rt = rule.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if rt.eq_ignore_ascii_case("Match") {
                    rule.get("proxy")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                } else {
                    None
                }
            })
        });
    match_target
        .or_else(|| proxies.contains_key("Final").then(|| "Final".to_string()))
        .or_else(|| proxies.contains_key("Proxies").then(|| "Proxies".to_string()))
        .or_else(|| proxies.contains_key("PROXY").then(|| "PROXY".to_string()))
}

struct TracedClashChain {
    chain: Vec<String>,
    /// Selector groups along the route in traversal order (outermost -> deepest): `(group, now)`.
    selectors: Vec<(String, String)>,
    cycle_detected: bool,
}

fn trace_clash_route_chain(
    proxies: &serde_json::Map<String, Value>,
    entry_group: String,
) -> TracedClashChain {
    let mut cur = entry_group;
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut selectors = Vec::new();

    for _ in 0..12 {
        if !seen.insert(cur.clone()) {
            return TracedClashChain {
                chain,
                selectors,
                cycle_detected: true,
            };
        }
        chain.push(cur.clone());
        let Some(info) = proxies.get(&cur) else {
            break;
        };
        let typ = info.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let next_now = info
            .get("now")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_default();
        if typ.eq_ignore_ascii_case("Selector") {
            selectors.push((cur.clone(), next_now.clone()));
        }
        if is_group_proxy_type(typ) && !next_now.is_empty() && next_now != cur {
            cur = next_now;
            continue;
        }
        break;
    }

    TracedClashChain {
        chain,
        selectors,
        cycle_detected: false,
    }
}

fn selector_has_alternative_relay_member(
    proxies: &serde_json::Map<String, Value>,
    group: &str,
    current_selection: &str,
    leaf_name: &str,
) -> bool {
    let Some(members) = proxies
        .get(group)
        .and_then(|g| g.get("all"))
        .and_then(|a| a.as_array())
    else {
        return false;
    };
    members.iter().any(|m| {
        let Some(cand) = m.as_str() else {
            return false;
        };
        if cand == current_selection || cand == leaf_name || is_non_relay_proxy_name(cand) {
            return false;
        }
        let (resolved_leaf, _, _) = resolve_proxy_leaf_alive_and_delay(proxies, cand);
        resolved_leaf != leaf_name && !is_non_relay_proxy_name(&resolved_leaf)
    })
}

fn collect_group_healthy_candidates(
    proxies: &serde_json::Map<String, Value>,
    selector_group: &str,
    current_selection: &str,
    original_leaf: &str,
    seen_leaves: &mut HashSet<String>,
) -> Vec<(String, Option<u64>)> {
    let Some(members) = proxies
        .get(selector_group)
        .and_then(|g| g.get("all"))
        .and_then(|a| a.as_array())
    else {
        return Vec::new();
    };

    let mut ranked: Vec<(u64, u8, String, String, Option<u64>)> = Vec::new();
    for m in members {
        let Some(cand) = m.as_str() else { continue };
        if cand == current_selection || cand == original_leaf || is_non_relay_proxy_name(cand) {
            continue;
        }
        let (resolved_leaf, alive, delay) = resolve_proxy_leaf_alive_and_delay(proxies, cand);
        if resolved_leaf == original_leaf || is_non_relay_proxy_name(&resolved_leaf) {
            continue;
        }
        let is_alive = alive == Some(true) || (alive.is_none() && delay.is_some_and(|d| d > 0));
        if !is_alive {
            continue;
        }
        let rank = match delay {
            Some(d) if d > 0 => d,
            _ => 50_000,
        };
        let is_group_penalty: u8 = proxies
            .get(cand)
            .and_then(|v| v.get("type"))
            .and_then(|v| v.as_str())
            .is_some_and(is_group_proxy_type) as u8;
        ranked.push((
            rank,
            is_group_penalty,
            cand.to_string(),
            resolved_leaf,
            delay.filter(|d| *d > 0),
        ));
    }
    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut out = Vec::new();
    for (_, _, cand, resolved_leaf, delay) in ranked {
        if seen_leaves.insert(resolved_leaf) {
            out.push((cand, delay));
        }
    }
    out
}

/// Pure, unit-testable planner that walks the entire Clash detour selector chain (deepest selector
/// first, then escalating to parent selectors such as `TW` -> `Proxies`) and extracts all distinct
/// healthy relay candidates sorted ascending by latency.
pub fn collect_clash_detour_failover_plan(
    mode: Option<&str>,
    proxies_root: &Value,
    rules_root: Option<&Value>,
) -> Option<ClashFailoverPlan> {
    let health = evaluate_clash_detour_health(mode, proxies_root, rules_root);
    let proxies = proxies_root.get("proxies").and_then(|v| v.as_object())?;
    let mode_norm = health.mode.as_deref().unwrap_or("rule");
    if mode_norm == "direct" {
        return None;
    }
    let entry_group = resolve_clash_entry_group(mode_norm, proxies, rules_root)?;
    let traced = trace_clash_route_chain(proxies, entry_group);
    if traced.cycle_detected || traced.selectors.is_empty() {
        return None;
    }
    let original_leaf = health.leaf_proxy.clone().unwrap_or_default();

    // Walk deepest selector -> outermost selector (e.g. TW -> Proxies -> Final).
    let mut original_selections: Vec<(String, String)> = Vec::new();
    let mut seen_leaves: HashSet<String> = HashSet::new();
    let mut steps: Vec<ClashFailoverStep> = Vec::new();
    let mut primary_group: Option<(String, String, Vec<(String, Option<u64>)>)> = None;

    for (grp_name, grp_now) in traced.selectors.iter().rev() {
        let cur_sel = if grp_now.is_empty() {
            original_leaf.clone()
        } else {
            grp_now.clone()
        };
        original_selections.push((grp_name.clone(), cur_sel.clone()));
        let group_cands = collect_group_healthy_candidates(
            proxies,
            grp_name,
            &cur_sel,
            &original_leaf,
            &mut seen_leaves,
        );
        if !group_cands.is_empty() {
            if primary_group.is_none() {
                primary_group = Some((grp_name.clone(), cur_sel.clone(), group_cands.clone()));
            }
            for (cand, delay) in group_cands {
                steps.push(ClashFailoverStep {
                    selector_group: grp_name.clone(),
                    proxy_name: cand,
                    delay_ms: delay,
                });
            }
        }
    }

    let (selector_group, original_selection, candidates) = match primary_group {
        Some(p) => p,
        None => {
            let (fallback_grp, fallback_sel) = original_selections
                .iter()
                .find(|(g, s)| selector_has_alternative_relay_member(proxies, g, s, &original_leaf))
                .cloned()
                .or_else(|| original_selections.first().cloned())?;
            (fallback_grp, fallback_sel, Vec::new())
        }
    };

    Some(ClashFailoverPlan {
        health,
        selector_group,
        original_selection,
        original_leaf,
        candidates,
        steps,
        original_selections,
    })
}

/// Pure, unit-testable evaluator for Clash Verge's live detour exit health.
/// Traces the exact rule chain (`mode` -> `MATCH` target -> `Selector`/`URLTest` -> leaf node)
/// that `sing-box`'s Clash HTTP detour (`127.0.0.1:7897`) will traverse when dialing residential proxies.
pub fn evaluate_clash_detour_health(
    mode: Option<&str>,
    proxies_root: &Value,
    rules_root: Option<&Value>,
) -> crate::models::ClashDetourHealth {
    let mut st = crate::models::ClashDetourHealth {
        checked: true,
        clash_running: true,
        ok: true,
        mode: mode.map(|s| s.to_ascii_lowercase()),
        ..Default::default()
    };

    let Some(proxies) = proxies_root.get("proxies").and_then(|v| v.as_object()) else {
        st.ok = false;
        st.detail = Some("无法读取 Clash 代理组状态".to_string());
        return st;
    };

    let mode_norm = st.mode.as_deref().unwrap_or("rule");
    if mode_norm == "direct" {
        st.ok = false;
        st.leaf_proxy = Some("DIRECT".to_string());
        st.route_chain = Some("DIRECT".to_string());
        st.detail = Some(
            "Clash 当前处于 Direct（直连）模式，住宅 IP 跳板无法经加密节点转发，请在 Clash Verge 切回「规则 (Rule)」模式。".to_string(),
        );
        return st;
    }

    // Determine entry proxy group Clash will use for non-CN residential IP detour connections
    let Some(entry_group) = resolve_clash_entry_group(mode_norm, proxies, rules_root) else {
        st.ok = true;
        return st;
    };

    let traced = trace_clash_route_chain(proxies, entry_group);
    if traced.cycle_detected {
        st.ok = false;
        st.route_chain = Some(traced.chain.join(" → "));
        st.detail = Some(format!(
            "Clash 代理组存在循环引用（{}），跳板无法转发流量。",
            traced.chain.join(" → ")
        ));
        return st;
    }
    let chain = traced.chain;
    let leaf_name = chain.last().cloned().unwrap_or_default();
    let leaf_info = proxies.get(&leaf_name);
    let leaf_alive = leaf_info.and_then(|v| v.get("alive")).and_then(|v| v.as_bool());
    let leaf_delay = leaf_info.and_then(proxy_last_delay_ms);

    st.route_chain = Some(chain.join(" → "));
    st.selector_group = traced.selectors.last().map(|(g, _)| g.clone());
    st.leaf_proxy = Some(leaf_name.clone());
    st.leaf_alive = leaf_alive;
    st.leaf_delay_ms = leaf_delay;

    // Pick best healthy candidate across the selector chain (deepest selector first, escalating
    // to parent selectors such as `TW` -> `Proxies` when the entire region sub-group is offline).
    let mut seen_leaves = HashSet::new();
    for (grp_name, grp_now) in traced.selectors.iter().rev() {
        let cur_sel = if grp_now.is_empty() {
            leaf_name.as_str()
        } else {
            grp_now.as_str()
        };
        let cands =
            collect_group_healthy_candidates(proxies, grp_name, cur_sel, &leaf_name, &mut seen_leaves);
        if let Some((name, delay)) = cands.into_iter().next() {
            st.selector_group = Some(grp_name.clone());
            st.recommended_proxy = Some(name);
            st.recommended_delay_ms = delay;
            break;
        }
    }

    let leaf_upper = leaf_name.trim().to_ascii_uppercase();
    let leaf_lower = leaf_name.trim().to_ascii_lowercase();
    if matches!(leaf_upper.as_str(), "REJECT" | "REJECT-DROP") {
        st.ok = false;
        st.detail = Some(format!(
            "Clash 跳板出口（{}）当前指向 REJECT，导致所有启用 Clash 握手的节点及本地 SOCKS5 被阻断！",
            chain.join(" → ")
        ));
    } else if leaf_upper == "DIRECT" {
        st.ok = false;
        st.detail = Some(format!(
            "Clash 跳板出口（{}）当前指向 DIRECT（未走加密节点），请在 Clash 中切换为有效代理节点。",
            chain.join(" → ")
        ));
    } else if leaf_lower == "antigravity-hub" || leaf_lower == "claude-singbox" {
        st.ok = false;
        st.detail = Some(format!(
            "Clash 跳板出口（{}）指向本地隔离网关，会造成代理环路！请切换为正常机场节点。",
            chain.join(" → ")
        ));
    } else if leaf_alive == Some(false) {
        let rec_hint = st
            .recommended_proxy
            .as_deref()
            .map(|r| format!("（可一键切换至健康节点「{r}」）"))
            .unwrap_or_else(|| "（可点击「一键切换可用节点」自动测活并切换）".to_string());
        st.ok = false;
        st.detail = Some(format!(
            "Clash 跳板当前节点「{leaf_name}」已离线（路径 {}），导致启用 Clash 握手的住宅 IP 及本地 SOCKS5 全部超时 EOF！{rec_hint}",
            chain.join(" → ")
        ));
    } else {
        st.ok = true;
    }

    st
}

static DETOUR_HEALTH_CACHE: OnceLock<Mutex<Option<(Instant, crate::models::ClashDetourHealth)>>> =
    OnceLock::new();
static MATCH_RULE_CACHE: OnceLock<Mutex<Option<(Option<FileStamp>, Option<String>)>>> =
    OnceLock::new();

pub fn invalidate_clash_detour_health_cache() {
    if let Some(m) = DETOUR_HEALTH_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
    if let Some(m) = MATCH_RULE_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

fn inspect_clash_detour_health_opt(force_fresh: bool) -> crate::models::ClashDetourHealth {
    const DETOUR_TTL: Duration = Duration::from_millis(1500);
    let lock = DETOUR_HEALTH_CACHE.get_or_init(|| Mutex::new(None));
    if !force_fresh {
        if let Ok(g) = lock.lock() {
            if let Some((at, ref cached)) = *g {
                if at.elapsed() < DETOUR_TTL {
                    return cached.clone();
                }
            }
        }
    }

    let dir = clash_verge_dir();
    if !dir.is_dir() {
        return crate::models::ClashDetourHealth::default();
    }
    let (Some(ep), secret) = find_mihomo_endpoint_and_secret(&dir, None) else {
        let res = crate::models::ClashDetourHealth {
            checked: true,
            clash_running: false,
            ok: false,
            detail: Some("未检测到正在运行的 Clash Verge 内核控制接口，请确认 Clash Verge 已启动。".to_string()),
            ..Default::default()
        };
        if let Ok(mut g) = lock.lock() {
            *g = Some((Instant::now(), res.clone()));
        }
        return res;
    };
    let Some(proxies_root) = mihomo_get_json(&ep, &secret, "/proxies") else {
        let res = crate::models::ClashDetourHealth {
            checked: true,
            clash_running: false,
            ok: false,
            detail: Some("Clash Verge 内核未响应，请确认 Clash Verge 已启动。".to_string()),
            ..Default::default()
        };
        if let Ok(mut g) = lock.lock() {
            *g = Some((Instant::now(), res.clone()));
        }
        return res;
    };
    let configs = mihomo_get_json(&ep, &secret, "/configs");
    let mode = configs
        .as_ref()
        .and_then(|c| c.get("mode"))
        .and_then(|m| m.as_str());

    // Only fetch `/rules` (which can be multi-MB!) when needed AND clash-verge.yaml changed.
    let mode_norm = mode.unwrap_or("rule").trim().to_ascii_lowercase();
    let rules_val: Option<Value> = if mode_norm == "direct" || mode_norm == "global" {
        None
    } else {
        let rt_stamp = file_stamp(&dir.join("clash-verge.yaml"));
        let mr_lock = MATCH_RULE_CACHE.get_or_init(|| Mutex::new(None));
        let cached_target = if !force_fresh {
            mr_lock.lock().ok().and_then(|g| {
                g.as_ref()
                    .filter(|(st, _)| *st == rt_stamp)
                    .map(|(_, t)| t.clone())
            })
        } else {
            None
        };
        let target = match cached_target {
            Some(t) => t,
            None => {
                let fetched = mihomo_get_json(&ep, &secret, "/rules")
                    .and_then(|r| {
                        r.get("rules")?
                            .as_array()?
                            .iter()
                            .rev()
                            .find_map(|rule| {
                                let rt = rule.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                if rt.eq_ignore_ascii_case("Match") {
                                    rule.get("proxy").and_then(|v| v.as_str()).map(str::to_string)
                                } else {
                                    None
                                }
                            })
                    });
                if let Ok(mut g) = mr_lock.lock() {
                    *g = Some((rt_stamp, fetched.clone()));
                }
                fetched
            }
        };
        target.map(|t| json!({ "rules": [{ "type": "Match", "proxy": t }] }))
    };

    let res = evaluate_clash_detour_health(mode, &proxies_root, rules_val.as_ref());
    if let Ok(mut g) = lock.lock() {
        *g = Some((Instant::now(), res.clone()));
    }
    res
}

/// Inspect Clash Verge's live mihomo detour chain via local UNIX socket / loopback controller.
pub fn inspect_clash_detour_health() -> crate::models::ClashDetourHealth {
    inspect_clash_detour_health_opt(false)
}

fn refresh_mihomo_group_delays(ep: &MihomoEndpoint, secret: &str, group: &str) {
    let encoded_grp =
        percent_encoding::utf8_percent_encode(group, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    let path = format!(
        "/group/{encoded_grp}/delay?timeout=3500&url=https://www.gstatic.com/generate_204"
    );
    let _ = mihomo_request(ep, secret, "GET", &path, None, Duration::from_secs(7));
}

fn fetch_clash_match_rule_val(
    dir: &Path,
    ep: &MihomoEndpoint,
    secret: &str,
    mode_norm: &str,
    force_fresh: bool,
) -> Option<Value> {
    if mode_norm == "direct" || mode_norm == "global" {
        return None;
    }
    let rt_stamp = file_stamp(&dir.join("clash-verge.yaml"));
    let mr_lock = MATCH_RULE_CACHE.get_or_init(|| Mutex::new(None));
    let cached_target = if !force_fresh {
        mr_lock.lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|(st, _)| *st == rt_stamp)
                .map(|(_, t)| t.clone())
        })
    } else {
        None
    };
    let target = match cached_target {
        Some(t) => t,
        None => {
            let fetched = mihomo_get_json(ep, secret, "/rules").and_then(|r| {
                r.get("rules")?
                    .as_array()?
                    .iter()
                    .rev()
                    .find_map(|rule| {
                        let rt = rule.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if rt.eq_ignore_ascii_case("Match") {
                            rule.get("proxy")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                        } else {
                            None
                        }
                    })
            });
            if let Ok(mut g) = mr_lock.lock() {
                *g = Some((rt_stamp, fetched.clone()));
            }
            fetched
        }
    };
    target.map(|t| json!({ "rules": [{ "type": "Match", "proxy": t }] }))
}

/// Return switchable selector groups along the active detour route (deepest -> outermost)
/// that actually contain at least one alternative relay peer.
fn live_switchable_selector_groups(
    dir: &Path,
    ep: &MihomoEndpoint,
    secret: &str,
    force_fresh_rules: bool,
) -> Vec<(String, String)> {
    let Some(proxies_root) = mihomo_get_json(ep, secret, "/proxies") else {
        return Vec::new();
    };
    let Some(proxies) = proxies_root.get("proxies").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let configs = mihomo_get_json(ep, secret, "/configs");
    let mode_norm = configs
        .as_ref()
        .and_then(|c| c.get("mode"))
        .and_then(|m| m.as_str())
        .unwrap_or("rule")
        .trim()
        .to_ascii_lowercase();
    if mode_norm == "direct" {
        return Vec::new();
    }
    let rules_val = fetch_clash_match_rule_val(dir, ep, secret, &mode_norm, force_fresh_rules);
    let Some(entry_group) = resolve_clash_entry_group(&mode_norm, proxies, rules_val.as_ref())
    else {
        return Vec::new();
    };
    let traced = trace_clash_route_chain(proxies, entry_group);
    if traced.cycle_detected {
        return Vec::new();
    }
    let leaf_name = traced.chain.last().cloned().unwrap_or_default();
    traced
        .selectors
        .into_iter()
        .rev()
        .filter(|(grp, sel)| {
            let cur_sel = if sel.is_empty() {
                leaf_name.as_str()
            } else {
                sel.as_str()
            };
            selector_has_alternative_relay_member(proxies, grp, cur_sel, &leaf_name)
        })
        .collect()
}

/// Refresh delays across switchable selector groups from deepest to outermost (e.g. `TW` then
/// `Proxies`). When `refresh_parent_even_if_found` is false, stops as soon as a refreshed group
/// yields at least one freshly alive candidate; when true, refreshes up to 2 switchable levels
/// so cross-region failover has verified delays ready.
fn refresh_selector_chain_delays(
    dir: &Path,
    ep: &MihomoEndpoint,
    secret: &str,
    refresh_parent_even_if_found: bool,
) -> crate::models::ClashDetourHealth {
    let groups = live_switchable_selector_groups(dir, ep, secret, false);
    let mut refreshed = 0usize;
    let mut latest = inspect_clash_detour_health_opt(true);
    for (grp, _) in groups {
        refresh_mihomo_group_delays(ep, secret, &grp);
        refreshed += 1;
        latest = inspect_clash_detour_health_opt(true);
        let found_in_this_group = latest.selector_group.as_deref() == Some(grp.as_str())
            && latest.recommended_proxy.is_some();
        if !refresh_parent_even_if_found && found_in_this_group {
            break;
        }
        if refreshed >= 2 && latest.recommended_proxy.is_some() {
            break;
        }
    }
    latest
}

fn close_mihomo_connections_using_proxy(
    ep: &MihomoEndpoint,
    secret: &str,
    proxy_name: &str,
) {
    let target = proxy_name.trim();
    if target.is_empty() {
        return;
    }
    let Some(root) = mihomo_get_json(ep, secret, "/connections") else {
        return;
    };
    let Some(conns) = root.get("connections").and_then(|v| v.as_array()) else {
        return;
    };
    for conn in conns {
        let uses_old = conn
            .get("chains")
            .and_then(|v| v.as_array())
            .is_some_and(|chains| chains.iter().any(|c| c.as_str() == Some(target)));
        if !uses_old {
            continue;
        }
        if let Some(id) = conn.get("id").and_then(|v| v.as_str()) {
            let encoded_id =
                percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC)
                    .to_string();
            let path = format!("/connections/{encoded_id}");
            let _ = mihomo_request(ep, secret, "DELETE", &path, None, Duration::from_secs(1));
        }
    }
}

/// Actively force mihomo to test the currently selected detour leaf proxy (and if dead,
/// refresh selector groups from deepest to parent such as `TW` -> `Proxies`) so manual
/// `Selector` groups never get stuck with a stale `alive: true` cache or dead sub-group.
pub fn probe_clash_detour_live() -> crate::models::ClashDetourHealth {
    let initial = inspect_clash_detour_health_opt(true);
    if !initial.clash_running {
        return initial;
    }
    let dir = clash_verge_dir();
    let (Some(ep), secret) = find_mihomo_endpoint_and_secret(&dir, None) else {
        return initial;
    };

    if let Some(ref leaf) = initial.leaf_proxy {
        if !is_non_relay_proxy_name(leaf) {
            let encoded_leaf = percent_encoding::utf8_percent_encode(
                leaf,
                percent_encoding::NON_ALPHANUMERIC,
            )
            .to_string();
            let path = format!(
                "/proxies/{encoded_leaf}/delay?timeout=4000&url=https://www.gstatic.com/generate_204"
            );
            let _ = mihomo_request(&ep, &secret, "GET", &path, None, Duration::from_secs(5));
        }
    }

    let after_leaf = inspect_clash_detour_health_opt(true);
    if !after_leaf.ok {
        return refresh_selector_chain_delays(&dir, &ep, &secret, false);
    }
    after_leaf
}

/// Probe Clash detour live and build a ranked multi-level list of healthy alternative nodes across
/// the active selector chain (e.g. `TW` -> `Proxies`) for immediate automatic failover.
/// When `refresh_group_delays_if_ok` is true, selector group delays are refreshed even if the
/// current Clash leaf still answers `gstatic.com` (handles airport nodes that allow gstatic yet
/// block/drop residential proxy handshakes).
pub fn prepare_clash_detour_failover(
    refresh_group_delays_if_ok: bool,
) -> (crate::models::ClashDetourHealth, Option<ClashFailoverPlan>) {
    let health = probe_clash_detour_live();
    if !health.clash_running {
        return (health, None);
    }
    let dir = clash_verge_dir();
    let (Some(ep), secret) = find_mihomo_endpoint_and_secret(&dir, None) else {
        return (health, None);
    };
    if refresh_group_delays_if_ok {
        let _ = refresh_selector_chain_delays(&dir, &ep, &secret, true);
    }
    let Some(proxies_root) = mihomo_get_json(&ep, &secret, "/proxies") else {
        return (health, None);
    };
    let configs = mihomo_get_json(&ep, &secret, "/configs");
    let mode = configs
        .as_ref()
        .and_then(|c| c.get("mode"))
        .and_then(|m| m.as_str());
    let mode_norm = mode.unwrap_or("rule").trim().to_ascii_lowercase();
    let rules_val = fetch_clash_match_rule_val(&dir, &ep, &secret, &mode_norm, true);

    let plan = collect_clash_detour_failover_plan(mode, &proxies_root, rules_val.as_ref());
    let latest_health = plan
        .as_ref()
        .map(|p| p.health.clone())
        .unwrap_or(health);
    (latest_health, plan)
}

/// Select `target` in Clash Verge's `group` via mihomo `PUT /proxies/{group}`, drop any stale
/// connections still pinned to `close_stale_proxy`, and return the refreshed detour health.
pub fn select_clash_group_proxy(
    group: &str,
    target: &str,
    close_stale_proxy: Option<&str>,
) -> Result<crate::models::ClashDetourHealth, String> {
    let dir = clash_verge_dir();
    let (Some(ep), secret) = find_mihomo_endpoint_and_secret(&dir, None) else {
        return Err("未找到 Clash Verge 控制接口".to_string());
    };

    let encoded_group =
        percent_encoding::utf8_percent_encode(group, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    let body = json!({ "name": target }).to_string();
    let path = format!("/proxies/{encoded_group}");
    let (code, _) = mihomo_request(
        &ep,
        &secret,
        "PUT",
        &path,
        Some(body.as_bytes()),
        Duration::from_secs(2),
    )
    .ok_or_else(|| "调用 Clash 控制接口失败".to_string())?;
    if !(200..300).contains(&code) {
        return Err(format!(
            "切换 Clash 代理组「{group}」到「{target}」失败（HTTP {code}）"
        ));
    }

    if let Some(old) = close_stale_proxy {
        if old != target {
            close_mihomo_connections_using_proxy(&ep, &secret, old);
        }
    }

    invalidate_clash_detour_health_cache();
    Ok(inspect_clash_detour_health_opt(true))
}

fn find_selector_owning_proxy(
    dir: &Path,
    ep: &MihomoEndpoint,
    secret: &str,
    target: &str,
) -> Option<String> {
    let proxies_root = mihomo_get_json(ep, secret, "/proxies")?;
    let proxies = proxies_root.get("proxies").and_then(|v| v.as_object())?;
    let configs = mihomo_get_json(ep, secret, "/configs");
    let mode_norm = configs
        .as_ref()
        .and_then(|c| c.get("mode"))
        .and_then(|m| m.as_str())
        .unwrap_or("rule")
        .trim()
        .to_ascii_lowercase();
    if mode_norm == "direct" {
        return None;
    }
    let rules_val = fetch_clash_match_rule_val(dir, ep, secret, &mode_norm, false);
    let entry_group = resolve_clash_entry_group(&mode_norm, proxies, rules_val.as_ref())?;
    let traced = trace_clash_route_chain(proxies, entry_group);
    if traced.cycle_detected {
        return None;
    }
    for (grp, _) in traced.selectors.into_iter().rev() {
        let contains = proxies
            .get(&grp)
            .and_then(|g| g.get("all"))
            .and_then(|a| a.as_array())
            .is_some_and(|arr| arr.iter().any(|m| m.as_str() == Some(target)));
        if contains {
            return Some(grp);
        }
    }
    None
}

/// Switch Clash Verge's detour selector group (deepest group first, escalating to parent groups
/// such as `TW` -> `Proxies`) to a healthy alive node via mihomo API.
pub fn switch_clash_detour_to_healthy_node(
    preferred_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    let health = inspect_clash_detour_health_opt(true);
    if !health.clash_running {
        return Err(health
            .detail
            .unwrap_or_else(|| "未检测到正在运行的 Clash Verge 内核".to_string()));
    }
    if health.mode.as_deref() == Some("direct") {
        return Err(health.detail.unwrap_or_else(|| {
            "Clash 当前处于 Direct（直连）模式，请先在 Clash Verge 切回「规则 (Rule)」模式。"
                .to_string()
        }));
    }

    let old_leaf = health.leaf_proxy.clone().unwrap_or_default();
    let pref = preferred_proxy
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != old_leaf.as_str());

    if let Some(target) = pref {
        let dir = clash_verge_dir();
        let owning_group = find_mihomo_endpoint_and_secret(&dir, None)
            .0
            .and_then(|ep| {
                let (_, secret) = find_mihomo_endpoint_and_secret(&dir, None);
                find_selector_owning_proxy(&dir, &ep, &secret, target)
            })
            .or_else(|| health.selector_group.clone());
        if let Some(group) = owning_group {
            if let Ok(after) = select_clash_group_proxy(&group, target, Some(&old_leaf)) {
                if after.ok {
                    return Ok(ActionFeedback {
                        ok: true,
                        message: format!("已将 Clash 跳板切换至健康节点「{target}」"),
                        detail: Some(format!(
                            "代理组 {}：{} → {}（当前路径：{}）",
                            group,
                            if old_leaf.is_empty() { "原节点" } else { &old_leaf },
                            target,
                            after.route_chain.as_deref().unwrap_or(target),
                        )),
                    });
                }
            }
        }
    }

    // Live multi-level probe across the selector chain (e.g. `TW` -> `Proxies`) and pick the
    // fastest verified healthy node.
    let (live_health, plan_opt) = prepare_clash_detour_failover(true);
    let plan = plan_opt.ok_or_else(|| {
        live_health.detail.unwrap_or_else(|| {
            "未能识别 Clash 可切换代理组，请在 Clash Verge 中手动切换可用节点。".to_string()
        })
    })?;
    let plan_old_leaf = if plan.original_leaf.is_empty() {
        plan.original_selection.clone()
    } else {
        plan.original_leaf.clone()
    };

    for step in plan.pick_steps_for_failover(5, 2) {
        if let Ok(after) = select_clash_group_proxy(
            &step.selector_group,
            &step.proxy_name,
            Some(&plan_old_leaf),
        ) {
            if after.ok {
                let lat = step
                    .delay_ms
                    .filter(|&d| d > 0)
                    .map(|d| format!("（{d}ms）"))
                    .unwrap_or_default();
                return Ok(ActionFeedback {
                    ok: true,
                    message: format!("已将 Clash 跳板切换至健康节点「{}」{}", step.proxy_name, lat),
                    detail: Some(format!(
                        "代理组 {}：{} → {}（当前路径：{}）",
                        step.selector_group,
                        if plan_old_leaf.is_empty() {
                            "原节点"
                        } else {
                            &plan_old_leaf
                        },
                        step.proxy_name,
                        after.route_chain.as_deref().unwrap_or(&step.proxy_name),
                    )),
                });
            }
        }
    }

    Err(format!(
        "已检测 Clash 代理链（{}），暂未找到可用节点，请检查 Clash 订阅是否过期或更新订阅后重试。",
        live_health
            .route_chain
            .as_deref()
            .unwrap_or(&plan.selector_group)
    ))
}

// ============================================================================
// Auto-Discovery of Existing Local Antigravity Logins & Legacy Clash Verge Config
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct ParsedClashProxy {
    pub name: String,
    pub proxy_type: String,
    pub server: String,
    pub port: u16,
    pub uuid: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub alter_id: u32,
    pub cipher: Option<String>,
    pub tls: bool,
    pub servername: Option<String>,
    pub network: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub grpc_service_name: Option<String>,
    pub flow: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub client_fingerprint: Option<String>,
    pub dialer_proxy: Option<String>,
}

fn unquote_yaml_val(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse Clash / mihomo YAML proxy entries (`- name: ...`) without external YAML crates.
/// Supports both top-level `proxies:` lists and Clash Verge override files (`prepend:` / `append:`).
pub fn parse_clash_yaml_proxies(yaml: &str) -> Vec<ParsedClashProxy> {
    let mut out = Vec::new();
    let mut cur: Option<ParsedClashProxy> = None;
    // Stack of (section_name, key_indent) so 0-space, 2-space, and 4-space YAML all unwind cleanly
    let mut sub_stack: Vec<(&'static str, usize)> = Vec::new();

    let flush = |cur: &mut Option<ParsedClashProxy>, out: &mut Vec<ParsedClashProxy>| {
        if let Some(p) = cur.take() {
            if !p.name.is_empty() && !p.proxy_type.is_empty() && !p.server.is_empty() && p.port > 0
            {
                out.push(p);
            }
        }
    };

    for raw in yaml.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Top-level key (no leading spaces) like `proxy-groups:` or `rules:` ends current item
        if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.starts_with('-') {
            flush(&mut cur, &mut out);
            sub_stack.clear();
            continue;
        }

        // New list item `- name: ...`
        if let Some(rest) = trimmed.strip_prefix("- ") {
            let rest = rest.trim();
            if let Some(val) = rest.strip_prefix("name:") {
                flush(&mut cur, &mut out);
                sub_stack.clear();
                let mut p = ParsedClashProxy::default();
                p.name = unquote_yaml_val(val);
                p.network = "tcp".to_string();
                cur = Some(p);
                continue;
            }
            // Another list item that isn't a proxy dict (e.g. a string rule or group member)
            flush(&mut cur, &mut out);
            sub_stack.clear();
            continue;
        }

        let Some(ref mut p) = cur else {
            continue;
        };

        let indent = line.len() - line.trim_start().len();
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k_raw.trim();
        let val = unquote_yaml_val(v_raw);

        while sub_stack.last().map(|(_, parent_ind)| indent <= *parent_ind).unwrap_or(false) {
            sub_stack.pop();
        }

        match sub_stack.last().map(|(s, _)| *s) {
            Some("ws-opts") => {
                if key == "path" && !val.is_empty() {
                    p.ws_path = Some(val);
                } else if key == "headers" {
                    sub_stack.push(("ws-headers", indent));
                }
                continue;
            }
            Some("ws-headers") => {
                if key.eq_ignore_ascii_case("host") && !val.is_empty() {
                    p.ws_host = Some(val);
                }
                continue;
            }
            Some("grpc-opts") => {
                if key == "grpc-service-name" && !val.is_empty() {
                    p.grpc_service_name = Some(val);
                }
                continue;
            }
            Some("reality-opts") => {
                if key == "public-key" && !val.is_empty() {
                    p.reality_public_key = Some(val);
                } else if key == "short-id" && !val.is_empty() {
                    p.reality_short_id = Some(val);
                }
                continue;
            }
            _ => {}
        }

        match key {
            "type" => p.proxy_type = val.to_ascii_lowercase(),
            "server" => p.server = val,
            "port" => p.port = val.parse::<u16>().unwrap_or(0),
            "uuid" if !val.is_empty() => p.uuid = Some(val),
            "username" if !val.is_empty() => p.username = Some(val),
            "password" if !val.is_empty() => p.password = Some(val),
            "alterId" | "alter_id" => p.alter_id = val.parse::<u32>().unwrap_or(0),
            "cipher" if !val.is_empty() => p.cipher = Some(val),
            "tls" => p.tls = val.eq_ignore_ascii_case("true"),
            "servername" | "sni" if !val.is_empty() => p.servername = Some(val),
            "network" if !val.is_empty() => p.network = val.to_ascii_lowercase(),
            "flow" if !val.is_empty() => p.flow = Some(val),
            "client-fingerprint" if !val.is_empty() => p.client_fingerprint = Some(val),
            "dialer-proxy" if !val.is_empty() => p.dialer_proxy = Some(val),
            "ws-opts" => sub_stack.push(("ws-opts", indent)),
            "grpc-opts" => sub_stack.push(("grpc-opts", indent)),
            "reality-opts" => sub_stack.push(("reality-opts", indent)),
            _ => {}
        }
    }
    flush(&mut cur, &mut out);
    out
}

#[derive(Debug, Default, Clone)]
struct ClashCurrentOverridePaths {
    proxies_file: Option<PathBuf>,
    groups_file: Option<PathBuf>,
    rules_file: Option<PathBuf>,
}

/// Locate the active Clash Verge subscription's per-profile override files (`proxies` / `groups` / `rules`)
/// by reading `profiles.yaml` (parsed filenames cached by `profiles.yaml` FileStamp; file existence verified live).
fn parse_clash_current_override_paths(dir: &Path) -> ClashCurrentOverridePaths {
    type CachedNames = (Option<String>, Option<String>, Option<String>);
    static CACHE: OnceLock<Mutex<Option<(PathBuf, Option<sys_fast::FileStamp>, CachedNames)>>> =
        OnceLock::new();
    let profiles_yaml = dir.join("profiles.yaml");
    let stamp = sys_fast::file_stamp(&profiles_yaml);
    let cache = CACHE.get_or_init(|| Mutex::new(None));

    let profiles_dir = dir.join("profiles");
    let safe_join = |fname: Option<&str>| -> Option<PathBuf> {
        let fname = fname?;
        if fname.is_empty() || fname.contains('/') || fname.contains("..") {
            return None;
        }
        let p = profiles_dir.join(fname);
        p.is_file().then_some(p)
    };

    if let Ok(guard) = cache.lock() {
        if let Some((ref cached_dir, cached_stamp, (ref pf, ref gf, ref rf))) = *guard {
            if cached_dir == dir && cached_stamp == stamp {
                return ClashCurrentOverridePaths {
                    proxies_file: safe_join(pf.as_deref()),
                    groups_file: safe_join(gf.as_deref()),
                    rules_file: safe_join(rf.as_deref()),
                };
            }
        }
    }

    let mut names: CachedNames = (None, None, None);
    if let Ok(raw) = fs::read_to_string(&profiles_yaml) {
        if let Some(cur_uid) = parse_yaml_top_scalar(&raw, "current") {
            #[derive(Default)]
            struct Item {
                uid: String,
                file: String,
                opt_proxies: String,
                opt_groups: String,
                opt_rules: String,
            }
            let mut items: Vec<Item> = Vec::new();
            let mut cur: Option<Item> = None;
            let mut item_indent: usize = 0;
            let mut option_indent: Option<usize> = None;

            for raw_line in raw.lines() {
                let line = raw_line.trim_end_matches('\r');
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let indent = line.len() - line.trim_start().len();

                if let Some(rest) = trimmed.strip_prefix("- ") {
                    if let Some(it) = cur.take() {
                        items.push(it);
                    }
                    item_indent = indent;
                    option_indent = None;
                    let mut it = Item::default();
                    if let Some(v) = rest.trim().strip_prefix("uid:") {
                        it.uid = unquote_yaml_val(v);
                    } else if let Some(v) = rest.trim().strip_prefix("file:") {
                        it.file = unquote_yaml_val(v);
                    }
                    cur = Some(it);
                    continue;
                }
                let Some(ref mut it) = cur else {
                    continue;
                };
                if indent <= item_indent {
                    if let Some(done) = cur.take() {
                        items.push(done);
                    }
                    option_indent = None;
                    continue;
                }
                if let Some(opt_ind) = option_indent {
                    if indent > opt_ind {
                        if let Some(v) = trimmed.strip_prefix("proxies:") {
                            it.opt_proxies = unquote_yaml_val(v);
                        } else if let Some(v) = trimmed.strip_prefix("groups:") {
                            it.opt_groups = unquote_yaml_val(v);
                        } else if let Some(v) = trimmed.strip_prefix("rules:") {
                            it.opt_rules = unquote_yaml_val(v);
                        }
                        continue;
                    } else {
                        option_indent = None;
                    }
                }
                if trimmed == "option:" {
                    option_indent = Some(indent);
                } else if let Some(v) = trimmed.strip_prefix("uid:") {
                    it.uid = unquote_yaml_val(v);
                } else if let Some(v) = trimmed.strip_prefix("file:") {
                    it.file = unquote_yaml_val(v);
                }
            }
            if let Some(it) = cur.take() {
                items.push(it);
            }

            let uid_to_file: HashMap<String, String> = items
                .iter()
                .filter(|i| !i.uid.is_empty() && !i.file.is_empty())
                .map(|i| (i.uid.clone(), i.file.clone()))
                .collect();

            if let Some(active) = items.iter().find(|i| i.uid == cur_uid) {
                names.0 = uid_to_file.get(&active.opt_proxies).cloned();
                names.1 = uid_to_file.get(&active.opt_groups).cloned();
                names.2 = uid_to_file.get(&active.opt_rules).cloned();
            }
        }
    }

    if let Ok(mut guard) = cache.lock() {
        *guard = Some((dir.to_path_buf(), stamp, names.clone()));
    }
    ClashCurrentOverridePaths {
        proxies_file: safe_join(names.0.as_deref()),
        groups_file: safe_join(names.1.as_deref()),
        rules_file: safe_join(names.2.as_deref()),
    }
}

/// Extract member proxy names of the `Antigravity` proxy group from a Clash YAML file.
fn parse_antigravity_group_members_from_yaml(yaml: &str) -> Vec<String> {
    let mut members = Vec::new();
    let mut in_ag_group = false;
    let mut in_proxies_list = false;

    for raw in yaml.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            let name = unquote_yaml_val(rest);
            if name == AG_GROUP_NAME {
                in_ag_group = true;
                in_proxies_list = false;
                continue;
            } else if in_ag_group {
                break;
            }
        }
        if !in_ag_group {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.starts_with('-') {
            break;
        }
        if trimmed == "proxies:" {
            in_proxies_list = true;
            continue;
        }
        if in_proxies_list {
            if let Some(item) = trimmed.strip_prefix("- ") {
                let m = unquote_yaml_val(item);
                if !m.is_empty() {
                    members.push(m);
                }
            } else if trimmed.contains(':') {
                in_proxies_list = false;
            }
        }
    }
    members
}

/// Extract Antigravity/agy process rules from Clash override `rules` YAML (`prepend:`/`append:`) or runtime YAML.
fn extract_antigravity_rules_from_yaml(yaml: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for raw in yaml.lines() {
        let trimmed = raw.trim();
        let Some(item) = trimmed.strip_prefix("- ") else {
            continue;
        };
        let val = unquote_yaml_val(item);
        let lower = val.to_ascii_lowercase();
        if (lower.starts_with("process-name,") || lower.starts_with("process-path-regex,"))
            && (lower.contains("antigravity") || lower.contains(",agy,"))
        {
            if !rules.contains(&val) {
                rules.push(val);
            }
        }
    }
    rules
}

fn clash_type_to_protocol(typ: &str) -> Option<Protocol> {
    match typ.to_ascii_lowercase().as_str() {
        "vmess" => Some(Protocol::Vmess),
        "vless" => Some(Protocol::Vless),
        "socks5" | "socks" => Some(Protocol::Socks),
        "http" => Some(Protocol::Http),
        _ => None,
    }
}

fn match_clash_proxy_to_hub_node<'a>(
    cp: &ParsedClashProxy,
    nodes: &'a [ProxyNode],
) -> Option<&'a ProxyNode> {
    let proto = clash_type_to_protocol(&cp.proxy_type)?;
    let cp_server = cp
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();

    // First pass: exact (protocol, server, port) + matching uuid/username when available
    for n in nodes {
        if n.protocol != proto || n.server_port != cp.port {
            continue;
        }
        let n_server = n
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if n_server != cp_server {
            continue;
        }
        let n_cred = n
            .outbound_json
            .get("uuid")
            .and_then(|v| v.as_str())
            .or_else(|| n.outbound_json.get("username").and_then(|v| v.as_str()));
        let cp_cred = cp.uuid.as_deref().or(cp.username.as_deref());
        if let (Some(a), Some(b)) = (n_cred, cp_cred) {
            if a.eq_ignore_ascii_case(b) {
                return Some(n);
            }
        }
    }

    // Second pass: exact (protocol, server, port)
    nodes.iter().find(|n| {
        n.protocol == proto
            && n.server_port == cp.port
            && n.server
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .eq_ignore_ascii_case(&cp_server)
    })
}

/// Convert a Clash YAML proxy definition (`vmess`/`vless`/`socks5`/`http`) into a fail-closed Hub `ProxyNode`.
pub fn clash_proxy_to_hub_node(
    cp: &ParsedClashProxy,
    default_clash_port: u16,
) -> Result<ProxyNode, String> {
    let proto = clash_type_to_protocol(&cp.proxy_type)
        .ok_or_else(|| format!("暂不支持从 Clash 导入协议类型: {}", cp.proxy_type))?;
    let server = cp
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if server.is_empty() || crate::parser::is_private_or_local_host(&server) {
        return Err(format!("拒绝内网或无效服务器地址: {server}"));
    }
    if crate::parser::is_anthropic_host(&server) {
        return Err(format!("拒绝指向 Anthropic 域名的节点: {server}"));
    }
    if cp.port == 0 {
        return Err("节点端口不能为 0".into());
    }

    let detour_enabled = cp.dialer_proxy.is_some();
    let detour_port = if default_clash_port > 0 {
        default_clash_port
    } else {
        7897
    };

    let mut outbound = serde_json::Map::new();
    outbound.insert("tag".into(), json!("upstream"));
    outbound.insert("server".into(), json!(server));
    outbound.insert("server_port".into(), json!(cp.port));

    match proto {
        Protocol::Vmess => {
            let uuid = cp
                .uuid
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("VMess 节点「{}」缺少 uuid", cp.name))?;
            let sec = cp
                .cipher
                .as_deref()
                .unwrap_or("auto")
                .trim()
                .to_ascii_lowercase();
            if !cp.tls && (sec == "none" || sec == "zero") {
                return Err(format!("VMess 节点「{}」为明文配置，已拒绝导入", cp.name));
            }
            outbound.insert("type".into(), json!("vmess"));
            outbound.insert("uuid".into(), json!(uuid));
            outbound.insert("security".into(), json!(sec));
            outbound.insert("alter_id".into(), json!(cp.alter_id));
            if cp.tls {
                let sni = cp.servername.as_deref().unwrap_or(&server);
                outbound.insert(
                    "tls".into(),
                    json!({ "enabled": true, "server_name": sni }),
                );
            }
            if cp.network == "ws" {
                let mut tr = serde_json::Map::new();
                tr.insert("type".into(), json!("ws"));
                tr.insert("path".into(), json!(cp.ws_path.as_deref().unwrap_or("/")));
                if let Some(ref h) = cp.ws_host {
                    tr.insert("headers".into(), json!({ "Host": h }));
                }
                outbound.insert("transport".into(), Value::Object(tr));
            } else if cp.network == "grpc" {
                outbound.insert(
                    "transport".into(),
                    json!({
                        "type": "grpc",
                        "service_name": cp.grpc_service_name.as_deref().unwrap_or("")
                    }),
                );
            }
        }
        Protocol::Vless => {
            let uuid = cp
                .uuid
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("VLESS 节点「{}」缺少 uuid", cp.name))?;
            if !cp.tls && cp.reality_public_key.is_none() {
                return Err(format!("VLESS 节点「{}」未启用 TLS/REALITY，已拒绝导入", cp.name));
            }
            outbound.insert("type".into(), json!("vless"));
            outbound.insert("uuid".into(), json!(uuid));
            outbound.insert("network".into(), json!("tcp"));
            if let Some(ref flow) = cp.flow {
                outbound.insert("flow".into(), json!(flow));
            }
            let sni = cp.servername.as_deref().unwrap_or(&server);
            let fp = cp.client_fingerprint.as_deref().unwrap_or("chrome");
            let mut tls_obj = serde_json::Map::new();
            tls_obj.insert("enabled".into(), json!(true));
            tls_obj.insert("server_name".into(), json!(sni));
            tls_obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            if let Some(ref pbk) = cp.reality_public_key {
                tls_obj.insert(
                    "reality".into(),
                    json!({
                        "enabled": true,
                        "public_key": pbk,
                        "short_id": cp.reality_short_id.as_deref().unwrap_or("")
                    }),
                );
            }
            outbound.insert("tls".into(), Value::Object(tls_obj));
            if cp.network == "ws" {
                let mut tr = serde_json::Map::new();
                tr.insert("type".into(), json!("ws"));
                tr.insert("path".into(), json!(cp.ws_path.as_deref().unwrap_or("/")));
                if let Some(ref h) = cp.ws_host {
                    tr.insert("headers".into(), json!({ "Host": h }));
                }
                outbound.insert("transport".into(), Value::Object(tr));
            } else if cp.network == "grpc" {
                outbound.insert(
                    "transport".into(),
                    json!({
                        "type": "grpc",
                        "service_name": cp.grpc_service_name.as_deref().unwrap_or("")
                    }),
                );
            }
        }
        Protocol::Socks => {
            outbound.insert("type".into(), json!("socks"));
            outbound.insert("version".into(), json!("5"));
            if let Some(ref u) = cp.username {
                outbound.insert("username".into(), json!(u));
            }
            if let Some(ref p) = cp.password {
                outbound.insert("password".into(), json!(p));
            }
            // Residential SOCKS5 without TLS requires Clash detour so creds never go cleartext directly
            return Ok(ProxyNode {
                id: Uuid::new_v4().to_string(),
                name: cp.name.clone(),
                protocol: Protocol::Socks,
                server,
                server_port: cp.port,
                raw_link: String::new(),
                outbound_json: Value::Object(outbound),
                detour_enabled: true,
                detour_host: "127.0.0.1".to_string(),
                detour_port,
                local_socks_enabled: false,
                local_socks_port: None,
                last_probe: None,
                created_at: Utc::now().to_rfc3339(),
                updated_at: None,
            });
        }
        Protocol::Http => {
            outbound.insert("type".into(), json!("http"));
            if let Some(ref u) = cp.username {
                outbound.insert("username".into(), json!(u));
            }
            if let Some(ref p) = cp.password {
                outbound.insert("password".into(), json!(p));
            }
            if cp.tls {
                outbound.insert("tls".into(), json!({ "enabled": true, "server_name": server }));
            }
            return Ok(ProxyNode {
                id: Uuid::new_v4().to_string(),
                name: cp.name.clone(),
                protocol: Protocol::Http,
                server,
                server_port: cp.port,
                raw_link: String::new(),
                outbound_json: Value::Object(outbound),
                detour_enabled: detour_enabled || !cp.tls,
                detour_host: "127.0.0.1".to_string(),
                detour_port,
                local_socks_enabled: false,
                local_socks_port: None,
                last_probe: None,
                created_at: Utc::now().to_rfc3339(),
                updated_at: None,
            });
        }
    }

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name: cp.name.clone(),
        protocol: proto,
        server,
        server_port: cp.port,
        raw_link: String::new(),
        outbound_json: Value::Object(outbound),
        detour_enabled,
        detour_host: "127.0.0.1".to_string(),
        detour_port,
        local_socks_enabled: false,
        local_socks_port: None,
        last_probe: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: None,
    })
}

#[derive(Clone)]
struct CachedAgRawLogins {
    stamps: [Option<FileStamp>; 5],
    cli_model: Option<String>,
    records: Vec<(String, Vec<String>, Option<String>)>,
}

/// Read-only discovery of all locally logged-in Antigravity / Gemini accounts on this Mac.
/// NEVER returns or logs OAuth tokens — only masked email, deterministic hash, source labels & model.
pub fn discover_local_antigravity_logins(state: &AppState) -> Vec<DiscoveredAntigravityLogin> {
    let home = home_dir();
    let settings_path = home.join(".gemini").join("antigravity-cli").join("settings.json");
    let cli_tok = home
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token");
    let desktop_storage = home
        .join("Library")
        .join("Application Support")
        .join("Antigravity")
        .join("app_storage.json");
    let magpie_logins = magpie_config_dir().join("logins.json");
    let gemini_accounts = home.join(".gemini").join("google_accounts.json");

    let stamps = [
        file_stamp(&settings_path),
        file_stamp(&cli_tok),
        file_stamp(&desktop_storage),
        file_stamp(&magpie_logins),
        file_stamp(&gemini_accounts),
    ];

    static LOGIN_CACHE: OnceLock<Mutex<Option<CachedAgRawLogins>>> = OnceLock::new();
    let lock = LOGIN_CACHE.get_or_init(|| Mutex::new(None));
    let cached = lock
        .lock()
        .ok()
        .and_then(|g| g.as_ref().filter(|c| c.stamps == stamps).cloned());

    let raw_data = if let Some(hit) = cached {
        hit
    } else {
        let cli_model = fs::read_to_string(&settings_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| {
                v.get("model")
                    .and_then(|m| m.as_str())
                    .map(|s| s.trim().to_string())
            })
            .filter(|s| !s.is_empty());

        struct AccRecord {
            email: String,
            sources: Vec<String>,
            auth_method: Option<String>,
        }
        let mut by_email: HashMap<String, AccRecord> = HashMap::new();
        let mut order: Vec<String> = Vec::new();

        let mut add = |raw_email: &str, source: &str, auth_method: Option<String>| {
            let email = raw_email.trim().to_ascii_lowercase();
            if email.is_empty() || !email.contains('@') || email.len() > 160 {
                return;
            }
            let rec = by_email.entry(email.clone()).or_insert_with(|| {
                order.push(email.clone());
                AccRecord {
                    email: email.clone(),
                    sources: Vec::new(),
                    auth_method: None,
                }
            });
            if !rec.sources.iter().any(|s| s == source) {
                rec.sources.push(source.to_string());
            }
            if rec.auth_method.is_none() {
                rec.auth_method = auth_method;
            }
        };

        // 1. ~/.gemini/antigravity-cli/antigravity-oauth-token (id_token_email + auth_method ONLY)
        if let Ok(raw) = fs::read_to_string(&cli_tok) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                let auth_method = v
                    .get("auth_method")
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if let Some(em) = v.get("id_token_email").and_then(|x| x.as_str()) {
                    add(em, "agy CLI", auth_method);
                }
            }
        }

        // 2. ~/Library/Application Support/Antigravity/app_storage.json
        if let Ok(raw) = fs::read_to_string(&desktop_storage) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(em) = v
                    .get("agy.onboarding.lastLoginUsername")
                    .and_then(|x| x.as_str())
                {
                    add(em, "Antigravity Desktop", None);
                }
            }
        }

        // 3. ~/.config/magpie/logins.json (plugin:agy-cli / antigravity / gemini)
        if let Ok(raw) = fs::read_to_string(&magpie_logins) {
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
                for it in items {
                    let agent = it
                        .get("agent")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if agent.contains("agy") || agent.contains("antigravity") || agent == "gemini" {
                        if let Some(u) = it.get("user").and_then(|x| x.as_str()) {
                            add(u, "Magpie", None);
                        }
                    }
                }
            }
        }

        // 4. ~/.gemini/google_accounts.json (Gemini CLI standard account registry if present)
        if let Ok(raw) = fs::read_to_string(&gemini_accounts) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(active) = v.get("active").and_then(|x| x.as_str()) {
                    add(active, "Gemini CLI", None);
                }
            }
        }

        let records: Vec<(String, Vec<String>, Option<String>)> = order
            .into_iter()
            .filter_map(|em| by_email.remove(&em))
            .map(|r| (r.email, r.sources, r.auth_method))
            .collect();
        let computed = CachedAgRawLogins {
            stamps,
            cli_model,
            records,
        };
        if let Ok(mut g) = lock.lock() {
            *g = Some(computed.clone());
        }
        computed
    };

    let ag_accounts: Vec<&ServiceAccount> = state
        .service_accounts
        .iter()
        .filter(|a| a.provider == ServiceProvider::Antigravity)
        .collect();

    raw_data
        .records
        .into_iter()
        .map(|(email, sources, auth_method)| {
            let hash = magpie_claude_dir_hash(&email);
            let masked = mask_email(&email);
            let matched_account_id = ag_accounts
                .iter()
                .find(|a| {
                    a.email_hash.as_deref() == Some(hash.as_str())
                        || a.email_masked.as_deref() == Some(masked.as_str())
                        || a.note
                            .as_deref()
                            .map(|n| {
                                let nl = n.to_ascii_lowercase();
                                nl.contains(&email) || nl.contains(&masked.to_ascii_lowercase())
                            })
                            .unwrap_or(false)
                })
                .map(|a| a.id.clone());

            DiscoveredAntigravityLogin {
                email_masked: masked,
                email_hash: hash,
                sources,
                auth_method,
                cli_model: raw_data.cli_model.clone(),
                matched_account_id,
            }
        })
        .collect()
}

fn collect_clash_antigravity_proxies(
    dir: &Path,
    runtime_yaml: Option<&str>,
    mihomo_group_all: &[String],
) -> (Vec<ParsedClashProxy>, Vec<String>, Vec<String>) {
    let overrides = parse_clash_current_override_paths(dir);

    let mut group_members: Vec<String> = mihomo_group_all.to_vec();
    if let Some(ref gp) = overrides.groups_file {
        if let Ok(gy) = fs::read_to_string(gp) {
            for m in parse_antigravity_group_members_from_yaml(&gy) {
                if !group_members.contains(&m) {
                    group_members.push(m);
                }
            }
        }
    }
    if let Some(ry) = runtime_yaml {
        for m in parse_antigravity_group_members_from_yaml(ry) {
            if !group_members.contains(&m) {
                group_members.push(m);
            }
        }
    }

    let mut parsed_proxies: Vec<ParsedClashProxy> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut ingest = |yaml: &str| {
        for p in parse_clash_yaml_proxies(yaml) {
            if p.name == AG_PROXY_NAME {
                continue;
            }
            let in_group = group_members.iter().any(|m| m == &p.name);
            let name_matches = p.name.to_ascii_lowercase().contains("antigravity");
            if (in_group || name_matches) && seen_names.insert(p.name.clone()) {
                parsed_proxies.push(p);
            }
        }
    };

    if let Some(ref pp) = overrides.proxies_file {
        if let Ok(py) = fs::read_to_string(pp) {
            ingest(&py);
        }
    }
    if let Some(ry) = runtime_yaml {
        ingest(ry);
    }

    let mut rules: Vec<String> = Vec::new();
    if let Some(ref rp) = overrides.rules_file {
        if let Ok(ry) = fs::read_to_string(rp) {
            for r in extract_antigravity_rules_from_yaml(&ry) {
                if !rules.contains(&r) {
                    rules.push(r);
                }
            }
        }
    }
    if let Some(ry) = runtime_yaml {
        for r in extract_antigravity_rules_from_yaml(ry) {
            if !rules.contains(&r) {
                rules.push(r);
            }
        }
    }

    (parsed_proxies, group_members, rules)
}

fn detect_switch_antigravity_script() -> bool {
    let candidates = [
        home_dir().join(".local").join("bin").join("switch-antigravity"),
        PathBuf::from("/opt/homebrew/bin/switch-antigravity"),
        PathBuf::from("/usr/local/bin/switch-antigravity"),
    ];
    candidates.iter().any(|p| p.is_file())
}

pub fn discover_existing_antigravity(
    state: &AppState,
    dir: &Path,
    runtime_yaml: Option<&str>,
    mihomo_group_now: Option<&str>,
    mihomo_group_all: &[String],
) -> ExistingAntigravityDiscovery {
    let (parsed_proxies, group_members, existing_clash_rules) =
        if dir.join("profiles.yaml").is_file() {
            collect_clash_antigravity_proxies(dir, runtime_yaml, mihomo_group_all)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
    build_existing_antigravity_discovery_from_parts(
        state,
        &parsed_proxies,
        &group_members,
        &existing_clash_rules,
        mihomo_group_now,
    )
}

fn build_existing_antigravity_discovery_from_parts(
    state: &AppState,
    parsed_proxies: &[ParsedClashProxy],
    group_members: &[String],
    existing_clash_rules: &[String],
    mihomo_group_now: Option<&str>,
) -> ExistingAntigravityDiscovery {
    let logins = discover_local_antigravity_logins(state);
    let switch_script_detected = detect_switch_antigravity_script();
    let existing_clash_rules = existing_clash_rules.to_vec();

    // Determine currently active legacy Clash selection (ignoring our own Antigravity-Hub, DIRECT, REJECT)
    let legacy_clash_current_proxy = mihomo_group_now
        .filter(|n| !n.is_empty() && *n != AG_PROXY_NAME && *n != "DIRECT" && *n != "REJECT")
        .map(|s| s.to_string())
        .or_else(|| {
            group_members
                .iter()
                .find(|n| {
                    let s = n.as_str();
                    s != AG_PROXY_NAME && s != "DIRECT" && s != "REJECT"
                })
                .cloned()
        });

    let mut clash_proxies: Vec<DiscoveredClashAgProxy> = Vec::new();
    let mut unimported_clash_node_count = 0usize;
    let mut current_matched_hub_node_id: Option<String> = None;
    let mut current_matched_hub_node_name: Option<String> = None;
    let mut current_matched_exit_ip: Option<String> = None;
    let mut current_clash_dialer_proxy: Option<String> = None;

    for cp in parsed_proxies {
        let matched = match_clash_proxy_to_hub_node(cp, &state.nodes);
        if matched.is_none() {
            unimported_clash_node_count += 1;
        }
        let is_cur = legacy_clash_current_proxy
            .as_deref()
            .map(|c| c == cp.name.as_str())
            .unwrap_or(false);
        if is_cur {
            current_clash_dialer_proxy = cp.dialer_proxy.clone();
            if let Some(n) = matched {
                current_matched_hub_node_id = Some(n.id.clone());
                current_matched_hub_node_name = Some(n.name.clone());
                current_matched_exit_ip = n.last_probe.as_ref().and_then(|p| p.exit_ip.clone());
            }
        }
        clash_proxies.push(DiscoveredClashAgProxy {
            name: cp.name.clone(),
            protocol: cp.proxy_type.clone(),
            server: cp.server.clone(),
            server_port: cp.port,
            dialer_proxy: cp.dialer_proxy.clone(),
            matched_hub_node_id: matched.map(|n| n.id.clone()),
            matched_hub_node_name: matched.map(|n| n.name.clone()),
            matched_exit_ip: matched.and_then(|n| n.last_probe.as_ref().and_then(|p| p.exit_ip.clone())),
            is_current_clash_selection: is_cur,
        });
    }

    let legacy_clash_config_detected = legacy_clash_current_proxy.is_some()
        || !clash_proxies.is_empty()
        || (!state.antigravity.clash_routing_enabled && !existing_clash_rules.is_empty());

    let detected = !logins.is_empty() || legacy_clash_config_detected || switch_script_detected;

    let has_unadopted_login = logins.iter().any(|l| l.matched_account_id.is_none());
    let has_any_ag_account = state
        .service_accounts
        .iter()
        .any(|a| a.provider == ServiceProvider::Antigravity);
    let active_ag_bound = state
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| state.service_accounts.iter().find(|a| a.id == aid))
        .and_then(|a| a.node_id.as_ref())
        .is_some();

    let needs_adoption = detected
        && (has_unadopted_login
            || !has_any_ag_account
            || !active_ag_bound
            || (legacy_clash_config_detected && !state.antigravity.clash_routing_enabled));

    let mut summary_parts = Vec::new();
    if !logins.is_empty() {
        let emails: Vec<String> = logins
            .iter()
            .map(|l| format!("{} ({})", l.email_masked, l.sources.join("/")))
            .collect();
        summary_parts.push(format!("本机已登录账号：{}", emails.join("、")));
    }
    if let Some(ref cur) = legacy_clash_current_proxy {
        if let Some(ref matched_name) = current_matched_hub_node_name {
            let ip_part = current_matched_exit_ip
                .as_deref()
                .map(|ip| format!(" · {ip}"))
                .unwrap_or_default();
            summary_parts.push(format!(
                "现有 Clash 配置正在使用 {cur}（已自动匹配节点池「{matched_name}」{ip_part}）"
            ));
        } else {
            summary_parts.push(format!("现有 Clash 配置正在使用 {cur}"));
        }
    }
    if !clash_proxies.is_empty() {
        let already = clash_proxies.len().saturating_sub(unimported_clash_node_count);
        summary_parts.push(format!(
            "发现 {} 个旧 Clash Antigravity 节点（{} 个已在节点池，{} 个待导入）",
            clash_proxies.len(),
            already,
            unimported_clash_node_count
        ));
    }
    if switch_script_detected {
        summary_parts.push("检测到旧版 switch-antigravity 切换脚本".into());
    }

    ExistingAntigravityDiscovery {
        detected,
        logins,
        legacy_clash_config_detected,
        legacy_clash_current_proxy,
        current_matched_hub_node_id,
        current_matched_hub_node_name,
        current_matched_exit_ip,
        current_clash_dialer_proxy,
        clash_proxies,
        unimported_clash_node_count,
        existing_clash_rules,
        switch_script_detected,
        needs_adoption,
        summary: summary_parts.join("；"),
    }
}

/// Import any Antigravity proxy nodes from the active Clash Verge override/runtime YAML
/// that are not yet present in `state.nodes`. Returns `(imported_count, skipped_duplicates, errors)`.
pub fn import_clash_antigravity_nodes_into_state(
    state: &mut AppState,
) -> Result<(usize, usize, Vec<String>), String> {
    let dir = clash_verge_dir();
    if !dir.join("profiles.yaml").is_file() {
        return Err("未检测到 Clash Verge Rev 配置目录".into());
    }
    let runtime_yaml = fs::read_to_string(dir.join("clash-verge.yaml")).ok();
    let (ep, secret) = find_mihomo_endpoint_and_secret(&dir, runtime_yaml.as_deref());
    let group_all = ep
        .as_ref()
        .and_then(|e| query_mihomo_antigravity_group(e, &secret))
        .map(|(_, all)| all)
        .unwrap_or_default();

    let (parsed_proxies, _, _) =
        collect_clash_antigravity_proxies(&dir, runtime_yaml.as_deref(), &group_all);
    if parsed_proxies.is_empty() {
        return Ok((0, 0, Vec::new()));
    }

    let clash_port = detect_clash_local().unwrap_or(7897);
    let mut imported = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();

    for cp in &parsed_proxies {
        if match_clash_proxy_to_hub_node(cp, &state.nodes).is_some() {
            skipped += 1;
            continue;
        }
        match clash_proxy_to_hub_node(cp, clash_port) {
            Ok(node) => {
                state.nodes.push(node);
                imported += 1;
            }
            Err(e) => errors.push(format!("{}: {e}", cp.name)),
        }
    }

    Ok((imported, skipped, errors))
}

#[derive(Debug, Default)]
pub struct AdoptAntigravityOutcome {
    pub imported_nodes: usize,
    pub adopted_accounts: Vec<String>,
    pub matched_node_name: Option<String>,
    pub dialer_mismatch_warning: Option<String>,
}

/// One-click lossless adoption of existing local Antigravity logged-in accounts & existing Clash Verge config:
/// - Imports missing Clash Antigravity nodes (optional, zero duplicates)
/// - Creates/binds managed Antigravity ServiceAccount(s) for locally logged-in accounts on the EXACT
///   same node Clash Verge is currently using (zero IP jump, zero re-login!)
/// - Sets active Antigravity account + allocates fixed gateway port
/// - Optionally enables Clash Verge global Script.js routing
pub fn adopt_existing_antigravity_into_state(
    state: &mut AppState,
    import_missing_nodes: bool,
    enable_clash_routing: bool,
) -> Result<AdoptAntigravityOutcome, String> {
    let mut outcome = AdoptAntigravityOutcome::default();

    if import_missing_nodes && clash_verge_dir().join("profiles.yaml").is_file() {
        let (imp, _, _) = import_clash_antigravity_nodes_into_state(state)?;
        outcome.imported_nodes = imp;
    }

    let dir = clash_verge_dir();
    let runtime_yaml = fs::read_to_string(dir.join("clash-verge.yaml")).ok();
    let (ep, secret) = find_mihomo_endpoint_and_secret(&dir, runtime_yaml.as_deref());
    let (mihomo_now, mihomo_all) = ep
        .as_ref()
        .and_then(|e| query_mihomo_antigravity_group(e, &secret))
        .unwrap_or((None, Vec::new()));

    let disc = discover_existing_antigravity(
        state,
        &dir,
        runtime_yaml.as_deref(),
        mihomo_now.as_deref(),
        &mihomo_all,
    );

    if !disc.detected {
        return Err("未在本机检测到已登录的 Antigravity 账号或旧版 Clash Antigravity 配置。".into());
    }

    // Prefer the exact node currently selected in Clash Verge so exit IP NEVER jumps!
    let chosen_node_id = disc
        .current_matched_hub_node_id
        .clone()
        .or_else(|| {
            disc.clash_proxies
                .iter()
                .find_map(|p| p.matched_hub_node_id.clone())
        });
    let chosen_node = chosen_node_id
        .as_deref()
        .and_then(|nid| state.nodes.iter().find(|n| n.id == nid))
        .cloned();
    outcome.matched_node_name = chosen_node.as_ref().map(|n| n.name.clone());

    if let (Some(ref dialer), Some(ref node)) = (&disc.current_clash_dialer_proxy, &chosen_node) {
        if !node.detour_enabled {
            outcome.dialer_mismatch_warning = Some(format!(
                "提示：旧 Clash 节点使用了跳板 {dialer}，而节点池中的「{}」当前为直连；接管后请点一次「实测通道」，若直连不通可在节点池为它开启 Clash 跳板。",
                node.name
            ));
        }
    }

    if state.antigravity.gateway_port.is_none() {
        let gw = allocate_service_port(state)?;
        state.antigravity.gateway_port = Some(gw);
    }

    let chosen_tz = chosen_node
        .as_ref()
        .and_then(|n| n.last_probe.as_ref())
        .and_then(|p| p.timezone.clone());

    let mut first_adopted_id: Option<String> = None;

    if !disc.logins.is_empty() {
        for (idx, login) in disc.logins.iter().enumerate() {
            if let Some(ref existing_id) = login.matched_account_id {
                if first_adopted_id.is_none() {
                    first_adopted_id = Some(existing_id.clone());
                }
                if let Some(acc) = state
                    .service_accounts
                    .iter_mut()
                    .find(|a| a.id == *existing_id)
                {
                    if acc.email_hash.is_none() {
                        acc.email_hash = Some(login.email_hash.clone());
                    }
                    if acc.email_masked.is_none() {
                        acc.email_masked = Some(login.email_masked.clone());
                    }
                    if acc.node_id.is_none() && idx == 0 {
                        acc.node_id = chosen_node_id.clone();
                        if acc.timezone.is_none() {
                            acc.timezone = chosen_tz.clone();
                        }
                    }
                }
                continue;
            }

            let port = allocate_service_port(state)?;
            let id = Uuid::new_v4().to_string();
            let chrome_dir = hub_root()
                .join("service-accounts")
                .join(ServiceProvider::Antigravity.slug())
                .join(&id)
                .join("chrome")
                .to_string_lossy()
                .to_string();
            let display_name = if idx == 0 {
                format!("Antigravity 主号 ({})", login.email_masked)
            } else {
                format!("Antigravity 账号 {} ({})", idx + 1, login.email_masked)
            };
            let note = format!("本机已登录 · {}", login.sources.join(" / "));
            // Bind the first discovered login to the exact current Clash node; leave extra logins unbound to avoid same-provider IP conflict
            let bind_node = if idx == 0 {
                chosen_node_id.clone()
            } else {
                None
            };
            state.service_accounts.push(ServiceAccount {
                id: id.clone(),
                provider: ServiceProvider::Antigravity,
                name: display_name.clone(),
                note: Some(note),
                email_masked: Some(login.email_masked.clone()),
                email_hash: Some(login.email_hash.clone()),
                node_id: bind_node,
                local_port: Some(port),
                timezone: if idx == 0 { chosen_tz.clone() } else { None },
                chrome_profile_dir: Some(chrome_dir),
                created_at: Utc::now().to_rfc3339(),
            });
            if first_adopted_id.is_none() {
                first_adopted_id = Some(id);
            }
            outcome.adopted_accounts.push(display_name);
        }
    } else if !state
        .service_accounts
        .iter()
        .any(|a| a.provider == ServiceProvider::Antigravity)
    {
        // Legacy Clash config detected even before local CLI/Desktop login
        let port = allocate_service_port(state)?;
        let id = Uuid::new_v4().to_string();
        let chrome_dir = hub_root()
            .join("service-accounts")
            .join(ServiceProvider::Antigravity.slug())
            .join(&id)
            .join("chrome")
            .to_string_lossy()
            .to_string();
        let display_name = "Antigravity 主号".to_string();
        state.service_accounts.push(ServiceAccount {
            id: id.clone(),
            provider: ServiceProvider::Antigravity,
            name: display_name.clone(),
            note: Some("从现有 Clash Verge 配置自动接管".into()),
            email_masked: None,
            email_hash: None,
            node_id: chosen_node_id,
            local_port: Some(port),
            timezone: chosen_tz,
            chrome_profile_dir: Some(chrome_dir),
            created_at: Utc::now().to_rfc3339(),
        });
        first_adopted_id = Some(id);
        outcome.adopted_accounts.push(display_name);
    }

    let active_is_bound = state
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| state.service_accounts.iter().find(|a| a.id == aid))
        .and_then(|a| a.node_id.as_ref())
        .is_some();
    if !active_is_bound && first_adopted_id.is_some() {
        state.antigravity.active_account_id = first_adopted_id;
    }

    if enable_clash_routing && dir.join("profiles.yaml").is_file() {
        state.antigravity.clash_routing_enabled = true;
    }

    Ok(outcome)
}

fn detect_clash_verge_running() -> bool {
    sys_fast::has_exact_process_name("clash-verge")
}

fn find_antigravity_app_installed() -> bool {
    Path::new("/Applications/Antigravity.app").is_dir()
        || home_dir()
            .join("Applications")
            .join("Antigravity.app")
            .is_dir()
}

fn find_agy_cli_installed() -> bool {
    let candidates = [
        home_dir().join(".local").join("bin").join("agy"),
        PathBuf::from("/opt/homebrew/bin/agy"),
        PathBuf::from("/usr/local/bin/agy"),
    ];
    candidates.iter().any(|p| p.is_file())
}

pub fn detect_running_antigravity_pids() -> (Vec<u32>, Vec<u32>) {
    let snap = sys_fast::process_snapshot();
    let mut desktop = Vec::new();
    let mut cli = Vec::new();
    for (pid, cmd) in snap.iter() {
        if cmd.contains("/Antigravity.app/Contents/") {
            desktop.push(*pid);
        }
        // The executable path, not the command line: paths with spaces would split.
        if cmd.contains("agy")
            && sys_fast::pid_exe_path(*pid).is_some_and(|p| p.file_name() == Some("agy".as_ref()))
        {
            cli.push(*pid);
        }
    }
    desktop.sort_unstable();
    desktop.dedup();
    cli.sort_unstable();
    cli.dedup();
    (desktop, cli)
}

#[derive(Clone)]
struct CachedAgClashDiskData {
    key: (
        PathBuf,
        Option<u16>,
        Vec<String>,
        Vec<String>,
        Option<FileStamp>, // profiles.yaml
        Option<FileStamp>, // config.yaml
        Option<FileStamp>, // clash-verge.yaml
        Vec<(PathBuf, Option<FileStamp>)>, // scripts
        Vec<(PathBuf, Option<FileStamp>)>, // overrides
        Vec<String>, // mihomo_group_all
    ),
    total_script_count: usize,
    injected_script_count: usize,
    script_injected: bool,
    clash_mode: String,
    find_process_mode: Option<String>,
    tun_enabled: Option<bool>,
    runtime_effective: bool,
    parsed_proxies: Vec<ParsedClashProxy>,
    group_members: Vec<String>,
    existing_clash_rules: Vec<String>,
}

pub fn inspect_antigravity_clash_status(state: &AppState) -> AntigravityClashStatus {
    let dir = clash_verge_dir();
    let clash_verge_detected = dir.join("profiles.yaml").is_file();
    let clash_verge_running = detect_clash_verge_running();
    let (running_desktop_pids, running_cli_pids) = detect_running_antigravity_pids();
    let antigravity_app_installed = find_antigravity_app_installed();
    let agy_cli_installed = find_agy_cli_installed();

    let active_acc = state
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| {
            state
                .service_accounts
                .iter()
                .find(|a| a.id == aid && a.provider == ServiceProvider::Antigravity)
        });
    let active_node = active_acc
        .and_then(|a| a.node_id.as_deref())
        .and_then(|nid| state.nodes.iter().find(|n| n.id == nid));

    let gateway_port = state.antigravity.gateway_port;
    let gateway_listening = gateway_port.map(is_port_listening).unwrap_or(false);

    let mut st = AntigravityClashStatus {
        clash_verge_detected,
        clash_verge_running,
        clash_routing_enabled: state.antigravity.clash_routing_enabled,
        gateway_port,
        gateway_listening,
        active_account_id: active_acc.map(|a| a.id.clone()),
        active_account_name: active_acc.map(|a| a.name.clone()),
        active_node_name: active_node.map(|n| n.name.clone()),
        active_exit_ip: active_node
            .and_then(|n| n.last_probe.as_ref())
            .and_then(|p| p.exit_ip.clone()),
        clash_mode: "rule".to_string(),
        running_desktop_pids,
        running_cli_pids,
        antigravity_app_installed,
        agy_cli_installed,
        checked_at: Utc::now().to_rfc3339(),
        ..Default::default()
    };

    if !clash_verge_detected {
        st.discovery = discover_existing_antigravity(state, &dir, None, None, &[]);
        st.detail = if let Some(port) = gateway_port {
            if gateway_listening {
                format!(
                    "未检测到 Clash Verge Rev；内置 sing-box 固定网关 127.0.0.1:{port} 已在监听，可在其他代理客户端将 Antigravity / agy 指向该 HTTP 代理。"
                )
            } else {
                format!(
                    "未检测到 Clash Verge Rev；请先绑定激活的 Antigravity 账号并启动代理引擎（本地网关 127.0.0.1:{port}）。"
                )
            }
        } else {
            "未检测到 Clash Verge Rev；新建并绑定 Antigravity 账号后可开放固定本地 HTTP 网关。".into()
        };
        return st;
    }

    // Query mihomo group first via fast native UnixSocket HTTP (~0.5ms) with 1.5s short TTL cache
    static MIHOMO_AG_CACHE: OnceLock<Mutex<Option<(Instant, bool, Option<String>, Vec<String>)>>> =
        OnceLock::new();
    let mihomo_lock = MIHOMO_AG_CACHE.get_or_init(|| Mutex::new(None));
    let mihomo_cached = mihomo_lock.lock().ok().and_then(|g| {
        g.as_ref()
            .filter(|(at, _, _, _)| at.elapsed() < Duration::from_millis(1500))
            .map(|(_, reach, now, all)| (*reach, now.clone(), all.clone()))
    });
    if let Some((reach, now, all)) = mihomo_cached {
        st.mihomo_api_reachable = reach;
        st.mihomo_group_now = now;
        st.mihomo_group_all = all;
    } else {
        let (ep, secret) = find_mihomo_endpoint_and_secret(&dir, None);
        if let Some(ref endpoint) = ep {
            if let Some((now, all)) = query_mihomo_antigravity_group(endpoint, &secret) {
                st.mihomo_api_reachable = true;
                st.mihomo_group_now = now;
                st.mihomo_group_all = all;
            }
        }
        if let Ok(mut g) = mihomo_lock.lock() {
            *g = Some((
                Instant::now(),
                st.mihomo_api_reachable,
                st.mihomo_group_now.clone(),
                st.mihomo_group_all.clone(),
            ));
        }
    }

    // File-stamp-gated cache for multi-MB clash-verge.yaml / profiles.yaml / Script.js / overrides!
    static DISK_CACHE: OnceLock<Mutex<Option<CachedAgClashDiskData>>> = OnceLock::new();
    let profiles_stamp = file_stamp(&dir.join("profiles.yaml"));
    let config_stamp = file_stamp(&dir.join("config.yaml"));
    let runtime_stamp = file_stamp(&dir.join("clash-verge.yaml"));
    let scripts: Vec<PathBuf> = verge_script_files(&dir)
        .into_iter()
        .filter(|p| p.is_file())
        .collect();
    let script_stamps: Vec<(PathBuf, Option<FileStamp>)> =
        scripts.iter().map(|p| (p.clone(), file_stamp(p))).collect();
    let overrides = parse_clash_current_override_paths(&dir);
    let mut override_stamps: Vec<(PathBuf, Option<FileStamp>)> = Vec::new();
    for opt_p in [
        &overrides.groups_file,
        &overrides.proxies_file,
        &overrides.rules_file,
    ] {
        if let Some(p) = opt_p {
            override_stamps.push((p.clone(), file_stamp(p)));
        }
    }
    let direct_cidrs = direct_node_exclude_cidrs(state);
    let cache_key = (
        dir.clone(),
        gateway_port,
        state.antigravity.extra_process_names.clone(),
        direct_cidrs.clone(),
        profiles_stamp,
        config_stamp,
        runtime_stamp,
        script_stamps,
        override_stamps,
        st.mihomo_group_all.clone(),
    );

    let disk_lock = DISK_CACHE.get_or_init(|| Mutex::new(None));
    let cached_disk = disk_lock
        .lock()
        .ok()
        .and_then(|g| g.as_ref().filter(|c| c.key == cache_key).cloned());

    let disk_data = if let Some(hit) = cached_disk {
        hit
    } else {
        let expected_rules = antigravity_rules(&state.antigravity.extra_process_names);
        let expected_block = gateway_port.map(|p| {
            build_clash_antigravity_block(p, &state.antigravity.extra_process_names, &direct_cidrs)
        });
        let global = dir.join("profiles").join("Script.js");
        let mut injected_script_count = 0usize;
        let mut script_injected = false;
        if let Some(ref blk) = expected_block {
            for p in &scripts {
                let content = fs::read_to_string(p).unwrap_or_default();
                if script_has_current_antigravity(&content, blk) {
                    injected_script_count += 1;
                    if p == &global {
                        script_injected = true;
                    }
                }
            }
        }
        let runtime_yaml = fs::read_to_string(dir.join("clash-verge.yaml")).ok();
        let config_yaml = fs::read_to_string(dir.join("config.yaml")).ok();
        let clash_mode = config_yaml
            .as_deref()
            .and_then(parse_clash_mode)
            .or_else(|| runtime_yaml.as_deref().and_then(parse_clash_mode))
            .unwrap_or_else(|| "rule".to_string());
        let find_process_mode = runtime_yaml
            .as_deref()
            .and_then(|y| parse_yaml_top_scalar(y, "find-process-mode"))
            .or_else(|| {
                config_yaml
                    .as_deref()
                    .and_then(|y| parse_yaml_top_scalar(y, "find-process-mode"))
            });
        let tun_enabled =
            parse_clash_tun_enabled_with_cfg(&dir, config_yaml.as_deref(), runtime_yaml.as_deref());
        let runtime_effective = runtime_yaml.as_deref().is_some_and(|yaml| {
            runtime_yaml_has_antigravity(yaml, gateway_port, &expected_rules)
                && clash_mode == "rule"
                && find_process_mode
                    .as_deref()
                    .map(|m| !m.eq_ignore_ascii_case("off"))
                    .unwrap_or(true)
        });
        let (parsed_proxies, group_members, existing_clash_rules) =
            collect_clash_antigravity_proxies(&dir, runtime_yaml.as_deref(), &st.mihomo_group_all);

        let computed = CachedAgClashDiskData {
            key: cache_key,
            total_script_count: scripts.len(),
            injected_script_count,
            script_injected,
            clash_mode,
            find_process_mode,
            tun_enabled,
            runtime_effective,
            parsed_proxies,
            group_members,
            existing_clash_rules,
        };
        if let Ok(mut g) = disk_lock.lock() {
            *g = Some(computed.clone());
        }
        computed
    };

    st.total_script_count = disk_data.total_script_count;
    st.injected_script_count = disk_data.injected_script_count;
    st.script_injected = disk_data.script_injected;
    st.clash_mode = disk_data.clash_mode;
    st.find_process_mode = disk_data.find_process_mode;
    st.tun_enabled = disk_data.tun_enabled;
    st.runtime_effective = disk_data.runtime_effective;

    st.discovery = build_existing_antigravity_discovery_from_parts(
        state,
        &disk_data.parsed_proxies,
        &disk_data.group_members,
        &disk_data.existing_clash_rules,
        st.mihomo_group_now.as_deref(),
    );

    st.detail = if !st.clash_routing_enabled {
        if st.discovery.legacy_clash_config_detected {
            let cur_part = match (
                st.discovery.legacy_clash_current_proxy.as_deref(),
                st.discovery.current_matched_hub_node_name.as_deref(),
            ) {
                (Some(cur), Some(hub)) => format!("{cur} → {hub}"),
                (Some(cur), None) => cur.to_string(),
                _ => "Antigravity 组".to_string(),
            };
            let rule_part = if !st.discovery.existing_clash_rules.is_empty() {
                format!("，{} 条进程规则生效中", st.discovery.existing_clash_rules.len())
            } else {
                String::new()
            };
            format!(
                "当前沿用现有 Clash 分流（{cur_part}{rule_part}），尚未接入本软件；点击「一键接管」即可保持当前 IP 无缝迁移（免重登）。"
            )
        } else if st.discovery.needs_adoption {
            format!(
                "检测到本机已有 Antigravity 账号：{}。点击「一键接管」即可无缝接入本软件管理（免重登）。",
                st.discovery.summary
            )
        } else {
            "尚未启用 Clash Verge Antigravity 进程分流；绑定账号后可一键写入全局 Script.js（严格断网，换订阅不丢失）。".into()
        }
    } else if st.clash_mode != "rule" {
        format!(
            "Clash Verge 当前处于 {} 模式，进程分流规则不会执行！请切回「规则 (rule)」模式。",
            st.clash_mode
        )
    } else if !st.script_injected {
        "Clash Verge 增强脚本尚未同步最新 Antigravity 分流规则，请点击「同步 Clash 规则」。".into()
    } else if !st.runtime_effective {
        "规则已写入 Clash Verge 全局 Script.js，请点击「重启 Clash Verge 生效」或在 Verge 订阅页重新激活当前订阅。".into()
    } else if let Some(ref now) = st.mihomo_group_now {
        if now != AG_PROXY_NAME {
            format!(
                "Clash Verge 运行配置已生效，但 Antigravity 组当前选中「{now}」而非「{AG_PROXY_NAME}」，请点「同步 Clash 规则」切回。"
            )
        } else if !st.gateway_listening {
            format!(
                "Clash Verge 进程分流已生效（Antigravity → {AG_PROXY_NAME}），但本地网关 127.0.0.1:{} 未监听（严格断网中）。请激活一个已绑定 IP 的 Antigravity 账号并启动代理引擎。",
                gateway_port.unwrap_or(0)
            )
        } else {
            format!(
                "Antigravity 进程分流全链路生效 ✓：Antigravity.app / agy → Clash({AG_GROUP_NAME} → {AG_PROXY_NAME}) → sing-box :{} → {}。后续切换 IP 免重启 Clash！",
                gateway_port.unwrap_or(0),
                st.active_node_name.as_deref().unwrap_or("已绑定节点")
            )
        }
    } else if !st.gateway_listening {
        format!(
            "Clash Verge 运行配置已生效，但本地网关 127.0.0.1:{} 尚未监听（严格断网中），请激活并绑定一个 Antigravity 账号。",
            gateway_port.unwrap_or(0)
        )
    } else {
        format!(
            "Antigravity 进程分流已生效 ✓（固定网关 127.0.0.1:{} → {}，后续切 IP 免重启 Clash Verge）。",
            gateway_port.unwrap_or(0),
            st.active_node_name.as_deref().unwrap_or("已绑定节点")
        )
    };

    st
}

fn write_antigravity_to_clash_scripts(
    state: &AppState,
    create_backups: bool,
) -> Result<(Vec<String>, Vec<String>), String> {
    let dir = clash_verge_dir();
    if !dir.join("profiles.yaml").is_file() {
        return Err(
            "未检测到 Clash Verge Rev 配置目录（~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev）。"
                .into(),
        );
    }
    let gw_port = state
        .antigravity
        .gateway_port
        .ok_or_else(|| "尚未分配 Antigravity 固定本地网关端口".to_string())?;
    let ag_block = build_clash_antigravity_block(
        gw_port,
        &state.antigravity.extra_process_names,
        &direct_node_exclude_cidrs(state),
    );
    let global = dir.join("profiles").join("Script.js");
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut changed = Vec::new();
    let mut backups = Vec::new();

    for path in verge_script_files(&dir) {
        let exists = path.is_file();
        if !exists && path != global {
            continue;
        }
        let original = if exists {
            fs::read_to_string(&path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))?
        } else {
            String::new()
        };
        // Guard last: its REJECT rules must end up above the Antigravity rules in every script.
        let next = inject_clash_antigravity(&original, &ag_block)
            .and_then(|s| inject_clash_guard(&s))
            .map_err(|e| format!("{}：{e}", path.display()))?;
        if next == original {
            continue;
        }
        let mode = if exists {
            if create_backups {
                let bak = path.with_file_name(format!(
                    "{}.bak-claude-hub-ag-{ts}",
                    path.file_name().and_then(|s| s.to_str()).unwrap_or("Script.js")
                ));
                fs::copy(&path, &bak)
                    .map_err(|e| format!("备份 {} 失败（已中止写入）: {e}", path.display()))?;
                backups.push(bak.to_string_lossy().to_string());
            }
            fs::metadata(&path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644)
        } else {
            0o644
        };
        atomic_write(&path, next.as_bytes(), mode)?;
        changed.push(
            path.file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
        );
    }
    Ok((changed, backups))
}

pub fn apply_antigravity_clash_routing(state: &AppState) -> Result<ActionFeedback, String> {
    let (changed, backups) = write_antigravity_to_clash_scripts(state, true)?;
    let dir = clash_verge_dir();
    let _ = select_antigravity_hub_via_mihomo_api(&dir);
    let st = inspect_antigravity_clash_status(state);
    let changed_note = if changed.is_empty() {
        "Antigravity 脚本区块已是最新".to_string()
    } else {
        format!("已更新 {} 个 Clash 增强脚本（{}）", changed.len(), changed.join("、"))
    };
    let backup_note = if backups.is_empty() {
        String::new()
    } else {
        format!("；已备份原脚本：{}", backups.join("、"))
    };

    if st.runtime_effective {
        Ok(ActionFeedback {
            ok: true,
            message: "Antigravity Clash 分流规则已生效（严格断网）".into(),
            detail: Some(format!("{changed_note}{backup_note}。{}", st.detail)),
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: "已写入 Clash Verge 全局 Script.js，请点击「重启 Clash Verge 生效」".into(),
            detail: Some(format!(
                "{changed_note}{backup_note}。首次写入（或端口变更）需在 Clash Verge 重新激活订阅或重启一次 Verge；之后切换任何 IP 节点都无需再重启 Clash！"
            )),
        })
    }
}

pub fn remove_antigravity_clash_routing() -> Result<ActionFeedback, String> {
    let dir = clash_verge_dir();
    if !dir.join("profiles.yaml").is_file() {
        return Ok(ActionFeedback {
            ok: true,
            message: "已停用 Antigravity Clash 分流".into(),
            detail: Some("本机未检测到 Clash Verge Rev 配置目录。".into()),
        });
    }
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut changed = Vec::new();
    for path in verge_script_files(&dir) {
        if !path.is_file() {
            continue;
        }
        let original =
            fs::read_to_string(&path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
        let next = remove_clash_antigravity(&original)
            .map_err(|e| format!("{}：{e}", path.display()))?;
        if next == original {
            continue;
        }
        let bak = path.with_file_name(format!(
            "{}.bak-claude-hub-ag-rm-{ts}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("Script.js")
        ));
        let _ = fs::copy(&path, &bak);
        let mode = fs::metadata(&path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644);
        atomic_write(&path, next.as_bytes(), mode)?;
        changed.push(
            path.file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
        );
    }
    Ok(ActionFeedback {
        ok: true,
        message: "已停用并从 Clash Verge 脚本中移除 Antigravity 分流区块".into(),
        detail: Some(if changed.is_empty() {
            "Clash 增强脚本中未发现需移除的区块（Claude L3 防泄露规则已保持完好）。".into()
        } else {
            format!(
                "已清理 {}（Claude L3 防泄露规则已保留）；请在 Clash Verge 重新激活订阅或重启生效。",
                changed.join("、")
            )
        }),
    })
}

/// Idempotent background maintenance sync when user enabled Antigravity Clash routing.
pub fn sync_antigravity_clash_scripts_if_enabled(state: &AppState) -> Option<String> {
    if !state.antigravity.clash_routing_enabled || state.antigravity.gateway_port.is_none() {
        return None;
    }
    if let Err(e) = write_antigravity_to_clash_scripts(state, true) {
        return Some(format!("自动同步 Antigravity Clash 规则失败：{e}"));
    }
    None
}

/// Gracefully restart Clash Verge Rev so updated Script.js takes effect immediately,
/// wait for runtime `clash-verge.yaml` to contain our rules, and lock `Antigravity` group to `Antigravity-Hub`.
pub fn restart_clash_verge_and_verify(state: &AppState) -> Result<ActionFeedback, String> {
    let dir = clash_verge_dir();
    if !dir.join("profiles.yaml").is_file() {
        return Err("未检测到 Clash Verge Rev 配置目录。".into());
    }
    let _restart_guard = crate::installer::try_lock_clash_restart()?;
    if state.antigravity.clash_routing_enabled {
        let _ = write_antigravity_to_clash_scripts(state, true)?;
    }

    let handle = crate::installer::graceful_restart_clash_verge_locked(&dir)
        .map_err(|e| e.into_message())?;

    let expected_rules = antigravity_rules(&state.antigravity.extra_process_names);
    let runtime_path = dir.join("clash-verge.yaml");
    let wait_deadline = Instant::now() + Duration::from_secs(24);
    let mut verified_yaml = false;
    let mut last_rt_stamp: Option<FileStamp> = None;
    let mut poll_ms = 150u64;
    while Instant::now() < wait_deadline {
        if !sys_fast::pid_exists(handle.new_pid) {
            return Err("Clash Verge 在启动加载配置期间异常退出，请手动打开 Clash Verge 查看报错。".into());
        }
        let cur_stamp = file_stamp(&runtime_path);
        if cur_stamp.is_some() && cur_stamp != last_rt_stamp {
            last_rt_stamp = cur_stamp;
            if let Ok(yaml) = fs::read_to_string(&runtime_path) {
                if !state.antigravity.clash_routing_enabled {
                    verified_yaml = !yaml.contains(AG_PROXY_NAME);
                    if verified_yaml {
                        break;
                    }
                } else if runtime_yaml_has_antigravity(
                    &yaml,
                    state.antigravity.gateway_port,
                    &expected_rules,
                ) {
                    verified_yaml = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms + 75).min(400);
    }

    if state.antigravity.clash_routing_enabled {
        // Poll mihomo socket briefly and force Antigravity group -> Antigravity-Hub
        let sock_deadline = Instant::now() + Duration::from_secs(10);
        let mut delay_ms = 150u64;
        while Instant::now() < sock_deadline {
            if select_antigravity_hub_via_mihomo_api(&dir) {
                break;
            }
            std::thread::sleep(Duration::from_millis(delay_ms));
            delay_ms = (delay_ms + 100).min(400);
        }
    }
    invalidate_clash_detour_health_cache();
    sys_fast::invalidate_process_cache();

    let st = inspect_antigravity_clash_status(state);
    if !state.antigravity.clash_routing_enabled {
        return Ok(ActionFeedback {
            ok: true,
            message: "已重启 Clash Verge，Antigravity 分流规则已移除".into(),
            detail: Some(st.detail),
        });
    }

    if verified_yaml && st.runtime_effective {
        Ok(ActionFeedback {
            ok: true,
            message: "Clash Verge 已重启，Antigravity 进程分流验证通过 ✓".into(),
            detail: Some(format!(
                "Antigravity 组当前已锁定 {}（127.0.0.1:{}）。之后在软件内切换任何 IP 节点都只需重载 sing-box，免重启 Clash Verge！",
                st.mihomo_group_now.as_deref().unwrap_or(AG_PROXY_NAME),
                state.antigravity.gateway_port.unwrap_or(0)
            )),
        })
    } else {
        Ok(ActionFeedback {
            ok: false,
            message: "Clash Verge 已重启，但运行配置尚未检测到完整 Antigravity 规则".into(),
            detail: Some(format!(
                "{}（如刚启动完成可稍等 3 秒点刷新，或打开 Clash Verge 检查订阅脚本日志）。",
                st.detail
            )),
        })
    }
}

pub(crate) fn get_service_account_chrome_pids_with_snapshot(
    acc: &ServiceAccount,
    proc_snap: &[(u32, String)],
) -> Vec<u32> {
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
    chrome_pids
}

/// Inspect active isolated Chrome processes strictly belonging to `acc.chrome_profile_dir`.
pub fn get_service_account_chrome_pids(acc: &ServiceAccount) -> Vec<u32> {
    let snap = sys_fast::process_snapshot();
    get_service_account_chrome_pids_with_snapshot(acc, &snap)
}

pub fn terminate_service_account_chrome(acc: &ServiceAccount) -> Result<usize, String> {
    let snap = sys_fast::process_snapshot_fresh();
    let pids = get_service_account_chrome_pids_with_snapshot(acc, &snap);
    let count = pids.len();
    if !pids.is_empty() {
        sys_fast::terminate_pids_gracefully(&pids, Duration::from_secs(3));
    }
    if let Some(chrome_dir) = acc.chrome_profile_dir.as_deref() {
        let cd = Path::new(chrome_dir);
        for lock_name in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
            let _ = fs::remove_file(cd.join(lock_name));
        }
    }
    Ok(count)
}

pub fn cleanup_deleted_service_account(acc: &ServiceAccount) {
    let svc_root = hub_root().join("service-accounts");
    if let Some(chrome_str) = &acc.chrome_profile_dir {
        let chrome_path = PathBuf::from(chrome_str);
        if let Some(parent) = chrome_path.parent() {
            if parent.starts_with(&svc_root) && parent != svc_root {
                // Only remove the account UUID directory (`service-accounts/<provider>/<uuid>`), never `<provider>`!
                if parent.parent().map(|gp| gp.starts_with(&svc_root) && gp != svc_root).unwrap_or(false) {
                    let _ = fs::remove_dir_all(parent);
                    return;
                }
            }
        }
        if chrome_path.starts_with(&svc_root) && chrome_path.exists() {
            let _ = fs::remove_dir_all(&chrome_path);
        }
    }
}

/// Launch a persistent, hardened isolated Chrome window strictly routed through this service account's
/// dedicated sing-box loopback port (`127.0.0.1:<acc.local_port>`).
pub fn open_service_account_browser(
    acc: &ServiceAccount,
    node: &ProxyNode,
    custom_url: Option<&str>,
) -> Result<ActionFeedback, String> {
    let port = acc
        .local_port
        .ok_or_else(|| format!("{} 账号「{}」尚未分配本地代理端口", acc.provider.label(), acc.name))?;
    if !hub_owns_port(port) {
        return Err(format!(
            "安全拦截：本地端口 127.0.0.1:{port} 未由本软件内置 sing-box 独占监听，已阻止打开隔离浏览器。请先启动或重载代理引擎。"
        ));
    }

    if let Some(ref probe) = node.last_probe {
        let restricted = probe
            .ip_report
            .as_ref()
            .map(|r| r.region_restricted)
            .unwrap_or(false)
            || probe
                .net_coffee
                .as_ref()
                .map(|nc| nc.region_restricted)
                .unwrap_or(false)
            || probe
                .country
                .as_deref()
                .and_then(restricted_region_name)
                .is_some();
        if restricted {
            return Err(format!(
                "安全拦截：节点「{}」出口位于受限地区（如 CN/HK 等），已阻止打开 {} 登录浏览器！",
                node.name,
                acc.provider.label()
            ));
        }
    }

    let raw_urls = match custom_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => vec![url],
        None => acc.provider.default_web_urls().to_vec(),
    };
    let mut urls = Vec::new();
    for raw_url in raw_urls {
        let parsed_url =
            url::Url::parse(raw_url).map_err(|_| format!("无效的目标网址: {raw_url}"))?;
        if parsed_url.scheme() != "https" {
            return Err("安全限制：仅允许打开 https:// 网页".into());
        }
        let host = parsed_url
            .host_str()
            .ok_or_else(|| "目标网址缺少有效域名".to_string())?;
        if crate::parser::is_private_or_local_host(host) {
            return Err("安全限制：禁止打开内网或回环地址".into());
        }
        urls.push(parsed_url.to_string());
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
        return Err(
            "未检测到 Chrome / Chromium / Brave（严禁使用日常 Safari）。请先在「环境引导」一键安装 Chrome。"
                .into(),
        );
    };

    ensure_hub_dirs()?;
    let chrome_dir = acc
        .chrome_profile_dir
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            hub_root()
                .join("service-accounts")
                .join(acc.provider.slug())
                .join(&acc.id)
                .join("chrome")
        });
    seed_hardened_chrome_profile(&chrome_dir)?;

    let tz = acc
        .timezone
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            node.last_probe
                .as_ref()
                .and_then(|p| p.timezone.as_deref())
        })
        .unwrap_or("America/Los_Angeles");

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
            &format!("--user-data-dir={}", chrome_dir.to_string_lossy()),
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
        ])
        .args(&urls)
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    cmd.spawn()
        .map_err(|e| format!("启动 {} 隔离 Chrome 失败: {e}", acc.provider.label()))?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("已为 {} 账号「{}」启动独立隔离 Chrome", acc.provider.label(), acc.name),
        detail: Some(format!(
            "节点 {} · 端口 127.0.0.1:{port} · 时区 {tz} · 独立 Cookie 目录（不与日常浏览器或 Claude 账号串号）",
            node.name
        )),
    })
}

/// Compute per-provider runtime info:
/// - `ip_conflict_with`: ONLY conflicts with OTHER accounts of the SAME `ServiceProvider`!
/// - `shared_with_other_providers`: informative list of DIFFERENT providers sharing the same node/exit IP (ALLOWED!).
pub fn get_service_accounts_runtime_info(
    state: &AppState,
    provider_filter: Option<ServiceProvider>,
) -> Vec<ServiceAccountRuntimeInfo> {
    let node_map: HashMap<&str, &ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // Registry of (provider, owner_id, display_label) by node_id and by probed exit_ip
    let mut node_users: HashMap<String, Vec<(ServiceProvider, String, String)>> = HashMap::new();
    let mut ip_users: HashMap<String, Vec<(ServiceProvider, String, String)>> = HashMap::new();

    let mut register = |prov: ServiceProvider, owner_id: String, label: String, nid: &str| {
        node_users
            .entry(nid.to_string())
            .or_default()
            .push((prov, owner_id.clone(), label.clone()));
        if let Some(ip) = node_map
            .get(nid)
            .and_then(|n| n.last_probe.as_ref())
            .and_then(|p| p.exit_ip.as_ref())
        {
            ip_users
                .entry(ip.clone())
                .or_default()
                .push((prov, owner_id, label));
        }
    };

    for acc in &state.accounts {
        if acc.kind == AccountKind::Official {
            if let Some(nid) = acc.node_id.as_deref() {
                register(
                    ServiceProvider::Claude,
                    acc.id.clone(),
                    format!("Claude · {}", acc.name),
                    nid,
                );
            }
        }
    }
    for b in &state.magpie_bindings {
        if let Some(nid) = b.node_id.as_deref() {
            register(
                ServiceProvider::Claude,
                b.id.clone(),
                format!("Claude (Magpie) · {}", b.label),
                nid,
            );
        }
    }
    for sa in &state.service_accounts {
        if let Some(nid) = sa.node_id.as_deref() {
            register(
                sa.provider,
                sa.id.clone(),
                format!("{} · {}", sa.provider.label(), sa.name),
                nid,
            );
        }
    }

    let proc_snap = sys_fast::process_snapshot();

    state
        .service_accounts
        .iter()
        .filter(|sa| provider_filter.map(|p| sa.provider == p).unwrap_or(true))
        .map(|sa| {
            let mut conflicts = Vec::new();
            let mut shared_others = Vec::new();

            if let Some(nid) = sa.node_id.as_deref() {
                if let Some(list) = node_users.get(nid) {
                    for (prov, uid, label) in list {
                        if uid == &sa.id {
                            continue;
                        }
                        if *prov == sa.provider {
                            if !conflicts.contains(label) {
                                conflicts.push(label.clone());
                            }
                        } else if !shared_others.contains(label) {
                            shared_others.push(label.clone());
                        }
                    }
                }
                if let Some(ip) = node_map
                    .get(nid)
                    .and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.exit_ip.as_ref())
                {
                    if let Some(list) = ip_users.get(ip) {
                        for (prov, uid, label) in list {
                            if uid == &sa.id {
                                continue;
                            }
                            if *prov == sa.provider {
                                let entry = format!("{label} (同出口 IP {ip})");
                                if !conflicts.contains(label) && !conflicts.contains(&entry) {
                                    conflicts.push(entry);
                                }
                            } else if !shared_others.contains(label) {
                                shared_others.push(label.clone());
                            }
                        }
                    }
                }
            }

            let is_active = sa.provider == ServiceProvider::Antigravity
                && state.antigravity.active_account_id.as_deref() == Some(sa.id.as_str());

            ServiceAccountRuntimeInfo {
                account_id: sa.id.clone(),
                provider: sa.provider,
                port_listening: sa.local_port.map(is_port_listening).unwrap_or(false),
                is_active,
                ip_conflict_with: conflicts,
                shared_with_other_providers: shared_others,
                active_chrome_pids: get_service_account_chrome_pids_with_snapshot(sa, &proc_snap),
            }
        })
        .collect()
}

pub struct AntigravityProbeReport {
    pub exit_ip: String,
    pub google_status: u16,
    pub gemini_status: u16,
    pub elapsed_ms: u128,
}

fn curl_via_http_proxy_clean(port: u16, extra_args: &[&str]) -> Result<std::process::Output, String> {
    let proxy = format!("http://127.0.0.1:{port}");
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .args([
            "--proxy",
            &proxy,
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "-sS",
        ])
        .args(extra_args);
    cmd.output().map_err(|e| format!("调用 curl 失败: {e}"))
}

/// Strictly verify an Antigravity local HTTP proxy port end-to-end (exact same HTTP CONNECT path
/// Clash Verge uses to talk to our sing-box):
/// 1) `https://api.ipify.org` -> valid public exit IP
/// 2) `https://www.google.com/generate_204` -> HTTP 200/204
/// 3) `https://generativelanguage.googleapis.com` -> real TLS/HTTP response 200..=499
pub async fn run_antigravity_http_probe(port: u16) -> Result<AntigravityProbeReport, String> {
    let started = Instant::now();
    tokio::task::spawn_blocking(move || {
        let (ip_res, google_res, gemini_res) = std::thread::scope(|s| {
            let h1 = s.spawn(|| curl_via_http_proxy_clean(port, &["https://api.ipify.org"]));
            let h2 = s.spawn(|| {
                curl_via_http_proxy_clean(
                    port,
                    &[
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "https://www.google.com/generate_204",
                    ],
                )
            });
            let h3 = s.spawn(|| {
                curl_via_http_proxy_clean(
                    port,
                    &[
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "https://generativelanguage.googleapis.com/",
                    ],
                )
            });
            (
                h1.join().unwrap_or_else(|_| Err("ipify 探测线程崩溃".into())),
                h2.join().unwrap_or_else(|_| Err("Google 探测线程崩溃".into())),
                h3.join().unwrap_or_else(|_| Err("Gemini API 探测线程崩溃".into())),
            )
        });

        let ip_out = ip_res?;
        if !ip_out.status.success() {
            let err = String::from_utf8_lossy(&ip_out.stderr).trim().to_string();
            return Err(format!(
                "出口 IP 探测失败 (api.ipify.org): {}",
                if err.is_empty() { "连接被关闭或超时" } else { &err }
            ));
        }
        let exit_ip = String::from_utf8_lossy(&ip_out.stdout).trim().to_string();
        if exit_ip.parse::<IpAddr>().is_err() || crate::parser::is_private_or_local_host(&exit_ip) {
            return Err(format!("出口 IP 校验异常（返回非公网 IP: {exit_ip}）"));
        }

        let google_out = google_res?;
        let google_code: u16 = String::from_utf8_lossy(&google_out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if !google_out.status.success() || !matches!(google_code, 200 | 204) {
            let err = String::from_utf8_lossy(&google_out.stderr).trim().to_string();
            return Err(format!(
                "Google 连通失败 (HTTP {google_code}): {}",
                if err.is_empty() { "连接意外中断" } else { &err }
            ));
        }

        let gemini_out = gemini_res?;
        let gemini_code: u16 = String::from_utf8_lossy(&gemini_out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if !gemini_out.status.success() || !(200..=499).contains(&gemini_code) {
            let err = String::from_utf8_lossy(&gemini_out.stderr).trim().to_string();
            return Err(format!(
                "Google Gemini API 握手失败 (HTTP {gemini_code}): {}",
                if err.is_empty() { "上游重置连接 (EOF)" } else { &err }
            ));
        }

        Ok(AntigravityProbeReport {
            exit_ip,
            google_status: google_code,
            gemini_status: gemini_code,
            elapsed_ms: started.elapsed().as_millis(),
        })
    })
    .await
    .map_err(|e| format!("Antigravity 通道探测线程异常: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::{clash_guard_rules, inject_clash_guard};
    use crate::models::{AccountProfile, BrowserMode, NodeProbeResult};
    use crate::parser::parse_link;
    use crate::singbox::{build_multi_account_config, verify_fail_closed};
    use crate::storage::default_state;

    #[test]
    fn antigravity_clash_script_idempotent_and_preserves_claude_guard_order() {
        let block = build_clash_antigravity_block(2200, &["custom-ag".into()], &["198.51.100.10/32".into()]);
        let base = "const main = (config, profileName) => config;\n";

        // Order 1: guard first, then antigravity -> guard MUST remain at the VERY END
        let with_guard = inject_clash_guard(base).unwrap();
        let both_1 = inject_clash_antigravity(&with_guard, &block).unwrap();
        assert!(both_1.contains(CLASH_AG_BEGIN));
        assert!(both_1.contains(CLASH_GUARD_BEGIN));
        assert!(
            both_1.find(CLASH_AG_END).unwrap() < both_1.find(CLASH_GUARD_BEGIN).unwrap(),
            "Claude guard must stay AFTER Antigravity block so Claude REJECT rules prepend last"
        );
        // Re-applying either one is strictly idempotent
        assert_eq!(inject_clash_antigravity(&both_1, &block).unwrap(), both_1);
        assert_eq!(inject_clash_guard(&both_1).unwrap(), both_1);

        // Order 2: antigravity first, then guard -> produces exact same structure
        let with_ag = inject_clash_antigravity(base, &block).unwrap();
        let both_2 = inject_clash_guard(&with_ag).unwrap();
        assert_eq!(both_1, both_2);

        // Removing antigravity leaves Claude guard and user code 100% intact
        let removed = remove_clash_antigravity(&both_1).unwrap();
        assert!(!removed.contains(CLASH_AG_BEGIN));
        assert!(removed.contains(CLASH_GUARD_BEGIN));
        assert_eq!(inject_clash_guard(&removed).unwrap(), removed);
    }

    #[test]
    fn antigravity_clash_script_executes_cleanly_in_jxa() {
        let block = build_clash_antigravity_block(
            2200,
            &[],
            &["198.51.100.10/32".into()],
        );
        let script = inject_clash_guard(
            &inject_clash_antigravity("function main(c) { return c; }\n", &block).unwrap(),
        )
        .unwrap();

        let harness = format!(
            r#"{script}
var cfg = {{
  "find-process-mode": "off",
  "proxies": [{{ "name": "Airport-US", "type": "ss" }}],
  "proxy-groups": [
    {{ "name": "HP-Relay", "type": "url-test", "include-all": true, "exclude-filter": "Traffic|Expire" }},
    {{ "name": "Antigravity", "type": "select", "proxies": ["OldNode", "DIRECT"] }}
  ],
  "rules": [
    "PROCESS-NAME,agy,Antigravity",
    "DOMAIN-SUFFIX,google.com,Airport-US",
    "MATCH,Airport-US"
  ],
  "tun": {{ "enable": true, "route-exclude-address": ["10.0.0.0/8"] }}
}};
var out = main(cfg, "test");
JSON.stringify(out);
"#
        );

        let mut child = Command::new("/usr/bin/osascript")
            .args(["-l", "JavaScript", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn osascript");
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(harness.as_bytes())
            .unwrap();
        let output = child.wait_with_output().expect("wait osascript");
        assert!(
            output.status.success(),
            "Script.js failed in JXA: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out: Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");

        // Verify find-process-mode upgraded from off -> strict
        assert_eq!(out["find-process-mode"], "strict");

        // Verify Antigravity-Hub proxy added with port 2200
        let proxies = out["proxies"].as_array().unwrap();
        assert!(proxies.iter().any(|p| p["name"] == AG_PROXY_NAME && p["port"] == 2200));

        // Verify HP-Relay excludes Antigravity-Hub (no loop!)
        let groups = out["proxy-groups"].as_array().unwrap();
        let hp = groups.iter().find(|g| g["name"] == "HP-Relay").unwrap();
        assert!(hp["exclude-filter"].as_str().unwrap().contains(AG_PROXY_NAME));

        // Verify Antigravity group is fail-closed: [Antigravity-Hub, REJECT] (no DIRECT!)
        let ag = groups.iter().find(|g| g["name"] == AG_GROUP_NAME).unwrap();
        assert_eq!(ag["proxies"], json!([AG_PROXY_NAME, "REJECT"]));

        // Verify rule ordering: Claude guard REJECTs FIRST, then Antigravity PROCESS rules, then original rules
        let rules: Vec<String> = out["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_string())
            .collect();
        let guard_len = clash_guard_rules().len();
        assert!(crate::installer::clash_rules_guard_effective(&rules));
        assert_eq!(&rules[guard_len..guard_len + 4], AG_BASE_RULES);
        assert_eq!(rules[guard_len + 4], "DOMAIN-SUFFIX,google.com,Airport-US");
        // No duplicate agy rule!
        assert_eq!(rules.iter().filter(|r| r.contains(",agy,")).count(), 1);

        // Verify direct node CIDR excluded from TUN
        let excludes = out["tun"]["route-exclude-address"].as_array().unwrap();
        assert!(excludes.iter().any(|x| x == "198.51.100.10/32"));
    }

    #[test]
    fn cross_platform_ip_sharing_allows_different_providers_and_flags_same_provider() {
        let mut n1 = parse_link("vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?type=tcp&encryption=none&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&sni=www.example.com&sid=a1b2c3d4&flow=xtls-rprx-vision#NodeShared").unwrap();
        n1.last_probe = Some(NodeProbeResult {
            ok: true,
            exit_ip: Some("203.0.113.50".into()),
            country: Some("US".into()),
            region: None,
            city: None,
            org: None,
            timezone: Some("America/Los_Angeles".into()),
            api_ok: true,
            api_status: Some(401),
            api_latency_ms: Some(120),
            telemetry_blocked: true,
            net_coffee: None,
            ip_report: None,
            error: None,
            checked_at: String::new(),
        });

        let mut st = default_state();
        st.nodes.push(n1.clone());
        // 1 Claude account on n1
        st.accounts.push(AccountProfile {
            id: "claude-1".into(),
            name: "Claude 主号".into(),
            kind: AccountKind::Official,
            alias: "c1".into(),
            node_id: Some(n1.id.clone()),
            local_port: Some(2081),
            browser_mode: BrowserMode::IsolatedChrome,
            timezone: None,
            share_skills: false,
            share_claude_md: false,
            share_agents: false,
            config_dir: Some("/tmp/c1".into()),
            chrome_profile_dir: Some("/tmp/c1-chrome".into()),
            created_at: String::new(),
        });
        // 1 Antigravity account on the SAME n1
        st.service_accounts.push(ServiceAccount {
            id: "ag-1".into(),
            provider: ServiceProvider::Antigravity,
            name: "Gemini 主号".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(n1.id.clone()),
            local_port: Some(2201),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        // 1 OpenAI account on the SAME n1
        st.service_accounts.push(ServiceAccount {
            id: "oa-1".into(),
            provider: ServiceProvider::Openai,
            name: "OpenAI 主号".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(n1.id.clone()),
            local_port: Some(2202),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        st.antigravity.active_account_id = Some("ag-1".into());
        st.antigravity.gateway_port = Some(2200);

        // 1. All 3 different providers on the SAME node: ZERO conflicts!
        let claude_rt = crate::accounts::get_accounts_runtime_info(&st);
        let c1_rt = claude_rt.iter().find(|r| r.account_id == "claude-1").unwrap();
        assert!(c1_rt.ip_conflict_with.is_empty(), "Claude should not conflict with Antigravity/OpenAI");
        assert_eq!(c1_rt.shared_with_other_providers.len(), 2);

        let svc_rt = get_service_accounts_runtime_info(&st, None);
        let ag1_rt = svc_rt.iter().find(|r| r.account_id == "ag-1").unwrap();
        assert!(ag1_rt.ip_conflict_with.is_empty(), "Antigravity should not conflict with Claude/OpenAI");
        assert!(ag1_rt.is_active);
        assert_eq!(ag1_rt.shared_with_other_providers.len(), 2);

        let oa1_rt = svc_rt.iter().find(|r| r.account_id == "oa-1").unwrap();
        assert!(oa1_rt.ip_conflict_with.is_empty(), "OpenAI should not conflict with Claude/Antigravity");
        assert_eq!(oa1_rt.shared_with_other_providers.len(), 2);

        // 2. sing-box config builds cleanly: 4 unique inbounds (2081, 2200, 2201, 2202) sharing 1 deduplicated outbound!
        let cfg = build_multi_account_config(&st, None).expect("shared-node sing-box config builds");
        assert!(verify_fail_closed(&cfg));
        let cfg = crate::singbox::without_split(cfg);
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 4);
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        if let Some(bin) = crate::singbox::find_singbox_binary() {
            let tmp = std::env::temp_dir().join(format!("ag-shared-{}.json", uuid::Uuid::new_v4()));
            fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            let check_res = crate::singbox::check_config_with_singbox(&bin, &tmp);
            let _ = fs::remove_file(&tmp);
            assert!(check_res.is_ok(), "real sing-box check failed: {:?}", check_res);
        }

        // 3. Adding a SECOND Antigravity account on the SAME node triggers a SAME-PROVIDER conflict ONLY for Antigravity!
        st.service_accounts.push(ServiceAccount {
            id: "ag-2".into(),
            provider: ServiceProvider::Antigravity,
            name: "Gemini 副号".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(n1.id.clone()),
            local_port: Some(2203),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        let svc_rt2 = get_service_accounts_runtime_info(&st, None);
        let ag1_rt2 = svc_rt2.iter().find(|r| r.account_id == "ag-1").unwrap();
        let ag2_rt2 = svc_rt2.iter().find(|r| r.account_id == "ag-2").unwrap();
        let oa1_rt2 = svc_rt2.iter().find(|r| r.account_id == "oa-1").unwrap();
        assert!(!ag1_rt2.ip_conflict_with.is_empty());
        assert!(!ag2_rt2.ip_conflict_with.is_empty());
        assert!(oa1_rt2.ip_conflict_with.is_empty());
    }

    #[test]
    fn parse_clash_yaml_proxies_and_convert_to_fail_closed_hub_nodes() {
        let sample_yaml = r#"prepend: []
append:
- name: Antigravity-IP-082
  type: vmess
  server: 198.51.100.82
  port: 30000
  uuid: 00000000-0000-4000-8000-000000000082
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: tcp
  dialer-proxy: HP-Relay
- name: Antigravity-SOCKS5
  type: socks5
  server: 198.51.100.99
  port: 7365
  username: demo_user
  password: demo_password
  udp: false
delete: []
"#;
        let parsed = parse_clash_yaml_proxies(sample_yaml);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "Antigravity-IP-082");
        assert_eq!(parsed[0].proxy_type, "vmess");
        assert_eq!(parsed[0].port, 30000);
        assert_eq!(parsed[0].dialer_proxy.as_deref(), Some("HP-Relay"));

        assert_eq!(parsed[1].name, "Antigravity-SOCKS5");
        assert_eq!(parsed[1].proxy_type, "socks5");
        assert_eq!(parsed[1].username.as_deref(), Some("demo_user"));

        let sample_indented = r#"proxies:
  - name: Indented-VMess-WS
    type: vmess
    server: 198.51.100.88
    port: 443
    uuid: 00000000-0000-4000-8000-000000000088
    tls: true
    network: ws
    ws-opts:
      headers:
        Host: ws.example.com
      path: /ag-ws
    dialer-proxy: HP-Relay
"#;
        let parsed_ind = parse_clash_yaml_proxies(sample_indented);
        assert_eq!(parsed_ind.len(), 1);
        assert_eq!(parsed_ind[0].ws_host.as_deref(), Some("ws.example.com"));
        assert_eq!(parsed_ind[0].ws_path.as_deref(), Some("/ag-ws"));
        assert_eq!(parsed_ind[0].dialer_proxy.as_deref(), Some("HP-Relay"));

        let hub_vmess = clash_proxy_to_hub_node(&parsed[0], 7897).expect("vmess converts");
        assert_eq!(hub_vmess.protocol, Protocol::Vmess);
        assert!(hub_vmess.detour_enabled);
        let hub_socks = clash_proxy_to_hub_node(&parsed[1], 7897).expect("socks converts");
        assert_eq!(hub_socks.protocol, Protocol::Socks);
        assert!(hub_socks.detour_enabled);

        // Converted nodes must build a strictly fail-closed sing-box config!
        let mut st = default_state();
        st.nodes.push(hub_vmess.clone());
        st.nodes.push(hub_socks.clone());
        assert_eq!(
            match_clash_proxy_to_hub_node(&parsed[0], &st.nodes).map(|n| n.id.as_str()),
            Some(hub_vmess.id.as_str())
        );
        st.service_accounts.push(ServiceAccount {
            id: "ag-imported".into(),
            provider: ServiceProvider::Antigravity,
            name: "Adopted".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(hub_vmess.id.clone()),
            local_port: Some(2201),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        st.antigravity.active_account_id = Some("ag-imported".into());
        st.antigravity.gateway_port = Some(2200);
        let cfg = build_multi_account_config(&st, None).expect("builds config");
        assert!(verify_fail_closed(&cfg));
    }

    #[test]
    #[ignore = "requires local macOS host environment (~/.gemini / Clash Verge)"]
    fn live_machine_antigravity_discovery_smoke() {
        let st = crate::storage::load_state().unwrap_or_else(|_| default_state());
        let status = inspect_antigravity_clash_status(&st);
        let d = &status.discovery;
        eprintln!(
            "[live_discovery] detected={} needs_adoption={} logins={} clash_cur={:?} matched_hub={:?} clash_proxies={} unimported={} rules={} switch_script={}",
            d.detected,
            d.needs_adoption,
            d.logins.len(),
            d.legacy_clash_current_proxy,
            d.current_matched_hub_node_name,
            d.clash_proxies.len(),
            d.unimported_clash_node_count,
            d.existing_clash_rules.len(),
            d.switch_script_detected
        );
        // Must never panic; if oauth-token exists on this Mac, logins must be discovered with masked email
        let cli_tok = home_dir()
            .join(".gemini")
            .join("antigravity-cli")
            .join("antigravity-oauth-token");
        if cli_tok.is_file() {
            assert!(
                !d.logins.is_empty(),
                "Expected local agy CLI login to be auto-discovered"
            );
            for l in &d.logins {
                assert!(l.email_masked.contains("***"), "Email must be masked: {}", l.email_masked);
                assert_eq!(l.email_hash.len(), 16);
                eprintln!(
                    "[live_discovery] login={} sources={:?} auth={:?} model={:?}",
                    l.email_masked, l.sources, l.auth_method, l.cli_model
                );
            }
        }
    }

    #[test]
    fn clash_detour_health_detects_dead_leaf_and_recommends_healthy_peer() {
        let proxies = json!({
            "proxies": {
                "Final": { "type": "Selector", "now": "Proxies", "all": ["Proxies", "DIRECT"] },
                "Proxies": {
                    "type": "Selector",
                    "now": "TW-07",
                    "all": ["Traffic: 0 GB / 200 GB", "TW-07", "JP-01", "US-01", "Antigravity-Hub"]
                },
                "Traffic: 0 GB / 200 GB": { "type": "Trojan", "alive": true, "history": [{"delay": 10}] },
                "TW-07": { "type": "Trojan", "alive": false, "history": [{"delay": 0}] },
                "JP-01": { "type": "Trojan", "alive": true, "history": [{"delay": 88}] },
                "US-01": { "type": "Trojan", "alive": true, "history": [{"delay": 181}] },
                "Antigravity-Hub": { "type": "Http", "alive": true, "history": [{"delay": 5}] }
            }
        });
        let rules = json!({
            "rules": [
                { "type": "GeoIP", "payload": "cn", "proxy": "DIRECT" },
                { "type": "Match", "payload": "", "proxy": "Final" }
            ]
        });

        let st = evaluate_clash_detour_health(Some("rule"), &proxies, Some(&rules));
        assert!(!st.ok, "dead TW-07 leaf must be flagged unhealthy");
        assert_eq!(st.route_chain.as_deref(), Some("Final → Proxies → TW-07"));
        assert_eq!(st.selector_group.as_deref(), Some("Proxies"));
        assert_eq!(st.leaf_proxy.as_deref(), Some("TW-07"));
        assert_eq!(st.leaf_alive, Some(false));
        assert_eq!(st.recommended_proxy.as_deref(), Some("JP-01"));
        assert_eq!(st.recommended_delay_ms, Some(88));

        // Direct mode must also fail-closed
        let direct_st = evaluate_clash_detour_health(Some("direct"), &proxies, Some(&rules));
        assert!(!direct_st.ok);

        // When switched to healthy JP-01, health must become ok
        let mut healthy_proxies = proxies.clone();
        healthy_proxies["proxies"]["Proxies"]["now"] = json!("JP-01");
        let ok_st = evaluate_clash_detour_health(Some("rule"), &healthy_proxies, Some(&rules));
        assert!(ok_st.ok);
        assert_eq!(ok_st.leaf_proxy.as_deref(), Some("JP-01"));
        assert_eq!(ok_st.leaf_alive, Some(true));
    }

    #[test]
    fn failover_plan_ranks_healthy_candidates_and_skips_same_leaf_subgroups() {
        let proxies = json!({
            "proxies": {
                "Final": {
                    "type": "Selector",
                    "now": "AutoBest",
                    "all": ["AutoBest", "TW-07", "SG-02", "JP-01", "JP-Alias", "Dead-01", "DIRECT", "Antigravity-Hub"]
                },
                "AutoBest": { "type": "URLTest", "now": "TW-07", "all": ["TW-07", "JP-01"] },
                "JP-Alias": { "type": "Fallback", "now": "JP-01", "all": ["JP-01"] },
                "TW-07": { "type": "Trojan", "alive": true, "history": [{"delay": 55}] },
                "JP-01": { "type": "Trojan", "alive": true, "history": [{"delay": 82}] },
                "SG-02": { "type": "Trojan", "alive": true, "history": [{"delay": 140}] },
                "Dead-01": { "type": "Trojan", "alive": false, "history": [{"delay": 0}] },
                "Antigravity-Hub": { "type": "Http", "alive": true, "history": [{"delay": 5}] }
            }
        });
        let rules = json!({
            "rules": [{ "type": "Match", "payload": "", "proxy": "Final" }]
        });

        let plan = collect_clash_detour_failover_plan(Some("rule"), &proxies, Some(&rules))
            .expect("should build failover plan");
        assert_eq!(plan.selector_group, "Final");
        assert_eq!(plan.original_selection, "AutoBest");
        assert_eq!(plan.original_leaf, "TW-07");
        // Must skip AutoBest (current selection), TW-07 (same leaf), Dead-01, DIRECT, Antigravity-Hub,
        // and deduplicate JP-Alias vs JP-01 since both resolve to JP-01!
        assert_eq!(
            plan.candidates,
            vec![("JP-01".to_string(), Some(82)), ("SG-02".to_string(), Some(140))]
        );
    }

    #[test]
    fn nested_dead_region_selector_escalates_to_parent_proxies_group() {
        // Real-world nested Clash hierarchy: Final -> Proxies -> TW -> Taiwan-06,
        // where EVERY node in the TW region sub-group is offline while parent `Proxies`
        // has healthy nodes in other regions (NL, JP) as well as non-relay entries.
        let proxies = json!({
            "proxies": {
                "Final": { "type": "Selector", "now": "Proxies", "all": ["Proxies", "DIRECT"] },
                "Proxies": {
                    "type": "Selector",
                    "now": "TW",
                    "all": [
                        "Antigravity-IP-082",
                        "Traffic: 0 GB / 200 GB",
                        "TW",
                        "JP",
                        "🇨🇳 Taiwan | 06",
                        "🇯🇵 Japan | 01",
                        "🇳🇱 Netherlands | 02"
                    ]
                },
                "TW": {
                    "type": "Selector",
                    "now": "🇨🇳 Taiwan | 06",
                    "all": ["🇨🇳 Taiwan | 01", "🇨🇳 Taiwan | 06"]
                },
                "JP": {
                    "type": "Selector",
                    "now": "🇯🇵 Japan | 01",
                    "all": ["🇯🇵 Japan | 01"]
                },
                "Antigravity-IP-082": { "type": "VMess", "alive": true, "history": [{"delay": 10}] },
                "Traffic: 0 GB / 200 GB": { "type": "Trojan", "alive": true, "history": [{"delay": 5}] },
                "🇨🇳 Taiwan | 01": { "type": "Trojan", "alive": false, "history": [{"delay": 0}] },
                "🇨🇳 Taiwan | 06": { "type": "Trojan", "alive": false, "history": [{"delay": 0}] },
                "🇯🇵 Japan | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 76}] },
                "🇳🇱 Netherlands | 02": { "type": "Trojan", "alive": true, "history": [{"delay": 182}] }
            }
        });
        let rules = json!({
            "rules": [{ "type": "Match", "payload": "", "proxy": "Final" }]
        });

        let st = evaluate_clash_detour_health(Some("rule"), &proxies, Some(&rules));
        assert!(!st.ok);
        assert_eq!(
            st.route_chain.as_deref(),
            Some("Final → Proxies → TW → 🇨🇳 Taiwan | 06")
        );
        assert_eq!(st.selector_group.as_deref(), Some("Proxies"));
        assert_eq!(st.recommended_proxy.as_deref(), Some("🇯🇵 Japan | 01"));
        assert_eq!(st.recommended_delay_ms, Some(76));

        let plan = collect_clash_detour_failover_plan(Some("rule"), &proxies, Some(&rules))
            .expect("must escalate to parent Proxies selector when TW is completely dead");
        assert_eq!(plan.selector_group, "Proxies");
        assert_eq!(plan.original_selection, "TW");
        assert_eq!(plan.original_leaf, "🇨🇳 Taiwan | 06");
        // Direct leaf `🇯🇵 Japan | 01` beats alias group `JP` (same leaf, deduplicated).
        assert_eq!(
            plan.candidates,
            vec![
                ("🇯🇵 Japan | 01".to_string(), Some(76)),
                ("🇳🇱 Netherlands | 02".to_string(), Some(182)),
            ]
        );
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.steps[0].selector_group, "Proxies");
        assert_eq!(plan.steps[0].proxy_name, "🇯🇵 Japan | 01");
    }

    #[test]
    fn nested_selector_pick_steps_tries_same_region_then_escalates_to_parent() {
        let proxies = json!({
            "proxies": {
                "Final": { "type": "Selector", "now": "Proxies", "all": ["Proxies", "DIRECT"] },
                "Proxies": {
                    "type": "Selector",
                    "now": "TW",
                    "all": ["TW", "🇯🇵 Japan | 01", "🇸🇬 Singapore | 01", "🇳🇱 Netherlands | 02"]
                },
                "TW": {
                    "type": "Selector",
                    "now": "🇨🇳 Taiwan | 06",
                    "all": ["🇨🇳 Taiwan | 01", "🇨🇳 Taiwan | 02", "🇨🇳 Taiwan | 03", "🇨🇳 Taiwan | 06"]
                },
                "🇨🇳 Taiwan | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 40}] },
                "🇨🇳 Taiwan | 02": { "type": "Trojan", "alive": true, "history": [{"delay": 50}] },
                "🇨🇳 Taiwan | 03": { "type": "Trojan", "alive": true, "history": [{"delay": 60}] },
                "🇨🇳 Taiwan | 06": { "type": "Trojan", "alive": true, "history": [{"delay": 45}] },
                "🇯🇵 Japan | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 75}] },
                "🇸🇬 Singapore | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 95}] },
                "🇳🇱 Netherlands | 02": { "type": "Trojan", "alive": true, "history": [{"delay": 190}] }
            }
        });
        let rules = json!({
            "rules": [{ "type": "Match", "payload": "", "proxy": "Final" }]
        });

        let plan = collect_clash_detour_failover_plan(Some("rule"), &proxies, Some(&rules))
            .expect("should build multi-level plan");
        assert_eq!(plan.selector_group, "TW");
        let picked = plan.pick_steps_for_failover(4, 2);
        assert_eq!(
            picked,
            vec![
                ClashFailoverStep {
                    selector_group: "TW".to_string(),
                    proxy_name: "🇨🇳 Taiwan | 01".to_string(),
                    delay_ms: Some(40),
                },
                ClashFailoverStep {
                    selector_group: "TW".to_string(),
                    proxy_name: "🇨🇳 Taiwan | 02".to_string(),
                    delay_ms: Some(50),
                },
                ClashFailoverStep {
                    selector_group: "Proxies".to_string(),
                    proxy_name: "🇯🇵 Japan | 01".to_string(),
                    delay_ms: Some(75),
                },
                ClashFailoverStep {
                    selector_group: "Proxies".to_string(),
                    proxy_name: "🇸🇬 Singapore | 01".to_string(),
                    delay_ms: Some(95),
                },
            ]
        );
    }

    #[test]
    fn flat_proxies_failover_diversifies_regions_and_rotates_past_recently_failed() {
        let proxies = json!({
            "proxies": {
                "Final": { "type": "Selector", "now": "Proxies", "all": ["Proxies", "DIRECT"] },
                "Proxies": {
                    "type": "Selector",
                    "now": "🇭🇰 Hong Kong | 07",
                    "all": [
                        "🇭🇰 Hong Kong | 01",
                        "🇭🇰 Hong Kong | 02",
                        "🇭🇰 Hong Kong | 03",
                        "🇭🇰 Hong Kong | 07",
                        "🇯🇵 Japan | 01",
                        "🇸🇬 Singapore | 01",
                        "🇺🇸 United States | 01"
                    ]
                },
                "🇭🇰 Hong Kong | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 45}] },
                "🇭🇰 Hong Kong | 02": { "type": "Trojan", "alive": true, "history": [{"delay": 50}] },
                "🇭🇰 Hong Kong | 03": { "type": "Trojan", "alive": true, "history": [{"delay": 55}] },
                "🇭🇰 Hong Kong | 07": { "type": "Trojan", "alive": false, "history": [{"delay": 0}] },
                "🇯🇵 Japan | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 90}] },
                "🇸🇬 Singapore | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 110}] },
                "🇺🇸 United States | 01": { "type": "Trojan", "alive": true, "history": [{"delay": 210}] }
            }
        });
        let rules = json!({
            "rules": [{ "type": "Match", "payload": "", "proxy": "Final" }]
        });

        let plan = collect_clash_detour_failover_plan(Some("rule"), &proxies, Some(&rules))
            .expect("should build failover plan");

        // Pass 1 must diversify across HK / JP / SG / US instead of 4 HK clones!
        let round1 = plan.pick_steps_for_failover_diverse(4, 2, &HashSet::new());
        let names1: Vec<&str> = round1.iter().map(|s| s.proxy_name.as_str()).collect();
        assert_eq!(
            names1,
            vec![
                "🇭🇰 Hong Kong | 01",
                "🇯🇵 Japan | 01",
                "🇸🇬 Singapore | 01",
                "🇺🇸 United States | 01",
            ]
        );

        // Once HK-01 and JP-01 recently failed, round 2 skips them and explores HK-02 / SG-01 / US-01!
        let failed: HashSet<String> = [
            "🇭🇰 Hong Kong | 01".to_string(),
            "🇯🇵 Japan | 01".to_string(),
        ]
        .into_iter()
        .collect();
        let round2 = plan.pick_steps_for_failover_diverse(4, 2, &failed);
        let names2: Vec<&str> = round2.iter().map(|s| s.proxy_name.as_str()).collect();
        assert_eq!(
            names2,
            vec![
                "🇭🇰 Hong Kong | 02",
                "🇸🇬 Singapore | 01",
                "🇺🇸 United States | 01",
                "🇭🇰 Hong Kong | 03",
            ]
        );
    }

    #[test]
    fn clash_verge_disabled_detection_respects_system_proxy_and_tun_flags() {
        assert!(parse_clash_verge_disabled(
            "enable_tun_mode: false\nenable_system_proxy: false\nverge_mixed_port: 7897\n"
        ));
        assert!(parse_clash_verge_disabled(
            "enable_system_proxy: false\nverge_mixed_port: 7897\n"
        ));
        assert!(!parse_clash_verge_disabled(
            "enable_tun_mode: false\nenable_system_proxy: true\n"
        ));
        assert!(!parse_clash_verge_disabled(
            "enable_tun_mode: true\nenable_system_proxy: false\n"
        ));
        assert!(!parse_clash_verge_disabled("verge_mixed_port: 7897\n"));
    }
}
