//! Tauri commands for IP node pool management, SOCKS5 gateways, probes, and embedded checkers.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{
    webview::{NewWindowResponse, WebviewBuilder},
    AppHandle, LogicalPosition, LogicalSize, Manager, Rect, State, WebviewUrl,
};
use uuid::Uuid;

use crate::accounts::{open_checkers_in_isolated_browser, sync_runtime_scripts};
use crate::antigravity::{
    inspect_clash_detour_health, prepare_clash_detour_failover, select_clash_group_proxy,
    switch_clash_detour_to_healthy_node, sync_antigravity_clash_scripts_if_enabled,
};
use crate::commands::{
    auto_reload_if_running, auto_reload_singbox_if_running, validate_custom_socks_port,
    validate_detour_host,
};
use crate::hardware_slots::{stop_hardware_slot_containers, unregister_slot_from_host_magpie};
use crate::installer::verify_firewall_ready_for_launch;
use crate::magpie_bridge::{magpie_config_dir, sync_magpie_providers_proxies};
use crate::models::{
    AccountKind, ActionFeedback, AppState, BatchImportResult, CustomCheckerSite, HardwareSlot,
    LegacyImportResult, NodeProbeResult, Protocol,
};
use crate::parser::{build_residential_proxy_node, export_node_link, parse_links_batch};
use crate::singbox::{
    check_url_via_local_proxy, is_live_config_in_sync, probe_node_ephemeral,
    restricted_region_name, switch_residential_protocol, terminate_inspector_process,
};
use crate::storage::{
    allocate_socks_port, allocate_socks_port_excluding, import_legacy_nodes_from_claude_proxy,
    is_port_listening, save_state,
};
use crate::ManagedState;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmbeddedViewInfo {
    pub ok: bool,
    pub port: u16,
    pub timezone: String,
    pub url: String,
    pub cached: bool,
}

fn check_macos_webview_proxy_supported() -> Result<(), String> {
    let ver = crate::sys_fast::macos_product_version();
    if ver.is_empty() {
        return Err("无法检测 macOS 版本".to_string());
    }
    let major: u32 = ver
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    if major < 14 {
        return Err(format!(
            "当前 macOS {ver} 低于 14.0，系统 WKWebView 不支持独立代理配置（proxyConfigurations）；为防暴露真实 IP，已拒绝在应用内直开原网页，请改用「外置隔离 Chrome 打开」。"
        ));
    }
    Ok(())
}

fn validate_checker_https_url(raw: &str) -> Result<url::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err("无效的检测网址".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "请输入有效的 https:// 网址".to_string())?;
    if parsed.scheme() != "https" {
        return Err("安全限制：内嵌网页仅允许 https:// 协议".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "网址缺少有效域名".to_string())?;
    if crate::parser::is_private_or_local_host(host) {
        return Err("安全限制：禁止在内嵌视图中访问内网或回环地址".to_string());
    }
    Ok(parsed)
}

fn build_embedded_hardening_script(timezone: &str) -> String {
    let safe_tz: String = timezone
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
        .collect();
    let tz_final = if safe_tz.is_empty() {
        "America/Los_Angeles".to_string()
    } else {
        safe_tz
    };
    let tz_json = serde_json::to_string(&tz_final).unwrap_or_else(|_| "\"America/Los_Angeles\"".into());

    format!(
        r#"(function() {{
  // 1. Hard-disable WebRTC in ALL frames so WKWebView can NEVER leak UDP STUN outside sing-box proxy!
  try {{
    var BlockedRTC = function() {{
      throw new Error("WebRTC disabled by Isola anti-leak guard");
    }};
    Object.defineProperty(window, "RTCPeerConnection", {{ value: BlockedRTC, configurable: false, writable: false }});
    Object.defineProperty(window, "webkitRTCPeerConnection", {{ value: BlockedRTC, configurable: false, writable: false }});
    if ("mozRTCPeerConnection" in window) {{
      Object.defineProperty(window, "mozRTCPeerConnection", {{ value: BlockedRTC, configurable: false, writable: false }});
    }}
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {{
      navigator.mediaDevices.getUserMedia = function() {{ return Promise.reject(new Error("Disabled")); }};
    }}
  }} catch (e) {{}}

  // 2. Keep Cloudflare Turnstile challenge iframes untouched (locale/Intl) so interactive verification works cleanly
  try {{
    var host = (window.location && window.location.hostname) || "";
    if (host === "challenges.cloudflare.com" || host.endsWith(".challenges.cloudflare.com")) {{
      return;
    }}
  }} catch (e) {{}}

  // 3. Lock browser language to en-US (never leak macOS zh-Hans-CN)
  try {{
    Object.defineProperty(navigator, "language", {{ get: function() {{ return "en-US"; }}, configurable: true }});
    Object.defineProperty(navigator, "languages", {{ get: function() {{ return ["en-US", "en"]; }}, configurable: true }});
  }} catch (e) {{}}

  // 4. Lock default timezone & getTimezoneOffset to the proxy node's IANA timezone (never leak Asia/Shanghai)
  try {{
    var TARGET_TZ = {tz_json};
    var OrigDTF = Intl.DateTimeFormat;
    var PatchedDTF = function(locales, options) {{
      var opts = options ? Object.assign({{}}, options) : {{}};
      if (!opts.timeZone) {{
        opts.timeZone = TARGET_TZ;
      }}
      return new OrigDTF(locales || "en-US", opts);
    }};
    PatchedDTF.prototype = OrigDTF.prototype;
    PatchedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf.bind(OrigDTF);
    Intl.DateTimeFormat = PatchedDTF;

    var parts = new OrigDTF("en-US", {{ timeZone: TARGET_TZ, timeZoneName: "longOffset" }}).formatToParts(new Date());
    var tzPart = parts.find(function(p) {{ return p.type === "timeZoneName"; }});
    if (tzPart) {{
      var offsetMin = 0;
      if (tzPart.value !== "GMT" && tzPart.value !== "UTC") {{
        var m = tzPart.value.match(/GMT([+-])(\d{{1,2}}):?(\d{{0,2}})/);
        if (m) {{
          var sign = m[1] === "+" ? 1 : -1;
          offsetMin = -(sign * (parseInt(m[2], 10) * 60 + parseInt(m[3] || "0", 10)));
        }}
      }}
      Date.prototype.getTimezoneOffset = function() {{ return offsetMin; }};
    }}
  }} catch (e) {{}}
}})();"#
    )
}

pub(crate) fn close_embedded_session_inner(app: &AppHandle, mgr: &ManagedState) {
    let (labels, ephemeral) = {
        let Ok(mut sess) = mgr.embedded_viewer.lock() else {
            return;
        };
        let labels: Vec<String> = sess.webviews.values().cloned().collect();
        sess.webviews.clear();
        sess.active_url = None;
        sess.node_id = None;
        sess.port = None;
        let ep = sess.ephemeral_proxy.take();
        (labels, ep)
    };

    for label in labels {
        if let Some(wv) = app.get_webview(&label) {
            let _ = wv.close();
        }
    }

    if let Some((pid, cfg_path)) = ephemeral {
        terminate_inspector_process(pid, &cfg_path);
        if let Ok(mut list) = mgr.singbox.inspector_registry().lock() {
            list.retain(|(p, _)| *p != pid);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateNodeInput {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    pub detour_enabled: bool,
    pub detour_host: String,
    pub detour_port: u16,
    #[serde(default)]
    pub local_socks_enabled: Option<bool>,
    #[serde(default)]
    pub local_socks_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddResidentialNodeInput {
    pub name: Option<String>,
    pub protocol: Protocol,
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default)]
    pub detour_enabled: bool,
    #[serde(default)]
    pub detour_host: String,
    #[serde(default)]
    pub detour_port: u16,
    #[serde(default)]
    pub local_socks_enabled: bool,
    #[serde(default)]
    pub local_socks_port: Option<u16>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ImportBatchOptions {
    #[serde(default)]
    pub default_detour_for_proxy: bool,
    #[serde(default)]
    pub detour_host: Option<String>,
    #[serde(default)]
    pub detour_port: Option<u16>,
    #[serde(default)]
    pub enable_local_socks: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedNodeItem {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub link: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportNodesResult {
    pub items: Vec<ExportedNodeItem>,
    pub combined_text: String,
    pub errors: Vec<String>,
}

#[tauri::command]
pub fn export_node_links(
    node_ids: Option<Vec<String>>,
    mgr: State<'_, ManagedState>,
) -> Result<ExportNodesResult, String> {
    let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    let selected: Vec<&crate::models::ProxyNode> = match node_ids {
        Some(ids) if !ids.is_empty() => ids
            .iter()
            .filter_map(|id| guard.nodes.iter().find(|n| &n.id == id))
            .collect(),
        _ => guard.nodes.iter().collect(),
    };

    let mut items = Vec::with_capacity(selected.len());
    let mut errors = Vec::new();
    for node in selected {
        match export_node_link(node) {
            Ok(link) => items.push(ExportedNodeItem {
                id: node.id.clone(),
                name: node.name.clone(),
                protocol: node.protocol.clone(),
                link,
            }),
            Err(err) => errors.push(err),
        }
    }
    let combined_text = items
        .iter()
        .map(|i| i.link.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ExportNodesResult {
        items,
        combined_text,
        errors,
    })
}

#[tauri::command]
pub async fn import_nodes_batch(
    raw_text: String,
    options: Option<ImportBatchOptions>,
    mgr: State<'_, ManagedState>,
) -> Result<BatchImportResult, String> {
    let opts = options.unwrap_or_default();
    let detour_host = validate_detour_host(opts.detour_host.as_deref().unwrap_or("127.0.0.1"))?;
    let detour_port = opts
        .detour_port
        .filter(|p| *p > 0)
        .unwrap_or_else(|| crate::installer::detect_clash_local().unwrap_or(7897));

    // Parse links + concurrent DNS validation off the UI/Tokio thread!
    let (mut imported, errors) = tokio::task::spawn_blocking(move || parse_links_batch(&raw_text))
        .await
        .map_err(|e| format!("批量解析节点线程异常: {e}"))?;

    let mut need_reload = false;
    let snapshot_opt = if !imported.is_empty() {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let mut extra_used = std::collections::HashSet::new();
        for node in &mut imported {
            if matches!(node.protocol, Protocol::Http | Protocol::Socks) && opts.default_detour_for_proxy {
                node.detour_enabled = true;
                node.detour_host = detour_host.clone();
                node.detour_port = detour_port;
            }
            if opts.enable_local_socks {
                let port = allocate_socks_port_excluding(&guard, &extra_used)?;
                extra_used.insert(port);
                node.local_socks_enabled = true;
                node.local_socks_port = Some(port);
                need_reload = true;
            }
            guard.nodes.push(node.clone());
        }
        save_state(&guard)?;
        Some(guard.clone())
    } else {
        None
    };

    if need_reload {
        if let Some(snapshot) = snapshot_opt {
            let singbox = Arc::clone(&mgr.singbox);
            tokio::task::spawn_blocking(move || singbox.start_or_reload(&snapshot).map(|_| ()))
                .await
                .map_err(|e| format!("重载引擎线程异常: {e}"))??;
        }
    }

    Ok(BatchImportResult {
        imported: imported.iter().map(|n| n.redacted()).collect(),
        errors,
    })
}

#[tauri::command]
pub async fn add_residential_node(
    input: AddResidentialNodeInput,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let detour_host = validate_detour_host(if input.detour_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        &input.detour_host
    })?;
    let detour_port = if input.detour_port == 0 {
        crate::installer::detect_clash_local().unwrap_or(7897)
    } else {
        input.detour_port
    };

    // Build & DNS-validate node OUTSIDE app_state lock on blocking pool!
    let local_socks_enabled = input.local_socks_enabled;
    let custom_socks_port = input.local_socks_port;
    let mut node = tokio::task::spawn_blocking(move || {
        build_residential_proxy_node(
            input.name,
            input.protocol,
            &input.server,
            input.server_port,
            input.username.as_deref(),
            input.password.as_deref(),
            input.use_tls,
            input.detour_enabled,
            detour_host,
            detour_port,
            local_socks_enabled,
            None,
        )
    })
    .await
    .map_err(|e| format!("构建节点线程异常: {e}"))??;

    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if local_socks_enabled {
            let socks_port = match custom_socks_port {
                Some(p) if p > 0 => validate_custom_socks_port(&guard, None, p)?,
                _ => allocate_socks_port(&guard)?,
            };
            node.local_socks_port = Some(socks_port);
        }
        guard.nodes.push(node);
        save_state(&guard)?;
        guard.clone()
    };

    let singbox = Arc::clone(&mgr.singbox);
    let snap_bg = snapshot.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _ = sync_antigravity_clash_scripts_if_enabled(&snap_bg);
        if local_socks_enabled {
            singbox.start_or_reload(&snap_bg).map(|_| ())
        } else {
            auto_reload_singbox_if_running(&singbox, &snap_bg)
        }
    })
    .await
    .map_err(|e| format!("应用节点配置线程异常: {e}"))??;

    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
pub async fn toggle_node_local_socks(
    node_id: String,
    enabled: bool,
    custom_port: Option<u16>,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let (snapshot, bound_port, detour_enabled, detour_host, detour_port) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let target_port = if enabled {
            match custom_port {
                Some(p) if p > 0 => Some(validate_custom_socks_port(&guard, Some(&node_id), p)?),
                _ => {
                    let existing = guard
                        .nodes
                        .iter()
                        .find(|n| n.id == node_id)
                        .and_then(|n| n.local_socks_port);
                    match existing {
                        Some(p) => Some(validate_custom_socks_port(&guard, Some(&node_id), p)?),
                        None => Some(allocate_socks_port(&guard)?),
                    }
                }
            }
        } else {
            None
        };
        let node = guard
            .nodes
            .iter_mut()
            .find(|n| n.id == node_id)
            .ok_or_else(|| "未找到该代理节点".to_string())?;
        node.local_socks_enabled = enabled;
        if enabled {
            node.local_socks_port = target_port;
        }
        let d_en = node.detour_enabled;
        let d_host = node.detour_host.clone();
        let d_port = node.detour_port;
        save_state(&guard)?;
        (guard.clone(), target_port, d_en, d_host, d_port)
    };

    if enabled {
        mgr.singbox.start_or_reload(&snapshot)?;
        // Immediately verify end-to-end reachability so we NEVER show a false-green SOCKS5 chip!
        if let Some(port) = bound_port {
            if detour_enabled && !is_port_listening(detour_port) {
                mgr.singbox.record_node_live_probe(
                    &node_id,
                    false,
                    Some(format!(
                        "本地 Clash 跳板端口 {detour_host}:{detour_port} 未监听，请先启动 Clash Verge。"
                    )),
                );
            } else if detour_enabled {
                let cd = inspect_clash_detour_health();
                if cd.checked && !cd.ok {
                    mgr.singbox.record_node_live_probe(&node_id, false, cd.detail);
                } else {
                    match run_quick_socks5_connectivity_check(port).await {
                        Ok(_) => mgr.singbox.record_node_live_probe(&node_id, true, None),
                        Err(e) => mgr.singbox.record_node_live_probe(&node_id, false, Some(e)),
                    }
                }
            } else {
                match run_quick_socks5_connectivity_check(port).await {
                    Ok(_) => mgr.singbox.record_node_live_probe(&node_id, true, None),
                    Err(e) => mgr.singbox.record_node_live_probe(&node_id, false, Some(e)),
                }
            }
        }
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

async fn run_quick_socks5_connectivity_check(port: u16) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        let out = curl_via_socks5_clean(
            port,
            &["--connect-timeout", "5", "--max-time", "8", "https://api.ipify.org"],
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "端口 127.0.0.1:{port} 端到端实测失败（{}）",
                if err.is_empty() {
                    "连接超时或上游返回 EOF"
                } else {
                    &err
                }
            ));
        }
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ip.parse::<IpAddr>().is_err() {
            return Err(format!("端口 127.0.0.1:{port} 未返回有效出口 IP（收到: {ip}）"));
        }
        Ok(ip)
    })
    .await
    .map_err(|e| format!("快速连通性检测线程异常: {e}"))?
}

#[tauri::command]
pub async fn switch_clash_detour_node(
    preferred_proxy: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let singbox = Arc::clone(&mgr.singbox);
    let res = tokio::task::spawn_blocking(move || {
        let res = switch_clash_detour_to_healthy_node(preferred_proxy.as_deref())?;
        singbox.mark_detour_nodes_recovered(&snapshot);
        Ok::<ActionFeedback, String>(res)
    })
    .await
    .map_err(|e| format!("切换 Clash 跳板线程异常: {e}"))??;
    mgr.wake_health_monitor();
    Ok(res)
}

struct StrictSocksProbeReport {
    exit_ip: String,
    google_status: u16,
    anthropic_status: u16,
    elapsed_ms: u128,
}

fn curl_via_socks5_clean(port: u16, extra_args: &[&str]) -> Result<std::process::Output, String> {
    let proxy = format!("127.0.0.1:{port}");
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args([
            // -q (must be first): ignore ~/.curlrc. --noproxy '': never bypass the node.
            "-q",
            "--noproxy",
            "",
            "--socks5-hostname",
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

/// Strictly verify a local SOCKS5 port end-to-end across 4 concurrent checks:
/// 1) `https://api.ipify.org` -> valid public exit IP
/// 2) `https://www.google.com/generate_204` -> HTTP 200/204 (catches HTTP CONNECT EOF immediately!)
/// 3) `https://api.anthropic.com/v1/messages` -> real TLS/HTTP response 200..=499 (no proxy EOF/reset)
/// 4) `https://sentry.io` -> MUST FAIL (proves sing-box fail-closed telemetry block is live)
async fn run_strict_socks5_live_probe(port: u16) -> Result<StrictSocksProbeReport, String> {
    let started = Instant::now();
    tokio::task::spawn_blocking(move || {
        let (ip_res, google_res, anthropic_res, sentry_res) = std::thread::scope(|s| {
            let h1 = s.spawn(|| curl_via_socks5_clean(port, &["https://api.ipify.org"]));
            let h2 = s.spawn(|| {
                curl_via_socks5_clean(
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
                curl_via_socks5_clean(
                    port,
                    &[
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "https://api.anthropic.com/v1/messages",
                    ],
                )
            });
            let h4 = s.spawn(|| {
                curl_via_socks5_clean(
                    port,
                    &[
                        "--max-time",
                        "6",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "https://sentry.io/",
                    ],
                )
            });
            (
                h1.join().unwrap_or_else(|_| Err("ipify 探测线程崩溃".to_string())),
                h2.join().unwrap_or_else(|_| Err("Google 探测线程崩溃".to_string())),
                h3.join().unwrap_or_else(|_| Err("Anthropic 探测线程崩溃".to_string())),
                h4.join().unwrap_or_else(|_| Err("遥测拦截探测线程崩溃".to_string())),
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
                "真实 HTTPS 网站连通失败 (www.google.com HTTP {google_code}): {}。若为住宅代理，通常因上游 HTTP CONNECT 断连，需改用 SOCKS5 协议。",
                if err.is_empty() { "连接意外中断" } else { &err }
            ));
        }

        let anthropic_out = anthropic_res?;
        let anthropic_code: u16 = String::from_utf8_lossy(&anthropic_out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if !anthropic_out.status.success() || !(200..=499).contains(&anthropic_code) {
            let err = String::from_utf8_lossy(&anthropic_out.stderr)
                .trim()
                .to_string();
            return Err(format!(
                "Anthropic / Cloudflare TLS 握手失败 (HTTP {anthropic_code}): {}",
                if err.is_empty() { "上游重置连接 (EOF)" } else { &err }
            ));
        }

        let sentry_out = sentry_res?;
        let sentry_code: u16 = String::from_utf8_lossy(&sentry_out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if sentry_out.status.success() && sentry_code > 0 {
            return Err(format!(
                "安全告警：遥测域名 sentry.io 未被拦截（返回 HTTP {sentry_code}），请立即重载代理引擎！"
            ));
        }

        Ok(StrictSocksProbeReport {
            exit_ip,
            google_status: google_code,
            anthropic_status: anthropic_code,
            elapsed_ms: started.elapsed().as_millis(),
        })
    })
    .await
    .map_err(|e| format!("执行 SOCKS5 严格实测线程异常: {e}"))?
}

#[tauri::command]
pub async fn test_node_local_socks(
    node_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    // The probe curls api.anthropic.com outside the L1 sandbox: require the L2 pf guard first.
    verify_firewall_ready_for_launch()?;
    let (snapshot, node_name, port, detour_enabled, detour_host, detour_port, is_proxy_proto) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .ok_or_else(|| "未找到该代理节点".to_string())?;
        if !node.local_socks_enabled {
            return Err("该节点尚未开放本地 SOCKS5 端口，请先点击「开放 SOCKS5」".to_string());
        }
        let p = node
            .local_socks_port
            .ok_or_else(|| "该节点尚未分配本地 SOCKS5 端口".to_string())?;
        (
            guard.clone(),
            node.name.clone(),
            p,
            node.detour_enabled,
            node.detour_host.clone(),
            node.detour_port,
            matches!(node.protocol, Protocol::Http | Protocol::Socks),
        )
    };

    if detour_enabled && is_proxy_proto && !is_port_listening(detour_port) {
        let msg = format!(
            "未检测到本地 Clash 跳板端口 {detour_host}:{detour_port}，请先启动 Clash 后再测。"
        );
        mgr.singbox
            .record_node_live_probe(&node_id, false, Some(msg.clone()));
        return Err(msg);
    }

    let mut clash_auto_switch_note: Option<String> = None;
    if detour_enabled {
        let cd = inspect_clash_detour_health();
        if cd.checked && !cd.ok {
            if crate::antigravity::is_clash_verge_disabled_by_user() {
                let detail = format!(
                    "Clash 系统代理与虚拟网卡已关闭且当前节点不可用；请开启 Clash 并切换可用节点，或在编辑中关闭「Clash 跳板」改为直连。（{}）",
                    cd.detail.as_deref().unwrap_or("当前节点离线")
                );
                mgr.singbox
                    .record_node_live_probe(&node_id, false, Some(detail.clone()));
                return Ok(ActionFeedback {
                    ok: false,
                    message: format!("SOCKS5 127.0.0.1:{port} 无法连通：Clash 已关闭且当前节点离线"),
                    detail: Some(detail),
                });
            }
            let switched = tokio::task::spawn_blocking(|| switch_clash_detour_to_healthy_node(None))
                .await
                .ok()
                .and_then(|r| r.ok());
            if let Some(fb) = switched {
                clash_auto_switch_note = Some(format!("{} · ", fb.message));
                tokio::time::sleep(Duration::from_millis(120)).await;
            } else {
                mgr.singbox
                    .record_node_live_probe(&node_id, false, cd.detail.clone());
                return Ok(ActionFeedback {
                    ok: false,
                    message: format!(
                        "SOCKS5 127.0.0.1:{port} 无法连通：Clash 跳板当前节点异常且未找到可用备选节点"
                    ),
                    detail: cd.detail,
                });
            }
        }
    }

    // Auto-reconcile first: NEVER test against a stale sing-box/config.json!
    let mut synced_just_now = false;
    if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
        mgr.singbox.start_or_reload(&snapshot)?;
        synced_just_now = true;
    }

    if !crate::singbox::hub_owns_port(port) {
        return Err(format!(
            "本地 SOCKS5 端口 127.0.0.1:{port} 未由本软件的 sing-box 监听（未在监听或被其他程序占用），已取消测试。请确认代理引擎已运行。"
        ));
    }

    match run_strict_socks5_live_probe(port).await {
        Ok(rep) => {
            mgr.singbox.record_node_live_probe(&node_id, true, None);
            let anthropic_note = if rep.anthropic_status == 403 {
                format!("Anthropic 403(⚠️风控)")
            } else {
                format!("Anthropic {} ✓", rep.anthropic_status)
            };
            let sync_note = if synced_just_now {
                "已先自动同步重载引擎 · "
            } else {
                ""
            };
            let clash_note = clash_auto_switch_note.as_deref().unwrap_or("");
            Ok(ActionFeedback {
                ok: true,
                message: format!(
                    "「{node_name}」SOCKS5 严格实测通过 · 出口 IP {} ({}ms)",
                    rep.exit_ip, rep.elapsed_ms
                ),
                detail: Some(format!(
                    "{clash_note}{sync_note}Google {} ✓ · {anthropic_note} · 遥测拦截 ✓ · 本地地址 socks5://127.0.0.1:{port}（指纹浏览器选 SOCKS5，主机 127.0.0.1，端口 {port}，账密留空）",
                    rep.google_status
                )),
            })
        }
        Err(first_err) => {
            // If Clash detour is enabled and the probe failed, try switching Clash node immediately
            // before concluding the residential proxy itself is broken.
            if detour_enabled {
                let failover = tokio::task::spawn_blocking(|| prepare_clash_detour_failover(true))
                    .await
                    .ok();
                if let Some((cd_live, Some(plan))) = failover {
                    let clash_bad = cd_live.checked && !cd_live.ok;
                    let max_tries = if clash_bad { 3 } else { 2 };
                    let mut recovered_via_clash = None;
                    for (cand, _) in plan.candidates.iter().take(max_tries) {
                        let grp = plan.selector_group.clone();
                        let c = cand.clone();
                        let old = plan.original_leaf.clone();
                        let sw_ok = tokio::task::spawn_blocking(move || {
                            select_clash_group_proxy(&grp, &c, Some(&old))
                        })
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .is_some_and(|after| after.ok);
                        if !sw_ok {
                            continue;
                        }
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        if let Ok(rep) = run_strict_socks5_live_probe(port).await {
                            recovered_via_clash = Some((cand.clone(), rep));
                            break;
                        }
                    }
                    if let Some((new_proxy, rep)) = recovered_via_clash {
                        mgr.singbox.record_node_live_probe(&node_id, true, None);
                        let anthropic_note = if rep.anthropic_status == 403 {
                            "Anthropic 403(⚠️风控)".to_string()
                        } else {
                            format!("Anthropic {} ✓", rep.anthropic_status)
                        };
                        return Ok(ActionFeedback {
                            ok: true,
                            message: format!(
                                "已自动切换 Clash 至「{new_proxy}」·「{node_name}」实测通过 · 出口 IP {} ({}ms)",
                                rep.exit_ip, rep.elapsed_ms
                            ),
                            detail: Some(format!(
                                "代理组 {}：{} → {} · Google {} ✓ · {anthropic_note} · 遥测拦截 ✓ · 本地地址 socks5://127.0.0.1:{port}",
                                plan.selector_group,
                                plan.original_leaf,
                                new_proxy,
                                rep.google_status
                            )),
                        });
                    } else if !clash_bad {
                        let grp = plan.selector_group.clone();
                        let orig = plan.original_selection.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            select_clash_group_proxy(&grp, &orig, None)
                        })
                        .await;
                    }
                }
            }
            // Self-heal: if this residential node is still configured as HTTP upstream (e.g. Webshare HTTP CONNECT
            // resetting HTTPS/Cloudflare connections with EOF), test SOCKS5 with the SAME strict 4-way probe,
            // persist onto the fresh node, reload sing-box loudly, and re-verify on the ACTUAL live port!
            let cur_node = {
                let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
                guard.nodes.iter().find(|n| n.id == node_id).cloned()
            };
            if let Some(ref cur) = cur_node {
                if cur.protocol == Protocol::Http {
                    if let Some(socks_node) = switch_residential_protocol(cur, Protocol::Socks) {
                        if let Ok((test_port, test_pid, test_cfg)) =
                            mgr.singbox.spawn_inspector_proxy(&socks_node)
                        {
                            let retry_res = run_strict_socks5_live_probe(test_port).await;
                            terminate_inspector_process(test_pid, &test_cfg);
                            if let Ok(mut list) = mgr.singbox.inspector_registry().lock() {
                                list.retain(|(p, _)| *p != test_pid);
                            }
                            if retry_res.is_ok() {
                                let updated_snapshot = {
                                    let mut guard =
                                        mgr.app_state.lock().map_err(|e| e.to_string())?;
                                    if let Some(n) =
                                        guard.nodes.iter_mut().find(|n| n.id == node_id)
                                    {
                                        if let Some(up) =
                                            switch_residential_protocol(n, Protocol::Socks)
                                        {
                                            *n = up;
                                        }
                                    }
                                    save_state(&guard)?;
                                    guard.clone()
                                };
                                // Reload sing-box loudly (NEVER swallow errors!) and verify the LIVE port!
                                mgr.singbox.start_or_reload(&updated_snapshot)?;
                                let live_rep = run_strict_socks5_live_probe(port).await?;
                                mgr.singbox.record_node_live_probe(&node_id, true, None);
                                let anthropic_note = if live_rep.anthropic_status == 403 {
                                    "Anthropic 403(⚠️风控)".to_string()
                                } else {
                                    format!("Anthropic {} ✓", live_rep.anthropic_status)
                                };
                                return Ok(ActionFeedback {
                                    ok: true,
                                    message: format!(
                                        "「{node_name}」已自动切换为 SOCKS5 上游并严格实测通过 · 出口 IP {} ({}ms)",
                                        live_rep.exit_ip, live_rep.elapsed_ms
                                    ),
                                    detail: Some(format!(
                                        "Google {} ✓ · {anthropic_note} · 遥测拦截 ✓ · 本地地址 socks5://127.0.0.1:{port} 已同步重载生效",
                                        live_rep.google_status
                                    )),
                                });
                            }
                        }
                    }
                }
            }

            let final_detail = if detour_enabled {
                let cd = inspect_clash_detour_health();
                if cd.checked && !cd.ok {
                    format!(
                        "{}（底层报错：{}）",
                        cd.detail.unwrap_or_default(),
                        first_err
                    )
                } else {
                    first_err
                }
            } else {
                first_err
            };
            mgr.singbox
                .record_node_live_probe(&node_id, false, Some(final_detail.clone()));
            Ok(ActionFeedback {
                ok: false,
                message: format!("SOCKS5 127.0.0.1:{port} 严格实测未通过"),
                detail: Some(final_detail),
            })
        }
    }
}

#[tauri::command]
pub fn import_legacy_nodes(mgr: State<'_, ManagedState>) -> Result<LegacyImportResult, String> {
    let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    let result = import_legacy_nodes_from_claude_proxy(&guard.nodes)?;
    if !result.imported.is_empty() {
        guard.nodes.extend(result.imported.clone());
        save_state(&guard)?;
    }
    Ok(LegacyImportResult {
        imported: result.imported.iter().map(|n| n.redacted()).collect(),
        skipped_duplicates: result.skipped_duplicates,
    })
}

#[tauri::command]
pub async fn update_node(input: UpdateNodeInput, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
    let detour_host = validate_detour_host(&input.detour_host)?;
    if input.detour_enabled && input.detour_port == 0 {
        return Err("启用 Clash 跳板时，端口必须在 1-65535 之间".to_string());
    }

    let (snapshot, enabled_socks) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let next_socks_enabled = match input.local_socks_enabled {
            Some(v) => v,
            None => guard
                .nodes
                .iter()
                .find(|n| n.id == input.id)
                .map(|n| n.local_socks_enabled)
                .unwrap_or(false),
        };
        let next_socks_port = if next_socks_enabled {
            match input.local_socks_port {
                Some(p) if p > 0 => Some(validate_custom_socks_port(&guard, Some(&input.id), p)?),
                _ => {
                    let existing = guard
                        .nodes
                        .iter()
                        .find(|n| n.id == input.id)
                        .and_then(|n| n.local_socks_port);
                    match existing {
                        Some(p) => Some(validate_custom_socks_port(&guard, Some(&input.id), p)?),
                        None => Some(allocate_socks_port(&guard)?),
                    }
                }
            }
        } else {
            guard
                .nodes
                .iter()
                .find(|n| n.id == input.id)
                .and_then(|n| n.local_socks_port)
        };

        let node = guard
            .nodes
            .iter_mut()
            .find(|n| n.id == input.id)
            .ok_or_else(|| "未找到该代理节点".to_string())?;
        if let Some(target_proto) = input.protocol {
            if target_proto != node.protocol {
                if let Some(switched) = switch_residential_protocol(node, target_proto) {
                    *node = switched;
                }
            }
        }
        node.name = input.name.trim().to_string();
        node.detour_enabled = input.detour_enabled;
        node.detour_host = detour_host;
        node.detour_port = input.detour_port;
        node.local_socks_enabled = next_socks_enabled;
        node.local_socks_port = next_socks_port;
        save_state(&guard)?;
        (guard.clone(), next_socks_enabled)
    };
    let singbox = Arc::clone(&mgr.singbox);
    let snap_bg = snapshot.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _ = sync_antigravity_clash_scripts_if_enabled(&snap_bg);
        if enabled_socks {
            singbox.start_or_reload(&snap_bg).map(|_| ())
        } else {
            auto_reload_singbox_if_running(&singbox, &snap_bg)
        }
    })
    .await
    .map_err(|e| format!("更新节点线程异常: {e}"))??;
    mgr.wake_health_monitor();
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
pub async fn delete_node(node_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
    let (snapshot, touched_magpie, stopped_slots) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.nodes.retain(|n| n.id != node_id);
        for acc in &mut guard.accounts {
            if acc.node_id.as_deref() == Some(node_id.as_str()) {
                acc.node_id = None;
            }
        }
        let mut touched_mb = false;
        for b in &mut guard.magpie_bindings {
            if b.node_id.as_deref() == Some(node_id.as_str()) {
                b.node_id = None;
                touched_mb = true;
            }
        }
        if guard
            .magpie_signin_slot
            .as_ref()
            .map(|s| s.node_id == node_id)
            .unwrap_or(false)
        {
            guard.magpie_signin_slot = None;
        }
        for sa in &mut guard.service_accounts {
            if sa.node_id.as_deref() == Some(node_id.as_str()) {
                sa.node_id = None;
            }
        }
        let mut stopped_slots: Vec<HardwareSlot> = Vec::new();
        for s in &mut guard.hardware_slots {
            if s.node_id.as_deref() == Some(node_id.as_str()) {
                s.node_id = None;
                if s.enabled {
                    s.enabled = false;
                    stopped_slots.push(s.clone());
                }
            }
        }
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), touched_mb, stopped_slots)
    };
    let singbox = Arc::clone(&mgr.singbox);
    let snap_bg = snapshot.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        if stopped_slots.len() > 1 {
            std::thread::scope(|sc| {
                for s in &stopped_slots {
                    sc.spawn(move || stop_hardware_slot_containers(s));
                }
            });
            for s in &stopped_slots {
                unregister_slot_from_host_magpie(s, &snap_bg.hardware_slots);
            }
        } else {
            for s in &stopped_slots {
                stop_hardware_slot_containers(s);
                unregister_slot_from_host_magpie(s, &snap_bg.hardware_slots);
            }
        }
        if touched_magpie && magpie_config_dir().join("providers.json").is_file() {
            let _ = sync_magpie_providers_proxies(&snap_bg);
        }
        let _ = sync_antigravity_clash_scripts_if_enabled(&snap_bg);
        auto_reload_singbox_if_running(&singbox, &snap_bg)
    })
    .await
    .map_err(|e| format!("删除节点线程异常: {e}"))??;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
pub async fn probe_node(
    node_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<NodeProbeResult, String> {
    let node = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or_else(|| "未找到该节点".to_string())?
    };

    // Fail fast with an actionable prompt when this node uses Clash detour and Clash is not running.
    crate::installer::ensure_node_clash_detour_listening(&node)?;

    let mut result = probe_node_ephemeral(&node).await?;
    let mut upgraded_to_socks = false;

    // Self-heal Clash detour failure during manual node speedtest: if the node routes via Clash
    // and probe failed because the Clash leaf is offline/incompatible, immediately switch Clash
    // to a verified healthy candidate and re-probe.
    if node.detour_enabled && !result.ok && result.exit_ip.is_none() {
        let failover = tokio::task::spawn_blocking(|| prepare_clash_detour_failover(false))
            .await
            .ok();
        if let Some((cd_live, Some(plan))) = failover {
            let clash_bad = cd_live.checked && !cd_live.ok && cd_live.clash_running;
            if clash_bad {
                for (cand, _) in plan.candidates.iter().take(2) {
                    let grp = plan.selector_group.clone();
                    let c = cand.clone();
                    let old = plan.original_leaf.clone();
                    let sw_ok = tokio::task::spawn_blocking(move || {
                        select_clash_group_proxy(&grp, &c, Some(&old))
                    })
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some_and(|after| after.ok);
                    if !sw_ok {
                        continue;
                    }
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    if let Ok(reprobe) = probe_node_ephemeral(&node).await {
                        if reprobe.ok || reprobe.exit_ip.is_some() {
                            result = reprobe;
                            break;
                        }
                    }
                }
            }
        }
    }

    // Self-heal residential HTTP proxies (e.g. Webshare) whose HTTP CONNECT resets on Cloudflare/IPv6
    // domains (Anthropic / ip.net.coffee) while SOCKS5 on the exact same IP:port succeeds 100%!
    let restricted = result
        .ip_report
        .as_ref()
        .map(|r| r.region_restricted)
        .unwrap_or(false)
        || result
            .net_coffee
            .as_ref()
            .map(|nc| nc.region_restricted)
            .unwrap_or(false);
    if node.protocol == Protocol::Http && !result.ok && !restricted {
        if let Some(socks_candidate) = switch_residential_protocol(&node, Protocol::Socks) {
            if let Ok(socks_res) = probe_node_ephemeral(&socks_candidate).await {
                if socks_res.ok || (socks_res.exit_ip.is_some() && result.exit_ip.is_none()) {
                    result = socks_res;
                    upgraded_to_socks = true;
                }
            }
        }
    }

    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(n) = guard.nodes.iter_mut().find(|n| n.id == node_id) {
            if upgraded_to_socks {
                // Mutate the FRESH node inside the lock so concurrent edits (e.g. local_socks_enabled) are NEVER clobbered!
                if let Some(up) = switch_residential_protocol(n, Protocol::Socks) {
                    *n = up;
                }
            }
            n.last_probe = Some(result.clone());
        }
        save_state(&guard)?;
        let _ = sync_runtime_scripts(&guard);
        guard.clone()
    };
    if upgraded_to_socks || !is_live_config_in_sync(&snapshot) {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    mgr.singbox
        .record_node_live_probe(&node_id, result.ok, result.error.clone());
    Ok(result)
}

/// Open one or more IP-checker URLs (defaults to all enabled `state.checker_sites`, e.g.
/// `ip.net.coffee/claude/` + `ipinfo.cv/claude-ai-check` + custom user sites) as concurrent tabs
/// inside a single disposable, zero-cookie, hardened Chrome window strictly routed through this node's IP.
#[tauri::command]
pub async fn open_node_checker_browsers(
    node_id: String,
    urls: Option<Vec<String>>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    verify_firewall_ready_for_launch()?;
    let (mut node, existing_listening_port, target_urls) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let n = guard
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or_else(|| "未找到该节点".to_string())?;
        let bound_port = guard
            .accounts
            .iter()
            .find(|a| {
                a.kind == AccountKind::Official
                    && a.node_id.as_deref() == Some(node_id.as_str())
                    && a.local_port.map(crate::singbox::hub_owns_port).unwrap_or(false)
            })
            .and_then(|a| a.local_port)
            .or_else(|| {
                guard
                    .magpie_bindings
                    .iter()
                    .find(|b| {
                        b.node_id.as_deref() == Some(node_id.as_str())
                            && b.local_port.map(crate::singbox::hub_owns_port).unwrap_or(false)
                    })
                    .and_then(|b| b.local_port)
            })
            .or_else(|| {
                if n.local_socks_enabled {
                    n.local_socks_port.filter(|p| crate::singbox::hub_owns_port(*p))
                } else {
                    None
                }
            });
        let chosen_urls = match urls {
            Some(list) if !list.is_empty() => list,
            _ => guard
                .checker_sites
                .iter()
                .filter(|s| s.enabled)
                .map(|s| s.url.clone())
                .collect(),
        };
        (n, bound_port, chosen_urls)
    };

    if target_urls.is_empty() {
        return Err("请至少勾选一个复核检测网址后再打开。".to_string());
    }

    // Safety gate: verify reachability, non-restricted jurisdiction & node timezone BEFORE opening pages that hit claude.ai!
    let has_exit_ip = node
        .last_probe
        .as_ref()
        .and_then(|p| p.exit_ip.as_ref())
        .is_some();
    if !has_exit_ip {
        let probe = probe_node_ephemeral(&node).await?;
        let probe_err = probe.error.clone();
        let probe_has_ip = probe.exit_ip.is_some();
        {
            let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
            if let Some(n) = guard.nodes.iter_mut().find(|n| n.id == node_id) {
                n.last_probe = Some(probe.clone());
            }
            let _ = save_state(&guard);
        }
        node.last_probe = Some(probe);
        if !probe_has_ip {
            return Err(probe_err.unwrap_or_else(|| {
                "无法经该节点连接外网，已取消打开复核网页。".to_string()
            }));
        }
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
            return Err("安全拦截：该节点出口位于受限地区（如 CN/HK 等），已禁止在浏览器中打开会访问 claude.ai 的检测页面！".to_string());
        }
    }

    let timezone = node
        .last_probe
        .as_ref()
        .and_then(|p| {
            p.timezone
                .clone()
                .or_else(|| p.net_coffee.as_ref().and_then(|nc| nc.timezone.clone()))
        })
        .unwrap_or_else(|| "America/Los_Angeles".to_string());

    if let Some(port) = existing_listening_port {
        let snap = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
        if !is_live_config_in_sync(&snap) {
            mgr.singbox.start_or_reload(&snap)?;
        }
        if !crate::singbox::hub_owns_port(port) {
            return Err(format!(
                "安全拦截：端口 127.0.0.1:{port} 已不由本软件的 sing-box 监听（未在监听或被其他程序占用），已取消打开复核网页。"
            ));
        }
        return open_checkers_in_isolated_browser(
            port,
            &timezone,
            &node.name,
            target_urls,
            None,
            None,
        );
    }

    let (port, pid, tmp_cfg) = mgr.singbox.spawn_inspector_proxy(&node)?;
    let registry = mgr.singbox.inspector_registry();
    let on_exit: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
        terminate_inspector_process(pid, &tmp_cfg);
        if let Ok(mut list) = registry.lock() {
            list.retain(|(p, _)| *p != pid);
        }
    });

    open_checkers_in_isolated_browser(
        port,
        &timezone,
        &node.name,
        target_urls,
        Some(pid),
        Some(on_exit),
    )
}

#[tauri::command]
pub fn add_checker_site(
    name: String,
    url: String,
    requires_human_verification: bool,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let clean_name = name.trim().to_string();
    if clean_name.is_empty() || clean_name.len() > 48 {
        return Err("检测站点名称长度需在 1-48 个字符之间".to_string());
    }
    let parsed = url::Url::parse(url.trim())
        .map_err(|_| "请输入有效的 https:// 网址".to_string())?;
    if parsed.scheme() != "https" {
        return Err("安全限制：自定义检测网址仅允许 https:// 协议".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "网址缺少有效域名".to_string())?;
    if crate::parser::is_private_or_local_host(host) {
        return Err("安全限制：禁止添加内网或回环地址".to_string());
    }
    let normalized = parsed.to_string();

    let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    if guard.checker_sites.iter().any(|s| s.url == normalized) {
        return Err("该检测网址已在列表中".to_string());
    }
    guard.checker_sites.push(CustomCheckerSite {
        id: format!("custom-{}", Uuid::new_v4().simple()),
        name: clean_name,
        url: normalized,
        builtin: false,
        requires_human_verification,
        enabled: true,
        description: "自定义网页复核源（经隔离 Chrome 代理打开）".to_string(),
    });
    save_state(&guard)?;
    Ok(guard.redacted_for_ui())
}

#[tauri::command]
pub fn toggle_checker_site(
    site_id: String,
    enabled: bool,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    let site = guard
        .checker_sites
        .iter_mut()
        .find(|s| s.id == site_id)
        .ok_or_else(|| "未找到目标检测网址".to_string())?;
    site.enabled = enabled;
    save_state(&guard)?;
    Ok(guard.redacted_for_ui())
}

#[tauri::command]
pub fn delete_checker_site(site_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
    let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    if guard
        .checker_sites
        .iter()
        .any(|s| s.id == site_id && s.builtin)
    {
        return Err("内置推荐检测源不可删除，可通过取消勾选关闭默认并发打开".to_string());
    }
    guard.checker_sites.retain(|s| s.id != site_id);
    save_state(&guard)?;
    Ok(guard.redacted_for_ui())
}

/// Mount or switch a hardened, non-persistent, proxy-bound native WKWebView right inside the main app window
/// so the user can view `https://ip.net.coffee/claude/`, `https://ipinfo.cv/claude-ai-check`, or any custom
/// checker webpage directly in-app (strictly via the node's fail-closed sing-box proxy, zero WebRTC UDP leaks).
#[tauri::command]
pub async fn embed_open_checker_view(
    node_id: String,
    url: String,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<EmbeddedViewInfo, String> {
    verify_firewall_ready_for_launch()?;
    check_macos_webview_proxy_supported()?;
    let parsed_url = validate_checker_https_url(&url)?;
    let url_key = parsed_url.to_string();

    if width < 100.0 || height < 100.0 {
        return Err("内嵌网页区域尺寸尚未就绪".to_string());
    }

    // If switching to a different node, tear down the old embedded session cleanly first
    let need_reset = {
        let sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        sess.node_id.as_deref().is_some() && sess.node_id.as_deref() != Some(node_id.as_str())
    };
    if need_reset {
        close_embedded_session_inner(&app, &mgr);
    }

    // Check if we already have an active listening port for this node in the current session
    let existing_session = {
        let sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        if sess.node_id.as_deref() == Some(node_id.as_str()) {
            // Main sing-box port: must still be owned by hub sing-box; ephemeral inspector port: listening.
            let reuse_ok = |p: u16| {
                if sess.ephemeral_proxy.is_some() {
                    is_port_listening(p)
                } else {
                    crate::singbox::hub_owns_port(p)
                }
            };
            sess.port
                .filter(|p| reuse_ok(*p))
                .map(|p| (p, sess.timezone.clone()))
        } else {
            None
        }
    };

    let (port, timezone) = if let Some((p, tz)) = existing_session {
        (p, tz)
    } else {
        // Tear down any stale session state before starting a fresh proxy for this node
        close_embedded_session_inner(&app, &mgr);

        let (mut node, existing_listening_port) = {
            let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
            let n = guard
                .nodes
                .iter()
                .find(|n| n.id == node_id)
                .cloned()
                .ok_or_else(|| "未找到该节点".to_string())?;
            let bound_port = guard
                .accounts
                .iter()
                .find(|a| {
                    a.kind == AccountKind::Official
                        && a.node_id.as_deref() == Some(node_id.as_str())
                        && a.local_port.map(crate::singbox::hub_owns_port).unwrap_or(false)
                })
                .and_then(|a| a.local_port)
                .or_else(|| {
                    guard
                        .magpie_bindings
                        .iter()
                        .find(|b| {
                            b.node_id.as_deref() == Some(node_id.as_str())
                                && b.local_port.map(crate::singbox::hub_owns_port).unwrap_or(false)
                        })
                        .and_then(|b| b.local_port)
                })
                .or_else(|| {
                    if n.local_socks_enabled {
                        n.local_socks_port.filter(|p| crate::singbox::hub_owns_port(*p))
                    } else {
                        None
                    }
                });
            (n, bound_port)
        };

        // Safety gate: verify reachability & non-restricted jurisdiction BEFORE loading any webpage that hits claude.ai!
        let has_exit_ip = node
            .last_probe
            .as_ref()
            .and_then(|p| p.exit_ip.as_ref())
            .is_some();
        if !has_exit_ip {
            let probe = probe_node_ephemeral(&node).await?;
            let probe_err = probe.error.clone();
            let probe_has_ip = probe.exit_ip.is_some();
            {
                let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
                if let Some(n) = guard.nodes.iter_mut().find(|n| n.id == node_id) {
                    n.last_probe = Some(probe.clone());
                }
                let _ = save_state(&guard);
            }
            node.last_probe = Some(probe);
            if !probe_has_ip {
                return Err(probe_err.unwrap_or_else(|| {
                    "无法经该节点连接外网，已取消内嵌加载网页。".to_string()
                }));
            }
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
                return Err("安全拦截：该节点出口位于受限地区（如 CN/HK 等），已禁止内嵌打开会访问 claude.ai 的检测页面！".to_string());
            }
        }

        let tz = node
            .last_probe
            .as_ref()
            .and_then(|p| {
                p.timezone
                    .clone()
                    .or_else(|| p.net_coffee.as_ref().and_then(|nc| nc.timezone.clone()))
            })
            .unwrap_or_else(|| "America/Los_Angeles".to_string());

        let (chosen_port, ep) = if let Some(p) = existing_listening_port {
            // If reusing a main sing-box port, ensure sing-box/config.json is in sync before navigating!
            let snap = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
            if !is_live_config_in_sync(&snap) {
                mgr.singbox.start_or_reload(&snap)?;
            }
            if !crate::singbox::hub_owns_port(p) {
                return Err(format!(
                    "安全拦截：端口 127.0.0.1:{p} 已不由本软件的 sing-box 监听（未在监听或被其他程序占用），已阻止加载内嵌网页。"
                ));
            }
            (p, None)
        } else {
            let (p, pid, cfg) = mgr.singbox.spawn_inspector_proxy(&node)?;
            (p, Some((pid, cfg)))
        };

        let mut sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        sess.node_id = Some(node_id.clone());
        sess.port = Some(chosen_port);
        sess.timezone = tz.clone();
        sess.ephemeral_proxy = ep;
        (chosen_port, tz)
    };

    if !is_port_listening(port) {
        return Err(format!("代理端口 127.0.0.1:{port} 未监听，已阻止加载内嵌网页。"));
    }

    // Pre-flight reachability check through the proxy before mounting WKWebView (prevents silent white screen!).
    // If an HTTP residential proxy (e.g. Webshare) resets CONNECT on this site, automatically test & upgrade to SOCKS5!
    let mut active_port = port;
    if let Err(first_err) = check_url_via_local_proxy(active_port, &url_key).await {
        let current_node = {
            let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
            guard.nodes.iter().find(|n| n.id == node_id).cloned()
        };
        let mut recovered = false;
        if let Some(ref cur) = current_node {
            if cur.protocol == Protocol::Http {
                if let Some(socks_node) = switch_residential_protocol(cur, Protocol::Socks) {
                    if let Ok((test_port, test_pid, test_cfg)) =
                        mgr.singbox.spawn_inspector_proxy(&socks_node)
                    {
                        if check_url_via_local_proxy(test_port, &url_key).await.is_ok() {
                            // Persist the working SOCKS5 upgrade onto the FRESH node and reload sing-box loudly!
                            let snapshot = {
                                let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
                                if let Some(n) = guard.nodes.iter_mut().find(|n| n.id == node_id) {
                                    if let Some(up) = switch_residential_protocol(n, Protocol::Socks)
                                    {
                                        *n = up;
                                    }
                                }
                                save_state(&guard)?;
                                guard.clone()
                            };
                            auto_reload_if_running(&mgr, &snapshot)?;

                            // Replace embedded viewer session with the verified SOCKS5 inspector proxy
                            close_embedded_session_inner(&app, &mgr);
                            {
                                let mut sess =
                                    mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
                                sess.node_id = Some(node_id.clone());
                                sess.port = Some(test_port);
                                sess.timezone = timezone.clone();
                                sess.ephemeral_proxy = Some((test_pid, test_cfg));
                            }
                            active_port = test_port;
                            recovered = true;
                        } else {
                            terminate_inspector_process(test_pid, &test_cfg);
                            if let Ok(mut list) = mgr.singbox.inspector_registry().lock() {
                                list.retain(|(p, _)| *p != test_pid);
                            }
                        }
                    }
                }
            }
        }
        if !recovered {
            return Err(format!(
                "通过节点代理访问 {url_key} 失败（已拦截避免白屏）：{first_err}。若为住宅代理，请在「节点设置」将出口协议切换为 SOCKS5 后重试。"
            ));
        }
    }

    let bounds = Rect {
        position: LogicalPosition::new(x, y).into(),
        size: LogicalSize::new(width, height).into(),
    };

    // Hide all other embedded webviews and see if target URL is already mounted & alive!
    let (other_labels, existing_label) = {
        let mut sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        let existing = sess.webviews.get(&url_key).cloned();
        let others: Vec<String> = sess
            .webviews
            .iter()
            .filter(|(u, _)| u.as_str() != url_key.as_str())
            .map(|(_, l)| l.clone())
            .collect();
        sess.active_url = Some(url_key.clone());
        (others, existing)
    };

    for l in other_labels {
        if let Some(wv) = app.get_webview(&l) {
            let _ = wv.hide();
        }
    }

    if let Some(label) = existing_label {
        if let Some(wv) = app.get_webview(&label) {
            let _ = wv.set_bounds(bounds);
            let _ = wv.show();
            return Ok(EmbeddedViewInfo {
                ok: true,
                port: active_port,
                timezone,
                url: url_key,
                cached: true,
            });
        }
    }

    let main_window = app
        .get_window("main")
        .ok_or_else(|| "无法定位主窗口以挂载内嵌网页".to_string())?;

    let proxy_url = url::Url::parse(&format!("http://127.0.0.1:{active_port}"))
        .map_err(|e| format!("构造代理 URL 失败: {e}"))?;
    let label = format!("embed-chk-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let hardening_js = build_embedded_hardening_script(&timezone);

    let builder = WebviewBuilder::new(&label, WebviewUrl::External(parsed_url))
        .incognito(true)
        .proxy_url(proxy_url)
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15")
        .initialization_script_for_all_frames(hardening_js)
        .focused(false)
        .on_navigation(|target| {
            let scheme = target.scheme();
            if scheme == "about" || scheme == "blob" || scheme == "data" {
                return true;
            }
            if scheme != "https" {
                return false;
            }
            target
                .host_str()
                .map(|h| !crate::parser::is_private_or_local_host(h))
                .unwrap_or(false)
        })
        .on_new_window(|_, _| NewWindowResponse::Deny);

    main_window
        .add_child(
            builder,
            LogicalPosition::new(x, y),
            LogicalSize::new(width, height),
        )
        .map_err(|e| format!("创建内嵌代理网页视图失败: {e}"))?;

    {
        let mut sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        sess.webviews.insert(url_key.clone(), label);
        sess.active_url = Some(url_key.clone());
    }

    Ok(EmbeddedViewInfo {
        ok: true,
        port: active_port,
        timezone,
        url: url_key,
        cached: false,
    })
}

#[tauri::command]
pub fn embed_resize_checker_view(
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<(), String> {
    if width < 50.0 || height < 50.0 {
        return Ok(());
    }
    let active_label = {
        let sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        sess.active_url
            .as_ref()
            .and_then(|u| sess.webviews.get(u))
            .cloned()
    };
    if let Some(label) = active_label {
        if let Some(wv) = app.get_webview(&label) {
            let bounds = Rect {
                position: LogicalPosition::new(x, y).into(),
                size: LogicalSize::new(width, height).into(),
            };
            let _ = wv.set_bounds(bounds);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn embed_hide_checker_view(app: AppHandle, mgr: State<'_, ManagedState>) -> Result<(), String> {
    let labels: Vec<String> = {
        let sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        sess.webviews.values().cloned().collect()
    };
    for l in labels {
        if let Some(wv) = app.get_webview(&l) {
            let _ = wv.hide();
        }
    }
    Ok(())
}

#[tauri::command]
pub fn embed_reload_checker_view(app: AppHandle, mgr: State<'_, ManagedState>) -> Result<(), String> {
    let active_label = {
        let sess = mgr.embedded_viewer.lock().map_err(|e| e.to_string())?;
        sess.active_url
            .as_ref()
            .and_then(|u| sess.webviews.get(u))
            .cloned()
    };
    if let Some(label) = active_label {
        if let Some(wv) = app.get_webview(&label) {
            wv.reload().map_err(|e| format!("刷新内嵌网页失败: {e}"))?;
        }
    }
    Ok(())
}

#[tauri::command]
pub fn embed_close_all_checkers(app: AppHandle, mgr: State<'_, ManagedState>) -> Result<(), String> {
    close_embedded_session_inner(&app, &mgr);
    Ok(())
}
