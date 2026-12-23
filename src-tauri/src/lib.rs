pub mod accounts;
pub mod installer;
pub mod ip_checkers;
pub mod magpie_bridge;
pub mod models;
pub mod parser;
pub mod singbox;
pub mod storage;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::{NewWindowResponse, WebviewBuilder},
    AppHandle, LogicalPosition, LogicalSize, Manager, Rect, State, WebviewUrl,
};
use uuid::Uuid;

use crate::accounts::{
    cleanup_deleted_account, clear_pending_login_url, get_account_active_pids,
    get_accounts_runtime_info, inspect_security_guards, isolate_shell_proxy_lines,
    open_account_browser, open_account_terminal, open_checkers_in_isolated_browser,
    read_pending_login_url, remove_account_mcp_server, run_multi_account_audit, sanitize_alias,
    sync_runtime_scripts, terminate_account_processes,
};
use crate::installer::{
    copy_lulu_rules_path, detect_magpie, fix_shell_path, generate_lulu_rules, install_chrome_app,
    install_claude_cli_in_terminal, install_global_shim, install_lulu_app, install_singbox_binary,
    open_external_url, open_login_items_settings, open_lulu_and_privacy_settings,
    restore_previous_shim, run_full_diagnostics, run_preflight, set_autostart_launch_agent,
    stop_legacy_docker_proxy, verify_firewall_ready_for_launch,
};
use crate::magpie_bridge::{
    get_binding_active_claude_pids, harden_magpie_for_bridge, inspect_magpie_bridge_status,
    magpie_config_dir, mask_email, prepare_and_launch_magpie_signin,
    read_default_claude_oauth_email, read_magpie_claude_logins, reconcile_magpie_drift_if_enabled,
    spawn_magpie_signin_terminal, sync_magpie_providers_proxies,
    terminate_magpie_binding_processes, try_auto_bind_completed_signin, HELD_DEFAULT_EMAIL,
    HELD_DEFAULT_KEY,
};
use crate::models::{
    AccountKind, AccountProfile, AccountRuntimeInfo, ActionFeedback, AppState, BatchImportResult,
    BrowserMode, CustomCheckerSite, EngineStatus, FullDiagnosticReport, LegacyImportResult,
    MagpieAccountBinding, MagpieBridgeStatus, MultiAccountAuditReport, NodeProbeResult,
    PendingLoginUrl, PreflightReport, Protocol, SecurityGuardReport,
};
use crate::parser::{build_residential_proxy_node, parse_link, parse_links_batch};
use crate::singbox::{
    auto_resolve_port_conflicts, check_url_via_local_proxy, is_live_config_in_sync,
    probe_node_ephemeral, read_log_tail, restricted_region_name, switch_residential_protocol,
    terminate_inspector_process, SingboxManager,
};
use crate::storage::{
    allocate_port, allocate_socks_port, home_dir, hub_root, import_legacy_nodes_from_claude_proxy,
    is_port_listening, load_state, save_state, shim_bin_path,
};

#[derive(Default)]
pub struct EmbeddedViewerSession {
    pub node_id: Option<String>,
    pub port: Option<u16>,
    pub timezone: String,
    pub ephemeral_proxy: Option<(u32, PathBuf)>,
    pub webviews: HashMap<String, String>,
    pub active_url: Option<String>,
}

pub struct ManagedState {
    pub app_state: Mutex<AppState>,
    pub singbox: SingboxManager,
    pub embedded_viewer: Mutex<EmbeddedViewerSession>,
    pub last_magpie_guard_run: Mutex<Option<Instant>>,
}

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
    let out = Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()
        .map_err(|e| format!("无法检测 macOS 版本: {e}"))?;
    let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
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
      throw new Error("WebRTC disabled by Claude Proxy Hub anti-leak guard");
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

fn close_embedded_session_inner(app: &AppHandle, mgr: &ManagedState) {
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
pub struct CreateAccountInput {
    pub name: String,
    pub alias: String,
    pub node_id: Option<String>,
    pub browser_mode: BrowserMode,
    pub timezone: Option<String>,
    pub share_skills: bool,
    pub share_claude_md: bool,
    pub share_agents: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAccountInput {
    pub id: String,
    pub name: String,
    pub node_id: Option<String>,
    pub browser_mode: BrowserMode,
    pub timezone: Option<String>,
    pub share_skills: bool,
    pub share_claude_md: bool,
    pub share_agents: bool,
    #[serde(default)]
    pub terminate_running_on_node_change: bool,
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

fn validate_custom_socks_port(
    state: &AppState,
    ignore_node_id: Option<&str>,
    port: u16,
) -> Result<u16, String> {
    if port < 1024 {
        return Err(format!("本地 SOCKS5 端口必须在 1024-65535 之间（收到 {port}）"));
    }
    let collide_acc = state
        .accounts
        .iter()
        .any(|a| a.local_port == Some(port));
    let collide_mb = state
        .magpie_bindings
        .iter()
        .any(|b| b.local_port == Some(port));
    let collide_slot = state
        .magpie_signin_slot
        .as_ref()
        .map(|s| s.local_port == port)
        .unwrap_or(false);
    let collide_node = state.nodes.iter().any(|n| {
        ignore_node_id.map(|id| n.id != id).unwrap_or(true) && n.local_socks_port == Some(port)
    });
    if collide_acc || collide_mb || collide_slot || collide_node {
        return Err(format!("端口 {port} 已被本软件内其他账号或节点占用，请换一个端口"));
    }
    Ok(port)
}

/// Propagate reload failures loudly instead of swallowing them (prevents silent stale-IP routing!).
fn auto_reload_if_running(mgr: &ManagedState, snapshot: &AppState) -> Result<(), String> {
    let was_running = mgr.singbox.status(snapshot).running;
    if was_running {
        let now_unix = Utc::now().timestamp();
        let has_bound = snapshot
            .accounts
            .iter()
            .any(|a| a.kind == AccountKind::Official && a.node_id.is_some())
            || snapshot.magpie_bindings.iter().any(|b| b.node_id.is_some())
            || snapshot
                .magpie_signin_slot
                .as_ref()
                .map(|s| s.expires_at_unix > now_unix)
                .unwrap_or(false)
            || snapshot
                .nodes
                .iter()
                .any(|n| n.local_socks_enabled && n.local_socks_port.is_some());
        if has_bound || crate::singbox::is_launch_agent_loaded() {
            mgr.singbox.start_or_reload(snapshot).map(|_| ())
        } else {
            mgr.singbox.stop()
        }
    } else {
        Ok(())
    }
}

fn validate_detour_host(host: &str) -> Result<String, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        return Ok("127.0.0.1".to_string());
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("跳板主机必须是本机回环 IP（如 127.0.0.1），收到: {trimmed}"))?;
    if !ip.is_loopback() {
        return Err(format!("安全限制：跳板主机仅允许回环地址 (127.0.0.1)，收到: {trimmed}"));
    }
    Ok(ip.to_string())
}

#[tauri::command]
fn get_state(mgr: State<'_, ManagedState>) -> Result<AppState, String> {
    let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    Ok(guard.redacted_for_ui())
}

#[tauri::command]
fn get_preflight(mgr: State<'_, ManagedState>) -> Result<PreflightReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(run_preflight(&snapshot))
}

#[tauri::command]
fn get_engine_status(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(mgr.singbox.status(&snapshot))
}

#[tauri::command]
fn start_or_reload_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    let (snapshot, notes) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let notes = auto_resolve_port_conflicts(&mut guard)?;
        if !notes.is_empty() {
            save_state(&guard)?;
        }
        sync_runtime_scripts(&guard)?;
        (guard.clone(), notes)
    };
    let mut st = mgr.singbox.start_or_reload(&snapshot)?;
    st.auto_reassigned_notes = notes;
    Ok(st)
}

#[tauri::command]
fn stop_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    mgr.singbox.stop()?;
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(mgr.singbox.status(&snapshot))
}

#[tauri::command]
fn get_logs(max_lines: Option<usize>) -> Vec<String> {
    read_log_tail(max_lines.unwrap_or(200))
}

#[tauri::command]
fn import_nodes_batch(
    raw_text: String,
    options: Option<ImportBatchOptions>,
    mgr: State<'_, ManagedState>,
) -> Result<BatchImportResult, String> {
    let opts = options.unwrap_or_default();
    let detour_host = validate_detour_host(opts.detour_host.as_deref().unwrap_or("127.0.0.1"))?;
    let detour_port = opts.detour_port.filter(|p| *p > 0).unwrap_or(7897);

    let (mut imported, errors) = parse_links_batch(&raw_text);
    let mut need_reload = false;
    let snapshot_opt = if !imported.is_empty() {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        for node in &mut imported {
            if matches!(node.protocol, Protocol::Http | Protocol::Socks) && opts.default_detour_for_proxy {
                node.detour_enabled = true;
                node.detour_host = detour_host.clone();
                node.detour_port = detour_port;
            }
            if opts.enable_local_socks {
                let port = allocate_socks_port(&guard)?;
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
            // Immediately expose the newly requested local SOCKS5 ports on sing-box; propagate any error loudly!
            mgr.singbox.start_or_reload(&snapshot)?;
        }
    }

    Ok(BatchImportResult {
        imported: imported.iter().map(|n| n.redacted()).collect(),
        errors,
    })
}

#[tauri::command]
fn add_residential_node(
    input: AddResidentialNodeInput,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let detour_host = validate_detour_host(if input.detour_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        &input.detour_host
    })?;
    let detour_port = if input.detour_port == 0 {
        7897
    } else {
        input.detour_port
    };

    let (snapshot, need_start_socks) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let socks_port = if input.local_socks_enabled {
            match input.local_socks_port {
                Some(p) if p > 0 => Some(validate_custom_socks_port(&guard, None, p)?),
                _ => Some(allocate_socks_port(&guard)?),
            }
        } else {
            None
        };
        let node = build_residential_proxy_node(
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
            input.local_socks_enabled,
            socks_port,
        )?;
        guard.nodes.push(node);
        save_state(&guard)?;
        (guard.clone(), input.local_socks_enabled)
    };

    if need_start_socks {
        mgr.singbox.start_or_reload(&snapshot)?;
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn toggle_node_local_socks(
    node_id: String,
    enabled: bool,
    custom_port: Option<u16>,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let snapshot = {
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
        save_state(&guard)?;
        guard.clone()
    };

    if enabled {
        mgr.singbox.start_or_reload(&snapshot)?;
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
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
        .args([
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
async fn test_node_local_socks(
    node_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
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
        return Err(format!(
            "未检测到本地 Clash 跳板端口 {detour_host}:{detour_port}，请先启动 Clash 后再测。"
        ));
    }

    // Auto-reconcile first: NEVER test against a stale sing-box/config.json!
    let mut synced_just_now = false;
    if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
        mgr.singbox.start_or_reload(&snapshot)?;
        synced_just_now = true;
    }

    if !is_port_listening(port) {
        return Err(format!(
            "本地 SOCKS5 端口 127.0.0.1:{port} 未在监听，请确认代理引擎已运行。"
        ));
    }

    match run_strict_socks5_live_probe(port).await {
        Ok(rep) => {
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
            Ok(ActionFeedback {
                ok: true,
                message: format!(
                    "「{node_name}」SOCKS5 严格实测通过 · 出口 IP {} ({}ms)",
                    rep.exit_ip, rep.elapsed_ms
                ),
                detail: Some(format!(
                    "{sync_note}Google {} ✓ · {anthropic_note} · 遥测拦截 ✓ · 本地地址 socks5://127.0.0.1:{port}（指纹浏览器选 SOCKS5，主机 127.0.0.1，端口 {port}，账密留空）",
                    rep.google_status
                )),
            })
        }
        Err(first_err) => {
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

            Ok(ActionFeedback {
                ok: false,
                message: format!("SOCKS5 127.0.0.1:{port} 严格实测未通过"),
                detail: Some(first_err),
            })
        }
    }
}

#[tauri::command]
fn import_legacy_nodes(mgr: State<'_, ManagedState>) -> Result<LegacyImportResult, String> {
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
fn update_node(input: UpdateNodeInput, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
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
    if enabled_socks {
        mgr.singbox.start_or_reload(&snapshot)?;
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn delete_node(node_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
    let (snapshot, touched_magpie) = {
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
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), touched_mb)
    };
    if touched_magpie && magpie_config_dir().join("providers.json").is_file() {
        let _ = sync_magpie_providers_proxies(&snapshot);
    }
    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
async fn probe_node(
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

    let mut result = probe_node_ephemeral(&node).await?;
    let mut upgraded_to_socks = false;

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
    Ok(result)
}

/// Open one or more IP-checker URLs (defaults to all enabled `state.checker_sites`, e.g.
/// `ip.net.coffee/claude/` + `ipinfo.cv/claude-ai-check` + custom user sites) as concurrent tabs
/// inside a single disposable, zero-cookie, hardened Chrome window strictly routed through this node's IP.
#[tauri::command]
async fn open_node_checker_browsers(
    node_id: String,
    urls: Option<Vec<String>>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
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
                    && a.local_port.map(is_port_listening).unwrap_or(false)
            })
            .and_then(|a| a.local_port)
            .or_else(|| {
                guard
                    .magpie_bindings
                    .iter()
                    .find(|b| {
                        b.node_id.as_deref() == Some(node_id.as_str())
                            && b.local_port.map(is_port_listening).unwrap_or(false)
                    })
                    .and_then(|b| b.local_port)
            })
            .or_else(|| {
                if n.local_socks_enabled {
                    n.local_socks_port.filter(|p| is_port_listening(*p))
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
        return open_checkers_in_isolated_browser(port, &timezone, &node.name, target_urls, None);
    }

    let (port, pid, tmp_cfg) = mgr.singbox.spawn_inspector_proxy(&node)?;
    let registry = mgr.singbox.inspector_registry();
    let on_exit: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
        terminate_inspector_process(pid, &tmp_cfg);
        if let Ok(mut list) = registry.lock() {
            list.retain(|(p, _)| *p != pid);
        }
    });

    open_checkers_in_isolated_browser(port, &timezone, &node.name, target_urls, Some(on_exit))
}

#[tauri::command]
fn add_checker_site(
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
fn toggle_checker_site(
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
fn delete_checker_site(site_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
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
async fn embed_open_checker_view(
    node_id: String,
    url: String,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<EmbeddedViewInfo, String> {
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
            sess.port
                .filter(|p| is_port_listening(*p))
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
                        && a.local_port.map(is_port_listening).unwrap_or(false)
                })
                .and_then(|a| a.local_port)
                .or_else(|| {
                    guard
                        .magpie_bindings
                        .iter()
                        .find(|b| {
                            b.node_id.as_deref() == Some(node_id.as_str())
                                && b.local_port.map(is_port_listening).unwrap_or(false)
                        })
                        .and_then(|b| b.local_port)
                })
                .or_else(|| {
                    if n.local_socks_enabled {
                        n.local_socks_port.filter(|p| is_port_listening(*p))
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
fn embed_resize_checker_view(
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
fn embed_hide_checker_view(app: AppHandle, mgr: State<'_, ManagedState>) -> Result<(), String> {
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
fn embed_reload_checker_view(app: AppHandle, mgr: State<'_, ManagedState>) -> Result<(), String> {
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
fn embed_close_all_checkers(app: AppHandle, mgr: State<'_, ManagedState>) -> Result<(), String> {
    close_embedded_session_inner(&app, &mgr);
    Ok(())
}

#[tauri::command]
fn create_account(
    input: CreateAccountInput,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let alias = sanitize_alias(&input.alias)?;
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err("账号名称不能为空".to_string());
    }

    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if guard.accounts.iter().any(|a| a.alias == alias) {
            return Err(format!("命令行别名 '{alias}' 已存在，请换一个"));
        }
        let port = allocate_port(&guard)?;
        // Key isolated dirs by immutable UUID `id` so deleting & recreating an alias NEVER reuses old credentials/cookies!
        let id = Uuid::new_v4().to_string();
        let acc_dir = hub_root().join("accounts").join(&id);
        if acc_dir.exists() {
            return Err(format!("目标账号目录已存在: {}", acc_dir.display()));
        }
        let config_dir = acc_dir.join("claude-config").to_string_lossy().to_string();
        let chrome_dir = acc_dir.join("chrome").to_string_lossy().to_string();

        let new_id = id.clone();
        let profile = AccountProfile {
            id,
            name,
            kind: AccountKind::Official,
            alias,
            node_id: input.node_id,
            local_port: Some(port),
            browser_mode: input.browser_mode,
            timezone: input.timezone.filter(|s| !s.trim().is_empty()),
            share_skills: input.share_skills,
            share_claude_md: input.share_claude_md,
            share_agents: input.share_agents,
            config_dir: Some(config_dir),
            chrome_profile_dir: Some(chrome_dir),
            created_at: Utc::now().to_rfc3339(),
        };
        guard.accounts.push(profile);
        if (guard.default_account_id.is_empty() || guard.default_account_id == "magpie")
            && !detect_magpie().0
        {
            guard.default_account_id = new_id;
        }
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };

    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn update_account(
    input: UpdateAccountInput,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    // Check if IP node is changing while this account still has active Claude sessions or isolated Chrome!
    let pre_acc = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let acc = guard
            .accounts
            .iter()
            .find(|a| a.id == input.id)
            .cloned()
            .ok_or_else(|| "未找到该账号".to_string())?;
        if acc.kind == AccountKind::Magpie {
            return Err("Magpie 内置共存配置不支持修改代理绑定".to_string());
        }
        acc
    };

    if pre_acc.node_id != input.node_id {
        let (claude_pids, chrome_pids) = get_account_active_pids(&pre_acc);
        if !claude_pids.is_empty() || !chrome_pids.is_empty() {
            if !input.terminate_running_on_node_change {
                return Err(format!(
                    "ACTIVE_SESSIONS:账号「{}」当前仍有 {} 个运行中的 Claude 终端会话与 {} 个隔离 Chrome 窗口。为避免中途切 IP 触发风控，请先关闭旧会话后再切换节点。",
                    pre_acc.name,
                    claude_pids.len(),
                    chrome_pids.len()
                ));
            }
            terminate_account_processes(&pre_acc)?;
        }
    }

    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let acc = guard
            .accounts
            .iter_mut()
            .find(|a| a.id == input.id)
            .ok_or_else(|| "未找到该账号".to_string())?;
        acc.name = input.name.trim().to_string();
        acc.node_id = input.node_id;
        acc.browser_mode = input.browser_mode;
        acc.timezone = input.timezone.filter(|s| !s.trim().is_empty());
        acc.share_skills = input.share_skills;
        acc.share_claude_md = input.share_claude_md;
        acc.share_agents = input.share_agents;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };

    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn delete_account(account_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
    let (snapshot, removed) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let target = guard
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该账号".to_string())?;
        if target.kind == AccountKind::Magpie {
            return Err("内置 Magpie 共存项不可删除".to_string());
        }
        guard.accounts.retain(|a| a.id != account_id);
        if guard.default_account_id == account_id {
            // Never silently fall back to magpie unless Magpie is actually active!
            if let Some(other_official) = guard
                .accounts
                .iter()
                .find(|a| a.kind == AccountKind::Official)
            {
                guard.default_account_id = other_official.id.clone();
            } else if detect_magpie().0 {
                guard.default_account_id = "magpie".to_string();
            } else {
                guard.default_account_id = String::new();
            }
        }
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), target)
    };

    cleanup_deleted_account(&removed);
    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn set_default_account(
    account_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
    if !guard.accounts.iter().any(|a| a.id == account_id) {
        return Err("未找到目标账号".to_string());
    }
    guard.default_account_id = account_id;
    save_state(&guard)?;
    sync_runtime_scripts(&guard)?;
    Ok(guard.redacted_for_ui())
}

#[tauri::command]
fn get_accounts_runtime(mgr: State<'_, ManagedState>) -> Result<Vec<AccountRuntimeInfo>, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(get_accounts_runtime_info(&snapshot))
}

#[tauri::command]
fn launch_account_terminal(
    account_id: String,
    for_login: bool,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    sync_runtime_scripts(&snapshot)?;
    let acc = snapshot
        .accounts
        .iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "未找到该账号".to_string())?;
    if acc.kind == AccountKind::Official {
        if acc.node_id.is_none() {
            return Err("请先为该账号绑定一个独立 IP 节点".to_string());
        }
        verify_firewall_ready_for_launch()?;
        if !mgr.singbox.status(&snapshot).running {
            mgr.singbox.start_or_reload(&snapshot)?;
        }
    }
    open_account_terminal(acc, for_login)?;
    Ok(ActionFeedback {
        ok: true,
        message: if for_login {
            format!("已为「{}」拉起隔离终端，请在窗口内输入 /login", acc.name)
        } else {
            format!("已为「{}」启动独立 Claude 终端", acc.name)
        },
        detail: None,
    })
}

#[tauri::command]
fn launch_account_browser(
    account_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    sync_runtime_scripts(&snapshot)?;
    let acc = snapshot
        .accounts
        .iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "未找到该账号".to_string())?;
    if acc.kind == AccountKind::Official {
        if acc.node_id.is_none() {
            return Err("请先为该账号绑定一个独立 IP 节点".to_string());
        }
        verify_firewall_ready_for_launch()?;
        if !mgr.singbox.status(&snapshot).running {
            mgr.singbox.start_or_reload(&snapshot)?;
        }
    }
    open_account_browser(acc)?;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已触发「{}」的隔离浏览器", acc.name),
        detail: None,
    })
}

#[tauri::command]
fn get_pending_login_url() -> Option<PendingLoginUrl> {
    read_pending_login_url()
}

#[tauri::command]
fn dismiss_pending_login_url() {
    clear_pending_login_url();
}

/// Beginner 1-click Step 1: parse link -> probe exit IP (via bundled sing-box) ->
/// auto-create first official account if none exists -> start engine!
/// Works with ZERO Clash and ZERO Docker!
#[tauri::command]
async fn quick_setup_first_node(
    raw_link: String,
    enable_clash_detour: bool,
    clash_port: Option<u16>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let mut node = parse_link(&raw_link)?;
    if enable_clash_detour {
        node.detour_enabled = true;
        node.detour_host = "127.0.0.1".to_string();
        node.detour_port = clash_port.unwrap_or(7897);
    }

    let probe = probe_node_ephemeral(&node).await?;
    if !probe.ok {
        return Err(probe
            .error
            .unwrap_or_else(|| "节点实测未通过，请确认链接有效且入口未被阻断。".to_string()));
    }
    let exit_ip = probe.exit_ip.clone().unwrap_or_else(|| "未知".to_string());
    let tz = probe.timezone.clone();
    let nc_summary = probe
        .ip_report
        .as_ref()
        .and_then(|agg| {
            let score = agg.composite_score?;
            let kind = match agg.ip_type_consensus.as_str() {
                "residential" => " · 住宅IP",
                "datacenter" => " · 机房IP",
                "mixed" => " · 属性存在分歧",
                _ => "",
            };
            Some(format!(
                " · 多源综合分 {score}（{}{}）",
                agg.verdict_label, kind
            ))
        })
        .unwrap_or_default();
    let nc_risk_warn = probe
        .ip_report
        .as_ref()
        .map(|agg| agg.verdict != "safe" || agg.has_disagreement || agg.any_dns_leaked)
        .unwrap_or(false);
    node.last_probe = Some(probe);

    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let node_id = node.id.clone();
        guard.nodes.push(node);

        // Auto-create first official account if none exists yet
        let has_official = guard
            .accounts
            .iter()
            .any(|a| a.kind == AccountKind::Official);
        if !has_official {
            let port = allocate_port(&guard)?;
            let id = Uuid::new_v4().to_string();
            let acc_dir = hub_root().join("accounts").join(&id);
            let config_dir = acc_dir.join("claude-config").to_string_lossy().to_string();
            let chrome_dir = acc_dir.join("chrome").to_string_lossy().to_string();
            let new_id = id.clone();
            guard.accounts.push(AccountProfile {
                id,
                name: "Claude 主账号 1".to_string(),
                kind: AccountKind::Official,
                alias: "main".to_string(),
                node_id: Some(node_id),
                local_port: Some(port),
                browser_mode: BrowserMode::IsolatedChrome,
                timezone: tz,
                share_skills: false,
                share_claude_md: false,
                share_agents: false,
                config_dir: Some(config_dir),
                chrome_profile_dir: Some(chrome_dir),
                created_at: Utc::now().to_rfc3339(),
            });
            if !detect_magpie().0 {
                guard.default_account_id = new_id;
            }
        }
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };

    mgr.singbox.start_or_reload(&snapshot)?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("专属线路已连接并测通（出口 IP：{exit_ip}{nc_summary}）！"),
        detail: Some(if nc_risk_warn {
            "已自动建好首个隔离账号并启动内置代理；但 ip.net.coffee 提示该 IP 为机房/低分或存在风险，建议在「IP 节点池」查看完整检测报告并优先选用高分住宅 IP。".into()
        } else {
            "已自动建好首个隔离账号并启动内置代理，接下来直接进入第 2 步安装防火墙。".into()
        }),
    })
}

#[tauri::command]
async fn execute_preflight_action(
    action_id: String,
    download_proxy: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let clean_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match action_id.as_str() {
        "install_singbox" => install_singbox_binary(clean_proxy.as_deref()).await,
        "install_lulu" => install_lulu_app(&snapshot, clean_proxy.as_deref()).await,
        "install_chrome" => install_chrome_app(&snapshot, clean_proxy.as_deref()).await,
        "open_lulu_activation" => open_lulu_and_privacy_settings(),
        "generate_and_reveal_lulu_rules" => generate_lulu_rules(&snapshot, true),
        "copy_lulu_rules_path" => copy_lulu_rules_path(&snapshot),
        "install_claude_cli" => install_claude_cli_in_terminal(&snapshot),
        "fix_shell_path" => fix_shell_path(),
        "isolate_shell_proxies" => isolate_shell_proxy_lines(),
        "install_shim" => install_global_shim(&snapshot),
        "restore_previous_shim" => restore_previous_shim(),
        "stop_legacy_docker" => stop_legacy_docker_proxy(),
        "enable_autostart" => set_autostart_launch_agent(true, &snapshot, &mgr.singbox),
        "disable_autostart" => set_autostart_launch_agent(false, &snapshot, &mgr.singbox),
        "open_login_items_settings" => open_login_items_settings(),
        "open_chrome_download" => {
            open_external_url("https://www.google.com/chrome/", "Chrome 下载页面")
        }
        "open_adspower_download" => {
            open_external_url("https://www.adspower.net/download", "AdsPower 下载页面")
        }
        other => Err(format!("未知的引导动作: {other}")),
    }
}

#[tauri::command]
async fn run_diagnostics(mgr: State<'_, ManagedState>) -> Result<FullDiagnosticReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(run_full_diagnostics(&snapshot, &mgr.singbox).await)
}

#[tauri::command]
async fn audit_multi_account_isolation(
    mgr: State<'_, ManagedState>,
) -> Result<MultiAccountAuditReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(run_multi_account_audit(&snapshot).await)
}

#[tauri::command]
fn get_security_guards(mgr: State<'_, ManagedState>) -> Result<SecurityGuardReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(inspect_security_guards(&snapshot))
}

#[tauri::command]
fn isolate_shell_proxies() -> Result<ActionFeedback, String> {
    isolate_shell_proxy_lines()
}

#[tauri::command]
fn terminate_account_sessions(
    account_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let acc = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该账号".to_string())?
    };
    let (c, b) = terminate_account_processes(&acc)?;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已安全结束「{}」的旧会话（{} 个终端、{} 个隔离 Chrome）", acc.name, c, b),
        detail: Some("现在可以安全切换该账号的 IP 节点。".into()),
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindMagpieAccountInput {
    pub dir_hash: String,
    pub node_id: Option<String>,
    pub timezone: Option<String>,
    #[serde(default)]
    pub terminate_running_on_node_change: bool,
}

#[tauri::command]
fn get_magpie_bridge_status(mgr: State<'_, ManagedState>) -> Result<MagpieBridgeStatus, String> {
    let (snapshot, newly_bound, should_reconcile) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let bound_label = try_auto_bind_completed_signin(&mut guard);
        if bound_label.is_some() {
            let _ = auto_resolve_port_conflicts(&mut guard);
            let _ = save_state(&guard);
            let _ = sync_runtime_scripts(&guard);
        }
        let mut run_guard = false;
        if guard.magpie_auto_guard {
            if let Ok(mut last) = mgr.last_magpie_guard_run.lock() {
                let due = last
                    .map(|t| t.elapsed() >= Duration::from_secs(15))
                    .unwrap_or(true);
                if due {
                    *last = Some(Instant::now());
                    run_guard = true;
                }
            }
        }
        (guard.clone(), bound_label, run_guard)
    };

    if newly_bound.is_some() {
        let _ = auto_reload_if_running(&mgr, &snapshot);
        if magpie_config_dir().join("providers.json").is_file() {
            let _ = sync_magpie_providers_proxies(&snapshot);
        }
    }
    if should_reconcile {
        let _ = reconcile_magpie_drift_if_enabled(&snapshot);
    }

    Ok(inspect_magpie_bridge_status(&snapshot))
}

#[tauri::command]
fn harden_magpie_bridge(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if guard.default_account_id != "magpie"
            && guard.accounts.iter().any(|a| a.id == "magpie")
        {
            guard.default_account_id = "magpie".to_string();
            save_state(&guard)?;
            sync_runtime_scripts(&guard)?;
        }
        guard.clone()
    };
    harden_magpie_for_bridge(&snapshot)
}

#[tauri::command]
fn sync_magpie_proxies(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    sync_magpie_providers_proxies(&snapshot)
}

#[tauri::command]
fn set_magpie_auto_guard(
    enabled: bool,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.magpie_auto_guard = enabled;
        save_state(&guard)?;
        guard.clone()
    };
    if enabled {
        if let Ok(mut last) = mgr.last_magpie_guard_run.lock() {
            *last = Some(Instant::now());
        }
        let repaired = reconcile_magpie_drift_if_enabled(&snapshot);
        let detail = if repaired.is_empty() {
            "当前配置无漂移，后续若 Magpie 更新或改回代理设置，将自动覆写回独享端口。".to_string()
        } else {
            format!("已立即自动修复：{}", repaired.join(" · "))
        };
        Ok(ActionFeedback {
            ok: true,
            message: "已开启 Magpie 防漂移自动守护".to_string(),
            detail: Some(detail),
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: "已关闭自动覆写（仅保留只读漂移提醒；垫片层底层强锁始终生效）".to_string(),
            detail: None,
        })
    }
}

#[tauri::command]
fn bind_magpie_account(
    input: BindMagpieAccountInput,
    mgr: State<'_, ManagedState>,
) -> Result<MagpieBridgeStatus, String> {
    let dir_hash = input.dir_hash.trim().to_string();
    if dir_hash.is_empty() {
        return Err("缺少目标 Magpie 账号目录标识".to_string());
    }
    let next_node_id = input
        .node_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Pre-check active Magpie-spawned Claude backend processes before changing IP node
    let existing_check = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(ref nid) = next_node_id {
            if !guard.nodes.iter().any(|n| &n.id == nid) {
                return Err("未找到目标代理节点".to_string());
            }
        }
        guard
            .magpie_bindings
            .iter()
            .find(|b| b.dir_hash == dir_hash)
            .cloned()
    };

    if let Some(existing) = existing_check {
        if existing.node_id != next_node_id {
            let pids = get_binding_active_claude_pids(&existing.id);
            if !pids.is_empty() {
                if !input.terminate_running_on_node_change {
                    return Err(format!(
                        "ACTIVE_SESSIONS:Magpie 账号「{}」当前仍有 {} 个后台运行中的 Claude 会话进程。为避免中途切 IP 触发风控，请先关闭旧会话后再切换节点。",
                        mask_email(&existing.email),
                        pids.len()
                    ));
                }
                terminate_magpie_binding_processes(&existing.id)?;
            }
        }
    }

    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let clean_tz = input
            .timezone
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                next_node_id.as_deref().and_then(|nid| {
                    guard
                        .nodes
                        .iter()
                        .find(|n| n.id == nid)
                        .and_then(|n| n.last_probe.as_ref())
                        .and_then(|p| p.timezone.clone())
                })
            });

        let logins = read_magpie_claude_logins();
        let matched_login = if dir_hash == HELD_DEFAULT_KEY {
            logins.iter().find(|l| l.held)
        } else {
            logins.iter().find(|l| l.dir_hash == dir_hash)
        };
        let resolved_held_email = if dir_hash == HELD_DEFAULT_KEY {
            matched_login
                .map(|l| l.email.clone())
                .or_else(read_default_claude_oauth_email)
        } else {
            None
        };

        let existing_idx = guard
            .magpie_bindings
            .iter()
            .position(|b| b.dir_hash == dir_hash);

        if let Some(idx) = existing_idx {
            let need_port = guard.magpie_bindings[idx].local_port.is_none();
            let allocated = if need_port {
                Some(allocate_port(&guard)?)
            } else {
                None
            };
            let b = &mut guard.magpie_bindings[idx];
            if let Some(l) = matched_login {
                b.email = l.email.clone();
                b.label = mask_email(&l.email);
            } else if let Some(ref em) = resolved_held_email {
                b.email = em.clone();
                b.label = mask_email(em);
            }
            if let Some(p) = allocated {
                b.local_port = Some(p);
            }
            b.node_id = next_node_id.clone();
            b.timezone = clean_tz;
        } else {
            let (email, label) = if dir_hash == HELD_DEFAULT_KEY {
                if let Some(em) = resolved_held_email {
                    let lbl = mask_email(&em);
                    (em, lbl)
                } else {
                    (
                        HELD_DEFAULT_EMAIL.to_string(),
                        "本机 ~/.claude 默认账号".to_string(),
                    )
                }
            } else if let Some(l) = matched_login {
                (l.email.clone(), mask_email(&l.email))
            } else {
                return Err(format!("未在 Magpie logins.json 中找到目录 {dir_hash} 对应的账号"));
            };
            let port = allocate_port(&guard)?;
            guard.magpie_bindings.push(MagpieAccountBinding {
                id: format!("mb-{}", Uuid::new_v4()),
                email,
                dir_hash,
                label,
                node_id: next_node_id.clone(),
                local_port: Some(port),
                timezone: clean_tz,
                created_at: Utc::now().to_rfc3339(),
            });
        }

        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };

    auto_reload_if_running(&mgr, &snapshot)?;
    if magpie_config_dir().join("providers.json").is_file() {
        let _ = sync_magpie_providers_proxies(&snapshot);
    }

    Ok(inspect_magpie_bridge_status(&snapshot))
}

#[tauri::command]
fn start_magpie_safe_signin(
    node_id: String,
    browser_mode: BrowserMode,
    timezone: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    // 1. Fail-closed prerequisite checks: LuLu active AND our global shim mounted!
    verify_firewall_ready_for_launch()?;
    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let shim_ok = std::fs::read_link(&cli_link)
        .ok()
        .map(|t| t == shim_bin_path())
        .unwrap_or(false);
    if !shim_ok {
        return Err(
            "安全拦截：请先在「环境引导」挂载本软件的全局透明垫片 (~/.local/bin/claude)，否则无法接管 Magpie 登录进程的代理出口。".to_string(),
        );
    }

    let (snapshot, slot, node_name) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let slot = prepare_and_launch_magpie_signin(&mut guard, &node_id, browser_mode, timezone)?;
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        let nname = guard
            .nodes
            .iter()
            .find(|n| n.id == slot.node_id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| slot.node_id.clone());
        let latest_slot = guard.magpie_signin_slot.clone().unwrap_or(slot);
        (guard.clone(), latest_slot, nname)
    };

    // Ensure sing-box is listening on the slot's dedicated port BEFORE spawning Magpie login!
    mgr.singbox.start_or_reload(&snapshot)?;
    spawn_magpie_signin_terminal(&slot, &node_name)?;

    Ok(ActionFeedback {
        ok: true,
        message: format!(
            "已为节点「{node_name}」打开 10 分钟安全登录通道（端口 127.0.0.1:{}）",
            slot.local_port
        ),
        detail: Some(
            "请在弹出的终端输入 y 确认后，在自动打开的隔离浏览器完成登录；登录成功会自动绑定到该 IP 节点。".into(),
        ),
    })
}

#[tauri::command]
fn cancel_magpie_signin(mgr: State<'_, ManagedState>) -> Result<MagpieBridgeStatus, String> {
    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.magpie_signin_slot = None;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };
    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(inspect_magpie_bridge_status(&snapshot))
}

#[tauri::command]
fn terminate_magpie_binding_sessions(
    binding_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let label = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard
            .magpie_bindings
            .iter()
            .find(|b| b.id == binding_id)
            .map(|b| mask_email(&b.email))
            .ok_or_else(|| "未找到对应的 Magpie 账号绑定".to_string())?
    };
    let count = terminate_magpie_binding_processes(&binding_id)?;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已安全结束 Magpie 账号「{label}」的 {count} 个后台 Claude 进程"),
        detail: Some("现在可以安全切换该账号的 IP 节点。".into()),
    })
}

#[tauri::command]
fn set_singbox_autostart(
    enabled: bool,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        guard.auto_start_engine = enabled;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };
    set_autostart_launch_agent(enabled, &snapshot, &mgr.singbox)
}

#[tauri::command]
fn open_macos_login_items() -> Result<ActionFeedback, String> {
    open_login_items_settings()
}

#[tauri::command]
fn restart_app(app: AppHandle, mgr: State<'_, ManagedState>) {
    restart_app_inner(&app, &mgr);
}

fn restart_app_inner(app: &AppHandle, mgr: &ManagedState) {
    close_embedded_session_inner(app, mgr);
    // Clean ONLY disposable inspector proxies — NEVER stop main sing-box carrying Claude traffic!
    mgr.singbox.cleanup_inspector_only();
    app.restart();
}

#[tauri::command]
fn remove_account_mcp(
    account_id: String,
    server_name: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    remove_account_mcp_server(&account_id, &server_name, &snapshot)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Only sync runtime scripts if state loaded cleanly (prevents corrupted state.json from wiping profiles!)
    let initial_state = match load_state() {
        Ok(st) => {
            let _ = sync_runtime_scripts(&st);
            st
        }
        Err(err) => {
            eprintln!("[Claude Proxy Hub] 读取 state.json 失败，已保留现有 runtime 配置: {err}");
            crate::storage::default_state()
        }
    };

    let managed = ManagedState {
        app_state: Mutex::new(initial_state),
        singbox: SingboxManager::default(),
        embedded_viewer: Mutex::new(EmbeddedViewerSession::default()),
        last_magpie_guard_run: Mutex::new(None),
    };

    tauri::Builder::default()
        .manage(managed)
        .setup(|app| {
            // If LaunchAgent plist exists & system allows it, ensure LaunchAgent + sing-box are online on startup
            let plist_exists = crate::singbox::launch_agent_plist_path().is_file();
            if plist_exists && !crate::singbox::is_launch_agent_disabled_by_system() {
                let mgr = app.state::<ManagedState>();
                let snapshot = mgr.app_state.lock().ok().map(|g| g.clone());
                if let Some(st) = snapshot {
                    let eng = mgr.singbox.status(&st);
                    if !eng.autostart_loaded || !eng.running || !eng.config_in_sync {
                        let _ = mgr.singbox.start_or_reload(&st);
                    }
                }
            }

            let show_item = MenuItem::with_id(app, "show", "打开主界面", true, None::<&str>)?;
            let reload_item = MenuItem::with_id(app, "reload", "重载代理引擎", true, None::<&str>)?;
            let restart_item =
                MenuItem::with_id(app, "restart", "重启 Claude Proxy Hub", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(
                app,
                "quit",
                "退出界面（保持代理运行）",
                true,
                None::<&str>,
            )?;
            let menu = Menu::with_items(
                app,
                &[&show_item, &reload_item, &restart_item, &sep, &quit_item],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Claude Proxy Hub")
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app_handle.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "reload" => {
                        let mgr = app_handle.state::<ManagedState>();
                        let snapshot = mgr.app_state.lock().ok().map(|g| g.clone());
                        if let Some(st) = snapshot {
                            let _ = mgr.singbox.start_or_reload(&st);
                        }
                    }
                    "restart" => {
                        let mgr = app_handle.state::<ManagedState>();
                        restart_app_inner(app_handle, &mgr);
                    }
                    "quit" => {
                        let mgr = app_handle.state::<ManagedState>();
                        close_embedded_session_inner(app_handle, &mgr);
                        // NEVER kill main sing-box on GUI quit: Claude depends on it staying alive!
                        mgr.singbox.cleanup_inspector_only();
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app_handle = tray.app_handle();
                        if let Some(win) = app_handle.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_preflight,
            get_engine_status,
            start_or_reload_engine,
            stop_engine,
            get_logs,
            import_nodes_batch,
            add_residential_node,
            toggle_node_local_socks,
            test_node_local_socks,
            import_legacy_nodes,
            update_node,
            delete_node,
            probe_node,
            open_node_checker_browsers,
            add_checker_site,
            toggle_checker_site,
            delete_checker_site,
            embed_open_checker_view,
            embed_resize_checker_view,
            embed_hide_checker_view,
            embed_reload_checker_view,
            embed_close_all_checkers,
            create_account,
            update_account,
            delete_account,
            set_default_account,
            get_accounts_runtime,
            launch_account_terminal,
            launch_account_browser,
            get_pending_login_url,
            dismiss_pending_login_url,
            execute_preflight_action,
            run_diagnostics,
            audit_multi_account_isolation,
            get_security_guards,
            isolate_shell_proxies,
            terminate_account_sessions,
            remove_account_mcp,
            quick_setup_first_node,
            get_magpie_bridge_status,
            harden_magpie_bridge,
            sync_magpie_proxies,
            set_magpie_auto_guard,
            bind_magpie_account,
            start_magpie_safe_signin,
            cancel_magpie_signin,
            terminate_magpie_binding_sessions,
            set_singbox_autostart,
            open_macos_login_items,
            restart_app,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Claude Proxy Hub")
        .run(|app_handle, event| match event {
            tauri::RunEvent::Exit => {
                let mgr = app_handle.state::<ManagedState>();
                // Leave main sing-box running independently even after GUI exits
                mgr.singbox.cleanup_inspector_only();
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } => {
                if !has_visible_windows {
                    if let Some(win) = app_handle.get_webview_window("main") {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                }
            }
            _ => {}
        });
}
