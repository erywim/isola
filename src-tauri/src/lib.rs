pub mod accounts;
pub mod antigravity;
pub mod guard_spec;
pub mod hardware_slots;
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
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::{NewWindowResponse, WebviewBuilder},
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, Rect, State, WebviewUrl,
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
    copy_lulu_rules_path, detect_magpie, fix_shell_path, generate_lulu_rules,
    init_app_management_launch_snapshot, install_chrome_app, install_claude_cli_in_terminal,
    install_global_shim, install_lulu_app, install_singbox_binary, is_app_management_effective,
    open_app_management_settings, open_external_url, open_login_items_settings,
    open_lulu_and_privacy_settings, restore_previous_shim, reveal_current_app_in_finder,
    run_full_diagnostics, run_preflight, set_autostart_launch_agent, stop_legacy_docker_proxy,
    verify_firewall_ready_for_launch,
};
use crate::installer::{
    apply_and_restart_clash_guard, apply_clash_guard, install_pf_guard, run_automatic_maintenance,
    uninstall_pf_guard,
};
use crate::magpie_bridge::{
    get_binding_active_claude_pids, harden_magpie_for_bridge, inspect_magpie_bridge_status,
    magpie_config_dir, mask_email, prepare_and_launch_magpie_signin,
    read_default_claude_oauth_email, read_magpie_claude_logins, reconcile_magpie_drift_if_enabled,
    spawn_magpie_signin_terminal, sync_magpie_providers_proxies,
    terminate_magpie_binding_processes, try_auto_bind_completed_signin, HELD_DEFAULT_EMAIL,
    HELD_DEFAULT_KEY,
};
use crate::antigravity::{
    adopt_existing_antigravity_into_state, apply_antigravity_clash_routing as apply_ag_clash,
    cleanup_deleted_service_account, get_service_account_chrome_pids,
    get_service_accounts_runtime_info, import_clash_antigravity_nodes_into_state,
    inspect_antigravity_clash_status, inspect_clash_detour_health, open_service_account_browser,
    probe_clash_detour_live, remove_antigravity_clash_routing as remove_ag_clash,
    restart_clash_verge_and_verify, run_antigravity_http_probe, sanitize_extra_process_names,
    switch_clash_detour_to_healthy_node, sync_antigravity_clash_scripts_if_enabled,
    terminate_service_account_chrome,
};
use crate::hardware_slots::{
    build_slot_images, cleanup_deleted_hardware_slot, download_linux_claude, download_linux_magpie,
    download_linux_singbox, generate_hardware_fingerprint, generate_slot_gateway_key,
    inspect_hardware_slots_overview, install_docker_desktop, launch_hardware_slot_signin_terminal,
    open_hardware_slot_browser as open_hw_slot_browser, prepare_all_slot_components,
    register_slot_in_host_magpie, run_hardware_slot_self_test, sanitize_slot_alias,
    slot_provider_id, start_docker_desktop, start_hardware_slot_containers,
    stop_hardware_slot_containers, unregister_slot_from_host_magpie, DEFAULT_UNIFIED_GROUP_ID,
};
use crate::models::{
    AccountKind, AccountProfile, AccountRuntimeInfo, ActionFeedback, AntigravityClashStatus,
    AppState, BatchImportResult, BrowserMode, CustomCheckerSite, EngineStatus,
    FullDiagnosticReport, HardwareSlot, HardwareSlotSelfTestReport, HardwareSlotsOverview,
    LegacyImportResult, MagpieAccountBinding, MagpieBridgeStatus, MultiAccountAuditReport,
    NodeProbeResult, PendingLoginUrl, PreflightReport, Protocol, SecurityGuardReport,
    ServiceAccount, ServiceAccountRuntimeInfo, ServiceProvider,
};
use crate::parser::{build_residential_proxy_node, parse_link, parse_links_batch};
use crate::singbox::{
    auto_resolve_port_conflicts, check_url_via_local_proxy, is_live_config_in_sync,
    probe_node_ephemeral, read_log_tail, restricted_region_name,
    run_lightweight_heartbeat_via_port, switch_residential_protocol, terminate_inspector_process,
    SingboxManager, LIVE_MONITOR_INTERVAL_SECS,
};
use crate::storage::{
    allocate_port, allocate_service_port, allocate_slot_gateway_port, allocate_slot_subnet_octet,
    allocate_socks_port, home_dir, hub_root, import_legacy_nodes_from_claude_proxy,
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
    /// Warnings from the last run_automatic_maintenance (startup / engine reload), shown in the UI banner.
    pub last_maintenance_warnings: Mutex<Vec<String>>,
    /// Current watchdog alert (replaced every tick, so it clears once the takeover is gone).
    pub watchdog_alert: Mutex<Option<String>>,
    /// Signal pair to wake the 24/7 live proxy health monitor thread immediately on reload/failover.
    pub monitor_wake: Arc<(Mutex<bool>, Condvar)>,
    /// Per-node last desktop notification state `(was_ok, sent_at)` to prevent notification spam.
    pub monitor_last_notified: Mutex<HashMap<String, (bool, Instant)>>,
    /// Live health summary line inside the macOS menu bar tray menu.
    pub tray_status_item: Mutex<Option<MenuItem<tauri::Wry>>>,
}

impl ManagedState {
    pub fn wake_health_monitor(&self) {
        let (lock, cv) = &*self.monitor_wake;
        if let Ok(mut flagged) = lock.lock() {
            *flagged = true;
            cv.notify_one();
        }
    }
}

fn send_macos_health_notification(title: &str, body: &str, urgent: bool) {
    #[cfg(target_os = "macos")]
    {
        let script = if urgent {
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv) sound name \"Basso\"\nend run"
        } else {
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
        };
        let _ = Command::new("/usr/bin/osascript")
            .args(["-e", script, "--", title, body])
            .output();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (title, body, urgent);
    }
}

fn update_tray_health_indicator(app: &AppHandle, eng: &EngineStatus) {
    let total = eng.active_ports.len();
    let unhealthy: Vec<&crate::models::PortBinding> = eng
        .active_ports
        .iter()
        .filter(|p| p.health == "unhealthy")
        .collect();
    let clash_bad = eng
        .clash_detour
        .as_ref()
        .is_some_and(|c| c.checked && !c.ok);

    let (tooltip, menu_label) = if !eng.running {
        (
            "Isola · 引擎已停止".to_string(),
            "○ 代理引擎已停止".to_string(),
        )
    } else if clash_bad {
        let leaf = eng
            .clash_detour
            .as_ref()
            .and_then(|c| c.leaf_proxy.as_deref())
            .unwrap_or("当前节点");
        (
            format!("Isola · ⚠️ Clash 跳板离线（{leaf}）"),
            format!("⚠️ Clash 跳板异常：{leaf} 已离线"),
        )
    } else if !unhealthy.is_empty() {
        let first = unhealthy[0];
        (
            format!(
                "Isola · ⚠️ {} 个代理通道已掉线（:{}）",
                unhealthy.len(),
                first.port
            ),
            format!(
                "⚠️ {} 个通道掉线：{} (:{})",
                unhealthy.len(),
                first.node_name,
                first.port
            ),
        )
    } else if total == 0 {
        (
            "Isola · 引擎待命（0 端口）".to_string(),
            "● 实时监控中 · 暂无活跃端口".to_string(),
        )
    } else if eng.active_ports.iter().all(|p| p.health == "healthy") {
        let min_lat = eng
            .active_ports
            .iter()
            .filter_map(|p| p.latency_ms)
            .min()
            .map(|ms| format!(" · {ms}ms"))
            .unwrap_or_default();
        (
            format!("Isola · {total} 个端口在线{min_lat}"),
            format!("● 实时监控正常 · {total} 个端口在线{min_lat}"),
        )
    } else {
        (
            format!("Isola · 正在巡检 {total} 个端口"),
            format!("◐ 正在巡检 {total} 个代理端口..."),
        )
    };

    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(&tooltip));
    }
    if let Ok(guard) = app.state::<ManagedState>().tray_status_item.lock() {
        if let Some(ref item) = *guard {
            let _ = item.set_text(&menu_label);
        }
    }
}

/// Active end-to-end heartbeat sweep across every distinct active node currently mapped to a
/// live `sing-box` port. Never touches Anthropic/Claude; uses 0-byte HTTP 204 endpoints with
/// 1 retry, refreshes Clash mihomo live delay on detour failure, updates macOS tray + fires
/// edge-triggered desktop notifications on drop/recovery.
fn run_live_health_monitor_sweep(app: &AppHandle) -> EngineStatus {
    let mgr = app.state::<ManagedState>();
    let snapshot = match mgr.app_state.lock() {
        Ok(g) => g.clone(),
        Err(_) => return mgr.singbox.status(&crate::storage::default_state()),
    };

    let pre_status = mgr.singbox.status(&snapshot);
    if !pre_status.running || pre_status.active_ports.is_empty() {
        mgr.singbox.set_monitor_last_sweep_now();
        let eng = mgr.singbox.status(&snapshot);
        update_tray_health_indicator(app, &eng);
        let _ = app.emit("proxy-health-updated", &eng);
        return eng;
    }

    // Deduplicate active ports by node_id (prioritize local SOCKS5 ports first so browser gateways check first)
    let mut targets: Vec<(crate::models::ProxyNode, u16, String)> = Vec::new();
    let mut seen_nodes: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut ordered_ports = pre_status.active_ports.clone();
    ordered_ports.sort_by_key(|p| if p.account_id.starts_with("socks-") { 0 } else { 1 });

    for pb in &ordered_ports {
        if !seen_nodes.insert(pb.node_id.clone()) {
            continue;
        }
        if let Some(node) = snapshot.nodes.iter().find(|n| n.id == pb.node_id) {
            targets.push((node.clone(), pb.port, pb.account_name.clone()));
        }
    }

    let mut clash_live_checked: Option<crate::models::ClashDetourHealth> = None;

    for (idx, (node, port, label)) in targets.into_iter().enumerate() {
        if idx > 0 {
            // Gently stagger heartbeats across distinct nodes to avoid synchronized bursts
            std::thread::sleep(Duration::from_millis(350));
        }

        let probe_outcome: Result<u64, String> = if !crate::singbox::hub_owns_port(port) {
            Err(format!("本地端口 127.0.0.1:{port} 未由 Isola 内置 sing-box 监听"))
        } else if node.detour_enabled && !is_port_listening(node.detour_port) {
            Err(format!(
                "本地 Clash 跳板端口 {}:{} 未监听，请先启动 Clash Verge",
                node.detour_host, node.detour_port
            ))
        } else {
            match run_lightweight_heartbeat_via_port(port) {
                Ok(ms) => Ok(ms),
                Err(raw_err) => {
                    if node.detour_enabled {
                        // Force mihomo to test its active detour leaf (and refresh alternatives if dead!)
                        let cd = clash_live_checked
                            .get_or_insert_with(probe_clash_detour_live)
                            .clone();
                        if cd.checked && !cd.ok {
                            Err(cd.detail.unwrap_or_else(|| {
                                format!(
                                    "Clash 跳板节点「{}」已离线（{}）",
                                    cd.leaf_proxy.as_deref().unwrap_or("当前节点"),
                                    raw_err
                                )
                            }))
                        } else {
                            Err(format!(
                                "上游节点「{}」心跳超时/断连（{}）",
                                node.name, raw_err
                            ))
                        }
                    } else {
                        Err(format!(
                            "节点「{}」心跳超时/断连（{}）",
                            node.name, raw_err
                        ))
                    }
                }
            }
        };

        let (ok, latency_ms, detail) = match probe_outcome {
            Ok(ms) => (true, Some(ms), None),
            Err(reason) => (false, None, Some(reason)),
        };

        let (prev_ok, _fails) =
            mgr.singbox
                .record_node_live_heartbeat(&node.id, ok, latency_ms, detail.clone());

        // Edge-triggered macOS desktop notification (zero spam: notify on drop, remind at most every 10m, notify on recovery)
        let should_notify = if let Ok(mut n_map) = mgr.monitor_last_notified.lock() {
            let now = Instant::now();
            match n_map.get(&node.id).copied() {
                None => {
                    if !ok {
                        n_map.insert(node.id.clone(), (false, now));
                        true
                    } else {
                        n_map.insert(node.id.clone(), (true, now));
                        false
                    }
                }
                Some((last_ok, sent_at)) => {
                    if ok && !last_ok {
                        n_map.insert(node.id.clone(), (true, now));
                        true
                    } else if !ok && (last_ok || now.duration_since(sent_at) >= Duration::from_secs(600)) {
                        n_map.insert(node.id.clone(), (false, now));
                        true
                    } else {
                        false
                    }
                }
            }
        } else {
            false
        };

        if should_notify {
            if ok && prev_ok == Some(false) {
                let lat = latency_ms.map(|m| format!(" ({m}ms)")).unwrap_or_default();
                send_macos_health_notification(
                    "Isola · 代理通道已恢复",
                    &format!("{label} (127.0.0.1:{port}) 已恢复正常连通{lat}"),
                    false,
                );
            } else if !ok {
                let reason = detail.as_deref().unwrap_or("端到端连接失败");
                send_macos_health_notification(
                    "Isola · 代理通道掉线告警",
                    &format!("{label} (127.0.0.1:{port}) 已掉线：{reason}"),
                    true,
                );
            }
        }
    }

    mgr.singbox.set_monitor_last_sweep_now();
    let eng = mgr.singbox.status(&snapshot);
    update_tray_health_indicator(app, &eng);
    let _ = app.emit("proxy-health-updated", &eng);
    eng
}

/// Cheap guard health for the 4 s UI poll (no canary): L2 pf guard + L3 Clash guard + maintenance warnings.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardHealth {
    pub pf_ok: bool,
    pub pf_detail: String,
    pub clash_ok: Option<bool>,
    pub clash_detail: Option<String>,
    pub warnings: Vec<String>,
}

/// Local port currently used by every official account / Magpie binding (by id), plus the sign-in slot.
type SessionPorts = (HashMap<String, u16>, Option<crate::models::MagpieSigninSlot>);

fn capture_session_ports(state: &AppState) -> SessionPorts {
    let mut ports = HashMap::new();
    for a in &state.accounts {
        if let (AccountKind::Official, Some(p)) = (&a.kind, a.local_port) {
            ports.insert(a.id.clone(), p);
        }
    }
    for b in &state.magpie_bindings {
        if let Some(p) = b.local_port {
            ports.insert(b.id.clone(), p);
        }
    }
    for sa in &state.service_accounts {
        if let Some(p) = sa.local_port {
            ports.insert(sa.id.clone(), p);
        }
    }
    (ports, state.magpie_signin_slot.clone())
}

/// After auto_resolve_port_conflicts: kill the sessions still pinned to a port that was just reassigned
/// (the old port may be held by a foreign program, or be handed to another account later).
/// Call OUTSIDE the state lock.
fn terminate_sessions_on_moved_ports(before: &SessionPorts, after: &AppState) -> Result<(), String> {
    let (ports, slot) = before;
    for a in &after.accounts {
        if let Some(old) = ports.get(&a.id) {
            if a.local_port != Some(*old) {
                terminate_account_processes(a)?;
            }
        }
    }
    for b in &after.magpie_bindings {
        if let Some(old) = ports.get(&b.id) {
            if b.local_port != Some(*old) {
                terminate_magpie_binding_processes(&b.id)?;
            }
        }
    }
    for sa in &after.service_accounts {
        if let Some(old) = ports.get(&sa.id) {
            if sa.local_port != Some(*old) {
                let _ = terminate_service_account_chrome(sa);
            }
        }
    }
    if let (Some(old), Some(new)) = (slot, after.magpie_signin_slot.as_ref()) {
        if old.local_port != new.local_port {
            crate::magpie_bridge::kill_signin_slot_browser(old);
        }
    }
    Ok(())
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
    let collide_svc = state
        .service_accounts
        .iter()
        .any(|a| a.local_port == Some(port))
        || state.antigravity.gateway_port == Some(port);
    let collide_node = state.nodes.iter().any(|n| {
        ignore_node_id.map(|id| n.id != id).unwrap_or(true) && n.local_socks_port == Some(port)
    });
    if collide_acc || collide_mb || collide_slot || collide_svc || collide_node {
        return Err(format!("端口 {port} 已被本软件内其他账号或节点占用，请换一个端口"));
    }
    if crate::guard_spec::KNOWN_LOCAL_PROXY_PORTS.contains(&port) {
        return Err(format!(
            "安全限制：端口 {port} 是 Clash / v2rayN / Surge 等代理软件的常用端口，禁止作为本地 SOCKS5 端口，请换一个端口"
        ));
    }
    if state.nodes.iter().any(|n| n.detour_port == port) {
        return Err(format!(
            "安全限制：端口 {port} 已被用作节点的 Clash 跳板端口，禁止作为本地 SOCKS5 端口，请换一个端口"
        ));
    }
    if crate::singbox::is_port_held_by_external_process(port) {
        return Err(format!(
            "端口 {port} 正被本机其他程序监听（非本软件的 sing-box），请换一个端口"
        ));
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
                .service_accounts
                .iter()
                .any(|a| a.node_id.is_some())
            || snapshot
                .nodes
                .iter()
                .any(|n| n.local_socks_enabled && n.local_socks_port.is_some());
        if has_bound || crate::singbox::is_launch_agent_loaded() {
            mgr.singbox.start_or_reload(snapshot).map(|_| ())
        } else {
            mgr.singbox.stop()
        }
    } else if crate::singbox::launch_agent_plist_path().is_file() {
        // Engine stopped, but the LaunchAgent (RunAtLoad) may start it at next login:
        // rewrite config.json now so it never starts with a stale port->node mapping.
        mgr.singbox.persist_config_only(snapshot)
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
fn get_guard_health(mgr: State<'_, ManagedState>) -> Result<GuardHealth, String> {
    let (pf_ok, pf_detail) = crate::installer::pf_guard_quick_status();
    let clash = crate::installer::clash_guard_quick_status();
    let mut warnings = mgr
        .last_maintenance_warnings
        .lock()
        .map_err(|e| e.to_string())?
        .clone();
    if let Some(alert) = mgr.watchdog_alert.lock().ok().and_then(|a| a.clone()) {
        warnings.insert(0, alert);
    }
    Ok(GuardHealth {
        pf_ok,
        pf_detail,
        clash_ok: clash.as_ref().map(|(ok, _)| *ok),
        clash_detail: clash.map(|(_, d)| d),
        warnings,
    })
}

#[tauri::command]
fn start_or_reload_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    let (snapshot, notes, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let before = capture_session_ports(&guard);
        let notes = auto_resolve_port_conflicts(&mut guard)?;
        if !notes.is_empty() {
            save_state(&guard)?;
        }
        sync_runtime_scripts(&guard)?;
        (guard.clone(), notes, before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;
    let warnings = run_automatic_maintenance(&snapshot, false);
    if let Ok(mut last) = mgr.last_maintenance_warnings.lock() {
        *last = warnings;
    }
    let mut st = mgr.singbox.start_or_reload(&snapshot)?;
    st.auto_reassigned_notes = notes;
    mgr.wake_health_monitor();
    Ok(st)
}

#[tauri::command]
fn stop_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    mgr.singbox.stop()?;
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(mgr.singbox.status(&snapshot))
}

#[tauri::command]
async fn trigger_live_health_sweep(app: AppHandle) -> Result<EngineStatus, String> {
    tokio::task::spawn_blocking(move || run_live_health_monitor_sweep(&app))
        .await
        .map_err(|e| format!("执行实时心跳巡检异常: {e}"))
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

    let _ = sync_antigravity_clash_scripts_if_enabled(&snapshot);
    if need_start_socks {
        mgr.singbox.start_or_reload(&snapshot)?;
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
async fn toggle_node_local_socks(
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
fn switch_clash_detour_node(
    preferred_proxy: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let res = switch_clash_detour_to_healthy_node(preferred_proxy.as_deref())?;
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    mgr.singbox.mark_detour_nodes_recovered(&snapshot);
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

    if detour_enabled {
        let cd = inspect_clash_detour_health();
        if cd.checked && !cd.ok {
            mgr.singbox
                .record_node_live_probe(&node_id, false, cd.detail.clone());
            return Ok(ActionFeedback {
                ok: false,
                message: format!(
                    "SOCKS5 127.0.0.1:{port} 无法连通：Clash 跳板当前节点异常"
                ),
                detail: cd.detail,
            });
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
    let _ = sync_antigravity_clash_scripts_if_enabled(&snapshot);
    if enabled_socks {
        mgr.singbox.start_or_reload(&snapshot)?;
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn delete_node(node_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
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
    for s in &stopped_slots {
        stop_hardware_slot_containers(s);
        unregister_slot_from_host_magpie(s, &snapshot.hardware_slots);
    }
    if touched_magpie && magpie_config_dir().join("providers.json").is_file() {
        let _ = sync_magpie_providers_proxies(&snapshot);
    }
    let _ = sync_antigravity_clash_scripts_if_enabled(&snapshot);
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
    mgr.singbox
        .record_node_live_probe(&node_id, result.ok, result.error.clone());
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
                    guard
                        .service_accounts
                        .iter()
                        .find(|a| {
                            a.node_id.as_deref() == Some(node_id.as_str())
                                && a.local_port.map(crate::singbox::hub_owns_port).unwrap_or(false)
                        })
                        .and_then(|a| a.local_port)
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
    // Close this account's running Claude sessions / isolated Chrome BEFORE its port is freed: otherwise
    // they keep their in-memory token/cookies and reach Anthropic via whichever account gets the port next.
    let pre = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该账号".to_string())?
    };
    if pre.kind == AccountKind::Magpie {
        return Err("内置 Magpie 共存项不可删除".to_string());
    }
    terminate_account_processes(&pre)?;
    let (left_claude, left_chrome) = get_account_active_pids(&pre);
    if !left_claude.is_empty() || !left_chrome.is_empty() {
        return Err(format!(
            "账号「{}」仍有 {} 个 Claude 会话 / {} 个隔离 Chrome 进程未能结束，已取消删除，请手动关闭后重试。",
            pre.name,
            left_claude.len(),
            left_chrome.len()
        ));
    }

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

    let (snapshot, before) = {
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
        let before = capture_session_ports(&guard);
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;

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
        "open_app_management_settings" => open_app_management_settings(),
        "reveal_app_in_finder" => reveal_current_app_in_finder(),
        "install_pf_guard" | "repair_pf_guard" => install_pf_guard(),
        "uninstall_pf_guard" => uninstall_pf_guard(),
        "apply_clash_guard" => apply_clash_guard(),
        "apply_and_restart_clash_guard" => {
            tokio::task::spawn_blocking(move || apply_and_restart_clash_guard(&snapshot))
                .await
                .map_err(|e| format!("重启 Clash Verge 线程异常: {e}"))?
        }
        "reload_singbox_sandbox" => start_or_reload_engine(mgr).map(|_| ActionFeedback {
            ok: true,
            message: "已重载 sing-box 并启用 L4 内核网络沙箱 (sandbox-exec)".into(),
            detail: None,
        }),
        "ensure_browser_broker" => crate::accounts::ensure_browser_broker_agent().map(|_| ActionFeedback {
            ok: true,
            message: "浏览器中转 LaunchAgent 已注册".into(),
            detail: None,
        }),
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
    let (snapshot, newly_bound, should_reconcile, ports_before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let bound_label = try_auto_bind_completed_signin(&mut guard);
        let mut ports_before = None;
        if bound_label.is_some() {
            ports_before = Some(capture_session_ports(&guard));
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
        (guard.clone(), bound_label, run_guard, ports_before)
    };

    if let Some(before) = ports_before {
        // Background poll: surface a failure in the guard banner instead of dropping it.
        if let Err(e) = terminate_sessions_on_moved_ports(&before, &snapshot) {
            if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
                if !w.contains(&e) {
                    w.push(e);
                }
            }
        }
    }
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

    let (snapshot, before) = {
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

        let before = capture_session_ports(&guard);
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;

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
    // 1. Fail-closed prerequisite checks: L2 pf + L3 Clash rule-mode guard AND our global shim mounted!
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

    let (snapshot, slot, node_name, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let slot = prepare_and_launch_magpie_signin(&mut guard, &node_id, browser_mode, timezone)?;
        let before = capture_session_ports(&guard);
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
        (guard.clone(), latest_slot, nname, before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;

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
    // Close the sign-in Chrome before its port is freed and possibly handed to another node.
    let slot = mgr
        .app_state
        .lock()
        .map_err(|e| e.to_string())?
        .magpie_signin_slot
        .clone();
    if let Some(slot) = slot.as_ref() {
        crate::magpie_bridge::kill_signin_slot_browser(slot);
    }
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
    let (snapshot, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let before = capture_session_ports(&guard);
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        guard.auto_start_engine = enabled;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;
    set_autostart_launch_agent(enabled, &snapshot, &mgr.singbox)
}

#[tauri::command]
fn open_macos_login_items() -> Result<ActionFeedback, String> {
    open_login_items_settings()
}

#[tauri::command]
fn open_macos_app_management() -> Result<ActionFeedback, String> {
    open_app_management_settings()
}

#[tauri::command]
fn reveal_app_in_finder() -> Result<ActionFeedback, String> {
    reveal_current_app_in_finder()
}

#[tauri::command]
fn restart_app(app: AppHandle, mgr: State<'_, ManagedState>) {
    restart_app_inner(&app, &mgr);
}

fn show_and_focus_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.show();
    }
    // Always use `get_window("main")` instead of `get_webview_window("main")`:
    // when an embedded child checker webview is attached, `is_webview_window()` is false
    // and `get_webview_window("main")` returns `None`!
    if let Some(win) = app.get_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn hide_all_windows(app: &AppHandle) {
    let mgr = app.state::<ManagedState>();
    close_embedded_session_inner(app, &mgr);
    mgr.singbox.cleanup_inspector_only();
    for (_, win) in app.windows() {
        if win.is_fullscreen().unwrap_or(false) {
            let _ = win.set_fullscreen(false);
        }
        let _ = win.hide();
    }
}

/// One watchdog pass (see the thread in setup()).
fn watchdog_tick(handle: &AppHandle) {
    let mgr = handle.state::<ManagedState>();
    let st = mgr
        .app_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut alert = None;
    let foreign = crate::singbox::kill_sessions_on_foreign_ports(&st);
    if !foreign.is_empty() {
        let list = foreign.iter().map(|p| p.to_string()).collect::<Vec<_>>().join("、");
        alert = Some(format!(
            "看门狗：端口 {list} 正被非本软件的程序占用，已强制结束使用这些端口的 Claude 会话与浏览器（防止流量经该程序发出）。请查明占用程序后重启引擎。"
        ));
    }
    // In-app checker view: its port must stay held by the hub sing-box / its own inspector.
    let viewer = mgr.embedded_viewer.lock().ok().and_then(|v| {
        v.port.map(|p| (p, v.ephemeral_proxy.as_ref().map(|(pid, _)| *pid)))
    });
    if let Some((port, inspector_pid)) = viewer {
        if crate::singbox::port_taken_by_foreign(port, inspector_pid) {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            if crate::singbox::port_taken_by_foreign(port, inspector_pid) {
                close_embedded_session_inner(handle, &mgr);
                alert.get_or_insert_with(|| {
                    format!("看门狗：内嵌检测页的端口 {port} 被其他程序占用，已关闭内嵌检测页。")
                });
            }
        }
    }
    if let Ok(mut a) = mgr.watchdog_alert.lock() {
        *a = alert;
    }
    let mut notes = crate::installer::redirect_ide_bundled_claude();
    notes.extend(crate::installer::repoint_global_shim_if_needed());
    if !notes.is_empty() {
        if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
            for n in notes {
                if !w.contains(&n) {
                    w.push(n);
                }
            }
        }
    }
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

// ============================================================================
// Multi-Provider Service Accounts (Antigravity / future OpenAI) & Clash Verge Routing
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateServiceAccountInput {
    pub provider: ServiceProvider,
    pub name: String,
    pub note: Option<String>,
    pub node_id: Option<String>,
    pub timezone: Option<String>,
    #[serde(default)]
    pub set_active: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateServiceAccountInput {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub node_id: Option<String>,
    pub timezone: Option<String>,
    #[serde(default)]
    pub terminate_chrome_on_node_change: bool,
}

#[tauri::command]
fn get_service_accounts_runtime(
    provider: Option<ServiceProvider>,
    mgr: State<'_, ManagedState>,
) -> Result<Vec<ServiceAccountRuntimeInfo>, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(get_service_accounts_runtime_info(&snapshot, provider))
}

#[tauri::command]
fn create_service_account(
    input: CreateServiceAccountInput,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    if input.provider == ServiceProvider::Claude {
        return Err("Claude 账号请使用 Claude 配置页的创建入口".into());
    }
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err("账号名称不能为空".into());
    }
    let clean_note = input
        .note
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let next_node_id = input
        .node_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (snapshot, should_start) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(ref nid) = next_node_id {
            if !guard.nodes.iter().any(|n| &n.id == nid) {
                return Err("未找到目标代理节点".into());
            }
        }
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

        // Allocate fixed Antigravity gateway port on first Antigravity account if not yet assigned
        if input.provider == ServiceProvider::Antigravity && guard.antigravity.gateway_port.is_none()
        {
            let gw = allocate_service_port(&guard)?;
            guard.antigravity.gateway_port = Some(gw);
        }

        let port = allocate_service_port(&guard)?;
        let id = Uuid::new_v4().to_string();
        let chrome_dir = hub_root()
            .join("service-accounts")
            .join(input.provider.slug())
            .join(&id)
            .join("chrome")
            .to_string_lossy()
            .to_string();

        let new_id = id.clone();
        guard.service_accounts.push(ServiceAccount {
            id,
            provider: input.provider,
            name,
            note: clean_note,
            email_masked: None,
            email_hash: None,
            node_id: next_node_id.clone(),
            local_port: Some(port),
            timezone: clean_tz,
            chrome_profile_dir: Some(chrome_dir),
            created_at: Utc::now().to_rfc3339(),
        });

        if input.provider == ServiceProvider::Antigravity
            && (input.set_active || guard.antigravity.active_account_id.is_none())
        {
            guard.antigravity.active_account_id = Some(new_id);
        }

        save_state(&guard)?;
        (guard.clone(), next_node_id.is_some())
    };

    if should_start {
        if mgr.singbox.status(&snapshot).running {
            mgr.singbox.start_or_reload(&snapshot)?;
        } else {
            let _ = mgr.singbox.start_or_reload(&snapshot);
        }
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn update_service_account(
    input: UpdateServiceAccountInput,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err("账号名称不能为空".into());
    }
    let clean_note = input
        .note
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let next_node_id = input
        .node_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pre_acc = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(ref nid) = next_node_id {
            if !guard.nodes.iter().any(|n| &n.id == nid) {
                return Err("未找到目标代理节点".into());
            }
        }
        guard
            .service_accounts
            .iter()
            .find(|a| a.id == input.id)
            .cloned()
            .ok_or_else(|| "未找到该服务账号".to_string())?
    };

    if pre_acc.node_id != next_node_id {
        let chrome_pids = get_service_account_chrome_pids(&pre_acc);
        if !chrome_pids.is_empty() {
            if !input.terminate_chrome_on_node_change {
                return Err(format!(
                    "ACTIVE_SESSIONS:{} 账号「{}」当前仍有 {} 个运行中的隔离 Chrome 窗口。为避免中途切 IP 串号，请先关闭该 Chrome 窗口后再切换节点。",
                    pre_acc.provider.label(),
                    pre_acc.name,
                    chrome_pids.len()
                ));
            }
            terminate_service_account_chrome(&pre_acc)?;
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
        let need_port = guard
            .service_accounts
            .iter()
            .find(|a| a.id == input.id)
            .map(|a| a.local_port.is_none())
            .unwrap_or(false);
        let allocated_port = if need_port {
            Some(allocate_service_port(&guard)?)
        } else {
            None
        };
        let acc = guard
            .service_accounts
            .iter_mut()
            .find(|a| a.id == input.id)
            .ok_or_else(|| "未找到该服务账号".to_string())?;
        acc.name = name;
        acc.note = clean_note;
        acc.node_id = next_node_id;
        acc.timezone = clean_tz;
        if let Some(p) = allocated_port {
            acc.local_port = Some(p);
        }
        save_state(&guard)?;
        guard.clone()
    };

    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn delete_service_account(
    account_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let pre = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard
            .service_accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该服务账号".to_string())?
    };
    terminate_service_account_chrome(&pre)?;
    let left_chrome = get_service_account_chrome_pids(&pre);
    if !left_chrome.is_empty() {
        return Err(format!(
            "账号「{}」仍有 {} 个隔离 Chrome 窗口未能结束，已取消删除，请手动关闭后重试。",
            pre.name,
            left_chrome.len()
        ));
    }

    let (snapshot, removed) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let target = guard
            .service_accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该服务账号".to_string())?;
        guard.service_accounts.retain(|a| a.id != account_id);
        if guard.antigravity.active_account_id.as_deref() == Some(account_id.as_str()) {
            guard.antigravity.active_account_id = guard
                .service_accounts
                .iter()
                .find(|a| a.provider == ServiceProvider::Antigravity)
                .map(|a| a.id.clone());
        }
        save_state(&guard)?;
        (guard.clone(), target)
    };

    cleanup_deleted_service_account(&removed);
    auto_reload_if_running(&mgr, &snapshot)?;
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn set_active_antigravity_account(
    account_id: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let clean_id = account_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (snapshot, should_reload) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(ref aid) = clean_id {
            if !guard
                .service_accounts
                .iter()
                .any(|a| &a.id == aid && a.provider == ServiceProvider::Antigravity)
            {
                return Err("未找到目标 Antigravity 账号".into());
            }
            if guard.antigravity.gateway_port.is_none() {
                let gw = allocate_service_port(&guard)?;
                guard.antigravity.gateway_port = Some(gw);
            }
        }
        guard.antigravity.active_account_id = clean_id;
        save_state(&guard)?;
        let has_active_node = guard
            .antigravity
            .active_account_id
            .as_deref()
            .and_then(|aid| guard.service_accounts.iter().find(|a| a.id == aid))
            .and_then(|a| a.node_id.as_ref())
            .is_some();
        (guard.clone(), has_active_node)
    };

    // Hot-reload sing-box immediately so 127.0.0.1:<gateway_port> switches IP with ZERO Clash restart!
    if should_reload {
        mgr.singbox.start_or_reload(&snapshot)?;
    } else {
        auto_reload_if_running(&mgr, &snapshot)?;
    }
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn launch_service_account_browser(
    account_id: String,
    url: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (snapshot, acc, node) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let acc = guard
            .service_accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该服务账号".to_string())?;
        let nid = acc
            .node_id
            .as_deref()
            .ok_or_else(|| "请先为该账号绑定一个独立 IP 节点".to_string())?;
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == nid)
            .cloned()
            .ok_or_else(|| "该账号绑定的节点已不存在，请重新绑定".to_string())?;
        (guard.clone(), acc, node)
    };

    let port = acc
        .local_port
        .ok_or_else(|| "该账号尚未分配本地代理端口".to_string())?;
    if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
        mgr.singbox.start_or_reload(&snapshot)?;
    }
    open_service_account_browser(&acc, &node, url.as_deref())
}

#[tauri::command]
fn terminate_service_account_browser(
    account_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let acc = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard
            .service_accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "未找到该服务账号".to_string())?
    };
    let count = terminate_service_account_chrome(&acc)?;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已安全结束「{}」的 {count} 个隔离 Chrome 窗口", acc.name),
        detail: Some("现在可以安全切换该账号的 IP 节点。".into()),
    })
}

#[tauri::command]
fn get_antigravity_clash_status(
    mgr: State<'_, ManagedState>,
) -> Result<AntigravityClashStatus, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(inspect_antigravity_clash_status(&snapshot))
}

#[tauri::command]
fn import_clash_antigravity_nodes(
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (imported, skipped, errors) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let res = import_clash_antigravity_nodes_into_state(&mut guard)?;
        if res.0 > 0 {
            save_state(&guard)?;
        }
        res
    };
    if imported == 0 && skipped == 0 && errors.is_empty() {
        return Ok(ActionFeedback {
            ok: true,
            message: "未在 Clash Verge 现有配置中找到可导入的 Antigravity 节点".into(),
            detail: None,
        });
    }
    let mut details = Vec::new();
    if skipped > 0 {
        details.push(format!("跳过 {skipped} 个已在节点池中的节点"));
    }
    if !errors.is_empty() {
        details.push(format!("{} 个节点未导入：{}", errors.len(), errors.join("；")));
    }
    Ok(ActionFeedback {
        ok: imported > 0 || errors.is_empty(),
        message: if imported > 0 {
            format!("成功从 Clash Verge 导入 {imported} 个 Antigravity 节点到公共 IP 节点池")
        } else {
            format!("Clash Verge 中的 {skipped} 个 Antigravity 节点均已在节点池中，无需重复导入")
        },
        detail: if details.is_empty() {
            None
        } else {
            Some(details.join(" · "))
        },
    })
}

#[tauri::command]
fn adopt_existing_antigravity_setup(
    import_missing_nodes: Option<bool>,
    enable_clash_routing: Option<bool>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let do_import = import_missing_nodes.unwrap_or(true);
    let do_clash = enable_clash_routing.unwrap_or(true);

    let (snapshot, outcome, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let before = capture_session_ports(&guard);
        let outcome = adopt_existing_antigravity_into_state(&mut guard, do_import, do_clash)?;
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        (guard.clone(), outcome, before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;

    // Start/reload sing-box so fixed gateway port is immediately live on the matched node
    let has_active_node = snapshot
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| snapshot.service_accounts.iter().find(|a| a.id == aid))
        .and_then(|a| a.node_id.as_ref())
        .is_some();
    if has_active_node {
        mgr.singbox.start_or_reload(&snapshot)?;
    }

    let mut clash_note = String::new();
    if do_clash && snapshot.antigravity.clash_routing_enabled {
        match apply_ag_clash(&snapshot) {
            Ok(fb) => clash_note = fb.message,
            Err(e) => clash_note = format!("写入 Clash 规则提示：{e}"),
        }
    }

    let mut parts = Vec::new();
    if outcome.imported_nodes > 0 {
        parts.push(format!("导入 {} 个旧节点", outcome.imported_nodes));
    }
    if !outcome.adopted_accounts.is_empty() {
        parts.push(format!("接管账号：{}", outcome.adopted_accounts.join("、")));
    }
    if let Some(ref node_name) = outcome.matched_node_name {
        parts.push(format!("已保持原出口节点「{node_name}」（免切 IP · 免重登）"));
    }
    if !clash_note.is_empty() {
        parts.push(clash_note);
    }
    if let Some(ref warn) = outcome.dialer_mismatch_warning {
        parts.push(warn.clone());
    }

    Ok(ActionFeedback {
        ok: true,
        message: "已完成本机现有 Antigravity 配置与已登录账号接管".into(),
        detail: Some(parts.join("；")),
    })
}

#[tauri::command]
fn apply_antigravity_clash_routing(
    extra_process_names: Option<Vec<String>>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (snapshot, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(names) = extra_process_names {
            guard.antigravity.extra_process_names = sanitize_extra_process_names(&names);
        }
        guard.antigravity.clash_routing_enabled = true;
        if guard.antigravity.gateway_port.is_none() {
            let gw = allocate_service_port(&guard)?;
            guard.antigravity.gateway_port = Some(gw);
        }
        let before = capture_session_ports(&guard);
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        save_state(&guard)?;
        (guard.clone(), before)
    };
    terminate_sessions_on_moved_ports(&before, &snapshot)?;

    // Ensure sing-box listens on the gateway port if an active Antigravity account is bound
    let has_active_node = snapshot
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| snapshot.service_accounts.iter().find(|a| a.id == aid))
        .and_then(|a| a.node_id.as_ref())
        .is_some();
    if has_active_node {
        let _ = mgr.singbox.start_or_reload(&snapshot);
    }

    apply_ag_clash(&snapshot)
}

#[tauri::command]
fn disable_antigravity_clash_routing(
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.antigravity.clash_routing_enabled = false;
        save_state(&guard)?;
    }
    remove_ag_clash()
}

#[tauri::command]
async fn restart_clash_verge_for_antigravity(
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || restart_clash_verge_and_verify(&snapshot))
        .await
        .map_err(|e| format!("重启 Clash Verge 任务异常: {e}"))?
}

#[tauri::command]
async fn test_antigravity_gateway(
    account_id: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (snapshot, node_id, label, port, detour_enabled, detour_host, detour_port, is_proxy_proto) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let target_acc = match account_id
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(aid) => guard
                .service_accounts
                .iter()
                .find(|a| a.id == aid)
                .cloned()
                .ok_or_else(|| "未找到目标 Antigravity 账号".to_string())?,
            None => {
                let active_id = guard
                    .antigravity
                    .active_account_id
                    .as_deref()
                    .ok_or_else(|| "请先创建并激活一个 Antigravity 账号".to_string())?;
                guard
                    .service_accounts
                    .iter()
                    .find(|a| a.id == active_id && a.provider == ServiceProvider::Antigravity)
                    .cloned()
                    .ok_or_else(|| "当前激活的 Antigravity 账号不存在".to_string())?
            }
        };
        let nid = target_acc
            .node_id
            .as_deref()
            .ok_or_else(|| format!("账号「{}」尚未绑定 IP 节点，请先选择节点", target_acc.name))?;
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == nid)
            .ok_or_else(|| "绑定的节点已不存在".to_string())?;
        let (lbl, p) = if account_id
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .is_some()
        {
            let p = target_acc
                .local_port
                .ok_or_else(|| "该账号尚未分配本地代理端口".to_string())?;
            (format!("{}（{}）", target_acc.name, node.name), p)
        } else {
            let gw = guard
                .antigravity
                .gateway_port
                .ok_or_else(|| "尚未分配 Antigravity 固定网关端口".to_string())?;
            (
                format!("Antigravity 固定网关 · {}（{}）", target_acc.name, node.name),
                gw,
            )
        };
        (
            guard.clone(),
            node.id.clone(),
            lbl,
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

    if detour_enabled {
        let cd = inspect_clash_detour_health();
        if cd.checked && !cd.ok {
            mgr.singbox
                .record_node_live_probe(&node_id, false, cd.detail.clone());
            return Ok(ActionFeedback {
                ok: false,
                message: format!("{label} 无法连通：Clash 跳板当前节点异常"),
                detail: cd.detail,
            });
        }
    }

    let mut synced_just_now = false;
    if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
        mgr.singbox.start_or_reload(&snapshot)?;
        synced_just_now = true;
    }

    if !crate::singbox::hub_owns_port(port) {
        return Err(format!(
            "本地端口 127.0.0.1:{port} 未由本软件内置 sing-box 独占监听，已取消测试。"
        ));
    }

    match run_antigravity_http_probe(port).await {
        Ok(rep) => {
            mgr.singbox.record_node_live_probe(&node_id, true, None);
            let sync_note = if synced_just_now {
                "已先自动同步重载引擎 · "
            } else {
                ""
            };
            Ok(ActionFeedback {
                ok: true,
                message: format!(
                    "{label} 实测通过 · 出口 IP {} ({}ms)",
                    rep.exit_ip, rep.elapsed_ms
                ),
                detail: Some(format!(
                    "{sync_note}HTTP CONNECT 127.0.0.1:{port} ✓ · Google {} ✓ · Gemini API {} ✓",
                    rep.google_status, rep.gemini_status
                )),
            })
        }
        Err(err) => Ok(ActionFeedback {
            ok: false,
            message: format!("{label} 实测未通过 (127.0.0.1:{port})"),
            detail: Some(err),
        }),
    }
}

// ============================================================================
// Advanced Opt-In Docker Hardware Isolation Slots Commands
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateHardwareSlotInput {
    pub name: String,
    pub alias: String,
    pub node_id: String,
    pub timezone: Option<String>,
    #[serde(default)]
    pub browser_mode: BrowserMode,
    #[serde(default)]
    pub join_unified_group: bool,
    #[serde(default)]
    pub hide_single_provider: bool,
    #[serde(default = "default_true_flag")]
    pub start_immediately: bool,
    #[serde(default)]
    pub cpus: Option<f64>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateHardwareSlotInput {
    pub id: String,
    pub name: String,
    pub node_id: Option<String>,
    pub timezone: Option<String>,
    pub browser_mode: BrowserMode,
    pub join_unified_group: bool,
    pub hide_single_provider: bool,
    pub cpus: Option<f64>,
    pub memory_mb: Option<u64>,
}

#[tauri::command]
fn get_hardware_slots_overview(
    mgr: State<'_, ManagedState>,
) -> Result<HardwareSlotsOverview, String> {
    let snapshot = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.clone()
    };
    Ok(inspect_hardware_slots_overview(&snapshot))
}

#[tauri::command]
async fn prepare_hardware_slot_component(
    component: String,
    download_mode: Option<String>,
    download_proxy: Option<String>,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.clone()
    };
    let px = download_proxy.as_deref();
    match component.trim() {
        "docker" => install_docker_desktop(&snapshot, px).await,
        "start_docker" => start_docker_desktop().await,
        "singbox_linux" => download_linux_singbox(&snapshot, px).await,
        "magpie_linux" => download_linux_magpie(&snapshot, px).await,
        "claude_linux" => download_linux_claude(&snapshot, &mgr.singbox).await,
        "images" => build_slot_images(&snapshot, px).await,
        "all" => prepare_all_slot_components(&snapshot, &mgr.singbox, px).await,
        other => Err(format!("未知的硬件槽组件操作: {other}")),
    }
}

#[tauri::command]
async fn create_hardware_slot(
    input: CreateHardwareSlotInput,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let clean_alias = sanitize_slot_alias(&input.alias)?;
    let clean_name = input.name.trim().to_string();
    if clean_name.is_empty() {
        return Err("硬件隔离槽名称不能为空".to_string());
    }

    let (slot, node, all_slots_snapshot) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if guard.hardware_slots.iter().any(|s| s.alias == clean_alias) {
            return Err(format!("硬件槽别名 '{clean_alias}' 已存在，请换一个别名"));
        }
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == input.node_id)
            .cloned()
            .ok_or_else(|| "未找到指定的代理节点".to_string())?;
        if let Some(ref probe) = node.last_probe {
            if let Some(ref cc) = probe.country {
                if let Some(rname) = restricted_region_name(cc) {
                    return Err(format!(
                        "安全拦截：节点「{}」出口位于受限地区（{rname}），禁止绑定 Claude 硬件隔离槽！",
                        node.name
                    ));
                }
            }
        }
        let gw_port = allocate_slot_gateway_port(&guard)?;
        let subnet_octet = allocate_slot_subnet_octet(&guard)?;
        let mut fp = generate_hardware_fingerprint(&guard.hardware_slots, &clean_alias);
        if let Some(c) = input.cpus {
            fp.cpus = c.clamp(0.5, 8.0);
        }
        if let Some(m) = input.memory_mb {
            fp.memory_mb = m.clamp(512, 8192);
        }
        let tz = input
            .timezone
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| node.last_probe.as_ref().and_then(|p| p.timezone.clone()));
        let slot = HardwareSlot {
            id: format!("hw-{}", &Uuid::new_v4().simple().to_string()[..10]),
            name: clean_name.clone(),
            alias: clean_alias.clone(),
            node_id: Some(node.id.clone()),
            gateway_port: Some(gw_port),
            subnet_octet,
            timezone: tz,
            browser_mode: input.browser_mode,
            fingerprint: fp,
            gateway_key: generate_slot_gateway_key(),
            magpie_provider_id: slot_provider_id(&clean_alias),
            magpie_group_id: input
                .join_unified_group
                .then(|| DEFAULT_UNIFIED_GROUP_ID.to_string()),
            hide_single_provider: input.hide_single_provider,
            source_magpie_dir_hash: None,
            source_magpie_email: None,
            enabled: false,
            created_at: Utc::now().to_rfc3339(),
        };
        guard.hardware_slots.push(slot.clone());
        save_state(&guard)?;
        (slot, node, guard.hardware_slots.clone())
    };

    if !input.start_immediately {
        return Ok(ActionFeedback {
            ok: true,
            message: format!("已创建硬件隔离槽「{}」（待命状态）", slot.name),
            detail: Some(format!(
                "已分配独立硬件指纹 ({} / {})，可随时一键启用。",
                slot.fingerprint.hostname, slot.fingerprint.mac_address
            )),
        });
    }

    if let Err(err) = start_hardware_slot_containers(&slot, &node).await {
        return Err(format!("已创建槽位配置，但启动隔离容器失败：{err}"));
    }

    let updated_all = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(s) = guard.hardware_slots.iter_mut().find(|x| x.id == slot.id) {
            s.enabled = true;
        }
        save_state(&guard)?;
        guard.hardware_slots.clone()
    };

    let active_slot = updated_all
        .iter()
        .find(|s| s.id == slot.id)
        .cloned()
        .unwrap_or(slot);
    let _ = all_slots_snapshot;
    let magpie_note = match register_slot_in_host_magpie(&active_slot, &updated_all) {
        Ok(true) => format!(
            "已自动接入宿主机 Magpie（remote-magpie: {}）",
            active_slot.magpie_provider_id
        ),
        Ok(false) => "未检测到宿主机 Magpie，已开放独立回环网关".to_string(),
        Err(e) => format!("槽已启动，但注册宿主机 Magpie 失败（可稍后点同步）：{e}"),
    };

    Ok(ActionFeedback {
        ok: true,
        message: format!("硬件隔离槽「{}」已启动就绪", active_slot.name),
        detail: Some(format!(
            "回环网关 127.0.0.1:{} · 主机名 {} · MAC {} · {magpie_note}",
            active_slot.gateway_port.unwrap_or(0),
            active_slot.fingerprint.hostname,
            active_slot.fingerprint.mac_address
        )),
    })
}

/// One-click switch (upgrade) an existing local Magpie account to a Docker Hardware Isolation Slot.
/// Preserves the local Magpie directory & Keychain completely untouched for lossless 1-click downgrade!
#[tauri::command]
async fn upgrade_magpie_account_to_hardware_slot(
    dir_hash: String,
    join_unified_group: Option<bool>,
    hide_single_provider: Option<bool>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (slot, node, binding_id_to_stop) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let binding = guard
            .magpie_bindings
            .iter()
            .find(|b| b.dir_hash == dir_hash)
            .cloned()
            .ok_or_else(|| {
                "请先在上方为该 Magpie 账号绑定一个独享 IP 节点，再一键升级为硬件隔离槽。".to_string()
            })?;
        let node_id = binding.node_id.clone().ok_or_else(|| {
            "该 Magpie 账号尚未绑定代理节点，请先选择独享住宅节点。".to_string()
        })?;
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or_else(|| "绑定的代理节点不存在，请重新选择节点。".to_string())?;
        if let Some(ref probe) = node.last_probe {
            if let Some(ref cc) = probe.country {
                if let Some(rname) = restricted_region_name(cc) {
                    return Err(format!(
                        "安全拦截：节点「{}」出口位于受限地区（{rname}），禁止用于 Claude 硬件隔离槽！",
                        node.name
                    ));
                }
            }
        }

        // Reuse existing previously-downgraded slot for this dir_hash so its hardware identity & login volume persist!
        if let Some(existing) = guard
            .hardware_slots
            .iter_mut()
            .find(|s| s.source_magpie_dir_hash.as_deref() == Some(dir_hash.as_str()))
        {
            existing.node_id = Some(node.id.clone());
            if existing.timezone.is_none() {
                existing.timezone = binding
                    .timezone
                    .clone()
                    .or_else(|| node.last_probe.as_ref().and_then(|p| p.timezone.clone()));
            }
            if existing.gateway_key.trim().is_empty()
                || existing.gateway_key.starts_with("sk-magpie-")
            {
                existing.gateway_key = generate_slot_gateway_key();
            }
            if let Some(j) = join_unified_group {
                existing.magpie_group_id = j.then(|| DEFAULT_UNIFIED_GROUP_ID.to_string());
            }
            if let Some(h) = hide_single_provider {
                existing.hide_single_provider = h;
            }
            let cloned = existing.clone();
            save_state(&guard)?;
            (cloned, node, binding.id)
        } else {
            let short_hash = &dir_hash[..dir_hash.len().min(6)];
            let mut alias = sanitize_slot_alias(&format!("mg-{short_hash}"))
                .unwrap_or_else(|_| format!("slot-{}", guard.hardware_slots.len() + 1));
            let mut n = 2usize;
            while guard.hardware_slots.iter().any(|s| s.alias == alias) {
                alias = format!("mg-{short_hash}-{n}");
                n += 1;
            }
            let gw_port = allocate_slot_gateway_port(&guard)?;
            let subnet_octet = allocate_slot_subnet_octet(&guard)?;
            let fp = generate_hardware_fingerprint(&guard.hardware_slots, &dir_hash);
            let slot = HardwareSlot {
                id: format!("hw-{}", &Uuid::new_v4().simple().to_string()[..10]),
                name: format!("{} 硬件槽", binding.label),
                alias: alias.clone(),
                node_id: Some(node.id.clone()),
                gateway_port: Some(gw_port),
                subnet_octet,
                timezone: binding
                    .timezone
                    .clone()
                    .or_else(|| node.last_probe.as_ref().and_then(|p| p.timezone.clone())),
                browser_mode: BrowserMode::IsolatedChrome,
                fingerprint: fp,
                gateway_key: generate_slot_gateway_key(),
                magpie_provider_id: slot_provider_id(&alias),
                magpie_group_id: join_unified_group
                    .unwrap_or(true)
                    .then(|| DEFAULT_UNIFIED_GROUP_ID.to_string()),
                hide_single_provider: hide_single_provider.unwrap_or(false),
                source_magpie_dir_hash: Some(dir_hash.clone()),
                source_magpie_email: Some(binding.email.clone()),
                enabled: false,
                created_at: Utc::now().to_rfc3339(),
            };
            guard.hardware_slots.push(slot.clone());
            save_state(&guard)?;
            (slot, node, binding.id)
        }
    };

    // Safely stop local Claude sessions for this Magpie binding first (avoids dual-endpoint RT contention)
    let _ = terminate_magpie_binding_processes(&binding_id_to_stop);

    start_hardware_slot_containers(&slot, &node).await?;

    let (active_slot, all_slots) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(s) = guard.hardware_slots.iter_mut().find(|x| x.id == slot.id) {
            s.enabled = true;
        }
        save_state(&guard)?;
        let active = guard
            .hardware_slots
            .iter()
            .find(|x| x.id == slot.id)
            .cloned()
            .unwrap_or(slot);
        (active, guard.hardware_slots.clone())
    };

    let magpie_note = match register_slot_in_host_magpie(&active_slot, &all_slots) {
        Ok(true) => format!(
            "已接入宿主机 Magpie（{}），本机旧登录目录完好保留，随时可一键无损降级回本机。",
            active_slot.magpie_provider_id
        ),
        Ok(false) => "未检测到宿主机 Magpie。".to_string(),
        Err(e) => format!("隔离槽已启动，同步宿主机 Magpie 失败：{e}"),
    };

    Ok(ActionFeedback {
        ok: true,
        message: format!("已一键切换为硬件隔离槽「{}」", active_slot.name),
        detail: Some(format!(
            "独立主机 {} · MAC {} · 网关 :{} · {magpie_note}",
            active_slot.fingerprint.hostname,
            active_slot.fingerprint.mac_address,
            active_slot.gateway_port.unwrap_or(0)
        )),
    })
}

/// One-click switch ON (upgrade) or OFF (downgrade back to local mode) for a single hardware slot.
#[tauri::command]
async fn switch_hardware_slot_mode(
    slot_id: String,
    enabled: bool,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    if !enabled {
        // ONE-CLICK DOWNGRADE TO LOCAL MODE: stop containers, unregister remote-magpie, preserve identity & volume,
        // and ensure host sing-box + local Magpie proxies are healthy!
        let (slot, snapshot) = {
            let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
            let slot = guard
                .hardware_slots
                .iter_mut()
                .find(|s| s.id == slot_id)
                .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
            slot.enabled = false;
            let cloned = slot.clone();
            save_state(&guard)?;
            sync_runtime_scripts(&guard)?;
            (cloned, guard.clone())
        };
        stop_hardware_slot_containers(&slot);
        unregister_slot_from_host_magpie(&slot, &snapshot.hardware_slots);
        if magpie_config_dir().join("providers.json").is_file() {
            let _ = sync_magpie_providers_proxies(&snapshot);
        }
        let _ = auto_reload_if_running(&mgr, &snapshot);

        return Ok(ActionFeedback {
            ok: true,
            message: format!("已将「{}」一键降级回本机模式", slot.name),
            detail: Some(
                "已停止隔离容器并从宿主机 Magpie 注销远端槽（独立硬件指纹与槽内登录卷已保留，随时可一键重新升级启用）。"
                    .to_string(),
            ),
        });
    }

    // ONE-CLICK UPGRADE / ENABLE SLOT
    let (slot, node, local_binding_to_stop) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let idx = guard
            .hardware_slots
            .iter()
            .position(|s| s.id == slot_id)
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        if guard.hardware_slots[idx].gateway_port.is_none() {
            let p = allocate_slot_gateway_port(&guard)?;
            guard.hardware_slots[idx].gateway_port = Some(p);
        }
        if guard.hardware_slots[idx].gateway_key.trim().is_empty()
            || guard.hardware_slots[idx].gateway_key.starts_with("sk-magpie-")
        {
            guard.hardware_slots[idx].gateway_key = generate_slot_gateway_key();
        }
        let slot = guard.hardware_slots[idx].clone();
        let node_id = slot
            .node_id
            .as_deref()
            .ok_or_else(|| "该硬件隔离槽尚未绑定代理节点，请先编辑绑定节点。".to_string())?;
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or_else(|| "绑定的代理节点不存在，请重新选择节点。".to_string())?;
        let local_bid = slot.source_magpie_dir_hash.as_ref().and_then(|h| {
            guard
                .magpie_bindings
                .iter()
                .find(|b| &b.dir_hash == h)
                .map(|b| b.id.clone())
        });
        save_state(&guard)?;
        (slot, node, local_bid)
    };

    if let Some(bid) = local_binding_to_stop {
        let _ = terminate_magpie_binding_processes(&bid);
    }

    start_hardware_slot_containers(&slot, &node).await?;

    let (active_slot, all_slots) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        if let Some(s) = guard.hardware_slots.iter_mut().find(|x| x.id == slot_id) {
            s.enabled = true;
        }
        save_state(&guard)?;
        let active = guard
            .hardware_slots
            .iter()
            .find(|x| x.id == slot_id)
            .cloned()
            .unwrap_or(slot);
        (active, guard.hardware_slots.clone())
    };

    let reg_note = match register_slot_in_host_magpie(&active_slot, &all_slots) {
        Ok(true) => format!("已重新注册到宿主机 Magpie（{}）", active_slot.magpie_provider_id),
        Ok(false) => "宿主机未安装 Magpie，已开放独立回环网关".to_string(),
        Err(e) => format!("容器已启动，注册宿主机 Magpie 失败：{e}"),
    };

    Ok(ActionFeedback {
        ok: true,
        message: format!("硬件隔离槽「{}」已一键切换启用", active_slot.name),
        detail: Some(format!(
            "独立主机 {} · 网关 127.0.0.1:{} · {reg_note}",
            active_slot.fingerprint.hostname,
            active_slot.gateway_port.unwrap_or(0)
        )),
    })
}

/// Global 1-click downgrade ALL hardware isolation slots back to local native / Magpie mode.
#[tauri::command]
fn downgrade_all_hardware_slots(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
    let (downgraded, snapshot) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let mut list = Vec::new();
        for s in &mut guard.hardware_slots {
            if s.enabled {
                s.enabled = false;
                list.push(s.clone());
            }
        }
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (list, guard.clone())
    };

    for s in &downgraded {
        stop_hardware_slot_containers(s);
        unregister_slot_from_host_magpie(s, &snapshot.hardware_slots);
    }
    if magpie_config_dir().join("providers.json").is_file() {
        let _ = sync_magpie_providers_proxies(&snapshot);
    }
    let _ = auto_reload_if_running(&mgr, &snapshot);

    Ok(ActionFeedback {
        ok: true,
        message: format!(
            "已将全部 {} 个活跃硬件隔离槽一键降级回本机模式",
            downgraded.len()
        ),
        detail: Some(
            "所有槽位硬件指纹与数据卷均已保留，宿主机 sing-box 与本机 Magpie 桥接已恢复正常。".to_string(),
        ),
    })
}

#[tauri::command]
async fn update_hardware_slot(
    input: UpdateHardwareSlotInput,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let clean_name = input.name.trim().to_string();
    if clean_name.is_empty() {
        return Err("硬件槽名称不能为空".to_string());
    }

    let (slot, maybe_node, was_enabled, all_slots) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let node = match input.node_id.as_deref() {
            Some(nid) if !nid.is_empty() => {
                let n = guard
                    .nodes
                    .iter()
                    .find(|x| x.id == nid)
                    .cloned()
                    .ok_or_else(|| "未找到目标代理节点".to_string())?;
                if let Some(ref probe) = n.last_probe {
                    if let Some(ref cc) = probe.country {
                        if let Some(rname) = restricted_region_name(cc) {
                            return Err(format!(
                                "安全拦截：节点「{}」出口位于受限地区（{rname}），禁止绑定 Claude 硬件隔离槽！",
                                n.name
                            ));
                        }
                    }
                }
                Some(n)
            }
            _ => None,
        };
        let slot = guard
            .hardware_slots
            .iter_mut()
            .find(|s| s.id == input.id)
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        let was_enabled = slot.enabled;
        slot.name = clean_name;
        slot.node_id = node.as_ref().map(|n| n.id.clone());
        slot.timezone = input
            .timezone
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                node.as_ref()
                    .and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.timezone.clone())
            });
        slot.browser_mode = input.browser_mode;
        slot.magpie_group_id = input
            .join_unified_group
            .then(|| DEFAULT_UNIFIED_GROUP_ID.to_string());
        slot.hide_single_provider = input.hide_single_provider;
        if let Some(c) = input.cpus {
            slot.fingerprint.cpus = c.clamp(0.5, 8.0);
        }
        if let Some(m) = input.memory_mb {
            slot.fingerprint.memory_mb = m.clamp(512, 8192);
        }
        if slot.node_id.is_none() {
            slot.enabled = false;
        }
        let cloned = slot.clone();
        save_state(&guard)?;
        (cloned, node, was_enabled, guard.hardware_slots.clone())
    };

    if was_enabled {
        if let Some(ref node) = maybe_node {
            start_hardware_slot_containers(&slot, node).await?;
            let _ = register_slot_in_host_magpie(&slot, &all_slots);
            return Ok(ActionFeedback {
                ok: true,
                message: format!("已更新并重启硬件隔离槽「{}」", slot.name),
                detail: Some(format!("绑定节点：{}", node.name)),
            });
        } else {
            stop_hardware_slot_containers(&slot);
            unregister_slot_from_host_magpie(&slot, &all_slots);
            return Ok(ActionFeedback {
                ok: true,
                message: format!("硬件隔离槽「{}」已解绑节点并自动降级停机", slot.name),
                detail: None,
            });
        }
    }

    Ok(ActionFeedback {
        ok: true,
        message: format!("已保存硬件隔离槽「{}」配置", slot.name),
        detail: None,
    })
}

#[tauri::command]
fn regenerate_hardware_slot_fingerprint(
    slot_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let fp = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let existing_clone = guard.hardware_slots.clone();
        let slot = guard
            .hardware_slots
            .iter_mut()
            .find(|s| s.id == slot_id)
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        if slot.enabled {
            return Err("请先将此槽降级停机后再重新生成硬件指纹（避免在线状态切换设备身份引发风控）。".to_string());
        }
        let mut next_fp = generate_hardware_fingerprint(&existing_clone, &slot.alias);
        next_fp.cpus = slot.fingerprint.cpus;
        next_fp.memory_mb = slot.fingerprint.memory_mb;
        slot.fingerprint = next_fp.clone();
        let _ = crate::hardware_slots::materialize_slot_identity_files(slot);
        save_state(&guard)?;
        next_fp
    };

    Ok(ActionFeedback {
        ok: true,
        message: "已重新生成独立硬件指纹档案".to_string(),
        detail: Some(format!(
            "主机名 {} · MAC {} · machine-id {}… · 机型 {} {}",
            fp.hostname,
            fp.mac_address,
            &fp.machine_id[..8],
            fp.sys_vendor,
            fp.product_name
        )),
    })
}

#[tauri::command]
fn delete_hardware_slot(
    slot_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<AppState, String> {
    let (removed, snapshot) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let idx = guard
            .hardware_slots
            .iter()
            .position(|s| s.id == slot_id)
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        let removed = guard.hardware_slots.remove(idx);
        save_state(&guard)?;
        (removed, guard.clone())
    };

    cleanup_deleted_hardware_slot(&removed);
    unregister_slot_from_host_magpie(&removed, &snapshot.hardware_slots);
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
fn launch_hardware_slot_signin(
    slot_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (slot, node_name) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let slot = guard
            .hardware_slots
            .iter()
            .find(|s| s.id == slot_id)
            .cloned()
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        let node_name = slot
            .node_id
            .as_deref()
            .and_then(|nid| guard.nodes.iter().find(|n| n.id == nid))
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "未命名节点".to_string());
        (slot, node_name)
    };
    launch_hardware_slot_signin_terminal(&slot, &node_name)
}

#[tauri::command]
fn open_hardware_slot_browser(
    slot_id: String,
    url: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (slot, node) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let slot = guard
            .hardware_slots
            .iter()
            .find(|s| s.id == slot_id)
            .cloned()
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        let node_id = slot
            .node_id
            .as_deref()
            .ok_or_else(|| "该硬件槽尚未绑定代理节点".to_string())?;
        let node = guard
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or_else(|| "绑定的代理节点不存在".to_string())?;
        (slot, node)
    };
    let target = url
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| s.starts_with("https://"))
        .unwrap_or("https://claude.ai");
    open_hw_slot_browser(&slot, &node, &mgr.singbox, target)
}

#[tauri::command]
async fn self_test_hardware_slot(
    slot_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<HardwareSlotSelfTestReport, String> {
    let (slot, node) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let slot = guard
            .hardware_slots
            .iter()
            .find(|s| s.id == slot_id)
            .cloned()
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        let node = slot
            .node_id
            .as_deref()
            .and_then(|nid| guard.nodes.iter().find(|n| n.id == nid))
            .cloned();
        (slot, node)
    };
    run_hardware_slot_self_test(&slot, node.as_ref()).await
}

#[tauri::command]
fn sync_hardware_slot_magpie(
    slot_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (slot, all_slots) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let slot = guard
            .hardware_slots
            .iter()
            .find(|s| s.id == slot_id)
            .cloned()
            .ok_or_else(|| "未找到该硬件隔离槽".to_string())?;
        (slot, guard.hardware_slots.clone())
    };
    if !slot.enabled {
        return Err("该硬件隔离槽处于降级停机状态，请先启用后再同步到宿主机 Magpie。".to_string());
    }
    let synced = register_slot_in_host_magpie(&slot, &all_slots)?;
    if synced {
        Ok(ActionFeedback {
            ok: true,
            message: format!("已将「{}」同步注册到宿主机 Magpie", slot.name),
            detail: Some(format!("Provider ID: {}", slot.magpie_provider_id)),
        })
    } else {
        Ok(ActionFeedback {
            ok: false,
            message: "本机未检测到 /Applications/magpie.app".to_string(),
            detail: None,
        })
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Capture App Management TCC permission state at process launch so we know if a newly granted
    // permission in System Settings still requires quitting & reopening Isola to take effect.
    let _ = init_app_management_launch_snapshot();

    // Only sync runtime scripts if state loaded cleanly (prevents corrupted state.json from wiping profiles!)
    let initial_state = match load_state() {
        Ok(st) => {
            let _ = sync_runtime_scripts(&st);
            st
        }
        Err(err) => {
            eprintln!("[Isola] 读取 state.json 失败，已保留现有 runtime 配置: {err}");
            crate::storage::default_state()
        }
    };

    let managed = ManagedState {
        app_state: Mutex::new(initial_state),
        singbox: SingboxManager::default(),
        embedded_viewer: Mutex::new(EmbeddedViewerSession::default()),
        last_magpie_guard_run: Mutex::new(None),
        last_maintenance_warnings: Mutex::new(Vec::new()),
        watchdog_alert: Mutex::new(None),
        monitor_wake: Arc::new((Mutex::new(false), Condvar::new())),
        monitor_last_notified: Mutex::new(HashMap::new()),
        tray_status_item: Mutex::new(None),
    };

    tauri::Builder::default()
        .manage(managed)
        .setup(|app| {
            // Automatic maintenance (telemetry purge, orphan probes, browser broker, pf guard staleness).
            if let Some(st) = app.state::<ManagedState>().app_state.lock().ok().map(|g| g.clone()) {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    let warnings = run_automatic_maintenance(&st, true);
                    if let Ok(mut last) = handle.state::<ManagedState>().last_maintenance_warnings.lock() {
                        *last = warnings;
                    }
                });
            }
            // Watchdog (user-approved), every 5 s: kill sessions whose port was taken over by a
            // foreign program (incl. the in-app checker view), re-redirect IDE-bundled claude
            // binaries and re-point ~/.local/bin/claude. A panic in one tick never stops the loop.
            {
                let handle = app.handle().clone();
                std::thread::spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    let h = handle.clone();
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        watchdog_tick(&h);
                    }));
                });
            }
            // 24/7 Active End-to-End Proxy Health Monitor (runs even when GUI is closed/hidden):
            // Sweeps 2s after launch, then every LIVE_MONITOR_INTERVAL_SECS (30s) or immediately on wake.
            {
                let handle = app.handle().clone();
                let wake = app.state::<ManagedState>().monitor_wake.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(2));
                    loop {
                        let h = handle.clone();
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            let _ = run_live_health_monitor_sweep(&h);
                        }));
                        let (lock, cv) = &*wake;
                        if let Ok(mut flagged) = lock.lock() {
                            if !*flagged {
                                let (guard, _) = cv
                                    .wait_timeout(
                                        flagged,
                                        Duration::from_secs(LIVE_MONITOR_INTERVAL_SECS),
                                    )
                                    .unwrap_or_else(|e| e.into_inner());
                                flagged = guard;
                            }
                            *flagged = false;
                        } else {
                            std::thread::sleep(Duration::from_secs(LIVE_MONITOR_INTERVAL_SECS));
                        }
                    }
                });
            }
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

            let status_item = MenuItem::with_id(
                app,
                "status",
                "◐ 实时监控初始化中...",
                false,
                None::<&str>,
            )?;
            if let Ok(mut slot) = app.state::<ManagedState>().tray_status_item.lock() {
                *slot = Some(status_item.clone());
            }
            let sep_top = PredefinedMenuItem::separator(app)?;
            let show_item = MenuItem::with_id(app, "show", "打开主界面", true, None::<&str>)?;
            let sweep_item =
                MenuItem::with_id(app, "sweep", "立即巡检全部通道", true, None::<&str>)?;
            let reload_item = MenuItem::with_id(app, "reload", "重载代理引擎", true, None::<&str>)?;
            let restart_item =
                MenuItem::with_id(app, "restart", "重启 Isola", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(
                app,
                "quit",
                "隐藏界面（后台继续保护）",
                true,
                None::<&str>,
            )?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_item,
                    &sep_top,
                    &show_item,
                    &sweep_item,
                    &reload_item,
                    &restart_item,
                    &sep,
                    &quit_item,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("Isola · 实时监控中")
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "show" => {
                        show_and_focus_main_window(app_handle);
                    }
                    "sweep" => {
                        app_handle.state::<ManagedState>().wake_health_monitor();
                    }
                    "reload" => {
                        let mgr = app_handle.state::<ManagedState>();
                        let snapshot = mgr.app_state.lock().ok().map(|g| g.clone());
                        if let Some(st) = snapshot {
                            let _ = mgr.singbox.start_or_reload(&st);
                            mgr.wake_health_monitor();
                        }
                    }
                    "restart" => {
                        let mgr = app_handle.state::<ManagedState>();
                        restart_app_inner(app_handle, &mgr);
                    }
                    "quit" => {
                        // User-approved: never exit, only hide, so the watchdog keeps running.
                        hide_all_windows(app_handle);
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
                        show_and_focus_main_window(tray.app_handle());
                    }
                });

            if let Ok(tray_icon) =
                tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))
            {
                tray_builder = tray_builder.icon_templated(tray_icon);
            } else if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                if window.label() == "main" {
                    hide_all_windows(window.app_handle());
                } else {
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_preflight,
            get_engine_status,
            get_guard_health,
            trigger_live_health_sweep,
            start_or_reload_engine,
            stop_engine,
            get_logs,
            import_nodes_batch,
            add_residential_node,
            toggle_node_local_socks,
            test_node_local_socks,
            switch_clash_detour_node,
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
            open_macos_app_management,
            reveal_app_in_finder,
            restart_app,
            get_service_accounts_runtime,
            create_service_account,
            update_service_account,
            delete_service_account,
            set_active_antigravity_account,
            launch_service_account_browser,
            terminate_service_account_browser,
            get_antigravity_clash_status,
            import_clash_antigravity_nodes,
            adopt_existing_antigravity_setup,
            apply_antigravity_clash_routing,
            disable_antigravity_clash_routing,
            restart_clash_verge_for_antigravity,
            test_antigravity_gateway,
            get_hardware_slots_overview,
            prepare_hardware_slot_component,
            create_hardware_slot,
            upgrade_magpie_account_to_hardware_slot,
            switch_hardware_slot_mode,
            downgrade_all_hardware_slots,
            update_hardware_slot,
            regenerate_hardware_slot_fingerprint,
            delete_hardware_slot,
            launch_hardware_slot_signin,
            open_hardware_slot_browser,
            self_test_hardware_slot,
            sync_hardware_slot_magpie,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Isola")
        .run(|app_handle, event| match event {
            tauri::RunEvent::ExitRequested { code: None, api, .. } => {
                // While macOS App Management permission is missing or awaiting restart to take effect,
                // allow System Settings' "退出并重新打开" (Quit & Reopen) prompt to cleanly exit & relaunch Isola.
                if !is_app_management_effective() {
                    return;
                }
                // Cmd+Q / Dock "Quit": keep running hidden (watchdog stays alive). Programmatic
                // exits (restart, code Some) are not affected.
                api.prevent_exit();
                hide_all_windows(app_handle);
            }
            tauri::RunEvent::Exit => {
                let mgr = app_handle.state::<ManagedState>();
                // Leave main sing-box running independently even after GUI exits
                mgr.singbox.cleanup_inspector_only();
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => {
                // Always restore & focus main window on Dock click (covers closed, minimized,
                // Cmd+H hidden, or unfocused/other-Space windows).
                show_and_focus_main_window(app_handle);
            }
            _ => {}
        });
}
