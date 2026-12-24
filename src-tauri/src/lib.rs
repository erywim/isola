pub mod accounts;
pub mod ag_guard;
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
pub mod sys_fast;
pub mod traffic;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu, WINDOW_SUBMENU_ID},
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
    read_default_claude_oauth_email, read_magpie_claude_logins,
    reconcile_magpie_drift_from_status, reconcile_magpie_drift_if_enabled,
    spawn_magpie_signin_terminal, sync_magpie_providers_proxies,
    terminate_magpie_binding_processes, try_auto_bind_completed_signin, HELD_DEFAULT_EMAIL,
    HELD_DEFAULT_KEY,
};
use crate::antigravity::{
    adopt_existing_antigravity_into_state, apply_antigravity_clash_routing as apply_ag_clash,
    cleanup_deleted_service_account, get_service_account_chrome_pids,
    get_service_accounts_runtime_info, import_clash_antigravity_nodes_into_state,
    inspect_antigravity_clash_status, inspect_clash_detour_health, open_service_account_browser,
    prepare_clash_detour_failover, probe_clash_detour_live,
    remove_antigravity_clash_routing as remove_ag_clash, restart_clash_verge_and_verify,
    run_antigravity_http_probe, sanitize_extra_process_names, select_clash_group_proxy,
    switch_clash_detour_to_healthy_node, sync_antigravity_clash_scripts_if_enabled,
    terminate_service_account_chrome,
};
use crate::hardware_slots::{
    build_slot_images, cancel_hardware_slot_signin_session,
    cleanup_all_hardware_slot_signin_sessions, cleanup_deleted_hardware_slot,
    download_linux_claude, download_linux_magpie, download_linux_singbox,
    generate_hardware_fingerprint, generate_slot_gateway_key, inspect_hardware_slots_overview,
    install_docker_desktop, launch_hardware_slot_signin_terminal,
    open_hardware_slot_browser as open_hw_slot_browser, prepare_all_slot_components,
    register_slot_in_host_magpie, run_hardware_slot_self_test, sanitize_slot_alias,
    slot_provider_id, start_docker_desktop, start_hardware_slot_containers,
    start_hardware_slot_signin_session, stop_hardware_slot_containers,
    submit_hardware_slot_signin_code, unregister_slot_from_host_magpie, DownloadNetworkMode,
    HardwareSlotSigninSessionInfo, DEFAULT_UNIFIED_GROUP_ID,
};
use crate::models::{
    AccountKind, AccountProfile, AccountRuntimeInfo, ActionFeedback, AntigravityClashStatus,
    AppState, BatchImportResult, BrowserMode, CustomCheckerSite, EngineStatus,
    FullDiagnosticReport, HardwareSlot, HardwareSlotSelfTestReport, HardwareSlotsOverview,
    LegacyImportResult, MagpieAccountBinding, MagpieBridgeStatus, MultiAccountAuditReport,
    NodeProbeResult, PendingLoginUrl, PreflightReport, Protocol, SecurityGuardReport,
    ServiceAccount, ServiceAccountRuntimeInfo, ServiceProvider, StartupPermissions,
};
use crate::parser::{build_residential_proxy_node, parse_link, parse_links_batch};
use crate::singbox::{
    auto_resolve_port_conflicts, check_url_via_local_proxy, is_live_config_in_sync,
    probe_node_ephemeral, read_log_tail, restricted_region_name,
    run_lightweight_heartbeat_via_port_async, switch_residential_protocol,
    terminate_inspector_process, SingboxManager, LIVE_MONITOR_INTERVAL_SECS,
};
use crate::storage::{
    allocate_port, allocate_service_port, allocate_slot_gateway_port, allocate_slot_subnet_octet,
    allocate_socks_port, allocate_socks_port_excluding, home_dir, hub_root,
    import_legacy_nodes_from_claude_proxy, is_port_listening, load_state, save_state,
    shim_bin_path,
};
use crate::traffic::{
    build_loopback_stats_client, TrafficResetScope, TrafficSnapshot, TrafficTracker,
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

/// Per-key last desktop notification state to prevent notification spam and distinguish Clash detour outages.
#[derive(Debug, Clone, Copy)]
pub struct MonitorNotifyRecord {
    pub ok: bool,
    pub sent_at: Instant,
    pub clash_detour: bool,
}

/// Deep-link navigation target delivered to the frontend when the user clicks a native macOS notification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NotificationClickTarget {
    #[serde(default)]
    pub nonce: u64,
    pub tab: String,
    pub target_id: String,
    pub kind: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub clash_leaf: Option<String>,
    #[serde(default)]
    pub recommended_proxy: Option<String>,
}

pub struct ManagedState {
    pub app_state: Mutex<AppState>,
    /// False when state.json could not be read at launch: the in-memory defaults must not undo
    /// anything on disk (e.g. restore the unprotected Antigravity binaries).
    pub state_loaded_cleanly: bool,
    pub singbox: Arc<SingboxManager>,
    pub traffic: Arc<TrafficTracker>,
    pub embedded_viewer: Mutex<EmbeddedViewerSession>,
    pub last_magpie_guard_run: Mutex<Option<Instant>>,
    /// Warnings from the last run_automatic_maintenance (startup / engine reload), shown in the UI banner.
    pub last_maintenance_warnings: Mutex<Vec<String>>,
    /// Current watchdog alert (replaced every tick, so it clears once the takeover is gone).
    pub watchdog_alert: Mutex<Option<String>>,
    /// Signal pair to wake the 24/7 live proxy health monitor thread immediately on reload/failover.
    pub monitor_wake: Arc<(Mutex<bool>, Condvar)>,
    /// Per-node / Clash-detour last desktop notification state to prevent notification spam.
    pub monitor_last_notified: Mutex<HashMap<String, MonitorNotifyRecord>>,
    /// Timestamp of the last automatic Clash detour failover attempt (anti-flapping cooldown).
    pub last_clash_auto_failover: Mutex<Option<Instant>>,
    /// Pending click target from a native macOS notification (for cold-launch or pre-mount clicks).
    pub pending_notification_target: Mutex<Option<NotificationClickTarget>>,
    /// Live health summary line inside the macOS menu bar tray menu.
    pub tray_status_item: Mutex<Option<MenuItem<tauri::Wry>>>,
    /// Tracks whether the initially hidden main window has been revealed after first paint.
    pub main_window_revealed: AtomicBool,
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

mod macos_notifications {
    use super::*;
    use std::ffi::{c_char, CStr, CString};

    static NOTIFICATION_APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();
    static NOTIFICATION_CLICK_NONCE: AtomicU64 = AtomicU64::new(1);

    #[cfg(target_os = "macos")]
    extern "C" {
        fn isola_macos_notifications_init(
            callback: extern "C" fn(*const c_char),
        ) -> std::ffi::c_int;
        fn isola_macos_notifications_post(
            identifier: *const c_char,
            title: *const c_char,
            subtitle: *const c_char,
            body: *const c_char,
            payload_json: *const c_char,
            urgent: std::ffi::c_int,
        ) -> std::ffi::c_int;
    }

    pub(super) fn parse_click_target(raw_json: &str) -> NotificationClickTarget {
        let fallback = NotificationClickTarget {
            nonce: 0,
            tab: "nodes".to_string(),
            target_id: "clash-detour-alert".to_string(),
            kind: "generic".to_string(),
            node_id: None,
            port: None,
            clash_leaf: None,
            recommended_proxy: None,
        };
        let trimmed = raw_json.trim();
        if trimmed.is_empty() || trimmed == "{}" {
            return fallback;
        }
        match serde_json::from_str::<NotificationClickTarget>(trimmed) {
            Ok(mut parsed) => {
                if parsed.tab.trim().is_empty() {
                    parsed.tab = "nodes".to_string();
                }
                if parsed.kind.trim().is_empty() {
                    parsed.kind = "generic".to_string();
                }
                parsed
            }
            Err(_) => fallback,
        }
    }

    #[cfg(target_os = "macos")]
    extern "C" fn on_notification_clicked(payload_ptr: *const c_char) {
        let payload = if payload_ptr.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(payload_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let Some(app) = NOTIFICATION_APP_HANDLE.get() else {
                return;
            };
            let mut target = parse_click_target(&payload);
            target.nonce = NOTIFICATION_CLICK_NONCE.fetch_add(1, Ordering::Relaxed);
            if let Some(mgr) = app.try_state::<ManagedState>() {
                if let Ok(mut pending) = mgr.pending_notification_target.lock() {
                    *pending = Some(target.clone());
                }
            }
            show_and_focus_main_window(app);
            let _ = app.emit("notification-clicked", &target);
        }));
    }

    pub(super) fn init(app: AppHandle) {
        let _ = NOTIFICATION_APP_HANDLE.set(app);
        #[cfg(target_os = "macos")]
        {
            let ready = unsafe { isola_macos_notifications_init(on_notification_clicked) };
            if ready == 0 {
                eprintln!(
                    "[Isola] 当前为非 .app 打包运行环境，已跳过 UNUserNotificationCenter 原生通知注册"
                );
            }
        }
    }

    pub(super) fn send_health_notification(dispatch: &HealthNotificationDispatch) {
        #[cfg(target_os = "macos")]
        {
            let payload_json =
                serde_json::to_string(&dispatch.target).unwrap_or_else(|_| "{}".to_string());
            let Ok(c_id) = CString::new(dispatch.identifier.as_str()) else {
                return;
            };
            let Ok(c_title) = CString::new(dispatch.title.as_str()) else {
                return;
            };
            let Ok(c_subtitle) = CString::new(dispatch.subtitle.as_str()) else {
                return;
            };
            let Ok(c_body) = CString::new(dispatch.body.as_str()) else {
                return;
            };
            let Ok(c_payload) = CString::new(payload_json.as_str()) else {
                return;
            };
            let posted = unsafe {
                isola_macos_notifications_post(
                    c_id.as_ptr(),
                    c_title.as_ptr(),
                    c_subtitle.as_ptr(),
                    c_body.as_ptr(),
                    c_payload.as_ptr(),
                    if dispatch.urgent { 1 } else { 0 },
                )
            };
            if posted == 0 {
                eprintln!(
                    "[Isola] 跳过桌面通知（非 .app 环境，不使用 osascript 以免点击打开脚本编辑器）：{} — {}",
                    dispatch.title, dispatch.body
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = dispatch;
        }
    }
}

const CLASH_DETOUR_NOTIFY_KEY: &str = "__clash_detour__";
const NOTIFY_REMIND_INTERVAL: Duration = Duration::from_secs(600);
const CLASH_FAILOVER_COOLDOWN_WHEN_DEAD: Duration = Duration::from_secs(15);
const CLASH_FAILOVER_COOLDOWN_WHEN_ALIVE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClashAutoSwitchEvent {
    group: String,
    old_leaf: String,
    new_proxy: String,
    recovered_count: usize,
    node_id: String,
    port: u16,
    label: String,
    latency_ms: Option<u64>,
}

fn should_attempt_clash_auto_failover(
    clash_itself_bad: bool,
    last_attempt: Option<Instant>,
    now: Instant,
) -> bool {
    let cooldown = if clash_itself_bad {
        CLASH_FAILOVER_COOLDOWN_WHEN_DEAD
    } else {
        CLASH_FAILOVER_COOLDOWN_WHEN_ALIVE
    };
    match last_attempt {
        None => true,
        Some(prev) => now.duration_since(prev) >= cooldown,
    }
}

fn build_clash_auto_switched_notification(ev: &ClashAutoSwitchEvent) -> HealthNotificationDispatch {
    let subtitle = if ev.recovered_count <= 1 {
        format!(
            "原节点「{}」异常 · {} (:{}) 已恢复",
            ev.old_leaf, ev.label, ev.port
        )
    } else {
        format!(
            "原节点「{}」异常 · {} 等 {} 个通道已恢复",
            ev.old_leaf, ev.label, ev.recovered_count
        )
    };
    let lat = ev
        .latency_ms
        .map(|m| format!("（{}ms）", m))
        .unwrap_or_default();
    HealthNotificationDispatch {
        identifier: "isola-clash-detour".to_string(),
        title: format!("已自动切换 Clash 节点至「{}」", ev.new_proxy),
        subtitle,
        body: format!(
            "代理组 {}：{} → {}{}，点击查看节点详情",
            ev.group, ev.old_leaf, ev.new_proxy, lat
        ),
        target: NotificationClickTarget {
            nonce: 0,
            tab: "nodes".to_string(),
            target_id: format!("node:{}", ev.node_id),
            kind: "clash_switched".to_string(),
            node_id: Some(ev.node_id.clone()),
            port: Some(ev.port),
            clash_leaf: Some(ev.new_proxy.clone()),
            recommended_proxy: None,
        },
        urgent: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HealthNotificationDispatch {
    identifier: String,
    title: String,
    subtitle: String,
    body: String,
    target: NotificationClickTarget,
    urgent: bool,
}

#[derive(Debug, Clone)]
struct SweepNodeNotificationInput {
    node_id: String,
    port: u16,
    label: String,
    detour_enabled: bool,
    ok: bool,
    prev_ok: Option<bool>,
    latency_ms: Option<u64>,
    detail: Option<String>,
    clash_detour_failed: bool,
}

fn plan_health_notifications(
    now: Instant,
    n_map: &mut HashMap<String, MonitorNotifyRecord>,
    entries: &[SweepNodeNotificationInput],
    clash_health: Option<&crate::models::ClashDetourHealth>,
) -> Vec<HealthNotificationDispatch> {
    let mut dispatches = Vec::new();
    let clash_failures: Vec<&SweepNodeNotificationInput> = entries
        .iter()
        .filter(|e| !e.ok && e.clash_detour_failed)
        .collect();
    let detour_ok: Vec<&SweepNodeNotificationInput> = entries
        .iter()
        .filter(|e| e.ok && e.detour_enabled)
        .collect();

    let mut handled_node_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();

    if !clash_failures.is_empty() {
        for e in &clash_failures {
            handled_node_ids.insert(e.node_id.as_str());
            n_map.insert(
                e.node_id.clone(),
                MonitorNotifyRecord {
                    ok: false,
                    sent_at: now,
                    clash_detour: true,
                },
            );
        }
        let should_notify_clash = match n_map.get(CLASH_DETOUR_NOTIFY_KEY).copied() {
            None => true,
            Some(prev) => prev.ok || now.duration_since(prev.sent_at) >= NOTIFY_REMIND_INTERVAL,
        };
        if should_notify_clash {
            n_map.insert(
                CLASH_DETOUR_NOTIFY_KEY.to_string(),
                MonitorNotifyRecord {
                    ok: false,
                    sent_at: now,
                    clash_detour: true,
                },
            );
            let first = clash_failures[0];
            let leaf = clash_health
                .and_then(|c| c.leaf_proxy.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let recommended = clash_health
                .and_then(|c| c.recommended_proxy.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let title = match leaf {
                Some(name) => format!("Clash 节点「{name}」已离线"),
                None => "Clash 跳板不可用".to_string(),
            };
            let subtitle = if clash_failures.len() == 1 {
                format!("{} (:{}) · 点击查看详情并处理", first.label, first.port)
            } else {
                format!(
                    "{} 等 {} 个通道受影响 · 点击查看详情并处理",
                    first.label,
                    clash_failures.len()
                )
            };
            let body = first.detail.clone().unwrap_or_else(|| {
                "Clash 跳板离线，所有启用 Clash 握手的节点暂时无法连通".to_string()
            });
            dispatches.push(HealthNotificationDispatch {
                identifier: "isola-clash-detour".to_string(),
                title,
                subtitle,
                body,
                target: NotificationClickTarget {
                    nonce: 0,
                    tab: "nodes".to_string(),
                    target_id: format!("node:{}", first.node_id),
                    kind: "clash_detour".to_string(),
                    node_id: Some(first.node_id.clone()),
                    port: Some(first.port),
                    clash_leaf: leaf.map(str::to_string),
                    recommended_proxy: recommended.map(str::to_string),
                },
                urgent: true,
            });
        }
    } else {
        let clash_was_down = n_map
            .get(CLASH_DETOUR_NOTIFY_KEY)
            .is_some_and(|r| !r.ok);
        if clash_was_down && !detour_ok.is_empty() {
            n_map.insert(
                CLASH_DETOUR_NOTIFY_KEY.to_string(),
                MonitorNotifyRecord {
                    ok: true,
                    sent_at: now,
                    clash_detour: false,
                },
            );
            for e in &detour_ok {
                handled_node_ids.insert(e.node_id.as_str());
                n_map.insert(
                    e.node_id.clone(),
                    MonitorNotifyRecord {
                        ok: true,
                        sent_at: now,
                        clash_detour: false,
                    },
                );
            }
            let first = detour_ok[0];
            let lat = first
                .latency_ms
                .map(|m| format!(" ({m}ms)"))
                .unwrap_or_default();
            let subtitle = if detour_ok.len() == 1 {
                format!("{} (:{})", first.label, first.port)
            } else {
                format!("{} 等 {} 个通道已恢复", first.label, detour_ok.len())
            };
            dispatches.push(HealthNotificationDispatch {
                identifier: "isola-clash-detour".to_string(),
                title: "Clash 跳板已恢复".to_string(),
                subtitle,
                body: format!("代理通道已恢复正常连通{lat}"),
                target: NotificationClickTarget {
                    nonce: 0,
                    tab: "nodes".to_string(),
                    target_id: format!("node:{}", first.node_id),
                    kind: "node_recovered".to_string(),
                    node_id: Some(first.node_id.clone()),
                    port: Some(first.port),
                    clash_leaf: None,
                    recommended_proxy: None,
                },
                urgent: false,
            });
        } else if clash_was_down && !entries.iter().any(|e| e.detour_enabled && !e.ok) {
            n_map.insert(
                CLASH_DETOUR_NOTIFY_KEY.to_string(),
                MonitorNotifyRecord {
                    ok: true,
                    sent_at: now,
                    clash_detour: false,
                },
            );
        }
    }

    for e in entries {
        if handled_node_ids.contains(e.node_id.as_str()) {
            continue;
        }
        let should_notify = match n_map.get(&e.node_id).copied() {
            None => {
                n_map.insert(
                    e.node_id.clone(),
                    MonitorNotifyRecord {
                        ok: e.ok,
                        sent_at: now,
                        clash_detour: false,
                    },
                );
                !e.ok
            }
            Some(prev) => {
                if e.ok && !prev.ok {
                    n_map.insert(
                        e.node_id.clone(),
                        MonitorNotifyRecord {
                            ok: true,
                            sent_at: now,
                            clash_detour: false,
                        },
                    );
                    true
                } else if !e.ok
                    && (prev.ok
                        || prev.clash_detour
                        || now.duration_since(prev.sent_at) >= NOTIFY_REMIND_INTERVAL)
                {
                    n_map.insert(
                        e.node_id.clone(),
                        MonitorNotifyRecord {
                            ok: false,
                            sent_at: now,
                            clash_detour: false,
                        },
                    );
                    true
                } else {
                    false
                }
            }
        };

        if !should_notify {
            continue;
        }

        if e.ok && e.prev_ok == Some(false) {
            let lat = e
                .latency_ms
                .map(|m| format!(" ({m}ms)"))
                .unwrap_or_default();
            dispatches.push(HealthNotificationDispatch {
                identifier: format!("isola-node-{}", e.node_id),
                title: "代理通道已恢复".to_string(),
                subtitle: format!("{} (127.0.0.1:{})", e.label, e.port),
                body: format!("已恢复正常连通{lat}"),
                target: NotificationClickTarget {
                    nonce: 0,
                    tab: "nodes".to_string(),
                    target_id: format!("node:{}", e.node_id),
                    kind: "node_recovered".to_string(),
                    node_id: Some(e.node_id.clone()),
                    port: Some(e.port),
                    clash_leaf: None,
                    recommended_proxy: None,
                },
                urgent: false,
            });
        } else if !e.ok {
            let reason = e
                .detail
                .clone()
                .unwrap_or_else(|| "端到端连接失败".to_string());
            dispatches.push(HealthNotificationDispatch {
                identifier: format!("isola-node-{}", e.node_id),
                title: "代理通道掉线告警".to_string(),
                subtitle: format!("{} (127.0.0.1:{}) · 点击查看详情", e.label, e.port),
                body: reason,
                target: NotificationClickTarget {
                    nonce: 0,
                    tab: "nodes".to_string(),
                    target_id: format!("node:{}", e.node_id),
                    kind: "node_unhealthy".to_string(),
                    node_id: Some(e.node_id.clone()),
                    port: Some(e.port),
                    clash_leaf: None,
                    recommended_proxy: None,
                },
                urgent: true,
            });
        }
    }

    dispatches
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

    static LAST_TRAY: OnceLock<Mutex<Option<(String, String)>>> = OnceLock::new();
    let tray_lock = LAST_TRAY.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = tray_lock.lock() {
        if g.as_ref().is_some_and(|(t, m)| t == &tooltip && m == &menu_label) {
            return;
        }
        *g = Some((tooltip.clone(), menu_label.clone()));
    }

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

    let mut pre_status = mgr.singbox.status(&snapshot);
    if !pre_status.running || pre_status.active_ports.is_empty() {
        mgr.singbox.set_monitor_last_sweep_now();
        pre_status.monitor_last_sweep_at = mgr.singbox.monitor_last_sweep_at();
        update_tray_health_indicator(app, &pre_status);
        let _ = app.emit("proxy-health-updated", &pre_status);
        return pre_status;
    }

    // Deduplicate active ports by node_id (prioritize local SOCKS5 ports first so browser gateways check first)
    let mut targets: Vec<(crate::models::ProxyNode, u16, String, bool)> = Vec::new();
    let mut seen_nodes: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut ordered_ports = pre_status.active_ports.clone();
    ordered_ports.sort_by_key(|p| if p.account_id.starts_with("socks-") { 0 } else { 1 });

    for pb in &ordered_ports {
        if !seen_nodes.insert(pb.node_id.clone()) {
            continue;
        }
        if let Some(node) = snapshot.nodes.iter().find(|n| n.id == pb.node_id) {
            // `pb.listening` in `pre_status` was ALREADY verified against `foreign_held_ports`!
            targets.push((node.clone(), pb.port, pb.account_name.clone(), pb.listening));
        }
    }

    // Run all distinct node HTTP-204 heartbeats CONCURRENTLY via async reqwest (tiny 40ms stagger,
    // zero `/usr/bin/curl` forks, 10x-20x faster when monitoring multiple nodes!).
    let mut raw_results: Vec<(crate::models::ProxyNode, u16, String, Result<u64, String>)> =
        tauri::async_runtime::block_on(async move {
            let mut handles = Vec::with_capacity(targets.len());
            for (idx, (node, port, label, port_owned)) in targets.into_iter().enumerate() {
                handles.push(tokio::spawn(async move {
                    if idx > 0 {
                        tokio::time::sleep(Duration::from_millis((idx as u64) * 40)).await;
                    }
                    let res = if !port_owned {
                        Err(format!(
                            "本地端口 127.0.0.1:{port} 未由 Isola 内置 sing-box 监听"
                        ))
                    } else if node.detour_enabled && !is_port_listening(node.detour_port) {
                        Err(format!(
                            "本地 Clash 跳板端口 {}:{} 未监听，请先启动 Clash Verge",
                            node.detour_host, node.detour_port
                        ))
                    } else {
                        run_lightweight_heartbeat_via_port_async(port).await
                    };
                    (node, port, label, res)
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(item) = h.await {
                    out.push(item);
                }
            }
            out
        });

    let mut clash_live_checked: Option<crate::models::ClashDetourHealth> = None;
    let mut auto_switch_event: Option<ClashAutoSwitchEvent> = None;
    let mut auto_switched_clash_only_to: Option<String> = None;

    // Immediate automatic Clash node failover: as soon as ANY Clash-detour proxy heartbeat fails,
    // probe Clash detour live and switch immediately to a verified healthy candidate node.
    let failed_detour_indices: Vec<usize> = raw_results
        .iter()
        .enumerate()
        .filter_map(|(idx, (node, _, _, outcome))| {
            if !node.detour_enabled {
                return None;
            }
            let Err(err) = outcome else {
                return None;
            };
            if err.starts_with("本地端口 ") || err.starts_with("本地 Clash 跳板端口 ") {
                return None;
            }
            Some(idx)
        })
        .collect();

    if !failed_detour_indices.is_empty() {
        let now = Instant::now();
        let last_attempt = mgr
            .last_clash_auto_failover
            .lock()
            .ok()
            .and_then(|g| *g);
        let (mut cd, mut plan_opt) = prepare_clash_detour_failover(false);
        let clash_itself_bad = cd.checked && !cd.ok && cd.clash_running;

        if cd.clash_running
            && should_attempt_clash_auto_failover(clash_itself_bad, last_attempt, now)
        {
            if !clash_itself_bad {
                // Clash leaf answered gstatic.com, yet residential proxy handshake via Clash failed:
                // refresh group delays so we can test up to 2 alternative fast Clash nodes.
                let (refreshed_cd, refreshed_plan) = prepare_clash_detour_failover(true);
                cd = refreshed_cd;
                plan_opt = refreshed_plan;
            }

            if let Some(plan) = plan_opt {
                if !plan.candidates.is_empty() {
                    let max_tries = if clash_itself_bad { 3 } else { 2 };
                    let sample_idx = failed_detour_indices[0];
                    let sample_port = raw_results[sample_idx].1;
                    let mut first_healthy_clash_cand: Option<String> = None;
                    let mut verified_switch: Option<(String, u64)> = None;

                    for (cand_name, _cand_delay) in plan.candidates.iter().take(max_tries) {
                        match select_clash_group_proxy(
                            &plan.selector_group,
                            cand_name,
                            Some(&plan.original_leaf),
                        ) {
                            Ok(after) if after.ok => {
                                first_healthy_clash_cand
                                    .get_or_insert_with(|| cand_name.clone());
                                std::thread::sleep(Duration::from_millis(120));
                                let retest = tauri::async_runtime::block_on(
                                    run_lightweight_heartbeat_via_port_async(sample_port),
                                );
                                if let Ok(ms) = retest {
                                    verified_switch = Some((cand_name.clone(), ms));
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }

                    if let Ok(mut g) = mgr.last_clash_auto_failover.lock() {
                        *g = Some(Instant::now());
                    }

                    if let Some((new_proxy, sample_ms)) = verified_switch {
                        raw_results[sample_idx].3 = Ok(sample_ms);

                        // Immediately re-verify all other failed detour nodes over the newly selected Clash node.
                        if failed_detour_indices.len() > 1 {
                            let rest: Vec<(usize, u16)> = failed_detour_indices[1..]
                                .iter()
                                .map(|&i| (i, raw_results[i].1))
                                .collect();
                            let retested: Vec<(usize, Result<u64, String>)> =
                                tauri::async_runtime::block_on(async move {
                                    let mut handles = Vec::with_capacity(rest.len());
                                    for (pos, (idx, port)) in rest.into_iter().enumerate() {
                                        handles.push(tokio::spawn(async move {
                                            if pos > 0 {
                                                tokio::time::sleep(Duration::from_millis(
                                                    (pos as u64) * 40,
                                                ))
                                                .await;
                                            }
                                            (idx, run_lightweight_heartbeat_via_port_async(port).await)
                                        }));
                                    }
                                    let mut out = Vec::with_capacity(handles.len());
                                    for h in handles {
                                        if let Ok(item) = h.await {
                                            out.push(item);
                                        }
                                    }
                                    out
                                });
                            for (idx, res) in retested {
                                raw_results[idx].3 = res;
                            }
                        }

                        let recovered_count = failed_detour_indices
                            .iter()
                            .filter(|&&i| raw_results[i].3.is_ok())
                            .count();
                        clash_live_checked = Some(inspect_clash_detour_health());
                        let (ref first_node, first_port, ref first_label, _) =
                            raw_results[sample_idx];
                        auto_switch_event = Some(ClashAutoSwitchEvent {
                            group: plan.selector_group,
                            old_leaf: if plan.original_leaf.is_empty() {
                                plan.original_selection
                            } else {
                                plan.original_leaf
                            },
                            new_proxy,
                            recovered_count,
                            node_id: first_node.id.clone(),
                            port: first_port,
                            label: first_label.clone(),
                            latency_ms: Some(sample_ms),
                        });
                    } else if !clash_itself_bad {
                        // Original Clash node was healthy and switching Clash did not fix the residential proxy:
                        // restore user's original Clash selection so we never disturb working Clash routing.
                        let _ = select_clash_group_proxy(
                            &plan.selector_group,
                            &plan.original_selection,
                            None,
                        );
                        clash_live_checked = Some(inspect_clash_detour_health());
                    } else if let Some(healthy_cand) = first_healthy_clash_cand {
                        // Original Clash node was dead: keep Clash switched onto a healthy node even though
                        // the upstream residential proxy itself is also failing.
                        let after = select_clash_group_proxy(
                            &plan.selector_group,
                            &healthy_cand,
                            Some(&plan.original_leaf),
                        )
                        .unwrap_or_else(|_| inspect_clash_detour_health());
                        clash_live_checked = Some(after);
                        auto_switched_clash_only_to = Some(healthy_cand);
                    } else {
                        clash_live_checked = Some(cd);
                    }
                } else {
                    if let Ok(mut g) = mgr.last_clash_auto_failover.lock() {
                        *g = Some(Instant::now());
                    }
                    clash_live_checked = Some(cd);
                }
            } else {
                clash_live_checked = Some(cd);
            }
        } else {
            clash_live_checked = Some(cd);
        }
    }

    let mut notify_inputs: Vec<SweepNodeNotificationInput> = Vec::with_capacity(raw_results.len());

    for (node, port, label, raw_outcome) in raw_results {
        let mut clash_detour_failed = false;
        let probe_outcome: Result<u64, String> = match raw_outcome {
            Ok(ms) => Ok(ms),
            Err(raw_err) => {
                if raw_err.starts_with("本地 Clash 跳板端口 ") {
                    clash_detour_failed = true;
                    Err(raw_err)
                } else if raw_err.starts_with("本地端口 ") {
                    Err(raw_err)
                } else if node.detour_enabled {
                    let cd = clash_live_checked
                        .get_or_insert_with(probe_clash_detour_live)
                        .clone();
                    if cd.checked && !cd.ok {
                        clash_detour_failed = true;
                        Err(cd.detail.unwrap_or_else(|| {
                            format!(
                                "Clash 跳板节点「{}」已离线（{}）",
                                cd.leaf_proxy.as_deref().unwrap_or("当前节点"),
                                raw_err
                            )
                        }))
                    } else if let Some(ref switched_to) = auto_switched_clash_only_to {
                        Err(format!(
                            "上游节点「{}」心跳超时/断连（已自动切换 Clash 至「{}」仍无法连通：{}）",
                            node.name, switched_to, raw_err
                        ))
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
        };

        let (ok, latency_ms, detail) = match probe_outcome {
            Ok(ms) => (true, Some(ms), None),
            Err(reason) => (false, None, Some(reason)),
        };

        let (prev_ok, _fails) =
            mgr.singbox
                .record_node_live_heartbeat(&node.id, ok, latency_ms, detail.clone());

        notify_inputs.push(SweepNodeNotificationInput {
            node_id: node.id,
            port,
            label,
            detour_enabled: node.detour_enabled,
            ok,
            prev_ok,
            latency_ms,
            detail,
            clash_detour_failed,
        });
    }

    let mut dispatches = Vec::new();
    if let Ok(mut n_map) = mgr.monitor_last_notified.lock() {
        let now = Instant::now();
        if let Some(ref sw) = auto_switch_event {
            // Mark Clash detour and all recovered detour nodes healthy before planning any remaining alerts
            // so we emit ONE clear "auto-switched" notification instead of duplicate drop/recovery banners.
            n_map.insert(
                CLASH_DETOUR_NOTIFY_KEY.to_string(),
                MonitorNotifyRecord {
                    ok: true,
                    sent_at: now,
                    clash_detour: false,
                },
            );
            for input in &notify_inputs {
                if input.detour_enabled && input.ok {
                    n_map.insert(
                        input.node_id.clone(),
                        MonitorNotifyRecord {
                            ok: true,
                            sent_at: now,
                            clash_detour: false,
                        },
                    );
                }
            }
            dispatches.push(build_clash_auto_switched_notification(sw));
        }
        dispatches.extend(plan_health_notifications(
            now,
            &mut n_map,
            &notify_inputs,
            clash_live_checked.as_ref(),
        ));
    }

    for dispatch in dispatches {
        macos_notifications::send_health_notification(&dispatch);
    }

    mgr.singbox.set_monitor_last_sweep_now();
    let eng = mgr.singbox.status(&snapshot);
    update_tray_health_indicator(app, &eng);
    let _ = app.emit("proxy-health-updated", &eng);
    if let Some(ref sw) = auto_switch_event {
        let _ = app.emit("clash-auto-switched", sw);
    }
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
const AG_GATEWAY_KEY: &str = "antigravity-gateway";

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
    if let Some(p) = state.antigravity.gateway_port {
        ports.insert(AG_GATEWAY_KEY.to_string(), p);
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
    let mut magpie_moved = false;
    for b in &after.magpie_bindings {
        if let Some(old) = ports.get(&b.id) {
            if b.local_port != Some(*old) {
                magpie_moved = true;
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
    // Running agy / language server processes keep the old split port in their environment.
    if ports
        .get(AG_GATEWAY_KEY)
        .is_some_and(|old| after.antigravity.gateway_port != Some(*old))
    {
        crate::ag_guard::terminate_all();
    }
    if let (Some(old), Some(new)) = (slot, after.magpie_signin_slot.as_ref()) {
        if old.local_port != new.local_port {
            crate::magpie_bridge::kill_signin_slot_browser(old);
        }
    }
    // Magpie itself (unsandboxed) dials its per-account proxies: point them at the new ports, or its
    // own Claude requests would keep using the old port (foreign program or another account later).
    // (No providers.json means Magpie is gone: nothing dials the old port.)
    if magpie_moved && magpie_config_dir().join("providers.json").is_file() {
        sync_magpie_providers_proxies(after)?;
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
fn auto_reload_singbox_if_running(
    singbox: &SingboxManager,
    snapshot: &AppState,
) -> Result<(), String> {
    let was_running = singbox.is_running_fast();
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
            singbox.start_or_reload(snapshot).map(|_| ())
        } else {
            singbox.stop()
        }
    } else if crate::singbox::launch_agent_plist_path().is_file() {
        // Engine stopped, but the LaunchAgent (RunAtLoad) may start it at next login:
        // rewrite config.json now so it never starts with a stale port->node mapping.
        singbox.persist_config_only(snapshot)
    } else {
        Ok(())
    }
}

fn auto_reload_if_running(mgr: &ManagedState, snapshot: &AppState) -> Result<(), String> {
    auto_reload_singbox_if_running(&mgr.singbox, snapshot)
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
async fn get_startup_permissions() -> Result<StartupPermissions, String> {
    tokio::task::spawn_blocking(|| {
        let app_mgmt = crate::installer::inspect_app_management_status();
        let autostart_installed = crate::singbox::launch_agent_plist_path().is_file();
        let autostart_loaded = crate::singbox::is_launch_agent_loaded();
        let autostart_disabled_by_system = crate::singbox::is_launch_agent_disabled_by_system();
        StartupPermissions {
            autostart_installed,
            autostart_loaded,
            autostart_disabled_by_system,
            app_management_granted: app_mgmt.granted,
            app_management_needs_restart: app_mgmt.needs_restart,
            app_management_state: app_mgmt.state.to_string(),
            app_bundle_path: app_mgmt.app_bundle_path,
        }
    })
    .await
    .map_err(|e| format!("检查启动权限线程异常: {e}"))
}

#[tauri::command]
fn reveal_main_window(app: AppHandle, mgr: State<'_, ManagedState>) {
    if !mgr.main_window_revealed.swap(true, Ordering::AcqRel) {
        show_and_focus_main_window(&app);
    }
}

#[tauri::command]
fn take_pending_notification_target(
    mgr: State<'_, ManagedState>,
) -> Option<NotificationClickTarget> {
    mgr.pending_notification_target
        .lock()
        .ok()
        .and_then(|mut g| g.take())
}

#[tauri::command]
fn get_traffic_snapshot(mgr: State<'_, ManagedState>) -> Result<TrafficSnapshot, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(mgr.traffic.snapshot(&snapshot))
}

#[tauri::command]
fn reset_traffic_stats(
    scope: String,
    target: Option<String>,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<TrafficSnapshot, String> {
    let parsed_scope = match scope.trim().to_ascii_lowercase().as_str() {
        "all" => TrafficResetScope::All,
        "today" => TrafficResetScope::Today,
        "node" => {
            let nid = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "缺少节点 ID".to_string())?;
            TrafficResetScope::Node(nid.to_string())
        }
        "ip" => {
            let ip = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "缺少出口 IP".to_string())?;
            TrafficResetScope::Ip(ip.to_string())
        }
        other => return Err(format!("不支持的清零范围: {other}")),
    };
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let updated = mgr.traffic.reset(parsed_scope, &snapshot)?;
    let _ = app.emit("traffic-updated", &updated);
    Ok(updated)
}

#[tauri::command]
async fn get_preflight(mgr: State<'_, ManagedState>) -> Result<PreflightReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || run_preflight(&snapshot))
        .await
        .map_err(|e| format!("环境检测线程异常: {e}"))
}

#[tauri::command]
async fn get_engine_status(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || singbox.status(&snapshot))
        .await
        .map_err(|e| format!("获取引擎状态线程异常: {e}"))
}

#[tauri::command]
async fn get_guard_health(mgr: State<'_, ManagedState>) -> Result<GuardHealth, String> {
    let mut warnings = mgr
        .last_maintenance_warnings
        .lock()
        .map_err(|e| e.to_string())?
        .clone();
    if let Some(alert) = mgr.watchdog_alert.lock().ok().and_then(|a| a.clone()) {
        warnings.retain(|w| w != &alert);
        warnings.insert(0, alert);
    }
    tokio::task::spawn_blocking(move || {
        let (pf_ok, pf_detail) = crate::installer::pf_guard_quick_status();
        let clash = crate::installer::clash_guard_quick_status();
        GuardHealth {
            pf_ok,
            pf_detail,
            clash_ok: clash.as_ref().map(|(ok, _)| *ok),
            clash_detail: clash.map(|(_, d)| d),
            warnings,
        }
    })
    .await
    .map_err(|e| format!("检查护栏健康线程异常: {e}"))
}

#[tauri::command]
async fn start_or_reload_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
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
    let singbox = Arc::clone(&mgr.singbox);
    let (st, warnings) = tokio::task::spawn_blocking(move || -> Result<(EngineStatus, Vec<String>), String> {
        terminate_sessions_on_moved_ports(&before, &snapshot)?;
        let warnings = run_automatic_maintenance(&snapshot, false);
        let mut st = singbox.start_or_reload(&snapshot)?;
        st.auto_reassigned_notes = notes;
        Ok((st, warnings))
    })
    .await
    .map_err(|e| format!("重载代理引擎线程异常: {e}"))??;
    if let Ok(mut last) = mgr.last_maintenance_warnings.lock() {
        *last = warnings;
    }
    mgr.wake_health_monitor();
    Ok(st)
}

#[tauri::command]
async fn trigger_live_health_sweep(app: AppHandle) -> Result<EngineStatus, String> {
    tokio::task::spawn_blocking(move || run_live_health_monitor_sweep(&app))
        .await
        .map_err(|e| format!("执行实时心跳巡检异常: {e}"))
}

#[tauri::command]
async fn stop_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || {
        singbox.stop()?;
        Ok(singbox.status(&snapshot))
    })
    .await
    .map_err(|e| format!("停止代理引擎线程异常: {e}"))?
}

#[tauri::command]
async fn get_logs(max_lines: Option<usize>) -> Vec<String> {
    let n = max_lines.unwrap_or(200);
    tokio::task::spawn_blocking(move || read_log_tail(n))
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn import_nodes_batch(
    raw_text: String,
    options: Option<ImportBatchOptions>,
    mgr: State<'_, ManagedState>,
) -> Result<BatchImportResult, String> {
    let opts = options.unwrap_or_default();
    let detour_host = validate_detour_host(opts.detour_host.as_deref().unwrap_or("127.0.0.1"))?;
    let detour_port = opts.detour_port.filter(|p| *p > 0).unwrap_or(7897);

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
async fn add_residential_node(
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
async fn switch_clash_detour_node(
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

    let mut clash_auto_switch_note: Option<String> = None;
    if detour_enabled {
        let cd = inspect_clash_detour_health();
        if cd.checked && !cd.ok {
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
async fn update_node(input: UpdateNodeInput, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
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
    Ok(snapshot.redacted_for_ui())
}

#[tauri::command]
async fn delete_node(node_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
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
async fn get_accounts_runtime(
    mgr: State<'_, ManagedState>,
) -> Result<Vec<AccountRuntimeInfo>, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || get_accounts_runtime_info(&snapshot))
        .await
        .map_err(|e| format!("读取账号运行态线程异常: {e}"))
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
        if !mgr.singbox.is_running_fast() {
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
        if !mgr.singbox.is_running_fast() {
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
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        terminate_sessions_on_moved_ports(&before, &snapshot)?;
        singbox.start_or_reload(&snapshot)?;
        Ok(())
    })
    .await
    .map_err(|e| format!("初始化引擎线程异常: {e}"))??;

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
    let singbox = Arc::clone(&mgr.singbox);
    match action_id.as_str() {
        "install_singbox" => install_singbox_binary(clean_proxy.as_deref()).await,
        "install_lulu" => install_lulu_app(&snapshot, clean_proxy.as_deref()).await,
        "install_chrome" => install_chrome_app(&snapshot, clean_proxy.as_deref()).await,
        "reload_singbox_sandbox" => start_or_reload_engine(mgr).await.map(|_| ActionFeedback {
            ok: true,
            message: "已重载 sing-box 并启用 L4 内核网络沙箱 (sandbox-exec)".into(),
            detail: None,
        }),
        _ => tokio::task::spawn_blocking(move || match action_id.as_str() {
            "open_lulu_activation" => open_lulu_and_privacy_settings(),
            "generate_and_reveal_lulu_rules" => generate_lulu_rules(&snapshot, true),
            "copy_lulu_rules_path" => copy_lulu_rules_path(&snapshot),
            "install_claude_cli" => install_claude_cli_in_terminal(&snapshot),
            "fix_shell_path" => fix_shell_path(),
            "isolate_shell_proxies" => isolate_shell_proxy_lines(),
            "install_shim" => install_global_shim(&snapshot),
            "restore_previous_shim" => restore_previous_shim(),
            "stop_legacy_docker" => stop_legacy_docker_proxy(),
            "enable_autostart" => set_autostart_launch_agent(true, &snapshot, &singbox),
            "disable_autostart" => set_autostart_launch_agent(false, &snapshot, &singbox),
            "open_login_items_settings" => open_login_items_settings(),
            "open_app_management_settings" => open_app_management_settings(),
            "reveal_app_in_finder" => reveal_current_app_in_finder(),
            "install_pf_guard" | "repair_pf_guard" => install_pf_guard(),
            "uninstall_pf_guard" => uninstall_pf_guard(),
            "apply_clash_guard" => apply_clash_guard(),
            "apply_and_restart_clash_guard" => apply_and_restart_clash_guard(&snapshot),
            "ensure_browser_broker" => crate::accounts::ensure_browser_broker_agent().map(|_| {
                ActionFeedback {
                    ok: true,
                    message: "浏览器中转 LaunchAgent 已注册".into(),
                    detail: None,
                }
            }),
            "open_chrome_download" => {
                open_external_url("https://www.google.com/chrome/", "Chrome 下载页面")
            }
            "open_adspower_download" => {
                open_external_url("https://www.adspower.net/download", "AdsPower 下载页面")
            }
            other => Err(format!("未知的引导动作: {other}")),
        })
        .await
        .map_err(|e| format!("执行引导动作线程异常: {e}"))?,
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
async fn get_security_guards(
    mgr: State<'_, ManagedState>,
) -> Result<SecurityGuardReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || inspect_security_guards(&snapshot))
        .await
        .map_err(|e| format!("读取安全守卫状态线程异常: {e}"))
}

#[tauri::command]
fn isolate_shell_proxies() -> Result<ActionFeedback, String> {
    isolate_shell_proxy_lines()
}

#[tauri::command]
async fn terminate_account_sessions(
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
    tokio::task::spawn_blocking(move || {
        let (c, b) = terminate_account_processes(&acc)?;
        Ok(ActionFeedback {
            ok: true,
            message: format!("已安全结束「{}」的旧会话（{} 个终端、{} 个隔离 Chrome）", acc.name, c, b),
            detail: Some("现在可以安全切换该账号的 IP 节点。".into()),
        })
    })
    .await
    .map_err(|e| format!("结束账号会话线程异常: {e}"))?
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
async fn get_magpie_bridge_status(
    mgr: State<'_, ManagedState>,
) -> Result<MagpieBridgeStatus, String> {
    let (snapshot, expired_slot, newly_bound, should_reconcile, ports_before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        // Take any expired sign-in slot out BEFORE calling try_auto_bind_completed_signin so we
        // never run process-termination I/O while holding `app_state.lock()`.
        let expired_slot = if guard
            .magpie_signin_slot
            .as_ref()
            .is_some_and(|s| s.expires_at_unix <= Utc::now().timestamp())
        {
            guard.magpie_signin_slot.take()
        } else {
            None
        };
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
        (guard.clone(), expired_slot, bound_label, run_guard, ports_before)
    };

    let singbox = Arc::clone(&mgr.singbox);
    let (status, warn_err) = tokio::task::spawn_blocking(move || {
        if let Some(slot) = expired_slot.as_ref() {
            crate::magpie_bridge::kill_signin_slot_browser(slot);
        }
        let mut warn_err = None;
        if let Some(before) = ports_before {
            // Background poll: surface a failure in the guard banner instead of dropping it.
            if let Err(e) = terminate_sessions_on_moved_ports(&before, &snapshot) {
                warn_err = Some(e);
            }
        }
        if newly_bound.is_some() {
            let _ = auto_reload_singbox_if_running(&singbox, &snapshot);
            if magpie_config_dir().join("providers.json").is_file() {
                let _ = sync_magpie_providers_proxies(&snapshot);
            }
        }
        let mut status = inspect_magpie_bridge_status(&snapshot);
        if should_reconcile {
            let repaired = reconcile_magpie_drift_from_status(&snapshot, &status);
            if !repaired.is_empty() {
                status = inspect_magpie_bridge_status(&snapshot);
            }
        }
        (status, warn_err)
    })
    .await
    .map_err(|e| format!("读取 Magpie 状态线程异常: {e}"))?;

    if let Some(e) = warn_err {
        if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
            if !w.contains(&e) {
                w.push(e);
            }
        }
    }

    Ok(status)
}

#[tauri::command]
async fn harden_magpie_bridge(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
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
    tokio::task::spawn_blocking(move || harden_magpie_for_bridge(&snapshot))
        .await
        .map_err(|e| format!("加固 Magpie 线程异常: {e}"))?
}

#[tauri::command]
async fn sync_magpie_proxies(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || sync_magpie_providers_proxies(&snapshot))
        .await
        .map_err(|e| format!("同步 Magpie 代理线程异常: {e}"))?
}

#[tauri::command]
async fn set_magpie_auto_guard(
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
        let repaired = tokio::task::spawn_blocking(move || {
            reconcile_magpie_drift_if_enabled(&snapshot)
        })
        .await
        .map_err(|e| format!("校准 Magpie 自动守护线程异常: {e}"))?;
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
async fn bind_magpie_account(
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
            let terminate = input.terminate_running_on_node_change;
            tokio::task::spawn_blocking(move || -> Result<(), String> {
                let pids = get_binding_active_claude_pids(&existing.id);
                if !pids.is_empty() {
                    if !terminate {
                        return Err(format!(
                            "ACTIVE_SESSIONS:Magpie 账号「{}」当前仍有 {} 个后台运行中的 Claude 会话进程。为避免中途切 IP 触发风控，请先关闭旧会话后再切换节点。",
                            mask_email(&existing.email),
                            pids.len()
                        ));
                    }
                    terminate_magpie_binding_processes(&existing.id)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| format!("检查 Magpie 会话线程异常: {e}"))??;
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
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<MagpieBridgeStatus, String> {
        terminate_sessions_on_moved_ports(&before, &snapshot)?;
        auto_reload_singbox_if_running(&singbox, &snapshot)?;
        if magpie_config_dir().join("providers.json").is_file() {
            let _ = sync_magpie_providers_proxies(&snapshot);
        }
        Ok(inspect_magpie_bridge_status(&snapshot))
    })
    .await
    .map_err(|e| format!("绑定 Magpie 账号线程异常: {e}"))?
}

#[tauri::command]
async fn start_magpie_safe_signin(
    node_id: String,
    browser_mode: BrowserMode,
    timezone: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    // 1. Fail-closed prerequisite checks: L2 pf + L3 Clash rule-mode guard AND our global shim mounted!
    tokio::task::spawn_blocking(move || -> Result<(), String> {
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
        Ok(())
    })
    .await
    .map_err(|e| format!("安全登录前置检查线程异常: {e}"))??;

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
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<ActionFeedback, String> {
        terminate_sessions_on_moved_ports(&before, &snapshot)?;

        // Ensure sing-box is listening on the slot's dedicated port BEFORE spawning Magpie login!
        singbox.start_or_reload(&snapshot)?;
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
    })
    .await
    .map_err(|e| format!("启动安全登录通道线程异常: {e}"))?
}

#[tauri::command]
async fn cancel_magpie_signin(mgr: State<'_, ManagedState>) -> Result<MagpieBridgeStatus, String> {
    // Close the sign-in Chrome before its port is freed and possibly handed to another node.
    let slot = mgr
        .app_state
        .lock()
        .map_err(|e| e.to_string())?
        .magpie_signin_slot
        .clone();
    if let Some(slot) = slot {
        let _ = tokio::task::spawn_blocking(move || {
            crate::magpie_bridge::kill_signin_slot_browser(&slot);
        })
        .await;
    }
    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.magpie_signin_slot = None;
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<MagpieBridgeStatus, String> {
        auto_reload_singbox_if_running(&singbox, &snapshot)?;
        Ok(inspect_magpie_bridge_status(&snapshot))
    })
    .await
    .map_err(|e| format!("取消安全登录通道线程异常: {e}"))?
}

#[tauri::command]
async fn terminate_magpie_binding_sessions(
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
    tokio::task::spawn_blocking(move || {
        let count = terminate_magpie_binding_processes(&binding_id)?;
        Ok(ActionFeedback {
            ok: true,
            message: format!("已安全结束 Magpie 账号「{label}」的 {count} 个后台 Claude 进程"),
            detail: Some("现在可以安全切换该账号的 IP 节点。".into()),
        })
    })
    .await
    .map_err(|e| format!("结束 Magpie 会话线程异常: {e}"))?
}

#[tauri::command]
async fn set_singbox_autostart(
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
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || {
        terminate_sessions_on_moved_ports(&before, &snapshot)?;
        set_autostart_launch_agent(enabled, &snapshot, &singbox)
    })
    .await
    .map_err(|e| format!("设置自启动线程异常: {e}"))?
}

#[tauri::command]
fn open_macos_login_items() -> Result<ActionFeedback, String> {
    open_login_items_settings()
}

#[tauri::command]
async fn open_macos_app_management() -> Result<ActionFeedback, String> {
    tokio::task::spawn_blocking(open_app_management_settings)
        .await
        .map_err(|e| format!("打开系统设置线程异常: {e}"))?
}

#[tauri::command]
fn reveal_app_in_finder() -> Result<ActionFeedback, String> {
    reveal_current_app_in_finder()
}

#[tauri::command]
fn restart_app(app: AppHandle, mgr: State<'_, ManagedState>) {
    restart_app_inner(&app, &mgr);
}

#[cfg(target_os = "macos")]
mod macos_activation {
    use std::ffi::{c_char, c_void, CString};
    use std::ptr::null_mut;

    const NS_APPLICATION_ACTIVATE_ALL_WINDOWS: usize = 1 << 0;
    const NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS: usize = 1 << 1;

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    #[inline]
    unsafe fn cls(name: &[u8]) -> *mut c_void {
        objc_getClass(name.as_ptr() as *const c_char)
    }

    #[inline]
    unsafe fn sel(name: &[u8]) -> *mut c_void {
        sel_registerName(name.as_ptr() as *const c_char)
    }

    #[inline]
    unsafe fn msg_obj_0(obj: *mut c_void, s: *mut c_void) -> *mut c_void {
        let f: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }

    #[inline]
    unsafe fn msg_void_0(obj: *mut c_void, s: *mut c_void) {
        let f: extern "C" fn(*mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }

    #[inline]
    unsafe fn msg_void_ptr(obj: *mut c_void, s: *mut c_void, arg: *mut c_void) {
        let f: extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, arg)
    }

    #[inline]
    unsafe fn msg_void_bool(obj: *mut c_void, s: *mut c_void, arg: i8) {
        let f: extern "C" fn(*mut c_void, *mut c_void, i8) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, arg)
    }

    #[inline]
    unsafe fn responds_to(obj: *mut c_void, s: *mut c_void) -> bool {
        if obj.is_null() {
            return false;
        }
        let f: extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i8 =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(b"respondsToSelector:\0"), s) != 0
    }

    #[inline]
    unsafe fn shared_ns_app() -> *mut c_void {
        let c = cls(b"NSApplication\0");
        if c.is_null() {
            return null_mut();
        }
        msg_obj_0(c, sel(b"sharedApplication\0"))
    }

    /// Bring Isola to the foreground on the main thread using both macOS 14+ Cooperative
    /// Activation (`-[NSApplication activate]`) and legacy fallback APIs.
    pub(super) fn activate_app_foreground() {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let ns_app = shared_ns_app();
            if !ns_app.is_null() {
                msg_void_ptr(ns_app, sel(b"unhide:\0"), null_mut());
                let activate_sel = sel(b"activate\0");
                if responds_to(ns_app, activate_sel) {
                    msg_void_0(ns_app, activate_sel);
                }
                msg_void_bool(ns_app, sel(b"activateIgnoringOtherApps:\0"), 1);
            }
            let running_cls = cls(b"NSRunningApplication\0");
            if !running_cls.is_null() {
                let current = msg_obj_0(running_cls, sel(b"currentApplication\0"));
                if !current.is_null() {
                    let f: extern "C" fn(*mut c_void, *mut c_void, usize) -> i8 =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let _ = f(
                        current,
                        sel(b"activateWithOptions:\0"),
                        NS_APPLICATION_ACTIVATE_ALL_WINDOWS
                            | NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS,
                    );
                }
            }
            objc_autoreleasePoolPop(pool);
        }
    }

    /// Cooperatively yield foreground activation to the newly relaunched instance sharing our
    /// bundle identifier (macOS 14+ Cooperative Activation). Must be called on the main thread.
    pub(super) fn yield_activation_to_bundle_id(bundle_id: &str) {
        let Ok(c_bid) = CString::new(bundle_id) else {
            return;
        };
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let ns_app = shared_ns_app();
            let yield_sel = sel(b"yieldActivationToApplicationWithBundleIdentifier:\0");
            if responds_to(ns_app, yield_sel) {
                let ns_str_cls = cls(b"NSString\0");
                if !ns_str_cls.is_null() {
                    let f_str: extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let ns_bid = f_str(
                        ns_str_cls,
                        sel(b"stringWithUTF8String:\0"),
                        c_bid.as_ptr(),
                    );
                    if !ns_bid.is_null() {
                        msg_void_ptr(ns_app, yield_sel, ns_bid);
                    }
                }
            }
            objc_autoreleasePoolPop(pool);
        }
    }

    /// Yield cooperative activation to a specific relaunched child PID (dev / unbundled binary).
    /// Returns true once WindowServer has registered the child `NSRunningApplication`.
    pub(super) fn yield_activation_and_activate_pid(pid: u32) -> bool {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let mut handed_off = false;
            let running_cls = cls(b"NSRunningApplication\0");
            if !running_cls.is_null() {
                let f_lookup: extern "C" fn(*mut c_void, *mut c_void, i32) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let target = f_lookup(
                    running_cls,
                    sel(b"runningApplicationWithProcessIdentifier:\0"),
                    pid as i32,
                );
                if !target.is_null() {
                    let ns_app = shared_ns_app();
                    let yield_sel = sel(b"yieldActivationToApplication:\0");
                    if responds_to(ns_app, yield_sel) {
                        msg_void_ptr(ns_app, yield_sel, target);
                    }
                    let f_act: extern "C" fn(*mut c_void, *mut c_void, usize) -> i8 =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let _ = f_act(
                        target,
                        sel(b"activateWithOptions:\0"),
                        NS_APPLICATION_ACTIVATE_ALL_WINDOWS
                            | NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS,
                    );
                    handed_off = true;
                }
            }
            objc_autoreleasePoolPop(pool);
            handed_off
        }
    }
}

/// If `exe` lives inside a macOS `.app` bundle (`.../Foo.app/Contents/MacOS/<bin>`),
/// return the `.app` bundle root path.
pub(crate) fn resolve_macos_app_bundle_root(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name().and_then(|s| s.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|s| s.to_str()) != Some("Contents") {
        return None;
    }
    let bundle_root = contents_dir.parent()?;
    Some(bundle_root.to_path_buf())
}

/// Build `/usr/bin/open` arguments to relaunch a macOS `.app` bundle in the **foreground**
/// (`-n` opens a fresh instance; intentionally omits `-g`/`--background` which Tauri's default
/// `AppHandle::restart()` passes and which prevents foreground restoration on macOS 14+).
pub(crate) fn build_macos_relaunch_open_args(
    bundle_root: &Path,
    extra_args: &[OsString],
) -> Vec<OsString> {
    let mut args = vec![OsString::from("-n"), bundle_root.as_os_str().to_os_string()];
    let filtered: Vec<&OsString> = extra_args
        .iter()
        .filter(|a| !a.to_str().is_some_and(|s| s.starts_with("-psn_")))
        .collect();
    if !filtered.is_empty() {
        args.push(OsString::from("--args"));
        for a in filtered {
            args.push(a.clone());
        }
    }
    args
}

fn show_and_focus_main_window(app: &AppHandle) {
    if let Some(mgr) = app.try_state::<ManagedState>() {
        mgr.main_window_revealed.store(true, Ordering::Release);
    }
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        #[cfg(target_os = "macos")]
        {
            let _ = handle.show();
            macos_activation::activate_app_foreground();
        }
        // Always use `get_window("main")` instead of `get_webview_window("main")`:
        // when an embedded child checker webview is attached, `is_webview_window()` is false
        // and `get_webview_window("main")` returns `None`!
        if let Some(win) = handle.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
        #[cfg(target_os = "macos")]
        {
            macos_activation::activate_app_foreground();
        }
    });
}

fn hide_all_windows(app: &AppHandle) {
    let mgr = app.state::<ManagedState>();
    close_embedded_session_inner(app, &mgr);
    let singbox = Arc::clone(&mgr.singbox);
    std::thread::spawn(move || {
        singbox.cleanup_inspector_only();
    });
    for (_, win) in app.windows() {
        if win.is_fullscreen().unwrap_or(false) {
            let _ = win.set_fullscreen(false);
        }
        let _ = win.hide();
    }
}

const MENU_HIDE_KEEP_ID: &str = "app-hide-keep";

/// Tauri's default macOS menu, except that Cmd+Q only hides: a real quit would stop the watchdog.
/// (Dock "Quit" and logout still quit; they cannot be intercepted.)
fn build_app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let hide_keep = MenuItem::with_id(
        app,
        MENU_HIDE_KEEP_ID,
        "隐藏界面（后台继续保护）",
        true,
        Some("CmdOrCtrl+Q"),
    )?;
    let app_menu = Submenu::with_items(
        app,
        "Isola",
        true,
        &[
            &PredefinedMenuItem::about(app, None, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &hide_keep,
        ],
    )?;
    // Needed for Cmd+C / Cmd+V etc. to work inside the webview.
    let edit_menu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let view_menu = Submenu::with_items(
        app,
        "View",
        true,
        &[&PredefinedMenuItem::fullscreen(app, None)?],
    )?;
    let window_menu = Submenu::with_id_and_items(
        app,
        WINDOW_SUBMENU_ID,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;
    Menu::with_items(app, &[&app_menu, &edit_menu, &view_menu, &window_menu])
}

/// One watchdog pass (see the thread in setup()).
/// Bring the Antigravity protection in line with the settings and show what changed.
fn reconcile_ag_and_note(mgr: &ManagedState, st: &AppState) {
    if !mgr.state_loaded_cleanly {
        return;
    }
    let notes = crate::ag_guard::reconcile(st);
    if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
        for n in notes {
            if !w.contains(&n) {
                w.push(n);
            }
        }
    }
}

fn watchdog_tick(handle: &AppHandle) {
    static TICK_COUNT: AtomicU64 = AtomicU64::new(0);
    let tick = TICK_COUNT.fetch_add(1, Ordering::Relaxed);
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
    // The live alert clears on the next tick; also keep what was killed/closed in the banner.
    if let (Some(msg), Ok(mut w)) = (&alert, mgr.last_maintenance_warnings.lock()) {
        if !w.contains(msg) {
            w.push(msg.clone());
        }
    }
    if let Ok(mut a) = mgr.watchdog_alert.lock() {
        *a = alert;
    }
    // IDE extension directory scanning + shim verification is I/O-heavy and only needs to run
    // immediately on first tick and every 30s (6 × 5s) thereafter; foreign-port protection stays 5s.
    // Every tick: an Antigravity server still going direct is ended.
    let ended = crate::ag_guard::kill_unprotected(&st);
    if !ended.is_empty() {
        if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
            for n in ended {
                if !w.contains(&n) {
                    w.push(n);
                }
            }
        }
    }
    // Every tick too: a replaced Antigravity launcher is put back (Google has no system-wide guard).
    reconcile_ag_and_note(&mgr, &st);
    if tick % 6 == 0 {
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
}

fn restart_app_inner(app: &AppHandle, mgr: &ManagedState) {
    close_embedded_session_inner(app, mgr);
    mgr.traffic.flush_now();
    // Clean ONLY disposable inspector proxies — NEVER stop main sing-box carrying Claude traffic!
    mgr.singbox.cleanup_inspector_only();
    cleanup_all_hardware_slot_signin_sessions();

    #[cfg(target_os = "macos")]
    {
        if let Ok(exe) = tauri::process::current_binary(&app.env()) {
            let extra_args: Vec<OsString> = app.env().args_os.iter().skip(1).cloned().collect();
            if let Some(bundle_root) = resolve_macos_app_bundle_root(&exe) {
                // 1. Yield macOS 14+ cooperative activation to our own bundle ID while still active.
                let bundle_id = app.config().identifier.clone();
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                if app
                    .run_on_main_thread(move || {
                        macos_activation::yield_activation_to_bundle_id(&bundle_id);
                        let _ = tx.send(());
                    })
                    .is_ok()
                {
                    let _ = rx.recv_timeout(Duration::from_millis(300));
                }

                // 2. Relaunch via LaunchServices in the FOREGROUND (`/usr/bin/open -n` WITHOUT `-g`).
                // Tauri's built-in `app.restart()` passes `-g` (`--background`), which launches the
                // restarted app behind other windows on macOS 14+.
                let open_args = build_macos_relaunch_open_args(&bundle_root, &extra_args);
                let ok = Command::new("/usr/bin/open")
                    .args(&open_args)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if ok {
                    app.cleanup_before_exit();
                    std::process::exit(0);
                }
            } else {
                // Non-bundle (dev) binary: spawn fresh process, wait briefly for WindowServer
                // registration, and cooperatively yield foreground activation to the child PID.
                let filtered_args: Vec<&OsString> = extra_args
                    .iter()
                    .filter(|a| !a.to_str().is_some_and(|s| s.starts_with("-psn_")))
                    .collect();
                if let Ok(child) = Command::new(&exe).args(&filtered_args).spawn() {
                    let child_pid = child.id();
                    let deadline = Instant::now() + Duration::from_millis(300);
                    while Instant::now() < deadline {
                        let (tx, rx) = std::sync::mpsc::sync_channel(1);
                        if app
                            .run_on_main_thread(move || {
                                let ok = macos_activation::yield_activation_and_activate_pid(
                                    child_pid,
                                );
                                let _ = tx.send(ok);
                            })
                            .is_ok()
                        {
                            if rx
                                .recv_timeout(Duration::from_millis(100))
                                .unwrap_or(false)
                            {
                                break;
                            }
                        } else {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    app.cleanup_before_exit();
                    std::process::exit(0);
                }
            }
        }
    }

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
async fn get_service_accounts_runtime(
    provider: Option<ServiceProvider>,
    mgr: State<'_, ManagedState>,
) -> Result<Vec<ServiceAccountRuntimeInfo>, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || get_service_accounts_runtime_info(&snapshot, provider))
        .await
        .map_err(|e| format!("读取服务账号运行态线程异常: {e}"))
}

#[tauri::command]
async fn create_service_account(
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
        sync_runtime_scripts(&guard)?;
        (guard.clone(), next_node_id.is_some())
    };

    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<AppState, String> {
        if should_start {
            if singbox.is_running_fast() {
                singbox.start_or_reload(&snapshot)?;
            } else {
                let _ = singbox.start_or_reload(&snapshot);
            }
        } else {
            auto_reload_singbox_if_running(&singbox, &snapshot)?;
        }
        Ok(snapshot.redacted_for_ui())
    })
    .await
    .map_err(|e| format!("创建服务账号线程异常: {e}"))?
}

#[tauri::command]
async fn update_service_account(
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
        let terminate = input.terminate_chrome_on_node_change;
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let chrome_pids = get_service_account_chrome_pids(&pre_acc);
            if !chrome_pids.is_empty() {
                if !terminate {
                    return Err(format!(
                        "ACTIVE_SESSIONS:{} 账号「{}」当前仍有 {} 个运行中的隔离 Chrome 窗口。为避免中途切 IP 串号，请先关闭该 Chrome 窗口后再切换节点。",
                        pre_acc.provider.label(),
                        pre_acc.name,
                        chrome_pids.len()
                    ));
                }
                terminate_service_account_chrome(&pre_acc)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("检查隔离浏览器线程异常: {e}"))??;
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
        sync_runtime_scripts(&guard)?;
        guard.clone()
    };

    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<AppState, String> {
        auto_reload_singbox_if_running(&singbox, &snapshot)?;
        Ok(snapshot.redacted_for_ui())
    })
    .await
    .map_err(|e| format!("更新服务账号线程异常: {e}"))?
}

#[tauri::command]
async fn delete_service_account(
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
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        terminate_service_account_chrome(&pre)?;
        let left_chrome = get_service_account_chrome_pids(&pre);
        if !left_chrome.is_empty() {
            return Err(format!(
                "账号「{}」仍有 {} 个隔离 Chrome 窗口未能结束，已取消删除，请手动关闭后重试。",
                pre.name,
                left_chrome.len()
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("关闭隔离浏览器线程异常: {e}"))??;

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
        sync_runtime_scripts(&guard)?;
        (guard.clone(), target)
    };

    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<AppState, String> {
        cleanup_deleted_service_account(&removed);
        auto_reload_singbox_if_running(&singbox, &snapshot)?;
        Ok(snapshot.redacted_for_ui())
    })
    .await
    .map_err(|e| format!("清理服务账号线程异常: {e}"))?
}

#[tauri::command]
async fn set_active_antigravity_account(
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
        sync_runtime_scripts(&guard)?;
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
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<AppState, String> {
        if should_reload {
            singbox.start_or_reload(&snapshot)?;
        } else {
            auto_reload_singbox_if_running(&singbox, &snapshot)?;
        }
        Ok(snapshot.redacted_for_ui())
    })
    .await
    .map_err(|e| format!("切换 Antigravity 账号线程异常: {e}"))?
}

#[tauri::command]
async fn launch_service_account_browser(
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
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || {
        if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
            singbox.start_or_reload(&snapshot)?;
        }
        open_service_account_browser(&acc, &node, url.as_deref())
    })
    .await
    .map_err(|e| format!("启动隔离浏览器线程异常: {e}"))?
}

#[tauri::command]
async fn terminate_service_account_browser(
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
    tokio::task::spawn_blocking(move || {
        let count = terminate_service_account_chrome(&acc)?;
        Ok(ActionFeedback {
            ok: true,
            message: format!("已安全结束「{}」的 {count} 个隔离 Chrome 窗口", acc.name),
            detail: Some("现在可以安全切换该账号的 IP 节点。".into()),
        })
    })
    .await
    .map_err(|e| format!("关闭隔离浏览器线程异常: {e}"))?
}

#[tauri::command]
async fn get_antigravity_clash_status(
    mgr: State<'_, ManagedState>,
) -> Result<AntigravityClashStatus, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || inspect_antigravity_clash_status(&snapshot))
        .await
        .map_err(|e| format!("读取 Antigravity Clash 状态线程异常: {e}"))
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
async fn adopt_existing_antigravity_setup(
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
        sync_runtime_scripts(&guard)?;
        (guard.clone(), outcome, before)
    };
    reconcile_ag_and_note(&mgr, &snapshot);
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<ActionFeedback, String> {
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
            singbox.start_or_reload(&snapshot)?;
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
    })
    .await
    .map_err(|e| format!("接管现有 Antigravity 配置线程异常: {e}"))?
}

#[tauri::command]
async fn apply_antigravity_clash_routing(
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
        sync_runtime_scripts(&guard)?;
        (guard.clone(), before)
    };
    reconcile_ag_and_note(&mgr, &snapshot);
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || {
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
            let _ = singbox.start_or_reload(&snapshot);
        }

        apply_ag_clash(&snapshot)
    })
    .await
    .map_err(|e| format!("写入 Antigravity Clash 分流线程异常: {e}"))?
}

#[tauri::command]
async fn disable_antigravity_clash_routing(
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.antigravity.clash_routing_enabled = false;
        save_state(&guard)?;
        guard.clone()
    };
    // Turning the toggle off restores the original programs at once.
    reconcile_ag_and_note(&mgr, &snapshot);
    tokio::task::spawn_blocking(remove_ag_clash)
        .await
        .map_err(|e| format!("移除 Antigravity Clash 分流线程异常: {e}"))?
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

    let singbox = Arc::clone(&mgr.singbox);
    let node_id_pre = node_id.clone();
    let label_pre = label.clone();
    let pre_res = tokio::task::spawn_blocking(move || -> Result<Option<ActionFeedback>, String> {
        if detour_enabled && is_proxy_proto && !is_port_listening(detour_port) {
            let msg = format!(
                "未检测到本地 Clash 跳板端口 {detour_host}:{detour_port}，请先启动 Clash 后再测。"
            );
            singbox.record_node_live_probe(&node_id_pre, false, Some(msg.clone()));
            return Err(msg);
        }

        if detour_enabled {
            let cd = inspect_clash_detour_health();
            if cd.checked && !cd.ok {
                singbox.record_node_live_probe(&node_id_pre, false, cd.detail.clone());
                return Ok(Some(ActionFeedback {
                    ok: false,
                    message: format!("{label_pre} 无法连通：Clash 跳板当前节点异常"),
                    detail: cd.detail,
                }));
            }
        }

        let mut synced_just_now = false;
        if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
            singbox.start_or_reload(&snapshot)?;
            synced_just_now = true;
        }

        if !crate::singbox::hub_owns_port(port) {
            return Err(format!(
                "本地端口 127.0.0.1:{port} 未由本软件内置 sing-box 独占监听，已取消测试。"
            ));
        }
        Ok(synced_just_now.then(|| ActionFeedback {
            ok: true,
            message: String::new(),
            detail: None,
        }))
    })
    .await
    .map_err(|e| format!("准备网关测试线程异常: {e}"))??;

    let synced_just_now = match pre_res {
        Some(fb) if !fb.ok => return Ok(fb),
        Some(_) => true,
        None => false,
    };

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
async fn get_hardware_slots_overview(
    mgr: State<'_, ManagedState>,
) -> Result<HardwareSlotsOverview, String> {
    let snapshot = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.clone()
    };
    tokio::task::spawn_blocking(move || inspect_hardware_slots_overview(&snapshot))
        .await
        .map_err(|e| format!("读取硬件隔离槽总览线程异常: {e}"))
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
    let mode = DownloadNetworkMode::parse(download_mode.as_deref());
    let px = download_proxy.as_deref();
    let emit_app = app.clone();
    let sink = move |prog: crate::models::HardwareSlotDownloadProgress| {
        let _ = emit_app.emit("hardware-slot-download-progress", prog);
    };
    match component.trim() {
        "docker" => install_docker_desktop(&snapshot, mode, px, Some(&sink)).await,
        "start_docker" => start_docker_desktop().await,
        "singbox_linux" => download_linux_singbox(&snapshot, mode, px, Some(&sink)).await,
        "magpie_linux" => download_linux_magpie(&snapshot, mode, px, Some(&sink)).await,
        "claude_linux" => download_linux_claude(&snapshot, Some(&sink)).await,
        "images" => build_slot_images(&snapshot, mode, px, Some(&sink)).await,
        "all" => prepare_all_slot_components(&snapshot, mode, px, Some(&sink)).await,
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
        let singbox = Arc::clone(&mgr.singbox);
        let slot_name = slot.name.clone();
        tokio::task::spawn_blocking(move || {
            stop_hardware_slot_containers(&slot);
            unregister_slot_from_host_magpie(&slot, &snapshot.hardware_slots);
            if magpie_config_dir().join("providers.json").is_file() {
                let _ = sync_magpie_providers_proxies(&snapshot);
            }
            let _ = auto_reload_singbox_if_running(&singbox, &snapshot);
        })
        .await
        .map_err(|e| format!("降级硬件隔离槽线程异常: {e}"))?;

        return Ok(ActionFeedback {
            ok: true,
            message: format!("已将「{}」一键降级回本机模式", slot_name),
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
async fn downgrade_all_hardware_slots(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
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

    let singbox = Arc::clone(&mgr.singbox);
    let count = downgraded.len();
    tokio::task::spawn_blocking(move || {
        // Stop all slot containers concurrently — avoids O(N) sequential docker rm latency.
        if downgraded.len() > 1 {
            std::thread::scope(|sc| {
                for s in &downgraded {
                    sc.spawn(move || stop_hardware_slot_containers(s));
                }
            });
        } else if let Some(s) = downgraded.first() {
            stop_hardware_slot_containers(s);
        }
        for s in &downgraded {
            unregister_slot_from_host_magpie(s, &snapshot.hardware_slots);
        }
        if magpie_config_dir().join("providers.json").is_file() {
            let _ = sync_magpie_providers_proxies(&snapshot);
        }
        let _ = auto_reload_singbox_if_running(&singbox, &snapshot);
    })
    .await
    .map_err(|e| format!("批量降级硬件隔离槽线程异常: {e}"))?;

    Ok(ActionFeedback {
        ok: true,
        message: format!(
            "已将全部 {} 个活跃硬件隔离槽一键降级回本机模式",
            count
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
async fn delete_hardware_slot(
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

    tokio::task::spawn_blocking(move || {
        cleanup_deleted_hardware_slot(&removed);
        unregister_slot_from_host_magpie(&removed, &snapshot.hardware_slots);
        snapshot.redacted_for_ui()
    })
    .await
    .map_err(|e| format!("删除硬件隔离槽线程异常: {e}"))
}

#[tauri::command]
async fn start_hardware_slot_signin(
    slot_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<HardwareSlotSigninSessionInfo, String> {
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
    tokio::task::spawn_blocking(move || start_hardware_slot_signin_session(&slot, &node_name))
        .await
        .map_err(|e| format!("启动槽内登录会话线程异常: {e}"))?
}

#[tauri::command]
async fn submit_hardware_slot_signin(
    slot_id: String,
    callback_input: String,
) -> Result<ActionFeedback, String> {
    tokio::task::spawn_blocking(move || submit_hardware_slot_signin_code(&slot_id, &callback_input))
        .await
        .map_err(|e| format!("提交 OAuth 回调线程异常: {e}"))?
}

#[tauri::command]
async fn cancel_hardware_slot_signin(slot_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || cancel_hardware_slot_signin_session(&slot_id))
        .await
        .map_err(|e| format!("取消登录会话线程异常: {e}"))?;
    Ok(())
}

#[tauri::command]
async fn launch_hardware_slot_signin(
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
    tokio::task::spawn_blocking(move || launch_hardware_slot_signin_terminal(&slot, &node_name))
        .await
        .map_err(|e| format!("打开槽内登录终端线程异常: {e}"))?
}

#[tauri::command]
async fn open_hardware_slot_browser(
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
        .unwrap_or("https://claude.ai")
        .to_string();
    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || open_hw_slot_browser(&slot, &node, &singbox, &target))
        .await
        .map_err(|e| format!("打开硬件槽隔离浏览器线程异常: {e}"))?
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
async fn sync_hardware_slot_magpie(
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
    tokio::task::spawn_blocking(move || {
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
    })
    .await
    .map_err(|e| format!("同步宿主机 Magpie 线程异常: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Capture App Management TCC permission state at process launch so we know if a newly granted
    // permission in System Settings still requires quitting & reopening Isola to take effect.
    let _ = init_app_management_launch_snapshot();

    // Only sync runtime scripts if state loaded cleanly (prevents corrupted state.json from wiping profiles!)
    // Defer sync_runtime_scripts into the background setup thread so the window paints immediately.
    let (initial_state, state_loaded_cleanly) = match load_state() {
        Ok(st) => (st, true),
        Err(err) => {
            eprintln!("[Isola] 读取 state.json 失败，已保留现有 runtime 配置: {err}");
            (crate::storage::default_state(), false)
        }
    };

    let managed = ManagedState {
        app_state: Mutex::new(initial_state),
        state_loaded_cleanly,
        singbox: Arc::new(SingboxManager::default()),
        traffic: Arc::new(TrafficTracker::load_or_default()),
        embedded_viewer: Mutex::new(EmbeddedViewerSession::default()),
        last_magpie_guard_run: Mutex::new(None),
        last_maintenance_warnings: Mutex::new(Vec::new()),
        watchdog_alert: Mutex::new(None),
        monitor_wake: Arc::new((Mutex::new(false), Condvar::new())),
        monitor_last_notified: Mutex::new(HashMap::new()),
        last_clash_auto_failover: Mutex::new(None),
        pending_notification_target: Mutex::new(None),
        tray_status_item: Mutex::new(None),
        main_window_revealed: AtomicBool::new(false),
    };

    tauri::Builder::default()
        .manage(managed)
        .menu(build_app_menu)
        .on_menu_event(|app_handle, event| {
            if event.id.as_ref() == MENU_HIDE_KEEP_ID {
                hide_all_windows(app_handle);
            }
        })
        .setup(move |app| {
            // Register native macOS UNUserNotificationCenter delegate during applicationDidFinishLaunching
            // so notifications come from Isola (not Script Editor) and clicking routes directly to the detail view.
            macos_notifications::init(app.handle().clone());

            // Failsafe reveal: main window starts hidden to prevent native white flash while WebView boots.
            // Frontend calls `reveal_main_window` right after first painted frame (~80-180ms); this
            // guarantees the window is always shown within 500ms even on slow cold starts.
            {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(500));
                    let mgr = handle.state::<ManagedState>();
                    if !mgr.main_window_revealed.swap(true, Ordering::AcqRel) {
                        show_and_focus_main_window(&handle);
                    }
                });
            }
            // Background runtime script sync + automatic maintenance (never block main thread on startup).
            if let Some(st) = app.state::<ManagedState>().app_state.lock().ok().map(|g| g.clone()) {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    if state_loaded_cleanly {
                        let _ = sync_runtime_scripts(&st);
                    }
                    let mut warnings = run_automatic_maintenance(&st, true);
                    if state_loaded_cleanly {
                        warnings.extend(crate::ag_guard::reconcile(&st));
                    }
                    // Add, don't replace: the watchdog may already have recorded what it killed.
                    if let Ok(mut last) = handle.state::<ManagedState>().last_maintenance_warnings.lock() {
                        for w in warnings {
                            if !last.contains(&w) {
                                last.push(w);
                            }
                        }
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
            // 24/7 Per-Node / Per-IP / Hardware-Slot Traffic Collector (1s loopback poll, zero proxy latency):
            {
                let handle = app.handle().clone();
                let traffic = Arc::clone(&app.state::<ManagedState>().traffic);
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    let client = build_loopback_stats_client();
                    let mut interval = tokio::time::interval(Duration::from_secs(1));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        interval.tick().await;
                        let snapshot = {
                            let mgr = handle.state::<ManagedState>();
                            mgr.app_state.lock().ok().map(|g| g.clone())
                        };
                        let Some(st) = snapshot else { continue };
                        let (changed, view) = traffic.poll_once(&client, &st).await;
                        if changed {
                            let _ = handle.emit("traffic-updated", &view);
                        }
                    }
                });
            }
            // If LaunchAgent plist exists & system allows it, ensure LaunchAgent + sing-box are online
            // on a background thread so `.setup()` never blocks the UI thread or delays first paint.
            {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    let plist_exists = crate::singbox::launch_agent_plist_path().is_file();
                    if plist_exists && !crate::singbox::is_launch_agent_disabled_by_system() {
                        let mgr = handle.state::<ManagedState>();
                        let snapshot = mgr.app_state.lock().ok().map(|g| g.clone());
                        if let Some(st) = snapshot {
                            let eng = mgr.singbox.status(&st);
                            if !eng.autostart_loaded || !eng.running || !eng.config_in_sync {
                                if let Ok(updated) = mgr.singbox.start_or_reload(&st) {
                                    update_tray_health_indicator(&handle, &updated);
                                    let _ = handle.emit("proxy-health-updated", &updated);
                                }
                            }
                        }
                    }
                });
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
                        let handle = app_handle.clone();
                        std::thread::spawn(move || {
                            let mgr = handle.state::<ManagedState>();
                            let snapshot = mgr.app_state.lock().ok().map(|g| g.clone());
                            if let Some(st) = snapshot {
                                let _ = mgr.singbox.start_or_reload(&st);
                                mgr.wake_health_monitor();
                            }
                        });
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
            get_startup_permissions,
            reveal_main_window,
            take_pending_notification_target,
            get_preflight,
            get_engine_status,
            get_guard_health,
            get_traffic_snapshot,
            reset_traffic_stats,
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
            start_hardware_slot_signin,
            submit_hardware_slot_signin,
            cancel_hardware_slot_signin,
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
                // Last window gone: keep running hidden (watchdog stays alive). Cmd+Q never gets here
                // (it is our own menu item, see build_app_menu). Programmatic exits (restart,
                // code Some) are not affected.
                api.prevent_exit();
                hide_all_windows(app_handle);
            }
            tauri::RunEvent::Exit => {
                let mgr = app_handle.state::<ManagedState>();
                mgr.traffic.flush_now();
                // Leave main sing-box running independently even after GUI exits
                mgr.singbox.cleanup_inspector_only();
                cleanup_all_hardware_slot_signin_sessions();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_relaunch_resolves_bundle_and_omits_background_flag() {
        let exe = Path::new("/Applications/Isola.app/Contents/MacOS/claude-proxy-hub");
        let bundle = resolve_macos_app_bundle_root(exe).expect("should resolve .app root");
        assert_eq!(bundle, PathBuf::from("/Applications/Isola.app"));

        let dev_exe = Path::new("/Users/test/claude-hub/src-tauri/target/debug/claude-proxy-hub");
        assert!(resolve_macos_app_bundle_root(dev_exe).is_none());

        // Must use `-n` (new instance) and NEVER pass `-g` / `--background`, while stripping `-psn_*`.
        let args = build_macos_relaunch_open_args(
            &bundle,
            &[
                OsString::from("-psn_0_123456"),
                OsString::from("--custom-flag"),
            ],
        );
        assert_eq!(
            args,
            vec![
                OsString::from("-n"),
                OsString::from("/Applications/Isola.app"),
                OsString::from("--args"),
                OsString::from("--custom-flag"),
            ]
        );
        assert!(!args.iter().any(|a| a == "-g" || a == "--background"));

        // When only `-psn_*` is present, omit dangling `--args`.
        let clean_args =
            build_macos_relaunch_open_args(&bundle, &[OsString::from("-psn_0_999999")]);
        assert_eq!(
            clean_args,
            vec![
                OsString::from("-n"),
                OsString::from("/Applications/Isola.app"),
            ]
        );
    }

    #[test]
    fn notification_click_target_parses_and_falls_back_cleanly() {
        let orig = NotificationClickTarget {
            nonce: 0,
            tab: "nodes".into(),
            target_id: "node:abc-123".into(),
            kind: "clash_detour".into(),
            node_id: Some("abc-123".into()),
            port: Some(18080),
            clash_leaf: Some("Taiwan-07".into()),
            recommended_proxy: Some("Japan-02".into()),
        };
        let raw = serde_json::to_string(&orig).expect("serialize target");
        let parsed = macos_notifications::parse_click_target(&raw);
        assert_eq!(parsed, orig);

        let fallback = macos_notifications::parse_click_target("not-json");
        assert_eq!(fallback.tab, "nodes");
        assert_eq!(fallback.target_id, "clash-detour-alert");
        assert_eq!(fallback.kind, "generic");
    }

    #[test]
    fn health_notifications_coalesce_clash_detour_and_route_to_node_detail() {
        let mut map = HashMap::new();
        let t0 = Instant::now();
        let clash_down = crate::models::ClashDetourHealth {
            checked: true,
            ok: false,
            leaf_proxy: Some("Taiwan-07".into()),
            recommended_proxy: Some("Japan-02".into()),
            detail: Some("Clash 跳板当前节点「Taiwan-07」已离线".into()),
            ..Default::default()
        };

        let entries_down = vec![
            SweepNodeNotificationInput {
                node_id: "n1".into(),
                port: 18081,
                label: "住宅节点 A".into(),
                detour_enabled: true,
                ok: false,
                prev_ok: Some(true),
                latency_ms: None,
                detail: clash_down.detail.clone(),
                clash_detour_failed: true,
            },
            SweepNodeNotificationInput {
                node_id: "n2".into(),
                port: 18082,
                label: "住宅节点 B".into(),
                detour_enabled: true,
                ok: false,
                prev_ok: Some(true),
                latency_ms: None,
                detail: clash_down.detail.clone(),
                clash_detour_failed: true,
            },
        ];

        // Multi-node Clash outage coalesces into ONE native Isola notification pointing at Nodes detail
        let d1 = plan_health_notifications(t0, &mut map, &entries_down, Some(&clash_down));
        assert_eq!(d1.len(), 1);
        assert_eq!(d1[0].identifier, "isola-clash-detour");
        assert!(d1[0].title.contains("Taiwan-07"));
        assert!(d1[0].subtitle.contains("2 个通道"));
        assert_eq!(d1[0].target.tab, "nodes");
        assert_eq!(d1[0].target.target_id, "node:n1");
        assert_eq!(d1[0].target.kind, "clash_detour");
        assert!(d1[0].urgent);

        // Next sweep 30s later does NOT spam duplicate alerts
        let d2 = plan_health_notifications(
            t0 + Duration::from_secs(30),
            &mut map,
            &entries_down,
            Some(&clash_down),
        );
        assert!(d2.is_empty());

        // Clash recovers, n1 comes online, n2 still fails for upstream residential IP reason:
        // must emit ONE Clash recovery AND immediately notify n2's distinct per-node failure
        let entries_partial = vec![
            SweepNodeNotificationInput {
                node_id: "n1".into(),
                port: 18081,
                label: "住宅节点 A".into(),
                detour_enabled: true,
                ok: true,
                prev_ok: Some(false),
                latency_ms: Some(145),
                detail: None,
                clash_detour_failed: false,
            },
            SweepNodeNotificationInput {
                node_id: "n2".into(),
                port: 18082,
                label: "住宅节点 B".into(),
                detour_enabled: true,
                ok: false,
                prev_ok: Some(false),
                latency_ms: None,
                detail: Some("上游节点「住宅节点 B」心跳超时/断连".into()),
                clash_detour_failed: false,
            },
        ];
        let d3 = plan_health_notifications(
            t0 + Duration::from_secs(60),
            &mut map,
            &entries_partial,
            None,
        );
        assert_eq!(d3.len(), 2);
        assert_eq!(d3[0].identifier, "isola-clash-detour");
        assert_eq!(d3[0].target.kind, "node_recovered");
        assert!(!d3[0].urgent);
        assert_eq!(d3[1].identifier, "isola-node-n2");
        assert_eq!(d3[1].target.tab, "nodes");
        assert_eq!(d3[1].target.target_id, "node:n2");
        assert_eq!(d3[1].target.kind, "node_unhealthy");
        assert!(d3[1].urgent);
    }

    #[test]
    fn clash_auto_failover_cooldown_and_notification_payload() {
        let t0 = Instant::now();
        // First failure always attempts failover immediately
        assert!(should_attempt_clash_auto_failover(true, None, t0));
        assert!(should_attempt_clash_auto_failover(false, None, t0));

        // When Clash leaf itself is dead, cooldown is 15s (immediate recovery without tight-looping)
        assert!(!should_attempt_clash_auto_failover(
            true,
            Some(t0),
            t0 + Duration::from_secs(10)
        ));
        assert!(should_attempt_clash_auto_failover(
            true,
            Some(t0),
            t0 + Duration::from_secs(15)
        ));

        // When Clash leaf passed gstatic, cooldown is 60s to avoid flapping on a dead residential IP
        assert!(!should_attempt_clash_auto_failover(
            false,
            Some(t0),
            t0 + Duration::from_secs(30)
        ));
        assert!(should_attempt_clash_auto_failover(
            false,
            Some(t0),
            t0 + Duration::from_secs(60)
        ));

        let ev = ClashAutoSwitchEvent {
            group: "Proxies".into(),
            old_leaf: "TW-07".into(),
            new_proxy: "JP-01".into(),
            recovered_count: 2,
            node_id: "node-1".into(),
            port: 18081,
            label: "住宅节点 A".into(),
            latency_ms: Some(112),
        };
        let notif = build_clash_auto_switched_notification(&ev);
        assert_eq!(notif.identifier, "isola-clash-detour");
        assert!(notif.title.contains("JP-01"));
        assert!(notif.subtitle.contains("TW-07"));
        assert!(notif.subtitle.contains("2 个通道"));
        assert_eq!(notif.target.tab, "nodes");
        assert_eq!(notif.target.target_id, "node:node-1");
        assert_eq!(notif.target.kind, "clash_switched");
        assert!(!notif.urgent);
    }
}
