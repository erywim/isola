//! Native macOS `UserNotifications.framework` bridge, health alert coalescing, and
//! Clash auto-failover notification helpers.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};

use crate::window_mgmt::show_and_focus_main_window;
use crate::ManagedState;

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

pub(crate) const CLASH_ALERT_CATEGORY: &str = "ISOLA_CLASH_ALERT";
pub(crate) const ACTION_SWITCH_CLASH_NODE: &str = "ISOLA_SWITCH_CLASH_NODE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationAuthStatus {
    NotAppBundle,
    NotDetermined,
    Denied,
    Authorized,
    Provisional,
    Unknown,
}

impl NotificationAuthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAppBundle => "not_app_bundle",
            Self::NotDetermined => "not_determined",
            Self::Denied => "denied",
            Self::Authorized => "authorized",
            Self::Provisional => "provisional",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_granted(self) -> bool {
        matches!(self, Self::Authorized | Self::Provisional)
    }

    fn from_code(code: i32) -> Self {
        match code {
            0 => Self::NotAppBundle,
            1 => Self::NotDetermined,
            2 => Self::Denied,
            3 => Self::Authorized,
            4 => Self::Provisional,
            _ => Self::Unknown,
        }
    }
}

pub(crate) mod macos_notifications {
    use super::*;
    use std::ffi::{c_char, CStr, CString};
    use std::process::Command;

    static NOTIFICATION_APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();
    static NOTIFICATION_CLICK_NONCE: AtomicU64 = AtomicU64::new(1);

    #[cfg(target_os = "macos")]
    extern "C" {
        fn isola_macos_notifications_init(
            callback: extern "C" fn(*const c_char, *const c_char),
        ) -> std::ffi::c_int;
        fn isola_macos_notifications_auth_status() -> std::ffi::c_int;
        fn isola_macos_notifications_request_auth() -> std::ffi::c_int;
        fn isola_macos_notifications_post(
            identifier: *const c_char,
            title: *const c_char,
            subtitle: *const c_char,
            body: *const c_char,
            payload_json: *const c_char,
            category_id: *const c_char,
            urgent: std::ffi::c_int,
        ) -> std::ffi::c_int;
        fn isola_macos_notifications_post_sync(
            identifier: *const c_char,
            title: *const c_char,
            subtitle: *const c_char,
            body: *const c_char,
            payload_json: *const c_char,
            category_id: *const c_char,
            urgent: std::ffi::c_int,
        ) -> std::ffi::c_int;
    }

    pub(crate) fn parse_click_target(raw_json: &str) -> NotificationClickTarget {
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

    fn execute_switch_clash_action(app: AppHandle, target: NotificationClickTarget) {
        std::thread::spawn(move || {
            let is_test = target.kind == "clash_test";
            let preferred = target
                .recommended_proxy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            // Try preferred recommended proxy if it differs from current leaf; otherwise probe live
            // and pick the fastest healthy alternative node in the active Clash selector group.
            let switch_result: Result<(String, String, Option<String>), String> = (|| {
                let current = crate::antigravity::inspect_clash_detour_health();
                if !current.clash_running {
                    return Err("未检测到运行中的 Clash Verge".to_string());
                }
                let current_leaf = current.leaf_proxy.clone().unwrap_or_default();
                let use_preferred = preferred.filter(|p| *p != current_leaf.as_str());
                if let Some(pref) = use_preferred {
                    if let Ok(fb) = crate::antigravity::switch_clash_detour_to_healthy_node(Some(pref)) {
                        return Ok((pref.to_string(), fb.message, fb.detail));
                    }
                }
                let (_cd, plan_opt) = crate::antigravity::prepare_clash_detour_failover(true);
                let plan = plan_opt.ok_or_else(|| {
                    "未找到可切换的 Clash 代理组，请在 Clash Verge 中检查节点".to_string()
                })?;
                let old_leaf = if plan.original_leaf.is_empty() {
                    plan.original_selection.clone()
                } else {
                    plan.original_leaf.clone()
                };
                for (cand, delay) in plan.candidates.iter().take(4) {
                    if cand == &old_leaf {
                        continue;
                    }
                    if let Ok(after) = crate::antigravity::select_clash_group_proxy(
                        &plan.selector_group,
                        cand,
                        Some(&old_leaf),
                    ) {
                        if after.ok {
                            let lat = delay
                                .filter(|&d| d > 0)
                                .map(|d| format!("（{d}ms）"))
                                .unwrap_or_default();
                            return Ok((
                                cand.clone(),
                                format!("已切换 Clash 节点至「{cand}」"),
                                Some(format!("{old_leaf} → {cand}{lat}")),
                            ));
                        }
                    }
                }
                Err("未找到可用的备用 Clash 节点，请检查 Clash 订阅或测速".to_string())
            })();

            match switch_result {
                Ok((new_proxy, msg, detail)) => {
                    if let Some(mgr) = app.try_state::<ManagedState>() {
                        if let Ok(snapshot) = mgr.app_state.lock().map(|g| g.clone()) {
                            mgr.singbox.mark_detour_nodes_recovered(&snapshot);
                            let eng = mgr.singbox.status(&snapshot);
                            let _ = app.emit("proxy-health-updated", &eng);
                        }
                        mgr.wake_health_monitor();
                    }
                    let _ = app.emit(
                        "clash-auto-switched",
                        &ClashAutoSwitchEvent {
                            group: "Clash".to_string(),
                            old_leaf: target.clash_leaf.unwrap_or_else(|| "原节点".to_string()),
                            new_proxy: new_proxy.clone(),
                            recovered_count: 1,
                            node_id: target.node_id.clone().unwrap_or_default(),
                            port: target.port.unwrap_or(0),
                            label: "Clash 跳板".to_string(),
                            latency_ms: None,
                        },
                    );
                    send_health_notification(&HealthNotificationDispatch {
                        identifier: "isola-clash-switch-result".to_string(),
                        title: if is_test {
                            format!("测试成功：已切换至「{new_proxy}」")
                        } else {
                            msg
                        },
                        subtitle: String::new(),
                        body: detail.unwrap_or_else(|| format!("当前已切换至「{new_proxy}」")),
                        target: NotificationClickTarget {
                            nonce: 0,
                            tab: "nodes".to_string(),
                            target_id: target
                                .node_id
                                .as_deref()
                                .map(|id| format!("node:{id}"))
                                .unwrap_or_else(|| "clash-detour-alert".to_string()),
                            kind: "clash_switched".to_string(),
                            node_id: target.node_id,
                            port: target.port,
                            clash_leaf: Some(new_proxy),
                            recommended_proxy: None,
                        },
                        category: None,
                        urgent: false,
                    });
                }
                Err(err) => {
                    if is_test {
                        send_health_notification(&HealthNotificationDispatch {
                            identifier: "isola-clash-switch-result".to_string(),
                            title: "测试操作已响应".to_string(),
                            subtitle: String::new(),
                            body: format!("{err}；真实故障时将一键切换可用节点"),
                            target: NotificationClickTarget {
                                nonce: 0,
                                tab: "preflight".to_string(),
                                target_id: String::new(),
                                kind: "generic".to_string(),
                                node_id: None,
                                port: None,
                                clash_leaf: None,
                                recommended_proxy: None,
                            },
                            category: None,
                            urgent: false,
                        });
                    } else {
                        send_health_notification(&HealthNotificationDispatch {
                            identifier: "isola-clash-switch-result".to_string(),
                            title: "更换 Clash 节点失败".to_string(),
                            subtitle: String::new(),
                            body: err,
                            target: NotificationClickTarget {
                                nonce: 0,
                                tab: "nodes".to_string(),
                                target_id: "clash-detour-alert".to_string(),
                                kind: "clash_detour".to_string(),
                                node_id: target.node_id,
                                port: target.port,
                                clash_leaf: target.clash_leaf,
                                recommended_proxy: None,
                            },
                            category: None,
                            urgent: true,
                        });
                        show_and_focus_main_window(&app);
                    }
                }
            }
        });
    }

    #[cfg(target_os = "macos")]
    extern "C" fn on_notification_action(action_ptr: *const c_char, payload_ptr: *const c_char) {
        let action_id = if action_ptr.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(action_ptr) }
                .to_string_lossy()
                .into_owned()
        };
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
            if action_id == ACTION_SWITCH_CLASH_NODE {
                execute_switch_clash_action(app.clone(), target);
                return;
            }
            if let Some(mgr) = app.try_state::<ManagedState>() {
                if let Ok(mut pending) = mgr.pending_notification_target.lock() {
                    *pending = Some(target.clone());
                }
            }
            show_and_focus_main_window(app);
            let _ = app.emit("notification-clicked", &target);
        }));
    }

    pub(crate) fn init(app: AppHandle) {
        let _ = NOTIFICATION_APP_HANDLE.set(app);
        #[cfg(target_os = "macos")]
        {
            let ready = unsafe { isola_macos_notifications_init(on_notification_action) };
            if ready == 0 {
                eprintln!(
                    "[Isola] 当前为非 .app 打包运行环境，已跳过 UNUserNotificationCenter 原生通知注册"
                );
            }
        }
    }

    pub fn auth_status() -> NotificationAuthStatus {
        #[cfg(target_os = "macos")]
        {
            NotificationAuthStatus::from_code(unsafe { isola_macos_notifications_auth_status() })
        }
        #[cfg(not(target_os = "macos"))]
        {
            NotificationAuthStatus::Unknown
        }
    }

    pub fn open_settings() -> Result<crate::models::ActionFeedback, String> {
        #[cfg(target_os = "macos")]
        {
            let deep_link = format!(
                "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id={}",
                crate::guard_spec::APP_BUNDLE_ID
            );
            let opened = Command::new("/usr/bin/open")
                .arg(&deep_link)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !opened {
                let _ = Command::new("/usr/bin/open")
                    .arg("x-apple.systempreferences:com.apple.Notifications-Settings.extension")
                    .spawn();
            }
        }
        Ok(crate::models::ActionFeedback {
            ok: true,
            message: "已打开 Isola 通知设置".into(),
            detail: Some("请开启「允许通知」（建议横幅或提醒样式）".into()),
        })
    }

    pub fn request_auth_or_open_settings() -> Result<crate::models::ActionFeedback, String> {
        #[cfg(target_os = "macos")]
        {
            let before = auth_status();
            match before {
                NotificationAuthStatus::Authorized | NotificationAuthStatus::Provisional => {
                    return Ok(crate::models::ActionFeedback {
                        ok: true,
                        message: "系统通知权限已开启".into(),
                        detail: None,
                    });
                }
                NotificationAuthStatus::NotAppBundle => {
                    return Ok(crate::models::ActionFeedback {
                        ok: false,
                        message: "开发模式不支持原生通知权限".into(),
                        detail: Some("请使用打包后的 Isola.app 测试系统弹窗".into()),
                    });
                }
                NotificationAuthStatus::Denied => {
                    return open_settings();
                }
                NotificationAuthStatus::NotDetermined | NotificationAuthStatus::Unknown => {
                    let after = NotificationAuthStatus::from_code(unsafe {
                        isola_macos_notifications_request_auth()
                    });
                    if after.is_granted() {
                        return Ok(crate::models::ActionFeedback {
                            ok: true,
                            message: "已获取系统通知权限".into(),
                            detail: None,
                        });
                    }
                    let _ = open_settings();
                    return Ok(crate::models::ActionFeedback {
                        ok: false,
                        message: "尚未允许系统通知，已打开系统设置".into(),
                        detail: Some("请在通知列表中开启 Isola".into()),
                    });
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(crate::models::ActionFeedback {
                ok: false,
                message: "当前平台不支持 macOS 原生通知".into(),
                detail: None,
            })
        }
    }

    pub fn send_test_clash_notification() -> Result<crate::models::ActionFeedback, String> {
        let clash = crate::antigravity::inspect_clash_detour_health();
        let leaf = clash.leaf_proxy.as_deref().unwrap_or("当前节点");
        let rec = clash.recommended_proxy.clone();
        let dispatch = build_test_clash_notification(leaf, rec);

        #[cfg(target_os = "macos")]
        {
            let payload_json =
                serde_json::to_string(&dispatch.target).unwrap_or_else(|_| "{}".to_string());
            let c_id = CString::new(dispatch.identifier.as_str()).map_err(|e| e.to_string())?;
            let c_title = CString::new(dispatch.title.as_str()).map_err(|e| e.to_string())?;
            let c_subtitle = CString::new(dispatch.subtitle.as_str()).map_err(|e| e.to_string())?;
            let c_body = CString::new(dispatch.body.as_str()).map_err(|e| e.to_string())?;
            let c_payload = CString::new(payload_json.as_str()).map_err(|e| e.to_string())?;
            let c_cat = CString::new(dispatch.category.as_deref().unwrap_or(""))
                .map_err(|e| e.to_string())?;
            let code = unsafe {
                isola_macos_notifications_post_sync(
                    c_id.as_ptr(),
                    c_title.as_ptr(),
                    c_subtitle.as_ptr(),
                    c_body.as_ptr(),
                    c_payload.as_ptr(),
                    c_cat.as_ptr(),
                    1,
                )
            };
            match code {
                1 => Ok(crate::models::ActionFeedback {
                    ok: true,
                    message: "已弹出测试通知".into(),
                    detail: Some("可在弹窗中点击「一键更换节点」测试操作".into()),
                }),
                0 => Ok(crate::models::ActionFeedback {
                    ok: false,
                    message: "开发模式无法弹出原生通知".into(),
                    detail: Some("请运行打包后的 Isola.app 后再点击测试".into()),
                }),
                -2 => {
                    let _ = open_settings();
                    Ok(crate::models::ActionFeedback {
                        ok: false,
                        message: "系统通知权限未开启".into(),
                        detail: Some("已打开系统设置，请允许 Isola 发送通知后重试".into()),
                    })
                }
                _ => Err("发送系统测试通知失败".into()),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = dispatch;
            Ok(crate::models::ActionFeedback {
                ok: false,
                message: "当前平台不支持 macOS 原生通知".into(),
                detail: None,
            })
        }
    }

    pub(crate) fn send_health_notification(dispatch: &HealthNotificationDispatch) {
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
            let Ok(c_cat) = CString::new(dispatch.category.as_deref().unwrap_or("")) else {
                return;
            };
            let posted = unsafe {
                isola_macos_notifications_post(
                    c_id.as_ptr(),
                    c_title.as_ptr(),
                    c_subtitle.as_ptr(),
                    c_body.as_ptr(),
                    c_payload.as_ptr(),
                    c_cat.as_ptr(),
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

pub(crate) const CLASH_DETOUR_NOTIFY_KEY: &str = "__clash_detour__";
const NOTIFY_REMIND_INTERVAL: Duration = Duration::from_secs(600);
const CLASH_FAILOVER_COOLDOWN_WHEN_DEAD: Duration = Duration::from_secs(15);
const CLASH_FAILOVER_COOLDOWN_WHEN_ALIVE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClashAutoSwitchEvent {
    pub(crate) group: String,
    pub(crate) old_leaf: String,
    pub(crate) new_proxy: String,
    pub(crate) recovered_count: usize,
    pub(crate) node_id: String,
    pub(crate) port: u16,
    pub(crate) label: String,
    pub(crate) latency_ms: Option<u64>,
}

pub(crate) fn should_attempt_clash_auto_failover(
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

pub(crate) fn build_test_clash_notification(
    leaf: &str,
    recommended_proxy: Option<String>,
) -> HealthNotificationDispatch {
    let body = match recommended_proxy.as_deref().filter(|s| !s.is_empty()) {
        Some(rec) => format!("当前节点「{leaf}」测试告警，可点「一键更换节点」切换至「{rec}」"),
        None => format!("当前节点「{leaf}」测试告警，可在弹窗中直接点「一键更换节点」"),
    };
    HealthNotificationDispatch {
        identifier: format!("isola-clash-test-{}", chrono::Utc::now().timestamp_millis()),
        title: "Clash 节点巡检异常（测试）".to_string(),
        subtitle: "系统通知权限正常".to_string(),
        body,
        target: NotificationClickTarget {
            nonce: 0,
            tab: "nodes".to_string(),
            target_id: "clash-detour-alert".to_string(),
            kind: "clash_test".to_string(),
            node_id: None,
            port: None,
            clash_leaf: Some(leaf.to_string()),
            recommended_proxy,
        },
        category: Some(CLASH_ALERT_CATEGORY.to_string()),
        urgent: true,
    }
}

pub(crate) fn build_clash_auto_switched_notification(ev: &ClashAutoSwitchEvent) -> HealthNotificationDispatch {
    let subtitle = if ev.recovered_count == 0 {
        format!(
            "原节点「{}」已离线 · 已自动切离，上游通道待恢复",
            ev.old_leaf
        )
    } else if ev.recovered_count == 1 {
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
            "代理组 {}：{} → {}{}，点击查看或一键更换节点",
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
        category: Some(CLASH_ALERT_CATEGORY.to_string()),
        urgent: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HealthNotificationDispatch {
    identifier: String,
    title: String,
    subtitle: String,
    body: String,
    target: NotificationClickTarget,
    category: Option<String>,
    urgent: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SweepNodeNotificationInput {
    pub(crate) node_id: String,
    pub(crate) port: u16,
    pub(crate) label: String,
    pub(crate) detour_enabled: bool,
    pub(crate) ok: bool,
    pub(crate) prev_ok: Option<bool>,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) detail: Option<String>,
    pub(crate) clash_detour_failed: bool,
}

pub(crate) fn plan_health_notifications(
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
            let body = match recommended {
                Some(rec) => format!("可点「一键更换节点」切换至「{rec}」"),
                None => first.detail.clone().unwrap_or_else(|| {
                    "Clash 跳板离线，可点「一键更换节点」切换可用节点".to_string()
                }),
            };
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
                category: Some(CLASH_ALERT_CATEGORY.to_string()),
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
                category: None,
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
                category: None,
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
                category: e.detour_enabled.then(|| CLASH_ALERT_CATEGORY.to_string()),
                urgent: true,
            });
        }
    }

    dispatches
}

/// Edge-triggered + cooldown-throttled notifications for required local middlewares
/// (`clash`, `magpie`, `docker`), evaluated by the 5-second background watchdog.
pub(crate) fn plan_middleware_notifications(
    now: Instant,
    n_map: &mut HashMap<String, MonitorNotifyRecord>,
    items: &[crate::models::MiddlewareHealthItem],
) -> Vec<HealthNotificationDispatch> {
    let mut dispatches = Vec::new();
    for item in items {
        let key = format!("__middleware_{}__", item.id);
        if !item.needed {
            // Silently clear stale down state when the user no longer depends on this middleware.
            if n_map.get(&key).is_some_and(|r| !r.ok) {
                n_map.insert(
                    key,
                    MonitorNotifyRecord {
                        ok: true,
                        sent_at: now,
                        clash_detour: false,
                    },
                );
            }
            continue;
        }

        if item.running {
            match n_map.get(&key).copied() {
                None => {
                    n_map.insert(
                        key,
                        MonitorNotifyRecord {
                            ok: true,
                            sent_at: now,
                            clash_detour: false,
                        },
                    );
                }
                Some(prev) if !prev.ok => {
                    n_map.insert(
                        key,
                        MonitorNotifyRecord {
                            ok: true,
                            sent_at: now,
                            clash_detour: false,
                        },
                    );
                    let port_note = item
                        .expected_port
                        .map(|p| format!("（端口 {p} 已就绪）"))
                        .unwrap_or_default();
                    dispatches.push(HealthNotificationDispatch {
                        identifier: format!("isola-middleware-{}", item.id),
                        title: format!("{} 已恢复运行", item.name),
                        subtitle: format!("依赖链路已恢复{port_note}"),
                        body: item.summary.clone(),
                        target: NotificationClickTarget {
                            nonce: 0,
                            tab: item.target_tab.clone(),
                            target_id: format!("middleware-alert-{}", item.id),
                            kind: "middleware_recovered".to_string(),
                            node_id: None,
                            port: item.expected_port,
                            clash_leaf: None,
                            recommended_proxy: None,
                        },
                        category: None,
                        urgent: false,
                    });
                }
                Some(_) => {}
            }
            continue;
        }

        // Middleware is needed and NOT running.
        let should_notify = match n_map.get(&key).copied() {
            None => true,
            Some(prev) => prev.ok || now.duration_since(prev.sent_at) >= NOTIFY_REMIND_INTERVAL,
        };
        if !should_notify {
            continue;
        }
        n_map.insert(
            key,
            MonitorNotifyRecord {
                ok: false,
                sent_at: now,
                clash_detour: item.id == "clash",
            },
        );
        // Prevent the 30s detour sweep from firing a duplicate Clash notification right behind us.
        if item.id == "clash" && item.strict_required {
            n_map.insert(
                CLASH_DETOUR_NOTIFY_KEY.to_string(),
                MonitorNotifyRecord {
                    ok: false,
                    sent_at: now,
                    clash_detour: true,
                },
            );
        }

        let port_mismatch = matches!(
            (item.detected_port, item.expected_port),
            (Some(dp), Some(ep)) if dp != ep
        );
        let title = if item.id == "clash" {
            if port_mismatch {
                "Clash 端口不匹配".to_string()
            } else if item.strict_required {
                "当前需要开启 Clash".to_string()
            } else {
                "日常分流建议开启 Clash".to_string()
            }
        } else {
            format!("{} 未运行", item.name)
        };
        let subtitle = match item.expected_port {
            Some(p) => format!("未检测到本地端口 127.0.0.1:{p} · 点击打开 Isola 一键启动"),
            None => "点击打开 Isola 查看并一键启动".to_string(),
        };
        dispatches.push(HealthNotificationDispatch {
            identifier: format!("isola-middleware-{}", item.id),
            title,
            subtitle,
            body: item.summary.clone(),
            target: NotificationClickTarget {
                nonce: 0,
                tab: item.target_tab.clone(),
                target_id: format!("middleware-alert-{}", item.id),
                kind: "middleware_down".to_string(),
                node_id: None,
                port: item.expected_port,
                clash_leaf: None,
                recommended_proxy: None,
            },
            category: None,
            urgent: item.strict_required,
        });
    }
    dispatches
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn middleware_notifications_fire_on_edges_respect_cooldown_and_recover() {
        let mut map = HashMap::new();
        let t0 = Instant::now();
        let down = vec![crate::models::MiddlewareHealthItem {
            id: "clash".into(),
            name: "Clash Verge".into(),
            needed: true,
            strict_required: true,
            running: false,
            expected_port: Some(7897),
            detected_port: None,
            app_name: Some("Clash Verge".into()),
            can_launch: true,
            dismissible: false,
            target_tab: "nodes".into(),
            summary: "需要开启 Clash".into(),
        }];

        // 1. First detection when down -> emits 1 urgent notification
        let d1 = plan_middleware_notifications(t0, &mut map, &down);
        assert_eq!(d1.len(), 1);
        assert_eq!(d1[0].title, "当前需要开启 Clash");
        assert!(d1[0].urgent);

        // 2. 5 seconds later still down -> throttled (no spam)
        let d2 = plan_middleware_notifications(t0 + Duration::from_secs(5), &mut map, &down);
        assert!(d2.is_empty());

        // 3. After cooldown (600s) still down -> reminds once
        let d3 = plan_middleware_notifications(t0 + Duration::from_secs(601), &mut map, &down);
        assert_eq!(d3.len(), 1);

        // 4. Middleware starts up -> emits 1 recovery notification
        let mut up = down.clone();
        up[0].running = true;
        let d4 = plan_middleware_notifications(t0 + Duration::from_secs(610), &mut map, &up);
        assert_eq!(d4.len(), 1);
        assert!(d4[0].title.contains("已恢复运行"));
        assert!(!d4[0].urgent);

        // 5. Subsequent healthy ticks -> zero notifications
        let d5 = plan_middleware_notifications(t0 + Duration::from_secs(615), &mut map, &up);
        assert!(d5.is_empty());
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
        assert_eq!(d1[0].category.as_deref(), Some(CLASH_ALERT_CATEGORY));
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
        assert_eq!(notif.category.as_deref(), Some(CLASH_ALERT_CATEGORY));
        assert!(!notif.urgent);

        // When Clash switched off a dead node while upstream residential proxy is still failing
        // (recovered_count == 0), notification must NOT falsely claim channels recovered.
        let ev_clash_only = ClashAutoSwitchEvent {
            recovered_count: 0,
            ..ev
        };
        let notif_clash_only = build_clash_auto_switched_notification(&ev_clash_only);
        assert!(notif_clash_only.title.contains("JP-01"));
        assert!(notif_clash_only.subtitle.contains("已自动切离"));
        assert!(!notif_clash_only.subtitle.contains("已恢复"));

        let test_notif = build_test_clash_notification("TW-07", Some("JP-01".into()));
        assert_eq!(test_notif.target.kind, "clash_test");
        assert_eq!(test_notif.category.as_deref(), Some(CLASH_ALERT_CATEGORY));
        assert!(test_notif.body.contains("一键更换节点"));
        assert!(test_notif.urgent);
    }
}
