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

pub(crate) mod macos_notifications {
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

    pub(crate) fn init(app: AppHandle) {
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

pub(crate) fn build_clash_auto_switched_notification(ev: &ClashAutoSwitchEvent) -> HealthNotificationDispatch {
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
pub(crate) struct HealthNotificationDispatch {
    identifier: String,
    title: String,
    subtitle: String,
    body: String,
    target: NotificationClickTarget,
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
