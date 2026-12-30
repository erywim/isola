pub mod accounts;
pub mod ag_guard;
pub mod antigravity;
pub mod commands;
pub mod guard_spec;
pub mod hardware_slots;
pub mod installer;
pub mod ip_checkers;
pub mod magpie_bridge;
pub mod models;
pub mod notifications;
pub mod parser;
pub mod singbox;
pub mod split_relay;
pub mod storage;
pub mod sys_fast;
pub mod traffic;
pub mod updater;
pub mod window_mgmt;

use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State,
};

use crate::accounts::{sync_runtime_scripts, terminate_account_processes};
use crate::antigravity::{
    inspect_clash_detour_health, prepare_clash_detour_failover, probe_clash_detour_live,
    select_clash_group_proxy, terminate_service_account_chrome,
};
use crate::hardware_slots::cleanup_all_hardware_slot_signin_sessions;
use crate::installer::{
    init_app_management_launch_snapshot, run_automatic_maintenance, run_preflight,
};
use crate::magpie_bridge::{
    magpie_config_dir, sync_magpie_providers_proxies, terminate_magpie_binding_processes,
};
use crate::models::{AccountKind, AppState, EngineStatus, PreflightReport, StartupPermissions};
use crate::notifications::{
    build_clash_auto_switched_notification, macos_notifications, plan_health_notifications,
    plan_middleware_notifications, should_attempt_clash_auto_failover, ClashAutoSwitchEvent,
    MonitorNotifyRecord, NotificationClickTarget, SweepNodeNotificationInput,
    CLASH_DETOUR_NOTIFY_KEY,
};
use crate::singbox::{
    auto_resolve_port_conflicts, parse_recent_outbound_errors, read_log_tail,
    run_fast_failover_probe_via_port_async, run_lightweight_heartbeat_via_port_async,
    summarize_singbox_outbound_error, SingboxManager, LIVE_MONITOR_FAST_RETRY_SECS,
    LIVE_MONITOR_INTERVAL_SECS,
};
use crate::storage::{is_port_listening, load_state, save_state};
use crate::traffic::{
    build_loopback_stats_client, TrafficResetScope, TrafficSnapshot, TrafficTracker,
};
use crate::window_mgmt::{
    build_app_menu, hide_all_windows, is_keep_app_in_background, restart_app_inner,
    show_and_focus_main_window, watchdog_tick, MENU_QUIT_ID,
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
    /// Single-flight lock preventing concurrent background + manual sweeps from overlapping.
    pub monitor_sweep_lock: Mutex<()>,
    /// Per-node / Clash-detour last desktop notification state to prevent notification spam.
    pub monitor_last_notified: Mutex<HashMap<String, MonitorNotifyRecord>>,
    /// Timestamp of the last automatic Clash detour failover attempt (anti-flapping cooldown).
    pub last_clash_auto_failover: Mutex<Option<Instant>>,
    /// Candidates that recently failed residential retest during Clash failover (5-min cooldown
    /// so subsequent failover cycles rotate across fresh regions/nodes instead of looping on the same 3).
    pub recent_failed_clash_candidates: Mutex<HashMap<String, Instant>>,
    /// Pending click target from a native macOS notification (for cold-launch or pre-mount clicks).
    pub pending_notification_target: Mutex<Option<NotificationClickTarget>>,
    /// Live health summary line inside the macOS menu bar tray menu.
    pub tray_status_item: Mutex<Option<MenuItem<tauri::Wry>>>,
    /// Set during in-app restart or atomic update so `RunEvent::Exit` leaves sing-box running across relaunch.
    pub is_restarting: AtomicBool,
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

pub(crate) fn update_tray_health_indicator(app: &AppHandle, eng: &EngineStatus) {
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
    let missing_strict_mw: Vec<&crate::models::MiddlewareHealthItem> = eng
        .middleware_statuses
        .iter()
        .filter(|m| m.needed && m.strict_required && !m.running)
        .collect();
    let missing_soft_mw: Vec<&crate::models::MiddlewareHealthItem> = eng
        .middleware_statuses
        .iter()
        .filter(|m| m.needed && !m.strict_required && !m.running)
        .collect();

    let (tooltip, menu_label) = if !missing_strict_mw.is_empty() {
        let names = missing_strict_mw
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>()
            .join(" / ");
        (
            format!("Isola · ⚠️ {names} 未运行"),
            format!("⚠️ 需要开启：{names}"),
        )
    } else if !eng.running {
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
    } else if !missing_soft_mw.is_empty() {
        let names = missing_soft_mw
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>()
            .join(" / ");
        (
            format!("Isola · 建议开启 {names}（日常分流）"),
            format!("◐ 建议开启 {names}（GitHub/pnpm 分流）"),
        )
    } else if total == 0 {
        (
            "Isola · 引擎待命（0 端口）".to_string(),
            "● 实时监控中 · 暂无活跃端口".to_string(),
        )
    } else if eng
        .active_ports
        .iter()
        .all(|p| p.health == "healthy" || p.health == "standby")
    {
        let online_count = eng
            .active_ports
            .iter()
            .filter(|p| p.health == "healthy")
            .count();
        if online_count == 0 {
            (
                format!("Isola · 引擎待命（{total} 端口待命）"),
                format!("● 引擎待命 · {total} 个端口按需启用"),
            )
        } else {
            let min_lat = eng
                .active_ports
                .iter()
                .filter_map(|p| p.latency_ms)
                .min()
                .map(|ms| format!(" · {ms}ms"))
                .unwrap_or_default();
            (
                format!("Isola · {online_count} 个端口在线{min_lat}"),
                format!("● 实时监控正常 · {online_count} 个端口在线{min_lat}"),
            )
        }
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

/// Fast 5-second background middleware liveness poll (Clash / Magpie / Docker).
/// Runs 24/7 inside `watchdog_tick` even when Isola's window is closed/hidden:
/// pushes UI updates immediately on any state transition, updates the macOS menu bar tray,
/// fires edge-triggered desktop notifications (with 10-min cooldown), and wakes the active
/// heartbeat sweep immediately when Clash comes back online.
pub(crate) fn poll_required_middlewares_tick(app: &AppHandle, state: &AppState) {
    sys_fast::invalidate_port_cache();
    let items = crate::installer::inspect_middleware_statuses(state);
    type MwSig = Vec<(String, bool, bool, bool, Option<u16>, Option<u16>)>;
    let sig: MwSig = items
        .iter()
        .map(|m| {
            (
                m.id.clone(),
                m.needed,
                m.strict_required,
                m.running,
                m.expected_port,
                m.detected_port,
            )
        })
        .collect();

    static LAST_MW_SIG: OnceLock<Mutex<Option<MwSig>>> = OnceLock::new();
    let sig_lock = LAST_MW_SIG.get_or_init(|| Mutex::new(None));
    let (changed, clash_just_recovered) = match sig_lock.lock() {
        Ok(mut guard) => {
            let prev_clash_down = guard
                .as_ref()
                .and_then(|prev| prev.iter().find(|x| x.0 == "clash"))
                .is_some_and(|x| x.1 && !x.3);
            let now_clash_up = sig
                .iter()
                .find(|x| x.0 == "clash")
                .is_some_and(|x| x.1 && x.3);
            let is_changed = guard.as_ref() != Some(&sig);
            *guard = Some(sig);
            (is_changed, prev_clash_down && now_clash_up)
        }
        Err(_) => (false, false),
    };

    let mgr = app.state::<ManagedState>();
    let dispatches = if let Ok(mut n_map) = mgr.monitor_last_notified.lock() {
        plan_middleware_notifications(Instant::now(), &mut n_map, &items)
    } else {
        Vec::new()
    };
    for dispatch in dispatches {
        macos_notifications::send_health_notification(&dispatch);
    }

    if changed {
        let eng = mgr.singbox.status(state);
        update_tray_health_indicator(app, &eng);
        let _ = app.emit("proxy-health-updated", &eng);
        if clash_just_recovered {
            mgr.wake_health_monitor();
        }
    }
}

/// Active end-to-end heartbeat sweep across every distinct active node currently mapped to a
/// live `sing-box` port. Never touches Anthropic/Claude; uses 0-byte HTTP 204 endpoints with
/// 1 retry, refreshes Clash mihomo live delay on detour failure, updates macOS tray + fires
/// edge-triggered desktop notifications on drop/recovery.
fn run_live_health_monitor_sweep(app: &AppHandle) -> EngineStatus {
    let mgr = app.state::<ManagedState>();
    let _sweep_guard = mgr
        .monitor_sweep_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let snapshot = match mgr.app_state.lock() {
        Ok(g) => g.clone(),
        Err(_) => return mgr.singbox.status(&crate::storage::default_state()),
    };
    // Coalesce back-to-back triggers (e.g. manual click right behind a background sweep):
    // if a full sweep just completed within 2 seconds, return the fresh status without double-probing.
    if let Some(last_ts) = mgr.singbox.monitor_last_sweep_at() {
        if chrono::Utc::now().timestamp().saturating_sub(last_ts) < 2 {
            let eng = mgr.singbox.status(&snapshot);
            update_tray_health_indicator(app, &eng);
            let _ = app.emit("proxy-health-updated", &eng);
            return eng;
        }
    }

    // If `start_or_reload` is actively swapping sing-box right now, defer probing until it finishes
    // so we never record transient mid-reload port drops as unhealthy heartbeats.
    if mgr.singbox.is_reloading() {
        return mgr.singbox.status(&snapshot);
    }

    let mut pre_status = mgr.singbox.status(&snapshot);
    // Sync middleware alerts on startup sweep too (so missing Clash/Magpie/Docker surfaces within 2s of launch).
    poll_required_middlewares_tick(app, &snapshot);
    if !pre_status.running || pre_status.active_ports.is_empty() {
        mgr.singbox.set_monitor_last_sweep_now();
        pre_status.monitor_last_sweep_at = mgr.singbox.monitor_last_sweep_at();
        update_tray_health_indicator(app, &pre_status);
        let _ = app.emit("proxy-health-updated", &pre_status);
        return pre_status;
    }

    // Deduplicate active ports by node_id (prioritize local SOCKS5 ports first so browser gateways check first).
    // Lazy skip: detour nodes stay in silent standby whenever Clash Verge is switched off by the
    // user (System Proxy & TUN both OFF) or Clash is not listening and the node is unused — never
    // triggering false drop alerts, Clash node switching, or desktop notifications.
    let active_usage = crate::installer::inspect_active_workloads(&snapshot);
    let clash_disabled_by_user = crate::antigravity::is_clash_verge_disabled_by_user();
    let mut targets: Vec<(crate::models::ProxyNode, u16, String, bool)> = Vec::new();
    let mut seen_nodes: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut ordered_ports = pre_status.active_ports.clone();
    ordered_ports.sort_by_key(|p| if p.account_id.starts_with("socks-") { 0 } else { 1 });

    for pb in &ordered_ports {
        if !seen_nodes.insert(pb.node_id.clone()) {
            continue;
        }
        if let Some(node) = snapshot.nodes.iter().find(|n| n.id == pb.node_id) {
            if node.detour_enabled {
                if clash_disabled_by_user {
                    continue;
                }
                if node.detour_port != 0
                    && !is_port_listening(node.detour_port)
                    && !active_usage.is_node_in_use(&snapshot, &node.id)
                {
                    continue;
                }
            }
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

    if !clash_disabled_by_user && !failed_detour_indices.is_empty() {
        const FAILED_CANDIDATE_TTL: Duration = Duration::from_secs(300);
        let now = Instant::now();
        let last_attempt = mgr
            .last_clash_auto_failover
            .lock()
            .ok()
            .and_then(|g| *g);
        let (mut cd, mut plan_opt) = prepare_clash_detour_failover(false);
        let mut clash_itself_bad = cd.checked && !cd.ok && cd.clash_running;

        if cd.clash_running
            && should_attempt_clash_auto_failover(clash_itself_bad, last_attempt, now)
        {
            if !clash_itself_bad {
                // Clash leaf answered gstatic.com, yet residential proxy handshake via Clash failed:
                // refresh group delays across the selector chain so we have verified fresh candidates.
                let (refreshed_cd, refreshed_plan) = prepare_clash_detour_failover(true);
                cd = refreshed_cd;
                plan_opt = refreshed_plan;
                // CRITICAL: recompute after full group refresh! A flaky leaf that barely passed the
                // initial single probe may flip to `alive: false` during group refresh — never roll
                // Clash back onto a node that just died!
                clash_itself_bad = cd.checked && !cd.ok && cd.clash_running;
            }

            if let Some(plan) = plan_opt {
                let recently_failed: std::collections::HashSet<String> = mgr
                    .recent_failed_clash_candidates
                    .lock()
                    .map(|mut map| {
                        map.retain(|_, ts| now.duration_since(*ts) < FAILED_CANDIDATE_TTL);
                        map.keys().cloned().collect()
                    })
                    .unwrap_or_default();

                let max_tries = if clash_itself_bad { 6 } else { 5 };
                let chosen_steps =
                    plan.pick_steps_for_failover_diverse(max_tries, 2, &recently_failed);
                if !chosen_steps.is_empty() {
                    let sample_idx = failed_detour_indices[0];
                    let sample_port = raw_results[sample_idx].1;
                    // `(group, proxy_name, delay_ms)` — prefers a candidate with verified live latency.
                    let mut best_healthy_clash_step: Option<(String, String, Option<u64>)> = None;
                    let mut verified_switch: Option<(String, String, u64)> = None;
                    let mut touched_groups: Vec<String> = Vec::new();
                    let mut failed_this_round: Vec<String> = Vec::new();
                    let mut prev_active_leaf = plan.original_leaf.clone();

                    for step in &chosen_steps {
                        if !touched_groups.contains(&step.selector_group) {
                            touched_groups.push(step.selector_group.clone());
                        }
                        let evict_target = if prev_active_leaf.is_empty() {
                            None
                        } else {
                            Some(prev_active_leaf.as_str())
                        };
                        match select_clash_group_proxy(
                            &step.selector_group,
                            &step.proxy_name,
                            evict_target,
                        ) {
                            Ok(after) if after.ok => {
                                prev_active_leaf = after
                                    .leaf_proxy
                                    .clone()
                                    .unwrap_or_else(|| step.proxy_name.clone());
                                let candidate_delay = step.delay_ms.or(after.leaf_delay_ms);
                                let replace_best = match &best_healthy_clash_step {
                                    None => true,
                                    Some((_, _, None)) if candidate_delay.is_some() => true,
                                    Some((_, _, Some(prev_d)))
                                        if candidate_delay.is_some_and(|d| d < *prev_d) =>
                                    {
                                        true
                                    }
                                    _ => false,
                                };
                                if replace_best {
                                    best_healthy_clash_step = Some((
                                        step.selector_group.clone(),
                                        step.proxy_name.clone(),
                                        candidate_delay,
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(250));
                                let retest = tauri::async_runtime::block_on(
                                    run_fast_failover_probe_via_port_async(sample_port),
                                );
                                if let Ok(ms) = retest {
                                    verified_switch = Some((
                                        step.selector_group.clone(),
                                        step.proxy_name.clone(),
                                        ms,
                                    ));
                                    break;
                                }
                                failed_this_round.push(step.proxy_name.clone());
                            }
                            _ => {
                                failed_this_round.push(step.proxy_name.clone());
                            }
                        }
                    }

                    if let Ok(mut g) = mgr.last_clash_auto_failover.lock() {
                        *g = Some(Instant::now());
                    }

                    if let Some((winning_group, new_proxy, sample_ms)) = verified_switch {
                        if let Ok(mut f_map) = mgr.recent_failed_clash_candidates.lock() {
                            f_map.clear();
                        }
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
                            group: winning_group,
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
                    } else {
                        if !failed_this_round.is_empty() {
                            if let Ok(mut f_map) = mgr.recent_failed_clash_candidates.lock() {
                                let ts = Instant::now();
                                for name in failed_this_round {
                                    f_map.insert(name, ts);
                                }
                            }
                        }

                        let mut keep_healthy_step = clash_itself_bad;
                        if !keep_healthy_step {
                            // Original Clash node appeared healthy before testing: restore touched
                            // groups, then verify it is STILL healthy — never leave Clash on a dead leaf!
                            for grp in touched_groups.iter().rev() {
                                if let Some((_, orig_sel)) =
                                    plan.original_selections.iter().find(|(g, _)| g == grp)
                                {
                                    let _ = select_clash_group_proxy(grp, orig_sel, None);
                                }
                            }
                            let restored = inspect_clash_detour_health();
                            if restored.checked && !restored.ok && best_healthy_clash_step.is_some()
                            {
                                keep_healthy_step = true;
                            } else {
                                clash_live_checked = Some(restored);
                            }
                        }

                        if keep_healthy_step {
                            if let Some((healthy_grp, healthy_cand, healthy_delay)) =
                                best_healthy_clash_step
                            {
                                // Original Clash node is dead: restore any other touched selector
                                // groups first (in case a parent group was also touched), then pin
                                // `healthy_grp` onto the fastest verified-alive Clash node so Clash
                                // never stays stuck on an offline leaf!
                                for grp in touched_groups.iter().rev() {
                                    if grp != &healthy_grp {
                                        if let Some((_, orig_sel)) =
                                            plan.original_selections.iter().find(|(g, _)| g == grp)
                                        {
                                            let _ = select_clash_group_proxy(grp, orig_sel, None);
                                        }
                                    }
                                }
                                let evict_target = if prev_active_leaf.is_empty() {
                                    Some(plan.original_leaf.as_str())
                                } else {
                                    Some(prev_active_leaf.as_str())
                                };
                                let after = select_clash_group_proxy(
                                    &healthy_grp,
                                    &healthy_cand,
                                    evict_target,
                                )
                                .unwrap_or_else(|_| inspect_clash_detour_health());
                                clash_live_checked = Some(after);
                                auto_switched_clash_only_to = Some(healthy_cand.clone());
                                let (ref first_node, first_port, ref first_label, _) =
                                    raw_results[sample_idx];
                                auto_switch_event = Some(ClashAutoSwitchEvent {
                                    group: healthy_grp,
                                    old_leaf: if plan.original_leaf.is_empty() {
                                        plan.original_selection
                                    } else {
                                        plan.original_leaf
                                    },
                                    new_proxy: healthy_cand,
                                    recovered_count: 0,
                                    node_id: first_node.id.clone(),
                                    port: first_port,
                                    label: first_label.clone(),
                                    latency_ms: healthy_delay,
                                });
                            } else {
                                clash_live_checked = Some(cd);
                            }
                        }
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
    // When any heartbeat fails, read the recent sing-box outbound errors once (last 30s) so we can
    // show the exact root cause (e.g. `dial tcp 144.34.153.239:30000: i/o timeout`) instead of a
    // generic HTTP client wrapper error.
    let recent_sb_errors = if raw_results.iter().any(|(_, _, _, r)| r.is_err()) {
        let empty = HashMap::new();
        parse_recent_outbound_errors(
            &read_log_tail(160),
            chrono::Utc::now().timestamp(),
            30,
            &empty,
        )
    } else {
        HashMap::new()
    };

    for (node, port, label, raw_outcome) in raw_results {
        let mut clash_detour_failed = false;
        let probe_outcome: Result<u64, String> = match raw_outcome {
            Ok(ms) => Ok(ms),
            Err(raw_err) => {
                let effective_reason = recent_sb_errors
                    .get(&node.id)
                    .map(|ei| summarize_singbox_outbound_error(&ei.last_reason, node.detour_enabled))
                    .unwrap_or_else(|| raw_err.clone());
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
                                effective_reason
                            )
                        }))
                    } else if let Some(ref switched_to) = auto_switched_clash_only_to {
                        Err(format!(
                            "上游节点「{}」{}（已自动切换 Clash 至「{}」仍未连通）",
                            node.name, effective_reason, switched_to
                        ))
                    } else {
                        Err(format!(
                            "上游节点「{}」{}",
                            node.name, effective_reason
                        ))
                    }
                } else {
                    Err(format!("节点「{}」{}", node.name, effective_reason))
                }
            }
        };

        let (ok, latency_ms, detail) = match probe_outcome {
            Ok(ms) => (true, Some(ms), None),
            Err(reason) => (false, None, Some(reason)),
        };

        let failed_clash_leaf = if clash_detour_failed {
            clash_live_checked
                .as_ref()
                .and_then(|c| c.leaf_proxy.clone())
        } else {
            None
        };
        let (prev_ok, _fails) = mgr.singbox.record_node_live_heartbeat_with_clash(
            &node.id,
            ok,
            latency_ms,
            detail.clone(),
            clash_detour_failed,
            failed_clash_leaf,
        );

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
pub(crate) type SessionPorts = (HashMap<String, u16>, Option<crate::models::MagpieSigninSlot>);
const AG_GATEWAY_KEY: &str = "antigravity-gateway";

pub(crate) fn capture_session_ports(state: &AppState) -> SessionPorts {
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
pub(crate) fn terminate_sessions_on_moved_ports(before: &SessionPorts, after: &AppState) -> Result<(), String> {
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
        let singbox_installed = crate::singbox::find_singbox_binary().is_some();
        let detected_download_proxy = if singbox_installed {
            None
        } else {
            crate::installer::detect_clash_local().map(|p| format!("http://127.0.0.1:{p}"))
        };
        StartupPermissions {
            autostart_installed,
            autostart_loaded,
            autostart_disabled_by_system,
            app_management_granted: app_mgmt.granted,
            app_management_needs_restart: app_mgmt.needs_restart,
            app_management_state: app_mgmt.state.to_string(),
            app_bundle_path: app_mgmt.app_bundle_path,
            singbox_installed,
            detected_download_proxy,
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
    let st = tokio::task::spawn_blocking(move || singbox.status(&snapshot))
        .await
        .map_err(|e| format!("获取引擎状态线程异常: {e}"))?;
    if mgr.singbox.take_needs_health_recheck() {
        mgr.wake_health_monitor();
    }
    Ok(st)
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

pub(crate) fn ensure_split_relay_for_app(app: &AppHandle, state: &AppState) -> Option<u16> {
    let h_pref = app.clone();
    let h_hub = app.clone();
    crate::split_relay::ensure_split_relay_for_state(
        state,
        Arc::new(move || {
            let mgr = h_pref.state::<ManagedState>();
            let st = mgr.app_state.lock().ok().map(|g| g.clone())?;
            Some(crate::singbox::normal_clash_port(&st))
        }),
        Arc::new(move |port| {
            let mgr = h_hub.state::<ManagedState>();
            mgr.app_state
                .lock()
                .ok()
                .map(|st| crate::storage::hub_used_ports(&st).contains(&port))
                .unwrap_or(false)
        }),
    )
}

pub(crate) async fn start_or_reload_engine_inner(mgr: &ManagedState) -> Result<EngineStatus, String> {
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
        if crate::split_relay::active_split_relay_port().is_none() {
            if snapshot.persistence.singbox_autostart {
                let _ = crate::split_relay::ensure_split_relay_persistent();
            } else {
                let _ = crate::split_relay::start_split_relay_from_state_file();
            }
        }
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
async fn start_or_reload_engine(mgr: State<'_, ManagedState>) -> Result<EngineStatus, String> {
    start_or_reload_engine_inner(&mgr).await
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Enforce single-instance focus/takeover before touching sockets, tray icons, or split relay.
    crate::updater::handle_startup_single_instance();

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
        monitor_sweep_lock: Mutex::new(()),
        monitor_last_notified: Mutex::new(HashMap::new()),
        last_clash_auto_failover: Mutex::new(None),
        recent_failed_clash_candidates: Mutex::new(HashMap::new()),
        pending_notification_target: Mutex::new(None),
        tray_status_item: Mutex::new(None),
        is_restarting: AtomicBool::new(false),
        main_window_revealed: AtomicBool::new(false),
    };

    tauri::Builder::default()
        .manage(managed)
        .menu(build_app_menu)
        .on_menu_event(|app_handle, event| {
            if event.id.as_ref() == MENU_QUIT_ID {
                app_handle.exit(0);
            }
        })
        .setup(move |app| {
            // Listen for duplicate launches (FOCUS) or newer-version takeover requests (QUIT).
            crate::updater::start_single_instance_listener(app.handle().clone());
            std::thread::spawn(crate::updater::cleanup_stale_update_staging);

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
            // Background startup coordinator (never blocks main thread on launch):
            // 1. Ensure the persistent `--split-relay` LaunchAgent / detached daemon (or in-process
            //    relay when `singbox_autostart` is off) is bound & verified FIRST so `split.env`
            //    and `sing-box/config.json` always point at a live relay port.
            // 2. Immediately sync LaunchAgent + `sing-box` config in a parallel thread.
            // 3. Run runtime script sync, automatic maintenance, and Antigravity guard reconcile.
            if let Some(st) = app.state::<ManagedState>().app_state.lock().ok().map(|g| g.clone()) {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    let _ = ensure_split_relay_for_app(&handle, &st);

                    // Sync LaunchAgent + sing-box right after split-relay is live.
                    {
                        let handle_sb = handle.clone();
                        std::thread::spawn(move || {
                            let mgr = handle_sb.state::<ManagedState>();
                            let snapshot = mgr.app_state.lock().ok().map(|g| g.clone());
                            if let Some(st_sb) = snapshot {
                                let plist_exists = crate::singbox::launch_agent_plist_path().is_file();
                                let autostart_ready = st_sb.persistence.singbox_autostart
                                    && plist_exists
                                    && !crate::singbox::is_launch_agent_disabled_by_system();
                                let eng = mgr.singbox.status(&st_sb);
                                let need_start =
                                    autostart_ready && (!eng.autostart_loaded || !eng.running);
                                let need_sync = eng.running && !eng.config_in_sync;
                                if need_start || need_sync {
                                    if let Ok(updated) = mgr.singbox.start_or_reload(&st_sb) {
                                        update_tray_health_indicator(&handle_sb, &updated);
                                        let _ = handle_sb.emit("proxy-health-updated", &updated);
                                    }
                                }
                            }
                        });
                    }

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
            // Sweeps 2s after launch, then every LIVE_MONITOR_INTERVAL_SECS (30s) when healthy
            // or LIVE_MONITOR_FAST_RETRY_SECS (10s) while any port is unhealthy for fast recovery.
            {
                let handle = app.handle().clone();
                let wake = app.state::<ManagedState>().monitor_wake.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(2));
                    loop {
                        let h = handle.clone();
                        let has_unhealthy = std::panic::catch_unwind(
                            std::panic::AssertUnwindSafe(move || {
                                let eng = run_live_health_monitor_sweep(&h);
                                eng.active_ports.iter().any(|p| p.health == "unhealthy")
                            }),
                        )
                        .unwrap_or(false);
                        let wait_secs = if has_unhealthy {
                            LIVE_MONITOR_FAST_RETRY_SECS
                        } else {
                            LIVE_MONITOR_INTERVAL_SECS
                        };
                        let (lock, cv) = &*wake;
                        if let Ok(mut flagged) = lock.lock() {
                            if !*flagged {
                                let (guard, _) = cv
                                    .wait_timeout(flagged, Duration::from_secs(wait_secs))
                                    .unwrap_or_else(|e| e.into_inner());
                                flagged = guard;
                            }
                            *flagged = false;
                        } else {
                            std::thread::sleep(Duration::from_secs(wait_secs));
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
            let check_update_item =
                MenuItem::with_id(app, "check_update", "检查更新…", true, None::<&str>)?;
            let restart_item =
                MenuItem::with_id(app, "restart", "重启 Isola", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 Isola", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_item,
                    &sep_top,
                    &show_item,
                    &sweep_item,
                    &reload_item,
                    &check_update_item,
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
                                if crate::split_relay::active_split_relay_port().is_none() {
                                    let _ = ensure_split_relay_for_app(&handle, &st);
                                }
                                let _ = mgr.singbox.start_or_reload(&st);
                                mgr.wake_health_monitor();
                            }
                        });
                    }
                    "check_update" => {
                        show_and_focus_main_window(app_handle);
                        let _ = app_handle.emit("open-settings-check-update", ());
                    }
                    "restart" => {
                        let mgr = app_handle.state::<ManagedState>();
                        restart_app_inner(app_handle, &mgr);
                    }
                    "quit" => {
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
                    let app_handle = window.app_handle();
                    if is_keep_app_in_background(app_handle) {
                        hide_all_windows(app_handle);
                    } else {
                        app_handle.exit(0);
                    }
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
            commands::nodes::import_nodes_batch,
            commands::nodes::export_node_links,
            commands::nodes::add_residential_node,
            commands::nodes::toggle_node_local_socks,
            commands::nodes::test_node_local_socks,
            commands::nodes::switch_clash_detour_node,
            commands::nodes::import_legacy_nodes,
            commands::nodes::update_node,
            commands::nodes::delete_node,
            commands::nodes::probe_node,
            commands::nodes::open_node_checker_browsers,
            commands::nodes::add_checker_site,
            commands::nodes::toggle_checker_site,
            commands::nodes::delete_checker_site,
            commands::nodes::embed_open_checker_view,
            commands::nodes::embed_resize_checker_view,
            commands::nodes::embed_hide_checker_view,
            commands::nodes::embed_reload_checker_view,
            commands::nodes::embed_close_all_checkers,
            commands::accounts::create_account,
            commands::accounts::update_account,
            commands::accounts::delete_account,
            commands::accounts::set_default_account,
            commands::accounts::get_accounts_runtime,
            commands::accounts::launch_account_terminal,
            commands::accounts::launch_account_browser,
            commands::accounts::get_pending_login_url,
            commands::accounts::dismiss_pending_login_url,
            commands::accounts::execute_preflight_action,
            commands::accounts::launch_clash_app,
            commands::accounts::launch_middleware_app,
            commands::accounts::dismiss_middleware_demand,
            commands::accounts::run_diagnostics,
            commands::accounts::audit_multi_account_isolation,
            commands::accounts::get_security_guards,
            commands::accounts::isolate_shell_proxies,
            commands::accounts::terminate_account_sessions,
            commands::accounts::remove_account_mcp,
            commands::accounts::quick_setup_first_node,
            commands::accounts::get_magpie_bridge_status,
            commands::accounts::harden_magpie_bridge,
            commands::accounts::sync_magpie_proxies,
            commands::accounts::set_magpie_auto_guard,
            commands::accounts::bind_magpie_account,
            commands::accounts::start_magpie_safe_signin,
            commands::accounts::submit_magpie_signin_code,
            commands::accounts::cancel_magpie_signin,
            commands::accounts::terminate_magpie_binding_sessions,
            commands::accounts::set_singbox_autostart,
            commands::accounts::update_persistence_settings,
            commands::accounts::open_macos_login_items,
            commands::accounts::open_macos_app_management,
            commands::accounts::reveal_app_in_finder,
            commands::accounts::restart_app,
            commands::accounts::quit_app,
            updater::get_app_install_context,
            updater::install_current_app_to_applications,
            updater::check_app_update,
            updater::download_and_install_app_update,
            updater::pick_and_install_local_app_update,
            commands::antigravity::get_service_accounts_runtime,
            commands::antigravity::create_service_account,
            commands::antigravity::update_service_account,
            commands::antigravity::delete_service_account,
            commands::antigravity::set_active_antigravity_account,
            commands::antigravity::launch_service_account_browser,
            commands::antigravity::terminate_service_account_browser,
            commands::antigravity::get_antigravity_clash_status,
            commands::antigravity::import_clash_antigravity_nodes,
            commands::antigravity::adopt_existing_antigravity_setup,
            commands::antigravity::apply_antigravity_clash_routing,
            commands::antigravity::disable_antigravity_clash_routing,
            commands::antigravity::restart_clash_verge_for_antigravity,
            commands::antigravity::test_antigravity_gateway,
            commands::hardware_slots::get_hardware_slots_overview,
            commands::hardware_slots::prepare_hardware_slot_component,
            commands::hardware_slots::create_hardware_slot,
            commands::hardware_slots::upgrade_magpie_account_to_hardware_slot,
            commands::hardware_slots::switch_hardware_slot_mode,
            commands::hardware_slots::downgrade_all_hardware_slots,
            commands::hardware_slots::update_hardware_slot,
            commands::hardware_slots::regenerate_hardware_slot_fingerprint,
            commands::hardware_slots::delete_hardware_slot,
            commands::hardware_slots::start_hardware_slot_signin,
            commands::hardware_slots::submit_hardware_slot_signin,
            commands::hardware_slots::cancel_hardware_slot_signin,
            commands::hardware_slots::launch_hardware_slot_signin,
            commands::hardware_slots::open_hardware_slot_browser,
            commands::hardware_slots::self_test_hardware_slot,
            commands::hardware_slots::sync_hardware_slot_magpie,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Isola")
        .run(|app_handle, event| match event {
            tauri::RunEvent::Exit => {
                crate::updater::cleanup_single_instance_socket();
                let mgr = app_handle.state::<ManagedState>();
                crate::commands::nodes::close_embedded_session_inner(app_handle, &mgr);
                mgr.traffic.flush_now();
                cleanup_all_hardware_slot_signin_sessions();
                crate::magpie_bridge::cancel_magpie_signin_hidden_session();
                let restarting = mgr.is_restarting.load(Ordering::Acquire);
                let keep_singbox = mgr
                    .app_state
                    .lock()
                    .map(|g| g.persistence.singbox_autostart)
                    .unwrap_or(true);
                if !restarting && !keep_singbox {
                    crate::split_relay::clear_active_split_relay_port();
                    crate::split_relay::uninstall_split_relay_agent();
                    let _ = mgr.singbox.stop();
                } else {
                    // Leave main sing-box running independently even after GUI exits.
                    // When backed by the persistent `--split-relay` LaunchAgent / detached daemon,
                    // it stays alive across GUI quit, crash, update, restart, and macOS reboot.
                    // Only in the in-process fallback mode do we revert `via-clash` to direct Clash.
                    if !restarting && !crate::split_relay::is_external_split_relay_daemon() {
                        crate::split_relay::clear_active_split_relay_port();
                        if mgr.singbox.is_running_fast() {
                            if let Some(st) = mgr.app_state.lock().ok().map(|g| g.clone()) {
                                let _ = mgr.singbox.start_or_reload(&st);
                            }
                        }
                    }
                    mgr.singbox.cleanup_inspector_only();
                }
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
