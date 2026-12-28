//! Tauri commands for Docker hardware isolation slots.

use chrono::Utc;
use serde::Deserialize;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

use crate::accounts::sync_runtime_scripts;
use crate::commands::auto_reload_singbox_if_running;
use crate::hardware_slots::{
    build_slot_images, cancel_hardware_slot_signin_session, cleanup_deleted_hardware_slot,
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
use crate::magpie_bridge::{
    magpie_config_dir, sync_magpie_providers_proxies, terminate_magpie_binding_processes,
};
use crate::models::{
    ActionFeedback, AppState, BrowserMode, HardwareSlot, HardwareSlotSelfTestReport,
    HardwareSlotsOverview,
};
use crate::singbox::restricted_region_name;
use crate::storage::{
    allocate_slot_gateway_port, allocate_slot_subnet_octet, save_state,
};
use crate::ManagedState;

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
pub async fn get_hardware_slots_overview(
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
pub async fn prepare_hardware_slot_component(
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
pub async fn create_hardware_slot(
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
        let tz = crate::accounts::resolve_persisted_node_timezone(
            input.timezone.as_deref(),
            Some(&node),
        );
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
pub async fn upgrade_magpie_account_to_hardware_slot(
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
            let node_changed = existing.node_id.as_deref() != Some(node.id.as_str());
            existing.node_id = Some(node.id.clone());
            if existing.timezone.is_none() {
                existing.timezone = crate::accounts::resolve_persisted_node_timezone(
                    binding.timezone.as_deref(),
                    Some(&node),
                );
            }
            if node_changed {
                let _ = crate::installer::purge_hardware_slot_telemetry(&existing.id);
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

    // Verify Docker readiness BEFORE terminating live local Claude sessions so a stopped Docker
    // daemon never disrupts active sessions only to fail immediately.
    let state_snap = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let components = tokio::task::spawn_blocking(move || {
        crate::hardware_slots::inspect_slot_components(&state_snap)
    })
    .await
    .map_err(|e| format!("检查硬件槽组件线程异常: {e}"))?;
    if !components.docker_running {
        crate::installer::record_middleware_demand(
            "docker",
            None,
            "升级为硬件隔离槽需要运行 Docker / OrbStack",
        );
        return Err("Docker / OrbStack 引擎未运行，请先启动后再升级为硬件隔离槽（当前本机 Claude 会话未受影响）。".to_string());
    }
    if !components.egress_image_ready || !components.slot_image_ready {
        return Err("硬件槽本地镜像尚未构建，请先完成「一键准备全部组件」（当前本机 Claude 会话未受影响）。".to_string());
    }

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
pub async fn switch_hardware_slot_mode(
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

    // Verify Docker readiness BEFORE terminating live local Claude sessions.
    let state_snap = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let components = tokio::task::spawn_blocking(move || {
        crate::hardware_slots::inspect_slot_components(&state_snap)
    })
    .await
    .map_err(|e| format!("检查硬件槽组件线程异常: {e}"))?;
    if !components.docker_running {
        crate::installer::record_middleware_demand(
            "docker",
            None,
            "启用硬件隔离槽需要运行 Docker / OrbStack",
        );
        return Err("Docker / OrbStack 引擎未运行，请先启动后再启用硬件隔离槽（当前本机 Claude 会话未受影响）。".to_string());
    }
    if !components.egress_image_ready || !components.slot_image_ready {
        return Err("硬件槽本地镜像尚未构建，请先完成「一键准备全部组件」（当前本机 Claude 会话未受影响）。".to_string());
    }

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
pub async fn downgrade_all_hardware_slots(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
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
pub async fn update_hardware_slot(
    input: UpdateHardwareSlotInput,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let clean_name = input.name.trim().to_string();
    if clean_name.is_empty() {
        return Err("硬件槽名称不能为空".to_string());
    }

    let (slot, maybe_node, was_enabled, node_changed, all_slots) = {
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
        let prev_node_id = slot.node_id.clone();
        slot.name = clean_name;
        slot.node_id = node.as_ref().map(|n| n.id.clone());
        let node_changed = prev_node_id != slot.node_id;
        slot.timezone = crate::accounts::resolve_persisted_node_timezone(
            input.timezone.as_deref(),
            node.as_ref(),
        );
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
        (cloned, node, was_enabled, node_changed, guard.hardware_slots.clone())
    };

    if was_enabled {
        // Stop old containers BEFORE purging queued telemetry so running Claude processes cannot
        // enqueue new old-IP telemetry events after the purge and before restart.
        if node_changed {
            let slot_stop = slot.clone();
            let _ = tokio::task::spawn_blocking(move || {
                stop_hardware_slot_containers(&slot_stop);
                let _ = crate::installer::purge_hardware_slot_telemetry(&slot_stop.id);
            })
            .await;
        }
        if let Some(ref node) = maybe_node {
            start_hardware_slot_containers(&slot, node).await?;
            let slot_for_reg = slot.clone();
            let _ = tokio::task::spawn_blocking(move || {
                register_slot_in_host_magpie(&slot_for_reg, &all_slots)
            })
            .await;
            return Ok(ActionFeedback {
                ok: true,
                message: format!("已更新并重启硬件隔离槽「{}」", slot.name),
                detail: Some(format!("绑定节点：{}", node.name)),
            });
        } else {
            let slot_name = slot.name.clone();
            let _ = tokio::task::spawn_blocking(move || {
                stop_hardware_slot_containers(&slot);
                let _ = crate::installer::purge_hardware_slot_telemetry(&slot.id);
                unregister_slot_from_host_magpie(&slot, &all_slots);
            })
            .await;
            return Ok(ActionFeedback {
                ok: true,
                message: format!("硬件隔离槽「{slot_name}」已解绑节点并自动降级停机"),
                detail: None,
            });
        }
    } else if node_changed {
        let _ = crate::installer::purge_hardware_slot_telemetry(&slot.id);
    }

    Ok(ActionFeedback {
        ok: true,
        message: format!("已保存硬件隔离槽「{}」配置", slot.name),
        detail: None,
    })
}

#[tauri::command]
pub fn regenerate_hardware_slot_fingerprint(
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
pub async fn delete_hardware_slot(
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
pub async fn start_hardware_slot_signin(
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
pub async fn submit_hardware_slot_signin(
    slot_id: String,
    callback_input: String,
) -> Result<ActionFeedback, String> {
    tokio::task::spawn_blocking(move || submit_hardware_slot_signin_code(&slot_id, &callback_input))
        .await
        .map_err(|e| format!("提交 OAuth 回调线程异常: {e}"))?
}

#[tauri::command]
pub async fn cancel_hardware_slot_signin(slot_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || cancel_hardware_slot_signin_session(&slot_id))
        .await
        .map_err(|e| format!("取消登录会话线程异常: {e}"))?;
    Ok(())
}

#[tauri::command]
pub async fn launch_hardware_slot_signin(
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
pub async fn open_hardware_slot_browser(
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
pub async fn self_test_hardware_slot(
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
pub async fn sync_hardware_slot_magpie(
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
