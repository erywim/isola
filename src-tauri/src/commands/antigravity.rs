//! Tauri commands for multi-provider service accounts and Antigravity Clash routing.

use chrono::Utc;
use serde::Deserialize;
use std::sync::Arc;
use tauri::State;
use uuid::Uuid;

use crate::accounts::sync_runtime_scripts;
use crate::antigravity::{
    adopt_existing_antigravity_into_state, apply_antigravity_clash_routing as apply_ag_clash,
    cleanup_deleted_service_account, get_service_account_chrome_pids,
    get_service_accounts_runtime_info, import_clash_antigravity_nodes_into_state,
    inspect_antigravity_clash_status, inspect_clash_detour_health, open_service_account_browser,
    remove_antigravity_clash_routing as remove_ag_clash, restart_clash_verge_and_verify,
    run_antigravity_http_probe, sanitize_extra_process_names, terminate_service_account_chrome,
};
use crate::commands::auto_reload_singbox_if_running;
use crate::models::{
    ActionFeedback, AntigravityClashStatus, AppState, Protocol, ServiceAccount,
    ServiceAccountRuntimeInfo, ServiceProvider,
};
use crate::singbox::{auto_resolve_port_conflicts, is_live_config_in_sync};
use crate::storage::{allocate_service_port, hub_root, is_port_listening, save_state};
use crate::window_mgmt::reconcile_ag_and_note;
use crate::{capture_session_ports, terminate_sessions_on_moved_ports, ManagedState};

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
pub async fn get_service_accounts_runtime(
    provider: Option<ServiceProvider>,
    mgr: State<'_, ManagedState>,
) -> Result<Vec<ServiceAccountRuntimeInfo>, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || get_service_accounts_runtime_info(&snapshot, provider))
        .await
        .map_err(|e| format!("读取服务账号运行态线程异常: {e}"))
}

#[tauri::command]
pub async fn create_service_account(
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
    if input.provider == ServiceProvider::Antigravity {
        reconcile_ag_and_note(&mgr, &snapshot);
    }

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
pub async fn update_service_account(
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

    let (snapshot, is_antigravity) = {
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
        let is_antigravity = acc.provider == ServiceProvider::Antigravity;
        acc.name = name;
        acc.note = clean_note;
        acc.node_id = next_node_id;
        acc.timezone = clean_tz;
        if let Some(p) = allocated_port {
            acc.local_port = Some(p);
        }
        save_state(&guard)?;
        sync_runtime_scripts(&guard)?;
        (guard.clone(), is_antigravity)
    };
    if is_antigravity {
        reconcile_ag_and_note(&mgr, &snapshot);
    }

    let singbox = Arc::clone(&mgr.singbox);
    tokio::task::spawn_blocking(move || -> Result<AppState, String> {
        auto_reload_singbox_if_running(&singbox, &snapshot)?;
        Ok(snapshot.redacted_for_ui())
    })
    .await
    .map_err(|e| format!("更新服务账号线程异常: {e}"))?
}

#[tauri::command]
pub async fn delete_service_account(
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
    if removed.provider == ServiceProvider::Antigravity {
        reconcile_ag_and_note(&mgr, &snapshot);
    }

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
pub async fn set_active_antigravity_account(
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
    reconcile_ag_and_note(&mgr, &snapshot);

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
pub async fn launch_service_account_browser(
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
        crate::installer::ensure_node_clash_detour_listening(&node)?;
        if !is_live_config_in_sync(&snapshot) || !is_port_listening(port) {
            singbox.start_or_reload(&snapshot)?;
        }
        open_service_account_browser(&acc, &node, url.as_deref())
    })
    .await
    .map_err(|e| format!("启动隔离浏览器线程异常: {e}"))?
}

#[tauri::command]
pub async fn terminate_service_account_browser(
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
pub async fn get_antigravity_clash_status(
    mgr: State<'_, ManagedState>,
) -> Result<AntigravityClashStatus, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || inspect_antigravity_clash_status(&snapshot))
        .await
        .map_err(|e| format!("读取 Antigravity Clash 状态线程异常: {e}"))
}

#[tauri::command]
pub fn import_clash_antigravity_nodes(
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
pub async fn adopt_existing_antigravity_setup(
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
pub async fn apply_antigravity_clash_routing(
    extra_process_names: Option<Vec<String>>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    // Validate Clash Verge Rev config directory BEFORE mutating state.json or patching Antigravity
    // binaries, so Macs without Clash Verge Rev are never left with stale `clash_routing_enabled = true`.
    let verge_dir = crate::installer::clash_verge_dir();
    if !verge_dir.join("profiles.yaml").is_file() {
        return Err(format!(
            "未检测到 Clash Verge Rev 配置目录（{}）。请先安装并打开一次 Clash Verge Rev，再启用 Antigravity Clash 分流。",
            verge_dir.display()
        ));
    }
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
pub async fn disable_antigravity_clash_routing(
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
pub async fn restart_clash_verge_for_antigravity(
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || restart_clash_verge_and_verify(&snapshot))
        .await
        .map_err(|e| format!("重启 Clash Verge 任务异常: {e}"))?
}

#[tauri::command]
pub async fn test_antigravity_gateway(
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
        let _ = is_proxy_proto;
        if detour_enabled && detour_port != 0 && !is_port_listening(detour_port) {
            crate::installer::record_middleware_demand(
                "clash",
                Some(detour_port),
                &format!("实测「{label_pre}」需要 Clash 跳板"),
            );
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
