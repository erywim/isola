//! Tauri commands for Claude accounts, Magpie bridge, preflight, diagnostics, and system settings.

use chrono::Utc;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

use crate::accounts::{
    cleanup_deleted_account, clear_pending_login_url, get_account_active_pids,
    get_accounts_runtime_info, inspect_security_guards, isolate_shell_proxy_lines,
    open_account_browser, open_account_terminal, read_pending_login_url,
    remove_account_mcp_server, run_multi_account_audit, sanitize_alias, sync_runtime_scripts,
    terminate_account_processes,
};
use crate::commands::{auto_reload_if_running, auto_reload_singbox_if_running};
use crate::installer::{
    apply_and_restart_clash_guard, apply_clash_guard, detect_magpie, fix_shell_path,
    install_chrome_app, install_claude_cli_in_terminal, install_global_shim, install_pf_guard,
    install_singbox_binary, open_app_management_settings, open_external_url,
    open_login_items_settings, restore_previous_shim, reveal_current_app_in_finder,
    run_full_diagnostics, set_autostart_launch_agent, stop_legacy_docker_proxy,
    uninstall_pf_guard, verify_firewall_ready_for_launch,
};
use crate::magpie_bridge::{
    cancel_magpie_signin_hidden_session, get_binding_active_claude_pids, harden_magpie_for_bridge,
    inspect_magpie_bridge_status, magpie_config_dir, mask_email,
    prepare_and_launch_magpie_signin, read_default_claude_oauth_email, read_magpie_claude_logins,
    reconcile_magpie_drift_from_status, reconcile_magpie_drift_if_enabled,
    start_magpie_signin_hidden_session, submit_magpie_signin_callback,
    sync_magpie_providers_proxies, terminate_magpie_binding_processes,
    try_auto_bind_completed_signin, HELD_DEFAULT_EMAIL, HELD_DEFAULT_KEY,
};
use crate::models::{
    AccountKind, AccountProfile, AccountRuntimeInfo, ActionFeedback, AppState, BrowserMode,
    FullDiagnosticReport, MagpieAccountBinding, MagpieBridgeStatus, MagpieSigninSessionInfo,
    MultiAccountAuditReport, PendingLoginUrl, SecurityGuardReport,
};
use crate::parser::parse_link;
use crate::singbox::{auto_resolve_port_conflicts, probe_node_ephemeral};
use crate::storage::{allocate_port, home_dir, hub_root, save_state, shim_bin_path};
use crate::window_mgmt::restart_app_inner;
use crate::{
    capture_session_ports, start_or_reload_engine_inner, terminate_sessions_on_moved_ports,
    ManagedState,
};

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

#[tauri::command]
pub fn create_account(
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
            // Claude official accounts strictly use fingerprint-browser copy-URL mode.
            browser_mode: BrowserMode::CopyUrl,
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
pub fn update_account(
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
        // Purge queued telemetry events from the old IP before any request runs under the new IP.
        if let Some(cfg_dir) = pre_acc.config_dir.as_deref().filter(|s| !s.trim().is_empty()) {
            let _ = crate::installer::purge_config_dir_telemetry(std::path::Path::new(cfg_dir));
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
        acc.browser_mode = BrowserMode::CopyUrl;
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
pub fn delete_account(account_id: String, mgr: State<'_, ManagedState>) -> Result<AppState, String> {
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
pub fn set_default_account(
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
pub async fn get_accounts_runtime(
    mgr: State<'_, ManagedState>,
) -> Result<Vec<AccountRuntimeInfo>, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || get_accounts_runtime_info(&snapshot))
        .await
        .map_err(|e| format!("读取账号运行态线程异常: {e}"))
}

#[tauri::command]
pub fn launch_account_terminal(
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
    let mut clash_split_hint: Option<String> = None;
    if acc.kind == AccountKind::Official {
        let Some(nid) = acc.node_id.as_deref() else {
            return Err("请先为该账号绑定一个独立 IP 节点".to_string());
        };
        if let Some(node) = snapshot.nodes.iter().find(|n| n.id == nid) {
            crate::installer::ensure_node_clash_detour_listening(node)?;
        }
        verify_firewall_ready_for_launch()?;
        if !mgr.singbox.is_running_fast() {
            mgr.singbox.start_or_reload(&snapshot)?;
        }
        let clash_port = crate::singbox::normal_clash_port(&snapshot);
        if crate::split_relay::active_split_relay_port().is_none()
            && !crate::storage::is_port_listening(clash_port)
        {
            clash_split_hint = Some(format!(
                "提示：未检测到本机 Clash（端口 {clash_port}）；Claude 对话不受影响，但终端内访问 GitHub / pnpm 等日常流量需要开启 Clash（规则模式）。"
            ));
        }
    } else if acc.kind == AccountKind::Magpie {
        let magpie_port = crate::accounts::magpie_gateway_port().unwrap_or(3425);
        if !crate::storage::is_port_listening(magpie_port) {
            crate::installer::record_middleware_demand(
                "magpie",
                Some(magpie_port),
                "打开 Magpie Claude 终端需要运行本机 Magpie 服务",
            );
            return Err(format!(
                "Magpie 本地服务（127.0.0.1:{magpie_port}）未运行，请先启动 Magpie 再打开终端。"
            ));
        }
        let clash_port = crate::singbox::normal_clash_port(&snapshot);
        if crate::split_relay::active_split_relay_port().is_none()
            && !crate::storage::is_port_listening(clash_port)
        {
            clash_split_hint = Some(format!(
                "提示：未检测到本机 Clash（端口 {clash_port}）；Magpie 对话不受影响，但终端内访问 GitHub / pnpm 等日常流量需要开启 Clash（规则模式）。"
            ));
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
        detail: clash_split_hint,
    })
}

#[tauri::command]
pub async fn launch_account_browser(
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
        let Some(nid) = acc.node_id.as_deref() else {
            return Err("请先为该账号绑定一个独立 IP 节点".to_string());
        };
        if let Some(node) = snapshot.nodes.iter().find(|n| n.id == nid) {
            crate::installer::ensure_node_clash_detour_listening(node)?;
        }
        verify_firewall_ready_for_launch()?;
        if !mgr.singbox.is_running_fast() {
            mgr.singbox.start_or_reload(&snapshot)?;
        }
    }
    // Off the main thread: the script waits for the user to answer the risk warning.
    let target = acc.clone();
    tokio::task::spawn_blocking(move || open_account_browser(&target))
        .await
        .map_err(|e| format!("启动隔离浏览器线程异常: {e}"))??;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已触发「{}」的隔离浏览器", acc.name),
        detail: None,
    })
}

#[tauri::command]
pub fn get_pending_login_url() -> Option<PendingLoginUrl> {
    read_pending_login_url()
}

#[tauri::command]
pub fn dismiss_pending_login_url() {
    clear_pending_login_url();
}

/// Beginner 1-click Step 1: parse link -> probe exit IP (via bundled sing-box) ->
/// auto-create first official account if none exists -> start engine!
/// Works with ZERO Clash and ZERO Docker!
#[tauri::command]
pub async fn quick_setup_first_node(
    raw_link: String,
    enable_clash_detour: bool,
    clash_port: Option<u16>,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let mut node = parse_link(&raw_link)?;
    if enable_clash_detour {
        node.detour_enabled = true;
        node.detour_host = "127.0.0.1".to_string();
        node.detour_port =
            clash_port.unwrap_or_else(|| crate::installer::detect_clash_local().unwrap_or(7897));
        crate::installer::ensure_node_clash_detour_listening(&node)?;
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
                browser_mode: BrowserMode::CopyUrl,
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
pub async fn execute_preflight_action(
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
        "install_chrome" => install_chrome_app(&snapshot, clean_proxy.as_deref()).await,
        "reload_singbox_sandbox" => start_or_reload_engine_inner(&mgr).await.map(|_| ActionFeedback {
            ok: true,
            message: "已重载 sing-box 并启用 L4 内核网络沙箱 (sandbox-exec)".into(),
            detail: None,
        }),
        "enable_autostart" | "disable_autostart" => {
            let enable = action_id == "enable_autostart";
            let (prev_auto, prev_persist, updated) = {
                let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
                let prev_auto = guard.auto_start_engine;
                let prev_persist = guard.persistence.singbox_autostart;
                guard.auto_start_engine = enable;
                guard.persistence.singbox_autostart = enable;
                save_state(&guard)?;
                (prev_auto, prev_persist, guard.clone())
            };
            let res = tokio::task::spawn_blocking(move || {
                set_autostart_launch_agent(enable, &updated, &singbox)
            })
            .await
            .map_err(|e| format!("执行引导动作线程异常: {e}"))?;
            if res.is_err() {
                if let Ok(mut guard) = mgr.app_state.lock() {
                    guard.auto_start_engine = prev_auto;
                    guard.persistence.singbox_autostart = prev_persist;
                    let _ = save_state(&guard);
                }
            }
            res
        }
        "ensure_browser_broker" => {
            tokio::task::spawn_blocking(crate::accounts::ensure_browser_broker_agent)
                .await
                .map_err(|e| format!("执行引导动作线程异常: {e}"))??;
            if let Ok(mut guard) = mgr.app_state.lock() {
                if !guard.persistence.browser_broker_enabled {
                    guard.persistence.browser_broker_enabled = true;
                    let _ = save_state(&guard);
                }
            }
            Ok(ActionFeedback {
                ok: true,
                message: "浏览器中转 LaunchAgent 已注册".into(),
                detail: None,
            })
        }
        _ => {
            let singbox = Arc::clone(&mgr.singbox);
            tokio::task::spawn_blocking(move || match action_id.as_str() {
                "install_claude_cli" => install_claude_cli_in_terminal(&snapshot, &singbox),
            "fix_shell_path" => fix_shell_path(),
            "isolate_shell_proxies" => isolate_shell_proxy_lines(),
            "install_shim" => install_global_shim(&snapshot),
            "restore_previous_shim" => restore_previous_shim(),
            "stop_legacy_docker" => stop_legacy_docker_proxy(),
            "open_login_items_settings" => open_login_items_settings(),
            "open_app_management_settings" => open_app_management_settings(),
            "request_notification_permission" => {
                crate::notifications::macos_notifications::request_auth_or_open_settings()
            }
            "open_notification_settings" => {
                crate::notifications::macos_notifications::open_settings()
            }
            "send_test_notification" => {
                crate::notifications::macos_notifications::send_test_clash_notification()
            }
            "reveal_app_in_finder" => reveal_current_app_in_finder(),
            "install_pf_guard" | "repair_pf_guard" => install_pf_guard(),
            "uninstall_pf_guard" => uninstall_pf_guard(),
            "apply_clash_guard" => apply_clash_guard(),
            "apply_and_restart_clash_guard" => apply_and_restart_clash_guard(&snapshot),
            "launch_clash_app" => {
                let expected = crate::installer::inspect_clash_requirement(&snapshot).expected_port;
                crate::installer::launch_local_clash_app(Some(expected))
            }
            "launch_magpie_app" => {
                let port = crate::accounts::magpie_gateway_port().unwrap_or(3425);
                crate::installer::launch_local_magpie_app(port)
            }
            "launch_docker_app" => {
                tauri::async_runtime::block_on(crate::hardware_slots::start_docker_desktop())
            }
            "open_chrome_inspect" => crate::installer::open_chrome_remote_debugging_settings(),
            "open_chrome_download" => {
                open_external_url("https://www.google.com/chrome/", "Chrome 下载页面")
            }
            "open_adspower_download" => {
                open_external_url("https://www.adspower.net/download", "AdsPower 下载页面")
            }
            other => Err(format!("未知的引导动作: {other}")),
        })
        .await
        .map_err(|e| format!("执行引导动作线程异常: {e}"))?
        }
    }
}

#[tauri::command]
pub async fn run_diagnostics(mgr: State<'_, ManagedState>) -> Result<FullDiagnosticReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(run_full_diagnostics(&snapshot, &mgr.singbox).await)
}

#[tauri::command]
pub async fn audit_multi_account_isolation(
    mgr: State<'_, ManagedState>,
) -> Result<MultiAccountAuditReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    Ok(run_multi_account_audit(&snapshot).await)
}

#[tauri::command]
pub async fn get_security_guards(
    mgr: State<'_, ManagedState>,
) -> Result<SecurityGuardReport, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || inspect_security_guards(&snapshot))
        .await
        .map_err(|e| format!("读取安全守卫状态线程异常: {e}"))
}

#[tauri::command]
pub async fn launch_clash_app(
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    launch_middleware_app("clash".to_string(), mgr).await
}

#[tauri::command]
pub async fn launch_middleware_app(
    middleware_id: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let id = middleware_id.trim().to_ascii_lowercase();
    let res = match id.as_str() {
        "clash" => {
            let expected = {
                let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
                Some(crate::installer::inspect_clash_requirement(&guard).expected_port)
            };
            tokio::task::spawn_blocking(move || crate::installer::launch_local_clash_app(expected))
                .await
                .map_err(|e| format!("启动 Clash 线程异常: {e}"))?
        }
        "magpie" => {
            let port = crate::accounts::magpie_gateway_port().unwrap_or(3425);
            tokio::task::spawn_blocking(move || crate::installer::launch_local_magpie_app(port))
                .await
                .map_err(|e| format!("启动 Magpie 线程异常: {e}"))?
        }
        "docker" => {
            let r = crate::hardware_slots::start_docker_desktop().await;
            if r.is_ok() && crate::hardware_slots::is_docker_daemon_reachable_fast() {
                crate::installer::clear_middleware_demand("docker");
            }
            r
        }
        other => Err(format!("不支持的中间件启动项: {other}")),
    };
    if res.is_ok() {
        mgr.wake_health_monitor();
    }
    res
}

#[tauri::command]
pub fn dismiss_middleware_demand(
    middleware_id: String,
    app: AppHandle,
    mgr: State<'_, ManagedState>,
) -> Result<crate::models::EngineStatus, String> {
    let id = middleware_id.trim().to_ascii_lowercase();
    crate::installer::clear_middleware_demand(&id);
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    let eng = mgr.singbox.status(&snapshot);
    crate::update_tray_health_indicator(&app, &eng);
    let _ = app.emit("proxy-health-updated", &eng);
    Ok(eng)
}

#[tauri::command]
pub fn isolate_shell_proxies() -> Result<ActionFeedback, String> {
    isolate_shell_proxy_lines()
}

#[tauri::command]
pub async fn terminate_account_sessions(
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
pub async fn get_magpie_bridge_status(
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
pub async fn harden_magpie_bridge(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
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
pub async fn sync_magpie_proxies(mgr: State<'_, ManagedState>) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    tokio::task::spawn_blocking(move || sync_magpie_providers_proxies(&snapshot))
        .await
        .map_err(|e| format!("同步 Magpie 代理线程异常: {e}"))?
}

#[tauri::command]
pub async fn set_magpie_auto_guard(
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
pub async fn bind_magpie_account(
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
                // Purge queued telemetry events from the old IP before running under the new IP.
                let cfg_dir = if existing.dir_hash == HELD_DEFAULT_KEY {
                    home_dir().join(".claude")
                } else {
                    magpie_config_dir()
                        .join("claude-accounts")
                        .join(&existing.dir_hash)
                };
                let _ = crate::installer::purge_config_dir_telemetry(&cfg_dir);
                Ok(())
            })
            .await
            .map_err(|e| format!("检查 Magpie 会话线程异常: {e}"))??;
        }
    }

    let (snapshot, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let clean_tz = {
            let target_node = next_node_id
                .as_deref()
                .and_then(|nid| guard.nodes.iter().find(|n| n.id == nid));
            crate::accounts::resolve_persisted_node_timezone(
                input.timezone.as_deref(),
                target_node,
            )
        };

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
pub async fn start_magpie_safe_signin(
    node_id: String,
    _browser_mode: Option<BrowserMode>,
    timezone: Option<String>,
    mgr: State<'_, ManagedState>,
) -> Result<MagpieSigninSessionInfo, String> {
    let selected_node = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        guard.nodes.iter().find(|n| n.id == node_id).cloned()
    };

    // 1. Fail-closed prerequisite checks: L2 pf + L3 Clash rule-mode guard, Clash detour port, AND our global shim mounted!
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        if let Some(ref n) = selected_node {
            crate::installer::ensure_node_clash_detour_listening(n)?;
        }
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

    let (next_state, slot, node_name, before) = {
        let guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let mut next = guard.clone();
        let before = capture_session_ports(&next);
        let slot =
            prepare_and_launch_magpie_signin(&mut next, &node_id, BrowserMode::CopyUrl, timezone)?;
        let _ = auto_resolve_port_conflicts(&mut next)?;
        sync_runtime_scripts(&next)?;
        let nname = next
            .nodes
            .iter()
            .find(|n| n.id == slot.node_id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| slot.node_id.clone());
        let latest_slot = next.magpie_signin_slot.clone().unwrap_or(slot);
        (next, latest_slot, nname, before)
    };
    let singbox = Arc::clone(&mgr.singbox);
    let next_for_reload = next_state.clone();
    // Reload sing-box onto the new sign-in slot BEFORE committing `magpie_signin_slot` into live
    // `mgr.app_state` so the 4s UI poller never sees an unlistening `:2081` or config-drift flash!
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        terminate_sessions_on_moved_ports(&before, &next_for_reload)?;
        singbox.start_or_reload(&next_for_reload)?;
        Ok(())
    })
    .await
    .map_err(|e| format!("重载安全登录端口线程异常: {e}"))??;

    // sing-box is now live & listening on `slot.local_port`: commit state atomically.
    {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        *guard = next_state;
        save_state(&guard)?;
    }
    mgr.wake_health_monitor();

    let slot_for_spawn = slot.clone();
    let node_name_for_spawn = node_name.clone();
    let spawned = tokio::task::spawn_blocking(move || {
        start_magpie_signin_hidden_session(&slot_for_spawn, &node_name_for_spawn)
    })
    .await
    .map_err(|e| format!("启动安全登录通道线程异常: {e}"))?;

    match spawned {
        Ok(info) => Ok(info),
        Err(err) => {
            // Roll back the temporary sign-in slot cleanly so no dangling port remains in UI/sing-box.
            let rollback_state = {
                let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
                guard.magpie_signin_slot = None;
                let _ = save_state(&guard);
                let _ = sync_runtime_scripts(&guard);
                guard.clone()
            };
            let sb = Arc::clone(&mgr.singbox);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = auto_reload_singbox_if_running(&sb, &rollback_state);
            })
            .await;
            Err(err)
        }
    }
}

#[tauri::command]
pub async fn submit_magpie_signin_code(
    code_or_url: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let mut res = tokio::task::spawn_blocking(move || submit_magpie_signin_callback(&code_or_url))
        .await
        .map_err(|e| format!("提交 Magpie 回调线程异常: {e}"))??;

    if !res.ok {
        return Ok(res);
    }

    // Immediately auto-bind the newly signed-in Magpie account to the chosen IP node & sync proxies.
    let (bound_email, snapshot) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let bound = try_auto_bind_completed_signin(&mut guard);
        if bound.is_some() {
            let _ = auto_resolve_port_conflicts(&mut guard);
            save_state(&guard)?;
            sync_runtime_scripts(&guard)?;
        }
        (bound, guard.clone())
    };

    let singbox = Arc::clone(&mgr.singbox);
    let sync_err = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _ = sync_magpie_providers_proxies(&snapshot);
        auto_reload_singbox_if_running(&singbox, &snapshot)
    })
    .await
    .map_err(|e| format!("同步 Magpie 代理线程异常: {e}"))?;
    if let Err(e) = sync_err {
        res.detail = Some(format!("登录已完成，但同步代理引擎提示：{e}"));
    } else if let Some(email) = bound_email {
        res.message = format!("已登录并自动绑定「{email}」到独享 IP 节点 ✓");
    }

    Ok(res)
}

#[tauri::command]
pub async fn cancel_magpie_signin(mgr: State<'_, ManagedState>) -> Result<MagpieBridgeStatus, String> {
    // Kill hidden background Magpie sign-in process and close any leftover browser before freeing the port.
    let slot = mgr
        .app_state
        .lock()
        .map_err(|e| e.to_string())?
        .magpie_signin_slot
        .clone();
    let _ = tokio::task::spawn_blocking(move || {
        cancel_magpie_signin_hidden_session();
        if let Some(slot) = slot {
            crate::magpie_bridge::kill_signin_slot_browser(&slot);
        }
    })
    .await;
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
pub async fn terminate_magpie_binding_sessions(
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
pub async fn set_singbox_autostart(
    enabled: bool,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (snapshot, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let before = capture_session_ports(&guard);
        let _ = auto_resolve_port_conflicts(&mut guard)?;
        guard.auto_start_engine = enabled;
        guard.persistence.singbox_autostart = enabled;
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePersistenceInput {
    pub keep_app_in_background: Option<bool>,
    pub singbox_autostart: Option<bool>,
    pub browser_broker_enabled: Option<bool>,
}

#[tauri::command]
pub async fn update_persistence_settings(
    input: UpdatePersistenceInput,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let (prev, next, snapshot, before) = {
        let mut guard = mgr.app_state.lock().map_err(|e| e.to_string())?;
        let prev = guard.persistence.clone();
        let before = capture_session_ports(&guard);
        if input.singbox_autostart == Some(true) {
            let _ = auto_resolve_port_conflicts(&mut guard)?;
        }
        if let Some(v) = input.keep_app_in_background {
            guard.persistence.keep_app_in_background = v;
        }
        if let Some(v) = input.singbox_autostart {
            guard.persistence.singbox_autostart = v;
            guard.auto_start_engine = v;
        }
        if let Some(v) = input.browser_broker_enabled {
            guard.persistence.browser_broker_enabled = v;
        }
        let next = guard.persistence.clone();
        save_state(&guard)?;
        (prev, next, guard.clone(), before)
    };

    let singbox = Arc::clone(&mgr.singbox);
    let want_singbox_change = input.singbox_autostart;
    let want_broker_change = input.browser_broker_enabled;
    let outcome = tokio::task::spawn_blocking(move || -> Result<(bool, Vec<String>, Vec<String>), String> {
        let mut ok = true;
        let mut summaries = Vec::new();
        let mut details = Vec::new();

        if let Some(enable) = want_singbox_change {
            if enable {
                terminate_sessions_on_moved_ports(&before, &snapshot)?;
                let _ = sync_runtime_scripts(&snapshot);
            }
            match set_autostart_launch_agent(enable, &snapshot, &singbox) {
                Ok(fb) => {
                    if !fb.ok {
                        ok = false;
                    }
                    summaries.push(fb.message);
                    if let Some(d) = fb.detail {
                        details.push(d);
                    }
                }
                Err(err) => {
                    return Err(err);
                }
            }
        }

        if let Some(enable) = want_broker_change {
            if enable {
                crate::accounts::ensure_browser_broker_agent()?;
                summaries.push("已启用浏览器中转后台服务".into());
            } else {
                crate::accounts::uninstall_browser_broker_agent()?;
                summaries.push("已卸载浏览器中转 LaunchAgent".into());
            }
        }

        if input.keep_app_in_background.is_some() && prev.keep_app_in_background != next.keep_app_in_background {
            if next.keep_app_in_background {
                summaries.push("关闭窗口时将隐藏到菜单栏（可随时从菜单栏或 Cmd+Q 退出）".into());
            } else {
                summaries.push("关闭窗口时将直接退出 Isola".into());
            }
        }

        Ok((ok, summaries, details))
    })
    .await
    .map_err(|e| format!("更新后台常驻设置线程异常: {e}"))?;

    match outcome {
        Ok((ok, summaries, details)) => {
            let all_off = !next.keep_app_in_background
                && !next.singbox_autostart
                && !next.browser_broker_enabled;
            let all_on = next.keep_app_in_background
                && next.singbox_autostart
                && next.browser_broker_enabled;
            let is_master = input.keep_app_in_background.is_some()
                && input.singbox_autostart.is_some()
                && input.browser_broker_enabled.is_some();

            let message = if !ok {
                summaries
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "部分后台常驻权限需要你在系统设置中确认".into())
            } else if is_master && all_off {
                "已关闭全部应用后台常驻与开机自启".into()
            } else if is_master && all_on {
                "已恢复默认后台常驻与自启保护".into()
            } else if !summaries.is_empty() {
                summaries.join("；")
            } else {
                "后台常驻设置已保存".into()
            };

            let detail = if !details.is_empty() {
                Some(details.join(" "))
            } else if is_master && all_off {
                Some("已卸载 sing-box 与浏览器中转 LaunchAgent；退出 Isola 时将同步停止 sing-box。".into())
            } else {
                None
            };

            Ok(ActionFeedback {
                ok,
                message,
                detail,
            })
        }
        Err(err) => {
            // Roll back persisted settings on hard failure (e.g. sing-box not installed yet).
            if let Ok(mut guard) = mgr.app_state.lock() {
                guard.persistence = prev.clone();
                guard.auto_start_engine = prev.singbox_autostart;
                let _ = save_state(&guard);
            }
            Err(err)
        }
    }
}

#[tauri::command]
pub fn quit_app(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
pub fn open_macos_login_items() -> Result<ActionFeedback, String> {
    open_login_items_settings()
}

#[tauri::command]
pub async fn open_macos_app_management() -> Result<ActionFeedback, String> {
    tokio::task::spawn_blocking(open_app_management_settings)
        .await
        .map_err(|e| format!("打开系统设置线程异常: {e}"))?
}

#[tauri::command]
pub fn reveal_app_in_finder() -> Result<ActionFeedback, String> {
    reveal_current_app_in_finder()
}

#[tauri::command]
pub fn restart_app(app: AppHandle, mgr: State<'_, ManagedState>) {
    restart_app_inner(&app, &mgr);
}

#[tauri::command]
pub fn remove_account_mcp(
    account_id: String,
    server_name: String,
    mgr: State<'_, ManagedState>,
) -> Result<ActionFeedback, String> {
    let snapshot = mgr.app_state.lock().map_err(|e| e.to_string())?.clone();
    remove_account_mcp_server(&account_id, &server_name, &snapshot)
}
