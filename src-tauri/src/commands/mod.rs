//! Modular Tauri IPC command handlers grouped by domain.

pub mod accounts;
pub mod antigravity;
pub mod hardware_slots;
pub mod nodes;

use chrono::Utc;
use std::net::IpAddr;

use crate::models::{AccountKind, AppState};
use crate::singbox::SingboxManager;
use crate::ManagedState;

pub(crate) fn validate_custom_socks_port(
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
pub(crate) fn auto_reload_singbox_if_running(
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

pub(crate) fn auto_reload_if_running(mgr: &ManagedState, snapshot: &AppState) -> Result<(), String> {
    auto_reload_singbox_if_running(&mgr.singbox, snapshot)
}

pub(crate) fn validate_detour_host(host: &str) -> Result<String, String> {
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
