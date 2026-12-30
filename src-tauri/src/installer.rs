use chrono::Utc;
use flate2::read::GzDecoder;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tar::Archive;
use url::Url;
use uuid::Uuid;

use crate::accounts::{
    inspect_security_guards, resolve_real_claude_bin, sync_runtime_scripts,
};
use crate::guard_spec;
use crate::models::{
    AccountKind, ActionFeedback, AppState, CheckStatus, ClashGuardStatus, DiagnosticCheck,
    FullDiagnosticReport, PfGuardStatus, PreflightItem, PreflightReport,
};
use crate::singbox::{
    build_launch_agent_plist_xml, build_multi_account_or_standby_config, find_singbox_binary,
    get_singbox_version, inspect_singbox_sandbox_status, is_launch_agent_disabled_by_system,
    is_launch_agent_loaded, probe_http_proxy, verify_fail_closed, verify_standby_fail_closed,
    write_checked_live_config_and_sandbox, SingboxManager,
};
use crate::storage::{
    atomic_write, count_unimported_legacy_nodes, ensure_hub_dirs, find_legacy_config_path,
    home_dir, hub_root, inspect_legacy_environment, is_port_listening, shim_bin_path,
    singbox_bin_path, singbox_config_path,
};
use crate::sys_fast::{self, file_stamp, FileStamp};

const LAUNCH_AGENT_LABEL: &str = "local.claude-proxy-hub.singbox";
const GOOGLE_TEAM_ID: &str = "EQHXZ8M8AV";

fn find_app_bundle(names: &[&str]) -> Option<PathBuf> {
    let user_apps = home_dir().join("Applications");
    for name in names {
        let sys = PathBuf::from("/Applications").join(name);
        if sys.is_dir() {
            return Some(sys);
        }
        let usr = user_apps.join(name);
        if usr.is_dir() {
            return Some(usr);
        }
    }
    None
}

fn check_launch_guards(
    pf: &PfGuardStatus,
    clash: &ClashGuardStatus,
    clash_bad_mode: Option<&str>,
) -> Result<(), String> {
    if !pf.active {
        return Err(format!(
            "安全拦截：系统级断网护栏 (pf) 未生效——{} 为防止任何故障下直连暴露真实 IP，已拒绝启动。请到「环境引导」点击「一键安装 / 修复 pf 断网护栏」（只需输入一次管理员密码），通过自检后再启动。",
            pf.detail
        ));
    }
    if clash.verge_detected {
        if let Some(mode) = clash_bad_mode {
            return Err(format!(
                "安全拦截：检测到 Clash Verge 当前处于「{mode}」模式（非规则模式），L3 Claude 拦截规则不会执行！为防止任何脱离沙箱的进程经 Clash 暴露错误 IP，已拒绝启动。请在 Clash Verge 切回「规则 (Rule)」模式后重试。"
            ));
        }
        if !clash.effective {
            return Err(format!(
                "安全拦截：Clash Verge 的 L3 Claude 拦截规则尚未生效——{} 请到「环境引导」点击「一键写入拦截规则」并在 Clash Verge 重新激活订阅/重启 Verge 后重试。",
                clash.detail
            ));
        }
    }
    Ok(())
}

/// Fail-closed launch gate before any Official Claude session / isolated browser / Magpie sign-in.
/// Enforces built-in kernel protection: L1 sandbox (shim) + L2 pf guard + L3 Clash guard (rule mode)
/// + L4 sing-box sandbox. Zero dependency on third-party LuLu.
pub fn verify_firewall_ready_for_launch() -> Result<(), String> {
    let pf = pf_guard_status();
    let (clash, bad_mode) = clash_guard_status_and_mode();
    check_launch_guards(&pf, &clash, bad_mode.as_deref())
}

fn detect_browsers_detailed() -> (Vec<String>, bool, bool) {
    let chromium_checks: &[(&[&str], &str)] = &[
        (&["Google Chrome.app"], "Google Chrome"),
        (&["Chromium.app"], "Chromium"),
        (&["Brave Browser.app"], "Brave Browser"),
    ];
    let adspower_checks: &[(&[&str], &str)] = &[(&["AdsPower Global.app", "AdsPower.app"], "AdsPower")];

    let mut found = Vec::new();
    let mut has_chromium = false;
    let mut has_adspower = false;

    for (bundles, label) in chromium_checks {
        if find_app_bundle(bundles).is_some() {
            has_chromium = true;
            if !found.iter().any(|x| x == label) {
                found.push((*label).to_string());
            }
        }
    }
    for (bundles, label) in adspower_checks {
        if find_app_bundle(bundles).is_some() {
            has_adspower = true;
            if !found.iter().any(|x| x == label) {
                found.push((*label).to_string());
            }
        }
    }
    (found, has_chromium, has_adspower)
}

fn detect_local_proxy_apps() -> Vec<String> {
    let apps: &[(&[&str], &str)] = &[
        (&["Clash Verge.app"], "Clash Verge"),
        (&["ClashX Pro.app", "ClashX.app"], "ClashX"),
        (&["Mihomo Party.app", "Clash Party.app"], "Mihomo Party"),
        (&["FlClash.app"], "FlClash"),
        (&["Surge.app"], "Surge"),
        (&["Shadowrocket.app"], "Shadowrocket"),
        (&["V2RayU.app"], "V2RayU"),
        (&["v2rayN.app"], "v2rayN"),
    ];
    let mut found = Vec::new();
    for (bundles, label) in apps {
        if find_app_bundle(bundles).is_some() {
            found.push((*label).to_string());
        }
    }
    found
}

fn detect_docker_environment() -> (bool, Option<String>) {
    if find_app_bundle(&["OrbStack.app"]).is_some() {
        return (true, Some("OrbStack".to_string()));
    }
    if find_app_bundle(&["Docker.app"]).is_some() {
        return (true, Some("Docker Desktop".to_string()));
    }
    for bin in [
        "/opt/homebrew/bin/docker",
        "/usr/local/bin/docker",
        "/usr/bin/docker",
    ] {
        if Path::new(bin).is_file() {
            return (true, Some("Docker CLI".to_string()));
        }
    }
    (false, None)
}

fn is_localhost_http_url(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw.trim()) else {
        return false;
    };
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    matches!(
        u.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
    )
}

pub fn detect_magpie() -> (bool, Option<String>) {
    let settings_path = home_dir().join(".claude").join("settings.json");
    let Ok(raw) = fs::read_to_string(settings_path) else {
        return (false, None);
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return (false, None);
    };
    let url = v
        .pointer("/env/ANTHROPIC_BASE_URL")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| is_localhost_http_url(s));
    (url.is_some(), url)
}

pub fn detect_magpie_running(base_url: Option<&str>) -> bool {
    let Some(raw) = base_url else {
        return false;
    };
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    let Some(port) = parsed.port_or_known_default() else {
        return false;
    };
    is_port_listening(port)
}

fn extract_localhost_port_from_scutil() -> Option<u16> {
    let text = sys_fast::scutil_proxy_output()?;
    let mut http_en = false;
    let mut https_en = false;
    let mut http_host = "";
    let mut https_host = "";
    let mut http_port: Option<u16> = None;
    let mut https_port: Option<u16> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPEnable" => http_en = val == "1",
            "HTTPSEnable" => https_en = val == "1",
            "HTTPProxy" => http_host = val,
            "HTTPSProxy" => https_host = val,
            "HTTPPort" => http_port = val.parse().ok(),
            "HTTPSPort" => https_port = val.parse().ok(),
            _ => {}
        }
    }
    if https_en && (https_host == "127.0.0.1" || https_host.eq_ignore_ascii_case("localhost")) {
        if let Some(p) = https_port.filter(|&p| is_port_listening(p)) {
            return Some(p);
        }
    }
    if http_en && (http_host == "127.0.0.1" || http_host.eq_ignore_ascii_case("localhost")) {
        if let Some(p) = http_port.filter(|&p| is_port_listening(p)) {
            return Some(p);
        }
    }
    None
}

pub fn detect_clash_local() -> Option<u16> {
    if let Some(sys_port) = extract_localhost_port_from_scutil() {
        return Some(sys_port);
    }
    for port in [7897u16, 7890, 7891, 6152, 1087, 10808, 10809, 1080] {
        if is_port_listening(port) {
            return Some(port);
        }
    }
    None
}

/// Detect non-native `claude` binaries (brew/npm/pnpm/bun/volta/asdf/nvm/fnm) that could shadow `~/.local/bin/claude`.
pub fn detect_shadowed_claude_paths() -> Vec<String> {
    let local_bin_claude = home_dir().join(".local").join("bin").join("claude");
    let home = home_dir();
    let mut candidates = vec![
        PathBuf::from("/opt/homebrew/bin/claude"),
        PathBuf::from("/usr/local/bin/claude"),
        home.join(".volta").join("bin").join("claude"),
        home.join(".asdf").join("shims").join("claude"),
        home.join(".local").join("share").join("mise").join("shims").join("claude"),
        home.join(".npm-global").join("bin").join("claude"),
        home.join(".bun").join("bin").join("claude"),
        home.join("Library").join("pnpm").join("claude"),
        home.join(".local").join("share").join("pnpm").join("claude"),
    ];

    // Also scan nvm and fnm node version bins if present (both ~/.fnm and macOS default ~/Library/Application Support/fnm)
    let nvm_dir = home.join(".nvm").join("versions").join("node");
    if let Ok(entries) = fs::read_dir(&nvm_dir) {
        for e in entries.flatten() {
            let p = e.path().join("bin").join("claude");
            if p.exists() {
                candidates.push(p);
            }
        }
    }
    for fnm_dir in [
        home.join(".fnm").join("node-versions"),
        home.join("Library")
            .join("Application Support")
            .join("fnm")
            .join("node-versions"),
    ] {
        if let Ok(entries) = fs::read_dir(&fnm_dir) {
            for e in entries.flatten() {
                let p = e.path().join("installation").join("bin").join("claude");
                if p.exists() {
                    candidates.push(p);
                }
            }
        }
    }

    let mut found = Vec::new();
    for c in candidates {
        if c.exists() && c != local_bin_claude {
            if fs::read_link(&c).ok().as_deref() == Some(shim_bin_path().as_path()) {
                continue;
            }
            let s = c.to_string_lossy().to_string();
            if !found.contains(&s) {
                found.push(s);
            }
        }
    }
    found
}

/// Detect regular local proxy ONLY for public GitHub / Chrome downloads (sing-box / Chrome).
/// STRICTLY excludes claude-hub's own residential sing-box ports so expensive residential IP
/// bandwidth is NEVER burned by bulk software downloads!
pub fn detect_github_download_proxy(_state: &AppState) -> Option<String> {
    detect_clash_local().map(|port| format!("http://127.0.0.1:{port}"))
}

/// The only proxy Claude installs may use: a Claude account's residential node port held by the hub
/// sing-box. Never Clash/airport, the legacy claude-proxy, or direct.
pub fn detect_anthropic_proxy(state: &AppState) -> Option<String> {
    crate::hardware_slots::claude_node_port(state)
        .map(|(_, port)| format!("http://127.0.0.1:{port}"))
}

fn detect_user_shell_name() -> String {
    std::env::var("SHELL")
        .ok()
        .and_then(|s| Path::new(&s).file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_else(|| "zsh".to_string())
}

fn zsh_config_dir() -> PathBuf {
    std::env::var("ZDOTDIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(home_dir)
}

fn is_local_bin_in_shell_rc() -> bool {
    let home = home_dir();
    let local_bin_abs = home.join(".local").join("bin").to_string_lossy().to_string();
    let shell = detect_user_shell_name();

    if shell == "fish" {
        let fish_cfg = home.join(".config").join("fish").join("config.fish");
        if let Ok(content) = fs::read_to_string(fish_cfg) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                if (trimmed.contains("PATH") || trimmed.contains("fish_add_path"))
                    && (trimmed.contains(".local/bin") || trimmed.contains(&local_bin_abs))
                {
                    return true;
                }
            }
        }
        return false;
    }

    let (base_dir, files): (PathBuf, &[&str]) = if shell == "bash" {
        (home.clone(), &[".bashrc", ".bash_profile", ".bash_login", ".profile"])
    } else {
        (zsh_config_dir(), &[".zshrc", ".zprofile", ".zshenv"])
    };
    for rc_name in files {
        if let Ok(content) = fs::read_to_string(base_dir.join(rc_name)) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.contains("PATH")
                    && (trimmed.contains(".local/bin") || trimmed.contains(&local_bin_abs))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Preserve existing RC file mode & symlink target (never downgrade 0600 -> 0644).
pub fn fix_shell_path() -> Result<ActionFeedback, String> {
    let shell = detect_user_shell_name();
    let home = home_dir();
    let (target_rc, label, snippet) = if shell == "fish" {
        let p = home.join(".config").join("fish").join("config.fish");
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        (
            p,
            "~/.config/fish/config.fish".to_string(),
            "\n# Added by Claude Proxy Hub\nfish_add_path -p \"$HOME/.local/bin\"\n",
        )
    } else if shell == "bash" {
        // Never create ~/.bash_profile if the user's setup lives in ~/.bash_login or ~/.profile,
        // because bash stops reading ~/.bash_login and ~/.profile once ~/.bash_profile exists!
        let (p, lbl) = if home.join(".bash_profile").exists() {
            (home.join(".bash_profile"), "~/.bash_profile")
        } else if home.join(".bash_login").exists() {
            (home.join(".bash_login"), "~/.bash_login")
        } else if home.join(".profile").exists() {
            (home.join(".profile"), "~/.profile")
        } else {
            (home.join(".bash_profile"), "~/.bash_profile")
        };
        (
            p,
            lbl.to_string(),
            "\n# Added by Claude Proxy Hub\nexport PATH=\"$HOME/.local/bin:$PATH\"\n",
        )
    } else {
        let zdir = zsh_config_dir();
        let target = zdir.join(".zshrc");
        let lbl = if zdir == home {
            "~/.zshrc".to_string()
        } else {
            target.to_string_lossy().to_string()
        };
        (
            target,
            lbl,
            "\n# Added by Claude Proxy Hub\nexport PATH=\"$HOME/.local/bin:$PATH\"\n",
        )
    };

    let resolved = fs::canonicalize(&target_rc).unwrap_or_else(|_| target_rc.clone());
    let existing = fs::read_to_string(&resolved).unwrap_or_default();
    if existing.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#') && (t.contains("PATH") || t.contains("fish_add_path")) && t.contains(".local/bin")
    }) {
        return Ok(ActionFeedback {
            ok: true,
            message: format!("{label} 已包含 ~/.local/bin 路径配置"),
            detail: Some("新开终端即可直接使用 claude 及各账号专属命令。".into()),
        });
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&resolved)
        .map_err(|e| format!("写入 {label} 失败: {e}"))?;

    let prefix = if !existing.is_empty() && !existing.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    file.write_all(format!("{prefix}{snippet}").as_bytes())
        .map_err(|e| format!("追加 {label} 失败: {e}"))?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("已安全追加 ~/.local/bin 到 {label}（保持原文件权限与软链）"),
        detail: Some(format!(
            "新打开终端窗口（或执行 source {label}）后即可全局使用 claude 与 claude-<别名>。"
        )),
    })
}

fn launch_agent_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
}

pub fn is_autostart_enabled() -> bool {
    launch_agent_path().is_file() && is_launch_agent_loaded()
}

pub fn open_external_url(url: &str, label: &str) -> Result<ActionFeedback, String> {
    let parsed = Url::parse(url).map_err(|e| format!("无效 URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("仅允许打开 HTTPS 链接".to_string());
    }
    Command::new("open")
        .arg(parsed.as_str())
        .spawn()
        .map_err(|e| format!("打开 {label} 失败: {e}"))?;
    Ok(ActionFeedback {
        ok: true,
        message: format!("已在浏览器中打开 {label}"),
        detail: Some(url.to_string()),
    })
}

pub(crate) fn validate_github_asset_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("Release 下载链接无效: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("拒绝非 HTTPS 下载链接".to_string());
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    if host != "github.com"
        && host != "objects.githubusercontent.com"
        && host != "release-assets.githubusercontent.com"
    {
        return Err(format!("拒绝非 GitHub 官方下载域名: {host}"));
    }
    Ok(parsed)
}

pub(crate) fn validate_proxy_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("代理地址格式无效 ({trimmed}): {e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("仅支持 http:// 或 https:// 代理地址".to_string());
    }
    if parsed.host_str().is_none() || parsed.port().is_none() {
        return Err("代理地址必须包含主机与端口（例如 http://127.0.0.1:7897）".to_string());
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

pub(crate) fn build_streaming_http_client(
    download_proxy: Option<&str>,
    connect_secs: u64,
    read_secs: u64,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent("ClaudeProxyHub/0.1")
        .https_only(true)
        .connect_timeout(Duration::from_secs(connect_secs))
        .read_timeout(Duration::from_secs(read_secs));
    if let Some(proxy_str) = download_proxy.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let clean = validate_proxy_url(proxy_str)?;
        let proxy = reqwest::Proxy::all(&clean)
            .map_err(|e| format!("下载代理初始化失败 ({clean}): {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("初始化流式下载客户端失败: {e}"))
}

/// Resolve the latest GitHub release tag (e.g. `v1.12.12`) WITHOUT hitting `api.github.com`'s
/// 60 req/hr unauthenticated rate limit by following the `github.com/<repo>/releases/latest`
/// redirect first, falling back to the REST API only if the redirect path omits `/releases/tag/`.
pub(crate) async fn resolve_github_latest_tag(
    client: &reqwest::Client,
    owner_repo: &str,
) -> Result<String, String> {
    let latest_web = format!("https://github.com/{owner_repo}/releases/latest");
    if let Ok(resp) = client.head(&latest_web).send().await {
        if resp.status().is_success() || resp.status().is_redirection() {
            let path = resp.url().path();
            if let Some((_, tag)) = path.split_once("/releases/tag/") {
                let clean = tag.trim().trim_end_matches('/');
                if !clean.is_empty() && !clean.contains('/') {
                    return Ok(clean.to_string());
                }
            }
        }
    }
    let api_url = format!("https://api.github.com/repos/{owner_repo}/releases/latest");
    let release: Value = client
        .get(&api_url)
        .send()
        .await
        .map_err(|e| format!("查询 {owner_repo} 最新版本失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API 返回错误 ({owner_repo}): {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 {owner_repo} release JSON 失败: {e}"))?;
    release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| format!("{owner_repo} release 响应缺少 tag_name"))
}

fn download_proxy_candidates(explicit: Option<&str>) -> Vec<Option<String>> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![Some(p.to_string())];
    }
    let mut list = Vec::new();
    if let Some(port) = detect_clash_local() {
        list.push(Some(format!("http://127.0.0.1:{port}")));
    }
    list.push(None);
    list
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Safe onboarding order for a clean Mac:
/// Inspects real live state of EVERY dependent component (sing-box, L2 pf guard, L3 Clash guard,
/// L4 sing-box sandbox, browser broker, Claude CLI + shadowed brew/npm copies + Claude.app,
/// Shell PATH, Unified Shim, Browsers, Magpie live listening, Shell/System Proxy & MCP,
/// Docker/OrbStack, LaunchAgent).
pub fn run_preflight(state: &AppState) -> PreflightReport {
    let mut items = Vec::new();
    let legacy_info = inspect_legacy_environment();
    let anthropic_proxy = detect_anthropic_proxy(state);
    let claude_desktop_installed = find_app_bundle(&["Claude.app"]).is_some();
    let claude_desktop_running = detect_claude_desktop_running();
    let legacy_nodes_remaining = count_unimported_legacy_nodes(&state.nodes);
    let clash_port = detect_clash_local();
    let local_proxy_apps = detect_local_proxy_apps();
    let (docker_detected, docker_app_name) = detect_docker_environment();
    let shadowed_claude_paths = detect_shadowed_claude_paths();

    // 1. sing-box built-in core (verify binary exists AND executes cleanly on this CPU arch)
    let singbox_bin = find_singbox_binary();
    let singbox_ver = singbox_bin.as_ref().and_then(|b| get_singbox_version(b));
    let singbox_ready = singbox_bin.is_some() && singbox_ver.is_some();
    if let (Some(bin), Some(ver)) = (singbox_bin.as_ref(), singbox_ver.as_ref()) {
        let docker_note = if let Some(ref dname) = docker_app_name {
            format!("；检测到本机已有 {dname}，本内核完全独立且端口自动避让")
        } else {
            "（免 Docker）".to_string()
        };
        items.push(PreflightItem {
            id: "singbox".into(),
            title: "1. 内置代理内核 (sing-box)".into(),
            status: CheckStatus::Ok,
            detail: format!("{ver}{docker_note}，位于 {}", bin.display()),
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if let Some(bin) = singbox_bin.as_ref() {
        items.push(PreflightItem {
            id: "singbox".into(),
            title: "1. 内置代理内核 (sing-box)".into(),
            status: CheckStatus::Missing,
            detail: format!(
                "发现代理内核文件（{}）但无法正常执行（可能架构不匹配或被系统隔离），请点击重新下载适配本机的官方版本。",
                bin.display()
            ),
            action_id: Some("install_singbox".into()),
            action_label: Some("重新下载 sing-box".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else {
        items.push(PreflightItem {
            id: "singbox".into(),
            title: "1. 内置代理内核 (sing-box)".into(),
            status: CheckStatus::Missing,
            detail: "尚未下载内置 sing-box 二进制。下载后无需 Docker Desktop，秒级启动并支持多账号独立出口。".into(),
            action_id: Some("install_singbox".into()),
            action_label: Some("一键下载 sing-box".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // L2 / L3 / L4 / broker built-in kernel guards (zero third-party firewall dependency)
    let pf_guard = pf_guard_status();
    items.push(build_pf_guard_item(&pf_guard));
    let clash_guard = clash_guard_status();
    items.push(build_clash_guard_item(&clash_guard));
    for mw in inspect_middleware_statuses(state) {
        if mw.needed && !mw.running {
            let (id, title, action_id) = match mw.id.as_str() {
                "clash" => ("clash_running", "Clash 运行状态", "launch_clash_app"),
                "magpie" => ("magpie_running", "Magpie 运行状态", "launch_magpie_app"),
                "docker" => ("docker_running", "Docker / OrbStack 运行状态", "launch_docker_app"),
                _ => continue,
            };
            let btn_label = mw
                .app_name
                .as_deref()
                .map(|n| format!("启动 {n}"))
                .unwrap_or_else(|| format!("启动 {}", mw.name));
            items.push(preflight_item(
                id,
                title,
                CheckStatus::Warning,
                mw.summary,
                mw.can_launch.then_some((action_id, btn_label.as_str())),
                None,
            ));
        }
    }
    let (singbox_sandbox_active, singbox_sandbox_can_reload, singbox_sandbox_detail) =
        inspect_singbox_sandbox_status(state);
    items.push(build_singbox_sandbox_item(
        singbox_sandbox_active,
        &singbox_sandbox_detail,
        singbox_ready && singbox_sandbox_can_reload,
    ));
    let browser_broker_loaded = crate::accounts::browser_broker_loaded();
    items.push(build_browser_broker_item(
        browser_broker_loaded,
        state.persistence.browser_broker_enabled,
    ));

    // 4. Claude Code CLI (native binary + version + shadowed brew/npm warnings)
    let real_claude_bin = resolve_real_claude_bin();
    let claude_cli_version = real_claude_bin
        .as_ref()
        .and_then(|b| b.file_name().map(|s| s.to_string_lossy().to_string()));
    let claude_cli_installed = real_claude_bin.is_some();
    if let Some(ref bin) = real_claude_bin {
        let ver = claude_cli_version.as_deref().unwrap_or("已安装");
        let desktop_note = if claude_desktop_running {
            "；⚠️ 检测到桌面版 Claude.app 正在运行（不受 L1 垫片沙箱约束，且会采集设备/7890 端口/区域指纹；L2 pf 仅阻断 Anthropic 自有 IP 段，Cloudflare 托管的 claude.ai 依赖 L3 Clash 拦截，请立即退出 Claude.app）"
        } else if claude_desktop_installed {
            "；⚠️ 检测到已安装桌面版 Claude.app（不受 L1 垫片沙箱约束，且 L2 pf 无法按 IP 阻断 Cloudflare 托管的 claude.ai，请勿启动或建议卸载）"
        } else {
            ""
        };
        if !shadowed_claude_paths.is_empty() {
            items.push(PreflightItem {
                id: "claude_cli".into(),
                title: "Claude Code 原生 CLI".into(),
                status: CheckStatus::Warning,
                detail: format!(
                    "已检测到原生版本 v{ver}（{}），但同时发现其他路径旧版 claude（{}），可能抢占 PATH 绕过垫片！请卸载 Homebrew/npm 版 Claude Code{desktop_note}。",
                    bin.display(),
                    shadowed_claude_paths.join("、")
                ),
                action_id: None,
                action_label: None,
                secondary_action_id: None,
                secondary_action_label: None,
            });
        } else {
            items.push(PreflightItem {
                id: "claude_cli".into(),
                title: "Claude Code 原生 CLI".into(),
                status: if claude_desktop_installed || claude_desktop_running {
                    CheckStatus::Warning
                } else {
                    CheckStatus::Ok
                },
                detail: format!("已检测到原生版本 v{ver}（{}）{desktop_note}", bin.display()),
                action_id: None,
                action_label: None,
                secondary_action_id: None,
                secondary_action_label: None,
            });
        }
    } else {
        let shadow_hint = if !shadowed_claude_paths.is_empty() {
            format!(
                "检测到非原生版 claude（{}），请改用官方原生安装以配合 L1 内核沙箱垫片。",
                shadowed_claude_paths.join("、")
            )
        } else {
            String::new()
        };
        let detail = if let Some(ref p) = anthropic_proxy {
            format!("未检测到原生 Claude Code。{shadow_hint}已就绪专用隔离代理 ({p})，点击将在清洗环境变量与禁遥测后安全安装（绝不直连本机 IP）。")
        } else if let Ok(node) = pick_install_proxy_node(state) {
            format!("未检测到原生 Claude Code。{shadow_hint}已就绪住宅节点「{}」，点击将自动拉起临时隔离代理安全安装（绝不直连本机 IP）。", node.name)
        } else {
            format!("未检测到原生 Claude Code。{shadow_hint}为避免向 claude.ai 暴露本机真实 IP 或机场 IP，请先完成第 1 步连上非受限地区家宽节点后再点击安装。")
        };
        items.push(PreflightItem {
            id: "claude_cli".into(),
            title: "Claude Code 原生 CLI".into(),
            status: CheckStatus::Missing,
            detail,
            action_id: Some("install_claude_cli".into()),
            action_label: Some("经隔离代理安全安装".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 6. Shell PATH (~/.local/bin in user's actual shell rc)
    let shell_name = detect_user_shell_name();
    let shell_path_ready = is_local_bin_in_shell_rc();
    if shell_path_ready {
        items.push(PreflightItem {
            id: "shell_path".into(),
            title: format!("6. 终端 PATH 配置 (~/.local/bin · {shell_name})"),
            status: CheckStatus::Ok,
            detail: format!(
                "已检测到当前默认 Shell ({shell_name}) 配置包含 ~/.local/bin，新终端可直接执行 claude 与 claude-<别名>。"
            ),
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else {
        items.push(PreflightItem {
            id: "shell_path".into(),
            title: format!("6. 终端 PATH 配置 (~/.local/bin · {shell_name})"),
            status: CheckStatus::Missing,
            detail: format!(
                "当前默认 Shell ({shell_name}) 的启动配置中未包含 ~/.local/bin，终端敲 claude 或 claude-<别名> 会提示 command not found。"
            ),
            action_id: Some("fix_shell_path".into()),
            action_label: Some("一键写入 Shell 配置".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 7. Global CLI shim (~/.local/bin/claude) — 5-state detection
    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let expected_shim = shim_bin_path();
    let link_meta = fs::symlink_metadata(&cli_link).ok();
    let current_target = fs::read_link(&cli_link).ok();
    let shim_installed =
        current_target.as_deref() == Some(expected_shim.as_path()) && expected_shim.is_file();
    let backup_exists = hub_root()
        .join("backups")
        .join("previous-claude-link.txt")
        .is_file();

    if shim_installed {
        items.push(PreflightItem {
            id: "shim".into(),
            title: "7. 多账号透明垫片 (~/.local/bin/claude)".into(),
            status: CheckStatus::Ok,
            detail: "已接管 claude 命令：支持 Magpie 防泄漏共存、默认账号一键切换、/usr/bin/open 内核拦断及 claude-<别名> 并行多开。".into(),
            action_id: None,
            action_label: None,
            secondary_action_id: if backup_exists {
                Some("restore_previous_shim".into())
            } else {
                None
            },
            secondary_action_label: if backup_exists {
                Some("回退旧垫片".into())
            } else {
                None
            },
        });
    } else {
        let cur_desc = match (&link_meta, &current_target) {
            (Some(_), Some(target)) if !target.exists() => {
                format!("检测到失效软链接（目标不存在：{}），建议点击一键修复并启用接管", target.display())
            }
            (Some(_), Some(target))
                if target == &home_dir().join("claude-proxy").join("bin").join("claude-shim") =>
            {
                "当前由旧版脚本垫片 (~/claude-proxy/bin/claude-shim) 接管（试用新软件期间可先保持不动，直接用 claude-<别名> 测试；确认无误后再点一键切换，支持随时回退）".to_string()
            }
            (Some(_), Some(target)) => {
                format!("当前直连官方程序（{}），未经过多账号隔离垫片；启用后 IDE / 第三方客户端与终端裸敲 claude 将自动走防漏隔离", target.display())
            }
            (Some(_), None) => {
                "当前 ~/.local/bin/claude 为普通可执行文件而非垫片；启用后将自动备份原文件并切换为防漏统一垫片".to_string()
            }
            (None, _) => {
                "当前尚未配置 ~/.local/bin/claude 统一垫片（可先通过 claude-<别名> 试用，或直接一键启用）".to_string()
            }
        };
        items.push(PreflightItem {
            id: "shim".into(),
            title: "7. 多账号透明垫片 (~/.local/bin/claude)".into(),
            status: CheckStatus::Warning,
            detail: cur_desc,
            action_id: Some("install_shim".into()),
            action_label: Some("启用统一垫片".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 8. Browser / Fingerprint Browser (checks /Applications & ~/Applications, separates Chromium vs AdsPower)
    let (detected_browsers, has_chromium_browser, has_adspower) = detect_browsers_detailed();
    let has_isolated_browser = has_chromium_browser || has_adspower;
    if has_chromium_browser {
        items.push(PreflightItem {
            id: "browser".into(),
            title: "8. 隔离登录浏览器 / 指纹浏览器".into(),
            status: CheckStatus::Ok,
            detail: format!(
                "已检测到：{}。每个账号可独立使用硬隔离 Chrome（已禁用 DoH/Crashpad/WebRTC 并锁定 en-US）{}。",
                detected_browsers.join("、"),
                if has_adspower { "或 AdsPower 隐秘复制模式" } else { "" }
            ),
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if has_adspower {
        items.push(PreflightItem {
            id: "browser".into(),
            title: "8. 隔离登录浏览器 / 指纹浏览器".into(),
            status: CheckStatus::Ok,
            detail: "已检测到 AdsPower 指纹浏览器（未检测到 Chrome/Chromium/Brave）。新建账号请选择「复制链接给 AdsPower」模式，或点击右侧一键安装 Chrome 以支持自动拉起隔离窗口。".into(),
            action_id: Some("install_chrome".into()),
            action_label: Some("可选安装 Chrome".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else {
        items.push(PreflightItem {
            id: "browser".into(),
            title: "8. 隔离登录浏览器 / 指纹浏览器".into(),
            status: CheckStatus::Warning,
            detail: "未检测到 Chrome / Chromium / Brave / AdsPower。严禁用日常 Safari 登录 Claude！点击一键自动下载校验并安装 Chrome，或选择下载 AdsPower。".into(),
            action_id: Some("install_chrome".into()),
            action_label: Some("一键安装 Chrome".into()),
            secondary_action_id: Some("open_adspower_download".into()),
            secondary_action_label: Some("下载 AdsPower".into()),
        });
    }

    // 9. Magpie Coexistence (checks config AND whether local port is currently listening)
    let (magpie_detected, magpie_base_url) = detect_magpie();
    let magpie_running = detect_magpie_running(magpie_base_url.as_deref());
    items.push(PreflightItem {
        id: "magpie".into(),
        title: "9. Magpie 共存状态".into(),
        status: CheckStatus::Ok,
        detail: if let Some(ref url) = magpie_base_url {
            if magpie_running {
                format!("已检测到 Magpie（{url}，运行中 ✓）。Magpie 独占 ~/.claude，且非本地外联将被自动导入黑洞端口阻断（0 真实 IP 泄露），官方多账号走独立隔离目录并行互不干扰。")
            } else {
                format!("已检测到 Magpie 配置（{url}，当前未启动）。未启动时若切换到 Magpie 账号将自动拦截拒绝启动以防误直连；官方多账号不受影响。")
            }
        } else {
            "未检测到 Magpie 本地配置（Magpie 分支已启用 fail-closed 防误直连保护）。".to_string()
        },
        action_id: None,
        action_label: None,
        secondary_action_id: None,
        secondary_action_label: None,
    });

    // 10. Shell Proxy Pollution, Local Proxy Apps (Clash/Surge) & MCP Risk Guard
    let guards = inspect_security_guards(state);
    let proxy_app_note = if !local_proxy_apps.is_empty() {
        format!("检测到本机装有代理软件：{}", local_proxy_apps.join("、"))
    } else if let Some(p) = clash_port {
        format!("检测到本机 127.0.0.1:{p} 有本地代理运行")
    } else {
        "未检测到 Clash/Surge 等第三方代理软件".to_string()
    };

    if guards.unguarded_shell_count > 0 {
        let preview_list: Vec<String> = guards
            .shell_findings
            .iter()
            .filter(|f| !f.guarded)
            .take(3)
            .map(|f| format!("{}:{} ({})", f.file_path, f.line_number, f.var_name))
            .collect();
        items.push(PreflightItem {
            id: "shell_proxy_guard".into(),
            title: "10. Shell 代理污染 & 本地代理隔离".into(),
            status: CheckStatus::Missing,
            detail: format!(
                "检测到 {} 处未隔离的 Shell 代理/API 变量（{}），会导致 Claude 内的 Bash 子命令绕过账号端口走本地代理！点击一键隔离（保留日常终端代理，仅在 Claude 隔离会话内自动跳过）。（{proxy_app_note}）",
                guards.unguarded_shell_count,
                preview_list.join("；")
            ),
            action_id: Some("isolate_shell_proxies".into()),
            action_label: Some("一键隔离 Shell 代理".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else {
        let sys_note = if guards.system_proxy.enabled {
            let p = guards
                .system_proxy
                .https_proxy
                .as_deref()
                .or(guards.system_proxy.http_proxy.as_deref())
                .unwrap_or("已开启");
            format!("Shell RC 干净。{proxy_app_note}，macOS 系统代理 ({p}) 开启中——官方账号与隔离 Chrome 不受其影响；可在「体检与日志」查看完整风控清单。")
        } else {
            format!("Shell RC 干净，且未开启冲突系统代理。（{proxy_app_note}）")
        };
        items.push(PreflightItem {
            id: "shell_proxy_guard".into(),
            title: "10. Shell 代理污染 & 本地代理隔离".into(),
            status: if guards.high_risk_mcp_count > 0 {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            detail: if guards.high_risk_mcp_count > 0 {
                format!(
                    "{sys_note} ⚠️ 另检测到 {} 个远端高风险 MCP，请到「体检与日志」审核。",
                    guards.high_risk_mcp_count
                )
            } else {
                sys_note
            },
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 11. Login Autostart (LaunchAgent — default enabled so sing-box boots automatically & survives app exit)
    let plist_exists = launch_agent_path().is_file();
    let btm_disabled = is_launch_agent_disabled_by_system();
    if is_autostart_enabled() && !btm_disabled {
        items.push(PreflightItem {
            id: "autostart".into(),
            title: "11. 开机后台自启 sing-box (LaunchAgent)".into(),
            status: CheckStatus::Ok,
            detail: "已获 macOS 开机自启权限并由 LaunchAgent 常驻托管（RunAtLoad + KeepAlive），开机自动启动，关闭或退出本软件不中断 Claude。".into(),
            action_id: Some("open_login_items_settings".into()),
            action_label: Some("查看系统权限".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if !state.persistence.singbox_autostart {
        items.push(PreflightItem {
            id: "autostart".into(),
            title: "11. 开机后台自启 sing-box (LaunchAgent)".into(),
            status: CheckStatus::Warning,
            detail: "已在「设置」中关闭开机自启与退出后常驻：退出 Isola 时将同步停止 sing-box。如需恢复开机常驻，可在「设置」或点右侧重新开启。".into(),
            action_id: Some("enable_autostart".into()),
            action_label: Some("重新开启自启".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if btm_disabled {
        items.push(PreflightItem {
            id: "autostart".into(),
            title: "11. 开机后台自启 sing-box (LaunchAgent)".into(),
            status: CheckStatus::Missing,
            detail: "macOS 系统设置中禁用了后台自启权限：请在「通用 → 登录项与扩展 → 允许在后台」开启 Isola。".into(),
            action_id: Some("open_login_items_settings".into()),
            action_label: Some("打开系统自启权限".into()),
            secondary_action_id: Some("enable_autostart".into()),
            secondary_action_label: Some("重新检测".into()),
        });
    } else {
        items.push(PreflightItem {
            id: "autostart".into(),
            title: "11. 开机后台自启 sing-box (LaunchAgent)".into(),
            status: CheckStatus::Missing,
            detail: if plist_exists {
                "检测到自启配置文件但尚未向系统注册加载，点击一键注册使其开机自启且关闭软件不断网。".into()
            } else {
                "尚未开启开机自启。开启后重启 Mac 登录即自动拉起 sing-box，关掉本软件也不会中断代理连接。".into()
            },
            action_id: Some("enable_autostart".into()),
            action_label: Some("一键开启开机自启".into()),
            secondary_action_id: Some("open_login_items_settings".into()),
            secondary_action_label: Some("登录项设置".into()),
        });
    }

    // 12. macOS App Management (TCC kTCCServiceSystemPolicyAppBundles — mandatory before app use)
    let app_mgmt = inspect_app_management_status();
    if app_mgmt.granted && !app_mgmt.needs_restart {
        items.push(PreflightItem {
            id: "app_management".into(),
            title: "12. macOS「App 管理」权限 (TCC)".into(),
            status: CheckStatus::Ok,
            detail: "已获 macOS「App 管理」权限并生效，可安全安装和更新隔离所需的本地应用组件。".into(),
            action_id: Some("open_app_management_settings".into()),
            action_label: Some("查看系统权限".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if app_mgmt.needs_restart {
        items.push(PreflightItem {
            id: "app_management".into(),
            title: "12. macOS「App 管理」权限 (TCC)".into(),
            status: CheckStatus::Missing,
            detail: "已在系统设置开启「App 管理」权限，但 macOS 要求退出并重新打开 Isola 后才会正式生效。".into(),
            action_id: Some("open_app_management_settings".into()),
            action_label: Some("打开 App 管理".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else {
        items.push(PreflightItem {
            id: "app_management".into(),
            title: "12. macOS「App 管理」权限 (TCC)".into(),
            status: CheckStatus::Missing,
            detail: "尚未授予「App 管理」权限：请在「系统设置 → 隐私与安全性 → App 管理」开启 Isola 并重启应用。".into(),
            action_id: Some("open_app_management_settings".into()),
            action_label: Some("前往「App 管理」授权".into()),
            secondary_action_id: Some("reveal_app_in_finder".into()),
            secondary_action_label: Some("在访达中显示".into()),
        });
    }

    // 13. macOS System Notification permission (for actionable Clash failover alerts)
    let notif_auth = crate::notifications::macos_notifications::auth_status();
    let notification_granted = notif_auth.is_granted();
    let notification_permission = notif_auth.as_str().to_string();
    match notif_auth {
        crate::notifications::NotificationAuthStatus::Authorized
        | crate::notifications::NotificationAuthStatus::Provisional => {
            items.push(PreflightItem {
                id: "notifications".into(),
                title: "13. macOS 系统通知弹窗权限".into(),
                status: CheckStatus::Ok,
                detail: "已开启，Clash 节点巡检异常时可弹出可操作弹窗一键换节点。".into(),
                action_id: Some("send_test_notification".into()),
                action_label: Some("测试弹窗".into()),
                secondary_action_id: Some("open_notification_settings".into()),
                secondary_action_label: Some("通知设置".into()),
            });
        }
        crate::notifications::NotificationAuthStatus::NotAppBundle => {
            items.push(PreflightItem {
                id: "notifications".into(),
                title: "13. macOS 系统通知弹窗权限".into(),
                status: CheckStatus::Warning,
                detail: "开发模式不支持原生通知，打包 Isola.app 后生效。".into(),
                action_id: None,
                action_label: None,
                secondary_action_id: None,
                secondary_action_label: None,
            });
        }
        crate::notifications::NotificationAuthStatus::Denied => {
            items.push(PreflightItem {
                id: "notifications".into(),
                title: "13. macOS 系统通知弹窗权限".into(),
                status: CheckStatus::Missing,
                detail: "系统通知权限已关闭，巡检发现 Clash 节点异常时无法弹出告警。".into(),
                action_id: Some("open_notification_settings".into()),
                action_label: Some("开启通知权限".into()),
                secondary_action_id: Some("send_test_notification".into()),
                secondary_action_label: Some("测试弹窗".into()),
            });
        }
        _ => {
            items.push(PreflightItem {
                id: "notifications".into(),
                title: "13. macOS 系统通知弹窗权限".into(),
                status: CheckStatus::Missing,
                detail: "尚未开启系统通知，允许后可在 Clash 节点异常时弹出弹窗一键换节点。".into(),
                action_id: Some("request_notification_permission".into()),
                action_label: Some("开启通知权限".into()),
                secondary_action_id: Some("send_test_notification".into()),
                secondary_action_label: Some("测试弹窗".into()),
            });
        }
    }

    // Extra risk detectors (warnings, never block all_critical_ready)
    items.extend(build_extra_risk_items(magpie_base_url.as_deref()));

    let in_app_bundle = current_app_bundle_path().is_some();
    let critical_ids = [
        "singbox",
        "pf_guard",
        "clash_guard",
        "browser_broker",
        "claude_cli",
        "shell_path",
        "app_management",
    ];
    let all_critical_ready = items
        .iter()
        .filter(|i| critical_ids.contains(&i.id.as_str()))
        .all(|i| {
            if i.id == "app_management" && !in_app_bundle {
                return true;
            }
            if i.id == "browser_broker" && !state.persistence.browser_broker_enabled {
                return true;
            }
            match i.status {
                CheckStatus::Ok => true,
                // Non-actionable informational warnings (e.g. third-party Surge detected, or
                // Claude.app coexisting with a working CLI shim) must not permanently block readiness.
                CheckStatus::Warning => i.action_id.is_none(),
                CheckStatus::Missing => false,
            }
        })
        && pf_guard.active
        && (browser_broker_loaded || !state.persistence.browser_broker_enabled);

    let detected_local_proxy = clash_port.map(|port| format!("http://127.0.0.1:{port}"));

    PreflightReport {
        items,
        all_critical_ready,
        legacy_import_available: find_legacy_config_path().is_some(),
        legacy_info,
        magpie_detected,
        magpie_base_url,
        magpie_running,
        hub_dir: hub_root().to_string_lossy().to_string(),
        detected_local_proxy,
        clash_detected: clash_port.is_some(),
        clash_port,
        local_proxy_apps,
        docker_detected,
        docker_app_name,
        shadowed_claude_paths,
        claude_cli_version,
        detected_browsers,
        has_chromium_browser,
        has_adspower,
        has_isolated_browser,
        claude_cli_installed,
        shim_installed,
        shell_path_ready,
        singbox_ready,
        unguarded_shell_count: guards.unguarded_shell_count,
        legacy_nodes_remaining,
        pf_guard,
        clash_guard,
        browser_broker_loaded,
        singbox_sandbox_active,
        singbox_sandbox_detail,
        notification_permission,
        notification_granted,
    }
}

fn preflight_item(
    id: &str,
    title: &str,
    status: CheckStatus,
    detail: String,
    action: Option<(&str, &str)>,
    secondary: Option<(&str, &str)>,
) -> PreflightItem {
    PreflightItem {
        id: id.into(),
        title: title.into(),
        status,
        detail,
        action_id: action.map(|a| a.0.to_string()),
        action_label: action.map(|a| a.1.to_string()),
        secondary_action_id: secondary.map(|a| a.0.to_string()),
        secondary_action_label: secondary.map(|a| a.1.to_string()),
    }
}

fn build_pf_guard_item(st: &PfGuardStatus) -> PreflightItem {
    const TITLE: &str = "系统级断网护栏 (pf)";
    if st.active {
        preflight_item(
            "pf_guard",
            TITLE,
            CheckStatus::Ok,
            st.detail.clone(),
            Some(("repair_pf_guard", "重新部署")),
            Some(("uninstall_pf_guard", "卸载护栏")),
        )
    } else if !st.daemon_installed && !st.status_file_present {
        preflight_item(
            "pf_guard",
            TITLE,
            CheckStatus::Missing,
            format!(
                "{} 安装后由 root 守护进程在内核 pf 中拦截本机任何进程直连 Anthropic 官方 IP 段（仅限这些 IP 段；Sentry / Datadog 等第三方遥测地址不在其内），并每 {} 秒自动复核；未生效前将拒绝启动任何 Claude 会话。",
                st.detail,
                guard_spec::PF_GUARD_INTERVAL_SECS
            ),
            Some(("install_pf_guard", "一键安装护栏（需管理员密码）")),
            None,
        )
    } else {
        preflight_item(
            "pf_guard",
            TITLE,
            CheckStatus::Missing,
            format!("{} 护栏失效期间将拒绝启动任何 Claude 会话。", st.detail),
            Some(("repair_pf_guard", "一键修复护栏")),
            Some(("uninstall_pf_guard", "卸载")),
        )
    }
}

fn build_clash_guard_item(st: &ClashGuardStatus) -> PreflightItem {
    const TITLE: &str = "Clash Claude 拦截规则";
    if !st.verge_detected {
        let status = if st.other_clash_client.is_some() {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        };
        return preflight_item("clash_guard", TITLE, status, st.detail.clone(), None, None);
    }
    if st.effective {
        preflight_item(
            "clash_guard",
            TITLE,
            CheckStatus::Ok,
            st.detail.clone(),
            Some(("apply_clash_guard", "重新写入")),
            None,
        )
    } else if st.injected {
        preflight_item(
            "clash_guard",
            TITLE,
            CheckStatus::Missing,
            st.detail.clone(),
            Some(("apply_and_restart_clash_guard", "一键重启 Clash 生效")),
            Some(("apply_clash_guard", "仅重新写入")),
        )
    } else {
        preflight_item(
            "clash_guard",
            TITLE,
            CheckStatus::Missing,
            format!(
                "{} 一键写入会在 Clash Verge 全局及各订阅的增强脚本末尾追加标记区块（保留你的原有逻辑并自动备份），仅置顶 Claude 域名与 Anthropic IP 段的 REJECT，不改动任何节点或策略组。",
                st.detail
            ),
            Some(("apply_and_restart_clash_guard", "一键写入并重启 Clash")),
            Some(("apply_clash_guard", "仅写入不重启")),
        )
    }
}

fn build_singbox_sandbox_item(active: bool, detail: &str, singbox_ready: bool) -> PreflightItem {
    const TITLE: &str = "sing-box 内核网络沙箱 (L4 sandbox-exec)";
    if active {
        preflight_item(
            "singbox_sandbox",
            TITLE,
            CheckStatus::Ok,
            detail.to_string(),
            None,
            None,
        )
    } else if singbox_ready {
        preflight_item(
            "singbox_sandbox",
            TITLE,
            CheckStatus::Warning,
            detail.to_string(),
            Some(("reload_singbox_sandbox", "重载并启用沙箱")),
            None,
        )
    } else {
        preflight_item(
            "singbox_sandbox",
            TITLE,
            CheckStatus::Warning,
            detail.to_string(),
            None,
            None,
        )
    }
}

fn build_browser_broker_item(loaded: bool, enabled_in_settings: bool) -> PreflightItem {
    const TITLE: &str = "沙箱外浏览器中转 (LaunchAgent)";
    if loaded {
        preflight_item(
            "browser_broker",
            TITLE,
            CheckStatus::Ok,
            format!(
                "{} 已加载：沙箱内的 Claude 只把登录链接放入队列，由该中转在沙箱外用对应账号的隔离浏览器打开。",
                guard_spec::BROWSER_BROKER_LABEL
            ),
            None,
            None,
        )
    } else if !enabled_in_settings {
        preflight_item(
            "browser_broker",
            TITLE,
            CheckStatus::Warning,
            "已在「设置」中关闭后台常驻：关闭期间沙箱内 /login 不会自动拉起隔离浏览器，如需使用可在「设置」或点右侧重新注册。".into(),
            Some(("ensure_browser_broker", "重新注册中转")),
            None,
        )
    } else {
        preflight_item(
            "browser_broker",
            TITLE,
            CheckStatus::Missing,
            "浏览器中转 LaunchAgent 未加载：Chrome 无法在 L1 沙箱内启动，/login 链接将无法自动打开。点击一键注册（无需管理员权限）。".into(),
            Some(("ensure_browser_broker", "一键注册中转")),
            None,
        )
    }
}

fn build_extra_risk_items(magpie_base_url: Option<&str>) -> Vec<PreflightItem> {
    let mut out = Vec::new();

    let ide_bins = detect_ide_bundled_claude_binaries();
    out.push(if ide_bins.is_empty() {
        preflight_item(
            "ide_claude_binaries",
            "IDE 内置 Claude 二进制",
            CheckStatus::Ok,
            "未发现绕过垫片的 IDE 内置 claude（VS Code / Cursor / Windsurf 扩展自带的 claude 会被自动重定向到本软件垫片）。".into(),
            None,
            None,
        )
    } else {
        preflight_item(
            "ide_claude_binaries",
            "IDE 内置 Claude 二进制",
            CheckStatus::Missing,
            format!(
                "发现 IDE 扩展自带的 claude（{}）。它们不经过 ~/.local/bin/claude 垫片：没有 L1 沙箱、没有账号专属端口，也没有垫片注入的禁遥测设置。L2 pf 与 L3 Clash 只拦截 Anthropic 官方 API / claude.ai 的 IP 段和域名；它的遥测（Sentry / Datadog / Statsig）不在其内，除非 ~/.claude/settings.json 的 env 把代理指向本软件的 sing-box 端口，否则仍会以本机真实 IP 发出。安装垫片后本软件会自动把它们重定向到垫片；仍显示此项说明垫片未安装或重定向失败（见顶部提示），请先安装垫片或卸载该扩展。",
                ide_bins.join("；")
            ),
            None,
            None,
        )
    });

    match detect_chrome_remote_debugging() {
        Some(owners) => out.push(preflight_item(
            "chrome_remote_debugging",
            "Chrome 远程调试端口 9222",
            CheckStatus::Warning,
            format!(
                "检测到 9222 远程调试端口正在监听（进程：{}）。任何本机程序都可借此控制浏览器、读取 Cookie 或以日常浏览器（真实 IP）打开 claude.ai。请在 chrome://inspect/#remote-debugging 关闭远程调试，并移除 --remote-debugging-port=9222 启动参数。",
                if owners.is_empty() { "未知".to_string() } else { owners.join("、") }
            ),
            Some(("open_chrome_inspect", "打开 Chrome 调试设置")),
            None,
        )),
        None => out.push(preflight_item(
            "chrome_remote_debugging",
            "Chrome 远程调试端口 9222",
            CheckStatus::Ok,
            "未检测到 9222 远程调试端口监听。".into(),
            None,
            None,
        )),
    }

    let env_risks = detect_claude_settings_env_risks();
    out.push(if env_risks.is_empty() {
        preflight_item(
            "claude_settings_env",
            "~/.claude/settings.json 环境变量",
            CheckStatus::Ok,
            "settings.json 的 env 中未设置 HTTP(S)_PROXY / ANTHROPIC_BASE_URL。".into(),
            None,
            None,
        )
    } else {
        let list: Vec<String> = env_risks
            .iter()
            .map(|(k, v)| {
                let is_magpie = k.eq_ignore_ascii_case("ANTHROPIC_BASE_URL")
                    && magpie_base_url.map(|m| m == v.trim()).unwrap_or(false);
                let is_hub_proxy =
                    !k.eq_ignore_ascii_case("ANTHROPIC_BASE_URL") && hub_owned_proxy_port(v).is_some();
                if is_magpie {
                    format!("{k}={v}（Magpie 本地地址）")
                } else if is_hub_proxy {
                    format!("{k}={v}（本软件 sing-box 专属端口，请保留）")
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        preflight_item(
            "claude_settings_env",
            "~/.claude/settings.json 环境变量",
            CheckStatus::Warning,
            format!(
                "检测到 {}。Claude Code 会把这些 env 注入所有使用默认 ~/.claude 的会话（含 IDE 扩展）：HTTP(S)_PROXY 会把流量导向该代理（若是 Clash 端口则绕开账号专属出口），ANTHROPIC_BASE_URL 会把 API 请求发往该地址。本软件的官方账号使用独立 CLAUDE_CONFIG_DIR 不受影响。若为 Magpie 本地地址或本软件 sing-box 专属端口属正常，请勿删除（删掉后 IDE 扩展等默认会话的遥测可能以真实 IP 直连）；其余建议删除。",
                list.join("、")
            ),
            None,
            None,
        )
    });

    let legacy_agents = legacy_launch_agent_paths();
    out.push(if legacy_agents.is_empty() {
        preflight_item(
            "legacy_launch_agents",
            "旧版代理自启项 (LaunchAgents)",
            CheckStatus::Ok,
            "未发现旧版 local.claude-proxy / local.claude-vless 自启配置。".into(),
            None,
            None,
        )
    } else {
        preflight_item(
            "legacy_launch_agents",
            "旧版代理自启项 (LaunchAgents)",
            CheckStatus::Warning,
            format!(
                "发现旧版自启配置（{}），开机会拉起旧 Docker 代理，与本软件的 fail-closed 内核并存易造成误用。一键停用会先备份到 backups/ 再移除（不影响其他 Docker 容器）。",
                legacy_agents
                    .iter()
                    .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            Some(("stop_legacy_docker", "一键停用旧自启")),
            None,
        )
    });

    match detect_port_7890_listener() {
        Some(owners) => out.push(preflight_item(
            "proxy_port_7890",
            "默认代理端口 7890 特征",
            CheckStatus::Warning,
            format!(
                "检测到常见默认代理端口 7890 正在监听（进程：{}）。部分反代理指纹探针会扫描本地 7890 端口并打标；建议将 Clash / NekoBox 混合端口改为非 7890（如 7897）。",
                if owners.is_empty() { "未知".to_string() } else { owners.join("、") }
            ),
            None,
            None,
        )),
        None => out.push(preflight_item(
            "proxy_port_7890",
            "默认代理端口 7890 特征",
            CheckStatus::Ok,
            "未检测到 7890 默认代理端口监听。".into(),
            None,
            None,
        )),
    }

    let hosts_hits = detect_etc_hosts_claude_entries();
    out.push(if hosts_hits.is_empty() {
        preflight_item(
            "etc_hosts_claude",
            "/etc/hosts 域名劫持检查",
            CheckStatus::Ok,
            "未在 /etc/hosts 发现 Claude / Anthropic 相关静态映射。".into(),
            None,
            None,
        )
    } else {
        preflight_item(
            "etc_hosts_claude",
            "/etc/hosts 域名劫持检查",
            CheckStatus::Warning,
            format!(
                "在 /etc/hosts 发现 Claude / 遥测相关静态映射（{}）。残留的 DIY hosts 规则可能干扰正常代理路由或指向非预期 IP，建议检查清理。",
                hosts_hits.join("、")
            ),
            None,
            None,
        )
    });

    out
}

/// Download and install official SagerNet/sing-box binary for the real host macOS CPU architecture
/// (arm64 on Apple Silicon even under Rosetta 2, amd64 on Intel). Automatically probes local system/
/// Clash HTTP proxy with direct fallback and avoids `api.github.com` unauthenticated rate limits.
pub async fn install_singbox_binary(download_proxy: Option<&str>) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let darwin_arch = match sys_fast::host_cpu_arch() {
        "aarch64" => "darwin-arm64",
        "x86_64" => "darwin-amd64",
        other => return Err(format!("不支持的 CPU 架构: {other}")),
    };
    let arch_token = format!("{darwin_arch}.tar.gz");
    let candidates = download_proxy_candidates(download_proxy);
    let mut last_err = String::new();
    let mut fetched: Option<(String, Vec<u8>)> = None;

    for proxy_opt in &candidates {
        let route_label = proxy_opt
            .as_deref()
            .map(|p| format!("代理 {p}"))
            .unwrap_or_else(|| "直连".to_string());
        let client = match build_streaming_http_client(proxy_opt.as_deref(), 15, 45) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        let tag = match resolve_github_latest_tag(&client, "SagerNet/sing-box").await {
            Ok(t) => t,
            Err(e) => {
                last_err = format!("查询 sing-box 最新版本失败 ({route_label}): {e}");
                continue;
            }
        };
        let ver_clean = tag.trim_start_matches('v');
        let direct_url = format!(
            "https://github.com/SagerNet/sing-box/releases/download/{tag}/sing-box-{ver_clean}-{arch_token}"
        );
        let safe_url = match validate_github_asset_url(&direct_url) {
            Ok(u) => u,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        let mut resp = match client.get(safe_url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = format!(
                    "下载 sing-box {tag} 失败 ({route_label}): HTTP {}",
                    r.status()
                );
                continue;
            }
            Err(e) => {
                last_err = format!("下载 sing-box 失败 ({route_label}): {e}");
                continue;
            }
        };

        let mut bytes = Vec::new();
        let mut read_ok = true;
        while let Some(chunk_res) = resp.chunk().await.transpose() {
            match chunk_res {
                Ok(chunk) => {
                    if bytes.len() + chunk.len() > 128 * 1024 * 1024 {
                        last_err = "sing-box 安装包大小超出预期上限".to_string();
                        read_ok = false;
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Err(e) => {
                    last_err = format!("读取 sing-box 安装包失败 ({route_label}): {e}");
                    read_ok = false;
                    break;
                }
            }
        }
        if read_ok && !bytes.is_empty() {
            fetched = Some((tag, bytes));
            break;
        }
    }

    let (tag, bytes) = fetched.ok_or_else(|| {
        format!(
            "下载 sing-box 失败（若在国内直连 GitHub 超时，可在上方填写下载代理如 http://127.0.0.1:7897）: {last_err}"
        )
    })?;

    let gz = GzDecoder::new(Cursor::new(bytes));
    let mut archive = Archive::new(gz);
    let mut bin_bytes: Option<Vec<u8>> = None;

    for entry_res in archive
        .entries()
        .map_err(|e| format!("解压 sing-box 压缩包失败: {e}"))?
    {
        let mut entry = entry_res.map_err(|e| format!("读取压缩包条目失败: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("读取条目路径失败: {e}"))?;
        if path.file_name().and_then(|n| n.to_str()) == Some("sing-box") {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut buf)
                .map_err(|e| format!("提取 sing-box 二进制失败: {e}"))?;
            bin_bytes = Some(buf);
            break;
        }
    }

    let raw_bin = bin_bytes.ok_or_else(|| "压缩包内未找到 sing-box 可执行文件".to_string())?;
    let target = singbox_bin_path();
    atomic_write(&target, &raw_bin, 0o755)?;

    let _ = Command::new("/usr/bin/xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(&target)
        .output();

    if !crate::singbox::is_macho_compatible_with_host(&target) {
        let _ = fs::remove_file(&target);
        return Err("下载的 sing-box 与当前 Mac CPU 架构不匹配，已中止安装".to_string());
    }

    let version = get_singbox_version(&target)
        .ok_or_else(|| "sing-box 已写入但执行 version 校验失败".to_string())?;
    if !crate::singbox::is_singbox_version_supported(&version) {
        return Err(format!("下载的 sing-box 版本过低（需要 >= 1.11）：{version}"));
    }

    Ok(ActionFeedback {
        ok: true,
        message: format!("内置 sing-box ({tag}) 下载并校验成功"),
        detail: Some(version),
    })
}

/// Automatically download official Google Chrome Universal DMG (auto-probing local proxy + direct
/// fallback, streaming straight to disk), strictly verify Google Apple Team ID (EQHXZ8M8AV),
/// and install to `/Applications/Google Chrome.app` (falling back to `~/Applications/` for non-admin users).
pub async fn install_chrome_app(
    _state: &AppState,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    if let Some(existing) = find_app_bundle(&["Google Chrome.app"]) {
        return Ok(ActionFeedback {
            ok: true,
            message: format!("Google Chrome 已安装在 {}", existing.display()),
            detail: None,
        });
    }

    ensure_hub_dirs()?;
    let work_id = Uuid::new_v4().to_string();
    let dmg_path = hub_root()
        .join("runtime")
        .join(format!("Chrome-{work_id}.dmg"));
    let mount_point = hub_root()
        .join("runtime")
        .join(format!("Chrome-mnt-{work_id}"));

    let candidates = download_proxy_candidates(download_proxy);
    let mut last_err = String::new();
    let mut downloaded = false;

    for proxy_opt in &candidates {
        let route_label = proxy_opt
            .as_deref()
            .map(|p| format!("代理 {p}"))
            .unwrap_or_else(|| "直连".to_string());
        let client = match build_streaming_http_client(proxy_opt.as_deref(), 20, 60) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let mut resp = match client
            .get("https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = format!("下载 Chrome HTTP 错误 ({route_label}): {}", r.status());
                continue;
            }
            Err(e) => {
                last_err = format!("下载 Google Chrome 安装包失败 ({route_label}): {e}");
                continue;
            }
        };

        let _ = fs::remove_file(&dmg_path);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dmg_path)
        {
            Ok(f) => f,
            Err(e) => return Err(format!("创建临时 Chrome DMG 失败: {e}")),
        };
        let mut total: u64 = 0;
        let mut ok = true;
        while let Some(chunk_res) = resp.chunk().await.transpose() {
            match chunk_res {
                Ok(chunk) => {
                    total += chunk.len() as u64;
                    if total > 1024 * 1024 * 1024 {
                        last_err = "Chrome DMG 大小超出上限".to_string();
                        ok = false;
                        break;
                    }
                    if let Err(e) = file.write_all(&chunk) {
                        last_err = format!("写入 Chrome DMG 失败: {e}");
                        ok = false;
                        break;
                    }
                }
                Err(e) => {
                    last_err = format!("读取 Chrome DMG 流失败 ({route_label}): {e}");
                    ok = false;
                    break;
                }
            }
        }
        drop(file);
        if ok && total > 10 * 1024 * 1024 {
            downloaded = true;
            break;
        }
        let _ = fs::remove_file(&dmg_path);
    }

    if !downloaded {
        return Err(format!(
            "下载 Google Chrome 安装包失败（可先配置下载代理或重试）: {last_err}"
        ));
    }

    fs::create_dir_all(&mount_point).map_err(|e| format!("创建挂载目录失败: {e}"))?;
    let _ = fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o700));

    let attach = Command::new("/usr/bin/hdiutil")
        .stdin(Stdio::null())
        .args([
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-quiet",
            "-mountpoint",
        ])
        .arg(&mount_point)
        .arg(&dmg_path)
        .output()
        .map_err(|e| format!("挂载 Chrome DMG 失败: {e}"))?;

    if !attach.status.success() {
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err(format!(
            "挂载 Chrome DMG 失败: {}",
            String::from_utf8_lossy(&attach.stderr).trim()
        ));
    }

    let src_app = mount_point.join("Google Chrome.app");
    if !src_app.is_dir() {
        let _ = Command::new("/usr/bin/hdiutil")
            .stdin(Stdio::null())
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err("挂载的 DMG 中未找到 Google Chrome.app".to_string());
    }

    let requirement = format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{GOOGLE_TEAM_ID}\""
    );
    let sig_ok = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-R", &requirement])
        .arg(&src_app)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !sig_ok {
        let _ = Command::new("/usr/bin/hdiutil")
            .stdin(Stdio::null())
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err("Google Chrome 官方签名校验未通过，已终止安装！".to_string());
    }

    let direct = Command::new("/usr/bin/ditto")
        .arg(&src_app)
        .arg("/Applications/Google Chrome.app")
        .output();

    let mut install_dest = PathBuf::from("/Applications/Google Chrome.app");
    let mut installed = match direct {
        Ok(o) if o.status.success() && install_dest.is_dir() => true,
        _ => {
            let mut child = Command::new("/usr/bin/osascript")
                .args(["-", &src_app.to_string_lossy()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("拉起管理员授权弹窗失败: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                let script = "on run argv\nset srcPath to quoted form of (item 1 of argv)\ndo shell script \"rm -rf '/Applications/Google Chrome.app' && ditto \" & srcPath & \" '/Applications/Google Chrome.app'\" with administrator privileges\nend run\n";
                let _ = stdin.write_all(script.as_bytes());
            }
            let osa = child
                .wait_with_output()
                .map_err(|e| format!("等待管理员授权失败: {e}"))?;
            osa.status.success() && install_dest.is_dir()
        }
    };

    // Standard (non-admin) macOS users: fall back cleanly to ~/Applications/Google Chrome.app
    if !installed {
        let user_apps = home_dir().join("Applications");
        let _ = fs::create_dir_all(&user_apps);
        let user_dest = user_apps.join("Google Chrome.app");
        let _ = fs::remove_dir_all(&user_dest);
        if Command::new("/usr/bin/ditto")
            .arg(&src_app)
            .arg(&user_dest)
            .output()
            .is_ok_and(|o| o.status.success() && user_dest.is_dir())
        {
            installed = true;
            install_dest = user_dest;
        }
    }

    let _ = Command::new("/usr/bin/hdiutil")
        .stdin(Stdio::null())
        .args(["detach", "-quiet", "-force"])
        .arg(&mount_point)
        .output();
    let _ = fs::remove_file(&dmg_path);
    let _ = fs::remove_dir_all(&mount_point);

    if !installed {
        return Err("安装 Google Chrome 到 /Applications 与 ~/Applications 均未完成".to_string());
    }

    Ok(ActionFeedback {
        ok: true,
        message: format!(
            "Google Chrome 已通过官方签名校验并安装至 {}！",
            install_dest.display()
        ),
        detail: Some("后续账号 /login 将自动使用独立隔离 Profile，不会与日常浏览混用。".into()),
    })
}

/// Safely stop ONLY the legacy `claude-proxy-local` Docker container and its LaunchAgent,
/// NEVER touching any other Docker containers (databases, dev services, etc.)!
pub fn stop_legacy_docker_proxy() -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let mut notes = Vec::new();
    let docker_env_path = format!(
        "{}:/opt/homebrew/bin:/usr/local/bin:{}/.orbstack/bin:{}/.docker/bin:/Applications/Docker.app/Contents/Resources/bin",
        std::env::var("PATH").unwrap_or_default(),
        home_dir().display(),
        home_dir().display()
    );

    let legacy_state = home_dir().join("claude-proxy").join("state.json");
    let compose_file = fs::read_to_string(&legacy_state)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("compose_file").and_then(|x| x.as_str()).map(String::from));

    if let Some(cf) = compose_file {
        if Path::new(&cf).is_file() {
            let out = Command::new("docker")
                .env("PATH", &docker_env_path)
                .args(["compose", "-p", "claude-proxy-local", "-f", &cf, "down"])
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    notes.push("已停止旧版 claude-proxy-local Docker 代理容器".to_string());
                }
            }
        }
    }
    // Fallback direct stop ONLY for exact legacy container name
    let _ = Command::new("docker")
        .env("PATH", &docker_env_path)
        .args(["rm", "-f", "claude-proxy-local-sing-box-1"])
        .output();

    // Unload & archive legacy Docker autostart plist
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".to_string());
    for label in ["local.claude-proxy.docker", "local.claude-vless.docker"] {
        let old_plist = home_dir()
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{label}.plist"));
        if !old_plist.is_file() {
            continue;
        }
        let _ = Command::new("launchctl")
            .args(["bootout", &format!("gui/{uid}/{label}")])
            .output();
        if let Ok(bytes) = fs::read(&old_plist) {
            let _ = atomic_write(
                &hub_root().join("backups").join(format!("{label}.plist.bak")),
                &bytes,
                0o600,
            );
        }
        let _ = fs::remove_file(&old_plist);
        notes.push(format!("已移除旧版开机自启配置 {label}.plist（已备份到 backups/）"));
    }

    Ok(ActionFeedback {
        ok: true,
        message: if notes.is_empty() {
            "未检测到正在运行的旧版 Docker 代理容器".to_string()
        } else {
            "已安全停用旧版 Docker 代理（你的其他 Docker 容器未受任何影响）".to_string()
        },
        detail: if notes.is_empty() {
            None
        } else {
            Some(notes.join("；"))
        },
    })
}

fn is_node_region_restricted(node: &crate::models::ProxyNode) -> Option<&'static str> {
    node.last_probe
        .as_ref()
        .and_then(|p| p.country.as_deref())
        .and_then(crate::singbox::restricted_region_name)
}

/// Pick a fail-closed residential node from `state.nodes` for installing Claude Code CLI when
/// the user has imported nodes in Step 1 but has not yet bound a Claude account in Step 4.
/// Strictly refuses empty node pools and restricted-region nodes (HK/CN/RU/etc.).
fn pick_install_proxy_node(state: &AppState) -> Result<&crate::models::ProxyNode, String> {
    if state.nodes.is_empty() {
        return Err(
            "安全拦截：节点池为空！为防止向 claude.ai 暴露本机真实 IP 或共享机场 IP，请先在「IP 节点池」导入一个非受限地区的住宅节点后再安装 Claude Code。"
                .to_string(),
        );
    }
    let mut healthy: Vec<&crate::models::ProxyNode> = state
        .nodes
        .iter()
        .filter(|n| {
            is_node_region_restricted(n).is_none()
                && n.last_probe.as_ref().is_some_and(|p| p.ok)
        })
        .collect();
    if !healthy.is_empty() {
        healthy.sort_by_key(|n| {
            n.last_probe
                .as_ref()
                .and_then(|p| p.api_latency_ms)
                .unwrap_or(u64::MAX)
        });
        return Ok(healthy[0]);
    }
    if let Some(node) = state
        .nodes
        .iter()
        .find(|n| is_node_region_restricted(n).is_none())
    {
        return Ok(node);
    }
    let mut regions: Vec<&str> = state
        .nodes
        .iter()
        .filter_map(is_node_region_restricted)
        .collect();
    regions.sort_unstable();
    regions.dedup();
    Err(format!(
        "安全拦截：节点池中仅有受限地区节点（{}），禁止用于下载安装 Claude Code。请先导入美/日/欧等非受限地区的住宅节点。",
        regions.join("、")
    ))
}

/// Telemetry-blocking env vars safe to pass during `install.sh` / `claude install`.
/// CRITICAL: Do NOT include `DISABLE_UPDATES`, `DISABLE_AUTOUPDATER`, or
/// `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` here — `DISABLE_UPDATES=1` makes Anthropic's
/// native `claude install` print "Updates are disabled by your administrator" and exit 0
/// WITHOUT writing `~/.local/share/claude/versions/<ver>`! (Those stay enabled at runtime
/// inside the launcher shim.)
const INSTALL_TELEMETRY_DISABLE_ENV: &[(&str, &str)] = &[
    ("DO_NOT_TRACK", "1"),
    ("OTEL_SDK_DISABLED", "true"),
    ("DISABLE_TELEMETRY", "1"),
    ("DISABLE_ERROR_REPORTING", "1"),
    ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
];

/// Hardened `.curlrc` written into `CURL_HOME` during in-app Claude Code installation so every
/// `curl` call inside Anthropic's `install.sh` (version, manifest, ~340 MB macOS binary)
/// automatically retries transient residential-SOCKS5 / Clash-detour TLS resets (`curl (35)/(56)`).
const INSTALL_CURLRC_CONTENT: &[u8] = b"\
retry = 5
retry-delay = 2
retry-all-errors
connect-timeout = 20
keepalive-time = 15
";

fn format_install_proxy_route_note(
    node: Option<&crate::models::ProxyNode>,
    proxy_port: u16,
    override_socks_fallback: bool,
) -> String {
    match node {
        Some(n) if n.detour_enabled && n.detour_port != 0 => {
            let proto_tag = if override_socks_fallback {
                " [已自动改用 SOCKS5]"
            } else {
                ""
            };
            format!(
                "住宅节点「{}」{}（经 Clash :{} → 本地隔离端口 {}）",
                n.name, proto_tag, n.detour_port, proxy_port
            )
        }
        Some(n) => format!("住宅节点「{}」（本地隔离端口 {}）", n.name, proxy_port),
        None => format!("住宅节点代理 (http://127.0.0.1:{proxy_port})"),
    }
}

fn redact_url_credentials_in_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let token_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']'))
            .unwrap_or(after_scheme.len());
        let authority_and_path = &after_scheme[..token_end];
        let authority_end = authority_and_path
            .find('/')
            .unwrap_or(authority_and_path.len());
        let authority = &authority_and_path[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(&rest[..scheme_pos + 3]);
            out.push_str("***@");
            out.push_str(&authority[at_pos + 1..]);
            out.push_str(&authority_and_path[authority_end..]);
            rest = &after_scheme[token_end..];
        } else {
            out.push_str(&rest[..scheme_pos + 3 + token_end]);
            rest = &after_scheme[token_end..];
        }
    }
    out.push_str(rest);
    out
}

/// Extract the most recent `ERROR`/`FATAL` (or `WARN`) line from an ephemeral `sing-box` stderr
/// log so upstream Clash/SOCKS5 failures (`EOF`, `502`, auth errors) are surfaced instead of only
/// curl's opaque `(35) Connection reset by peer`.
fn extract_singbox_error_tail(log_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(log_path).ok()?;
    let picked = raw
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && (l.contains("ERROR") || l.contains("FATAL")))
        .or_else(|| {
            raw.lines()
                .rev()
                .map(str::trim)
                .find(|l| !l.is_empty() && l.contains("WARN"))
        })?;
    let trimmed = if let Some(idx) = picked.find("connection:") {
        &picked[idx..]
    } else if let Some(idx) = picked.find("ERROR") {
        &picked[idx..]
    } else if let Some(idx) = picked.find("FATAL") {
        &picked[idx..]
    } else {
        picked
    };
    let clean = redact_url_credentials_in_line(trimmed);
    let mut s: String = clean.chars().take(220).collect();
    if clean.chars().count() > 220 {
        s.push('…');
    }
    Some(s)
}

fn validate_downloaded_install_script(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("官方安装脚本内容为空".to_string());
    }
    let head_lower = trimmed
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    if head_lower.starts_with("<!doctype") || head_lower.starts_with("<html") {
        return Err(
            "claude.ai 返回了 HTML 拦截页而非安装脚本（该出口 IP 可能被 Cloudflare 挑战或限流）"
                .to_string(),
        );
    }
    if !trimmed.starts_with("#!") {
        return Err("下载到的内容不是有效的 Shell 安装脚本".to_string());
    }
    Ok(())
}

fn collect_cmd_output_snippet(o: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&o.stderr);
    let stdout = String::from_utf8_lossy(&o.stdout);
    stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Fast fail-closed TLS check through the local `sing-box` proxy (zero Anthropic contact, safe for
/// unprobed nodes) verifying the full `sing-box -> Clash detour -> residential SOCKS5 -> TLS` chain.
fn probe_install_proxy_tunnel(proxy: &str) -> Result<(), String> {
    let out = Command::new("/usr/bin/curl")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-q",
            "--noproxy",
            "",
            "--proxy",
            proxy,
            "--connect-timeout",
            "10",
            "--max-time",
            "15",
            "--retry",
            "1",
            "--retry-delay",
            "1",
            "--retry-all-errors",
            "-fsS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "https://www.gstatic.com/generate_204",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("启动连通性预检失败: {e}"))?;
    let code: u16 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    if out.status.success() && matches!(code, 200 | 204) {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .last()
        .unwrap_or("")
        .to_string();
    if err.is_empty() {
        Err(format!("HTTP {code}"))
    } else {
        Err(err)
    }
}

/// Verify Clash detour mode & active leaf health upfront for a `detour_enabled` node before
/// spawning/downloading, catching `Direct` mode immediately and auto-healing a dead Clash leaf.
fn ensure_clash_detour_ready_for_install(
    node: &crate::models::ProxyNode,
) -> Result<Option<String>, String> {
    if !node.detour_enabled || node.detour_port == 0 {
        return Ok(None);
    }
    ensure_node_clash_detour_listening(node)?;
    let cd = crate::antigravity::inspect_clash_detour_health();
    if cd.checked && cd.mode.as_deref() == Some("direct") {
        return Err(format!(
            "节点「{}」已开启 Clash 跳板（:{}），但 Clash 当前处于「直连 (Direct)」模式，无法安全中转住宅代理（握手会被重置）。请先在 Clash Verge 切回「规则 (Rule)」模式后重试。",
            node.name, node.detour_port
        ));
    }
    if cd.checked && !cd.ok && cd.clash_running {
        if let Ok(fb) = crate::antigravity::switch_clash_detour_to_healthy_node(None) {
            std::thread::sleep(Duration::from_millis(150));
            return Ok(Some(fb.message));
        }
    }
    Ok(None)
}

/// Multi-level Clash detour failover for residential nodes when the active Clash airport leaf
/// drops/resets residential SOCKS5 handshakes (even if Clash's own `gstatic` test looked alive).
/// Restores the original Clash selection if no candidate fixes the residential tunnel.
fn try_clash_failover_for_install(proxy: &str) -> Option<String> {
    let (cd_live, Some(plan)) = crate::antigravity::prepare_clash_detour_failover(true) else {
        return None;
    };
    let mut prev_leaf = if plan.original_leaf.is_empty() {
        plan.original_selection.clone()
    } else {
        plan.original_leaf.clone()
    };
    let steps = plan.pick_steps_for_failover(4, 2);
    for step in &steps {
        let after = match crate::antigravity::select_clash_group_proxy(
            &step.selector_group,
            &step.proxy_name,
            Some(&prev_leaf),
        ) {
            Ok(a) if a.ok => a,
            _ => continue,
        };
        prev_leaf = after
            .leaf_proxy
            .clone()
            .unwrap_or_else(|| step.proxy_name.clone());
        std::thread::sleep(Duration::from_millis(150));
        if probe_install_proxy_tunnel(proxy).is_ok() {
            return Some(format!("已自动切换 Clash 跳板至「{}」", step.proxy_name));
        }
    }
    // If Clash was originally healthy and no candidate repaired the residential tunnel, restore
    // the user's original selector choices so we never leave Clash scrambled.
    if cd_live.ok {
        for (grp, orig) in plan.original_selections.iter().rev() {
            let _ = crate::antigravity::select_clash_group_proxy(grp, orig, None);
        }
    }
    None
}

fn format_install_failure_error(
    via_note: &str,
    phase: &str,
    reason: &str,
    detour_enabled: bool,
    sb_log_path: Option<&Path>,
) -> String {
    let sb_hint = sb_log_path
        .and_then(extract_singbox_error_tail)
        .map(|e| format!("；底层代理日志：{e}"))
        .unwrap_or_default();
    let clash_hint = if detour_enabled {
        let cd = crate::antigravity::inspect_clash_detour_health();
        if cd.checked && cd.mode.as_deref() == Some("direct") {
            "Clash 当前处于「直连 (Direct)」模式，请先在 Clash Verge 切回「规则 (Rule)」模式后重试。"
                .to_string()
        } else if let Some(ref leaf) = cd.leaf_proxy {
            format!(
                "请先在「IP 节点池」点击该节点「测速」，确认 Clash 处于「规则」模式且当前跳板节点「{leaf}」可稳定连通住宅代理后重试。"
            )
        } else {
            "请先在「IP 节点池」点击该节点「测速」，并确认 Clash 处于「规则」模式且节点可用后重试。"
                .to_string()
        }
    } else {
        "请确认该节点可用（可在「IP 节点池」先点测速）后重试。".to_string()
    };
    format!("经{via_note}{phase}失败：{reason}{sb_hint}。{clash_hint}")
}

/// Hard-gated Claude Code installer: NEVER hits claude.ai directly or via shared Clash (7897/7890)!
/// Runs directly in-app (no Terminal popup, no AppleScript, no shell-quoting bugs) via an active
/// hub sing-box account port or an auto-spawned fail-closed, L4-sandboxed temporary sing-box
/// proxy (guaranteed cleanup on exit). Handles Clash-detour preflight/failover, HTTP->SOCKS5
/// fallback, and curl retry resilience across the ~340 MB native binary download. Re-mounts the
/// global shim immediately if enabled.
pub fn install_claude_cli_in_terminal(
    state: &AppState,
    singbox: &SingboxManager,
) -> Result<ActionFeedback, String> {
    struct EphemeralInstallProxyGuard {
        ephemeral: Option<(u32, PathBuf)>,
        registry: std::sync::Arc<Mutex<Vec<(u32, PathBuf)>>>,
        clean_dir: PathBuf,
    }
    impl EphemeralInstallProxyGuard {
        fn replace_ephemeral(&mut self, next: (u32, PathBuf)) {
            if let Some((old_pid, ref old_cfg)) = self.ephemeral.take() {
                crate::singbox::terminate_inspector_process(old_pid, old_cfg);
                if let Ok(mut list) = self.registry.lock() {
                    list.retain(|(p, _)| *p != old_pid);
                }
            }
            self.ephemeral = Some(next);
        }
    }
    impl Drop for EphemeralInstallProxyGuard {
        fn drop(&mut self) {
            if let Some((pid, ref cfg)) = self.ephemeral {
                crate::singbox::terminate_inspector_process(pid, cfg);
                if let Ok(mut list) = self.registry.lock() {
                    list.retain(|(p, _)| *p != pid);
                }
            }
            let _ = fs::remove_dir_all(&self.clean_dir);
        }
    }

    // Everything the installer reads its config from must be a clean directory: install.sh's own
    // curl (~/.curlrc) and final `claude install` (`env` in ~/.claude/settings.json) would
    // otherwise override or bypass the residential node proxy.
    let clean_dir = hub_root().join("runtime").join("install-clean");
    let mut guard = EphemeralInstallProxyGuard {
        ephemeral: None,
        registry: singbox.inspector_registry(),
        clean_dir: clean_dir.clone(),
    };
    let _ = fs::remove_dir_all(&clean_dir);
    fs::create_dir_all(&clean_dir).map_err(|e| format!("创建安装隔离目录失败: {e}"))?;
    atomic_write(&clean_dir.join(".curlrc"), INSTALL_CURLRC_CONTENT, 0o600)?;

    let cache_dir = clean_dir.join("cache");
    let tmp_sub = clean_dir.join("tmp");
    fs::create_dir_all(&cache_dir).map_err(|e| format!("创建安装缓存目录失败: {e}"))?;
    fs::create_dir_all(&tmp_sub).map_err(|e| format!("创建安装临时目录失败: {e}"))?;
    let sb_log_path = clean_dir.join("singbox-install.log");

    let mut clash_switch_note: Option<String> = None;
    let mut used_socks_fallback = false;

    let (mut proxy_port, active_node, spawned_ephemeral): (
        u16,
        Option<crate::models::ProxyNode>,
        bool,
    ) = if let Some((node_id, port)) = crate::hardware_slots::claude_node_port(state) {
        let backing = state.nodes.iter().find(|n| n.id == node_id).cloned();
        if let Some(ref n) = backing {
            clash_switch_note = ensure_clash_detour_ready_for_install(n)?;
        }
        (port, backing, false)
    } else {
        let node = pick_install_proxy_node(state)?.clone();
        clash_switch_note = ensure_clash_detour_ready_for_install(&node)?;
        let (port, pid, tmp_cfg) =
            singbox.spawn_inspector_proxy_with_log(&node, Some(&sb_log_path))?;
        guard.replace_ephemeral((pid, tmp_cfg));
        (port, Some(node), true)
    };

    let mut proxy = format!("http://127.0.0.1:{proxy_port}");
    let detour_enabled = active_node.as_ref().is_some_and(|n| n.detour_enabled);
    let sb_log_opt = spawned_ephemeral.then_some(sb_log_path.as_path());
    let mut retried_with_clash_failover = false;

    // Pre-flight the full `sing-box -> Clash detour -> residential SOCKS5 -> TLS` tunnel before
    // fetching the ~340 MB installer so broken Clash airport leaves or HTTP-CONNECT-resetting
    // residential proxies are automatically healed in seconds instead of failing opaquely.
    if let Err(first_probe_err) = probe_install_proxy_tunnel(&proxy) {
        let mut healed = false;
        if detour_enabled {
            retried_with_clash_failover = true;
            if let Some(note) = try_clash_failover_for_install(&proxy) {
                clash_switch_note = Some(note);
                healed = true;
            }
        }
        if !healed && spawned_ephemeral {
            if let Some(ref n) = active_node {
                if n.protocol == crate::models::Protocol::Http {
                    if let Some(socks_node) =
                        crate::singbox::switch_residential_protocol(n, crate::models::Protocol::Socks)
                    {
                        if let Ok((p2, pid2, cfg2)) =
                            singbox.spawn_inspector_proxy_with_log(&socks_node, Some(&sb_log_path))
                        {
                            let proxy2 = format!("http://127.0.0.1:{p2}");
                            if probe_install_proxy_tunnel(&proxy2).is_ok() {
                                guard.replace_ephemeral((pid2, cfg2));
                                proxy_port = p2;
                                proxy = proxy2;
                                used_socks_fallback = true;
                                healed = true;
                            } else {
                                crate::singbox::terminate_inspector_process(pid2, &cfg2);
                                if let Ok(mut list) = guard.registry.lock() {
                                    list.retain(|(p, _)| *p != pid2);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !healed {
            let via_note = format_install_proxy_route_note(
                active_node.as_ref(),
                proxy_port,
                used_socks_fallback,
            );
            return Err(format_install_failure_error(
                &via_note,
                "预检连通性",
                &first_probe_err,
                detour_enabled,
                sb_log_opt,
            ));
        }
    }

    let home = home_dir();
    // Deliberately omit ~/.local/bin from PATH while install.sh runs so an already-mounted
    // ~/.local/bin/claude shim can never be invoked before the real native binary is installed.
    let path_env = "/usr/bin:/bin:/usr/sbin:/sbin";
    let install_sh_path = clean_dir.join("install.sh");
    let user_env = std::env::var("USER").ok().filter(|u| !u.trim().is_empty());

    let fetch_install_script = |proxy_url: &str| -> Result<(), String> {
        let out = Command::new("/usr/bin/curl")
            .env_clear()
            .current_dir(&clean_dir)
            .env("HOME", &home)
            .env("PATH", path_env)
            .env("CURL_HOME", &clean_dir)
            .args([
                "-q",
                "--noproxy",
                "",
                "--proxy",
                proxy_url,
                "--connect-timeout",
                "20",
                "--max-time",
                "60",
                "--retry",
                "4",
                "--retry-delay",
                "2",
                "--retry-all-errors",
                "-fsSL",
                "-o",
            ])
            .arg(&install_sh_path)
            .arg("https://claude.ai/install.sh")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("启动 curl 拉取安装脚本失败: {e}"))?;
        if !out.status.success() {
            let snippet = collect_cmd_output_snippet(&out);
            return Err(if snippet.is_empty() {
                format!("退出码 {:?}", out.status.code())
            } else {
                snippet
            });
        }
        let body = fs::read_to_string(&install_sh_path)
            .map_err(|e| format!("读取已下载的安装脚本失败: {e}"))?;
        validate_downloaded_install_script(&body)
    };

    let run_install_script = |proxy_url: &str| -> Result<std::process::Output, String> {
        let mut cmd = Command::new("/bin/bash");
        cmd.env_clear()
            .current_dir(&clean_dir)
            .env("HOME", &home)
            .env("PATH", path_env)
            .env("TMPDIR", &tmp_sub)
            .env("XDG_CACHE_HOME", &cache_dir)
            .env("CLAUDE_CODE_TMPDIR", &tmp_sub)
            .env("CURL_HOME", &clean_dir)
            .env("CLAUDE_CONFIG_DIR", &clean_dir)
            .env("HTTP_PROXY", proxy_url)
            .env("HTTPS_PROXY", proxy_url)
            .env("ALL_PROXY", proxy_url)
            .env("http_proxy", proxy_url)
            .env("https_proxy", proxy_url)
            .env("all_proxy", proxy_url)
            .env("NODE_USE_ENV_PROXY", "1")
            .env("GLOBAL_AGENT_HTTP_PROXY", proxy_url)
            .env("GLOBAL_AGENT_HTTPS_PROXY", proxy_url)
            .env("NO_PROXY", "localhost,127.0.0.1,::1,[::1]")
            .env("no_proxy", "localhost,127.0.0.1,::1,[::1]")
            .envs(INSTALL_TELEMETRY_DISABLE_ENV.iter().copied())
            .arg(&install_sh_path)
            .stdin(Stdio::null());
        if let Some(ref user) = user_env {
            cmd.env("USER", user);
        }
        cmd.output()
            .map_err(|e| format!("启动 Claude Code 安装进程失败: {e}"))
    };

    // Phase 1: Download official install.sh cleanly (never pipe a partial stream to bash).
    if let Err(first_err) = fetch_install_script(&proxy) {
        let mut recovered = false;
        let mut final_err = first_err;
        if detour_enabled && !retried_with_clash_failover {
            retried_with_clash_failover = true;
            if let Some(note) = try_clash_failover_for_install(&proxy) {
                clash_switch_note = Some(note);
                match fetch_install_script(&proxy) {
                    Ok(()) => recovered = true,
                    Err(e2) => final_err = e2,
                }
            }
        }
        if !recovered {
            let via_note = format_install_proxy_route_note(
                active_node.as_ref(),
                proxy_port,
                used_socks_fallback,
            );
            return Err(format_install_failure_error(
                &via_note,
                "拉取官方安装脚本",
                &final_err,
                detour_enabled,
                sb_log_opt,
            ));
        }
    }

    // Phase 2: Execute install.sh (inner curls inherit retries/keepalive from $CURL_HOME/.curlrc).
    let mut out = run_install_script(&proxy)?;
    if !out.status.success() && detour_enabled && !retried_with_clash_failover {
        if let Some(note) = try_clash_failover_for_install(&proxy) {
            clash_switch_note = Some(note);
            out = run_install_script(&proxy)?;
        }
    }

    let via_note = format_install_proxy_route_note(
        active_node.as_ref(),
        proxy_port,
        used_socks_fallback,
    );

    if !out.status.success() {
        let snippet = collect_cmd_output_snippet(&out);
        let reason = if snippet.is_empty() {
            format!("退出码 {:?}", out.status.code())
        } else {
            snippet
        };
        return Err(format_install_failure_error(
            &via_note,
            "安装 Claude Code",
            &reason,
            detour_enabled,
            sb_log_opt,
        ));
    }

    // Re-point ~/.local/bin/claude back to our global shim immediately if the user had enabled it,
    // because Anthropic's install.sh replaces ~/.local/bin/claude with a symlink to the raw binary.
    let _ = repoint_global_shim_if_needed();

    let Some(installed_bin) = resolve_real_claude_bin() else {
        let snippet = collect_cmd_output_snippet(&out);
        let suffix = if snippet.is_empty() {
            String::new()
        } else {
            format!("（输出：{snippet}）")
        };
        return Err(format!(
            "安装脚本已退出，但未在 ~/.local/share/claude/versions 检测到原生 Claude Code 二进制{suffix}。请检查节点连通性后重试。"
        ));
    };
    let ver_note = installed_bin
        .file_name()
        .map(|s| format!(" v{}", s.to_string_lossy()))
        .unwrap_or_default();
    let shim_active = fs::read_link(home.join(".local").join("bin").join("claude"))
        .ok()
        .as_deref()
        == Some(shim_bin_path().as_path());
    let shim_note = if shim_active {
        "全局防泄垫片已自动保持接管。"
    } else {
        "请继续启用「全局防泄垫片」完成隔离。"
    };
    let clash_note = clash_switch_note
        .as_deref()
        .map(|n| format!("{n}；"))
        .unwrap_or_default();

    Ok(ActionFeedback {
        ok: true,
        message: format!("Claude Code 原生 CLI{ver_note} 已安装完成"),
        detail: Some(format!("{clash_note}已全程经{via_note}完成下载并禁用遥测，{shim_note}")),
    })
}

/// Marker: the user enabled the global shim (removed only by restore_previous_shim). While it exists,
/// automatic maintenance re-points ~/.local/bin/claude to the shim whenever something else re-points it.
fn shim_enabled_marker() -> PathBuf {
    hub_root().join("backups").join("shim-enabled")
}

/// Atomically swap ~/.local/bin/claude symlink to our unified claude-hub-shim, backing up old target first.
pub fn install_global_shim(state: &AppState) -> Result<ActionFeedback, String> {
    sync_runtime_scripts(state)?;
    point_cli_link_to_shim(true)?;
    let _ = atomic_write(&shim_enabled_marker(), b"1\n", 0o600);

    Ok(ActionFeedback {
        ok: true,
        message: "已原子启用多账号透明垫片 (~/.local/bin/claude)".into(),
        detail: Some("原有链接已自动备份，可随时一键回退；IDE / 第三方客户端与终端现在均由本软件统一调度。".into()),
    })
}

/// Back up the current ~/.local/bin/claude (link target or file) and atomically point it at the shim.
fn point_cli_link_to_shim(record_backup: bool) -> Result<(), String> {
    let local_bin = home_dir().join(".local").join("bin");
    fs::create_dir_all(&local_bin).map_err(|e| format!("创建 ~/.local/bin 失败: {e}"))?;
    let cli_link = local_bin.join("claude");
    let target = shim_bin_path();

    if !record_backup {
        // Automatic re-point: keep the user's original rollback backup untouched.
    } else if let Ok(old_target) = fs::read_link(&cli_link) {
        if old_target != target {
            let backup_file = hub_root().join("backups").join("previous-claude-link.txt");
            let _ = atomic_write(
                &backup_file,
                old_target.to_string_lossy().as_bytes(),
                0o600,
            );
        }
    } else if cli_link.exists() {
        let backup_bin = hub_root().join("backups").join("previous-claude-bin");
        let _ = fs::copy(&cli_link, &backup_bin);
    }

    // Atomic symlink replacement (temp symlink + rename -> zero window where `claude` disappears)
    let tmp_link = local_bin.join(format!(".claude.tmp.{}", Uuid::new_v4()));
    symlink(&target, &tmp_link)
        .map_err(|e| format!("创建临时符号链接失败: {e}"))?;
    fs::rename(&tmp_link, &cli_link).map_err(|e| {
        let _ = fs::remove_file(&tmp_link);
        format!("原子替换 ~/.local/bin/claude 失败: {e}")
    })?;
    Ok(())
}

pub fn restore_previous_shim() -> Result<ActionFeedback, String> {
    let backup_file = hub_root().join("backups").join("previous-claude-link.txt");
    let raw = fs::read_to_string(&backup_file)
        .map_err(|_| "未找到旧版 ~/.local/bin/claude 备份记录".to_string())?;
    let prev = PathBuf::from(raw.trim());
    if !prev.exists() {
        return Err(format!("备份的旧垫片目标已不存在: {}", prev.display()));
    }
    let _guard = IDE_REDIRECT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Deliberate rollback: stop automatic re-pointing BEFORE swapping the link.
    match fs::remove_file(shim_enabled_marker()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("移除垫片启用标记失败（未做回退）: {e}")),
    }
    let ide_restore_errors = restore_ide_bundled_claude();
    let local_bin = home_dir().join(".local").join("bin");
    let cli_link = local_bin.join("claude");
    let tmp_link = local_bin.join(format!(".claude.restore.{}", Uuid::new_v4()));
    symlink(&prev, &tmp_link).map_err(|e| format!("创建回退软链失败: {e}"))?;
    fs::rename(&tmp_link, &cli_link).map_err(|e| {
        let _ = fs::remove_file(&tmp_link);
        format!("恢复旧链接失败: {e}")
    })?;
    Ok(ActionFeedback {
        ok: true,
        message: "已回退 ~/.local/bin/claude 到原先指向（IDE 扩展内置 claude 也已还原）".into(),
        detail: Some(if ide_restore_errors.is_empty() {
            prev.to_string_lossy().to_string()
        } else {
            format!("{}；{}", prev.display(), ide_restore_errors.join("；"))
        }),
    })
}

pub fn open_login_items_settings() -> Result<ActionFeedback, String> {
    let opened = Command::new("open")
        .arg("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !opened {
        let _ = Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.users")
            .spawn();
    }
    Ok(ActionFeedback {
        ok: true,
        message: "已打开 macOS「登录项与扩展」权限页".into(),
        detail: Some(
            "请在「允许在后台」列表中确认 Isola（sing-box）开关已打开，开好后返回本软件会自动识别。".into(),
        ),
    })
}

// ============================================================================
// macOS "App Management" (TCC kTCCServiceSystemPolicyAppBundles) Mandatory Gate
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppManagementAuthState {
    Granted,
    Denied,
    Unknown,
}

impl AppManagementAuthState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManagementStatus {
    pub granted: bool,
    pub granted_at_launch: bool,
    pub needs_restart: bool,
    pub state: &'static str,
    pub app_bundle_path: Option<String>,
}

static APP_MANAGEMENT_LAUNCH_INITIALIZED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
static APP_MANAGEMENT_EVER_DENIED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn resolve_app_bundle_from_exe(exe: &Path) -> Option<PathBuf> {
    exe.ancestors()
        .find(|p| p.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("app")))
        .map(Path::to_path_buf)
}

pub fn current_app_bundle_path() -> Option<PathBuf> {
    static BUNDLE: OnceLock<Option<PathBuf>> = OnceLock::new();
    BUNDLE
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            resolve_app_bundle_from_exe(&exe)
        })
        .clone()
}

#[cfg(target_os = "macos")]
mod macos_tcc {
    use super::AppManagementAuthState;
    use std::ffi::{c_char, c_int, c_void};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    const RTLD_LAZY: c_int = 0x1;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const BLOCK_IS_GLOBAL: i32 = 1 << 28;

    const TCC_FRAMEWORK_PATH: &[u8] =
        b"/System/Library/PrivateFrameworks/TCC.framework/Versions/A/TCC\0";
    const TCC_SERVICE_APP_BUNDLES: &[u8] = b"kTCCServiceSystemPolicyAppBundles\0";

    type TccPreflightFn = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;
    type TccRequestFn = unsafe extern "C" fn(*const c_void, *const c_void, *const c_void);

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        static _NSConcreteGlobalBlock: c_void;
    }

    #[repr(C)]
    struct BlockDescriptor {
        reserved: usize,
        size: usize,
    }

    #[repr(C)]
    pub(super) struct GlobalBlock {
        isa: *const c_void,
        flags: i32,
        reserved: i32,
        invoke: extern "C" fn(*const GlobalBlock, u8),
        descriptor: *const BlockDescriptor,
    }

    // SAFETY: GlobalBlock is immutable once constructed and uses BLOCK_IS_GLOBAL
    // so Apple's libclosure treats Block_copy / Block_release as no-ops.
    unsafe impl Sync for GlobalBlock {}
    unsafe impl Send for GlobalBlock {}

    static BLOCK_DESCRIPTOR: BlockDescriptor = BlockDescriptor {
        reserved: 0,
        size: std::mem::size_of::<GlobalBlock>(),
    };

    static LAST_REQUEST_DONE: AtomicBool = AtomicBool::new(false);

    extern "C" fn tcc_request_callback(_block: *const GlobalBlock, _granted: u8) {
        LAST_REQUEST_DONE.store(true, Ordering::Release);
    }

    pub(super) fn global_request_block() -> &'static GlobalBlock {
        static BLOCK: OnceLock<&'static GlobalBlock> = OnceLock::new();
        *BLOCK.get_or_init(|| {
            let b = Box::new(GlobalBlock {
                isa: std::ptr::addr_of!(_NSConcreteGlobalBlock),
                flags: BLOCK_IS_GLOBAL,
                reserved: 0,
                invoke: tcc_request_callback,
                descriptor: &BLOCK_DESCRIPTOR,
            });
            Box::leak(b)
        })
    }

    struct TccApi {
        preflight: Option<TccPreflightFn>,
        request: Option<TccRequestFn>,
    }

    // SAFETY: Function pointers loaded from the process-lifetime TCC framework handle.
    unsafe impl Sync for TccApi {}
    unsafe impl Send for TccApi {}

    fn tcc_api() -> &'static TccApi {
        static API: OnceLock<TccApi> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let handle = dlopen(TCC_FRAMEWORK_PATH.as_ptr() as *const c_char, RTLD_LAZY);
            if handle.is_null() {
                return TccApi {
                    preflight: None,
                    request: None,
                };
            }
            let preflight_sym = dlsym(handle, b"TCCAccessPreflight\0".as_ptr() as *const c_char);
            let request_sym = dlsym(handle, b"TCCAccessRequest\0".as_ptr() as *const c_char);
            let preflight = if preflight_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, TccPreflightFn>(
                    preflight_sym,
                ))
            };
            let request = if request_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, TccRequestFn>(
                    request_sym,
                ))
            };
            TccApi { preflight, request }
        })
    }

    pub(super) fn check_app_bundles_preflight() -> AppManagementAuthState {
        let Some(preflight) = tcc_api().preflight else {
            return AppManagementAuthState::Unknown;
        };
        unsafe {
            let svc = CFStringCreateWithCString(
                std::ptr::null(),
                TCC_SERVICE_APP_BUNDLES.as_ptr() as *const c_char,
                K_CF_STRING_ENCODING_UTF8,
            );
            if svc.is_null() {
                return AppManagementAuthState::Unknown;
            }
            let rc = preflight(svc, std::ptr::null());
            CFRelease(svc);
            match rc {
                0 => AppManagementAuthState::Granted,
                1 => AppManagementAuthState::Denied,
                2 => AppManagementAuthState::Unknown,
                _ => AppManagementAuthState::Unknown,
            }
        }
    }

    /// Ask macOS TCC for `kTCCServiceSystemPolicyAppBundles` asynchronously on a detached thread
    /// so macOS can register Isola in System Settings -> Privacy & Security -> App Management
    /// (or show a native prompt if eligible) without ever blocking the GUI thread.
    pub(super) fn trigger_app_bundles_request_nonblocking() {
        let Some(request) = tcc_api().request else {
            return;
        };
        LAST_REQUEST_DONE.store(false, Ordering::Release);
        let block_ptr = global_request_block() as *const GlobalBlock as usize;
        std::thread::spawn(move || unsafe {
            let svc = CFStringCreateWithCString(
                std::ptr::null(),
                TCC_SERVICE_APP_BUNDLES.as_ptr() as *const c_char,
                K_CF_STRING_ENCODING_UTF8,
            );
            if svc.is_null() {
                return;
            }
            request(svc, std::ptr::null(), block_ptr as *const c_void);
            CFRelease(svc);
        });
        // Give macOS a brief window (~180ms) to register the app entry before opening System Settings.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(180);
        while std::time::Instant::now() < deadline && !LAST_REQUEST_DONE.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

pub fn check_app_management_permission_live() -> AppManagementAuthState {
    #[cfg(target_os = "macos")]
    {
        // Only cache positive `Granted` results briefly (1.5s) so repeated status/preflight
        // calls in the same poll cycle avoid redundant TCC Mach IPC, while Denied/Unknown
        // stays uncached so newly granted permissions are picked up immediately.
        static GRANTED_AT: OnceLock<std::sync::Mutex<Option<Instant>>> = OnceLock::new();
        let cache = GRANTED_AT.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some(at) = *guard {
                if at.elapsed() < Duration::from_millis(1500) {
                    return AppManagementAuthState::Granted;
                }
            }
        }
        let st = macos_tcc::check_app_bundles_preflight();
        if let Ok(mut guard) = cache.lock() {
            *guard = (st == AppManagementAuthState::Granted).then(Instant::now);
        }
        st
    }
    #[cfg(not(target_os = "macos"))]
    {
        AppManagementAuthState::Granted
    }
}

/// Snapshot App Management permission once right when Isola starts.
/// macOS requires quitting and relaunching an app before newly granted App Management
/// permission takes effect inside the running process.
pub fn init_app_management_launch_snapshot() -> bool {
    APP_MANAGEMENT_LAUNCH_INITIALIZED.get_or_init(|| {
        if check_app_management_permission_live() != AppManagementAuthState::Granted {
            APP_MANAGEMENT_EVER_DENIED.store(true, std::sync::atomic::Ordering::Release);
        }
    });
    !APP_MANAGEMENT_EVER_DENIED.load(std::sync::atomic::Ordering::Acquire)
}

pub fn compute_app_management_status(
    live: AppManagementAuthState,
    ever_denied_in_process: bool,
    app_bundle_path: Option<String>,
) -> AppManagementStatus {
    let granted = live == AppManagementAuthState::Granted;
    let needs_restart = granted && ever_denied_in_process;
    AppManagementStatus {
        granted,
        granted_at_launch: !ever_denied_in_process,
        needs_restart,
        state: live.as_str(),
        app_bundle_path,
    }
}

pub fn inspect_app_management_status() -> AppManagementStatus {
    let _ = init_app_management_launch_snapshot();
    let live = check_app_management_permission_live();
    if live != AppManagementAuthState::Granted {
        APP_MANAGEMENT_EVER_DENIED.store(true, std::sync::atomic::Ordering::Release);
    }
    let ever_denied = APP_MANAGEMENT_EVER_DENIED.load(std::sync::atomic::Ordering::Acquire);
    let bundle = current_app_bundle_path().map(|p| p.to_string_lossy().to_string());
    compute_app_management_status(live, ever_denied, bundle)
}

/// True ONLY when App Management permission is currently granted AND already active
/// in this process (i.e. granted when this process launched, not pending restart).
pub fn is_app_management_effective() -> bool {
    let st = inspect_app_management_status();
    st.granted && !st.needs_restart
}

pub fn open_app_management_settings() -> Result<ActionFeedback, String> {
    #[cfg(target_os = "macos")]
    {
        if check_app_management_permission_live() != AppManagementAuthState::Granted {
            macos_tcc::trigger_app_bundles_request_nonblocking();
        }
    }
    let opened = Command::new("open")
        .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !opened {
        let _ = Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy")
            .spawn();
    }
    Ok(ActionFeedback {
        ok: true,
        message: "已打开 macOS「App 管理」权限页".into(),
        detail: Some(
            "请在「隐私与安全性 → App 管理」中开启 Isola（若系统提示“直至退出”，点击「退出并重新打开」即可自动生效）。".into(),
        ),
    })
}

pub fn reveal_current_app_in_finder() -> Result<ActionFeedback, String> {
    let target = current_app_bundle_path()
        .or_else(|| std::env::current_exe().ok())
        .ok_or_else(|| "无法定位当前 Isola 应用路径".to_string())?;
    let ok = Command::new("open")
        .arg("-R")
        .arg(&target)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return Err(format!("无法在访达中显示 {}", target.display()));
    }
    Ok(ActionFeedback {
        ok: true,
        message: "已在访达中定位 Isola".into(),
        detail: Some(format!(
            "可直接把 {} 拖入系统设置的「App 管理」列表，或点左下角「+」选中它。",
            target.display()
        )),
    })
}

pub fn set_autostart_launch_agent(
    enable: bool,
    state: &AppState,
    manager: &SingboxManager,
) -> Result<ActionFeedback, String> {
    let plist_path = launch_agent_path();
    let uid = sys_fast::current_uid_str();
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{LAUNCH_AGENT_LABEL}");

    if !enable {
        let was_running = manager.is_running_fast();
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &service])
            .output();
        sys_fast::invalidate_launchctl_cache();
        let _ = fs::remove_file(&plist_path);
        // Remove persistent split-relay LaunchAgent/daemon and switch to in-process relay while
        // the GUI stays open, so disabling persistence leaves zero background daemons after quit.
        crate::split_relay::uninstall_split_relay_agent();
        let _ = crate::split_relay::start_split_relay_from_state_file();
        // Keep sing-box running detached in background so disabling boot autostart NEVER cuts off active Claude!
        if was_running {
            let _ = manager.start_or_reload(state);
        }
        return Ok(ActionFeedback {
            ok: true,
            message: "已关闭 sing-box 开机自启与退出后常驻".into(),
            detail: Some(
                "已卸载 LaunchAgent；退出 Isola 时将同步停止 sing-box 与分流中继，不再常驻后台。".into(),
            ),
        });
    }

    ensure_hub_dirs()?;
    // Register/start the persistent `--split-relay` daemon alongside sing-box BEFORE building
    // `config.json`, so `via-clash` always points at a 24/7 relay that survives GUI exit & reboot.
    let _ = crate::split_relay::ensure_split_relay_persistent();
    let bin = find_singbox_binary()
        .ok_or_else(|| "请先安装内置 sing-box 后再开启开机自启".to_string())?;
    let cfg_path = singbox_config_path();
    let log_path = crate::storage::singbox_log_path();

    // Auto-build & validate live config.json right from current state;
    // when no account is bound yet (e.g. first launch behind mandatory autostart gate),
    // safely initialize with a strictly fail-closed 0-port standby config so LaunchAgent
    // can be registered and verified immediately with zero deadlock!
    let (cfg_val, is_standby) = build_multi_account_or_standby_config(state, Some(&log_path))?;
    let verified = if is_standby {
        verify_standby_fail_closed(&cfg_val)
    } else {
        verify_fail_closed(&cfg_val)
    };
    if !verified {
        return Err("安全拦截：生成的配置未通过 fail-closed 校验，已中止注册自启。".to_string());
    }
    let sb_path = write_checked_live_config_and_sandbox(&bin, &cfg_val)?;

    let was_running = manager.is_running_fast();
    // Hand off cleanly from any detached/in-app sing-box process to macOS launchd
    manager.stop()?;
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &service])
        .output();
    sys_fast::invalidate_launchctl_cache();
    let unload_deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    let mut unload_wait_ms = 25u64;
    while std::time::Instant::now() < unload_deadline
        && sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, true).0
    {
        std::thread::sleep(std::time::Duration::from_millis(unload_wait_ms));
        unload_wait_ms = (unload_wait_ms * 2).min(80);
    }

    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建 LaunchAgents 目录失败: {e}"))?;
    }

    // Standard macOS user LaunchAgent running sing-box inside `/usr/bin/sandbox-exec -f sandbox.sb`
    // with AssociatedBundleIdentifiers, RunAtLoad, KeepAlive + ThrottleInterval.
    let plist_xml = build_launch_agent_plist_xml(&bin, &cfg_path, &sb_path);

    // 0644 matches macOS LaunchAgent standard permissions so launchd & BTM can inspect cleanly
    atomic_write(&plist_path, plist_xml.as_bytes(), 0o644)?;
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &service])
        .output();
    let boot = Command::new("/bin/launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist_path)
        .output()
        .map_err(|e| {
            if was_running {
                let _ = manager.start_or_reload(state);
            }
            format!("执行 launchctl bootstrap 失败: {e}")
        })?;
    sys_fast::invalidate_launchctl_cache();

    if !boot.status.success() {
        let stderr = String::from_utf8_lossy(&boot.stderr).trim().to_string();
        if is_launch_agent_disabled_by_system()
            || stderr.contains("125")
            || stderr.contains("126")
            || stderr.to_ascii_lowercase().contains("not permitted")
        {
            // Keep sing-box alive in detached mode while user toggles macOS Login Items permission!
            if was_running {
                let _ = manager.start_or_reload(state);
            }
            let _ = open_login_items_settings();
            return Ok(ActionFeedback {
                ok: false,
                message: "需要你在 macOS 系统设置中允许后台自启权限".into(),
                detail: Some(
                    "已为你打开「系统设置 → 通用 → 登录项与扩展」：请在「允许在后台」中开启 Isola（当前 sing-box 仍保持运行，开启后返回点「开启开机自启」即可完成托管）。".into(),
                ),
            });
        }
        let _ = fs::remove_file(&plist_path);
        if was_running {
            let _ = manager.start_or_reload(state);
        }
        return Err(format!("注册 LaunchAgent 失败: {stderr}"));
    }

    // Wait up to 3s for launchd-managed sing-box to come online (lightweight check, zero full status())
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut wait_ms = 30u64;
    while std::time::Instant::now() < deadline {
        let (loaded, pid) = sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, true);
        if loaded && (pid.is_some() || manager.is_running_fast()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        wait_ms = (wait_ms * 2).min(100);
    }
    sys_fast::invalidate_all_runtime_caches();

    if is_launch_agent_disabled_by_system() || !sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, true).0 {
        let _ = open_login_items_settings();
        return Ok(ActionFeedback {
            ok: false,
            message: "尚未获取到系统后台自启权限，请在刚打开的系统设置中开启".into(),
            detail: Some(
                "请在「通用 → 登录项与扩展 → 允许在后台」中开启 Isola，开启后界面会自动检测并解锁。".into(),
            ),
        });
    }

    Ok(ActionFeedback {
        ok: true,
        message: if is_standby {
            "已开启开机自启（后台待命已就绪，导入节点后自动接管）".into()
        } else {
            "已开启 macOS 开机自启并交由系统后台常驻（LaunchAgent）".into()
        },
        detail: Some(
            "重启 Mac 登录会自动启动 sing-box；现在你可以随时关闭或退出本软件，sing-box 会继续后台运行不中断代理连接。".into(),
        ),
    })
}

// ============================================================================
// L2 system pf guard (root LaunchDaemon). Layer model: see guard_spec.rs.
// ============================================================================

/// POSIX-sh single-quote a string (safe for paths containing spaces / quotes).
fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn pf_guard_stage_dir() -> PathBuf {
    hub_root().join("guard-staging")
}

/// pf anchor rules loaded into `com.apple/claude-proxy-hub` (TEST-NET canary + Anthropic ranges).
pub fn pf_guard_anchor_text() -> String {
    let mut out = String::from("# Claude Proxy Hub L2 guard (generated, do not edit)\n");
    out.push_str(&format!(
        "block return out quick proto tcp from any to {} port {}\n",
        guard_spec::PF_CANARY_IP,
        guard_spec::PF_CANARY_PORT
    ));
    for cidr in guard_spec::ANTHROPIC_BLOCK_V4 {
        out.push_str(&format!("block return out quick inet from any to {cidr}\n"));
    }
    for cidr in guard_spec::ANTHROPIC_BLOCK_V6 {
        out.push_str(&format!("block return out quick inet6 from any to {cidr}\n"));
    }
    out
}

/// Root guard script run by the LaunchDaemon every PF_GUARD_INTERVAL_SECS.
/// Never disables pf, never flushes foreign anchors; only (re)loads our own sub-anchor.
pub fn pf_guard_script_text() -> String {
    format!(
        r#"#!/bin/sh
# Claude Proxy Hub L2 pf guard (generated). Runs as root via LaunchDaemon {label}.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
ANCHOR={anchor}
ANCHOR_FILE={anchor_file}
STATUS_FILE={status_file}
TOKEN_FILE={token_file}
CANARY={canary}

# Main ruleset must reference Apple's wildcard anchor, otherwise our sub-anchor is never evaluated.
# Anchored at line start so the `scrub-anchor "com.apple/*"` line does not count.
# Only load stock /etc/pf.conf when the main ruleset is empty so we never clobber a third-party
# VPN / enterprise firewall's custom pf ruleset every 5 seconds.
if ! /sbin/pfctl -sr 2>/dev/null | /usr/bin/grep -q '^anchor "com.apple/\*"'; then
  if [ -z "$(/sbin/pfctl -sr 2>/dev/null)" ]; then
    /sbin/pfctl -q -f /etc/pf.conf >/dev/null 2>&1 || true
  fi
fi
/sbin/pfctl -q -a "$ANCHOR" -f "$ANCHOR_FILE" >/dev/null 2>&1 || true
# Always hold our OWN pf enable reference, so another tool's `pfctl -X` cannot drop the count to 0.
# Re-take it when it is gone (e.g. after `pfctl -d`) or pf is off; take the new one before releasing
# the old one, so the count never piles up and never touches 0. If the token cannot be parsed, store
# `none` and fall back to "enable only when off" (never pile up untracked references).
tok=$(/bin/cat "$TOKEN_FILE" 2>/dev/null || true)
need=1
if /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q 'Status: Enabled'; then
  if [ "$tok" = none ]; then
    need=0
  elif [ -n "$tok" ] && /sbin/pfctl -s References 2>/dev/null | /usr/bin/grep -qw -- "$tok"; then
    need=0
  fi
fi
if [ "$need" = 1 ]; then
  new=$(/sbin/pfctl -E 2>&1 | /usr/bin/sed -n 's/^.*Token *: *\([0-9][0-9]*\).*$/\1/p' | /usr/bin/head -n 1)
  [ -n "$new" ] || new=none
  if [ "$new" != none ] && [ -n "$tok" ] && [ "$tok" != none ] && [ "$tok" != "$new" ]; then
    /sbin/pfctl -X "$tok" >/dev/null 2>&1 || true
  fi
  if (umask 077; printf '%s\n' "$new" > "$TOKEN_FILE.tmp.$$"); then
    /bin/mv -f "$TOKEN_FILE.tmp.$$" "$TOKEN_FILE"
  fi
  /bin/rm -f "$TOKEN_FILE.tmp.$$" 2>/dev/null
fi

pf_enabled=0
anchor_ok=0
if /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q 'Status: Enabled'; then pf_enabled=1; fi
if /sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | /usr/bin/grep -q "$CANARY"; then anchor_ok=1; fi
ok=0
if [ "$pf_enabled" = 1 ] && [ "$anchor_ok" = 1 ]; then ok=1; fi

tmp="$STATUS_FILE.tmp.$$"
if printf 'ok=%s\nts=%s\npf_enabled=%s\nanchor=%s\n' "$ok" "$(/bin/date +%s)" "$pf_enabled" "$anchor_ok" > "$tmp"; then
  /bin/chmod 644 "$tmp" && /bin/mv -f "$tmp" "$STATUS_FILE"
fi
/bin/rm -f "$tmp" 2>/dev/null
exit 0
"#,
        label = guard_spec::PF_GUARD_DAEMON_LABEL,
        anchor = sh_single_quote(guard_spec::PF_GUARD_ANCHOR),
        anchor_file = sh_single_quote(guard_spec::PF_GUARD_ANCHOR_FILE),
        status_file = sh_single_quote(guard_spec::PF_GUARD_STATUS_FILE),
        token_file = sh_single_quote(guard_spec::PF_GUARD_TOKEN_FILE),
        canary = sh_single_quote(guard_spec::PF_CANARY_IP),
    )
}

pub fn pf_guard_plist_text() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>{script}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>StartInterval</key>
  <integer>{interval}</integer>
  <key>ThrottleInterval</key>
  <integer>{interval}</integer>
  <key>KeepAlive</key>
  <false/>
  <key>StandardOutPath</key>
  <string>/dev/null</string>
  <key>StandardErrorPath</key>
  <string>/dev/null</string>
</dict>
</plist>
"#,
        label = xml_escape(guard_spec::PF_GUARD_DAEMON_LABEL),
        script = xml_escape(guard_spec::PF_GUARD_SCRIPT_FILE),
        interval = guard_spec::PF_GUARD_INTERVAL_SECS,
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

/// Root installer run once through the admin prompt (passed inline, never read from the user-writable
/// staging dir). Staged files are copied into a root-only temp dir and checked against SHA-256 values
/// computed here from the generators, so a swap in the staging dir aborts the install. Validates anchor
/// syntax BEFORE touching anything.
fn pf_guard_install_script(stage: &Path) -> String {
    format!(
        r#"#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
STAGE={stage}
DIR={dir}
SCRIPT={script}
ANCHOR_FILE={anchor_file}
STATUS={status}
PLIST={plist}
LABEL={label}

SRC=$(/usr/bin/mktemp -d /private/tmp/claude-hub-pfguard.XXXXXX)
trap '/bin/rm -rf "$SRC"' EXIT
/bin/cp "$STAGE/guard.sh" "$STAGE/anchor.conf" "$STAGE/pfguard.plist" "$SRC/"
check() {{
  sum=$(/usr/bin/shasum -a 256 "$SRC/$1" | /usr/bin/awk '{{print $1}}')
  if [ "$sum" != "$2" ]; then
    echo "staged $1 does not match the app (sha256 mismatch), aborted" >&2
    exit 4
  fi
}}
check guard.sh {sha_script}
check anchor.conf {sha_anchor}
check pfguard.plist {sha_plist}
if ! /sbin/pfctl -nf "$SRC/anchor.conf"; then
  echo "pf anchor syntax check failed, aborted" >&2
  exit 3
fi
/bin/mkdir -p "$DIR"
/usr/sbin/chown root:wheel "$DIR"
/bin/chmod 755 "$DIR"
/usr/bin/install -o root -g wheel -m 755 "$SRC/guard.sh" "$SCRIPT"
/usr/bin/install -o root -g wheel -m 644 "$SRC/anchor.conf" "$ANCHOR_FILE"
/usr/bin/install -o root -g wheel -m 644 "$SRC/pfguard.plist" "$PLIST"
/bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
/bin/sleep 1
/bin/launchctl enable "system/$LABEL" >/dev/null 2>&1 || true
/bin/launchctl bootstrap system "$PLIST" || /bin/launchctl load -w "$PLIST"
/bin/sh "$SCRIPT" || true
if [ -f "$STATUS" ]; then
  /usr/sbin/chown root:wheel "$STATUS"
  /bin/chmod 644 "$STATUS"
fi
echo installed
"#,
        stage = sh_single_quote(&stage.to_string_lossy()),
        dir = sh_single_quote(guard_spec::PF_GUARD_DIR),
        script = sh_single_quote(guard_spec::PF_GUARD_SCRIPT_FILE),
        anchor_file = sh_single_quote(guard_spec::PF_GUARD_ANCHOR_FILE),
        status = sh_single_quote(guard_spec::PF_GUARD_STATUS_FILE),
        plist = sh_single_quote(guard_spec::PF_GUARD_DAEMON_PLIST),
        label = sh_single_quote(guard_spec::PF_GUARD_DAEMON_LABEL),
        sha_script = sha256_hex(pf_guard_script_text().as_bytes()),
        sha_anchor = sha256_hex(pf_guard_anchor_text().as_bytes()),
        sha_plist = sha256_hex(pf_guard_plist_text().as_bytes()),
    )
}

fn pf_guard_uninstall_script() -> String {
    format!(
        r#"#!/bin/sh
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
/bin/launchctl bootout "system/"{label} >/dev/null 2>&1 || true
/sbin/pfctl -a {anchor} -F all >/dev/null 2>&1 || true
tok=$(/bin/cat {token_file} 2>/dev/null || true)
if [ -n "$tok" ] && [ "$tok" != none ]; then
  /sbin/pfctl -X "$tok" >/dev/null 2>&1 || true
fi
/bin/rm -f {plist}
/bin/rm -rf {dir}
echo uninstalled
"#,
        label = sh_single_quote(guard_spec::PF_GUARD_DAEMON_LABEL),
        anchor = sh_single_quote(guard_spec::PF_GUARD_ANCHOR),
        token_file = sh_single_quote(guard_spec::PF_GUARD_TOKEN_FILE),
        plist = sh_single_quote(guard_spec::PF_GUARD_DAEMON_PLIST),
        dir = sh_single_quote(guard_spec::PF_GUARD_DIR),
    )
}

#[derive(Debug, Default, PartialEq)]
struct ParsedPfStatus {
    ok: bool,
    ts: Option<i64>,
    pf_enabled: bool,
    anchor: bool,
}

/// Parse `key=value` tokens (newline- or whitespace-separated) from the guard status file.
fn parse_pf_status(text: &str) -> ParsedPfStatus {
    let mut p = ParsedPfStatus::default();
    for tok in text.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k.trim() {
            "ok" => p.ok = v.trim() == "1",
            "ts" => p.ts = v.trim().parse().ok(),
            "pf_enabled" => p.pf_enabled = v.trim() == "1",
            "anchor" => p.anchor = v.trim() == "1",
            _ => {}
        }
    }
    p
}

/// Unprivileged liveness probe: TCP connect to the TEST-NET canary must be refused
/// immediately by kernel pf (`block return` -> RST -> `ErrorKind::ConnectionRefused`).
/// Runs in-process in ~0.3ms (vs ~45ms spawning `/usr/bin/nc` + 40ms sleep loop).
///
/// When a TUN VPN (e.g. Clash Verge TUN `utun*` with `198.18.0.0 --> 198.18.0.0`) captures IPv4
/// default routes, XNU `pf` still drops the outbound SYN, but `pf_send_tcp()` routes the
/// synthesized RST to `198.18.0.0` out `en0` instead of `lo0`, causing an unbound connect to time
/// out. Binding the probe source IP to a local non-TUN interface (e.g. `en0`) keeps the exact live
/// `pf` check while letting XNU deliver the RST locally via `lo0` in <1ms.
fn pf_canary_refused() -> bool {
    let Ok(std::net::IpAddr::V4(v4)) = guard_spec::PF_CANARY_IP.parse::<std::net::IpAddr>() else {
        return false;
    };
    let timeout = Duration::from_millis(600);
    let local_ips = sys_fast::non_tun_local_ipv4s();
    for (_, src_ip) in local_ips.iter().take(2) {
        if let Some(refused) =
            sys_fast::tcp_connect_bound_ipv4_refused(*src_ip, v4, guard_spec::PF_CANARY_PORT, timeout)
        {
            if refused {
                return true;
            }
            // Only try a second interface if the first failed to connect/timed out; stop after 2.
            continue;
        }
    }
    if !local_ips.is_empty() {
        return false;
    }
    let addr = std::net::SocketAddr::new(std::net::IpAddr::V4(v4), guard_spec::PF_CANARY_PORT);
    match std::net::TcpStream::connect_timeout(&addr, timeout) {
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
        Ok(_) => false,
    }
}

/// Pure evaluation (unit-testable). The canary closure only runs when the installed files are current
/// and the status file is fresh and ok.
fn evaluate_pf_guard_status(
    daemon_installed: bool,
    script_installed: bool,
    files_current: bool,
    status_text: Option<&str>,
    now_unix: i64,
    canary: &dyn Fn() -> bool,
) -> PfGuardStatus {
    let mut st = PfGuardStatus {
        daemon_installed,
        script_installed,
        status_file_present: status_text.is_some(),
        ..Default::default()
    };
    if let Some(text) = status_text {
        let p = parse_pf_status(text);
        st.status_ok = p.ok;
        st.status_ts = p.ts;
        st.pf_enabled = p.pf_enabled;
        st.anchor_loaded = p.anchor;
        if let Some(ts) = p.ts {
            let age = now_unix - ts;
            st.status_age_secs = Some(age);
            // Allow small clock skew; a far-future timestamp is treated as not fresh.
            st.fresh = age <= guard_spec::PF_GUARD_STATUS_MAX_AGE_SECS && age >= -60;
        }
    }
    if files_current && st.fresh && st.status_ok {
        st.canary_refused = canary();
    }
    st.active = files_current && st.fresh && st.status_ok && st.canary_refused;
    st.detail = if st.active {
        format!(
            "pf 已启用 · 锚点 {} 在线 · 金丝雀探测被内核拒绝 ✓（{} 秒前自检）。任何进程直连 Anthropic 官方 IP 段都会被立即拒绝。",
            guard_spec::PF_GUARD_ANCHOR,
            st.status_age_secs.unwrap_or(0).max(0)
        )
    } else if !st.daemon_installed && !st.status_file_present {
        "尚未安装系统级断网护栏（root LaunchDaemon + pf 锚点）。".to_string()
    } else if !files_current {
        "护栏版本过旧或被改动，请一键修复（已安装的守护脚本 / 锚点规则 / plist 与当前版本不一致）。".to_string()
    } else if !st.status_file_present {
        "护栏守护进程已安装，但尚未写出状态文件（守护进程可能未加载）。".to_string()
    } else if !st.fresh {
        match st.status_age_secs {
            Some(age) => format!("护栏状态已过期（{age} 秒未刷新），守护进程可能已被停用或卸载。"),
            None => "护栏状态文件无法解析。".to_string(),
        }
    } else if !st.status_ok {
        format!(
            "护栏最近一次自检失败（pf 启用={}，锚点已加载={}）。",
            if st.pf_enabled { "是" } else { "否" },
            if st.anchor_loaded { "是" } else { "否" }
        )
    } else {
        "状态文件显示正常，但金丝雀探测未被 pf 拒绝（锚点可能已被其他软件清空或 pf 被关闭）。".to_string()
    };
    st
}

/// Installed guard.sh / anchor.conf / plist are byte-identical to what this app version generates
/// (all world-readable). Catches old block ranges after an app update and tampered files.
fn pf_guard_files_current() -> bool {
    static EXPECTED: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    static VERIFIED_CACHE: OnceLock<
        Mutex<Option<((Option<FileStamp>, Option<FileStamp>, Option<FileStamp>), bool)>>,
    > = OnceLock::new();

    let stamps = (
        file_stamp(Path::new(guard_spec::PF_GUARD_SCRIPT_FILE)),
        file_stamp(Path::new(guard_spec::PF_GUARD_ANCHOR_FILE)),
        file_stamp(Path::new(guard_spec::PF_GUARD_DAEMON_PLIST)),
    );
    if stamps.0.is_none() || stamps.1.is_none() || stamps.2.is_none() {
        return false;
    }
    let lock = VERIFIED_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((cached_stamps, ok)) = *g {
            if cached_stamps == stamps {
                return ok;
            }
        }
    }
    let (want_script, want_anchor, want_plist) = EXPECTED.get_or_init(|| {
        (
            pf_guard_script_text().into_bytes(),
            pf_guard_anchor_text().into_bytes(),
            pf_guard_plist_text().into_bytes(),
        )
    });
    let ok = fs::read(guard_spec::PF_GUARD_SCRIPT_FILE).is_ok_and(|b| b == *want_script)
        && fs::read(guard_spec::PF_GUARD_ANCHOR_FILE).is_ok_and(|b| b == *want_anchor)
        && fs::read(guard_spec::PF_GUARD_DAEMON_PLIST).is_ok_and(|b| b == *want_plist);
    if let Ok(mut g) = lock.lock() {
        *g = Some((stamps, ok));
    }
    ok
}

/// L2 pf guard live status (unprivileged): installed files current, fresh status file with ok=1 AND
/// canary connection refused.
pub fn pf_guard_status() -> PfGuardStatus {
    let status_text = fs::read_to_string(guard_spec::PF_GUARD_STATUS_FILE).ok();
    evaluate_pf_guard_status(
        Path::new(guard_spec::PF_GUARD_DAEMON_PLIST).is_file(),
        Path::new(guard_spec::PF_GUARD_SCRIPT_FILE).is_file(),
        pf_guard_files_current(),
        status_text.as_deref(),
        Utc::now().timestamp(),
        &pf_canary_refused,
    )
}

/// Cheap L2 check for periodic polling (no canary): status file fresh + ok AND installed guard files
/// byte-equal to the current generator output.
pub fn pf_guard_quick_status() -> (bool, String) {
    let text = fs::read_to_string(guard_spec::PF_GUARD_STATUS_FILE).ok();
    let st = evaluate_pf_guard_status(
        Path::new(guard_spec::PF_GUARD_DAEMON_PLIST).is_file(),
        Path::new(guard_spec::PF_GUARD_SCRIPT_FILE).is_file(),
        pf_guard_files_current(),
        text.as_deref(),
        Utc::now().timestamp(),
        &|| true,
    );
    if st.active {
        // The canary was not run here, so do not reuse the detail that claims it was.
        let age = st.status_age_secs.unwrap_or(0).max(0);
        (true, format!("pf 断网护栏守护进程在线（{age} 秒前自检通过）。"))
    } else {
        (false, st.detail)
    }
}

/// Cheap (no canary) staleness check used by background maintenance. "Plist missing but status file or
/// guard dir still present" counts as stale (daemon removed), not as "never installed".
fn pf_guard_installed_but_stale() -> Option<String> {
    let leftovers = Path::new(guard_spec::PF_GUARD_DAEMON_PLIST).is_file()
        || Path::new(guard_spec::PF_GUARD_STATUS_FILE).exists()
        || Path::new(guard_spec::PF_GUARD_DIR).exists();
    if !leftovers {
        return None;
    }
    let (ok, detail) = pf_guard_quick_status();
    if ok {
        None
    } else {
        Some(format!("pf 断网护栏已安装但未在正常工作：{detail}"))
    }
}

/// Run a root shell script through ONE macOS admin prompt. The script TEXT is passed inline via argv +
/// `quoted form of` (never read from a user-writable file, never string-interpolated into AppleScript),
/// so nothing can swap it while the password prompt is open.
fn run_admin_shell_script(script_text: &str, prompt: &str) -> Result<String, String> {
    let mut child = Command::new("/usr/bin/osascript")
        .arg("-")
        .arg(script_text)
        .arg(prompt)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("拉起管理员授权弹窗失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let applescript = "on run argv\nset scriptText to quoted form of (item 1 of argv)\nset promptText to item 2 of argv\ndo shell script \"/bin/sh -c \" & scriptText with prompt promptText with administrator privileges\nend run\n";
        let _ = stdin.write_all(applescript.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("等待管理员授权失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            return Err("已取消管理员授权，系统护栏未做任何变更。".to_string());
        }
        return Err(format!("管理员脚本执行失败: {stderr}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn write_pf_guard_staging() -> Result<PathBuf, String> {
    ensure_hub_dirs()?;
    let stage = pf_guard_stage_dir();
    fs::create_dir_all(&stage).map_err(|e| format!("创建护栏暂存目录失败: {e}"))?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("设置护栏暂存目录权限失败: {e}"))?;
    atomic_write(&stage.join("guard.sh"), pf_guard_script_text().as_bytes(), 0o700)?;
    atomic_write(&stage.join("anchor.conf"), pf_guard_anchor_text().as_bytes(), 0o600)?;
    atomic_write(&stage.join("pfguard.plist"), pf_guard_plist_text().as_bytes(), 0o600)?;
    Ok(stage)
}

/// Install / repair the L2 pf guard with a single admin prompt.
pub fn install_pf_guard() -> Result<ActionFeedback, String> {
    let stage = write_pf_guard_staging()?;
    run_admin_shell_script(
        &pf_guard_install_script(&stage),
        "Isola 需要管理员权限安装「系统级断网护栏」（pf 锚点 + 守护进程），用于阻断本机任何进程直连 Anthropic 官方 IP 段。",
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut st = pf_guard_status();
    while !st.active && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        st = pf_guard_status();
    }
    if st.active {
        Ok(ActionFeedback {
            ok: true,
            message: "系统级断网护栏 (pf) 已安装并通过金丝雀自检".into(),
            detail: Some(format!(
                "{} 守护进程每 {} 秒自动复核并重载锚点，重启后自动恢复。",
                st.detail,
                guard_spec::PF_GUARD_INTERVAL_SECS
            )),
        })
    } else {
        Ok(ActionFeedback {
            ok: false,
            message: "护栏文件已部署，但自检尚未通过".into(),
            detail: Some(format!("{} 请稍候点「重新检测」，仍失败可再次点击修复。", st.detail)),
        })
    }
}

/// Remove the L2 pf guard (bootout daemon, flush ONLY our anchor, delete files).
pub fn uninstall_pf_guard() -> Result<ActionFeedback, String> {
    run_admin_shell_script(
        &pf_guard_uninstall_script(),
        "Isola 需要管理员权限卸载「系统级断网护栏」（仅清空本软件自己的 pf 锚点）。",
    )?;
    Ok(ActionFeedback {
        ok: true,
        message: "已卸载系统级断网护栏（仅清空本软件锚点，未关闭 pf、未改动其他规则）".into(),
        detail: Some("注意：卸载后垫片将拒绝启动任何 Claude 会话，直至重新安装护栏。".into()),
    })
}

// ============================================================================
// L3 Clash Verge Rev guard (REJECT Claude domains / Anthropic CIDRs inside Clash)
// ============================================================================

pub const CLASH_GUARD_BEGIN: &str = "// >>> claude-proxy-hub guard";
pub const CLASH_GUARD_END: &str = "// <<< claude-proxy-hub guard";
const CLASH_DEFAULT_MAIN: &str =
    "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n";

pub(crate) fn clash_verge_dir() -> PathBuf {
    home_dir()
        .join("Library")
        .join("Application Support")
        .join("io.github.clash-verge-rev.clash-verge-rev")
}

/// Rules prepended to Clash: only Claude/Anthropic domains and Anthropic's own CIDRs (never node IPs).
pub fn clash_guard_rules() -> Vec<String> {
    let mut rules: Vec<String> = guard_spec::CLAUDE_REJECT_DOMAINS
        .iter()
        .map(|d| format!("DOMAIN-SUFFIX,{d},REJECT"))
        .collect();
    // Anthropic-exclusive telemetry hosts outside CLAUDE_REJECT_DOMAINS (e.g. Anthropic's own
    // Sentry org DSN). Multi-tenant vendor hosts (Datadog / Statsig / Bun) stay scoped to
    // sing-box split inbounds so system-wide Clash never interferes with other apps on this Mac.
    rules.extend(
        guard_spec::CLAUDE_EXCLUSIVE_TELEMETRY_HOSTS
            .iter()
            .map(|h| format!("DOMAIN,{h},REJECT")),
    );
    for cidr in guard_spec::ANTHROPIC_BLOCK_V4 {
        rules.push(format!("IP-CIDR,{cidr},REJECT,no-resolve"));
    }
    for cidr in guard_spec::ANTHROPIC_BLOCK_V6 {
        rules.push(format!("IP-CIDR6,{cidr},REJECT,no-resolve"));
    }
    rules
}

/// JS block appended LAST to a Verge script: wraps whatever `main` exists and prepends our rules.
pub fn build_clash_guard_block() -> String {
    let rules_json = serde_json::to_string(&clash_guard_rules()).unwrap_or_else(|_| "[]".into());
    format!(
        r#"{CLASH_GUARD_BEGIN}
// Managed by Claude Proxy Hub (L3 guard): prepend REJECT rules for Claude/Anthropic domains and IP ranges.
// Do not edit inside this block; remove the whole block (both marker lines) to uninstall.
;(() => {{
  const hubGuardRules = {rules_json};
  const hubPrevMain = typeof main === "function" ? main : (c) => c;
  main = function (config, profileName) {{
    const c = hubPrevMain(config, profileName) || config;
    if (!c || typeof c !== "object") return c;
    const existing = Array.isArray(c.rules) ? c.rules : [];
    c.rules = hubGuardRules.concat(existing.filter((r) => !hubGuardRules.includes(r)));
    return c;
  }};
}})();
{CLASH_GUARD_END}
"#
    )
}

/// Remove every existing guard block (inclusive markers). Errors on an unterminated block so user code
/// after a dangling BEGIN marker is never silently deleted.
fn strip_clash_guard(content: &str) -> Result<String, String> {
    let mut out = String::with_capacity(content.len());
    let mut skipping = false;
    for line in content.split_inclusive('\n') {
        let t = line.trim();
        if !skipping && t == CLASH_GUARD_BEGIN {
            skipping = true;
            continue;
        }
        if skipping {
            if t == CLASH_GUARD_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
    }
    if skipping {
        return Err("脚本中存在未闭合的 claude-proxy-hub 标记区块，已拒绝自动修改，请手动检查该文件。".into());
    }
    Ok(out)
}

/// Our block reassigns `main`, which throws on a `const main` binding (Verge then drops the whole
/// script). Rewrite only that declaration token, at line start, to `let main`.
pub(crate) fn rewrite_const_main(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for line in content.split_inclusive('\n') {
        let indent_len = line.len() - line.trim_start().len();
        let (indent, rest) = line.split_at(indent_len);
        let is_const_main = rest
            .strip_prefix("const")
            .filter(|r| r.starts_with(char::is_whitespace))
            .map(|r| r.trim_start())
            .and_then(|r| r.strip_prefix("main"))
            .map(|r| r.trim_start().starts_with('='))
            .unwrap_or(false);
        if is_const_main {
            out.push_str(indent);
            out.push_str("let");
            out.push_str(&rest["const".len()..]);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Idempotently inject (or refresh) our guard block at the END of a Verge enhancement script,
/// keeping all existing user logic intact.
pub fn inject_clash_guard(content: &str) -> Result<String, String> {
    let stripped = rewrite_const_main(&strip_clash_guard(content)?);
    let mut base = stripped.trim_end().to_string();
    let has_main = base.contains("function main") || base.contains("main =") || base.contains("main=");
    if !has_main {
        base = if base.is_empty() {
            CLASH_DEFAULT_MAIN.trim_end().to_string()
        } else {
            format!("{}\n\n{}", CLASH_DEFAULT_MAIN.trim_end(), base)
        };
    }
    Ok(format!("{base}\n\n{}", build_clash_guard_block()))
}

fn script_has_current_guard(content: &str) -> bool {
    inject_clash_guard(content)
        .map(|next| next == content)
        .unwrap_or(false)
}

/// All Verge `type: script` enhancement files (global `Script.js` + every profile's own script).
pub(crate) fn verge_script_files(dir: &Path) -> Vec<PathBuf> {
    static CACHE: OnceLock<std::sync::Mutex<Option<(PathBuf, Option<sys_fast::FileStamp>, Vec<PathBuf>)>>> =
        OnceLock::new();
    let profiles_yaml = dir.join("profiles.yaml");
    let stamp = sys_fast::file_stamp(&profiles_yaml);
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref cached_dir, cached_stamp, ref files)) = *guard {
            if cached_dir == dir && cached_stamp == stamp {
                return files.clone();
            }
        }
    }
    let profiles_dir = dir.join("profiles");
    let mut files = vec![profiles_dir.join("Script.js")];
    let Ok(raw) = fs::read_to_string(&profiles_yaml) else {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((dir.to_path_buf(), stamp, files.clone()));
        }
        return files;
    };
    let mut cur_type: Option<String> = None;
    let mut cur_file: Option<String> = None;
    let flush = |t: &mut Option<String>, f: &mut Option<String>, files: &mut Vec<PathBuf>| {
        if t.as_deref() == Some("script") {
            if let Some(name) = f.as_deref() {
                // Only plain file names inside profiles/ (never follow paths out of the Verge dir).
                if !name.contains('/') && !name.contains("..") && !name.is_empty() {
                    let p = profiles_dir.join(name);
                    if !files.contains(&p) {
                        files.push(p);
                    }
                }
            }
        }
        *t = None;
        *f = None;
    };
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("- ") {
            flush(&mut cur_type, &mut cur_file, &mut files);
            let rest = line[2..].trim_start();
            if let Some(v) = rest.strip_prefix("type:") {
                cur_type = Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            } else if let Some(v) = rest.strip_prefix("file:") {
                cur_file = Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            }
            continue;
        }
        // Direct item keys are indented by exactly two spaces (nested `option:` children use four).
        if let Some(rest) = line.strip_prefix("  ") {
            if rest.starts_with(' ') {
                continue;
            }
            if let Some(v) = rest.strip_prefix("type:") {
                cur_type = Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            } else if let Some(v) = rest.strip_prefix("file:") {
                cur_file = Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            }
        } else if !line.is_empty() && !line.starts_with('#') {
            flush(&mut cur_type, &mut cur_file, &mut files);
        }
    }
    flush(&mut cur_type, &mut cur_file, &mut files);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((dir.to_path_buf(), stamp, files.clone()));
    }
    files
}

/// Extract the first `limit` top-level `rules:` entries from Clash YAML (O(limit), stops early!).
pub fn parse_clash_runtime_rules_head(yaml: &str, limit: usize) -> Vec<String> {
    let mut rules = Vec::with_capacity(limit.min(64));
    if limit == 0 {
        return rules;
    }
    let mut in_rules = false;
    for raw in yaml.lines() {
        let line = raw.trim_end_matches('\r');
        if !in_rules {
            if line.trim_end() == "rules:" {
                in_rules = true;
            }
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            let v = item.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(v);
            rules.push(v.to_string());
            if rules.len() >= limit {
                break;
            }
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            break; // next top-level key
        }
    }
    rules
}

/// Extract top-level `rules:` list entries from a generated mihomo/Clash YAML (no YAML crate needed).
pub fn parse_clash_runtime_rules(yaml: &str) -> Vec<String> {
    parse_clash_runtime_rules_head(yaml, usize::MAX)
}

fn normalize_clash_rule(r: &str) -> String {
    r.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Effective iff the runtime rule list STARTS with all of our guard rules (so nothing can match the
/// Claude domains / Anthropic CIDRs before our REJECTs).
pub fn clash_rules_guard_effective(rules: &[String]) -> bool {
    let guard: std::collections::HashSet<String> =
        clash_guard_rules().iter().map(|r| normalize_clash_rule(r)).collect();
    if rules.len() < guard.len() {
        return false;
    }
    let head: std::collections::HashSet<String> = rules[..guard.len()]
        .iter()
        .map(|r| normalize_clash_rule(r))
        .collect();
    head == guard
}

/// Every detected local proxy app not managed automatically by Isola's Clash Verge Rev integration.
/// Only excludes `"Clash Verge"` when Clash Verge Rev itself is actively detected (so original
/// non-Rev Clash Verge using a different data dir is never silently treated as protected).
fn detect_other_clash_clients(verge_rev_detected: bool) -> Option<String> {
    let others: Vec<String> = detect_local_proxy_apps()
        .into_iter()
        .filter(|a| !(verge_rev_detected && a == "Clash Verge"))
        .collect();
    if others.is_empty() {
        None
    } else {
        Some(others.join("、"))
    }
}

fn is_clash_verge_installed_or_running() -> bool {
    find_app_bundle(&["Clash Verge.app"]).is_some()
        || !find_running_clash_verge_gui_processes().is_empty()
        || sys_fast::has_exact_process_name("verge-mihomo")
        || sys_fast::has_exact_process_name("clash-verge-service")
}

/// Top-level `mode:` of a Clash/mihomo YAML (lowercased), e.g. Verge's config.yaml written by the tray
/// mode switch. In `global` / `direct` mode mihomo skips `rules`, so our REJECTs never run.
pub fn parse_clash_mode(yaml: &str) -> Option<String> {
    for raw in yaml.lines() {
        let Some(v) = raw.trim_end_matches('\r').strip_prefix("mode:") else {
            continue;
        };
        let v = v.split(" #").next().unwrap_or("").trim();
        let v = v.trim_matches(|c| c == '"' || c == '\'').trim().to_ascii_lowercase();
        if !v.is_empty() {
            return Some(v);
        }
    }
    None
}

pub fn clash_guard_status() -> ClashGuardStatus {
    clash_guard_status_and_mode().0
}

#[derive(Clone)]
struct CachedClashGuardStatus {
    key: (
        PathBuf,
        Option<FileStamp>, // profiles.yaml
        Option<FileStamp>, // clash-verge.yaml
        Option<FileStamp>, // config.yaml
        Vec<(PathBuf, Option<FileStamp>)>, // scripts
    ),
    status: ClashGuardStatus,
    bad_mode: Option<String>,
}

/// L3 status plus the Clash mode when it is NOT `rule` (rules not evaluated => guard not effective).
fn clash_guard_status_and_mode_opt(include_other_clients: bool) -> (ClashGuardStatus, Option<String>) {
    let dir = clash_verge_dir();
    let profiles_path = dir.join("profiles.yaml");
    let profiles_stamp = file_stamp(&profiles_path);
    let verge_present = profiles_stamp.is_some() && is_clash_verge_installed_or_running();
    if !verge_present {
        let mut st = ClashGuardStatus {
            other_clash_client: if include_other_clients {
                detect_other_clash_clients(false)
            } else {
                None
            },
            ..Default::default()
        };
        st.detail = match st.other_clash_client {
            Some(ref o) => format!(
                "未检测到 Clash Verge Rev；检测到 {o}，本软件无法自动写入。若它在接管系统代理/增强模式/TUN，请在其规则最前面手动添加等效的拒绝规则（以下为 Clash 写法）：{}",
                clash_guard_rules().join(" ; ")
            ),
            None if profiles_stamp.is_some() => {
                "检测到已卸载的 Clash Verge Rev 残留配置目录（未安装 Clash Verge.app 且未在运行），已跳过 L3 拦截规则校验。".into()
            }
            None => "未检测到 Clash Verge Rev（无需配置 L3 拦截规则）。".into(),
        };
        return (st, None);
    }

    let runtime = dir.join("clash-verge.yaml");
    let config = dir.join("config.yaml");
    let runtime_stamp = file_stamp(&runtime);
    let config_stamp = file_stamp(&config);
    let scripts: Vec<PathBuf> = verge_script_files(&dir)
        .into_iter()
        .filter(|p| p.is_file())
        .collect();
    let script_stamps: Vec<(PathBuf, Option<FileStamp>)> =
        scripts.iter().map(|p| (p.clone(), file_stamp(p))).collect();
    let cache_key = (
        dir.clone(),
        profiles_stamp,
        runtime_stamp,
        config_stamp,
        script_stamps,
    );

    static CLASH_GUARD_CACHE: OnceLock<Mutex<Option<CachedClashGuardStatus>>> = OnceLock::new();
    let lock = CLASH_GUARD_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some(ref c) = *g {
            if c.key == cache_key {
                let mut st = c.status.clone();
                if include_other_clients && st.other_clash_client.is_none() {
                    st.other_clash_client = detect_other_clash_clients(true);
                }
                return (st, c.bad_mode.clone());
            }
        }
    }

    let mut st = ClashGuardStatus {
        verge_detected: true,
        verge_dir: Some(dir.to_string_lossy().to_string()),
        other_clash_client: if include_other_clients {
            detect_other_clash_clients(true)
        } else {
            None
        },
        total_script_count: scripts.len(),
        ..Default::default()
    };

    let global = dir.join("profiles").join("Script.js");
    for p in &scripts {
        let content = fs::read_to_string(p).unwrap_or_default();
        if script_has_current_guard(&content) {
            st.injected_script_count += 1;
            if p == &global {
                st.injected = true;
            }
        }
    }

    let guard_rule_count = clash_guard_rules().len();
    let runtime_yaml = fs::read_to_string(&runtime).ok();
    if let Some(ref yaml) = runtime_yaml {
        st.runtime_config_found = true;
        // Only parse the first `guard_rule_count` rules (stops after 8 rules instead of 50,000!).
        let head = parse_clash_runtime_rules_head(yaml, guard_rule_count);
        st.effective = clash_rules_guard_effective(&head);
    }
    // The tray mode switch writes Verge's config.yaml (the runtime file can be stale); mihomo's default
    // mode is `rule` when neither file sets it.
    let mode = fs::read_to_string(&config)
        .ok()
        .and_then(|y| parse_clash_mode(&y))
        .or_else(|| runtime_yaml.as_deref().and_then(parse_clash_mode))
        .unwrap_or_else(|| "rule".to_string());
    let bad_mode = (mode != "rule").then_some(mode);
    if bad_mode.is_some() {
        st.effective = false;
    }

    st.detail = if let Some(ref m) = bad_mode {
        format!(
            "Clash 处于全局/直连模式（mode: {m}），L3 拦截规则不生效：此模式下 Clash 不执行任何规则。请在 Clash Verge 切回「规则」模式。"
        )
    } else if st.effective {
        format!(
            "Clash Verge 运行配置已把 {} 条 Claude/Anthropic REJECT 规则置顶 ✓（已注入 {}/{} 个增强脚本，规则模式）。经 Clash（含 DIRECT 规则、TUN）访问这些域名 / IP 段的连接都会被拒绝。",
            guard_rule_count,
            st.injected_script_count,
            st.total_script_count
        )
    } else if st.injected {
        "已写入，需在 Clash Verge 中重新激活一次订阅/重启 Verge 后生效（当前运行配置中拦截规则尚未置顶）。".into()
    } else if !st.runtime_config_found {
        "检测到 Clash Verge Rev，但未找到运行配置 clash-verge.yaml，且尚未写入拦截规则。".into()
    } else {
        "检测到 Clash Verge Rev，但尚未写入 Claude 拦截规则：Claude/Anthropic 流量可能经 Clash 节点或 DIRECT 以错误 IP 出网。".into()
    };

    if let Ok(mut g) = lock.lock() {
        *g = Some(CachedClashGuardStatus {
            key: cache_key,
            status: st.clone(),
            bad_mode: bad_mode.clone(),
        });
    }
    (st, bad_mode)
}

fn clash_guard_status_and_mode() -> (ClashGuardStatus, Option<String>) {
    clash_guard_status_and_mode_opt(true)
}

/// Cheap L3 check for periodic polling. None when Clash Verge Rev is not installed; otherwise
/// (effective, short reason). Global/direct mode counts as not effective.
pub fn clash_guard_quick_status() -> Option<(bool, String)> {
    let (st, bad_mode) = clash_guard_status_and_mode_opt(false);
    if !st.verge_detected {
        return None;
    }
    let reason = if let Some(m) = bad_mode {
        format!("Clash 处于全局/直连模式（mode: {m}），L3 拦截规则不生效")
    } else if st.effective {
        "Clash 拦截规则已生效".to_string()
    } else if st.injected {
        "拦截规则已写入，需在 Clash Verge 重新激活订阅或重启 Verge 后生效".to_string()
    } else {
        "尚未写入 Clash 拦截规则".to_string()
    };
    Some((st.effective, reason))
}

static CLASH_RESTART_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone)]
enum ScriptRollbackEntry {
    RestoreBackup { target: PathBuf, backup: PathBuf },
    RemoveCreated { target: PathBuf },
}

fn rollback_clash_scripts(entries: &[ScriptRollbackEntry]) -> Vec<String> {
    let mut restored = Vec::new();
    for entry in entries {
        match entry {
            ScriptRollbackEntry::RestoreBackup { target, backup } => {
                if backup.is_file() && fs::copy(backup, target).is_ok() {
                    if let Some(name) = target.file_name().map(|s| s.to_string_lossy().to_string()) {
                        restored.push(name);
                    }
                }
            }
            ScriptRollbackEntry::RemoveCreated { target } => {
                if fs::remove_file(target).is_ok() {
                    if let Some(name) = target.file_name().map(|s| s.to_string_lossy().to_string()) {
                        restored.push(format!("移除新建 {name}"));
                    }
                }
            }
        }
    }
    restored
}

/// Syntax-check a Clash Verge `Script.js` via macOS JavaScriptCore (`osascript -l JavaScript`)
/// BEFORE writing it to disk, catching SyntaxError / duplicate `const` declarations without
/// executing user code against mock data.
fn validate_clash_script_syntax(src: &str, filename: &str) -> Result<(), String> {
    const JXA_SYNTAX_CHECK: &str = r#"
ObjC.import("Foundation");
var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
var raw = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
var src = (raw && !raw.isNil()) ? raw.js : "";
try {
  new Function(src);
  "OK";
} catch (e) {
  "ERR:" + String(e);
}
"#;
    let Ok(mut child) = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", JXA_SYNTAX_CHECK])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return Ok(());
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(src.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return Ok(());
    };
    if !out.status.success() {
        return Ok(());
    }
    let reply = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if let Some(err) = reply.strip_prefix("ERR:") {
        return Err(format!(
            "安全中止：注入后的 Clash 脚本 {filename} 存在 JS 语法错误（{err}），未写入任何文件，请先检查该脚本原有语法。"
        ));
    }
    Ok(())
}

/// Extract `.app` bundle path ONLY from a real Clash Verge GUI process command line
/// (`.../Clash Verge.app/Contents/MacOS/clash-verge` or `.../Contents/MacOS/Clash Verge`).
/// Never matches `clash-verge-service` or standalone `verge-mihomo`.
fn extract_clash_verge_bundle_from_cmdline(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    let lower = trimmed.to_ascii_lowercase();
    for suffix in ["/contents/macos/clash-verge", "/contents/macos/clash verge"] {
        let Some(idx) = lower.find(suffix) else {
            continue;
        };
        let after = &trimmed[idx + suffix.len()..];
        if !after.is_empty() && !after.starts_with(char::is_whitespace) {
            continue;
        }
        let app_str = trimmed[..idx].trim();
        if app_str.to_ascii_lowercase().ends_with(".app") {
            return Some(PathBuf::from(app_str));
        }
    }
    None
}

/// Return `(pid, app_bundle_path)` for all currently running Clash Verge GUI processes.
pub(crate) fn find_running_clash_verge_gui_processes() -> Vec<(u32, PathBuf)> {
    let Ok(out) = Command::new("/bin/ps")
        .args(["-ww", "-eo", "pid=,args="])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim_start();
        let Some((pid_str, args)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        if let Some(bundle) = extract_clash_verge_bundle_from_cmdline(args) {
            found.push((pid, bundle));
        }
    }
    found
}

/// Parse top-level `mixed-port` (fallback `port` / `socks-port`) from Clash Verge `config.yaml` / `clash-verge.yaml`.
pub(crate) fn parse_clash_proxy_port(yaml: &str) -> Option<u16> {
    let mut fallback: Option<u16> = None;
    for line in yaml.lines() {
        if line.starts_with(' ') || line.starts_with('\t') || line.starts_with('#') {
            continue;
        }
        let Some((k, rest)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = rest.split('#').next().unwrap_or("").trim().trim_matches(|c| c == '"' || c == '\'');
        let Ok(p) = val.parse::<u16>() else {
            continue;
        };
        if p == 0 {
            continue;
        }
        if key == "mixed-port" {
            return Some(p);
        }
        if matches!(key, "port" | "socks-port") && fallback.is_none() {
            fallback = Some(p);
        }
    }
    fallback
}

pub(crate) fn detect_clash_verge_expected_port(dir: &Path) -> Option<u16> {
    fs::read_to_string(dir.join("config.yaml"))
        .ok()
        .and_then(|y| parse_clash_proxy_port(&y))
        .or_else(|| {
            fs::read_to_string(dir.join("clash-verge.yaml"))
                .ok()
                .and_then(|y| parse_clash_proxy_port(&y))
        })
}

fn read_clash_verge_recent_error_hint(dir: &Path) -> Option<String> {
    let logs_dir = dir.join("logs");
    let entries = fs::read_dir(&logs_dir).ok()?;
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if newest.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
            newest = Some((mtime, path));
        }
    }
    let (_, path) = newest?;
    let content = fs::read_to_string(path).ok()?;
    content
        .lines()
        .rev()
        .take(80)
        .find(|line| {
            let low = line.to_ascii_lowercase();
            low.contains("error") || low.contains("panic") || low.contains("failed") || low.contains("syntax")
        })
        .map(|s| s.trim().chars().take(180).collect())
}

fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Option<std::process::Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return child.wait_with_output().ok();
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn find_installed_clash_app() -> Option<(String, PathBuf)> {
    let candidates: &[(&[&str], &str)] = &[
        (&["Clash Verge.app"], "Clash Verge"),
        (&["Mihomo Party.app", "Clash Party.app"], "Mihomo Party"),
        (&["FlClash.app"], "FlClash"),
        (&["ClashX Pro.app", "ClashX.app"], "ClashX"),
        (&["Surge.app"], "Surge"),
    ];
    for (bundles, label) in candidates {
        if let Some(path) = find_app_bundle(bundles) {
            return Some(((*label).to_string(), path));
        }
    }
    None
}

/// Transient user-triggered middleware demand TTL (5 minutes).
/// Prevents nagging when the user only probed/invoked once and moved on, while still giving
/// an immediate banner + notification + 1-click launch right after a failed on-demand attempt.
const MIDDLEWARE_DEMAND_TTL_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiddlewareDemand {
    pub recorded_at: i64,
    pub port: Option<u16>,
    pub reason: String,
}

fn middleware_demand_path(id: &str) -> Option<PathBuf> {
    let clean = id.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 32
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    Some(hub_root().join("runtime").join("demand").join(clean))
}

/// Record an on-demand request for a local middleware (`"clash"` | `"magpie"` | `"docker"` | `"antigravity"`).
/// Written atomically to `runtime/demand/<id>` so both bash shims and Rust IPC commands share
/// one zero-dependency lazy-demand channel.
pub fn record_middleware_demand(id: &str, port: Option<u16>, reason: &str) {
    let Some(path) = middleware_demand_path(id) else {
        return;
    };
    let clean_reason: String = reason
        .chars()
        .map(|c| if matches!(c, '\t' | '\r' | '\n') { ' ' } else { c })
        .collect();
    let payload = format!(
        "{}\t{}\t{}\n",
        Utc::now().timestamp(),
        port.unwrap_or(0),
        clean_reason.trim()
    );
    let _ = crate::storage::atomic_write_fast(&path, payload.as_bytes(), 0o600);
}

pub fn clear_middleware_demand(id: &str) {
    if let Some(path) = middleware_demand_path(id) {
        let _ = fs::remove_file(path);
    }
}

pub fn read_active_middleware_demand(id: &str) -> Option<MiddlewareDemand> {
    read_active_middleware_demand_at(id, Utc::now().timestamp())
}

fn read_active_middleware_demand_at(id: &str, now_unix: i64) -> Option<MiddlewareDemand> {
    let path = middleware_demand_path(id)?;
    let raw = fs::read_to_string(&path).ok()?;
    let line = raw.lines().next()?.trim();
    let mut parts = line.splitn(3, '\t');
    let recorded_at = parts.next()?.trim().parse::<i64>().ok()?;
    let port_raw = parts.next().unwrap_or("0").trim().parse::<u16>().unwrap_or(0);
    let reason = parts.next().unwrap_or("").trim().to_string();
    let age = now_unix - recorded_at;
    if age > MIDDLEWARE_DEMAND_TTL_SECS || age < -60 {
        let _ = fs::remove_file(&path);
        return None;
    }
    Some(MiddlewareDemand {
        recorded_at,
        port: (port_raw > 0).then_some(port_raw),
        reason,
    })
}

/// Snapshot of which Isola workloads are ACTUALLY in use right now (running processes, open
/// isolated browsers, active sign-in slots, or fresh on-demand attempts).
///
/// Lazy-loading invariant: static configuration in `state.json` alone NEVER marks a local
/// middleware (`clash`, `magpie`, `docker`) as required. Only active or just-demanded workloads do.
#[derive(Debug, Clone, Default)]
pub struct ActiveWorkloadUsage {
    pub active_official_account_ids: std::collections::HashSet<String>,
    pub magpie_live_session: bool,
    pub magpie_active_binding_ids: std::collections::HashSet<String>,
    pub magpie_demand: Option<MiddlewareDemand>,
    pub active_hardware_slot_ids: std::collections::HashSet<String>,
    pub docker_live_session: bool,
    pub docker_demand: Option<MiddlewareDemand>,
    pub antigravity_live: bool,
    /// True ONLY when an Antigravity process that relies on Clash Verge Rev rules (i.e. the
    /// desktop `Antigravity.app` bundle or user-configured `extra_process_names`) is running.
    /// `agy` CLI, Orca `agy-sessions`, and isolated Chrome connect directly to Isola's `sing-box`
    /// (`:22200` / `:2201`) and do NOT require Clash on direct-connectable IP nodes.
    pub antigravity_clash_app_live: bool,
    pub antigravity_demand: Option<MiddlewareDemand>,
    pub active_service_account_ids: std::collections::HashSet<String>,
    pub active_local_socks_node_ids: std::collections::HashSet<String>,
    pub clash_demand: Option<MiddlewareDemand>,
}

impl ActiveWorkloadUsage {
    pub fn magpie_active(&self) -> bool {
        self.magpie_live_session || self.magpie_demand.is_some()
    }

    pub fn antigravity_active(&self) -> bool {
        self.antigravity_live || self.antigravity_demand.is_some()
    }

    /// True if `node_id` is currently referenced by any active/demanded workload.
    pub fn is_node_in_use(&self, state: &AppState, node_id: &str) -> bool {
        if self.active_local_socks_node_ids.contains(node_id) {
            return true;
        }
        for acc in &state.accounts {
            if acc.kind == AccountKind::Official
                && self.active_official_account_ids.contains(&acc.id)
                && acc.node_id.as_deref() == Some(node_id)
            {
                return true;
            }
        }
        if self.magpie_active() {
            if self.magpie_active_binding_ids.is_empty() {
                if state
                    .magpie_bindings
                    .iter()
                    .any(|b| b.node_id.as_deref() == Some(node_id))
                {
                    return true;
                }
            } else if state.magpie_bindings.iter().any(|b| {
                self.magpie_active_binding_ids.contains(&b.id)
                    && b.node_id.as_deref() == Some(node_id)
            }) {
                return true;
            }
        }
        if let Some(ref slot) = state.magpie_signin_slot {
            if slot.expires_at_unix > Utc::now().timestamp() && slot.node_id == node_id {
                return true;
            }
        }
        if self.antigravity_active() {
            if let Some(active_ag) = state.antigravity.active_account_id.as_deref() {
                if state.service_accounts.iter().any(|a| {
                    a.id == active_ag
                        && a.provider == crate::models::ServiceProvider::Antigravity
                        && a.node_id.as_deref() == Some(node_id)
                }) {
                    return true;
                }
            }
        }
        for sa in &state.service_accounts {
            if self.active_service_account_ids.contains(&sa.id)
                && sa.node_id.as_deref() == Some(node_id)
            {
                return true;
            }
        }
        for s in &state.hardware_slots {
            if s.enabled
                && self.active_hardware_slot_ids.contains(&s.id)
                && s.node_id.as_deref() == Some(node_id)
            {
                return true;
            }
        }
        false
    }
}

fn read_live_claude_pids_in_dir(dir_name: &str, proc_snap: &[(u32, String)]) -> Vec<u32> {
    let dir = hub_root().join("runtime").join("pids").join(dir_name);
    let mut pids = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(pid) = raw.trim().parse::<u32>() {
                    let live = proc_snap
                        .iter()
                        .find(|(pp, _)| *pp == pid)
                        .map(|(_, cmd)| cmd.to_ascii_lowercase().contains("claude"))
                        .unwrap_or_else(|| {
                            sys_fast::pid_command_line(pid)
                                .is_some_and(|c| c.to_ascii_lowercase().contains("claude"))
                        });
                    if live {
                        pids.push(pid);
                        continue;
                    }
                }
            }
            let _ = fs::remove_file(&p);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// True ONLY for Antigravity desktop app processes (or user-configured `extra_process_names`)
/// whose traffic relies on Clash Verge Rev routing rules rather than `isola-ag-launch` (`:22200`).
fn is_antigravity_clash_app_entry(
    pid: u32,
    exe_path: Option<&Path>,
    cmd: &str,
    extra_names: &[String],
) -> bool {
    if pid == std::process::id() {
        return false;
    }
    let exe_str = exe_path
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| cmd.split_whitespace().next().unwrap_or("").to_string());
    let exe_base = exe_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| exe_str.rsplit('/').next().unwrap_or(&exe_str))
        .to_ascii_lowercase();
    if exe_base == "claude-proxy-hub" {
        return false;
    }
    if exe_str.contains("/Antigravity.app/Contents/") || exe_base == "antigravity" {
        return true;
    }
    extra_names
        .iter()
        .any(|n| !n.trim().is_empty() && exe_base == n.trim().to_ascii_lowercase())
}

fn is_antigravity_process_entry(
    pid: u32,
    exe_path: Option<&Path>,
    cmd: &str,
    extra_names: &[String],
) -> bool {
    if is_antigravity_clash_app_entry(pid, exe_path, cmd, extra_names) {
        return true;
    }
    if pid == std::process::id() {
        return false;
    }
    let exe_str = exe_path
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| cmd.split_whitespace().next().unwrap_or("").to_string());
    let exe_base = exe_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| exe_str.rsplit('/').next().unwrap_or(&exe_str))
        .to_ascii_lowercase();
    if exe_base == "claude-proxy-hub" {
        return false;
    }
    if exe_base == "agy"
        || exe_base.starts_with("agy.")
        || exe_base.starts_with("agy-")
        || exe_base.starts_with("agy_")
    {
        return true;
    }
    if exe_base.starts_with("language_server") {
        let exe_lower = exe_str.to_ascii_lowercase();
        let cmd_lower = cmd.to_ascii_lowercase();
        if exe_lower.contains("antigravity")
            || cmd_lower.contains("/agy-sessions/")
            || cmd_lower.contains("antigravity")
        {
            return true;
        }
    }
    cmd.contains("isola-ag-launch") || cmd.contains("/antigravity/agy")
}

fn is_real_claude_cli_entry(
    pid: u32,
    exe_path: Option<&Path>,
    real_claude_bin: Option<&Path>,
) -> bool {
    if pid == std::process::id() {
        return false;
    }
    let Some(exe) = exe_path else {
        return false;
    };
    if real_claude_bin.is_some_and(|rc| rc == exe) {
        return true;
    }
    let s = exe.to_string_lossy();
    s.contains("/.local/share/claude/versions/")
        || (s.contains("/anthropic.claude-code-") && s.contains("/resources/native-binar"))
}

/// Inspect which Isola workloads are actively running or recently demanded right now.
/// Uses a single shared `sys_fast::process_snapshot()` (~1ms, zero subprocess forks).
pub fn inspect_active_workloads(state: &AppState) -> ActiveWorkloadUsage {
    use std::collections::{HashMap, HashSet};
    let mut usage = ActiveWorkloadUsage::default();
    let now_unix = Utc::now().timestamp();
    let proc_snap = sys_fast::process_snapshot();

    // 1. Official Claude accounts (live CLI PIDs or isolated Chrome)
    let mut official_claude_pids: HashSet<u32> = HashSet::new();
    for acc in &state.accounts {
        if acc.kind != AccountKind::Official {
            continue;
        }
        let (claude_pids, chrome_pids) =
            crate::accounts::get_account_active_pids_with_snapshot(acc, &proc_snap);
        for p in &claude_pids {
            official_claude_pids.insert(*p);
        }
        if !claude_pids.is_empty() || !chrome_pids.is_empty() {
            usage.active_official_account_ids.insert(acc.id.clone());
        }
    }

    // 2. Magpie Claude sessions (frontend PIDs, backend binding PIDs, sign-in PIDs / slot, or
    //    already-running real `claude` CLI not belonging to an Official account when default=magpie)
    let mut magpie_frontend_pids = read_live_claude_pids_in_dir("magpie", &proc_snap);
    let signin_pids = read_live_claude_pids_in_dir("signin", &proc_snap);
    let active_signin_slot = state
        .magpie_signin_slot
        .as_ref()
        .is_some_and(|s| s.expires_at_unix > now_unix);
    for b in &state.magpie_bindings {
        let bpids = crate::magpie_bridge::get_binding_active_claude_pids_with_snapshot(
            &b.id, &proc_snap,
        );
        if !bpids.is_empty() {
            usage.magpie_active_binding_ids.insert(b.id.clone());
        }
    }
    let check_untracked_magpie_claude = state.default_account_id == "magpie"
        && magpie_frontend_pids.is_empty()
        && usage.magpie_active_binding_ids.is_empty();
    let real_claude_bin = if check_untracked_magpie_claude {
        resolve_real_claude_bin()
    } else {
        None
    };

    // 3. Single pass over process snapshot for Antigravity processes + untracked Magpie Claude
    let extra_ag = &state.antigravity.extra_process_names;
    for (pid, cmd) in proc_snap.iter() {
        let exe_path = sys_fast::pid_exe_path(*pid);
        if !usage.antigravity_clash_app_live
            && is_antigravity_clash_app_entry(*pid, exe_path.as_deref(), cmd, extra_ag)
        {
            usage.antigravity_clash_app_live = true;
            usage.antigravity_live = true;
        } else if !usage.antigravity_live
            && is_antigravity_process_entry(*pid, exe_path.as_deref(), cmd, extra_ag)
        {
            usage.antigravity_live = true;
        }
        if check_untracked_magpie_claude
            && !official_claude_pids.contains(pid)
            && is_real_claude_cli_entry(*pid, exe_path.as_deref(), real_claude_bin.as_deref())
        {
            magpie_frontend_pids.push(*pid);
        }
    }

    usage.magpie_live_session = !magpie_frontend_pids.is_empty()
        || !usage.magpie_active_binding_ids.is_empty()
        || !signin_pids.is_empty()
        || active_signin_slot;
    usage.magpie_demand = read_active_middleware_demand_at("magpie", now_unix);

    // 4. Service accounts' isolated Chrome windows (Antigravity & future OpenAI)
    for sa in &state.service_accounts {
        let chrome_pids =
            crate::antigravity::get_service_account_chrome_pids_with_snapshot(sa, &proc_snap);
        if !chrome_pids.is_empty() {
            usage.active_service_account_ids.insert(sa.id.clone());
            if sa.provider == crate::models::ServiceProvider::Antigravity {
                usage.antigravity_live = true;
            }
        }
    }
    usage.antigravity_demand = read_active_middleware_demand_at("antigravity", now_unix);

    // 5. Docker hardware isolation slots (live slot Chrome, active slot sign-in, or Magpie Claude
    //    running while host Magpie is installed and enabled slots are registered in it)
    let active_slot_signins = crate::hardware_slots::active_hardware_slot_signin_ids();
    let magpie_installed = find_app_bundle(&["magpie.app", "Magpie.app"]).is_some()
        || crate::magpie_bridge::magpie_binary_path().is_some();
    for s in &state.hardware_slots {
        if !s.enabled {
            continue;
        }
        let chrome_needle = format!(
            "--user-data-dir={}",
            crate::storage::slot_dir(&s.id).join("chrome").display()
        );
        let chrome_live = proc_snap.iter().any(|(_, cmd)| {
            cmd.contains(&chrome_needle) && !cmd.contains("--type=") && !cmd.contains("pgrep")
        });
        let signin_live = active_slot_signins.contains(&s.id);
        let served_for_active_claude = magpie_installed && usage.magpie_live_session;
        if chrome_live || signin_live || served_for_active_claude {
            usage.active_hardware_slot_ids.insert(s.id.clone());
            usage.docker_live_session = true;
        }
    }
    usage.docker_demand = read_active_middleware_demand_at("docker", now_unix);

    // 6. Local SOCKS5 detour nodes that actually received client traffic and failed recently
    let has_local_socks_detour = state
        .nodes
        .iter()
        .any(|n| n.local_socks_enabled && n.local_socks_port.is_some() && n.detour_enabled);
    if has_local_socks_detour {
        let empty_cleared: HashMap<String, i64> = HashMap::new();
        let recent_errors = crate::singbox::parse_recent_outbound_errors(
            &crate::singbox::read_log_tail(200),
            now_unix,
            180,
            &empty_cleared,
        );
        for n in &state.nodes {
            if n.local_socks_enabled
                && n.local_socks_port.is_some()
                && n.detour_enabled
                && recent_errors.contains_key(&n.id)
            {
                usage.active_local_socks_node_ids.insert(n.id.clone());
            }
        }
    }

    // 7. Explicit on-demand Clash request (e.g. failed CLI detour launch or node probe)
    usage.clash_demand = read_active_middleware_demand_at("clash", now_unix);

    usage
}

/// Evaluate whether the current Isola configuration needs a local Clash client running right now
/// based on ACTUALLY ACTIVE / DEMANDED workloads (lazy-loaded).
pub fn inspect_clash_requirement(state: &AppState) -> crate::models::ClashRequirementStatus {
    let usage = inspect_active_workloads(state);
    inspect_clash_requirement_with_usage(state, &usage)
}

pub fn inspect_clash_requirement_with_usage(
    state: &AppState,
    usage: &ActiveWorkloadUsage,
) -> crate::models::ClashRequirementStatus {
    inspect_clash_requirement_inner(
        state,
        usage,
        crate::split_relay::active_split_relay_port().is_some(),
    )
}

fn inspect_clash_requirement_inner(
    state: &AppState,
    usage: &ActiveWorkloadUsage,
    split_relay_active: bool,
) -> crate::models::ClashRequirementStatus {
    use std::collections::{HashMap, HashSet};
    let normal_port = crate::singbox::normal_clash_port(state);
    let node_map: HashMap<&str, &crate::models::ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let now_unix = Utc::now().timestamp();

    // Collect ONLY node IDs currently referenced by active or just-demanded workloads.
    let mut active_node_ids: HashSet<&str> = HashSet::new();
    let mut has_official_split = false;
    for acc in &state.accounts {
        if acc.kind == AccountKind::Official && usage.active_official_account_ids.contains(&acc.id)
        {
            if let Some(nid) = acc.node_id.as_deref() {
                if node_map.contains_key(nid) {
                    active_node_ids.insert(nid);
                    has_official_split = true;
                }
            }
        }
    }
    if usage.magpie_active() {
        for b in &state.magpie_bindings {
            if usage.magpie_active_binding_ids.is_empty()
                || usage.magpie_active_binding_ids.contains(&b.id)
            {
                if let Some(nid) = b.node_id.as_deref() {
                    if node_map.contains_key(nid) {
                        active_node_ids.insert(nid);
                    }
                }
            }
        }
    }
    if let Some(ref slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > now_unix && node_map.contains_key(slot.node_id.as_str()) {
            active_node_ids.insert(slot.node_id.as_str());
        }
    }
    if usage.antigravity_active() {
        if let Some(active_ag) = state.antigravity.active_account_id.as_deref() {
            if let Some(sa) = state.service_accounts.iter().find(|a| {
                a.id == active_ag && a.provider == crate::models::ServiceProvider::Antigravity
            }) {
                if let Some(nid) = sa.node_id.as_deref() {
                    if node_map.contains_key(nid) {
                        active_node_ids.insert(nid);
                    }
                }
            }
        }
    }
    for sa in &state.service_accounts {
        if usage.active_service_account_ids.contains(&sa.id) {
            if let Some(nid) = sa.node_id.as_deref() {
                if node_map.contains_key(nid) {
                    active_node_ids.insert(nid);
                }
            }
        }
    }
    for s in &state.hardware_slots {
        if s.enabled && usage.active_hardware_slot_ids.contains(&s.id) {
            if let Some(nid) = s.node_id.as_deref() {
                if node_map.contains_key(nid) {
                    active_node_ids.insert(nid);
                }
            }
        }
    }
    for nid in &usage.active_local_socks_node_ids {
        if let Some(n) = node_map.get(nid.as_str()) {
            active_node_ids.insert(n.id.as_str());
        }
    }

    let mut detour_node_count = 0usize;
    let mut detour_ports: Vec<u16> = Vec::new();
    for nid in &active_node_ids {
        if let Some(node) = node_map.get(nid) {
            if node.detour_enabled && node.detour_port != 0 {
                detour_node_count += 1;
                if !detour_ports.contains(&node.detour_port) {
                    detour_ports.push(node.detour_port);
                }
            }
        }
    }
    if let Some(dp) = usage.clash_demand.as_ref().and_then(|d| d.port) {
        if !detour_ports.contains(&dp) {
            detour_ports.push(dp);
        }
    }
    detour_ports.sort_unstable();

    let has_ag_split =
        usage.antigravity_active() && crate::singbox::antigravity_split_port(state).is_some();
    let has_magpie_split = usage.magpie_active() && detect_magpie().0;
    let has_split_traffic = has_official_split || has_ag_split || has_magpie_split;
    // When Isola's built-in split relay (`127.0.0.1:22089`) is running, everyday non-protected web
    // traffic automatically uses Clash when present and falls back to direct when Clash is absent,
    // so split sessions on direct IP nodes do NOT require Clash to be running.
    let split_needs_clash = has_split_traffic && !split_relay_active;
    // Only the desktop Antigravity.app bundle (or custom Clash-routed process names) relies on
    // Clash Verge Rev rules; `agy` CLI / Orca `agy-sessions` / isolated Chrome talk directly to
    // Isola's sing-box (`:22200` / `:2201`) and work directly on direct-connectable IP nodes.
    let ag_clash_active = (usage.antigravity_clash_app_live || usage.antigravity_demand.is_some())
        && state.antigravity.clash_routing_enabled;
    let clash_demand_active = usage.clash_demand.is_some();

    let strict_required = detour_node_count > 0 || ag_clash_active || clash_demand_active;
    let needed = strict_required || split_needs_clash;

    let missing_detour_port = detour_ports.iter().copied().find(|p| !is_port_listening(*p));
    let normal_listening = is_port_listening(normal_port);
    let expected_port = missing_detour_port.unwrap_or(normal_port);
    let clash_listening = if detour_ports.is_empty() {
        if needed {
            normal_listening
        } else {
            detect_clash_local().is_some()
        }
    } else if split_needs_clash || ag_clash_active {
        missing_detour_port.is_none() && normal_listening
    } else {
        missing_detour_port.is_none()
    };
    if clash_listening && clash_demand_active {
        clear_middleware_demand("clash");
    }
    let detected_port = if clash_listening {
        Some(expected_port)
    } else {
        detect_clash_local()
    };
    let clash_app_name = find_installed_clash_app().map(|(name, _)| name);

    let mut reasons = Vec::new();
    if detour_node_count > 0 {
        reasons.push(format!("{detour_node_count} 个正在使用的节点已开启 Clash 跳板"));
    }
    if ag_clash_active {
        reasons.push("Antigravity 桌面端正在运行且已开启 Clash 分流".to_string());
    }
    if let Some(ref d) = usage.clash_demand {
        if !d.reason.is_empty() && !reasons.iter().any(|r| r == &d.reason) {
            reasons.push(d.reason.clone());
        }
    }
    if split_needs_clash {
        reasons.push("会话内 GitHub / pnpm 等日常流量分流走 Clash".to_string());
    }

    let summary = if !needed {
        "当前运行中的组件未依赖 Clash，无需开启。".to_string()
    } else if clash_listening {
        format!("Clash 已运行（127.0.0.1:{expected_port}）。")
    } else if let Some(dp) = detected_port.filter(|&p| p != expected_port) {
        format!(
            "检测到本机代理运行在 {dp} 端口，但当前期望 {expected_port} 端口（{}），请核对端口。",
            reasons.join("；")
        )
    } else if strict_required {
        format!(
            "{}，未开启 Clash（127.0.0.1:{expected_port}）将导致连接失败，请开启并保持「规则」模式。",
            reasons.join("；")
        )
    } else if has_ag_split && !(has_official_split || has_magpie_split) {
        format!(
            "Antigravity 谷歌请求不受影响，但会话内访问 GitHub / pnpm 等日常流量需要开启 Clash（127.0.0.1:{expected_port}，规则模式）。"
        )
    } else if !has_ag_split {
        format!(
            "Claude 对话不受影响，但终端内访问 GitHub / pnpm 等日常流量需要开启 Clash（127.0.0.1:{expected_port}，规则模式）。"
        )
    } else {
        format!(
            "对话不受影响，但会话内访问 GitHub / pnpm 等日常流量需要开启 Clash（127.0.0.1:{expected_port}，规则模式）。"
        )
    };

    crate::models::ClashRequirementStatus {
        needed,
        strict_required,
        expected_port,
        clash_listening,
        detected_port,
        clash_app_name,
        reasons,
        summary,
    }
}

/// Inspect ALL local middlewares (`clash`, `magpie`, `docker`) using lazy / on-demand rules:
/// ONLY middlewares required by currently running or recently demanded workloads are marked `needed`.
pub fn inspect_middleware_statuses(state: &AppState) -> Vec<crate::models::MiddlewareHealthItem> {
    let usage = inspect_active_workloads(state);
    inspect_middleware_statuses_with_usage(state, &usage)
}

pub fn inspect_middleware_statuses_with_usage(
    state: &AppState,
    usage: &ActiveWorkloadUsage,
) -> Vec<crate::models::MiddlewareHealthItem> {
    let mut out = Vec::with_capacity(3);

    // 1. Clash (only when an active/demanded workload uses detour, Antigravity Clash routing, or split traffic)
    let clash_req = inspect_clash_requirement_with_usage(state, usage);
    let clash_port_mismatch = clash_req
        .detected_port
        .is_some_and(|dp| dp != clash_req.expected_port);
    let clash_dismissible = usage.clash_demand.is_some() && {
        let mut live_only = usage.clone();
        live_only.clash_demand = None;
        !inspect_clash_requirement_with_usage(state, &live_only).needed
    };
    out.push(crate::models::MiddlewareHealthItem {
        id: "clash".to_string(),
        name: clash_req
            .clash_app_name
            .clone()
            .unwrap_or_else(|| "Clash".to_string()),
        needed: clash_req.needed,
        strict_required: clash_req.strict_required,
        running: clash_req.clash_listening,
        expected_port: Some(clash_req.expected_port),
        detected_port: clash_req.detected_port,
        app_name: clash_req.clash_app_name.clone(),
        can_launch: clash_req.clash_app_name.is_some() && !clash_port_mismatch,
        dismissible: clash_dismissible,
        target_tab: "nodes".to_string(),
        summary: clash_req.summary,
    });

    // 2. Magpie (ONLY when a Magpie-mode Claude session is active or the user just attempted to use Magpie)
    let magpie_needed = usage.magpie_active();
    let magpie_port = usage
        .magpie_demand
        .as_ref()
        .and_then(|d| d.port)
        .or_else(crate::accounts::magpie_gateway_port)
        .unwrap_or(3425);
    let magpie_running = if magpie_needed {
        is_port_listening(magpie_port)
    } else {
        false
    };
    if magpie_running && usage.magpie_demand.is_some() {
        clear_middleware_demand("magpie");
    }
    let magpie_app = find_app_bundle(&["magpie.app", "Magpie.app"]).map(|_| "Magpie".to_string());
    let magpie_dismissible = !usage.magpie_live_session && usage.magpie_demand.is_some();
    let magpie_summary = if !magpie_needed {
        "当前未使用 Claude（Magpie 模式），无需开启。".to_string()
    } else if magpie_running {
        format!("Magpie 已运行（127.0.0.1:{magpie_port}）。")
    } else if usage.magpie_live_session {
        format!(
            "当前有运行中的 Claude 会话依赖本机 Magpie 服务，但 127.0.0.1:{magpie_port} 未运行，请启动 Magpie。"
        )
    } else if let Some(ref d) = usage.magpie_demand {
        let prefix = if d.reason.is_empty() {
            "刚才的 Claude 请求依赖本机 Magpie 服务".to_string()
        } else {
            d.reason.clone()
        };
        format!("{prefix}，但 127.0.0.1:{magpie_port} 未运行，请启动 Magpie。")
    } else {
        format!("本机 Magpie 服务（127.0.0.1:{magpie_port}）未运行，请启动 Magpie。")
    };
    out.push(crate::models::MiddlewareHealthItem {
        id: "magpie".to_string(),
        name: "Magpie".to_string(),
        needed: magpie_needed,
        strict_required: magpie_needed,
        running: magpie_running,
        expected_port: Some(magpie_port),
        detected_port: magpie_running.then_some(magpie_port),
        app_name: magpie_app.clone(),
        can_launch: magpie_app.is_some(),
        dismissible: magpie_dismissible,
        target_tab: "claude".to_string(),
        summary: magpie_summary,
    });

    // 3. Docker / OrbStack (ONLY when an enabled hardware slot is actively used or just demanded)
    let docker_needed = usage.docker_live_session || usage.docker_demand.is_some();
    let docker_running = if docker_needed {
        crate::hardware_slots::is_docker_daemon_reachable_fast()
    } else {
        false
    };
    if docker_running && usage.docker_demand.is_some() {
        clear_middleware_demand("docker");
    }
    let (_, docker_app) = if docker_needed {
        detect_docker_environment()
    } else {
        (false, None)
    };
    let docker_can_launch = matches!(
        docker_app.as_deref(),
        Some("OrbStack") | Some("Docker Desktop")
    );
    let docker_name = docker_app.clone().unwrap_or_else(|| "Docker".to_string());
    let docker_dismissible = !usage.docker_live_session && usage.docker_demand.is_some();
    let active_slot_count = usage.active_hardware_slot_ids.len();
    let docker_summary = if !docker_needed {
        "当前未使用 Docker 硬件隔离槽，无需开启容器引擎。".to_string()
    } else if docker_running {
        format!("{docker_name} 已运行。")
    } else if usage.docker_live_session {
        format!(
            "当前有 {active_slot_count} 个正在使用的硬件隔离槽依赖 {docker_name}，但容器引擎未运行，请先启动。"
        )
    } else if let Some(ref d) = usage.docker_demand {
        let prefix = if d.reason.is_empty() {
            "刚才的硬件隔离槽操作依赖容器引擎".to_string()
        } else {
            d.reason.clone()
        };
        format!("{prefix}，但 {docker_name} 未运行，请先启动。")
    } else {
        format!("{docker_name} 未运行，请先启动。")
    };
    out.push(crate::models::MiddlewareHealthItem {
        id: "docker".to_string(),
        name: docker_name,
        needed: docker_needed,
        strict_required: docker_needed,
        running: docker_running,
        expected_port: None,
        detected_port: None,
        app_name: docker_app,
        can_launch: docker_can_launch,
        dismissible: docker_dismissible,
        target_tab: "claude".to_string(),
        summary: docker_summary,
    });

    out
}

/// Launch Magpie.app and wait briefly for its loopback gateway port to start listening.
pub fn launch_local_magpie_app(expected_port: u16) -> Result<ActionFeedback, String> {
    let Some(app_path) = find_app_bundle(&["magpie.app", "Magpie.app"]) else {
        return Err("未在本机检测到 Magpie.app，请先安装或手动启动 Magpie。".to_string());
    };
    launch_clash_verge_bundle(&app_path)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        crate::sys_fast::invalidate_port_cache();
        if is_port_listening(expected_port) {
            clear_middleware_demand("magpie");
            return Ok(ActionFeedback {
                ok: true,
                message: format!("已启动 Magpie（端口 {expected_port} 已就绪）"),
                detail: None,
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    crate::sys_fast::invalidate_port_cache();
    Ok(ActionFeedback {
        ok: true,
        message: "已唤起 Magpie，正在等待本地网关启动...".to_string(),
        detail: Some(format!("等待 127.0.0.1:{expected_port} 就绪中，请稍候。")),
    })
}

/// Launch the installed Clash client (Clash Verge Rev / Mihomo Party / ClashX / Surge) and wait
/// briefly for its proxy port to start listening.
pub fn launch_local_clash_app(expected_port: Option<u16>) -> Result<ActionFeedback, String> {
    let Some((app_name, app_path)) = find_installed_clash_app() else {
        return Err(
            "未在本机检测到 Clash Verge / Mihomo Party / ClashX / Surge，请先安装并启动 Clash（规则模式）。"
                .to_string(),
        );
    };
    launch_clash_verge_bundle(&app_path)?;
    let target_port = expected_port.filter(|&p| p != 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut ready_port: Option<u16> = None;
    while std::time::Instant::now() < deadline {
        crate::sys_fast::invalidate_port_cache();
        if let Some(tp) = target_port {
            if is_port_listening(tp) {
                ready_port = Some(tp);
                break;
            }
        } else if let Some(dp) = detect_clash_local() {
            ready_port = Some(dp);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    crate::sys_fast::invalidate_port_cache();
    if let Some(p) = ready_port {
        clear_middleware_demand("clash");
        Ok(ActionFeedback {
            ok: true,
            message: format!("已启动 {app_name}（端口 {p} 已就绪）"),
            detail: Some("请确认 Clash 处于「规则」模式，不要切到全局/直连模式。".to_string()),
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: format!("已唤起 {app_name}，正在等待代理端口启动..."),
            detail: Some("若几秒后仍提示未就绪，请检查 Clash 是否开启代理并处于「规则」模式。".to_string()),
        })
    }
}

/// Fail-closed check for an individual node that has `detour_enabled = true`: returns a crisp,
/// actionable Chinese error immediately when its local Clash jump port is not listening, and
/// records a lazy `clash` demand so Isola's banner offers one-click Clash launch.
pub fn ensure_node_clash_detour_listening(node: &crate::models::ProxyNode) -> Result<(), String> {
    if !node.detour_enabled || node.detour_port == 0 {
        return Ok(());
    }
    if is_port_listening(node.detour_port) {
        return Ok(());
    }
    record_middleware_demand(
        "clash",
        Some(node.detour_port),
        &format!("节点「{}」已开启 Clash 跳板", node.name),
    );
    let detected = detect_clash_local();
    if let Some(dp) = detected.filter(|&p| p != node.detour_port) {
        return Err(format!(
            "节点「{}」已开启 Clash 跳板（端口 {}），但当前只检测到 Clash 运行在 {} 端口。请在节点配置中更新跳板端口，或调整 Clash 端口后重试。",
            node.name, node.detour_port, dp
        ));
    }
    Err(format!(
        "节点「{}」已开启 Clash 跳板，但本地 Clash（{}:{}）未运行。请先启动 Clash Verge（规则模式）后再试。",
        node.name, node.detour_host, node.detour_port
    ))
}

fn launch_clash_verge_bundle(app_path: &Path) -> Result<(), String> {
    let out1 = Command::new("/usr/bin/open")
        .arg("-a")
        .arg(app_path)
        .output()
        .map_err(|e| format!("执行 open 启动 Clash Verge 失败: {e}"))?;
    if out1.status.success() {
        return Ok(());
    }
    let err1 = String::from_utf8_lossy(&out1.stderr).trim().to_string();
    // Fallback: direct `open <bundle_path>` when LaunchServices `-a` lookup fails
    let out2 = Command::new("/usr/bin/open")
        .arg(app_path)
        .output()
        .map_err(|e| format!("启动 Clash Verge 失败: {err1}；回退也失败: {e}"))?;
    if out2.status.success() {
        return Ok(());
    }
    let err2 = String::from_utf8_lossy(&out2.stderr).trim().to_string();
    Err(format!(
        "无法启动 {}（open -a: {err1}；open: {err2}），请手动从「应用程序」打开 Clash Verge。",
        app_path.display()
    ))
}

pub(crate) enum ClashRestartError {
    /// Aborted safely before Clash Verge was quit (or while it remained running): no recovery launch needed.
    AbortedBeforeQuit(String),
    /// Clash Verge was already stopped (or not running), and relaunching or startup stability failed.
    FailedAfterQuit { message: String, app_path: PathBuf },
}

impl ClashRestartError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::AbortedBeforeQuit(m) | Self::FailedAfterQuit { message: m, .. } => m,
        }
    }
}

pub(crate) struct ClashRestartHandle {
    pub app_path: PathBuf,
    pub new_pid: u32,
    pub pre_restart_mtime: Option<SystemTime>,
}

pub(crate) fn try_lock_clash_restart() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    CLASH_RESTART_LOCK
        .get_or_init(|| Mutex::new(()))
        .try_lock()
        .map_err(|_| "Clash Verge 正在重启中，请等待本次重启完成后再操作。".to_string())
}

/// Hardened graceful restart of Clash Verge Rev shared by L3 guard & Antigravity routing.
/// Caller must hold `try_lock_clash_restart()` for the entire write + restart + verify sequence.
pub(crate) fn graceful_restart_clash_verge_locked(
    dir: &Path,
) -> Result<ClashRestartHandle, ClashRestartError> {
    let running_before = find_running_clash_verge_gui_processes();
    let app_path = running_before
        .iter()
        .find(|(_, p)| p.is_dir())
        .map(|(_, p)| p.clone())
        .or_else(|| find_app_bundle(&["Clash Verge.app"]))
        .ok_or_else(|| {
            ClashRestartError::AbortedBeforeQuit(
                "未找到 Clash Verge.app 安装包（已检查当前运行路径、/Applications 与 ~/Applications），为防止退出后无法重新启动，已中止重启。".to_string(),
            )
        })?;
    if !app_path.is_dir() {
        return Err(ClashRestartError::AbortedBeforeQuit(format!(
            "Clash Verge 应用路径不存在（{}），已中止重启以防代理中断。",
            app_path.display()
        )));
    }

    let pre_restart_mtime = fs::metadata(dir.join("clash-verge.yaml"))
        .and_then(|m| m.modified())
        .ok();
    let old_pids: Vec<u32> = running_before.iter().map(|(pid, _)| *pid).collect();

    if !old_pids.is_empty() {
        let mut osa = Command::new("/usr/bin/osascript");
        osa.args([
            "-e",
            "on run argv",
            "-e",
            "tell application (item 1 of argv) to quit",
            "-e",
            "end run",
            "--",
        ])
        .arg(&app_path);
        let osa_out = run_command_with_timeout(osa, Duration::from_secs(4));
        let osa_ok = osa_out.as_ref().is_some_and(|o| o.status.success());

        let wait_after_osa = if osa_ok {
            Duration::from_secs(6)
        } else {
            // AppleEvents denied (-1743) or timed out: brief grace then fall back to graceful SIGTERM
            Duration::from_millis(800)
        };
        let deadline1 = Instant::now() + wait_after_osa;
        while Instant::now() < deadline1 {
            if find_running_clash_verge_gui_processes().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        // Fallback: graceful SIGTERM to verified clash-verge GUI PIDs only (never SIGKILL)
        let still_running = find_running_clash_verge_gui_processes();
        if !still_running.is_empty() {
            for (pid, _) in &still_running {
                if old_pids.contains(pid) {
                    let _ = Command::new("/bin/kill")
                        .args(["-TERM", &pid.to_string()])
                        .output();
                }
            }
            let deadline2 = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline2 {
                if find_running_clash_verge_gui_processes().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }

        if !find_running_clash_verge_gui_processes().is_empty() {
            return Err(ClashRestartError::AbortedBeforeQuit(
                "Clash Verge 未能自动退出（可能有未关闭弹窗或受系统自动化权限限制），已中止重启以防破坏系统代理/TUN。请手动退出 Clash Verge 后重试。".into(),
            ));
        }
        // Brief settle window for singleton-instance.lock and IPC socket release
        std::thread::sleep(Duration::from_millis(450));
    }

    if let Err(e) = launch_clash_verge_bundle(&app_path) {
        return Err(ClashRestartError::FailedAfterQuit {
            message: e,
            app_path,
        });
    }

    // Wait up to 8s for a NEW clash-verge GUI PID to appear
    let spawn_deadline = Instant::now() + Duration::from_secs(8);
    let mut new_pid: Option<u32> = None;
    while Instant::now() < spawn_deadline {
        let cur = find_running_clash_verge_gui_processes();
        if let Some((pid, _)) = cur.iter().find(|(p, _)| !old_pids.contains(p)) {
            new_pid = Some(*pid);
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let Some(pid) = new_pid else {
        let hint = read_clash_verge_recent_error_hint(dir)
            .map(|h| format!("（最近日志：{h}）"))
            .unwrap_or_default();
        return Err(ClashRestartError::FailedAfterQuit {
            message: format!(
                "已尝试启动 Clash Verge（{}），但 8 秒内未检测到进程存活{hint}。请手动打开 Clash Verge 检查是否触发系统安全拦截或启动报错。",
                app_path.display()
            ),
            app_path,
        });
    };

    // Confirm it doesn't crash immediately within 1.5s of launch
    let stability_deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < stability_deadline {
        if !find_running_clash_verge_gui_processes()
            .iter()
            .any(|(p, _)| *p == pid)
        {
            let hint = read_clash_verge_recent_error_hint(dir)
                .map(|h| format!("（最近日志：{h}）"))
                .unwrap_or_default();
            return Err(ClashRestartError::FailedAfterQuit {
                message: format!("Clash Verge 启动后立即异常退出{hint}。"),
                app_path,
            });
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    Ok(ClashRestartHandle {
        app_path,
        new_pid: pid,
        pre_restart_mtime,
    })
}

fn apply_clash_guard_inner() -> Result<(Vec<String>, Vec<String>, Vec<ScriptRollbackEntry>), String> {
    let dir = clash_verge_dir();
    if !dir.join("profiles.yaml").is_file() {
        return Err("未检测到 Clash Verge Rev 配置目录（~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev）。".into());
    }
    let global = dir.join("profiles").join("Script.js");
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();

    // Pass 1: prepare & syntax-validate ALL target scripts BEFORE mutating a single file!
    let mut pending: Vec<(PathBuf, bool, String, u32, String)> = Vec::new();
    for path in verge_script_files(&dir) {
        let exists = path.is_file();
        if !exists && path != global {
            continue;
        }
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "Script.js".to_string());
        let original = if exists {
            fs::read_to_string(&path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))?
        } else {
            String::new()
        };
        let next = inject_clash_guard(&original)
            .map_err(|e| format!("{}：{e}", path.display()))?;
        if next == original {
            continue;
        }
        validate_clash_script_syntax(&next, &fname)?;
        let mode = if exists {
            fs::metadata(&path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644)
        } else {
            0o644
        };
        pending.push((path, exists, next, mode, fname));
    }

    // Pass 2: backup & atomically write validated scripts
    let mut changed = Vec::new();
    let mut backup_paths = Vec::new();
    let mut rollbacks = Vec::new();
    for (path, exists, next, mode, fname) in pending {
        if exists {
            let bak = path.with_file_name(format!("{fname}.bak-claude-hub-{ts}"));
            fs::copy(&path, &bak).map_err(|e| {
                let _ = rollback_clash_scripts(&rollbacks);
                format!("备份 {} 失败（已中止并回滚）: {e}", path.display())
            })?;
            backup_paths.push(bak.to_string_lossy().to_string());
            rollbacks.push(ScriptRollbackEntry::RestoreBackup {
                target: path.clone(),
                backup: bak,
            });
        } else {
            rollbacks.push(ScriptRollbackEntry::RemoveCreated {
                target: path.clone(),
            });
        }
        if let Err(e) = atomic_write(&path, next.as_bytes(), mode) {
            let _ = rollback_clash_scripts(&rollbacks);
            return Err(format!("写入 {} 失败（已回滚）: {e}", path.display()));
        }
        changed.push(fname);
    }

    Ok((changed, backup_paths, rollbacks))
}

/// Inject the guard block into the global Script.js and every profile script (pre-validated & backed up).
pub fn apply_clash_guard() -> Result<ActionFeedback, String> {
    let (changed, backups, _) = apply_clash_guard_inner()?;
    let st = clash_guard_status();
    let changed_note = if changed.is_empty() {
        "拦截区块已是最新，无需改动".to_string()
    } else {
        format!("已更新 {} 个增强脚本（{}）", changed.len(), changed.join("、"))
    };
    let backup_note = if backups.is_empty() {
        String::new()
    } else {
        format!("；原文件已备份：{}", backups.join("、"))
    };
    if st.effective {
        Ok(ActionFeedback {
            ok: true,
            message: "Clash Claude 拦截规则已生效".into(),
            detail: Some(format!("{changed_note}{backup_note}。{}", st.detail)),
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: "已写入，需重启 Clash Verge（或重新激活订阅）后生效".into(),
            detail: Some(format!(
                "{changed_note}{backup_note}。可点「一键重启 Clash 生效」，或在 Verge「订阅」页双击当前订阅重新激活。"
            )),
        })
    }
}

/// Apply L3 Claude guard rules (pre-validated), gracefully restart Clash Verge Rev with full
/// failure handling (bundle pre-check, concurrency lock, AppleEvents -> SIGTERM fallback,
/// crash detection + automatic backup rollback, runtime YAML refresh check, and proxy port
/// liveness verification), and re-pin Antigravity proxy group if enabled.
pub fn apply_and_restart_clash_guard(state: &AppState) -> Result<ActionFeedback, String> {
    let dir = clash_verge_dir();
    if !dir.join("profiles.yaml").is_file() {
        return Err("未检测到 Clash Verge Rev 配置目录（~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev）。".into());
    }
    // Acquire concurrency lock BEFORE modifying Script.js so overlapping clicks never race on scripts.
    let _restart_guard = try_lock_clash_restart()?;
    let (changed, _, rollbacks) = apply_clash_guard_inner()?;
    let scripts_modified = !changed.is_empty();

    let handle = match graceful_restart_clash_verge_locked(&dir) {
        Ok(h) => h,
        Err(ClashRestartError::AbortedBeforeQuit(msg)) => {
            // Clash Verge was never killed (or refused to quit while still alive); scripts are
            // already syntax-validated and safely on disk — just report why restart aborted.
            return Err(msg);
        }
        Err(ClashRestartError::FailedAfterQuit { message, app_path }) => {
            if !rollbacks.is_empty() {
                let restored = rollback_clash_scripts(&rollbacks);
                let recovered = launch_clash_verge_bundle(&app_path).is_ok();
                let rec_note = if recovered {
                    "已自动回滚刚修改的 Clash 脚本并尝试重新拉起原配置"
                } else {
                    "已自动回滚刚修改的 Clash 脚本，请手动重新打开 Clash Verge"
                };
                return Err(format!(
                    "{message}（{rec_note}：{}）",
                    restored.join("、")
                ));
            }
            return Err(message);
        }
    };

    let runtime_path = dir.join("clash-verge.yaml");
    let expected_port = detect_clash_verge_expected_port(&dir);
    let wait_deadline = Instant::now() + Duration::from_secs(24);
    let boot_start = Instant::now();
    let mut rules_loaded = false;
    let mut crashed_mid_boot = false;

    while Instant::now() < wait_deadline {
        // Fast-fail if Clash Verge crashed mid-boot!
        if !find_running_clash_verge_gui_processes()
            .iter()
            .any(|(p, _)| *p == handle.new_pid)
        {
            crashed_mid_boot = true;
            break;
        }
        let yaml_fresh = !scripts_modified
            || fs::metadata(&runtime_path)
                .and_then(|m| m.modified())
                .ok()
                .map(|m| handle.pre_restart_mtime.map(|old| m > old).unwrap_or(true))
                .unwrap_or(false)
            || boot_start.elapsed() >= Duration::from_secs(5);
        if yaml_fresh {
            if let Ok(yaml) = fs::read_to_string(&runtime_path) {
                if clash_rules_guard_effective(&parse_clash_runtime_rules(&yaml)) {
                    rules_loaded = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(600));
    }

    if crashed_mid_boot {
        let hint = read_clash_verge_recent_error_hint(&dir)
            .map(|h| format!("（最近日志：{h}）"))
            .unwrap_or_default();
        if !rollbacks.is_empty() {
            let restored = rollback_clash_scripts(&rollbacks);
            let _ = launch_clash_verge_bundle(&handle.app_path);
            return Err(format!(
                "Clash Verge 在启动加载配置期间异常退出{hint}。已自动回滚刚修改的脚本（{}）并尝试重新拉起 Clash Verge。",
                restored.join("、")
            ));
        }
        return Err(format!(
            "Clash Verge 在启动期间异常退出{hint}，请手动打开 Clash Verge 查看报错。"
        ));
    }

    // Confirm Clash Verge's proxy core actually came back online (don't report green if core died!)
    let mut proxy_port_ok = expected_port.map(is_port_listening).unwrap_or(true);
    if !proxy_port_ok {
        if let Some(p) = expected_port {
            let port_deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < port_deadline {
                if is_port_listening(p) {
                    proxy_port_ok = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        }
    }

    if state.antigravity.clash_routing_enabled {
        let sock_deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < sock_deadline {
            if crate::antigravity::select_antigravity_hub_via_mihomo_api(&dir) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    let (st, bad_mode) = clash_guard_status_and_mode();
    let port_warn = if !proxy_port_ok {
        let p_str = expected_port
            .map(|p| format!(" :{p}"))
            .unwrap_or_default();
        let hint = read_clash_verge_recent_error_hint(&dir)
            .map(|h| format!("（最近日志：{h}）"))
            .unwrap_or_default();
        Some(format!(
            "Clash Verge 已重启，但本地代理端口{p_str}尚未监听（内核可能启动异常）{hint}。请打开 Clash Verge 检查内核或订阅配置。"
        ))
    } else {
        None
    };

    if let Some(warn) = port_warn {
        return Ok(ActionFeedback {
            ok: false,
            message: "Clash Verge 已启动，但本地代理端口未就绪".into(),
            detail: Some(warn),
        });
    }

    if st.effective {
        let port_note = expected_port
            .map(|p| format!("（本地代理 127.0.0.1:{p} 运行正常）"))
            .unwrap_or_default();
        Ok(ActionFeedback {
            ok: true,
            message: format!("Clash Verge 已重启，L3 拦截规则已生效 ✓{port_note}"),
            detail: Some(st.detail),
        })
    } else if rules_loaded {
        if let Some(m) = bad_mode {
            Ok(ActionFeedback {
                ok: false,
                message: format!("Clash Verge 已重启且规则已加载，但当前处于「{m}」模式"),
                detail: Some(st.detail),
            })
        } else {
            Ok(ActionFeedback {
                ok: true,
                message: "Clash Verge 已重启，L3 拦截规则已加载".into(),
                detail: Some(st.detail),
            })
        }
    } else {
        Ok(ActionFeedback {
            ok: false,
            message: "Clash Verge 已重启（本地代理正常），但运行配置未检测到完整 L3 规则".into(),
            detail: Some(format!(
                "{} 请打开 Clash Verge →「订阅」确认「全局扩展脚本 (Script.js)」未被禁用，或双击当前订阅重新激活。",
                st.detail
            )),
        })
    }
}

// ============================================================================
// Extra preflight detectors (warnings)
// ============================================================================

/// IDE-bundled Claude Code binaries (VS Code / Cursor / Windsurf ...) that bypass the shim.
/// IDE-bundled claude binaries that still bypass the shim (already-redirected ones are excluded).
pub fn detect_ide_bundled_claude_binaries() -> Vec<String> {
    let shim = shim_bin_path();
    ide_bundled_claude_paths()
        .into_iter()
        .filter(|(_, p)| fs::read_link(p).ok().as_deref() != Some(shim.as_path()))
        .map(|(label, p)| format!("{label}: {}", p.display()))
        .collect()
}

/// Serializes redirect / restore runs (startup maintenance, watchdog, rollback button).
/// Serializes everything that reads or changes the shim link state (marker, ~/.local/bin/claude,
/// IDE redirects), so a watchdog tick can never re-enable the shim in the middle of a rollback.
static IDE_REDIRECT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Replace every IDE-bundled `claude` with a symlink to the hub shim (user-approved), so the IDE
/// panel runs through L1 + the account port like a terminal `claude`. The original binary is kept
/// next to it as `claude.hub-original` (the shim runs it, sandboxed, for version matching). Only
/// while the global shim is enabled; re-run by maintenance and every watchdog tick so extension
/// updates are redirected too. Claude processes still running the original path are terminated.
pub fn redirect_ide_bundled_claude() -> Vec<String> {
    let _guard = IDE_REDIRECT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let shim = shim_bin_path();
    if !shim.is_file() || !shim_enabled_marker().is_file() {
        return Vec::new();
    }
    let mut notes = Vec::new();
    for (label, path) in ide_bundled_claude_paths() {
        let meta = fs::symlink_metadata(&path).ok();
        let is_link = meta.as_ref().is_some_and(|m| m.file_type().is_symlink());
        let backup = path.with_file_name("claude.hub-original");
        if is_link && fs::read_link(&path).ok().as_deref() == Some(shim.as_path()) {
            // A half-finished run may have left the backup without +x (the shim has to run it).
            if fs::symlink_metadata(&backup)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o100 == 0)
            {
                let _ = fs::set_permissions(&backup, fs::Permissions::from_mode(0o700));
            }
            continue;
        }
        let is_regular = meta.as_ref().is_some_and(|m| m.file_type().is_file());
        let res = (|| -> Result<(), String> {
            if is_regular {
                // Real binary: keep it as the version-matched backup (never chmod through a link).
                fs::rename(&path, &backup).map_err(|e| format!("备份原文件失败: {e}"))?;
                let _ = fs::set_permissions(&backup, fs::Permissions::from_mode(0o700));
            }
            // Symlink elsewhere / missing after a half-finished run: only (re)point the link.
            let tmp = path.with_file_name(format!(".claude.hub-tmp.{}", Uuid::new_v4()));
            symlink(&shim, &tmp).map_err(|e| format!("创建符号链接失败: {e}"))?;
            fs::rename(&tmp, &path).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("替换失败: {e}")
            })
        })();
        notes.push(match res {
            Ok(()) => {
                let killed = terminate_processes_running(&path);
                if killed == 0 {
                    // Success is not a problem to fix: log it, keep it out of the warning banner.
                    eprintln!("[Isola] {label} 扩展内置的 claude 已重定向到本软件垫片，原文件保留为 {}", backup.display());
                    continue;
                }
                format!("{label} 扩展内置的 claude 已自动重定向到本软件垫片并结束了 {killed} 个仍在用原文件、未受保护的 Claude 进程（请在 IDE 里重新打开 Claude 面板）。原文件保留为 {}。", backup.display())
            }
            Err(e) => format!("{label} 扩展内置的 claude（{}）重定向失败：{e}", path.display()),
        });
    }
    notes
}

/// Undo `redirect_ide_bundled_claude` (deliberate rollback): put each original binary back.
/// Caller must hold `IDE_REDIRECT_LOCK`.
fn restore_ide_bundled_claude() -> Vec<String> {
    let shim = shim_bin_path();
    let mut notes = Vec::new();
    for (label, path) in ide_bundled_claude_paths() {
        let backup = path.with_file_name("claude.hub-original");
        let points_at_shim = fs::read_link(&path).ok().as_deref() == Some(shim.as_path());
        let missing = fs::symlink_metadata(&path).is_err();
        if !(points_at_shim || missing) || !backup.is_file() {
            continue;
        }
        let res = (|| -> Result<(), String> {
            let _ = fs::set_permissions(&backup, fs::Permissions::from_mode(0o755));
            fs::rename(&backup, &path).map_err(|e| e.to_string())
        })();
        if let Err(e) = res {
            notes.push(format!("{label}: 恢复 {} 失败：{e}", path.display()));
        }
    }
    notes
}

/// SIGTERM processes whose command line starts with exactly `exe` (not the `.hub-original` copy).
fn terminate_processes_running(exe: &Path) -> usize {
    let exe = exe.to_string_lossy().to_string();
    let Ok(out) = Command::new("ps").args(["-axww", "-o", "pid=,command="]).output() else {
        return 0;
    };
    let mut n = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((pid, cmd)) = line.trim_start().split_once(' ') else {
            continue;
        };
        let cmd = cmd.trim_start();
        let matches = cmd == exe || cmd.strip_prefix(exe.as_str()).is_some_and(|r| r.starts_with(' '));
        if !matches {
            continue;
        }
        if let Ok(pid) = pid.parse::<u32>() {
            if pid != std::process::id()
                && Command::new("kill").args(["-TERM", &pid.to_string()]).status().is_ok_and(|s| s.success())
            {
                n += 1;
            }
        }
    }
    n
}

/// Every `~/.<dir>/extensions/anthropic.claude-code*` bundled claude (VS Code and all its forks).
/// Also lists a missing `claude` whose `claude.hub-original` exists (half-finished redirect).
fn ide_bundled_claude_paths() -> Vec<(String, PathBuf)> {
    let home = home_dir();
    let mut found = Vec::new();
    let Ok(dot_dirs) = fs::read_dir(&home) else {
        return found;
    };
    for d in dot_dirs.flatten() {
        let dname = d.file_name().to_string_lossy().to_string();
        if !dname.starts_with('.') {
            continue;
        }
        if !d.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let label = match dname.as_str() {
            ".vscode" => "VS Code".to_string(),
            ".vscode-insiders" => "VS Code Insiders".to_string(),
            ".cursor" => "Cursor".to_string(),
            ".windsurf" => "Windsurf".to_string(),
            ".vscode-oss" => "VSCodium".to_string(),
            other => other.trim_start_matches('.').to_string(),
        };
        let Ok(entries) = fs::read_dir(d.path().join("extensions")) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("anthropic.claude-code") {
                continue;
            }
            let resources = e.path().join("resources");
            let mut candidates = vec![resources.join("native-binary").join("claude")];
            if let Ok(sub) = fs::read_dir(&resources) {
                for s in sub.flatten() {
                    let sn = s.file_name().to_string_lossy().to_string();
                    if sn.starts_with("native-binar") && s.path().is_dir() {
                        candidates.push(s.path().join("claude"));
                        if let Ok(inner) = fs::read_dir(s.path()) {
                            for i in inner.flatten() {
                                if i.path().is_dir() {
                                    candidates.push(i.path().join("claude"));
                                }
                            }
                        }
                    }
                }
            }
            for c in candidates {
                // symlink_metadata: a redirected (symlink) entry must still be listed.
                let present = fs::symlink_metadata(&c).is_ok_and(|m| !m.is_dir());
                let half_done = !present && c.with_file_name("claude.hub-original").is_file();
                if present || half_done {
                    let item = (label.clone(), c);
                    if !found.contains(&item) {
                        found.push(item);
                    }
                }
            }
        }
    }
    found
}

fn detect_listening_port_owners(port: u16) -> Option<Vec<String>> {
    // Fast-path: check loopback port BEFORE resolving process names (~0.1ms vs 50-200ms lsof)!
    if !is_port_listening(port) {
        return None;
    }
    let mut names = Vec::new();
    if let Some(owners) = sys_fast::listening_tcp_port_owners(false) {
        if let Some(pids) = owners.get(&port) {
            for &pid in pids {
                let base = sys_fast::pid_exe_path(pid)
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().trim().to_string()))
                    .or_else(|| {
                        sys_fast::pid_command_line(pid).map(|cmd| {
                            let exe = cmd.split_whitespace().next().unwrap_or("");
                            exe.rsplit('/').next().unwrap_or(exe).trim().to_string()
                        })
                    })
                    .unwrap_or_default();
                if !base.is_empty() && !names.contains(&base) {
                    names.push(base);
                }
            }
        }
    }
    Some(names)
}

/// Process names listening on TCP 9222 (Chrome DevTools remote debugging).
pub fn detect_chrome_remote_debugging() -> Option<Vec<String>> {
    detect_listening_port_owners(9222)
}

/// Process names listening on TCP 7890 (classic default Clash / NekoBox proxy port).
pub fn detect_port_7890_listener() -> Option<Vec<String>> {
    detect_listening_port_owners(7890)
}

/// True when the official Claude.app desktop client is actively running on this Mac.
pub fn detect_claude_desktop_running() -> bool {
    let snap = sys_fast::process_snapshot();
    snap.iter()
        .any(|(_, cmd)| cmd.contains("/Claude.app/Contents/MacOS/Claude"))
}

/// Scan `/etc/hosts` content for non-comment mappings touching Anthropic/Claude-exclusive hosts.
/// Intentionally avoids flagging generic third-party adblock sinks (e.g. `0.0.0.0 sentry.io`).
pub fn scan_hosts_file_for_claude_entries(content: &str) -> Vec<String> {
    let mut hits: Vec<String> = Vec::new();
    let watched_suffixes: Vec<&str> = guard_spec::CLAUDE_REJECT_DOMAINS
        .iter()
        .chain(guard_spec::CLAUDE_EXCLUSIVE_TELEMETRY_HOSTS.iter())
        .copied()
        .collect();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        for host in parts {
            let h = host.trim_end_matches('.').to_ascii_lowercase();
            let matched = watched_suffixes
                .iter()
                .any(|s| h == *s || h.ends_with(&format!(".{s}")));
            if matched {
                let entry = format!("{ip} {h}");
                if !hits.contains(&entry) {
                    hits.push(entry);
                }
            }
        }
    }
    hits
}

pub fn detect_etc_hosts_claude_entries() -> Vec<String> {
    fs::read_to_string("/etc/hosts")
        .map(|s| scan_hosts_file_for_claude_entries(&s))
        .unwrap_or_default()
}

pub fn open_chrome_remote_debugging_settings() -> Result<ActionFeedback, String> {
    let browser = find_app_bundle(&["Google Chrome.app", "Chromium.app", "Brave Browser.app"]);
    let mut cmd = Command::new("/usr/bin/open");
    if let Some(ref app) = browser {
        cmd.arg("-a").arg(app);
    } else {
        cmd.args(["-a", "Google Chrome"]);
    }
    let _ = cmd.arg("chrome://inspect/#remote-debugging").spawn();
    let label = browser
        .as_ref()
        .and_then(|p| p.file_stem())
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "Chrome".to_string());
    Ok(ActionFeedback {
        ok: true,
        message: format!("已尝试在 {label} 打开 chrome://inspect/#remote-debugging"),
        detail: Some("请关闭「Discover network targets / 远程调试」相关开关，并移除带 --remote-debugging-port=9222 的启动方式后重启浏览器。".into()),
    })
}

/// Port of a loopback proxy URL (`http://127.0.0.1:2082`, `localhost:2082` ...) that is served only by
/// the hub's own sing-box (no foreign listener).
fn hub_owned_proxy_port(value: &str) -> Option<u16> {
    let v = value.trim();
    let url = Url::parse(v)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| Url::parse(&format!("http://{v}")).ok())?;
    let host = url.host_str()?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    url.port().filter(|p| crate::singbox::hub_owns_port(*p))
}

/// Risky env keys in ~/.claude/settings.json (`env` block): proxies / base URL override.
pub fn detect_claude_settings_env_risks() -> Vec<(String, String)> {
    let path = home_dir().join(".claude").join("settings.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let Some(env) = v.get("env").and_then(|e| e.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, val) in env {
        let up = k.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "ANTHROPIC_BASE_URL"
        ) {
            out.push((k.clone(), val.as_str().unwrap_or("").to_string()));
        }
    }
    out.sort();
    out
}

fn legacy_launch_agent_paths() -> Vec<PathBuf> {
    let la = home_dir().join("Library").join("LaunchAgents");
    ["local.claude-proxy.docker.plist", "local.claude-vless.docker.plist"]
        .iter()
        .map(|n| la.join(n))
        .filter(|p| p.is_file())
        .collect()
}

// ============================================================================
// Automatic maintenance (startup + before engine start/reload)
// ============================================================================

fn purge_dir_contents(dir: &Path) -> usize {
    // Never follow a symlinked telemetry dir.
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return 0;
    };
    if !meta.is_dir() {
        return 0;
    }
    let mut n = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            let res = if m.is_dir() {
                fs::remove_dir_all(&p)
            } else {
                fs::remove_file(&p)
            };
            if res.is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// Delete queued first-party telemetry events for a single Claude config directory.
/// Called when an account switches exit nodes so events queued under the old IP never flush via the new IP.
pub fn purge_config_dir_telemetry(config_dir: &Path) -> usize {
    purge_dir_contents(&config_dir.join("telemetry"))
}

/// Delete queued telemetry events inside a Docker hardware isolation slot's persistent config volume.
pub fn purge_hardware_slot_telemetry(slot_id: &str) -> usize {
    let root = crate::storage::slot_dir(slot_id).join("config");
    let mut n = purge_dir_contents(&root.join("home").join(".claude").join("telemetry"));
    if let Ok(entries) = fs::read_dir(root.join("magpie").join("claude-accounts")) {
        for e in entries.flatten() {
            n += purge_dir_contents(&e.path().join("telemetry"));
        }
    }
    n
}

/// Delete queued first-party telemetry events (carry device_id) for default, hub, Magpie, and hardware slot accounts.
pub fn purge_claude_telemetry(state: &AppState) -> usize {
    let mut dirs = vec![home_dir().join(".claude").join("telemetry")];
    for acc in &state.accounts {
        if let Some(cd) = acc.config_dir.as_deref().filter(|s| !s.trim().is_empty()) {
            dirs.push(PathBuf::from(cd).join("telemetry"));
        }
    }
    if let Ok(entries) = fs::read_dir(hub_root().join("accounts")) {
        for e in entries.flatten() {
            dirs.push(e.path().join("claude-config").join("telemetry"));
        }
    }
    if let Ok(entries) = fs::read_dir(crate::magpie_bridge::magpie_config_dir().join("claude-accounts")) {
        for e in entries.flatten() {
            dirs.push(e.path().join("telemetry"));
        }
    }
    for slot in &state.hardware_slots {
        let root = crate::storage::slot_dir(&slot.id).join("config");
        dirs.push(root.join("home").join(".claude").join("telemetry"));
        if let Ok(entries) = fs::read_dir(root.join("magpie").join("claude-accounts")) {
            for e in entries.flatten() {
                dirs.push(e.path().join("telemetry"));
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs.iter().map(|d| purge_dir_contents(d)).sum()
}

/// Parse `ps -o etime` (`[[dd-]hh:]mm:ss`) into seconds.
#[allow(dead_code)]
fn parse_ps_etime(s: &str) -> Option<u64> {
    let s = s.trim();
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0, s),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let secs = match parts.as_slice() {
        [m, sec] => m * 60 + sec,
        [h, m, sec] => h * 3600 + m * 60 + sec,
        _ => return None,
    };
    Some(days * 86400 + secs)
}

const ORPHAN_PROBE_MAX_AGE_SECS: u64 = 600;

/// Kill orphaned ephemeral sing-box probes (hub binary + `runtime/probe-*.json`). There is no
/// cross-process probe tracking, so probes older than 10 min are orphans. At app startup no probe or
/// inspector of this instance can exist yet, so all of them (incl. `inspect-*`) are killed.
pub fn cleanup_orphan_probe_processes(startup: bool) -> usize {
    let mut bins: Vec<String> = vec![singbox_bin_path().to_string_lossy().to_string()];
    if let Some(b) = find_singbox_binary() {
        let s = b.to_string_lossy().to_string();
        if !bins.contains(&s) {
            bins.push(s);
        }
    }
    let runtime = hub_root().join("runtime");
    let probe_prefix = runtime.join("probe-").to_string_lossy().to_string();
    let inspect_prefix = runtime.join("inspect-").to_string_lossy().to_string();

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let snap = sys_fast::process_snapshot();
    let mut killed = Vec::new();
    for (pid, command) in snap.iter() {
        if !bins.iter().any(|b| command.starts_with(b.as_str())) {
            continue;
        }
        let is_probe = command.contains(&probe_prefix);
        let is_inspect = command.contains(&inspect_prefix);
        if !(is_probe || (startup && is_inspect)) {
            continue;
        }
        let age = sys_fast::pid_start_epoch_secs(*pid)
            .map(|start| now_secs.saturating_sub(start))
            .unwrap_or(0);
        if startup || age >= ORPHAN_PROBE_MAX_AGE_SECS {
            killed.push(*pid);
        }
    }
    if !killed.is_empty() {
        sys_fast::terminate_pids_gracefully(&killed, Duration::from_millis(300));
    }

    // Remove stale probe/inspector config files (contain node credentials).
    if let Ok(entries) = fs::read_dir(&runtime) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let is_probe = name.starts_with("probe-") && name.ends_with(".json");
            let is_inspect = name.starts_with("inspect-") && name.ends_with(".json");
            if !(is_probe || (startup && is_inspect)) {
                continue;
            }
            let old = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs() >= ORPHAN_PROBE_MAX_AGE_SECS)
                .unwrap_or(false);
            if old || (startup && is_inspect) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    killed.len()
}

/// While the shim-enabled marker exists, put ~/.local/bin/claude back on the shim if something else
/// (updater, brew/npm, another installer) re-pointed it. Returns a user-visible warning when it acted.
pub fn repoint_global_shim_if_needed() -> Option<String> {
    let _guard = IDE_REDIRECT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let current = fs::read_link(&cli_link).ok();
    let points_at_shim = current.as_deref() == Some(shim_bin_path().as_path());
    let marker = shim_enabled_marker();
    if points_at_shim {
        // Shim enabled before the marker existed: record it so later re-points are undone.
        if !marker.is_file() {
            let _ = atomic_write(&marker, b"1\n", 0o600);
        }
        return None;
    }
    if !marker.is_file() {
        return None;
    }
    let was = match current {
        Some(p) => p.display().to_string(),
        None if fs::symlink_metadata(&cli_link).is_ok() => "一个普通可执行文件".to_string(),
        None => "（已被删除）".to_string(),
    };
    Some(match point_cli_link_to_shim(false) {
        Ok(()) => format!(
            "~/.local/bin/claude 被改成了 {was}（不经过垫片与沙箱），已自动改回本软件垫片。如需停用垫片，请在「环境引导」点「回退旧垫片」。"
        ),
        Err(e) => format!("~/.local/bin/claude 已不再指向本软件垫片（当前：{was}），自动改回失败：{e}"),
    })
}

/// Automatic maintenance; returns user-visible warnings (also logged).
pub fn run_automatic_maintenance(state: &AppState, startup: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    let purged = purge_claude_telemetry(state);
    let killed = cleanup_orphan_probe_processes(startup);
    if purged > 0 || killed > 0 {
        eprintln!(
            "[Isola] 自动维护：清理遥测队列 {purged} 项，结束孤儿探测进程 {killed} 个"
        );
    }
    if state.persistence.browser_broker_enabled {
        if let Err(e) = crate::accounts::ensure_browser_broker_agent() {
            warnings.push(format!("浏览器中转 LaunchAgent 注册失败：{e}"));
        }
    }
    if let Some(w) = repoint_global_shim_if_needed() {
        warnings.push(w);
    }
    // pf / Clash health is shown live via get_guard_health; only log it here (no stale banner lines).
    if let Some(w) = pf_guard_installed_but_stale() {
        eprintln!("[Isola] 护栏警告：{w}");
    }
    // Antigravity Clash Verge routing sync (if user enabled it): runs BEFORE L3 Claude guard so
    // Claude/Anthropic REJECT rules always stay at the very top of c.rules.
    if state.antigravity.clash_routing_enabled && clash_verge_dir().join("profiles.yaml").is_file() {
        if let Some(w) = crate::antigravity::sync_antigravity_clash_scripts_if_enabled(state) {
            warnings.push(w);
        }
    }
    // L3: re-apply the Clash guard block (no-op, no backup, when every script is already current).
    if clash_verge_dir().join("profiles.yaml").is_file() {
        if let Err(e) = apply_clash_guard() {
            warnings.push(format!("自动写入 Clash 拦截规则失败：{e}"));
        }
        if let Some((false, reason)) = clash_guard_quick_status() {
            eprintln!("[Isola] 护栏警告：Clash 拦截规则 (L3) 未生效：{reason}");
        }
    }
    warnings.extend(crate::magpie_bridge::enforce_magpie_safe_settings());
    warnings.extend(redirect_ide_bundled_claude());
    for w in &warnings {
        eprintln!("[Isola] 护栏警告：{w}");
    }
    warnings
}

/// Visual replacement for check.sh (non-correlating: checks IP/geo/telemetry without synchronized Anthropic hits).
pub async fn run_full_diagnostics(
    state: &AppState,
    manager: &SingboxManager,
) -> FullDiagnosticReport {
    let mut checks = Vec::new();
    let status = manager.status(state);

    if status.running {
        checks.push(DiagnosticCheck {
            name: "sing-box 代理引擎".into(),
            status: CheckStatus::Ok,
            detail: format!(
                "运行中 (PID {})，已映射 {} 个账号端口",
                status.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
                status.active_ports.len()
            ),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "sing-box 代理引擎".into(),
            status: CheckStatus::Missing,
            detail: "代理引擎未运行，请在「Claude 配置」或「Antigravity 配置」页点击启动引擎。".into(),
        });
    }

    if status.fail_closed_verified {
        checks.push(DiagnosticCheck {
            name: "Fail-Closed 严格模式".into(),
            status: CheckStatus::Ok,
            detail: "sing-box 配置确认无 direct 出站，已启用 SNI 嗅探、37 个遥测域名 reject（含 Datadog browser-intake）及兜底 reject。".into(),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "Fail-Closed 严格模式".into(),
            status: CheckStatus::Warning,
            detail: "尚未生成已校验的 sing-box 配置（请至少绑定 1 个账号并启动引擎）。".into(),
        });
    }

    // Probe all bound official accounts concurrently (preserving order, never hitting Anthropic API)
    let official_targets: Vec<(String, u16)> = state
        .accounts
        .iter()
        .filter(|a| a.kind == AccountKind::Official && a.node_id.is_some())
        .map(|a| (a.name.clone(), a.local_port.unwrap_or(0)))
        .collect();
    let mut probe_handles = Vec::with_capacity(official_targets.len());
    for (acc_name, port) in official_targets {
        probe_handles.push(tokio::spawn(async move {
            if port == 0
                || tokio::time::timeout(
                    Duration::from_millis(200),
                    tokio::net::TcpStream::connect(("127.0.0.1", port)),
                )
                .await
                .is_err_and(|_| true)
                || !is_port_listening(port)
            {
                return DiagnosticCheck {
                    name: format!("账号 {} (127.0.0.1:{})", acc_name, port),
                    status: CheckStatus::Missing,
                    detail: "端口未监听，无法转发流量。".into(),
                };
            }
            // Avoid synchronized Anthropic API probes across multiple accounts; test single-node API on NodesView
            let p = probe_http_proxy(port, false).await;
            if p.ok {
                let mut risk_notes: Vec<String> = Vec::new();
                let mut has_risk_warn = false;
                if let Some(ref agg) = p.ip_report {
                    if let Some(score) = agg.composite_score {
                        risk_notes.push(format!(
                            "多源综合分 {score} ({} · {}/{} 源响应)",
                            agg.verdict_label, agg.responding_providers, agg.total_auto_providers
                        ));
                    }
                    match agg.ip_type_consensus.as_str() {
                        "residential" => risk_notes.push("多源一致：家庭住宅IP".to_string()),
                        "datacenter" => {
                            risk_notes.push("多源识别：机房IP".to_string());
                            has_risk_warn = true;
                        }
                        "mixed" => {
                            risk_notes.push("⚠️ IP属性多源分歧".to_string());
                            has_risk_warn = true;
                        }
                        _ => {}
                    }
                    if agg.verdict != "safe" || agg.has_disagreement || agg.any_dns_leaked {
                        has_risk_warn = true;
                    }
                    if agg.any_dns_leaked {
                        risk_notes.push("⚠️ 双DNS探针发现受限地区解析器".to_string());
                    } else if !agg.dns_sources.is_empty() {
                        risk_notes.push("双DNS无泄露".to_string());
                    }
                }
                let nc_suffix = if risk_notes.is_empty() {
                    String::new()
                } else {
                    format!(" | {}", risk_notes.join(" · "))
                };
                DiagnosticCheck {
                    name: format!("账号 {} (127.0.0.1:{})", acc_name, port),
                    status: if has_risk_warn {
                        CheckStatus::Warning
                    } else {
                        CheckStatus::Ok
                    },
                    detail: format!(
                        "出口 IP {} ({}/{}){} | Sentry + Datadog 遥测已拦截",
                        p.exit_ip.unwrap_or_default(),
                        p.country.unwrap_or_else(|| "?".into()),
                        p.org.unwrap_or_else(|| "?".into()),
                        nc_suffix,
                    ),
                }
            } else {
                DiagnosticCheck {
                    name: format!("账号 {} (127.0.0.1:{})", acc_name, port),
                    status: CheckStatus::Missing,
                    detail: p.error.unwrap_or_else(|| "出口探针未通过".into()),
                }
            }
        }));
    }
    for h in probe_handles {
        if let Ok(chk) = h.await {
            checks.push(chk);
        }
    }

    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let expected = shim_bin_path();
    if fs::read_link(&cli_link).ok().as_deref() == Some(expected.as_path()) {
        checks.push(DiagnosticCheck {
            name: "全局透明垫片 (~/.local/bin/claude)".into(),
            status: CheckStatus::Ok,
            detail: "已正确指向 Isola 统一垫片。".into(),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "全局透明垫片 (~/.local/bin/claude)".into(),
            status: CheckStatus::Warning,
            detail: "尚未接管全局 claude 命令（当前仍可用 claude-<别名> 独立测试，确认无误后再启用）。".into(),
        });
    }

    let pf = pf_guard_status();
    checks.push(DiagnosticCheck {
        name: "L2 系统级断网护栏 (pf)".into(),
        status: if pf.active {
            CheckStatus::Ok
        } else {
            CheckStatus::Missing
        },
        detail: pf.detail,
    });

    let clash = clash_guard_status();
    checks.push(DiagnosticCheck {
        name: "L3 Clash Claude 拦截规则".into(),
        status: if !clash.verge_detected {
            if clash.other_clash_client.is_some() {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            }
        } else if clash.effective {
            CheckStatus::Ok
        } else {
            CheckStatus::Missing
        },
        detail: clash.detail,
    });

    let (sb_active, _, sb_detail) = inspect_singbox_sandbox_status(state);
    checks.push(DiagnosticCheck {
        name: "L4 sing-box 内核网络沙箱 (sandbox-exec)".into(),
        status: if sb_active {
            CheckStatus::Ok
        } else {
            CheckStatus::Warning
        },
        detail: sb_detail,
    });

    let broker_ok = crate::accounts::browser_broker_loaded();
    checks.push(DiagnosticCheck {
        name: "沙箱外浏览器中转 (LaunchAgent)".into(),
        status: if broker_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Missing
        },
        detail: if broker_ok {
            "浏览器中转 LaunchAgent 已加载，L1 沙箱内 /login 链接将安全路由到对应账号隔离浏览器。".into()
        } else {
            "浏览器中转 LaunchAgent 未加载，请到「环境引导」一键注册中转。".into()
        },
    });

    if state.antigravity.clash_routing_enabled
        || state
            .service_accounts
            .iter()
            .any(|a| a.provider == crate::models::ServiceProvider::Antigravity)
    {
        let ag = crate::antigravity::inspect_antigravity_clash_status(state);
        let ag_status = if ag.clash_routing_enabled && ag.runtime_effective && ag.gateway_listening {
            CheckStatus::Ok
        } else if ag.clash_routing_enabled || ag.gateway_listening {
            CheckStatus::Warning
        } else {
            CheckStatus::Missing
        };
        checks.push(DiagnosticCheck {
            name: "Antigravity 进程分流与固定网关".into(),
            status: ag_status,
            detail: ag.detail,
        });
    }

    let passed = checks
        .iter()
        .filter(|c| matches!(c.status, CheckStatus::Ok))
        .count();
    let warned = checks
        .iter()
        .filter(|c| matches!(c.status, CheckStatus::Warning))
        .count();
    let failed = checks
        .iter()
        .filter(|c| matches!(c.status, CheckStatus::Missing))
        .count();

    FullDiagnosticReport {
        checks,
        passed,
        warned,
        failed,
        checked_at: Utc::now().to_rfc3339(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{default_checker_sites, AppState};

    #[test]
    #[ignore = "requires local macOS host environment (installed apps / pf guard)"]
    fn live_firewall_and_preflight_smoke() {
        let state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            persistence: Default::default(),
            nodes: Vec::new(),
            accounts: Vec::new(),
            checker_sites: default_checker_sites(),
            magpie_bindings: Vec::new(),
            magpie_auto_guard: false,
            magpie_signin_slot: None,
            service_accounts: Vec::new(),
            antigravity: crate::models::AntigravityRoutingConfig::default(),
            hardware_slots: Vec::new(),
        };
        let report = run_preflight(&state);
        for id in ["pf_guard", "clash_guard", "singbox_sandbox", "browser_broker"] {
            assert!(report.items.iter().any(|i| i.id == id), "missing preflight item {id}");
        }
        for removed in ["lulu_app", "lulu_ext", "lulu_rules"] {
            assert!(
                !report.items.iter().any(|i| i.id == removed),
                "LuLu item {removed} should no longer appear in preflight items"
            );
        }
    }

    #[test]
    fn launch_gate_enforces_pf_and_clash_rule_mode() {
        let pf_ok = PfGuardStatus {
            active: true,
            ..Default::default()
        };
        let pf_down = PfGuardStatus {
            active: false,
            detail: "pf 未运行".into(),
            ..Default::default()
        };
        let no_clash = ClashGuardStatus::default();
        let clash_ok = ClashGuardStatus {
            verge_detected: true,
            effective: true,
            ..Default::default()
        };
        let clash_global = ClashGuardStatus {
            verge_detected: true,
            effective: false,
            detail: "全局模式".into(),
            ..Default::default()
        };

        assert!(check_launch_guards(&pf_down, &clash_ok, None).is_err());
        assert!(check_launch_guards(&pf_ok, &no_clash, None).is_ok());
        assert!(check_launch_guards(&pf_ok, &clash_ok, None).is_ok());
        let err_global = check_launch_guards(&pf_ok, &clash_global, Some("global")).unwrap_err();
        assert!(err_global.contains("global") && err_global.contains("规则"), "{err_global}");
        let err_direct = check_launch_guards(&pf_ok, &clash_global, Some("direct")).unwrap_err();
        assert!(err_direct.contains("direct"), "{err_direct}");
        let err_missing = check_launch_guards(&pf_ok, &clash_global, None).unwrap_err();
        assert!(err_missing.contains("L3"), "{err_missing}");
    }

    #[test]
    fn clash_guard_inject_variants_idempotent() {
        let variants = [
            "function main(config, profileName) {\n  return config;\n}\n",
            "let main = (config, profileName) => config;\n",
            "const main = (config, profileName) => {\n  return config;\n};\n",
            "  const   main=function (config) { return config; }\n",
            "",
        ];
        for v in variants {
            let once = inject_clash_guard(v).expect("inject");
            assert!(once.contains(CLASH_GUARD_BEGIN) && once.contains(CLASH_GUARD_END));
            assert!(!once.contains("const main") && !once.contains("const   main"), "{once}");
            assert_eq!(inject_clash_guard(&once).unwrap(), once, "inject not idempotent");
            assert!(script_has_current_guard(&once));
            let stripped = strip_clash_guard(&once).unwrap();
            assert!(!stripped.contains(CLASH_GUARD_BEGIN));
            assert_eq!(inject_clash_guard(&stripped).unwrap(), once);
        }
        assert_eq!(
            rewrite_const_main("const main = (c) => c;\nconst mainX = 1;\nconstant main = 2;\n"),
            "let main = (c) => c;\nconst mainX = 1;\nconstant main = 2;\n"
        );
    }

    #[test]
    fn clash_mode_parsing() {
        assert_eq!(parse_clash_mode("mixed-port: 7897\nmode: rule\n").as_deref(), Some("rule"));
        assert_eq!(parse_clash_mode("mode: Global\n").as_deref(), Some("global"));
        assert_eq!(parse_clash_mode("mode: 'direct' # tray\n").as_deref(), Some("direct"));
        assert_eq!(parse_clash_mode("dns:\n  enhanced-mode: fake-ip\ntun:\n  mode: x\n"), None);
    }

    #[test]
    fn pf_guard_outdated_files_are_inactive() {
        let now = 1_000_000;
        let status = format!("ok=1\nts={}\npf_enabled=1\nanchor=1\n", now - 2);
        let ok = evaluate_pf_guard_status(true, true, true, Some(&status), now, &|| true);
        assert!(ok.active);
        let old = evaluate_pf_guard_status(true, true, false, Some(&status), now, &|| true);
        assert!(!old.active);
        assert!(old.detail.contains("护栏版本过旧或被改动"), "{}", old.detail);
        // Plist removed but status file left behind: not "never installed".
        let gone = evaluate_pf_guard_status(false, true, false, Some(&status), now, &|| true);
        assert!(!gone.active && !gone.detail.contains("尚未安装"));
    }

    #[test]
    fn pf_guard_scripts_parse_and_pin_hashes() {
        let install = pf_guard_install_script(Path::new("/tmp/stage dir"));
        for text in [
            pf_guard_script_text(),
            pf_guard_anchor_text(),
            pf_guard_plist_text(),
        ] {
            assert!(install.contains(&sha256_hex(text.as_bytes())));
        }
        let dir = std::env::temp_dir().join(format!("hub-pf-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        for (name, text) in [
            ("guard.sh", pf_guard_script_text()),
            ("install.sh", install),
            ("uninstall.sh", pf_guard_uninstall_script()),
        ] {
            let p = dir.join(name);
            fs::write(&p, text).unwrap();
            let st = Command::new("/bin/sh").arg("-n").arg(&p).status().unwrap();
            assert!(st.success(), "{name} has a shell syntax error");
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(pf_guard_script_text().contains("grep -q '^anchor \"com.apple/\\*\"'"));
    }

    #[test]
    fn clash_restart_helpers_validate_syntax_bundle_port_and_rollback() {
        // 1. JS syntax validation
        let injected = inject_clash_guard("const main = (c) => c;\n").unwrap();
        assert!(validate_clash_script_syntax(&injected, "Script.js").is_ok());
        assert!(validate_clash_script_syntax("function main(c { return c; }", "Script.js").is_err());

        // 2. Process cmdline -> .app bundle matching (ignores service & standalone mihomo!)
        assert_eq!(
            extract_clash_verge_bundle_from_cmdline(
                "/Applications/Clash Verge.app/Contents/MacOS/clash-verge"
            ),
            Some(PathBuf::from("/Applications/Clash Verge.app"))
        );
        assert_eq!(
            extract_clash_verge_bundle_from_cmdline(
                "/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle/Contents/MacOS/clash-verge-service"
            ),
            None
        );
        assert_eq!(
            extract_clash_verge_bundle_from_cmdline(
                "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -f /tmp/x.yaml"
            ),
            None
        );

        // 3. Top-level mixed-port / port parsing
        assert_eq!(
            parse_clash_proxy_port("redir-port: 7895\nmixed-port: 7897\nport: 7899\n"),
            Some(7897)
        );
        assert_eq!(
            parse_clash_proxy_port("dns:\n  mixed-port: 9999\nport: 7890 # legacy\n"),
            Some(7890)
        );

        // 4. Backup rollback restores modified file and removes newly created file
        let td = std::env::temp_dir().join(format!("hub-clash-rb-{}", Uuid::new_v4()));
        fs::create_dir_all(&td).unwrap();
        let target = td.join("Script.js");
        let backup = td.join("Script.js.bak");
        let created = td.join("new.js");
        fs::write(&backup, "orig").unwrap();
        fs::write(&target, "broken").unwrap();
        fs::write(&created, "new").unwrap();
        let restored = rollback_clash_scripts(&[
            ScriptRollbackEntry::RestoreBackup {
                target: target.clone(),
                backup: backup.clone(),
            },
            ScriptRollbackEntry::RemoveCreated {
                target: created.clone(),
            },
        ]);
        assert_eq!(restored.len(), 2);
        assert_eq!(fs::read_to_string(&target).unwrap(), "orig");
        assert!(!created.exists());
        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn app_management_status_transitions_and_bundle_resolution() {
        // 1. Denied at launch & still denied -> not granted, no restart banner yet
        let s1 = compute_app_management_status(AppManagementAuthState::Denied, true, None);
        assert!(!s1.granted);
        assert!(!s1.needs_restart);
        assert_eq!(s1.state, "denied");

        // 2. Denied earlier in process, user just toggled ON in System Settings -> needs restart!
        let s2 = compute_app_management_status(
            AppManagementAuthState::Granted,
            true,
            Some("/Applications/Isola.app".into()),
        );
        assert!(s2.granted);
        assert!(s2.needs_restart);
        assert_eq!(s2.state, "granted");

        // 3. Relaunched after granting (never denied in this process) -> effective immediately!
        let s3 = compute_app_management_status(AppManagementAuthState::Granted, false, None);
        assert!(s3.granted);
        assert!(!s3.needs_restart);

        // 4. Bundle path resolution from MacOS executable path
        assert_eq!(
            resolve_app_bundle_from_exe(Path::new(
                "/Users/demo/Isola.app/Contents/MacOS/claude-proxy-hub"
            )),
            Some(PathBuf::from("/Users/demo/Isola.app"))
        );
        assert_eq!(
            resolve_app_bundle_from_exe(Path::new("/usr/local/bin/claude-proxy-hub")),
            None
        );

        // 5. Verify macOS TCC preflight executes cleanly without panicking
        let live = check_app_management_permission_live();
        assert!(matches!(
            live,
            AppManagementAuthState::Granted
                | AppManagementAuthState::Denied
                | AppManagementAuthState::Unknown
        ));

        // 6. Verify Apple Clang global block ABI against libSystem's real _Block_copy / _Block_release
        #[cfg(target_os = "macos")]
        {
            extern "C" {
                fn _Block_copy(a_block: *const std::ffi::c_void) -> *const std::ffi::c_void;
                fn _Block_release(a_block: *const std::ffi::c_void);
            }
            let blk = macos_tcc::global_request_block() as *const _ as *const std::ffi::c_void;
            unsafe {
                let copied = _Block_copy(blk);
                assert_eq!(copied, blk, "BLOCK_IS_GLOBAL copy must return the same pointer");
                _Block_release(copied);
            }
        }
    }

    #[test]
    fn pf_uninstall_releases_token_and_clash_bundle_matches_case_insensitively() {
        let uninstall = pf_guard_uninstall_script();
        assert!(
            uninstall.contains("/sbin/pfctl -X"),
            "uninstall script must release pfctl -E reference token"
        );
        assert!(
            pf_guard_script_text().contains("if [ -z \"$(/sbin/pfctl -sr 2>/dev/null)\" ]"),
            "pf guard must not overwrite non-empty third-party VPN rulesets"
        );
        assert_eq!(
            extract_clash_verge_bundle_from_cmdline(
                "/Applications/Clash Verge.app/Contents/MacOS/Clash Verge"
            ),
            Some(PathBuf::from("/Applications/Clash Verge.app"))
        );
    }

    #[test]
    fn scan_etc_hosts_flags_claude_and_telemetry_entries_only() {
        let sample = "\
# Standard macOS hosts
127.0.0.1 localhost
::1 localhost
127.0.0.1 dev.myapp.local
0.0.0.0 sentry.io
0.0.0.0 bun.report
# 127.0.0.1 api.anthropic.com (commented out)
127.0.0.1 api.anthropic.com claude.ai # inline comment
0.0.0.0 statsig.anthropic.com
0.0.0.0 o1158394.ingest.us.sentry.io
";
        let hits = scan_hosts_file_for_claude_entries(sample);
        assert_eq!(
            hits,
            vec![
                "127.0.0.1 api.anthropic.com",
                "127.0.0.1 claude.ai",
                "0.0.0.0 statsig.anthropic.com",
                "0.0.0.0 o1158394.ingest.us.sentry.io",
            ]
        );
    }

    #[test]
    fn lazy_middleware_detection_only_requires_actively_used_components() {
        // Build a fully configured state (Magpie default + binding + Official account + enabled
        // hardware slot + Antigravity Clash routing + detour local SOCKS5) to prove static config
        // NEVER forces middlewares to start when nothing is running!
        let mut st = crate::storage::default_state();
        st.default_account_id = "magpie".into();
        let mut node_direct = crate::parser::parse_link("https://u:p@203.0.113.10:8443").unwrap();
        node_direct.detour_enabled = false;
        let nid_direct = node_direct.id.clone();

        let mut node_detour = crate::parser::parse_link("https://u:p@203.0.113.20:8443").unwrap();
        node_detour.detour_enabled = true;
        node_detour.detour_port = 19997; // guaranteed closed ephemeral test port
        node_detour.local_socks_enabled = true;
        node_detour.local_socks_port = Some(19996);
        let nid_detour = node_detour.id.clone();

        st.nodes.push(node_direct);
        st.nodes.push(node_detour);
        st.accounts.push(crate::models::AccountProfile {
            id: "a1".into(),
            name: "US-1".into(),
            kind: AccountKind::Official,
            alias: "us1".into(),
            node_id: Some(nid_direct.clone()),
            local_port: Some(2081),
            browser_mode: Default::default(),
            timezone: None,
            share_skills: false,
            share_claude_md: false,
            share_agents: false,
            config_dir: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        st.magpie_bindings.push(crate::models::MagpieAccountBinding {
            id: "mb-1".into(),
            email: "test@example.com".into(),
            dir_hash: "abc123".into(),
            label: "MG-1".into(),
            node_id: Some(nid_direct.clone()),
            local_port: Some(2082),
            timezone: None,
            created_at: String::new(),
        });
        st.service_accounts.push(crate::models::ServiceAccount {
            id: "ag-1".into(),
            provider: crate::models::ServiceProvider::Antigravity,
            name: "AG-1".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(nid_direct.clone()),
            local_port: Some(2201),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        st.antigravity.active_account_id = Some("ag-1".into());
        st.antigravity.gateway_port = Some(2200);
        st.antigravity.clash_routing_enabled = true;
        st.hardware_slots.push(crate::models::HardwareSlot {
            id: "hw-1".into(),
            name: "Slot 1".into(),
            alias: "slot1".into(),
            node_id: Some(nid_direct.clone()),
            gateway_port: Some(13425),
            subnet_octet: 20,
            timezone: None,
            browser_mode: Default::default(),
            fingerprint: crate::hardware_slots::generate_hardware_fingerprint(&[], "slot1"),
            gateway_key: "sk-cph-slot-test".into(),
            magpie_provider_id: "cph-slot-slot1".into(),
            magpie_group_id: None,
            hide_single_provider: false,
            source_magpie_dir_hash: None,
            source_magpie_email: None,
            enabled: true,
            created_at: String::new(),
        });

        let by_id = |items: &[crate::models::MiddlewareHealthItem], id: &str| {
            items.iter().find(|m| m.id == id).unwrap().clone()
        };

        // 1. Idle (nothing running): ZERO middlewares required despite everything being configured!
        let idle = ActiveWorkloadUsage::default();
        let mws_idle = inspect_middleware_statuses_with_usage(&st, &idle);
        assert!(!by_id(&mws_idle, "clash").needed);
        assert!(!by_id(&mws_idle, "magpie").needed);
        assert!(!by_id(&mws_idle, "docker").needed);
        assert!(!idle.is_node_in_use(&st, &nid_detour));

        // 2a. Antigravity desktop app (`Antigravity.app`) active with clash_routing_enabled ->
        //     Clash IS required; Magpie & Docker are NOT required!
        let mut ag_app = ActiveWorkloadUsage::default();
        ag_app.antigravity_live = true;
        ag_app.antigravity_clash_app_live = true;
        let mws_ag = inspect_middleware_statuses_with_usage(&st, &ag_app);
        assert!(by_id(&mws_ag, "clash").needed && by_id(&mws_ag, "clash").strict_required);
        assert!(!by_id(&mws_ag, "magpie").needed, "Antigravity alone must NOT demand Magpie");
        assert!(!by_id(&mws_ag, "docker").needed, "Antigravity alone must NOT demand Docker");

        // 2b. `agy` CLI / Orca `agy-sessions` on a direct-connectable IP with built-in split relay
        //     active -> ZERO Clash required!
        let mut agy_cli_direct = ActiveWorkloadUsage::default();
        agy_cli_direct.antigravity_live = true;
        let req_agy_direct = inspect_clash_requirement_inner(&st, &agy_cli_direct, true);
        assert!(
            !req_agy_direct.needed && !req_agy_direct.strict_required,
            "direct IP + agy + split_relay must NOT demand Clash: {req_agy_direct:?}"
        );

        // 2c. Official Claude on a direct-connectable IP with built-in split relay active -> ZERO Clash required!
        let mut off_direct_relay = ActiveWorkloadUsage::default();
        off_direct_relay.active_official_account_ids.insert("a1".into());
        let req_off_direct_relay = inspect_clash_requirement_inner(&st, &off_direct_relay, true);
        assert!(
            !req_off_direct_relay.needed && !req_off_direct_relay.strict_required,
            "direct IP + Claude + split_relay must NOT demand Clash: {req_off_direct_relay:?}"
        );

        // 3. ONLY Official Claude active on direct node: Clash is soft-needed (split traffic),
        //    Magpie & Docker are NOT required!
        let mut off_direct = ActiveWorkloadUsage::default();
        off_direct.active_official_account_ids.insert("a1".into());
        let req_off_direct = inspect_clash_requirement_with_usage(&st, &off_direct);
        assert!(req_off_direct.needed);
        assert!(!req_off_direct.strict_required);
        assert!(req_off_direct.reasons.iter().any(|r| r.contains("日常流量")));
        let mws_off_direct = inspect_middleware_statuses_with_usage(&st, &off_direct);
        assert!(!by_id(&mws_off_direct, "magpie").needed);
        assert!(!by_id(&mws_off_direct, "docker").needed);

        // 4. Official Claude active on detour node -> Clash strict_required = true on exact detour port
        st.accounts[1].node_id = Some(nid_detour.clone());
        let req_off_detour = inspect_clash_requirement_with_usage(&st, &off_direct);
        assert!(req_off_detour.needed && req_off_detour.strict_required);
        assert_eq!(req_off_detour.expected_port, 19997);
        assert!(!req_off_detour.clash_listening);
        assert!(req_off_detour.reasons.iter().any(|r| r.contains("Clash 跳板")));
        assert!(off_direct.is_node_in_use(&st, &nid_detour));

        // 5. Magpie demand recorded (e.g. user ran `claude` in Magpie mode while Magpie was closed):
        //    Magpie becomes strict_required AND dismissible; Docker only activates if live/demanded
        let mut mg_demand = ActiveWorkloadUsage::default();
        mg_demand.magpie_demand = Some(MiddlewareDemand {
            recorded_at: Utc::now().timestamp(),
            port: Some(19995),
            reason: "Claude CLI 正在请求连接 Magpie 服务".into(),
        });
        let mws_mg = inspect_middleware_statuses_with_usage(&st, &mg_demand);
        let mg_item = by_id(&mws_mg, "magpie");
        assert!(mg_item.needed && mg_item.strict_required && !mg_item.running);
        assert!(mg_item.dismissible);
        assert_eq!(mg_item.expected_port, Some(19995));
        assert!(!by_id(&mws_mg, "docker").needed);

        // 6. Live Magpie session + live hardware slot -> BOTH Magpie & Docker required and non-dismissible
        let mut live_slot = ActiveWorkloadUsage::default();
        live_slot.magpie_live_session = true;
        live_slot.docker_live_session = true;
        live_slot.active_hardware_slot_ids.insert("hw-1".into());
        let mws_live_slot = inspect_middleware_statuses_with_usage(&st, &live_slot);
        let mg2 = by_id(&mws_live_slot, "magpie");
        let dk2 = by_id(&mws_live_slot, "docker");
        assert!(mg2.needed && mg2.strict_required && !mg2.dismissible);
        assert!(dk2.needed && dk2.strict_required && !dk2.dismissible);

        // 7. ensure_node_clash_detour_listening fails closed for detour node and passes for direct
        let err = ensure_node_clash_detour_listening(&st.nodes[1]).unwrap_err();
        assert!(err.contains("Clash 跳板") && err.contains("19997"), "{err}");
        clear_middleware_demand("clash");
        assert!(ensure_node_clash_detour_listening(&st.nodes[0]).is_ok());

        // 8. Process classifier precision: matches Antigravity/agy/Orca agy-sessions, rejects Isola & unrelated tools;
        //    only desktop Antigravity.app (and custom extra_names) requires Clash Verge routing.
        assert!(is_antigravity_clash_app_entry(
            999999,
            Some(Path::new("/Applications/Antigravity.app/Contents/MacOS/Antigravity")),
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            &[],
        ));
        assert!(!is_antigravity_clash_app_entry(
            999999,
            Some(Path::new("/Users/x/Library/Application Support/ClaudeProxyHub/antigravity/agy")),
            "/Users/x/Library/Application Support/ClaudeProxyHub/antigravity/agy",
            &[],
        ));
        assert!(!is_antigravity_clash_app_entry(
            999999,
            Some(Path::new("/Applications/Orca.app/Contents/Resources/bin/language_server_macos_arm64")),
            "language_server_macos_arm64 --app_data_dir /Users/x/Library/Application Support/orca/agy-sessions/abc",
            &[],
        ));
        assert!(is_antigravity_process_entry(
            999999,
            Some(Path::new("/Applications/Antigravity.app/Contents/MacOS/Antigravity")),
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            &[],
        ));
        assert!(is_antigravity_process_entry(
            999999,
            Some(Path::new("/Users/x/Library/Application Support/ClaudeProxyHub/antigravity/agy")),
            "/Users/x/Library/Application Support/ClaudeProxyHub/antigravity/agy",
            &[],
        ));
        assert!(is_antigravity_process_entry(
            999999,
            Some(Path::new("/Applications/Orca.app/Contents/Resources/bin/language_server_macos_arm64")),
            "language_server_macos_arm64 --app_data_dir /Users/x/Library/Application Support/orca/agy-sessions/abc",
            &[],
        ));
        assert!(!is_antigravity_process_entry(
            999999,
            Some(Path::new("/Applications/Isola.app/Contents/MacOS/claude-proxy-hub")),
            "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub",
            &[],
        ));
        assert!(!is_antigravity_process_entry(
            999999,
            Some(Path::new("/Users/x/.local/bin/switch-antigravity")),
            "/Users/x/.local/bin/switch-antigravity",
            &[],
        ));
        assert!(is_real_claude_cli_entry(
            999999,
            Some(Path::new("/Users/x/.local/share/claude/versions/2.1.100")),
            None,
        ));
        assert!(!is_real_claude_cli_entry(
            999999,
            Some(Path::new("/Applications/Isola.app/Contents/MacOS/claude-proxy-hub")),
            None,
        ));
    }

    #[test]
    fn pick_install_proxy_node_prefers_healthy_non_restricted_and_rejects_restricted_only() {
        let mut st = crate::storage::default_state();
        assert!(pick_install_proxy_node(&st).is_err());

        let mut hk = crate::parser::parse_link("https://u:p@203.0.113.10:8443").unwrap();
        hk.name = "HK-1".into();
        hk.last_probe = Some(crate::models::NodeProbeResult {
            ok: true,
            exit_ip: Some("203.0.113.10".into()),
            country: Some("HK".into()),
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: true,
            api_status: Some(200),
            api_latency_ms: Some(40),
            telemetry_blocked: true,
            net_coffee: None,
            ip_report: None,
            error: None,
            checked_at: String::new(),
        });
        st.nodes.push(hk);
        let err = pick_install_proxy_node(&st).unwrap_err();
        assert!(err.contains("受限地区"), "{err}");

        // Freshly imported unprobed node (no accounts bound yet) is accepted!
        let mut unprobed = crate::parser::parse_link("socks5://u:p@203.0.113.20:7365").unwrap();
        unprobed.name = "US-Unprobed".into();
        st.nodes.push(unprobed);
        assert_eq!(pick_install_proxy_node(&st).unwrap().name, "US-Unprobed");

        // Verified healthy non-restricted node beats unprobed node (and lower latency wins)
        let mut us_slow = crate::parser::parse_link("https://u:p@203.0.113.30:8443").unwrap();
        us_slow.name = "US-Slow".into();
        us_slow.last_probe = Some(crate::models::NodeProbeResult {
            ok: true,
            exit_ip: Some("203.0.113.30".into()),
            country: Some("US".into()),
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: true,
            api_status: Some(200),
            api_latency_ms: Some(280),
            telemetry_blocked: true,
            net_coffee: None,
            ip_report: None,
            error: None,
            checked_at: String::new(),
        });
        let mut jp_fast = crate::parser::parse_link("https://u:p@203.0.113.40:8443").unwrap();
        jp_fast.name = "JP-Fast".into();
        jp_fast.last_probe = Some(crate::models::NodeProbeResult {
            ok: true,
            exit_ip: Some("203.0.113.40".into()),
            country: Some("JP".into()),
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: true,
            api_status: Some(200),
            api_latency_ms: Some(95),
            telemetry_blocked: true,
            net_coffee: None,
            ip_report: None,
            error: None,
            checked_at: String::new(),
        });
        st.nodes.push(us_slow);
        st.nodes.push(jp_fast);
        assert_eq!(pick_install_proxy_node(&st).unwrap().name, "JP-Fast");
    }

    #[test]
    fn install_helpers_format_detour_route_extract_singbox_error_and_validate_script() {
        let mut detour_node =
            crate::parser::parse_link("socks5://user:pass@9.142.39.195:7365").unwrap();
        detour_node.name = "住宅SOCKS5-9.142.39.195".into();
        detour_node.detour_enabled = true;
        detour_node.detour_port = 7897;
        let note = format_install_proxy_route_note(Some(&detour_node), 54953, false);
        assert!(note.contains("住宅SOCKS5-9.142.39.195"), "{note}");
        assert!(note.contains("Clash :7897"), "{note}");
        assert!(note.contains("54953"), "{note}");

        let direct_node = crate::parser::parse_link("https://u:p@203.0.113.10:8443").unwrap();
        let note_direct = format_install_proxy_route_note(Some(&direct_node), 54954, false);
        assert!(!note_direct.contains("Clash"), "{note_direct}");

        assert!(validate_downloaded_install_script("#!/bin/bash\nset -e\n").is_ok());
        assert!(validate_downloaded_install_script("").is_err());
        let html_err = validate_downloaded_install_script("<!DOCTYPE html><html>Just a moment</html>")
            .unwrap_err();
        assert!(html_err.contains("HTML"), "{html_err}");

        let log_path = std::env::temp_dir().join(format!("isola-sb-err-{}.log", Uuid::new_v4()));
        fs::write(
            &log_path,
            "INFO[0000] started\nERROR[0002] [123 1ms] connection: open connection to downloads.claude.ai:443 using outbound/socks[upstream]: EOF\n",
        )
        .unwrap();
        let tail = extract_singbox_error_tail(&log_path).unwrap();
        let _ = fs::remove_file(&log_path);
        assert!(
            tail.contains("connection: open connection to downloads.claude.ai:443")
                && tail.contains("EOF"),
            "{tail}"
        );

        assert_eq!(
            redact_url_credentials_in_line("dial socks5://alice:s3cr3t@9.142.39.195:7365 failed"),
            "dial socks5://***@9.142.39.195:7365 failed"
        );

        let rc = String::from_utf8_lossy(INSTALL_CURLRC_CONTENT);
        assert!(rc.contains("retry = 5"));
        assert!(rc.contains("retry-all-errors"));
        assert!(rc.contains("keepalive-time = 15"));

        // Regression: DISABLE_UPDATES=1 causes `claude install` to exit 0 with
        // "Updates are disabled by your administrator" without installing any binary.
        for forbidden in [
            "DISABLE_UPDATES",
            "DISABLE_AUTOUPDATER",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        ] {
            assert!(
                !INSTALL_TELEMETRY_DISABLE_ENV.iter().any(|(k, _)| *k == forbidden),
                "installer env must NOT set {forbidden}"
            );
        }
        assert!(INSTALL_TELEMETRY_DISABLE_ENV.iter().any(|(k, v)| *k == "DISABLE_TELEMETRY" && *v == "1"));
        assert!(INSTALL_TELEMETRY_DISABLE_ENV.iter().any(|(k, v)| *k == "DO_NOT_TRACK" && *v == "1"));
    }
}
