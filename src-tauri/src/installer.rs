use chrono::Utc;
use flate2::read::GzDecoder;
use serde_json::{json, Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tar::Archive;
use url::Url;
use uuid::Uuid;

use crate::accounts::{
    inspect_security_guards, resolve_real_claude_bin, run_terminal_script_safely,
    sync_runtime_scripts,
};
use crate::models::{
    AccountKind, ActionFeedback, AppState, CheckStatus, DiagnosticCheck, FirewallLiveStatus,
    FullDiagnosticReport, PreflightItem, PreflightReport,
};
use crate::singbox::{
    build_multi_account_or_standby_config, find_singbox_binary, get_singbox_version,
    is_launch_agent_disabled_by_system, is_launch_agent_loaded, probe_http_proxy,
    verify_fail_closed, verify_standby_fail_closed, SingboxManager,
};
use crate::storage::{
    atomic_write, count_unimported_legacy_nodes, ensure_hub_dirs, find_legacy_config_path,
    home_dir, hub_root, inspect_legacy_environment, is_port_listening, lulu_rules_path,
    shim_bin_path, singbox_bin_path, singbox_config_path,
};

const LAUNCH_AGENT_LABEL: &str = "local.claude-proxy-hub.singbox";
const OBJECTIVE_SEE_TEAM_ID: &str = "VBG97UB4TA";
const GOOGLE_TEAM_ID: &str = "EQHXZ8M8AV";
const BLOCKED_LOCAL_PROXY_PORTS: &[&str] = &["7897", "7890", "7891", "6152", "1080", "1087"];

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

fn lulu_app_path() -> Option<PathBuf> {
    find_app_bundle(&["LuLu.app"])
}

fn little_snitch_app_path() -> Option<PathBuf> {
    find_app_bundle(&["Little Snitch.app"])
}

fn detect_firewall_extension() -> (bool, Option<String>) {
    let Ok(o) = Command::new("systemextensionsctl").arg("list").output() else {
        return (false, None);
    };
    let stdout = String::from_utf8_lossy(&o.stdout);
    for line in stdout.lines() {
        if !line.contains("activated enabled") {
            continue;
        }
        if line.contains("com.objective-see.lulu.extension") {
            return (true, Some("lulu".to_string()));
        }
        if line.contains("at.obdev.littlesnitch") {
            return (true, Some("little_snitch".to_string()));
        }
    }
    (false, None)
}

/// Strictly check macOS systemextensionsctl for LuLu or Little Snitch active network extension.
pub fn is_lulu_extension_active() -> bool {
    detect_firewall_extension().0
}

/// Inspect live LuLu rules (`/Library/Objective-See/LuLu/rules.plist`) & preferences
/// (`/Library/Objective-See/LuLu/preferences.plist`) via zero-dependency macOS Foundation JXA.
/// Never requires root, Xcode CLI, or Python.
pub fn inspect_firewall_live_status() -> FirewallLiveStatus {
    let lulu_app_installed = lulu_app_path().is_some();
    let little_snitch_installed = little_snitch_app_path().is_some();
    let (extension_active, extension_kind) = detect_firewall_extension();
    let claude_desktop_installed = find_app_bundle(&["Claude.app"]).is_some();
    let rules_template_generated = lulu_rules_path().is_file();
    let legacy_rules_file_exists = home_dir()
        .join("claude-proxy")
        .join("lulu-rules.json")
        .is_file();

    let mut status = FirewallLiveStatus {
        lulu_app_installed,
        little_snitch_installed,
        extension_active,
        extension_kind,
        lulu_prefs_readable: false,
        lulu_disabled: None,
        lulu_passive_mode: None,
        lulu_rules_readable: false,
        claude_public_blocked: false,
        claude_loopback_allowed: false,
        claude_clash_ports_blocked: Vec::new(),
        claude_desktop_installed,
        claude_desktop_blocked: false,
        singbox_rules_present: false,
        rules_template_generated,
        legacy_rules_file_exists,
    };

    let prefs_path = Path::new("/Library/Objective-See/LuLu/preferences.plist");
    let rules_path = Path::new("/Library/Objective-See/LuLu/rules.plist");
    if !prefs_path.is_file() && !rules_path.is_file() {
        return status;
    }

    const JXA_LULU_INSPECT: &str = r#"
ObjC.import('Foundation');
function readPlist(path) {
  var data = $.NSData.dataWithContentsOfFile(path);
  if (!data || data.isNil()) return null;
  var format = Ref();
  var err = Ref();
  var obj = $.NSPropertyListSerialization.propertyListWithDataOptionsFormatError(data, 0, format, err);
  if (!obj || obj.isNil()) return null;
  return obj;
}
function unwrap(obj) {
  if (!obj || obj.isNil()) return null;
  var cls = ObjC.unwrap(obj.className);
  if (cls.indexOf('String') >= 0 || cls.indexOf('Number') >= 0 || cls.indexOf('Boolean') >= 0) {
    return ObjC.unwrap(obj);
  }
  if (cls.indexOf('Dictionary') >= 0) {
    var out = {};
    var keys = obj.allKeys;
    var n = keys.count;
    for (var i = 0; i < n; i++) {
      var k = ObjC.unwrap(keys.objectAtIndex(i));
      out[k] = unwrap(obj.objectForKey(k));
    }
    return out;
  }
  if (cls.indexOf('Array') >= 0) {
    var arr = [];
    var n = obj.count;
    for (var i = 0; i < n; i++) arr.push(unwrap(obj.objectAtIndex(i)));
    return arr;
  }
  var desc = ObjC.unwrap(obj.description);
  var m = desc.match(/value\s*=\s*(\d+)/);
  if (m) return { __uid: parseInt(m[1], 10) };
  return null;
}
function deref(objs, v) {
  if (v && typeof v === 'object' && typeof v.__uid === 'number') return objs[v.__uid];
  return v;
}
var res = {
  prefsReadable: false,
  rulesReadable: false,
  disabled: null,
  passiveMode: null,
  claudePublicBlocked: false,
  claudeLoopbackAllowed: false,
  claudeClashPortsBlocked: [],
  claudeDesktopBlocked: false,
  singboxRulesPresent: false
};
var prefsObj = readPlist('/Library/Objective-See/LuLu/preferences.plist');
if (prefsObj) {
  var prefs = unwrap(prefsObj);
  if (prefs && typeof prefs === 'object') {
    res.prefsReadable = true;
    if (typeof prefs.disabled !== 'undefined') res.disabled = !!prefs.disabled;
    if (typeof prefs.passiveMode !== 'undefined') res.passiveMode = !!prefs.passiveMode;
  }
}
var rulesObj = readPlist('/Library/Objective-See/LuLu/rules.plist');
if (rulesObj) {
  var rules = unwrap(rulesObj);
  if (rules && Array.isArray(rules.$objects)) {
    res.rulesReadable = true;
    var objs = rules.$objects;
    var visited = {};
    var clashBlockedSet = {};
    function inspectRule(r) {
      var key = String(deref(objs, r.key) || '');
      var name = String(deref(objs, r.name) || '');
      var path = String(deref(objs, r.path) || '');
      var addr = String(deref(objs, r.endpointAddr) || '');
      var port = String(deref(objs, r.endpointPort) || '');
      var action = Number(deref(objs, r.action));
      var isDisabled = !!deref(objs, r.isDisabled);
      if (isDisabled) return;
      var isClaudeCli = key.indexOf('com.anthropic.claude-code') >= 0 || (name === 'claude' && path.indexOf('/claude/versions/') >= 0);
      if (isClaudeCli) {
        if (action === 0 && addr === '*' && port === '*') res.claudePublicBlocked = true;
        if (action === 1 && (addr === '127.0.0.1' || addr === 'localhost')) res.claudeLoopbackAllowed = true;
        if (action === 0 && (addr === '127.0.0.1' || addr === 'localhost') && port && port !== '*') clashBlockedSet[port] = true;
      }
      var isClaudeDesktop = key.indexOf('com.anthropic.claudefordesktop') >= 0 || path.indexOf('/Claude.app/Contents/MacOS/Claude') >= 0;
      if (isClaudeDesktop && action === 0 && addr === '*' && port === '*') {
        res.claudeDesktopBlocked = true;
      }
      if (name === 'sing-box' || path.indexOf('/sing-box') >= 0) {
        res.singboxRulesPresent = true;
      }
    }
    function walk(node) {
      if (!node || typeof node !== 'object') return;
      if (typeof node.__uid === 'number') {
        if (visited[node.__uid]) return;
        visited[node.__uid] = true;
        walk(objs[node.__uid]);
        return;
      }
      if (typeof node.endpointAddr !== 'undefined' && typeof node.action !== 'undefined') {
        inspectRule(node);
        return;
      }
      if (Array.isArray(node)) {
        for (var i = 0; i < node.length; i++) walk(node[i]);
        return;
      }
      var keys = Object.keys(node);
      for (var j = 0; j < keys.length; j++) {
        if (keys[j] === '$class' || keys[j] === 'csInfo') continue;
        walk(node[keys[j]]);
      }
    }
    if (rules.$top && rules.$top.root) walk(rules.$top.root);
    res.claudeClashPortsBlocked = Object.keys(clashBlockedSet).sort();
  }
}
JSON.stringify(res);
"#;

    let Ok(mut child) = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return status;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(JXA_LULU_INSPECT.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return status;
    };
    if !out.status.success() {
        return status;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let Ok(v) = serde_json::from_str::<Value>(raw.trim()) else {
        return status;
    };

    status.lulu_prefs_readable = v.get("prefsReadable").and_then(|x| x.as_bool()).unwrap_or(false);
    status.lulu_rules_readable = v.get("rulesReadable").and_then(|x| x.as_bool()).unwrap_or(false);
    status.lulu_disabled = v.get("disabled").and_then(|x| x.as_bool());
    status.lulu_passive_mode = v.get("passiveMode").and_then(|x| x.as_bool());
    status.claude_public_blocked = v
        .get("claudePublicBlocked")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    status.claude_loopback_allowed = v
        .get("claudeLoopbackAllowed")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    status.claude_clash_ports_blocked = v
        .get("claudeClashPortsBlocked")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    status.claude_desktop_blocked = v
        .get("claudeDesktopBlocked")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    status.singbox_rules_present = v
        .get("singboxRulesPresent")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    status
}

/// Fail-closed firewall gate before launching any Official Claude session or isolated browser.
pub fn verify_firewall_ready_for_launch() -> Result<(), String> {
    let fw = inspect_firewall_live_status();
    if !fw.extension_active {
        return Err("安全拦截：尚未检测到激活的 LuLu 防火墙网络扩展！请先在「环境引导」安装并激活 LuLu 后再启动官方账号。".to_string());
    }
    if fw.lulu_disabled == Some(true) {
        return Err("安全拦截：LuLu 防火墙当前处于「已暂停 / Disabled」状态！请先在顶部菜单栏点击 LuLu 图标重新启用，再启动官方账号。".to_string());
    }
    if fw.lulu_passive_mode == Some(true) && fw.lulu_rules_readable && !fw.claude_public_blocked {
        return Err("安全拦截：检测到 LuLu 开启了被动模式，但尚未导入 `claude` 阻断规则（存在静默直连风险）！请先在「环境引导」生成并导入 LuLu 规则。".to_string());
    }
    Ok(())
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
    let Ok(out) = Command::new("/usr/sbin/scutil").arg("--proxy").output() else {
        return None;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut http_en = false;
    let mut https_en = false;
    let mut http_host = String::new();
    let mut https_host = String::new();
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
            "HTTPProxy" => http_host = val.to_string(),
            "HTTPSProxy" => https_host = val.to_string(),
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
        home.join(".npm-global").join("bin").join("claude"),
        home.join(".bun").join("bin").join("claude"),
        home.join("Library").join("pnpm").join("claude"),
        home.join(".local").join("share").join("pnpm").join("claude"),
    ];

    // Also scan nvm and fnm node version bins if present
    let nvm_dir = home.join(".nvm").join("versions").join("node");
    if let Ok(entries) = fs::read_dir(&nvm_dir) {
        for e in entries.flatten() {
            let p = e.path().join("bin").join("claude");
            if p.exists() {
                candidates.push(p);
            }
        }
    }
    let fnm_dir = home.join(".fnm").join("node-versions");
    if let Ok(entries) = fs::read_dir(&fnm_dir) {
        for e in entries.flatten() {
            let p = e.path().join("installation").join("bin").join("claude");
            if p.exists() {
                candidates.push(p);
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

/// Detect local proxy ONLY for public GitHub / Chrome downloads (sing-box / LuLu / Chrome).
/// Prefers our own running built-in sing-box first (zero-Clash!), then local Clash if present.
/// NEVER used for Anthropic/claude.ai traffic!
pub fn detect_github_download_proxy(state: &AppState) -> Option<String> {
    if let Some(p) = detect_anthropic_proxy(state) {
        return Some(p);
    }
    detect_clash_local().map(|port| format!("http://127.0.0.1:{port}"))
}

/// Detect ONLY a dedicated fail-closed sing-box proxy port safe for Anthropic / claude.ai!
/// Never falls back to Clash/airport (7897/7890/6152) or direct!
pub fn detect_anthropic_proxy(state: &AppState) -> Option<String> {
    for acc in &state.accounts {
        if acc.kind == AccountKind::Official && acc.node_id.is_some() {
            if let Some(port) = acc.local_port {
                if is_port_listening(port) {
                    return Some(format!("http://127.0.0.1:{port}"));
                }
            }
        }
    }
    for b in &state.magpie_bindings {
        if b.node_id.is_some() {
            if let Some(port) = b.local_port {
                if is_port_listening(port) {
                    return Some(format!("http://127.0.0.1:{port}"));
                }
            }
        }
    }
    let legacy = inspect_legacy_environment();
    if legacy.legacy_docker_running {
        if let Some(port) = legacy.legacy_port {
            return Some(format!("http://127.0.0.1:{port}"));
        }
    }
    None
}

fn detect_user_shell_name() -> String {
    std::env::var("SHELL")
        .ok()
        .and_then(|s| Path::new(&s).file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_else(|| "zsh".to_string())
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

    let files: &[&str] = if shell == "bash" {
        &[".bashrc", ".bash_profile", ".profile"]
    } else {
        &[".zshrc", ".zprofile", ".zshenv"]
    };
    for rc_name in files {
        if let Ok(content) = fs::read_to_string(home.join(rc_name)) {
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
    let (target_rc, label, snippet) = if shell == "fish" {
        let p = home_dir().join(".config").join("fish").join("config.fish");
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        (
            p,
            "~/.config/fish/config.fish",
            "\n# Added by Claude Proxy Hub\nfish_add_path -p \"$HOME/.local/bin\"\n",
        )
    } else if shell == "bash" {
        (
            home_dir().join(".bash_profile"),
            "~/.bash_profile",
            "\n# Added by Claude Proxy Hub\nexport PATH=\"$HOME/.local/bin:$PATH\"\n",
        )
    } else {
        (
            home_dir().join(".zshrc"),
            "~/.zshrc",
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

fn validate_github_asset_url(raw: &str) -> Result<Url, String> {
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

fn validate_proxy_url(raw: &str) -> Result<String, String> {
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

fn build_http_client(
    download_proxy: Option<&str>,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent("ClaudeProxyHub/0.1")
        .https_only(true)
        .timeout(std::time::Duration::from_secs(timeout_secs));
    if let Some(proxy_str) = download_proxy.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let clean = validate_proxy_url(proxy_str)?;
        let proxy = reqwest::Proxy::all(&clean)
            .map_err(|e| format!("下载代理初始化失败 ({clean}): {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("初始化下载客户端失败: {e}"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Safe onboarding order for a clean Mac:
/// Inspects real live state of EVERY dependent component (sing-box, LuLu/Little Snitch + live rules.plist +
/// preferences.plist, Claude CLI + shadowed brew/npm copies + Claude.app, Shell PATH, Unified Shim,
/// Browsers, Magpie live listening, Shell/System Proxy & MCP, Docker/OrbStack, LaunchAgent).
pub fn run_preflight(state: &AppState) -> PreflightReport {
    let mut items = Vec::new();
    let anthropic_proxy = detect_anthropic_proxy(state);
    let fw = inspect_firewall_live_status();
    let legacy_info = inspect_legacy_environment();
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

    // 2. Firewall App (LuLu or Little Snitch)
    let lulu_installed = fw.lulu_app_installed;
    if let Some(lulu) = lulu_app_path() {
        items.push(PreflightItem {
            id: "lulu_app".into(),
            title: "2. LuLu 系统级防火墙".into(),
            status: CheckStatus::Ok,
            detail: format!("已安装（{}）", lulu.display()),
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if fw.little_snitch_installed {
        items.push(PreflightItem {
            id: "lulu_app".into(),
            title: "2. 系统级防火墙 (Little Snitch / LuLu)".into(),
            status: CheckStatus::Ok,
            detail: "检测到本机已安装 Little Snitch 防火墙。也可按需安装免费开源的 LuLu 以支持本软件一键生成并导入规则。".into(),
            action_id: None,
            action_label: None,
            secondary_action_id: Some("install_lulu".into()),
            secondary_action_label: Some("改用 LuLu".into()),
        });
    } else {
        items.push(PreflightItem {
            id: "lulu_app".into(),
            title: "2. LuLu 系统级防火墙".into(),
            status: CheckStatus::Missing,
            detail: "未检测到 LuLu 或 Little Snitch。点击按钮将从 Objective-See 官方源下载 .dmg、校验 Apple Team ID (VBG97UB4TA) 签名并安装到 /Applications。".into(),
            action_id: Some("install_lulu".into()),
            action_label: Some("自动下载并安装 LuLu".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 3. Firewall Network Extension + LuLu Disabled Check
    let lulu_extension_active = fw.extension_active && fw.lulu_disabled != Some(true);
    if fw.extension_active && fw.lulu_disabled == Some(true) {
        items.push(PreflightItem {
            id: "lulu_ext".into(),
            title: "3. 防火墙网络扩展与运行开关".into(),
            status: CheckStatus::Missing,
            detail: "⚠️ LuLu 网络扩展已安装，但检测到 LuLu 当前处于「已暂停 / Disabled」状态！此时所有拦截规则失效，请立即点击顶部菜单栏 LuLu 图标重新启用。".into(),
            action_id: Some("open_lulu_activation".into()),
            action_label: Some("打开 LuLu".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if fw.extension_active {
        let ext_desc = if fw.extension_kind.as_deref() == Some("little_snitch") {
            "Little Snitch 系统网络扩展已激活生效（at.obdev.littlesnitch）。".to_string()
        } else {
            let passive_note = match fw.lulu_passive_mode {
                Some(true) if fw.lulu_rules_readable && !fw.claude_public_blocked => {
                    " ⚠️ 警告：当前处于被动模式且未检测到 claude 阻断规则，请立即导入规则！"
                }
                Some(true) => "（当前为被动模式，已导入的 claude 阻断规则仍强制生效）",
                Some(false) => "（当前为标准拦截模式）",
                None => "",
            };
            format!("LuLu 系统网络扩展已激活且运行中（com.objective-see.lulu.extension）{passive_note}")
        };
        items.push(PreflightItem {
            id: "lulu_ext".into(),
            title: "3. 防火墙网络扩展与运行开关".into(),
            status: if fw.lulu_passive_mode == Some(true)
                && fw.lulu_rules_readable
                && !fw.claude_public_blocked
            {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            detail: ext_desc,
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else {
        items.push(PreflightItem {
            id: "lulu_ext".into(),
            title: "3. 防火墙网络扩展与运行开关".into(),
            status: CheckStatus::Missing,
            detail: "尚未激活 LuLu 网络扩展！为防止泄露真实 IP，未激活前禁止启动官方账号。点击打开系统设置：macOS 15/26 在「通用 → 登录项与扩展 → 端点安全扩展」开启，旧系统在「隐私与安全性」允许。".into(),
            action_id: Some("open_lulu_activation".into()),
            action_label: Some("前往激活扩展".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 4. Claude Code CLI (native binary + version + shadowed brew/npm warnings)
    let real_claude_bin = resolve_real_claude_bin();
    let claude_cli_version = real_claude_bin
        .as_ref()
        .and_then(|b| b.file_name().map(|s| s.to_string_lossy().to_string()));
    let claude_cli_installed = real_claude_bin.is_some();
    if let Some(ref bin) = real_claude_bin {
        let ver = claude_cli_version.as_deref().unwrap_or("已安装");
        let desktop_note = if fw.claude_desktop_installed {
            if fw.claude_desktop_blocked {
                "；另检测到桌面版 Claude.app（已在 LuLu 中阻断 ✓）"
            } else {
                "；⚠️ 另检测到桌面版 Claude.app 尚未在 LuLu 中阻断，建议重新生成并导入规则！"
            }
        } else {
            ""
        };
        if !shadowed_claude_paths.is_empty() {
            items.push(PreflightItem {
                id: "claude_cli".into(),
                title: "4. Claude Code 原生 CLI".into(),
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
                title: "4. Claude Code 原生 CLI".into(),
                status: if fw.claude_desktop_installed && !fw.claude_desktop_blocked {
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
                "检测到非原生版 claude（{}），请改用官方原生安装以配合代码签名防火墙。",
                shadowed_claude_paths.join("、")
            )
        } else {
            String::new()
        };
        let detail = if let Some(ref p) = anthropic_proxy {
            format!("未检测到原生 Claude Code。{shadow_hint}已就绪专用隔离代理 ({p})，点击将在清洗环境变量与禁遥测后安全安装（绝不直连本机 IP）。")
        } else {
            format!("未检测到原生 Claude Code。{shadow_hint}为避免向 claude.ai 暴露本机真实 IP 或机场 IP，请先完成第 1 步连上家宽节点后再点击安装。")
        };
        items.push(PreflightItem {
            id: "claude_cli".into(),
            title: "4. Claude Code 原生 CLI".into(),
            status: CheckStatus::Missing,
            detail,
            action_id: Some("install_claude_cli".into()),
            action_label: Some("经隔离代理安全安装".into()),
            secondary_action_id: None,
            secondary_action_label: None,
        });
    }

    // 5. LuLu Active Live Rules (reads real /Library/Objective-See/LuLu/rules.plist!)
    let lulu_rules_generated = fw.rules_template_generated;
    let lulu_rules_active = if fw.extension_kind.as_deref() == Some("little_snitch") {
        // Little Snitch manages its own rules DB; don't false-red as missing LuLu import
        true
    } else {
        fw.claude_public_blocked
    };
    let lulu_rules_hardened = fw.claude_public_blocked
        && fw.claude_loopback_allowed
        && !fw.claude_clash_ports_blocked.is_empty()
        && (!fw.claude_desktop_installed || fw.claude_desktop_blocked);

    if fw.extension_kind.as_deref() == Some("little_snitch") && !fw.lulu_app_installed {
        items.push(PreflightItem {
            id: "lulu_rules".into(),
            title: "5. 防火墙防漏规则（实时校验）".into(),
            status: CheckStatus::Warning,
            detail: "检测到你正在使用 Little Snitch（非 LuLu）。请在 Little Snitch 中手动配置规则：允许 claude 访问 127.0.0.1 并禁止访问一切公网 IP/域名。".into(),
            action_id: None,
            action_label: None,
            secondary_action_id: None,
            secondary_action_label: None,
        });
    } else if lulu_rules_hardened {
        items.push(PreflightItem {
            id: "lulu_rules".into(),
            title: "5. LuLu 防漏规则（实时校验 rules.plist）".into(),
            status: CheckStatus::Ok,
            detail: format!(
                "已实测确认 LuLu 规则库生效：claude 公网 *:* 阻断 ✓、127.0.0.1 放行 ✓、已阻断本机 Clash/代理端口（{}）{}。",
                fw.claude_clash_ports_blocked.join("/"),
                if fw.claude_desktop_installed { "、桌面版 Claude.app 已阻断 ✓" } else { "" }
            ),
            action_id: Some("generate_and_reveal_lulu_rules".into()),
            action_label: Some("重新生成规则".into()),
            secondary_action_id: Some("copy_lulu_rules_path".into()),
            secondary_action_label: Some("复制路径".into()),
        });
    } else if fw.claude_public_blocked {
        let mut extras = Vec::new();
        if fw.claude_clash_ports_blocked.is_empty() {
            extras.push("补充阻断本机 Clash 等本地代理端口");
        }
        if fw.claude_desktop_installed && !fw.claude_desktop_blocked {
            extras.push("阻断桌面版 Claude.app/ShipIt");
        }
        if !fw.singbox_rules_present {
            extras.push("按白名单限制内置 sing-box 节点");
        }
        let extra_text = if extras.is_empty() {
            String::new()
        } else {
            format!("；可选升级新版规则以{}", extras.join("、"))
        };
        items.push(PreflightItem {
            id: "lulu_rules".into(),
            title: "5. LuLu 防漏规则（实时校验 rules.plist）".into(),
            status: if fw.claude_desktop_installed && !fw.claude_desktop_blocked {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            detail: format!(
                "已从 LuLu 实时规则库检测到生效的 claude 全网阻断规则（*:* Block ✓{}），核心防直连已生效{extra_text}。",
                if fw.claude_loopback_allowed { " · 127.0.0.1 Allow ✓" } else { "" }
            ),
            action_id: Some("generate_and_reveal_lulu_rules".into()),
            action_label: Some("可选升级新版规则".into()),
            secondary_action_id: Some("copy_lulu_rules_path".into()),
            secondary_action_label: Some("复制路径".into()),
        });
    } else if fw.rules_template_generated {
        let passive_danger = if fw.lulu_passive_mode == Some(true) {
            "⚠️ 高危：LuLu 当前开启了被动模式，未导入规则前会静默放行直连！"
        } else {
            ""
        };
        items.push(PreflightItem {
            id: "lulu_rules".into(),
            title: "5. LuLu 防漏规则（实时校验 rules.plist）".into(),
            status: CheckStatus::Missing,
            detail: format!(
                "{passive_danger}规则模板已生成（{}），但实时扫描 LuLu 规则库尚未检测到 claude 阻断规则！请点顶部 LuLu 图标 → Rules → 菜单 Rules → Import 导入，导入后本项将自动变绿。",
                lulu_rules_path().display()
            ),
            action_id: Some("copy_lulu_rules_path".into()),
            action_label: Some("复制规则路径".into()),
            secondary_action_id: Some("generate_and_reveal_lulu_rules".into()),
            secondary_action_label: Some("重新生成并显示".into()),
        });
    } else {
        let passive_danger = if fw.lulu_passive_mode == Some(true) {
            "⚠️ 高危：LuLu 当前开启了被动模式但尚未导入规则！"
        } else {
            ""
        };
        items.push(PreflightItem {
            id: "lulu_rules".into(),
            title: "5. LuLu 防漏规则（实时校验 rules.plist）".into(),
            status: CheckStatus::Missing,
            detail: format!(
                "{passive_danger}实时扫描 LuLu 规则库未发现 claude 阻断规则。点击一键生成规则文件，再在 LuLu 菜单 Rules → Import 导入即可锁死永不直连公网。"
            ),
            action_id: Some("generate_and_reveal_lulu_rules".into()),
            action_label: Some("一键生成规则文件".into()),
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
            detail: "已接管 claude 命令：支持 Magpie 防泄漏共存、Orca 默认切换、/usr/bin/open 内核拦断及 claude-<别名> 并行多开。".into(),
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
                format!("当前直连官方程序（{}），未经过多账号隔离垫片；启用后 Orca 与裸敲 claude 将自动走防漏隔离", target.display())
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

    // 11. Login Autostart (LaunchAgent — mandatory so sing-box boots automatically & survives app exit!)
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
    } else if btm_disabled {
        items.push(PreflightItem {
            id: "autostart".into(),
            title: "11. 开机后台自启 sing-box (LaunchAgent)".into(),
            status: CheckStatus::Missing,
            detail: "macOS 系统设置中禁用了后台自启权限：请在「通用 → 登录项与扩展 → 允许在后台」开启 Claude Proxy Hub。".into(),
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
                "尚未开启开机自启。开启后重启 Mac 登录即自动拉起 sing-box，关掉本软件也不会中断 Claude。".into()
            },
            action_id: Some("enable_autostart".into()),
            action_label: Some("一键开启开机自启".into()),
            secondary_action_id: Some("open_login_items_settings".into()),
            secondary_action_label: Some("登录项设置".into()),
        });
    }

    let critical_ids = ["singbox", "lulu_app", "lulu_ext", "claude_cli", "lulu_rules", "shell_path"];
    let all_critical_ready = items
        .iter()
        .filter(|i| critical_ids.contains(&i.id.as_str()))
        .all(|i| matches!(i.status, CheckStatus::Ok));

    let detected_local_proxy = detect_github_download_proxy(state);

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
        lulu_installed: lulu_installed || fw.little_snitch_installed,
        lulu_extension_active,
        claude_cli_installed,
        shim_installed,
        shell_path_ready,
        singbox_ready,
        lulu_rules_generated,
        lulu_rules_active,
        lulu_rules_hardened,
        unguarded_shell_count: guards.unguarded_shell_count,
        legacy_nodes_remaining,
        firewall: fw,
    }
}

/// Download and install official SagerNet/sing-box binary for macOS arm64/amd64.
pub async fn install_singbox_binary(download_proxy: Option<&str>) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let arch_token = match std::env::consts::ARCH {
        "aarch64" => "darwin-arm64.tar.gz",
        "x86_64" => "darwin-amd64.tar.gz",
        other => return Err(format!("不支持的 CPU 架构: {other}")),
    };

    let client = build_http_client(download_proxy, 120)?;

    let release: Value = client
        .get("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
        .send()
        .await
        .map_err(|e| format!("查询 sing-box 最新版本失败（若在国内直连 GitHub 超时，可在上方填写 GitHub 下载代理如 http://127.0.0.1:7897）: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API 返回错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 release JSON 失败: {e}"))?;

    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();

    let download_url = release
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|item| {
                let name = item.get("name")?.as_str()?;
                if name.ends_with(arch_token) {
                    item.get("browser_download_url")?.as_str().map(String::from)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("未在 {tag} Release 中找到 {arch_token} 资产"))?;

    let safe_url = validate_github_asset_url(&download_url)?;

    let bytes = client
        .get(safe_url)
        .send()
        .await
        .map_err(|e| format!("下载 sing-box 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 sing-box HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 sing-box 安装包失败: {e}"))?;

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

    let _ = Command::new("xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(&target)
        .output();

    let version = get_singbox_version(&target)
        .ok_or_else(|| "sing-box 已写入但执行 version 校验失败".to_string())?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("内置 sing-box ({tag}) 下载并校验成功"),
        detail: Some(version),
    })
}

/// Automatically download official signed LuLu DMG from Objective-See GitHub Releases,
/// auto-reusing our built-in sing-box proxy when Clash is not installed (zero-Clash!),
/// strictly verify Apple Team ID (VBG97UB4TA), and install to /Applications via argv-safe AppleScript.
pub async fn install_lulu_app(
    state: &AppState,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    if let Some(existing) = lulu_app_path() {
        let _ = Command::new("open").args(["-a", "LuLu"]).spawn();
        return Ok(ActionFeedback {
            ok: true,
            message: format!("LuLu 已安装在 {}", existing.display()),
            detail: None,
        });
    }

    ensure_hub_dirs()?;
    let eff_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_github_download_proxy(state));
    let client = build_http_client(eff_proxy.as_deref(), 180)?;

    let release: Value = client
        .get("https://api.github.com/repos/objective-see/LuLu/releases/latest")
        .send()
        .await
        .map_err(|e| {
            if eff_proxy.is_none() {
                format!(
                    "直连 GitHub 下载 LuLu 失败（本机未检测到 Clash）。请先在第 1 步粘贴你的代理节点并测通线路，软件将自动通过你的线路下载 LuLu，无需安装 Clash！({e})"
                )
            } else {
                format!("获取 LuLu 最新版本失败: {e}")
            }
        })?
        .error_for_status()
        .map_err(|e| format!("GitHub API 错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 LuLu release 失败: {e}"))?;

    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();

    let dmg_url = release
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|item| {
                let name = item.get("name")?.as_str()?;
                if name.ends_with(".dmg") {
                    item.get("browser_download_url")?.as_str().map(String::from)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("未在 LuLu {tag} Release 找到 .dmg 文件"))?;

    let safe_url = validate_github_asset_url(&dmg_url)?;

    let dmg_bytes = client
        .get(safe_url)
        .send()
        .await
        .map_err(|e| format!("下载 LuLu DMG 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 LuLu HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 LuLu DMG 失败: {e}"))?;

    // Stage DMG & mount point inside 0o700 hub runtime dir (not shared /tmp)
    let work_id = Uuid::new_v4().to_string();
    let dmg_path = hub_root().join("runtime").join(format!("LuLu-{work_id}.dmg"));
    let mount_point = hub_root().join("runtime").join(format!("LuLu-mnt-{work_id}"));
    atomic_write(&dmg_path, &dmg_bytes, 0o600)?;
    fs::create_dir_all(&mount_point).map_err(|e| format!("创建挂载目录失败: {e}"))?;
    let _ = fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o700));

    let attach = Command::new("hdiutil")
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
        .map_err(|e| format!("挂载 DMG 失败: {e}"))?;

    if !attach.status.success() {
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err(format!(
            "挂载 LuLu DMG 失败: {}",
            String::from_utf8_lossy(&attach.stderr).trim()
        ));
    }

    let src_app = mount_point.join("LuLu.app");
    if !src_app.is_dir() {
        let _ = Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err("挂载的 DMG 中未找到 LuLu.app".to_string());
    }

    // Strict Apple code signature + Objective-See Team ID (VBG97UB4TA) verification!
    let requirement = format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{OBJECTIVE_SEE_TEAM_ID}\""
    );
    let verify = Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "-R", &requirement])
        .arg(&src_app)
        .output();
    let sig_ok = verify.map(|o| o.status.success()).unwrap_or(false);
    if !sig_ok {
        let _ = Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err(format!(
            "LuLu.app 代码签名或 Objective-See Team ID ({OBJECTIVE_SEE_TEAM_ID}) 校验未通过，已终止安装！"
        ));
    }

    // Copy into /Applications (try direct ditto first; fallback to argv-safe AppleScript admin prompt)
    let direct = Command::new("ditto")
        .arg(&src_app)
        .arg("/Applications/LuLu.app")
        .output();

    let installed = match direct {
        Ok(o) if o.status.success() && Path::new("/Applications/LuLu.app").is_dir() => true,
        _ => {
            let mut child = Command::new("/usr/bin/osascript")
                .args(["-", &src_app.to_string_lossy()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("拉起管理员授权弹窗失败: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                let script = "on run argv\nset srcPath to quoted form of (item 1 of argv)\ndo shell script \"rm -rf /Applications/LuLu.app && ditto \" & srcPath & \" /Applications/LuLu.app\" with administrator privileges\nend run\n";
                let _ = stdin.write_all(script.as_bytes());
            }
            let osa = child
                .wait_with_output()
                .map_err(|e| format!("等待管理员授权失败: {e}"))?;
            osa.status.success() && Path::new("/Applications/LuLu.app").is_dir()
        }
    };

    let _ = Command::new("hdiutil")
        .args(["detach", "-quiet", "-force"])
        .arg(&mount_point)
        .output();
    let _ = fs::remove_file(&dmg_path);
    let _ = fs::remove_dir_all(&mount_point);

    if !installed {
        return Err("安装 LuLu 到 /Applications 未完成（可能取消了系统授权弹窗）".to_string());
    }

    let _ = Command::new("open").args(["-a", "LuLu"]).spawn();

    Ok(ActionFeedback {
        ok: true,
        message: format!("LuLu ({tag}) 已通过 Team ID 签名校验并安装成功！"),
        detail: Some("已自动拉起 LuLu，请在系统设置中开启网络扩展，随后导入防泄漏规则文件。".into()),
    })
}

/// Automatically download official Google Chrome Universal DMG (via built-in sing-box or direct),
/// strictly verify Google Apple Team ID (EQHXZ8M8AV), and install to /Applications/Google Chrome.app.
pub async fn install_chrome_app(
    state: &AppState,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    if Path::new("/Applications/Google Chrome.app").is_dir() {
        return Ok(ActionFeedback {
            ok: true,
            message: "Google Chrome 已安装在 /Applications/Google Chrome.app".into(),
            detail: None,
        });
    }

    ensure_hub_dirs()?;
    let eff_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_github_download_proxy(state));
    let client = build_http_client(eff_proxy.as_deref(), 300)?;

    let dmg_bytes = client
        .get("https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg")
        .send()
        .await
        .map_err(|e| format!("下载 Google Chrome 安装包失败（可先在第 1 步启动代理节点再试）: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 Chrome HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 Chrome DMG 失败: {e}"))?;

    let work_id = Uuid::new_v4().to_string();
    let dmg_path = hub_root()
        .join("runtime")
        .join(format!("Chrome-{work_id}.dmg"));
    let mount_point = hub_root()
        .join("runtime")
        .join(format!("Chrome-mnt-{work_id}"));
    atomic_write(&dmg_path, &dmg_bytes, 0o600)?;
    fs::create_dir_all(&mount_point).map_err(|e| format!("创建挂载目录失败: {e}"))?;
    let _ = fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o700));

    let attach = Command::new("hdiutil")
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
        let _ = Command::new("hdiutil")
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
    let sig_ok = Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "-R", &requirement])
        .arg(&src_app)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !sig_ok {
        let _ = Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err("Google Chrome 官方签名校验未通过，已终止安装！".to_string());
    }

    let direct = Command::new("ditto")
        .arg(&src_app)
        .arg("/Applications/Google Chrome.app")
        .output();

    let installed = match direct {
        Ok(o) if o.status.success() && Path::new("/Applications/Google Chrome.app").is_dir() => true,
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
            osa.status.success() && Path::new("/Applications/Google Chrome.app").is_dir()
        }
    };

    let _ = Command::new("hdiutil")
        .args(["detach", "-quiet", "-force"])
        .arg(&mount_point)
        .output();
    let _ = fs::remove_file(&dmg_path);
    let _ = fs::remove_dir_all(&mount_point);

    if !installed {
        return Err("安装 Google Chrome 到 /Applications 未完成（可能取消了授权弹窗）".to_string());
    }

    Ok(ActionFeedback {
        ok: true,
        message: "Google Chrome 已通过官方签名校验并安装成功！".into(),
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
    let old_plist = home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join("local.claude-proxy.docker.plist");
    if old_plist.is_file() {
        let uid = Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "501".to_string());
        let _ = Command::new("launchctl")
            .args(["bootout", &format!("gui/{uid}/local.claude-proxy.docker")])
            .output();
        if let Ok(bytes) = fs::read(&old_plist) {
            let _ = atomic_write(
                &hub_root().join("backups").join("local.claude-proxy.docker.plist.bak"),
                &bytes,
                0o600,
            );
        }
        let _ = fs::remove_file(&old_plist);
        notes.push("已移除旧版 Docker 开机自启配置（已备份到 backups/）".to_string());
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

pub fn open_lulu_and_privacy_settings() -> Result<ActionFeedback, String> {
    let _ = Command::new("open").args(["-a", "LuLu"]).spawn();
    let opened_modern = Command::new("open")
        .arg("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !opened_modern {
        let _ = Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy")
            .spawn();
    }
    Ok(ActionFeedback {
        ok: true,
        message: "已打开 LuLu 与系统设置扩展授权页".into(),
        detail: Some(
            "macOS 15/26 请在「通用 → 登录项与扩展 → 端点安全扩展」开启 LuLu；旧版系统请在「隐私与安全性」点击允许，完成后回本窗口点重新检测。".into(),
        ),
    })
}

fn read_verified_codesign(bin: &Path) -> Result<(String, Vec<String>), String> {
    let cs_out = Command::new("codesign")
        .args(["-dvv"])
        .arg(bin)
        .output()
        .map_err(|e| format!("读取代码签名失败 {}: {e}", bin.display()))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&cs_out.stdout),
        String::from_utf8_lossy(&cs_out.stderr)
    );
    let cs_id = combined
        .lines()
        .find_map(|l| l.strip_prefix("Identifier=").map(|s| s.trim().to_string()))
        .unwrap_or_default();
    // Filter out "(unavailable)" or any parenthesized placeholder so we NEVER emit a dead LuLu rule!
    let auths: Vec<String> = combined
        .lines()
        .filter_map(|l| l.strip_prefix("Authority=").map(|s| s.trim().to_string()))
        .filter(|a| !a.is_empty() && !a.starts_with('('))
        .collect();

    if cs_id.is_empty() || auths.is_empty() || !auths[0].starts_with("Developer ID Application:") {
        return Err(format!(
            "无法验证 {} 的有效 Apple Developer ID 代码签名（Identifier='{}', Authorities={:?}）。拒绝生成失效的 LuLu 规则！请确认文件完整并在正常登录会话中重试。",
            bin.display(),
            cs_id,
            auths
        ));
    }
    Ok((cs_id, auths))
}

fn make_lulu_rule(
    key: &str,
    path: &Path,
    name: &str,
    cs_info: &Option<Value>,
    addr: &str,
    port: &str,
    scope: u8,
    action: u8,
    now: &str,
) -> Value {
    let mut obj = json!({
        "key": key,
        "uuid": Uuid::new_v4().to_string().to_uppercase(),
        "path": path.to_string_lossy(),
        "name": name,
        "endpointAddr": addr,
        "endpointPort": port,
        "isEndpointAddrRegex": 0,
        "type": 3,
        "isDisabled": 0,
        "scope": scope,
        "action": action,
        "creation": now
    });
    if let (Some(map), Some(cs)) = (obj.as_object_mut(), cs_info.clone()) {
        map.insert("csInfo".into(), cs);
    }
    obj
}

/// Generate hardened LuLu rules:
/// 1. `claude` CLI (code-signed): BLOCK common local Clash/airport ports (7897/7890/6152/1080/1087),
///    ALLOW `127.0.0.1:*` (for managed sing-box / Magpie / local MCP), BLOCK `*:*`.
/// 2. `/Applications/Claude.app`, all `Claude Helper*.app`, and `ShipIt` (if present): BLOCK `*:*` (zero Desktop leak!).
/// 3. Managed `sing-box` binary (if present & nodes configured): ALLOW ONLY configured node `(server, port)`
///    + detour `127.0.0.1:<detour_port>`, then BLOCK `*:*` (zero blanket `*:*` allow!).
pub fn generate_lulu_rules(state: &AppState, reveal_in_finder: bool) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let claude_bin = resolve_real_claude_bin()
        .ok_or_else(|| "未找到 Claude Code 原生可执行文件，请先安装 Claude Code。".to_string())?;

    let (cs_id, auths) = read_verified_codesign(&claude_bin)?;
    let key = format!("{}:{}", cs_id, auths[0]);
    let cs_info = Some(json!({
        "signatureIdentifier": cs_id,
        "signatureAuthorities": auths,
        "signatureSigner": 3,
        "signatureStatus": 0
    }));
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%S+0000").to_string();

    let mut rules_map = Map::new();

    // 1. Claude Code CLI rules (block well-known local proxy ports + any active scutil system proxy port!)
    let mut blocked_ports: Vec<String> = BLOCKED_LOCAL_PROXY_PORTS
        .iter()
        .map(|s| s.to_string())
        .collect();
    if let Some(sys_port) = extract_localhost_port_from_scutil() {
        let managed_ports: Vec<u16> = state
            .accounts
            .iter()
            .filter_map(|a| a.local_port)
            .collect();
        let magpie_port = detect_magpie()
            .1
            .and_then(|u| Url::parse(&u).ok().and_then(|p| p.port_or_known_default()));
        if !managed_ports.contains(&sys_port) && magpie_port != Some(sys_port) {
            let ps = sys_port.to_string();
            if !blocked_ports.contains(&ps) {
                blocked_ports.push(ps);
            }
        }
    }

    let mut claude_rules = Vec::new();
    for bad_port in &blocked_ports {
        claude_rules.push(make_lulu_rule(
            &key,
            &claude_bin,
            "claude",
            &cs_info,
            "127.0.0.1",
            bad_port,
            1,
            0,
            &now,
        ));
    }
    claude_rules.push(make_lulu_rule(
        &key,
        &claude_bin,
        "claude",
        &cs_info,
        "127.0.0.1",
        "*",
        1,
        1,
        &now,
    ));
    claude_rules.push(make_lulu_rule(
        &key,
        &claude_bin,
        "claude",
        &cs_info,
        "*",
        "*",
        0,
        0,
        &now,
    ));
    rules_map.insert(key, Value::Array(claude_rules));

    // 2. Lock down Claude Desktop / Helpers / ShipIt if installed in /Applications or ~/Applications
    if let Some(desktop_app) = find_app_bundle(&["Claude.app"]) {
        let desktop_binaries = [
            ("Contents/MacOS/Claude", "Claude"),
            (
                "Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
                "Claude Helper",
            ),
            (
                "Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
                "Claude Helper (Renderer)",
            ),
            (
                "Contents/Frameworks/Claude Helper (GPU).app/Contents/MacOS/Claude Helper (GPU)",
                "Claude Helper (GPU)",
            ),
            (
                "Contents/Frameworks/Claude Helper (Plugin).app/Contents/MacOS/Claude Helper (Plugin)",
                "Claude Helper (Plugin)",
            ),
            (
                "Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt",
                "ShipIt",
            ),
        ];
        for (rel, label) in desktop_binaries {
            let p = desktop_app.join(rel);
            if p.is_file() {
                if let Ok((d_id, d_auths)) = read_verified_codesign(&p) {
                    let d_key = format!("{}:{}", d_id, d_auths[0]);
                    let d_cs = Some(json!({
                        "signatureIdentifier": d_id,
                        "signatureAuthorities": d_auths,
                        "signatureSigner": 3,
                        "signatureStatus": 0
                    }));
                    rules_map.insert(
                        d_key.clone(),
                        json!([make_lulu_rule(
                            &d_key, &p, label, &d_cs, "*", "*", 0, 0, &now
                        )]),
                    );
                }
            }
        }
    }

    // 3. Strictly scoped sing-box allowlist (ONLY configured node endpoints + detour loopback, then BLOCK *:*)
    if let Some(sb_bin) = find_singbox_binary() {
        if !state.nodes.is_empty() {
            let sb_key = sb_bin.to_string_lossy().to_string();
            let mut sb_rules = Vec::new();
            let mut seen_endpoints: std::collections::HashSet<(String, String)> =
                std::collections::HashSet::new();

            for node in &state.nodes {
                let ep = (node.server.clone(), node.server_port.to_string());
                if seen_endpoints.insert(ep.clone()) {
                    sb_rules.push(make_lulu_rule(
                        &sb_key,
                        &sb_bin,
                        "sing-box",
                        &None,
                        &ep.0,
                        &ep.1,
                        1,
                        1,
                        &now,
                    ));
                }
                if node.detour_enabled {
                    let dep = (node.detour_host.clone(), node.detour_port.to_string());
                    if seen_endpoints.insert(dep.clone()) {
                        sb_rules.push(make_lulu_rule(
                            &sb_key,
                            &sb_bin,
                            "sing-box",
                            &None,
                            &dep.0,
                            &dep.1,
                            1,
                            1,
                            &now,
                        ));
                    }
                }
            }
            // Block everything else from sing-box so even a config bug cannot leak directly to Anthropic!
            sb_rules.push(make_lulu_rule(
                &sb_key,
                &sb_bin,
                "sing-box",
                &None,
                "*",
                "*",
                0,
                0,
                &now,
            ));
            rules_map.insert(sb_key, Value::Array(sb_rules));
        }
    }

    let rules = Value::Object(rules_map);
    let out_path = lulu_rules_path();
    let bytes = serde_json::to_vec_pretty(&rules).map_err(|e| e.to_string())?;
    atomic_write(&out_path, &bytes, 0o600)?;

    let _ = Command::new("sh")
        .args(["-c", "printf '%s' \"$1\" | pbcopy", "--"])
        .arg(&out_path)
        .output();

    if reveal_in_finder {
        let _ = Command::new("open").args(["-R"]).arg(&out_path).spawn();
    }

    Ok(ActionFeedback {
        ok: true,
        message: "已按代码签名生成加固版 LuLu 防泄漏规则，路径已复制到剪贴板".into(),
        detail: Some(format!(
            "文件位置：{}。请在顶部菜单栏点 LuLu → Rules → 菜单栏 Rules → Import，按 ⌘+⇧+G 粘贴路径导入（注意：以后新增新节点 IP 后请重新生成并导入规则）。",
            out_path.display()
        )),
    })
}

pub fn copy_lulu_rules_path(state: &AppState) -> Result<ActionFeedback, String> {
    let out_path = lulu_rules_path();
    if !out_path.is_file() {
        generate_lulu_rules(state, false)?;
    }
    let _ = Command::new("sh")
        .args(["-c", "printf '%s' \"$1\" | pbcopy", "--"])
        .arg(&out_path)
        .output();
    Ok(ActionFeedback {
        ok: true,
        message: "已复制规则文件路径到剪贴板".into(),
        detail: Some(out_path.to_string_lossy().to_string()),
    })
}

/// Hard-gated Claude Code installer: NEVER hits claude.ai directly or via shared Clash (7897/7890)!
/// Requires an active managed fail-closed sing-box port (or verified legacy 2080),
/// runs in scrubbed env with upper+lower proxy vars, `-q --noproxy ''`, and all telemetry disabled.
pub fn install_claude_cli_in_terminal(state: &AppState) -> Result<ActionFeedback, String> {
    let proxy = detect_anthropic_proxy(state).ok_or_else(|| {
        "安全拦截：未检测到运行中的专用隔离代理（sing-box）！为防止向 claude.ai 暴露本机真实 IP 或共享机场 IP，请先下载内置 sing-box → 在「IP 节点池」导入家宽节点 → 建 1 个官方账号并启动代理引擎后再安装 Claude Code。"
            .to_string()
    })?;

    let p_esc = proxy.replace('\'', "'\\''");
    let env_prefix = format!(
        "env -i HOME=\"$HOME\" PATH=\"/usr/bin:/bin:/usr/sbin:/sbin:$HOME/.local/bin\" \
         HTTP_PROXY='{p_esc}' HTTPS_PROXY='{p_esc}' ALL_PROXY='{p_esc}' \
         http_proxy='{p_esc}' https_proxy='{p_esc}' all_proxy='{p_esc}' \
         NO_PROXY='localhost,127.0.0.1,::1,[::1]' no_proxy='localhost,127.0.0.1,::1,[::1]' \
         DO_NOT_TRACK=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 \
         DISABLE_AUTOUPDATER=1 DISABLE_UPDATES=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
         CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1"
    );
    let cmd = format!(
        "{env_prefix} /usr/bin/curl -q --noproxy '' --proxy '{p_esc}' -fsSL https://claude.ai/install.sh | {env_prefix} /bin/bash"
    );
    run_terminal_script_safely(&cmd)?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("已打开终端并通过专用隔离代理 ({proxy}) 安全安装 Claude Code"),
        detail: Some("全程已禁用遥测并屏蔽本地环境变量干扰。安装完成后回本界面点「重新检测」，随后立即生成并导入 LuLu 规则！".into()),
    })
}

/// Atomically swap ~/.local/bin/claude symlink to our unified claude-hub-shim, backing up old target first.
pub fn install_global_shim(state: &AppState) -> Result<ActionFeedback, String> {
    sync_runtime_scripts(state)?;
    let local_bin = home_dir().join(".local").join("bin");
    fs::create_dir_all(&local_bin).map_err(|e| format!("创建 ~/.local/bin 失败: {e}"))?;
    let cli_link = local_bin.join("claude");
    let target = shim_bin_path();

    if let Ok(old_target) = fs::read_link(&cli_link) {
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

    Ok(ActionFeedback {
        ok: true,
        message: "已原子启用多账号透明垫片 (~/.local/bin/claude)".into(),
        detail: Some("原有链接已自动备份，可随时一键回退；Orca 与终端现在均由本软件统一调度。".into()),
    })
}

pub fn restore_previous_shim() -> Result<ActionFeedback, String> {
    let backup_file = hub_root().join("backups").join("previous-claude-link.txt");
    let raw = fs::read_to_string(&backup_file)
        .map_err(|_| "未找到旧版 ~/.local/bin/claude 备份记录".to_string())?;
    let prev = PathBuf::from(raw.trim());
    if !prev.exists() {
        return Err(format!("备份的旧垫片目标已不存在: {}", prev.display()));
    }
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
        message: "已回退 ~/.local/bin/claude 到原先指向".into(),
        detail: Some(prev.to_string_lossy().to_string()),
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
            "请在「允许在后台」列表中确认 Claude Proxy Hub（sing-box）开关已打开，开好后返回本软件会自动识别。".into(),
        ),
    })
}

pub fn set_autostart_launch_agent(
    enable: bool,
    state: &AppState,
    manager: &SingboxManager,
) -> Result<ActionFeedback, String> {
    let plist_path = launch_agent_path();
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".to_string());
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{LAUNCH_AGENT_LABEL}");

    if !enable {
        let was_running = manager.status(state).running;
        let _ = Command::new("launchctl")
            .args(["bootout", &service])
            .output();
        let _ = fs::remove_file(&plist_path);
        // Keep sing-box running detached in background so disabling boot autostart NEVER cuts off active Claude!
        if was_running {
            let _ = manager.start_or_reload(state);
        }
        return Ok(ActionFeedback {
            ok: true,
            message: "已关闭开机自启（当前 sing-box 仍在后台继续运行，未中断 Claude）".into(),
            detail: None,
        });
    }

    ensure_hub_dirs()?;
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
    let staged = hub_root()
        .join("sing-box")
        .join(format!("config.autostart.{}.json", uuid::Uuid::new_v4()));
    let cfg_bytes = serde_json::to_vec_pretty(&cfg_val).map_err(|e| e.to_string())?;
    atomic_write(&staged, &cfg_bytes, 0o600)?;
    let check_out = Command::new(&bin)
        .args(["check", "-c"])
        .arg(&staged)
        .output()
        .map_err(|e| {
            let _ = fs::remove_file(&staged);
            format!("校验 sing-box 配置失败: {e}")
        })?;
    if !check_out.status.success() {
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "sing-box 配置校验未通过: {}",
            String::from_utf8_lossy(&check_out.stderr).trim()
        ));
    }
    atomic_write(&cfg_path, &cfg_bytes, 0o600)?;
    let _ = fs::remove_file(&staged);

    let was_running = manager.status(state).running;
    // Hand off cleanly from any detached/in-app sing-box process to macOS launchd
    manager.stop()?;
    let _ = Command::new("launchctl")
        .args(["bootout", &service])
        .output();

    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建 LaunchAgents 目录失败: {e}"))?;
    }

    // Standard macOS user LaunchAgent with AssociatedBundleIdentifiers (shows cleanly as
    // "Claude Proxy Hub" in System Settings -> General -> Login Items & Extensions -> Allow in the Background),
    // RunAtLoad (boots immediately on macOS login), KeepAlive + ThrottleInterval (auto-revives on crash).
    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCH_AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>run</string>
    <string>-c</string>
    <string>{}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>3</integer>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProcessType</key>
  <string>Background</string>
  <key>AssociatedBundleIdentifiers</key>
  <array>
    <string>local.claude-proxy-hub.manager</string>
  </array>
</dict>
</plist>
"#,
        xml_escape(&bin.to_string_lossy()),
        xml_escape(&cfg_path.to_string_lossy())
    );

    // 0644 matches macOS LaunchAgent standard permissions so launchd & BTM can inspect cleanly
    atomic_write(&plist_path, plist_xml.as_bytes(), 0o644)?;
    let _ = Command::new("launchctl")
        .args(["enable", &service])
        .output();
    let boot = Command::new("launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist_path)
        .output()
        .map_err(|e| {
            if was_running {
                let _ = manager.start_or_reload(state);
            }
            format!("执行 launchctl bootstrap 失败: {e}")
        })?;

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
                    "已为你打开「系统设置 → 通用 → 登录项与扩展」：请在「允许在后台」中开启 Claude Proxy Hub（当前 sing-box 仍保持运行，开启后返回点「开启开机自启」即可完成托管）。".into(),
                ),
            });
        }
        let _ = fs::remove_file(&plist_path);
        if was_running {
            let _ = manager.start_or_reload(state);
        }
        return Err(format!("注册 LaunchAgent 失败: {stderr}"));
    }

    // Wait up to 3s for launchd-managed sing-box to come online
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if is_launch_agent_loaded() && manager.status(state).running {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
    }

    if is_launch_agent_disabled_by_system() || !is_launch_agent_loaded() {
        let _ = open_login_items_settings();
        return Ok(ActionFeedback {
            ok: false,
            message: "尚未获取到系统后台自启权限，请在刚打开的系统设置中开启".into(),
            detail: Some(
                "请在「通用 → 登录项与扩展 → 允许在后台」中开启 Claude Proxy Hub，开启后界面会自动检测并解锁。".into(),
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
            "重启 Mac 登录会自动启动 sing-box；现在你可以随时关闭或退出本软件，sing-box 会继续后台运行不中断 Claude。".into(),
        ),
    })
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
            detail: "代理引擎未运行，请在「账号与 IP」页点击启动引擎。".into(),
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

    for acc in state
        .accounts
        .iter()
        .filter(|a| a.kind == AccountKind::Official && a.node_id.is_some())
    {
        let port = acc.local_port.unwrap_or(0);
        if port == 0 || !is_port_listening(port) {
            checks.push(DiagnosticCheck {
                name: format!("账号 {} (127.0.0.1:{})", acc.name, port),
                status: CheckStatus::Missing,
                detail: "端口未监听，无法转发流量。".into(),
            });
            continue;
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
            checks.push(DiagnosticCheck {
                name: format!("账号 {} (127.0.0.1:{})", acc.name, port),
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
            });
        } else {
            checks.push(DiagnosticCheck {
                name: format!("账号 {} (127.0.0.1:{})", acc.name, port),
                status: CheckStatus::Missing,
                detail: p.error.unwrap_or_else(|| "出口探针未通过".into()),
            });
        }
    }

    let cli_link = home_dir().join(".local").join("bin").join("claude");
    let expected = shim_bin_path();
    if fs::read_link(&cli_link).ok().as_deref() == Some(expected.as_path()) {
        checks.push(DiagnosticCheck {
            name: "全局透明垫片 (~/.local/bin/claude)".into(),
            status: CheckStatus::Ok,
            detail: "已正确指向 Claude Proxy Hub 统一垫片。".into(),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "全局透明垫片 (~/.local/bin/claude)".into(),
            status: CheckStatus::Warning,
            detail: "尚未接管全局 claude 命令（当前仍可用 claude-<别名> 独立测试，确认无误后再启用）。".into(),
        });
    }

    let fw = inspect_firewall_live_status();
    if fw.extension_active && fw.lulu_disabled == Some(true) {
        checks.push(DiagnosticCheck {
            name: "LuLu 防火墙扩展与开关".into(),
            status: CheckStatus::Missing,
            detail: "⚠️ LuLu 网络扩展已安装但当前处于「已暂停 / Disabled」状态！请立即在顶部菜单栏重新开启 LuLu。".into(),
        });
    } else if fw.extension_active {
        let kind_label = if fw.extension_kind.as_deref() == Some("little_snitch") {
            "Little Snitch"
        } else {
            "LuLu"
        };
        checks.push(DiagnosticCheck {
            name: format!("{kind_label} 防火墙扩展"),
            status: CheckStatus::Ok,
            detail: format!("{kind_label} 系统网络扩展已激活且运行中。"),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "LuLu 防火墙扩展".into(),
            status: CheckStatus::Missing,
            detail: "未检测到 LuLu 网络扩展激活，请前往「环境引导」安装并授权！".into(),
        });
    }

    if fw.extension_kind.as_deref() == Some("little_snitch") && !fw.lulu_app_installed {
        checks.push(DiagnosticCheck {
            name: "防火墙防漏规则 (Little Snitch)".into(),
            status: CheckStatus::Warning,
            detail: "检测到 Little Snitch，请确认已手动配置禁止 claude 访问非 127.0.0.1 网络。".into(),
        });
    } else if fw.claude_public_blocked {
        let clash_desc = if fw.claude_clash_ports_blocked.is_empty() {
            "（旧版基础规则，建议可选升级新版规则以补充阻断 Clash 本地端口）".to_string()
        } else {
            format!(" · 已阻断本机代理端口 {}", fw.claude_clash_ports_blocked.join("/"))
        };
        let desktop_warn = fw.claude_desktop_installed && !fw.claude_desktop_blocked;
        checks.push(DiagnosticCheck {
            name: "LuLu 实时生效规则 (rules.plist)".into(),
            status: if desktop_warn {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            detail: format!(
                "已实测确认 LuLu 规则库生效：claude 公网 *:* 阻断 ✓{}{clash_desc}{}",
                if fw.claude_loopback_allowed { " · 127.0.0.1 放行 ✓" } else { "" },
                if desktop_warn { " ⚠️ 另检测到桌面版 Claude.app 尚未阻断！" } else { "" }
            ),
        });
    } else if fw.rules_template_generated {
        checks.push(DiagnosticCheck {
            name: "LuLu 实时生效规则 (rules.plist)".into(),
            status: CheckStatus::Missing,
            detail: "规则文件已生成，但实时读取 LuLu 规则库未检测到 claude 阻断规则！请立即在 LuLu Rules → Import 导入。".into(),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "LuLu 实时生效规则 (rules.plist)".into(),
            status: CheckStatus::Missing,
            detail: "实时读取 LuLu 规则库未发现 claude 阻断规则，请前往「环境引导」一键生成并导入。".into(),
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
    fn live_firewall_and_preflight_smoke() {
        let fw = inspect_firewall_live_status();
        // If LuLu rules.plist exists on this Mac, parser must succeed without panicking
        if Path::new("/Library/Objective-See/LuLu/rules.plist").is_file() {
            assert!(fw.lulu_rules_readable, "LuLu rules.plist should be readable");
        }
        let state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            nodes: Vec::new(),
            accounts: Vec::new(),
            checker_sites: default_checker_sites(),
            magpie_bindings: Vec::new(),
            magpie_auto_guard: false,
            magpie_signin_slot: None,
        };
        let report = run_preflight(&state);
        assert_eq!(report.items.len(), 11);
        // If live LuLu already blocks claude *:*, report must reflect lulu_rules_active = true
        if fw.claude_public_blocked {
            assert!(report.lulu_rules_active);
            let rule_item = report
                .items
                .iter()
                .find(|i| i.id == "lulu_rules")
                .expect("lulu_rules item");
            assert!(
                !matches!(rule_item.status, CheckStatus::Missing),
                "Existing LuLu claude block rule must never show Missing"
            );
        }
    }
}
