//! Built-in loopback split-traffic relay (`127.0.0.1:22089`).
//!
//! `sing-box` split inbounds (`in-split-antigravity`, `in-split-acc-*`, `in-split-shell`) already
//! intercept and isolate all protected traffic (Claude/Anthropic, Google/Antigravity, telemetry)
//! BEFORE forwarding everyday non-protected web traffic (`rst.jiangxi.gov.cn`, `github.com`,
//! `pypi.org`, etc.) to `via-clash`.
//!
//! This relay sits on loopback behind `via-clash` while keeping `sing-box`'s L4 kernel sandbox
//! 100% unchanged (still zero direct public internet access and zero `direct` outbound in
//! `sing-box`):
//! 1. **Defense-in-depth fail-closed guard**: independently rejects any Anthropic/Claude domain,
//!    Claude telemetry host, Anthropic IP CIDR, or private/loopback SSRF target (both pre-DNS and
//!    post-DNS resolution).
//! 2. **Persistent daemon lifecycle**: when background persistence (`singbox_autostart`) is on,
//!    runs as a headless `--split-relay` LaunchAgent (`local.claude-proxy-hub.split-relay`, with
//!    detached daemon fallback when Login Items blocks launchd) so `127.0.0.1:22089` stays alive
//!    across GUI quit, crash, Force Quit, atomic update, and macOS reboot — never stranding
//!    `sing-box` on a dead loopback port.
//! 3. **Smart Clash-first forwarding**: whenever a local Clash proxy (e.g. `127.0.0.1:7897`) is
//!    listening — even if macOS System Proxy and TUN mode are switched off for selective `proxy_on`
//!    workflows — forwards everyday traffic through it so GitHub / npm / PyPI stay reachable.
//! 4. **Seamless direct fallback + adaptive backoff**: when Clash is absent, closed, returns
//!    502/503/504/timeout, or replies with optimistic `200 Connection established` and then drops
//!    with 0 upstream bytes (real Clash/mihomo lazy-dial failure on a dead/expired node), replays
//!    the buffered idempotent initial flight (TLS ClientHello / safe HTTP GET/HEAD/OPTIONS)
//!    directly for non-protected public sites. When System Proxy & TUN are both off and Clash
//!    fails while direct succeeds, applies a short cooldown (cleared immediately if System Proxy
//!    or TUN is re-enabled) so requests don't stall on every call while automatically re-probing.

use std::fs::{self, OpenOptions};
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};

use crate::guard_spec::{
    APP_BUNDLE_ID, CLAUDE_REJECT_DOMAINS, CLAUDE_TELEMETRY_HOSTS, SPLIT_RELAY_LABEL,
    SPLIT_RELAY_PORT,
};
use crate::models::AppState;
use crate::parser::{is_anthropic_host, is_private_or_local_host};
use crate::storage::{
    atomic_write, ensure_hub_dirs, home_dir, hub_used_ports, load_state, split_relay_log_path,
    split_relay_state_path, state_path,
};
use crate::sys_fast::{self, FileStamp};
use crate::window_mgmt::resolve_macos_app_bundle_root;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONNECT_REPLAY_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_CONNS: usize = 512;
const CLASH_CACHE_TTL: Duration = Duration::from_secs(2);
const DAEMON_CACHE_TTL: Duration = Duration::from_secs(2);
const CLASH_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CLASH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const CLASH_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);
const CLASH_SOFT_OFF_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const CLASH_SOFT_OFF_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const CLASH_SOFT_OFF_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(6);
const CLASH_SOFT_OFF_BACKOFF_TTL: Duration = Duration::from_secs(30);
const CLASH_SOFT_OFF_FAIL_THRESHOLD: u32 = 2;
const DIRECT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

static ACTIVE_RELAY_PORT: AtomicU16 = AtomicU16::new(0);
static RELAY_IS_EXTERNAL_DAEMON: AtomicBool = AtomicBool::new(false);
static IN_PROCESS_STOP_TX: OnceLock<Mutex<Option<watch::Sender<bool>>>> = OnceLock::new();
static LIVE_CLASH_CACHE: OnceLock<Mutex<Option<(Instant, Option<ResolvedClash>)>>> = OnceLock::new();
static DAEMON_VERIFY_CACHE: OnceLock<Mutex<Option<(Instant, Option<DaemonStateRecord>)>>> =
    OnceLock::new();
static RELAY_LIFECYCLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedClash {
    port: u16,
    /// True when Clash Verge's System Proxy & TUN are both disabled, while its local port is still
    /// listening (e.g. developer `proxy_on` workflow or leftover expired airport).
    soft_disabled: bool,
}

#[derive(Debug, Default)]
struct ClashBackoff {
    consecutive_failures: u32,
    skip_until: Option<Instant>,
}

impl ClashBackoff {
    fn should_skip(&self, now: Instant) -> bool {
        self.skip_until.is_some_and(|until| now < until)
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.skip_until = None;
    }

    fn record_failure(&mut self, now: Instant, soft_disabled: bool, immediate_backoff: bool) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if soft_disabled
            && (immediate_backoff || self.consecutive_failures >= CLASH_SOFT_OFF_FAIL_THRESHOLD)
        {
            self.skip_until = Some(now + CLASH_SOFT_OFF_BACKOFF_TTL);
        }
    }
}

#[derive(Clone)]
struct RelayConfig {
    relay_port: u16,
    preferred_clash_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
    is_hub_port: Arc<dyn Fn(u16) -> bool + Send + Sync>,
    is_clash_soft_disabled: Arc<dyn Fn() -> bool + Send + Sync>,
    backoff: Arc<Mutex<ClashBackoff>>,
    allow_loopback_for_test: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonStateRecord {
    pub pid: u32,
    pub port: u16,
    pub exe: String,
    pub bin_id: String,
}

/// Parse standalone daemon CLI flags (`--split-relay [--port <n>]`).
/// Returns `None` for normal GUI launches, `Some(None)` for default port range, or `Some(Some(p))`.
pub fn parse_standalone_cli_args() -> Option<Option<u16>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    parse_standalone_args_from(args.iter().map(String::as_str))
}

fn parse_standalone_args_from<'a>(args: impl IntoIterator<Item = &'a str>) -> Option<Option<u16>> {
    let mut is_daemon = false;
    let mut port_override: Option<u16> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--split-relay" {
            is_daemon = true;
        } else if arg == "--port" {
            if let Some(val) = iter.next() {
                if let Ok(p) = val.parse::<u16>() {
                    if p != 0 {
                        port_override = Some(p);
                    }
                }
            }
        } else if let Some(rest) = arg.strip_prefix("--port=") {
            if let Ok(p) = rest.parse::<u16>() {
                if p != 0 {
                    port_override = Some(p);
                }
            }
        }
    }
    is_daemon.then_some(port_override)
}

fn xml_escape_plist(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn binary_identity(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(m) => format!("{}:{}:{}:{}", m.dev(), m.ino(), m.mtime(), m.len()),
        Err(_) => "unknown".to_string(),
    }
}

fn canonical_exe_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn format_daemon_state(rec: &DaemonStateRecord) -> String {
    format!(
        "pid={}\nport={}\nexe={}\nbin_id={}\n",
        rec.pid, rec.port, rec.exe, rec.bin_id
    )
}

fn parse_daemon_state(raw: &str) -> Option<DaemonStateRecord> {
    let mut pid: Option<u32> = None;
    let mut port: Option<u16> = None;
    let mut exe: Option<String> = None;
    let mut bin_id: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("pid=") {
            pid = v.trim().parse::<u32>().ok().filter(|&p| p != 0);
        } else if let Some(v) = trimmed.strip_prefix("port=") {
            port = v.trim().parse::<u16>().ok().filter(|&p| p != 0);
        } else if let Some(v) = trimmed.strip_prefix("exe=") {
            let s = v.trim();
            if !s.is_empty() {
                exe = Some(s.to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("bin_id=") {
            let s = v.trim();
            if !s.is_empty() {
                bin_id = Some(s.to_string());
            }
        }
    }
    Some(DaemonStateRecord {
        pid: pid?,
        port: port?,
        exe: exe.unwrap_or_default(),
        bin_id: bin_id.unwrap_or_default(),
    })
}

pub fn split_relay_plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{SPLIT_RELAY_LABEL}.plist"))
}

/// Build the user LaunchAgent plist running headless `claude-proxy-hub --split-relay`.
pub fn build_split_relay_plist_xml(exe: &Path, log_path: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{SPLIT_RELAY_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--split-relay</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>2</integer>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProcessType</key>
  <string>Background</string>
  <key>AssociatedBundleIdentifiers</key>
  <array>
    <string>{bundle_id}</string>
  </array>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        exe = xml_escape_plist(&exe.to_string_lossy()),
        bundle_id = xml_escape_plist(APP_BUNDLE_ID),
        log = xml_escape_plist(&log_path.to_string_lossy()),
    )
}

/// Whether `exe` is a stable macOS `.app` bundle binary suitable for registering a persistent
/// `LaunchAgent` (excludes mounted DMGs, App Translocation, temporary folders, Downloads/Desktop,
/// and Cargo `target/debug` / `target/release` build outputs).
fn is_persistent_launch_agent_exe(exe: &Path) -> bool {
    let Some(bundle_root) = resolve_macos_app_bundle_root(exe) else {
        return false;
    };
    if crate::updater::is_transient_app_location(&bundle_root) {
        return false;
    }
    let s = exe.to_string_lossy();
    let ephemeral_prefixes = [
        "/Volumes/",
        "/private/var/folders/",
        "/var/folders/",
        "/tmp/",
        "/private/tmp/",
    ];
    if ephemeral_prefixes.iter().any(|p| s.starts_with(p)) {
        return false;
    }
    if s.contains("/AppTranslocation/")
        || s.contains("/target/debug/")
        || s.contains("/target/release/")
    {
        return false;
    }
    true
}

fn is_isola_binary_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "claude-proxy-hub")
}

fn is_split_relay_process(pid: u32) -> bool {
    if pid == 0 || !sys_fast::pid_exists(pid) {
        return false;
    }
    let cmd_ok = sys_fast::pid_command_line(pid)
        .is_some_and(|cmd| cmd.split_whitespace().any(|a| a == "--split-relay"));
    if !cmd_ok {
        return false;
    }
    sys_fast::pid_exe_path(pid).is_some_and(|exe| is_isola_binary_path(&exe))
}

fn is_verified_split_relay_pid(pid: u32, port: u16) -> bool {
    if port == 0 || !is_split_relay_process(pid) {
        return false;
    }
    if !sys_fast::is_localhost_port_listening_fast(port) {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        sys_fast::pid_listens_on_tcp_port(pid, port)
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

fn find_all_split_relay_daemon_pids() -> Vec<u32> {
    let self_pid = std::process::id();
    let mut pids = Vec::new();
    for (pid, cmd) in sys_fast::process_snapshot_fresh() {
        if pid == 0 || pid == self_pid {
            continue;
        }
        if !cmd.split_whitespace().any(|a| a == "--split-relay") {
            continue;
        }
        if sys_fast::pid_exe_path(pid).is_some_and(|exe| is_isola_binary_path(&exe)) {
            pids.push(pid);
        }
    }
    pids
}

fn invalidate_daemon_verify_cache() {
    if let Some(lock) = DAEMON_VERIFY_CACHE.get() {
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
    }
}

/// Inspect and verify a live standalone `--split-relay` daemon (from `runtime/split-relay.state`,
/// falling back to process scan when `force_fresh` is true).
pub fn read_verified_daemon_state(force_fresh: bool) -> Option<DaemonStateRecord> {
    if cfg!(test) {
        return None;
    }
    let cache = DAEMON_VERIFY_CACHE.get_or_init(|| Mutex::new(None));
    if !force_fresh {
        if let Ok(g) = cache.lock() {
            if let Some((at, ref rec)) = *g {
                if at.elapsed() < DAEMON_CACHE_TTL {
                    return rec.clone();
                }
            }
        }
    }

    let mut found = fs::read_to_string(split_relay_state_path())
        .ok()
        .and_then(|raw| parse_daemon_state(&raw))
        .filter(|rec| is_verified_split_relay_pid(rec.pid, rec.port));

    if found.is_none() && force_fresh {
        for pid in find_all_split_relay_daemon_pids() {
            for port in SPLIT_RELAY_PORT..=(SPLIT_RELAY_PORT + 20) {
                if is_verified_split_relay_pid(pid, port) {
                    let exe = sys_fast::pid_exe_path(pid).unwrap_or_default();
                    let bin_id = binary_identity(&exe);
                    found = Some(DaemonStateRecord {
                        pid,
                        port,
                        exe: exe.to_string_lossy().to_string(),
                        bin_id,
                    });
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
    }

    if let Ok(mut g) = cache.lock() {
        *g = Some((Instant::now(), found.clone()));
    }
    found
}

/// True when `split_relay` is currently served by a separate persistent `--split-relay` process
/// (LaunchAgent or detached daemon) that survives GUI exit.
pub fn is_external_split_relay_daemon() -> bool {
    RELAY_IS_EXTERNAL_DAEMON.load(Ordering::Acquire)
}

/// Currently active loopback port of the built-in split relay, verified live so `sing-box`
/// never writes a dead loopback port into `config.json`.
pub fn active_split_relay_port() -> Option<u16> {
    let p = ACTIVE_RELAY_PORT.load(Ordering::Acquire);
    if cfg!(test) {
        return (p != 0).then_some(p);
    }
    if p != 0 && sys_fast::is_localhost_port_listening_fast(p) {
        return Some(p);
    }
    if let Some(daemon) = read_verified_daemon_state(false) {
        ACTIVE_RELAY_PORT.store(daemon.port, Ordering::Release);
        RELAY_IS_EXTERNAL_DAEMON.store(true, Ordering::Release);
        return Some(daemon.port);
    }
    if p != 0 {
        // Cached port stopped listening (e.g. external daemon died unexpectedly).
        ACTIVE_RELAY_PORT.store(0, Ordering::Release);
    }
    None
}

/// Stop the in-process split relay (if running) and immediately release its listening socket.
pub fn stop_in_process_split_relay() {
    if let Some(lock) = IN_PROCESS_STOP_TX.get() {
        if let Ok(mut guard) = lock.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
    }
    if !RELAY_IS_EXTERNAL_DAEMON.load(Ordering::Acquire) {
        let prev_port = ACTIVE_RELAY_PORT.swap(0, Ordering::AcqRel);
        if prev_port != 0 && !cfg!(test) {
            // Wait briefly for the async accept loop to drop the TcpListener so a LaunchAgent
            // or detached daemon spawned immediately afterward can reclaim the exact port.
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline
                && sys_fast::is_localhost_port_listening_fast(prev_port)
            {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }
}

/// Mark the in-process split relay inactive (used on explicit app exit when no persistent daemon
/// is active, before reverting `sing-box` to direct Clash).
pub fn clear_active_split_relay_port() {
    stop_in_process_split_relay();
    if !RELAY_IS_EXTERNAL_DAEMON.load(Ordering::Acquire) {
        ACTIVE_RELAY_PORT.store(0, Ordering::Release);
    }
}

/// Unload the `local.claude-proxy-hub.split-relay` LaunchAgent, remove its plist, and stop any
/// standalone `--split-relay` daemon processes.
pub fn uninstall_split_relay_agent() {
    let domain = format!("gui/{}", sys_fast::current_uid_str());
    let service = format!("{domain}/{SPLIT_RELAY_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &service])
        .output();
    sys_fast::invalidate_launchctl_cache();

    let plist_path = split_relay_plist_path();
    if plist_path.exists() {
        let _ = fs::remove_file(&plist_path);
    }

    let pids = find_all_split_relay_daemon_pids();
    if !pids.is_empty() {
        sys_fast::terminate_pids_gracefully(&pids, Duration::from_secs(1));
    }
    let _ = fs::remove_file(split_relay_state_path());

    if RELAY_IS_EXTERNAL_DAEMON.swap(false, Ordering::AcqRel) {
        ACTIVE_RELAY_PORT.store(0, Ordering::Release);
    }
    invalidate_daemon_verify_cache();
    sys_fast::invalidate_port_cache();
}

fn wait_for_daemon_ready(
    expected_bin_id: Option<&str>,
    previous_pid: Option<u32>,
    expected_pid: Option<u32>,
    max_wait: Duration,
) -> Option<DaemonStateRecord> {
    let deadline = Instant::now() + max_wait;
    let mut sleep_ms = 25u64;
    while Instant::now() < deadline {
        if let Some(rec) = read_verified_daemon_state(true) {
            let pid_ok = expected_pid.map_or(true, |p| rec.pid == p)
                && previous_pid.map_or(true, |old| rec.pid != old);
            let bin_ok = expected_bin_id.map_or(true, |b| rec.bin_id == b);
            if pid_ok && bin_ok {
                return Some(rec);
            }
        }
        std::thread::sleep(Duration::from_millis(sleep_ms));
        sleep_ms = (sleep_ms * 2).min(100);
    }
    // Accept any live verified daemon even if bin_id check raced with a fresh rebuild.
    read_verified_daemon_state(true).filter(|rec| previous_pid.map_or(true, |old| rec.pid != old))
}

/// Install or refresh the persistent `local.claude-proxy-hub.split-relay` LaunchAgent when running
/// from a stable `.app` bundle. Returns the live daemon port on success, or `None` if unavailable
/// (e.g. dev build or macOS Login Items disabled), allowing clean fallback to a detached daemon.
pub fn ensure_split_relay_launch_agent() -> Option<u16> {
    if cfg!(test) {
        return None;
    }
    let exe = std::env::current_exe().ok().map(|p| canonical_exe_path(&p))?;
    if !is_persistent_launch_agent_exe(&exe) {
        return None;
    }
    if ensure_hub_dirs().is_err() {
        return None;
    }

    let cur_bin_id = binary_identity(&exe);
    let plist_path = split_relay_plist_path();
    let log_path = split_relay_log_path();
    let desired_plist = build_split_relay_plist_xml(&exe, &log_path);
    let plist_matches = fs::read_to_string(&plist_path).ok().as_deref() == Some(desired_plist.as_str());
    let (la_loaded, la_pid) = sys_fast::launchctl_service_info(SPLIT_RELAY_LABEL, true);

    if la_loaded && plist_matches {
        if let Some(rec) = read_verified_daemon_state(true) {
            if rec.bin_id == cur_bin_id {
                ACTIVE_RELAY_PORT.store(rec.port, Ordering::Release);
                RELAY_IS_EXTERNAL_DAEMON.store(true, Ordering::Release);
                return Some(rec.port);
            }
        }
    }

    // Free port 22089 from any in-process relay or stray non-launchd detached daemon first.
    stop_in_process_split_relay();
    let stray_pids: Vec<u32> = find_all_split_relay_daemon_pids()
        .into_iter()
        .filter(|&pid| Some(pid) != la_pid)
        .collect();
    if !stray_pids.is_empty() {
        sys_fast::terminate_pids_gracefully(&stray_pids, Duration::from_secs(1));
    }

    if let Some(parent) = plist_path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return None;
        }
    }

    let uid = sys_fast::current_uid_str();
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{SPLIT_RELAY_LABEL}");

    if la_loaded && plist_matches {
        // Binary on disk changed (e.g. atomic app update): kickstart cleanly to pick up new code.
        let out = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &service])
            .output()
            .ok()?;
        sys_fast::invalidate_launchctl_cache();
        if !out.status.success() {
            return None;
        }
        if let Some(rec) = wait_for_daemon_ready(
            Some(&cur_bin_id),
            la_pid,
            None,
            Duration::from_millis(2000),
        ) {
            ACTIVE_RELAY_PORT.store(rec.port, Ordering::Release);
            RELAY_IS_EXTERNAL_DAEMON.store(true, Ordering::Release);
            return Some(rec.port);
        }
        return None;
    }

    if la_loaded {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &service])
            .output();
        sys_fast::invalidate_launchctl_cache();
        let deadline = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < deadline
            && sys_fast::launchctl_service_info(SPLIT_RELAY_LABEL, true).0
        {
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    if atomic_write(&plist_path, desired_plist.as_bytes(), 0o644).is_err() {
        return None;
    }
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &service])
        .output();
    let boot = Command::new("/bin/launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist_path)
        .output()
        .ok()?;
    sys_fast::invalidate_launchctl_cache();

    if !boot.status.success() && !sys_fast::launchctl_service_info(SPLIT_RELAY_LABEL, true).0 {
        let stderr = String::from_utf8_lossy(&boot.stderr);
        let btm_blocked = stderr.contains("125")
            || stderr.contains("126")
            || stderr.to_ascii_lowercase().contains("not permitted");
        if !btm_blocked {
            let _ = fs::remove_file(&plist_path);
        }
        return None;
    }

    if let Some(rec) = wait_for_daemon_ready(
        Some(&cur_bin_id),
        la_pid,
        None,
        Duration::from_millis(2000),
    ) {
        ACTIVE_RELAY_PORT.store(rec.port, Ordering::Release);
        RELAY_IS_EXTERNAL_DAEMON.store(true, Ordering::Release);
        return Some(rec.port);
    }
    None
}

fn spawn_detached_split_relay_daemon() -> Option<u16> {
    if cfg!(test) {
        return None;
    }
    let exe = std::env::current_exe().ok().map(|p| canonical_exe_path(&p))?;
    let cur_bin_id = binary_identity(&exe);

    if let Some(rec) = read_verified_daemon_state(true) {
        if rec.bin_id == cur_bin_id {
            ACTIVE_RELAY_PORT.store(rec.port, Ordering::Release);
            RELAY_IS_EXTERNAL_DAEMON.store(true, Ordering::Release);
            return Some(rec.port);
        }
    }

    stop_in_process_split_relay();
    let stale_pids = find_all_split_relay_daemon_pids();
    if !stale_pids.is_empty() {
        sys_fast::terminate_pids_gracefully(&stale_pids, Duration::from_secs(1));
    }

    let _ = ensure_hub_dirs();
    let stderr_io = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(split_relay_log_path())
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let child = Command::new(&exe)
        .arg("--split-relay")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_io)
        .process_group(0)
        .spawn()
        .ok()?;

    let child_pid = child.id();
    drop(child);

    if let Some(rec) = wait_for_daemon_ready(
        Some(&cur_bin_id),
        None,
        Some(child_pid),
        Duration::from_millis(2000),
    ) {
        ACTIVE_RELAY_PORT.store(rec.port, Ordering::Release);
        RELAY_IS_EXTERNAL_DAEMON.store(true, Ordering::Release);
        return Some(rec.port);
    }
    None
}

/// Ensure the persistent headless `--split-relay` daemon (LaunchAgent, falling back to detached
/// process) is running without requiring an `AppHandle`. Used by `set_autostart_launch_agent` and
/// engine reload paths when `singbox_autostart` is enabled.
pub fn ensure_split_relay_persistent() -> Option<u16> {
    let lock = RELAY_LIFECYCLE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    ensure_split_relay_launch_agent().or_else(spawn_detached_split_relay_daemon)
}

/// Start the in-process split relay backed by a `FileStamp`-cached `state.json` reader (used when
/// switching from persistent LaunchAgent back to in-process mode without an `AppHandle`).
pub fn start_split_relay_from_state_file() -> Option<u16> {
    let state_cache: Arc<Mutex<Option<(Option<FileStamp>, AppState)>>> =
        Arc::new(Mutex::new(None));
    let load_cached = move || -> AppState {
        let sp = state_path();
        let stamp = sys_fast::file_stamp(&sp);
        if let Ok(mut g) = state_cache.lock() {
            if let Some((cached_stamp, ref st)) = *g {
                if cached_stamp == stamp {
                    return st.clone();
                }
            }
            let fresh = load_state().unwrap_or_else(|_| crate::storage::default_state());
            *g = Some((stamp, fresh.clone()));
            return fresh;
        }
        load_state().unwrap_or_else(|_| crate::storage::default_state())
    };
    let load_pref = load_cached.clone();
    let load_hub = load_cached;
    start_split_relay(
        Arc::new(move || {
            let st = load_pref();
            Some(crate::singbox::normal_clash_port(&st))
        }),
        Arc::new(move |p| {
            let st = load_hub();
            hub_used_ports(&st).contains(&p)
        }),
    )
}

/// Ensure the built-in split relay matches `state.persistence.singbox_autostart`:
/// - When `singbox_autostart` is enabled: runs a persistent headless `--split-relay` LaunchAgent
///   (falling back to a detached daemon if LaunchAgent is unavailable/blocked, and in-process only
///   as a last resort), so `127.0.0.1:22089` survives GUI exit, crash, update, and macOS reboot.
/// - When `singbox_autostart` is disabled: removes any persistent daemon/LaunchAgent and runs
///   in-process so both `sing-box` and the relay stop cleanly when the GUI exits.
pub fn ensure_split_relay_for_state(
    state: &AppState,
    preferred_clash_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
    is_hub_port: Arc<dyn Fn(u16) -> bool + Send + Sync>,
) -> Option<u16> {
    let lock = RELAY_LIFECYCLE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

    if state.persistence.singbox_autostart {
        if let Some(port) = ensure_split_relay_launch_agent() {
            return Some(port);
        }
        if let Some(port) = spawn_detached_split_relay_daemon() {
            return Some(port);
        }
        // Ultimate fallback if spawning self failed unexpectedly.
        RELAY_IS_EXTERNAL_DAEMON.store(false, Ordering::Release);
        start_split_relay_unlocked(preferred_clash_port, is_hub_port)
    } else {
        uninstall_split_relay_agent();
        RELAY_IS_EXTERNAL_DAEMON.store(false, Ordering::Release);
        start_split_relay_unlocked(preferred_clash_port, is_hub_port)
    }
}

pub fn invalidate_live_clash_cache() {
    if let Some(lock) = LIVE_CLASH_CACHE.get() {
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
    }
}

fn domain_matches_list(host: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// Defense-in-depth check on the requested host BEFORE dialing Clash or direct.
pub fn is_blocked_split_host(host: &str, allow_loopback_for_test: bool) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if is_anthropic_host(&h)
        || domain_matches_list(&h, CLAUDE_REJECT_DOMAINS)
        || domain_matches_list(&h, CLAUDE_TELEMETRY_HOSTS)
    {
        return true;
    }
    if !allow_loopback_for_test && is_private_or_local_host(&h) {
        return true;
    }
    false
}

/// Post-DNS IP check so a CNAME or `/etc/hosts` trick can never direct-connect to Anthropic or
/// private/loopback endpoints.
pub fn is_blocked_resolved_ip(ip: IpAddr, allow_loopback_for_test: bool) -> bool {
    let s = ip.to_string();
    if is_anthropic_host(&s) {
        return true;
    }
    if allow_loopback_for_test && ip.is_loopback() {
        return false;
    }
    is_private_or_local_host(&s)
}

async fn resolve_live_clash(cfg: &RelayConfig) -> Option<ResolvedClash> {
    let resolved = if cfg.allow_loopback_for_test {
        let port = (cfg.preferred_clash_port)()
            .filter(|&p| p != 0 && p != cfg.relay_port && !(cfg.is_hub_port)(p))?;
        Some(ResolvedClash {
            port,
            soft_disabled: (cfg.is_clash_soft_disabled)(),
        })
    } else {
        let lock = LIVE_CLASH_CACHE.get_or_init(|| Mutex::new(None));
        let cached = lock.lock().ok().and_then(|g| {
            g.and_then(|(at, res)| (at.elapsed() < CLASH_CACHE_TTL).then_some(res))
        });
        if let Some(res) = cached {
            res
        } else {
            let cfg_bg = cfg.clone();
            let detected = tokio::task::spawn_blocking(move || {
                // Always use a live listening Clash port (e.g. :7897) even if macOS System Proxy &
                // TUN are both switched off: many users keep Clash open for selective proxy
                // (`proxy_on` / Isola). `soft_disabled` only tunes timeouts and enables failure
                // backoff if Clash's airport is dead.
                let valid_upstream =
                    |p: u16| p != 0 && p != cfg_bg.relay_port && !(cfg_bg.is_hub_port)(p);
                let port = (cfg_bg.preferred_clash_port)()
                    .filter(|&p| valid_upstream(p) && crate::storage::is_port_listening(p))
                    .or_else(|| {
                        crate::installer::detect_clash_local().filter(|&p| valid_upstream(p))
                    })?;
                Some(ResolvedClash {
                    port,
                    soft_disabled: (cfg_bg.is_clash_soft_disabled)(),
                })
            })
            .await
            .ok()
            .flatten();
            if let Ok(mut g) = lock.lock() {
                *g = Some((Instant::now(), detected));
            }
            detected
        }
    }?;

    if resolved.soft_disabled {
        if let Ok(b) = cfg.backoff.lock() {
            if b.should_skip(Instant::now()) {
                return None;
            }
        }
    } else if let Ok(mut b) = cfg.backoff.lock() {
        // User re-enabled System Proxy or TUN in Clash Verge -> clear soft-off backoff immediately.
        if b.skip_until.is_some() {
            b.record_success();
        }
    }

    Some(resolved)
}

fn bind_relay_listener(port_override: Option<u16>) -> Option<(StdTcpListener, u16)> {
    if let Some(p) = port_override {
        if let Ok(listener) = StdTcpListener::bind(("127.0.0.1", p)) {
            if listener.set_nonblocking(true).is_ok() {
                return Some((listener, p));
            }
        }
        return None;
    }
    for port in SPLIT_RELAY_PORT..=(SPLIT_RELAY_PORT + 20) {
        if let Ok(listener) = StdTcpListener::bind(("127.0.0.1", port)) {
            if listener.set_nonblocking(true).is_ok() {
                return Some((listener, port));
            }
        }
    }
    None
}

/// Start the loopback split relay synchronously in-process on `127.0.0.1:22089` (or first free
/// port in `22089..=22109`), recording `active_split_relay_port()` BEFORE returning so `sing-box`
/// config generation immediately sees the live port.
pub fn start_split_relay(
    preferred_clash_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
    is_hub_port: Arc<dyn Fn(u16) -> bool + Send + Sync>,
) -> Option<u16> {
    let lock = RELAY_LIFECYCLE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    start_split_relay_unlocked(preferred_clash_port, is_hub_port)
}

fn start_split_relay_unlocked(
    preferred_clash_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
    is_hub_port: Arc<dyn Fn(u16) -> bool + Send + Sync>,
) -> Option<u16> {
    if !RELAY_IS_EXTERNAL_DAEMON.load(Ordering::Acquire) {
        if let Some(existing) = active_split_relay_port() {
            return Some(existing);
        }
    }
    let (std_listener, port) = bind_relay_listener(None)?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let slot = IN_PROCESS_STOP_TX.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = slot.lock() {
        if let Some(old_tx) = g.replace(stop_tx) {
            let _ = old_tx.send(true);
        }
    }
    RELAY_IS_EXTERNAL_DAEMON.store(false, Ordering::Release);
    ACTIVE_RELAY_PORT.store(port, Ordering::Release);

    let cfg = RelayConfig {
        relay_port: port,
        preferred_clash_port,
        is_hub_port,
        is_clash_soft_disabled: Arc::new(crate::antigravity::is_clash_verge_disabled_by_user),
        backoff: Arc::new(Mutex::new(ClashBackoff::default())),
        allow_loopback_for_test: false,
    };

    tauri::async_runtime::spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            if !RELAY_IS_EXTERNAL_DAEMON.load(Ordering::Acquire) {
                ACTIVE_RELAY_PORT.store(0, Ordering::Release);
            }
            return;
        };
        serve_listener(listener, cfg, stop_rx).await;
    });

    Some(port)
}

/// Entrypoint for headless `claude-proxy-hub --split-relay [--port <n>]` background daemon.
/// Runs pure Tokio without touching Tauri / AppKit / WebKit (no Dock icon, minimal memory).
pub fn run_standalone_daemon(port_override: Option<u16>) {
    let _ = ensure_hub_dirs();
    let Some((std_listener, port)) = bind_relay_listener(port_override) else {
        eprintln!(
            "[Isola split-relay] failed to bind 127.0.0.1:{}",
            port_override.unwrap_or(SPLIT_RELAY_PORT)
        );
        std::process::exit(1);
    };

    ACTIVE_RELAY_PORT.store(port, Ordering::Release);
    let exe_path = std::env::current_exe()
        .ok()
        .map(|p| canonical_exe_path(&p))
        .unwrap_or_default();
    let self_pid = std::process::id();
    let rec = DaemonStateRecord {
        pid: self_pid,
        port,
        exe: exe_path.to_string_lossy().to_string(),
        bin_id: binary_identity(&exe_path),
    };
    let state_file = split_relay_state_path();
    let _ = atomic_write(&state_file, format_daemon_state(&rec).as_bytes(), 0o600);

    // FileStamp-cached state.json loader so port/node updates take effect without disk thrash.
    let state_cache: Arc<Mutex<Option<(Option<FileStamp>, AppState)>>> =
        Arc::new(Mutex::new(None));
    let load_cached_state = move || -> AppState {
        let sp = state_path();
        let stamp = sys_fast::file_stamp(&sp);
        if let Ok(mut g) = state_cache.lock() {
            if let Some((cached_stamp, ref st)) = *g {
                if cached_stamp == stamp {
                    return st.clone();
                }
            }
            let fresh = load_state().unwrap_or_else(|_| crate::storage::default_state());
            *g = Some((stamp, fresh.clone()));
            return fresh;
        }
        load_state().unwrap_or_else(|_| crate::storage::default_state())
    };
    let load_for_pref = load_cached_state.clone();
    let load_for_hub = load_cached_state;

    let cfg = RelayConfig {
        relay_port: port,
        preferred_clash_port: Arc::new(move || {
            let st = load_for_pref();
            Some(crate::singbox::normal_clash_port(&st))
        }),
        is_hub_port: Arc::new(move |p| {
            let st = load_for_hub();
            hub_used_ports(&st).contains(&p)
        }),
        is_clash_soft_disabled: Arc::new(crate::antigravity::is_clash_verge_disabled_by_user),
        backoff: Arc::new(Mutex::new(ClashBackoff::default())),
        allow_loopback_for_test: false,
    };

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        eprintln!("[Isola split-relay] failed to create tokio runtime");
        std::process::exit(1);
    };

    rt.block_on(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        let (stop_tx, stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sigint = signal(SignalKind::interrupt()).ok();
                tokio::select! {
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                    _ = async {
                        if let Some(ref mut s) = sigint {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            let _ = stop_tx.send(true);
        });

        serve_listener(listener, cfg, stop_rx).await;
    });

    // Clean up state file only if it still points to this daemon PID.
    if let Ok(raw) = fs::read_to_string(&state_file) {
        if parse_daemon_state(&raw).is_some_and(|r| r.pid == self_pid) {
            let _ = fs::remove_file(&state_file);
        }
    }
}

async fn serve_listener(
    listener: TcpListener,
    cfg: RelayConfig,
    mut stop_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let accept_res = tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let Ok((stream, _peer)) = accept_res else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let cfg_clone = cfg.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = stream.set_nodelay(true);
            let _ = handle_client(stream, cfg_clone).await;
        });
    }
}

/// Read HTTP request/response head up to `\r\n\r\n`, returning `(head_bytes, leftover_bytes)`.
async fn read_http_head(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let n = tokio::time::timeout(remaining, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let end = pos + 4;
            let leftover = buf.split_off(end);
            return Some((buf, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_connect_host_port(authority: &str) -> Option<(String, u16)> {
    let s = authority.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, after) = rest.split_once("]:")?;
        let port = after.parse::<u16>().ok()?;
        if ip.is_empty() || port == 0 {
            return None;
        }
        return Some((ip.to_string(), port));
    }
    let (host, port_str) = s.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let line = std::str::from_utf8(&head[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let _proto = parts.next()?;
    parts.next()?.parse::<u16>().ok()
}

fn is_plain_http_retry_safe(method: &str, head_str: &str, leftover_len: usize) -> bool {
    if !matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    ) {
        return false;
    }
    for line in head_str.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("transfer-encoding:") {
            if val.contains("chunked") {
                return false;
            }
        } else if let Some(val) = lower.strip_prefix("content-length:") {
            if let Ok(len) = val.trim().parse::<usize>() {
                if len > leftover_len {
                    return false;
                }
            }
        }
    }
    true
}

async fn write_simple_http_error(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn connect_direct_verified(
    host: &str,
    port: u16,
    allow_loopback_for_test: bool,
) -> Result<TcpStream, u16> {
    let lookup = tokio::time::timeout(
        DIRECT_DNS_TIMEOUT,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| 504u16)?
    .map_err(|_| 502u16)?;

    let mut addrs: Vec<SocketAddr> = Vec::new();
    let mut saw_anthropic = false;
    for addr in lookup {
        if is_anthropic_host(&addr.ip().to_string()) {
            saw_anthropic = true;
            continue;
        }
        if is_blocked_resolved_ip(addr.ip(), allow_loopback_for_test) {
            continue;
        }
        addrs.push(addr);
    }
    if saw_anthropic {
        return Err(403);
    }
    if addrs.is_empty() {
        return Err(403);
    }
    // Prefer IPv4 first to avoid slow IPv6 blackholes on consumer networks.
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

    let mut last_err = 502u16;
    for addr in addrs.into_iter().take(4) {
        match tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(_)) => last_err = 502,
            Err(_) => last_err = 504,
        }
    }
    Err(last_err)
}

async fn handle_client(mut client: TcpStream, cfg: RelayConfig) -> Result<(), ()> {
    let Some((head, leftover)) = read_http_head(&mut client).await else {
        return Ok(());
    };
    let head_str = match std::str::from_utf8(&head) {
        Ok(s) => s,
        Err(_) => {
            write_simple_http_error(&mut client, "400 Bad Request", "Bad Request").await;
            return Ok(());
        }
    };
    let first_line = head_str.lines().next().unwrap_or("").trim();
    let mut parts = first_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        write_simple_http_error(&mut client, "400 Bad Request", "Bad Request").await;
        return Ok(());
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, &cfg, target, &head, &leftover).await
    } else {
        handle_plain_http(client, &cfg, method, target, head_str, &head, &leftover).await
    }
}

fn record_clash_success(cfg: &RelayConfig) {
    if let Ok(mut b) = cfg.backoff.lock() {
        b.record_success();
    }
}

fn record_clash_failure(cfg: &RelayConfig, soft_disabled: bool, immediate_backoff: bool) {
    if let Ok(mut b) = cfg.backoff.lock() {
        b.record_failure(Instant::now(), soft_disabled, immediate_backoff);
    }
}

/// Whether initial client bytes buffered after Clash's optimistic `200 Connection Established`
/// can be safely replayed onto a fresh direct TCP connection if Clash drops with 0 upstream bytes.
fn is_replayable_connect_initial_flight(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    // TLS Handshake ClientHello (ContentType=0x16, LegacyVersion=0x03 0x00..=0x04,
    // HandshakeType=0x01). Strictly read-only/idempotent; no encrypted HTTP request has been sent.
    if buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 && buf[5] == 0x01 {
        return true;
    }
    // Plain HTTP tunneled over CONNECT (e.g. sing-box's `http` outbound tunnels port-80 HTTP
    // through CONNECT). Replay only strictly idempotent methods with complete buffered bodies.
    if let Some(pos) = find_header_end(buf) {
        if let Ok(head_str) = std::str::from_utf8(&buf[..pos + 4]) {
            let method = head_str
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("");
            let leftover_len = buf.len().saturating_sub(pos + 4);
            return is_plain_http_retry_safe(method, head_str, leftover_len);
        }
    }
    false
}

enum FirstByteOutcome {
    UpstreamLive,
    ClientClosed,
    UpstreamFailedBeforeFirstByte,
}

/// Bridge an already-accepted (`200 Connection Established`) Clash CONNECT tunnel while guarding
/// against Clash/mihomo's lazy-dial behavior: mihomo replies `200` immediately before dialing the
/// upstream proxy node, then drops with 0 bytes (EOF) after ~5s if the node/subscription is dead.
///
/// Until Clash returns at least 1 byte from the remote server, we keep a bounded copy of the
/// client's initial flight (e.g. TLS ClientHello or safe HTTP GET/HEAD/OPTIONS). If Clash drops
/// or times out with 0 bytes, we transparently reconnect directly, replay the initial flight, and
/// record the Clash failure so dead soft-disabled Clash enters cooldown instead of stalling every
/// subsequent request.
async fn relay_optimistic_connect_tunnel(
    mut client: TcpStream,
    mut upstream: TcpStream,
    cfg: &RelayConfig,
    host: &str,
    port: u16,
    soft_disabled: bool,
    leftover: &[u8],
) -> Result<(), ()> {
    let first_byte_timeout = if soft_disabled {
        CLASH_SOFT_OFF_FIRST_BYTE_TIMEOUT
    } else {
        CLASH_FIRST_BYTE_TIMEOUT
    };

    let mut replay_buf: Vec<u8> = Vec::new();
    let mut replayable = true;
    let mut saw_client_data = false;
    let mut client_eof = false;
    let mut first_byte_deadline: Option<tokio::time::Instant> = None;
    let mut preset_outcome: Option<FirstByteOutcome> = None;

    if !leftover.is_empty() {
        saw_client_data = true;
        first_byte_deadline = Some(tokio::time::Instant::now() + first_byte_timeout);
        if leftover.len() <= MAX_CONNECT_REPLAY_BYTES {
            replay_buf.extend_from_slice(leftover);
        } else {
            replayable = false;
        }
        if upstream.write_all(leftover).await.is_err() {
            preset_outcome = Some(FirstByteOutcome::UpstreamFailedBeforeFirstByte);
        }
    }

    let outcome = if let Some(o) = preset_outcome {
        o
    } else {
        let mut up_buf = [0u8; 4096];
        let mut cli_buf = [0u8; 4096];
        loop {
            tokio::select! {
                biased;
                res = upstream.read(&mut up_buf) => {
                    match res {
                        Ok(n) if n > 0 => {
                            record_clash_success(cfg);
                            if client.write_all(&up_buf[..n]).await.is_err() {
                                break FirstByteOutcome::ClientClosed;
                            }
                            break FirstByteOutcome::UpstreamLive;
                        }
                        _ => break FirstByteOutcome::UpstreamFailedBeforeFirstByte,
                    }
                }
                _ = async {
                    match first_byte_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    break FirstByteOutcome::UpstreamFailedBeforeFirstByte;
                }
                res = client.read(&mut cli_buf), if !client_eof => {
                    match res {
                        Ok(0) => {
                            client_eof = true;
                            if !saw_client_data {
                                break FirstByteOutcome::ClientClosed;
                            }
                            let _ = upstream.shutdown().await;
                        }
                        Err(_) => break FirstByteOutcome::ClientClosed,
                        Ok(n) => {
                            if !saw_client_data {
                                saw_client_data = true;
                                first_byte_deadline =
                                    Some(tokio::time::Instant::now() + first_byte_timeout);
                            }
                            if replayable {
                                if replay_buf.len() + n <= MAX_CONNECT_REPLAY_BYTES {
                                    replay_buf.extend_from_slice(&cli_buf[..n]);
                                } else {
                                    replayable = false;
                                    replay_buf.clear();
                                }
                            }
                            if upstream.write_all(&cli_buf[..n]).await.is_err() {
                                break FirstByteOutcome::UpstreamFailedBeforeFirstByte;
                            }
                        }
                    }
                }
            }
        }
    };

    match outcome {
        FirstByteOutcome::UpstreamLive => {
            drop(replay_buf);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }
        FirstByteOutcome::ClientClosed => {
            return Ok(());
        }
        FirstByteOutcome::UpstreamFailedBeforeFirstByte => {
            drop(upstream);
        }
    }

    if !replayable || !is_replayable_connect_initial_flight(&replay_buf) {
        record_clash_failure(cfg, soft_disabled, false);
        let _ = client.shutdown().await;
        return Ok(());
    }

    let Ok(mut direct) = connect_direct_verified(host, port, cfg.allow_loopback_for_test).await
    else {
        record_clash_failure(cfg, soft_disabled, false);
        let _ = client.shutdown().await;
        return Ok(());
    };

    if !replay_buf.is_empty() && direct.write_all(&replay_buf).await.is_err() {
        record_clash_failure(cfg, soft_disabled, false);
        let _ = client.shutdown().await;
        return Ok(());
    }
    if client_eof {
        let _ = direct.shutdown().await;
    }

    if replay_buf.is_empty() {
        record_clash_failure(cfg, soft_disabled, false);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut direct).await;
        return Ok(());
    }

    // Confirm the direct fallback actually returns application bytes (e.g. TLS ServerHello) so we
    // only trip immediate soft-off backoff when Clash is demonstrably broken on a directly
    // reachable host (never when direct itself is blocked/reset).
    let mut dir_buf = [0u8; 4096];
    let mut cli_buf = [0u8; 4096];
    let direct_deadline = tokio::time::Instant::now() + DIRECT_CONNECT_TIMEOUT;
    let direct_live = loop {
        tokio::select! {
            biased;
            res = direct.read(&mut dir_buf) => {
                match res {
                    Ok(n) if n > 0 => {
                        if client.write_all(&dir_buf[..n]).await.is_err() {
                            record_clash_failure(cfg, soft_disabled, true);
                            return Ok(());
                        }
                        break true;
                    }
                    _ => break false,
                }
            }
            _ = tokio::time::sleep_until(direct_deadline) => {
                break false;
            }
            res = client.read(&mut cli_buf), if !client_eof => {
                match res {
                    Ok(0) => {
                        client_eof = true;
                        let _ = direct.shutdown().await;
                    }
                    Err(_) => {
                        record_clash_failure(cfg, soft_disabled, false);
                        return Ok(());
                    }
                    Ok(n) => {
                        if direct.write_all(&cli_buf[..n]).await.is_err() {
                            break false;
                        }
                    }
                }
            }
        }
    };

    drop(replay_buf);
    if direct_live {
        // Clash dropped with 0 bytes while direct succeeded -> immediately enter soft-off cooldown
        // so subsequent requests don't stall on the dead Clash node for 5s each.
        record_clash_failure(cfg, soft_disabled, true);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut direct).await;
    } else {
        record_clash_failure(cfg, soft_disabled, false);
        let _ = client.shutdown().await;
    }
    Ok(())
}

async fn handle_connect(
    mut client: TcpStream,
    cfg: &RelayConfig,
    target: &str,
    raw_head: &[u8],
    leftover: &[u8],
) -> Result<(), ()> {
    let Some((host, port)) = parse_connect_host_port(target) else {
        write_simple_http_error(&mut client, "400 Bad Request", "Invalid CONNECT target").await;
        return Ok(());
    };
    if is_blocked_split_host(&host, cfg.allow_loopback_for_test) {
        write_simple_http_error(&mut client, "403 Forbidden", "Blocked by Isola fail-closed policy")
            .await;
        return Ok(());
    }

    // 1. Try local Clash first if listening (even when System Proxy / TUN are switched off).
    if let Some(clash) = resolve_live_clash(cfg).await {
        let clash_addr: SocketAddr = ([127, 0, 0, 1], clash.port).into();
        let connect_timeout = if clash.soft_disabled {
            CLASH_SOFT_OFF_CONNECT_TIMEOUT
        } else {
            CLASH_CONNECT_TIMEOUT
        };
        let handshake_timeout = if clash.soft_disabled {
            CLASH_SOFT_OFF_HANDSHAKE_TIMEOUT
        } else {
            CLASH_HANDSHAKE_TIMEOUT
        };
        match tokio::time::timeout(connect_timeout, TcpStream::connect(clash_addr)).await {
            Ok(Ok(mut upstream)) => {
                let _ = upstream.set_nodelay(true);
                if upstream.write_all(raw_head).await.is_ok() {
                    if let Ok(Some((resp_head, resp_extra))) =
                        tokio::time::timeout(handshake_timeout, read_http_head(&mut upstream)).await
                    {
                        match parse_http_status_code(&resp_head) {
                            Some(200..=299) => {
                                if client.write_all(&resp_head).await.is_err() {
                                    return Ok(());
                                }
                                if !resp_extra.is_empty() {
                                    record_clash_success(cfg);
                                    if client.write_all(&resp_extra).await.is_err() {
                                        return Ok(());
                                    }
                                    if !leftover.is_empty()
                                        && upstream.write_all(leftover).await.is_err()
                                    {
                                        return Ok(());
                                    }
                                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream)
                                        .await;
                                    return Ok(());
                                }
                                return relay_optimistic_connect_tunnel(
                                    client,
                                    upstream,
                                    cfg,
                                    &host,
                                    port,
                                    clash.soft_disabled,
                                    leftover,
                                )
                                .await;
                            }
                            Some(403 | 407) => {
                                // Respect explicit Clash REJECT / auth challenge.
                                record_clash_success(cfg);
                                let _ = client.write_all(&resp_head).await;
                                if !resp_extra.is_empty() {
                                    let _ = client.write_all(&resp_extra).await;
                                }
                                let _ = client.shutdown().await;
                                return Ok(());
                            }
                            _ => {
                                // Clash returned 502/503/504 or malformed reply -> fall back to direct!
                                record_clash_failure(cfg, clash.soft_disabled, false);
                            }
                        }
                    } else {
                        record_clash_failure(cfg, clash.soft_disabled, false);
                    }
                } else {
                    record_clash_failure(cfg, clash.soft_disabled, true);
                }
            }
            _ => {
                invalidate_live_clash_cache();
                record_clash_failure(cfg, clash.soft_disabled, true);
            }
        }
    }

    // 2. Direct fallback for everyday non-protected public destinations.
    match connect_direct_verified(&host, port, cfg.allow_loopback_for_test).await {
        Ok(mut upstream) => {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return Ok(());
            }
            if !leftover.is_empty() && upstream.write_all(leftover).await.is_err() {
                return Ok(());
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(403) => {
            write_simple_http_error(
                &mut client,
                "403 Forbidden",
                "Blocked by Isola fail-closed policy",
            )
            .await;
        }
        Err(504) => {
            write_simple_http_error(&mut client, "504 Gateway Timeout", "Gateway Timeout").await;
        }
        Err(_) => {
            write_simple_http_error(&mut client, "502 Bad Gateway", "Bad Gateway").await;
        }
    }
    Ok(())
}

async fn handle_plain_http(
    mut client: TcpStream,
    cfg: &RelayConfig,
    method: &str,
    target: &str,
    head_str: &str,
    raw_head: &[u8],
    leftover: &[u8],
) -> Result<(), ()> {
    let parsed = match url::Url::parse(target) {
        Ok(u) if u.scheme() == "http" => u,
        _ => {
            write_simple_http_error(&mut client, "400 Bad Request", "Expected absolute HTTP URL")
                .await;
            return Ok(());
        }
    };
    let Some(host) = parsed.host_str().map(str::to_string) else {
        write_simple_http_error(&mut client, "400 Bad Request", "Missing Host").await;
        return Ok(());
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    if is_blocked_split_host(&host, cfg.allow_loopback_for_test) {
        write_simple_http_error(&mut client, "403 Forbidden", "Blocked by Isola fail-closed policy")
            .await;
        return Ok(());
    }

    // 1. Try local Clash first if listening.
    if let Some(clash) = resolve_live_clash(cfg).await {
        let clash_addr: SocketAddr = ([127, 0, 0, 1], clash.port).into();
        let connect_timeout = if clash.soft_disabled {
            CLASH_SOFT_OFF_CONNECT_TIMEOUT
        } else {
            CLASH_CONNECT_TIMEOUT
        };
        let handshake_timeout = if clash.soft_disabled {
            CLASH_SOFT_OFF_HANDSHAKE_TIMEOUT
        } else {
            CLASH_HANDSHAKE_TIMEOUT
        };
        let retry_safe = is_plain_http_retry_safe(method, head_str, leftover.len());
        match tokio::time::timeout(connect_timeout, TcpStream::connect(clash_addr)).await {
            Ok(Ok(mut upstream)) => {
                let _ = upstream.set_nodelay(true);
                if upstream.write_all(raw_head).await.is_ok()
                    && (leftover.is_empty() || upstream.write_all(leftover).await.is_ok())
                {
                    if retry_safe {
                        if let Ok(Some((resp_head, resp_extra))) =
                            tokio::time::timeout(handshake_timeout, read_http_head(&mut upstream))
                                .await
                        {
                            match parse_http_status_code(&resp_head) {
                                Some(502 | 503 | 504) | None => {
                                    record_clash_failure(cfg, clash.soft_disabled, false);
                                }
                                Some(_) => {
                                    record_clash_success(cfg);
                                    if client.write_all(&resp_head).await.is_err() {
                                        return Ok(());
                                    }
                                    if !resp_extra.is_empty()
                                        && client.write_all(&resp_extra).await.is_err()
                                    {
                                        return Ok(());
                                    }
                                    let _ =
                                        tokio::io::copy_bidirectional(&mut client, &mut upstream)
                                            .await;
                                    return Ok(());
                                }
                            }
                        } else {
                            record_clash_failure(cfg, clash.soft_disabled, false);
                        }
                    } else {
                        record_clash_success(cfg);
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        return Ok(());
                    }
                } else {
                    record_clash_failure(cfg, clash.soft_disabled, true);
                }
            }
            _ => {
                invalidate_live_clash_cache();
                record_clash_failure(cfg, clash.soft_disabled, true);
            }
        }
    }

    // 2. Direct HTTP forward fallback.
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut rewritten = format!("{method} {path_and_query} HTTP/1.1\r\n");
    let mut has_host = false;
    for line in head_str.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:")
            || lower.starts_with("proxy-authorization:")
            || lower.starts_with("connection:")
        {
            continue;
        }
        if lower.starts_with("host:") {
            has_host = true;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    if !has_host {
        let host_fmt = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        if port == 80 {
            rewritten.push_str(&format!("Host: {host_fmt}\r\n"));
        } else {
            rewritten.push_str(&format!("Host: {host_fmt}:{port}\r\n"));
        }
    }
    rewritten.push_str("Connection: close\r\n\r\n");

    match connect_direct_verified(&host, port, cfg.allow_loopback_for_test).await {
        Ok(mut upstream) => {
            if upstream.write_all(rewritten.as_bytes()).await.is_err() {
                return Ok(());
            }
            if !leftover.is_empty() && upstream.write_all(leftover).await.is_err() {
                return Ok(());
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(403) => {
            write_simple_http_error(
                &mut client,
                "403 Forbidden",
                "Blocked by Isola fail-closed policy",
            )
            .await;
        }
        Err(504) => {
            write_simple_http_error(&mut client, "504 Gateway Timeout", "Gateway Timeout").await;
        }
        Err(_) => {
            write_simple_http_error(&mut client, "502 Bad Gateway", "Bad Gateway").await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn fail_closed_host_and_ip_filters_block_anthropic_telemetry_and_private() {
        for blocked in [
            "api.anthropic.com",
            "claude.ai",
            "claude.ai.",
            "console.anthropic.com",
            "statsig.anthropic.com",
            "browser-intake-us5-datadoghq.com",
            "160.79.104.10",
            "[2607:6bc0::1]",
            "2607:6bc0:11::42",
            "127.0.0.1",
            "localhost",
            "192.168.1.1",
            "10.0.0.5",
            "::1",
        ] {
            assert!(
                is_blocked_split_host(blocked, false),
                "expected {blocked} to be blocked"
            );
        }

        for allowed in [
            "rst.jiangxi.gov.cn",
            "www.jxpta.com",
            "jx.offcn.com",
            "github.com",
            "api.github.com",
            "registry.npmjs.org",
            "pypi.org",
            "1.1.1.1",
        ] {
            assert!(
                !is_blocked_split_host(allowed, false),
                "expected {allowed} to be allowed"
            );
        }

        assert!(is_blocked_resolved_ip(
            "160.79.104.5".parse().unwrap(),
            false
        ));
        assert!(is_blocked_resolved_ip("2607:6bc0::1".parse().unwrap(), false));
        assert!(is_blocked_resolved_ip("127.0.0.1".parse().unwrap(), false));
        assert!(!is_blocked_resolved_ip("223.5.5.5".parse().unwrap(), false));
    }

    #[test]
    fn standalone_cli_args_state_record_and_launch_agent_plist_work() {
        assert_eq!(parse_standalone_args_from(["--wait-pid", "123"]), None);
        assert_eq!(parse_standalone_args_from(["--split-relay"]), Some(None));
        assert_eq!(
            parse_standalone_args_from(["--split-relay", "--port", "22091"]),
            Some(Some(22091))
        );
        assert_eq!(
            parse_standalone_args_from(["--port=22092", "--split-relay"]),
            Some(Some(22092))
        );

        let rec = DaemonStateRecord {
            pid: 4242,
            port: 22089,
            exe: "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub".into(),
            bin_id: "1:2:3:4".into(),
        };
        let parsed = parse_daemon_state(&format_daemon_state(&rec)).expect("parse daemon state");
        assert_eq!(parsed, rec);

        let xml = build_split_relay_plist_xml(
            Path::new("/Applications/Isola.app/Contents/MacOS/claude-proxy-hub"),
            Path::new("/Users/test/Library/Application Support/ClaudeProxyHub/logs/split-relay.log"),
        );
        assert!(xml.contains(SPLIT_RELAY_LABEL));
        assert!(xml.contains("<string>--split-relay</string>"));
        assert!(xml.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(xml.contains(APP_BUNDLE_ID));

        assert!(is_persistent_launch_agent_exe(Path::new(
            "/Applications/Isola.app/Contents/MacOS/claude-proxy-hub"
        )));
        assert!(!is_persistent_launch_agent_exe(Path::new(
            "/Volumes/Isola/Isola.app/Contents/MacOS/claude-proxy-hub"
        )));
        assert!(!is_persistent_launch_agent_exe(Path::new(
            "/Users/test/project/src-tauri/target/debug/claude-proxy-hub"
        )));
        assert!(!is_persistent_launch_agent_exe(Path::new(
            "/Users/test/project/src-tauri/target/release/bundle/macos/Isola.app/Contents/MacOS/claude-proxy-hub"
        )));
        assert!(!is_persistent_launch_agent_exe(Path::new(
            "/private/var/folders/xx/AppTranslocation/abc/d/Isola.app/Contents/MacOS/claude-proxy-hub"
        )));
    }

    #[tokio::test]
    async fn connect_and_plain_http_fall_back_to_direct_when_clash_is_absent_and_block_claude() {
        // 1. Local target server simulating e.g. `rst.jiangxi.gov.cn`
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = s.read(&mut buf).await {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req.starts_with("GET /hello") {
                            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nWORLD"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        // 2. Relay with NO Clash running (preferred_clash_port -> None)
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = RelayConfig {
            relay_port,
            preferred_clash_port: Arc::new(|| None),
            is_hub_port: Arc::new(|_| false),
            is_clash_soft_disabled: Arc::new(|| false),
            backoff: Arc::new(Mutex::new(ClashBackoff::default())),
            allow_loopback_for_test: true,
        };
        tokio::spawn(serve_listener(relay_listener, cfg, stop_rx));

        // A) CONNECT tunnel succeeds directly when Clash is off
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(b"GET /hello HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body).ends_with("WORLD"));
        }

        // B) Plain HTTP proxy GET succeeds directly when Clash is off
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{target_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("200 OK") && text.ends_with("WORLD"), "{text}");
        }

        // C) Anthropic / Claude CONNECT is strictly rejected 403 even inside test mode
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            c.write_all(
                b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
            )
            .await
            .unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(403));
        }

        let _ = stop_tx.send(true);
    }

    #[tokio::test]
    async fn connect_and_plain_http_use_live_clash_even_when_system_proxy_off_and_backoff_on_502() {
        // Direct target server
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nDIRECT",
                        )
                        .await;
                });
            }
        });

        // Mock Clash that counts hits and returns either VIA_CLASH or 502.
        let clash_ok = Arc::new(AtomicBool::new(true));
        let clash_ok_srv = clash_ok.clone();
        let clash_hits = Arc::new(AtomicUsize::new(0));
        let clash_hits_srv = clash_hits.clone();
        let clash_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_port = clash_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = clash_listener.accept().await else {
                    break;
                };
                let ok = clash_ok_srv.load(Ordering::Acquire);
                let hits = clash_hits_srv.clone();
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let Some((head, _)) = read_http_head(&mut s).await else {
                        return;
                    };
                    let head_str = String::from_utf8_lossy(&head);
                    if head_str.starts_with("CONNECT ") {
                        if ok {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let mut buf = [0u8; 512];
                            let _ = s.read(&mut buf).await;
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nVIA_CLASH",
                                )
                                .await;
                        } else {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway",
                                )
                                .await;
                        }
                    } else if ok {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nVIA_CLASH",
                            )
                            .await;
                    } else {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway",
                            )
                            .await;
                    }
                });
            }
        });

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = RelayConfig {
            relay_port,
            preferred_clash_port: Arc::new(move || Some(clash_port)),
            is_hub_port: Arc::new(|_| false),
            // Simulate Clash Verge with System Proxy OFF + TUN OFF while :7897 is listening!
            is_clash_soft_disabled: Arc::new(|| true),
            backoff: Arc::new(Mutex::new(ClashBackoff::default())),
            allow_loopback_for_test: true,
        };
        tokio::spawn(serve_listener(relay_listener, cfg, stop_rx));

        // 1. Live Clash is STILL used even when System Proxy & TUN are off!
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body).ends_with("VIA_CLASH"));
        }

        // 2. Clash returns 502 on CONNECT -> falls back to direct (failure #1)
        clash_ok.store(false, Ordering::Release);
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body).ends_with("DIRECT"));
        }

        // 3. Clash returns 502 on plain HTTP GET -> falls back to direct (failure #2 -> trips soft backoff)
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{target_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body).ends_with("DIRECT"));
        }

        let hits_after_trip = clash_hits.load(Ordering::Acquire);
        assert_eq!(hits_after_trip, 3);

        // 4. Subsequent request during soft-disabled backoff skips dead Clash immediately (0 extra Clash hits)
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body).ends_with("DIRECT"));
        }
        assert_eq!(
            clash_hits.load(Ordering::Acquire),
            hits_after_trip,
            "soft-disabled backoff must skip dead Clash without stalling"
        );

        let _ = stop_tx.send(true);
    }

    #[test]
    fn replayable_connect_initial_flight_classifier_handles_tls_and_http_safely() {
        assert!(is_replayable_connect_initial_flight(&[]));
        // TLS 1.2 / 1.3 ClientHello record (0x16 0x03 0x01 len_hi len_lo 0x01 ...)
        assert!(is_replayable_connect_initial_flight(&[
            0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00
        ]));
        assert!(is_replayable_connect_initial_flight(&[
            0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x00
        ]));
        // TLS ApplicationData (0x17) or ServerHello (0x02) must NOT be classified as ClientHello
        assert!(!is_replayable_connect_initial_flight(&[
            0x17, 0x03, 0x03, 0x00, 0x05, 0x01, 0x00
        ]));
        assert!(!is_replayable_connect_initial_flight(&[
            0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00
        ]));
        // Tunneled plain HTTP safe methods
        assert!(is_replayable_connect_initial_flight(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert!(is_replayable_connect_initial_flight(
            b"HEAD /health HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        // Non-idempotent plain HTTP POST must NOT be replayed
        assert!(!is_replayable_connect_initial_flight(
            b"POST /repos HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\n{}"
        ));
        // Arbitrary opaque binary protocol must NOT be replayed
        assert!(!is_replayable_connect_initial_flight(b"SSH-2.0-OpenSSH_9.0\r\n"));
    }

    #[tokio::test]
    async fn optimistic_connect_200_then_eof_falls_back_directly_and_clears_backoff_when_reenabled()
    {
        // Direct target server that distinguishes TLS ClientHello vs HTTP requests
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_hits_srv = direct_hits.clone();
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                let hits = direct_hits_srv.clone();
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut buf = [0u8; 512];
                    if let Ok(n) = s.read(&mut buf).await {
                        if n >= 6 && buf[0] == 0x16 && buf[5] == 0x01 {
                            let _ = s.write_all(b"DIRECT_TLS_OK").await;
                        } else {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nDIRECT_HTTP_OK",
                                )
                                .await;
                        }
                    }
                });
            }
        });

        // Mock real Clash/mihomo lazy-dial CONNECT: ALWAYS replies 200 Connection established first!
        // When `clash_dead` is true, reads ClientHello then closes with 0 bytes (EOF), just like
        // an expired/dead Clash airport node.
        let clash_dead = Arc::new(AtomicBool::new(true));
        let clash_dead_srv = clash_dead.clone();
        let clash_hits = Arc::new(AtomicUsize::new(0));
        let clash_hits_srv = clash_hits.clone();
        let clash_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_port = clash_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = clash_listener.accept().await else {
                    break;
                };
                let dead = clash_dead_srv.load(Ordering::Acquire);
                let hits = clash_hits_srv.clone();
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let Some((head, _)) = read_http_head(&mut s).await else {
                        return;
                    };
                    if !String::from_utf8_lossy(&head).starts_with("CONNECT ") {
                        return;
                    }
                    // Optimistic 200 before dialing upstream node (real mihomo behavior)
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await;
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    if dead {
                        // Drop TCP with 0 bytes returned (EOF)
                        let _ = s.shutdown().await;
                    } else {
                        let _ = s.write_all(b"VIA_CLASH_TLS_OK").await;
                    }
                });
            }
        });

        let soft_disabled = Arc::new(AtomicBool::new(true));
        let soft_disabled_cfg = soft_disabled.clone();
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = RelayConfig {
            relay_port,
            preferred_clash_port: Arc::new(move || Some(clash_port)),
            is_hub_port: Arc::new(|_| false),
            is_clash_soft_disabled: Arc::new(move || soft_disabled_cfg.load(Ordering::Acquire)),
            backoff: Arc::new(Mutex::new(ClashBackoff::default())),
            allow_loopback_for_test: true,
        };
        tokio::spawn(serve_listener(relay_listener, cfg, stop_rx));

        let fake_client_hello = [0x16u8, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 1, 2, 3, 4];

        // 1. First HTTPS request hits dead Clash (optimistic 200 -> 0-byte EOF) -> transparently
        //    replays ClientHello to direct target and succeeds on the very first attempt!
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(&fake_client_hello).await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"DIRECT_TLS_OK");
        }
        assert_eq!(clash_hits.load(Ordering::Acquire), 1);

        // 2. Second request during soft-disabled backoff skips dead Clash completely (0 extra hits)
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(&fake_client_hello).await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"DIRECT_TLS_OK");
        }
        assert_eq!(
            clash_hits.load(Ordering::Acquire),
            1,
            "verified direct fallback after Clash 0-byte EOF must trip soft-off backoff immediately"
        );

        // 3. User re-enables System Proxy in Clash Verge (soft_disabled=false) with a healthy node
        //    -> backoff clears immediately and request goes via Clash again!
        clash_dead.store(false, Ordering::Release);
        soft_disabled.store(false, Ordering::Release);
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(&fake_client_hello).await.unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"VIA_CLASH_TLS_OK");
        }
        assert_eq!(clash_hits.load(Ordering::Acquire), 2);

        // 4. Even when System Proxy is ON (soft_disabled=false), if Clash's node dies mid-session:
        //    - Tunneled plain HTTP GET (as sent by sing-box) transparently falls back to direct
        //    - Non-idempotent plain HTTP POST is NOT replayed to direct (zero extra direct hits)
        clash_dead.store(true, Ordering::Release);
        let direct_before_get = direct_hits.load(Ordering::Acquire);
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(b"GET /check HTTP/1.1\r\nHost: test\r\n\r\n")
                .await
                .unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body).ends_with("DIRECT_HTTP_OK"));
        }
        assert_eq!(direct_hits.load(Ordering::Acquire), direct_before_get + 1);

        let direct_before_post = direct_hits.load(Ordering::Acquire);
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(200));
            c.write_all(b"POST /mutate HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            let mut body = Vec::new();
            c.read_to_end(&mut body).await.unwrap();
            assert!(body.is_empty(), "non-idempotent plain HTTP POST must not be replayed");
        }
        assert_eq!(
            direct_hits.load(Ordering::Acquire),
            direct_before_post,
            "direct server must never receive a replayed plain HTTP POST"
        );

        let _ = stop_tx.send(true);
    }
}
