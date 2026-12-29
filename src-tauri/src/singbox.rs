use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use uuid::Uuid;

use crate::ip_checkers::{
    build_aggregated_report, run_browserleaks_dns_check, run_extra_risk_providers,
};
use crate::models::{
    AccountKind, AppState, EngineStatus, NetCoffeeCheckResult, NetCoffeeThreat, NodeProbeResult,
    PortBinding, Protocol, ProxyNode, ServiceProvider,
};
use crate::guard_spec::{
    ANTHROPIC_BLOCK_V4, ANTHROPIC_BLOCK_V6, ANTIGRAVITY_DOMAINS, CLAUDE_REJECT_DOMAINS,
    CLAUDE_TELEMETRY_HOSTS, KNOWN_LOCAL_PROXY_PORTS, SHELL_SPLIT_PORT, SINGBOX_STATS_PORT,
    split_port,
};
use crate::parser::{is_anthropic_host, is_private_or_local_host, resolves_to_private};
use crate::storage::{
    allocate_ephemeral_port, atomic_write, atomic_write_fast, ensure_hub_dirs, hub_root,
    is_port_listening, is_reserved_local_port, singbox_bin_path, singbox_config_path,
    singbox_log_path, singbox_pid_path, singbox_sandbox_profile_path, singbox_stats_secret_path,
};
use crate::sys_fast::{self, file_stamp, FileStamp};

pub const SANDBOX_EXEC_BIN: &str = "/usr/bin/sandbox-exec";

pub const TELEMETRY_DOMAINS: &[&str] = &[
    // Statsig (including official anti-adblock proxy domains)
    "statsig.anthropic.com",
    "statsig.com",
    "statsigapi.net",
    "featuregates.org",
    "prodregistryv2.org",
    "beyondwickedmapping.org",
    // Sentry
    "sentry.io",
    "sentry-cdn.com",
    "getsentry.net",
    "sentry.dev",
    // Segment
    "segment.io",
    "segment.com",
    "segment.net",
    // Datadog (including hyphenated browser-intake apex domains used by Claude Code!)
    "datadoghq.com",
    "datadoghq.eu",
    "ddog-gov.com",
    "browser-intake-datadoghq.com",
    "browser-intake-us3-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "browser-intake-ap1-datadoghq.com",
    "browser-intake-datadoghq.eu",
    "browser-intake-ddog-gov.com",
    // GrowthBook / feature flags
    "growthbook.io",
    "launchdarkly.com",
    // Intercom
    "intercom.io",
    "intercomcdn.com",
    "intercomassets.com",
    "intercom-clicks.com",
    "intercom-mail.com",
    // Analytics / Observability / Crash reporting
    "posthog.com",
    "cloudflareinsights.com",
    "honeycomb.io",
    "amplitude.com",
    "mixpanel.com",
    "fullstory.com",
    "bugsnag.com",
    "rudderlabs.com",
    "heapanalytics.com",
    // Claude Code crash reporter / Statsig CDN + asset mirrors / Anthropic analytics endpoints
    "bun.report",
    "featureassets.org",
    "statsigcdn.com",
    "a-api.anthropic.com",
    "a-cdn.anthropic.com",
];

const RESTRICTED_COUNTRIES: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "CU", "SY", "VE"];
const LAUNCH_AGENT_LABEL: &str = "local.claude-proxy-hub.singbox";

pub fn restricted_region_name(cc: &str) -> Option<&'static str> {
    match cc.trim().to_ascii_uppercase().as_str() {
        "CN" => Some("中国大陆"),
        "HK" => Some("香港"),
        "MO" => Some("澳门"),
        "RU" => Some("俄罗斯"),
        "KP" => Some("朝鲜"),
        "IR" => Some("伊朗"),
        "SY" => Some("叙利亚"),
        "CU" => Some("古巴"),
        "BY" => Some("白俄罗斯"),
        "VE" => Some("委内瑞拉"),
        _ => None,
    }
}

pub fn trust_score_label(score: u32) -> &'static str {
    if score >= 95 {
        "极度纯净"
    } else if score >= 80 {
        "纯净"
    } else if score >= 50 {
        "良好"
    } else if score >= 25 {
        "中性"
    } else {
        "可疑"
    }
}

pub const LIVE_MONITOR_INTERVAL_SECS: u64 = 30;
/// Faster recovery sweep cadence while any active port is currently unhealthy.
pub const LIVE_MONITOR_FAST_RETRY_SECS: u64 = 10;

#[derive(Debug, Clone)]
pub struct NodeLiveHealthRecord {
    pub ok: bool,
    pub checked_at_unix: i64,
    pub latency_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub detail: Option<String>,
    pub clash_detour_failed: bool,
    pub clash_leaf_at_failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentOutboundErrors {
    pub count: u32,
    pub last_ts_unix: i64,
    pub last_reason: String,
}

pub struct SingboxManager {
    lifecycle_lock: Mutex<()>,
    reloading: std::sync::atomic::AtomicBool,
    child: Mutex<Option<Child>>,
    last_error: Mutex<Option<String>>,
    inspector_procs: Arc<Mutex<Vec<(u32, PathBuf)>>>,
    node_live_probes: Mutex<HashMap<String, NodeLiveHealthRecord>>,
    monitor_last_sweep_at: std::sync::atomic::AtomicI64,
    needs_health_recheck: std::sync::atomic::AtomicBool,
    last_recheck_wake_at: std::sync::atomic::AtomicI64,
}

struct ReloadingGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for ReloadingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

impl Default for SingboxManager {
    fn default() -> Self {
        Self {
            lifecycle_lock: Mutex::new(()),
            reloading: std::sync::atomic::AtomicBool::new(false),
            child: Mutex::new(None),
            last_error: Mutex::new(None),
            inspector_procs: Arc::new(Mutex::new(Vec::new())),
            node_live_probes: Mutex::new(HashMap::new()),
            monitor_last_sweep_at: std::sync::atomic::AtomicI64::new(0),
            needs_health_recheck: std::sync::atomic::AtomicBool::new(false),
            last_recheck_wake_at: std::sync::atomic::AtomicI64::new(0),
        }
    }
}

impl SingboxManager {
    pub fn is_reloading(&self) -> bool {
        self.reloading.load(std::sync::atomic::Ordering::Acquire)
    }

    fn begin_reload(&self) -> ReloadingGuard<'_> {
        self.reloading
            .store(true, std::sync::atomic::Ordering::Release);
        ReloadingGuard(&self.reloading)
    }
    pub fn record_node_live_probe(&self, node_id: &str, ok: bool, detail: Option<String>) {
        let _ = self.record_node_live_heartbeat_with_clash(node_id, ok, None, detail, false, None);
    }

    /// Record an active end-to-end heartbeat result and return `(previous_ok, consecutive_failures)`
    /// so the background monitor can trigger edge-only drop/recovery alerts without spamming.
    pub fn record_node_live_heartbeat(
        &self,
        node_id: &str,
        ok: bool,
        latency_ms: Option<u64>,
        detail: Option<String>,
    ) -> (Option<bool>, u32) {
        self.record_node_live_heartbeat_with_clash(node_id, ok, latency_ms, detail, false, None)
    }

    pub fn record_node_live_heartbeat_with_clash(
        &self,
        node_id: &str,
        ok: bool,
        latency_ms: Option<u64>,
        detail: Option<String>,
        clash_detour_failed: bool,
        clash_leaf_at_failure: Option<String>,
    ) -> (Option<bool>, u32) {
        if let Ok(mut map) = self.node_live_probes.lock() {
            let prev = map.get(node_id).cloned();
            let prev_ok = prev.as_ref().map(|r| r.ok);
            let consecutive_failures = if ok {
                0
            } else {
                prev.map(|r| r.consecutive_failures.saturating_add(1))
                    .unwrap_or(1)
            };
            map.insert(
                node_id.to_string(),
                NodeLiveHealthRecord {
                    ok,
                    checked_at_unix: Utc::now().timestamp(),
                    latency_ms: if ok { latency_ms } else { None },
                    consecutive_failures,
                    detail: if ok { None } else { detail },
                    clash_detour_failed: !ok && clash_detour_failed,
                    clash_leaf_at_failure: if !ok && clash_detour_failed {
                        clash_leaf_at_failure
                    } else {
                        None
                    },
                },
            );
            return (prev_ok, consecutive_failures);
        }
        (None, if ok { 0 } else { 1 })
    }

    fn request_health_recheck_debounced(&self) {
        let now = Utc::now().timestamp();
        let prev = self
            .last_recheck_wake_at
            .load(std::sync::atomic::Ordering::Acquire);
        if now.saturating_sub(prev) >= 3
            && self
                .last_recheck_wake_at
                .compare_exchange(
                    prev,
                    now,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        {
            self.needs_health_recheck
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn take_needs_health_recheck(&self) -> bool {
        self.needs_health_recheck
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    pub fn set_monitor_last_sweep_now(&self) {
        self.monitor_last_sweep_at
            .store(Utc::now().timestamp(), std::sync::atomic::Ordering::Release);
    }

    pub fn monitor_last_sweep_at(&self) -> Option<i64> {
        let ts = self
            .monitor_last_sweep_at
            .load(std::sync::atomic::Ordering::Acquire);
        (ts > 0).then_some(ts)
    }

    pub fn mark_detour_nodes_recovered(&self, state: &AppState) {
        let now = Utc::now().timestamp();
        if let Ok(mut map) = self.node_live_probes.lock() {
            for node in &state.nodes {
                if node.detour_enabled {
                    map.insert(
                        node.id.clone(),
                        NodeLiveHealthRecord {
                            ok: true,
                            checked_at_unix: now,
                            latency_ms: None,
                            consecutive_failures: 0,
                            detail: None,
                            clash_detour_failed: false,
                            clash_leaf_at_failure: None,
                        },
                    );
                }
            }
        }
    }
}

/// Summarize a `reqwest::Error` by walking its `std::error::Error::source()` chain instead of
/// returning the opaque default `"error sending request for url (...)"` string.
pub fn format_reqwest_error_summary(err: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&dyn std::error::Error> = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if !s.is_empty() && parts.last().map(|p| p != &s).unwrap_or(true) {
            parts.push(s);
        }
        cur = src.source();
    }
    let joined = parts.join(": ");
    let lower = joined.to_ascii_lowercase();

    if err.is_timeout() || lower.contains("timed out") || lower.contains("timeout") {
        return "连接超时".to_string();
    }
    if lower.contains("unsuccessful tunnel")
        || lower.contains("bad gateway")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("504")
    {
        return "代理隧道握手失败".to_string();
    }
    if lower.contains("connection refused") {
        return "连接被拒绝".to_string();
    }
    if lower.contains("connection reset") || lower.contains("reset by peer") {
        return "连接被重置".to_string();
    }
    if lower.contains("unexpected eof")
        || lower.contains("closed before message")
        || lower.contains("incomplete message")
        || lower.contains("eof")
    {
        return "上游断连 (EOF)".to_string();
    }
    if lower.contains("failed to lookup") || lower.contains("dns error") {
        return "DNS 解析失败".to_string();
    }
    if lower.contains("tls") || lower.contains("certificate") || lower.contains("handshake") {
        return "TLS 握手失败".to_string();
    }
    if let Some(deepest) = parts.last() {
        let trimmed = deepest.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(80).collect();
        }
    }
    if err.is_connect() {
        "代理连接失败".to_string()
    } else {
        "网络请求失败".to_string()
    }
}

/// Convert a raw `sing-box.log` outbound failure reason into a concise, actionable summary.
pub fn summarize_singbox_outbound_error(raw: &str, detour_enabled: bool) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    // Extract target `ip:port` from `dial tcp 1.2.3.4:30000: ...` when present.
    let dial_target: Option<&str> = trimmed
        .find("dial tcp ")
        .map(|i| &trimmed[i + "dial tcp ".len()..])
        .and_then(|rest| rest.split(": ").next())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if lower.contains("network is unreachable") {
        return "本机网络不可达".to_string();
    }
    if lower.contains("i/o timeout") || lower.contains("timeout") {
        return match dial_target {
            Some(addr) if !detour_enabled => format!("直连 {addr} TCP 握手超时"),
            Some(addr) => format!("经跳板连接 {addr} 超时"),
            None if !detour_enabled => "直连节点超时".to_string(),
            None => "上游响应超时".to_string(),
        };
    }
    if lower.contains("connection refused") {
        return match dial_target {
            Some(addr) => format!("节点 {addr} 拒绝连接"),
            None => "节点拒绝连接".to_string(),
        };
    }
    if lower.contains("no route to host") || lower.contains("host is unreachable") {
        return match dial_target {
            Some(addr) => format!("节点 {addr} 路由不可达"),
            None => "节点路由不可达".to_string(),
        };
    }
    if lower.contains("connection reset") || lower.contains("reset by peer") {
        return "上游重置连接".to_string();
    }
    if lower == "eof" || lower.ends_with(": eof") || lower.contains("unexpected eof") {
        return "上游断连 (EOF)".to_string();
    }
    if lower.contains("407") || lower.contains("authentication") || lower.contains("unauthorized") {
        return "上游代理鉴权失败".to_string();
    }
    if trimmed.is_empty() {
        "出站连接失败".to_string()
    } else {
        trimmed.chars().take(80).collect()
    }
}

/// Async, zero-subprocess HTTP-204 heartbeat through a live local `sing-box` mixed inbound
/// (`127.0.0.1:{port}`). Retries once against a second neutral 204 endpoint after a 1s backoff
/// to eliminate transient jitter while allowing concurrent sweeps across all active nodes.
pub async fn run_lightweight_heartbeat_via_port_async(port: u16) -> Result<u64, String> {
    let proxy_url = format!("http://127.0.0.1:{port}");
    let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| format!("初始化心跳代理失败: {e}"))?;
    let client = reqwest::Client::builder()
        // Do NOT add `.no_proxy()` after this: it clears the proxy and the check goes out directly.
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        // Allow slow residential proxies (~1.5-2.5s RTT) to complete CONNECT+TLS cleanly while
        // still letting sing-box's own 5s dial timeout surface first as a concrete outbound error.
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("初始化心跳客户端失败: {e}"))?;

    let run_once = |url: &str| {
        let c = client.clone();
        let u = url.to_string();
        async move {
            let started = Instant::now();
            match c.get(&u).send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if code == 204 || code == 200 {
                        Ok(started.elapsed().as_millis() as u64)
                    } else {
                        Err(format!("HTTP {code}"))
                    }
                }
                Err(e) => Err(format_reqwest_error_summary(&e)),
            }
        }
    };

    match run_once("https://www.gstatic.com/generate_204").await {
        Ok(ms) => Ok(ms),
        Err(first_err) => {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            match run_once("https://cp.cloudflare.com/generate_204").await {
                Ok(ms) => Ok(ms),
                Err(second_err) => Err(if second_err == first_err {
                    first_err
                } else {
                    format!("{first_err}；重试：{second_err}")
                }),
            }
        }
    }
}

/// Fast single-shot HTTPS-204 probe used while iterating candidate Clash nodes during automatic
/// failover so we can test 5-6 diverse candidates quickly without blocking the monitor for a minute.
pub async fn run_fast_failover_probe_via_port_async(port: u16) -> Result<u64, String> {
    let proxy_url = format!("http://127.0.0.1:{port}");
    let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| format!("初始化心跳代理失败: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| format!("初始化心跳客户端失败: {e}"))?;
    let started = Instant::now();
    match client.get("https://www.gstatic.com/generate_204").send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code == 204 || code == 200 {
                Ok(started.elapsed().as_millis() as u64)
            } else {
                Err(format!("HTTP {code}"))
            }
        }
        Err(e) => Err(format_reqwest_error_summary(&e)),
    }
}

/// Lightweight, zero-body (HTTP 204), non-Anthropic end-to-end heartbeat through a live local
/// `sing-box` port (`127.0.0.1:{port}`). Retries once against a second neutral 204 endpoint to
/// eliminate single-packet jitter while catching real drops (dead Clash node, expired residential
/// IP, auth failure, TCP EOF) within seconds.
pub fn run_lightweight_heartbeat_via_port(port: u16) -> Result<u64, String> {
    let proxy = format!("127.0.0.1:{port}");
    let run_once = |url: &str| -> Result<u64, String> {
        let started = std::time::Instant::now();
        let out = Command::new("/usr/bin/curl")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("no_proxy")
            .args([
                "-q",
                "--noproxy",
                "",
                "--socks5-hostname",
                &proxy,
                "--connect-timeout",
                "5",
                "--max-time",
                "8",
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                url,
            ])
            .output()
            .map_err(|e| format!("心跳探针启动失败: {e}"))?;
        let code: u16 = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if out.status.success() && (code == 204 || code == 200) {
            return Ok(started.elapsed().as_millis() as u64);
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !stderr.is_empty() {
            Err(stderr)
        } else {
            Err(format!("HTTP {code}"))
        }
    };

    match run_once("https://www.gstatic.com/generate_204") {
        Ok(ms) => Ok(ms),
        Err(first_err) => {
            std::thread::sleep(Duration::from_millis(900));
            match run_once("https://cp.cloudflare.com/generate_204") {
                Ok(ms) => Ok(ms),
                Err(second_err) => Err(if second_err == first_err {
                    first_err
                } else {
                    format!("{first_err}；重试：{second_err}")
                }),
            }
        }
    }
}

/// Parse recent `sing-box.log` `ERROR` lines for outbound failures, e.g.:
/// `+0800 2026-12-24 13:50:56 ERROR [2296578607 5.0s] connection: open connection to ... using outbound/socks[node-<id>]: EOF`
/// Ignores entries older than `window_secs`, older than that node's `cleared_after` unix timestamp,
/// emitted before the latest `sing-box` restart boundary (`INFO sing-box started` / inbound start),
/// or caused by local context cancellation (`operation was canceled` / `context canceled`) such as
/// in-flight dials aborted during a planned `sing-box` reload.
pub fn parse_recent_outbound_errors(
    lines: &[String],
    now_unix: i64,
    window_secs: i64,
    cleared_after: &HashMap<String, i64>,
) -> HashMap<String, RecentOutboundErrors> {
    let mut out: HashMap<String, RecentOutboundErrors> = HashMap::new();
    let cutoff = now_unix.saturating_sub(window_secs.max(1));

    // Only inspect lines from the current `sing-box` process lifecycle so teardown errors from a
    // superseded instance (e.g. `kickstart -k` during sign-in port reload) never trigger false
    // outage banners after the new instance comes online.
    let active_lines = match lines.iter().rposition(|l| {
        l.contains(" INFO sing-box started")
            || (l.contains(" INFO inbound/") && l.contains("tcp server started at "))
    }) {
        Some(idx) => &lines[idx + 1..],
        None => lines,
    };

    for line in active_lines {
        if !line.contains(" ERROR ") || !line.contains("using outbound/") {
            continue;
        }
        // Prefix format: "+0800 2026-12-24 13:50:56 ERROR ..."
        let mut parts = line.splitn(4, ' ');
        let (Some(tz), Some(date), Some(time), Some(rest)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let ts_str = format!("{tz} {date} {time}");
        let Ok(dt) = chrono::DateTime::parse_from_str(&ts_str, "%z %Y-%m-%d %H:%M:%S") else {
            continue;
        };
        let ts = dt.timestamp();
        if ts < cutoff {
            continue;
        }
        let Some(ob_idx) = rest.find("using outbound/") else {
            continue;
        };
        let after_ob = &rest[ob_idx + "using outbound/".len()..];
        let Some(lb) = after_ob.find('[') else {
            continue;
        };
        let after_lb = &after_ob[lb + 1..];
        let Some(rb) = after_lb.find(']') else {
            continue;
        };
        let raw_tag = &after_lb[..rb];
        let Some(node_part) = raw_tag.strip_prefix("node-") else {
            continue;
        };
        let node_id = node_part.strip_suffix("-jump").unwrap_or(node_part);
        if node_id.is_empty() {
            continue;
        }
        if let Some(&cleared_ts) = cleared_after.get(node_id) {
            if ts <= cleared_ts {
                continue;
            }
        }
        let reason = after_lb[rb + 1..]
            .trim_start_matches(':')
            .trim()
            .to_string();
        let reason_lower = reason.to_ascii_lowercase();
        // Local dial cancellations (`operation was canceled` / `context canceled`) happen when
        // sing-box shuts down on reload or a client aborts an in-flight request; real upstream
        // timeouts surface as `i/o timeout` or `context deadline exceeded`.
        if reason_lower.contains("operation was canceled")
            || reason_lower.contains("context canceled")
        {
            continue;
        }
        let reason = if reason.is_empty() {
            "连接失败".to_string()
        } else {
            reason
        };

        out.entry(node_id.to_string())
            .and_modify(|e| {
                e.count = e.count.saturating_add(1);
                if ts >= e.last_ts_unix {
                    e.last_ts_unix = ts;
                    e.last_reason = reason.clone();
                }
            })
            .or_insert(RecentOutboundErrors {
                count: 1,
                last_ts_unix: ts,
                last_reason: reason,
            });
    }
    out
}

/// Verify a macOS Mach-O (thin 64-bit or universal fat) binary contains a slice compatible with
/// the host CPU architecture (`arm64` on Apple Silicon, `x86_64` on Intel).
pub fn is_macho_compatible_with_host(path: &Path) -> bool {
    use std::io::Read;
    const CPU_TYPE_X86_64: u32 = 0x0100_0007;
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const FAT_MAGIC: u32 = 0xcafe_babe;
    const FAT_MAGIC_64: u32 = 0xcafe_babf;

    let want = match sys_fast::host_cpu_arch() {
        "aarch64" => CPU_TYPE_ARM64,
        "x86_64" => CPU_TYPE_X86_64,
        _ => return true,
    };

    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 512];
    let Ok(n) = f.read(&mut buf) else {
        return false;
    };
    if n < 8 {
        return false;
    }
    let magic_le = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    if magic_le == MH_MAGIC_64 {
        let cputype = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        return cputype == want;
    }
    let magic_be = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let stride = if magic_be == FAT_MAGIC_64 { 32 } else { 20 };
        let count = u32::from_be_bytes(buf[4..8].try_into().unwrap()).min(16) as usize;
        for i in 0..count {
            let off = 8 + i * stride;
            if off + 4 > n {
                break;
            }
            let cputype = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap());
            if cputype == want {
                return true;
            }
        }
        return false;
    }
    false
}

/// Check that a `sing-box version` header line meets the minimum required version (`>= 1.11.0`,
/// needed for rule-action syntax `"action": "sniff"/"route"/"reject"`).
pub fn is_singbox_version_supported(version_line: &str) -> bool {
    let Some(raw) = version_line
        .split_whitespace()
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))
    else {
        return false;
    };
    let mut parts = raw.split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor_str = parts
        .next()
        .unwrap_or("0")
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>();
    let minor: u32 = minor_str.parse().unwrap_or(0);
    (major, minor) >= (1, 11)
}

fn is_usable_singbox_binary(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        if !is_macho_compatible_with_host(path) {
            return false;
        }
    }
    get_singbox_version(path).is_some_and(|v| is_singbox_version_supported(&v))
}

pub fn find_bundled_singbox_resource() -> Option<PathBuf> {
    static CACHED: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(macos_dir) = exe.parent() {
                    // macOS .app bundle: Contents/MacOS/<exe> -> Contents/Resources/resources/sing-box
                    let bundle_res = macos_dir
                        .join("..")
                        .join("Resources")
                        .join("resources")
                        .join("sing-box");
                    if bundle_res.is_file() && is_macho_compatible_with_host(&bundle_res) {
                        return Some(bundle_res);
                    }
                    let bundle_direct = macos_dir.join("..").join("Resources").join("sing-box");
                    if bundle_direct.is_file() && is_macho_compatible_with_host(&bundle_direct) {
                        return Some(bundle_direct);
                    }
                }
            }
            // Dev mode ONLY: never bake build-host source paths into release binaries!
            #[cfg(debug_assertions)]
            {
                let dev_res = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("resources")
                    .join("sing-box");
                if dev_res.is_file() && is_macho_compatible_with_host(&dev_res) {
                    return Some(dev_res);
                }
            }
            None
        })
        .clone()
}

/// Locate a host-compatible, `>= 1.11` sing-box binary, auto-provisioning from an optional
/// bundled `.app` resource into `hub_root()/bin/sing-box`.
pub fn find_singbox_binary() -> Option<PathBuf> {
    let managed = singbox_bin_path();
    if is_usable_singbox_binary(&managed) {
        return Some(managed);
    }
    if let Some(bundled) = find_bundled_singbox_resource() {
        if ensure_hub_dirs().is_ok() {
            if let Ok(bytes) = fs::read(&bundled) {
                if atomic_write(&managed, &bytes, 0o755).is_ok() {
                    let _ = Command::new("/usr/bin/xattr")
                        .args(["-d", "com.apple.quarantine"])
                        .arg(&managed)
                        .output();
                    if is_usable_singbox_binary(&managed) {
                        return Some(managed);
                    }
                }
            }
        }
        // Never fall back to executing `bundled` directly inside `Isola.app/Contents/Resources/`:
        // a LaunchAgent holding an open binary inside the `.app` bundle would lock `Isola.app`
        // and block macOS Finder / in-app updates from replacing the bundle.
        eprintln!(
            "[Isola] 复制内置 sing-box 到 {} 失败，已跳过直接从 .app 包内运行以防锁死应用更新",
            managed.display()
        );
    }
    // Prefer Homebrew prefix matching the host CPU architecture (arm64: /opt/homebrew, Intel: /usr/local)
    let brew_candidates: [&str; 2] = if sys_fast::host_cpu_arch() == "x86_64" {
        ["/usr/local/bin/sing-box", "/opt/homebrew/bin/sing-box"]
    } else {
        ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
    };
    for candidate in brew_candidates {
        let p = PathBuf::from(candidate);
        if is_usable_singbox_binary(&p) {
            return Some(p);
        }
    }
    None
}

fn is_port_held_by_external_with_owners(
    port: u16,
    owners: Option<&HashMap<u16, HashSet<u32>>>,
    managed_cache: &mut HashMap<u32, bool>,
) -> bool {
    if let Some(map) = owners {
        if let Some(pids) = map.get(&port) {
            if !pids.is_empty() {
                return pids.iter().any(|pid| {
                    !*managed_cache
                        .entry(*pid)
                        .or_insert_with(|| is_managed_singbox_pid(*pid))
                });
            }
        }
        // Unprivileged libproc/lsof sees all of OUR user's sockets (including our own sing-box).
        // If `port` is absent from `map` yet actively listening on loopback, it belongs to root
        // or another macOS user (e.g. privileged Mihomo/Docker/another logged-in user).
        return is_port_listening(port);
    }
    if !is_port_listening(port) {
        return false;
    }
    find_running_hub_singbox_pid().is_none()
}

/// Detect whether `port` is currently bound by an EXTERNAL process (e.g. user's Docker container)
/// rather than our own managed sing-box.
pub fn is_port_held_by_external_process(port: u16) -> bool {
    let owners = listening_port_owners(false);
    let mut managed_cache = HashMap::new();
    is_port_held_by_external_with_owners(port, owners.as_deref(), &mut managed_cache)
}

/// Automatically reassign any official account / Magpie binding / sign-in slot / node SOCKS port that
/// collided with another Docker container / local service, sits on a well-known local proxy port
/// (Clash 7890/7897, v2rayN 10808 ...) or a node's Clash jump port, or duplicates an earlier binding.
pub fn auto_resolve_port_conflicts(state: &mut AppState) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let mut used: HashSet<u16> = crate::storage::hub_used_ports(state);
    let detour_ports: HashSet<u16> = state.nodes.iter().map(|n| n.detour_port).collect();
    let is_reserved =
        |p: u16| p == 0 || KNOWN_LOCAL_PROXY_PORTS.contains(&p) || detour_ports.contains(&p);
    let owners = listening_port_owners(true);
    let mut managed_cache: HashMap<u32, bool> = HashMap::new();
    // Ports already confirmed for an earlier binding in config order (accounts -> Magpie -> slot -> SOCKS).
    let mut claimed: HashSet<u16> = HashSet::new();
    let pick = |used: &HashSet<u16>,
                need_split: bool,
                ranges: &mut dyn Iterator<Item = u16>|
     -> Option<u16> {
        let is_free = |cand: u16| -> bool {
            let owned_busy = owners
                .as_deref()
                .and_then(|m| m.get(&cand))
                .is_some_and(|s| !s.is_empty());
            !used.contains(&cand) && !is_reserved(cand) && !owned_busy && !is_port_listening(cand)
        };
        for p in ranges {
            if !is_free(p) {
                continue;
            }
            if need_split {
                let Some(sp) = split_port(p) else {
                    continue;
                };
                if !is_free(sp) {
                    continue;
                }
            }
            return Some(p);
        }
        None
    };
    let mut needs_new = |claimed: &HashSet<u16>, cur: Option<u16>, check_split: bool| -> bool {
        match cur {
            None => true,
            Some(p) => {
                claimed.contains(&p)
                    || is_reserved(p)
                    || is_port_held_by_external_with_owners(p, owners.as_deref(), &mut managed_cache)
                    || (check_split
                        && split_port(p).is_some_and(|sp| {
                            is_port_held_by_external_with_owners(
                                sp,
                                owners.as_deref(),
                                &mut managed_cache,
                            )
                        }))
            }
        }
    };

    for acc in &mut state.accounts {
        if acc.kind != AccountKind::Official || acc.node_id.is_none() {
            continue;
        }
        if needs_new(&claimed, acc.local_port, true) {
            let old_port = acc.local_port;
            let new_port = pick(&used, true, &mut (2081u16..=2199).chain(12081u16..=12999))
                .ok_or_else(|| "无法找到空闲本地端口，请检查是否过多服务占用 2081-2199/12081-12999".to_string())?;
            if let Some(op) = old_port {
                notes.push(format!(
                    "检测到账号「{}」原端口 {} 与其他程序/代理软件常用端口/其他绑定冲突，已自动改用空闲端口 {}",
                    acc.name, op, new_port
                ));
            }
            used.insert(new_port);
            if let Some(sp) = split_port(new_port) {
                used.insert(sp);
            }
            acc.local_port = Some(new_port);
        }
        if let Some(p) = acc.local_port {
            claimed.insert(p);
        }
    }

    for b in &mut state.magpie_bindings {
        if b.node_id.is_none() {
            continue;
        }
        if needs_new(&claimed, b.local_port, false) {
            let old_port = b.local_port;
            let new_port = pick(&used, false, &mut (2081u16..=2199).chain(12081u16..=12999))
                .ok_or_else(|| "无法找到空闲本地端口，请检查是否过多服务占用 2081-2199/12081-12999".to_string())?;
            if let Some(op) = old_port {
                notes.push(format!(
                    "检测到 Magpie 账号「{}」原端口 {} 被占用或冲突，已自动改用空闲端口 {}",
                    b.label, op, new_port
                ));
            }
            used.insert(new_port);
            b.local_port = Some(new_port);
        }
        if let Some(p) = b.local_port {
            claimed.insert(p);
        }
    }

    if let Some(ref mut slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > Utc::now().timestamp() {
            if needs_new(&claimed, Some(slot.local_port), false) {
                let new_port = pick(&used, false, &mut (2081u16..=2199).chain(12081u16..=12999))
                    .ok_or_else(|| "无法找到空闲本地端口供 Magpie 登录通道使用".to_string())?;
                used.insert(new_port);
                slot.local_port = new_port;
            }
            claimed.insert(slot.local_port);
        }
    }

    // Antigravity fixed Clash gateway port (kept stable once allocated so IP switches never restart Clash)
    let active_ag_has_node = state
        .antigravity
        .active_account_id
        .as_deref()
        .and_then(|aid| {
            state
                .service_accounts
                .iter()
                .find(|a| a.id == aid && a.provider == ServiceProvider::Antigravity)
        })
        .and_then(|a| a.node_id.as_ref())
        .is_some();
    if state.antigravity.clash_routing_enabled || active_ag_has_node {
        if needs_new(&claimed, state.antigravity.gateway_port, true) {
            let old_port = state.antigravity.gateway_port;
            let new_port = pick(&used, true, &mut (2200u16..=2299).chain(12200u16..=12999))
                .ok_or_else(|| "无法找到空闲本地端口供 Antigravity 固定网关使用 (2200-2299)".to_string())?;
            if let Some(op) = old_port {
                notes.push(format!(
                    "检测到 Antigravity 固定网关原端口 {} 被占用或冲突，已自动改用端口 {}",
                    op, new_port
                ));
            }
            used.insert(new_port);
            if let Some(sp) = split_port(new_port) {
                used.insert(sp);
            }
            state.antigravity.gateway_port = Some(new_port);
        }
        if let Some(p) = state.antigravity.gateway_port {
            claimed.insert(p);
        }
    }

    // Per-service-account dedicated ports (Antigravity / future OpenAI isolated browsers & probes)
    for acc in &mut state.service_accounts {
        if acc.node_id.is_none() {
            continue;
        }
        if needs_new(&claimed, acc.local_port, false) {
            let old_port = acc.local_port;
            let new_port = pick(&used, false, &mut (2200u16..=2299).chain(12200u16..=12999))
                .ok_or_else(|| {
                    format!(
                        "无法找到空闲本地端口供 {} 账号「{}」使用 (2200-2299)",
                        acc.provider.label(),
                        acc.name
                    )
                })?;
            if let Some(op) = old_port {
                notes.push(format!(
                    "检测到 {} 账号「{}」原端口 {} 被占用或冲突，已自动改用端口 {}",
                    acc.provider.label(),
                    acc.name,
                    op,
                    new_port
                ));
            }
            used.insert(new_port);
            acc.local_port = Some(new_port);
        }
        if let Some(p) = acc.local_port {
            claimed.insert(p);
        }
    }

    for node in &mut state.nodes {
        if !node.local_socks_enabled {
            continue;
        }
        if needs_new(&claimed, node.local_socks_port, false) {
            let old_port = node.local_socks_port;
            let new_port = pick(&used, false, &mut (10801u16..=10999).chain(13801u16..=13999))
                .ok_or_else(|| "无法找到空闲本地端口供 SOCKS5 节点出口使用 (10801-10999)".to_string())?;
            if let Some(op) = old_port {
                notes.push(format!(
                    "检测到节点「{}」本地 SOCKS5 端口 {} 被占用或冲突，已自动改用端口 {}",
                    node.name, op, new_port
                ));
            }
            used.insert(new_port);
            node.local_socks_port = Some(new_port);
        }
        if let Some(p) = node.local_socks_port {
            claimed.insert(p);
        }
    }

    Ok(notes)
}

pub fn get_singbox_version(bin: &Path) -> Option<String> {
    static VER_CACHE: OnceLock<Mutex<HashMap<PathBuf, (FileStamp, Option<String>)>>> =
        OnceLock::new();
    let stamp = file_stamp(bin);
    let lock = VER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(st) = stamp {
        if let Ok(g) = lock.lock() {
            if let Some((cached_st, ver)) = g.get(bin) {
                if *cached_st == st {
                    return ver.clone();
                }
            }
        }
    }
    let out = Command::new(bin).arg("version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let ver = text.lines().next().map(|l| l.trim().to_string());
    if let Some(st) = stamp {
        if let Ok(mut g) = lock.lock() {
            g.insert(bin.to_path_buf(), (st, ver.clone()));
        }
    }
    ver
}

fn current_uid() -> &'static str {
    sys_fast::current_uid_str()
}

pub fn launch_agent_plist_path() -> PathBuf {
    crate::storage::home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
}

pub fn is_launch_agent_loaded() -> bool {
    sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, false).0
}

/// Parse `launchctl print-disabled gui/<uid>` output for a given LaunchAgent label.
/// Supports both modern `=> disabled` (macOS 14+) and legacy `=> true` (macOS 13 / upgraded DB).
pub fn parse_launch_agent_disabled_output(text: &str, label: &str) -> bool {
    let needle = format!("\"{label}\"");
    for line in text.lines() {
        let Some((_, rhs)) = line.split_once(&needle) else {
            continue;
        };
        let status = rhs.trim().trim_start_matches("=>").trim();
        if status.starts_with("disabled") || status.starts_with("true") {
            return true;
        }
    }
    false
}

/// Inspect macOS `launchctl print-disabled gui/<uid>` to detect whether the user or macOS BTM
/// (`System Settings -> General -> Login Items & Extensions`) disabled our LaunchAgent.
pub fn is_launch_agent_disabled_by_system() -> bool {
    let Some(text) = sys_fast::launchctl_print_disabled_output(false) else {
        return false;
    };
    parse_launch_agent_disabled_output(&text, LAUNCH_AGENT_LABEL)
}

fn strip_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// `true` only for a canonical loopback IP literal (127.0.0.0/8 or ::1). Hostnames such as
/// `localhost` are NOT accepted (they go through the resolver and could be redirected).
pub fn is_loopback_ip_literal(host: &str) -> bool {
    strip_brackets(host)
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn outbound_tls_enabled(ob: &Value) -> bool {
    ob.pointer("/tls/enabled").and_then(|v| v.as_bool()) == Some(true)
}

fn outbound_port_valid(ob: &Value) -> bool {
    ob.get("server_port")
        .and_then(|v| v.as_u64())
        .map(|p| (1..=65535).contains(&p))
        .unwrap_or(false)
}

/// Cleartext-exit guard shared by the config builder and `verify_fail_closed`.
/// Returns a Chinese error when the exit outbound would leak credentials / targets in cleartext.
fn exit_outbound_security_error(typ: &str, ob: &Value, has_detour: bool, label: &str) -> Option<String> {
    match typ {
        "vless" => {
            if !outbound_tls_enabled(ob) {
                return Some(format!(
                    "安全拦截：VLESS 节点「{label}」未启用 TLS/REALITY（security=none），流量为明文，已拒绝"
                ));
            }
        }
        "vmess" => {
            let sec = ob
                .get("security")
                .and_then(|v| v.as_str())
                .unwrap_or("auto")
                .trim()
                .to_ascii_lowercase();
            if (sec == "none" || sec == "zero") && !outbound_tls_enabled(ob) {
                return Some(format!(
                    "安全拦截：VMess 节点「{label}」加密方式为 {sec} 且未启用 TLS，流量为明文，已拒绝"
                ));
            }
        }
        "http" | "socks" => {
            if !has_detour && !outbound_tls_enabled(ob) {
                return Some(format!(
                    "安全拦截：HTTP/SOCKS5 出口节点「{label}」既未启用 Clash 跳板也未启用 TLS，代理账号密码和访问目标会从本机真实 IP 明文发出，已拒绝。建议改用 https:// 加密代理或 VLESS / VMess 节点。注意：开启「Clash 跳板」只是把到住宅代理的这一跳交给 Clash 按其规则/模式转发，可能走 DIRECT，这一跳仍是明文，并不加密"
                ));
            }
        }
        _ => {
            return Some(format!(
                "拒绝非法的出站协议类型: '{typ}'（仅允许 vless / vmess / http / socks）"
            ))
        }
    }
    None
}

pub(crate) fn build_node_outbounds(node: &ProxyNode, target_tag: &str) -> Result<Vec<Value>, String> {
    let typ = node
        .outbound_json
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !["vless", "vmess", "http", "socks"].contains(&typ) {
        return Err(format!(
            "拒绝非法的出站协议类型: '{typ}'（仅允许 vless / vmess / http / socks）"
        ));
    }
    // The address sing-box actually dials is `outbound_json.server`; check it AND `node.server`
    // (state.json may have been tampered so the two disagree).
    let ob_server = node
        .outbound_json
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    for host in [node.server.as_str(), ob_server.as_str()] {
        if is_private_or_local_host(host) {
            return Err(format!("拒绝指向内网/回环地址的节点: {host}"));
        }
        if is_anthropic_host(host) {
            return Err(format!(
                "安全拦截：节点「{}」的服务器地址 {host} 属于 Anthropic/Claude，sing-box 会从本机直接连接它，已拒绝。请检查节点链接是否填错",
                node.name
            ));
        }
    }
    if !outbound_port_valid(&node.outbound_json) {
        return Err(format!("节点「{}」端口无效", node.name));
    }
    let ob_port = node
        .outbound_json
        .get("server_port")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    // When `detour_enabled` is true and `ob_server` is a domain (not an IP literal), sing-box
    // forwards the domain string to the local jump proxy without using host DNS; skipping host
    // DNS resolution avoids false rejects on DNS-poisoned or split-horizon networks while
    // IP literals and reserved/local hostnames are still strictly blocked above.
    let is_ip_literal = strip_brackets(&ob_server).parse::<IpAddr>().is_ok();
    if (!node.detour_enabled || is_ip_literal) && resolves_to_private(&ob_server, ob_port) {
        return Err(format!(
            "安全拦截：节点「{}」的服务器域名 {} 解析到了内网/回环地址，已拒绝",
            node.name, ob_server
        ));
    }
    if let Some(err) =
        exit_outbound_security_error(typ, &node.outbound_json, node.detour_enabled, &node.name)
    {
        return Err(err);
    }

    let mut base = node.outbound_json.clone();
    let m = base
        .as_object_mut()
        .ok_or_else(|| format!("节点「{}」出站配置格式无效", node.name))?;
    m.insert("tag".into(), json!(target_tag));
    // Keep long-lived Claude SSE / HTTP2 proxy tunnels alive across residential NAT idle timers
    // without breaking user-specified overrides in outbound_json.
    m.entry("tcp_keep_alive".to_string())
        .or_insert_with(|| json!("15s"));
    m.entry("tcp_keep_alive_interval".to_string())
        .or_insert_with(|| json!("15s"));
    if !node.detour_enabled {
        m.remove("detour");
        return Ok(vec![base]);
    }

    // Strict relay chain: exit outbound ALWAYS dials through the local Clash HTTP jump.
    // No urltest, no `-direct` twin: if the jump is down the connection fails (fail-closed),
    // it never falls back to dialing the exit from the real IP.
    if !is_loopback_ip_literal(&node.detour_host) {
        return Err(format!(
            "安全拦截：节点「{}」的跳板主机必须是本机回环 IP（127.0.0.1 / ::1），收到: {}",
            node.name, node.detour_host
        ));
    }
    if node.detour_port == 0 {
        return Err(format!("安全拦截：节点「{}」的 Clash 跳板端口无效 (0)", node.name));
    }
    let jump_host = strip_brackets(&node.detour_host)
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| format!("跳板主机无效: {}", node.detour_host))?;
    let jump_tag = format!("{target_tag}-jump");
    m.insert("detour".into(), json!(jump_tag));
    let ob_jump = json!({
        "type": "http",
        "tag": jump_tag,
        "server": jump_host,
        "server_port": node.detour_port,
        "tcp_keep_alive": "15s",
        "tcp_keep_alive_interval": "15s"
    });
    // Non-jump outbound FIRST: sing-box's implicit default `final` is the first outbound.
    Ok(vec![base, ob_jump])
}

/// Claim `port` for one config inbound; refuse reserved ports and duplicates (a silent skip
/// would make two accounts share one exit IP).
fn claim_listen_port(
    used: &mut HashMap<u16, String>,
    state: &AppState,
    port: u16,
    owner: String,
) -> Result<(), String> {
    if is_reserved_local_port(state, port) {
        return Err(format!(
            "安全拦截：{owner} 的本地端口 {port} 是 Clash / v2rayN 等代理软件常用端口或节点的 Clash 跳板端口，禁止监听。请点击「启动/重载引擎」自动重新分配端口，或手动更换端口"
        ));
    }
    if let Some(prev) = used.get(&port) {
        return Err(format!(
            "端口冲突：{owner} 与 {prev} 使用了同一个本地端口 {port}，已拒绝生成配置（否则两个账号会共用同一出口 IP）。请为其中一个更换端口后重试"
        ));
    }
    used.insert(port, owner);
    Ok(())
}

/// Build `node`'s outbounds once per config (cached by node id, so every binding sharing a refused
/// node is refused too). On success the outbounds are appended to `outbounds`.
fn node_outbounds_once(
    node: &ProxyNode,
    out_tag: &str,
    outbounds: &mut Vec<Value>,
    built: &mut HashMap<String, Result<(), String>>,
) -> Result<(), String> {
    built
        .entry(node.id.clone())
        .or_insert_with(|| build_node_outbounds(node, out_tag).map(|obs| outbounds.extend(obs)))
        .clone()
}

fn no_inbound_error(refused: &[String]) -> String {
    if refused.is_empty() {
        "尚未有绑定了代理节点的账号或已开放本地 SOCKS5 的节点，无需启动 sing-box".to_string()
    } else {
        format!(
            "安全拦截：所有绑定的节点都未通过安全检查，引擎没有可开放的端口：{}",
            refused.join("；")
        )
    }
}

fn refused_bindings_warning(refused: &[String]) -> String {
    format!(
        "安全拦截：以下绑定的节点未通过安全检查，已从引擎中移除，对应本地端口保持关闭（连接会被拒绝）：{}",
        refused.join("；")
    )
}

/// Inbounds that split by destination: protected traffic to a node, everything else to Clash.
pub const SPLIT_TAG_PREFIX: &str = "in-split-";
const ANTIGRAVITY_SPLIT_TAG: &str = "in-split-antigravity";
/// The user's everyday Clash proxy. Only split inbounds may route to it.
const NORMAL_OUTBOUND_TAG: &str = "via-clash";

/// Port of the user's everyday local proxy (Clash Verge Rev, ClashX, Mihomo Party, Surge, etc.).
/// Prefers a currently listening non-hub proxy port so a stale Clash Verge config never shadows a
/// live ClashX/Surge/detour port; falls back to configured expected/detour port or 7897 otherwise.
pub(crate) fn normal_clash_port(state: &AppState) -> u16 {
    let verge_expected =
        crate::installer::detect_clash_verge_expected_port(&crate::installer::clash_verge_dir());
    let detour_port = state
        .nodes
        .iter()
        .find(|n| n.detour_enabled && n.detour_port != 0)
        .map(|n| n.detour_port);
    if !cfg!(test) {
        let hub_ports = crate::storage::hub_used_ports(state);
        let is_live_upstream =
            |p: u16| p != 0 && !hub_ports.contains(&p) && crate::storage::is_port_listening(p);
        if let Some(p) = verge_expected.filter(|&p| is_live_upstream(p)) {
            return p;
        }
        if let Some(p) = detour_port.filter(|&p| is_live_upstream(p)) {
            return p;
        }
        if let Some(p) =
            crate::installer::detect_clash_local().filter(|&p| !hub_ports.contains(&p))
        {
            return p;
        }
    }
    verge_expected
        .or(detour_port)
        .or_else(|| (!cfg!(test)).then(crate::installer::detect_clash_local).flatten())
        .unwrap_or(7897)
}

/// Target loopback port for `sing-box`'s `via-clash` outbound: routes through Isola's built-in
/// fail-closed split relay when active (Clash-first with automatic direct fallback when Clash is
/// closed/absent), otherwise falls back to `normal_clash_port(state)`.
pub(crate) fn normal_outbound_port(state: &AppState) -> u16 {
    crate::split_relay::active_split_relay_port().unwrap_or_else(|| normal_clash_port(state))
}

/// Every split port the current bindings call for (engine config, watchdog, port bookkeeping).
pub fn split_ports(state: &AppState) -> Vec<u16> {
    let mut ports: Vec<u16> = state
        .accounts
        .iter()
        .filter(|a| a.kind == AccountKind::Official && a.node_id.is_some())
        .filter_map(|a| a.local_port.and_then(split_port))
        .collect();
    ports.extend(antigravity_split_port(state));
    ports.push(SHELL_SPLIT_PORT);
    ports
}

/// Antigravity's split port: only when its gateway has an active account bound to a node.
pub fn antigravity_split_port(state: &AppState) -> Option<u16> {
    let active = state.antigravity.active_account_id.as_deref()?;
    state.service_accounts.iter().find(|a| {
        a.id == active && a.provider == ServiceProvider::Antigravity && a.node_id.is_some()
    })?;
    state.antigravity.gateway_port.and_then(split_port)
}

enum SplitKind {
    /// Claude takes this account's node.
    Claude(String),
    /// Antigravity's Google traffic takes its node; Claude is refused.
    Antigravity(String),
    /// No account: Claude is refused.
    Unbound,
}

/// `api.anthropic.com.` is the same host as `api.anthropic.com`: match both spellings.
fn with_dotted(domains: &[&str]) -> Vec<String> {
    domains
        .iter()
        .map(|d| d.to_string())
        .chain(domains.iter().map(|d| format!("{d}.")))
        .collect()
}

/// A split port held by another program only closes that inbound (sing-box would not start at all).
fn split_port_taken(port: u16) -> bool {
    !cfg!(test) && is_port_held_by_external_process(port)
}

/// Route rules of one split inbound. Order matters: protected destinations first, Clash last.
fn split_route_rules(tag: &str, kind: &SplitKind) -> Vec<Value> {
    let cidrs: Vec<&str> = ANTHROPIC_BLOCK_V4
        .iter()
        .chain(ANTHROPIC_BLOCK_V6)
        .copied()
        .collect();
    let mut rules = vec![json!({
        "inbound": [tag],
        "domain_suffix": with_dotted(CLAUDE_TELEMETRY_HOSTS),
        "action": "reject"
    })];
    if let SplitKind::Antigravity(out) = kind {
        rules.push(json!({
            "inbound": [tag],
            "network": ["tcp"],
            "domain_suffix": with_dotted(ANTIGRAVITY_DOMAINS),
            "action": "route",
            "outbound": out
        }));
    }
    rules.push(match kind {
        SplitKind::Claude(out) => json!({
            "inbound": [tag],
            "network": ["tcp"],
            "domain_suffix": with_dotted(CLAUDE_REJECT_DOMAINS),
            "ip_cidr": cidrs,
            "action": "route",
            "outbound": out
        }),
        _ => json!({
            "inbound": [tag],
            "domain_suffix": with_dotted(CLAUDE_REJECT_DOMAINS),
            "ip_cidr": cidrs,
            "action": "reject"
        }),
    });
    rules.push(json!({
        "inbound": [tag],
        "network": ["tcp"],
        "action": "route",
        "outbound": NORMAL_OUTBOUND_TAG
    }));
    rules
}

/// Test helper: the residential part of a config, so port-bookkeeping tests can ignore split ports.
#[cfg(test)]
pub(crate) fn without_split(mut cfg: Value) -> Value {
    let is_split = |v: &Value| v.as_str().is_some_and(|s| s.starts_with(SPLIT_TAG_PREFIX));
    if let Some(a) = cfg["inbounds"].as_array_mut() {
        a.retain(|i| !is_split(&i["tag"]));
    }
    if let Some(a) = cfg["outbounds"].as_array_mut() {
        a.retain(|o| o["tag"] != NORMAL_OUTBOUND_TAG);
    }
    if let Some(a) = cfg["route"]["rules"].as_array_mut() {
        a.retain(|r| {
            !r["inbound"].as_array().is_some_and(|l| l.len() == 1 && is_split(&l[0]))
        });
        for r in a.iter_mut() {
            if r["action"] == "sniff" {
                if let Some(l) = r["inbound"].as_array_mut() {
                    l.retain(|t| !is_split(t));
                }
            } else if r["domain_suffix"].as_array().is_some_and(|d| d.len() == TELEMETRY_DOMAINS.len())
            {
                r.as_object_mut().map(|o| o.remove("inbound"));
            }
        }
    }
    cfg
}

/// Deterministic per-install 32-hex secret for the host `sing-box` loopback Clash API stats
/// endpoint (`127.0.0.1:29090`), persisted in `0600` so `is_live_config_in_sync` stays stable.
pub fn singbox_stats_secret() -> String {
    let path = singbox_stats_secret_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        let trimmed = raw.trim();
        if trimmed.len() >= 16 && trimmed.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return trimmed.to_string();
        }
    }
    static FALLBACK_SECRET: OnceLock<String> = OnceLock::new();
    let fresh = FALLBACK_SECRET
        .get_or_init(|| Uuid::new_v4().simple().to_string())
        .clone();
    let _ = ensure_hub_dirs();
    if atomic_write(&path, fresh.as_bytes(), 0o600).is_ok() {
        return fresh;
    }
    fresh
}

/// Extract `(port, secret)` from an `experimental.clash_api` block if and only if it satisfies
/// strict loopback-only, secret-protected, zero-UI security invariants.
pub fn parse_verified_clash_api(exp: &Value) -> Option<(u16, String)> {
    let exp_obj = exp.as_object()?;
    if exp_obj.len() != 1 {
        return None;
    }
    let ca = exp_obj.get("clash_api")?.as_object()?;
    if !ca
        .keys()
        .all(|k| ["external_controller", "secret"].contains(&k.as_str()))
    {
        return None;
    }
    let ctrl = ca.get("external_controller")?.as_str()?;
    let port_str = ctrl.strip_prefix("127.0.0.1:")?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 || KNOWN_LOCAL_PROXY_PORTS.contains(&port) {
        return None;
    }
    let secret = ca.get("secret")?.as_str()?;
    if secret.len() < 16 || !secret.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    Some((port, secret.to_string()))
}

/// Read the active host `sing-box` stats API `(port, secret)` from live `config.json`.
pub fn live_singbox_stats_endpoint() -> Option<(u16, String)> {
    let raw = fs::read_to_string(singbox_config_path()).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let exp = val.get("experimental")?;
    parse_verified_clash_api(exp)
}

/// Build strict fail-closed multi-inbound -> multi-outbound sing-box config.
/// Zero `direct` outbound; sniff enabled; all 43 TELEMETRY_DOMAINS rejected; conditioned catch-all reject.
/// Any listen-port collision or reserved port is a hard error (never silently skipped).
pub fn build_multi_account_config(
    state: &AppState,
    log_file: Option<&Path>,
) -> Result<Value, String> {
    match build_multi_account_config_parts(state, log_file)? {
        (Some(cfg), _) => Ok(cfg),
        (None, refused) => Err(no_inbound_error(&refused)),
    }
}

/// Same as `build_multi_account_config`, but a binding whose node is refused by
/// `build_node_outbounds` is left out (no inbound, no route: its port stays closed) and reported in
/// the returned warnings instead of failing the whole config. `None` = no inbound at all.
fn build_multi_account_config_parts(
    state: &AppState,
    log_file: Option<&Path>,
) -> Result<(Option<Value>, Vec<String>), String> {
    let node_map: HashMap<&str, &ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut inbounds: Vec<Value> = Vec::new();
    let mut inbound_tags: Vec<String> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut account_rules: Vec<Value> = Vec::new();
    let mut node_built: HashMap<String, Result<(), String>> = HashMap::new();
    let mut refused: Vec<String> = Vec::new();

    let mut used_listen_ports: HashMap<u16, String> = HashMap::new();
    let mut split_targets: Vec<(String, u16, SplitKind)> = Vec::new();

    for acc in &state.accounts {
        if acc.kind != AccountKind::Official {
            continue;
        }
        let (Some(node_id), Some(port)) = (&acc.node_id, acc.local_port) else {
            continue;
        };
        let Some(node) = node_map.get(node_id.as_str()) else {
            continue;
        };
        claim_listen_port(
            &mut used_listen_ports,
            state,
            port,
            format!("账号「{}」", acc.name),
        )?;

        let in_tag = format!("in-acc-{}", acc.alias);
        // Use full UUID to prevent any 8-char prefix collision
        let out_tag = format!("node-{}", node.id);

        if let Err(e) = node_outbounds_once(node, &out_tag, &mut outbounds, &mut node_built) {
            refused.push(format!("账号「{}」（端口 {port}）：{e}", acc.name));
            continue;
        }

        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());

        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
        if let Some(sp) = split_port(port) {
            let tag = format!("{SPLIT_TAG_PREFIX}acc-{}", acc.alias);
            split_targets.push((tag, sp, SplitKind::Claude(out_tag)));
        }
    }

    // Magpie unified `/model` bound Claude accounts (each gets its own strict fail-closed loopback mixed HTTP+SOCKS5 port!)
    for b in &state.magpie_bindings {
        let (Some(node_id), Some(port)) = (&b.node_id, b.local_port) else {
            continue;
        };
        let Some(node) = node_map.get(node_id.as_str()) else {
            continue;
        };
        claim_listen_port(
            &mut used_listen_ports,
            state,
            port,
            format!("Magpie 账号「{}」", b.label),
        )?;

        let in_tag = format!("in-magpie-{}", b.dir_hash);
        let out_tag = format!("node-{}", node.id);

        if let Err(e) = node_outbounds_once(node, &out_tag, &mut outbounds, &mut node_built) {
            refused.push(format!("Magpie 账号「{}」（端口 {port}）：{e}", b.label));
            continue;
        }

        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());

        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
    }

    // Active temporary Magpie safe sign-in slot
    let now_unix = Utc::now().timestamp();
    if let Some(ref slot) = state.magpie_signin_slot {
        if slot.expires_at_unix > now_unix {
            if let Some(node) = node_map.get(slot.node_id.as_str()) {
                claim_listen_port(
                    &mut used_listen_ports,
                    state,
                    slot.local_port,
                    "Magpie 安全登录通道".to_string(),
                )?;
                let in_tag = "in-magpie-signin".to_string();
                let out_tag = format!("node-{}", node.id);
                if let Err(e) =
                    node_outbounds_once(node, &out_tag, &mut outbounds, &mut node_built)
                {
                    refused.push(format!("Magpie 安全登录通道（端口 {}）：{e}", slot.local_port));
                } else {
                    inbounds.push(json!({
                        "type": "mixed",
                        "tag": in_tag,
                        "listen": "127.0.0.1",
                        "listen_port": slot.local_port
                    }));
                    inbound_tags.push(in_tag.clone());
                    account_rules.push(json!({
                        "inbound": [in_tag],
                        "network": ["tcp"],
                        "action": "route",
                        "outbound": out_tag
                    }));
                }
            }
        }
    }

    // Inbounds that belong to other providers (never Claude): they get a Claude reject rule below.
    let mut non_claude_tags: Vec<String> = Vec::new();

    // Antigravity fixed Clash Verge gateway inbound: routes to whichever node the active Antigravity
    // account is bound to (zero Clash restart when switching active Antigravity account or IP node!).
    if let (Some(gw_port), Some(active_id)) = (
        state.antigravity.gateway_port,
        state.antigravity.active_account_id.as_deref(),
    ) {
        if let Some(active_ag) = state
            .service_accounts
            .iter()
            .find(|a| a.id == active_id && a.provider == ServiceProvider::Antigravity)
        {
            if let Some(node_id) = active_ag.node_id.as_deref() {
                if let Some(node) = node_map.get(node_id) {
                    claim_listen_port(
                        &mut used_listen_ports,
                        state,
                        gw_port,
                        format!("Antigravity 固定网关（{}）", active_ag.name),
                    )?;
                    let in_tag = "in-antigravity-gateway".to_string();
                    let out_tag = format!("node-{}", node.id);
                    if let Err(e) =
                        node_outbounds_once(node, &out_tag, &mut outbounds, &mut node_built)
                    {
                        refused.push(format!(
                            "Antigravity 固定网关（{}，端口 {gw_port}）：{e}",
                            active_ag.name
                        ));
                    } else {
                        inbounds.push(json!({
                            "type": "mixed",
                            "tag": in_tag,
                            "listen": "127.0.0.1",
                            "listen_port": gw_port
                        }));
                        inbound_tags.push(in_tag.clone());
                        non_claude_tags.push(in_tag.clone());
                        account_rules.push(json!({
                            "inbound": [in_tag],
                            "network": ["tcp"],
                            "action": "route",
                            "outbound": out_tag
                        }));
                        if let Some(sp) = split_port(gw_port) {
                            let tag = ANTIGRAVITY_SPLIT_TAG.to_string();
                            split_targets.push((tag, sp, SplitKind::Antigravity(out_tag)));
                        }
                    }
                }
            }
        }
    }

    // Per-service-account dedicated inbounds (Antigravity / future OpenAI: isolated browser + direct test;
    // safely shares `node-<id>` outbounds with Claude or other providers!)
    for acc in &state.service_accounts {
        let (Some(node_id), Some(port)) = (&acc.node_id, acc.local_port) else {
            continue;
        };
        let Some(node) = node_map.get(node_id.as_str()) else {
            continue;
        };
        claim_listen_port(
            &mut used_listen_ports,
            state,
            port,
            format!("{} 账号「{}」", acc.provider.label(), acc.name),
        )?;
        let in_tag = format!("in-svc-{}", acc.id);
        let out_tag = format!("node-{}", node.id);
        if let Err(e) = node_outbounds_once(node, &out_tag, &mut outbounds, &mut node_built) {
            refused.push(format!(
                "{} 账号「{}」（端口 {port}）：{e}",
                acc.provider.label(),
                acc.name
            ));
            continue;
        }
        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());
        if acc.provider != ServiceProvider::Claude {
            non_claude_tags.push(in_tag.clone());
        }
        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
    }

    // Dedicated Node Local SOCKS5/HTTP Gateways (for AdsPower / fingerprint browsers / local apps)
    for node in &state.nodes {
        if !node.local_socks_enabled {
            continue;
        }
        let Some(port) = node.local_socks_port else {
            continue;
        };
        claim_listen_port(
            &mut used_listen_ports,
            state,
            port,
            format!("节点「{}」的本地 SOCKS5 网关", node.name),
        )?;
        let in_tag = format!("in-socks-{}", node.id);
        let out_tag = format!("node-{}", node.id);
        if let Err(e) = node_outbounds_once(node, &out_tag, &mut outbounds, &mut node_built) {
            refused.push(format!("节点「{}」的本地 SOCKS5 网关（端口 {port}）：{e}", node.name));
            continue;
        }
        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(in_tag.clone());
        account_rules.push(json!({
            "inbound": [in_tag],
            "network": ["tcp"],
            "action": "route",
            "outbound": out_tag
        }));
    }

    if inbounds.is_empty() {
        return Ok((None, refused));
    }

    // Split inbounds come last and reuse the node outbounds built above. A taken or reserved split
    // port only leaves that one closed (its sessions fail; nothing else changes).
    let residential_tags = inbound_tags.clone();
    let mut split_rules: Vec<Value> = Vec::new();
    split_targets.push((
        format!("{SPLIT_TAG_PREFIX}shell"),
        SHELL_SPLIT_PORT,
        SplitKind::Unbound,
    ));
    for (tag, port, kind) in &split_targets {
        if is_reserved_local_port(state, *port)
            || used_listen_ports.contains_key(port)
            || split_port_taken(*port)
        {
            continue;
        }
        used_listen_ports.insert(*port, tag.clone());
        inbounds.push(json!({
            "type": "mixed",
            "tag": tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        inbound_tags.push(tag.clone());
        split_rules.extend(split_route_rules(tag, kind));
    }
    if !split_rules.is_empty() {
        outbounds.push(json!({
            "type": "http",
            "tag": NORMAL_OUTBOUND_TAG,
            "server": "127.0.0.1",
            "server_port": normal_outbound_port(state)
        }));
    }

    let mut rules: Vec<Value> = Vec::new();
    // Rule 0: Sniff TLS SNI / HTTP Host so even IP-targeted CONNECT gets domain telemetry filtering
    rules.push(json!({
        "inbound": inbound_tags,
        "action": "sniff"
    }));
    // Rule 1: telemetry reject for every residential inbound. Split inbounds have their own,
    // narrower list so the user's own use of those vendors keeps working.
    let mut telemetry = json!({
        "domain_suffix": TELEMETRY_DOMAINS,
        "action": "reject"
    });
    if !split_rules.is_empty() {
        telemetry["inbound"] = json!(residential_tags);
    }
    rules.push(telemetry);
    // Rule 2: Reject Anthropic IPv6 CIDRs (prevents 502 errors over IPv4-only residential proxies, per homeport)
    rules.push(json!({
        "ip_cidr": ANTHROPIC_BLOCK_V6,
        "action": "reject"
    }));
    // Rule 3: a claude.ai login through another provider's port would share the exit IP of a Claude
    // account on the same node and link the two.
    if !non_claude_tags.is_empty() {
        let cidrs: Vec<&str> = ANTHROPIC_BLOCK_V4
            .iter()
            .chain(ANTHROPIC_BLOCK_V6)
            .copied()
            .collect();
        rules.push(json!({
            "inbound": non_claude_tags,
            "domain_suffix": CLAUDE_REJECT_DOMAINS,
            "ip_cidr": cidrs,
            "action": "reject"
        }));
    }
    // Rules 4..N: Strict 1:1 per-account / per-node-gateway routing
    rules.extend(account_rules);
    rules.extend(split_rules);
    // Final conditioned fail-closed catch-all
    rules.push(json!({
        "network": ["tcp", "udp"],
        "action": "reject"
    }));

    let mut log_obj = json!({
        "level": "info",
        "timestamp": true
    });
    if let Some(lf) = log_file {
        if let Some(m) = log_obj.as_object_mut() {
            m.insert("output".into(), json!(lf.to_string_lossy()));
        }
    }

    let stats_secret = singbox_stats_secret();
    let stats_port = choose_singbox_stats_port(&used_listen_ports);
    let mut cfg = json!({
        "log": log_obj,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules
        }
    });
    if let Some(sp) = stats_port {
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert(
                "experimental".into(),
                json!({
                    "clash_api": {
                        "external_controller": format!("127.0.0.1:{sp}"),
                        "secret": stats_secret
                    }
                }),
            );
        }
    }
    Ok((Some(cfg), refused))
}

/// Choose a conflict-free loopback port for sing-box's internal traffic stats API.
/// Prefers `SINGBOX_STATS_PORT` (29090); if held by an external process or another macOS user,
/// preserves any currently-active live config port in `29090..=29199` or allocates the next free
/// port in that range so external conflicts never take down the proxy engine.
pub(crate) fn choose_singbox_stats_port(used_listen_ports: &HashMap<u16, String>) -> Option<u16> {
    let is_ok = |p: u16| -> bool {
        !used_listen_ports.contains_key(&p)
            && !KNOWN_LOCAL_PROXY_PORTS.contains(&p)
            && !is_port_held_by_external_process(p)
    };
    if is_ok(SINGBOX_STATS_PORT) {
        return Some(SINGBOX_STATS_PORT);
    }
    if let Some((live_port, _)) = live_singbox_stats_endpoint() {
        if (SINGBOX_STATS_PORT..=SINGBOX_STATS_PORT + 109).contains(&live_port) && is_ok(live_port)
        {
            return Some(live_port);
        }
    }
    ((SINGBOX_STATS_PORT + 1)..=(SINGBOX_STATS_PORT + 109)).find(|&p| is_ok(p))
}

/// Build a strictly fail-closed 0-port standby sing-box config so macOS LaunchAgent
/// can be authorized & started BEFORE the user has imported their first proxy node.
/// Zero inbounds, zero outbounds, zero direct route, telemetry + catch-all reject.
pub fn build_standby_config(log_file: Option<&Path>) -> Value {
    let mut log_obj = json!({
        "level": "info",
        "timestamp": true
    });
    if let Some(lf) = log_file {
        if let Some(m) = log_obj.as_object_mut() {
            m.insert("output".into(), json!(lf.to_string_lossy()));
        }
    }
    json!({
        "log": log_obj,
        "inbounds": [],
        "outbounds": [],
        "route": {
            "rules": [
                {
                    "domain_suffix": TELEMETRY_DOMAINS,
                    "action": "reject"
                },
                {
                    "network": ["tcp", "udp"],
                    "action": "reject"
                }
            ]
        }
    })
}

pub fn build_multi_account_or_standby_config(
    state: &AppState,
    log_file: Option<&Path>,
) -> Result<(Value, bool), String> {
    // No usable binding (none bound, or every bound node refused) => 0-port standby.
    match build_multi_account_config_parts(state, log_file)? {
        (Some(cfg), _) => Ok((cfg, false)),
        (None, _) => Ok((build_standby_config(log_file), true)),
    }
}

/// Live config exactly as `start_or_reload` uses it: the 0-port standby config only when the
/// LaunchAgent is loaded or its plist exists. `None` = nothing to serve and no standby allowed.
/// Also returns the warnings for bindings refused because of an unsafe node.
fn build_live_config(
    state: &AppState,
    log_path: &Path,
) -> Result<(Option<(Value, bool)>, Vec<String>), String> {
    let allow_standby = is_launch_agent_loaded() || launch_agent_plist_path().is_file();
    let (cfg, refused) = build_multi_account_config_parts(state, Some(log_path))?;
    let cfg = match cfg {
        Some(c) => Some((c, false)),
        None if allow_standby => Some((build_standby_config(Some(log_path)), true)),
        None => None,
    };
    Ok((cfg, refused))
}

fn verify_live_config(cfg: &Value, is_standby: bool) -> Result<(), String> {
    let verified = if is_standby {
        verify_standby_fail_closed(cfg)
    } else {
        verify_fail_closed(cfg)
    };
    if verified {
        Ok(())
    } else {
        Err("安全拦截：生成的配置未通过 fail-closed 校验！".to_string())
    }
}

/// Summary of the Seatbelt network policy derived from a validated sing-box config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SingboxSandboxSpec {
    pub listen_ports: BTreeSet<u16>,
    pub direct_ports: BTreeSet<u16>,
    pub jump_ports: BTreeSet<u16>,
    pub needs_dns: bool,
}

/// Extract exact allowed local bind ports, outbound direct ports, loopback jump ports, and DNS need
/// from a validated sing-box config. Outbounds with `detour` never dial their target directly.
pub fn extract_singbox_sandbox_spec(cfg: &Value) -> SingboxSandboxSpec {
    let mut spec = SingboxSandboxSpec::default();
    if let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) {
        for ib in inbounds {
            if let Some(port) = ib.get("listen_port").and_then(|v| v.as_u64()) {
                if (1..=65535).contains(&port) {
                    spec.listen_ports.insert(port as u16);
                }
            }
        }
    }
    if let Some(exp) = cfg.get("experimental") {
        if let Some((stats_port, _)) = parse_verified_clash_api(exp) {
            spec.listen_ports.insert(stats_port);
        }
    }
    if let Some(outbounds) = cfg.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
            // Outbounds with a detour tunnel through their jump outbound and never dial directly.
            if ob
                .get("detour")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
            {
                continue;
            }
            let Some(server) = ob.get("server").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            let Some(port) = ob.get("server_port").and_then(|v| v.as_u64()) else {
                continue;
            };
            if !(1..=65535).contains(&port) {
                continue;
            }
            let port = port as u16;
            if is_loopback_ip_literal(server) {
                spec.jump_ports.insert(port);
            } else {
                spec.direct_ports.insert(port);
                if strip_brackets(server).parse::<IpAddr>().is_err() {
                    spec.needs_dns = true;
                }
            }
        }
    }
    spec
}

/// Build a macOS Seatbelt (`sandbox-exec`) SBPL profile confining `sing-box` to ONLY:
/// - `network-bind` / `network-inbound` on configured `localhost:<listen_port>`s
/// - `network-outbound` to configured direct server ports (plus DNS only when a direct server is a domain)
/// - `network-outbound` to configured loopback jump TCP ports (and NO other `localhost:*` proxy ports!)
/// In standby / all-detour configs, public internet outbound and DNS are 100% kernel-denied.
///
/// Note on macOS Seatbelt SBPL semantics (empirically verified on macOS 26):
/// 1. An unfiltered `(deny network-outbound)` subsumes later filtered `localhost:*` denies.
/// 2. Combining `(remote ip "*:<port>")` (or a single-clause `require-not`) with `(deny ... "localhost:*")`
///    mishandles certain port numbers in `libsandbox`'s filter compiler.
/// Splitting into explicit `(remote tcp "*:<p>")` + `(remote udp "*:<p>")` inside `(require-any ...)`,
/// followed by separate `(deny network-outbound (remote tcp "localhost:*"))` and
/// `(deny network-outbound (remote udp "localhost:*"))`, then re-allowing only `localhost:53` (when DNS
/// is needed) and exact loopback jump TCP ports is 100% deterministic across all IPv4/IPv6/UDP/TCP ports.
pub fn build_singbox_sandbox_profile(cfg: &Value) -> String {
    let spec = extract_singbox_sandbox_spec(cfg);
    let mut out = String::from(
        "; Claude Proxy Hub L4 sing-box kernel network sandbox (generated, do not edit)\n\
         (version 1)\n\
         (allow default)\n\
         (deny network-bind)\n",
    );
    for p in &spec.listen_ports {
        out.push_str(&format!("(allow network-bind (local ip \"localhost:{p}\"))\n"));
    }
    out.push_str("(deny network-inbound)\n");
    for p in &spec.listen_ports {
        out.push_str(&format!("(allow network-inbound (local ip \"localhost:{p}\"))\n"));
    }

    let mut ext_clauses: Vec<String> = Vec::new();
    if spec.needs_dns {
        ext_clauses.push("(remote unix-socket (literal \"/private/var/run/mDNSResponder\"))".into());
        ext_clauses.push("(remote tcp \"*:53\")".into());
        ext_clauses.push("(remote udp \"*:53\")".into());
    }
    for p in &spec.direct_ports {
        if !(spec.needs_dns && *p == 53) {
            ext_clauses.push(format!("(remote tcp \"*:{p}\")"));
            ext_clauses.push(format!("(remote udp \"*:{p}\")"));
        }
    }

    if ext_clauses.is_empty() {
        // Standby / all-detour mode: blanket deny all public & unix outbound, then allow only jump TCP ports.
        out.push_str("(deny network-outbound)\n");
        for p in &spec.jump_ports {
            out.push_str(&format!("(allow network-outbound (remote tcp \"localhost:{p}\"))\n"));
        }
    } else {
        // Direct mode: always >= 2 clauses (tcp + udp per port), so always wrapped in (require-any ...).
        out.push_str(&format!(
            "(deny network-outbound (require-not (require-any {})))\n",
            ext_clauses.join(" ")
        ));
        out.push_str(
            "(deny network-outbound (remote tcp \"localhost:*\"))\n\
             (deny network-outbound (remote udp \"localhost:*\"))\n",
        );
        if spec.needs_dns {
            out.push_str(
                "(allow network-outbound (remote tcp \"localhost:53\"))\n\
                 (allow network-outbound (remote udp \"localhost:53\"))\n",
            );
        }
        for p in &spec.jump_ports {
            out.push_str(&format!("(allow network-outbound (remote tcp \"localhost:{p}\"))\n"));
        }
    }
    out
}

/// Verify that `sandbox-exec` accepts `sb_path` without syntax errors.
pub fn validate_sandbox_profile_file(sb_path: &Path) -> Result<(), String> {
    if !Path::new(SANDBOX_EXEC_BIN).is_file() {
        return Err(format!("系统缺少 {SANDBOX_EXEC_BIN}，无法启用 sing-box 内核网络沙箱"));
    }
    let out = Command::new(SANDBOX_EXEC_BIN)
        .args(["-f"])
        .arg(sb_path)
        .arg("/usr/bin/true")
        .output()
        .map_err(|e| format!("校验 sing-box 沙箱规则失败: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // If the caller itself is already running inside a nested sandbox (e.g. restricted CI),
    // sandbox_apply returns EPERM even for a trivial allow-default profile; syntax errors exit 65.
    if out.status.code() != Some(65) {
        if let Ok(probe) = Command::new(SANDBOX_EXEC_BIN)
            .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
            .output()
        {
            if !probe.status.success() {
                return Ok(());
            }
        }
    }
    Err(format!("sing-box 内核沙箱规则校验未通过: {stderr}"))
}

fn xml_escape_plist(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build the macOS LaunchAgent plist running `sing-box` inside `/usr/bin/sandbox-exec -f <sb_path>`.
pub fn build_launch_agent_plist_xml(bin: &Path, cfg_path: &Path, sb_path: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCH_AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>-f</string>
    <string>{}</string>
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
    <string>{bundle_id}</string>
  </array>
</dict>
</plist>
"#,
        xml_escape_plist(SANDBOX_EXEC_BIN),
        xml_escape_plist(&sb_path.to_string_lossy()),
        xml_escape_plist(&bin.to_string_lossy()),
        xml_escape_plist(&cfg_path.to_string_lossy()),
        bundle_id = xml_escape_plist(crate::guard_spec::APP_BUNDLE_ID),
    )
}

/// Whether the installed LaunchAgent plist already runs `sing-box` through `sandbox-exec` with
/// the expected profile and config paths.
pub fn is_launch_agent_plist_sandboxed(bin: &Path, cfg_path: &Path, sb_path: &Path) -> bool {
    type PlistKey = (PathBuf, sys_fast::FileStamp, PathBuf, PathBuf, PathBuf);
    static CACHE: OnceLock<Mutex<Option<(PlistKey, bool)>>> = OnceLock::new();
    let plist_path = launch_agent_plist_path();
    let Some(stamp) = sys_fast::file_stamp(&plist_path) else {
        return false;
    };
    let key = (
        plist_path.clone(),
        stamp,
        bin.to_path_buf(),
        cfg_path.to_path_buf(),
        sb_path.to_path_buf(),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref cached_key, val)) = *guard {
            if *cached_key == key {
                return val;
            }
        }
    }
    let Ok(raw) = fs::read_to_string(&plist_path) else {
        return false;
    };
    let val = raw.contains(&format!("<string>{}</string>", xml_escape_plist(SANDBOX_EXEC_BIN)))
        && raw.contains(&format!(
            "<string>{}</string>",
            xml_escape_plist(&sb_path.to_string_lossy())
        ))
        && raw.contains(&format!(
            "<string>{}</string>",
            xml_escape_plist(&bin.to_string_lossy())
        ))
        && raw.contains(&format!(
            "<string>{}</string>",
            xml_escape_plist(&cfg_path.to_string_lossy())
        ));
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((key, val));
    }
    val
}

fn read_cached_disk_config(cfg_path: &Path) -> Option<(std::sync::Arc<Value>, bool)> {
    static CACHE: OnceLock<Mutex<Option<(PathBuf, sys_fast::FileStamp, std::sync::Arc<Value>, bool)>>> =
        OnceLock::new();
    let stamp = sys_fast::file_stamp(cfg_path)?;
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref p, s, ref val, fc)) = *guard {
            if p == cfg_path && s == stamp {
                return Some((std::sync::Arc::clone(val), fc));
            }
        }
    }
    let raw = fs::read_to_string(cfg_path).ok()?;
    let parsed = serde_json::from_str::<Value>(&raw).ok()?;
    let fc = verify_fail_closed(&parsed) || verify_standby_fail_closed(&parsed);
    let arc = std::sync::Arc::new(parsed);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((cfg_path.to_path_buf(), stamp, std::sync::Arc::clone(&arc), fc));
    }
    Some((arc, fc))
}

fn read_cached_sandbox_text(sb_path: &Path) -> Option<std::sync::Arc<String>> {
    static CACHE: OnceLock<Mutex<Option<(PathBuf, sys_fast::FileStamp, std::sync::Arc<String>)>>> =
        OnceLock::new();
    let stamp = sys_fast::file_stamp(sb_path)?;
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref p, s, ref text)) = *guard {
            if p == sb_path && s == stamp {
                return Some(std::sync::Arc::clone(text));
            }
        }
    }
    let raw = fs::read_to_string(sb_path).ok()?;
    let arc = std::sync::Arc::new(raw);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((sb_path.to_path_buf(), stamp, std::sync::Arc::clone(&arc)));
    }
    Some(arc)
}

/// Inspect L4 `sing-box` kernel sandbox status for Preflight & Diagnostics.
/// Returns `(active, can_reload_now, detail)`.
pub fn inspect_singbox_sandbox_status(state: &AppState) -> (bool, bool, String) {
    let sb_path = singbox_sandbox_profile_path();
    let cfg_path = singbox_config_path();
    let log_path = singbox_log_path();
    let pid = find_running_hub_singbox_pid();
    let launch_agent_loaded = is_launch_agent_loaded();
    let has_plist = launch_agent_plist_path().is_file();

    let Ok((expected_cfg, is_standby)) = build_multi_account_or_standby_config(state, Some(&log_path)) else {
        return (
            false,
            false,
            "尚未生成 sing-box 沙箱规则（绑定节点并启动代理引擎后将自动启用 L4 内核网络沙箱）。".into(),
        );
    };
    let has_usable_binding = !is_standby;
    let can_reload_now = pid.is_some() || launch_agent_loaded || has_plist || has_usable_binding;
    let spec = extract_singbox_sandbox_spec(&expected_cfg);
    let expected_sb = build_singbox_sandbox_profile(&expected_cfg);
    let disk_sb_ok = read_cached_sandbox_text(&sb_path)
        .map(|s| s.as_str() == expected_sb.as_str())
        .unwrap_or(false);
    let plist_ok = !launch_agent_loaded
        || find_singbox_binary()
            .map(|bin| is_launch_agent_plist_sandboxed(&bin, &cfg_path, &sb_path))
            .unwrap_or(false);
    let pid_fresh = pid
        .map(|p| !is_pid_older_than_config(p, &sb_path) && !is_pid_older_than_config(p, &cfg_path))
        .unwrap_or(false);

    if pid.is_some() && disk_sb_ok && plist_ok && pid_fresh {
        let egress_desc = if is_standby || (spec.direct_ports.is_empty() && spec.jump_ports.is_empty()) {
            "待命模式：内核级 0 外联、0 监听（完全断网）".to_string()
        } else if spec.direct_ports.is_empty() {
            let jumps: Vec<String> = spec.jump_ports.iter().map(|p| p.to_string()).collect();
            format!(
                "全跳板模式：仅允许 {} 个本地监听端口与回环跳板端口 [{}]，内核级禁绝一切公网直连与本机 DNS",
                spec.listen_ports.len(),
                jumps.join("/")
            )
        } else {
            let directs: Vec<String> = spec.direct_ports.iter().map(|p| p.to_string()).collect();
            let dns_note = if spec.needs_dns { " + 节点域名 DNS" } else { "（无需本机 DNS）" };
            let jump_note = if spec.jump_ports.is_empty() {
                "；已封死所有未授权回环端口".to_string()
            } else {
                let jumps: Vec<String> = spec.jump_ports.iter().map(|p| p.to_string()).collect();
                format!("；仅放行跳板回环 [{}]，其余回环端口已封死", jumps.join("/"))
            };
            format!(
                "已锁定 {} 个本地监听端口、仅放行节点端口 [{}]{dns_note}{jump_note}",
                spec.listen_ports.len(),
                directs.join("/")
            )
        };
        return (
            true,
            true,
            format!("L4 sing-box 内核网络沙箱 (sandbox-exec) 运行中：{egress_desc}。"),
        );
    }

    if pid.is_none() {
        return (
            false,
            can_reload_now,
            "sing-box 当前未运行；启动或重载引擎时将自动通过 macOS 内核沙箱 (sandbox-exec) 启动。".into(),
        );
    }
    if !plist_ok {
        return (
            false,
            true,
            "检测到旧版 LaunchAgent 未启用 sandbox-exec 包装，点击「重载并启用沙箱」即可无感升级为内核沙箱。".into(),
        );
    }
    (
        false,
        true,
        "sing-box 沙箱规则与当前节点配置尚未同步，点击「重载并启用沙箱」即可立即应用。".into(),
    )
}

/// Stage `cfg` + generated Seatbelt `sandbox.sb` under unique names, validate both with
/// `sing-box check` and `sandbox-exec`, then atomically replace both live files (never touches
/// the running process).
pub fn write_checked_live_config_and_sandbox(bin: &Path, cfg: &Value) -> Result<PathBuf, String> {
    let staged_cfg = hub_root()
        .join("sing-box")
        .join(format!("config.staged.{}.json", Uuid::new_v4()));
    let staged_sb = hub_root()
        .join("sing-box")
        .join(format!("sandbox.staged.{}.sb", Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    atomic_write(&staged_cfg, &bytes, 0o600)?;
    if let Err(err) = check_config_with_singbox(bin, &staged_cfg) {
        let _ = fs::remove_file(&staged_cfg);
        return Err(err);
    }
    let sb_text = build_singbox_sandbox_profile(cfg);
    if let Err(err) = atomic_write(&staged_sb, sb_text.as_bytes(), 0o600) {
        let _ = fs::remove_file(&staged_cfg);
        return Err(err);
    }
    if let Err(err) = validate_sandbox_profile_file(&staged_sb) {
        let _ = fs::remove_file(&staged_cfg);
        let _ = fs::remove_file(&staged_sb);
        return Err(err);
    }
    // Staged files are already fsync'd & 0o600; rename directly into place (halves disk fsyncs).
    let live_cfg = singbox_config_path();
    let sb_path = singbox_sandbox_profile_path();
    if let Err(e) = fs::rename(&staged_cfg, &live_cfg) {
        let _ = fs::remove_file(&staged_cfg);
        let _ = fs::remove_file(&staged_sb);
        return Err(format!("原子替换配置失败: {e}"));
    }
    if let Err(e) = fs::rename(&staged_sb, &sb_path) {
        let _ = fs::remove_file(&staged_sb);
        return Err(format!("原子替换沙箱规则失败: {e}"));
    }
    Ok(sb_path)
}

fn write_checked_live_config(bin: &Path, cfg: &Value) -> Result<(), String> {
    write_checked_live_config_and_sandbox(bin, cfg).map(|_| ())
}

fn rule_action(r: &Value) -> Option<&str> {
    r.get("action").and_then(|a| a.as_str())
}

fn has_required_telemetry_reject(rules: &[Value]) -> bool {
    rules.iter().any(|r| {
        rule_action(r) == Some("reject")
            && r.get("domain_suffix")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter().any(|x| x.as_str() == Some("sentry.io"))
                        && arr
                            .iter()
                            .any(|x| x.as_str() == Some("browser-intake-us5-datadoghq.com"))
                })
                .unwrap_or(false)
    })
}

fn is_exact_catchall_reject(r: &Value) -> bool {
    *r == json!({ "network": ["tcp", "udp"], "action": "reject" })
}

/// Top-level: only `log` / `inbounds` / `outbounds` / `route`, plus optional tightly locked
/// `experimental.clash_api` (loopback-only `127.0.0.1:<port>` + secret >= 16 chars, no external_ui).
/// `route` may contain nothing but `rules` (no `final`, `auto_detect_interface`, rule sets ...).
fn verify_top_level_shape(config: &Value, allow_clash_api: bool) -> Option<&Vec<Value>> {
    let root = config.as_object()?;
    if !root.keys().all(|k| {
        ["log", "inbounds", "outbounds", "route"].contains(&k.as_str())
            || (allow_clash_api && k == "experimental")
    }) {
        return None;
    }
    if let Some(exp) = root.get("experimental") {
        parse_verified_clash_api(exp)?;
    }
    let route = root.get("route")?.as_object()?;
    if route.len() != 1 {
        return None;
    }
    let rules = route.get("rules")?.as_array()?;
    if rules.is_empty() {
        return None;
    }
    Some(rules)
}

pub fn verify_standby_fail_closed(config: &Value) -> bool {
    let Some(rules) = verify_top_level_shape(config, false) else {
        return false;
    };
    let inbounds_empty = config
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(false);
    let outbounds_empty = config
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(false);
    if !inbounds_empty || !outbounds_empty {
        return false;
    }
    // Standby may only reject: every rule is a plain reject with whitelisted keys.
    let rules_ok = rules.iter().all(|r| {
        r.as_object()
            .map(|o| {
                o.keys()
                    .all(|k| ["domain_suffix", "network", "action"].contains(&k.as_str()))
            })
            .unwrap_or(false)
            && rule_action(r) == Some("reject")
    });
    rules_ok
        && has_required_telemetry_reject(rules)
        && rules.last().map(is_exact_catchall_reject).unwrap_or(false)
}
pub fn build_single_node_probe_config(node: &ProxyNode, port: u16) -> Result<Value, String> {
    let outbounds = build_node_outbounds(node, "upstream")?;
    Ok(json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "listen_port": port
        }],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {
                    "inbound": ["probe-in"],
                    "action": "sniff"
                },
                {
                    "domain_suffix": TELEMETRY_DOMAINS,
                    "action": "reject"
                },
                {
                    "ip_cidr": ANTHROPIC_BLOCK_V6,
                    "action": "reject"
                },
                {
                    "inbound": ["probe-in"],
                    "network": ["tcp"],
                    "action": "route",
                    "outbound": "upstream"
                },
                {
                    "network": ["tcp", "udp"],
                    "action": "reject"
                }
            ]
        }
    }))
}

/// Strict whitelist verification of a live / probe sing-box config. Any deviation => `false`.
pub fn verify_fail_closed(config: &Value) -> bool {
    let Some(rules) = verify_top_level_shape(config, true) else {
        return false;
    };

    let stats_port = config
        .get("experimental")
        .and_then(parse_verified_clash_api)
        .map(|(p, _)| p);

    // ---- inbounds: loopback-only `mixed`, unique tags, never on a well-known local proxy port
    let Some(inbounds) = config.get("inbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    if inbounds.is_empty() {
        return false;
    }
    let mut inbound_tags: HashSet<&str> = HashSet::new();
    for ib in inbounds {
        let Some(obj) = ib.as_object() else {
            return false;
        };
        if !obj
            .keys()
            .all(|k| ["type", "tag", "listen", "listen_port"].contains(&k.as_str()))
        {
            return false;
        }
        if obj.get("type").and_then(|v| v.as_str()) != Some("mixed")
            || obj.get("listen").and_then(|v| v.as_str()) != Some("127.0.0.1")
        {
            return false;
        }
        let Some(port) = obj.get("listen_port").and_then(|v| v.as_u64()) else {
            return false;
        };
        if !(1..=65535).contains(&port)
            || KNOWN_LOCAL_PROXY_PORTS.contains(&(port as u16))
            || stats_port == Some(port as u16)
        {
            return false;
        }
        let tag = obj.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        if tag.is_empty() || !inbound_tags.insert(tag) {
            return false;
        }
    }

    // ---- outbounds: only vless/vmess/http/socks; `-jump` = loopback HTTP relay, nothing else
    let Some(outbounds) = config.get("outbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    if outbounds.is_empty() {
        return false;
    }
    let mut by_tag: HashMap<&str, &Value> = HashMap::new();
    for o in outbounds {
        let typ = o.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !["vless", "vmess", "http", "socks"].contains(&typ) {
            return false;
        }
        let tag = o.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        if tag.is_empty() || by_tag.insert(tag, o).is_some() {
            return false;
        }
    }
    let is_jump_tag = |t: &str| t.ends_with("-jump");
    // sing-box's implicit default outbound is the first one: never a local jump or the Clash path.
    if outbounds[0]
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|t| is_jump_tag(t) || t == NORMAL_OUTBOUND_TAG)
        .unwrap_or(true)
    {
        return false;
    }
    for o in outbounds {
        let typ = o.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let tag = o.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let server = o.get("server").and_then(|v| v.as_str()).unwrap_or("");
        if server.is_empty() || !outbound_port_valid(o) {
            return false;
        }
        if is_jump_tag(tag) || tag == NORMAL_OUTBOUND_TAG {
            if typ != "http" || !is_loopback_ip_literal(server) || o.get("detour").is_some() {
                return false;
            }
            continue;
        }
        // Outbounds pointing at private/loopback servers must be jumps.
        if is_private_or_local_host(server) {
            return false;
        }
        let detour = o.get("detour");
        if let Some(d) = detour {
            let Some(dt) = d.as_str() else {
                return false;
            };
            let Some(target) = by_tag.get(dt) else {
                return false;
            };
            if !is_jump_tag(dt)
                || target.get("type").and_then(|v| v.as_str()) != Some("http")
                || !target
                    .get("server")
                    .and_then(|v| v.as_str())
                    .map(is_loopback_ip_literal)
                    .unwrap_or(false)
            {
                return false;
            }
        }
        if exit_outbound_security_error(typ, o, detour.is_some(), tag).is_some() {
            return false;
        }
    }

    // ---- route rules
    if rules.len() < 3 || rule_action(&rules[0]) != Some("sniff") {
        return false;
    }
    if !rules.last().map(is_exact_catchall_reject).unwrap_or(false) {
        return false;
    }
    if !has_required_telemetry_reject(rules) {
        return false;
    }
    const RULE_KEYS: &[&str] = &[
        "inbound",
        "network",
        "action",
        "outbound",
        "domain_suffix",
        "ip_cidr",
    ];
    for r in rules {
        let Some(obj) = r.as_object() else {
            return false;
        };
        // No logical / inverted / rule-set rules: plain whitelisted matchers only.
        if !obj.keys().all(|k| RULE_KEYS.contains(&k.as_str())) {
            return false;
        }
        if let Some(inb) = obj.get("inbound") {
            let Some(arr) = inb.as_array() else {
                return false;
            };
            if arr.is_empty()
                || !arr
                    .iter()
                    .all(|t| t.as_str().map(|s| inbound_tags.contains(s)).unwrap_or(false))
            {
                return false;
            }
        }
        // Any rule naming an outbound must be a route rule targeting an existing non-jump outbound.
        if let Some(out) = obj.get("outbound") {
            let Some(tag) = out.as_str() else {
                return false;
            };
            if !by_tag.contains_key(tag) || is_jump_tag(tag) || rule_action(r) != Some("route") {
                return false;
            }
        }
        match rule_action(r) {
            Some("sniff") | Some("reject") => {}
            Some("route") => {
                // Strict 1:1, TCP only (UDP / QUIC / STUN fall through to the final reject).
                let tcp_only = obj
                    .get("network")
                    .and_then(|n| n.as_array())
                    .map(|arr| arr.len() == 1 && arr[0].as_str() == Some("tcp"))
                    .unwrap_or(false);
                let single_inbound = obj
                    .get("inbound")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() == 1)
                    .unwrap_or(false);
                if !tcp_only || !single_inbound || obj.get("outbound").is_none() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    verify_split_rules(rules, &inbound_tags)
}

/// The split invariants: residential inbounds keep the full telemetry reject and never reach Clash;
/// a split inbound reaches Clash only after Claude (and, for Antigravity, Google) was dealt with.
fn verify_split_rules(rules: &[Value], inbound_tags: &HashSet<&str>) -> bool {
    let strings = |r: &Value, key: &str| -> Vec<String> {
        r.get(key)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default()
    };
    let covers = |r: &Value, key: &str, wanted: &[&str]| {
        let have = strings(r, key);
        wanted.iter().all(|w| have.iter().any(|h| h == w))
    };
    let applies = |r: &Value, tag: &str| r.get("inbound").is_none() || strings(r, "inbound").iter().any(|t| t == tag);
    let cidrs: Vec<&str> = ANTHROPIC_BLOCK_V4
        .iter()
        .chain(ANTHROPIC_BLOCK_V6)
        .copied()
        .collect();

    for r in rules {
        if r.get("outbound").and_then(|v| v.as_str()) == Some(NORMAL_OUTBOUND_TAG) {
            let list = strings(r, "inbound");
            if list.len() != 1 || !list[0].starts_with(SPLIT_TAG_PREFIX) {
                return false;
            }
        }
    }
    for tag in inbound_tags {
        if !tag.starts_with(SPLIT_TAG_PREFIX) {
            let telemetry_covered = rules
                .iter()
                .any(|r| applies(r, tag) && has_required_telemetry_reject(std::slice::from_ref(r)));
            if !telemetry_covered {
                return false;
            }
            continue;
        }
        let mut telemetry_done = false;
        let mut claude_done = false;
        let mut google_done = *tag != ANTIGRAVITY_SPLIT_TAG;
        for r in rules.iter().filter(|r| applies(r, tag)) {
            let to_clash = r.get("outbound").and_then(|v| v.as_str()) == Some(NORMAL_OUTBOUND_TAG);
            if to_clash {
                if !telemetry_done || !claude_done || !google_done {
                    return false;
                }
                continue;
            }
            if rule_action(r) == Some("reject") && covers(r, "domain_suffix", CLAUDE_TELEMETRY_HOSTS) {
                telemetry_done = true;
            }
            if covers(r, "domain_suffix", CLAUDE_REJECT_DOMAINS) && covers(r, "ip_cidr", &cidrs) {
                if !telemetry_done {
                    return false;
                }
                claude_done = true;
            }
            if covers(r, "domain_suffix", ANTIGRAVITY_DOMAINS) {
                google_done = true;
            }
        }
    }
    true
}
pub fn check_config_with_singbox(bin: &Path, cfg_path: &Path) -> Result<(), String> {
    let out = Command::new(bin)
        .args(["check", "-c"])
        .arg(cfg_path)
        .output()
        .map_err(|e| format!("执行 sing-box check 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "sing-box 配置校验未通过: {}{}",
            stderr.trim(),
            stdout.trim()
        ));
    }
    Ok(())
}

fn ensure_secure_log_file(log_path: &Path) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() > 5 * 1024 * 1024 {
            let _ = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(log_path);
        }
        let _ = fs::set_permissions(log_path, fs::Permissions::from_mode(0o600));
    } else if let Ok(f) = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .open(log_path)
    {
        drop(f);
        let _ = fs::set_permissions(log_path, fs::Permissions::from_mode(0o600));
    }
}

fn is_managed_singbox_cmd(cmd: &str, expected_cfg: &str) -> bool {
    cmd.contains("sing-box") && cmd.contains(" run ") && cmd.contains(expected_cfg)
}

fn is_managed_singbox_pid(pid: u32) -> bool {
    let expected_cfg = singbox_config_path().to_string_lossy().to_string();
    sys_fast::pid_command_line(pid)
        .is_some_and(|cmd| is_managed_singbox_cmd(&cmd, &expected_cfg))
}

/// Every running managed hub sing-box (LaunchAgent job, detached fallback, in-app child).
fn find_all_hub_singbox_pids_opt(force_fresh: bool) -> Vec<u32> {
    let expected_cfg = singbox_config_path().to_string_lossy().to_string();
    if force_fresh {
        sys_fast::process_snapshot_fresh()
            .into_iter()
            .filter(|(_, cmd)| is_managed_singbox_cmd(cmd, &expected_cfg))
            .map(|(pid, _)| pid)
            .collect()
    } else {
        let snap = sys_fast::process_snapshot();
        snap.iter()
            .filter(|(_, cmd)| is_managed_singbox_cmd(cmd, &expected_cfg))
            .map(|(pid, _)| *pid)
            .collect()
    }
}

fn find_all_hub_singbox_pids() -> Vec<u32> {
    find_all_hub_singbox_pids_opt(false)
}

fn find_running_hub_singbox_pid() -> Option<u32> {
    find_all_hub_singbox_pids().into_iter().next()
}

fn find_running_hub_singbox_pid_fresh() -> Option<u32> {
    find_all_hub_singbox_pids_opt(true).into_iter().next()
}

/// Fast native listening TCP port -> owning PIDs map (macOS libproc, <1µs cached / ~6-8ms fresh).
/// Falls back to `/usr/sbin/lsof` only if native libproc is unavailable.
fn listening_port_owners(force_fresh: bool) -> Option<Arc<HashMap<u16, HashSet<u32>>>> {
    if let Some(map) = sys_fast::listening_tcp_port_owners(force_fresh) {
        return Some(map);
    }
    // Portable lsof fallback
    let mut child = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-b", "-w", "-iTCP", "-sTCP:LISTEN", "-Fpn"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut poll_ms = 10u64;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(40);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out_bytes = reader.join().ok()?;
    let _ = child.wait();
    let mut map: HashMap<u16, HashSet<u32>> = HashMap::new();
    let mut cur: Option<u32> = None;
    for line in String::from_utf8_lossy(&out_bytes).lines() {
        if let Some(p) = line.strip_prefix('p') {
            cur = p.trim().parse::<u32>().ok();
        } else if let Some(name) = line.strip_prefix('n') {
            let port = name
                .rsplit(':')
                .next()
                .and_then(|s| s.trim().parse::<u16>().ok());
            if let (Some(pid), Some(port)) = (cur, port) {
                map.entry(port).or_default().insert(pid);
            }
        }
    }
    Some(Arc::new(map))
}

fn foreign_held_ports_with_owners(
    ports: &[u16],
    owners: Option<&HashMap<u16, HashSet<u32>>>,
) -> Vec<u16> {
    if ports.is_empty() {
        return Vec::new();
    }
    let mut managed_cache: HashMap<u32, bool> = HashMap::new();
    let mut foreign = Vec::new();
    for &port in ports {
        let pids = owners.and_then(|m| m.get(&port));
        let is_foreign = match pids {
            Some(set) if !set.is_empty() => set.iter().any(|pid| {
                !*managed_cache
                    .entry(*pid)
                    .or_insert_with(|| is_managed_singbox_pid(*pid))
            }),
            _ => is_port_listening(port),
        };
        if is_foreign {
            foreign.push(port);
        }
    }
    foreign
}

/// Subset of `ports` that are listening but NOT exclusively held by the managed hub sing-box:
/// any foreign pid on the port (127.0.0.1, ::1 or wildcard), or a listener whose owner is not
/// visible to us (other user / root), or lsof unavailable while the port is listening.
fn foreign_held_ports(ports: &[u16]) -> Vec<u16> {
    if ports.is_empty() {
        return Vec::new();
    }
    let owners = listening_port_owners(false);
    foreign_held_ports_with_owners(ports, owners.as_deref())
}

fn foreign_held_ports_fresh(ports: &[u16]) -> Vec<u16> {
    if ports.is_empty() {
        return Vec::new();
    }
    let owners = listening_port_owners(true);
    foreign_held_ports_with_owners(ports, owners.as_deref())
}

/// `true` only if 127.0.0.1:`port` is listening AND every process listening on that port (any
/// local address) is the hub's own managed sing-box (no foreign or invisible listener).
pub fn hub_owns_port(port: u16) -> bool {
    let owners = listening_port_owners(false);
    let has_in_owners = owners
        .as_deref()
        .and_then(|m| m.get(&port))
        .is_some_and(|s| !s.is_empty());
    if !has_in_owners && !is_port_listening(port) {
        return false;
    }
    foreign_held_ports_with_owners(&[port], owners.as_deref()).is_empty()
}

/// `true` only if 127.0.0.1:`port` is listening AND `pid` is the only process listening on it
/// (any local address). For the temporary inspector sing-box, which `hub_owns_port` rejects.
pub fn port_held_only_by_pid(port: u16, pid: u32) -> bool {
    // Instant real-time check (~30µs): if `pid` doesn't hold `port`, fail immediately.
    if !sys_fast::pid_listens_on_tcp_port(pid, port) {
        return false;
    }
    // Confirm loopback reachability and that NO other PID shares the port.
    if std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(50),
    )
    .is_err()
    {
        return false;
    }
    listening_port_owners(true)
        .and_then(|m| m.get(&port).cloned())
        .is_some_and(|set| !set.is_empty() && set.iter().all(|p| *p == pid))
}

/// End the sessions configured to use any of `ports` (official accounts' Claude + isolated Chrome,
/// Magpie bindings' Claude, the Magpie sign-in browser) so none of them keeps connecting to a port
/// that a foreign listener can receive.
/// Watchdog (user-approved): if any account / Magpie binding / sign-in slot port is now held by a
/// process other than the hub's own sing-box, kill the sessions pinned to it so their traffic can
/// never flow through that program. A port that is simply not listening is left alone (refused =
/// already fail-closed; also avoids killing sessions during a normal reload gap). One lsof call.
pub fn kill_sessions_on_foreign_ports(state: &AppState) -> Vec<u16> {
    let mut ports: Vec<u16> = state
        .accounts
        .iter()
        .filter(|a| a.kind == AccountKind::Official)
        .filter_map(|a| a.local_port)
        .chain(state.magpie_bindings.iter().filter_map(|b| b.local_port))
        .chain(state.magpie_signin_slot.as_ref().map(|s| s.local_port))
        .chain(state.service_accounts.iter().filter_map(|a| a.local_port))
        .chain(split_ports(state))
        .filter(|p| *p != 0)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    let mut foreign = foreign_held_ports(&ports);
    if !foreign.is_empty() {
        // Confirm with a second fresh snapshot: a sing-box restart between lsof and ps (or a one-off
        // scan race) looks foreign exactly once and must not kill every legitimate session.
        std::thread::sleep(Duration::from_millis(1500));
        let again = foreign_held_ports_fresh(&foreign);
        foreign.retain(|p| again.contains(p));
    }
    if !foreign.is_empty() {
        terminate_sessions_on_ports(state, &foreign);
    }
    foreign
}

/// Watchdog helper for a single port: listening AND not held exclusively by its expected owner
/// (the hub sing-box, or `inspector_pid` for a temporary inspector). Not listening => false.
pub fn port_taken_by_foreign(port: u16, inspector_pid: Option<u32>) -> bool {
    match inspector_pid {
        None => !foreign_held_ports(&[port]).is_empty(),
        Some(pid) => is_port_listening(port) && !port_held_only_by_pid(port, pid),
    }
}

fn terminate_sessions_on_ports(state: &AppState, ports: &[u16]) {
    for acc in &state.accounts {
        let hit = |p: u16| ports.contains(&p) || split_port(p).is_some_and(|s| ports.contains(&s));
        if acc.kind == AccountKind::Official && acc.local_port.is_some_and(hit) {
            let _ = crate::accounts::terminate_account_processes(acc);
        }
    }
    for b in &state.magpie_bindings {
        if b.local_port.is_some_and(|p| ports.contains(&p)) {
            let _ = crate::magpie_bridge::terminate_magpie_binding_processes(&b.id);
        }
    }
    if let Some(ref slot) = state.magpie_signin_slot {
        if ports.contains(&slot.local_port) {
            crate::magpie_bridge::kill_signin_slot_browser(slot);
        }
    }
    for acc in &state.service_accounts {
        if acc.local_port.is_some_and(|p| ports.contains(&p)) {
            let _ = crate::antigravity::terminate_service_account_chrome(acc);
        }
    }
    if antigravity_split_port(state).is_some_and(|p| ports.contains(&p)) {
        crate::ag_guard::terminate_all();
    }
}

fn terminate_pid_gracefully(pid: u32) {
    if !is_managed_singbox_pid(pid) {
        return;
    }
    let _ = sys_fast::send_signal(pid, sys_fast::SIGTERM);
    let survivors = sys_fast::wait_pids_exit(&[pid], Duration::from_secs(2));
    if !survivors.is_empty() && is_managed_singbox_pid(pid) {
        let _ = sys_fast::send_signal(pid, sys_fast::SIGKILL);
    }
    sys_fast::invalidate_process_cache();
    sys_fast::invalidate_port_cache();
}

fn is_managed_inspector_pid(pid: u32, cfg_path: &Path) -> bool {
    let expected = cfg_path.to_string_lossy().to_string();
    sys_fast::pid_command_line(pid)
        .is_some_and(|cmd| cmd.contains("sing-box") && cmd.contains(&expected))
}

#[allow(dead_code)]
fn parse_ps_etime_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.trim().parse::<u64>().ok()?, r.trim()),
        None => (0, s),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [m, sec] => Some(days * 86_400 + m * 60 + sec),
        [h, m, sec] => Some(days * 86_400 + h * 3_600 + m * 60 + sec),
        _ => None,
    }
}

/// Returns `true` if `pid` has been running noticeably longer (> 5s) than `cfg_path` has been on disk,
/// meaning `config.json` was overwritten without restarting the running `sing-box` process.
fn is_pid_older_than_config(pid: u32, cfg_path: &Path) -> bool {
    let Ok(meta) = fs::metadata(cfg_path) else {
        return false;
    };
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    if let Some(pid_start) = sys_fast::pid_start_epoch_secs(pid) {
        let cfg_mtime = mtime
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return cfg_mtime > pid_start.saturating_add(5);
    }
    let Ok(cfg_age) = mtime.elapsed() else {
        return false;
    };
    let Ok(out) = Command::new("/bin/ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "etime="])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Some(proc_secs) = parse_ps_etime_secs(&String::from_utf8_lossy(&out.stdout)) else {
        return false;
    };
    proc_secs > cfg_age.as_secs().saturating_add(5)
}

fn is_live_config_in_sync_preloaded(
    state: &AppState,
    running_pid: Option<u32>,
    disk_val: Option<&Value>,
    launch_agent_loaded: Option<bool>,
) -> bool {
    let cfg_path = singbox_config_path();
    let owned_arc;
    let disk_val = match disk_val {
        Some(v) => v,
        None => {
            let Some((arc, _)) = read_cached_disk_config(&cfg_path) else {
                return false;
            };
            owned_arc = arc;
            owned_arc.as_ref()
        }
    };
    let log_path = singbox_log_path();
    let Ok((expected_val, _)) = build_multi_account_or_standby_config(state, Some(&log_path)) else {
        return false;
    };
    if *disk_val != expected_val {
        return false;
    }
    let sb_path = singbox_sandbox_profile_path();
    let expected_sb = build_singbox_sandbox_profile(&expected_val);
    let Some(disk_sb) = read_cached_sandbox_text(&sb_path) else {
        return false;
    };
    if disk_sb.as_str() != expected_sb.as_str() {
        return false;
    }
    let la_loaded = launch_agent_loaded.unwrap_or_else(is_launch_agent_loaded);
    if la_loaded {
        if let Some(bin) = find_singbox_binary() {
            if !is_launch_agent_plist_sandboxed(&bin, &cfg_path, &sb_path) {
                return false;
            }
        }
    }
    if let Some(pid) = running_pid {
        if is_pid_older_than_config(pid, &cfg_path) || is_pid_older_than_config(pid, &sb_path) {
            return false;
        }
    }
    true
}

fn is_live_config_in_sync_with_pid(state: &AppState, running_pid: Option<u32>) -> bool {
    is_live_config_in_sync_preloaded(state, running_pid, None, None)
}

/// Compare the live `sing-box/config.json` on disk (and the running `sing-box` PID's age) against
/// what `state` expects, so the app can immediately detect & auto-heal any config drift (e.g. UI
/// shows SOCKS5 while sing-box is still running an older HTTP config!).
pub fn is_live_config_in_sync(state: &AppState) -> bool {
    is_live_config_in_sync_with_pid(state, find_running_hub_singbox_pid())
}

pub fn terminate_inspector_process(pid: u32, cfg_path: &Path) {
    if is_managed_inspector_pid(pid, cfg_path) {
        let _ = sys_fast::send_signal(pid, sys_fast::SIGTERM);
        let survivors = sys_fast::wait_pids_exit(&[pid], Duration::from_secs(2));
        if !survivors.is_empty() && is_managed_inspector_pid(pid, cfg_path) {
            let _ = sys_fast::send_signal(pid, sys_fast::SIGKILL);
        }
        sys_fast::invalidate_process_cache();
        sys_fast::invalidate_port_cache();
    }
    let _ = fs::remove_file(cfg_path);
}

impl SingboxManager {
    /// Lightweight running-state check (~0.02-0.5ms) without building full `EngineStatus`.
    pub fn is_running_fast(&self) -> bool {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(c) = guard.as_mut() {
                match c.try_wait() {
                    Ok(None) => return true,
                    Ok(Some(_)) | Err(_) => {
                        *guard = None;
                    }
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(singbox_pid_path()) {
            if let Ok(p) = raw.trim().parse::<u32>() {
                if is_managed_singbox_pid(p) {
                    return true;
                }
            }
        }
        find_running_hub_singbox_pid().is_some()
    }

    pub fn cleanup_inspector_proxies(&self) {
        let items: Vec<(u32, PathBuf)> = self
            .inspector_procs
            .lock()
            .map(|mut list| list.drain(..).collect())
            .unwrap_or_default();
        if items.is_empty() {
            return;
        }
        // Send SIGTERM to all inspector PIDs in parallel, then wait once.
        let mut active: Vec<(u32, PathBuf)> = Vec::new();
        for (pid, cfg_path) in items {
            if is_managed_inspector_pid(pid, &cfg_path) {
                let _ = sys_fast::send_signal(pid, sys_fast::SIGTERM);
                active.push((pid, cfg_path));
            } else {
                let _ = fs::remove_file(&cfg_path);
            }
        }
        if !active.is_empty() {
            let pids: Vec<u32> = active.iter().map(|(p, _)| *p).collect();
            let survivors = sys_fast::wait_pids_exit(&pids, Duration::from_secs(2));
            for (pid, cfg_path) in active {
                if survivors.contains(&pid) && is_managed_inspector_pid(pid, &cfg_path) {
                    let _ = sys_fast::send_signal(pid, sys_fast::SIGKILL);
                }
                let _ = fs::remove_file(&cfg_path);
            }
            sys_fast::invalidate_process_cache();
            sys_fast::invalidate_port_cache();
        }
    }

    pub fn inspector_registry(&self) -> Arc<Mutex<Vec<(u32, PathBuf)>>> {
        Arc::clone(&self.inspector_procs)
    }

    /// Spawn a temporary fail-closed single-node sing-box proxy for opening ip.net.coffee/claude/
    /// in a disposable isolated Chrome window when the node isn't bound to a running engine port.
    pub fn spawn_inspector_proxy(&self, node: &ProxyNode) -> Result<(u16, u32, PathBuf), String> {
        self.spawn_inspector_proxy_with_log(node, None)
    }

    /// Same as `spawn_inspector_proxy`, optionally capturing sing-box stderr (`ERROR`/`WARN`
    /// connection diagnostics) into a 0o600 log file owned by the caller.
    pub fn spawn_inspector_proxy_with_log(
        &self,
        node: &ProxyNode,
        stderr_log: Option<&Path>,
    ) -> Result<(u16, u32, PathBuf), String> {
        ensure_hub_dirs()?;
        let bin = find_singbox_binary()
            .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」中一键安装。".to_string())?;
        let port = allocate_ephemeral_port()?;
        let cfg = build_single_node_probe_config(node, port)?;
        if !verify_fail_closed(&cfg) {
            return Err("安全拦截：临时检测代理未通过 fail-closed 校验，已中止！".to_string());
        }

        let tmp_cfg = hub_root()
            .join("runtime")
            .join(format!("inspect-{}.json", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
        atomic_write_fast(&tmp_cfg, &bytes, 0o600)?;

        if let Err(err) = check_config_with_singbox(&bin, &tmp_cfg) {
            let _ = fs::remove_file(&tmp_cfg);
            return Err(err);
        }

        let stderr_cfg = match stderr_log {
            Some(p) => {
                let f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(p)
                    .map_err(|e| {
                        let _ = fs::remove_file(&tmp_cfg);
                        format!("创建临时 sing-box 日志文件失败: {e}")
                    })?;
                Stdio::from(f)
            }
            None => Stdio::null(),
        };

        let sb_profile = build_singbox_sandbox_profile(&cfg);
        let mut child = Command::new(SANDBOX_EXEC_BIN)
            .args(["-p", &sb_profile])
            .arg(&bin)
            .args(["run", "-c"])
            .arg(&tmp_cfg)
            .stdout(Stdio::null())
            .stderr(stderr_cfg)
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_cfg);
                format!("启动临时检测 sing-box (sandbox-exec) 失败: {e}")
            })?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut delay_ms = 15u64;
        while Instant::now() < deadline {
            if let Ok(Some(st)) = child.try_wait() {
                let _ = fs::remove_file(&tmp_cfg);
                let tail = stderr_log
                    .and_then(|p| fs::read_to_string(p).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                return match tail {
                    Some(t) => Err(format!("临时检测 sing-box 异常退出 ({st}): {t}")),
                    None => Err(format!("临时检测 sing-box 异常退出 ({st})")),
                };
            }
            if std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(50),
            )
            .is_ok()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(delay_ms));
            delay_ms = (delay_ms * 2).min(60);
        }

        if std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(50),
        )
        .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&tmp_cfg);
            return Err("临时检测 sing-box 未能正常监听端口".to_string());
        }
        sys_fast::invalidate_port_cache();
        sys_fast::invalidate_process_cache();

        // Reap child asynchronously once it is later terminated so it never lingers as a zombie
        std::thread::spawn(move || {
            let _ = child.wait();
        });

        if let Ok(mut list) = self.inspector_procs.lock() {
            list.push((pid, tmp_cfg.clone()));
        }

        Ok((port, pid, tmp_cfg))
    }

    fn stop_in_app_unlocked(&self) -> Result<(), String> {
        let mut guard = self.child.lock().map_err(|e| e.to_string())?;
        if let Some(mut child) = guard.take() {
            let pid = child.id();
            let _ = sys_fast::send_signal(pid, sys_fast::SIGTERM);
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut exited = false;
            let mut delay_ms = 10u64;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(50);
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
            sys_fast::invalidate_process_cache();
            sys_fast::invalidate_port_cache();
        }
        let pid_file = singbox_pid_path();
        if let Ok(raw) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                if !is_launch_agent_loaded() {
                    terminate_pid_gracefully(pid);
                }
            }
            let _ = fs::remove_file(&pid_file);
        }
        Ok(())
    }

    pub fn stop_in_app_only(&self) -> Result<(), String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        self.cleanup_inspector_proxies();
        self.stop_in_app_unlocked()
    }

    /// Clean up ONLY disposable IP-checker inspector proxies when closing/quitting/restarting the GUI.
    /// NEVER kills the main `sing-box` daemon carrying active Claude traffic!
    pub fn cleanup_inspector_only(&self) {
        if let Ok(_lock) = self.lifecycle_lock.lock() {
            self.cleanup_inspector_proxies();
        }
    }

    pub fn stop(&self) -> Result<(), String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        self.stop_all_unlocked()
    }

    fn stop_all_unlocked(&self) -> Result<(), String> {
        self.cleanup_inspector_proxies();
        self.stop_in_app_unlocked()?;
        if sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, true).0 {
            let domain = format!("gui/{}/{LAUNCH_AGENT_LABEL}", current_uid());
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", &domain])
                .output();
            sys_fast::invalidate_launchctl_cache();
        }
        if let Some(pid) = find_running_hub_singbox_pid_fresh() {
            terminate_pid_gracefully(pid);
        }
        sys_fast::invalidate_all_runtime_caches();
        Ok(())
    }

    fn spawn_detached_unlocked(
        &self,
        bin: &Path,
        live_cfg_path: &Path,
        sb_path: &Path,
    ) -> Result<(), String> {
        self.stop_in_app_unlocked()?;
        if let Some(pid) = find_running_hub_singbox_pid() {
            terminate_pid_gracefully(pid);
        }

        // Spawn detached in its own process group (process_group(0)) inside Seatbelt sandbox-exec
        // so closing or quitting Claude Proxy Hub GUI NEVER kills sing-box or drops kernel confinement.
        let child = Command::new(SANDBOX_EXEC_BIN)
            .arg("-f")
            .arg(sb_path)
            .arg(bin)
            .args(["run", "-c"])
            .arg(live_cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("启动 sing-box (sandbox-exec) 进程失败: {e}"))?;

        let pid = child.id();
        let _ = atomic_write(&singbox_pid_path(), pid.to_string().as_bytes(), 0o600);
        *self.child.lock().map_err(|e| e.to_string())? = Some(child);
        *self.last_error.lock().unwrap() = None;
        Ok(())
    }

    pub fn start_or_reload(&self, state: &AppState) -> Result<EngineStatus, String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        let reloading_guard = self.begin_reload();
        ensure_hub_dirs()?;
        let bin = find_singbox_binary()
            .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」点击一键下载。".to_string())?;

        let log_path = singbox_log_path();
        ensure_secure_log_file(&log_path);

        let plist_path = launch_agent_plist_path();
        // Bindings whose node is refused are left out (their ports stay closed) and reported.
        let (built, refused) = build_live_config(state, &log_path)?;
        let Some((cfg, is_standby)) = built else {
            let mut msg = no_inbound_error(&refused);
            if !refused.is_empty() {
                // Every binding was refused and no standby config is allowed: nothing may keep
                // serving the previous port -> node mapping.
                let _ = self.stop_all_unlocked();
                msg.push_str("。为防止继续使用旧的端口映射，已停止引擎");
                *self.last_error.lock().unwrap() = Some(msg.clone());
            }
            return Err(msg);
        };
        verify_live_config(&cfg, is_standby)?;

        // Stage with unique filename & validate both config.json and sandbox.sb before touching running instance
        let sb_path = match write_checked_live_config_and_sandbox(&bin, &cfg) {
            Ok(p) => p,
            Err(err) => {
                *self.last_error.lock().unwrap() = Some(err.clone());
                return Err(err);
            }
        };
        let live_cfg_path = singbox_config_path();

        // If LaunchAgent is loaded (or plist exists and isn't disabled by macOS BTM), coordinate via launchctl.
        // Automatically upgrades legacy pre-sandbox plists to `/usr/bin/sandbox-exec -f sandbox.sb`.
        // If macOS Login Items temporarily blocks bootstrap, fall back cleanly to sandboxed detached spawn!

        let mut prev_pid: Option<u32> = None;
        let mut awaited_new_pid = false;

        let (la_loaded, la_pid) = sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, true);
        if la_loaded {
            self.stop_in_app_unlocked()?;
            // A leftover detached / pid-file sing-box that is not launchd's own job would survive
            // `kickstart -k` and keep serving the old mapping: terminate it first.
            let job_pid = la_pid;
            for pid in find_all_hub_singbox_pids_opt(true) {
                if Some(pid) != job_pid {
                    terminate_pid_gracefully(pid);
                }
            }
            prev_pid = job_pid;
            let domain = format!("gui/{}", current_uid());
            let service = format!("{domain}/{LAUNCH_AGENT_LABEL}");
            if !is_launch_agent_plist_sandboxed(&bin, &live_cfg_path, &sb_path) {
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &service])
                    .output();
                if let Some(pid) = job_pid {
                    terminate_pid_gracefully(pid);
                }
                let unload_deadline = Instant::now() + Duration::from_millis(1500);
                while Instant::now() < unload_deadline
                    && sys_fast::launchctl_service_info(LAUNCH_AGENT_LABEL, true).0
                {
                    std::thread::sleep(Duration::from_millis(40));
                }
                let plist_xml = build_launch_agent_plist_xml(&bin, &live_cfg_path, &sb_path);
                atomic_write(&plist_path, plist_xml.as_bytes(), 0o644)?;
                let _ = Command::new("/bin/launchctl")
                    .args(["enable", &service])
                    .output();
                let out = Command::new("/bin/launchctl")
                    .args(["bootstrap", &domain])
                    .arg(&plist_path)
                    .output()
                    .map_err(|e| format!("升级 LaunchAgent 沙箱失败: {e}"))?;
                sys_fast::invalidate_launchctl_cache();
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let btm_blocked = is_launch_agent_disabled_by_system()
                        || stderr.contains("125")
                        || stderr.contains("126")
                        || stderr.to_ascii_lowercase().contains("not permitted");
                    if btm_blocked {
                        self.spawn_detached_unlocked(&bin, &live_cfg_path, &sb_path)?;
                    } else {
                        let err = format!("升级 LaunchAgent 沙箱失败: {stderr}");
                        *self.last_error.lock().unwrap() = Some(err.clone());
                        return Err(err);
                    }
                } else {
                    *self.last_error.lock().unwrap() = None;
                }
            } else {
                let out = Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", &service])
                    .output()
                    .map_err(|e| format!("重启 LaunchAgent sing-box 失败: {e}"))?;
                sys_fast::invalidate_launchctl_cache();
                if !out.status.success() {
                    let err = format!(
                        "launchctl kickstart 失败: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                    *self.last_error.lock().unwrap() = Some(err.clone());
                    return Err(err);
                }
                *self.last_error.lock().unwrap() = None;
            }
            // After `kickstart -k` or plist re-bootstrap, launchd must run a NEW job process.
            awaited_new_pid = true;
        } else if plist_path.is_file() && !is_launch_agent_disabled_by_system() {
            self.stop_in_app_unlocked()?;
            if let Some(pid) = find_running_hub_singbox_pid_fresh() {
                terminate_pid_gracefully(pid);
            }
            if !is_launch_agent_plist_sandboxed(&bin, &live_cfg_path, &sb_path) {
                let plist_xml = build_launch_agent_plist_xml(&bin, &live_cfg_path, &sb_path);
                atomic_write(&plist_path, plist_xml.as_bytes(), 0o644)?;
            }
            let domain = format!("gui/{}", current_uid());
            let service = format!("{domain}/{LAUNCH_AGENT_LABEL}");
            let _ = Command::new("/bin/launchctl")
                .args(["enable", &service])
                .output();
            let out = Command::new("/bin/launchctl")
                .args(["bootstrap", &domain])
                .arg(&plist_path)
                .output()
                .map_err(|e| format!("bootstrap LaunchAgent 失败: {e}"))?;
            sys_fast::invalidate_launchctl_cache();
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let btm_blocked = is_launch_agent_disabled_by_system()
                    || stderr.contains("125")
                    || stderr.contains("126")
                    || stderr.to_ascii_lowercase().contains("not permitted");
                if btm_blocked {
                    // Fall back to sandboxed detached background daemon so live Claude never disconnects while waiting for macOS BTM approval
                    self.spawn_detached_unlocked(&bin, &live_cfg_path, &sb_path)?;
                } else {
                    let err = format!("launchctl bootstrap 失败: {stderr}");
                    *self.last_error.lock().unwrap() = Some(err.clone());
                    return Err(err);
                }
            } else {
                *self.last_error.lock().unwrap() = None;
            }
        } else {
            self.spawn_detached_unlocked(&bin, &live_cfg_path, &sb_path)?;
        }

        // Wait up to 4 seconds for every inbound port of the config just written to come online
        // (refused bindings have no inbound, so their ports are not expected).
        let mut expected_ports: Vec<u16> = cfg
            .get("inbounds")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|ib| ib.get("listen_port").and_then(|p| p.as_u64()))
                    .map(|p| p as u16)
                    .collect()
            })
            .unwrap_or_default();
        expected_ports.sort_unstable();
        expected_ports.dedup();

        let tcp_ready = |p: u16| -> bool {
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                Duration::from_millis(50),
            )
            .is_ok()
        };

        let deadline = Instant::now() + Duration::from_millis(7000);
        let mut pid_ready = !awaited_new_pid;
        let mut all_ports_ready = false;
        let mut wait_ms = 20u64;
        while Instant::now() < deadline {
            pid_ready = !awaited_new_pid
                || find_running_hub_singbox_pid_fresh().is_some_and(|p| Some(p) != prev_pid);
            if pid_ready && expected_ports.iter().all(|p| tcp_ready(*p)) {
                all_ports_ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(wait_ms));
            wait_ms = (wait_ms * 2).min(100);
        }
        sys_fast::invalidate_process_cache();
        sys_fast::invalidate_port_cache();
        sys_fast::invalidate_launchctl_cache();

        if !pid_ready {
            // The old process may still be serving the previous mapping: fail closed.
            let _ = self.stop_all_unlocked();
            let msg = "安全拦截：LaunchAgent 重启 sing-box 后没有出现新的进程（旧配置可能仍在运行），已停止引擎。请点击「启动/重载引擎」重试".to_string();
            *self.last_error.lock().unwrap() = Some(msg.clone());
            return Err(msg);
        }

        // Verify in-app child process didn't immediately crash
        {
            let mut guard = self.child.lock().map_err(|e| e.to_string())?;
            if let Some(c) = guard.as_mut() {
                if let Ok(Some(exit_status)) = c.try_wait() {
                    *guard = None;
                    let tail = read_log_tail(20);
                    let msg = format!(
                        "sing-box 启动后异常退出 ({exit_status}): {}",
                        tail.last().cloned().unwrap_or_default()
                    );
                    *self.last_error.lock().unwrap() = Some(msg.clone());
                    return Err(msg);
                }
            }
        }

        if !all_ports_ready {
            let missing_ports: Vec<String> = expected_ports
                .iter()
                .filter(|p| !tcp_ready(**p))
                .map(|p| p.to_string())
                .collect();
            if !missing_ports.is_empty() {
                let tail = read_log_tail(10);
                let msg = format!(
                    "sing-box 未能在端口 [{}] 正常监听：{}",
                    missing_ports.join(", "),
                    tail.last().cloned().unwrap_or_default()
                );
                *self.last_error.lock().unwrap() = Some(msg.clone());
                return Err(msg);
            }
        }

        // Every expected inbound must be held by OUR managed sing-box. A foreign listener (Docker,
        // another proxy, a squatter) on an account port would receive Claude traffic and egress it
        // with an unknown IP: end the sessions using those ports FIRST (once our engine stops, a
        // co-bound wildcard listener receives their connections), then stop the engine.
        let foreign = foreign_held_ports_fresh(&expected_ports);
        if !foreign.is_empty() {
            terminate_sessions_on_ports(state, &foreign);
            let _ = self.stop_all_unlocked();
            let msg = format!(
                "安全拦截：本地端口 [{}] 正被本机其他程序监听（不是本软件管理的 sing-box），为防止流量经外部程序以未知 IP 发出，已结束使用这些端口的会话并停止引擎。请关闭占用程序，或点击「启动/重载引擎」自动重新分配端口后重试",
                foreign
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            *self.last_error.lock().unwrap() = Some(msg.clone());
            return Err(msg);
        }

        if !refused.is_empty() {
            *self.last_error.lock().unwrap() = Some(refused_bindings_warning(&refused));
        }
        drop(reloading_guard);
        Ok(self.status(state))
    }

    /// Build + fail-closed-verify + `sing-box check` the live config (the standby config when the
    /// LaunchAgent is loaded or its plist exists, same choice as `start_or_reload`) and atomically
    /// write it to config.json WITHOUT starting / stopping / kickstarting anything, so a later
    /// RunAtLoad never starts a stale port -> node mapping.
    pub fn persist_config_only(&self, state: &AppState) -> Result<(), String> {
        let _lock = self.lifecycle_lock.lock().map_err(|e| e.to_string())?;
        ensure_hub_dirs()?;
        let bin = find_singbox_binary()
            .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」点击一键下载。".to_string())?;
        let log_path = singbox_log_path();
        ensure_secure_log_file(&log_path);
        let (built, refused) = build_live_config(state, &log_path)?;
        let Some((cfg, is_standby)) = built else {
            return Err(no_inbound_error(&refused));
        };
        verify_live_config(&cfg, is_standby)?;
        write_checked_live_config(&bin, &cfg)?;
        if !refused.is_empty() {
            *self.last_error.lock().unwrap() = Some(refused_bindings_warning(&refused));
        }
        Ok(())
    }

    pub fn status(&self, state: &AppState) -> EngineStatus {
        let bin = find_singbox_binary();
        let singbox_installed = bin.is_some();
        let singbox_version = bin.as_deref().and_then(get_singbox_version);
        let singbox_path = bin.map(|p| p.to_string_lossy().to_string());

        let mut running = false;
        let mut pid: Option<u32> = None;

        if let Ok(mut guard) = self.child.lock() {
            if let Some(c) = guard.as_mut() {
                match c.try_wait() {
                    Ok(None) => {
                        running = true;
                        pid = Some(c.id());
                    }
                    Ok(Some(st)) => {
                        *guard = None;
                        if let Ok(mut err) = self.last_error.lock() {
                            *err = Some(format!("sing-box 意外退出 ({st})"));
                        }
                    }
                    Err(_) => {
                        *guard = None;
                    }
                }
            }
        }

        if !running {
            if let Ok(raw) = fs::read_to_string(singbox_pid_path()) {
                if let Ok(p) = raw.trim().parse::<u32>() {
                    if is_managed_singbox_pid(p) {
                        running = true;
                        pid = Some(p);
                    }
                }
            }
        }
        if !running {
            if let Some(p) = find_running_hub_singbox_pid() {
                running = true;
                pid = Some(p);
            }
        }

        let owners = listening_port_owners(false);
        let port_up = |port: u16| -> bool {
            if let Some(ref map) = owners {
                if map.get(&port).is_some_and(|s| !s.is_empty()) {
                    return true;
                }
            }
            is_port_listening(port)
        };

        let node_map: HashMap<&str, &ProxyNode> =
            state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut active_ports: Vec<PortBinding> = state
            .accounts
            .iter()
            .filter(|a| a.kind == AccountKind::Official)
            .filter_map(|a| {
                let node_id = a.node_id.as_ref()?;
                let port = a.local_port?;
                let node = node_map.get(node_id.as_str())?;
                Some(PortBinding {
                    account_id: a.id.clone(),
                    account_name: a.name.clone(),
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    port,
                    listening: port_up(port),
                    health: "checking".to_string(),
                    health_detail: None,
                    recent_error_count: 0,
                    latency_ms: None,
                    last_heartbeat_at: None,
                    consecutive_failures: 0,
                })
            })
            .collect();
        for b in &state.magpie_bindings {
            if let (Some(node_id), Some(port)) = (&b.node_id, b.local_port) {
                if let Some(node) = node_map.get(node_id.as_str()) {
                    active_ports.push(PortBinding {
                        account_id: b.id.clone(),
                        account_name: format!("Magpie · {}", b.label),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port,
                        listening: port_up(port),
                        health: "checking".to_string(),
                        health_detail: None,
                        recent_error_count: 0,
                        latency_ms: None,
                        last_heartbeat_at: None,
                        consecutive_failures: 0,
                    });
                }
            }
        }
        if let Some(ref slot) = state.magpie_signin_slot {
            if slot.expires_at_unix > Utc::now().timestamp() {
                if let Some(node) = node_map.get(slot.node_id.as_str()) {
                    active_ports.push(PortBinding {
                        account_id: "magpie-signin".to_string(),
                        account_name: "Magpie 安全登录通道".to_string(),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port: slot.local_port,
                        listening: port_up(slot.local_port),
                        health: "checking".to_string(),
                        health_detail: None,
                        recent_error_count: 0,
                        latency_ms: None,
                        last_heartbeat_at: None,
                        consecutive_failures: 0,
                    });
                }
            }
        }
        if let (Some(gw_port), Some(active_id)) = (
            state.antigravity.gateway_port,
            state.antigravity.active_account_id.as_deref(),
        ) {
            if let Some(active_ag) = state
                .service_accounts
                .iter()
                .find(|a| a.id == active_id && a.provider == ServiceProvider::Antigravity)
            {
                if let Some(node) = active_ag
                    .node_id
                    .as_deref()
                    .and_then(|nid| node_map.get(nid))
                {
                    active_ports.push(PortBinding {
                        account_id: "ag-gateway".to_string(),
                        account_name: format!("Antigravity 网关 · {}", active_ag.name),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port: gw_port,
                        listening: port_up(gw_port),
                        health: "checking".to_string(),
                        health_detail: None,
                        recent_error_count: 0,
                        latency_ms: None,
                        last_heartbeat_at: None,
                        consecutive_failures: 0,
                    });
                }
            }
        }
        for acc in &state.service_accounts {
            if let (Some(node_id), Some(port)) = (&acc.node_id, acc.local_port) {
                if let Some(node) = node_map.get(node_id.as_str()) {
                    active_ports.push(PortBinding {
                        account_id: format!("svc-{}", acc.id),
                        account_name: format!("{} · {}", acc.provider.label(), acc.name),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port,
                        listening: port_up(port),
                        health: "checking".to_string(),
                        health_detail: None,
                        recent_error_count: 0,
                        latency_ms: None,
                        last_heartbeat_at: None,
                        consecutive_failures: 0,
                    });
                }
            }
        }
        for node in &state.nodes {
            if node.local_socks_enabled {
                if let Some(port) = node.local_socks_port {
                    active_ports.push(PortBinding {
                        account_id: format!("socks-{}", node.id),
                        account_name: format!("SOCKS5 · {}", node.name),
                        node_id: node.id.clone(),
                        node_name: node.name.clone(),
                        port,
                        listening: port_up(port),
                        health: "checking".to_string(),
                        health_detail: None,
                        recent_error_count: 0,
                        latency_ms: None,
                        last_heartbeat_at: None,
                        consecutive_failures: 0,
                    });
                }
            }
        }

        let autostart_installed = launch_agent_plist_path().is_file();
        let autostart_loaded = is_launch_agent_loaded();
        let autostart_disabled_by_system = is_launch_agent_disabled_by_system();

        // If `start_or_reload` is actively swapping sing-box right now, suppress transient
        // "config drift" / "port not listening" alarms until the reload finishes moments later.
        let reloading_now = self.is_reloading();

        let cfg_path = singbox_config_path();
        let cached_disk = read_cached_disk_config(&cfg_path);
        let mut fail_closed_verified = cached_disk.as_ref().map(|(_, fc)| *fc).unwrap_or(false);
        let config_in_sync = reloading_now
            || is_live_config_in_sync_preloaded(
                state,
                pid,
                cached_disk.as_ref().map(|(v, _)| v.as_ref()),
                Some(autostart_loaded),
            );

        let mut last_error = self.last_error.lock().ok().and_then(|g| g.clone());

        // Expected inbound ports held by a foreign process are NOT ours: never report them as
        // listening, and flag the engine as not fail-closed.
        let mut expected: Vec<u16> = active_ports.iter().map(|b| b.port).collect();
        expected.sort_unstable();
        expected.dedup();
        let foreign = foreign_held_ports_with_owners(&expected, owners.as_deref());
        if !foreign.is_empty() {
            for b in &mut active_ports {
                if foreign.contains(&b.port) {
                    b.listening = false;
                }
            }
            fail_closed_verified = false;
            last_error = Some(format!(
                "安全警告：本地端口 [{}] 正被本机其他程序监听（不是本软件管理的 sing-box），连接这些端口的流量不受保护。请关闭占用程序，或点击「启动/重载引擎」自动重新分配端口",
                foreign
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let app_mgmt = crate::installer::inspect_app_management_status();

        // Lazy workload usage snapshot: only middlewares & detour ports actually in use (or
        // recently demanded) raise required/unhealthy alerts; idle detour ports stay in standby.
        let active_usage = crate::installer::inspect_active_workloads(state);
        let clash_disabled_by_user = crate::antigravity::is_clash_verge_disabled_by_user();
        let any_used_detour = active_ports.iter().any(|b| {
            node_map
                .get(b.node_id.as_str())
                .is_some_and(|n| n.detour_enabled)
                && active_usage.is_node_in_use(state, &b.node_id)
        });
        let any_detour_port_up = active_ports.iter().any(|b| {
            node_map
                .get(b.node_id.as_str())
                .is_some_and(|n| n.detour_enabled && n.detour_port != 0 && port_up(n.detour_port))
        });
        let mut clash_detour = if !clash_disabled_by_user && (any_used_detour || any_detour_port_up) {
            Some(crate::antigravity::inspect_clash_detour_health())
        } else {
            None
        };

        let probe_snapshot: HashMap<String, NodeLiveHealthRecord> = self
            .node_live_probes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        // Keep `clash_detour` coherent with recent active sweep findings: if mihomo passively
        // reports `alive: true` while still pinned to the exact same leaf that just failed the
        // Clash-detour sweep, preserve `clash_detour.ok = false` so the banner & 1-click switch
        // button never vanish into a split-brain generic port error.
        if let Some(ref mut cd) = clash_detour {
            if cd.checked && cd.ok {
                let live_leaf = cd.leaf_proxy.as_deref().filter(|s| !s.is_empty());
                if let Some(live_leaf) = live_leaf {
                    let matching_fail = active_ports.iter().find_map(|b| {
                        let is_detour = node_map
                            .get(b.node_id.as_str())
                            .is_some_and(|n| n.detour_enabled);
                        if !is_detour {
                            return None;
                        }
                        let rec = probe_snapshot.get(&b.node_id)?;
                        if !rec.ok
                            && rec.clash_detour_failed
                            && rec.clash_leaf_at_failure.as_deref() == Some(live_leaf)
                        {
                            Some(rec)
                        } else {
                            None
                        }
                    });
                    if let Some(rec) = matching_fail {
                        cd.ok = false;
                        if cd.detail.is_none() {
                            cd.detail = rec.detail.clone();
                        }
                    }
                }
            }
        }

        let cleared_after: HashMap<String, i64> = probe_snapshot
            .iter()
            .filter(|(_, rec)| rec.ok)
            .map(|(k, rec)| (k.clone(), rec.checked_at_unix))
            .collect();
        let recent_errors = parse_recent_outbound_errors(
            &read_log_tail(320),
            Utc::now().timestamp(),
            180,
            &cleared_after,
        );

        let mut detour_port_alive_cache: HashMap<u16, bool> = HashMap::new();
        for b in &mut active_ports {
            let err_info = recent_errors.get(&b.node_id);
            if let Some(ei) = err_info {
                b.recent_error_count = ei.count;
            }
            if let Some(rec) = probe_snapshot.get(&b.node_id) {
                b.last_heartbeat_at = Some(rec.checked_at_unix);
                b.latency_ms = rec.latency_ms;
                b.consecutive_failures = rec.consecutive_failures;
            }
            if !b.listening {
                if reloading_now && !foreign.contains(&b.port) {
                    b.health = "checking".to_string();
                    b.health_detail = Some("代理引擎正在重载端口...".to_string());
                    continue;
                }
                b.health = "unhealthy".to_string();
                b.health_detail = Some(if foreign.contains(&b.port) {
                    format!("本地端口 {} 被其他程序占用，未由 Isola 监听", b.port)
                } else {
                    format!("本地端口 {} 尚未监听，请重载代理引擎", b.port)
                });
                continue;
            }
            let is_detour_node = node_map
                .get(b.node_id.as_str())
                .is_some_and(|n| n.detour_enabled);
            if let Some(node) = node_map.get(b.node_id.as_str()) {
                if node.detour_enabled {
                    let jump_up = *detour_port_alive_cache
                        .entry(node.detour_port)
                        .or_insert_with(|| port_up(node.detour_port));
                    if clash_disabled_by_user {
                        b.health = "standby".to_string();
                        b.health_detail = Some(format!(
                            "Clash 系统代理已关闭，当前未验证经 :{} 的跳板连通（开启 Clash 或编辑关闭跳板改为直连后可用）",
                            node.detour_port
                        ));
                        continue;
                    }
                    if !jump_up {
                        if active_usage.is_node_in_use(state, &b.node_id) {
                            b.health = "unhealthy".to_string();
                            b.health_detail = Some(format!(
                                "本地 Clash 跳板端口 {}:{} 未监听，请先启动 Clash Verge",
                                node.detour_host, node.detour_port
                            ));
                        } else {
                            b.health = "standby".to_string();
                            b.health_detail = Some(format!(
                                "本地 Clash（端口 {}）未运行，开启 Clash 或编辑关闭跳板改为直连后可用",
                                node.detour_port
                            ));
                        }
                        continue;
                    }
                    if let Some(ref cd) = clash_detour {
                        if cd.checked && !cd.ok {
                            b.health = "unhealthy".to_string();
                            b.health_detail = cd.detail.clone().or_else(|| {
                                Some("Clash 跳板当前不可用，请检查 Clash 选中节点".to_string())
                            });
                            continue;
                        }
                    }
                }
            }
            if let Some(rec) = probe_snapshot.get(&b.node_id) {
                if !rec.ok {
                    // If this node only failed because of a dead Clash leaf and Clash has now
                    // switched to a different healthy node externally, transition immediately to
                    // `checking` and wake the background heartbeat sweep instead of displaying
                    // a stale dead-node error for up to 30 seconds.
                    let clash_switched_away = is_detour_node
                        && rec.clash_detour_failed
                        && clash_detour.as_ref().is_some_and(|cd| {
                            cd.checked
                                && cd.ok
                                && cd.leaf_proxy.is_some()
                                && cd.leaf_proxy != rec.clash_leaf_at_failure
                        });
                    if clash_switched_away {
                        b.health = "checking".to_string();
                        b.health_detail =
                            Some("检测到 Clash 节点已切换，正在重新验证通道...".to_string());
                        self.request_health_recheck_debounced();
                        continue;
                    }
                    b.health = "unhealthy".to_string();
                    b.health_detail = rec
                        .detail
                        .clone()
                        .or_else(|| Some("端到端心跳检测失败，请点击「实测」或检查上游".to_string()));
                    continue;
                }
            }
            if let Some(ei) = err_info {
                if ei.count >= 2 {
                    b.health = "unhealthy".to_string();
                    b.health_detail = Some(format!(
                        "最近 3 分钟有 {} 次出站失败（{}）",
                        ei.count,
                        summarize_singbox_outbound_error(&ei.last_reason, is_detour_node)
                    ));
                    self.request_health_recheck_debounced();
                    continue;
                } else if ei.count > 0 {
                    // Single transient log error: trigger an active background re-check instead of
                    // immediately flashing a false-positive outage alert.
                    self.request_health_recheck_debounced();
                }
            }
            if probe_snapshot.get(&b.node_id).is_some_and(|r| r.ok) {
                b.health = "healthy".to_string();
                b.health_detail = None;
            } else {
                b.health = "checking".to_string();
                b.health_detail = Some("正在执行首次端到端心跳检测...".to_string());
            }
        }

        let clash_requirement = Some(crate::installer::inspect_clash_requirement_with_usage(
            state,
            &active_usage,
        ));
        let middleware_statuses =
            crate::installer::inspect_middleware_statuses_with_usage(state, &active_usage);

        EngineStatus {
            running,
            pid,
            singbox_installed,
            singbox_bundled: find_bundled_singbox_resource().is_some(),
            singbox_version,
            singbox_path,
            config_path: cfg_path.to_string_lossy().to_string(),
            active_ports,
            fail_closed_verified,
            config_in_sync,
            last_error,
            auto_reassigned_notes: Vec::new(),
            autostart_installed,
            autostart_loaded,
            autostart_disabled_by_system,
            app_management_granted: app_mgmt.granted,
            app_management_needs_restart: app_mgmt.needs_restart,
            app_management_state: app_mgmt.state.to_string(),
            app_bundle_path: app_mgmt.app_bundle_path,
            clash_detour,
            clash_requirement,
            middleware_statuses,
            monitor_last_sweep_at: self.monitor_last_sweep_at(),
            monitor_interval_secs: LIVE_MONITOR_INTERVAL_SECS,
        }
    }
}

pub fn read_log_tail(max_lines: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let path = singbox_log_path();
    let Some(stamp) = file_stamp(&path) else {
        return Vec::new();
    };
    static LOG_TAIL_CACHE: OnceLock<Mutex<Option<(PathBuf, FileStamp, usize, Vec<String>)>>> =
        OnceLock::new();
    let lock = LOG_TAIL_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((ref cp, cst, cached_n, ref lines)) = *g {
            if *cp == path && cst == stamp && cached_n >= max_lines {
                return if lines.len() <= max_lines {
                    lines.clone()
                } else {
                    lines[lines.len() - max_lines..].to_vec()
                };
            }
        }
    }

    let Ok(mut file) = fs::File::open(&path) else {
        return Vec::new();
    };
    let file_len = stamp.len;
    if file_len == 0 {
        return Vec::new();
    }
    // Seek backward from EOF in exponentially growing chunks until we have `max_lines + 1` newlines.
    let mut chunk_size: u64 = (max_lines as u64).saturating_mul(512).max(32 * 1024);
    let mut buf = Vec::new();
    loop {
        let start = file_len.saturating_sub(chunk_size);
        let to_read = (file_len - start) as usize;
        buf.clear();
        buf.reserve(to_read);
        if file.seek(SeekFrom::Start(start)).is_err() || file.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        let nl_count = buf.iter().filter(|&&b| b == b'\n').count();
        if start == 0 || nl_count > max_lines {
            break;
        }
        chunk_size = chunk_size.saturating_mul(4);
    }
    let text = String::from_utf8_lossy(&buf);
    // If we started mid-file, drop the potentially truncated partial first line.
    let slice = if (buf.len() as u64) < file_len {
        match text.find('\n') {
            Some(pos) => &text[pos + 1..],
            None => text.as_ref(),
        }
    } else {
        text.as_ref()
    };
    let all_tail: Vec<&str> = slice.lines().collect();
    let start_idx = all_tail.len().saturating_sub(max_lines);
    let result: Vec<String> = all_tail[start_idx..].iter().map(|l| (*l).to_string()).collect();

    if let Ok(mut g) = lock.lock() {
        *g = Some((path, stamp, max_lines, result.clone()));
    }
    result
}

const NETCOFFEE_BASE: &str = "https://ip.net.coffee";
const NEUTRAL_BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub fn parse_cf_trace(body: &str) -> (Option<String>, Option<String>) {
    let mut ip = None;
    let mut loc = None;
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if key == "ip" {
                ip = Some(val.to_string());
            } else if key == "loc" {
                loc = Some(val.to_ascii_uppercase());
            }
        }
    }
    (ip, loc)
}

fn json_string(v: &Value, key: &str) -> Option<String> {
    match v.get(key) {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

pub fn apply_netcoffee_iprisk(nc: &mut NetCoffeeCheckResult, ip: &str, v: &Value) {
    nc.ok = true;
    nc.checked_ip = Some(ip.to_string());
    if ip.contains(':') {
        nc.is_ipv6 = true;
    }

    nc.is_datacenter = v.get("is_datacenter").and_then(|x| x.as_bool());
    nc.is_residential = v
        .get("isResidential")
        .and_then(|x| x.as_bool())
        .or_else(|| nc.is_datacenter.map(|dc| !dc));
    nc.is_broadcast = v.get("isBroadcast").and_then(|x| x.as_bool());
    nc.is_mobile = v.get("is_mobile").and_then(|x| x.as_bool());
    nc.is_vpn = v.get("is_vpn").and_then(|x| x.as_bool());
    nc.is_proxy = v.get("is_proxy").and_then(|x| x.as_bool());
    nc.is_tor = v.get("is_tor").and_then(|x| x.as_bool());
    nc.is_crawler = v.get("is_crawler").and_then(|x| x.as_bool());
    nc.is_abuser = v.get("is_abuser").and_then(|x| x.as_bool());

    nc.company_type = json_string(v, "company_type");
    nc.company_name = json_string(v, "company_name");
    nc.abuser_score = json_string(v, "abuser_score");
    nc.as_organization = json_string(v, "asOrganization");
    nc.country = json_string(v, "country");
    nc.country_code = json_string(v, "countryCode").map(|c| c.to_ascii_uppercase());
    nc.region = json_string(v, "region");
    nc.city = json_string(v, "city");
    nc.timezone = json_string(v, "timezone");
    nc.rdns = json_string(v, "rdns");

    nc.asn = json_string(v, "asn").map(|raw| {
        if raw.to_ascii_uppercase().starts_with("AS") {
            raw.to_ascii_uppercase()
        } else {
            format!("AS{raw}")
        }
    });

    nc.rep_threat = v
        .get("rep_threat")
        .and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f.round() as u64)))
        .map(|n| n as u32);

    nc.threats.clear();
    if let Some(arr) = v.pointer("/intelligence/threats").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(label) = item.get("label").and_then(|x| x.as_str()) {
                let sev = item
                    .get("severity")
                    .and_then(|x| x.as_str())
                    .unwrap_or("warn");
                nc.threats.push(NetCoffeeThreat {
                    label: label.to_string(),
                    severity: sev.to_string(),
                });
            }
        }
    }

    if let Some(cc) = nc.country_code.as_deref() {
        if let Some(name) = restricted_region_name(cc) {
            nc.region_restricted = true;
            nc.restricted_region_name = Some(name.to_string());
            nc.trust_score = Some(0);
            nc.trust_label = Some("不可访问".to_string());
            return;
        }
    }

    nc.region_restricted = false;
    nc.restricted_region_name = None;
    let raw_score = v.get("trust_score").and_then(|x| {
        x.as_u64()
            .map(|n| n.min(100) as u32)
            .or_else(|| x.as_f64().map(|f| f.round().clamp(0.0, 100.0) as u32))
    });
    nc.trust_score = raw_score;
    nc.trust_label = raw_score.map(|s| trust_score_label(s).to_string());
}

async fn fetch_netcoffee_iprisk(client: &reqwest::Client, ip: &str) -> Result<Value, String> {
    let parsed: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("非法 IP 格式，无法查询 ip.net.coffee: {ip}"))?;
    let url = format!("{NETCOFFEE_BASE}/api/iprisk/{parsed}");
    let resp = client
        .get(&url)
        .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
        .header("Accept", "application/json")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .send()
        .await
        .map_err(|e| format!("请求 ip.net.coffee 风险接口失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("ip.net.coffee 风险接口返回 HTTP {}", resp.status()));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| format!("解析 ip.net.coffee 风险响应失败: {e}"))
}

async fn fetch_netcoffee_claude_status(client: &reqwest::Client) -> Option<(String, String)> {
    let resp = client
        .get(format!("{NETCOFFEE_BASE}/claude/status.json"))
        .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v = resp.json::<Value>().await.ok()?;
    let ind = v
        .get("overall_indicator")
        .and_then(|x| x.as_str())
        .unwrap_or("none")
        .to_string();
    let label = match ind.as_str() {
        "none" => "全部服务正常",
        "minor" => "轻微故障",
        "major" => "重大故障",
        "critical" => "严重故障",
        "maintenance" => "维护中",
        _ => "服务异常",
    }
    .to_string();
    Some((ind, label))
}

async fn trigger_netcoffee_dns_canary(client: &reqwest::Client, token: &str) {
    let u1 = format!("https://{token}-1.d.ip.net.coffee/pixel.gif");
    let u2 = format!("https://{token}-2.d.ip.net.coffee/pixel.gif");
    let r1 = client
        .get(&u1)
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .timeout(Duration::from_secs(3))
        .send();
    let r2 = client
        .get(&u2)
        .header("User-Agent", NEUTRAL_BROWSER_UA)
        .timeout(Duration::from_secs(3))
        .send();
    let _ = tokio::join!(r1, r2);
}

async fn poll_netcoffee_dns_result(
    client: &reqwest::Client,
    token: &str,
    exit_in_cn: bool,
    canary_started: Instant,
    nc: &mut NetCoffeeCheckResult,
) {
    let elapsed = canary_started.elapsed();
    if elapsed < Duration::from_millis(1200) {
        tokio::time::sleep(Duration::from_millis(1200) - elapsed).await;
    }

    let mut dns_servers: Vec<String> = Vec::new();
    for attempt in 0..2 {
        if let Ok(resp) = client
            .get(format!("{NETCOFFEE_BASE}/api/dns/result/{token}"))
            .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("User-Agent", NEUTRAL_BROWSER_UA)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(arr) = v.get("dns_servers").and_then(|x| x.as_array()) {
                        dns_servers = arr
                            .iter()
                            .filter_map(|x| x.as_str())
                            .filter(|s| s.trim().parse::<IpAddr>().is_ok())
                            .take(5)
                            .map(|s| s.trim().to_string())
                            .collect();
                        if !dns_servers.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }
    }

    if dns_servers.is_empty() {
        nc.dns_leaked = Some(false);
        nc.dns_status = Some("encrypted".to_string());
        return;
    }

    // Batch-fetch GeoIP for discovered DNS resolver IPs via ip.net.coffee
    let mut geo_map: HashMap<String, Value> = HashMap::new();
    if dns_servers.len() == 1 {
        let ip = &dns_servers[0];
        if let Ok(resp) = client
            .get(format!("{NETCOFFEE_BASE}/api/geoip/{ip}"))
            .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("User-Agent", NEUTRAL_BROWSER_UA)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(g) = resp.json::<Value>().await {
                    geo_map.insert(ip.clone(), g);
                }
            }
        }
    } else {
        let joined = dns_servers.join(",");
        if let Ok(resp) = client
            .get(format!("{NETCOFFEE_BASE}/api/geoip-batch?ips={joined}"))
            .header("Referer", format!("{NETCOFFEE_BASE}/claude/"))
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("User-Agent", NEUTRAL_BROWSER_UA)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(Value::Object(map)) = resp.json::<Value>().await {
                    for (k, v) in map {
                        geo_map.insert(k, v);
                    }
                }
            }
        }
    }

    let mut chosen: Option<(String, Option<String>, Option<String>, bool)> = None;
    for ip in &dns_servers {
        let g = geo_map.get(ip);
        let cc = g
            .and_then(|v| json_string(v, "country_code"))
            .map(|c| c.to_ascii_uppercase());
        let country = g.and_then(|v| json_string(v, "country")).or_else(|| cc.clone());
        let isp = g.and_then(|v| json_string(v, "isp"));
        let is_cn = cc.as_deref() == Some("CN");
        if is_cn && !exit_in_cn {
            chosen = Some((ip.clone(), country, isp, true));
            break;
        }
        if chosen.is_none() {
            chosen = Some((ip.clone(), country, isp, false));
        }
    }

    if let Some((ip, country, isp, leaked)) = chosen {
        nc.dns_leaked = Some(leaked);
        nc.dns_status = Some(if leaked { "leaked" } else { "safe" }.to_string());
        nc.dns_exit_ip = Some(ip);
        nc.dns_exit_country = country;
        nc.dns_exit_isp = isp;
    } else {
        nc.dns_leaked = Some(false);
        nc.dns_status = Some("unknown".to_string());
    }
}

/// Probe a local sing-box HTTP proxy port safely:
/// 1. FIRST run telemetry rejection canaries (sentry.io & browser-intake-us5-datadoghq.com).
///    Abort immediately if telemetry is NOT rejected (prevents hitting Anthropic over a non-singbox proxy!).
/// 2. Fetch exit IP (`api.ipify.org`). Abort if private/local.
/// 3. Fetch Geo/ASN/timezone (`ipinfo.io`) + embedded `ip.net.coffee/claude/` IP Risk & Trust Score
///    + Claude service status + DNS leak canary — ALL strictly through this node's fail-closed proxy.
/// 4. Circuit breaker: if EITHER ipinfo OR ip.net.coffee places exit IP in a restricted jurisdiction
///    (`CN/HK/MO/RU/BY/IR/KP/CU/SY/VE`), abort BEFORE touching Anthropic or claude.ai!
/// 5. ONLY if `check_anthropic_api == true`, probe `api.anthropic.com/v1/messages` (401),
///    `claude.ai/cdn-cgi/trace`, and `www.anthropic.com/cdn-cgi/trace`.
///    (Disabled during concurrent multi-account audits to avoid synchronized timing/JA4 correlation!)
pub async fn probe_http_proxy(port: u16, check_anthropic_api: bool) -> NodeProbeResult {
    let proxy_url = format!("http://127.0.0.1:{port}");
    let checked_at = Utc::now().to_rfc3339();

    let make_client = |connect_s: u64, total_s: u64| -> Result<reqwest::Client, String> {
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| format!("初始化代理失败: {e}"))?;
        reqwest::Client::builder()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(Duration::from_secs(connect_s))
            .timeout(Duration::from_secs(total_s))
            .build()
            .map_err(|e| format!("初始化代理客户端失败: {e}"))
    };

    let client = match make_client(10, 20) {
        Ok(c) => c,
        Err(err) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: false,
                net_coffee: None,
                ip_report: None,
                error: Some(err),
                checked_at,
            }
        }
    };

    // 1. Telemetry rejection canaries FIRST (concurrently, both Sentry and hyphenated Datadog intake)
    let (sentry_res, dd_res) = tokio::join!(
        client
            .get("https://sentry.io")
            .timeout(Duration::from_secs(6))
            .send(),
        client
            .get("https://browser-intake-us5-datadoghq.com")
            .timeout(Duration::from_secs(6))
            .send(),
    );
    let sentry_blocked = sentry_res.is_err();
    let dd_blocked = dd_res.is_err();
    let telemetry_blocked = sentry_blocked && dd_blocked;
    if !telemetry_blocked {
        return NodeProbeResult {
            ok: false,
            exit_ip: None,
            country: None,
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: false,
            net_coffee: None,
            ip_report: None,
            error: Some(
                "安全终止：遥测拦截探针（sentry.io / browser-intake-us5-datadoghq.com）未被拒绝，已中止访问 Anthropic API！"
                    .to_string(),
            ),
            checked_at,
        };
    }

    // 2. Exit IP
    let exit_ip = match client.get("https://api.ipify.org").send().await {
        Ok(resp) if resp.status().is_success() => {
            resp.text().await.ok().map(|s| s.trim().to_string())
        }
        Ok(resp) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some(format!("查询出口 IP 返回 HTTP {}", resp.status())),
                checked_at,
            }
        }
        Err(e) => {
            return NodeProbeResult {
                ok: false,
                exit_ip: None,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some(format!(
                    "无法经节点访问外网（如入口被墙可开启 Clash 跳板）: {e}"
                )),
                checked_at,
            }
        }
    };

    if let Some(ref ip) = exit_ip {
        if is_private_or_local_host(ip) {
            return NodeProbeResult {
                ok: false,
                exit_ip,
                country: None,
                region: None,
                city: None,
                org: None,
                timezone: None,
                api_ok: false,
                api_status: None,
                api_latency_ms: None,
                telemetry_blocked: true,
                net_coffee: None,
                ip_report: None,
                error: Some("安全终止：探测返回私网/回环 IP，已阻止访问 Anthropic。".to_string()),
                checked_at,
            };
        }
    }

    // 3. Stage A: Concurrent multi-source intelligence & DNS probes (ZERO Anthropic traffic yet!)
    //    Runs: ipinfo.io + ip.net.coffee + IPQuery.io + ProxyCheck.io + ip.net.coffee DNS + BrowserLeaks DNS
    let dns_token = format!("cph{}", &Uuid::new_v4().simple().to_string()[..14]);
    let canary_started = Instant::now();
    let exit_ip_str = exit_ip.as_deref().unwrap_or("");

    let (ipinfo_res, nc_risk_pair, nc_status_res, _, mut extra_providers, bl_dns_res) = tokio::join!(
        async {
            let resp = client.get("https://ipinfo.io/json").send().await.ok()?;
            resp.json::<Value>().await.ok()
        },
        async {
            let started = Instant::now();
            let res = if exit_ip_str.is_empty() {
                Err("未获取到出口 IP".to_string())
            } else {
                fetch_netcoffee_iprisk(&client, exit_ip_str).await
            };
            (res, started.elapsed().as_millis() as u64)
        },
        fetch_netcoffee_claude_status(&client),
        trigger_netcoffee_dns_canary(&client, &dns_token),
        run_extra_risk_providers(&client, exit_ip_str),
        run_browserleaks_dns_check(&client, false),
    );
    let (nc_risk_res, mut nc_latency_ms) = nc_risk_pair;

    let mut country = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("country").and_then(|x| x.as_str()).map(String::from));
    let mut region = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("region").and_then(|x| x.as_str()).map(String::from));
    let mut city = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("city").and_then(|x| x.as_str()).map(String::from));
    let mut org = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("org").and_then(|x| x.as_str()).map(String::from));
    let mut timezone = ipinfo_res
        .as_ref()
        .and_then(|v| v.get("timezone").and_then(|x| x.as_str()).map(String::from));

    let mut nc = NetCoffeeCheckResult {
        checked_ip: exit_ip.clone(),
        is_ipv6: exit_ip.as_deref().map(|ip| ip.contains(':')).unwrap_or(false),
        checked_at: checked_at.clone(),
        ..Default::default()
    };

    if let Some((ind, label)) = nc_status_res {
        nc.claude_service_indicator = Some(ind);
        nc.claude_service_status = Some(label);
    }

    match nc_risk_res {
        Ok(val) => {
            apply_netcoffee_iprisk(&mut nc, exit_ip_str, &val);
            if country.is_none() {
                country = nc.country_code.clone().or_else(|| nc.country.clone());
            }
            if region.is_none() {
                region = nc.region.clone();
            }
            if city.is_none() {
                city = nc.city.clone();
            }
            if org.is_none() {
                org = nc.as_organization.clone().or_else(|| nc.company_name.clone());
            }
            if timezone.is_none() {
                timezone = nc.timezone.clone();
            }
        }
        Err(err) => {
            nc.error = Some(err);
        }
    }

    // Backfill any remaining missing Geo/Timezone fields from extra concurrent providers
    for p in &extra_providers {
        if p.status != "ok" {
            continue;
        }
        if country.is_none() {
            country = p.country_code.clone().or_else(|| p.country.clone());
        }
        if region.is_none() {
            region = p.region.clone();
        }
        if city.is_none() {
            city = p.city.clone();
        }
        if org.is_none() {
            org = p.org.clone();
        }
        if timezone.is_none() {
            timezone = p.timezone.clone();
        }
    }

    // Circuit breaker: refuse hitting Anthropic API or claude.ai if ANY provider flags a restricted region!
    let restricted_cc = country
        .as_deref()
        .filter(|cc| RESTRICTED_COUNTRIES.contains(&cc.to_ascii_uppercase().as_str()))
        .or_else(|| {
            nc.country_code
                .as_deref()
                .filter(|cc| RESTRICTED_COUNTRIES.contains(&cc.to_ascii_uppercase().as_str()))
        })
        .or_else(|| {
            extra_providers.iter().find_map(|p| {
                p.country_code
                    .as_deref()
                    .filter(|cc| RESTRICTED_COUNTRIES.contains(&cc.to_ascii_uppercase().as_str()))
            })
        })
        .map(|s| s.to_ascii_uppercase());

    if let Some(upper) = restricted_cc {
        let rname = restricted_region_name(&upper).unwrap_or("受限地区");
        nc.region_restricted = true;
        nc.restricted_region_name = Some(rname.to_string());
        nc.trust_score = Some(0);
        nc.trust_label = Some("不可访问".to_string());
        let agg = build_aggregated_report(
            exit_ip.clone(),
            &nc,
            Some(nc_latency_ms),
            extra_providers,
            vec![bl_dns_res],
            checked_at.clone(),
        );
        return NodeProbeResult {
            ok: false,
            exit_ip,
            country,
            region,
            city,
            org,
            timezone,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: true,
            net_coffee: Some(nc),
            ip_report: Some(agg),
            error: Some(format!(
                "安全终止：节点出口位于受限地区 ({upper} · {rname})，已阻止访问 Anthropic / Claude！"
            )),
            checked_at,
        };
    }

    // 4. Stage B: Optional single-node Anthropic API + claude.ai / anthropic.com trace checks
    let mut api_ok = !check_anthropic_api;
    let mut api_status = None;
    let mut api_latency_ms = None;
    let mut api_err = None;
    let mut evaluated_ip = exit_ip.clone();

    if check_anthropic_api {
        let (api_res, claude_trace_res, anthropic_trace_res) = tokio::join!(
            async {
                let started = Instant::now();
                let resp = client
                    .post("https://api.anthropic.com/v1/messages")
                    .header("Content-Type", "application/json")
                    .header("anthropic-version", "2023-06-01")
                    .body("{}")
                    .send()
                    .await;
                (resp, started.elapsed().as_millis() as u64)
            },
            async {
                let started = Instant::now();
                let resp = client
                    .get("https://claude.ai/cdn-cgi/trace")
                    .header("Accept-Language", "en-US,en;q=0.9")
                    .header("User-Agent", NEUTRAL_BROWSER_UA)
                    .timeout(Duration::from_secs(8))
                    .send()
                    .await;
                let ms = started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let txt = r.text().await.unwrap_or_default();
                        let (ip, loc) = parse_cf_trace(&txt);
                        (true, Some(ms), ip, loc)
                    }
                    Ok(_) => (false, Some(ms), None, None),
                    Err(_) => (false, None, None, None),
                }
            },
            async {
                let started = Instant::now();
                let resp = client
                    .get("https://www.anthropic.com/cdn-cgi/trace")
                    .header("Accept-Language", "en-US,en;q=0.9")
                    .header("User-Agent", NEUTRAL_BROWSER_UA)
                    .timeout(Duration::from_secs(8))
                    .send()
                    .await;
                let ms = started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) if r.status().is_success() => (true, Some(ms)),
                    Ok(_) => (false, Some(ms)),
                    Err(_) => (false, None),
                }
            }
        );

        match api_res.0 {
            Ok(resp) => {
                let status = resp.status().as_u16();
                api_status = Some(status);
                api_latency_ms = Some(api_res.1);
                let body = resp.json::<Value>().await.ok();
                let err_type = body
                    .as_ref()
                    .and_then(|b| b.pointer("/error/type"))
                    .and_then(|t| t.as_str());
                if status == 401 && err_type == Some("authentication_error") {
                    api_ok = true;
                } else {
                    api_err = Some(format!("Anthropic API 返回异常 HTTP {status}"));
                }
            }
            Err(e) => {
                api_err = Some(format!("Anthropic API 请求失败: {e}"));
            }
        }

        let (claude_ok, claude_ms, claude_ip, claude_loc) = claude_trace_res;
        nc.claude_ai_ok = Some(claude_ok);
        nc.claude_ai_latency_ms = claude_ms;
        nc.claude_trace_ip = claude_ip.clone();
        nc.claude_trace_loc = claude_loc;
        nc.anthropic_ok = Some(anthropic_trace_res.0);
        nc.anthropic_latency_ms = anthropic_trace_res.1;

        if let Some(ref cip) = claude_ip {
            if cip.contains(':') {
                nc.is_ipv6 = true;
            }
            if exit_ip.as_deref().map(|e| e != cip.as_str()).unwrap_or(false) {
                nc.ip_mismatch = true;
                evaluated_ip = Some(cip.clone());
                // Re-query ALL concurrent providers specifically for the actual IP seen by claude.ai!
                if !is_private_or_local_host(cip) {
                    let started_re = Instant::now();
                    let (nc_re, extra_re) = tokio::join!(
                        fetch_netcoffee_iprisk(&client, cip),
                        run_extra_risk_providers(&client, cip),
                    );
                    if let Ok(val) = nc_re {
                        nc_latency_ms = started_re.elapsed().as_millis() as u64;
                        apply_netcoffee_iprisk(&mut nc, cip, &val);
                        nc.error = None;
                    }
                    if !extra_re.is_empty() {
                        extra_providers = extra_re;
                    }
                }
            }
        }
    }

    // 5. Stage C: Collect ip.net.coffee DNS leak test result & aggregate all concurrent sources into ONE report!
    let exit_in_cn = country
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case("CN"))
        .unwrap_or(false)
        || nc
            .country_code
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case("CN"))
            .unwrap_or(false);
    poll_netcoffee_dns_result(&client, &dns_token, exit_in_cn, canary_started, &mut nc).await;

    let agg = build_aggregated_report(
        evaluated_ip,
        &nc,
        Some(nc_latency_ms),
        extra_providers,
        vec![bl_dns_res],
        checked_at.clone(),
    );

    let ok = exit_ip.is_some()
        && api_ok
        && telemetry_blocked
        && !nc.region_restricted
        && !agg.region_restricted;
    let final_err = if nc.region_restricted || agg.region_restricted {
        Some(format!(
            "安全终止：Claude 出口 IP 位于受限地区 ({})！",
            agg.restricted_region_name
                .as_deref()
                .or(nc.restricted_region_name.as_deref())
                .unwrap_or("受限地区")
        ))
    } else {
        api_err
    };

    NodeProbeResult {
        ok,
        exit_ip,
        country,
        region,
        city,
        org,
        timezone,
        api_ok,
        api_status,
        api_latency_ms,
        telemetry_blocked,
        net_coffee: Some(nc),
        ip_report: Some(agg),
        error: final_err,
        checked_at,
    }
}

struct EphemeralProbeGuard {
    child: Option<Child>,
    cfg_path: PathBuf,
}

impl Drop for EphemeralProbeGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_file(&self.cfg_path);
    }
}

/// Convert a residential exit proxy node between `Protocol::Http` and `Protocol::Socks`
/// (e.g. Webshare serves both HTTP and SOCKS5 on the exact same IP:port:user:pass, and SOCKS5
/// avoids HTTP CONNECT EOF failures on IPv6/Cloudflare-fronted sites like Anthropic & ip.net.coffee).
pub fn switch_residential_protocol(node: &ProxyNode, target: Protocol) -> Option<ProxyNode> {
    if !matches!(node.protocol, Protocol::Http | Protocol::Socks)
        || !matches!(target, Protocol::Http | Protocol::Socks)
    {
        return None;
    }
    let mut cloned = node.clone();
    cloned.protocol = target.clone();
    cloned.updated_at = Some(Utc::now().to_rfc3339());
    if let Some(m) = cloned.outbound_json.as_object_mut() {
        match target {
            Protocol::Socks => {
                m.insert("type".into(), json!("socks"));
                m.insert("version".into(), json!("5"));
                m.remove("tls");
            }
            Protocol::Http => {
                m.insert("type".into(), json!("http"));
                m.remove("version");
            }
            _ => unreachable!(),
        }
    }
    Some(cloned)
}

/// Fast pre-flight reachability check for an HTTPS URL through a local `sing-box` port so
/// embedded WKWebView never renders a silent white screen when the upstream proxy resets CONNECT.
pub async fn check_url_via_local_proxy(port: u16, target_url: &str) -> Result<u16, String> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
        .map_err(|e| format!("代理配置无效: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .https_only(true)
        .connect_timeout(Duration::from_secs(7))
        .timeout(Duration::from_secs(12))
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15")
        .build()
        .map_err(|e| format!("初始化探测客户端失败: {e}"))?;

    let resp = client
        .get(target_url)
        .send()
        .await
        .map_err(|e| format!("代理连接目标网页失败: {e}"))?;
    Ok(resp.status().as_u16())
}

/// Probe a single node in isolation using a temporary sing-box process inside 0o700 hub runtime dir.
pub async fn probe_node_ephemeral(node: &ProxyNode) -> Result<NodeProbeResult, String> {
    if node.detour_enabled
        && matches!(node.protocol, Protocol::Http | Protocol::Socks)
        && !is_port_listening(node.detour_port)
    {
        return Ok(NodeProbeResult {
            ok: false,
            exit_ip: None,
            country: None,
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: false,
            net_coffee: None,
            ip_report: None,
            error: Some(format!(
                "未检测到本地 Clash 跳板端口 {}:{}，请先启动你的 Clash/Mihomo（或在节点设置中修改跳板端口）。",
                node.detour_host, node.detour_port
            )),
            checked_at: Utc::now().to_rfc3339(),
        });
    }
    ensure_hub_dirs()?;
    let bin = find_singbox_binary()
        .ok_or_else(|| "尚未安装内置 sing-box，请先在「环境引导」中一键下载。".to_string())?;
    let port = allocate_ephemeral_port()?;
    let cfg = build_single_node_probe_config(node, port)?;
    if !verify_fail_closed(&cfg) {
        return Err("安全拦截：单节点探测配置未通过 fail-closed 校验，已中止！".to_string());
    }

    let tmp_cfg = hub_root()
        .join("runtime")
        .join(format!("probe-{}.json", Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    atomic_write_fast(&tmp_cfg, &bytes, 0o600)?;

    let mut guard = EphemeralProbeGuard {
        child: None,
        cfg_path: tmp_cfg.clone(),
    };

    check_config_with_singbox(&bin, &tmp_cfg)?;

    let sb_profile = build_singbox_sandbox_profile(&cfg);
    let child = Command::new(SANDBOX_EXEC_BIN)
        .args(["-p", &sb_profile])
        .arg(&bin)
        .args(["run", "-c"])
        .arg(&tmp_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动临时探测 sing-box (sandbox-exec) 失败: {e}"))?;
    guard.child = Some(child);

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut delay_ms = 15u64;
    let mut ready = false;
    while Instant::now() < deadline {
        if let Some(c) = guard.child.as_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                return Ok(NodeProbeResult {
                    ok: false,
                    exit_ip: None,
                    country: None,
                    region: None,
                    city: None,
                    org: None,
                    timezone: None,
                    api_ok: false,
                    api_status: None,
                    api_latency_ms: None,
                    telemetry_blocked: false,
                    net_coffee: None,
                    ip_report: None,
                    error: Some(format!("临时探测 sing-box 异常退出 ({st})，已中止探测")),
                    checked_at: Utc::now().to_rfc3339(),
                });
            }
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        delay_ms = (delay_ms * 2).min(60);
    }

    // Confirm our child is still alive (guards against ephemeral-port TOCTOU)
    let child_alive = guard
        .child
        .as_mut()
        .and_then(|c| c.try_wait().ok())
        .map(|s| s.is_none())
        .unwrap_or(false);

    let result = if child_alive && ready {
        probe_http_proxy(port, true).await
    } else {
        NodeProbeResult {
            ok: false,
            exit_ip: None,
            country: None,
            region: None,
            city: None,
            org: None,
            timezone: None,
            api_ok: false,
            api_status: None,
            api_latency_ms: None,
            telemetry_blocked: false,
            net_coffee: None,
            ip_report: None,
            error: Some("临时探测 sing-box 未能正常监听端口".to_string()),
            checked_at: Utc::now().to_rfc3339(),
        }
    };

    drop(guard);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{default_checker_sites, AccountProfile, BrowserMode};
    use crate::parser::parse_link;

    #[test]
    fn test_port_held_only_by_pid() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = std::process::id();
        if listening_port_owners(true).is_some_and(|m| m.contains_key(&port)) {
            assert!(port_held_only_by_pid(port, me));
            assert!(!port_held_only_by_pid(port, me + 1));
        }
        drop(listener);
        assert!(!port_held_only_by_pid(port, me));
    }

    #[test]
    fn test_multi_account_config_is_strictly_isolated_and_fail_closed() {
        let n1 = parse_link("vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000001&fp=chrome&sni=www.example.com&sid=a1b2c3d4&flow=xtls-rprx-vision#NodeA").unwrap();
        let n2 = parse_link("vless://00000000-0000-4000-8000-000000000002@198.51.100.11:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000002&fp=chrome&sni=www.example.com&sid=e5f60708&flow=xtls-rprx-vision#NodeB").unwrap();

        let state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            persistence: Default::default(),
            nodes: vec![n1.clone(), n2.clone()],
            accounts: vec![
                AccountProfile {
                    id: "magpie".into(),
                    name: "Magpie".into(),
                    kind: AccountKind::Magpie,
                    alias: "magpie".into(),
                    node_id: None,
                    local_port: None,
                    browser_mode: BrowserMode::IsolatedChrome,
                    timezone: None,
                    share_skills: false,
                    share_claude_md: false,
                    share_agents: false,
                    config_dir: None,
                    chrome_profile_dir: None,
                    created_at: String::new(),
                },
                AccountProfile {
                    id: "acc1".into(),
                    name: "US-1".into(),
                    kind: AccountKind::Official,
                    alias: "us1".into(),
                    node_id: Some(n1.id.clone()),
                    local_port: Some(2081),
                    browser_mode: BrowserMode::IsolatedChrome,
                    timezone: Some("America/Los_Angeles".into()),
                    share_skills: false,
                    share_claude_md: false,
                    share_agents: false,
                    config_dir: Some("/tmp/acc1".into()),
                    chrome_profile_dir: Some("/tmp/acc1-chrome".into()),
                    created_at: String::new(),
                },
                AccountProfile {
                    id: "acc2".into(),
                    name: "US-2".into(),
                    kind: AccountKind::Official,
                    alias: "us2".into(),
                    node_id: Some(n2.id.clone()),
                    local_port: Some(2082),
                    browser_mode: BrowserMode::CopyUrl,
                    timezone: Some("America/New_York".into()),
                    share_skills: false,
                    share_claude_md: false,
                    share_agents: false,
                    config_dir: Some("/tmp/acc2".into()),
                    chrome_profile_dir: Some("/tmp/acc2-chrome".into()),
                    created_at: String::new(),
                },
            ],
            checker_sites: default_checker_sites(),
            magpie_bindings: Vec::new(),
            magpie_auto_guard: false,
            magpie_signin_slot: None,
            service_accounts: Vec::new(),
            antigravity: crate::models::AntigravityRoutingConfig::default(),
            hardware_slots: Vec::new(),
        };

        let cfg = build_multi_account_config(&state, None).expect("config builds");
        assert!(verify_fail_closed(&cfg));
        let cfg = without_split(cfg);
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 2081);
        assert_eq!(cfg["inbounds"][1]["listen_port"], 2082);
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 2);
        // sniff + telemetry reject + ipv6 reject + 2 account routes + catch-all reject = 6 rules
        assert_eq!(cfg["route"]["rules"].as_array().unwrap().len(), 6);
        assert_eq!(cfg["route"]["rules"][0]["action"], "sniff");
        assert!(TELEMETRY_DOMAINS.contains(&"browser-intake-us5-datadoghq.com"));

        // Also test Magpie-only bindings + temporary sign-in slot fail-closed generation
        let magpie_state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: false,
            persistence: Default::default(),
            nodes: vec![n1.clone(), n2.clone()],
            accounts: Vec::new(),
            checker_sites: default_checker_sites(),
            magpie_bindings: vec![crate::models::MagpieAccountBinding {
                id: "mb-1".into(),
                email: "alice@example.com".into(),
                dir_hash: "1122334455667788".into(),
                label: "al***e@example.com".into(),
                node_id: Some(n1.id.clone()),
                local_port: Some(2083),
                timezone: Some("America/Los_Angeles".into()),
                created_at: String::new(),
            }],
            magpie_auto_guard: false,
            magpie_signin_slot: Some(crate::models::MagpieSigninSlot {
                node_id: n2.id.clone(),
                local_port: 2084,
                browser_mode: BrowserMode::IsolatedChrome,
                timezone: "America/New_York".into(),
                chrome_profile_dir: "/tmp/signin-chrome".into(),
                expires_at_unix: Utc::now().timestamp() + 300,
                preexisting_login_hashes: Vec::new(),
            }),
            service_accounts: Vec::new(),
            antigravity: crate::models::AntigravityRoutingConfig::default(),
            hardware_slots: Vec::new(),
        };
        let mcfg = build_multi_account_config(&magpie_state, None).expect("magpie config builds");
        assert!(verify_fail_closed(&mcfg));
        let mcfg = without_split(mcfg);
        assert_eq!(mcfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(mcfg["inbounds"][0]["listen_port"], 2083);
        assert_eq!(mcfg["inbounds"][1]["listen_port"], 2084);
        assert_eq!(mcfg["outbounds"].as_array().unwrap().len(), 2);
        // sniff + telemetry reject + ipv6 reject + 2 magpie routes + catch-all reject = 6 rules
        assert_eq!(mcfg["route"]["rules"].as_array().unwrap().len(), 6);
    }

    #[test]
    fn test_homeport_residential_chain_and_local_socks_fail_closed() {
        let mut res_node = parse_link(
            r#"curl --proxy "http://demo_u:demo_p@198.51.100.88:7365/" https://ipv4.webshare.io/"#,
        )
        .unwrap();
        res_node.detour_enabled = true;
        res_node.detour_host = "127.0.0.1".into();
        res_node.detour_port = 7897;
        res_node.local_socks_enabled = true;
        res_node.local_socks_port = Some(10801);

        let state = AppState {
            version: 1,
            default_account_id: "magpie".into(),
            auto_start_engine: true,
            persistence: Default::default(),
            nodes: vec![res_node.clone()],
            accounts: Vec::new(),
            checker_sites: default_checker_sites(),
            magpie_bindings: Vec::new(),
            magpie_auto_guard: false,
            magpie_signin_slot: None,
            service_accounts: Vec::new(),
            antigravity: crate::models::AntigravityRoutingConfig::default(),
            hardware_slots: Vec::new(),
        };

        let (cfg, is_standby) =
            build_multi_account_or_standby_config(&state, None).expect("builds homeport socks cfg");
        assert!(!is_standby);
        assert!(verify_fail_closed(&cfg));
        let cfg = without_split(cfg);
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 10801);

        // Strict Homeport chain: residential exit (FIRST, detour -> jump) + jump (127.0.0.1:7897). NO urltest, NO direct.
        let obs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[1]["type"], "http");
        assert_eq!(obs[1]["server"], "127.0.0.1");
        assert_eq!(obs[1]["server_port"], 7897);
        assert!(obs[1]["tag"].as_str().unwrap().ends_with("-jump"));
        assert_eq!(obs[0]["type"], "http");
        assert_eq!(obs[0]["server"], "198.51.100.88");
        assert_eq!(obs[0]["detour"], obs[1]["tag"]);

        // Tampering a route rule to target the local Clash jump directly MUST fail verify_fail_closed!
        let mut tampered = cfg.clone();
        tampered["route"]["rules"][3]["outbound"] = obs[1]["tag"].clone();
        assert!(!verify_fail_closed(&tampered));
    }

    #[test]
    fn test_switch_residential_protocol_http_to_socks5() {
        let http_node = parse_link(
            r#"curl --proxy "http://demo_u:demo_p@198.51.100.88:7365/" https://ipv4.webshare.io/"#,
        )
        .unwrap();
        assert_eq!(http_node.protocol, Protocol::Http);
        let socks_node = switch_residential_protocol(&http_node, Protocol::Socks)
            .expect("should convert HTTP to SOCKS5");
        assert_eq!(socks_node.protocol, Protocol::Socks);
        assert_eq!(socks_node.outbound_json["type"], "socks");
        assert_eq!(socks_node.outbound_json["version"], "5");
        assert_eq!(socks_node.outbound_json["username"], "demo_u");
        assert_eq!(socks_node.outbound_json["password"], "demo_p");
        let back = switch_residential_protocol(&socks_node, Protocol::Http)
            .expect("should convert SOCKS5 back to HTTP");
        assert_eq!(back.protocol, Protocol::Http);
        assert_eq!(back.outbound_json["type"], "http");
        assert!(back.outbound_json.get("version").is_none());
    }

    #[test]
    fn test_netcoffee_iprisk_and_trace_parsing() {
        let trace = "fl=12f34\nh=claude.ai\nip=203.0.113.45\nts=1700000000\nloc=US\n";
        let (ip, loc) = parse_cf_trace(trace);
        assert_eq!(ip.as_deref(), Some("203.0.113.45"));
        assert_eq!(loc.as_deref(), Some("US"));

        let res_json = json!({
            "ip": "203.0.113.45",
            "is_datacenter": false,
            "isResidential": true,
            "is_vpn": false,
            "is_proxy": false,
            "is_tor": false,
            "is_crawler": false,
            "is_abuser": false,
            "company_type": "isp",
            "company_name": "Comcast Cable",
            "asn": 7922,
            "asOrganization": "Comcast Cable Communications",
            "country": "United States",
            "countryCode": "us",
            "region": "California",
            "city": "San Jose",
            "timezone": "America/Los_Angeles",
            "trust_score": 97,
            "intelligence": { "threats": [] }
        });
        let mut nc = NetCoffeeCheckResult::default();
        apply_netcoffee_iprisk(&mut nc, "203.0.113.45", &res_json);
        assert!(nc.ok);
        assert_eq!(nc.trust_score, Some(97));
        assert_eq!(nc.trust_label.as_deref(), Some("极度纯净"));
        assert_eq!(nc.is_residential, Some(true));
        assert_eq!(nc.asn.as_deref(), Some("AS7922"));
        assert!(!nc.region_restricted);

        // Restricted region must force trust_score = 0 regardless of raw score
        let hk_json = json!({
            "ip": "198.51.100.9",
            "country": "Hong Kong",
            "countryCode": "hk",
            "trust_score": 92,
            "is_datacenter": false
        });
        let mut nc_hk = NetCoffeeCheckResult::default();
        apply_netcoffee_iprisk(&mut nc_hk, "198.51.100.9", &hk_json);
        assert!(nc_hk.region_restricted);
        assert_eq!(nc_hk.restricted_region_name.as_deref(), Some("香港"));
        assert_eq!(nc_hk.trust_score, Some(0));
        assert_eq!(nc_hk.trust_label.as_deref(), Some("不可访问"));

        // Ensure old state.json NodeProbeResult (without netCoffee) deserializes cleanly
        let legacy_probe_json = json!({
            "ok": true,
            "exitIp": "203.0.113.45",
            "country": "US",
            "region": "CA",
            "city": "San Jose",
            "org": "AS7922",
            "timezone": "America/Los_Angeles",
            "apiOk": true,
            "apiStatus": 401,
            "apiLatencyMs": 180,
            "telemetryBlocked": true,
            "error": null,
            "checkedAt": "2026-12-23T00:00:00Z"
        });
        let parsed: NodeProbeResult =
            serde_json::from_value(legacy_probe_json).expect("legacy probe deserializes");
        assert!(parsed.ok);
        assert!(parsed.net_coffee.is_none());
    }

    #[test]
    fn test_standby_config_is_strictly_fail_closed() {
        let standby = build_standby_config(None);
        assert!(verify_standby_fail_closed(&standby));
        assert!(!verify_fail_closed(&standby));
        assert_eq!(standby["inbounds"].as_array().unwrap().len(), 0);
        assert_eq!(standby["outbounds"].as_array().unwrap().len(), 0);
        // Must reject if anyone tampers a direct outbound into standby config
        let mut tampered = standby.clone();
        tampered["outbounds"] = json!([{ "type": "direct", "tag": "direct" }]);
        assert!(!verify_standby_fail_closed(&tampered));
        assert!(!verify_fail_closed(&tampered));

        let mut extra_top = standby.clone();
        extra_top["dns"] = json!({ "servers": [] });
        assert!(!verify_standby_fail_closed(&extra_top));
        let mut route_final = standby.clone();
        route_final["route"]["final"] = json!("direct");
        assert!(!verify_standby_fail_closed(&route_final));
        let mut loose_last = standby.clone();
        loose_last["route"]["rules"][1]["inbound"] = json!(["x"]);
        assert!(!verify_standby_fail_closed(&loose_last));
        let mut tcp_only_last = standby.clone();
        tcp_only_last["route"]["rules"][1]["network"] = json!(["tcp"]);
        assert!(!verify_standby_fail_closed(&tcp_only_last));
    }

    #[test]
    fn test_verify_fail_closed_enforces_tcp_only_routes_and_etime_parser() {
        let mut res_node = parse_link(
            r#"curl --proxy "socks5://demo_u:demo_p@198.51.100.88:7365/" https://ipv4.webshare.io/"#,
        )
        .unwrap();
        res_node.detour_enabled = true;
        res_node.detour_host = "127.0.0.1".into();
        res_node.detour_port = 7897;
        res_node.local_socks_enabled = true;
        res_node.local_socks_port = Some(10801);

        let cfg = build_single_node_probe_config(&res_node, 18088).expect("builds probe cfg");
        assert!(verify_fail_closed(&cfg));

        // Tampering the route rule to allow UDP or omitting network MUST fail verify_fail_closed!
        let mut udp_tampered = cfg.clone();
        udp_tampered["route"]["rules"][3]["network"] = json!(["tcp", "udp"]);
        assert!(!verify_fail_closed(&udp_tampered));

        let mut no_net_tampered = cfg.clone();
        no_net_tampered["route"]["rules"][3]
            .as_object_mut()
            .unwrap()
            .remove("network");
        assert!(!verify_fail_closed(&no_net_tampered));

        // Verify macOS ps etime parsing across MM:SS, HH:MM:SS, and DD-HH:MM:SS formats
        assert_eq!(parse_ps_etime_secs("00:42"), Some(42));
        assert_eq!(parse_ps_etime_secs("12:34"), Some(12 * 60 + 34));
        assert_eq!(parse_ps_etime_secs("01:02:03"), Some(3600 + 120 + 3));
        assert_eq!(
            parse_ps_etime_secs("2-03:04:05"),
            Some(2 * 86400 + 3 * 3600 + 4 * 60 + 5)
        );
        assert_eq!(parse_ps_etime_secs("  "), None);
    }


    fn hardened_test_state(nodes: Vec<ProxyNode>, bindings: &[(&str, &str, u16)]) -> AppState {
        let mut st = crate::storage::default_state();
        st.nodes = nodes;
        let template = st.accounts[0].clone();
        for (name, node_id, port) in bindings {
            let mut acc = template.clone();
            acc.id = format!("id-{name}");
            acc.name = name.to_string();
            acc.alias = name.to_string();
            acc.kind = AccountKind::Official;
            acc.node_id = Some(node_id.to_string());
            acc.local_port = Some(*port);
            st.accounts.push(acc);
        }
        st
    }

    const TEST_REALITY_PBK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn test_vless_reality(ip: &str) -> ProxyNode {
        parse_link(&format!("vless://00000000-0000-4000-8000-000000000001@{ip}:443?type=tcp&encryption=none&security=reality&pbk={TEST_REALITY_PBK}&fp=chrome&sni=www.example.com&sid=a1b2c3d4&flow=xtls-rprx-vision#R-{ip}")).unwrap()
    }

    fn test_vmess(ip: &str, scy: &str, tls: bool) -> ProxyNode {
        use base64::Engine;
        let obj = json!({
            "v": "2", "ps": format!("VM-{ip}"), "add": ip, "port": "443",
            "id": "00000000-0000-4000-8000-000000000002", "aid": "0", "scy": scy,
            "net": "ws", "type": "none", "host": "example.com", "path": "/ws",
            "tls": if tls { "tls" } else { "" }, "sni": "example.com"
        });
        let b64 = base64::engine::general_purpose::STANDARD.encode(obj.to_string());
        parse_link(&format!("vmess://{b64}")).unwrap()
    }

    fn with_detour(mut n: ProxyNode, host: &str, port: u16) -> ProxyNode {
        n.detour_enabled = true;
        n.detour_host = host.into();
        n.detour_port = port;
        n
    }

    #[test]
    fn test_detour_chain_has_no_urltest_or_direct_fallback() {
        for node in [
            with_detour(test_vless_reality("203.0.113.10"), "127.0.0.1", 7897),
            with_detour(test_vmess("203.0.113.11", "auto", true), "::1", 7890),
        ] {
            let obs = build_node_outbounds(&node, "node-x").expect("detour chain builds");
            assert_eq!(obs.len(), 2, "exactly exit + jump: {obs:?}");
            assert_eq!(obs[0]["tag"], "node-x");
            assert_eq!(obs[0]["detour"], "node-x-jump");
            assert_eq!(obs[1]["tag"], "node-x-jump");
            assert_eq!(obs[1]["type"], "http");
            for o in &obs {
                let t = o["type"].as_str().unwrap();
                assert!(t != "urltest" && t != "direct" && t != "selector");
                assert!(!o["tag"].as_str().unwrap().ends_with("-direct"));
            }
            let cfg = build_single_node_probe_config(&node, 18089).unwrap();
            assert!(verify_fail_closed(&cfg), "probe cfg must verify: {cfg}");
        }
    }

    #[test]
    fn test_build_node_outbounds_rejects_cleartext_and_bad_jumps() {
        let http_plain = parse_link("http://u:p@203.0.113.20:8080").unwrap();
        let err = build_node_outbounds(&http_plain, "t").unwrap_err();
        assert!(err.contains("Clash 跳板"), "{err}");
        let socks_plain = parse_link("socks5://u:p@203.0.113.21:1080").unwrap();
        assert!(build_node_outbounds(&socks_plain, "t").is_err());
        let https_proxy = parse_link("https://u:p@203.0.113.22:8443").unwrap();
        assert!(build_node_outbounds(&https_proxy, "t").is_ok());
        assert!(build_node_outbounds(&with_detour(http_plain.clone(), "127.0.0.1", 7897), "t").is_ok());

        let mut vless_none = test_vless_reality("203.0.113.23");
        vless_none.outbound_json.as_object_mut().unwrap().remove("tls");
        assert!(build_node_outbounds(&vless_none, "t").unwrap_err().contains("VLESS"));

        assert!(build_node_outbounds(&test_vmess("203.0.113.24", "auto", false), "t").is_ok());
        assert!(build_node_outbounds(&test_vmess("203.0.113.24", "aes-128-gcm", false), "t").is_ok());
        assert!(build_node_outbounds(&test_vmess("203.0.113.24", "none", true), "t").is_ok());
        let mut vm_none = test_vmess("203.0.113.24", "auto", false);
        vm_none.outbound_json["security"] = json!("none");
        assert!(build_node_outbounds(&vm_none, "t").is_err());
        vm_none.outbound_json["security"] = json!("zero");
        assert!(build_node_outbounds(&vm_none, "t").is_err());

        let base = test_vless_reality("203.0.113.25");
        for bad_host in ["192.168.1.2", "localhost", "203.0.113.9", "127.1", ""] {
            assert!(
                build_node_outbounds(&with_detour(base.clone(), bad_host, 7897), "t").is_err(),
                "detour host {bad_host:?} must be rejected"
            );
        }
        assert!(build_node_outbounds(&with_detour(base.clone(), "127.0.0.1", 0), "t").is_err());

        // Tampered state.json: outbound_json.server diverging to a private address
        let mut tampered = base.clone();
        tampered.outbound_json["server"] = json!("10.0.0.8");
        assert!(build_node_outbounds(&tampered, "t").is_err());
    }

    #[test]
    fn test_build_node_outbounds_rejects_anthropic_servers() {
        for host in ["api.anthropic.com", "claude.ai", "160.79.104.10", "2607:6bc0::10"] {
            let mut n = test_vless_reality("203.0.113.50");
            n.server = host.into();
            let err = build_node_outbounds(&n, "t").unwrap_err();
            assert!(err.contains("Anthropic"), "node.server {host}: {err}");
            let mut n = test_vless_reality("203.0.113.50");
            n.outbound_json["server"] = json!(host);
            assert!(build_node_outbounds(&n, "t").is_err(), "outbound server {host}");
        }
        assert!(build_node_outbounds(&test_vless_reality("203.0.113.50"), "t").is_ok());
    }

    #[test]
    fn test_refused_node_only_closes_its_own_binding() {
        let good = test_vless_reality("203.0.113.60");
        // Cleartext HTTP exit without TLS or jump: refused by build_node_outbounds.
        let bad = parse_link("http://u:p@203.0.113.61:8080").unwrap();
        let st = hardened_test_state(
            vec![good.clone(), bad.clone()],
            &[("good", &good.id, 2091), ("bad", &bad.id, 2092), ("bad2", &bad.id, 2093)],
        );
        let (cfg, refused) = build_multi_account_config_parts(&st, None).unwrap();
        let cfg = cfg.expect("the good binding is still served");
        assert!(verify_fail_closed(&cfg), "{cfg}");
        let cfg = without_split(cfg);
        let ports: Vec<u64> = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["listen_port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports, vec![2091]);
        assert!(!cfg.to_string().contains("203.0.113.61"));
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused[0].contains("bad") && refused[0].contains("2092"), "{refused:?}");

        // Every binding refused: no inbound at all -> error / 0-port standby, never the old mapping.
        let st = hardened_test_state(vec![bad.clone()], &[("bad", &bad.id, 2092)]);
        assert!(build_multi_account_config(&st, None).unwrap_err().contains("安全拦截"));
        let (sb, is_standby) = build_multi_account_or_standby_config(&st, None).unwrap();
        assert!(is_standby && verify_standby_fail_closed(&sb));
    }

    #[test]
    fn test_split_inbounds_protect_claude_and_antigravity_and_send_the_rest_to_clash() {
        let n1 = test_vless_reality("203.0.113.70");
        let n2 = test_vless_reality("203.0.113.71");
        let mut st = hardened_test_state(vec![n1.clone(), n2.clone()], &[]);
        st.accounts = vec![crate::models::AccountProfile {
            id: "a1".into(),
            name: "one".into(),
            kind: AccountKind::Official,
            alias: "one".into(),
            node_id: Some(n1.id.clone()),
            local_port: Some(2082),
            browser_mode: Default::default(),
            timezone: None,
            share_skills: false,
            share_claude_md: false,
            share_agents: false,
            config_dir: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        }];
        st.service_accounts = vec![crate::models::ServiceAccount {
            id: "ag".into(),
            provider: ServiceProvider::Antigravity,
            name: "ag".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(n2.id.clone()),
            local_port: Some(2201),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        }];
        st.antigravity.active_account_id = Some("ag".into());
        st.antigravity.gateway_port = Some(2200);

        let cfg = build_multi_account_config(&st, None).expect("builds");
        assert!(verify_fail_closed(&cfg), "{cfg}");
        assert_eq!(split_ports(&st), vec![22082, 22200, SHELL_SPLIT_PORT]);

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let of = |tag: &str| -> Vec<Value> {
            rules.iter().filter(|r| r["inbound"] == json!([tag])).cloned().collect()
        };
        let acc = of("in-split-acc-one");
        assert_eq!(acc[0]["action"], "reject");
        assert_eq!(acc[1]["outbound"], format!("node-{}", n1.id));
        assert_eq!(acc[2]["outbound"], "via-clash");
        let ag = of("in-split-antigravity");
        assert_eq!(ag[1]["outbound"], format!("node-{}", n2.id));
        assert_eq!(ag[2]["action"], "reject", "Claude is refused on the Antigravity split");
        assert_eq!(ag[3]["outbound"], "via-clash");
        let shell = of("in-split-shell");
        assert_eq!(shell[1]["action"], "reject", "no account => Claude refused");
        assert_eq!(shell[2]["outbound"], "via-clash");

        // Removing or reordering the protection, or sending a residential port to Clash, is refused.
        let idx = |tag: &str, nth: usize| {
            rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r["inbound"] == json!([tag]))
                .nth(nth)
                .unwrap()
                .0
        };
        let tamper = |f: &dyn Fn(&mut Vec<Value>)| {
            let mut c = cfg.clone();
            f(c["route"]["rules"].as_array_mut().unwrap());
            verify_fail_closed(&c)
        };
        let (claude, clash) = (idx("in-split-acc-one", 1), idx("in-split-acc-one", 2));
        assert!(!tamper(&|r| {
            r.remove(claude);
        }));
        assert!(!tamper(&|r| r.swap(claude, clash)));
        assert!(!tamper(&|r| {
            r.remove(idx("in-split-antigravity", 1));
        }));
        assert!(!tamper(&|r| {
            let i = r.iter().position(|x| x["inbound"] == json!(["in-acc-one"])).unwrap();
            r[i]["outbound"] = json!("via-clash");
        }));
        assert!(!tamper(&|r| r[1]["inbound"] = json!(["in-split-shell"])));

        if let Some(bin) = find_singbox_binary() {
            let tmp = std::env::temp_dir().join(format!("split-{}.json", Uuid::new_v4()));
            fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            let res = check_config_with_singbox(&bin, &tmp);
            let _ = fs::remove_file(&tmp);
            assert!(res.is_ok(), "{res:?}");
        }
        // The engine's own sandbox may dial the Clash/relay port.
        let base_spec = extract_singbox_sandbox_spec(&cfg);
        assert!(base_spec.jump_ports.contains(&normal_outbound_port(&st)));

        // Routing `via-clash` to the built-in loopback split relay keeps fail-closed and L4 sandbox
        // invariants intact (zero direct outbound, zero additional public direct ports opened).
        let mut relay_cfg = cfg.clone();
        let via_clash = relay_cfg["outbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|o| o["tag"] == NORMAL_OUTBOUND_TAG)
            .unwrap();
        via_clash["server_port"] = json!(crate::guard_spec::SPLIT_RELAY_PORT);
        assert!(verify_fail_closed(&relay_cfg));
        let relay_spec = extract_singbox_sandbox_spec(&relay_cfg);
        assert!(relay_spec.jump_ports.contains(&crate::guard_spec::SPLIT_RELAY_PORT));
        assert_eq!(relay_spec.direct_ports, base_spec.direct_ports);
        assert!(!relay_spec.direct_ports.contains(&80));
    }

    #[test]
    fn test_listen_port_collisions_and_reserved_ports_are_hard_errors() {
        let a = test_vless_reality("203.0.113.30");
        let b = test_vless_reality("203.0.113.31");
        let st = hardened_test_state(
            vec![a.clone(), b.clone()],
            &[("alpha", &a.id, 2081), ("beta", &b.id, 2081)],
        );
        let err = build_multi_account_config(&st, None).unwrap_err();
        assert!(err.contains("alpha") && err.contains("beta") && err.contains("2081"), "{err}");

        let st = hardened_test_state(vec![a.clone()], &[("clashy", &a.id, 10808)]);
        assert!(build_multi_account_config(&st, None).unwrap_err().contains("10808"));

        let jumped = with_detour(b.clone(), "127.0.0.1", 2085);
        let st = hardened_test_state(vec![a.clone(), jumped], &[("onjump", &a.id, 2085)]);
        assert!(build_multi_account_config(&st, None).is_err());

        let mut socks_node = a.clone();
        socks_node.local_socks_enabled = true;
        socks_node.local_socks_port = Some(2082);
        let st = hardened_test_state(vec![socks_node.clone()], &[("acc", &socks_node.id, 2082)]);
        let err = build_multi_account_config(&st, None).unwrap_err();
        assert!(err.contains("SOCKS5") && err.contains("acc"), "{err}");
    }

    fn verified_full_cfg() -> Value {
        let a = test_vless_reality("203.0.113.40");
        let b = with_detour(parse_link("socks5://u:p@203.0.113.41:1080").unwrap(), "127.0.0.1", 7897);
        let st = hardened_test_state(vec![a.clone(), b.clone()], &[("a", &a.id, 2081), ("b", &b.id, 2082)]);
        let cfg = build_multi_account_config(&st, None).unwrap();
        assert!(verify_fail_closed(&cfg), "{cfg}");
        cfg
    }

    #[test]
    fn test_verify_fail_closed_whitelist_rejects_tampering() {
        let cfg = verified_full_cfg();
        let jump_idx = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .position(|o| o["tag"].as_str().unwrap().ends_with("-jump"))
            .unwrap();
        let exit_idx = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .position(|o| o.get("detour").is_some())
            .unwrap();
        let mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
            ("dns top-level", Box::new(|c| c["dns"] = json!({"servers": []}))),
            ("experimental", Box::new(|c| c["experimental"] = json!({}))),
            ("clash_api non-loopback", Box::new(|c| c["experimental"] = json!({"clash_api": {"external_controller": "0.0.0.0:29090", "secret": "0123456789abcdef"}}))),
            ("clash_api weak secret", Box::new(|c| c["experimental"] = json!({"clash_api": {"external_controller": "127.0.0.1:29090", "secret": "short"}}))),
            ("clash_api external_ui", Box::new(|c| c["experimental"] = json!({"clash_api": {"external_controller": "127.0.0.1:29090", "secret": "0123456789abcdef", "external_ui": "ui"}}))),
            ("clash_api port 7890", Box::new(|c| c["experimental"] = json!({"clash_api": {"external_controller": "127.0.0.1:7890", "secret": "0123456789abcdef"}}))),
            ("route.final", Box::new(|c| c["route"]["final"] = json!("node-x"))),
            ("route.auto_detect", Box::new(|c| c["route"]["auto_detect_interface"] = json!(true))),
            ("urltest outbound", Box::new(|c| c["outbounds"].as_array_mut().unwrap().push(json!({"type":"urltest","tag":"u","outbounds":["x"]})))),
            ("direct outbound", Box::new(|c| c["outbounds"].as_array_mut().unwrap().push(json!({"type":"direct","tag":"d"})))),
            ("selector outbound", Box::new(|c| c["outbounds"].as_array_mut().unwrap().push(json!({"type":"selector","tag":"s","outbounds":["x"]})))),
            ("block outbound", Box::new(|c| c["outbounds"].as_array_mut().unwrap().push(json!({"type":"block","tag":"b"})))),
            ("listen 0.0.0.0", Box::new(|c| c["inbounds"][0]["listen"] = json!("0.0.0.0"))),
            ("listen ::1", Box::new(|c| c["inbounds"][0]["listen"] = json!("::1"))),
            ("http inbound", Box::new(|c| c["inbounds"][0]["type"] = json!("http"))),
            ("tun inbound", Box::new(|c| c["inbounds"].as_array_mut().unwrap().push(json!({"type":"tun","tag":"tun"})))),
            ("inbound on 7890", Box::new(|c| c["inbounds"][0]["listen_port"] = json!(7890))),
            ("inbound set_system_proxy", Box::new(|c| c["inbounds"][0]["set_system_proxy"] = json!(true))),
            ("last rule extra key", Box::new(|c| { let n = c["route"]["rules"].as_array().unwrap().len(); c["route"]["rules"][n-1]["inbound"] = json!(["in-acc-a"]); })),
            ("last rule tcp only", Box::new(|c| { let n = c["route"]["rules"].as_array().unwrap().len(); c["route"]["rules"][n-1]["network"] = json!(["tcp"]); })),
            ("no sniff first", Box::new(|c| { c["route"]["rules"].as_array_mut().unwrap().remove(0); })),
            ("route to missing outbound", Box::new(|c| c["route"]["rules"][3]["outbound"] = json!("ghost"))),
            ("route invert", Box::new(|c| c["route"]["rules"][3]["invert"] = json!(true))),
            ("route udp", Box::new(|c| c["route"]["rules"][3]["network"] = json!(["tcp", "udp"]))),
            ("logical rule", Box::new(|c| { let n = c["route"]["rules"].as_array().unwrap().len(); c["route"]["rules"].as_array_mut().unwrap().insert(n-1, json!({"type":"logical","mode":"or","rules":[],"action":"route","outbound":"x"})); })),
            ("detour to non-jump", Box::new(move |c| { let first = c["outbounds"][0]["tag"].clone(); c["outbounds"][exit_idx]["detour"] = first; })),
            ("detour to missing", Box::new(move |c| c["outbounds"][exit_idx]["detour"] = json!("nope-jump"))),
            ("jump non-loopback", Box::new(move |c| c["outbounds"][jump_idx]["server"] = json!("203.0.113.99"))),
            ("jump localhost name", Box::new(move |c| c["outbounds"][jump_idx]["server"] = json!("localhost"))),
            ("jump socks type", Box::new(move |c| c["outbounds"][jump_idx]["type"] = json!("socks"))),
            ("jump chained", Box::new(move |c| c["outbounds"][jump_idx]["detour"] = json!("x"))),
            ("route to jump", Box::new(move |c| { let t = c["outbounds"][jump_idx]["tag"].clone(); c["route"]["rules"][3]["outbound"] = t; })),
            ("socks exit without detour", Box::new(move |c| { c["outbounds"][exit_idx].as_object_mut().unwrap().remove("detour"); })),
            ("private exit non-jump", Box::new(|c| c["outbounds"][0]["server"] = json!("192.168.1.10"))),
            ("vless without tls", Box::new(|c| { c["outbounds"][0].as_object_mut().unwrap().remove("tls"); })),
            ("jump first", Box::new(move |c| { let j = c["outbounds"].as_array_mut().unwrap().remove(jump_idx); c["outbounds"].as_array_mut().unwrap().insert(0, j); })),
        ];
        for (name, mutate) in mutations {
            let mut t = cfg.clone();
            mutate(&mut t);
            assert!(!verify_fail_closed(&t), "tampering `{name}` must fail verify_fail_closed");
        }
    }

    #[test]
    fn test_telemetry_domains_include_claude_code_endpoints() {
        for d in [
            "bun.report",
            "featureassets.org",
            "statsigcdn.com",
            "a-api.anthropic.com",
            "a-cdn.anthropic.com",
            "sentry.io",
            "browser-intake-us5-datadoghq.com",
        ] {
            assert!(TELEMETRY_DOMAINS.contains(&d), "{d}");
        }
        assert_eq!(TELEMETRY_DOMAINS.len(), 43);
    }

    /// Runs the bundled sing-box (if installed) against a config produced by the new builder.
    #[test]
    fn test_generated_config_passes_singbox_check() {
        let Some(bin) = find_singbox_binary() else {
            eprintln!("sing-box binary not found, skipping");
            return;
        };
        let a = test_vless_reality("203.0.113.50");
        let b = with_detour(test_vmess("203.0.113.51", "auto", true), "127.0.0.1", 7897);
        let c = with_detour(parse_link("http://u:p@203.0.113.52:8080").unwrap(), "127.0.0.1", 7897);
        let mut d = with_detour(parse_link("socks5://u:p@203.0.113.53:1080").unwrap(), "127.0.0.1", 7891);
        d.local_socks_enabled = true;
        d.local_socks_port = Some(13801);
        let e = parse_link("https://u:p@203.0.113.54:8443").unwrap();
        let st = hardened_test_state(
            vec![a.clone(), b.clone(), c.clone(), d.clone(), e.clone()],
            &[("a", &a.id, 12081), ("b", &b.id, 12082), ("c", &c.id, 12083), ("e", &e.id, 12084)],
        );
        let cfg = build_multi_account_config(&st, None).unwrap();
        assert!(verify_fail_closed(&cfg), "{cfg}");
        let probe = build_single_node_probe_config(&b, 18090).unwrap();
        assert!(verify_fail_closed(&probe));
        for (label, v) in [("multi", cfg), ("probe", probe), ("standby", build_standby_config(None))] {
            let tmp = std::env::temp_dir().join(format!("hub-check-{label}-{}.json", Uuid::new_v4()));
            fs::write(&tmp, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
            let res = check_config_with_singbox(&bin, &tmp);
            let _ = fs::remove_file(&tmp);
            assert!(res.is_ok(), "sing-box check rejected {label} config: {res:?}");
        }
    }

    /// Ports of other providers must not reach Claude (it would link accounts sharing a node).
    #[test]
    fn test_non_claude_ports_reject_claude_domains() {
        let a = test_vless_reality("203.0.113.60");
        let mut st = hardened_test_state(vec![a.clone()], &[("a", &a.id, 12091)]);
        st.service_accounts.push(crate::models::ServiceAccount {
            id: "ag".into(),
            provider: ServiceProvider::Antigravity,
            name: "AG".into(),
            note: None,
            email_masked: None,
            email_hash: None,
            node_id: Some(a.id.clone()),
            local_port: Some(12092),
            timezone: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        });
        st.antigravity.active_account_id = Some("ag".into());
        st.antigravity.gateway_port = Some(12093);
        let cfg = build_multi_account_config(&st, None).unwrap();
        assert!(verify_fail_closed(&cfg), "{cfg}");

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let block = rules
            .iter()
            .position(|r| {
                r["domain_suffix"]
                    .as_array()
                    .is_some_and(|d| d.iter().any(|x| x == "claude.ai"))
            })
            .expect("claude reject rule");
        assert_eq!(rules[block]["action"], "reject");
        // Only the other provider's ports, never the Claude account's.
        assert_eq!(
            rules[block]["inbound"],
            serde_json::json!(["in-antigravity-gateway", "in-svc-ag"])
        );
        // Must come before every route rule, or the traffic is already gone.
        assert!(rules.iter().position(|r| r["action"] == "route").unwrap() > block);

        if let Some(bin) = find_singbox_binary() {
            let tmp = std::env::temp_dir().join(format!("hub-check-svc-{}.json", Uuid::new_v4()));
            fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            let res = check_config_with_singbox(&bin, &tmp);
            let _ = fs::remove_file(&tmp);
            assert!(res.is_ok(), "sing-box check rejected config: {res:?}");
        }
    }

    #[test]
    fn test_singbox_sandbox_profile_modes_and_precedence() {
        // 1. Standby: zero outbound, zero bind, zero DNS
        let standby = build_standby_config(None);
        let sb_standby = build_singbox_sandbox_profile(&standby);
        assert!(sb_standby.contains("(deny network-bind)"));
        assert!(sb_standby.contains("(deny network-inbound)"));
        assert!(sb_standby.contains("(deny network-outbound)"));
        assert!(!sb_standby.contains("mDNSResponder"));
        assert!(!sb_standby.contains("*:53"));
        assert!(!sb_standby.contains("(allow network-outbound"));

        // 2. All-detour with domain server: zero public outbound, zero DNS, only jump TCP port
        let detoured_domain = with_detour(
            parse_link("http://u:p@res.example.com:8080").unwrap(),
            "127.0.0.1",
            7897,
        );
        let st_detour = hardened_test_state(vec![detoured_domain.clone()], &[("a", &detoured_domain.id, 12081)]);
        let cfg_detour = build_multi_account_config(&st_detour, None).unwrap();
        let sb_detour = build_singbox_sandbox_profile(&cfg_detour);
        assert!(sb_detour.contains("(allow network-bind (local ip \"localhost:12081\"))"));
        assert!(sb_detour.contains("(allow network-inbound (local ip \"localhost:12081\"))"));
        assert!(sb_detour.contains("(allow network-outbound (remote tcp \"localhost:7897\"))"));
        assert!(!sb_detour.contains("*:8080"), "detoured server port must NOT be opened directly");
        assert!(!sb_detour.contains("mDNSResponder"), "detoured domain node must NOT open local DNS");

        // 3. Direct IP literal + detour: uses filtered require-not with split tcp/udp clauses,
        // denies localhost:* (tcp & udp) after it, then allows only jump TCP port.
        let direct_ip = test_vless_reality("203.0.113.50");
        let st_mix = hardened_test_state(
            vec![direct_ip.clone(), detoured_domain.clone()],
            &[("a", &direct_ip.id, 12081), ("b", &detoured_domain.id, 12082)],
        );
        let cfg_mix = build_multi_account_config(&st_mix, None).unwrap();
        let sb_mix = build_singbox_sandbox_profile(&cfg_mix);
        assert!(
            !sb_mix.contains("(deny network-outbound)\n"),
            "direct mode must NOT emit unfiltered (deny network-outbound) which subsumes localhost:* deny:\n{sb_mix}"
        );
        let p_req_not = sb_mix
            .find("(deny network-outbound (require-not (require-any (remote tcp \"*:443\") (remote udp \"*:443\"))))")
            .unwrap();
        let p_deny_lo = sb_mix.find("(deny network-outbound (remote tcp \"localhost:*\"))").unwrap();
        let p_jump = sb_mix.find("(allow network-outbound (remote tcp \"localhost:7897\"))").unwrap();
        assert!(p_req_not < p_deny_lo && p_deny_lo < p_jump, "SBPL precedence wrong:\n{sb_mix}");
        assert!(!sb_mix.contains("mDNSResponder"), "IP-literal direct node needs no DNS");

        // 4. Direct domain node: enables DNS + localhost:53 AFTER localhost:* deny
        let direct_dom = parse_link("https://u:p@proxy.example.com:8443").unwrap();
        let st_dom = hardened_test_state(vec![direct_dom.clone()], &[("a", &direct_dom.id, 12085)]);
        let cfg_dom = build_multi_account_config(&st_dom, None).unwrap();
        let sb_dom = build_singbox_sandbox_profile(&cfg_dom);
        assert!(sb_dom.contains("mDNSResponder"));
        assert!(sb_dom.contains("(remote tcp \"*:53\")"));
        assert!(sb_dom.contains("(remote udp \"*:53\")"));
        assert!(sb_dom.contains("(remote tcp \"*:8443\")"));
        assert!(sb_dom.contains("(remote udp \"*:8443\")"));
        let p_deny_lo2 = sb_dom.find("(deny network-outbound (remote udp \"localhost:*\"))").unwrap();
        let p_lo_dns = sb_dom.find("(allow network-outbound (remote tcp \"localhost:53\"))").unwrap();
        assert!(p_deny_lo2 < p_lo_dns);

        // Validate every generated profile with real macOS sandbox-exec
        for (name, text) in [
            ("standby", sb_standby),
            ("detour", sb_detour),
            ("mix", sb_mix),
            ("dom", sb_dom),
        ] {
            let p = std::env::temp_dir().join(format!("hub-sb-test-{name}-{}.sb", Uuid::new_v4()));
            fs::write(&p, &text).unwrap();
            let res = validate_sandbox_profile_file(&p);
            let _ = fs::remove_file(&p);
            assert!(res.is_ok(), "sandbox-exec rejected {name}: {res:?}");
        }
    }

    /// Live kernel-enforcement test: runs real processes under `build_singbox_sandbox_profile`
    /// and proves that even when a direct node port P is opened externally (`*:P`), connecting to
    /// `127.0.0.1:P` is kernel-denied (`EPERM`), while the explicit jump port succeeds and any
    /// unauthorized port / unix socket / bind is kernel-denied.
    #[test]
    fn test_singbox_sandbox_enforces_kernel_rules_live() {
        let python_ok = Command::new("/usr/bin/python3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !Path::new(SANDBOX_EXEC_BIN).is_file() || !python_ok {
            return;
        }
        // Skip only if test runner itself is already inside a sandbox (nested sandbox_apply fails).
        let can_nest = Command::new(SANDBOX_EXEC_BIN)
            .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !can_nest {
            return;
        }
        let srv_direct_clash = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_port = srv_direct_clash.local_addr().unwrap().port();
        let srv_jump = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let jump_port = srv_jump.local_addr().unwrap().port();
        let srv_other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other_port = srv_other.local_addr().unwrap().port();
        let listen_port = allocate_ephemeral_port().unwrap();

        let cfg = json!({
            "inbounds": [{ "type": "mixed", "tag": "in-1", "listen": "127.0.0.1", "listen_port": listen_port }],
            "outbounds": [
                { "type": "http", "tag": "node-direct", "server": "203.0.113.50", "server_port": direct_port },
                { "type": "http", "tag": "node-detour", "server": "proxy.example.com", "server_port": other_port, "detour": "node-jump" },
                { "type": "http", "tag": "node-jump", "server": "127.0.0.1", "server_port": jump_port }
            ],
            "route": { "rules": [] }
        });
        let prof = build_singbox_sandbox_profile(&cfg);

        let run_py = |code: &str| -> String {
            let out = Command::new(SANDBOX_EXEC_BIN)
                .args(["-p", &prof, "/usr/bin/python3", "-c", code])
                .output()
                .expect("sandbox-exec python3");
            assert!(
                out.status.success(),
                "python exited {:?}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. Direct port on localhost MUST be kernel-denied (EPERM) even though *:direct_port is open!
        assert_eq!(
            run_py(&format!(
                "import socket\ntry:\n  socket.create_connection(('127.0.0.1', {direct_port}), timeout=0.5).close(); print('ALLOW')\nexcept PermissionError:\n  print('EPERM')"
            )),
            "EPERM",
            "direct port on 127.0.0.1 MUST be blocked by kernel sandbox!\n{prof}"
        );
        // 2. Explicit jump port on localhost MUST succeed
        assert_eq!(
            run_py(&format!(
                "import socket\ns=socket.create_connection(('127.0.0.1', {jump_port}), timeout=0.5); s.close(); print('ALLOW')"
            )),
            "ALLOW"
        );
        // 3. Unauthorized port (even the detoured node's server_port) MUST be EPERM
        assert_eq!(
            run_py(&format!(
                "import socket\ntry:\n  socket.create_connection(('127.0.0.1', {other_port}), timeout=0.5).close(); print('ALLOW')\nexcept PermissionError:\n  print('EPERM')"
            )),
            "EPERM"
        );
        // 4. Unauthorized bind MUST be EPERM, while configured listen_port bind MUST succeed
        let bad_bind_port = allocate_ephemeral_port().unwrap();
        assert_eq!(
            run_py(&format!(
                "import socket\ns=socket.socket()\ntry:\n  s.bind(('127.0.0.1', {bad_bind_port})); print('ALLOW')\nexcept PermissionError:\n  print('EPERM')\nfinally:\n  s.close()"
            )),
            "EPERM"
        );
        assert_eq!(
            run_py(&format!(
                "import socket\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {listen_port})); s.close(); print('ALLOW')"
            )),
            "ALLOW"
        );

        // 5. All-detour mode (e.g. single residential SOCKS5 node via Clash): allows ONLY jump port, denies other localhost ports
        let cfg_all_detour = json!({
            "inbounds": [{ "type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": listen_port }],
            "outbounds": [
                { "type": "socks", "tag": "upstream", "server": "9.142.39.195", "server_port": 7365, "version": "5", "detour": "upstream-jump" },
                { "type": "http", "tag": "upstream-jump", "server": "127.0.0.1", "server_port": jump_port }
            ],
            "route": { "rules": [] }
        });
        let prof_detour = build_singbox_sandbox_profile(&cfg_all_detour);
        let run_py_detour = |code: &str| -> String {
            let out = Command::new(SANDBOX_EXEC_BIN)
                .args(["-p", &prof_detour, "/usr/bin/python3", "-c", code])
                .output()
                .expect("sandbox-exec python3 all-detour");
            assert!(
                out.status.success(),
                "python exited {:?}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        assert_eq!(
            run_py_detour(&format!(
                "import socket\ns=socket.create_connection(('127.0.0.1', {jump_port}), timeout=0.5); s.close(); print('ALLOW')"
            )),
            "ALLOW"
        );
        assert_eq!(
            run_py_detour(&format!(
                "import socket\ntry:\n  socket.create_connection(('127.0.0.1', {other_port}), timeout=0.5).close(); print('ALLOW')\nexcept PermissionError:\n  print('EPERM')"
            )),
            "EPERM"
        );
        drop((srv_direct_clash, srv_jump, srv_other));
    }

    #[test]
    fn recent_outbound_error_scanner_tracks_eof_and_respects_clear_timestamp() {
        let lines = vec![
            "+0800 2026-12-24 13:50:51 INFO [2296578607 0ms] inbound/mixed[in-socks-abc]: inbound connection to accounts.google.com:443".to_string(),
            "+0800 2026-12-24 13:50:56 ERROR [2296578607 5.0s] connection: open connection to accounts.google.com:443 using outbound/socks[node-abc-123]: EOF".to_string(),
            "+0800 2026-12-24 13:51:02 ERROR [2296578608 5.0s] connection: open connection to check.adspower.com:443 using outbound/http[node-abc-123-jump]: connection refused".to_string(),
            "+0800 2026-12-24 13:40:00 ERROR [1111111111 5.0s] connection: open connection to old.example:443 using outbound/socks[node-old-999]: EOF".to_string(),
        ];
        let now = chrono::DateTime::parse_from_str("+0800 2026-12-24 13:51:30", "%z %Y-%m-%d %H:%M:%S")
            .unwrap()
            .timestamp();

        let errs = parse_recent_outbound_errors(&lines, now, 180, &HashMap::new());
        assert!(!errs.contains_key("old-999"), "errors outside 180s window must expire");
        let e = errs.get("abc-123").expect("must aggregate node-abc-123 and node-abc-123-jump");
        assert_eq!(e.count, 2);
        assert_eq!(e.last_reason, "connection refused");

        // Once a live check succeeds at 13:51:10, earlier errors are cleared
        let mut cleared = HashMap::new();
        cleared.insert(
            "abc-123".to_string(),
            chrono::DateTime::parse_from_str("+0800 2026-12-24 13:51:10", "%z %Y-%m-%d %H:%M:%S")
                .unwrap()
                .timestamp(),
        );
        let errs_after = parse_recent_outbound_errors(&lines, now, 180, &cleared);
        assert!(errs_after.is_empty());
    }

    #[test]
    fn recent_outbound_error_scanner_ignores_reload_cancellations_and_pre_restart_errors() {
        let now = chrono::DateTime::parse_from_str("+0800 2026-12-29 17:47:13", "%z %Y-%m-%d %H:%M:%S")
            .unwrap()
            .timestamp();

        // 1. Shutdown `operation was canceled` errors right before `INFO sing-box started`
        let reload_lines = vec![
            "+0800 2026-12-29 17:47:12 ERROR [2102674521 163ms] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-fe14972f]: dial tcp 144.34.153.239:30012: operation was canceled".to_string(),
            "+0800 2026-12-29 17:47:12 ERROR [2367512922 192ms] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-fe14972f]: dial tcp 144.34.153.239:30012: operation was canceled".to_string(),
            "+0800 2026-12-29 17:47:12 ERROR [2375644524 163ms] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-fe14972f]: dial tcp 144.34.153.239:30012: EOF".to_string(),
            "+0800 2026-12-29 17:47:12 INFO inbound/mixed[in-magpie-held-default]: tcp server started at 127.0.0.1:2082".to_string(),
            "+0800 2026-12-29 17:47:12 INFO sing-box started (0.00s)".to_string(),
        ];
        assert!(
            parse_recent_outbound_errors(&reload_lines, now, 180, &HashMap::new()).is_empty(),
            "errors before sing-box restart boundary must not leak into new process status"
        );

        // 2. Local context cancellations without a restart marker are also ignored, while real
        //    timeouts (`context deadline exceeded` / `i/o timeout`) and `EOF` still trigger.
        let live_lines = vec![
            "+0800 2026-12-29 17:47:12 INFO sing-box started (0.00s)".to_string(),
            "+0800 2026-12-29 17:47:12 ERROR [1 50ms] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-cancel-only]: dial tcp 1.2.3.4:443: operation was canceled".to_string(),
            "+0800 2026-12-29 17:47:12 ERROR [2 60ms] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-cancel-only]: context canceled".to_string(),
            "+0800 2026-12-29 17:47:13 ERROR [3 5.0s] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-real-drop]: dial tcp 1.2.3.4:443: context deadline exceeded".to_string(),
            "+0800 2026-12-29 17:47:13 ERROR [4 5.0s] connection: open connection to api.anthropic.com:443 using outbound/vmess[node-real-drop]: dial tcp 1.2.3.4:443: i/o timeout".to_string(),
        ];
        let errs = parse_recent_outbound_errors(&live_lines, now, 180, &HashMap::new());
        assert!(!errs.contains_key("cancel-only"));
        let real = errs.get("real-drop").expect("real post-restart outages must be reported");
        assert_eq!(real.count, 2);
        assert!(real.last_reason.contains("i/o timeout"));
    }

    #[test]
    fn summarize_singbox_outbound_error_extracts_actionable_causes() {
        assert_eq!(
            summarize_singbox_outbound_error(
                "dial tcp 144.34.153.239:30000: i/o timeout",
                false
            ),
            "直连 144.34.153.239:30000 TCP 握手超时"
        );
        assert_eq!(
            summarize_singbox_outbound_error(
                "dial tcp 144.34.153.239:30000: i/o timeout",
                true
            ),
            "经跳板连接 144.34.153.239:30000 超时"
        );
        assert_eq!(
            summarize_singbox_outbound_error(
                "dial tcp 144.34.153.239:30000: connect: network is unreachable",
                false
            ),
            "本机网络不可达"
        );
        assert_eq!(
            summarize_singbox_outbound_error(
                "dial tcp 127.0.0.1:7897: connect: connection refused",
                true
            ),
            "节点 127.0.0.1:7897 拒绝连接"
        );
        assert_eq!(summarize_singbox_outbound_error("EOF", true), "上游断连 (EOF)");
    }

    #[test]
    fn test_cross_machine_singbox_helpers_arch_version_disabled_and_stats_port() {
        // 1. launchctl print-disabled parser supports both macOS 14+ (`disabled`) and macOS 13 (`true`)
        let mac14 = r#"disabled services = {
            "local.claude-proxy-hub.singbox" => disabled
            "other.agent" => enabled
        }"#;
        let mac13 = r#"disabled services = {
            "local.claude-proxy-hub.singbox" => true
            "other.agent" => false
        }"#;
        let enabled_out = r#"disabled services = {
            "local.claude-proxy-hub.singbox" => enabled
        }"#;
        assert!(parse_launch_agent_disabled_output(mac14, LAUNCH_AGENT_LABEL));
        assert!(parse_launch_agent_disabled_output(mac13, LAUNCH_AGENT_LABEL));
        assert!(!parse_launch_agent_disabled_output(enabled_out, LAUNCH_AGENT_LABEL));

        // 2. Minimum sing-box version check (>= 1.11)
        assert!(is_singbox_version_supported("sing-box version 1.11.0"));
        assert!(is_singbox_version_supported("sing-box version 1.12.14"));
        assert!(is_singbox_version_supported("sing-box version 2.0.0-beta.1"));
        assert!(!is_singbox_version_supported("sing-box version 1.10.7"));
        assert!(!is_singbox_version_supported("unknown output"));

        // 3. Mach-O compatibility check accepts current test executable and rejects wrong-arch / junk
        let self_exe = std::env::current_exe().unwrap();
        assert!(is_macho_compatible_with_host(&self_exe));
        let wrong_arch = std::env::temp_dir().join(format!("cph-bad-arch-{}", Uuid::new_v4()));
        let wrong_cputype: u32 = if sys_fast::host_cpu_arch() == "aarch64" {
            0x0100_0007 // x86_64 on arm64 host
        } else {
            0x0100_000c // arm64 on x86_64 host
        };
        let mut fake_macho = Vec::new();
        fake_macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        fake_macho.extend_from_slice(&wrong_cputype.to_le_bytes());
        fs::write(&wrong_arch, &fake_macho).unwrap();
        assert!(!is_macho_compatible_with_host(&wrong_arch));
        let _ = fs::remove_file(&wrong_arch);

        // 4. Dynamic stats port picks an alternative port when 29090 is already claimed
        let mut used = HashMap::new();
        used.insert(SINGBOX_STATS_PORT, "occupied".to_string());
        let picked = choose_singbox_stats_port(&used).expect("should fall back to next port");
        assert!(picked > SINGBOX_STATS_PORT && picked <= SINGBOX_STATS_PORT + 109);
    }

    #[test]
    fn clash_detour_probe_records_failed_leaf_and_debounces_external_switch_recheck() {
        let mgr = SingboxManager::default();
        let (prev, fails) = mgr.record_node_live_heartbeat_with_clash(
            "node-1",
            false,
            None,
            Some("Clash 跳板当前节点「🇨🇳 Taiwan | 06」已离线".into()),
            true,
            Some("🇨🇳 Taiwan | 06".into()),
        );
        assert_eq!(prev, None);
        assert_eq!(fails, 1);
        {
            let map = mgr.node_live_probes.lock().unwrap();
            let rec = map.get("node-1").unwrap();
            assert!(!rec.ok);
            assert!(rec.clash_detour_failed);
            assert_eq!(rec.clash_leaf_at_failure.as_deref(), Some("🇨🇳 Taiwan | 06"));
        }

        // Recovery clears clash failure metadata
        let (prev2, fails2) =
            mgr.record_node_live_heartbeat_with_clash("node-1", true, Some(120), None, false, None);
        assert_eq!(prev2, Some(false));
        assert_eq!(fails2, 0);
        {
            let map = mgr.node_live_probes.lock().unwrap();
            let rec = map.get("node-1").unwrap();
            assert!(rec.ok);
            assert!(!rec.clash_detour_failed);
            assert_eq!(rec.clash_leaf_at_failure, None);
        }

        // Debounced external-switch recheck wakes once, then suppresses immediate repeats
        assert!(!mgr.take_needs_health_recheck());
        mgr.request_health_recheck_debounced();
        assert!(mgr.take_needs_health_recheck());
        assert!(!mgr.take_needs_health_recheck());
        mgr.request_health_recheck_debounced();
        assert!(!mgr.take_needs_health_recheck());
    }

    #[test]
    fn test_split_telemetry_keepalive_ipv6_and_normal_dev_traffic_routing() {
        let n1 = with_detour(test_vless_reality("203.0.113.88"), "127.0.0.1", 7897);
        let mut st = hardened_test_state(vec![n1.clone()], &[]);
        st.accounts = vec![crate::models::AccountProfile {
            id: "a1".into(),
            name: "work".into(),
            kind: AccountKind::Official,
            alias: "work".into(),
            node_id: Some(n1.id.clone()),
            local_port: Some(2082),
            browser_mode: Default::default(),
            timezone: None,
            share_skills: false,
            share_claude_md: false,
            share_agents: false,
            config_dir: None,
            chrome_profile_dir: None,
            created_at: String::new(),
        }];

        let cfg = build_multi_account_config(&st, None).expect("config builds");
        assert!(verify_fail_closed(&cfg), "config must pass fail-closed verification");

        // 1. Outbound + jump TCP keepalive enabled for long-lived Claude SSE stability.
        for ob in cfg["outbounds"].as_array().unwrap() {
            if ob["tag"] == NORMAL_OUTBOUND_TAG {
                continue;
            }
            assert_eq!(ob["tcp_keep_alive"], "15s", "outbound keepalive missing: {ob}");
            assert_eq!(
                ob["tcp_keep_alive_interval"], "15s",
                "outbound keepalive interval missing: {ob}"
            );
        }

        // 2. Both Anthropic IPv6 CIDRs (including 2607:6bc0:11::/48) are covered everywhere.
        assert!(ANTHROPIC_BLOCK_V6.contains(&"2607:6bc0::/48"));
        assert!(ANTHROPIC_BLOCK_V6.contains(&"2607:6bc0:11::/48"));
        assert!(is_anthropic_host("2607:6bc0:11::1"));

        // 3. Split inbound rejects Claude/Bun/Statsig telemetry BEFORE Claude routing and BEFORE Clash,
        //    while everyday dev traffic (github.com, registry.npmjs.org, crates.io) does NOT match
        //    telemetry or Claude rules and flows to `via-clash` (0 bytes of residential traffic).
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let split_rules: Vec<&Value> = rules
            .iter()
            .filter(|r| r["inbound"] == json!(["in-split-acc-work"]))
            .collect();
        assert_eq!(split_rules.len(), 3);
        let tel_suffixes: Vec<&str> = split_rules[0]["domain_suffix"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for must_reject in [
            "statsig.anthropic.com",
            "a-api.anthropic.com",
            "a-cdn.anthropic.com",
            "bun.report",
            "statsigapi.net",
            "statsigcdn.com",
            "featuregates.org",
            "featureassets.org",
            "prodregistryv2.org",
            "beyondwickedmapping.org",
            "o1158394.ingest.us.sentry.io",
        ] {
            assert!(
                tel_suffixes.contains(&must_reject),
                "split inbound must reject {must_reject}"
            );
        }
        let claude_suffixes: Vec<&str> = split_rules[1]["domain_suffix"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        let claude_cidrs: Vec<&str> = split_rules[1]["ip_cidr"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(claude_cidrs.contains(&"2607:6bc0:11::/48"));
        for normal_host in [
            "github.com",
            "api.github.com",
            "registry.npmjs.org",
            "registry.yarnpkg.com",
            "crates.io",
            "pypi.org",
        ] {
            let matches_suffix = |suffixes: &[&str]| {
                suffixes.iter().any(|s| {
                    let s = s.trim_end_matches('.');
                    normal_host == s || normal_host.ends_with(&format!(".{s}"))
                })
            };
            assert!(!matches_suffix(&tel_suffixes), "{normal_host} must not be rejected");
            assert!(
                !matches_suffix(&claude_suffixes),
                "{normal_host} must not consume residential bandwidth"
            );
        }
        assert_eq!(split_rules[2]["outbound"], NORMAL_OUTBOUND_TAG);

        // 4. Swapping telemetry reject AFTER Claude routing must fail `verify_fail_closed`
        //    (otherwise a-api.anthropic.com / statsig.anthropic.com would hit residential node).
        let tel_idx = rules
            .iter()
            .position(|r| r["inbound"] == json!(["in-split-acc-work"]) && r["action"] == "reject")
            .unwrap();
        let claude_idx = rules
            .iter()
            .position(|r| {
                r["inbound"] == json!(["in-split-acc-work"])
                    && r["outbound"] == format!("node-{}", n1.id)
            })
            .unwrap();
        let mut tampered = cfg.clone();
        tampered["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .swap(tel_idx, claude_idx);
        assert!(!verify_fail_closed(&tampered));

        // 5. System-wide Clash rules include 2607:6bc0:11::/48 and Anthropic Sentry,
        //    but do NOT globally reject shared multi-tenant Statsig/Datadog/Bun hosts.
        let clash_rules = crate::installer::clash_guard_rules();
        assert!(clash_rules.contains(&"IP-CIDR6,2607:6bc0:11::/48,REJECT,no-resolve".to_string()));
        assert!(clash_rules.contains(&"DOMAIN,o1158394.ingest.us.sentry.io,REJECT".to_string()));
        assert!(!clash_rules.iter().any(|r| r.contains("featuregates.org")));
        assert!(!clash_rules.iter().any(|r| r.contains("datadoghq.com")));

        // 6. Bundled sing-box binary validates generated config cleanly.
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/sing-box");
        if bin.is_file() {
            let tmp = std::env::temp_dir().join(format!("batch1-{}.json", Uuid::new_v4()));
            fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            let res = check_config_with_singbox(&bin, &tmp);
            let _ = fs::remove_file(&tmp);
            assert!(res.is_ok(), "sing-box check failed: {res:?}");
        }
    }
}
