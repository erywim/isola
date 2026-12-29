//! Built-in loopback split-traffic relay (`127.0.0.1:22089`).
//!
//! `sing-box` split inbounds (`in-split-antigravity`, `in-split-acc-*`, `in-split-shell`) already
//! intercept and isolate all protected traffic (Claude/Anthropic, Google/Antigravity, telemetry)
//! BEFORE forwarding everyday non-protected web traffic (`rst.jiangxi.gov.cn`, `github.com`,
//! `pypi.org`, etc.) to `via-clash`.
//!
//! Previously, `via-clash` pointed directly at `127.0.0.1:7897` (Clash), which broke 100% of
//! everyday HTTP/HTTPS requests (`502 Bad Gateway` / `Connection reset by peer`) whenever Clash
//! was not installed, closed, or listening on a different port.
//!
//! This relay sits on loopback behind `via-clash` while keeping `sing-box`'s L4 kernel sandbox
//! 100% unchanged (still zero direct public internet access and zero `direct` outbound in
//! `sing-box`):
//! 1. **Defense-in-depth fail-closed guard**: independently rejects any Anthropic/Claude domain,
//!    Claude telemetry host, Anthropic IP CIDR, or private/loopback SSRF target (both pre-DNS and
//!    post-DNS resolution).
//! 2. **Clash-first forwarding**: when a local Clash proxy is listening, forwards traffic through
//!    it automatically (zero restart when Clash starts/stops or switches port).
//! 3. **Seamless direct fallback**: when Clash is not running (or refuses/502s a non-protected
//!    public site), connects directly so everyday `curl` / `python` / `git` / domestic sites keep
//!    working without requiring Clash.

use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::guard_spec::{
    CLAUDE_REJECT_DOMAINS, CLAUDE_TELEMETRY_HOSTS, SPLIT_RELAY_PORT,
};
use crate::parser::{is_anthropic_host, is_private_or_local_host};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_CONNS: usize = 512;
const CLASH_CACHE_TTL: Duration = Duration::from_secs(2);
const CLASH_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CLASH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const DIRECT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

static ACTIVE_RELAY_PORT: AtomicU16 = AtomicU16::new(0);
static RELAY_STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static LIVE_CLASH_CACHE: OnceLock<Mutex<Option<(Instant, Option<u16>)>>> = OnceLock::new();

#[derive(Clone)]
struct RelayConfig {
    relay_port: u16,
    preferred_clash_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
    is_hub_port: Arc<dyn Fn(u16) -> bool + Send + Sync>,
    allow_loopback_for_test: bool,
}

/// Currently bound loopback port of the built-in split relay, if started.
pub fn active_split_relay_port() -> Option<u16> {
    let p = ACTIVE_RELAY_PORT.load(Ordering::Acquire);
    (p != 0).then_some(p)
}

/// Mark the split relay inactive (used on explicit app exit before restoring `sing-box` to direct
/// Clash mode if `sing-box` LaunchAgent stays alive after the GUI quits).
pub fn clear_active_split_relay_port() {
    ACTIVE_RELAY_PORT.store(0, Ordering::Release);
    if let Some(flag) = RELAY_STOP_FLAG.get() {
        flag.store(true, Ordering::Release);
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

async fn resolve_live_clash_port(cfg: &RelayConfig) -> Option<u16> {
    if cfg.allow_loopback_for_test {
        return (cfg.preferred_clash_port)()
            .filter(|&p| p != 0 && p != cfg.relay_port && !(cfg.is_hub_port)(p));
    }
    let lock = LIVE_CLASH_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((at, port)) = *g {
            if at.elapsed() < CLASH_CACHE_TTL {
                return port;
            }
        }
    }
    let cfg_bg = cfg.clone();
    let detected = tokio::task::spawn_blocking(move || {
        // When the user explicitly switched Clash Verge's System Proxy & TUN off (e.g. open Wi-Fi
        // or unused expired airport), connect directly immediately instead of stalling on `:7897`.
        if crate::antigravity::is_clash_verge_disabled_by_user() {
            return None;
        }
        let valid_upstream =
            |p: u16| p != 0 && p != cfg_bg.relay_port && !(cfg_bg.is_hub_port)(p);
        (cfg_bg.preferred_clash_port)()
            .filter(|&p| valid_upstream(p) && crate::storage::is_port_listening(p))
            .or_else(|| crate::installer::detect_clash_local().filter(|&p| valid_upstream(p)))
    })
    .await
    .ok()
    .flatten();
    if let Ok(mut g) = lock.lock() {
        *g = Some((Instant::now(), detected));
    }
    detected
}

/// Start the loopback split relay synchronously on `127.0.0.1:22089` (or first free port in
/// `22089..=22109`), recording `active_split_relay_port()` BEFORE returning so `sing-box` config
/// generation immediately sees the live port.
pub fn start_split_relay(
    preferred_clash_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
    is_hub_port: Arc<dyn Fn(u16) -> bool + Send + Sync>,
) -> Option<u16> {
    if let Some(existing) = active_split_relay_port() {
        return Some(existing);
    }
    let mut bound: Option<(StdTcpListener, u16)> = None;
    for port in SPLIT_RELAY_PORT..=(SPLIT_RELAY_PORT + 20) {
        if let Ok(listener) = StdTcpListener::bind(("127.0.0.1", port)) {
            if listener.set_nonblocking(true).is_ok() {
                bound = Some((listener, port));
                break;
            }
        }
    }
    let (std_listener, port) = bound?;
    let stop_flag = RELAY_STOP_FLAG
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone();
    stop_flag.store(false, Ordering::Release);
    ACTIVE_RELAY_PORT.store(port, Ordering::Release);

    let cfg = RelayConfig {
        relay_port: port,
        preferred_clash_port,
        is_hub_port,
        allow_loopback_for_test: false,
    };

    tauri::async_runtime::spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            ACTIVE_RELAY_PORT.store(0, Ordering::Release);
            return;
        };
        serve_listener(listener, cfg, stop_flag).await;
    });

    Some(port)
}

async fn serve_listener(listener: TcpListener, cfg: RelayConfig, stop_flag: Arc<AtomicBool>) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let Ok((stream, _peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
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

/// Read HTTP request head up to `\r\n\r\n`, returning `(head_bytes, leftover_bytes)`.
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

    // 1. Try local Clash first if listening.
    if let Some(clash_port) = resolve_live_clash_port(cfg).await {
        let clash_addr: SocketAddr = ([127, 0, 0, 1], clash_port).into();
        match tokio::time::timeout(CLASH_CONNECT_TIMEOUT, TcpStream::connect(clash_addr)).await {
            Ok(Ok(mut upstream)) => {
                let _ = upstream.set_nodelay(true);
                if upstream.write_all(raw_head).await.is_ok() {
                    if let Ok(Some((resp_head, resp_extra))) =
                        tokio::time::timeout(CLASH_HANDSHAKE_TIMEOUT, read_http_head(&mut upstream))
                            .await
                    {
                        match parse_http_status_code(&resp_head) {
                            Some(200..=299) => {
                                if client.write_all(&resp_head).await.is_err() {
                                    return Ok(());
                                }
                                if !resp_extra.is_empty()
                                    && client.write_all(&resp_extra).await.is_err()
                                {
                                    return Ok(());
                                }
                                if !leftover.is_empty()
                                    && upstream.write_all(leftover).await.is_err()
                                {
                                    return Ok(());
                                }
                                let _ =
                                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                return Ok(());
                            }
                            Some(403 | 407) => {
                                // Respect explicit Clash REJECT / auth challenge.
                                let _ = client.write_all(&resp_head).await;
                                if !resp_extra.is_empty() {
                                    let _ = client.write_all(&resp_extra).await;
                                }
                                let _ = client.shutdown().await;
                                return Ok(());
                            }
                            _ => {
                                // Clash returned 502/503/504 or malformed reply -> fall back to direct!
                            }
                        }
                    }
                }
            }
            _ => {
                invalidate_live_clash_cache();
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
    if let Some(clash_port) = resolve_live_clash_port(cfg).await {
        let clash_addr: SocketAddr = ([127, 0, 0, 1], clash_port).into();
        match tokio::time::timeout(CLASH_CONNECT_TIMEOUT, TcpStream::connect(clash_addr)).await {
            Ok(Ok(mut upstream)) => {
                let _ = upstream.set_nodelay(true);
                if upstream.write_all(raw_head).await.is_ok()
                    && (leftover.is_empty() || upstream.write_all(leftover).await.is_ok())
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    return Ok(());
                }
            }
            _ => {
                invalidate_live_clash_cache();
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
            "registry.npmjs.org",
            "pypi.org",
            "1.1.1.1",
        ] {
            assert!(
                !is_blocked_split_host(allowed, false),
                "expected {allowed} to be allowed"
            );
        }

        assert!(is_blocked_resolved_ip("160.79.104.5".parse().unwrap(), false));
        assert!(is_blocked_resolved_ip("2607:6bc0::1".parse().unwrap(), false));
        assert!(is_blocked_resolved_ip("127.0.0.1".parse().unwrap(), false));
        assert!(!is_blocked_resolved_ip("223.5.5.5".parse().unwrap(), false));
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
        let stop = Arc::new(AtomicBool::new(false));
        let cfg = RelayConfig {
            relay_port,
            preferred_clash_port: Arc::new(|| None),
            is_hub_port: Arc::new(|_| false),
            allow_loopback_for_test: true,
        };
        tokio::spawn(serve_listener(relay_listener, cfg, stop.clone()));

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
            c.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
                .await
                .unwrap();
            let (resp_head, _) = read_http_head(&mut c).await.unwrap();
            assert_eq!(parse_http_status_code(&resp_head), Some(403));
        }

        stop.store(true, Ordering::Release);
    }

    #[tokio::test]
    async fn connect_uses_clash_when_healthy_and_falls_back_to_direct_on_clash_502() {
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
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nDIRECT")
                        .await;
                });
            }
        });

        // Mock Clash that returns 200 with "VIA_CLASH" when mode=ok, or 502 when mode=bad
        let clash_ok = Arc::new(AtomicBool::new(true));
        let clash_ok_srv = clash_ok.clone();
        let clash_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_port = clash_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = clash_listener.accept().await else {
                    break;
                };
                let ok = clash_ok_srv.load(Ordering::Acquire);
                tokio::spawn(async move {
                    let _ = read_http_head(&mut s).await;
                    if ok {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let mut buf = [0u8; 512];
                        let _ = s.read(&mut buf).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nVIA_CLASH")
                            .await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway")
                            .await;
                    }
                });
            }
        });

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let cfg = RelayConfig {
            relay_port,
            preferred_clash_port: Arc::new(move || Some(clash_port)),
            is_hub_port: Arc::new(|_| false),
            allow_loopback_for_test: true,
        };
        tokio::spawn(serve_listener(relay_listener, cfg, stop.clone()));

        // 1. Clash healthy -> goes through Clash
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

        // 2. Clash returns 502 -> seamlessly falls back to direct target!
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

        stop.store(true, Ordering::Release);
    }
}
