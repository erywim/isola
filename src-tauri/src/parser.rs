use base64::Engine;
use chrono::Utc;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use url::Url;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode};

fn is_valid_uuid(s: &str) -> bool {
    Uuid::parse_str(s.trim()).is_ok()
}

/// Local-network-only DNS suffixes (RFC 6762 / RFC 8375 / common router & corporate defaults).
const LOCAL_NAME_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "lan",
    "home.arpa",
    "localdomain",
    "home",
    "corp",
    "intranet",
    "private",
];

/// `true` when `label` is a number in any `inet_aton` spelling (decimal, octal `0177`, hex `0x7f`).
fn is_inet_aton_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        return hex.chars().all(|c| c.is_ascii_hexdigit());
    }
    label.chars().all(|c| c.is_ascii_digit())
}

#[inline]
fn normalize_host<'a>(host: &'a str) -> Cow<'a, str> {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[inline]
fn matches_domain_or_subdomain(h: &str, suffix: &str) -> bool {
    h == suffix
        || (h.len() > suffix.len()
            && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
            && h.ends_with(suffix))
}

/// Hosts like `127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`, `1.2.3.4.5` are resolved by
/// `getaddrinfo`/`inet_aton` (or rejected) in surprising ways — never trust them as public servers.
fn is_non_canonical_ipv4_spelling(h: &str) -> bool {
    if h.split('.').all(is_inet_aton_numeric_label) {
        // Only a canonical dotted-quad (no leading zeros, each octet <= 255) is acceptable.
        return h.parse::<std::net::Ipv4Addr>().is_err();
    }
    false
}

fn is_private_or_local_normalized(h: &str) -> bool {
    if h.is_empty() {
        return true;
    }
    if LOCAL_NAME_SUFFIXES
        .iter()
        .any(|s| matches_domain_or_subdomain(h, s))
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return is_private_ip(ip);
    }
    if is_non_canonical_ipv4_spelling(h) {
        return true;
    }
    // Single-label names (e.g. `router`, `nas`) only resolve via LAN search domains / mDNS.
    if !h.contains('.') {
        return true;
    }
    false
}

pub fn is_private_or_local_host(host: &str) -> bool {
    let h = normalize_host(host);
    is_private_or_local_normalized(&h)
}

struct ParsedAnthropicCidrs {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn parsed_anthropic_cidrs() -> &'static ParsedAnthropicCidrs {
    static CIDRS: OnceLock<ParsedAnthropicCidrs> = OnceLock::new();
    CIDRS.get_or_init(|| {
        use crate::guard_spec::{ANTHROPIC_BLOCK_V4, ANTHROPIC_BLOCK_V6};
        let mut v4 = Vec::with_capacity(ANTHROPIC_BLOCK_V4.len());
        let mut v6 = Vec::with_capacity(ANTHROPIC_BLOCK_V6.len());
        for cidr in ANTHROPIC_BLOCK_V4 {
            if let Some((net, len_s)) = cidr.split_once('/') {
                if let (Ok(std::net::IpAddr::V4(n)), Ok(len)) =
                    (net.parse::<std::net::IpAddr>(), len_s.parse::<u32>())
                {
                    if len <= 32 {
                        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                        v4.push((u32::from(n) & mask, mask));
                    }
                }
            }
        }
        for cidr in ANTHROPIC_BLOCK_V6 {
            if let Some((net, len_s)) = cidr.split_once('/') {
                if let (Ok(std::net::IpAddr::V6(n)), Ok(len)) =
                    (net.parse::<std::net::IpAddr>(), len_s.parse::<u32>())
                {
                    if len <= 128 {
                        let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
                        v6.push((u128::from(n) & mask, mask));
                    }
                }
            }
        }
        ParsedAnthropicCidrs { v4, v6 }
    })
}

/// `true` when `host` is (a subdomain of) a Claude/Anthropic domain in
/// `guard_spec::CLAUDE_REJECT_DOMAINS`, or an IP literal inside `ANTHROPIC_BLOCK_V4/V6`
/// (IPv4-mapped IPv6 included). No DNS lookup. A proxy node must never point at these:
/// sing-box would dial Anthropic straight from this Mac.
pub fn is_anthropic_host(host: &str) -> bool {
    use crate::guard_spec::CLAUDE_REJECT_DOMAINS;
    let h = normalize_host(host);
    if CLAUDE_REJECT_DOMAINS
        .iter()
        .any(|d| matches_domain_or_subdomain(&h, d))
    {
        return true;
    }
    let Ok(ip) = h.parse::<std::net::IpAddr>() else {
        return false;
    };
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    };
    let cidrs = parsed_anthropic_cidrs();
    match ip {
        std::net::IpAddr::V4(a) => {
            let bits = u32::from(a);
            cidrs.v4.iter().any(|&(net, mask)| (bits & mask) == net)
        }
        std::net::IpAddr::V6(a) => {
            let bits = u128::from(a);
            cidrs.v6.iter().any(|&(net, mask)| (bits & mask) == net)
        }
    }
}

pub fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_private_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let segs = v6.segments();
            // ::/96 (unspecified, loopback ::1 and deprecated IPv4-compatible ::a.b.c.d)
            if segs[..6].iter().all(|s| *s == 0) {
                return true;
            }
            // NAT64 well-known prefix 64:ff9b::/96 embedding a private IPv4
            if segs[0] == 0x64 && segs[1] == 0xff9b && segs[2..6].iter().all(|s| *s == 0) {
                let o = v6.octets();
                return is_private_ipv4(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        }
    }
}

fn is_clash_fake_ip_v4(v4: std::net::Ipv4Addr) -> bool {
    let oct = v4.octets();
    oct[0] == 198 && (oct[1] & 0xfe) == 18 // 198.18.0.0/15
}

fn is_clash_fake_ip_v6(v6: std::net::Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Mihomo / Clash Verge default IPv6 fake-ip pool: fc00::/18
    segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0
}

fn is_private_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || oct[0] == 0 // 0.0.0.0/8
        || is_clash_fake_ip_v4(v4) // 198.18.0.0/15 benchmarking / Clash fake-ip
        || oct[0] >= 240 // 240.0.0.0/4 reserved (+ broadcast)
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24 IETF protocol
}

fn resolved_addr_is_private(ip: std::net::IpAddr) -> bool {
    // System DNS under Clash/mihomo fake-ip (TUN) answers EVERY domain with 198.18.0.0/15
    // (IPv4) and fc00::/18 (IPv6); the real dial is mapped back to the domain inside Clash,
    // so a fake-ip answer alone is not a local/LAN target. Literal 198.18.x.x / fc00:: server
    // addresses are still rejected by `is_private_ip` above.
    match ip {
        std::net::IpAddr::V4(v4) => {
            if is_clash_fake_ip_v4(v4) {
                return false;
            }
        }
        std::net::IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some_and(is_clash_fake_ip_v4) || is_clash_fake_ip_v6(v6) {
                return false;
            }
        }
    }
    is_private_ip(ip)
}

fn resolve_cache(
) -> &'static std::sync::Mutex<HashMap<String, (std::time::Instant, std::time::Duration, bool)>> {
    static CACHE: OnceLock<
        std::sync::Mutex<HashMap<String, (std::time::Instant, std::time::Duration, bool)>>,
    > = OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// DNS-rebinding guard: `true` if ANY address `host` resolves to is loopback/LAN/reserved.
/// IP literals are classified directly (no lookup). Resolution failure/timeout => `false`
/// (sing-box cannot dial it either; the config stays fail-closed). Results are cached for 5 min
/// (negative/timeout results for 60s) and lookups are bounded to ~2.5s so status polling never hangs.
pub fn resolves_to_private(host: &str, port: u16) -> bool {
    use std::net::ToSocketAddrs;
    let h = normalize_host(host);
    if h.is_empty() {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return is_private_ip(ip);
    }
    if is_private_or_local_normalized(&h) {
        return true;
    }
    // DNS A/AAAA resolution is independent of port — key by normalized hostname only.
    if let Ok(cache) = resolve_cache().lock() {
        if let Some(&(at, ttl, verdict)) = cache.get(h.as_ref()) {
            if at.elapsed() < ttl {
                return verdict;
            }
        }
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let lookup_host = h.into_owned();
    let thread_host = lookup_host.clone();
    std::thread::spawn(move || {
        let res = (thread_host.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>());
        let _ = tx.send(res);
    });
    let (verdict, entry_ttl) = match rx.recv_timeout(std::time::Duration::from_millis(2500)) {
        Ok(Ok(addrs)) => (
            addrs.into_iter().any(resolved_addr_is_private),
            std::time::Duration::from_secs(300),
        ),
        _ => (false, std::time::Duration::from_secs(60)),
    };
    if let Ok(mut cache) = resolve_cache().lock() {
        if cache.len() > 512 {
            cache.retain(|_, (at, ttl, _)| at.elapsed() < *ttl);
        }
        cache.insert(lookup_host, (std::time::Instant::now(), entry_ttl, verdict));
    }
    verdict
}

fn is_ip_literal(host: &str) -> bool {
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    stripped.parse::<std::net::IpAddr>().is_ok()
}

fn decode_b64_flexible(input: &str) -> Result<String, String> {
    let mut cleaned = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        cleaned.push(match b {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        });
    }
    if cleaned.len() % 4 == 1 {
        return Err("Base64 长度无效".to_string());
    }
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(&cleaned)
        .map_err(|e| format!("Base64 解码失败: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("VMess JSON 非法 UTF-8: {e}"))
}

fn val_str(v: &Map<String, Value>, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn parse_vmess(raw: &str) -> Result<ProxyNode, String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("vmess://")
        .ok_or_else(|| "不是有效的 vmess:// 链接".to_string())?;
    let (payload, frag) = match rest.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (rest, None),
    };
    let decoded = decode_b64_flexible(payload)?;
    let obj: Map<String, Value> =
        serde_json::from_str(&decoded).map_err(|e| format!("VMess JSON 解析失败: {e}"))?;

    let add = val_str(&obj, "add");
    if add.is_empty() || is_private_or_local_host(&add) {
        return Err("VMess 服务器地址无效或为内网地址".to_string());
    }
    let port_str = val_str(&obj, "port");
    let port: u16 = port_str
        .parse::<u16>()
        .map_err(|_| format!("VMess 端口无效: {port_str}"))?;
    if port == 0 {
        return Err("VMess 端口不能为 0".to_string());
    }
    if resolves_to_private(&add, port) {
        return Err(format!("VMess 服务器域名解析到了内网/回环地址，已拒绝: {add}"));
    }

    let uuid = val_str(&obj, "id");
    if !is_valid_uuid(&uuid) {
        return Err("VMess UUID 格式无效".to_string());
    }

    let aid_str = val_str(&obj, "aid");
    let aid: u32 = if aid_str.is_empty() {
        0
    } else {
        aid_str
            .parse::<u32>()
            .map_err(|_| format!("VMess alter_id 无效: {aid_str}"))?
    };

    let scy_raw = val_str(&obj, "scy");
    let scy = if scy_raw.is_empty() {
        "auto".to_string()
    } else {
        scy_raw
    };
    let allowed_scy = [
        "auto",
        "none",
        "zero",
        "aes-128-gcm",
        "chacha20-poly1305",
        "aes-128-cfb",
    ];
    if !allowed_scy.contains(&scy.as_str()) {
        return Err(format!("不支持的 VMess 加密方式: {scy}"));
    }

    let net_raw = val_str(&obj, "net").to_ascii_lowercase();
    let net = if net_raw.is_empty() {
        "tcp".to_string()
    } else {
        net_raw
    };
    let allowed_net = ["tcp", "ws", "grpc", "h2", "http", "httpupgrade"];
    if !allowed_net.contains(&net.as_str()) {
        return Err(format!("不支持的 VMess 传输协议: {net}"));
    }

    let hdr_type = val_str(&obj, "type").to_ascii_lowercase();
    let host = val_str(&obj, "host");
    let path_raw = match obj.get("path") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    let tls = val_str(&obj, "tls").to_ascii_lowercase();
    if tls != "tls" && (scy == "none" || scy == "zero") {
        return Err(format!(
            "安全限制：VMess 加密方式为 {scy} 且未启用 TLS，流量为明文，已拒绝导入"
        ));
    }
    let sni = val_str(&obj, "sni");
    let alpn = val_str(&obj, "alpn");
    let fp = val_str(&obj, "fp");
    let ps = val_str(&obj, "ps");

    let server = add
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let eff_host = if !host.is_empty() {
        host.clone()
    } else if !is_ip_literal(&server) {
        server.clone()
    } else {
        String::new()
    };
    let eff_sni = if !sni.is_empty() {
        sni.clone()
    } else if !eff_host.is_empty() {
        eff_host.clone()
    } else {
        server.clone()
    };

    let mut outbound = Map::new();
    outbound.insert("type".into(), json!("vmess"));
    outbound.insert("tag".into(), json!("upstream"));
    outbound.insert("server".into(), json!(server));
    outbound.insert("server_port".into(), json!(port));
    outbound.insert("uuid".into(), json!(uuid));
    outbound.insert("security".into(), json!(scy));
    outbound.insert("alter_id".into(), json!(aid));

    if tls == "tls" {
        let mut tls_obj = Map::new();
        tls_obj.insert("enabled".into(), json!(true));
        tls_obj.insert("server_name".into(), json!(eff_sni));
        if !alpn.is_empty() {
            let alpns: Vec<String> = alpn
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !alpns.is_empty() {
                tls_obj.insert("alpn".into(), json!(alpns));
            }
        }
        if !fp.is_empty() {
            tls_obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
        }
        outbound.insert("tls".into(), Value::Object(tls_obj));
    }

    let path_or_root = if path_raw.is_empty() {
        "/".to_string()
    } else {
        path_raw.clone()
    };

    match net.as_str() {
        "ws" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("ws"));
            tr.insert("path".into(), json!(path_or_root));
            if !eff_host.is_empty() {
                tr.insert("headers".into(), json!({ "Host": eff_host }));
            }
            outbound.insert("transport".into(), Value::Object(tr));
        }
        "grpc" => {
            outbound.insert(
                "transport".into(),
                json!({ "type": "grpc", "service_name": path_raw }),
            );
        }
        "h2" | "http" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("http"));
            tr.insert("path".into(), json!(path_or_root));
            if !eff_host.is_empty() {
                let hosts: Vec<String> = eff_host
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    tr.insert("host".into(), json!(hosts));
                }
            }
            outbound.insert("transport".into(), Value::Object(tr));
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("httpupgrade"));
            tr.insert("path".into(), json!(path_or_root));
            if !eff_host.is_empty() {
                tr.insert("host".into(), json!(eff_host));
            }
            outbound.insert("transport".into(), Value::Object(tr));
        }
        "tcp" if hdr_type == "http" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("http"));
            tr.insert("method".into(), json!("GET"));
            tr.insert("path".into(), json!(path_or_root));
            if !eff_host.is_empty() {
                let hosts: Vec<String> = eff_host
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    tr.insert("host".into(), json!(hosts));
                }
            }
            outbound.insert("transport".into(), Value::Object(tr));
        }
        _ => {}
    }

    let frag_name = frag
        .map(|f| percent_decode_str(f).decode_utf8_lossy().trim().to_string())
        .filter(|s| !s.is_empty());
    let name = if !ps.is_empty() {
        ps
    } else if let Some(f) = frag_name {
        f
    } else {
        format!("VMess-{server}:{port}")
    };

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        protocol: Protocol::Vmess,
        server,
        server_port: port,
        raw_link: String::new(),
        outbound_json: Value::Object(outbound),
        detour_enabled: false,
        detour_host: "127.0.0.1".to_string(),
        detour_port: 7897,
        local_socks_enabled: false,
        local_socks_port: None,
        last_probe: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: None,
    })
}

pub fn parse_vless(raw: &str) -> Result<ProxyNode, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("vless://") {
        return Err("不是有效的 vless:// 链接".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("VLESS URL 解析失败: {e}"))?;

    let uuid = percent_decode_str(parsed.username())
        .decode_utf8_lossy()
        .trim()
        .to_string();
    if !is_valid_uuid(&uuid) {
        return Err("VLESS UUID 格式无效".to_string());
    }

    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "VLESS 缺少服务器地址".to_string())?;
    let server = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if is_private_or_local_host(&server) {
        return Err("VLESS 服务器地址无效或为内网地址".to_string());
    }

    let port = parsed
        .port()
        .ok_or_else(|| "VLESS 缺少端口".to_string())?;
    if port == 0 {
        return Err("VLESS 端口不能为 0".to_string());
    }
    if resolves_to_private(&server, port) {
        return Err(format!("VLESS 服务器域名解析到了内网/回环地址，已拒绝: {server}"));
    }

    let mut q: HashMap<String, String> = HashMap::new();
    for (k, v) in parsed.query_pairs() {
        let key = k.to_string();
        if q.contains_key(&key) {
            return Err(format!("VLESS 参数重复: {key}"));
        }
        q.insert(key, v.to_string());
    }

    let encryption = q.get("encryption").map(|s| s.as_str()).unwrap_or("none");
    if encryption != "none" {
        return Err(format!("不支持的 VLESS encryption: {encryption}"));
    }

    let security = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string());
    let net_type = q
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    let flow = q.get("flow").cloned().unwrap_or_default();
    let sni = q.get("sni").cloned().unwrap_or_default();
    let fp = q
        .get("fp")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "chrome".to_string());

    let allowed_fp = [
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
    ];
    if !allowed_fp.contains(&fp.as_str()) {
        return Err(format!("不支持的 uTLS 指纹 fp: {fp}"));
    }

    let mut outbound = Map::new();
    outbound.insert("type".into(), json!("vless"));
    outbound.insert("tag".into(), json!("upstream"));
    outbound.insert("server".into(), json!(server));
    outbound.insert("server_port".into(), json!(port));
    outbound.insert("uuid".into(), json!(uuid));
    outbound.insert("network".into(), json!("tcp"));

    if !flow.is_empty() {
        outbound.insert("flow".into(), json!(flow));
    }

    match security.as_str() {
        "reality" => {
            if !["tcp", "raw"].contains(&net_type.as_str()) {
                return Err(format!("VLESS REALITY 仅支持 tcp/raw，收到: {net_type}"));
            }
            let pbk_raw = q
                .get("pbk")
                .ok_or_else(|| "VLESS REALITY 缺少 pbk（public key）".to_string())?;
            let pbk = pbk_raw.trim_end_matches('=');
            if pbk.len() != 43
                || !pbk
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err("VLESS REALITY pbk 格式无效".to_string());
            }
            if sni.is_empty() {
                return Err("VLESS REALITY 缺少 sni".to_string());
            }
            let sid = q.get("sid").cloned().unwrap_or_default();
            if sid.len() > 16
                || sid.len() % 2 != 0
                || !sid.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err("VLESS REALITY sid 格式无效".to_string());
            }
            outbound.insert(
                "tls".into(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": {
                        "enabled": true,
                        "fingerprint": fp
                    },
                    "reality": {
                        "enabled": true,
                        "public_key": pbk,
                        "short_id": sid
                    }
                }),
            );
        }
        "tls" => {
            let eff_sni = if !sni.is_empty() {
                sni.clone()
            } else {
                q.get("host").cloned().unwrap_or_else(|| server.clone())
            };
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".into(), json!(true));
            tls_obj.insert("server_name".into(), json!(eff_sni));
            tls_obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
                let list: Vec<String> = alpn
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    tls_obj.insert("alpn".into(), json!(list));
                }
            }
            outbound.insert("tls".into(), Value::Object(tls_obj));
        }
        "none" | "" => {
            return Err(
                "安全限制：VLESS 未启用 TLS/REALITY（security=none），流量为明文，已拒绝导入".to_string(),
            )
        }
        other => return Err(format!("不支持的 VLESS security: {other}")),
    }

    match net_type.as_str() {
        "tcp" | "raw" => {}
        "ws" => {
            let path = q
                .get("path")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut tr = Map::new();
            tr.insert("type".into(), json!("ws"));
            tr.insert("path".into(), json!(path));
            if let Some(h) = q.get("host").filter(|s| !s.is_empty()) {
                tr.insert("headers".into(), json!({ "Host": h }));
            }
            outbound.insert("transport".into(), Value::Object(tr));
        }
        "grpc" => {
            let service_name = q
                .get("serviceName")
                .or_else(|| q.get("path"))
                .cloned()
                .unwrap_or_default();
            outbound.insert(
                "transport".into(),
                json!({ "type": "grpc", "service_name": service_name }),
            );
        }
        "httpupgrade" => {
            let path = q
                .get("path")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut tr = Map::new();
            tr.insert("type".into(), json!("httpupgrade"));
            tr.insert("path".into(), json!(path));
            if let Some(h) = q.get("host").filter(|s| !s.is_empty()) {
                tr.insert("host".into(), json!(h));
            }
            outbound.insert("transport".into(), Value::Object(tr));
        }
        other => return Err(format!("不支持的 VLESS type: {other}")),
    }

    let name = parsed
        .fragment()
        .map(|f| percent_decode_str(f).decode_utf8_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("VLESS-{server}:{port}"));

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        protocol: Protocol::Vless,
        server,
        server_port: port,
        raw_link: String::new(),
        outbound_json: Value::Object(outbound),
        detour_enabled: false,
        detour_host: "127.0.0.1".to_string(),
        detour_port: 7897,
        local_socks_enabled: false,
        local_socks_port: None,
        last_probe: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: None,
    })
}

/// Build an HTTP or SOCKS5 residential exit proxy node (Homeport relay pattern: the hop to the
/// residential proxy goes through local Clash per Clash's own rules/mode — possibly DIRECT, NOT
/// encrypted unless the exit itself uses TLS; the remote residential proxy provides the exit IP).
#[allow(clippy::too_many_arguments)]
pub fn build_residential_proxy_node(
    name: Option<String>,
    protocol: Protocol,
    server: &str,
    server_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    use_tls: bool,
    detour_enabled: bool,
    detour_host: String,
    detour_port: u16,
    local_socks_enabled: bool,
    local_socks_port: Option<u16>,
) -> Result<ProxyNode, String> {
    if !matches!(protocol, Protocol::Http | Protocol::Socks) {
        return Err("住宅出口代理仅支持 HTTP 或 SOCKS5 协议".to_string());
    }
    let clean_server = server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if clean_server.is_empty() || is_private_or_local_host(&clean_server) {
        return Err(format!(
            "代理服务器地址无效或为内网/回环地址: {}",
            if clean_server.is_empty() { "(空)" } else { &clean_server }
        ));
    }
    if server_port == 0 {
        return Err("代理端口必须在 1-65535 之间".to_string());
    }
    if resolves_to_private(&clean_server, server_port) {
        return Err(format!(
            "代理服务器域名解析到了内网/回环地址，已拒绝: {clean_server}"
        ));
    }

    let clean_user = username.map(|u| u.trim()).filter(|u| !u.is_empty());
    let clean_pass = password.map(|p| p.trim()).filter(|p| !p.is_empty());

    let mut outbound = Map::new();
    match protocol {
        Protocol::Http => {
            outbound.insert("type".into(), json!("http"));
            outbound.insert("tag".into(), json!("upstream"));
            outbound.insert("server".into(), json!(clean_server));
            outbound.insert("server_port".into(), json!(server_port));
            if let Some(u) = clean_user {
                outbound.insert("username".into(), json!(u));
            }
            if let Some(p) = clean_pass {
                outbound.insert("password".into(), json!(p));
            }
            if use_tls {
                outbound.insert(
                    "tls".into(),
                    json!({ "enabled": true, "server_name": clean_server }),
                );
            }
        }
        Protocol::Socks => {
            outbound.insert("type".into(), json!("socks"));
            outbound.insert("tag".into(), json!("upstream"));
            outbound.insert("server".into(), json!(clean_server));
            outbound.insert("server_port".into(), json!(server_port));
            outbound.insert("version".into(), json!("5"));
            if let Some(u) = clean_user {
                outbound.insert("username".into(), json!(u));
            }
            if let Some(p) = clean_pass {
                outbound.insert("password".into(), json!(p));
            }
        }
        _ => unreachable!(),
    }

    let proto_label = match protocol {
        Protocol::Http => "住宅HTTP",
        Protocol::Socks => "住宅SOCKS5",
        _ => "住宅IP",
    };
    let final_name = name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{proto_label}-{clean_server}:{server_port}"));

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name: final_name,
        protocol,
        server: clean_server,
        server_port,
        raw_link: String::new(),
        outbound_json: Value::Object(outbound),
        detour_enabled,
        detour_host,
        detour_port,
        local_socks_enabled,
        local_socks_port,
        last_probe: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: None,
    })
}

/// Shell-quote-aware tokenizer for parsing pasted `curl --proxy ...` commands.
fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                escape = true;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\\' => escape = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            other => current.push(other),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Parse `http://`, `https://`, `socks5://`, `socks5h://`, `socks://` proxy URLs.
pub fn parse_http_or_socks_url(
    raw: &str,
    fallback_user: Option<&str>,
    fallback_pass: Option<&str>,
    default_proto: Option<Protocol>,
) -> Result<ProxyNode, String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let has_scheme = trimmed.contains("://");
    let normalized = if has_scheme {
        trimmed.to_string()
    } else {
        let prefix = match default_proto {
            Some(Protocol::Socks) => "socks5://",
            _ => "http://",
        };
        format!("{prefix}{trimmed}")
    };

    let parsed = Url::parse(&normalized).map_err(|e| format!("代理 URL 解析失败: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let (protocol, use_tls) = match scheme.as_str() {
        "http" => (Protocol::Http, false),
        "https" => (Protocol::Http, true),
        "socks" | "socks5" | "socks5h" => (Protocol::Socks, false),
        other => return Err(format!("不支持的代理协议: {other}")),
    };

    let server = parsed
        .host_str()
        .ok_or_else(|| "代理地址缺少主机名或 IP".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed
        .port()
        .ok_or_else(|| "代理地址缺少端口（例如 :7365）".to_string())?;

    let url_user = percent_decode_str(parsed.username())
        .decode_utf8_lossy()
        .to_string();
    let url_pass = parsed
        .password()
        .map(|p| percent_decode_str(p).decode_utf8_lossy().to_string());

    let user = if !url_user.is_empty() {
        Some(url_user)
    } else {
        fallback_user.map(|s| s.to_string())
    };
    let pass = if url_pass.as_deref().map(|p| !p.is_empty()).unwrap_or(false) {
        url_pass
    } else {
        fallback_pass.map(|s| s.to_string())
    };

    let frag_name = parsed
        .fragment()
        .map(|f| percent_decode_str(f).decode_utf8_lossy().trim().to_string())
        .filter(|s| !s.is_empty());

    build_residential_proxy_node(
        frag_name,
        protocol,
        &server,
        port,
        user.as_deref(),
        pass.as_deref(),
        use_tls,
        false,
        "127.0.0.1".to_string(),
        7897,
        false,
        None,
    )
}

/// Parse a pasted `curl` command such as:
/// `curl --proxy "http://user:pass@198.51.100.88:7365/" https://ipv4.webshare.io/`
/// or `curl -x 198.51.100.88:7365 -U user:pass https://...`
/// or `curl --socks5-hostname user:pass@198.51.100.88:7365 https://...`
pub fn parse_curl_proxy_command(raw: &str) -> Result<ProxyNode, String> {
    let tokens = split_shell_tokens(raw);
    if tokens.is_empty() || !tokens[0].eq_ignore_ascii_case("curl") {
        return Err("不是有效的 curl 代理命令".to_string());
    }

    let mut proxy_arg: Option<String> = None;
    let mut default_proto: Option<Protocol> = None;
    let mut proxy_user: Option<(String, String)> = None;

    let mut i = 1usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--proxy" || tok == "-x" {
            if let Some(val) = tokens.get(i + 1) {
                proxy_arg = Some(val.clone());
                default_proto = Some(Protocol::Http);
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--proxy=") {
            proxy_arg = Some(val.to_string());
            default_proto = Some(Protocol::Http);
        } else if tok.len() > 2 && tok.starts_with("-x") {
            proxy_arg = Some(tok[2..].to_string());
            default_proto = Some(Protocol::Http);
        } else if tok == "--socks5" || tok == "--socks5-hostname" {
            if let Some(val) = tokens.get(i + 1) {
                proxy_arg = Some(val.clone());
                default_proto = Some(Protocol::Socks);
                i += 2;
                continue;
            }
        } else if let Some(val) = tok
            .strip_prefix("--socks5=")
            .or_else(|| tok.strip_prefix("--socks5-hostname="))
        {
            proxy_arg = Some(val.to_string());
            default_proto = Some(Protocol::Socks);
        } else if tok == "-U" || tok == "--proxy-user" {
            if let Some(val) = tokens.get(i + 1) {
                if let Some((u, p)) = val.split_once(':') {
                    proxy_user = Some((u.to_string(), p.to_string()));
                } else {
                    proxy_user = Some((val.clone(), String::new()));
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--proxy-user=") {
            if let Some((u, p)) = val.split_once(':') {
                proxy_user = Some((u.to_string(), p.to_string()));
            } else {
                proxy_user = Some((val.to_string(), String::new()));
            }
        } else if tok.len() > 2 && tok.starts_with("-U") {
            let val = &tok[2..];
            if let Some((u, p)) = val.split_once(':') {
                proxy_user = Some((u.to_string(), p.to_string()));
            } else {
                proxy_user = Some((val.to_string(), String::new()));
            }
        }
        i += 1;
    }

    let raw_proxy = proxy_arg.ok_or_else(|| {
        "curl 命令中未找到 --proxy / -x / --socks5 参数".to_string()
    })?;
    let (fu, fp) = match proxy_user {
        Some((u, p)) => (Some(u), Some(p)),
        None => (None, None),
    };
    parse_http_or_socks_url(&raw_proxy, fu.as_deref(), fp.as_deref(), default_proto)
}

/// Parse `host:port:user:pass`, `host:port`, or `user:pass@host:port` lines commonly exported by Webshare / residential proxy panels.
fn parse_delimited_proxy_line(raw: &str) -> Result<ProxyNode, String> {
    let trimmed = raw.trim();
    if trimmed.contains('@') && !trimmed.contains(' ') {
        return parse_http_or_socks_url(trimmed, None, None, Some(Protocol::Http));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() == 4 {
        let host = parts[0].trim();
        let port: u16 = parts[1]
            .trim()
            .parse()
            .map_err(|_| format!("代理端口无效: {}", parts[1]))?;
        let user = parts[2].trim();
        let pass = parts[3].trim();
        return build_residential_proxy_node(
            None,
            Protocol::Http,
            host,
            port,
            Some(user),
            Some(pass),
            false,
            false,
            "127.0.0.1".to_string(),
            7897,
            false,
            None,
        );
    }
    if parts.len() == 2 {
        let host = parts[0].trim();
        if let Ok(port) = parts[1].trim().parse::<u16>() {
            if port > 0 && (is_ip_literal(host) || host.contains('.')) {
                return build_residential_proxy_node(
                    None,
                    Protocol::Http,
                    host,
                    port,
                    None,
                    None,
                    false,
                    false,
                    "127.0.0.1".to_string(),
                    7897,
                    false,
                    None,
                );
            }
        }
    }
    Err("仅支持 vless://、vmess://、http://、socks5://、curl --proxy ... 或 IP:端口:用户名:密码".to_string())
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

pub fn parse_link(raw: &str) -> Result<ProxyNode, String> {
    let trimmed = raw.trim();
    if starts_with_ignore_ascii_case(trimmed, "vless://") {
        parse_vless(trimmed)
    } else if starts_with_ignore_ascii_case(trimmed, "vmess://") {
        parse_vmess(trimmed)
    } else if starts_with_ignore_ascii_case(trimmed, "curl ")
        || starts_with_ignore_ascii_case(trimmed, "curl\t")
    {
        parse_curl_proxy_command(trimmed)
    } else if starts_with_ignore_ascii_case(trimmed, "http://")
        || starts_with_ignore_ascii_case(trimmed, "https://")
        || starts_with_ignore_ascii_case(trimmed, "socks5://")
        || starts_with_ignore_ascii_case(trimmed, "socks5h://")
        || starts_with_ignore_ascii_case(trimmed, "socks://")
    {
        parse_http_or_socks_url(trimmed, None, None, None)
    } else {
        parse_delimited_proxy_line(trimmed)
    }
}

/// Extract candidate `(host, port)` from a raw link cheaply so batch imports can warm DNS concurrently.
fn extract_candidate_host_for_dns(line: &str) -> Option<(String, u16)> {
    if starts_with_ignore_ascii_case(line, "vless://")
        || starts_with_ignore_ascii_case(line, "http://")
        || starts_with_ignore_ascii_case(line, "https://")
        || starts_with_ignore_ascii_case(line, "socks5://")
        || starts_with_ignore_ascii_case(line, "socks5h://")
        || starts_with_ignore_ascii_case(line, "socks://")
    {
        let u = Url::parse(line).ok()?;
        let host = u.host_str()?.to_string();
        if !is_ip_literal(&host) {
            return Some((host, u.port().unwrap_or(443)));
        }
    }
    None
}

pub fn parse_links_batch(text: &str) -> (Vec<ProxyNode>, Vec<String>) {
    // Join backslash line continuations (e.g. multi-line `curl \` commands) before splitting lines
    let mut logical_lines: Vec<(usize, Cow<'_, str>)> = Vec::new();
    let mut acc = String::new();
    let mut start_line = 1usize;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw_line.trim_end();
        if acc.is_empty() {
            start_line = line_no;
        }
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            acc.push_str(without_slash.trim());
            acc.push(' ');
        } else if acc.is_empty() {
            let t = raw_line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                logical_lines.push((line_no, Cow::Borrowed(t)));
            }
        } else {
            acc.push_str(raw_line.trim());
            let joined = std::mem::take(&mut acc);
            let t = joined.trim();
            if !t.is_empty() && !t.starts_with('#') {
                logical_lines.push((start_line, Cow::Owned(t.to_string())));
            }
        }
    }
    if !acc.trim().is_empty() {
        let t = acc.trim();
        if !t.starts_with('#') {
            logical_lines.push((start_line, Cow::Owned(t.to_string())));
        }
    }

    // Pre-warm DNS resolution in parallel for distinct domain hosts in multi-link batches.
    if logical_lines.len() >= 2 {
        let mut unique_hosts: Vec<(String, u16)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (_, line) in &logical_lines {
            if let Some((host, port)) = extract_candidate_host_for_dns(line) {
                let norm = normalize_host(&host).into_owned();
                if seen.insert(norm.clone()) {
                    unique_hosts.push((norm, port));
                }
            }
        }
        if unique_hosts.len() >= 2 {
            let chunk_size = ((unique_hosts.len() + 15) / 16).max(1);
            std::thread::scope(|scope| {
                for chunk in unique_hosts.chunks(chunk_size) {
                    scope.spawn(move || {
                        for (host, port) in chunk {
                            let _ = resolves_to_private(host, *port);
                        }
                    });
                }
            });
        }
    }

    let mut nodes = Vec::with_capacity(logical_lines.len());
    let mut errors = Vec::new();
    for (line_no, trimmed) in logical_lines {
        match parse_link(&trimmed) {
            Ok(node) => nodes.push(node),
            Err(err) => errors.push(format!("第 {} 行: {}", line_no, err)),
        }
    }
    (nodes, errors)
}

const USERINFO_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const FRAGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn format_url_host(server: &str) -> String {
    let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

fn export_vmess_link(node: &ProxyNode) -> Result<String, String> {
    let ob = node
        .outbound_json
        .as_object()
        .ok_or_else(|| format!("节点「{}」缺少出站配置，无法导出", node.name))?;
    let server = ob
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str());
    let port = ob
        .get("server_port")
        .and_then(|v| v.as_u64())
        .map(|p| p as u16)
        .filter(|p| *p > 0)
        .unwrap_or(node.server_port);
    let uuid = ob
        .get("uuid")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("VMess 节点「{}」缺少 UUID", node.name))?;
    let aid = ob.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0);
    let scy = ob
        .get("security")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");

    let tls_obj = ob.get("tls").and_then(|v| v.as_object());
    let tls_enabled = tls_obj
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sni = if tls_enabled {
        tls_obj
            .and_then(|t| t.get("server_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    } else {
        ""
    };
    let alpn = if tls_enabled {
        tls_obj
            .and_then(|t| t.get("alpn"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    let fp = if tls_enabled {
        tls_obj
            .and_then(|t| t.get("utls"))
            .and_then(|v| v.as_object())
            .filter(|u| u.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false))
            .and_then(|u| u.get("fingerprint"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    } else {
        ""
    };

    let mut net = "tcp";
    let mut hdr_type = "none";
    let mut host = String::new();
    let mut path = String::new();
    if let Some(tr) = ob.get("transport").and_then(|v| v.as_object()) {
        match tr.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "ws" => {
                net = "ws";
                path = tr
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/")
                    .to_string();
                host = tr
                    .get("headers")
                    .and_then(|v| v.as_object())
                    .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
            }
            "grpc" => {
                net = "grpc";
                path = tr
                    .get("service_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
            }
            "httpupgrade" => {
                net = "httpupgrade";
                path = tr
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/")
                    .to_string();
                host = tr
                    .get("host")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
            }
            "http" => {
                if tr.get("method").and_then(|v| v.as_str()) == Some("GET") {
                    net = "tcp";
                    hdr_type = "http";
                } else {
                    net = "h2";
                }
                path = tr
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/")
                    .to_string();
                host = tr
                    .get("host")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .or_else(|| tr.get("host").and_then(|v| v.as_str()).map(str::to_string))
                    .unwrap_or_default();
            }
            _ => {}
        }
    }

    let v2 = json!({
        "v": "2",
        "ps": node.name,
        "add": server,
        "port": port.to_string(),
        "id": uuid,
        "aid": aid.to_string(),
        "scy": scy,
        "net": net,
        "type": hdr_type,
        "host": host,
        "path": path,
        "tls": if tls_enabled { "tls" } else { "" },
        "sni": sni,
        "alpn": alpn,
        "fp": fp,
    });
    let encoded = base64::engine::general_purpose::STANDARD.encode(v2.to_string());
    Ok(format!("vmess://{encoded}"))
}

fn export_vless_link(node: &ProxyNode) -> Result<String, String> {
    let ob = node
        .outbound_json
        .as_object()
        .ok_or_else(|| format!("节点「{}」缺少出站配置，无法导出", node.name))?;
    let server = ob
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str());
    let port = ob
        .get("server_port")
        .and_then(|v| v.as_u64())
        .map(|p| p as u16)
        .filter(|p| *p > 0)
        .unwrap_or(node.server_port);
    let uuid = ob
        .get("uuid")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("VLESS 节点「{}」缺少 UUID", node.name))?;

    let host_part = format_url_host(server);
    let base = format!(
        "vless://{}@{}:{}",
        utf8_percent_encode(uuid, USERINFO_ENCODE_SET),
        host_part,
        port
    );
    let mut url = Url::parse(&base).map_err(|e| format!("生成 VLESS 链接失败: {e}"))?;

    let tls_obj = ob.get("tls").and_then(|v| v.as_object());
    let tls_enabled = tls_obj
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let reality_obj = tls_obj
        .and_then(|t| t.get("reality"))
        .and_then(|v| v.as_object())
        .filter(|r| r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false));
    let tr_obj = ob.get("transport").and_then(|v| v.as_object());
    let tr_type = tr_obj
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");

    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("encryption", "none");
        qp.append_pair("type", tr_type);

        if let Some(reality) = reality_obj {
            qp.append_pair("security", "reality");
            if let Some(pbk) = reality
                .get("public_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                qp.append_pair("pbk", pbk);
            }
            if let Some(sni) = tls_obj
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                qp.append_pair("sni", sni);
            }
            if let Some(fp) = tls_obj
                .and_then(|t| t.get("utls"))
                .and_then(|v| v.as_object())
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                qp.append_pair("fp", fp);
            }
            if let Some(sid) = reality
                .get("short_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                qp.append_pair("sid", sid);
            }
        } else if tls_enabled {
            qp.append_pair("security", "tls");
            if let Some(sni) = tls_obj
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                qp.append_pair("sni", sni);
            }
            if let Some(fp) = tls_obj
                .and_then(|t| t.get("utls"))
                .and_then(|v| v.as_object())
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                qp.append_pair("fp", fp);
            }
            if let Some(alpns) = tls_obj
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
            {
                let joined = alpns
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",");
                if !joined.is_empty() {
                    qp.append_pair("alpn", &joined);
                }
            }
        }

        if let Some(flow) = ob
            .get("flow")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            qp.append_pair("flow", flow);
        }

        if let Some(tr) = tr_obj {
            match tr_type {
                "ws" => {
                    if let Some(p) = tr.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        qp.append_pair("path", p);
                    }
                    if let Some(h) = tr
                        .get("headers")
                        .and_then(|v| v.as_object())
                        .and_then(|m| m.get("Host").or_else(|| m.get("host")))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        qp.append_pair("host", h);
                    }
                }
                "grpc" => {
                    if let Some(sn) = tr
                        .get("service_name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        qp.append_pair("serviceName", sn);
                    }
                }
                "httpupgrade" => {
                    if let Some(p) = tr.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        qp.append_pair("path", p);
                    }
                    if let Some(h) = tr.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        qp.append_pair("host", h);
                    }
                }
                _ => {}
            }
        }
    }

    let name = node.name.trim();
    if !name.is_empty() {
        let encoded_frag = utf8_percent_encode(name, FRAGMENT_ENCODE_SET).to_string();
        url.set_fragment(Some(&encoded_frag));
    }
    Ok(url.to_string())
}

fn export_http_or_socks_link(node: &ProxyNode) -> Result<String, String> {
    let ob = node
        .outbound_json
        .as_object()
        .ok_or_else(|| format!("节点「{}」缺少出站配置，无法导出", node.name))?;
    let server = ob
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str());
    let port = ob
        .get("server_port")
        .and_then(|v| v.as_u64())
        .map(|p| p as u16)
        .filter(|p| *p > 0)
        .unwrap_or(node.server_port);
    let user = ob
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pass = ob
        .get("password")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tls_enabled = ob
        .get("tls")
        .and_then(|v| v.as_object())
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let scheme = match node.protocol {
        Protocol::Http => {
            if tls_enabled {
                "https"
            } else {
                "http"
            }
        }
        Protocol::Socks => "socks5",
        _ => return Err("不支持的代理协议".to_string()),
    };

    let auth = match (user, pass) {
        (Some(u), Some(p)) => format!(
            "{}:{}@",
            utf8_percent_encode(u, USERINFO_ENCODE_SET),
            utf8_percent_encode(p, USERINFO_ENCODE_SET)
        ),
        (Some(u), None) => format!("{}@", utf8_percent_encode(u, USERINFO_ENCODE_SET)),
        (None, Some(p)) => format!(":{}@", utf8_percent_encode(p, USERINFO_ENCODE_SET)),
        (None, None) => String::new(),
    };
    let host_part = format_url_host(server);
    let name = node.name.trim();
    if name.is_empty() {
        Ok(format!("{scheme}://{auth}{host_part}:{port}"))
    } else {
        let frag = utf8_percent_encode(name, FRAGMENT_ENCODE_SET);
        Ok(format!("{scheme}://{auth}{host_part}:{port}#{frag}"))
    }
}

/// Serialize a stored `ProxyNode` back into a standard share URI (`vmess://`, `vless://`,
/// `http://`, `https://`, `socks5://`) that `parse_link` / `parse_links_batch` accepts directly.
pub fn export_node_link(node: &ProxyNode) -> Result<String, String> {
    match node.protocol {
        Protocol::Vmess => export_vmess_link(node),
        Protocol::Vless => export_vless_link(node),
        Protocol::Http | Protocol::Socks => export_http_or_socks_link(node),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vless_reality() {
        let link = "vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000001&fp=chrome&sni=www.example.com&sid=a1b2c3d4&spx=%2F&flow=xtls-rprx-vision#US-Home-01";
        let node = parse_link(link).expect("should parse vless reality");
        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.name, "US-Home-01");
        assert_eq!(node.server, "198.51.100.10");
        assert_eq!(node.server_port, 443);
        assert_eq!(node.outbound_json["type"], "vless");
        assert_eq!(node.outbound_json["flow"], "xtls-rprx-vision");
        assert_eq!(node.outbound_json["tls"]["reality"]["enabled"], true);
        assert_eq!(node.outbound_json["tls"]["reality"]["short_id"], "a1b2c3d4");
    }

    #[test]
    fn test_parse_vmess_ws_tls() {
        let vmess_obj = json!({
            "v": "2",
            "ps": "US-VMess-02",
            "add": "203.0.113.20",
            "port": "443",
            "id": "00000000-0000-4000-8000-000000000001",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": "example.com",
            "path": "/ws",
            "tls": "tls",
            "sni": "example.com",
            "fp": "chrome"
        });
        let b64 = base64::engine::general_purpose::STANDARD.encode(vmess_obj.to_string());
        let link = format!("vmess://{b64}");
        let node = parse_link(&link).expect("should parse vmess");
        assert_eq!(node.protocol, Protocol::Vmess);
        assert_eq!(node.name, "US-VMess-02");
        assert_eq!(node.outbound_json["transport"]["type"], "ws");
        assert_eq!(node.outbound_json["transport"]["path"], "/ws");
        assert_eq!(node.outbound_json["tls"]["enabled"], true);
    }

    #[test]
    fn test_reject_private_ip() {
        let link = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000001&fp=chrome&sni=www.example.com&sid=a1b2c3d4&flow=xtls-rprx-vision";
        assert!(parse_link(link).is_err());
        assert!(is_private_or_local_host("::ffff:127.0.0.1"));
        assert!(is_private_or_local_host("100.64.1.2"));
        assert!(!is_private_or_local_host("fcdn.example.com"));
        assert!(!is_private_or_local_host("fd-us1.example.com"));
    }

    #[test]
    fn test_anthropic_host_classification() {
        for h in [
            "api.anthropic.com", "ANTHROPIC.COM.", "claude.ai", "x.claude.com",
            "a.claudeusercontent.com", "160.79.104.10", "160.79.105.255", "[2607:6bc0::10]",
            "2607:6bc0:0:ffff::1", "::ffff:160.79.104.1",
        ] {
            assert!(is_anthropic_host(h), "{h:?} must be classified as Anthropic");
        }
        for h in [
            "notanthropic.com", "anthropic.com.example.net", "claude.aim", "160.79.106.1",
            "160.79.103.255", "2607:6bc1::1", "203.0.113.10", "example.com",
        ] {
            assert!(!is_anthropic_host(h), "{h:?} must not be classified as Anthropic");
        }
    }

    #[test]
    fn test_private_host_classification_hardened() {
        for h in [
            "router.lan", "nas.home.arpa", "box.localdomain", "x.home", "vpn.corp", "LAN",
            "printer", "0.1.2.3", "100.127.255.1", "198.18.0.1", "198.19.255.254",
            "240.0.0.1", "255.255.255.255", "224.0.0.251", "239.1.1.1", "fc00::1", "fd12::3",
            "fe80::1", "[fe80::1]", "::", "::1", "[::1]", "::ffff:10.0.0.1", "::ffff:192.168.1.1",
            "::127.0.0.1", "64:ff9b::7f00:1", "127.1", "2130706433", "0x7f000001", "0177.0.0.1",
            "0x7f.0.0.1", "127.0.0.01", "1.2.3.4.5", "192.168.1.1.", "",
        ] {
            assert!(is_private_or_local_host(h), "{h:?} must be private/unsafe");
        }
        for h in [
            "203.0.113.10", "198.51.100.88", "8.8.8.8", "2606:4700::1111", "example.com",
            "cafe.be", "dead.beef.io", "198.20.0.1", "100.128.0.1", "us1.example.co.uk",
        ] {
            assert!(!is_private_or_local_host(h), "{h:?} must be public");
        }
        // IP literals are classified without a DNS lookup
        assert!(resolves_to_private("127.0.0.1", 443));
        assert!(resolves_to_private("[::1]", 443));
        assert!(!resolves_to_private("203.0.113.10", 443));
        assert!(resolves_to_private("localhost", 443));
        // Resolution failure => false (sing-box cannot dial it either)
        assert!(!resolves_to_private("does-not-exist.invalid", 443));
    }

    #[test]
    fn test_reject_cleartext_vless_and_vmess_at_import() {
        let vless_none = "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?type=tcp&encryption=none#plain";
        assert!(parse_link(vless_none).is_err());
        let vless_explicit_none = "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?type=ws&security=none&encryption=none#plain";
        assert!(parse_link(vless_explicit_none).is_err());
        for (scy, tls, ok) in [
            ("none", "", false),
            ("zero", "", false),
            ("none", "tls", true),
            ("auto", "", true),
            ("chacha20-poly1305", "", true),
        ] {
            let obj = json!({
                "v": "2", "add": "203.0.113.20", "port": "443",
                "id": "00000000-0000-4000-8000-000000000001", "aid": "0", "scy": scy,
                "net": "tcp", "tls": tls
            });
            let b64 = base64::engine::general_purpose::STANDARD.encode(obj.to_string());
            assert_eq!(parse_link(&format!("vmess://{b64}")).is_ok(), ok, "scy={scy} tls={tls}");
        }
        assert!(parse_link("http://u:p@127.1:8080").is_err());
        assert!(parse_link("vless://00000000-0000-4000-8000-000000000001@0x7f000001:443?security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000001&sni=a.com").is_err());
    }

    #[test]
    fn test_parse_homeport_curl_http_socks_and_delimited() {
        // 1. Webshare-style curl command with quoted URL & trailing slash
        let curl_cmd = r#"curl --proxy "http://demo_user:demo_pass_123@198.51.100.42:7365/" https://ipv4.webshare.io/"#;
        let n1 = parse_link(curl_cmd).expect("should parse curl --proxy command");
        assert_eq!(n1.protocol, Protocol::Http);
        assert_eq!(n1.server, "198.51.100.42");
        assert_eq!(n1.server_port, 7365);
        assert_eq!(n1.outbound_json["type"], "http");
        assert_eq!(n1.outbound_json["username"], "demo_user");
        assert_eq!(n1.outbound_json["password"], "demo_pass_123");

        // 2. curl -x + -U separate flags + SOCKS5
        let curl_socks = "curl --socks5-hostname 203.0.113.88:1080 -U bob:s3cr3t https://api.ipify.org";
        let n2 = parse_link(curl_socks).expect("should parse curl --socks5-hostname");
        assert_eq!(n2.protocol, Protocol::Socks);
        assert_eq!(n2.server, "203.0.113.88");
        assert_eq!(n2.server_port, 1080);
        assert_eq!(n2.outbound_json["type"], "socks");
        assert_eq!(n2.outbound_json["version"], "5");
        assert_eq!(n2.outbound_json["username"], "bob");
        assert_eq!(n2.outbound_json["password"], "s3cr3t");

        // 3. Direct socks5:// URL with fragment name
        let socks_url = "socks5://alice:pw99@198.51.100.55:9050#US-Home-Webshare";
        let n3 = parse_link(socks_url).expect("should parse socks5 url");
        assert_eq!(n3.protocol, Protocol::Socks);
        assert_eq!(n3.name, "US-Home-Webshare");
        assert_eq!(n3.outbound_json["username"], "alice");

        // 4. Delimited IP:PORT:USER:PASS line
        let line = "198.51.100.77:8000:u1:p1";
        let n4 = parse_link(line).expect("should parse ip:port:user:pass");
        assert_eq!(n4.protocol, Protocol::Http);
        assert_eq!(n4.server, "198.51.100.77");
        assert_eq!(n4.server_port, 8000);
        assert_eq!(n4.outbound_json["username"], "u1");
        assert_eq!(n4.outbound_json["password"], "p1");

        // 5. Private IP proxy MUST be rejected
        assert!(parse_link("http://u:p@127.0.0.1:7897").is_err());
        assert!(parse_link("curl --proxy http://192.168.1.5:8080 https://example.com").is_err());

        // 6. Multi-line backslash-continued curl batch
        let batch = "curl \\\n  --proxy \"http://u2:p2@198.51.100.99:7365/\" \\\n  https://ipv4.webshare.io/\n";
        let (nodes, errs) = parse_links_batch(batch);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].server, "198.51.100.99");
    }

    #[test]
    fn test_clash_fake_ip_v4_and_v6_exempt_only_on_resolved_domains() {
        // IPv4 Clash fake-ip (198.18.0.0/15) & IPv6 Mihomo fake-ip (fc00::/18) are exempted for DNS results
        assert!(!resolved_addr_is_private("198.18.0.42".parse().unwrap()));
        assert!(!resolved_addr_is_private("fc00::1".parse().unwrap()));
        assert!(!resolved_addr_is_private("fc00:3fff::abcd".parse().unwrap()));
        // Real ULA outside fc00::/18, loopback, and LAN MUST remain rejected
        assert!(resolved_addr_is_private("fc00:4000::1".parse().unwrap()));
        assert!(resolved_addr_is_private("fd00::1".parse().unwrap()));
        assert!(resolved_addr_is_private("::1".parse().unwrap()));
        assert!(resolved_addr_is_private("127.0.0.1".parse().unwrap()));
        assert!(resolved_addr_is_private("192.168.1.1".parse().unwrap()));
        // Literal fc00::1 / 198.18.0.1 proxy server addresses are still rejected directly
        assert!(is_private_ip("fc00::1".parse().unwrap()));
        assert!(is_private_ip("198.18.0.1".parse().unwrap()));
    }

    #[test]
    fn test_export_node_link_roundtrips_all_protocols_into_parse_links_batch() {
        let vless_orig = "vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?type=tcp&encryption=none&security=reality&pbk=EXAMPLE_PUBLIC_KEY_PLACEHOLDER_000000000001&fp=chrome&sni=www.example.com&sid=a1b2c3d4&flow=xtls-rprx-vision#US-Home-01";
        let vmess_obj = json!({
            "v": "2", "ps": "IP-082 住宅", "add": "203.0.113.20", "port": "30000",
            "id": "00000000-0000-4000-8000-000000000002", "aid": "0", "scy": "auto",
            "net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws",
            "tls": "tls", "sni": "cdn.example.com", "alpn": "h2,http/1.1", "fp": "chrome"
        });
        let vmess_orig = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(vmess_obj.to_string())
        );
        let http_orig = "http://user%3A1:p%40ss%232@198.51.100.42:7365#HTTP%20Node";
        let socks_orig = "socks5://alice:pw99@198.51.100.55:9050#US-Socks-01";

        let mut nodes = vec![
            parse_link(vless_orig).unwrap(),
            parse_link(&vmess_orig).unwrap(),
            parse_link(http_orig).unwrap(),
            parse_link(socks_orig).unwrap(),
        ];
        // Also simulate a legacy/Clash-imported VMess TCP node with empty raw_link.
        nodes[1].raw_link.clear();

        let exported: Vec<String> = nodes
            .iter()
            .map(|n| export_node_link(n).expect("export must succeed"))
            .collect();
        assert!(exported[0].starts_with("vless://"));
        assert!(exported[1].starts_with("vmess://"));
        assert!(exported[2].starts_with("http://"));
        assert!(exported[3].starts_with("socks5://"));

        let combined = exported.join("\n");
        let (reimported, errs) = parse_links_batch(&combined);
        assert!(errs.is_empty(), "reimport errors: {errs:?}");
        assert_eq!(reimported.len(), nodes.len());
        for (orig, back) in nodes.iter().zip(reimported.iter()) {
            assert_eq!(back.protocol, orig.protocol);
            assert_eq!(back.name, orig.name);
            assert_eq!(back.server, orig.server);
            assert_eq!(back.server_port, orig.server_port);
            assert_eq!(back.outbound_json, orig.outbound_json);
        }
    }
}
