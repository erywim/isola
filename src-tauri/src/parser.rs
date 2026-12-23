use base64::Engine;
use chrono::Utc;
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode};

fn is_valid_uuid(s: &str) -> bool {
    Uuid::parse_str(s.trim()).is_ok()
}

pub fn is_private_or_local_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return is_private_ip(ip);
    }
    false
}

fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_private_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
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
        || oct[0] == 0
}

fn is_ip_literal(host: &str) -> bool {
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    stripped.parse::<std::net::IpAddr>().is_ok()
}

fn decode_b64_flexible(input: &str) -> Result<String, String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let rem = cleaned.len() % 4;
    if rem == 1 {
        return Err("Base64 长度无效".to_string());
    }
    let padded = match rem {
        2 => format!("{cleaned}=="),
        3 => format!("{cleaned}="),
        _ => cleaned,
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(padded)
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
        last_probe: None,
        created_at: Utc::now().to_rfc3339(),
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
        "none" => {}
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
        last_probe: None,
        created_at: Utc::now().to_rfc3339(),
    })
}

pub fn parse_link(raw: &str) -> Result<ProxyNode, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("vless://") {
        parse_vless(trimmed)
    } else if trimmed.starts_with("vmess://") {
        parse_vmess(trimmed)
    } else {
        Err("仅支持 vless:// 或 vmess:// 链接".to_string())
    }
}

pub fn parse_links_batch(text: &str) -> (Vec<ProxyNode>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut errors = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_link(trimmed) {
            Ok(node) => nodes.push(node),
            Err(err) => errors.push(format!("第 {} 行: {}", idx + 1, err)),
        }
    }
    (nodes, errors)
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
}
