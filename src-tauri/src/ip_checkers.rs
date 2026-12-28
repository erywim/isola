use serde_json::Value;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::models::{
    AggregatedIpReport, DnsLeakSourceResult, IpProviderResult, NetCoffeeCheckResult,
};
use crate::singbox::{restricted_region_name, trust_score_label};

const NEUTRAL_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Extract the IPv4 `/24` prefix (e.g. `203.0.113.0/24`) for same-subnet anti-correlation checks.
pub fn ipv4_slash24(ip: &str) -> Option<String> {
    let addr: Ipv4Addr = ip.trim().parse().ok()?;
    let [a, b, c, _] = addr.octets();
    Some(format!("{a}.{b}.{c}.0/24"))
}

/// Local offline ISP classification used as a defense-in-depth floor when remote IP databases
/// misclassify notorious datacenter / transit / proxy-farm ASNs as residential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyIspTier {
    Unknown,
    DatacenterHighRisk,
}

const DATACENTER_HIGH_RISK_PATTERNS: &[&str] = &[
    "cogent",
    "dmit cloud",
    "dmit inc",
    "dmit.io",
    "zenlayer",
    "oxylabs",
    "code200",
    "gtt communications",
    "m247",
    "datacamp",
    "choopa",
    "vultr",
    "hetzner",
    "digitalocean",
    "linode",
    "akamai connected cloud",
    "ovh sas",
    "ovhcloud",
    "ovh hosting",
    "ovh us",
    "leaseweb",
    "psychz",
    "quadranet",
    "contabo",
    "colocrossing",
    "amazon web services",
    "amazon data services",
    "amazon technologies",
    "google cloud",
    "microsoft azure",
    "oracle cloud",
    "alibaba cloud",
    "tencent cloud",
    "cloudflare",
    "frantech",
    "buyvm",
    "hostinger",
    "ionos se",
    "ionos inc",
    "scaleway",
    "kamatera",
    "equinix metal",
    "sharktech",
    "multacom",
    "racknerd",
    "bandwagon",
    "it7 networks",
    "hosthatch",
    "greencloud",
    "bright data",
    "luminati",
    "smartproxy",
    "iproyal",
    "packetstream",
    "soax",
    "netnut",
    "packethub",
    "tzulo",
    "hostwinds",
    "ramnode",
    "dedipath",
    "servermania",
    "melbikomas",
    "fdcservers",
    "gcore",
    "cdn77",
];

pub fn classify_isp_tier(isp_or_org: &str) -> ProxyIspTier {
    let lower = isp_or_org.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return ProxyIspTier::Unknown;
    }
    if DATACENTER_HIGH_RISK_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
    {
        return ProxyIspTier::DatacenterHighRisk;
    }
    ProxyIspTier::Unknown
}

/// Convert `NetCoffeeCheckResult` into a normalized `IpProviderResult` for unified multi-source aggregation.
pub fn netcoffee_to_provider_result(
    nc: &NetCoffeeCheckResult,
    latency_ms: Option<u64>,
) -> IpProviderResult {
    let mut notes = Vec::new();
    if let Some(ref sc) = nc.abuser_score {
        notes.push(format!("滥用分: {sc}"));
    }
    if let Some(ref ct) = nc.company_type {
        notes.push(format!("组织类型: {ct}"));
    }
    if let Some(ref rdns) = nc.rdns {
        notes.push(format!("rDNS: {rdns}"));
    }
    for t in &nc.threats {
        notes.push(t.label.clone());
    }

    let ip_type_label = match nc.is_residential {
        Some(true) => Some("家庭住宅IP".to_string()),
        Some(false) => Some("机房IP".to_string()),
        None => nc.company_type.clone(),
    };

    IpProviderResult {
        provider_id: "ip_net_coffee".to_string(),
        provider_name: "ip.net.coffee".to_string(),
        site_url: "https://ip.net.coffee/claude/".to_string(),
        status: if nc.ok || nc.region_restricted {
            "ok".to_string()
        } else {
            "error".to_string()
        },
        latency_ms,
        trust_score: nc.trust_score,
        trust_label: nc.trust_label.clone(),
        raw_risk_score: nc.rep_threat,
        is_residential: nc.is_residential,
        is_datacenter: nc.is_datacenter,
        is_mobile: nc.is_mobile,
        is_vpn: nc.is_vpn,
        is_proxy: nc.is_proxy,
        is_tor: nc.is_tor,
        is_crawler: nc.is_crawler,
        is_abuser: nc.is_abuser,
        ip_type_label,
        country: nc.country.clone(),
        country_code: nc.country_code.clone(),
        region: nc.region.clone(),
        city: nc.city.clone(),
        timezone: nc.timezone.clone(),
        asn: nc.asn.clone(),
        org: nc.as_organization.clone().or_else(|| nc.company_name.clone()),
        notes,
        error: nc.error.clone(),
    }
}

#[inline]
fn field_str(obj: Option<&Value>, key: &str) -> Option<String> {
    obj?.get(key)?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[inline]
fn normalize_asn(raw: String) -> String {
    if raw.len() >= 2 && raw.as_bytes()[..2].eq_ignore_ascii_case(b"AS") {
        raw.to_ascii_uppercase()
    } else {
        format!("AS{raw}")
    }
}

/// Parse `https://api.ipquery.io/{ip}?format=json` into normalized `IpProviderResult`.
pub fn parse_ipquery_response(ip: &str, v: &Value, latency_ms: Option<u64>) -> IpProviderResult {
    let risk = v.get("risk");
    let location = v.get("location");
    let isp = v.get("isp");

    let is_datacenter = risk.and_then(|r| r.get("is_datacenter")).and_then(|x| x.as_bool());
    let is_vpn = risk.and_then(|r| r.get("is_vpn")).and_then(|x| x.as_bool());
    let is_proxy = risk.and_then(|r| r.get("is_proxy")).and_then(|x| x.as_bool());
    let is_tor = risk.and_then(|r| r.get("is_tor")).and_then(|x| x.as_bool());
    let is_mobile = risk.and_then(|r| r.get("is_mobile")).and_then(|x| x.as_bool());
    let is_residential = is_datacenter.map(|dc| !dc);

    let raw_risk = risk
        .and_then(|r| r.get("risk_score"))
        .and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f.round() as u64)))
        .map(|n| n.min(100) as u32);

    let country = field_str(location, "country");
    let country_code = field_str(location, "country_code").map(|c| c.to_ascii_uppercase());
    let region = field_str(location, "state");
    let city = field_str(location, "city");
    let timezone = field_str(location, "timezone");
    let asn = field_str(isp, "asn").map(normalize_asn);
    let org = field_str(isp, "org").or_else(|| field_str(isp, "isp"));

    let mut notes = Vec::new();
    if let Some(rr) = raw_risk {
        notes.push(format!("原始 risk_score: {rr}/100"));
    }

    let (trust_score, trust_label) = if let Some(cc) = country_code.as_deref() {
        if let Some(rname) = restricted_region_name(cc) {
            notes.push(format!("受限地区: {rname}"));
            (Some(0), Some("不可访问".to_string()))
        } else {
            let mut s = raw_risk.map(|r| 100u32.saturating_sub(r)).unwrap_or(80);
            if is_tor == Some(true) {
                s = s.min(15);
            } else if is_proxy == Some(true) || is_vpn == Some(true) {
                s = s.min(45);
            } else if is_datacenter == Some(true) {
                s = s.min(60);
                notes.push("机房特征已折算 Claude 风控上限".to_string());
            }
            (Some(s), Some(trust_score_label(s).to_string()))
        }
    } else {
        let mut s = raw_risk.map(|r| 100u32.saturating_sub(r)).unwrap_or(80);
        if is_tor == Some(true) {
            s = s.min(15);
        } else if is_proxy == Some(true) || is_vpn == Some(true) {
            s = s.min(45);
        } else if is_datacenter == Some(true) {
            s = s.min(60);
        }
        (Some(s), Some(trust_score_label(s).to_string()))
    };

    let ip_type_label = if is_datacenter == Some(true) {
        Some("机房IP".to_string())
    } else if is_mobile == Some(true) {
        Some("移动网络IP".to_string())
    } else if is_residential == Some(true) {
        Some("家庭住宅IP".to_string())
    } else {
        None
    };

    IpProviderResult {
        provider_id: "ipquery".to_string(),
        provider_name: "IPQuery.io".to_string(),
        site_url: format!("https://ipquery.io/ip/{ip}"),
        status: "ok".to_string(),
        latency_ms,
        trust_score,
        trust_label,
        raw_risk_score: raw_risk,
        is_residential,
        is_datacenter,
        is_mobile,
        is_vpn,
        is_proxy,
        is_tor,
        is_crawler: None,
        is_abuser: None,
        ip_type_label,
        country,
        country_code,
        region,
        city,
        timezone,
        asn,
        org,
        notes,
        error: None,
    }
}

/// Parse `https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1` into normalized `IpProviderResult`.
pub fn parse_proxycheck_response(ip: &str, v: &Value, latency_ms: Option<u64>) -> IpProviderResult {
    let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
    let Some(obj) = v.get(ip).filter(|x| x.is_object()) else {
        let msg = v
            .get("message")
            .and_then(|x| x.as_str())
            .unwrap_or("响应缺少目标 IP 数据");
        return IpProviderResult {
            provider_id: "proxycheck".to_string(),
            provider_name: "ProxyCheck.io".to_string(),
            site_url: format!("https://proxycheck.io/threats/{ip}"),
            status: "error".to_string(),
            latency_ms,
            error: Some(format!("ProxyCheck ({status}): {msg}")),
            ..Default::default()
        };
    };

    let proxy_flag = obj
        .get("proxy")
        .and_then(|x| x.as_str())
        .map(|s| s.eq_ignore_ascii_case("yes"));
    let typ_raw = obj
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let typ_lower = typ_raw.to_ascii_lowercase();

    let is_vpn = Some(typ_lower == "vpn");
    let is_tor = Some(typ_lower == "tor");
    let is_datacenter = if typ_lower.is_empty() {
        None
    } else if typ_lower.contains("hosting")
        || typ_lower.contains("datacenter")
        || typ_lower == "vpn"
        || typ_lower == "tor"
        || typ_lower.contains("compromised")
    {
        Some(true)
    } else if typ_lower.contains("residential") || typ_lower.contains("wireless") || typ_lower == "isp"
    {
        Some(false)
    } else {
        None
    };
    let is_residential = if typ_lower.contains("residential") || typ_lower.contains("wireless") {
        Some(true)
    } else if is_datacenter == Some(true) {
        Some(false)
    } else {
        None
    };
    let is_abuser = if typ_lower.contains("compromised") || typ_lower.contains("inference") {
        Some(true)
    } else {
        None
    };

    let raw_risk = obj
        .get("risk")
        .and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f.round() as u64)))
        .map(|n| n.min(100) as u32);

    let country = field_str(Some(obj), "country");
    let country_code = field_str(Some(obj), "isocode").map(|c| c.to_ascii_uppercase());
    let region = field_str(Some(obj), "region");
    let city = field_str(Some(obj), "city");
    let timezone = field_str(Some(obj), "timezone");
    let asn = field_str(Some(obj), "asn").map(normalize_asn);
    let org = field_str(Some(obj), "provider").or_else(|| field_str(Some(obj), "organisation"));

    let mut notes = Vec::new();
    if let Some(rr) = raw_risk {
        notes.push(format!("原始 risk: {rr}/100"));
    }
    if !typ_raw.is_empty() {
        notes.push(format!("分类: {typ_raw}"));
    }

    let (trust_score, trust_label) = if let Some(cc) = country_code.as_deref() {
        if let Some(rname) = restricted_region_name(cc) {
            notes.push(format!("受限地区: {rname}"));
            (Some(0), Some("不可访问".to_string()))
        } else {
            let mut s = raw_risk.map(|r| 100u32.saturating_sub(r)).unwrap_or(85);
            if is_tor == Some(true) {
                s = s.min(15);
            } else if proxy_flag == Some(true) || is_vpn == Some(true) {
                s = s.min(40);
            } else if is_datacenter == Some(true) {
                s = s.min(60);
            }
            (Some(s), Some(trust_score_label(s).to_string()))
        }
    } else {
        let mut s = raw_risk.map(|r| 100u32.saturating_sub(r)).unwrap_or(85);
        if is_tor == Some(true) {
            s = s.min(15);
        } else if proxy_flag == Some(true) || is_vpn == Some(true) {
            s = s.min(40);
        } else if is_datacenter == Some(true) {
            s = s.min(60);
        }
        (Some(s), Some(trust_score_label(s).to_string()))
    };

    let ip_type_label = if is_residential == Some(true) {
        Some(format!("家庭住宅IP ({typ_raw})"))
    } else if is_datacenter == Some(true) {
        Some(format!("机房IP ({typ_raw})"))
    } else if !typ_raw.is_empty() {
        Some(typ_raw)
    } else {
        None
    };

    IpProviderResult {
        provider_id: "proxycheck".to_string(),
        provider_name: "ProxyCheck.io".to_string(),
        site_url: format!("https://proxycheck.io/threats/{ip}"),
        status: "ok".to_string(),
        latency_ms,
        trust_score,
        trust_label,
        raw_risk_score: raw_risk,
        is_residential,
        is_datacenter,
        is_mobile: Some(typ_lower.contains("wireless")),
        is_vpn,
        is_proxy: proxy_flag,
        is_tor,
        is_crawler: None,
        is_abuser,
        ip_type_label,
        country,
        country_code,
        region,
        city,
        timezone,
        asn,
        org,
        notes,
        error: None,
    }
}

/// Interactive Turnstile-gated provider descriptor (never bypasses Cloudflare Turnstile!).
pub fn ipinfo_cv_interactive_entry() -> IpProviderResult {
    IpProviderResult {
        provider_id: "ipinfo_cv".to_string(),
        provider_name: "IPinfo.CV (Claude AI 检测)".to_string(),
        site_url: "https://ipinfo.cv/claude-ai-check".to_string(),
        status: "human_verify_required".to_string(),
        notes: vec![
            "该站 /api/ip/geo/multi 启用了 Cloudflare Turnstile 人机验证，后台不绕过验证码".to_string(),
            "已自动同步运行其同款 BrowserLeaks DNS 探针；点击「应用内打开验证」即可在应用内经此节点代理手点完成验证".to_string(),
        ],
        ..Default::default()
    }
}

/// Concurrently query all additional open, zero-CAPTCHA IP risk providers through `client` (bound to sing-box proxy).
/// To add a new automated provider in the future, add one `fetch_*` function here and include it in `tokio::join!`.
pub async fn run_extra_risk_providers(
    client: &reqwest::Client,
    ip: &str,
) -> Vec<IpProviderResult> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    let Ok(parsed_ip) = ip.trim().parse::<IpAddr>() else {
        return Vec::new();
    };
    let ip_str = parsed_ip.to_string();

    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Vec<IpProviderResult>)>>> =
        OnceLock::new();
    const CACHE_TTL: Duration = Duration::from_secs(300);

    let lock = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = lock.lock() {
        if let Some((at, results)) = g.get(&ip_str) {
            if at.elapsed() < CACHE_TTL {
                return results.clone();
            }
        }
    }

    let (ipquery_res, proxycheck_res) = tokio::join!(
        fetch_ipquery(client, &ip_str),
        fetch_proxycheck(client, &ip_str),
    );
    let out = vec![ipquery_res, proxycheck_res];
    if out.iter().all(|r| r.status == "ok") {
        if let Ok(mut g) = lock.lock() {
            if g.len() > 128 {
                g.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            }
            g.insert(ip_str, (Instant::now(), out.clone()));
        }
    }
    out
}

async fn fetch_ipquery(client: &reqwest::Client, ip: &str) -> IpProviderResult {
    let started = Instant::now();
    let url = format!("https://api.ipquery.io/{ip}?format=json");
    match client
        .get(&url)
        .header("Accept", "application/json")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("User-Agent", NEUTRAL_UA)
        .timeout(Duration::from_secs(6))
        .send()
        .await
    {
        Ok(resp) => {
            let ms = started.elapsed().as_millis() as u64;
            if !resp.status().is_success() {
                return IpProviderResult {
                    provider_id: "ipquery".to_string(),
                    provider_name: "IPQuery.io".to_string(),
                    site_url: format!("https://ipquery.io/ip/{ip}"),
                    status: "error".to_string(),
                    latency_ms: Some(ms),
                    error: Some(format!("HTTP {}", resp.status())),
                    ..Default::default()
                };
            }
            match resp.json::<Value>().await {
                Ok(v) => parse_ipquery_response(ip, &v, Some(ms)),
                Err(e) => IpProviderResult {
                    provider_id: "ipquery".to_string(),
                    provider_name: "IPQuery.io".to_string(),
                    site_url: format!("https://ipquery.io/ip/{ip}"),
                    status: "error".to_string(),
                    latency_ms: Some(ms),
                    error: Some(format!("解析失败: {e}")),
                    ..Default::default()
                },
            }
        }
        Err(e) => IpProviderResult {
            provider_id: "ipquery".to_string(),
            provider_name: "IPQuery.io".to_string(),
            site_url: format!("https://ipquery.io/ip/{ip}"),
            status: "error".to_string(),
            latency_ms: Some(started.elapsed().as_millis() as u64),
            error: Some(format!("请求失败: {e}")),
            ..Default::default()
        },
    }
}

async fn fetch_proxycheck(client: &reqwest::Client, ip: &str) -> IpProviderResult {
    let started = Instant::now();
    let url = format!("https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1");
    match client
        .get(&url)
        .header("Accept", "application/json")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("User-Agent", NEUTRAL_UA)
        .timeout(Duration::from_secs(6))
        .send()
        .await
    {
        Ok(resp) => {
            let ms = started.elapsed().as_millis() as u64;
            if !resp.status().is_success() {
                return IpProviderResult {
                    provider_id: "proxycheck".to_string(),
                    provider_name: "ProxyCheck.io".to_string(),
                    site_url: format!("https://proxycheck.io/threats/{ip}"),
                    status: "error".to_string(),
                    latency_ms: Some(ms),
                    error: Some(format!("HTTP {}", resp.status())),
                    ..Default::default()
                };
            }
            match resp.json::<Value>().await {
                Ok(v) => parse_proxycheck_response(ip, &v, Some(ms)),
                Err(e) => IpProviderResult {
                    provider_id: "proxycheck".to_string(),
                    provider_name: "ProxyCheck.io".to_string(),
                    site_url: format!("https://proxycheck.io/threats/{ip}"),
                    status: "error".to_string(),
                    latency_ms: Some(ms),
                    error: Some(format!("解析失败: {e}")),
                    ..Default::default()
                },
            }
        }
        Err(e) => IpProviderResult {
            provider_id: "proxycheck".to_string(),
            provider_name: "ProxyCheck.io".to_string(),
            site_url: format!("https://proxycheck.io/threats/{ip}"),
            status: "error".to_string(),
            latency_ms: Some(started.elapsed().as_millis() as u64),
            error: Some(format!("请求失败: {e}")),
            ..Default::default()
        },
    }
}

/// Cross-check DNS resolvers via BrowserLeaks DNS4 (the exact same open DNS leak probe used by ipinfo.cv/claude-ai-check!).
/// Sends 3 lightweight concurrent requests through the node's fail-closed sing-box proxy.
pub async fn run_browserleaks_dns_check(
    client: &reqwest::Client,
    exit_is_restricted: bool,
) -> DnsLeakSourceResult {
    let probe_one = || async {
        let mut buf = [0u8; 32];
        let hex = Uuid::new_v4().simple().encode_lower(&mut buf);
        let url = format!("https://{}.dns4.browserleaks.org/", &hex[..12]);
        let resp = client
            .get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", NEUTRAL_UA)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    };

    let (r1, r2, r3) = tokio::join!(probe_one(), probe_one(), probe_one());

    let mut seen: HashSet<String> = HashSet::new();
    let mut resolvers: Vec<(String, String, String)> = Vec::new();
    for item in [r1, r2, r3].into_iter().flatten() {
        if let Some(map) = item.as_object() {
            for (ip, arr_val) in map {
                if ip.trim().parse::<IpAddr>().is_err() || !seen.insert(ip.clone()) {
                    continue;
                }
                let arr = arr_val.as_array();
                let cc = arr
                    .and_then(|a| a.first())
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                let org = arr
                    .and_then(|a| a.get(2))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                resolvers.push((ip.clone(), cc, org));
            }
        }
    }

    if resolvers.is_empty() {
        return DnsLeakSourceResult {
            source_id: "browserleaks_dns".to_string(),
            source_name: "BrowserLeaks DNS (IPinfo.CV 同款)".to_string(),
            status: "unavailable".to_string(),
            leaked: None,
            detail: Some("未返回解析器记录（可能网络波动或被拦截）".to_string()),
            ..Default::default()
        };
    }

    let leaked_entry = if !exit_is_restricted {
        resolvers
            .iter()
            .find(|(_, cc, _)| restricted_region_name(cc).is_some())
            .cloned()
    } else {
        None
    };

    let (sample_ip, sample_cc, sample_isp) = leaked_entry
        .clone()
        .unwrap_or_else(|| resolvers[0].clone());
    let is_leaked = leaked_entry.is_some();

    DnsLeakSourceResult {
        source_id: "browserleaks_dns".to_string(),
        source_name: "BrowserLeaks DNS (IPinfo.CV 同款)".to_string(),
        status: if is_leaked { "leaked" } else { "safe" }.to_string(),
        leaked: Some(is_leaked),
        resolver_ips: resolvers.iter().map(|(ip, _, _)| ip.clone()).collect(),
        sample_ip: Some(sample_ip),
        sample_country: if sample_cc.is_empty() {
            None
        } else {
            Some(sample_cc.clone())
        },
        sample_isp: if sample_isp.is_empty() {
            None
        } else {
            Some(sample_isp)
        },
        detail: Some(if is_leaked {
            format!("检测到落在 Claude 受限地区 ({sample_cc}) 的 DNS 解析器！")
        } else {
            format!("共观测到 {} 个解析器，均位于可用地区", resolvers.len())
        }),
    }
}

/// Aggregate all concurrent automated providers + DNS leak probes into ONE unified report
/// with consensus classification, disagreement detection, and risk-capped composite scoring.
pub fn build_aggregated_report(
    target_ip: Option<String>,
    nc: &NetCoffeeCheckResult,
    nc_latency_ms: Option<u64>,
    extra_providers: Vec<IpProviderResult>,
    extra_dns_sources: Vec<DnsLeakSourceResult>,
    checked_at: String,
) -> AggregatedIpReport {
    let mut providers: Vec<IpProviderResult> = Vec::new();
    providers.push(netcoffee_to_provider_result(nc, nc_latency_ms));
    providers.extend(extra_providers);
    providers.push(ipinfo_cv_interactive_entry());

    // Build DNS sources list (ip.net.coffee DNS + BrowserLeaks DNS)
    let mut dns_sources: Vec<DnsLeakSourceResult> = Vec::new();
    if let Some(ref st) = nc.dns_status {
        dns_sources.push(DnsLeakSourceResult {
            source_id: "ip_net_coffee_dns".to_string(),
            source_name: "ip.net.coffee 权威 DNS".to_string(),
            status: st.clone(),
            leaked: nc.dns_leaked,
            resolver_ips: nc.dns_exit_ip.clone().into_iter().collect(),
            sample_ip: nc.dns_exit_ip.clone(),
            sample_country: nc.dns_exit_country.clone(),
            sample_isp: nc.dns_exit_isp.clone(),
            detail: Some(match st.as_str() {
                "leaked" => "检测到中国大陆 DNS 出口泄露！".to_string(),
                "encrypted" => "DNS 加密或未暴露出口".to_string(),
                "safe" => "未检测到中国 DNS 泄露".to_string(),
                _ => "暂未获取结果".to_string(),
            }),
        });
    }
    dns_sources.extend(extra_dns_sources);

    let any_dns_leaked = dns_sources.iter().any(|d| d.leaked == Some(true));

    let auto_providers: Vec<&IpProviderResult> = providers
        .iter()
        .filter(|p| p.status != "human_verify_required")
        .collect();
    let total_auto_providers = auto_providers.len();
    let ok_providers: Vec<&IpProviderResult> = auto_providers
        .iter()
        .copied()
        .filter(|p| p.status == "ok")
        .collect();
    let responding_providers = ok_providers.len();

    // 1. Restricted region consensus (ANY provider flagging a restricted CC trips hard block!)
    let mut restricted_name: Option<String> = if nc.region_restricted {
        nc.restricted_region_name
            .clone()
            .or_else(|| Some("受限地区".to_string()))
    } else {
        None
    };
    if restricted_name.is_none() {
        for p in &ok_providers {
            if let Some(cc) = p.country_code.as_deref() {
                if let Some(rname) = restricted_region_name(cc) {
                    restricted_name = Some(rname.to_string());
                    break;
                }
            }
        }
    }
    let region_restricted = restricted_name.is_some();

    // 2. Collect per-provider risk flags & IP type votes
    let mut risk_flags: Vec<String> = Vec::new();
    let mut res_voters: Vec<String> = Vec::new();
    let mut dc_voters: Vec<String> = Vec::new();
    let mut any_tor = false;
    let mut proxy_vpn_hits = 0usize;
    let mut abuser_hits = 0usize;

    for p in &ok_providers {
        if p.is_residential == Some(true) {
            res_voters.push(p.provider_name.clone());
        } else if p.is_datacenter == Some(true) || p.is_residential == Some(false) {
            dc_voters.push(p.provider_name.clone());
        }
        if p.is_tor == Some(true) {
            any_tor = true;
            risk_flags.push(format!("Tor ({})", p.provider_name));
        }
        if p.is_proxy == Some(true) {
            proxy_vpn_hits += 1;
            risk_flags.push(format!("Proxy ({})", p.provider_name));
        }
        if p.is_vpn == Some(true) {
            proxy_vpn_hits += 1;
            risk_flags.push(format!("VPN ({})", p.provider_name));
        }
        if p.is_abuser == Some(true) {
            abuser_hits += 1;
            risk_flags.push(format!("滥用记录 ({})", p.provider_name));
        }
        if p.is_crawler == Some(true) {
            risk_flags.push(format!("Crawler ({})", p.provider_name));
        }
    }
    if nc.is_ipv6 {
        risk_flags.push("IPv6 出口".to_string());
    }
    if nc.ip_mismatch {
        risk_flags.push("Claude 分流出口不一致".to_string());
    }
    if any_dns_leaked {
        risk_flags.push("DNS 泄露受限地区".to_string());
    }

    // Local offline high-risk datacenter / proxy-farm ISP floor: prevents notorious DC/transit
    // ASNs from sneaking past as "safe residential" if a remote API misclassifies them.
    let mut high_risk_dc_isp: Option<String> = None;
    for candidate in nc
        .as_organization
        .as_deref()
        .into_iter()
        .chain(nc.company_name.as_deref())
        .chain(nc.asn.as_deref())
        .chain(ok_providers.iter().filter_map(|p| p.org.as_deref()))
        .chain(ok_providers.iter().filter_map(|p| p.asn.as_deref()))
    {
        if classify_isp_tier(candidate) == ProxyIspTier::DatacenterHighRisk {
            high_risk_dc_isp = Some(candidate.trim().to_string());
            break;
        }
    }
    if let Some(ref matched_isp) = high_risk_dc_isp {
        risk_flags.push(format!("高危机房/代理商 ISP ({matched_isp})"));
        if dc_voters.is_empty() {
            dc_voters.push("本地高危机房库".to_string());
        }
    }

    // 3. IP type consensus & disagreement analysis
    let mut disagreements: Vec<String> = Vec::new();
    let ip_type_consensus = match (res_voters.is_empty(), dc_voters.is_empty()) {
        (false, true) => "residential".to_string(),
        (true, false) => "datacenter".to_string(),
        (false, false) => {
            disagreements.push(format!(
                "IP 属性分歧：{} 判为住宅 IP，但 {} 判为机房 IP",
                res_voters.join("、"),
                dc_voters.join("、")
            ));
            "mixed".to_string()
        }
        (true, true) => "unknown".to_string(),
    };

    // 4. Weighted composite trust score (ip.net.coffee weight 2, other open risk providers weight 1)
    let mut weighted_sum: u64 = 0;
    let mut weight_total: u64 = 0;
    let mut scored_list: Vec<(&str, u32)> = Vec::new();
    for p in &ok_providers {
        if let Some(s) = p.trust_score {
            let w: u64 = if p.provider_id == "ip_net_coffee" { 2 } else { 1 };
            weighted_sum += (s as u64) * w;
            weight_total += w;
            scored_list.push((p.provider_name.as_str(), s));
        }
    }

    if scored_list.len() >= 2 {
        let min_entry = scored_list.iter().min_by_key(|(_, s)| *s).unwrap();
        let max_entry = scored_list.iter().max_by_key(|(_, s)| *s).unwrap();
        if max_entry.1.saturating_sub(min_entry.1) >= 30 {
            disagreements.push(format!(
                "评分分歧较大：{} 给出 {} 分，而 {} 仅给出 {} 分",
                max_entry.0, max_entry.1, min_entry.0, min_entry.1
            ));
        }
    }

    let has_disagreement = !disagreements.is_empty();

    let composite_score = if region_restricted {
        Some(0)
    } else if weight_total > 0 {
        let mut avg = ((weighted_sum + weight_total / 2) / weight_total).min(100) as u32;
        // Never allow averaging to hide severe flags
        if any_tor {
            avg = avg.min(15);
        }
        if any_dns_leaked {
            avg = avg.min(45);
        }
        if proxy_vpn_hits >= 2 || abuser_hits >= 2 {
            avg = avg.min(40);
        }
        if high_risk_dc_isp.is_some() {
            avg = avg.min(55);
        }
        Some(avg)
    } else {
        None
    };

    // 5. Final verdict
    let (verdict, verdict_label, verdict_summary) = if region_restricted {
        let rname = restricted_name.as_deref().unwrap_or("受限地区");
        (
            "restricted".to_string(),
            "受限地区 · 严禁使用".to_string(),
            format!("出口位于 Claude 受限地区（{rname}），已触发防泄露熔断，切勿用于登录或访问 Claude。"),
        )
    } else if responding_providers == 0 {
        (
            "unknown".to_string(),
            "检测源暂不可达".to_string(),
            "各自动检测接口暂时超时或不可达，可稍后重试或点击下方按钮在隔离浏览器中人工复核。".to_string(),
        )
    } else if any_tor
        || any_dns_leaked
        || composite_score.map(|s| s < 50).unwrap_or(false)
        || proxy_vpn_hits >= 2
    {
        (
            "high_risk".to_string(),
            "高风险 · 不建议用于 Claude".to_string(),
            format!(
                "{responding_providers}/{total_auto_providers} 个并发检测源汇总显示高风险（{}），容易触发封号或人机验证，建议更换纯净住宅 IP。",
                if risk_flags.is_empty() {
                    "综合信任分偏低".to_string()
                } else {
                    risk_flags.join("、")
                }
            ),
        )
    } else if composite_score.map(|s| s < 80).unwrap_or(true)
        || ip_type_consensus == "datacenter"
        || ip_type_consensus == "mixed"
        || has_disagreement
        || !risk_flags.is_empty()
    {
        let reason = if has_disagreement {
            "多源检测存在分歧，建议结合隔离浏览器打开原页交叉确认"
        } else if ip_type_consensus == "datacenter" {
            "多源识别为机房 IP，虽然可用但稳定性弱于静态住宅 IP"
        } else if !risk_flags.is_empty() {
            "存在部分风险标记，建议留意风控或优先选用更纯净节点"
        } else {
            "综合评分中等偏上，可正常使用但非最高纯净度"
        };
        (
            "caution".to_string(),
            "存在风险/分歧 · 谨慎使用".to_string(),
            format!(
                "{responding_providers}/{total_auto_providers} 个并发检测源已完成交叉核验：{reason}。"
            ),
        )
    } else {
        (
            "safe".to_string(),
            "多源一致推荐 · 安全纯净".to_string(),
            format!(
                "{responding_providers}/{total_auto_providers} 个并发风控源与双 DNS 探针均无异常，适合作为 Claude 长期固定出口 IP。"
            ),
        )
    };

    AggregatedIpReport {
        target_ip,
        verdict,
        verdict_label,
        verdict_summary,
        composite_score,
        responding_providers,
        total_auto_providers,
        region_restricted,
        restricted_region_name: restricted_name,
        ip_type_consensus,
        has_disagreement,
        disagreements,
        risk_flags,
        any_dns_leaked,
        dns_sources,
        providers,
        checked_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_multi_provider_parsing_consensus_and_disagreement() {
        let ipq_json = json!({
            "ip": "203.0.113.50",
            "isp": { "asn": "AS7922", "org": "Comcast Cable", "isp": "Comcast Cable" },
            "location": { "country": "United States", "country_code": "US", "city": "San Jose", "state": "California", "timezone": "America/Los_Angeles" },
            "risk": { "is_mobile": false, "is_vpn": false, "is_tor": false, "is_proxy": false, "is_datacenter": false, "risk_score": 4 }
        });
        let p_ipq = parse_ipquery_response("203.0.113.50", &ipq_json, Some(120));
        assert_eq!(p_ipq.status, "ok");
        assert_eq!(p_ipq.trust_score, Some(96));
        assert_eq!(p_ipq.is_residential, Some(true));

        let pc_json = json!({
            "status": "ok",
            "203.0.113.50": {
                "asn": "AS7922",
                "provider": "Comcast Cable",
                "country": "United States",
                "isocode": "US",
                "city": "San Jose",
                "timezone": "America/Los_Angeles",
                "proxy": "no",
                "type": "Residential",
                "risk": 0
            }
        });
        let p_pc = parse_proxycheck_response("203.0.113.50", &pc_json, Some(95));
        assert_eq!(p_pc.status, "ok");
        assert_eq!(p_pc.trust_score, Some(100));
        assert_eq!(p_pc.is_residential, Some(true));

        let nc = NetCoffeeCheckResult {
            ok: true,
            checked_ip: Some("203.0.113.50".into()),
            trust_score: Some(95),
            trust_label: Some("极度纯净".into()),
            is_residential: Some(true),
            is_datacenter: Some(false),
            country_code: Some("US".into()),
            dns_leaked: Some(false),
            dns_status: Some("safe".into()),
            ..Default::default()
        };

        let agg = build_aggregated_report(
            Some("203.0.113.50".into()),
            &nc,
            Some(150),
            vec![p_ipq, p_pc],
            vec![DnsLeakSourceResult {
                source_id: "browserleaks_dns".into(),
                source_name: "BrowserLeaks DNS".into(),
                status: "safe".into(),
                leaked: Some(false),
                ..Default::default()
            }],
            "2026-12-23T00:00:00Z".into(),
        );
        assert_eq!(agg.verdict, "safe");
        assert_eq!(agg.ip_type_consensus, "residential");
        assert!(!agg.has_disagreement);
        assert_eq!(agg.responding_providers, 3);
        assert_eq!(agg.total_auto_providers, 3);
        assert!(agg.composite_score.unwrap() >= 95);

        // Now test disagreement: ip.net.coffee says residential (95), IPQuery says datacenter (60)
        let ipq_dc_json = json!({
            "ip": "203.0.113.51",
            "isp": { "asn": "AS15169", "org": "Cloud Corp" },
            "location": { "country": "United States", "country_code": "US" },
            "risk": { "is_datacenter": true, "is_vpn": false, "is_proxy": false, "is_tor": false, "risk_score": 0 }
        });
        let p_dc = parse_ipquery_response("203.0.113.51", &ipq_dc_json, Some(110));
        assert_eq!(p_dc.trust_score, Some(60));
        let agg_mixed = build_aggregated_report(
            Some("203.0.113.51".into()),
            &nc,
            Some(150),
            vec![p_dc],
            vec![],
            "2026-12-23T00:00:00Z".into(),
        );
        assert_eq!(agg_mixed.ip_type_consensus, "mixed");
        assert!(agg_mixed.has_disagreement);
        assert_eq!(agg_mixed.verdict, "caution");
    }

    #[test]
    fn test_ipv4_slash24_and_high_risk_dc_isp_floor() {
        assert_eq!(ipv4_slash24("203.0.113.50").as_deref(), Some("203.0.113.0/24"));
        assert_eq!(ipv4_slash24(" 198.51.100.1 ").as_deref(), Some("198.51.100.0/24"));
        assert_eq!(ipv4_slash24("2607:6bc0::1"), None);
        assert_eq!(ipv4_slash24("not-an-ip"), None);

        // Notorious DC / proxy-farm ISPs are flagged; real residential ISPs (including Shaw / Google Fiber) are NOT.
        for bad in ["M247 Europe SRL", "Cogent Communications", "Hetzner Online GmbH", "Vultr Holdings", "Bright Data Ltd"] {
            assert_eq!(classify_isp_tier(bad), ProxyIspTier::DatacenterHighRisk, "must flag {bad}");
        }
        for good in ["Comcast Cable", "Shaw Communications", "Google Fiber Inc.", "AT&T Services", "NTT Communications", "Deutsche Telekom AG"] {
            assert_ne!(classify_isp_tier(good), ProxyIspTier::DatacenterHighRisk, "must not false-flag {good}");
        }

        // Even if remote APIs misclassify M247 as 95-score residential, local floor caps score & prevents "safe".
        let nc_misclassified = NetCoffeeCheckResult {
            ok: true,
            checked_ip: Some("203.0.113.99".into()),
            trust_score: Some(95),
            is_residential: Some(true),
            is_datacenter: Some(false),
            country_code: Some("US".into()),
            as_organization: Some("M247 Europe SRL".into()),
            dns_leaked: Some(false),
            dns_status: Some("safe".into()),
            ..Default::default()
        };
        let agg = build_aggregated_report(
            Some("203.0.113.99".into()),
            &nc_misclassified,
            Some(100),
            vec![],
            vec![],
            "2026-12-28T00:00:00Z".into(),
        );
        assert_ne!(agg.verdict, "safe");
        assert!(agg.composite_score.unwrap() <= 55);
        assert!(agg.risk_flags.iter().any(|f| f.contains("M247")));
    }
}
