use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Http,
    Socks,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserMode {
    IsolatedChrome,
    CopyUrl,
}

impl Default for BrowserMode {
    fn default() -> Self {
        BrowserMode::IsolatedChrome
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccountKind {
    Magpie,
    Official,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum ServiceProvider {
    Claude,
    Antigravity,
    Openai,
}

impl ServiceProvider {
    pub fn label(self) -> &'static str {
        match self {
            ServiceProvider::Claude => "Claude",
            ServiceProvider::Antigravity => "Antigravity",
            ServiceProvider::Openai => "OpenAI",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            ServiceProvider::Claude => "claude",
            ServiceProvider::Antigravity => "antigravity",
            ServiceProvider::Openai => "openai",
        }
    }

    /// Pages the isolated browser opens (one tab each) when no URL is given.
    /// Antigravity inbounds intentionally reject `claude.ai` / `anthropic.com` (so nodes can be
    /// safely shared with Claude accounts), so Antigravity opens the general `ip.net.coffee/ip/`
    /// scorer instead of `/claude/`. `browserscan.net` replaces AdsPower's local-daemon start page.
    pub fn default_web_urls(self) -> &'static [&'static str] {
        match self {
            ServiceProvider::Claude => &[
                "https://ip.net.coffee/claude/",
                "https://www.browserscan.net/",
            ],
            ServiceProvider::Antigravity => &[
                "https://ip.net.coffee/ip/",
                "https://www.browserscan.net/",
            ],
            ServiceProvider::Openai => &["https://chatgpt.com"],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccount {
    pub id: String,
    pub provider: ServiceProvider,
    pub name: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Masked email for locally discovered / adopted accounts (e.g. us***r@example.com).
    #[serde(default)]
    pub email_masked: Option<String>,
    /// Deterministic 16-hex sha256(lowercase(email)) for matching local logins without storing raw tokens.
    #[serde(default)]
    pub email_hash: Option<String>,
    pub node_id: Option<String>,
    pub local_port: Option<u16>,
    pub timezone: Option<String>,
    pub chrome_profile_dir: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityRoutingConfig {
    #[serde(default)]
    pub active_account_id: Option<String>,
    #[serde(default)]
    pub gateway_port: Option<u16>,
    #[serde(default)]
    pub clash_routing_enabled: bool,
    #[serde(default)]
    pub extra_process_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomCheckerSite {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub requires_human_verification: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

fn default_true() -> bool {
    true
}

pub fn default_checker_sites() -> Vec<CustomCheckerSite> {
    vec![
        CustomCheckerSite {
            id: "ip_net_coffee".to_string(),
            name: "ip.net.coffee (Claude 专项)".to_string(),
            url: "https://ip.net.coffee/claude/".to_string(),
            builtin: true,
            requires_human_verification: false,
            enabled: true,
            description: "后台已自动并发抓取；打开原页可额外验 WebRTC / 时区 / 语言 / Canvas 指纹".to_string(),
        },
        CustomCheckerSite {
            id: "ipinfo_cv".to_string(),
            name: "IPinfo.CV (Claude AI 检测)".to_string(),
            url: "https://ipinfo.cv/claude-ai-check".to_string(),
            builtin: true,
            requires_human_verification: true,
            enabled: true,
            description: "该站核心多源接口启用了 Cloudflare Turnstile，需在隔离浏览器中手动完成一次验证".to_string(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IpProviderResult {
    pub provider_id: String,
    pub provider_name: String,
    pub site_url: String,
    /// "ok" | "error" | "human_verify_required"
    pub status: String,
    pub latency_ms: Option<u64>,
    pub trust_score: Option<u32>,
    pub trust_label: Option<String>,
    pub raw_risk_score: Option<u32>,
    pub is_residential: Option<bool>,
    pub is_datacenter: Option<bool>,
    pub is_mobile: Option<bool>,
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_crawler: Option<bool>,
    pub is_abuser: Option<bool>,
    pub ip_type_label: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DnsLeakSourceResult {
    pub source_id: String,
    pub source_name: String,
    /// "safe" | "leaked" | "encrypted" | "unavailable"
    pub status: String,
    pub leaked: Option<bool>,
    #[serde(default)]
    pub resolver_ips: Vec<String>,
    pub sample_ip: Option<String>,
    pub sample_country: Option<String>,
    pub sample_isp: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AggregatedIpReport {
    pub target_ip: Option<String>,
    /// "safe" | "caution" | "high_risk" | "restricted" | "unknown"
    pub verdict: String,
    pub verdict_label: String,
    pub verdict_summary: String,
    pub composite_score: Option<u32>,
    pub responding_providers: usize,
    pub total_auto_providers: usize,
    #[serde(default)]
    pub region_restricted: bool,
    pub restricted_region_name: Option<String>,
    /// "residential" | "datacenter" | "mixed" | "unknown"
    pub ip_type_consensus: String,
    #[serde(default)]
    pub has_disagreement: bool,
    #[serde(default)]
    pub disagreements: Vec<String>,
    #[serde(default)]
    pub risk_flags: Vec<String>,
    #[serde(default)]
    pub any_dns_leaked: bool,
    #[serde(default)]
    pub dns_sources: Vec<DnsLeakSourceResult>,
    #[serde(default)]
    pub providers: Vec<IpProviderResult>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetCoffeeThreat {
    pub label: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetCoffeeCheckResult {
    pub ok: bool,
    pub checked_ip: Option<String>,
    pub claude_trace_ip: Option<String>,
    pub claude_trace_loc: Option<String>,
    #[serde(default)]
    pub is_ipv6: bool,
    #[serde(default)]
    pub ip_mismatch: bool,
    pub trust_score: Option<u32>,
    pub trust_label: Option<String>,
    #[serde(default)]
    pub region_restricted: bool,
    pub restricted_region_name: Option<String>,
    pub is_residential: Option<bool>,
    pub is_datacenter: Option<bool>,
    pub is_broadcast: Option<bool>,
    pub is_mobile: Option<bool>,
    pub company_type: Option<String>,
    pub company_name: Option<String>,
    pub asn: Option<String>,
    pub as_organization: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub rdns: Option<String>,
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_crawler: Option<bool>,
    pub is_abuser: Option<bool>,
    pub abuser_score: Option<String>,
    pub rep_threat: Option<u32>,
    #[serde(default)]
    pub threats: Vec<NetCoffeeThreat>,
    pub claude_ai_ok: Option<bool>,
    pub claude_ai_latency_ms: Option<u64>,
    pub anthropic_ok: Option<bool>,
    pub anthropic_latency_ms: Option<u64>,
    pub claude_service_status: Option<String>,
    pub claude_service_indicator: Option<String>,
    pub dns_leaked: Option<bool>,
    pub dns_status: Option<String>,
    pub dns_exit_ip: Option<String>,
    pub dns_exit_country: Option<String>,
    pub dns_exit_isp: Option<String>,
    pub error: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeProbeResult {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub org: Option<String>,
    pub timezone: Option<String>,
    pub api_ok: bool,
    pub api_status: Option<u16>,
    pub api_latency_ms: Option<u64>,
    pub telemetry_blocked: bool,
    #[serde(default)]
    pub net_coffee: Option<NetCoffeeCheckResult>,
    #[serde(default)]
    pub ip_report: Option<AggregatedIpReport>,
    pub error: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNode {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub server: String,
    pub server_port: u16,
    pub raw_link: String,
    pub outbound_json: Value,
    #[serde(default)]
    pub detour_enabled: bool,
    #[serde(default = "default_detour_host")]
    pub detour_host: String,
    #[serde(default = "default_detour_port")]
    pub detour_port: u16,
    #[serde(default)]
    pub local_socks_enabled: bool,
    #[serde(default)]
    pub local_socks_port: Option<u16>,
    pub last_probe: Option<NodeProbeResult>,
    pub created_at: String,
    /// RFC3339 time of the last exit-affecting edit (protocol / detour / outbound change).
    /// Binding gates require `last_probe.checked_at` to be newer than this (falls back to `created_at`).
    #[serde(default)]
    pub updated_at: Option<String>,
}

fn default_detour_host() -> String {
    "127.0.0.1".to_string()
}

fn default_detour_port() -> u16 {
    7897
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProfile {
    pub id: String,
    pub name: String,
    pub kind: AccountKind,
    pub alias: String,
    pub node_id: Option<String>,
    pub local_port: Option<u16>,
    #[serde(default)]
    pub browser_mode: BrowserMode,
    pub timezone: Option<String>,
    #[serde(default)]
    pub share_skills: bool,
    #[serde(default)]
    pub share_claude_md: bool,
    #[serde(default)]
    pub share_agents: bool,
    pub config_dir: Option<String>,
    pub chrome_profile_dir: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagpieAccountBinding {
    pub id: String,
    /// Canonical lowercase email in Magpie logins.json, or "__held__" for legacy default ~/.claude Held account.
    pub email: String,
    /// Deterministic 16-hex sha256(lowercase(email)) matching Magpie's claude-accounts/<hash>, or "held-default".
    pub dir_hash: String,
    pub label: String,
    pub node_id: Option<String>,
    pub local_port: Option<u16>,
    pub timezone: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagpieSigninSlot {
    pub node_id: String,
    pub local_port: u16,
    #[serde(default)]
    pub browser_mode: BrowserMode,
    pub timezone: String,
    pub chrome_profile_dir: String,
    pub expires_at_unix: i64,
    /// Magpie login dir hashes that already existed when the slot was created; never auto-bound.
    #[serde(default)]
    pub preexisting_login_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundPersistenceSettings {
    /// Keep Isola alive in the menu bar tray (window close / Cmd+Q hides instead of quitting)
    /// so the watchdog, 30s health monitor and traffic collector stay running. Default: true.
    #[serde(default = "default_true")]
    pub keep_app_in_background: bool,
    /// Keep sing-box managed by a macOS LaunchAgent (RunAtLoad + KeepAlive) and running after exit.
    /// When false, the LaunchAgent is removed, the startup gate skips autostart, and quitting stops sing-box.
    #[serde(default = "default_true")]
    pub singbox_autostart: bool,
    /// Keep the out-of-sandbox browser broker LaunchAgent (WatchPaths) installed. Default: true.
    #[serde(default = "default_true")]
    pub browser_broker_enabled: bool,
}

impl Default for BackgroundPersistenceSettings {
    fn default() -> Self {
        Self {
            keep_app_in_background: true,
            singbox_autostart: true,
            browser_broker_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub version: u32,
    pub default_account_id: String,
    #[serde(default)]
    pub auto_start_engine: bool,
    #[serde(default)]
    pub persistence: BackgroundPersistenceSettings,
    pub nodes: Vec<ProxyNode>,
    pub accounts: Vec<AccountProfile>,
    #[serde(default = "default_checker_sites")]
    pub checker_sites: Vec<CustomCheckerSite>,
    #[serde(default)]
    pub magpie_bindings: Vec<MagpieAccountBinding>,
    #[serde(default)]
    pub magpie_auto_guard: bool,
    #[serde(default)]
    pub magpie_signin_slot: Option<MagpieSigninSlot>,
    #[serde(default)]
    pub service_accounts: Vec<ServiceAccount>,
    #[serde(default)]
    pub antigravity: AntigravityRoutingConfig,
    /// Advanced opt-in Docker Hardware Isolation Slots (coexists cleanly with local mode).
    #[serde(default)]
    pub hardware_slots: Vec<HardwareSlot>,
}

impl ProxyNode {
    /// Strip sensitive proxy credentials before returning across Tauri IPC to the WebView.
    pub fn redacted(&self) -> Self {
        Self {
            id: self.id.clone(),
            name: self.name.clone(),
            protocol: self.protocol.clone(),
            server: self.server.clone(),
            server_port: self.server_port,
            raw_link: String::new(),
            outbound_json: Value::Null,
            detour_enabled: self.detour_enabled,
            detour_host: self.detour_host.clone(),
            detour_port: self.detour_port,
            local_socks_enabled: self.local_socks_enabled,
            local_socks_port: self.local_socks_port,
            last_probe: self.last_probe.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

impl AppState {
    pub fn redacted_for_ui(&self) -> Self {
        Self {
            version: self.version,
            default_account_id: self.default_account_id.clone(),
            auto_start_engine: self.auto_start_engine,
            persistence: self.persistence.clone(),
            nodes: self.nodes.iter().map(ProxyNode::redacted).collect(),
            accounts: self.accounts.clone(),
            checker_sites: self.checker_sites.clone(),
            magpie_bindings: self
                .magpie_bindings
                .iter()
                .map(|b| {
                    let mut c = b.clone();
                    c.email = crate::magpie_bridge::mask_email(&b.email);
                    c
                })
                .collect(),
            magpie_auto_guard: self.magpie_auto_guard,
            magpie_signin_slot: self.magpie_signin_slot.clone(),
            service_accounts: self.service_accounts.clone(),
            antigravity: self.antigravity.clone(),
            hardware_slots: self
                .hardware_slots
                .iter()
                .map(|s| {
                    let mut c = s.clone();
                    c.gateway_key = String::new();
                    if let Some(ref em) = s.source_magpie_email {
                        c.source_magpie_email = Some(crate::magpie_bridge::mask_email(em));
                    }
                    c
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagpieSigninSlotStatus {
    pub node_id: String,
    pub node_name: String,
    pub local_port: u16,
    pub port_listening: bool,
    pub browser_mode: BrowserMode,
    pub timezone: String,
    pub remaining_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagpieSigninSessionInfo {
    pub node_id: String,
    pub node_name: String,
    pub local_port: u16,
    pub oauth_url: String,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagpieDiscoveredAccount {
    /// Deterministic key: 16-hex dir hash or "held-default"
    pub dir_hash: String,
    pub email_masked: String,
    pub config_dir: String,
    pub plan: Option<String>,
    pub held: bool,
    pub lapsed: bool,
    pub lapsed_reason: Option<String>,
    pub binding_id: Option<String>,
    pub node_id: Option<String>,
    pub node_name: Option<String>,
    pub exit_ip: Option<String>,
    pub local_port: Option<u16>,
    pub port_listening: bool,
    pub timezone: Option<String>,
    pub magpie_proxy_synced: bool,
    pub magpie_current_proxy: Option<String>,
    pub active_claude_pids: Vec<u32>,
    pub ip_conflict_with: Vec<String>,
    #[serde(default)]
    pub shared_with_other_providers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagpieBridgeStatus {
    pub magpie_installed: bool,
    pub magpie_running: bool,
    pub claude_provider_enabled: bool,
    pub claude_isolated: bool,
    pub claude_code_no_download: bool,
    pub magpie_cached_claude_exists: bool,
    pub sign_in_link_only: bool,
    pub shim_active: bool,
    pub default_is_magpie: bool,
    pub auto_guard_enabled: bool,
    pub active_signin_slot: Option<MagpieSigninSlotStatus>,
    pub accounts: Vec<MagpieDiscoveredAccount>,
    pub drift_items: Vec<String>,
    pub unbound_count: usize,
    pub drift_count: usize,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRuntimeInfo {
    pub account_id: String,
    pub logged_in: bool,
    pub email_masked: Option<String>,
    pub keychain_service: Option<String>,
    pub port_listening: bool,
    pub cli_command: String,
    pub wrapper_installed: bool,
    pub ip_conflict_with: Vec<String>,
    #[serde(default)]
    pub shared_with_other_providers: Vec<String>,
    pub active_claude_pids: Vec<u32>,
    pub active_chrome_pids: Vec<u32>,
    pub mcp_count: usize,
    pub mcp_high_risk_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountRuntimeInfo {
    pub account_id: String,
    pub provider: ServiceProvider,
    pub port_listening: bool,
    pub is_active: bool,
    pub ip_conflict_with: Vec<String>,
    pub shared_with_other_providers: Vec<String>,
    pub active_chrome_pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredAntigravityLogin {
    pub email_masked: String,
    pub email_hash: String,
    #[serde(default)]
    pub sources: Vec<String>,
    pub auth_method: Option<String>,
    pub cli_model: Option<String>,
    pub matched_account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredClashAgProxy {
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub server_port: u16,
    pub dialer_proxy: Option<String>,
    pub matched_hub_node_id: Option<String>,
    pub matched_hub_node_name: Option<String>,
    pub matched_exit_ip: Option<String>,
    pub is_current_clash_selection: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ExistingAntigravityDiscovery {
    pub detected: bool,
    #[serde(default)]
    pub logins: Vec<DiscoveredAntigravityLogin>,
    pub legacy_clash_config_detected: bool,
    pub legacy_clash_current_proxy: Option<String>,
    pub current_matched_hub_node_id: Option<String>,
    pub current_matched_hub_node_name: Option<String>,
    pub current_matched_exit_ip: Option<String>,
    pub current_clash_dialer_proxy: Option<String>,
    #[serde(default)]
    pub clash_proxies: Vec<DiscoveredClashAgProxy>,
    pub unimported_clash_node_count: usize,
    #[serde(default)]
    pub existing_clash_rules: Vec<String>,
    pub switch_script_detected: bool,
    pub needs_adoption: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityClashStatus {
    pub clash_verge_detected: bool,
    pub clash_verge_running: bool,
    pub clash_routing_enabled: bool,
    pub gateway_port: Option<u16>,
    pub gateway_listening: bool,
    pub active_account_id: Option<String>,
    pub active_account_name: Option<String>,
    pub active_node_name: Option<String>,
    pub active_exit_ip: Option<String>,
    pub script_injected: bool,
    pub injected_script_count: usize,
    pub total_script_count: usize,
    pub runtime_effective: bool,
    pub clash_mode: String,
    pub find_process_mode: Option<String>,
    pub tun_enabled: Option<bool>,
    pub mihomo_group_now: Option<String>,
    #[serde(default)]
    pub mihomo_group_all: Vec<String>,
    pub mihomo_api_reachable: bool,
    #[serde(default)]
    pub running_desktop_pids: Vec<u32>,
    #[serde(default)]
    pub running_cli_pids: Vec<u32>,
    pub antigravity_app_installed: bool,
    pub agy_cli_installed: bool,
    #[serde(default)]
    pub discovery: ExistingAntigravityDiscovery,
    pub detail: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellProxyFinding {
    pub file_path: String,
    pub line_number: usize,
    pub var_name: String,
    pub preview: String,
    pub guarded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyInfo {
    pub enabled: bool,
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub conflicts_with_claude: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerFinding {
    pub scope: String,
    pub account_id: Option<String>,
    pub account_name: String,
    pub server_name: String,
    pub transport: String,
    pub target: String,
    pub risk: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityGuardReport {
    pub shell_findings: Vec<ShellProxyFinding>,
    pub system_proxy: SystemProxyInfo,
    pub mcp_findings: Vec<McpServerFinding>,
    pub high_risk_mcp_count: usize,
    pub medium_risk_mcp_count: usize,
    pub unguarded_shell_count: usize,
    pub checked_at: String,
}

fn default_port_health() -> String {
    "healthy".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ClashDetourHealth {
    pub checked: bool,
    pub clash_running: bool,
    pub ok: bool,
    pub mode: Option<String>,
    pub route_chain: Option<String>,
    pub selector_group: Option<String>,
    pub leaf_proxy: Option<String>,
    pub leaf_alive: Option<bool>,
    pub leaf_delay_ms: Option<u64>,
    pub recommended_proxy: Option<String>,
    pub recommended_delay_ms: Option<u64>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortBinding {
    pub account_id: String,
    pub account_name: String,
    pub node_id: String,
    pub node_name: String,
    pub port: u16,
    pub listening: bool,
    #[serde(default = "default_port_health")]
    pub health: String,
    #[serde(default)]
    pub health_detail: Option<String>,
    #[serde(default)]
    pub recent_error_count: u32,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub last_heartbeat_at: Option<i64>,
    #[serde(default)]
    pub consecutive_failures: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ClashRequirementStatus {
    pub needed: bool,
    pub strict_required: bool,
    pub expected_port: u16,
    pub clash_listening: bool,
    pub detected_port: Option<u16>,
    pub clash_app_name: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MiddlewareHealthItem {
    /// Stable identifier: `"clash"` | `"magpie"` | `"docker"`.
    pub id: String,
    pub name: String,
    pub needed: bool,
    pub strict_required: bool,
    pub running: bool,
    pub expected_port: Option<u16>,
    pub detected_port: Option<u16>,
    pub app_name: Option<String>,
    pub can_launch: bool,
    #[serde(default)]
    pub dismissible: bool,
    pub target_tab: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub singbox_installed: bool,
    pub singbox_bundled: bool,
    pub singbox_version: Option<String>,
    pub singbox_path: Option<String>,
    pub config_path: String,
    pub active_ports: Vec<PortBinding>,
    pub fail_closed_verified: bool,
    #[serde(default = "default_true")]
    pub config_in_sync: bool,
    pub last_error: Option<String>,
    #[serde(default)]
    pub auto_reassigned_notes: Vec<String>,
    #[serde(default)]
    pub autostart_installed: bool,
    #[serde(default)]
    pub autostart_loaded: bool,
    #[serde(default)]
    pub autostart_disabled_by_system: bool,
    #[serde(default)]
    pub app_management_granted: bool,
    #[serde(default)]
    pub app_management_needs_restart: bool,
    #[serde(default)]
    pub app_management_state: String,
    #[serde(default)]
    pub app_bundle_path: Option<String>,
    #[serde(default)]
    pub clash_detour: Option<ClashDetourHealth>,
    #[serde(default)]
    pub clash_requirement: Option<ClashRequirementStatus>,
    #[serde(default)]
    pub middleware_statuses: Vec<MiddlewareHealthItem>,
    #[serde(default)]
    pub monitor_last_sweep_at: Option<i64>,
    #[serde(default)]
    pub monitor_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupPermissions {
    pub autostart_installed: bool,
    pub autostart_loaded: bool,
    pub autostart_disabled_by_system: bool,
    pub app_management_granted: bool,
    pub app_management_needs_restart: bool,
    pub app_management_state: String,
    pub app_bundle_path: Option<String>,
    #[serde(default)]
    pub singbox_installed: bool,
    #[serde(default)]
    pub detected_download_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warning,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightItem {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    pub action_id: Option<String>,
    pub action_label: Option<String>,
    pub secondary_action_id: Option<String>,
    pub secondary_action_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyEnvironmentInfo {
    pub detected: bool,
    pub legacy_dir_exists: bool,
    pub legacy_docker_running: bool,
    pub legacy_port: Option<u16>,
    pub legacy_node_count: usize,
    pub legacy_node_names: Vec<String>,
    pub legacy_shim_active: bool,
    pub legacy_autostart_exists: bool,
    pub default_keychain_logged_in: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyImportResult {
    pub imported: Vec<ProxyNode>,
    pub skipped_duplicates: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub items: Vec<PreflightItem>,
    pub all_critical_ready: bool,
    pub legacy_import_available: bool,
    pub legacy_info: LegacyEnvironmentInfo,
    pub magpie_detected: bool,
    pub magpie_base_url: Option<String>,
    pub magpie_running: bool,
    pub hub_dir: String,
    pub detected_local_proxy: Option<String>,
    pub clash_detected: bool,
    pub clash_port: Option<u16>,
    pub local_proxy_apps: Vec<String>,
    pub docker_detected: bool,
    pub docker_app_name: Option<String>,
    pub shadowed_claude_paths: Vec<String>,
    pub claude_cli_version: Option<String>,
    pub detected_browsers: Vec<String>,
    pub has_chromium_browser: bool,
    pub has_adspower: bool,
    pub has_isolated_browser: bool,
    pub claude_cli_installed: bool,
    pub shim_installed: bool,
    pub shell_path_ready: bool,
    pub singbox_ready: bool,
    pub unguarded_shell_count: usize,
    pub legacy_nodes_remaining: usize,
    /// L2 root pf guard live status.
    #[serde(default)]
    pub pf_guard: PfGuardStatus,
    /// L3 Clash Verge REJECT-rule guard status.
    #[serde(default)]
    pub clash_guard: ClashGuardStatus,
    /// Out-of-sandbox browser broker LaunchAgent loaded.
    #[serde(default)]
    pub browser_broker_loaded: bool,
    /// L4 sing-box kernel network sandbox (`sandbox-exec`) active & in sync.
    #[serde(default)]
    pub singbox_sandbox_active: bool,
    #[serde(default)]
    pub singbox_sandbox_detail: String,
    #[serde(default)]
    pub notification_permission: String,
    #[serde(default)]
    pub notification_granted: bool,
}

/// L2 system pf guard (root LaunchDaemon) status, readable without privileges.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PfGuardStatus {
    /// `/Library/LaunchDaemons/<label>.plist` exists.
    pub daemon_installed: bool,
    /// Root guard script exists.
    pub script_installed: bool,
    pub status_file_present: bool,
    /// `ok=1` in the status file.
    pub status_ok: bool,
    pub status_ts: Option<i64>,
    pub status_age_secs: Option<i64>,
    /// Status file age <= PF_GUARD_STATUS_MAX_AGE_SECS.
    pub fresh: bool,
    pub pf_enabled: bool,
    pub anchor_loaded: bool,
    /// Unprivileged canary connect got an immediate RST ("Connection refused").
    pub canary_refused: bool,
    /// fresh && status_ok && canary_refused
    pub active: bool,
    pub detail: String,
}

/// L3 Clash Verge Rev guard status.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ClashGuardStatus {
    pub verge_detected: bool,
    pub verge_dir: Option<String>,
    /// Global `Script.js` contains our marker block with every current guard rule.
    pub injected: bool,
    /// Number of Verge script enhancement files (global + per-profile) carrying the guard block.
    pub injected_script_count: usize,
    pub total_script_count: usize,
    pub runtime_config_found: bool,
    /// Generated runtime `clash-verge.yaml` starts with all of our REJECT rules.
    pub effective: bool,
    /// Non-Verge local proxy client detected (ClashX / Mihomo Party / Surge / Shadowrocket / V2RayU ...): manual rules needed.
    pub other_clash_client: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FullDiagnosticReport {
    pub checks: Vec<DiagnosticCheck>,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingLoginUrl {
    pub account_id: String,
    pub account_name: String,
    pub url: String,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchImportResult {
    pub imported: Vec<ProxyNode>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionFeedback {
    pub ok: bool,
    pub message: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiAccountAuditItem {
    pub account_id: String,
    pub account_name: String,
    pub cli_command: String,
    pub config_dir: String,
    pub keychain_service: String,
    pub local_port: u16,
    pub exit_ip: Option<String>,
    pub country_org: Option<String>,
    pub api_ok: bool,
    pub telemetry_blocked: bool,
    #[serde(default)]
    pub net_coffee: Option<NetCoffeeCheckResult>,
    #[serde(default)]
    pub ip_report: Option<AggregatedIpReport>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiAccountAuditReport {
    pub items: Vec<MultiAccountAuditItem>,
    pub all_ips_unique: bool,
    pub all_config_dirs_unique: bool,
    pub all_keychains_unique: bool,
    pub magpie_isolated: bool,
    pub summary: String,
    pub checked_at: String,
}

// ============================================================================
// Advanced Opt-in Docker Hardware Isolation Slots (Coexisting with Local Mode)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareFingerprint {
    /// Deterministic 32-hex lowercase Linux /etc/machine-id
    pub machine_id: String,
    /// Realistic workstation UTS hostname (never a raw Docker container hash)
    pub hostname: String,
    /// Realistic consumer NIC vendor OUI MAC address (never Docker's 02:42:ac:*)
    pub mac_address: String,
    /// Realistic Linux username for the slot
    pub linux_user: String,
    pub sys_vendor: String,
    pub product_name: String,
    pub board_vendor: String,
    pub board_name: String,
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub product_uuid: String,
    pub product_serial: String,
    #[serde(default = "default_slot_cpus")]
    pub cpus: f64,
    #[serde(default = "default_slot_memory_mb")]
    pub memory_mb: u64,
}

fn default_slot_cpus() -> f64 {
    2.0
}

fn default_slot_memory_mb() -> u64 {
    1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlot {
    pub id: String,
    pub name: String,
    /// Slug for container/network/Magpie provider naming (`cph-slot-<alias>`)
    pub alias: String,
    pub node_id: Option<String>,
    /// Host loopback port (127.0.0.1:13425+) exposing the slot's Magpie gateway to host Magpie
    pub gateway_port: Option<u16>,
    /// Isolated `--internal` Docker subnet 3rd octet (`172.30.<octet>.0/29`)
    #[serde(default = "default_slot_subnet_octet")]
    pub subnet_octet: u8,
    pub timezone: Option<String>,
    #[serde(default)]
    pub browser_mode: BrowserMode,
    pub fingerprint: HardwareFingerprint,
    /// Per-slot `sk-magpie-...` gateway secret (redacted before IPC to WebView)
    #[serde(default)]
    pub gateway_key: String,
    /// Provider ID registered in host Magpie (`cph-slot-<alias>`)
    pub magpie_provider_id: String,
    /// Optional unified Magpie routing group ID (e.g. `cph-hw-claude`)
    #[serde(default)]
    pub magpie_group_id: Option<String>,
    #[serde(default)]
    pub hide_single_provider: bool,
    /// If upgraded from an existing local Magpie binding, keeps its dir_hash for lossless 1-click downgrade
    #[serde(default)]
    pub source_magpie_dir_hash: Option<String>,
    #[serde(default)]
    pub source_magpie_email: Option<String>,
    /// True = active hardware isolation slot; False = downgraded/standby (identity & volume preserved)
    #[serde(default)]
    pub enabled: bool,
    pub created_at: String,
}

fn default_slot_subnet_octet() -> u8 {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlotComponentStatus {
    pub docker_app_installed: bool,
    pub docker_cli_path: Option<String>,
    pub docker_running: bool,
    pub docker_arch: Option<String>,
    pub docker_version: Option<String>,
    pub singbox_linux_ready: bool,
    pub singbox_linux_version: Option<String>,
    pub magpie_linux_ready: bool,
    pub magpie_linux_version: Option<String>,
    pub claude_linux_ready: bool,
    pub claude_linux_version: Option<String>,
    pub egress_image_ready: bool,
    pub slot_image_ready: bool,
    pub all_ready: bool,
    pub download_proxy_hint: Option<String>,
    pub anthropic_proxy_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlotRuntime {
    pub slot_id: String,
    pub enabled: bool,
    pub egress_running: bool,
    pub slot_running: bool,
    pub network_internal_verified: bool,
    pub gateway_listening: bool,
    pub magpie_registered: bool,
    pub magpie_group_joined: bool,
    pub logged_in: bool,
    pub logged_in_email_masked: Option<String>,
    pub node_name: Option<String>,
    pub exit_ip: Option<String>,
    pub ip_conflict_with: Vec<String>,
    pub shared_with_other_providers: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlotSelfTestReport {
    pub slot_id: String,
    pub ok: bool,
    pub direct_egress_blocked: bool,
    pub proxied_exit_ip: Option<String>,
    pub expected_exit_ip: Option<String>,
    pub telemetry_blocked: bool,
    pub machine_id_verified: bool,
    pub hostname_verified: bool,
    pub mac_verified: bool,
    pub dmi_verified: bool,
    pub gateway_healthy: bool,
    pub observed_machine_id: Option<String>,
    pub observed_hostname: Option<String>,
    pub observed_mac: Option<String>,
    pub summary: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlotsOverview {
    pub components: HardwareSlotComponentStatus,
    pub slots: Vec<HardwareSlotRuntime>,
    pub active_count: usize,
    pub total_count: usize,
    pub host_magpie_installed: bool,
    pub host_magpie_running: bool,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlotDownloadProgress {
    pub component: String,
    pub label: String,
    pub route: String,
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bytes_per_sec: u64,
}

#[cfg(test)]
mod tests {
    use super::{AppState, BackgroundPersistenceSettings, ServiceProvider};

    #[test]
    fn persistence_settings_default_to_enabled_for_legacy_state_json() {
        let legacy_json = r#"{
            "version": 1,
            "defaultAccountId": "magpie",
            "autoStartEngine": true,
            "nodes": [],
            "accounts": []
        }"#;
        let parsed: AppState = serde_json::from_str(legacy_json).expect("legacy state parses");
        assert_eq!(parsed.persistence, BackgroundPersistenceSettings::default());
        assert!(parsed.persistence.keep_app_in_background);
        assert!(parsed.persistence.singbox_autostart);
        assert!(parsed.persistence.browser_broker_enabled);

        let partial_json = r#"{
            "version": 1,
            "defaultAccountId": "magpie",
            "autoStartEngine": true,
            "persistence": { "keepAppInBackground": false },
            "nodes": [],
            "accounts": []
        }"#;
        let partial: AppState = serde_json::from_str(partial_json).expect("partial persistence parses");
        assert!(!partial.persistence.keep_app_in_background);
        assert!(partial.persistence.singbox_autostart);
        assert!(partial.persistence.browser_broker_enabled);

        let redacted = partial.redacted_for_ui();
        assert_eq!(redacted.persistence, partial.persistence);
    }

    #[test]
    fn default_web_urls_avoid_blocked_claude_check_on_antigravity_and_local_adspower_daemon() {
        let claude = ServiceProvider::Claude.default_web_urls();
        assert_eq!(
            claude,
            &[
                "https://ip.net.coffee/claude/",
                "https://www.browserscan.net/",
            ]
        );

        let ag = ServiceProvider::Antigravity.default_web_urls();
        assert_eq!(
            ag,
            &[
                "https://ip.net.coffee/ip/",
                "https://www.browserscan.net/",
            ]
        );
        assert!(
            !ag.iter().any(|u| u.contains("/claude")),
            "Antigravity inbounds reject claude.ai/anthropic.com, so it must not open ip.net.coffee/claude/"
        );

        for provider in [
            ServiceProvider::Claude,
            ServiceProvider::Antigravity,
            ServiceProvider::Openai,
        ] {
            let urls = provider.default_web_urls();
            assert!(!urls.is_empty());
            for raw in urls {
                assert!(
                    !raw.contains("start.adspower.net") && !raw.contains("127.0.0.1"),
                    "default URL must not rely on a local AdsPower daemon: {raw}"
                );
                let parsed = url::Url::parse(raw).expect("valid default URL");
                assert_eq!(parsed.scheme(), "https");
                let host = parsed.host_str().expect("URL host");
                assert!(!crate::parser::is_private_or_local_host(host));
            }
        }
    }
}
