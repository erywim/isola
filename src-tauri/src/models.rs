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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub version: u32,
    pub default_account_id: String,
    #[serde(default)]
    pub auto_start_engine: bool,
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
}

impl ProxyNode {
    /// Strip sensitive proxy credentials before returning across Tauri IPC to the WebView.
    pub fn redacted(&self) -> Self {
        let mut cloned = self.clone();
        cloned.raw_link = String::new();
        cloned.outbound_json = Value::Null;
        cloned
    }
}

impl AppState {
    pub fn redacted_for_ui(&self) -> Self {
        let mut cloned = self.clone();
        cloned.nodes = self.nodes.iter().map(ProxyNode::redacted).collect();
        for b in &mut cloned.magpie_bindings {
            b.email = crate::magpie_bridge::mask_email(&b.email);
        }
        cloned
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
    pub active_claude_pids: Vec<u32>,
    pub active_chrome_pids: Vec<u32>,
    pub mcp_count: usize,
    pub mcp_high_risk_count: usize,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortBinding {
    pub account_id: String,
    pub account_name: String,
    pub node_id: String,
    pub node_name: String,
    pub port: u16,
    pub listening: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallLiveStatus {
    pub lulu_app_installed: bool,
    pub little_snitch_installed: bool,
    pub extension_active: bool,
    /// "lulu" | "little_snitch" | null
    pub extension_kind: Option<String>,
    pub lulu_prefs_readable: bool,
    pub lulu_disabled: Option<bool>,
    pub lulu_passive_mode: Option<bool>,
    pub lulu_rules_readable: bool,
    /// Active (non-disabled) `*:* Block` rule for com.anthropic.claude-code in LuLu rules.plist
    pub claude_public_blocked: bool,
    /// Active (non-disabled) `127.0.0.1` Allow rule for com.anthropic.claude-code in LuLu rules.plist
    pub claude_loopback_allowed: bool,
    /// Local proxy ports (e.g. 7897, 7890) explicitly blocked for claude in live LuLu rules.plist
    #[serde(default)]
    pub claude_clash_ports_blocked: Vec<String>,
    /// Whether `/Applications/Claude.app` or `~/Applications/Claude.app` exists on this Mac
    pub claude_desktop_installed: bool,
    /// Whether an active `*:* Block` rule exists for Claude Desktop in live LuLu rules.plist
    pub claude_desktop_blocked: bool,
    /// Whether live LuLu rules.plist contains rules for sing-box
    pub singbox_rules_present: bool,
    /// Whether our managed `lulu-rules.json` file exists
    pub rules_template_generated: bool,
    /// Whether legacy `~/claude-proxy/lulu-rules.json` exists
    pub legacy_rules_file_exists: bool,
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
    pub lulu_installed: bool,
    pub lulu_extension_active: bool,
    pub claude_cli_installed: bool,
    pub shim_installed: bool,
    pub shell_path_ready: bool,
    pub singbox_ready: bool,
    pub lulu_rules_generated: bool,
    pub lulu_rules_active: bool,
    pub lulu_rules_hardened: bool,
    pub unguarded_shell_count: usize,
    pub legacy_nodes_remaining: usize,
    pub firewall: FirewallLiveStatus,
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
