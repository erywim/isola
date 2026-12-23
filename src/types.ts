export type Protocol = "vless" | "vmess" | "http" | "socks";
export type BrowserMode = "isolated_chrome" | "copy_url";
export type AccountKind = "magpie" | "official";
export type CheckStatus = "ok" | "warning" | "missing";

export interface CustomCheckerSite {
  id: string;
  name: string;
  url: string;
  builtin: boolean;
  requiresHumanVerification: boolean;
  enabled: boolean;
  description: string;
}

export interface IpProviderResult {
  providerId: string;
  providerName: string;
  siteUrl: string;
  status: "ok" | "error" | "human_verify_required" | string;
  latencyMs: number | null;
  trustScore: number | null;
  trustLabel: string | null;
  rawRiskScore: number | null;
  isResidential: boolean | null;
  isDatacenter: boolean | null;
  isMobile: boolean | null;
  isVpn: boolean | null;
  isProxy: boolean | null;
  isTor: boolean | null;
  isCrawler: boolean | null;
  isAbuser: boolean | null;
  ipTypeLabel: string | null;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  timezone: string | null;
  asn: string | null;
  org: string | null;
  notes: string[];
  error: string | null;
}

export interface DnsLeakSourceResult {
  sourceId: string;
  sourceName: string;
  status: "safe" | "leaked" | "encrypted" | "unavailable" | string;
  leaked: boolean | null;
  resolverIps: string[];
  sampleIp: string | null;
  sampleCountry: string | null;
  sampleIsp: string | null;
  detail: string | null;
}

export interface AggregatedIpReport {
  targetIp: string | null;
  verdict: "safe" | "caution" | "high_risk" | "restricted" | "unknown" | string;
  verdictLabel: string;
  verdictSummary: string;
  compositeScore: number | null;
  respondingProviders: number;
  totalAutoProviders: number;
  regionRestricted: boolean;
  restrictedRegionName: string | null;
  ipTypeConsensus: "residential" | "datacenter" | "mixed" | "unknown" | string;
  hasDisagreement: boolean;
  disagreements: string[];
  riskFlags: string[];
  anyDnsLeaked: boolean;
  dnsSources: DnsLeakSourceResult[];
  providers: IpProviderResult[];
  checkedAt: string;
}

export interface NetCoffeeThreat {
  label: string;
  severity: string;
}

export interface NetCoffeeCheckResult {
  ok: boolean;
  checkedIp: string | null;
  claudeTraceIp: string | null;
  claudeTraceLoc: string | null;
  isIpv6: boolean;
  ipMismatch: boolean;
  trustScore: number | null;
  trustLabel: string | null;
  regionRestricted: boolean;
  restrictedRegionName: string | null;
  isResidential: boolean | null;
  isDatacenter: boolean | null;
  isBroadcast: boolean | null;
  isMobile: boolean | null;
  companyType: string | null;
  companyName: string | null;
  asn: string | null;
  asOrganization: string | null;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  timezone: string | null;
  rdns: string | null;
  isVpn: boolean | null;
  isProxy: boolean | null;
  isTor: boolean | null;
  isCrawler: boolean | null;
  isAbuser: boolean | null;
  abuserScore: string | null;
  repThreat: number | null;
  threats: NetCoffeeThreat[];
  claudeAiOk: boolean | null;
  claudeAiLatencyMs: number | null;
  anthropicOk: boolean | null;
  anthropicLatencyMs: number | null;
  claudeServiceStatus: string | null;
  claudeServiceIndicator: string | null;
  dnsLeaked: boolean | null;
  dnsStatus: string | null;
  dnsExitIp: string | null;
  dnsExitCountry: string | null;
  dnsExitIsp: string | null;
  error: string | null;
  checkedAt: string;
}

export interface NodeProbeResult {
  ok: boolean;
  exitIp: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  org: string | null;
  timezone: string | null;
  apiOk: boolean;
  apiStatus: number | null;
  apiLatencyMs: number | null;
  telemetryBlocked: boolean;
  netCoffee?: NetCoffeeCheckResult | null;
  ipReport?: AggregatedIpReport | null;
  error: string | null;
  checkedAt: string;
}

export interface ProxyNode {
  id: string;
  name: string;
  protocol: Protocol;
  server: string;
  serverPort: number;
  rawLink: string;
  outboundJson: Record<string, unknown>;
  detourEnabled: boolean;
  detourHost: string;
  detourPort: number;
  localSocksEnabled: boolean;
  localSocksPort: number | null;
  lastProbe: NodeProbeResult | null;
  createdAt: string;
}

export interface AccountProfile {
  id: string;
  name: string;
  kind: AccountKind;
  alias: string;
  nodeId: string | null;
  localPort: number | null;
  browserMode: BrowserMode;
  timezone: string | null;
  shareSkills: boolean;
  shareClaudeMd: boolean;
  shareAgents: boolean;
  configDir: string | null;
  chromeProfileDir: string | null;
  createdAt: string;
}

export interface MagpieAccountBinding {
  id: string;
  email: string;
  dirHash: string;
  label: string;
  nodeId: string | null;
  localPort: number | null;
  timezone: string | null;
  createdAt: string;
}

export interface MagpieSigninSlot {
  nodeId: string;
  localPort: number;
  browserMode: BrowserMode;
  timezone: string;
  chromeProfileDir: string;
  expiresAtUnix: number;
}

export interface MagpieSigninSlotStatus {
  nodeId: string;
  nodeName: string;
  localPort: number;
  portListening: boolean;
  browserMode: BrowserMode;
  timezone: string;
  remainingSecs: number;
}

export interface MagpieDiscoveredAccount {
  dirHash: string;
  emailMasked: string;
  configDir: string;
  plan: string | null;
  held: boolean;
  lapsed: boolean;
  lapsedReason: string | null;
  bindingId: string | null;
  nodeId: string | null;
  nodeName: string | null;
  exitIp: string | null;
  localPort: number | null;
  portListening: boolean;
  timezone: string | null;
  magpieProxySynced: boolean;
  magpieCurrentProxy: string | null;
  activeClaudePids: number[];
  ipConflictWith: string[];
}

export interface MagpieBridgeStatus {
  magpieInstalled: boolean;
  magpieRunning: boolean;
  claudeProviderEnabled: boolean;
  claudeIsolated: boolean;
  claudeCodeNoDownload: boolean;
  magpieCachedClaudeExists: boolean;
  signInLinkOnly: boolean;
  shimActive: boolean;
  defaultIsMagpie: boolean;
  autoGuardEnabled: boolean;
  activeSigninSlot: MagpieSigninSlotStatus | null;
  accounts: MagpieDiscoveredAccount[];
  driftItems: string[];
  unboundCount: number;
  driftCount: number;
  checkedAt: string;
}

export interface AppState {
  version: number;
  defaultAccountId: string;
  autoStartEngine: boolean;
  nodes: ProxyNode[];
  accounts: AccountProfile[];
  checkerSites: CustomCheckerSite[];
  magpieBindings?: MagpieAccountBinding[];
  magpieAutoGuard?: boolean;
  magpieSigninSlot?: MagpieSigninSlot | null;
}

export interface AccountRuntimeInfo {
  accountId: string;
  loggedIn: boolean;
  emailMasked: string | null;
  keychainService: string | null;
  portListening: boolean;
  cliCommand: string;
  wrapperInstalled: boolean;
  ipConflictWith: string[];
  activeClaudePids: number[];
  activeChromePids: number[];
  mcpCount: number;
  mcpHighRiskCount: number;
}

export interface ShellProxyFinding {
  filePath: string;
  lineNumber: number;
  varName: string;
  preview: string;
  guarded: boolean;
}

export interface SystemProxyInfo {
  enabled: boolean;
  httpProxy: string | null;
  httpsProxy: string | null;
  socksProxy: string | null;
  conflictsWithClaude: boolean;
}

export interface McpServerFinding {
  scope: string;
  accountId: string | null;
  accountName: string;
  serverName: string;
  transport: string;
  target: string;
  risk: "high" | "medium" | "low";
  reason: string;
}

export interface SecurityGuardReport {
  shellFindings: ShellProxyFinding[];
  systemProxy: SystemProxyInfo;
  mcpFindings: McpServerFinding[];
  highRiskMcpCount: number;
  mediumRiskMcpCount: number;
  unguardedShellCount: number;
  checkedAt: string;
}

export interface PortBinding {
  accountId: string;
  accountName: string;
  nodeId: string;
  nodeName: string;
  port: number;
  listening: boolean;
}

export interface EngineStatus {
  running: boolean;
  pid: number | null;
  singboxInstalled: boolean;
  singboxBundled: boolean;
  singboxVersion: string | null;
  singboxPath: string | null;
  configPath: string;
  activePorts: PortBinding[];
  failClosedVerified: boolean;
  configInSync: boolean;
  autostartInstalled: boolean;
  autostartLoaded: boolean;
  autostartDisabledBySystem: boolean;
  lastError: string | null;
  autoReassignedNotes: string[];
}

export interface PreflightItem {
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
  actionId: string | null;
  actionLabel: string | null;
  secondaryActionId: string | null;
  secondaryActionLabel: string | null;
}

export interface LegacyEnvironmentInfo {
  detected: boolean;
  legacyDirExists: boolean;
  legacyDockerRunning: boolean;
  legacyPort: number | null;
  legacyNodeCount: number;
  legacyNodeNames: string[];
  legacyShimActive: boolean;
  legacyAutostartExists: boolean;
  defaultKeychainLoggedIn: boolean;
}

export interface LegacyImportResult {
  imported: ProxyNode[];
  skippedDuplicates: number;
}

export interface FirewallLiveStatus {
  luluAppInstalled: boolean;
  littleSnitchInstalled: boolean;
  extensionActive: boolean;
  extensionKind: "lulu" | "little_snitch" | string | null;
  luluPrefsReadable: boolean;
  luluDisabled: boolean | null;
  luluPassiveMode: boolean | null;
  luluRulesReadable: boolean;
  claudePublicBlocked: boolean;
  claudeLoopbackAllowed: boolean;
  claudeClashPortsBlocked: string[];
  claudeDesktopInstalled: boolean;
  claudeDesktopBlocked: boolean;
  singboxRulesPresent: boolean;
  rulesTemplateGenerated: boolean;
  legacyRulesFileExists: boolean;
}

export interface PreflightReport {
  items: PreflightItem[];
  allCriticalReady: boolean;
  legacyImportAvailable: boolean;
  legacyInfo: LegacyEnvironmentInfo;
  magpieDetected: boolean;
  magpieBaseUrl: string | null;
  magpieRunning: boolean;
  hubDir: string;
  detectedLocalProxy: string | null;
  clashDetected: boolean;
  clashPort: number | null;
  localProxyApps: string[];
  dockerDetected: boolean;
  dockerAppName: string | null;
  shadowedClaudePaths: string[];
  claudeCliVersion: string | null;
  detectedBrowsers: string[];
  hasChromiumBrowser: boolean;
  hasAdspower: boolean;
  hasIsolatedBrowser: boolean;
  luluInstalled: boolean;
  luluExtensionActive: boolean;
  claudeCliInstalled: boolean;
  shimInstalled: boolean;
  shellPathReady: boolean;
  singboxReady: boolean;
  luluRulesGenerated: boolean;
  luluRulesActive: boolean;
  luluRulesHardened: boolean;
  unguardedShellCount: number;
  legacyNodesRemaining: number;
  firewall: FirewallLiveStatus;
}

export interface DiagnosticCheck {
  name: string;
  status: CheckStatus;
  detail: string;
}

export interface FullDiagnosticReport {
  checks: DiagnosticCheck[];
  passed: number;
  warned: number;
  failed: number;
  checkedAt: string;
}

export interface PendingLoginUrl {
  accountId: string;
  accountName: string;
  url: string;
  capturedAt: string;
}

export interface BatchImportResult {
  imported: ProxyNode[];
  errors: string[];
}

export interface ActionFeedback {
  ok: boolean;
  message: string;
  detail: string | null;
}

export interface MultiAccountAuditItem {
  accountId: string;
  accountName: string;
  cliCommand: string;
  configDir: string;
  keychainService: string;
  localPort: number;
  exitIp: string | null;
  countryOrg: string | null;
  apiOk: boolean;
  telemetryBlocked: boolean;
  netCoffee?: NetCoffeeCheckResult | null;
  ipReport?: AggregatedIpReport | null;
  error: string | null;
}

export interface MultiAccountAuditReport {
  items: MultiAccountAuditItem[];
  allIpsUnique: boolean;
  allConfigDirsUnique: boolean;
  allKeychainsUnique: boolean;
  magpieIsolated: boolean;
  summary: string;
  checkedAt: string;
}
