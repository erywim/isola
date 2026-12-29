export type Protocol = "vless" | "vmess" | "http" | "socks";
export type BrowserMode = "isolated_chrome" | "copy_url";
export type AccountKind = "magpie" | "official";
export type ServiceProvider = "claude" | "antigravity" | "openai";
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

export interface MagpieSigninSessionInfo {
  nodeId: string;
  nodeName: string;
  localPort: number;
  oauthUrl: string;
  createdAtUnix: number;
}

export interface ServiceAccount {
  id: string;
  provider: ServiceProvider;
  name: string;
  note: string | null;
  emailMasked?: string | null;
  emailHash?: string | null;
  nodeId: string | null;
  localPort: number | null;
  timezone: string | null;
  chromeProfileDir: string | null;
  createdAt: string;
}

export interface DiscoveredAntigravityLogin {
  emailMasked: string;
  emailHash: string;
  sources: string[];
  authMethod: string | null;
  cliModel: string | null;
  matchedAccountId: string | null;
}

export interface DiscoveredClashAgProxy {
  name: string;
  protocol: string;
  server: string;
  serverPort: number;
  dialerProxy: string | null;
  matchedHubNodeId: string | null;
  matchedHubNodeName: string | null;
  matchedExitIp: string | null;
  isCurrentClashSelection: boolean;
}

export interface ExistingAntigravityDiscovery {
  detected: boolean;
  logins: DiscoveredAntigravityLogin[];
  legacyClashConfigDetected: boolean;
  legacyClashCurrentProxy: string | null;
  currentMatchedHubNodeId: string | null;
  currentMatchedHubNodeName: string | null;
  currentMatchedExitIp: string | null;
  currentClashDialerProxy: string | null;
  clashProxies: DiscoveredClashAgProxy[];
  unimportedClashNodeCount: number;
  existingClashRules: string[];
  switchScriptDetected: boolean;
  needsAdoption: boolean;
  summary: string;
}

export interface AntigravityRoutingConfig {
  activeAccountId: string | null;
  gatewayPort: number | null;
  clashRoutingEnabled: boolean;
  extraProcessNames: string[];
}

export interface ServiceAccountRuntimeInfo {
  accountId: string;
  provider: ServiceProvider;
  portListening: boolean;
  isActive: boolean;
  ipConflictWith: string[];
  sharedWithOtherProviders: string[];
  activeChromePids: number[];
}

export interface AntigravityClashStatus {
  clashVergeDetected: boolean;
  clashVergeRunning: boolean;
  clashRoutingEnabled: boolean;
  gatewayPort: number | null;
  gatewayListening: boolean;
  activeAccountId: string | null;
  activeAccountName: string | null;
  activeNodeName: string | null;
  activeExitIp: string | null;
  scriptInjected: boolean;
  injectedScriptCount: number;
  totalScriptCount: number;
  runtimeEffective: boolean;
  clashMode: string;
  findProcessMode: string | null;
  tunEnabled: boolean | null;
  mihomoGroupNow: string | null;
  mihomoGroupAll: string[];
  mihomoApiReachable: boolean;
  runningDesktopPids: number[];
  runningCliPids: number[];
  antigravityAppInstalled: boolean;
  agyCliInstalled: boolean;
  discovery?: ExistingAntigravityDiscovery;
  detail: string;
  checkedAt: string;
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
  sharedWithOtherProviders?: string[];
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

export interface BackgroundPersistenceSettings {
  keepAppInBackground: boolean;
  singboxAutostart: boolean;
  browserBrokerEnabled: boolean;
}

export interface RunningPeerInfo {
  pid: number;
  bundlePath: string | null;
  version: string | null;
}

export interface AppInstallContext {
  currentVersion: string;
  currentBundlePath: string | null;
  targetInstallPath: string;
  runningInBundle: boolean;
  runningFromTarget: boolean;
  runningFromTransientLocation: boolean;
  targetExists: boolean;
  targetVersion: string | null;
  otherRunningInstances: RunningPeerInfo[];
  shouldPromptInstall: boolean;
  hostArch: string;
}

export interface AppUpdateCheckResult {
  currentVersion: string;
  latestVersion: string | null;
  latestTag: string | null;
  hasUpdate: boolean;
  releaseUrl: string | null;
  releaseNotes: string | null;
  publishedAt: string | null;
  assetName: string;
  downloadUrl: string | null;
  sha256Url: string | null;
  routeUsed: string | null;
  proxyUsed?: string | null;
  message: string;
}

export interface AppUpdateProgressEvent {
  phase: "check" | "download";
  stage: "direct" | "detecting_proxy" | "proxy" | "no_proxy" | string;
  message: string;
}

export interface AppState {
  version: number;
  defaultAccountId: string;
  autoStartEngine: boolean;
  persistence?: BackgroundPersistenceSettings;
  nodes: ProxyNode[];
  accounts: AccountProfile[];
  checkerSites: CustomCheckerSite[];
  magpieBindings?: MagpieAccountBinding[];
  magpieAutoGuard?: boolean;
  magpieSigninSlot?: MagpieSigninSlot | null;
  serviceAccounts?: ServiceAccount[];
  antigravity?: AntigravityRoutingConfig;
  hardwareSlots?: HardwareSlot[];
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
  sharedWithOtherProviders?: string[];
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

export interface ClashDetourHealth {
  checked: boolean;
  clashRunning: boolean;
  ok: boolean;
  mode: string | null;
  routeChain: string | null;
  selectorGroup: string | null;
  leafProxy: string | null;
  leafAlive: boolean | null;
  leafDelayMs: number | null;
  recommendedProxy: string | null;
  recommendedDelayMs: number | null;
  detail: string | null;
}

export interface PortBinding {
  accountId: string;
  accountName: string;
  nodeId: string;
  nodeName: string;
  port: number;
  listening: boolean;
  health?: "healthy" | "checking" | "standby" | "degraded" | "unhealthy" | string;
  healthDetail?: string | null;
  recentErrorCount?: number;
  latencyMs?: number | null;
  lastHeartbeatAt?: number | null;
  consecutiveFailures?: number;
}

export interface ClashRequirementStatus {
  needed: boolean;
  strictRequired: boolean;
  expectedPort: number;
  clashListening: boolean;
  detectedPort: number | null;
  clashAppName: string | null;
  reasons: string[];
  summary: string;
}

export interface MiddlewareHealthItem {
  id: "clash" | "magpie" | "docker" | string;
  name: string;
  needed: boolean;
  strictRequired: boolean;
  running: boolean;
  expectedPort: number | null;
  detectedPort: number | null;
  appName: string | null;
  canLaunch: boolean;
  dismissible?: boolean;
  targetTab: string;
  summary: string;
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
  appManagementGranted: boolean;
  appManagementNeedsRestart: boolean;
  appManagementState: "granted" | "denied" | "unknown" | string;
  appBundlePath: string | null;
  clashDetour?: ClashDetourHealth | null;
  clashRequirement?: ClashRequirementStatus | null;
  middlewareStatuses?: MiddlewareHealthItem[];
  monitorLastSweepAt?: number | null;
  monitorIntervalSecs?: number;
  lastError: string | null;
  autoReassignedNotes: string[];
}

export interface StartupPermissions {
  autostartInstalled: boolean;
  autostartLoaded: boolean;
  autostartDisabledBySystem: boolean;
  appManagementGranted: boolean;
  appManagementNeedsRestart: boolean;
  appManagementState: "granted" | "denied" | "unknown" | string;
  appBundlePath: string | null;
  singboxInstalled: boolean;
  detectedDownloadProxy?: string | null;
}

export interface GuardHealth {
  pfOk: boolean;
  pfDetail: string;
  clashOk: boolean | null;
  clashDetail: string | null;
  warnings: string[];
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

export interface PfGuardStatus {
  daemonInstalled: boolean;
  scriptInstalled: boolean;
  statusFilePresent: boolean;
  statusOk: boolean;
  statusTs: number | null;
  statusAgeSecs: number | null;
  fresh: boolean;
  pfEnabled: boolean;
  anchorLoaded: boolean;
  canaryRefused: boolean;
  active: boolean;
  detail: string;
}

export interface ClashGuardStatus {
  vergeDetected: boolean;
  vergeDir: string | null;
  injected: boolean;
  injectedScriptCount: number;
  totalScriptCount: number;
  runtimeConfigFound: boolean;
  effective: boolean;
  otherClashClient: string | null;
  detail: string;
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
  claudeCliInstalled: boolean;
  shimInstalled: boolean;
  shellPathReady: boolean;
  singboxReady: boolean;
  unguardedShellCount: number;
  legacyNodesRemaining: number;
  pfGuard: PfGuardStatus;
  clashGuard: ClashGuardStatus;
  browserBrokerLoaded: boolean;
  singboxSandboxActive: boolean;
  singboxSandboxDetail: string;
  notificationPermission?: string;
  notificationGranted?: boolean;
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

export interface ExportedNodeItem {
  id: string;
  name: string;
  protocol: Protocol;
  link: string;
}

export interface ExportNodesResult {
  items: ExportedNodeItem[];
  combinedText: string;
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

export type HardwareSlotComponentKey =
  | "docker"
  | "start_docker"
  | "singbox_linux"
  | "magpie_linux"
  | "claude_linux"
  | "images"
  | "all";

export type DownloadNetworkMode = "auto" | "direct" | "proxy";

export interface HardwareSlotDownloadProgress {
  component: string;
  label: string;
  route: string;
  stage: "probing" | "downloading" | "verifying" | "building" | "done" | string;
  downloadedBytes: number;
  totalBytes: number | null;
  speedBytesPerSec: number;
}

export interface HardwareFingerprint {
  machineId: string;
  hostname: string;
  macAddress: string;
  linuxUser: string;
  sysVendor: string;
  productName: string;
  boardVendor: string;
  boardName: string;
  biosVendor: string;
  biosVersion: string;
  biosDate: string;
  productUuid: string;
  productSerial: string;
  cpus: number;
  memoryMb: number;
}

export interface HardwareSlot {
  id: string;
  name: string;
  alias: string;
  nodeId: string | null;
  gatewayPort: number | null;
  subnetOctet: number;
  timezone: string | null;
  browserMode: BrowserMode;
  fingerprint: HardwareFingerprint;
  gatewayKey?: string;
  magpieProviderId: string;
  magpieGroupId: string | null;
  hideSingleProvider: boolean;
  sourceMagpieDirHash: string | null;
  sourceMagpieEmail: string | null;
  enabled: boolean;
  createdAt: string;
}

export interface HardwareSlotComponentStatus {
  dockerAppInstalled: boolean;
  dockerCliPath: string | null;
  dockerRunning: boolean;
  dockerArch: string | null;
  dockerVersion: string | null;
  singboxLinuxReady: boolean;
  singboxLinuxVersion: string | null;
  magpieLinuxReady: boolean;
  magpieLinuxVersion: string | null;
  claudeLinuxReady: boolean;
  claudeLinuxVersion: string | null;
  egressImageReady: boolean;
  slotImageReady: boolean;
  allReady: boolean;
  downloadProxyHint: string | null;
  anthropicProxyReady: boolean;
}

export interface HardwareSlotRuntime {
  slotId: string;
  enabled: boolean;
  egressRunning: boolean;
  slotRunning: boolean;
  networkInternalVerified: boolean;
  gatewayListening: boolean;
  magpieRegistered: boolean;
  magpieGroupJoined: boolean;
  loggedIn: boolean;
  loggedInEmailMasked: string | null;
  nodeName: string | null;
  exitIp: string | null;
  ipConflictWith: string[];
  sharedWithOtherProviders: string[];
  detail: string;
}

export interface HardwareSlotSelfTestReport {
  slotId: string;
  ok: boolean;
  directEgressBlocked: boolean;
  proxiedExitIp: string | null;
  expectedExitIp: string | null;
  telemetryBlocked: boolean;
  machineIdVerified: boolean;
  hostnameVerified: boolean;
  macVerified: boolean;
  dmiVerified: boolean;
  gatewayHealthy: boolean;
  observedMachineId: string | null;
  observedHostname: string | null;
  observedMac: string | null;
  summary: string;
  checkedAt: string;
}

export interface HardwareSlotSigninSessionInfo {
  slotId: string;
  slotName: string;
  nodeName: string;
  oauthUrl: string;
  createdAtUnix: number;
}

export interface HardwareSlotsOverview {
  components: HardwareSlotComponentStatus;
  slots: HardwareSlotRuntime[];
  activeCount: number;
  totalCount: number;
  hostMagpieInstalled: boolean;
  hostMagpieRunning: boolean;
  checkedAt: string;
}

export interface TrafficCounters {
  uploadBytes: number;
  downloadBytes: number;
}

export interface DailyTrafficPoint {
  date: string;
  uploadBytes: number;
  downloadBytes: number;
}

export interface LiveTrafficRate {
  uploadBps: number;
  downloadBps: number;
  activeConnections: number;
}

export interface IpTrafficEntry {
  ip: string;
  country: string | null;
  city: string | null;
  total: TrafficCounters;
  today: TrafficCounters;
  todayDate: string;
  daily?: Record<string, TrafficCounters>;
  lastSeenAt: number;
}

export interface NodeTrafficView {
  nodeId: string;
  nodeName: string;
  total: TrafficCounters;
  today: TrafficCounters;
  live: LiveTrafficRate;
  hardwareSlotTotal: TrafficCounters;
  hardwareSlotToday: TrafficCounters;
  daily: DailyTrafficPoint[];
  byIp: IpTrafficEntry[];
  lastActiveAt: number;
}

export interface IpTrafficView {
  ip: string;
  country: string | null;
  city: string | null;
  nodeNames: string[];
  total: TrafficCounters;
  today: TrafficCounters;
  live: LiveTrafficRate;
  daily: DailyTrafficPoint[];
  lastSeenAt: number;
}

export interface TrafficSnapshot {
  todayDate: string;
  collectorConnected: boolean;
  activeSlotCollectors: number;
  grandTotal: TrafficCounters;
  grandToday: TrafficCounters;
  grandLive: LiveTrafficRate;
  daily: DailyTrafficPoint[];
  nodes: Record<string, NodeTrafficView>;
  ips: IpTrafficView[];
}
