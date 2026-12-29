import { invoke } from "@tauri-apps/api/core";
import type {
  AccountRuntimeInfo,
  ActionFeedback,
  AntigravityClashStatus,
  AppInstallContext,
  AppState,
  AppUpdateCheckResult,
  BatchImportResult,
  BrowserMode,
  DownloadNetworkMode,
  EngineStatus,
  ExportNodesResult,
  FullDiagnosticReport,
  GuardHealth,
  HardwareSlotComponentKey,
  HardwareSlotSelfTestReport,
  HardwareSlotSigninSessionInfo,
  HardwareSlotsOverview,
  LegacyImportResult,
  MagpieBridgeStatus,
  MagpieSigninSessionInfo,
  MultiAccountAuditReport,
  NodeProbeResult,
  PendingLoginUrl,
  PreflightReport,
  SecurityGuardReport,
  ServiceAccountRuntimeInfo,
  ServiceProvider,
  StartupPermissions,
  TrafficSnapshot,
} from "./types";

const inFlight = new Map<string, Promise<unknown>>();

function dedupInFlight<T>(key: string, run: () => Promise<T>): Promise<T> {
  const existing = inFlight.get(key);
  if (existing) return existing as Promise<T>;
  const promise = run().finally(() => {
    if (inFlight.get(key) === promise) {
      inFlight.delete(key);
    }
  });
  inFlight.set(key, promise);
  return promise;
}

export interface NotificationClickTarget {
  nonce: number;
  tab: "preflight" | "claude" | "antigravity" | "nodes" | "diagnostics" | string;
  targetId: string;
  kind: "clash_detour" | "clash_switched" | "node_unhealthy" | "node_recovered" | "generic" | string;
  nodeId?: string | null;
  port?: number | null;
  clashLeaf?: string | null;
  recommendedProxy?: string | null;
}

export interface ClashAutoSwitchEvent {
  group: string;
  oldLeaf: string;
  newProxy: string;
  recoveredCount: number;
  nodeId: string;
  port: number;
  label: string;
  latencyMs?: number | null;
}

export const api = {
  getState: () => dedupInFlight("get_state", () => invoke<AppState>("get_state")),
  getStartupPermissions: () =>
    dedupInFlight("get_startup_permissions", () =>
      invoke<StartupPermissions>("get_startup_permissions")
    ),
  revealMainWindow: () => invoke<void>("reveal_main_window"),
  takePendingNotificationTarget: () =>
    invoke<NotificationClickTarget | null>("take_pending_notification_target"),
  getPreflight: () =>
    dedupInFlight("get_preflight", () => invoke<PreflightReport>("get_preflight")),
  getEngineStatus: () =>
    dedupInFlight("get_engine_status", () => invoke<EngineStatus>("get_engine_status")),
  getGuardHealth: () =>
    dedupInFlight("get_guard_health", () => invoke<GuardHealth>("get_guard_health")),
  getTrafficSnapshot: () =>
    dedupInFlight("get_traffic_snapshot", () =>
      invoke<TrafficSnapshot>("get_traffic_snapshot")
    ),
  resetTrafficStats: (
    scope: "all" | "today" | "node" | "ip",
    target?: string | null
  ) =>
    invoke<TrafficSnapshot>("reset_traffic_stats", {
      scope,
      target: target ?? null,
    }),
  triggerLiveHealthSweep: () =>
    invoke<EngineStatus>("trigger_live_health_sweep"),
  startOrReloadEngine: () => invoke<EngineStatus>("start_or_reload_engine"),
  stopEngine: () => invoke<EngineStatus>("stop_engine"),
  getLogs: (maxLines = 200) =>
    dedupInFlight(`get_logs:${maxLines}`, () => invoke<string[]>("get_logs", { maxLines })),

  importNodesBatch: (
    rawText: string,
    options?: {
      defaultDetourForProxy?: boolean;
      detourHost?: string;
      detourPort?: number;
      enableLocalSocks?: boolean;
    }
  ) =>
    invoke<BatchImportResult>("import_nodes_batch", {
      rawText,
      options: options ?? null,
    }),
  exportNodeLinks: (nodeIds?: string[] | null) =>
    invoke<ExportNodesResult>("export_node_links", {
      nodeIds: nodeIds && nodeIds.length > 0 ? nodeIds : null,
    }),
  addResidentialNode: (input: {
    name?: string | null;
    protocol: "http" | "socks";
    server: string;
    serverPort: number;
    username?: string | null;
    password?: string | null;
    useTls?: boolean;
    detourEnabled: boolean;
    detourHost: string;
    detourPort: number;
    localSocksEnabled: boolean;
    localSocksPort?: number | null;
  }) => invoke<AppState>("add_residential_node", { input }),
  toggleNodeLocalSocks: (
    nodeId: string,
    enabled: boolean,
    customPort?: number | null
  ) =>
    invoke<AppState>("toggle_node_local_socks", {
      nodeId,
      enabled,
      customPort: customPort ?? null,
    }),
  testNodeLocalSocks: (nodeId: string) =>
    invoke<ActionFeedback>("test_node_local_socks", { nodeId }),
  switchClashDetourNode: (preferredProxy?: string | null) =>
    invoke<ActionFeedback>("switch_clash_detour_node", {
      preferredProxy: preferredProxy ?? null,
    }),
  importLegacyNodes: () => invoke<LegacyImportResult>("import_legacy_nodes"),
  updateNode: (input: {
    id: string;
    name: string;
    protocol?: "http" | "socks";
    detourEnabled: boolean;
    detourHost: string;
    detourPort: number;
    localSocksEnabled?: boolean;
    localSocksPort?: number | null;
  }) => invoke<AppState>("update_node", { input }),
  deleteNode: (nodeId: string) => invoke<AppState>("delete_node", { nodeId }),
  probeNode: (nodeId: string) => invoke<NodeProbeResult>("probe_node", { nodeId }),
  openNodeCheckerBrowsers: (nodeId: string, urls?: string[]) =>
    invoke<ActionFeedback>("open_node_checker_browsers", {
      nodeId,
      urls: urls && urls.length > 0 ? urls : null,
    }),
  addCheckerSite: (name: string, url: string, requiresHumanVerification: boolean) =>
    invoke<AppState>("add_checker_site", {
      name,
      url,
      requiresHumanVerification,
    }),
  toggleCheckerSite: (siteId: string, enabled: boolean) =>
    invoke<AppState>("toggle_checker_site", { siteId, enabled }),
  deleteCheckerSite: (siteId: string) =>
    invoke<AppState>("delete_checker_site", { siteId }),
  embedOpenCheckerView: (
    nodeId: string,
    url: string,
    x: number,
    y: number,
    width: number,
    height: number
  ) =>
    invoke<{
      ok: boolean;
      port: number;
      timezone: string;
      url: string;
      cached: boolean;
    }>("embed_open_checker_view", { nodeId, url, x, y, width, height }),
  embedResizeCheckerView: (x: number, y: number, width: number, height: number) =>
    invoke<void>("embed_resize_checker_view", { x, y, width, height }),
  embedHideCheckerView: () => invoke<void>("embed_hide_checker_view"),
  embedReloadCheckerView: () => invoke<void>("embed_reload_checker_view"),
  embedCloseAllCheckers: () => invoke<void>("embed_close_all_checkers"),

  createAccount: (input: {
    name: string;
    alias: string;
    nodeId: string | null;
    browserMode: BrowserMode;
    timezone: string | null;
    shareSkills: boolean;
    shareClaudeMd: boolean;
    shareAgents: boolean;
  }) => invoke<AppState>("create_account", { input }),
  updateAccount: (input: {
    id: string;
    name: string;
    nodeId: string | null;
    browserMode: BrowserMode;
    timezone: string | null;
    shareSkills: boolean;
    shareClaudeMd: boolean;
    shareAgents: boolean;
    terminateRunningOnNodeChange?: boolean;
  }) => invoke<AppState>("update_account", { input }),
  deleteAccount: (accountId: string) =>
    invoke<AppState>("delete_account", { accountId }),
  setDefaultAccount: (accountId: string) =>
    invoke<AppState>("set_default_account", { accountId }),
  getAccountsRuntime: () =>
    dedupInFlight("get_accounts_runtime", () =>
      invoke<AccountRuntimeInfo[]>("get_accounts_runtime")
    ),

  launchAccountTerminal: (accountId: string, forLogin: boolean) =>
    invoke<ActionFeedback>("launch_account_terminal", { accountId, forLogin }),
  launchAccountBrowser: (accountId: string) =>
    invoke<ActionFeedback>("launch_account_browser", { accountId }),
  getPendingLoginUrl: () =>
    dedupInFlight("get_pending_login_url", () =>
      invoke<PendingLoginUrl | null>("get_pending_login_url")
    ),
  dismissPendingLoginUrl: () => invoke<void>("dismiss_pending_login_url"),

  executePreflightAction: (actionId: string, downloadProxy?: string) =>
    invoke<ActionFeedback>("execute_preflight_action", {
      actionId,
      downloadProxy: downloadProxy?.trim() || null,
    }),
  runDiagnostics: () => invoke<FullDiagnosticReport>("run_diagnostics"),
  auditMultiAccountIsolation: () =>
    invoke<MultiAccountAuditReport>("audit_multi_account_isolation"),
  getSecurityGuards: () =>
    dedupInFlight("get_security_guards", () =>
      invoke<SecurityGuardReport>("get_security_guards")
    ),
  isolateShellProxies: () => invoke<ActionFeedback>("isolate_shell_proxies"),
  terminateAccountSessions: (accountId: string) =>
    invoke<ActionFeedback>("terminate_account_sessions", { accountId }),
  removeAccountMcp: (accountId: string, serverName: string) =>
    invoke<ActionFeedback>("remove_account_mcp", { accountId, serverName }),
  quickSetupFirstNode: (
    rawLink: string,
    enableClashDetour = false,
    clashPort?: number | null
  ) =>
    invoke<ActionFeedback>("quick_setup_first_node", {
      rawLink,
      enableClashDetour,
      clashPort: clashPort ?? null,
    }),

  getMagpieBridgeStatus: () =>
    dedupInFlight("get_magpie_bridge_status", () =>
      invoke<MagpieBridgeStatus>("get_magpie_bridge_status")
    ),
  hardenMagpieBridge: () =>
    invoke<ActionFeedback>("harden_magpie_bridge"),
  syncMagpieProxies: () =>
    invoke<ActionFeedback>("sync_magpie_proxies"),
  setMagpieAutoGuard: (enabled: boolean) =>
    invoke<ActionFeedback>("set_magpie_auto_guard", { enabled }),
  bindMagpieAccount: (input: {
    dirHash: string;
    nodeId: string | null;
    timezone: string | null;
    terminateRunningOnNodeChange?: boolean;
  }) => invoke<MagpieBridgeStatus>("bind_magpie_account", { input }),
  startMagpieSafeSignin: (
    nodeId: string,
    browserMode: BrowserMode,
    timezone?: string | null
  ) =>
    invoke<MagpieSigninSessionInfo>("start_magpie_safe_signin", {
      nodeId,
      browserMode,
      timezone: timezone?.trim() || null,
    }),
  submitMagpieSigninCode: (codeOrUrl: string) =>
    invoke<ActionFeedback>("submit_magpie_signin_code", { codeOrUrl }),
  cancelMagpieSignin: () =>
    invoke<MagpieBridgeStatus>("cancel_magpie_signin"),
  terminateMagpieBindingSessions: (bindingId: string) =>
    invoke<ActionFeedback>("terminate_magpie_binding_sessions", { bindingId }),
  setSingboxAutostart: (enabled: boolean) =>
    invoke<ActionFeedback>("set_singbox_autostart", { enabled }),
  updatePersistenceSettings: (input: {
    keepAppInBackground?: boolean;
    singboxAutostart?: boolean;
    browserBrokerEnabled?: boolean;
  }) => invoke<ActionFeedback>("update_persistence_settings", { input }),
  openMacosLoginItems: () => invoke<ActionFeedback>("open_macos_login_items"),
  openMacosAppManagement: () =>
    invoke<ActionFeedback>("open_macos_app_management"),
  revealAppInFinder: () => invoke<ActionFeedback>("reveal_app_in_finder"),
  restartApp: () => invoke<void>("restart_app"),
  quitApp: () => invoke<void>("quit_app"),
  getAppInstallContext: () =>
    invoke<AppInstallContext>("get_app_install_context"),
  installCurrentAppToApplications: () =>
    invoke<ActionFeedback>("install_current_app_to_applications"),
  checkAppUpdate: (downloadProxy?: string | null) =>
    invoke<AppUpdateCheckResult>("check_app_update", {
      downloadProxy: downloadProxy?.trim() || null,
    }),
  downloadAndInstallAppUpdate: (
    tag?: string | null,
    downloadProxy?: string | null
  ) =>
    invoke<ActionFeedback>("download_and_install_app_update", {
      tag: tag?.trim() || null,
      downloadProxy: downloadProxy?.trim() || null,
    }),
  pickAndInstallLocalAppUpdate: (path?: string | null) =>
    invoke<ActionFeedback>("pick_and_install_local_app_update", {
      path: path?.trim() || null,
    }),

  // Multi-provider service accounts (Antigravity / future OpenAI) & Clash Verge Antigravity routing
  getServiceAccountsRuntime: (provider?: ServiceProvider | null) =>
    dedupInFlight(`get_service_accounts_runtime:${provider ?? "all"}`, () =>
      invoke<ServiceAccountRuntimeInfo[]>("get_service_accounts_runtime", {
        provider: provider ?? null,
      })
    ),
  createServiceAccount: (input: {
    provider: ServiceProvider;
    name: string;
    note?: string | null;
    nodeId: string | null;
    timezone?: string | null;
    setActive?: boolean;
  }) =>
    invoke<AppState>("create_service_account", {
      input: {
        provider: input.provider,
        name: input.name,
        note: input.note ?? null,
        nodeId: input.nodeId,
        timezone: input.timezone ?? null,
        setActive: input.setActive ?? false,
      },
    }),
  updateServiceAccount: (input: {
    id: string;
    name: string;
    note?: string | null;
    nodeId: string | null;
    timezone?: string | null;
    terminateChromeOnNodeChange?: boolean;
  }) =>
    invoke<AppState>("update_service_account", {
      input: {
        id: input.id,
        name: input.name,
        note: input.note ?? null,
        nodeId: input.nodeId,
        timezone: input.timezone ?? null,
        terminateChromeOnNodeChange: input.terminateChromeOnNodeChange ?? false,
      },
    }),
  deleteServiceAccount: (accountId: string) =>
    invoke<AppState>("delete_service_account", { accountId }),
  setActiveAntigravityAccount: (accountId: string | null) =>
    invoke<AppState>("set_active_antigravity_account", { accountId }),
  launchServiceAccountBrowser: (accountId: string, url?: string | null) =>
    invoke<ActionFeedback>("launch_service_account_browser", {
      accountId,
      url: url ?? null,
    }),
  terminateServiceAccountBrowser: (accountId: string) =>
    invoke<ActionFeedback>("terminate_service_account_browser", { accountId }),
  getAntigravityClashStatus: () =>
    dedupInFlight("get_antigravity_clash_status", () =>
      invoke<AntigravityClashStatus>("get_antigravity_clash_status")
    ),
  importClashAntigravityNodes: () =>
    invoke<ActionFeedback>("import_clash_antigravity_nodes"),
  adoptExistingAntigravitySetup: (
    importMissingNodes = true,
    enableClashRouting = true
  ) =>
    invoke<ActionFeedback>("adopt_existing_antigravity_setup", {
      importMissingNodes,
      enableClashRouting,
    }),
  applyAntigravityClashRouting: (extraProcessNames?: string[] | null) =>
    invoke<ActionFeedback>("apply_antigravity_clash_routing", {
      extraProcessNames: extraProcessNames ?? null,
    }),
  disableAntigravityClashRouting: () =>
    invoke<ActionFeedback>("disable_antigravity_clash_routing"),
  restartClashVergeForAntigravity: () =>
    invoke<ActionFeedback>("restart_clash_verge_for_antigravity"),
  launchClashApp: () => invoke<ActionFeedback>("launch_clash_app"),
  launchMiddlewareApp: (middlewareId: string) =>
    invoke<ActionFeedback>("launch_middleware_app", { middlewareId }),
  dismissMiddlewareDemand: (middlewareId: string) =>
    invoke<EngineStatus>("dismiss_middleware_demand", { middlewareId }),
  testAntigravityGateway: (accountId?: string | null) =>
    invoke<ActionFeedback>("test_antigravity_gateway", {
      accountId: accountId ?? null,
    }),

  // Advanced opt-in Docker Hardware Isolation Slots (coexisting with local mode)
  getHardwareSlotsOverview: () =>
    dedupInFlight("get_hardware_slots_overview", () =>
      invoke<HardwareSlotsOverview>("get_hardware_slots_overview")
    ),
  prepareHardwareSlotComponent: (
    component: HardwareSlotComponentKey,
    downloadMode: DownloadNetworkMode = "auto",
    downloadProxy?: string | null
  ) =>
    invoke<ActionFeedback>("prepare_hardware_slot_component", {
      component,
      downloadMode,
      downloadProxy: downloadProxy?.trim() || null,
    }),
  createHardwareSlot: (input: {
    name: string;
    alias: string;
    nodeId: string;
    timezone?: string | null;
    browserMode?: BrowserMode;
    joinUnifiedGroup?: boolean;
    hideSingleProvider?: boolean;
    startImmediately?: boolean;
    cpus?: number | null;
    memoryMb?: number | null;
  }) =>
    invoke<ActionFeedback>("create_hardware_slot", {
      input: {
        name: input.name,
        alias: input.alias,
        nodeId: input.nodeId,
        timezone: input.timezone?.trim() || null,
        browserMode: input.browserMode ?? "isolated_chrome",
        joinUnifiedGroup: input.joinUnifiedGroup ?? true,
        hideSingleProvider: input.hideSingleProvider ?? false,
        startImmediately: input.startImmediately ?? true,
        cpus: input.cpus ?? null,
        memoryMb: input.memoryMb ?? null,
      },
    }),
  upgradeMagpieAccountToHardwareSlot: (
    dirHash: string,
    joinUnifiedGroup = true,
    hideSingleProvider = false
  ) =>
    invoke<ActionFeedback>("upgrade_magpie_account_to_hardware_slot", {
      dirHash,
      joinUnifiedGroup,
      hideSingleProvider,
    }),
  switchHardwareSlotMode: (slotId: string, enabled: boolean) =>
    invoke<ActionFeedback>("switch_hardware_slot_mode", { slotId, enabled }),
  downgradeAllHardwareSlots: () =>
    invoke<ActionFeedback>("downgrade_all_hardware_slots"),
  updateHardwareSlot: (input: {
    id: string;
    name: string;
    nodeId: string | null;
    timezone: string | null;
    browserMode: BrowserMode;
    joinUnifiedGroup: boolean;
    hideSingleProvider: boolean;
    cpus?: number | null;
    memoryMb?: number | null;
  }) =>
    invoke<ActionFeedback>("update_hardware_slot", {
      input: {
        id: input.id,
        name: input.name,
        nodeId: input.nodeId,
        timezone: input.timezone?.trim() || null,
        browserMode: input.browserMode,
        joinUnifiedGroup: input.joinUnifiedGroup,
        hideSingleProvider: input.hideSingleProvider,
        cpus: input.cpus ?? null,
        memoryMb: input.memoryMb ?? null,
      },
    }),
  regenerateHardwareSlotFingerprint: (slotId: string) =>
    invoke<ActionFeedback>("regenerate_hardware_slot_fingerprint", { slotId }),
  deleteHardwareSlot: (slotId: string) =>
    invoke<AppState>("delete_hardware_slot", { slotId }),
  startHardwareSlotSignin: (slotId: string) =>
    invoke<HardwareSlotSigninSessionInfo>("start_hardware_slot_signin", { slotId }),
  submitHardwareSlotSignin: (slotId: string, callbackInput: string) =>
    invoke<ActionFeedback>("submit_hardware_slot_signin", {
      slotId,
      callbackInput,
    }),
  cancelHardwareSlotSignin: (slotId: string) =>
    invoke<void>("cancel_hardware_slot_signin", { slotId }),
  launchHardwareSlotSignin: (slotId: string) =>
    invoke<ActionFeedback>("launch_hardware_slot_signin", { slotId }),
  openHardwareSlotBrowser: (slotId: string, url?: string | null) =>
    invoke<ActionFeedback>("open_hardware_slot_browser", {
      slotId,
      url: url?.trim() || null,
    }),
  selfTestHardwareSlot: (slotId: string) =>
    invoke<HardwareSlotSelfTestReport>("self_test_hardware_slot", { slotId }),
  syncHardwareSlotMagpie: (slotId: string) =>
    invoke<ActionFeedback>("sync_hardware_slot_magpie", { slotId }),
};
