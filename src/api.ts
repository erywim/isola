import { invoke } from "@tauri-apps/api/core";
import type {
  AccountRuntimeInfo,
  ActionFeedback,
  AppState,
  BatchImportResult,
  BrowserMode,
  EngineStatus,
  FullDiagnosticReport,
  LegacyImportResult,
  MagpieBridgeStatus,
  MultiAccountAuditReport,
  NodeProbeResult,
  PendingLoginUrl,
  PreflightReport,
  SecurityGuardReport,
} from "./types";

export const api = {
  getState: () => invoke<AppState>("get_state"),
  getPreflight: () => invoke<PreflightReport>("get_preflight"),
  getEngineStatus: () => invoke<EngineStatus>("get_engine_status"),
  startOrReloadEngine: () => invoke<EngineStatus>("start_or_reload_engine"),
  stopEngine: () => invoke<EngineStatus>("stop_engine"),
  getLogs: (maxLines = 200) => invoke<string[]>("get_logs", { maxLines }),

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
  getAccountsRuntime: () => invoke<AccountRuntimeInfo[]>("get_accounts_runtime"),

  launchAccountTerminal: (accountId: string, forLogin: boolean) =>
    invoke<ActionFeedback>("launch_account_terminal", { accountId, forLogin }),
  launchAccountBrowser: (accountId: string) =>
    invoke<ActionFeedback>("launch_account_browser", { accountId }),
  getPendingLoginUrl: () => invoke<PendingLoginUrl | null>("get_pending_login_url"),
  dismissPendingLoginUrl: () => invoke<void>("dismiss_pending_login_url"),

  executePreflightAction: (actionId: string, downloadProxy?: string) =>
    invoke<ActionFeedback>("execute_preflight_action", {
      actionId,
      downloadProxy: downloadProxy?.trim() || null,
    }),
  runDiagnostics: () => invoke<FullDiagnosticReport>("run_diagnostics"),
  auditMultiAccountIsolation: () =>
    invoke<MultiAccountAuditReport>("audit_multi_account_isolation"),
  getSecurityGuards: () => invoke<SecurityGuardReport>("get_security_guards"),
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
    invoke<MagpieBridgeStatus>("get_magpie_bridge_status"),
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
    invoke<ActionFeedback>("start_magpie_safe_signin", {
      nodeId,
      browserMode,
      timezone: timezone?.trim() || null,
    }),
  cancelMagpieSignin: () =>
    invoke<MagpieBridgeStatus>("cancel_magpie_signin"),
  terminateMagpieBindingSessions: (bindingId: string) =>
    invoke<ActionFeedback>("terminate_magpie_binding_sessions", { bindingId }),
  setSingboxAutostart: (enabled: boolean) =>
    invoke<ActionFeedback>("set_singbox_autostart", { enabled }),
  openMacosLoginItems: () => invoke<ActionFeedback>("open_macos_login_items"),
  restartApp: () => invoke<void>("restart_app"),
};
