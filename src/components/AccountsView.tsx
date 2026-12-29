import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowDownCircle,
  ArrowUpCircle,
  BookOpen,
  Copy,
  FileSearch,
  KeyRound,
  Loader2,
  Play,
  Plus,
  Power,
  RefreshCw,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  UserPlus,
  X,
} from "lucide-react";
import type {
  AccountProfile,
  AccountRuntimeInfo,
  ActionFeedback,
  AppState,
  BrowserMode,
  DownloadNetworkMode,
  EngineStatus,
  HardwareSlot,
  HardwareSlotComponentKey,
  HardwareSlotSelfTestReport,
  HardwareSlotSigninSessionInfo,
  HardwareSlotsOverview,
  MagpieBridgeStatus,
  MagpieDiscoveredAccount,
  MagpieSigninSessionInfo,
  MultiAccountAuditReport,
  PendingLoginUrl,
} from "../types";
import { FingerprintBrowserTutorialModal } from "./FingerprintBrowserTutorialModal";
import { HardwareSlotsSection } from "./HardwareSlotsSection";
import { NetCoffeeInlineBadges, NetCoffeeReportModal } from "./NetCoffeeReportModal";

interface Props {
  state: AppState;
  runtime: AccountRuntimeInfo[];
  engine: EngineStatus | null;
  magpieDetected: boolean;
  magpieBridge: MagpieBridgeStatus | null;
  legacyAvailable: boolean;
  onImportLegacy: () => Promise<void>;
  pendingLogin: PendingLoginUrl | null;
  onHardenMagpieBridge: () => Promise<void>;
  onSyncMagpieProxies: () => Promise<void>;
  onSetMagpieAutoGuard: (enabled: boolean) => Promise<void>;
  onBindMagpieAccount: (input: {
    dirHash: string;
    nodeId: string | null;
    timezone: string | null;
    terminateRunningOnNodeChange?: boolean;
  }) => Promise<void>;
  onStartMagpieSafeSignin: (
    nodeId: string,
    browserMode: BrowserMode,
    timezone: string | null
  ) => Promise<MagpieSigninSessionInfo>;
  onSubmitMagpieSigninCode: (codeOrUrl: string) => Promise<ActionFeedback>;
  onCancelMagpieSignin: () => Promise<void>;
  onTerminateMagpieBindingSessions: (bindingId: string) => Promise<void>;
  onDismissPendingLogin: () => Promise<void>;
  onStartOrReload: () => Promise<void>;
  onOpenLoginItems: () => Promise<void>;
  onCreateAccount: (input: {
    name: string;
    alias: string;
    nodeId: string | null;
    browserMode: BrowserMode;
    timezone: string | null;
    shareSkills: boolean;
    shareClaudeMd: boolean;
    shareAgents: boolean;
  }) => Promise<void>;
  onUpdateAccount: (input: {
    id: string;
    name: string;
    nodeId: string | null;
    browserMode: BrowserMode;
    timezone: string | null;
    shareSkills: boolean;
    shareClaudeMd: boolean;
    shareAgents: boolean;
    terminateRunningOnNodeChange?: boolean;
  }) => Promise<void>;
  onTerminateSessions: (id: string) => Promise<void>;
  onDeleteAccount: (id: string) => Promise<void>;
  onSetDefault: (id: string) => Promise<void>;
  onLaunchTerminal: (id: string, forLogin: boolean) => Promise<void>;
  onLaunchBrowser: (id: string) => Promise<void>;
  onAuditIsolation: () => Promise<MultiAccountAuditReport>;
  onProbeNode: (nodeId: string) => Promise<void>;
  onOpenCheckers: (nodeId: string, urls?: string[]) => Promise<void>;
  onAddCheckerSite: (
    name: string,
    url: string,
    requiresHumanVerification: boolean
  ) => Promise<void>;
  onToggleCheckerSite: (siteId: string, enabled: boolean) => Promise<void>;
  onDeleteCheckerSite: (siteId: string) => Promise<void>;
  onCopyText: (text: string, label: string) => void;
  onGoToNodes: () => void;
  onToggleNodeLocalSocks?: (
    nodeId: string,
    enabled: boolean,
    customPort?: number | null
  ) => Promise<void>;
  hardwareSlotsOverview: HardwareSlotsOverview | null;
  onPrepareHardwareSlotComponent: (
    component: HardwareSlotComponentKey,
    downloadMode: DownloadNetworkMode,
    downloadProxy?: string | null
  ) => Promise<void>;
  onCreateHardwareSlot: (input: {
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
  }) => Promise<void>;
  onUpgradeMagpieToHardwareSlot: (dirHash: string) => Promise<void>;
  onSwitchHardwareSlotMode: (slotId: string, enabled: boolean) => Promise<void>;
  onDowngradeAllHardwareSlots: () => Promise<void>;
  onUpdateHardwareSlot: (input: {
    id: string;
    name: string;
    nodeId: string | null;
    timezone: string | null;
    browserMode: BrowserMode;
    joinUnifiedGroup: boolean;
    hideSingleProvider: boolean;
    cpus?: number | null;
    memoryMb?: number | null;
  }) => Promise<void>;
  onRegenerateHardwareSlotFingerprint: (slotId: string) => Promise<void>;
  onDeleteHardwareSlot: (slotId: string) => Promise<void>;
  onStartHardwareSlotSignin: (slotId: string) => Promise<HardwareSlotSigninSessionInfo>;
  onSubmitHardwareSlotSignin: (
    slotId: string,
    callbackInput: string
  ) => Promise<ActionFeedback>;
  onCancelHardwareSlotSignin: (slotId: string) => Promise<void>;
  onLaunchHardwareSlotSignin: (slotId: string) => Promise<void>;
  onOpenHardwareSlotBrowser: (slotId: string, url?: string | null) => Promise<void>;
  onSelfTestHardwareSlot: (slotId: string) => Promise<HardwareSlotSelfTestReport>;
  onSyncHardwareSlotMagpie: (slotId: string) => Promise<void>;
}

export const AccountsView: React.FC<Props> = React.memo(({
  state,
  runtime,
  engine,
  magpieDetected,
  magpieBridge,
  legacyAvailable,
  onImportLegacy,
  pendingLogin,
  onHardenMagpieBridge,
  onSyncMagpieProxies,
  onSetMagpieAutoGuard,
  onBindMagpieAccount,
  onStartMagpieSafeSignin,
  onSubmitMagpieSigninCode,
  onCancelMagpieSignin,
  onTerminateMagpieBindingSessions,
  onDismissPendingLogin,
  onStartOrReload,
  onOpenLoginItems,
  onCreateAccount,
  onUpdateAccount,
  onTerminateSessions,
  onDeleteAccount,
  onSetDefault,
  onLaunchTerminal,
  onLaunchBrowser,
  onAuditIsolation,
  onProbeNode,
  onOpenCheckers,
  onAddCheckerSite,
  onToggleCheckerSite,
  onDeleteCheckerSite,
  onCopyText,
  onGoToNodes,
  onToggleNodeLocalSocks,
  hardwareSlotsOverview,
  onPrepareHardwareSlotComponent,
  onCreateHardwareSlot,
  onUpgradeMagpieToHardwareSlot,
  onSwitchHardwareSlotMode,
  onDowngradeAllHardwareSlots,
  onUpdateHardwareSlot,
  onRegenerateHardwareSlotFingerprint,
  onDeleteHardwareSlot,
  onStartHardwareSlotSignin,
  onSubmitHardwareSlotSignin,
  onCancelHardwareSlotSignin,
  onLaunchHardwareSlotSignin,
  onOpenHardwareSlotBrowser,
  onSelfTestHardwareSlot,
  onSyncHardwareSlotMagpie,
}) => {
  const [engineBusy, setEngineBusy] = useState(false);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<AccountProfile | null>(null);

  const [name, setName] = useState("");
  const [alias, setAlias] = useState("");
  const [nodeId, setNodeId] = useState<string>("");
  const [browserMode, setBrowserMode] = useState<BrowserMode>("copy_url");
  const [timezone, setTimezone] = useState("");
  const [shareSkills, setShareSkills] = useState(false);
  const [shareClaudeMd, setShareClaudeMd] = useState(false);
  const [shareAgents, setShareAgents] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const [auditing, setAuditing] = useState(false);
  const [auditReport, setAuditReport] = useState<MultiAccountAuditReport | null>(null);
  const [reportNodeId, setReportNodeId] = useState<string | null>(null);
  const handleOpenHardwareNodeReport = useCallback((nid: string) => {
    setReportNodeId(nid);
  }, []);
  const [probingNodeId, setProbingNodeId] = useState<string | null>(null);
  const [openingNetCoffeeId, setOpeningNetCoffeeId] = useState<string | null>(null);
  const [pendingSwapGuard, setPendingSwapGuard] = useState<{
    kind: "official" | "magpie";
    accountName: string;
    claudeCount: number;
    chromeCount: number;
    targetNodeName: string;
    payload?: {
      id: string;
      name: string;
      nodeId: string | null;
      browserMode: BrowserMode;
      timezone: string | null;
      shareSkills: boolean;
      shareClaudeMd: boolean;
      shareAgents: boolean;
    };
    magpiePayload?: {
      dirHash: string;
      nodeId: string | null;
      timezone: string | null;
    };
  } | null>(null);
  const [swapBusy, setSwapBusy] = useState(false);

  // Magpie unified /model bridge state
  const [magpieBusy, setMagpieBusy] = useState<string | null>(null);
  const [magpieAdvancedOpen, setMagpieAdvancedOpen] = useState(false);
  const [magpieSigninOpen, setMagpieSigninOpen] = useState(false);
  const [signinNodeId, setSigninNodeId] = useState("");
  const [signinTimezone, setSigninTimezone] = useState("");
  const [signinSubmitting, setSigninSubmitting] = useState(false);
  const [magpieSigninSession, setMagpieSigninSession] =
    useState<MagpieSigninSessionInfo | null>(null);
  const [magpieSigninCallback, setMagpieSigninCallback] = useState("");
  const [magpieSigninError, setMagpieSigninError] = useState<string | null>(null);
  const [magpieSigninSubmittingCode, setMagpieSigninSubmittingCode] = useState(false);
  const [tutorialContext, setTutorialContext] = useState<{
    nodeId: string | null;
    oauthUrl: string | null;
    contextLabel: string | null;
  } | null>(null);

  const closeMagpieSigninModal = useCallback(() => {
    const hadSession = magpieSigninSession !== null;
    setMagpieSigninOpen(false);
    setMagpieSigninSession(null);
    setMagpieSigninCallback("");
    setMagpieSigninError(null);
    setTutorialContext(null);
    if (hadSession) {
      void onCancelMagpieSignin();
    }
  }, [magpieSigninSession, onCancelMagpieSignin]);

  useEffect(() => {
    if (!modalOpen && !magpieSigninOpen && !pendingSwapGuard) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || tutorialContext !== null) return;
      if (pendingSwapGuard && !swapBusy) {
        setPendingSwapGuard(null);
      } else if (magpieSigninOpen && !signinSubmitting && !magpieSigninSubmittingCode) {
        closeMagpieSigninModal();
      } else if (modalOpen && !submitting) {
        setModalOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    modalOpen,
    magpieSigninOpen,
    pendingSwapGuard,
    tutorialContext,
    submitting,
    signinSubmitting,
    magpieSigninSubmittingCode,
    swapBusy,
    closeMagpieSigninModal,
  ]);
  const [hwComponentsSignal, setHwComponentsSignal] = useState(0);

  const slotByMagpieDirHash = useMemo(() => {
    const m = new Map<string, HardwareSlot>();
    for (const s of state.hardwareSlots ?? []) {
      if (s.sourceMagpieDirHash) {
        m.set(s.sourceMagpieDirHash, s);
      }
    }
    return m;
  }, [state.hardwareSlots]);

  const runtimeMap = useMemo(() => {
    const m = new Map<string, AccountRuntimeInfo>();
    for (const r of runtime) m.set(r.accountId, r);
    return m;
  }, [runtime]);

  const nodeMap = useMemo(() => {
    return new Map(state.nodes.map((n) => [n.id, n]));
  }, [state.nodes]);

  const nodeUsageMap = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const acc of state.accounts) {
      if (acc.kind === "official" && acc.nodeId) {
        const list = m.get(acc.nodeId) ?? [];
        list.push(acc.name);
        m.set(acc.nodeId, list);
      }
    }
    for (const mb of magpieBridge?.accounts ?? []) {
      if (mb.nodeId) {
        const list = m.get(mb.nodeId) ?? [];
        list.push(`Magpie ${mb.emailMasked}`);
        m.set(mb.nodeId, list);
      }
    }
    for (const s of state.hardwareSlots ?? []) {
      if (s.enabled && s.nodeId) {
        const list = m.get(s.nodeId) ?? [];
        list.push(`硬件槽 ${s.name}`);
        m.set(s.nodeId, list);
      }
    }
    return m;
  }, [state.accounts, magpieBridge?.accounts, state.hardwareSlots]);

  // Cross-platform shared usage (Antigravity / future OpenAI — NOT a conflict with Claude!)
  const otherProviderUsageMap = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const sa of state.serviceAccounts ?? []) {
      if (sa.provider !== "claude" && sa.nodeId) {
        const list = m.get(sa.nodeId) ?? [];
        const pLabel = sa.provider === "antigravity" ? "Antigravity" : "OpenAI";
        list.push(`${pLabel} · ${sa.name}`);
        m.set(sa.nodeId, list);
      }
    }
    return m;
  }, [state.serviceAccounts]);

  const openCreateModal = () => {
    setEditing(null);
    const nextIdx = state.accounts.filter((a) => a.kind === "official").length + 1;
    const freeNode = state.nodes.find((n) => !nodeUsageMap.has(n.id));
    setName(`Claude 账号 ${nextIdx}`);
    setAlias(`acc${nextIdx}`);
    setNodeId(freeNode?.id ?? "");
    setBrowserMode("copy_url");
    setTimezone(freeNode?.lastProbe?.timezone ?? "");
    setShareSkills(false);
    setShareClaudeMd(false);
    setShareAgents(false);
    setModalOpen(true);
  };

  const openEditModal = (acc: AccountProfile) => {
    setEditing(acc);
    setName(acc.name);
    setAlias(acc.alias);
    setNodeId(acc.nodeId ?? "");
    setBrowserMode("copy_url");
    setTimezone(acc.timezone ?? "");
    setShareSkills(acc.shareSkills);
    setShareClaudeMd(acc.shareClaudeMd);
    setShareAgents(acc.shareAgents);
    setModalOpen(true);
  };

  const handleSaveModal = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      if (editing) {
        const nextNodeId = nodeId || null;
        const payload = {
          id: editing.id,
          name,
          nodeId: nextNodeId,
          browserMode,
          timezone: timezone.trim() || null,
          shareSkills,
          shareClaudeMd,
          shareAgents,
        };
        const rt = runtimeMap.get(editing.id);
        const claudeCount = rt?.activeClaudePids.length ?? 0;
        const chromeCount = rt?.activeChromePids.length ?? 0;
        if (editing.nodeId !== nextNodeId && (claudeCount > 0 || chromeCount > 0)) {
          setModalOpen(false);
          setPendingSwapGuard({
            kind: "official",
            accountName: editing.name,
            claudeCount,
            chromeCount,
            targetNodeName: nextNodeId ? nodeMap.get(nextNodeId)?.name ?? nextNodeId : "解绑节点",
            payload,
          });
          return;
        }
        await onUpdateAccount(payload);
      } else {
        await onCreateAccount({
          name,
          alias,
          nodeId: nodeId || null,
          browserMode,
          timezone: timezone.trim() || null,
          shareSkills,
          shareClaudeMd,
          shareAgents,
        });
      }
      setModalOpen(false);
    } finally {
      setSubmitting(false);
    }
  };

  const handleEngineReload = async () => {
    setEngineBusy(true);
    try {
      await onStartOrReload();
    } finally {
      setEngineBusy(false);
    }
  };

  const handleRunAudit = async () => {
    setAuditing(true);
    try {
      const report = await onAuditIsolation();
      setAuditReport(report);
    } finally {
      setAuditing(false);
    }
  };

  const handleQuickNodeSwap = async (acc: AccountProfile, newNodeId: string) => {
    const nextId = newNodeId || null;
    if (acc.nodeId === nextId) return;
    const targetNode = nextId ? nodeMap.get(nextId) : undefined;
    const payload = {
      id: acc.id,
      name: acc.name,
      nodeId: nextId,
      browserMode: acc.browserMode,
      timezone: targetNode?.lastProbe?.timezone ?? null,
      shareSkills: acc.shareSkills,
      shareClaudeMd: acc.shareClaudeMd,
      shareAgents: acc.shareAgents,
    };

    const rt = runtimeMap.get(acc.id);
    const claudeCount = rt?.activeClaudePids.length ?? 0;
    const chromeCount = rt?.activeChromePids.length ?? 0;

    if (claudeCount > 0 || chromeCount > 0) {
      setPendingSwapGuard({
        kind: "official",
        accountName: acc.name,
        claudeCount,
        chromeCount,
        targetNodeName: targetNode?.name ?? "解绑节点",
        payload,
      });
      return;
    }

    await onUpdateAccount(payload);
  };

  const handleMagpieNodeSwap = async (acc: MagpieDiscoveredAccount, newNodeId: string) => {
    const nextId = newNodeId || null;
    if (acc.nodeId === nextId) return;
    const targetNode = nextId ? nodeMap.get(nextId) : undefined;
    const magpiePayload = {
      dirHash: acc.dirHash,
      nodeId: nextId,
      timezone: targetNode?.lastProbe?.timezone ?? null,
    };
    if (acc.activeClaudePids.length > 0) {
      setPendingSwapGuard({
        kind: "magpie",
        accountName: `Magpie ${acc.emailMasked}`,
        claudeCount: acc.activeClaudePids.length,
        chromeCount: 0,
        targetNodeName: targetNode?.name ?? "解绑节点",
        magpiePayload,
      });
      return;
    }
    setMagpieBusy(`bind-${acc.dirHash}`);
    try {
      await onBindMagpieAccount(magpiePayload);
    } finally {
      setMagpieBusy(null);
    }
  };

  const openMagpieSigninModal = () => {
    const freeNode = state.nodes.find((n) => !nodeUsageMap.has(n.id)) ?? state.nodes[0];
    setSigninNodeId(freeNode?.id ?? "");
    setSigninTimezone(freeNode?.lastProbe?.timezone ?? "");
    setMagpieSigninSession(null);
    setMagpieSigninCallback("");
    setMagpieSigninError(null);
    setMagpieSigninOpen(true);
  };

  const handleSubmitMagpieSignin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!signinNodeId) return;
    setSigninSubmitting(true);
    setMagpieSigninError(null);
    setMagpieSigninCallback("");
    try {
      const session = await onStartMagpieSafeSignin(
        signinNodeId,
        "copy_url",
        signinTimezone.trim() || null
      );
      setMagpieSigninSession(session);
    } catch (err) {
      setMagpieSigninError(String(err));
    } finally {
      setSigninSubmitting(false);
    }
  };

  const handleSubmitMagpieCallback = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = magpieSigninCallback.trim();
    if (!raw || !magpieSigninSession) return;
    setMagpieSigninSubmittingCode(true);
    setMagpieSigninError(null);
    try {
      const res = await onSubmitMagpieSigninCode(raw);
      if (res.ok) {
        setMagpieSigninOpen(false);
        setMagpieSigninSession(null);
        setMagpieSigninCallback("");
      } else {
        setMagpieSigninError(res.detail || res.message);
      }
    } catch (err) {
      setMagpieSigninError(String(err));
    } finally {
      setMagpieSigninSubmittingCode(false);
    }
  };

  const handleConfirmTerminateAndSwap = async () => {
    if (!pendingSwapGuard) return;
    setSwapBusy(true);
    try {
      if (pendingSwapGuard.kind === "magpie" && pendingSwapGuard.magpiePayload) {
        await onBindMagpieAccount({
          ...pendingSwapGuard.magpiePayload,
          terminateRunningOnNodeChange: true,
        });
      } else if (pendingSwapGuard.payload) {
        await onUpdateAccount({
          ...pendingSwapGuard.payload,
          terminateRunningOnNodeChange: true,
        });
      }
      setPendingSwapGuard(null);
    } finally {
      setSwapBusy(false);
    }
  };

  const magpieAccount = state.accounts.find((a) => a.kind === "magpie");
  const officialAccounts = state.accounts.filter((a) => a.kind === "official");
  const hasAnyBoundNode =
    officialAccounts.some((a) => a.nodeId) ||
    (state.magpieBindings?.some((b) => b.nodeId) ?? false) ||
    (magpieBridge?.accounts.some((a) => a.nodeId) ?? false) ||
    (state.serviceAccounts?.some((a) => a.nodeId) ?? false) ||
    state.nodes.some((n) => n.localSocksEnabled && n.localSocksPort !== null);
  const reportNode = reportNodeId ? nodeMap.get(reportNodeId) ?? null : null;

  const showMagpieSection = Boolean(
    magpieBridge?.magpieInstalled ||
      (magpieAccount && (magpieDetected || state.defaultAccountId === magpieAccount.id))
  );

  const magpieHealthy = Boolean(
    magpieBridge &&
      magpieBridge.shimActive &&
      magpieBridge.claudeProviderEnabled &&
      magpieBridge.driftCount === 0
  );

  const listeningCount = engine?.activePorts.filter((p) => p.listening).length ?? 0;

  const handleModalReprobe = async (nid: string) => {
    setProbingNodeId(nid);
    try {
      await onProbeNode(nid);
    } finally {
      setProbingNodeId(null);
    }
  };

  const handleModalOpenBrowser = async (nid: string, urls?: string[]) => {
    setOpeningNetCoffeeId(nid);
    try {
      await onOpenCheckers(nid, urls);
    } finally {
      setOpeningNetCoffeeId(null);
    }
  };

  const defaultCandidates = state.accounts.filter(
    (acc) => acc.kind !== "magpie" || magpieDetected || state.defaultAccountId === acc.id
  );

  return (
    <div className="space-y-6">
      {/* Captured AdsPower OAuth URL Banner (hidden while the in-app Magpie modal owns it) */}
      {pendingLogin &&
        !(magpieSigninOpen && pendingLogin.accountId === "magpie-signin") && (
        <div className="rounded-2xl px-4 py-3 bg-indigo-50/90 border border-indigo-200/80 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[13px] font-medium text-indigo-950">
              已捕获「{pendingLogin.accountName}」授权链接
            </div>
            <div className="text-[11.5px] text-indigo-800/75 truncate selectable mt-0.5 font-mono">
              {pendingLogin.url}
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              onClick={() => onCopyText(pendingLogin.url, "OAuth 登录链接")}
              className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[12px] font-medium"
            >
              <Copy className="w-3.5 h-3.5" />
              复制链接
            </button>
            <button
              type="button"
              onClick={() => {
                const matchedAcc = state.accounts.find(
                  (a) => a.id === pendingLogin.accountId
                );
                const fallbackNodeId =
                  matchedAcc?.nodeId ??
                  (pendingLogin.accountId === "magpie-signin"
                    ? state.magpieSigninSlot?.nodeId ?? null
                    : null);
                setTutorialContext({
                  nodeId: fallbackNodeId,
                  oauthUrl: pendingLogin.url,
                  contextLabel: pendingLogin.accountName,
                });
              }}
              className="btn-press inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white/85 hover:bg-white text-indigo-900 border border-indigo-200/80 text-[12px] font-medium"
              title="查看从开启 SOCKS5 到 AdsPower 填入代理及完成授权的保姆级教程"
            >
              <BookOpen className="w-3.5 h-3.5" />
              保姆级教程
            </button>
            <button
              onClick={onDismissPendingLogin}
              className="btn-press p-1.5 rounded-lg hover:bg-indigo-200/50 text-indigo-700"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* Calm Engine Control Bar */}
      <div
        className={`mac-card rounded-2xl px-4 py-3.5 flex flex-wrap items-center justify-between gap-3 ${
          engine?.running && !engine.configInSync ? "ring-1 ring-amber-300/90 bg-amber-50/40" : ""
        }`}
      >
        <div className="flex items-center gap-3">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              engine?.running
                ? engine.configInSync
                  ? "bg-emerald-500 shadow-[0_0_0_3px_rgba(16,185,129,0.16)]"
                  : "bg-amber-500 shadow-[0_0_0_3px_rgba(245,158,11,0.22)]"
                : "bg-slate-300"
            }`}
          />
          <div className="flex items-baseline gap-2.5 flex-wrap">
            <span className="text-[14px] font-semibold text-[#1d1d1f]">
              {engine?.running
                ? engine.configInSync
                  ? "代理引擎运行中"
                  : "代理引擎配置未同步"
                : "代理引擎未启动"}
            </span>
            <span
              className={`text-[12px] tabular-nums ${
                engine?.running && !engine.configInSync
                  ? "text-amber-700 font-medium"
                  : "text-[#86868b]"
              }`}
            >
              {engine?.running
                ? !engine.configInSync
                  ? "后台运行着旧配置 · 请点右侧重载立即生效"
                  : listeningCount > 0
                  ? `${listeningCount} 个端口监听${engine.failClosedVerified ? " · 严格断网" : ""} · 开机常驻`
                  : hasAnyBoundNode
                  ? "后台待命 · 点击启用绑定端口"
                  : "开机后台常驻待命 · 绑定节点后自动接管"
                : hasAnyBoundNode
                ? "点击启动即可生效"
                : "请先绑定节点"}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {engine?.autostartInstalled &&
            engine?.autostartLoaded &&
            !engine?.autostartDisabledBySystem && (
              <button
                onClick={async () => {
                  setAutostartBusy(true);
                  try {
                    await onOpenLoginItems();
                  } finally {
                    setAutostartBusy(false);
                  }
                }}
                disabled={autostartBusy}
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100/80 text-emerald-700 text-[12.5px] font-medium disabled:opacity-50"
                title="已获 macOS 开机自启权限并由系统后台常驻托管（退出界面不中断 Claude）；点击可查看系统「登录项与扩展」"
              >
                {autostartBusy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Power className="w-3.5 h-3.5" />
                )}
                开机自启已开
              </button>
            )}

          {engine?.running && listeningCount > 0 ? (
            <button
              onClick={handleEngineReload}
              disabled={engineBusy}
              className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#1d1d1f]"
              title="热重载 sing-box 配置（后台常驻不中断）"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${engineBusy ? "animate-spin" : ""}`} />
              重载
            </button>
          ) : (
            <button
              onClick={handleEngineReload}
              disabled={engineBusy || !hasAnyBoundNode}
              className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[12.5px] font-medium disabled:opacity-40"
            >
              {engineBusy ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              {engine?.running ? "启用绑定端口" : "启动引擎"}
            </button>
          )}

          {officialAccounts.length > 0 && (
            <button
              onClick={handleRunAudit}
              disabled={auditing}
              className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#424245] disabled:opacity-45"
              title="并发实测各独立账号的出口 IP 与遥测拦截"
            >
              {auditing ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5 text-[#0071e3]" />
              )}
              隔离核验
            </button>
          )}
        </div>
      </div>

      {/* Multi-Account Audit Result (only shown when triggered) */}
      {auditReport && (
        <div className="mac-card rounded-2xl p-4 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="text-[13.5px] font-semibold text-[#1d1d1f]">
                多账号并发隔离实测
              </div>
              <p className="text-[12px] text-[#6e6e73] mt-0.5">{auditReport.summary}</p>
            </div>
            <button
              onClick={() => setAuditReport(null)}
              className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          {auditReport.items.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-[12px] text-left border-collapse">
                <thead>
                  <tr className="border-b border-black/[0.06] text-[#86868b]">
                    <th className="py-1.5 pr-3 font-medium">账号</th>
                    <th className="py-1.5 pr-3 font-medium">端口</th>
                    <th className="py-1.5 pr-3 font-medium">实测出口 IP</th>
                    <th className="py-1.5 pr-3 font-medium">风控评估</th>
                    <th className="py-1.5 font-medium">状态</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-black/[0.05] tabular-nums">
                  {auditReport.items.map((item) => (
                    <tr key={item.accountId}>
                      <td className="py-2 pr-3 font-medium text-[#1d1d1f]">
                        {item.accountName}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[#6e6e73]">:{item.localPort}</td>
                      <td className="py-2 pr-3 font-mono">
                        {item.exitIp ? (
                          <span className="text-emerald-700">{item.exitIp}</span>
                        ) : (
                          <span className="text-rose-600">{item.error ?? "不可达"}</span>
                        )}
                      </td>
                      <td className="py-2 pr-3">
                        {item.ipReport || item.netCoffee ? (
                          <NetCoffeeInlineBadges
                            report={item.ipReport}
                            nc={item.netCoffee}
                            compact
                          />
                        ) : (
                          <span className="text-[#86868b]">—</span>
                        )}
                      </td>
                      <td className="py-2">
                        {item.apiOk && item.telemetryBlocked ? (
                          <span className="text-emerald-700 font-medium">正常</span>
                        ) : (
                          <span className="text-rose-600">异常</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ==================== SECTION 1: Magpie Unified `/model` ==================== */}
      {showMagpieSection && (
        <section className="space-y-2.5">
          {/* Clean Section Header */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-1">
            <div className="flex items-center gap-2.5">
              <h2 className="text-[13px] font-semibold text-[#1d1d1f]">
                Magpie 统一 /model
              </h2>
              {magpieBridge?.magpieInstalled && (
                <span
                  className={`inline-flex items-center gap-1.5 text-[12px] ${
                    magpieHealthy ? "text-emerald-700" : "text-amber-700"
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      magpieHealthy ? "bg-emerald-500" : "bg-amber-500"
                    }`}
                  />
                  {magpieHealthy
                    ? "垫片已接管"
                    : !magpieBridge.shimActive
                    ? "需先在环境引导挂载垫片"
                    : `${magpieBridge.driftCount} 项待修复`}
                </span>
              )}
            </div>

            <div className="flex items-center gap-1.5">
              {magpieBridge?.magpieInstalled && !magpieHealthy && (
                <button
                  onClick={async () => {
                    setMagpieBusy("harden");
                    try {
                      await onHardenMagpieBridge();
                    } finally {
                      setMagpieBusy(null);
                    }
                  }}
                  disabled={magpieBusy !== null}
                  className="btn-press inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-[12px] font-medium disabled:opacity-50"
                >
                  {magpieBusy === "harden" ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Shield className="w-3.5 h-3.5" />
                  )}
                  一键修复
                </button>
              )}
              {magpieBridge?.magpieInstalled && (
                <button
                  onClick={openMagpieSigninModal}
                  disabled={state.nodes.length === 0 || magpieBusy !== null}
                  className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-40"
                >
                  <UserPlus className="w-3.5 h-3.5" />
                  新增账号
                </button>
              )}
              {magpieAccount && (
                <button
                  onClick={() => onLaunchTerminal(magpieAccount.id, false)}
                  className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245]"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  终端
                </button>
              )}
              {magpieBridge?.magpieInstalled && (
                <button
                  onClick={() => setMagpieAdvancedOpen((v) => !v)}
                  className={`btn-press p-1.5 rounded-lg ${
                    magpieAdvancedOpen
                      ? "bg-black/[0.08] text-[#1d1d1f]"
                      : "hover:bg-black/[0.05] text-[#86868b]"
                  }`}
                  title="防漂移守护与高级设置"
                >
                  <SlidersHorizontal className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>

          {/* Active Sign-in Slot Banner */}
          {magpieBridge?.activeSigninSlot && (
            <div
              data-focus-target="magpie-signin"
              className="rounded-xl px-4 py-3 bg-indigo-50/90 border border-indigo-200/80 flex items-center justify-between gap-3"
            >
              <div className="text-[12.5px] text-indigo-950 flex items-center gap-2 flex-wrap">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-600 shrink-0" />
                <span>
                  安全登录通道开放中（节点 <strong>{magpieBridge.activeSigninSlot.nodeName}</strong> · 端口 :{magpieBridge.activeSigninSlot.localPort} · 剩 {Math.max(1, Math.ceil(magpieBridge.activeSigninSlot.remainingSecs / 60))} 分钟）
                </span>
              </div>
              <button
                onClick={async () => {
                  setMagpieBusy("cancel-signin");
                  try {
                    await onCancelMagpieSignin();
                  } finally {
                    setMagpieBusy(null);
                  }
                }}
                className="btn-press px-2.5 py-1 rounded-lg bg-indigo-100 hover:bg-indigo-200 text-indigo-900 text-[12px] font-medium shrink-0"
              >
                关闭
              </button>
            </div>
          )}

          {/* Compact Drift Callout (only if drift exists) */}
          {magpieBridge && magpieBridge.driftItems.length > 0 && (
            <div className="rounded-xl px-4 py-3 bg-amber-50/80 border border-amber-200/70 space-y-1 text-[12px] text-amber-900">
              {magpieBridge.driftItems.map((item, idx) => (
                <div key={idx} className="flex items-start gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0 text-amber-600" />
                  <span>{item}</span>
                </div>
              ))}
            </div>
          )}

          {/* Collapsible Advanced Magpie Controls */}
          {magpieAdvancedOpen && magpieBridge?.magpieInstalled && (
            <div className="mac-card rounded-2xl px-4 py-3.5 space-y-3 bg-[#fbfbfd]">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 text-[12.5px]">
                  <button
                    type="button"
                    onClick={async () => {
                      setMagpieBusy("guard");
                      try {
                        await onSetMagpieAutoGuard(!magpieBridge.autoGuardEnabled);
                      } finally {
                        setMagpieBusy(null);
                      }
                    }}
                    disabled={magpieBusy !== null}
                    className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors ${
                      magpieBridge.autoGuardEnabled ? "bg-emerald-500" : "bg-slate-300"
                    }`}
                  >
                    <span
                      className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform mt-0.5 ${
                        magpieBridge.autoGuardEnabled ? "translate-x-4.5" : "translate-x-0.5"
                      }`}
                    />
                  </button>
                  <div>
                    <span className="font-medium text-[#1d1d1f]">防漂移自动覆盖守护</span>
                    <span className="text-[#86868b] ml-1.5 text-[12px]">
                      Magpie 改回代理或设置时自动恢复
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => onCopyText("claude-magpie", "命令")}
                    className="btn-press inline-flex items-center gap-1 font-mono text-[11.5px] px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245]"
                  >
                    claude-magpie <Copy className="w-3 h-3 opacity-60" />
                  </button>
                  <button
                    onClick={async () => {
                      setMagpieBusy("sync");
                      try {
                        await onSyncMagpieProxies();
                      } finally {
                        setMagpieBusy(null);
                      }
                    }}
                    disabled={magpieBusy !== null}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245]"
                  >
                    <RefreshCw className={`w-3 h-3 ${magpieBusy === "sync" ? "animate-spin" : ""}`} />
                    同步端口
                  </button>
                  <button
                    onClick={async () => {
                      setMagpieBusy("harden");
                      try {
                        await onHardenMagpieBridge();
                      } finally {
                        setMagpieBusy(null);
                      }
                    }}
                    disabled={magpieBusy !== null}
                    className="btn-press px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245]"
                  >
                    重新加固
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-[#6e6e73] pt-1 border-t border-black/[0.05]">
                <span>垫片接管：{magpieBridge.shimActive ? "✓" : "未挂载"}</span>
                <span>/model 含 Claude：{magpieBridge.claudeProviderEnabled ? "✓" : "已关闭"}</span>
                <span>禁下载私有 claude：{magpieBridge.claudeCodeNoDownload && !magpieBridge.magpieCachedClaudeExists ? "✓" : "未锁定"}</span>
                <span>禁拉起日常浏览器：{magpieBridge.signInLinkOnly ? "✓" : "未锁定"}</span>
                <span>账号模式：{magpieBridge.claudeIsolated ? "独立目录 apart" : "老号免重登"}</span>
              </div>
            </div>
          )}

          {/* Inset Grouped Magpie Accounts List */}
          <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
            {state.nodes.length === 0 && (
              <div className="px-4 py-3 bg-[#f8fbff] flex items-center justify-between gap-3 text-[12.5px] text-[#1d1d1f]">
                <span className="text-[#515154]">
                  {legacyAvailable
                    ? "检测到 ~/claude-proxy 已有旧节点，可一键导入后直接绑定（免重登）"
                    : "请先去节点池导入独立 IP 节点"}
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  {legacyAvailable && (
                    <button
                      onClick={async () => {
                        setMagpieBusy("import-legacy");
                        try {
                          await onImportLegacy();
                        } finally {
                          setMagpieBusy(null);
                        }
                      }}
                      disabled={magpieBusy !== null}
                      className="btn-press px-3 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium"
                    >
                      {magpieBusy === "import-legacy" ? "导入中..." : "导入已有节点"}
                    </button>
                  )}
                  <button
                    onClick={onGoToNodes}
                    className="btn-press px-2.5 py-1 rounded-lg bg-black/[0.05] text-[#1d1d1f] text-[12px] font-medium"
                  >
                    节点池
                  </button>
                </div>
              </div>
            )}

            {!magpieBridge?.accounts.length ? (
              <div className="px-4 py-6 text-center text-[13px] text-[#86868b]">
                未发现已登录的 Claude 账号，点击右上角「新增账号」即可经独立 IP 安全登录。
              </div>
            ) : (
              magpieBridge.accounts.map((mb) => {
                const node = mb.nodeId ? nodeMap.get(mb.nodeId) : undefined;
                const hasConflict = mb.ipConflictWith.length > 0;
                const selfLabel = `Magpie ${mb.emailMasked}`;
                const linkedSlot = slotByMagpieDirHash.get(mb.dirHash);
                const linkedSlotLabel = linkedSlot ? `硬件槽 ${linkedSlot.name}` : null;
                return (
                  <div
                    key={mb.dirHash}
                    data-focus-target={
                      mb.bindingId ? `magpie-binding:${mb.bindingId}` : `magpie-dir:${mb.dirHash}`
                    }
                    className="px-4 py-3.5 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span
                            className={`w-2 h-2 rounded-full shrink-0 ${
                              mb.lapsed
                                ? "bg-slate-300"
                                : mb.nodeId && mb.portListening
                                ? "bg-emerald-500"
                                : mb.nodeId
                                ? "bg-amber-400"
                                : "bg-rose-500"
                            }`}
                          />
                          <span className="text-[14px] font-semibold text-[#1d1d1f] truncate">
                            {mb.emailMasked}
                          </span>
                          {mb.plan && (
                            <span className="text-[11px] font-medium text-[#86868b] uppercase">
                              {mb.plan}
                            </span>
                          )}
                          {linkedSlot?.enabled && (
                            <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10.5px] font-medium">
                              硬件槽
                            </span>
                          )}
                        </div>
                        <div className="text-[12px] text-[#86868b] pl-4 mt-0.5 flex items-center gap-1.5 flex-wrap tabular-nums">
                          {mb.lapsed ? (
                            <span className="text-amber-700">需重新登录</span>
                          ) : mb.nodeId && mb.localPort ? (
                            <>
                              <span className="font-mono text-[#515154]">:{mb.localPort}</span>
                              {mb.exitIp && (
                                <>
                                  <span>·</span>
                                  <span className="font-mono text-emerald-700">{mb.exitIp}</span>
                                </>
                              )}
                              {mb.held && (
                                <>
                                  <span>·</span>
                                  <span>免重登</span>
                                </>
                              )}
                              {!mb.magpieProxySynced && (
                                <>
                                  <span>·</span>
                                  <span className="text-amber-700">待同步到 Magpie</span>
                                </>
                              )}
                            </>
                          ) : (
                            <span className="text-rose-600">未绑定 IP（垫片已拦截）</span>
                          )}
                          {mb.activeClaudePids.length > 0 && (
                            <>
                              <span>·</span>
                              <span className="text-sky-700">
                                运行中 {mb.activeClaudePids.length} 进程
                              </span>
                            </>
                          )}
                          {(mb.sharedWithOtherProviders?.length ?? 0) > 0 && (
                            <>
                              <span>·</span>
                              <span
                                className="inline-flex items-center px-1.5 py-0.2 rounded bg-violet-50 text-violet-700 text-[11px] font-medium"
                                title="跨平台账号共用同一 IP 完全允许，互不冲突"
                              >
                                跨平台共用：{mb.sharedWithOtherProviders!.join(" / ")}
                              </span>
                            </>
                          )}
                        </div>
                      </div>

                      {!mb.lapsed && (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <select
                            value={mb.nodeId ?? ""}
                            disabled={magpieBusy === `bind-${mb.dirHash}`}
                            onChange={(e) => handleMagpieNodeSwap(mb, e.target.value)}
                            className="w-52 rounded-lg bg-[#f5f5f7] hover:bg-black/[0.06] border border-black/[0.08] px-2.5 py-1.5 text-[12.5px] text-[#1d1d1f] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                          >
                            <option value="">未绑定 IP（拒启）</option>
                            {state.nodes.map((n) => {
                              const usedBy = (nodeUsageMap.get(n.id) ?? []).filter(
                                (u) => u !== selfLabel && u !== linkedSlotLabel
                              );
                              const otherUsed = otherProviderUsageMap.get(n.id) ?? [];
                              const ipLabel = n.lastProbe?.exitIp ? ` · ${n.lastProbe.exitIp}` : "";
                              const warn =
                                usedBy.length > 0
                                  ? " ⚠️Claude冲突"
                                  : otherUsed.length > 0
                                  ? " · 跨平台可共用"
                                  : "";
                              return (
                                <option key={n.id} value={n.id}>
                                  {n.name}
                                  {ipLabel}
                                  {warn}
                                </option>
                              );
                            })}
                          </select>
                          {linkedSlot?.enabled ? (
                            <button
                              type="button"
                              onClick={async () => {
                                setMagpieBusy(`hw-down-${mb.dirHash}`);
                                try {
                                  await onSwitchHardwareSlotMode(linkedSlot.id, false);
                                } finally {
                                  setMagpieBusy(null);
                                }
                              }}
                              disabled={magpieBusy !== null}
                              className="btn-press inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 text-[11.5px] font-medium disabled:opacity-50"
                              title="一键降级回本机模式（保留硬件指纹与槽内数据）"
                            >
                              {magpieBusy === `hw-down-${mb.dirHash}` ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <ArrowDownCircle className="w-3 h-3" />
                              )}
                              降级
                            </button>
                          ) : mb.nodeId ? (
                            <button
                              type="button"
                              onClick={async () => {
                                if (
                                  hardwareSlotsOverview &&
                                  !hardwareSlotsOverview.components.allReady
                                ) {
                                  setHwComponentsSignal((n) => n + 1);
                                  document
                                    .getElementById("hardware-slots-section")
                                    ?.scrollIntoView({ behavior: "smooth", block: "start" });
                                  return;
                                }
                                setMagpieBusy(`hw-up-${mb.dirHash}`);
                                try {
                                  await onUpgradeMagpieToHardwareSlot(mb.dirHash);
                                } finally {
                                  setMagpieBusy(null);
                                }
                              }}
                              disabled={magpieBusy !== null}
                              className="btn-press inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245] text-[11.5px] font-medium disabled:opacity-50"
                              title={
                                hardwareSlotsOverview &&
                                !hardwareSlotsOverview.components.allReady
                                  ? "需先下载/准备硬件槽组件（点击展开组件准备）"
                                  : "一键切换至独立硬件隔离槽（随时可无损降级回本机）"
                              }
                            >
                              {magpieBusy === `hw-up-${mb.dirHash}` ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <ArrowUpCircle className="w-3 h-3" />
                              )}
                              {linkedSlot ? "切回硬件槽" : "硬件槽"}
                            </button>
                          ) : null}
                          {node && (
                            <button
                              type="button"
                              onClick={() => setReportNodeId(node.id)}
                              className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3]"
                              title="查看该节点 IP 风险报告"
                            >
                              <FileSearch className="w-4 h-4" />
                            </button>
                          )}
                          {mb.activeClaudePids.length > 0 && mb.bindingId && (
                            <button
                              onClick={() => onTerminateMagpieBindingSessions(mb.bindingId!)}
                              className="btn-press px-2 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 text-[11.5px] font-medium"
                              title="关闭该账号运行中的后台 Claude 进程"
                            >
                              关会话
                            </button>
                          )}
                        </div>
                      )}
                    </div>

                    {mb.lapsedReason && (
                      <div className="pl-4 text-[12px] text-amber-800">{mb.lapsedReason}</div>
                    )}
                    {hasConflict && (
                      <div className="pl-4 text-[12px] text-rose-600 flex items-center gap-1.5">
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                        <span>与 {mb.ipConflictWith.join("、")} 共用同一 IP，建议更换独立节点</span>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </section>
      )}

      {/* ==================== SECTION 1.5: Advanced Hardware Isolation Slots ==================== */}
      <HardwareSlotsSection
        state={state}
        engine={engine}
        overview={hardwareSlotsOverview}
        magpieBridge={magpieBridge}
        componentsPanelSignal={hwComponentsSignal}
        onToggleNodeLocalSocks={onToggleNodeLocalSocks}
        onPrepareComponent={onPrepareHardwareSlotComponent}
        onCreateSlot={onCreateHardwareSlot}
        onSwitchSlotMode={onSwitchHardwareSlotMode}
        onDowngradeAllSlots={onDowngradeAllHardwareSlots}
        onUpdateSlot={onUpdateHardwareSlot}
        onRegenerateFingerprint={onRegenerateHardwareSlotFingerprint}
        onDeleteSlot={onDeleteHardwareSlot}
        onStartSignin={onStartHardwareSlotSignin}
        onSubmitSignin={onSubmitHardwareSlotSignin}
        onCancelSignin={onCancelHardwareSlotSignin}
        onLaunchSignin={onLaunchHardwareSlotSignin}
        onOpenBrowser={onOpenHardwareSlotBrowser}
        onSelfTestSlot={onSelfTestHardwareSlot}
        onSyncMagpie={onSyncHardwareSlotMagpie}
        onOpenNodeReport={handleOpenHardwareNodeReport}
        onCopyText={onCopyText}
        onGoToNodes={onGoToNodes}
      />

      {/* ==================== SECTION 2: Standalone Official Accounts ==================== */}
      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-3">
            <h2 className="text-[13px] font-semibold text-[#1d1d1f]">
              独立命令行账号
            </h2>
            {defaultCandidates.length > 1 && (
              <label className="inline-flex items-center gap-1.5 text-[12px] text-[#86868b]">
                <span>默认 claude：</span>
                <select
                  value={state.defaultAccountId}
                  onChange={(e) => void onSetDefault(e.target.value)}
                  className="rounded-md bg-black/[0.04] hover:bg-black/[0.07] px-2 py-0.5 text-[12px] font-medium text-[#1d1d1f] focus:outline-none"
                >
                  {defaultCandidates.map((acc) => (
                    <option key={acc.id} value={acc.id}>
                      {acc.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>

          <button
            onClick={openCreateModal}
            className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[12px] font-medium text-[#1d1d1f]"
          >
            <Plus className="w-3.5 h-3.5" />
            新建独立账号
          </button>
        </div>

        {officialAccounts.length === 0 ? (
          <div className="mac-card rounded-2xl px-4 py-6 text-center text-[12.5px] text-[#86868b]">
            {showMagpieSection
              ? "如需不经 Magpie、直接用独立命令行别名（如 claude-acc1）隔离登录，可点右上角新建。"
              : "还没有独立官方账号，点击右上角「新建独立账号」并绑定 IP 节点即可使用。"}
          </div>
        ) : (
          <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
            {officialAccounts.map((acc) => {
              const rt = runtimeMap.get(acc.id);
              const node = acc.nodeId ? nodeMap.get(acc.nodeId) : undefined;
              const hasConflict = (rt?.ipConflictWith.length ?? 0) > 0;
              const activeCount =
                (rt?.activeClaudePids.length ?? 0) + (rt?.activeChromePids.length ?? 0);

              return (
                <div
                  key={acc.id}
                  data-focus-target={`claude-account:${acc.id}`}
                  className="px-4 py-3.5 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            rt?.portListening
                              ? "bg-emerald-500"
                              : acc.nodeId
                              ? "bg-slate-300"
                              : "bg-rose-400"
                          }`}
                        />
                        <span className="text-[14px] font-semibold text-[#1d1d1f] truncate">
                          {acc.name}
                        </span>
                        <button
                          onClick={() => onCopyText(`claude-${acc.alias}`, "CLI 命令")}
                          className="btn-press inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/[0.04] hover:bg-black/[0.08] font-mono text-[11px] text-[#515154]"
                          title="点击复制命令"
                        >
                          claude-{acc.alias}
                          <Copy className="w-2.5 h-2.5 opacity-60" />
                        </button>
                      </div>
                      <div className="text-[12px] text-[#86868b] pl-4 mt-0.5 flex items-center gap-1.5 flex-wrap tabular-nums">
                        <span className={rt?.loggedIn ? "text-emerald-700" : ""}>
                          {rt?.loggedIn
                            ? rt.emailMasked
                              ? `已登录 ${rt.emailMasked}`
                              : "已登录"
                            : "未登录"}
                        </span>
                        <span>·</span>
                        <span className="font-mono">:{acc.localPort}</span>
                        {node?.lastProbe?.exitIp && (
                          <>
                            <span>·</span>
                            <span className="font-mono text-[#515154]">
                              {node.lastProbe.exitIp}
                            </span>
                          </>
                        )}
                        {activeCount > 0 && (
                          <>
                            <span>·</span>
                            <span className="text-sky-700">运行中 {activeCount}</span>
                          </>
                        )}
                        {(rt?.sharedWithOtherProviders?.length ?? 0) > 0 && (
                          <>
                            <span>·</span>
                            <span
                              className="inline-flex items-center px-1.5 py-0.2 rounded bg-violet-50 text-violet-700 text-[11px] font-medium"
                              title="跨平台账号共用同一 IP 完全允许，互不冲突"
                            >
                              跨平台共用：{rt!.sharedWithOtherProviders!.join(" / ")}
                            </span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                      <select
                        value={acc.nodeId ?? ""}
                        onChange={(e) => handleQuickNodeSwap(acc, e.target.value)}
                        className="w-48 rounded-lg bg-[#f5f5f7] hover:bg-black/[0.06] border border-black/[0.08] px-2.5 py-1.5 text-[12.5px] text-[#1d1d1f] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                      >
                        <option value="">未绑定 IP</option>
                        {state.nodes.map((n) => {
                          const usedBy = (nodeUsageMap.get(n.id) ?? []).filter(
                            (u) => u !== acc.name
                          );
                          const otherUsed = otherProviderUsageMap.get(n.id) ?? [];
                          const ipLabel = n.lastProbe?.exitIp ? ` · ${n.lastProbe.exitIp}` : "";
                          return (
                            <option key={n.id} value={n.id}>
                              {n.name}
                              {ipLabel}
                              {usedBy.length > 0
                                ? " ⚠️Claude冲突"
                                : otherUsed.length > 0
                                ? " · 跨平台可共用"
                                : ""}
                            </option>
                          );
                        })}
                      </select>

                      <button
                        onClick={() => onLaunchTerminal(acc.id, true)}
                        disabled={!acc.nodeId}
                        className="btn-press p-1.5 rounded-lg hover:bg-[#0071e3]/10 text-[#0071e3] disabled:opacity-35"
                        title="/login 登录"
                      >
                        <KeyRound className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => onLaunchTerminal(acc.id, false)}
                        disabled={!acc.nodeId}
                        className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#515154] disabled:opacity-35"
                        title="打开终端"
                      >
                        <Terminal className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => onLaunchBrowser(acc.id)}
                        disabled={!acc.nodeId}
                        className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#515154] disabled:opacity-35"
                        title="复制登录网址（给指纹浏览器）"
                      >
                        <Copy className="w-4 h-4" />
                      </button>
                      {node && (
                        <button
                          onClick={() => setReportNodeId(node.id)}
                          className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3]"
                          title="查看 IP 风险报告"
                        >
                          <FileSearch className="w-4 h-4" />
                        </button>
                      )}
                      {activeCount > 0 && (
                        <button
                          onClick={() => onTerminateSessions(acc.id)}
                          className="btn-press px-2 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 text-[11.5px] font-medium"
                          title="关闭旧会话与隔离 Chrome"
                        >
                          关会话
                        </button>
                      )}
                      <button
                        onClick={() => openEditModal(acc)}
                        className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#86868b] hover:text-[#1d1d1f]"
                        title="账号设置"
                      >
                        <Settings2 className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => onDeleteAccount(acc.id)}
                        className="btn-press p-1.5 rounded-lg hover:bg-rose-50 text-[#86868b] hover:text-rose-600"
                        title="删除账号"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {hasConflict && (
                    <div className="pl-4 text-[12px] text-rose-600 flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      <span>与 {rt?.ipConflictWith.join("、")} 共用同一 IP，建议切换节点</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Embedded Multi-Source Risk Report Modal */}
      {reportNode && (
        <NetCoffeeReportModal
          node={reportNode}
          checkerSites={state.checkerSites ?? []}
          probing={probingNodeId === reportNode.id}
          openingBrowser={openingNetCoffeeId === reportNode.id}
          onClose={() => setReportNodeId(null)}
          onReprobe={handleModalReprobe}
          onOpenCheckers={handleModalOpenBrowser}
          onAddCheckerSite={onAddCheckerSite}
          onToggleCheckerSite={onToggleCheckerSite}
          onDeleteCheckerSite={onDeleteCheckerSite}
        />
      )}

      {/* Safe IP-Swap Guardrail Modal */}
      {pendingSwapGuard && (
        <div
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={(e) => {
            if (e.target === e.currentTarget && !swapBusy) setPendingSwapGuard(null);
          }}
        >
          <div className="mac-card modal-enter w-full max-w-md rounded-2xl p-5 space-y-4">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-xl bg-amber-50 text-amber-600 shrink-0">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-[15px] font-semibold text-[#1d1d1f]">
                  切换 IP 前需先关闭旧会话
                </h3>
                <p className="text-[12.5px] text-[#515154] mt-1 leading-relaxed">
                  「{pendingSwapGuard.accountName}」当前仍有 {pendingSwapGuard.claudeCount} 个运行中的 Claude 会话
                  {pendingSwapGuard.chromeCount > 0
                    ? `与 ${pendingSwapGuard.chromeCount} 个隔离 Chrome`
                    : ""}
                  。中途切 IP 易触发风控，确认关闭旧会话并切换至「{pendingSwapGuard.targetNodeName}」？
                </p>
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingSwapGuard(null)}
                disabled={swapBusy}
                className="btn-press px-3.5 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#1d1d1f]"
              >
                取消
              </button>
              <button
                type="button"
                onClick={handleConfirmTerminateAndSwap}
                disabled={swapBusy}
                className="btn-press inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-700 text-white text-[12.5px] font-medium disabled:opacity-50"
              >
                {swapBusy ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    正在切换...
                  </>
                ) : (
                  "关闭旧会话并切换"
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Safe Magpie Sign-In Modal (100% in-app hidden sandboxed flow, fingerprint browser only) */}
      {magpieSigninOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={(e) => {
            if (
              e.target === e.currentTarget &&
              !signinSubmitting &&
              !magpieSigninSubmittingCode
            ) {
              closeMagpieSigninModal();
            }
          }}
        >
          <div className="mac-card modal-enter w-full max-w-lg rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="min-w-0">
                <h3 className="text-[15.5px] font-semibold text-[#1d1d1f]">
                  新增 Magpie 官方 Claude 账号
                </h3>
                {magpieSigninSession && (
                  <p className="text-[11.5px] text-[#86868b] mt-0.5">
                    已在后台静默建立安全登录通道（{magpieSigninSession.nodeName} · 端口 :
                    {magpieSigninSession.localPort}），免弹终端
                  </p>
                )}
              </div>
              <button
                onClick={closeMagpieSigninModal}
                disabled={signinSubmitting || magpieSigninSubmittingCode}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b] disabled:opacity-40"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {!magpieSigninSession ? (
              <>
                <p className="text-[12.5px] text-[#6e6e73]">
                  先选独享 IP 节点；后台静默生成官方 OAuth 链接（不弹命令行窗口），复制给该节点专属 IP 的指纹浏览器完成授权，不会影响现有已登录老号。
                </p>

                <form onSubmit={handleSubmitMagpieSignin} className="space-y-3.5">
                  <div>
                    <label className="block text-[12px] font-medium text-[#515154] mb-1">
                      绑定独享 IP 节点
                    </label>
                    <select
                      value={signinNodeId}
                      onChange={(e) => {
                        const next = e.target.value;
                        setSigninNodeId(next);
                        const picked = nodeMap.get(next);
                        if (picked?.lastProbe?.timezone) {
                          setSigninTimezone(picked.lastProbe.timezone);
                        }
                      }}
                      required
                      disabled={signinSubmitting}
                      className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                    >
                      <option value="">-- 选择独立 IP 节点 --</option>
                      {state.nodes.map((n) => {
                        const usedBy = nodeUsageMap.get(n.id) ?? [];
                        const otherUsed = otherProviderUsageMap.get(n.id) ?? [];
                        const ipLabel = n.lastProbe?.exitIp ? ` · ${n.lastProbe.exitIp}` : "";
                        return (
                          <option key={n.id} value={n.id}>
                            {n.name}
                            {ipLabel}
                            {usedBy.length > 0
                              ? ` ⚠️已被 Claude (${usedBy.join(",")}) 使用`
                              : otherUsed.length > 0
                              ? ` · 跨平台可共用（${otherUsed.join(" / ")} 在用）`
                              : ""}
                          </option>
                        );
                      })}
                    </select>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[12px] font-medium text-[#515154] mb-1">
                        登录方式
                      </label>
                      <div className="w-full rounded-xl border border-black/[0.08] px-3 py-2 text-[13px] bg-[#f7f7f9] text-[#1d1d1f] flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                        <span>仅限指纹浏览器</span>
                      </div>
                    </div>
                    <div>
                      <label className="block text-[12px] font-medium text-[#515154] mb-1">
                        时区（可选）
                      </label>
                      <input
                        value={signinTimezone}
                        onChange={(e) => setSigninTimezone(e.target.value)}
                        disabled={signinSubmitting}
                        placeholder="自动跟随 IP"
                        className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px]"
                      />
                    </div>
                  </div>

                  {magpieSigninError && (
                    <div className="rounded-xl bg-rose-50 border border-rose-200 px-3 py-2 text-[12px] text-rose-800 break-all">
                      {magpieSigninError}
                    </div>
                  )}

                  <div className="flex justify-end gap-2 pt-1">
                    <button
                      type="button"
                      onClick={closeMagpieSigninModal}
                      disabled={signinSubmitting}
                      className="btn-press px-4 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.08] text-[13px] font-medium text-[#1d1d1f]"
                    >
                      取消
                    </button>
                    <button
                      type="submit"
                      disabled={signinSubmitting || !signinNodeId}
                      className="btn-press inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13px] font-medium disabled:opacity-50"
                    >
                      {signinSubmitting ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          后台生成链接中...
                        </>
                      ) : (
                        "生成指纹浏览器登录链接"
                      )}
                    </button>
                  </div>
                </form>
              </>
            ) : (
              <form onSubmit={handleSubmitMagpieCallback} className="space-y-4">
                <div className="space-y-2">
                  <div className="text-[12px] font-medium text-[#1d1d1f]">
                    1. 复制官方授权链接，在对应 IP 的指纹浏览器中打开完成登录
                  </div>
                  <div className="rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[11.5px] font-mono text-[#515154] break-all max-h-20 overflow-y-auto selectable">
                    {magpieSigninSession.oauthUrl}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        onCopyText(magpieSigninSession.oauthUrl, "OAuth 登录链接（指纹浏览器）")
                      }
                      className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      复制登录链接（给指纹浏览器）
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setTutorialContext({
                          nodeId: magpieSigninSession.nodeId,
                          oauthUrl: magpieSigninSession.oauthUrl,
                          contextLabel: "Magpie 官方账号",
                        })
                      }
                      className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3]/10 hover:bg-[#0071e3]/16 text-[#0071e3] text-[12px] font-medium"
                      title="查看从开启 SOCKS5 到 AdsPower 填入代理及完成授权的保姆级教程"
                    >
                      <BookOpen className="w-3.5 h-3.5" />
                      保姆级教程
                    </button>
                    {(() => {
                      const pickedNode = nodeMap.get(magpieSigninSession.nodeId);
                      if (!pickedNode?.localSocksEnabled || !pickedNode.localSocksPort) {
                        return null;
                      }
                      return (
                        <button
                          type="button"
                          onClick={() =>
                            onCopyText(
                              `socks5://127.0.0.1:${pickedNode.localSocksPort}`,
                              "节点本地 SOCKS5 地址"
                            )
                          }
                          className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-mono"
                        >
                          <Copy className="w-3.5 h-3.5 text-[#6e6e73]" />
                          socks5://127.0.0.1:{pickedNode.localSocksPort}
                        </button>
                      );
                    })()}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-[12px] font-medium text-[#1d1d1f]">
                    2. 授权完成后，粘贴指纹浏览器地址栏的回调链接
                  </label>
                  <textarea
                    rows={2}
                    value={magpieSigninCallback}
                    onChange={(e) => setMagpieSigninCallback(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey) {
                        e.preventDefault();
                        if (magpieSigninCallback.trim() && !magpieSigninSubmittingCode) {
                          void handleSubmitMagpieCallback(e);
                        }
                      }
                    }}
                    placeholder="授权后页面会跳转到 http://localhost:xxxxx/callback?code=...，复制整个地址栏粘贴到这里并回车"
                    className="w-full rounded-xl border border-black/[0.12] bg-white px-3 py-2 text-[12px] font-mono text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25 resize-none"
                  />
                </div>

                {magpieSigninError && (
                  <div className="rounded-xl bg-rose-50 border border-rose-200 px-3 py-2 text-[12px] text-rose-800 break-all">
                    {magpieSigninError}
                  </div>
                )}

                <div className="flex items-center justify-between gap-2 pt-1">
                  <button
                    type="button"
                    disabled={signinSubmitting || magpieSigninSubmittingCode}
                    onClick={(e) => void handleSubmitMagpieSignin(e)}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[12px] text-[#6e6e73] hover:text-[#1d1d1f] hover:bg-black/[0.04] disabled:opacity-40"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    重新生成
                  </button>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={closeMagpieSigninModal}
                      disabled={magpieSigninSubmittingCode}
                      className="btn-press px-3.5 py-1.5 rounded-xl bg-black/[0.05] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#1d1d1f]"
                    >
                      取消
                    </button>
                    <button
                      type="submit"
                      disabled={magpieSigninSubmittingCode || !magpieSigninCallback.trim()}
                      className="btn-press inline-flex items-center gap-1.5 px-4 py-1.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-45"
                    >
                      {magpieSigninSubmittingCode ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          换取凭据中...
                        </>
                      ) : (
                        "完成登录"
                      )}
                    </button>
                  </div>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Create / Edit Standalone Account Modal */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={(e) => {
            if (e.target === e.currentTarget && !submitting) setModalOpen(false);
          }}
        >
          <div className="mac-card modal-enter w-full max-w-lg rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-[15.5px] font-semibold text-[#1d1d1f]">
                {editing ? `编辑 · ${editing.name}` : "新建独立官方账号"}
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveModal} className="space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    显示名称
                  </label>
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="如：美西主号 A"
                    required
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    命令别名
                  </label>
                  <div className="flex items-center rounded-xl border border-black/[0.12] bg-[#fafafa] overflow-hidden">
                    <span className="pl-3 pr-1 text-[12.5px] font-mono text-[#86868b]">
                      claude-
                    </span>
                    <input
                      value={alias}
                      onChange={(e) => setAlias(e.target.value)}
                      disabled={!!editing}
                      placeholder="us1"
                      required
                      className="w-full bg-white disabled:bg-transparent py-2 pr-3 text-[13px] font-mono focus:outline-none"
                    />
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-[12px] font-medium text-[#515154] mb-1">
                  绑定独立 IP 节点
                </label>
                <select
                  value={nodeId}
                  onChange={(e) => {
                    const next = e.target.value;
                    setNodeId(next);
                    const picked = nodeMap.get(next);
                    if (picked?.lastProbe?.timezone && !timezone) {
                      setTimezone(picked.lastProbe.timezone);
                    }
                  }}
                  className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                >
                  <option value="">-- 暂不绑定 --</option>
                  {state.nodes.map((n) => {
                    const usedBy = (nodeUsageMap.get(n.id) ?? []).filter(
                      (u) => u !== editing?.name
                    );
                    const otherUsed = otherProviderUsageMap.get(n.id) ?? [];
                    return (
                      <option key={n.id} value={n.id}>
                        {n.name} ({n.protocol === "socks" ? "SOCKS5" : n.protocol.toUpperCase()})
                        {usedBy.length > 0
                          ? ` ⚠️ 已被 Claude (${usedBy.join(",")}) 使用`
                          : otherUsed.length > 0
                          ? ` · 跨平台可共用（${otherUsed.join(" / ")} 在用）`
                          : ""}
                      </option>
                    );
                  })}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    登录方式
                  </label>
                  <div className="w-full rounded-xl border border-black/[0.08] px-3 py-2 text-[13px] bg-[#f7f7f9] text-[#1d1d1f] flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                    <span>仅限指纹浏览器</span>
                  </div>
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    时区（可选）
                  </label>
                  <input
                    value={timezone}
                    onChange={(e) => setTimezone(e.target.value)}
                    placeholder="自动跟随 IP"
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px]"
                  />
                </div>
              </div>

              <div className="rounded-xl p-3 bg-[#f7f7f9] space-y-2">
                <div className="text-[12px] text-[#6e6e73]">
                  共享全局配置（默认关闭以防跨账号指纹关联）
                </div>
                <div className="flex items-center gap-5 text-[12.5px] text-[#1d1d1f]">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={shareSkills}
                      onChange={(e) => setShareSkills(e.target.checked)}
                    />
                    skills
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={shareClaudeMd}
                      onChange={(e) => setShareClaudeMd(e.target.checked)}
                    />
                    CLAUDE.md
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={shareAgents}
                      onChange={(e) => setShareAgents(e.target.checked)}
                    />
                    agents
                  </label>
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="btn-press px-4 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.08] text-[13px] font-medium text-[#1d1d1f]"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="btn-press px-4 py-2 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13px] font-medium disabled:opacity-50"
                >
                  {submitting ? "保存中..." : editing ? "保存" : "创建"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Beginner-Friendly Fingerprint Browser (AdsPower) Tutorial Modal */}
      <FingerprintBrowserTutorialModal
        open={tutorialContext !== null}
        onClose={() => setTutorialContext(null)}
        node={tutorialContext?.nodeId ? nodeMap.get(tutorialContext.nodeId) ?? null : null}
        engine={engine}
        oauthUrl={tutorialContext?.oauthUrl ?? null}
        contextLabel={tutorialContext?.contextLabel ?? null}
        onCopyText={onCopyText}
        onToggleNodeLocalSocks={onToggleNodeLocalSocks}
        onGoToNodes={onGoToNodes}
      />
    </div>
  );
});
