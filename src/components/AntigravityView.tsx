import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Copy,
  FileSearch,
  Globe,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Settings2,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import type {
  AntigravityClashStatus,
  AppState,
  EngineStatus,
  ServiceAccount,
  ServiceAccountRuntimeInfo,
} from "../types";
import { NetCoffeeReportModal } from "./NetCoffeeReportModal";

interface Props {
  state: AppState;
  engine: EngineStatus | null;
  antigravityStatus: AntigravityClashStatus | null;
  serviceRuntime: ServiceAccountRuntimeInfo[];
  onRefresh: () => Promise<void>;
  onAdoptExistingSetup: () => Promise<void>;
  onImportClashNodes: () => Promise<void>;
  onStartOrReload: () => Promise<void>;
  onCreateAccount: (input: {
    name: string;
    note: string | null;
    nodeId: string | null;
    timezone: string | null;
    setActive: boolean;
  }) => Promise<void>;
  onUpdateAccount: (input: {
    id: string;
    name: string;
    note: string | null;
    nodeId: string | null;
    timezone: string | null;
    terminateChromeOnNodeChange?: boolean;
  }) => Promise<void>;
  onDeleteAccount: (accountId: string) => Promise<void>;
  onSetActiveAccount: (accountId: string | null) => Promise<void>;
  onLaunchBrowser: (accountId: string, url?: string | null) => Promise<void>;
  onTerminateBrowser: (accountId: string) => Promise<void>;
  onApplyClashRouting: (extraProcessNames?: string[] | null) => Promise<void>;
  onDisableClashRouting: () => Promise<void>;
  onRestartClashVerge: () => Promise<void>;
  onTestGateway: (accountId?: string | null) => Promise<void>;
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
}

const BUILTIN_RULES = [
  "PROCESS-PATH-REGEX,^/.*Antigravity[.]app/Contents/.*,Antigravity",
  "PROCESS-NAME,Antigravity,Antigravity",
  "PROCESS-NAME,antigravity,Antigravity",
  "PROCESS-NAME,agy,Antigravity",
];

export const AntigravityView: React.FC<Props> = React.memo(({
  state,
  engine,
  antigravityStatus,
  serviceRuntime,
  onRefresh,
  onAdoptExistingSetup,
  onImportClashNodes,
  onStartOrReload,
  onCreateAccount,
  onUpdateAccount,
  onDeleteAccount,
  onSetActiveAccount,
  onLaunchBrowser,
  onTerminateBrowser,
  onApplyClashRouting,
  onDisableClashRouting,
  onRestartClashVerge,
  onTestGateway,
  onProbeNode,
  onOpenCheckers,
  onAddCheckerSite,
  onToggleCheckerSite,
  onDeleteCheckerSite,
  onCopyText,
  onGoToNodes,
}) => {
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [extraProcsInput, setExtraProcsInput] = useState(
    (state.antigravity?.extraProcessNames ?? []).join(", ")
  );

  // Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ServiceAccount | null>(null);
  const [name, setName] = useState("");
  const [note, setNote] = useState("");
  const [nodeId, setNodeId] = useState("");
  const [timezone, setTimezone] = useState("");
  const [setActiveOnCreate, setSetActiveOnCreate] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  // Risk report modal
  const [reportNodeId, setReportNodeId] = useState<string | null>(null);
  const [probingNodeId, setProbingNodeId] = useState<string | null>(null);
  const [openingNetCoffeeId, setOpeningNetCoffeeId] = useState<string | null>(null);

  // Chrome-active node swap guard
  const [pendingSwapGuard, setPendingSwapGuard] = useState<{
    accountName: string;
    chromeCount: number;
    targetNodeName: string;
    payload: {
      id: string;
      name: string;
      note: string | null;
      nodeId: string | null;
      timezone: string | null;
    };
  } | null>(null);
  const [swapBusy, setSwapBusy] = useState(false);

  useEffect(() => {
    if (!modalOpen && !pendingSwapGuard) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (pendingSwapGuard && !swapBusy) {
        setPendingSwapGuard(null);
      } else if (modalOpen && !submitting) {
        setModalOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [modalOpen, pendingSwapGuard, submitting, swapBusy]);

  const agAccounts = useMemo(
    () => (state.serviceAccounts ?? []).filter((a) => a.provider === "antigravity"),
    [state.serviceAccounts]
  );

  const runtimeMap = useMemo(() => {
    const m = new Map<string, ServiceAccountRuntimeInfo>();
    for (const r of serviceRuntime) m.set(r.accountId, r);
    return m;
  }, [serviceRuntime]);

  const nodeMap = useMemo(
    () => new Map(state.nodes.map((n) => [n.id, n])),
    [state.nodes]
  );

  // Same-provider usage map (Antigravity ONLY -> conflicts)
  const agUsageMap = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const acc of agAccounts) {
      if (acc.nodeId) {
        const list = m.get(acc.nodeId) ?? [];
        list.push(acc.name);
        m.set(acc.nodeId, list);
      }
    }
    return m;
  }, [agAccounts]);

  // Other-provider usage map (Claude + OpenAI -> allowed cross-platform sharing)
  const otherProviderMap = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const acc of state.accounts) {
      if (acc.kind === "official" && acc.nodeId) {
        const list = m.get(acc.nodeId) ?? [];
        list.push(`Claude · ${acc.name}`);
        m.set(acc.nodeId, list);
      }
    }
    for (const b of state.magpieBindings ?? []) {
      if (b.nodeId) {
        const list = m.get(b.nodeId) ?? [];
        list.push(`Claude · ${b.label}`);
        m.set(b.nodeId, list);
      }
    }
    for (const sa of state.serviceAccounts ?? []) {
      if (sa.provider !== "antigravity" && sa.nodeId) {
        const list = m.get(sa.nodeId) ?? [];
        const pLabel = sa.provider === "openai" ? "OpenAI" : "Claude";
        list.push(`${pLabel} · ${sa.name}`);
        m.set(sa.nodeId, list);
      }
    }
    return m;
  }, [state.accounts, state.magpieBindings, state.serviceAccounts]);

  const discovery = antigravityStatus?.discovery;
  const discoveredLoginByAccId = useMemo(() => {
    const m = new Map<string, NonNullable<typeof discovery>["logins"][number]>();
    for (const l of discovery?.logins ?? []) {
      if (l.matchedAccountId) {
        m.set(l.matchedAccountId, l);
      }
    }
    return m;
  }, [discovery?.logins]);

  const activeAccountId = state.antigravity?.activeAccountId ?? null;
  const gatewayPort = antigravityStatus?.gatewayPort ?? state.antigravity?.gatewayPort ?? null;
  const clashEnabled =
    antigravityStatus?.clashRoutingEnabled ?? state.antigravity?.clashRoutingEnabled ?? false;

  const clashModeWrong = Boolean(
    clashEnabled && antigravityStatus?.clashMode && antigravityStatus.clashMode !== "rule"
  );
  const processMatchOff = Boolean(
    clashEnabled && antigravityStatus?.findProcessMode?.toLowerCase() === "off"
  );
  const groupDrifted = Boolean(
    clashEnabled &&
      antigravityStatus?.runtimeEffective &&
      antigravityStatus.mihomoGroupNow &&
      antigravityStatus.mihomoGroupNow !== "Antigravity-Hub"
  );
  const needsClashRestart = Boolean(
    antigravityStatus &&
      antigravityStatus.clashVergeDetected &&
      clashEnabled &&
      antigravityStatus.scriptInjected &&
      !antigravityStatus.runtimeEffective
  );
  const clashHealthy = Boolean(
    antigravityStatus &&
      clashEnabled &&
      antigravityStatus.runtimeEffective &&
      !clashModeWrong &&
      !processMatchOff &&
      !groupDrifted &&
      antigravityStatus.gatewayListening
  );

  const legacyClashActive = Boolean(!clashEnabled && discovery?.legacyClashConfigDetected);

  // Concise single-line status headline & muted subtitle (mirrors AccountsView's Engine bar)
  const statusHeadline = clashHealthy
    ? "Antigravity 分流运行中"
    : clashModeWrong
    ? "Clash 未处于规则模式"
    : needsClashRestart
    ? "Clash 分流待重启生效"
    : groupDrifted
    ? "Clash 代理组已偏移"
    : clashEnabled && !antigravityStatus?.gatewayListening
    ? "本地网关待命（严格断网）"
    : legacyClashActive
    ? "沿用现有 Clash 分流"
    : !clashEnabled
    ? "Clash 进程分流未启用"
    : "Antigravity 分流需校准";

  const statusMeta = useMemo(() => {
    if (clashHealthy) {
      const parts: string[] = [];
      if (gatewayPort) parts.push(`:${gatewayPort}`);
      if (antigravityStatus?.activeNodeName) parts.push(antigravityStatus.activeNodeName);
      if (antigravityStatus?.activeExitIp) parts.push(antigravityStatus.activeExitIp);
      parts.push("严格断网");
      return parts.join(" · ");
    }
    if (clashModeWrong) {
      return `当前为 ${antigravityStatus?.clashMode} 模式，请在 Clash Verge 切回 rule 模式`;
    }
    if (needsClashRestart) {
      return "规则已写入全局 Script.js，重启一次 Clash Verge 即可（后续切 IP 免重启）";
    }
    if (groupDrifted) {
      return `Antigravity 组当前为 ${antigravityStatus?.mihomoGroupNow}，点击右侧同步切回`;
    }
    if (clashEnabled && !antigravityStatus?.gatewayListening) {
      return "请绑定激活账号并启动代理引擎";
    }
    if (legacyClashActive && discovery) {
      const parts: string[] = [];
      if (discovery.legacyClashCurrentProxy) {
        const matched = discovery.currentMatchedHubNodeName
          ? ` → ${discovery.currentMatchedHubNodeName}`
          : "";
        parts.push(`${discovery.legacyClashCurrentProxy}${matched}`);
      }
      if (discovery.existingClashRules.length > 0) {
        parts.push(`${discovery.existingClashRules.length} 条规则生效中`);
      }
      parts.push("未接入本软件");
      return parts.join(" · ");
    }
    return "将 Antigravity.app / agy 流量接入内置 sing-box";
  }, [
    clashHealthy,
    clashModeWrong,
    needsClashRestart,
    groupDrifted,
    clashEnabled,
    legacyClashActive,
    gatewayPort,
    antigravityStatus,
    discovery,
  ]);

  const showInlineAdoptRow = Boolean(
    discovery?.detected && (discovery.needsAdoption || discovery.unimportedClashNodeCount > 0)
  );

  const openCreateModal = () => {
    setEditing(null);
    const nextIdx = agAccounts.length + 1;
    const freeForAg = state.nodes.find((n) => !agUsageMap.has(n.id));
    setName(`Antigravity 账号 ${nextIdx}`);
    setNote("");
    setNodeId(freeForAg?.id ?? "");
    setTimezone(freeForAg?.lastProbe?.timezone ?? "");
    setSetActiveOnCreate(agAccounts.length === 0 || !activeAccountId);
    setModalOpen(true);
  };

  const openEditModal = (acc: ServiceAccount) => {
    setEditing(acc);
    setName(acc.name);
    setNote(acc.note ?? "");
    setNodeId(acc.nodeId ?? "");
    setTimezone(acc.timezone ?? "");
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
          note: note.trim() || null,
          nodeId: nextNodeId,
          timezone: timezone.trim() || null,
        };
        const rt = runtimeMap.get(editing.id);
        const chromeCount = rt?.activeChromePids.length ?? 0;
        if (editing.nodeId !== nextNodeId && chromeCount > 0) {
          setModalOpen(false);
          setPendingSwapGuard({
            accountName: editing.name,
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
          note: note.trim() || null,
          nodeId: nodeId || null,
          timezone: timezone.trim() || null,
          setActive: setActiveOnCreate,
        });
      }
      setModalOpen(false);
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickNodeSwap = async (acc: ServiceAccount, newNodeId: string) => {
    const nextId = newNodeId || null;
    if (acc.nodeId === nextId) return;
    const targetNode = nextId ? nodeMap.get(nextId) : undefined;
    const payload = {
      id: acc.id,
      name: acc.name,
      note: acc.note,
      nodeId: nextId,
      timezone: targetNode?.lastProbe?.timezone ?? null,
    };
    const rt = runtimeMap.get(acc.id);
    const chromeCount = rt?.activeChromePids.length ?? 0;
    if (chromeCount > 0) {
      setPendingSwapGuard({
        accountName: acc.name,
        chromeCount,
        targetNodeName: targetNode?.name ?? "解绑节点",
        payload,
      });
      return;
    }
    setBusyAction(`swap-${acc.id}`);
    try {
      await onUpdateAccount(payload);
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmTerminateAndSwap = async () => {
    if (!pendingSwapGuard) return;
    setSwapBusy(true);
    try {
      await onUpdateAccount({
        ...pendingSwapGuard.payload,
        terminateChromeOnNodeChange: true,
      });
      setPendingSwapGuard(null);
    } finally {
      setSwapBusy(false);
    }
  };

  const runAction = async (key: string, fn: () => Promise<void>) => {
    setBusyAction(key);
    try {
      await fn();
    } finally {
      setBusyAction(null);
    }
  };

  const reportNode = reportNodeId ? nodeMap.get(reportNodeId) ?? null : null;

  const parseExtraProcs = () =>
    extraProcsInput
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const runningProcsCount =
    (antigravityStatus?.runningDesktopPids.length ?? 0) +
    (antigravityStatus?.runningCliPids.length ?? 0);

  return (
    <div className="space-y-6">
      {/* ==================== SECTION 1: Calm Single-Line Routing Control Bar ==================== */}
      <div
        data-focus-target="ag-gateway"
        className={`mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06] ${
          clashModeWrong
            ? "ring-1 ring-rose-300"
            : needsClashRestart || groupDrifted
            ? "ring-1 ring-amber-300/90"
            : ""
        }`}
      >
        <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                clashHealthy
                  ? "bg-emerald-500 shadow-[0_0_0_3px_rgba(16,185,129,0.16)]"
                  : clashModeWrong
                  ? "bg-rose-500 shadow-[0_0_0_3px_rgba(244,63,94,0.18)]"
                  : clashEnabled
                  ? "bg-amber-500 shadow-[0_0_0_3px_rgba(245,158,11,0.2)]"
                  : legacyClashActive
                  ? "bg-sky-500 shadow-[0_0_0_3px_rgba(14,165,233,0.16)]"
                  : "bg-slate-300"
              }`}
            />
            <div className="flex items-baseline gap-2.5 flex-wrap min-w-0">
              <span className="text-[14px] font-semibold text-[#1d1d1f]">
                {statusHeadline}
              </span>
              <span
                className={`text-[12px] tabular-nums truncate ${
                  clashModeWrong
                    ? "text-rose-700 font-medium"
                    : needsClashRestart || groupDrifted
                    ? "text-amber-700 font-medium"
                    : "text-[#86868b]"
                }`}
              >
                {statusMeta}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {!engine?.running && agAccounts.some((a) => a.nodeId) ? (
              <button
                onClick={() => void runAction("engine", onStartOrReload)}
                disabled={busyAction !== null}
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[12.5px] font-medium disabled:opacity-50"
              >
                {busyAction === "engine" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5" />
                )}
                启动引擎
              </button>
            ) : needsClashRestart ? (
              <button
                onClick={() => void runAction("restart-clash", onRestartClashVerge)}
                disabled={busyAction !== null}
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-[12.5px] font-medium disabled:opacity-50"
              >
                {busyAction === "restart-clash" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <RotateCw className="w-3.5 h-3.5" />
                )}
                {busyAction === "restart-clash" ? "重启中..." : "重启 Clash 生效"}
              </button>
            ) : antigravityStatus?.clashVergeDetected &&
              ((clashEnabled && (!antigravityStatus.scriptInjected || groupDrifted)) ||
                (!clashEnabled && !showInlineAdoptRow && agAccounts.some((a) => a.nodeId))) ? (
              <button
                onClick={() =>
                  void runAction("apply", () => onApplyClashRouting(parseExtraProcs()))
                }
                disabled={busyAction !== null}
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-50"
              >
                {busyAction === "apply" && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                {clashEnabled ? "同步规则" : "启用 Clash 分流"}
              </button>
            ) : null}

            {activeAccountId && (
              <button
                onClick={() => void runAction("test-gw", () => onTestGateway(null))}
                disabled={busyAction !== null}
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#1d1d1f] text-[12.5px] font-medium disabled:opacity-50"
                title="实测出口 IP、Google 与 Gemini API 连通性"
              >
                {busyAction === "test-gw" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#0071e3]" />
                ) : (
                  <Activity className="w-3.5 h-3.5 text-[#0071e3]" />
                )}
                实测
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                setExtraProcsInput((state.antigravity?.extraProcessNames ?? []).join(", "));
                setAdvancedOpen((v) => !v);
              }}
              className={`btn-press p-1.5 rounded-lg ${
                advancedOpen
                  ? "bg-black/[0.08] text-[#1d1d1f]"
                  : "hover:bg-black/[0.05] text-[#86868b]"
              }`}
              title="网关详情、Clash 规则与高级设置"
            >
              <SlidersHorizontal className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Collapsible Details & Advanced Drawer (all technical telemetry tucked cleanly here) */}
        {advancedOpen && (
          <div className="px-4 py-3.5 bg-[#fbfbfd] space-y-3 text-[12px]">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11.5px] text-[#6e6e73] tabular-nums">
              <span>
                网关：
                {gatewayPort ? (
                  <button
                    type="button"
                    onClick={() =>
                      onCopyText(`http://127.0.0.1:${gatewayPort}`, "Antigravity 本地网关")
                    }
                    className="inline-flex items-center gap-1 font-mono text-[#1d1d1f] hover:text-[#0071e3]"
                  >
                    127.0.0.1:{gatewayPort}
                    <Copy className="w-2.5 h-2.5 opacity-60" />
                  </button>
                ) : (
                  "未分配"
                )}
              </span>
              {antigravityStatus?.clashVergeDetected && (
                <>
                  <span>模式：{antigravityStatus.clashMode}</span>
                  <span>进程匹配：{antigravityStatus.findProcessMode ?? "strict"}</span>
                  <span>
                    TUN：
                    {antigravityStatus.tunEnabled === true
                      ? "已开"
                      : antigravityStatus.tunEnabled === false
                      ? "未开"
                      : "未知"}
                  </span>
                  {antigravityStatus.mihomoGroupNow && (
                    <span>组：{antigravityStatus.mihomoGroupNow}</span>
                  )}
                </>
              )}
              <span>运行进程：{runningProcsCount > 0 ? runningProcsCount : "无"}</span>
            </div>

            <div className="space-y-1">
              <div className="text-[11.5px] text-[#86868b]">
                {legacyClashActive && (discovery?.existingClashRules.length ?? 0) > 0
                  ? "当前 Clash 已生效的进程规则（接入本软件后将由全局 Script.js 托管）："
                  : "全局 Script.js 托管的进程规则："}
              </div>
              <div className="rounded-xl bg-white border border-black/[0.06] px-3 py-2 font-mono text-[11px] text-[#515154] space-y-0.5 selectable">
                {legacyClashActive && (discovery?.existingClashRules.length ?? 0) > 0 ? (
                  discovery!.existingClashRules.map((r) => <div key={r}>{r}</div>)
                ) : (
                  <>
                    {BUILTIN_RULES.map((r) => (
                      <div key={r}>{r}</div>
                    ))}
                    {(state.antigravity?.extraProcessNames ?? []).map((p) => (
                      <div key={p} className="text-[#0071e3]">
                        PROCESS-NAME,{p},Antigravity
                      </div>
                    ))}
                  </>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                value={extraProcsInput}
                onChange={(e) => setExtraProcsInput(e.target.value)}
                placeholder="额外进程名（可选，逗号分隔）"
                className="flex-1 min-w-[200px] rounded-lg border border-black/[0.1] bg-white px-2.5 py-1.5 text-[12px] font-mono focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
              />
              {antigravityStatus?.clashVergeDetected && (
                <button
                  type="button"
                  onClick={() =>
                    void runAction("save-extra", () => onApplyClashRouting(parseExtraProcs()))
                  }
                  disabled={busyAction !== null}
                  className="btn-press px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
                >
                  保存并同步
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-black/[0.05]">
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  onClick={() => void runAction("refresh-adv", onRefresh)}
                  disabled={busyAction !== null}
                  className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245] text-[12px] font-medium"
                >
                  <RefreshCw
                    className={`w-3 h-3 ${busyAction === "refresh-adv" ? "animate-spin" : ""}`}
                  />
                  刷新检测
                </button>
                {antigravityStatus?.clashVergeDetected && (
                  <button
                    type="button"
                    onClick={() => void runAction("restart-clash", onRestartClashVerge)}
                    disabled={busyAction !== null}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245] text-[12px] font-medium"
                  >
                    <RotateCw
                      className={`w-3 h-3 ${busyAction === "restart-clash" ? "animate-spin" : ""}`}
                    />
                    重启 Clash
                  </button>
                )}
                {gatewayPort && (
                  <button
                    type="button"
                    onClick={() =>
                      onCopyText(
                        `HTTP_PROXY=http://127.0.0.1:${gatewayPort} HTTPS_PROXY=http://127.0.0.1:${gatewayPort} agy`,
                        "agy 代理命令"
                      )
                    }
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245] text-[11.5px] font-mono"
                  >
                    <Copy className="w-3 h-3 opacity-60" />
                    agy 命令
                  </button>
                )}
              </div>

              {clashEnabled && (
                <button
                  type="button"
                  onClick={() => void runAction("disable", onDisableClashRouting)}
                  disabled={busyAction !== null}
                  className="btn-press px-2.5 py-1 rounded-lg hover:bg-rose-50 text-rose-600 text-[12px] font-medium disabled:opacity-50"
                >
                  {busyAction === "disable" ? "移除中..." : "停用分流"}
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Only show compact warning if an actual misconfiguration blocks routing */}
      {processMatchOff && (
        <div className="rounded-xl px-4 py-2.5 bg-amber-50/80 border border-amber-200/70 flex items-center gap-2 text-[12px] text-amber-900">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0" />
          <span>Clash 当前关闭了 find-process-mode，点击「同步规则」并重启 Clash 可自动修复。</span>
        </div>
      )}

      {/* ==================== SECTION 2: Antigravity Accounts ==================== */}
      <section className="space-y-2.5">
        <div className="flex items-center justify-between gap-2 px-1">
          <h2 className="text-[13px] font-semibold text-[#1d1d1f]">Antigravity 账号</h2>
          <button
            onClick={openCreateModal}
            className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[12px] font-medium text-[#1d1d1f]"
          >
            <Plus className="w-3.5 h-3.5" />
            新建账号
          </button>
        </div>

        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
          {/* Quiet Inset Auto-Discovery Row (exact same visual rhythm as AccountsView's legacy row) */}
          {showInlineAdoptRow && discovery && (
            <div className="px-4 py-3 bg-[#f8fbff] flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 space-y-0.5">
                <div className="text-[13px] font-medium text-[#1d1d1f] flex items-center gap-1.5 flex-wrap">
                  {discovery.logins.length > 0 ? (
                    <>
                      <span>检测到本机账号</span>
                      <span className="font-mono">
                        {discovery.logins.map((l) => l.emailMasked).join("、")}
                      </span>
                    </>
                  ) : (
                    <span>检测到本机已有 Clash Antigravity 配置</span>
                  )}
                  {discovery.currentMatchedHubNodeName && (
                    <span className="text-[#6e6e73] font-normal">
                      · 当前出口 {discovery.currentMatchedHubNodeName}
                    </span>
                  )}
                </div>
                <div className="text-[11.5px] text-[#86868b] flex items-center gap-1.5 flex-wrap">
                  {discovery.logins[0]?.sources.length ? (
                    <span>{discovery.logins[0].sources.join(" / ")}</span>
                  ) : null}
                  {discovery.legacyClashCurrentProxy && (
                    <>
                      {discovery.logins[0]?.sources.length ? <span>·</span> : null}
                      <span>Clash {discovery.legacyClashCurrentProxy}</span>
                    </>
                  )}
                  {discovery.unimportedClashNodeCount > 0 ? (
                    <>
                      <span>·</span>
                      <span>{discovery.unimportedClashNodeCount} 个节点待导入</span>
                    </>
                  ) : discovery.clashProxies.length > 0 ? (
                    <>
                      <span>·</span>
                      <span>{discovery.clashProxies.length} 个节点已在节点池</span>
                    </>
                  ) : null}
                  <span>·</span>
                  <span>保持当前 IP，免重登</span>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {discovery.needsAdoption ? (
                  <button
                    onClick={() => void runAction("adopt-existing", onAdoptExistingSetup)}
                    disabled={busyAction !== null}
                    className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
                  >
                    {busyAction === "adopt-existing" && (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    )}
                    {busyAction === "adopt-existing" ? "接管中..." : "一键接管"}
                  </button>
                ) : (
                  <button
                    onClick={() => void runAction("import-clash-nodes", onImportClashNodes)}
                    disabled={busyAction !== null}
                    className="btn-press px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
                  >
                    {busyAction === "import-clash-nodes"
                      ? "导入中..."
                      : `导入 ${discovery.unimportedClashNodeCount} 个节点`}
                  </button>
                )}
              </div>
            </div>
          )}

          {state.nodes.length === 0 && !showInlineAdoptRow ? (
            <div className="px-4 py-5 flex items-center justify-between gap-3 text-[12.5px] text-[#86868b]">
              <span>节点池为空，请先导入 IP 节点。</span>
              <button
                onClick={onGoToNodes}
                className="btn-press px-3 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium"
              >
                前往节点池
              </button>
            </div>
          ) : agAccounts.length === 0 ? (
            !showInlineAdoptRow && (
              <div className="px-4 py-6 text-center text-[13px] text-[#86868b]">
                暂无 Antigravity 账号，点击右上角「新建账号」并绑定节点即可（可与 Claude 共用同一 IP）。
              </div>
            )
          ) : (
            agAccounts.map((acc) => {
              const rt = runtimeMap.get(acc.id);
              const node = acc.nodeId ? nodeMap.get(acc.nodeId) : undefined;
              const isActive = acc.id === activeAccountId;
              const hasConflict = (rt?.ipConflictWith.length ?? 0) > 0;
              const sharedOthers = rt?.sharedWithOtherProviders ?? [];
              const chromeCount = rt?.activeChromePids.length ?? 0;
              const matchedLogin = discoveredLoginByAccId.get(acc.id);
              const loginEmail = matchedLogin?.emailMasked ?? acc.emailMasked ?? null;

              return (
                <div
                  key={acc.id}
                  data-focus-target={`ag-account:${acc.id}`}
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
                        {isActive && (
                          <span className="px-1.5 py-0.5 rounded bg-[#0071e3]/10 text-[#0071e3] text-[11px] font-medium shrink-0">
                            当前激活
                          </span>
                        )}
                      </div>

                      <div className="text-[12px] text-[#86868b] pl-4 mt-0.5 flex items-center gap-1.5 flex-wrap tabular-nums">
                        {loginEmail && (
                          <>
                            <span
                              className="text-emerald-700"
                              title={
                                matchedLogin
                                  ? `来源：${matchedLogin.sources.join(" / ")}${
                                      matchedLogin.cliModel ? ` · ${matchedLogin.cliModel}` : ""
                                    }`
                                  : undefined
                              }
                            >
                              {acc.name.includes(loginEmail) ? "本机已登录" : `已登录 ${loginEmail}`}
                            </span>
                            <span>·</span>
                          </>
                        )}
                        {acc.localPort && <span className="font-mono">:{acc.localPort}</span>}
                        {node?.lastProbe?.exitIp ? (
                          <>
                            <span>·</span>
                            <span className="font-mono text-[#515154]">
                              {node.lastProbe.exitIp}
                            </span>
                          </>
                        ) : !acc.nodeId ? (
                          <span className="text-rose-600">未绑定 IP</span>
                        ) : null}
                        {sharedOthers.length > 0 && (
                          <>
                            <span>·</span>
                            <span className="text-[#6e6e73]">
                              共用 {sharedOthers.join(" / ")}
                            </span>
                          </>
                        )}
                        {chromeCount > 0 && (
                          <>
                            <span>·</span>
                            <span className="text-sky-700">浏览器运行中</span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                      {!isActive && (
                        <button
                          onClick={() =>
                            void runAction(`activate-${acc.id}`, () => onSetActiveAccount(acc.id))
                          }
                          disabled={busyAction !== null || !acc.nodeId}
                          className="btn-press px-2.5 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#1d1d1f] text-[12px] font-medium disabled:opacity-40"
                          title="切换为 Antigravity 当前出口（免重启 Clash）"
                        >
                          {busyAction === `activate-${acc.id}` ? "切换中..." : "激活"}
                        </button>
                      )}

                      <select
                        value={acc.nodeId ?? ""}
                        disabled={busyAction === `swap-${acc.id}`}
                        onChange={(e) => void handleQuickNodeSwap(acc, e.target.value)}
                        className="w-48 rounded-lg bg-[#f5f5f7] hover:bg-black/[0.06] border border-black/[0.08] px-2.5 py-1.5 text-[12.5px] text-[#1d1d1f] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                      >
                        <option value="">未绑定 IP</option>
                        {state.nodes.map((n) => {
                          const sameUsed = (agUsageMap.get(n.id) ?? []).filter(
                            (u) => u !== acc.name
                          );
                          const otherUsed = otherProviderMap.get(n.id) ?? [];
                          const ipLabel = n.lastProbe?.exitIp ? ` · ${n.lastProbe.exitIp}` : "";
                          const suffix =
                            sameUsed.length > 0
                              ? " ⚠️冲突"
                              : otherUsed.length > 0
                              ? " · 可共用"
                              : "";
                          return (
                            <option key={n.id} value={n.id}>
                              {n.name}
                              {ipLabel}
                              {suffix}
                            </option>
                          );
                        })}
                      </select>

                      <button
                        onClick={() =>
                          void runAction(`browser-${acc.id}`, () =>
                            onLaunchBrowser(acc.id, "https://accounts.google.com")
                          )
                        }
                        disabled={!acc.nodeId || busyAction !== null}
                        className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#515154] disabled:opacity-35"
                        title="隔离浏览器登录 Google / Gemini"
                      >
                        <Globe className="w-4 h-4" />
                      </button>

                      {node && (
                        <button
                          onClick={() => setReportNodeId(node.id)}
                          className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3]"
                          title="IP 风险报告"
                        >
                          <FileSearch className="w-4 h-4" />
                        </button>
                      )}

                      {chromeCount > 0 && (
                        <button
                          onClick={() =>
                            void runAction(`kill-${acc.id}`, () => onTerminateBrowser(acc.id))
                          }
                          disabled={busyAction !== null}
                          className="btn-press px-2 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 text-[11.5px] font-medium"
                        >
                          关浏览器
                        </button>
                      )}

                      <button
                        onClick={() => openEditModal(acc)}
                        className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#86868b] hover:text-[#1d1d1f]"
                        title="编辑"
                      >
                        <Settings2 className="w-4 h-4" />
                      </button>

                      <button
                        onClick={() =>
                          void runAction(`del-${acc.id}`, () => onDeleteAccount(acc.id))
                        }
                        disabled={busyAction !== null}
                        className="btn-press p-1.5 rounded-lg hover:bg-rose-50 text-[#86868b] hover:text-rose-600"
                        title="删除"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {hasConflict && (
                    <div className="pl-4 text-[12px] text-rose-600 flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      <span>与 {rt?.ipConflictWith.join("、")} 共用同一 IP，建议更换独立节点</span>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>

      {/* Risk Report Modal */}
      {reportNode && (
        <NetCoffeeReportModal
          node={reportNode}
          checkerSites={state.checkerSites ?? []}
          probing={probingNodeId === reportNode.id}
          openingBrowser={openingNetCoffeeId === reportNode.id}
          onClose={() => setReportNodeId(null)}
          onReprobe={async (nid) => {
            setProbingNodeId(nid);
            try {
              await onProbeNode(nid);
            } finally {
              setProbingNodeId(null);
            }
          }}
          onOpenCheckers={async (nid, urls) => {
            setOpeningNetCoffeeId(nid);
            try {
              await onOpenCheckers(nid, urls);
            } finally {
              setOpeningNetCoffeeId(null);
            }
          }}
          onAddCheckerSite={onAddCheckerSite}
          onToggleCheckerSite={onToggleCheckerSite}
          onDeleteCheckerSite={onDeleteCheckerSite}
        />
      )}

      {/* Chrome-active Safe Swap Guard Modal */}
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
                  切换 IP 前需先关闭隔离浏览器
                </h3>
                <p className="text-[12.5px] text-[#515154] mt-1 leading-relaxed">
                  「{pendingSwapGuard.accountName}」仍有 {pendingSwapGuard.chromeCount} 个运行中的隔离 Chrome 窗口。确认关闭并切换至「{pendingSwapGuard.targetNodeName}」？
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
                onClick={() => void handleConfirmTerminateAndSwap()}
                disabled={swapBusy}
                className="btn-press inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-700 text-white text-[12.5px] font-medium disabled:opacity-50"
              >
                {swapBusy ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    切换中...
                  </>
                ) : (
                  "关闭并切换"
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Antigravity Account Modal */}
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
                {editing ? `编辑 · ${editing.name}` : "新建 Antigravity 账号"}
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
                    placeholder="如：Gemini 主号"
                    required
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    备注（可选）
                  </label>
                  <input
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="如：个人主账号"
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[12px] font-medium text-[#515154] mb-1">
                  绑定 IP 节点（可与 Claude 共用）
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
                    const sameUsed = (agUsageMap.get(n.id) ?? []).filter(
                      (u) => u !== editing?.name
                    );
                    const otherUsed = otherProviderMap.get(n.id) ?? [];
                    const ipLabel = n.lastProbe?.exitIp ? ` · ${n.lastProbe.exitIp}` : "";
                    const suffix =
                      sameUsed.length > 0
                        ? ` ⚠️ 已被 ${sameUsed.join(",")} 使用`
                        : otherUsed.length > 0
                        ? ` · 可共用（${otherUsed.join(" / ")}）`
                        : "";
                    return (
                      <option key={n.id} value={n.id}>
                        {n.name}
                        {ipLabel}
                        {suffix}
                      </option>
                    );
                  })}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3 items-center">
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
                {!editing && (
                  <label className="inline-flex items-center gap-2 text-[12.5px] text-[#1d1d1f] cursor-pointer pt-5">
                    <input
                      type="checkbox"
                      checked={setActiveOnCreate}
                      onChange={(e) => setSetActiveOnCreate(e.target.checked)}
                    />
                    创建后立即激活
                  </label>
                )}
              </div>

              <div className="flex justify-end gap-2 pt-1">
                {editing && editing.nodeId && (
                  <button
                    type="button"
                    onClick={() => void runAction(`probe-${editing.id}`, () => onTestGateway(editing.id))}
                    disabled={busyAction !== null}
                    className="btn-press mr-auto inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-black/[0.04] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#424245] disabled:opacity-50"
                  >
                    {busyAction === `probe-${editing.id}` ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Activity className="w-3.5 h-3.5 text-[#0071e3]" />
                    )}
                    实测通道
                  </button>
                )}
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
    </div>
  );
});
