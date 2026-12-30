import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Download,
  ExternalLink,
  FolderOpen,
  Loader2,
  Network,
  Power,
  RotateCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Stethoscope,
  Users,
  X,
  XCircle,
} from "lucide-react";
import { api, type ClashAutoSwitchEvent, type NotificationClickTarget } from "./api";
const ISOLA_ICON_SRC = "/isola-icon.png";
import { AccountsView } from "./components/AccountsView";
import { AntigravityView } from "./components/AntigravityView";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { NodesView } from "./components/NodesView";
import { PreflightView } from "./components/PreflightView";
import { SettingsView } from "./components/SettingsView";
import type {
  AccountRuntimeInfo,
  ActionFeedback,
  AntigravityClashStatus,
  AppInstallContext,
  AppState,
  AppUpdateCheckResult,
  AppUpdateProgressEvent,
  EngineStatus,
  FullDiagnosticReport,
  GuardHealth,
  HardwareSlotsOverview,
  MagpieBridgeStatus,
  PendingLoginUrl,
  PortBinding,
  PreflightReport,
  SecurityGuardReport,
  ServiceAccountRuntimeInfo,
  StartupPermissions,
  TrafficSnapshot,
} from "./types";

function extractPermissions(src: EngineStatus | StartupPermissions): StartupPermissions {
  return {
    autostartInstalled: src.autostartInstalled,
    autostartLoaded: src.autostartLoaded,
    autostartDisabledBySystem: src.autostartDisabledBySystem,
    appManagementGranted: src.appManagementGranted,
    appManagementNeedsRestart: src.appManagementNeedsRestart,
    appManagementState: src.appManagementState,
    appBundlePath: src.appBundlePath,
    singboxInstalled: src.singboxInstalled,
    ...("detectedDownloadProxy" in src
      ? { detectedDownloadProxy: src.detectedDownloadProxy }
      : {}),
  };
}

function statusSignature(val: unknown): string {
  return JSON.stringify(val, (k, v) => (k === "checkedAt" ? undefined : v));
}

type Tab = "preflight" | "claude" | "antigravity" | "nodes" | "diagnostics" | "settings";

interface Toast {
  id: number;
  ok: boolean;
  message: string;
  detail?: string | null;
}

interface ResolvedPortDestination {
  tab: Tab;
  targetId: string;
  title: string;
  kindLabel: string;
  kindTone: "node" | "claude" | "antigravity" | "signin";
  isNodePrimary: boolean;
  exitIp?: string | null;
  exitLocation?: string | null;
}

function resolvePortDestination(
  p: PortBinding,
  state: AppState | null
): ResolvedPortDestination {
  const node = state?.nodes.find((n) => n.id === p.nodeId);
  const exitIp = node?.lastProbe?.exitIp ?? null;
  const exitLocation =
    node?.lastProbe?.country
      ? [node.lastProbe.country, node.lastProbe.city].filter(Boolean).join("/")
      : null;

  if (p.accountId.startsWith("socks-")) {
    return {
      tab: "nodes",
      targetId: `node:${p.nodeId}`,
      title: p.nodeName,
      kindLabel: "IP 节点 · SOCKS5",
      kindTone: "node",
      isNodePrimary: true,
      exitIp,
      exitLocation,
    };
  }

  if (p.accountId === "ag-gateway") {
    const activeAgId = state?.antigravity?.activeAccountId;
    return {
      tab: "antigravity",
      targetId: activeAgId ? `ag-account:${activeAgId}` : "ag-gateway",
      title: p.accountName,
      kindLabel: "Antigravity 网关",
      kindTone: "antigravity",
      isNodePrimary: false,
      exitIp,
      exitLocation,
    };
  }

  if (p.accountId.startsWith("svc-")) {
    const svcId = p.accountId.slice(4);
    const sa = state?.serviceAccounts?.find((a) => a.id === svcId);
    if (sa?.provider === "antigravity" || p.accountName.startsWith("Antigravity")) {
      return {
        tab: "antigravity",
        targetId: `ag-account:${svcId}`,
        title: sa ? sa.name : p.accountName.replace(/^Antigravity\s*·\s*/, ""),
        kindLabel: "Antigravity 账号",
        kindTone: "antigravity",
        isNodePrimary: false,
        exitIp,
        exitLocation,
      };
    }
    return {
      tab: "nodes",
      targetId: `node:${p.nodeId}`,
      title: p.accountName,
      kindLabel: "IP 节点",
      kindTone: "node",
      isNodePrimary: true,
      exitIp,
      exitLocation,
    };
  }

  if (p.accountId === "magpie-signin") {
    return {
      tab: "claude",
      targetId: "magpie-signin",
      title: p.accountName,
      kindLabel: "安全登录通道",
      kindTone: "signin",
      isNodePrimary: false,
      exitIp,
      exitLocation,
    };
  }

  const magpieBinding = state?.magpieBindings?.find((b) => b.id === p.accountId);
  if (magpieBinding) {
    return {
      tab: "claude",
      targetId: `magpie-binding:${magpieBinding.id}`,
      title: magpieBinding.label,
      kindLabel: "Claude 账号",
      kindTone: "claude",
      isNodePrimary: false,
      exitIp,
      exitLocation,
    };
  }

  const officialAcc = state?.accounts.find((a) => a.id === p.accountId);
  if (officialAcc) {
    return {
      tab: "claude",
      targetId: `claude-account:${officialAcc.id}`,
      title: officialAcc.name,
      kindLabel: "Claude 独立账号",
      kindTone: "claude",
      isNodePrimary: false,
      exitIp,
      exitLocation,
    };
  }

  return {
    tab: "nodes",
    targetId: `node:${p.nodeId}`,
    title: p.accountName,
    kindLabel: "IP 节点",
    kindTone: "node",
    isNodePrimary: true,
    exitIp,
    exitLocation,
  };
}

const SidebarMonitorCard = React.memo<{
  engine: EngineStatus | null;
  state: AppState | null;
  sweepingHealth: boolean;
  restarting: boolean;
  onSweepHealthNow: () => void;
  onRestartApp: () => void;
  onJumpToResource: (tab: Tab, targetId: string) => void;
}>(({
  engine,
  state,
  sweepingHealth,
  restarting,
  onSweepHealthNow,
  onRestartApp,
  onJumpToResource,
}) => {
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [portsOpen, setPortsOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!portsOpen) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (
        popoverRef.current?.contains(target) ||
        triggerRef.current?.contains(target)
      ) {
        return;
      }
      setPortsOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPortsOpen(false);
    };
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [portsOpen]);

  useEffect(() => {
    if (engine?.monitorLastSweepAt) {
      setNowSec(Math.floor(Date.now() / 1000));
    }
  }, [engine?.monitorLastSweepAt]);

  useEffect(() => {
    let timer: number | null = null;
    const start = () => {
      if (timer !== null || document.hidden) return;
      timer = window.setInterval(() => {
        if (!document.hidden) {
          setNowSec(Math.floor(Date.now() / 1000));
        }
      }, 5000);
    };
    const stop = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    };
    const onVisibility = () => {
      if (document.hidden) {
        stop();
      } else {
        setNowSec(Math.floor(Date.now() / 1000));
        start();
      }
    };
    start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  const unhealthyCount = (engine?.activePorts ?? []).filter(
    (p) => p.health === "unhealthy"
  ).length;
  const checkingCount = (engine?.activePorts ?? []).filter(
    (p) => p.health === "checking"
  ).length;
  const clashDetourBad = Boolean(
    engine?.clashDetour?.checked && !engine.clashDetour.ok
  );
  const missingMiddlewares = (engine?.middlewareStatuses ?? []).filter(
    (m) => m.needed && !m.running
  );
  const strictMissingMiddlewares = missingMiddlewares.filter((m) => m.strictRequired);
  const mwMissing = missingMiddlewares.length > 0;
  const mwStrictMissing = strictMissingMiddlewares.length > 0;
  const firstMissingMw = strictMissingMiddlewares[0] ?? missingMiddlewares[0] ?? null;
  const hasChannelIssue = Boolean(
    (engine?.running && (unhealthyCount > 0 || clashDetourBad)) || mwStrictMissing
  );
  const sweepAgo = engine?.monitorLastSweepAt
    ? Math.max(0, nowSec - engine.monitorLastSweepAt)
    : null;
  const sweepText =
    sweepAgo === null
      ? "实时巡检启动中"
      : sweepAgo < 10
      ? "刚刚巡检"
      : sweepAgo < 60
      ? `${sweepAgo}s 前巡检`
      : `${Math.floor(sweepAgo / 60)}m 前巡检`;

  const activePorts = engine?.activePorts ?? [];
  const listeningCount = activePorts.filter((p) => p.listening).length;
  const totalPortCount = activePorts.length;
  const sortedPorts = [...activePorts].sort((a, b) => {
    const rank = (p: PortBinding) =>
      !p.listening || p.health === "unhealthy"
        ? 0
        : p.health === "checking"
        ? 1
        : p.health === "standby"
        ? 3
        : 2;
    return rank(a) - rank(b) || a.port - b.port;
  });

  return (
    <div className="relative p-3 m-2.5 rounded-xl bg-white/75 border border-black/[0.05] space-y-2">
      <div className="flex items-center justify-between gap-1 text-[11.5px]">
        <span
          className={`inline-flex items-center gap-1.5 min-w-0 truncate ${
            hasChannelIssue
              ? "text-rose-700 font-medium"
              : (engine?.running && (!engine.configInSync || checkingCount > 0)) || mwMissing
              ? "text-amber-700 font-medium"
              : "text-[#515154]"
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full shrink-0 ${
              !engine
                ? "bg-[#0071e3]/60 animate-pulse"
                : !engine.running
                ? mwMissing
                  ? "bg-amber-500"
                  : "bg-slate-300"
                : hasChannelIssue
                ? "bg-rose-500 animate-pulse"
                : !engine.configInSync || checkingCount > 0 || mwMissing
                ? "bg-amber-500"
                : "bg-emerald-500"
            }`}
          />
          <span className="truncate">
            {!engine
              ? "正在同步引擎..."
              : mwStrictMissing && firstMissingMw
              ? `需要开启 ${firstMissingMw.name}`
              : !engine.running
              ? "引擎已停止"
              : hasChannelIssue
              ? "代理通道掉线"
              : mwMissing && firstMissingMw
              ? `建议开启 ${firstMissingMw.name}`
              : !engine.configInSync
              ? "配置待同步"
              : checkingCount > 0
              ? "心跳检测中"
              : "实时监控正常"}
          </span>
        </span>
        <button
          ref={triggerRef}
          type="button"
          disabled={!engine}
          onClick={() => setPortsOpen((v) => !v)}
          aria-expanded={portsOpen}
          aria-haspopup="dialog"
          title="点击查看当前监听端口明细，并快速跳转到对应账号或 IP 节点"
          className={`btn-press shrink-0 inline-flex items-center gap-0.5 px-1.5 py-0.5 -mr-1 rounded-md font-mono text-[11px] tabular-nums disabled:opacity-50 ${
            portsOpen
              ? "bg-[#0071e3]/12 text-[#0071e3] font-medium"
              : unhealthyCount > 0 || (totalPortCount > 0 && listeningCount < totalPortCount)
              ? "text-rose-600 hover:bg-rose-50 font-medium"
              : "text-[#6e6e73] hover:bg-black/[0.06] hover:text-[#1d1d1f]"
          }`}
        >
          <span>
            {!engine
              ? "…"
              : totalPortCount > listeningCount
              ? `${listeningCount}/${totalPortCount} 端口`
              : `${listeningCount} 端口`}
          </span>
          {engine && (
            <ChevronRight
              className={`w-3 h-3 opacity-70 transition-transform ${
                portsOpen ? "rotate-180" : ""
              }`}
            />
          )}
        </button>
      </div>

      {portsOpen && engine && (
        <div
          ref={popoverRef}
          role="dialog"
          aria-label="活跃代理端口明细"
          className="modal-enter fixed left-[220px] bottom-2.5 z-40 w-[408px] max-w-[calc(100vw-236px)] rounded-2xl bg-white/95 backdrop-blur-xl border border-black/[0.09] shadow-[0_18px_50px_rgba(0,0,0,0.16)] overflow-hidden"
        >
          <div className="px-4 py-3 border-b border-black/[0.06] flex items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <span className="text-[13px] font-semibold text-[#1d1d1f]">
                  代理端口明细
                </span>
                <span className="px-1.5 py-0.5 rounded-md bg-black/[0.05] font-mono text-[10.5px] font-medium text-[#515154] tabular-nums">
                  {listeningCount}/{totalPortCount} 监听中
                </span>
              </div>
              <div className="text-[11px] text-[#86868b] mt-0.5">
                点击任意端口直接跳转到对应账号或 IP 节点
              </div>
            </div>
            <button
              type="button"
              onClick={() => setPortsOpen(false)}
              className="btn-press p-1 rounded-lg hover:bg-black/[0.06] text-[#86868b] hover:text-[#1d1d1f]"
              aria-label="关闭端口明细"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          {sortedPorts.length === 0 ? (
            <div className="px-4 py-7 text-center text-[12.5px] text-[#86868b]">
              当前没有配置中的代理端口（绑定账号或开放 SOCKS5 后会显示在这里）
            </div>
          ) : (
            <div className="max-h-[360px] overflow-y-auto divide-y divide-black/[0.05]">
              {sortedPorts.map((p) => {
                const dest = resolvePortDestination(p, state);
                const isBad = !p.listening || p.health === "unhealthy";
                const isChecking = p.listening && p.health === "checking";
                const isStandby = p.listening && p.health === "standby";
                const toneBadgeClass =
                  dest.kindTone === "node"
                    ? "bg-emerald-500/12 text-emerald-700"
                    : dest.kindTone === "antigravity"
                    ? "bg-violet-500/12 text-violet-700"
                    : dest.kindTone === "signin"
                    ? "bg-indigo-500/12 text-indigo-700"
                    : "bg-[#0071e3]/10 text-[#0071e3]";

                return (
                  <div
                    key={`${p.accountId}-${p.port}`}
                    role="button"
                    tabIndex={0}
                    onClick={() => {
                      setPortsOpen(false);
                      onJumpToResource(dest.tab, dest.targetId);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setPortsOpen(false);
                        onJumpToResource(dest.tab, dest.targetId);
                      }
                    }}
                    className="group w-full text-left px-4 py-2.5 hover:bg-[#0071e3]/[0.045] transition-colors cursor-pointer flex items-start justify-between gap-3"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span
                          className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            isBad
                              ? "bg-rose-500 animate-pulse"
                              : isChecking
                              ? "bg-amber-400"
                              : isStandby
                              ? "bg-slate-400"
                              : "bg-emerald-500"
                          }`}
                        />
                        <span className="font-mono text-[11.5px] font-semibold text-[#1d1d1f] bg-black/[0.045] px-1.5 py-0.5 rounded tabular-nums">
                          :{p.port}
                        </span>
                        <span className="text-[12.5px] font-medium text-[#1d1d1f] truncate max-w-[190px]">
                          {dest.title}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0 ${toneBadgeClass}`}
                        >
                          {dest.kindLabel}
                        </span>
                      </div>

                      <div className="pl-3 flex items-center gap-2 flex-wrap text-[11px] text-[#86868b] tabular-nums">
                        <span
                          className={
                            isBad
                              ? "text-rose-600 font-medium"
                              : isChecking
                              ? "text-amber-700"
                              : isStandby
                              ? "text-[#86868b]"
                              : "text-emerald-700"
                          }
                        >
                          {!p.listening
                            ? "未监听"
                            : p.health === "unhealthy"
                            ? "通道异常"
                            : isChecking
                            ? "检测中"
                            : isStandby
                            ? "待命（需 Clash）"
                            : p.latencyMs
                            ? `在线 ${p.latencyMs}ms`
                            : "在线"}
                        </span>

                        {!dest.isNodePrimary ? (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setPortsOpen(false);
                              onJumpToResource("nodes", `node:${p.nodeId}`);
                            }}
                            className="btn-press inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/[0.04] hover:bg-[#0071e3]/10 text-[#515154] hover:text-[#0071e3] text-[10.5px] font-medium"
                            title={`跳转到出口 IP 节点「${p.nodeName}」`}
                          >
                            <Network className="w-2.5 h-2.5" />
                            <span>{p.nodeName}</span>
                            {dest.exitIp && (
                              <span className="font-mono opacity-75">· {dest.exitIp}</span>
                            )}
                          </button>
                        ) : (
                          (dest.exitIp || dest.exitLocation) && (
                            <span className="font-mono text-[#6e6e73]">
                              {[dest.exitIp, dest.exitLocation].filter(Boolean).join(" · ")}
                            </span>
                          )
                        )}
                      </div>

                      {isBad && p.healthDetail && (
                        <div className="pl-3 text-[11px] text-rose-600 leading-snug line-clamp-2">
                          {p.healthDetail}
                        </div>
                      )}
                    </div>

                    <ChevronRight className="w-3.5 h-3.5 text-[#a1a1a6] group-hover:text-[#0071e3] group-hover:translate-x-0.5 transition-all shrink-0 mt-1" />
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
      <div className="text-[11px] text-[#86868b] leading-tight">
        {firstMissingMw
          ? firstMissingMw.expectedPort
            ? `未检测到 ${firstMissingMw.name} :${firstMissingMw.expectedPort}（每 5s 自动检测）`
            : `未检测到 ${firstMissingMw.name} 运行（每 5s 自动检测）`
          : clashDetourBad
          ? `Clash 节点「${engine?.clashDetour?.leafProxy ?? "当前"}」已离线`
          : unhealthyCount > 0
          ? `${unhealthyCount} 个代理端口心跳失败`
          : `每 ${engine?.monitorIntervalSecs ?? 30}s 巡检 · ${sweepText}`}
      </div>
      <div className="grid grid-cols-2 gap-1.5">
        <button
          onClick={onSweepHealthNow}
          disabled={sweepingHealth}
          className="btn-press flex items-center justify-center gap-1 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] font-medium text-[#424245] disabled:opacity-50"
          title="立即向全部活跃代理端口发送端到端心跳检测（关闭界面也在后台每 30 秒持续监控）"
        >
          {sweepingHealth ? (
            <Loader2 className="w-3 h-3 animate-spin" />
          ) : (
            <Activity className="w-3 h-3 text-[#0071e3]" />
          )}
          {sweepingHealth ? "巡检中" : "立即巡检"}
        </button>
        <button
          onClick={onRestartApp}
          disabled={restarting}
          className="btn-press flex items-center justify-center gap-1 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] font-medium text-[#424245] disabled:opacity-50"
          title="重启管理界面（后台 sing-box 保持运行不中断）"
        >
          <RotateCw className={`w-3 h-3 ${restarting ? "animate-spin" : ""}`} />
          {restarting ? "重启中" : "重启应用"}
        </button>
      </div>
    </div>
  );
});

export function App() {
  const [tab, setTab] = useState<Tab>("claude");
  const [state, setState] = useState<AppState | null>(null);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [engine, setEngine] = useState<EngineStatus | null>(null);
  const [traffic, setTraffic] = useState<TrafficSnapshot | null>(null);
  const [startupPerms, setStartupPerms] = useState<StartupPermissions | null>(null);
  const [guardHealth, setGuardHealth] = useState<GuardHealth | null>(null);
  const [runtime, setRuntime] = useState<AccountRuntimeInfo[]>([]);
  const [serviceRuntime, setServiceRuntime] = useState<ServiceAccountRuntimeInfo[]>([]);
  const [antigravityStatus, setAntigravityStatus] = useState<AntigravityClashStatus | null>(null);
  const [magpieBridge, setMagpieBridge] = useState<MagpieBridgeStatus | null>(null);
  const [hardwareSlotsOverview, setHardwareSlotsOverview] =
    useState<HardwareSlotsOverview | null>(null);
  const [diagnostics, setDiagnostics] = useState<FullDiagnosticReport | null>(null);
  const [securityGuards, setSecurityGuards] = useState<SecurityGuardReport | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [pendingLogin, setPendingLogin] = useState<PendingLoginUrl | null>(null);
  const [toast, setToast] = useState<Toast | null>(null);
  const [restarting, setRestarting] = useState(false);
  const [syncReloading, setSyncReloading] = useState(false);
  const [switchingClashDetour, setSwitchingClashDetour] = useState(false);
  const [launchingMiddlewareId, setLaunchingMiddlewareId] = useState<string | null>(null);
  const [sweepingHealth, setSweepingHealth] = useState(false);
  const [engineChecked, setEngineChecked] = useState(false);
  const [gateBusy, setGateBusy] = useState(false);
  const [focusRequest, setFocusRequest] = useState<{
    tab: Tab;
    targetId: string;
    nonce: number;
  } | null>(null);
  const [clashBannerFlash, setClashBannerFlash] = useState(false);
  const [gateError, setGateError] = useState<string | null>(null);
  const [gateDownloadProxy, setGateDownloadProxy] = useState("");
  const [startupError, setStartupError] = useState<string | null>(null);
  const [installContext, setInstallContext] = useState<AppInstallContext | null>(null);
  const [installPromptDismissed, setInstallPromptDismissed] = useState(false);
  const [installPromptError, setInstallPromptError] = useState<string | null>(null);
  const [updateInfo, setUpdateInfo] = useState<AppUpdateCheckResult | null>(null);
  const [updateProgress, setUpdateProgress] = useState<string | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const prevSigninActiveRef = useRef(false);
  const prevBtmDisabledRef = useRef(false);
  const autoReenablingRef = useRef(false);
  const toastTimerRef = useRef<number | null>(null);
  const clashBannerFlashTimerRef = useRef<number | null>(null);
  const lastNotificationNonceRef = useRef(0);
  const sigMapRef = useRef<Record<string, string>>({});
  const tabRef = useRef<Tab>(tab);
  tabRef.current = tab;

  const commitIfChanged = useCallback(
    <T,>(key: string, setter: (value: T) => void, value: T, exact = false) => {
      const nextSig = exact ? JSON.stringify(value) : statusSignature(value);
      if (sigMapRef.current[key] === nextSig) return false;
      sigMapRef.current[key] = nextSig;
      setter(value);
      return true;
    },
    []
  );

  const commitState = useCallback(
    (st: AppState) => commitIfChanged("state", setState, st, true),
    [commitIfChanged]
  );
  const commitStartupPerms = useCallback(
    (perms: StartupPermissions) =>
      commitIfChanged("startupPerms", setStartupPerms, perms, true),
    [commitIfChanged]
  );
  const commitEngine = useCallback(
    (eng: EngineStatus) => {
      commitIfChanged("engine", setEngine, eng);
      commitStartupPerms(extractPermissions(eng));
    },
    [commitIfChanged, commitStartupPerms]
  );
  const commitPreflight = useCallback(
    (pf: PreflightReport) => commitIfChanged("preflight", setPreflight, pf),
    [commitIfChanged]
  );
  const commitGuardHealth = useCallback(
    (gh: GuardHealth) => commitIfChanged("guardHealth", setGuardHealth, gh),
    [commitIfChanged]
  );
  const commitRuntime = useCallback(
    (rt: AccountRuntimeInfo[]) => commitIfChanged("runtime", setRuntime, rt, true),
    [commitIfChanged]
  );
  const commitServiceRuntime = useCallback(
    (srt: ServiceAccountRuntimeInfo[]) =>
      commitIfChanged("serviceRuntime", setServiceRuntime, srt, true),
    [commitIfChanged]
  );
  const commitAntigravityStatus = useCallback(
    (ag: AntigravityClashStatus) =>
      commitIfChanged("antigravityStatus", setAntigravityStatus, ag),
    [commitIfChanged]
  );
  const commitMagpieBridge = useCallback(
    (mb: MagpieBridgeStatus) => commitIfChanged("magpieBridge", setMagpieBridge, mb),
    [commitIfChanged]
  );
  const commitHardwareSlotsOverview = useCallback(
    (hw: HardwareSlotsOverview) =>
      commitIfChanged("hardwareSlotsOverview", setHardwareSlotsOverview, hw),
    [commitIfChanged]
  );
  const commitSecurityGuards = useCallback(
    (sg: SecurityGuardReport) => commitIfChanged("securityGuards", setSecurityGuards, sg),
    [commitIfChanged]
  );
  const commitLogs = useCallback(
    (lines: string[]) => commitIfChanged("logs", setLogs, lines, true),
    [commitIfChanged]
  );
  const commitPendingLogin = useCallback(
    (pl: PendingLoginUrl | null) =>
      commitIfChanged("pendingLogin", setPendingLogin, pl, true),
    [commitIfChanged]
  );

  const dismissToast = useCallback(() => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
      toastTimerRef.current = null;
    }
    setToast(null);
  }, []);

  const showToast = useCallback((ok: boolean, message: string, detail?: string | null) => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    const id = Date.now();
    setToast({ id, ok, message, detail });
    toastTimerRef.current = window.setTimeout(() => {
      setToast((prev) => (prev?.id === id ? null : prev));
      toastTimerRef.current = null;
    }, 5200);
  }, []);

  const hydrateSecondaryData = useCallback(
    async (isInitialBoot = false) => {
      const [engRes, pfRes, rtRes, plRes, sgRes, mbRes, srtRes, agRes, hwRes, ghRes, trRes] =
        await Promise.allSettled([
          api.getEngineStatus(),
          api.getPreflight(),
          api.getAccountsRuntime(),
          api.getPendingLoginUrl(),
          api.getSecurityGuards(),
          api.getMagpieBridgeStatus(),
          api.getServiceAccountsRuntime(),
          api.getAntigravityClashStatus(),
          api.getHardwareSlotsOverview(),
          api.getGuardHealth(),
          api.getTrafficSnapshot(),
        ]);
      if (engRes.status === "fulfilled") {
        commitEngine(engRes.value);
        setEngineChecked(true);
        prevBtmDisabledRef.current = !!engRes.value.autostartDisabledBySystem;
      }
      if (trRes.status === "fulfilled") {
        setTraffic(trRes.value);
      }
      if (pfRes.status === "fulfilled") {
        commitPreflight(pfRes.value);
        if (
          isInitialBoot &&
          !pfRes.value.allCriticalReady &&
          lastNotificationNonceRef.current === 0
        ) {
          setTab("preflight");
        }
      }
      if (rtRes.status === "fulfilled") commitRuntime(rtRes.value);
      if (plRes.status === "fulfilled") commitPendingLogin(plRes.value);
      if (sgRes.status === "fulfilled") commitSecurityGuards(sgRes.value);
      if (mbRes.status === "fulfilled") {
        commitMagpieBridge(mbRes.value);
        prevSigninActiveRef.current = !!mbRes.value.activeSigninSlot;
      }
      if (srtRes.status === "fulfilled") commitServiceRuntime(srtRes.value);
      if (agRes.status === "fulfilled") commitAntigravityStatus(agRes.value);
      if (hwRes.status === "fulfilled" && hwRes.value) {
        commitHardwareSlotsOverview(hwRes.value);
      }
      if (ghRes.status === "fulfilled") commitGuardHealth(ghRes.value);
    },
    [
      commitAntigravityStatus,
      commitEngine,
      commitGuardHealth,
      commitHardwareSlotsOverview,
      commitMagpieBridge,
      commitPendingLogin,
      commitPreflight,
      commitRuntime,
      commitSecurityGuards,
      commitServiceRuntime,
    ]
  );

  const refreshAll = useCallback(async () => {
    try {
      const st = await api.getState();
      commitState(st);
      await hydrateSecondaryData(false);
    } catch (err) {
      setEngineChecked(true);
      showToast(false, "加载状态失败", String(err));
    }
  }, [commitState, hydrateSecondaryData, showToast]);

  // Targeted domain refreshers avoid hammering unrelated backend subsystems on every mutation.
  const refreshEngineAndState = useCallback(async () => {
    const [stRes, engRes, ghRes] = await Promise.allSettled([
      api.getState(),
      api.getEngineStatus(),
      api.getGuardHealth(),
    ]);
    if (stRes.status === "fulfilled") commitState(stRes.value);
    if (engRes.status === "fulfilled") commitEngine(engRes.value);
    if (ghRes.status === "fulfilled") commitGuardHealth(ghRes.value);
  }, [commitEngine, commitGuardHealth, commitState]);

  const refreshClaudeDomain = useCallback(
    async (includeState = true) => {
      const [stRes, engRes, rtRes, mbRes, hwRes] = await Promise.allSettled([
        includeState ? api.getState() : Promise.resolve(null),
        api.getEngineStatus(),
        api.getAccountsRuntime(),
        api.getMagpieBridgeStatus(),
        api.getHardwareSlotsOverview(),
      ]);
      if (stRes.status === "fulfilled" && stRes.value) commitState(stRes.value);
      if (engRes.status === "fulfilled") commitEngine(engRes.value);
      if (rtRes.status === "fulfilled") commitRuntime(rtRes.value);
      if (mbRes.status === "fulfilled") {
        commitMagpieBridge(mbRes.value);
        prevSigninActiveRef.current = !!mbRes.value.activeSigninSlot;
      }
      if (hwRes.status === "fulfilled" && hwRes.value) {
        commitHardwareSlotsOverview(hwRes.value);
      }
    },
    [
      commitEngine,
      commitHardwareSlotsOverview,
      commitMagpieBridge,
      commitRuntime,
      commitState,
    ]
  );

  const refreshHardwareDomain = useCallback(
    async (includeState = true) => {
      const [stRes, engRes, hwRes, mbRes] = await Promise.allSettled([
        includeState ? api.getState() : Promise.resolve(null),
        api.getEngineStatus(),
        api.getHardwareSlotsOverview(),
        api.getMagpieBridgeStatus(),
      ]);
      if (stRes.status === "fulfilled" && stRes.value) commitState(stRes.value);
      if (engRes.status === "fulfilled") commitEngine(engRes.value);
      if (hwRes.status === "fulfilled" && hwRes.value) {
        commitHardwareSlotsOverview(hwRes.value);
      }
      if (mbRes.status === "fulfilled") commitMagpieBridge(mbRes.value);
    },
    [commitEngine, commitHardwareSlotsOverview, commitMagpieBridge, commitState]
  );

  const refreshAntigravityDomain = useCallback(
    async (includeState = true) => {
      const [stRes, engRes, srtRes, agRes] = await Promise.allSettled([
        includeState ? api.getState() : Promise.resolve(null),
        api.getEngineStatus(),
        api.getServiceAccountsRuntime(),
        api.getAntigravityClashStatus(),
      ]);
      if (stRes.status === "fulfilled" && stRes.value) commitState(stRes.value);
      if (engRes.status === "fulfilled") commitEngine(engRes.value);
      if (srtRes.status === "fulfilled") commitServiceRuntime(srtRes.value);
      if (agRes.status === "fulfilled") commitAntigravityStatus(agRes.value);
    },
    [commitAntigravityStatus, commitEngine, commitServiceRuntime, commitState]
  );

  const refreshPreflightPoll = useCallback(async () => {
    const [pfRes, engRes, ghRes] = await Promise.allSettled([
      api.getPreflight(),
      api.getEngineStatus(),
      api.getGuardHealth(),
    ]);
    if (pfRes.status === "fulfilled") commitPreflight(pfRes.value);
    if (engRes.status === "fulfilled") commitEngine(engRes.value);
    if (ghRes.status === "fulfilled") commitGuardHealth(ghRes.value);
  }, [commitEngine, commitGuardHealth, commitPreflight]);

  const refreshPreflightDomain = useCallback(async () => {
    const [stRes, pfRes, engRes, ghRes, sgRes] = await Promise.allSettled([
      api.getState(),
      api.getPreflight(),
      api.getEngineStatus(),
      api.getGuardHealth(),
      api.getSecurityGuards(),
    ]);
    if (stRes.status === "fulfilled") commitState(stRes.value);
    if (pfRes.status === "fulfilled") commitPreflight(pfRes.value);
    if (engRes.status === "fulfilled") commitEngine(engRes.value);
    if (ghRes.status === "fulfilled") commitGuardHealth(ghRes.value);
    if (sgRes.status === "fulfilled") commitSecurityGuards(sgRes.value);
  }, [commitEngine, commitGuardHealth, commitPreflight, commitSecurityGuards, commitState]);

  const refreshDiagnosticsDomain = useCallback(async () => {
    const [sgRes, pfRes, ghRes] = await Promise.allSettled([
      api.getSecurityGuards(),
      api.getPreflight(),
      api.getGuardHealth(),
    ]);
    if (sgRes.status === "fulfilled") commitSecurityGuards(sgRes.value);
    if (pfRes.status === "fulfilled") commitPreflight(pfRes.value);
    if (ghRes.status === "fulfilled") commitGuardHealth(ghRes.value);
  }, [commitGuardHealth, commitPreflight, commitSecurityGuards]);

  const handleRestartApp = useCallback(async () => {
    setRestarting(true);
    try {
      await api.restartApp();
    } catch (err) {
      setRestarting(false);
      showToast(false, "重启应用失败", String(err));
    }
  }, [showToast]);

  const handleSyncReloadEngine = useCallback(async () => {
    setSyncReloading(true);
    try {
      const eng = await api.startOrReloadEngine();
      commitEngine(eng);
      await refreshEngineAndState();
      showToast(true, "已同步配置并重载后台 sing-box 引擎");
    } catch (err) {
      showToast(false, "同步重载引擎失败", String(err));
    } finally {
      setSyncReloading(false);
    }
  }, [commitEngine, refreshEngineAndState, showToast]);

  const handleSwitchClashDetour = useCallback(
    async (preferredProxy?: string | null) => {
      setSwitchingClashDetour(true);
      try {
        const res = await api.switchClashDetourNode(preferredProxy);
        await refreshEngineAndState();
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "切换 Clash 跳板节点失败", String(err));
      } finally {
        setSwitchingClashDetour(false);
      }
    },
    [refreshEngineAndState, showToast]
  );

  const handleLaunchMiddlewareApp = useCallback(
    async (middlewareId: string, label: string) => {
      setLaunchingMiddlewareId(middlewareId);
      try {
        const res = await api.launchMiddlewareApp(middlewareId);
        await refreshEngineAndState();
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, `启动 ${label} 失败`, String(err));
      } finally {
        setLaunchingMiddlewareId(null);
      }
    },
    [refreshEngineAndState, showToast]
  );

  const handleDismissMiddlewareDemand = useCallback(
    async (middlewareId: string) => {
      try {
        const eng = await api.dismissMiddlewareDemand(middlewareId);
        commitEngine(eng);
      } catch {
        // ignore dismiss error
      }
    },
    [commitEngine]
  );

  const handleSweepHealthNow = useCallback(async () => {
    setSweepingHealth(true);
    try {
      const eng = await api.triggerLiveHealthSweep();
      commitEngine(eng);
      const bad = eng.activePorts.filter((p) => p.health === "unhealthy");
      if (bad.length > 0) {
        showToast(
          false,
          `巡检发现 ${bad.length} 个代理通道掉线`,
          bad
            .slice(0, 2)
            .map((p) => `${p.accountName} (:${p.port})：${p.healthDetail ?? "连接失败"}`)
            .join("；")
        );
      } else {
        showToast(
          true,
          `全部 ${eng.activePorts.length} 个活跃代理通道心跳正常`,
          `后台每 ${eng.monitorIntervalSecs ?? 30} 秒自动持续巡检`
        );
      }
    } catch (err) {
      showToast(false, "实时巡检失败", String(err));
    } finally {
      setSweepingHealth(false);
    }
  }, [commitEngine, showToast]);

  const runningInAppBundle = Boolean(startupPerms?.appBundlePath);
  const appManagementGranted = Boolean(startupPerms?.appManagementGranted);
  const appManagementNeedsRestart = Boolean(startupPerms?.appManagementNeedsRestart);
  const singboxInstalled = Boolean(startupPerms?.singboxInstalled);
  const autostartInstalled = Boolean(startupPerms?.autostartInstalled);
  const autostartLoaded = Boolean(startupPerms?.autostartLoaded);
  const autostartDisabledBySystem = Boolean(startupPerms?.autostartDisabledBySystem);

  // Unbundled dev builds (`pnpm tauri dev`) cannot be granted App Management as "Isola" in macOS TCC.
  const appManagementReady =
    startupPerms !== null &&
    (!runningInAppBundle || (appManagementGranted && !appManagementNeedsRestart));
  const requireAutostart = state?.persistence?.singboxAutostart ?? true;
  const requireAutostartRef = useRef(requireAutostart);
  requireAutostartRef.current = requireAutostart;
  const autostartReady =
    !requireAutostart ||
    (autostartInstalled && autostartLoaded && !autostartDisabledBySystem);
  const showPermissionGate =
    engineChecked &&
    (!startupPerms || !appManagementReady || !singboxInstalled || !autostartReady);

  const handleOpenAppManagementFromGate = useCallback(async () => {
    setGateBusy(true);
    setGateError(null);
    try {
      const res = await api.openMacosAppManagement();
      showToast(res.ok, res.message, res.detail);
      const perms = await api.getStartupPermissions();
      commitStartupPerms(perms);
    } catch (err) {
      setGateError(String(err));
    } finally {
      setGateBusy(false);
    }
  }, [commitStartupPerms, showToast]);

  const handleRevealAppFromGate = useCallback(async () => {
    try {
      const res = await api.revealAppInFinder();
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      setGateError(String(err));
    }
  }, [showToast]);

  const handleInstallSingboxFromGate = useCallback(async () => {
    setGateBusy(true);
    setGateError(null);
    try {
      const proxyArg = gateDownloadProxy.trim() || undefined;
      const res = await api.executePreflightAction("install_singbox", proxyArg);
      const perms = await api.getStartupPermissions();
      commitStartupPerms(perms);
      void refreshAll();
      if (res.ok) {
        showToast(true, res.message, res.detail);
      } else {
        setGateError(res.detail || res.message);
      }
    } catch (err) {
      setGateError(String(err));
    } finally {
      setGateBusy(false);
    }
  }, [commitStartupPerms, gateDownloadProxy, refreshAll, showToast]);

  const handleRetryStartupFromGate = useCallback(async () => {
    setGateBusy(true);
    setGateError(null);
    setStartupError(null);
    try {
      const [st, perms] = await Promise.all([
        api.getState(),
        api.getStartupPermissions(),
      ]);
      commitState(st);
      commitStartupPerms(perms);
      prevBtmDisabledRef.current = !!perms.autostartDisabledBySystem;
    } catch (err) {
      setStartupError(String(err));
    } finally {
      setGateBusy(false);
    }
  }, [commitStartupPerms, commitState]);

  const handleEnableAutostartFromGate = useCallback(async () => {
    setGateBusy(true);
    setGateError(null);
    try {
      const res = await api.setSingboxAutostart(true);
      const perms = await api.getStartupPermissions();
      commitStartupPerms(perms);
      void refreshAll();
      if (res.ok) {
        showToast(true, res.message, res.detail);
      } else {
        setGateError(res.detail || res.message);
      }
    } catch (err) {
      setGateError(String(err));
    } finally {
      setGateBusy(false);
    }
  }, [commitStartupPerms, refreshAll, showToast]);

  // While the mandatory permission gate is blocking the app:
  // 1) Hide any native child checker webview so nothing sits above the mask.
  // 2) Poll lightweight permission status every 1.5s (non-overlapping, paused when hidden,
  //    off main thread, zero Clash/Docker calls) to detect App Management & Login Items toggles.
  useEffect(() => {
    if (!showPermissionGate) return;
    void api.embedHideCheckerView().catch(() => {});
    let cancelled = false;
    let timer: number | null = null;

    const pollOnce = async () => {
      try {
        const perms = await api.getStartupPermissions();
        if (cancelled) return;
        const wasDisabled = prevBtmDisabledRef.current;
        prevBtmDisabledRef.current = perms.autostartDisabledBySystem;
        commitStartupPerms(perms);
        setStartupError(null);
        const inAppBundle = Boolean(perms.appBundlePath);
        const appMgmtOk =
          !inAppBundle || (perms.appManagementGranted && !perms.appManagementNeedsRestart);
        const singboxOk = Boolean(perms.singboxInstalled);
        const autostartOk =
          !requireAutostartRef.current ||
          (perms.autostartInstalled &&
            perms.autostartLoaded &&
            !perms.autostartDisabledBySystem);
        if (appMgmtOk && singboxOk && autostartOk) {
          setGateError(null);
          await refreshAll();
          return;
        }
        // User just turned the Login Items switch ON in macOS System Settings -> auto-bootstrap!
        if (
          appMgmtOk &&
          singboxOk &&
          wasDisabled &&
          !perms.autostartDisabledBySystem &&
          perms.autostartInstalled &&
          !perms.autostartLoaded &&
          !autoReenablingRef.current
        ) {
          autoReenablingRef.current = true;
          try {
            await api.setSingboxAutostart(true);
            await refreshAll();
          } catch {
            // ignore; user can click verify button
          } finally {
            autoReenablingRef.current = false;
          }
        }
      } catch {
        // ignore transient poll errors
      }
    };

    const schedule = () => {
      if (cancelled || document.hidden) return;
      timer = window.setTimeout(async () => {
        if (cancelled || document.hidden) return;
        await pollOnce();
        if (!cancelled && !document.hidden) schedule();
      }, 1500);
    };

    const onVisibility = () => {
      if (document.hidden) {
        if (timer !== null) {
          window.clearTimeout(timer);
          timer = null;
        }
      } else if (!cancelled && timer === null) {
        void pollOnce().finally(() => {
          if (!cancelled && !document.hidden && timer === null) schedule();
        });
      }
    };

    schedule();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [showPermissionGate, commitStartupPerms, refreshAll]);

  // Fast two-phase bootstrap:
  // Phase 1 (~15-30ms): fetch persisted state + lightweight permission check, render real UI,
  // then reveal the initially hidden native window so there is ZERO blank white screen on launch/restart.
  // Phase 2: hydrate all heavier live inspections in parallel on Tokio worker threads.
  useEffect(() => {
    let revealed = false;
    let rafFallbackTimer: number | null = null;
    const revealNow = () => {
      if (revealed) return;
      revealed = true;
      if (rafFallbackTimer !== null) {
        window.clearTimeout(rafFallbackTimer);
        rafFallbackTimer = null;
      }
      void api.revealMainWindow().catch(() => {});
    };
    const revealAfterPaint = () => {
      if (revealed) return;
      // On macOS, a hidden WKWebView (`visible: false`) may throttle/defer rAF; arm a short
      // direct timer so the window still reveals immediately after React commits.
      if (rafFallbackTimer === null) {
        rafFallbackTimer = window.setTimeout(revealNow, 45);
      }
      requestAnimationFrame(() => {
        requestAnimationFrame(revealNow);
      });
    };
    const revealFallbackTimer = window.setTimeout(revealNow, 180);

    void Promise.all([api.getState(), api.getStartupPermissions()])
      .then(([st, perms]) => {
        commitState(st);
        commitStartupPerms(perms);
        prevBtmDisabledRef.current = !!perms.autostartDisabledBySystem;
        setStartupError(null);
        setEngineChecked(true);
      })
      .catch((err) => {
        setStartupError(String(err));
        setEngineChecked(true);
        showToast(false, "加载状态失败", String(err));
      })
      .finally(() => {
        window.clearTimeout(revealFallbackTimer);
        revealAfterPaint();
      });

    void api
      .getAppInstallContext()
      .then((ctx) => setInstallContext(ctx))
      .catch(() => {});

    void hydrateSecondaryData(true);

    return () => {
      window.clearTimeout(revealFallbackTimer);
      if (rafFallbackTimer !== null) {
        window.clearTimeout(rafFallbackTimer);
      }
    };
  }, [commitStartupPerms, commitState, hydrateSecondaryData, showToast]);

  // Subscribe to instant push updates from the 24/7 background heartbeat monitor & traffic collector
  useEffect(() => {
    let disposed = false;
    let unlistenHealth: (() => void) | null = null;
    let unlistenTraffic: (() => void) | null = null;
    void listen<EngineStatus>("proxy-health-updated", (ev) => {
      if (!disposed && ev.payload) {
        commitEngine(ev.payload);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenHealth = fn;
    });
    void listen<TrafficSnapshot>("traffic-updated", (ev) => {
      if (!disposed && ev.payload) {
        setTraffic(ev.payload);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenTraffic = fn;
    });
    return () => {
      disposed = true;
      if (unlistenHealth) unlistenHealth();
      if (unlistenTraffic) unlistenTraffic();
    };
  }, [commitEngine]);

  const switchTab = useCallback(
    (nextTab: Tab) => {
      setTab(nextTab);
      if (nextTab === "diagnostics") {
        void Promise.allSettled([api.getLogs(200), api.getSecurityGuards()]).then(
          ([logsRes, sgRes]) => {
            if (logsRes.status === "fulfilled") commitLogs(logsRes.value);
            if (sgRes.status === "fulfilled") commitSecurityGuards(sgRes.value);
          }
        );
      } else if (nextTab === "preflight") {
        void refreshPreflightPoll();
      } else if (nextTab === "settings") {
        void api
          .getAppInstallContext()
          .then((ctx) => setInstallContext(ctx))
          .catch(() => {});
      } else if (nextTab === "claude") {
        void Promise.allSettled([
          api.getAccountsRuntime(),
          api.getMagpieBridgeStatus(),
          api.getHardwareSlotsOverview(),
        ]).then(([rtRes, mbRes, hwRes]) => {
          if (rtRes.status === "fulfilled") commitRuntime(rtRes.value);
          if (mbRes.status === "fulfilled") {
            commitMagpieBridge(mbRes.value);
            prevSigninActiveRef.current = !!mbRes.value.activeSigninSlot;
          }
          if (hwRes.status === "fulfilled" && hwRes.value) {
            commitHardwareSlotsOverview(hwRes.value);
          }
        });
      } else if (nextTab === "antigravity") {
        void Promise.allSettled([
          api.getServiceAccountsRuntime(),
          api.getAntigravityClashStatus(),
        ]).then(([srtRes, agRes]) => {
          if (srtRes.status === "fulfilled") commitServiceRuntime(srtRes.value);
          if (agRes.status === "fulfilled") commitAntigravityStatus(agRes.value);
        });
      } else if (nextTab === "nodes") {
        void api.getTrafficSnapshot().then(setTraffic).catch(() => {});
      } else if (nextTab === "settings") {
        void refreshPreflightDomain();
      }
    },
    [
      commitAntigravityStatus,
      commitHardwareSlotsOverview,
      commitLogs,
      commitMagpieBridge,
      commitRuntime,
      commitSecurityGuards,
      commitServiceRuntime,
      refreshPreflightDomain,
      refreshPreflightPoll,
    ]
  );

  const handleJumpToResource = useCallback(
    (targetTab: Tab, targetId: string) => {
      switchTab(targetTab);
      setFocusRequest({ tab: targetTab, targetId, nonce: Date.now() });
    },
    [switchTab]
  );

  const handleNotificationClick = useCallback(
    (target: NotificationClickTarget | null | undefined) => {
      if (!target) return;
      if (target.nonce > 0 && target.nonce <= lastNotificationNonceRef.current) {
        return;
      }
      if (target.nonce > 0) {
        lastNotificationNonceRef.current = target.nonce;
      }
      const validTabs: Tab[] = [
        "preflight",
        "claude",
        "antigravity",
        "nodes",
        "diagnostics",
        "settings",
      ];
      const destTab: Tab = validTabs.includes(target.tab as Tab)
        ? (target.tab as Tab)
        : "nodes";

      // Immediately refresh live engine status so Clash detour banner & node cards reflect the latest sweep
      void api.getEngineStatus().then(commitEngine).catch(() => {});

      if (target.targetId) {
        handleJumpToResource(destTab, target.targetId);
      } else {
        switchTab(destTab);
      }

      if (target.kind === "clash_detour") {
        setClashBannerFlash(true);
        if (clashBannerFlashTimerRef.current !== null) {
          window.clearTimeout(clashBannerFlashTimerRef.current);
        }
        clashBannerFlashTimerRef.current = window.setTimeout(() => {
          setClashBannerFlash(false);
          clashBannerFlashTimerRef.current = null;
        }, 1850);
      } else if (target.kind === "clash_switched" && target.clashLeaf) {
        showToast(
          true,
          `已自动切换 Clash 节点至「${target.clashLeaf}」`,
          "已定位到恢复的代理节点详情"
        );
      }
    },
    [commitEngine, handleJumpToResource, showToast, switchTab]
  );

  // Route native macOS notification clicks (and cold-launch clicks) directly to the relevant Isola detail view,
  // and surface in-app toast feedback whenever the monitor auto-switches a dead Clash node.
  useEffect(() => {
    let disposed = false;
    let unlistenNotif: (() => void) | null = null;
    let unlistenClashSwitch: (() => void) | null = null;

    void listen<NotificationClickTarget>("notification-clicked", (ev) => {
      if (!disposed && ev.payload) {
        handleNotificationClick(ev.payload);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenNotif = fn;
    });

    void listen<ClashAutoSwitchEvent>("clash-auto-switched", (ev) => {
      if (!disposed && ev.payload) {
        const sw = ev.payload;
        const lat = sw.latencyMs ? ` (${sw.latencyMs}ms)` : "";
        const scope =
          sw.recoveredCount === 0
            ? `已切离离线节点${lat}，上游通道继续验证中`
            : sw.recoveredCount === 1
            ? `${sw.label} (:${sw.port}) 已恢复${lat}`
            : `${sw.label} 等 ${sw.recoveredCount} 个通道已恢复${lat}`;
        showToast(
          true,
          `已自动切换 Clash 节点：${sw.oldLeaf} → ${sw.newProxy}`,
          `代理组 ${sw.group} · ${scope}`
        );
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenClashSwitch = fn;
    });

    void api
      .takePendingNotificationTarget()
      .then((pending) => {
        if (!disposed && pending) {
          handleNotificationClick(pending);
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (unlistenNotif) unlistenNotif();
      if (unlistenClashSwitch) unlistenClashSwitch();
      if (clashBannerFlashTimerRef.current !== null) {
        window.clearTimeout(clashBannerFlashTimerRef.current);
        clashBannerFlashTimerRef.current = null;
      }
    };
  }, [handleNotificationClick, showToast]);

  const focusNodeRequest = useMemo(() => {
    if (focusRequest?.tab === "nodes" && focusRequest.targetId.startsWith("node:")) {
      return { nodeId: focusRequest.targetId.slice(5), nonce: focusRequest.nonce };
    }
    return null;
  }, [focusRequest]);

  useEffect(() => {
    if (!focusRequest || tab !== focusRequest.tab) return;
    if (tab !== "preflight" && tab !== "diagnostics" && !state) return;
    let cancelled = false;
    let attempts = 0;
    let retryTimer: number | null = null;

    const tryLocate = () => {
      if (cancelled) return;
      const escaped =
        typeof CSS !== "undefined" && typeof CSS.escape === "function"
          ? CSS.escape(focusRequest.targetId)
          : focusRequest.targetId.replace(/["\\]/g, "\\$&");
      const el = document.querySelector<HTMLElement>(`[data-focus-target="${escaped}"]`);
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        el.classList.remove("focus-flash");
        void el.offsetWidth;
        el.classList.add("focus-flash");
        window.setTimeout(() => {
          el.classList.remove("focus-flash");
        }, 1850);
        setFocusRequest((cur) => (cur?.nonce === focusRequest.nonce ? null : cur));
        return;
      }
      attempts += 1;
      if (attempts < 16) {
        retryTimer = window.setTimeout(tryLocate, 80);
      } else {
        setFocusRequest((cur) => (cur?.nonce === focusRequest.nonce ? null : cur));
      }
    };

    const rafId = requestAnimationFrame(tryLocate);
    return () => {
      cancelled = true;
      cancelAnimationFrame(rafId);
      if (retryTimer !== null) window.clearTimeout(retryTimer);
    };
  }, [focusRequest, tab, state, magpieBridge]);

  // Adaptive, visibility-aware, tab-scoped 4s background poller with single batched commit
  // and equality-checked setters (zero React re-renders when state is unchanged!).
  useEffect(() => {
    if (showPermissionGate) return;
    let cancelled = false;
    let timer: number | null = null;

    const pollOnce = async () => {
      const currentTab = tabRef.current;
      const pollClaude = currentTab === "claude" || prevSigninActiveRef.current;
      const pollAntigravity = currentTab === "antigravity";

      const [engRes, ghRes, plRes, rtRes, mbRes, srtRes, agRes] =
        await Promise.allSettled([
          api.getEngineStatus(),
          api.getGuardHealth(),
          api.getPendingLoginUrl(),
          pollClaude ? api.getAccountsRuntime() : Promise.resolve(null),
          pollClaude ? api.getMagpieBridgeStatus() : Promise.resolve(null),
          pollAntigravity ? api.getServiceAccountsRuntime() : Promise.resolve(null),
          pollAntigravity ? api.getAntigravityClashStatus() : Promise.resolve(null),
        ]);

      if (cancelled) return;

      let signinTransitioned = false;
      if (engRes.status === "fulfilled") commitEngine(engRes.value);
      if (ghRes.status === "fulfilled") commitGuardHealth(ghRes.value);
      if (plRes.status === "fulfilled") commitPendingLogin(plRes.value);
      if (rtRes.status === "fulfilled" && rtRes.value) commitRuntime(rtRes.value);
      if (srtRes.status === "fulfilled" && srtRes.value) {
        commitServiceRuntime(srtRes.value);
      }
      if (agRes.status === "fulfilled" && agRes.value) {
        commitAntigravityStatus(agRes.value);
      }
      if (mbRes.status === "fulfilled" && mbRes.value) {
        const wasActive = prevSigninActiveRef.current;
        const nowActive = !!mbRes.value.activeSigninSlot;
        prevSigninActiveRef.current = nowActive;
        commitMagpieBridge(mbRes.value);
        signinTransitioned = wasActive && !nowActive;
      }

      if (signinTransitioned) {
        // Sign-in slot completed or expired -> refresh state & engine ports immediately
        const [stRes, nextEngRes] = await Promise.allSettled([
          api.getState(),
          api.getEngineStatus(),
        ]);
        if (!cancelled) {
          if (stRes.status === "fulfilled") commitState(stRes.value);
          if (nextEngRes.status === "fulfilled") commitEngine(nextEngRes.value);
        }
      }
    };

    const schedule = () => {
      if (cancelled || document.hidden) return;
      timer = window.setTimeout(async () => {
        if (cancelled || document.hidden) return;
        await pollOnce();
        if (!cancelled && !document.hidden) schedule();
      }, 4000);
    };

    const onVisibility = () => {
      if (document.hidden) {
        if (timer !== null) {
          window.clearTimeout(timer);
          timer = null;
        }
      } else if (!cancelled && timer === null) {
        void pollOnce().finally(() => {
          if (!cancelled && !document.hidden && timer === null) schedule();
        });
      }
    };

    schedule();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [
    showPermissionGate,
    commitAntigravityStatus,
    commitEngine,
    commitGuardHealth,
    commitMagpieBridge,
    commitPendingLogin,
    commitRuntime,
    commitServiceRuntime,
    commitState,
  ]);

  // macOS native keyboard shortcuts: Cmd+1..5 switches sidebar tabs, Cmd+R refreshes state cleanly
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (showPermissionGate || !engineChecked) return;
      const target = e.target as HTMLElement | null;
      const isEditing =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      const key = e.key.toLowerCase();
      if (key === "r") {
        e.preventDefault();
        void refreshAll();
        return;
      }
      if (isEditing) return;
      const tabOrder: Tab[] = [
        "preflight",
        "claude",
        "antigravity",
        "nodes",
        "diagnostics",
        "settings",
      ];
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < tabOrder.length) {
        e.preventDefault();
        switchTab(tabOrder[idx]);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showPermissionGate, engineChecked, refreshAll, switchTab]);

  // Poll hardware slot container status gently every 8s while viewing Claude tab (paused when hidden or gated)
  useEffect(() => {
    if (tab !== "claude" || showPermissionGate) return;
    let cancelled = false;
    let timer: number | null = null;

    const pollOnce = async () => {
      try {
        const hw = await api.getHardwareSlotsOverview();
        if (!cancelled && hw) commitHardwareSlotsOverview(hw);
      } catch {
        // ignore transient errors
      }
    };

    const schedule = () => {
      if (cancelled || document.hidden) return;
      timer = window.setTimeout(async () => {
        if (cancelled || document.hidden) return;
        await pollOnce();
        if (!cancelled && !document.hidden) schedule();
      }, 8000);
    };

    const onVisibility = () => {
      if (document.hidden) {
        if (timer !== null) {
          window.clearTimeout(timer);
          timer = null;
        }
      } else if (!cancelled && timer === null) {
        void pollOnce().finally(() => {
          if (!cancelled && !document.hidden && timer === null) schedule();
        });
      }
    };

    schedule();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [tab, showPermissionGate, commitHardwareSlotsOverview]);

  const handlePreflightAction = useCallback(
    async (actionId: string, downloadProxy?: string): Promise<ActionFeedback> => {
      try {
        const res = await api.executePreflightAction(actionId, downloadProxy);
        showToast(res.ok, res.message, res.detail);
        await refreshPreflightDomain();
        return res;
      } catch (err) {
        const msg = String(err);
        showToast(false, "操作未完成", msg);
        return { ok: false, message: msg, detail: null };
      }
    },
    [refreshPreflightDomain, showToast]
  );

  const handleImportLegacy = useCallback(async () => {
    try {
      const res = await api.importLegacyNodes();
      if (res.imported.length > 0) {
        showToast(
          true,
          `成功导入 ${res.imported.length} 个旧节点` +
            (res.skippedDuplicates > 0
              ? `（跳过 ${res.skippedDuplicates} 个已存在节点）`
              : ""),
          "前往「IP 节点池」「Claude 配置」或「Antigravity 配置」即可绑定并测试"
        );
      } else {
        showToast(
          true,
          `全部 ${res.skippedDuplicates} 个旧节点已在节点池中，未重复导入`
        );
      }
      await refreshPreflightDomain();
    } catch (err) {
      showToast(false, "导入旧节点失败", String(err));
    }
  }, [refreshPreflightDomain, showToast]);

  const handleResetTrafficStats = useCallback(
    async (scope: "all" | "today" | "node" | "ip", target?: string | null) => {
      try {
        const next = await api.resetTrafficStats(scope, target);
        setTraffic(next);
        const label =
          scope === "all"
            ? "已清零全部节点与 IP 流量统计"
            : scope === "today"
            ? "已清零今日流量统计"
            : scope === "ip"
            ? `已清零出口 IP「${target ?? ""}」的流量统计`
            : "已清零该节点的流量统计";
        showToast(true, label);
      } catch (err) {
        showToast(false, "清零流量统计失败", String(err));
      }
    },
    [showToast]
  );

  const handleCopyText = useCallback(
    (text: string, label: string) => {
      void navigator.clipboard
        .writeText(text)
        .then(() => {
          const preview = text.includes("\n")
            ? `共 ${text.split("\n").filter(Boolean).length} 条链接`
            : text.length > 72
            ? `${text.slice(0, 72)}…`
            : text;
          showToast(true, `已复制${label}`, preview);
        })
        .catch((err) => {
          showToast(false, `复制${label}失败`, String(err));
        });
    },
    [showToast]
  );

  const handleExportNodes = useCallback(
    async (nodeIds?: string[] | null) => {
      try {
        const res = await api.exportNodeLinks(nodeIds);
        if (res.items.length === 0 && res.errors.length > 0) {
          showToast(false, "导出节点失败", res.errors.join("；"));
        }
        return res;
      } catch (err) {
        showToast(false, "导出节点失败", String(err));
        throw err;
      }
    },
    [showToast]
  );

  const handleProbeNode = useCallback(
    async (nodeId: string) => {
      try {
        const res = await api.probeNode(nodeId);
        await refreshEngineAndState();
        if (res.ok) {
          const agg = res.ipReport;
          const bits: string[] = [];
          if (agg?.compositeScore !== null && agg?.compositeScore !== undefined) {
            bits.push(`多源综合 ${agg.compositeScore} 分 (${agg.verdictLabel.split(" · ")[0]})`);
          }
          if (agg?.ipTypeConsensus === "residential") bits.push("家庭住宅IP");
          else if (agg?.ipTypeConsensus === "datacenter") bits.push("机房IP");
          else if (agg?.ipTypeConsensus === "mixed") bits.push("⚠️ 属性存在分歧");
          if (agg?.anyDnsLeaked) bits.push("⚠️ DNS 泄露");
          else if (agg && agg.dnsSources.length > 0) bits.push("双DNS无泄露");
          showToast(
            true,
            `多源并发检测完成 · 出口 ${res.exitIp ?? "-"}`,
            [
              `Anthropic API 401 (${res.apiLatencyMs ?? 0}ms)`,
              ...bits,
              "遥测拦截生效",
            ].join(" · ")
          );
        } else {
          showToast(false, "节点探测未通过", res.error);
        }
      } catch (err) {
        showToast(false, "节点探测失败", String(err));
      }
    },
    [refreshEngineAndState, showToast]
  );

  const handleOpenCheckers = useCallback(
    async (nodeId: string, urls?: string[]) => {
      try {
        const res = await api.openNodeCheckerBrowsers(nodeId, urls);
        await refreshEngineAndState();
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "打开隔离复核网页失败", String(err));
      }
    },
    [refreshEngineAndState, showToast]
  );

  const handleAddCheckerSite = useCallback(
    async (name: string, url: string, requiresHumanVerification: boolean) => {
      try {
        const next = await api.addCheckerSite(name, url, requiresHumanVerification);
        commitState(next);
        showToast(true, `已添加自定义检测站「${name}」`, url);
      } catch (err) {
        showToast(false, "添加检测站失败", String(err));
        throw err;
      }
    },
    [commitState, showToast]
  );

  const handleToggleCheckerSite = useCallback(
    async (siteId: string, enabled: boolean) => {
      try {
        const next = await api.toggleCheckerSite(siteId, enabled);
        commitState(next);
      } catch (err) {
        showToast(false, "切换状态失败", String(err));
      }
    },
    [commitState, showToast]
  );

  const handleDeleteCheckerSite = useCallback(
    async (siteId: string) => {
      try {
        const next = await api.deleteCheckerSite(siteId);
        commitState(next);
        showToast(true, "已移除自定义检测站");
      } catch (err) {
        showToast(false, "移除检测站失败", String(err));
      }
    },
    [commitState, showToast]
  );

  // Stable navigation & domain handlers for memoized tab views
  const goToClaude = useCallback(() => switchTab("claude"), [switchTab]);
  const goToAntigravity = useCallback(() => switchTab("antigravity"), [switchTab]);
  const goToNodes = useCallback(() => switchTab("nodes"), [switchTab]);

  const handleQuickSetupNode = useCallback(
    async (rawLink: string, useClash?: boolean, clashPort?: number | null) => {
      const res = await api.quickSetupFirstNode(rawLink, useClash, clashPort);
      showToast(res.ok, res.message, res.detail);
      await refreshPreflightDomain();
      return res;
    },
    [refreshPreflightDomain, showToast]
  );

  const handleHardenMagpieBridge = useCallback(async () => {
    try {
      const res = await api.hardenMagpieBridge();
      showToast(res.ok, res.message, res.detail);
      await refreshClaudeDomain();
    } catch (err) {
      showToast(false, "加固 Magpie 协同防护失败", String(err));
    }
  }, [refreshClaudeDomain, showToast]);

  const handleSyncMagpieProxies = useCallback(async () => {
    try {
      const res = await api.syncMagpieProxies();
      showToast(res.ok, res.message, res.detail);
      await refreshClaudeDomain(false);
    } catch (err) {
      showToast(false, "同步代理端口到 Magpie 失败", String(err));
    }
  }, [refreshClaudeDomain, showToast]);

  const handleSetMagpieAutoGuard = useCallback(
    async (enabled: boolean) => {
      try {
        const res = await api.setMagpieAutoGuard(enabled);
        showToast(res.ok, res.message, res.detail);
        await refreshClaudeDomain();
      } catch (err) {
        showToast(false, "切换防漂移自动守护失败", String(err));
      }
    },
    [refreshClaudeDomain, showToast]
  );

  const handleBindMagpieAccount = useCallback(
    async (input: {
      dirHash: string;
      nodeId: string | null;
      timezone: string | null;
      terminateRunningOnNodeChange?: boolean;
    }) => {
      try {
        const mb = await api.bindMagpieAccount(input);
        commitMagpieBridge(mb);
        await refreshClaudeDomain();
        showToast(
          true,
          input.terminateRunningOnNodeChange
            ? "已安全关闭旧会话并切换 Magpie 账号 IP"
            : input.nodeId
            ? "已更新 Magpie 账号独享 IP 绑定（垫片已强锁）"
            : "已解绑该 Magpie 账号 IP（垫片将拒绝启动防泄露）"
        );
      } catch (err) {
        showToast(false, "绑定 Magpie 账号 IP 失败", String(err));
        throw err;
      }
    },
    [commitMagpieBridge, refreshClaudeDomain, showToast]
  );

  const handleStartMagpieSafeSignin = useCallback(
    async (
      nodeId: string,
      browserMode: Parameters<typeof api.startMagpieSafeSignin>[1],
      timezone: string | null
    ) => {
      try {
        const session = await api.startMagpieSafeSignin(nodeId, browserMode, timezone);
        await refreshClaudeDomain();
        return session;
      } catch (err) {
        showToast(false, "启动 Magpie 安全登录失败", String(err));
        throw err;
      }
    },
    [refreshClaudeDomain, showToast]
  );

  const handleSubmitMagpieSigninCode = useCallback(
    async (codeOrUrl: string) => {
      try {
        const res = await api.submitMagpieSigninCode(codeOrUrl);
        showToast(res.ok, res.message, res.detail);
        if (res.ok) {
          await refreshClaudeDomain();
        }
        return res;
      } catch (err) {
        showToast(false, "完成 Magpie 登录失败", String(err));
        throw err;
      }
    },
    [refreshClaudeDomain, showToast]
  );

  const handleCancelMagpieSignin = useCallback(async () => {
    try {
      const mb = await api.cancelMagpieSignin();
      commitMagpieBridge(mb);
      await refreshClaudeDomain();
      showToast(true, "已关闭 Magpie 临时登录通道");
    } catch (err) {
      showToast(false, "取消登录通道失败", String(err));
    }
  }, [commitMagpieBridge, refreshClaudeDomain, showToast]);

  const handleTerminateMagpieBindingSessions = useCallback(
    async (bindingId: string) => {
      try {
        const res = await api.terminateMagpieBindingSessions(bindingId);
        showToast(res.ok, res.message, res.detail);
        await refreshClaudeDomain(false);
      } catch (err) {
        showToast(false, "关闭 Magpie 后台 Claude 会话失败", String(err));
      }
    },
    [refreshClaudeDomain, showToast]
  );

  const handleDismissPendingLogin = useCallback(async () => {
    await api.dismissPendingLoginUrl();
    commitPendingLogin(null);
  }, [commitPendingLogin]);

  const handleStartOrReloadClaude = useCallback(async () => {
    try {
      const eng = await api.startOrReloadEngine();
      commitEngine(eng);
      await refreshClaudeDomain(false);
      const detail =
        eng.autoReassignedNotes.length > 0
          ? eng.autoReassignedNotes.join("；")
          : `已监听 ${eng.activePorts.length} 个独立端口`;
      showToast(true, "sing-box 多账号代理引擎已启动", detail);
    } catch (err) {
      showToast(false, "启动代理引擎失败", String(err));
    }
  }, [commitEngine, refreshClaudeDomain, showToast]);

  const handleOpenLoginItems = useCallback(async () => {
    try {
      const res = await api.openMacosLoginItems();
      showToast(res.ok, res.message, res.detail);
      await refreshPreflightPoll();
    } catch (err) {
      showToast(false, "打开系统登录项设置失败", String(err));
    }
  }, [refreshPreflightPoll, showToast]);

  const handleCreateAccount = useCallback(
    async (input: Parameters<typeof api.createAccount>[0]) => {
      try {
        const next = await api.createAccount(input);
        commitState(next);
        await refreshClaudeDomain(false);
        showToast(
          true,
          `已创建账号「${input.name}」`,
          `专属命令 claude-${input.alias.toLowerCase()} 已生成`
        );
      } catch (err) {
        showToast(false, "创建账号失败", String(err));
        throw err;
      }
    },
    [commitState, refreshClaudeDomain, showToast]
  );

  const handleUpdateAccount = useCallback(
    async (input: Parameters<typeof api.updateAccount>[0]) => {
      try {
        const next = await api.updateAccount(input);
        commitState(next);
        await refreshClaudeDomain(false);
        showToast(
          true,
          input.terminateRunningOnNodeChange
            ? `已安全关闭旧会话并将「${input.name}」切换到新 IP`
            : `已更新账号「${input.name}」`
        );
      } catch (err) {
        showToast(false, "更新账号失败", String(err));
        throw err;
      }
    },
    [commitState, refreshClaudeDomain, showToast]
  );

  const handleTerminateSessions = useCallback(
    async (id: string) => {
      try {
        const res = await api.terminateAccountSessions(id);
        showToast(res.ok, res.message, res.detail);
        await refreshClaudeDomain(false);
      } catch (err) {
        showToast(false, "关闭旧会话失败", String(err));
      }
    },
    [refreshClaudeDomain, showToast]
  );

  const handleDeleteAccount = useCallback(
    async (id: string) => {
      try {
        const next = await api.deleteAccount(id);
        commitState(next);
        await refreshClaudeDomain(false);
        showToast(true, "已删除该账号配置（如有运行中的会话/隔离浏览器，已一并关闭）");
      } catch (err) {
        showToast(false, "删除失败", String(err));
      }
    },
    [commitState, refreshClaudeDomain, showToast]
  );

  const handleSetDefaultAccount = useCallback(
    async (id: string) => {
      try {
        const next = await api.setDefaultAccount(id);
        commitState(next);
        const target = next.accounts.find((a) => a.id === id);
        showToast(true, `默认 claude 已切换至「${target?.name ?? id}」`);
      } catch (err) {
        showToast(false, "切换默认账号失败", String(err));
      }
    },
    [commitState, showToast]
  );

  const handleLaunchAccountTerminal = useCallback(
    async (id: string, forLogin: boolean) => {
      try {
        const res = await api.launchAccountTerminal(id, forLogin);
        showToast(res.ok, res.message, res.detail);
        await refreshClaudeDomain(false);
      } catch (err) {
        showToast(false, "启动终端失败", String(err));
      }
    },
    [refreshClaudeDomain, showToast]
  );

  const handleLaunchAccountBrowser = useCallback(
    async (id: string) => {
      try {
        const res = await api.launchAccountBrowser(id);
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "启动浏览器失败", String(err));
      }
    },
    [showToast]
  );

  const handleAuditIsolation = useCallback(async () => {
    return api.auditMultiAccountIsolation();
  }, []);

  const handlePrepareHardwareSlotComponent = useCallback(
    async (
      component: Parameters<typeof api.prepareHardwareSlotComponent>[0],
      downloadMode: Parameters<typeof api.prepareHardwareSlotComponent>[1],
      downloadProxy?: string | null
    ) => {
      try {
        const res = await api.prepareHardwareSlotComponent(
          component,
          downloadMode,
          downloadProxy
        );
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain(false);
      } catch (err) {
        showToast(false, "准备硬件隔离槽组件失败", String(err));
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleCreateHardwareSlot = useCallback(
    async (input: Parameters<typeof api.createHardwareSlot>[0]) => {
      try {
        const res = await api.createHardwareSlot(input);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain();
      } catch (err) {
        showToast(false, "创建硬件隔离槽失败", String(err));
        throw err;
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleUpgradeMagpieToHardwareSlot = useCallback(
    async (dirHash: string) => {
      try {
        const res = await api.upgradeMagpieAccountToHardwareSlot(dirHash, true, false);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain();
      } catch (err) {
        showToast(false, "一键升级硬件隔离槽失败", String(err));
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleSwitchHardwareSlotMode = useCallback(
    async (slotId: string, enabled: boolean) => {
      try {
        const res = await api.switchHardwareSlotMode(slotId, enabled);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain();
      } catch (err) {
        showToast(
          false,
          enabled ? "启用硬件隔离槽失败" : "降级回本机模式失败",
          String(err)
        );
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleDowngradeAllHardwareSlots = useCallback(async () => {
    try {
      const res = await api.downgradeAllHardwareSlots();
      showToast(res.ok, res.message, res.detail);
      await refreshHardwareDomain();
    } catch (err) {
      showToast(false, "批量降级回本机模式失败", String(err));
    }
  }, [refreshHardwareDomain, showToast]);

  const handleUpdateHardwareSlot = useCallback(
    async (input: Parameters<typeof api.updateHardwareSlot>[0]) => {
      try {
        const res = await api.updateHardwareSlot(input);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain();
      } catch (err) {
        showToast(false, "更新硬件隔离槽失败", String(err));
        throw err;
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleRegenerateHardwareSlotFingerprint = useCallback(
    async (slotId: string) => {
      try {
        const res = await api.regenerateHardwareSlotFingerprint(slotId);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain();
      } catch (err) {
        showToast(false, "重新生成硬件指纹失败", String(err));
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleDeleteHardwareSlot = useCallback(
    async (slotId: string) => {
      try {
        const next = await api.deleteHardwareSlot(slotId);
        commitState(next);
        await refreshHardwareDomain(false);
        showToast(true, "已彻底删除硬件隔离槽（容器、内网与数据卷已清理）");
      } catch (err) {
        showToast(false, "删除硬件隔离槽失败", String(err));
      }
    },
    [commitState, refreshHardwareDomain, showToast]
  );

  const handleStartHardwareSlotSignin = useCallback(
    async (slotId: string) => api.startHardwareSlotSignin(slotId),
    []
  );

  const handleSubmitHardwareSlotSignin = useCallback(
    async (slotId: string, callbackInput: string) => {
      const res = await api.submitHardwareSlotSignin(slotId, callbackInput);
      if (res.ok) {
        showToast(true, res.message, res.detail);
        await refreshHardwareDomain(false);
      }
      return res;
    },
    [refreshHardwareDomain, showToast]
  );

  const handleCancelHardwareSlotSignin = useCallback(async (slotId: string) => {
    try {
      await api.cancelHardwareSlotSignin(slotId);
    } catch {
      // ignore cleanup errors
    }
  }, []);

  const handleLaunchHardwareSlotSignin = useCallback(
    async (slotId: string) => {
      try {
        const res = await api.launchHardwareSlotSignin(slotId);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain(false);
      } catch (err) {
        showToast(false, "启动槽内安全登录终端失败", String(err));
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleOpenHardwareSlotBrowser = useCallback(
    async (slotId: string, url?: string | null) => {
      try {
        const res = await api.openHardwareSlotBrowser(slotId, url);
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "打开硬件槽隔离浏览器失败", String(err));
      }
    },
    [showToast]
  );

  const handleSelfTestHardwareSlot = useCallback(
    async (slotId: string) => {
      try {
        const report = await api.selfTestHardwareSlot(slotId);
        showToast(report.ok, report.summary);
        await refreshHardwareDomain(false);
        return report;
      } catch (err) {
        showToast(false, "硬件隔离槽 5 项实测失败", String(err));
        throw err;
      }
    },
    [refreshHardwareDomain, showToast]
  );

  const handleSyncHardwareSlotMagpie = useCallback(
    async (slotId: string) => {
      try {
        const res = await api.syncHardwareSlotMagpie(slotId);
        showToast(res.ok, res.message, res.detail);
        await refreshHardwareDomain(false);
      } catch (err) {
        showToast(false, "同步宿主机 Magpie 失败", String(err));
      }
    },
    [refreshHardwareDomain, showToast]
  );

  // Antigravity domain handlers
  const handleStartOrReloadAntigravity = useCallback(async () => {
    try {
      const eng = await api.startOrReloadEngine();
      commitEngine(eng);
      await refreshAntigravityDomain(false);
      showToast(true, "sing-box 代理引擎已启动", `已监听 ${eng.activePorts.length} 个独立端口`);
    } catch (err) {
      showToast(false, "启动代理引擎失败", String(err));
    }
  }, [commitEngine, refreshAntigravityDomain, showToast]);

  const handleAdoptExistingAntigravity = useCallback(async () => {
    try {
      const res = await api.adoptExistingAntigravitySetup(true, true);
      await refreshAntigravityDomain();
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      showToast(false, "接管本机现有 Antigravity 配置失败", String(err));
    }
  }, [refreshAntigravityDomain, showToast]);

  const handleImportClashAntigravityNodes = useCallback(async () => {
    try {
      const res = await api.importClashAntigravityNodes();
      await refreshAntigravityDomain();
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      showToast(false, "导入 Clash Antigravity 节点失败", String(err));
    }
  }, [refreshAntigravityDomain, showToast]);

  const handleCreateAntigravityAccount = useCallback(
    async (input: {
      name: string;
      note: string | null;
      nodeId: string | null;
      timezone: string | null;
      setActive: boolean;
    }) => {
      try {
        const next = await api.createServiceAccount({
          provider: "antigravity",
          name: input.name,
          note: input.note,
          nodeId: input.nodeId,
          timezone: input.timezone,
          setActive: input.setActive,
        });
        commitState(next);
        await refreshAntigravityDomain(false);
        showToast(
          true,
          `已创建 Antigravity 账号「${input.name}」`,
          input.setActive ? "已设为当前激活出口（已同步到内置 sing-box）" : null
        );
      } catch (err) {
        showToast(false, "创建 Antigravity 账号失败", String(err));
        throw err;
      }
    },
    [commitState, refreshAntigravityDomain, showToast]
  );

  const handleUpdateAntigravityAccount = useCallback(
    async (input: Parameters<typeof api.updateServiceAccount>[0]) => {
      try {
        const next = await api.updateServiceAccount(input);
        commitState(next);
        await refreshAntigravityDomain(false);
        showToast(
          true,
          input.terminateChromeOnNodeChange
            ? `已关闭旧浏览器并将「${input.name}」切换至新 IP`
            : `已更新 Antigravity 账号「${input.name}」（免重启 Clash Verge）`
        );
      } catch (err) {
        showToast(false, "更新 Antigravity 账号失败", String(err));
        throw err;
      }
    },
    [commitState, refreshAntigravityDomain, showToast]
  );

  const handleDeleteAntigravityAccount = useCallback(
    async (accountId: string) => {
      try {
        const next = await api.deleteServiceAccount(accountId);
        commitState(next);
        await refreshAntigravityDomain(false);
        showToast(true, "已删除该 Antigravity 账号及隔离浏览器数据");
      } catch (err) {
        showToast(false, "删除账号失败", String(err));
      }
    },
    [commitState, refreshAntigravityDomain, showToast]
  );

  const handleSetActiveAntigravityAccount = useCallback(
    async (accountId: string | null) => {
      try {
        const next = await api.setActiveAntigravityAccount(accountId);
        commitState(next);
        await refreshAntigravityDomain(false);
        const target = (next.serviceAccounts ?? []).find((a) => a.id === accountId);
        showToast(
          true,
          target
            ? `Antigravity 当前激活已切换至「${target.name}」`
            : "已取消激活 Antigravity 账号（严格断网）",
          "已热重载 sing-box 固定网关，无需重启 Clash Verge；建议重启 Antigravity / 新开 agy 会话以使用新连接。"
        );
      } catch (err) {
        showToast(false, "切换激活账号失败", String(err));
      }
    },
    [commitState, refreshAntigravityDomain, showToast]
  );

  const handleLaunchAntigravityBrowser = useCallback(
    async (accountId: string, url?: string | null) => {
      try {
        const res = await api.launchServiceAccountBrowser(accountId, url);
        await refreshAntigravityDomain(false);
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "启动隔离浏览器失败", String(err));
      }
    },
    [refreshAntigravityDomain, showToast]
  );

  const handleTerminateAntigravityBrowser = useCallback(
    async (accountId: string) => {
      try {
        const res = await api.terminateServiceAccountBrowser(accountId);
        await refreshAntigravityDomain(false);
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "关闭隔离浏览器失败", String(err));
      }
    },
    [refreshAntigravityDomain, showToast]
  );

  const handleApplyAntigravityClashRouting = useCallback(
    async (extraProcessNames?: string[] | null) => {
      try {
        const res = await api.applyAntigravityClashRouting(extraProcessNames);
        await refreshAntigravityDomain();
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "写入 Clash Verge Antigravity 规则失败", String(err));
      }
    },
    [refreshAntigravityDomain, showToast]
  );

  const handleDisableAntigravityClashRouting = useCallback(async () => {
    try {
      const res = await api.disableAntigravityClashRouting();
      await refreshAntigravityDomain();
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      showToast(false, "移除 Clash 分流规则失败", String(err));
    }
  }, [refreshAntigravityDomain, showToast]);

  const handleRestartClashVergeForAntigravity = useCallback(async () => {
    try {
      const res = await api.restartClashVergeForAntigravity();
      await refreshAntigravityDomain(false);
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      showToast(false, "重启 Clash Verge 失败", String(err));
    }
  }, [refreshAntigravityDomain, showToast]);

  const handleTestAntigravityGateway = useCallback(
    async (accountId?: string | null) => {
      try {
        const res = await api.testAntigravityGateway(accountId);
        await refreshAntigravityDomain(false);
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "实测 Antigravity 通道失败", String(err));
      }
    },
    [refreshAntigravityDomain, showToast]
  );

  // Nodes domain handlers
  const handleImportNodesBatch = useCallback(
    async (
      rawText: string,
      options?: Parameters<typeof api.importNodesBatch>[1]
    ) => {
      try {
        const res = await api.importNodesBatch(rawText, options);
        await refreshEngineAndState();
        if (res.imported.length > 0 && res.errors.length === 0) {
          const socksNodes = res.imported.filter(
            (n) => n.localSocksEnabled && n.localSocksPort
          );
          showToast(
            true,
            `成功导入 ${res.imported.length} 个代理节点`,
            socksNodes.length > 0
              ? `本地 SOCKS5 已开放：${socksNodes
                  .map((n) => `127.0.0.1:${n.localSocksPort}`)
                  .join("、")}`
              : null
          );
        } else if (res.imported.length > 0) {
          showToast(
            true,
            `导入 ${res.imported.length} 个节点，${res.errors.length} 行失败`,
            res.errors.join("；")
          );
        } else {
          showToast(false, "链接解析失败", res.errors.join("；"));
        }
      } catch (err) {
        showToast(false, "导入节点失败", String(err));
      }
    },
    [refreshEngineAndState, showToast]
  );

  const handleAddResidentialNode = useCallback(
    async (input: Parameters<typeof api.addResidentialNode>[0]) => {
      try {
        const next = await api.addResidentialNode(input);
        commitState(next);
        await refreshEngineAndState();
        const added = next.nodes[next.nodes.length - 1];
        showToast(
          true,
          `已添加住宅出口 IP「${added?.name ?? input.server}」`,
          added?.localSocksEnabled && added.localSocksPort
            ? `本地 SOCKS5 已就绪：socks5://127.0.0.1:${added.localSocksPort}（可直接填入指纹浏览器或绑定 Claude 账号）`
            : "可在「Claude 配置」或「Antigravity 配置」绑定（不同平台可共用同一 IP），或随时一键开放本地 SOCKS5"
        );
      } catch (err) {
        showToast(false, "添加住宅出口 IP 失败", String(err));
        throw err;
      }
    },
    [commitState, refreshEngineAndState, showToast]
  );

  const handleToggleNodeLocalSocks = useCallback(
    async (nodeId: string, enabled: boolean, customPort?: number | null) => {
      try {
        const next = await api.toggleNodeLocalSocks(nodeId, enabled, customPort);
        commitState(next);
        const eng = await api.getEngineStatus();
        commitEngine(eng);
        const target = next.nodes.find((n) => n.id === nodeId);
        if (enabled && target?.localSocksPort) {
          const binding = eng.activePorts.find((p) => p.accountId === `socks-${nodeId}`);
          if (binding?.health === "unhealthy") {
            showToast(
              false,
              `本地 SOCKS5 127.0.0.1:${target.localSocksPort} 已监听，但端到端连通失败！`,
              binding.healthDetail ?? "请先排查上游住宅 IP 或 Clash 跳板节点后再填入指纹浏览器"
            );
          } else {
            showToast(
              true,
              `已开放并实测通过：127.0.0.1:${target.localSocksPort}`,
              "指纹浏览器选择 SOCKS5，主机 127.0.0.1，账密留空即可使用"
            );
          }
        } else {
          showToast(true, "已关闭该节点的本地 SOCKS5 端口");
        }
      } catch (err) {
        showToast(false, "切换本地 SOCKS5 端口失败", String(err));
      }
    },
    [commitEngine, commitState, showToast]
  );

  const handleTestNodeLocalSocks = useCallback(
    async (nodeId: string) => {
      try {
        const res = await api.testNodeLocalSocks(nodeId);
        await refreshEngineAndState();
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "实测本地 SOCKS5 失败", String(err));
      }
    },
    [refreshEngineAndState, showToast]
  );

  const handleUpdateNode = useCallback(
    async (input: Parameters<typeof api.updateNode>[0]) => {
      try {
        const next = await api.updateNode(input);
        commitState(next);
        await refreshEngineAndState();
        showToast(true, `已更新节点「${input.name}」`);
      } catch (err) {
        showToast(false, "更新节点失败", String(err));
      }
    },
    [commitState, refreshEngineAndState, showToast]
  );

  const handleDeleteNode = useCallback(
    async (nodeId: string) => {
      try {
        const next = await api.deleteNode(nodeId);
        commitState(next);
        await refreshEngineAndState();
        showToast(true, "已删除节点");
      } catch (err) {
        showToast(false, "删除节点失败", String(err));
      }
    },
    [commitState, refreshEngineAndState, showToast]
  );

  // Diagnostics domain handlers (stable refs prevent infinite effect loops!)
  const handleRunDiagnostics = useCallback(async () => {
    try {
      const report = await api.runDiagnostics();
      setDiagnostics(report);
      showToast(
        report.failed === 0,
        `体检完成：${report.passed} 通过 / ${report.warned} 提醒 / ${report.failed} 失败`
      );
    } catch (err) {
      showToast(false, "体检执行失败", String(err));
    }
  }, [showToast]);

  const handleRefreshGuards = useCallback(async () => {
    const sg = await api.getSecurityGuards();
    commitSecurityGuards(sg);
  }, [commitSecurityGuards]);

  const handleIsolateShellProxies = useCallback(async () => {
    try {
      const res = await api.isolateShellProxies();
      showToast(res.ok, res.message, res.detail);
      await refreshDiagnosticsDomain();
    } catch (err) {
      showToast(false, "隔离 Shell 代理失败", String(err));
    }
  }, [refreshDiagnosticsDomain, showToast]);

  const handleRemoveAccountMcp = useCallback(
    async (accountId: string, serverName: string) => {
      try {
        const res = await api.removeAccountMcp(accountId, serverName);
        showToast(res.ok, res.message, res.detail);
        await refreshDiagnosticsDomain();
      } catch (err) {
        showToast(false, "移除 MCP 失败", String(err));
      }
    },
    [refreshDiagnosticsDomain, showToast]
  );

  const handleRefreshLogs = useCallback(async () => {
    const lines = await api.getLogs(250);
    commitLogs(lines);
  }, [commitLogs]);

  const handleUpdatePersistenceSettings = useCallback(
    async (input: {
      keepAppInBackground?: boolean;
      singboxAutostart?: boolean;
      browserBrokerEnabled?: boolean;
    }): Promise<ActionFeedback> => {
      try {
        const res = await api.updatePersistenceSettings(input);
        showToast(res.ok, res.message, res.detail);
        await refreshPreflightDomain();
        return res;
      } catch (err) {
        const msg = String(err);
        showToast(false, "更新后台常驻设置失败", msg);
        await refreshPreflightDomain();
        return { ok: false, message: msg, detail: null };
      }
    },
    [refreshPreflightDomain, showToast]
  );

  const handleStopEngine = useCallback(async () => {
    try {
      const eng = await api.stopEngine();
      commitEngine(eng);
      await refreshPreflightDomain();
      showToast(true, "已停止后台 sing-box 代理引擎");
    } catch (err) {
      showToast(false, "停止代理引擎失败", String(err));
    }
  }, [commitEngine, refreshPreflightDomain, showToast]);

  const handleQuitApp = useCallback(async () => {
    try {
      await api.quitApp();
    } catch (err) {
      showToast(false, "退出应用失败", String(err));
    }
  }, [showToast]);

  const handleCheckAppUpdate = useCallback(async () => {
    setCheckingUpdate(true);
    setUpdateProgress("正在直连 GitHub 检查更新...");
    try {
      const res = await api.checkAppUpdate();
      setUpdateInfo(res);
      showToast(true, res.message);
    } catch (err) {
      showToast(false, "检查更新失败", String(err));
    } finally {
      setCheckingUpdate(false);
      setUpdateProgress(null);
    }
  }, [showToast]);

  const handleDownloadAndInstallUpdate = useCallback(
    async (tag?: string | null) => {
      const preferredProxy = updateInfo?.proxyUsed ?? null;
      setInstallingUpdate(true);
      setUpdateProgress(
        preferredProxy
          ? `正在通过本机代理 (${preferredProxy}) 下载安装包...`
          : "正在直连 GitHub 下载安装包..."
      );
      try {
        const res = await api.downloadAndInstallAppUpdate(tag, preferredProxy);
        showToast(res.ok, res.message, res.detail);
      } catch (err) {
        showToast(false, "更新替换失败", String(err));
      } finally {
        setInstallingUpdate(false);
        setUpdateProgress(null);
      }
    },
    [showToast, updateInfo?.proxyUsed]
  );

  const handlePickLocalAppUpdate = useCallback(async () => {
    setInstallingUpdate(true);
    try {
      const res = await api.pickAndInstallLocalAppUpdate();
      if (res.message !== "已取消选择安装包") {
        showToast(res.ok, res.message, res.detail);
      }
    } catch (err) {
      showToast(false, "本地安装包更新失败", String(err));
    } finally {
      setInstallingUpdate(false);
    }
  }, [showToast]);

  const handleInstallToApplications = useCallback(async () => {
    setInstallingUpdate(true);
    setInstallPromptError(null);
    try {
      const res = await api.installCurrentAppToApplications();
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      const msg = String(err);
      setInstallPromptError(msg);
      showToast(false, "替换到「应用程序」失败", msg);
    } finally {
      setInstallingUpdate(false);
    }
  }, [showToast]);

  useEffect(() => {
    let disposed = false;
    let unlistenUpdate: (() => void) | null = null;
    let unlistenProgress: (() => void) | null = null;
    void listen("open-settings-check-update", () => {
      if (disposed) return;
      setTab("settings");
      void handleCheckAppUpdate();
    }).then((fn) => {
      if (disposed) fn();
      else unlistenUpdate = fn;
    });
    void listen<AppUpdateProgressEvent>("app-update-progress", (event) => {
      if (disposed) return;
      if (event.payload?.message) {
        setUpdateProgress(event.payload.message);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenProgress = fn;
    });
    return () => {
      disposed = true;
      if (unlistenUpdate) unlistenUpdate();
      if (unlistenProgress) unlistenProgress();
    };
  }, [handleCheckAppUpdate]);

  const missingCount =
    preflight?.items.filter((i) => i.status === "missing").length ?? 0;

  const agAccountCount = (state?.serviceAccounts ?? []).filter(
    (a) => a.provider === "antigravity"
  ).length;
  const agDiscoveredLoginCount = antigravityStatus?.discovery?.logins.length ?? 0;
  const agHasAlert = Boolean(
    antigravityStatus?.discovery?.needsAdoption ||
      (antigravityStatus &&
        antigravityStatus.clashRoutingEnabled &&
        (!antigravityStatus.runtimeEffective ||
          antigravityStatus.clashMode !== "rule" ||
          (antigravityStatus.mihomoGroupNow &&
            antigravityStatus.mihomoGroupNow !== "Antigravity-Hub")))
  );

  const navItems: {
    id: Tab;
    label: string;
    section?: string;
    icon: React.FC<{ className?: string }>;
    badge?: string | number;
    hasAlert?: boolean;
  }[] = [
    {
      id: "preflight",
      label: "环境引导",
      icon: ShieldCheck,
      badge: missingCount > 0 ? missingCount : undefined,
      hasAlert: missingCount > 0,
    },
    {
      id: "claude",
      label: "Claude 配置",
      section: "服务配置",
      icon: Users,
      badge:
        state
          ? state.accounts.filter((a) => a.kind === "official").length +
            (magpieBridge?.accounts.length ?? 0) +
            (state.hardwareSlots?.filter((s) => !s.sourceMagpieDirHash).length ?? 0)
          : undefined,
      hasAlert: Boolean(magpieBridge?.magpieInstalled && magpieBridge.driftCount > 0),
    },
    {
      id: "antigravity",
      label: "Antigravity 配置",
      icon: Sparkles,
      badge:
        agAccountCount > 0
          ? agAccountCount
          : agDiscoveredLoginCount > 0
          ? agDiscoveredLoginCount
          : undefined,
      hasAlert: agHasAlert,
    },
    {
      id: "nodes",
      label: "IP 节点池",
      section: "公共资源",
      icon: Network,
      badge: state?.nodes.length,
      hasAlert:
        Boolean(engine?.clashDetour?.checked && !engine.clashDetour.ok) ||
        (engine?.activePorts ?? []).some((p) => p.health === "unhealthy"),
    },
    {
      id: "diagnostics",
      label: "体检与日志",
      icon: Stethoscope,
      badge:
        (securityGuards?.unguardedShellCount ?? 0) +
          (securityGuards?.highRiskMcpCount ?? 0) >
        0
          ? (securityGuards?.unguardedShellCount ?? 0) +
            (securityGuards?.highRiskMcpCount ?? 0)
          : undefined,
      hasAlert:
        (securityGuards?.unguardedShellCount ?? 0) +
          (securityGuards?.highRiskMcpCount ?? 0) >
        0,
    },
    {
      id: "settings",
      label: "设置",
      icon: Settings,
    },
  ];

  const tabTitles: Record<Tab, string> = {
    preflight: "环境引导",
    claude: "Claude 配置",
    antigravity: "Antigravity 配置",
    nodes: "IP 节点池（多平台共用）",
    diagnostics: "体检与日志",
    settings: "设置",
  };

  return (
    <div className="relative h-screen w-screen flex overflow-hidden bg-[#f5f5f7]">
      {/* Left macOS Translucent Sidebar */}
      <aside
        className={`mac-sidebar w-[212px] shrink-0 border-r border-black/[0.06] flex flex-col justify-between ${
          showPermissionGate || !engineChecked ? "pointer-events-none select-none" : ""
        }`}
        aria-hidden={showPermissionGate || !engineChecked}
        inert={showPermissionGate || !engineChecked}
      >
        <div>
          {/* Traffic lights safe spacing + Minimal Brand (draggable titlebar area) */}
          <div data-tauri-drag-region="deep" className="drag-region pt-10 px-4 pb-5">
            <div className="flex items-center gap-2.5">
              <img
                src={ISOLA_ICON_SRC}
                alt="Isola"
                draggable={false}
                className="w-7 h-7 rounded-[7px] shadow-[0_1px_3px_rgba(0,0,0,0.22)] shrink-0 select-none pointer-events-none"
              />
              <div className="text-[14.5px] font-semibold tracking-[-0.02em] text-[#1d1d1f]">
                Isola
              </div>
            </div>
          </div>

          <nav className="px-2.5 space-y-0.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <React.Fragment key={item.id}>
                  {item.section && (
                    <div className="px-3 pt-3 pb-1 text-[10.5px] font-semibold uppercase tracking-wider text-[#86868b]">
                      {item.section}
                    </div>
                  )}
                  <button
                    onClick={() => switchTab(item.id)}
                    className={`btn-press w-full flex items-center justify-between px-3 py-2 rounded-lg text-[13px] font-medium ${
                      active
                        ? "bg-[#0071e3] text-white"
                        : "text-[#424245] hover:bg-black/[0.045]"
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4 opacity-90" />
                      {item.label}
                    </span>
                    <span className="flex items-center gap-1.5">
                      {item.hasAlert && !active && (
                        <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
                      )}
                      {item.badge !== undefined && item.badge !== 0 && (
                        <span
                          className={`text-[11px] font-medium tabular-nums ${
                            active ? "text-white/80" : "text-[#86868b]"
                          }`}
                        >
                          {item.badge}
                        </span>
                      )}
                    </span>
                  </button>
                </React.Fragment>
              );
            })}
          </nav>
        </div>

        {/* Calm Bottom Status & 24/7 Live Monitor (isolated clock component) */}
        <SidebarMonitorCard
          engine={engine}
          state={state}
          sweepingHealth={sweepingHealth}
          restarting={restarting}
          onSweepHealthNow={handleSweepHealthNow}
          onRestartApp={handleRestartApp}
          onJumpToResource={handleJumpToResource}
        />
      </aside>

      {/* Main Content Area */}
      <main
        className={`flex-1 flex flex-col min-w-0 overflow-hidden ${
          showPermissionGate || !engineChecked ? "pointer-events-none select-none" : ""
        }`}
        aria-hidden={showPermissionGate || !engineChecked}
        inert={showPermissionGate || !engineChecked}
      >
        {/* Clean Single-Line Sticky Header (native draggable titlebar + double-click zoom) */}
        <header
          data-tauri-drag-region="deep"
          className="mac-header drag-region px-7 h-14 border-b border-black/[0.05] shrink-0 flex items-center justify-between"
        >
          <h1 className="text-[17px] font-semibold tracking-[-0.02em] text-[#1d1d1f]">
            {tabTitles[tab]}
          </h1>
          <div data-tauri-drag-region="false" className="no-drag flex items-center gap-2">
            <button
              onClick={handleRestartApp}
              disabled={restarting}
              className="btn-press inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg hover:bg-black/[0.05] text-[12px] font-medium text-[#6e6e73] hover:text-[#1d1d1f] disabled:opacity-50"
              title="软件内部重启（自动恢复代理引擎）"
            >
              <RotateCw className={`w-3.5 h-3.5 ${restarting ? "animate-spin" : ""}`} />
              重启
            </button>
          </div>
        </header>

        {/* Persistent guard health alert (pf / Clash guard down, or last auto-maintenance warnings) */}
        {guardHealth &&
          (!guardHealth.pfOk ||
            guardHealth.clashOk === false ||
            guardHealth.warnings.length > 0) && (
            <div className="px-7 py-2.5 bg-red-50 border-b border-red-200/90 flex items-start justify-between gap-4 shrink-0">
              <div className="flex items-start gap-2.5 min-w-0 text-[12.5px] text-red-950 leading-relaxed">
                <XCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <div className="min-w-0 space-y-0.5">
                  {!guardHealth.pfOk && (
                    <div>
                      <span className="font-medium">系统级 pf 断网护栏未生效：</span>
                      {guardHealth.pfDetail}（已在运行的会话和本机其他程序少了这层兜底）
                    </div>
                  )}
                  {guardHealth.clashOk === false && (
                    <div>
                      <span className="font-medium">Clash 拦截规则未生效：</span>
                      {guardHealth.clashDetail}
                    </div>
                  )}
                  {guardHealth.warnings.map((w, i) => (
                    <div key={i}>
                      <span className="font-medium">最近一次自动维护提示：</span>
                      {w}
                    </div>
                  ))}
                </div>
              </div>
              {/* 环境引导 can repair the guards only; maintenance notes say themselves what to do. */}
              {(!guardHealth.pfOk || guardHealth.clashOk === false) && (
                <button
                  onClick={() => setTab("preflight")}
                  className="btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-red-600 hover:bg-red-700 text-white text-[12px] font-medium"
                >
                  去「环境引导」修复
                </button>
              )}
            </div>
          )}

        {/* Unified Required Middleware Alerts (5s live background polling for Clash / Magpie / Docker) */}
        {(engine?.middlewareStatuses ?? [])
          .filter((m) => m.needed && !m.running)
          .map((mw) => {
            const isPortMismatch = Boolean(
              mw.id === "clash" &&
                mw.detectedPort &&
                mw.expectedPort &&
                mw.detectedPort !== mw.expectedPort
            );
            const heading = isPortMismatch
              ? "Clash 端口不匹配："
              : mw.strictRequired
              ? `当前需要开启 ${mw.name}：`
              : `日常分流需要 ${mw.name}：`;
            const isLaunching = launchingMiddlewareId === mw.id;
            return (
              <div
                key={mw.id}
                data-focus-target={`middleware-alert-${mw.id}`}
                className={`px-7 py-2.5 border-b flex items-center justify-between gap-4 shrink-0 ${
                  mw.strictRequired
                    ? "bg-rose-50 border-rose-200/90"
                    : "bg-amber-50 border-amber-200/90"
                }`}
              >
                <div
                  className={`flex items-start gap-2.5 min-w-0 text-[12.5px] leading-relaxed ${
                    mw.strictRequired ? "text-rose-950" : "text-amber-950"
                  }`}
                >
                  {mw.strictRequired ? (
                    <XCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0">
                    <span className="font-semibold">{heading}</span>
                    {mw.summary}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {mw.canLaunch ? (
                    <button
                      onClick={() =>
                        void handleLaunchMiddlewareApp(mw.id, mw.appName ?? mw.name)
                      }
                      disabled={isLaunching}
                      className={`btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-white text-[12px] font-medium disabled:opacity-60 ${
                        mw.strictRequired
                          ? "bg-rose-600 hover:bg-rose-700"
                          : "bg-amber-600 hover:bg-amber-700"
                      }`}
                    >
                      {isLaunching ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Power className="w-3.5 h-3.5" />
                      )}
                      {isLaunching ? "启动中..." : `启动 ${mw.appName ?? mw.name}`}
                    </button>
                  ) : isPortMismatch && tab !== "nodes" ? (
                    <button
                      onClick={() => setTab("nodes")}
                      className={`btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-white text-[12px] font-medium ${
                        mw.strictRequired
                          ? "bg-rose-600 hover:bg-rose-700"
                          : "bg-amber-600 hover:bg-amber-700"
                      }`}
                    >
                      去核对节点端口
                    </button>
                  ) : null}
                  {mw.dismissible && (
                    <button
                      type="button"
                      onClick={() => void handleDismissMiddlewareDemand(mw.id)}
                      title="暂不开启，关闭本次提醒"
                      aria-label="关闭提醒"
                      className={`btn-press p-1 rounded-lg transition-colors ${
                        mw.strictRequired
                          ? "text-rose-700/70 hover:text-rose-900 hover:bg-rose-200/60"
                          : "text-amber-700/70 hover:text-amber-900 hover:bg-amber-200/60"
                      }`}
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            );
          })}

        {/* Global Clash Detour Health Alert (catches dead Clash node like Taiwan-07 causing SOCKS5 EOF!) */}
        {!(engine?.clashRequirement?.needed && !engine.clashRequirement.clashListening) &&
          engine?.clashDetour?.checked &&
          !engine.clashDetour.ok && (
          <div
            data-focus-target="clash-detour-alert"
            className={`px-7 py-2.5 bg-rose-50 border-b border-rose-200/90 flex items-center justify-between gap-4 shrink-0 transition-shadow ${
              clashBannerFlash ? "ring-2 ring-inset ring-rose-500/75" : ""
            }`}
          >
            <div className="flex items-start gap-2.5 min-w-0 text-[12.5px] text-rose-950 leading-relaxed">
              <XCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <div className="min-w-0">
                <span className="font-semibold">Clash 跳板不可用：</span>
                {engine.clashDetour.detail ??
                  `当前节点「${engine.clashDetour.leafProxy ?? "未知"}」离线，所有启用 Clash 握手的住宅 IP 与本地 SOCKS5 端口将无法连通。`}
              </div>
            </div>
            {engine.clashDetour.clashRunning &&
            engine.clashDetour.mode !== "direct" ? (
              <button
                onClick={() =>
                  void handleSwitchClashDetour(
                    engine.clashDetour?.recommendedProxy ?? null
                  )
                }
                disabled={switchingClashDetour}
                className="btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium disabled:opacity-60"
              >
                {switchingClashDetour ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <RotateCw className="w-3.5 h-3.5" />
                )}
                {switchingClashDetour
                  ? "切换中..."
                  : engine.clashDetour.recommendedProxy
                  ? `一键切换至 ${engine.clashDetour.recommendedProxy}${
                      engine.clashDetour.recommendedDelayMs
                        ? ` (${engine.clashDetour.recommendedDelayMs}ms)`
                        : ""
                    }`
                  : "一键切换可用节点"}
              </button>
            ) : tab !== "nodes" ? (
              <button
                onClick={() => setTab("nodes")}
                className="btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium"
              >
                去「IP 节点池」排查
              </button>
            ) : null}
          </div>
        )}

        {/* Global Unhealthy Active Port Alert (when Clash detour is OK, e.g. upstream residential IP EOF) */}
        {!(
          engine?.clashRequirement?.needed &&
          !engine.clashRequirement.clashListening &&
          engine.clashRequirement.strictRequired
        ) &&
          !(engine?.clashDetour?.checked && !engine.clashDetour.ok) &&
          (engine?.activePorts ?? []).some((p) => p.health === "unhealthy") &&
          (() => {
            const unhealthyPorts = (engine?.activePorts ?? []).filter(
              (p) => p.health === "unhealthy"
            );
            const engineNeedsStartOrReload =
              !engine?.running || unhealthyPorts.some((p) => !p.listening);
            const hasUnhealthyDetourPort =
              !engineNeedsStartOrReload &&
              unhealthyPorts.some((p) =>
                Boolean(state?.nodes.find((n) => n.id === p.nodeId)?.detourEnabled)
              );
            const canSwitchClash = Boolean(
              hasUnhealthyDetourPort &&
                (!engine?.clashDetour?.checked ||
                  (engine.clashDetour.clashRunning &&
                    engine.clashDetour.mode !== "direct"))
            );
            return (
              <div className="px-7 py-2.5 bg-rose-50 border-b border-rose-200/90 flex items-center justify-between gap-4 shrink-0">
                <div className="flex items-start gap-2.5 min-w-0 text-[12.5px] text-rose-950 leading-relaxed">
                  <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                  <div className="min-w-0">
                    <span className="font-semibold">检测到代理通道连接失败：</span>
                    {unhealthyPorts
                      .slice(0, 2)
                      .map(
                        (p) =>
                          `${p.accountName} (:${p.port}) — ${p.healthDetail ?? "出站连接异常"}`
                      )
                      .join("；")}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {engineNeedsStartOrReload && (
                    <button
                      onClick={() => void handleSyncReloadEngine()}
                      disabled={syncReloading}
                      className="btn-press inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium disabled:opacity-60"
                    >
                      {syncReloading ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <RotateCw className="w-3.5 h-3.5" />
                      )}
                      {syncReloading
                        ? engine?.running
                          ? "重载中..."
                          : "启动中..."
                        : engine?.running
                        ? "重载代理引擎"
                        : "启动代理引擎"}
                    </button>
                  )}
                  {canSwitchClash && (
                    <button
                      onClick={() =>
                        void handleSwitchClashDetour(
                          engine?.clashDetour?.recommendedProxy ?? null
                        )
                      }
                      disabled={switchingClashDetour}
                      className="btn-press inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium disabled:opacity-60"
                    >
                      {switchingClashDetour ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <RotateCw className="w-3.5 h-3.5" />
                      )}
                      {switchingClashDetour
                        ? "切换中..."
                        : engine?.clashDetour?.recommendedProxy
                        ? `一键切换至 ${engine.clashDetour.recommendedProxy}`
                        : "一键切换 Clash 节点"}
                    </button>
                  )}
                  {!engineNeedsStartOrReload && tab !== "nodes" ? (
                    <button
                      onClick={() => setTab("nodes")}
                      className={`btn-press inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-[12px] font-medium ${
                        canSwitchClash
                          ? "bg-white hover:bg-rose-100/70 text-rose-700 border border-rose-300/80"
                          : "bg-rose-600 hover:bg-rose-700 text-white"
                      }`}
                    >
                      前往节点池实测
                    </button>
                  ) : !engineNeedsStartOrReload && !canSwitchClash ? (
                    <button
                      onClick={() => void handleSweepHealthNow()}
                      disabled={sweepingHealth}
                      className="btn-press inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium disabled:opacity-60"
                    >
                      {sweepingHealth && (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      )}
                      {sweepingHealth ? "巡检中..." : "立即巡检"}
                    </button>
                  ) : null}
                </div>
              </div>
            );
          })()}

        {/* Global Live Config Drift Alert (ONLY shown if running sing-box differs from state.json) */}
        {engine?.running && !engine.configInSync && (
          <div className="px-7 py-2.5 bg-amber-50 border-b border-amber-200/90 flex items-center justify-between gap-4 shrink-0">
            <div className="flex items-center gap-2.5 min-w-0 text-[12.5px] text-amber-950">
              <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
              <span className="truncate">
                检测到后台 <code className="font-mono font-medium">sing-box</code> 仍在运行旧配置，与当前节点/协议不一致，请立即重载以防断连或配置偏差。
              </span>
            </div>
            <button
              onClick={handleSyncReloadEngine}
              disabled={syncReloading}
              className="btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-[12px] font-medium disabled:opacity-60"
            >
              {syncReloading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <RotateCw className="w-3.5 h-3.5" />
              )}
              {syncReloading ? "同步中..." : "立即同步重载"}
            </button>
          </div>
        )}

        {/* Scrollable Workspace with Calm Max-Width */}
        <div className="flex-1 overflow-y-auto px-7 py-6">
          <div className="max-w-[920px] mx-auto">
          {tab === "preflight" && (
            <PreflightView
              state={state}
              engine={engine}
              preflight={preflight}
              onRefresh={refreshPreflightDomain}
              onPollRefresh={refreshPreflightPoll}
              onRunAction={handlePreflightAction}
              onImportLegacy={handleImportLegacy}
              onQuickSetupNode={handleQuickSetupNode}
              onGoToAccounts={goToClaude}
              antigravityNeedsAdoption={Boolean(antigravityStatus?.discovery?.needsAdoption)}
              antigravityDiscoverySummary={antigravityStatus?.discovery?.summary ?? null}
              onGoToAntigravity={goToAntigravity}
            />
          )}

          {tab === "claude" && state && (
            <AccountsView
              state={state}
              runtime={runtime}
              engine={engine}
              magpieDetected={preflight?.magpieDetected ?? false}
              magpieBridge={magpieBridge}
              legacyAvailable={preflight?.legacyImportAvailable ?? false}
              onImportLegacy={handleImportLegacy}
              pendingLogin={pendingLogin}
              onHardenMagpieBridge={handleHardenMagpieBridge}
              onSyncMagpieProxies={handleSyncMagpieProxies}
              onSetMagpieAutoGuard={handleSetMagpieAutoGuard}
              onBindMagpieAccount={handleBindMagpieAccount}
              onStartMagpieSafeSignin={handleStartMagpieSafeSignin}
              onSubmitMagpieSigninCode={handleSubmitMagpieSigninCode}
              onCancelMagpieSignin={handleCancelMagpieSignin}
              onTerminateMagpieBindingSessions={handleTerminateMagpieBindingSessions}
              onDismissPendingLogin={handleDismissPendingLogin}
              onStartOrReload={handleStartOrReloadClaude}
              onOpenLoginItems={handleOpenLoginItems}
              onCreateAccount={handleCreateAccount}
              onUpdateAccount={handleUpdateAccount}
              onTerminateSessions={handleTerminateSessions}
              onDeleteAccount={handleDeleteAccount}
              onSetDefault={handleSetDefaultAccount}
              onLaunchTerminal={handleLaunchAccountTerminal}
              onLaunchBrowser={handleLaunchAccountBrowser}
              onAuditIsolation={handleAuditIsolation}
              onProbeNode={handleProbeNode}
              onOpenCheckers={handleOpenCheckers}
              onAddCheckerSite={handleAddCheckerSite}
              onToggleCheckerSite={handleToggleCheckerSite}
              onDeleteCheckerSite={handleDeleteCheckerSite}
              onCopyText={handleCopyText}
              onGoToNodes={goToNodes}
              onToggleNodeLocalSocks={handleToggleNodeLocalSocks}
              hardwareSlotsOverview={hardwareSlotsOverview}
              onPrepareHardwareSlotComponent={handlePrepareHardwareSlotComponent}
              onCreateHardwareSlot={handleCreateHardwareSlot}
              onUpgradeMagpieToHardwareSlot={handleUpgradeMagpieToHardwareSlot}
              onSwitchHardwareSlotMode={handleSwitchHardwareSlotMode}
              onDowngradeAllHardwareSlots={handleDowngradeAllHardwareSlots}
              onUpdateHardwareSlot={handleUpdateHardwareSlot}
              onRegenerateHardwareSlotFingerprint={handleRegenerateHardwareSlotFingerprint}
              onDeleteHardwareSlot={handleDeleteHardwareSlot}
              onStartHardwareSlotSignin={handleStartHardwareSlotSignin}
              onSubmitHardwareSlotSignin={handleSubmitHardwareSlotSignin}
              onCancelHardwareSlotSignin={handleCancelHardwareSlotSignin}
              onLaunchHardwareSlotSignin={handleLaunchHardwareSlotSignin}
              onOpenHardwareSlotBrowser={handleOpenHardwareSlotBrowser}
              onSelfTestHardwareSlot={handleSelfTestHardwareSlot}
              onSyncHardwareSlotMagpie={handleSyncHardwareSlotMagpie}
            />
          )}

          {tab === "antigravity" && state && (
            <AntigravityView
              state={state}
              engine={engine}
              antigravityStatus={antigravityStatus}
              serviceRuntime={serviceRuntime}
              onStartOrReload={handleStartOrReloadAntigravity}
              onRefresh={refreshAntigravityDomain}
              onAdoptExistingSetup={handleAdoptExistingAntigravity}
              onImportClashNodes={handleImportClashAntigravityNodes}
              onCreateAccount={handleCreateAntigravityAccount}
              onUpdateAccount={handleUpdateAntigravityAccount}
              onDeleteAccount={handleDeleteAntigravityAccount}
              onSetActiveAccount={handleSetActiveAntigravityAccount}
              onLaunchBrowser={handleLaunchAntigravityBrowser}
              onTerminateBrowser={handleTerminateAntigravityBrowser}
              onApplyClashRouting={handleApplyAntigravityClashRouting}
              onDisableClashRouting={handleDisableAntigravityClashRouting}
              onRestartClashVerge={handleRestartClashVergeForAntigravity}
              onTestGateway={handleTestAntigravityGateway}
              onProbeNode={handleProbeNode}
              onOpenCheckers={handleOpenCheckers}
              onAddCheckerSite={handleAddCheckerSite}
              onToggleCheckerSite={handleToggleCheckerSite}
              onDeleteCheckerSite={handleDeleteCheckerSite}
              onCopyText={handleCopyText}
              onGoToNodes={goToNodes}
            />
          )}

          {tab === "nodes" && state && (
            <NodesView
              state={state}
              engine={engine}
              traffic={traffic}
              onResetTrafficStats={handleResetTrafficStats}
              detectedClashPort={
                engine?.clashRequirement?.detectedPort ??
                (engine?.clashRequirement?.clashListening
                  ? engine.clashRequirement.expectedPort
                  : null) ??
                preflight?.clashPort ??
                null
              }
              clashDetected={
                engine?.clashRequirement
                  ? Boolean(
                      engine.clashRequirement.clashListening ||
                        engine.clashRequirement.detectedPort !== null
                    )
                  : (preflight?.clashDetected ?? false)
              }
              legacyAvailable={preflight?.legacyImportAvailable ?? false}
              onImportBatch={handleImportNodesBatch}
              onAddResidentialNode={handleAddResidentialNode}
              onToggleNodeLocalSocks={handleToggleNodeLocalSocks}
              onSwitchClashDetour={handleSwitchClashDetour}
              switchingClashDetour={switchingClashDetour}
              onReloadEngine={handleSyncReloadEngine}
              reloadingEngine={syncReloading}
              onTestNodeLocalSocks={handleTestNodeLocalSocks}
              onCopyText={handleCopyText}
              onExportNodes={handleExportNodes}
              onImportLegacy={handleImportLegacy}
              onProbeNode={handleProbeNode}
              onOpenCheckers={handleOpenCheckers}
              onAddCheckerSite={handleAddCheckerSite}
              onToggleCheckerSite={handleToggleCheckerSite}
              onDeleteCheckerSite={handleDeleteCheckerSite}
              onUpdateNode={handleUpdateNode}
              onDeleteNode={handleDeleteNode}
              focusNodeRequest={focusNodeRequest}
            />
          )}

          {tab === "diagnostics" && (
            <DiagnosticsView
              diagnostics={diagnostics}
              securityGuards={securityGuards}
              logs={logs}
              onRunDiagnostics={handleRunDiagnostics}
              onRefreshGuards={handleRefreshGuards}
              onIsolateShellProxies={handleIsolateShellProxies}
              onRemoveAccountMcp={handleRemoveAccountMcp}
              onRefreshLogs={handleRefreshLogs}
            />
          )}

          {tab === "settings" && (
            <SettingsView
              state={state}
              engine={engine}
              preflight={preflight}
              installContext={installContext}
              updateInfo={updateInfo}
              updateProgress={updateProgress}
              checkingUpdate={checkingUpdate}
              installingUpdate={installingUpdate}
              onUpdatePersistence={handleUpdatePersistenceSettings}
              onRunPreflightAction={handlePreflightAction}
              onOpenLoginItems={handleOpenLoginItems}
              onStopEngine={handleStopEngine}
              onQuitApp={handleQuitApp}
              onCheckAppUpdate={handleCheckAppUpdate}
              onDownloadAndInstallUpdate={handleDownloadAndInstallUpdate}
              onPickLocalAppUpdate={handlePickLocalAppUpdate}
              onInstallToApplications={handleInstallToApplications}
            />
          )}
          </div>
        </div>
      </main>

      {/* Initial Status Check Veil (prevents flashing unlocked UI before system permission checks resolve) */}
      {!engineChecked && (
        <div className="fixed inset-0 z-50 bg-[#f5f5f7]/95 backdrop-blur-md flex flex-col items-center justify-center gap-3">
          <div
            data-tauri-drag-region="deep"
            className="drag-region fixed top-0 left-0 right-0 h-11"
          />
          <img
            src={ISOLA_ICON_SRC}
            alt="Isola"
            draggable={false}
            className="w-11 h-11 rounded-[11px] shadow-[0_4px_14px_rgba(0,0,0,0.16)] select-none"
          />
          <div className="flex items-center gap-2 text-[13px] text-[#6e6e73]">
            <Loader2 className="w-3.5 h-3.5 animate-spin text-[#0071e3]" />
            正在检查系统权限与后台常驻状态...
          </div>
        </div>
      )}

      {/* Mandatory Un-dismissable System Permissions Gate Overlay (App Management + Autostart) */}
      {showPermissionGate && (
        <div
          className="fixed inset-0 z-50 bg-[#f5f5f7]/80 backdrop-blur-md flex flex-col"
          role="dialog"
          aria-modal="true"
          aria-labelledby="permission-gate-title"
        >
          {/* Keep macOS window drag bar usable */}
          <div data-tauri-drag-region="deep" className="drag-region h-11 shrink-0" />

          <div className="flex-1 flex items-center justify-center p-6 -mt-6">
            <div className="w-full max-w-[464px] bg-white rounded-2xl border border-black/[0.08] shadow-[0_24px_64px_rgba(0,0,0,0.12)] p-6 space-y-5">
              {!startupPerms ? (
                <>
                  <div className="flex items-start gap-3.5">
                    <div className="w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 bg-rose-50 text-rose-600">
                      <AlertTriangle className="w-5 h-5" />
                    </div>
                    <div className="space-y-1">
                      <h2
                        id="permission-gate-title"
                        className="text-[16px] font-semibold tracking-[-0.02em] text-[#1d1d1f]"
                      >
                        初始化状态检查失败
                      </h2>
                      <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
                        未能读取本地配置或系统权限状态，请点击下方按钮重试。
                      </p>
                    </div>
                  </div>
                  {(startupError || gateError) && (
                    <div className="rounded-xl px-3.5 py-2.5 bg-rose-50 border border-rose-200/80 text-[12px] text-rose-800 break-words">
                      {startupError || gateError}
                    </div>
                  )}
                  <button
                    onClick={() => void handleRetryStartupFromGate()}
                    disabled={gateBusy}
                    className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13.5px] font-medium disabled:opacity-50"
                  >
                    <RotateCw className={`w-4 h-4 ${gateBusy ? "animate-spin" : ""}`} />
                    {gateBusy ? "正在重新检查..." : "重试初始化检查"}
                  </button>
                </>
              ) : !appManagementReady ? (
                <>
                  <div className="flex items-start gap-3.5">
                    <div
                      className={`w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 ${
                        appManagementNeedsRestart
                          ? "bg-emerald-50 text-emerald-600"
                          : "bg-amber-50 text-amber-600"
                      }`}
                    >
                      {appManagementNeedsRestart ? (
                        <CheckCircle2 className="w-5 h-5" />
                      ) : (
                        <ShieldAlert className="w-5 h-5" />
                      )}
                    </div>
                    <div className="space-y-1">
                      <h2
                        id="permission-gate-title"
                        className="text-[16px] font-semibold tracking-[-0.02em] text-[#1d1d1f]"
                      >
                        {appManagementNeedsRestart
                          ? "「App 管理」权限已开启，请重启生效"
                          : "请先授予「App 管理」权限以继续"}
                      </h2>
                      <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
                        Isola 需要 macOS「App 管理」权限，才能安全安装、更新与配置本地隔离组件。未获取并生效前无法使用本软件。
                      </p>
                    </div>
                  </div>

                  {/* Live 3-item mandatory onboarding checklist */}
                  <div className="rounded-xl bg-[#f5f5f7]/80 border border-black/[0.05] divide-y divide-black/[0.05] text-[12.5px]">
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">1. macOS「App 管理」权限</span>
                      <span
                        className={
                          appManagementNeedsRestart
                            ? "text-emerald-700 font-medium"
                            : "text-amber-700 font-medium"
                        }
                      >
                        {appManagementNeedsRestart ? "已开启 · 需重启生效" : "未授权（必需）"}
                      </span>
                    </div>
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">2. 内置 sing-box 代理内核</span>
                      <span
                        className={
                          singboxInstalled
                            ? "text-emerald-700 font-medium"
                            : "text-[#86868b]"
                        }
                      >
                        {singboxInstalled ? "已就绪" : "待下载"}
                      </span>
                    </div>
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">3. macOS 开机后台自启权限</span>
                      <span
                        className={
                          autostartReady
                            ? "text-emerald-700 font-medium"
                            : autostartDisabledBySystem
                            ? "text-amber-700 font-medium"
                            : "text-[#86868b]"
                        }
                      >
                        {autostartReady
                          ? "已授权生效"
                          : autostartDisabledBySystem
                          ? "系统设置中已关闭"
                          : "待开启"}
                      </span>
                    </div>
                  </div>

                  {appManagementNeedsRestart ? (
                    <div className="rounded-xl px-3.5 py-2.5 bg-emerald-50/90 border border-emerald-200/80 text-[12px] text-emerald-900 leading-relaxed space-y-1">
                      <div className="font-medium">系统已记录授权，最后一步：</div>
                      <div>
                        按 macOS 安全策略，「App 管理」权限开启后必须退出并重新打开一次 <strong>Isola</strong> 才会生效。点击下方按钮立即重启即可进入。
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-xl px-3.5 py-2.5 bg-amber-50/90 border border-amber-200/80 text-[12px] text-amber-900 leading-relaxed space-y-1">
                      <div className="font-medium">授权步骤：</div>
                      <div>
                        1. 点击下方按钮打开 <strong>系统设置 → 隐私与安全性 → App 管理</strong>；
                      </div>
                      <div>
                        2. 开启 <strong>Isola</strong> 开关（若列表中暂未出现，可点左下角 <strong>「+」</strong> 添加本应用）；
                      </div>
                      <div>
                        3. 当系统弹出“直至退出”提示时，点 <strong>「退出并重新打开」</strong> 即可自动解锁。
                      </div>
                    </div>
                  )}

                  {gateError && (
                    <div className="rounded-xl px-3.5 py-2.5 bg-rose-50 border border-rose-200/80 text-[12px] text-rose-800 break-words">
                      {gateError}
                    </div>
                  )}

                  <div className="space-y-2">
                    {appManagementNeedsRestart ? (
                      <button
                        onClick={() => void handleRestartApp()}
                        disabled={restarting}
                        className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-[13.5px] font-medium disabled:opacity-50"
                      >
                        <RotateCw className={`w-4 h-4 ${restarting ? "animate-spin" : ""}`} />
                        {restarting ? "正在重启 Isola..." : "立即重启 Isola 使权限生效"}
                      </button>
                    ) : (
                      <>
                        <button
                          onClick={() => void handleOpenAppManagementFromGate()}
                          disabled={gateBusy}
                          className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13.5px] font-medium disabled:opacity-50"
                        >
                          {gateBusy ? (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          ) : (
                            <ExternalLink className="w-4 h-4" />
                          )}
                          打开系统「App 管理」权限设置
                        </button>
                        <div className="grid grid-cols-2 gap-2">
                          <button
                            onClick={() => void handleRestartApp()}
                            disabled={restarting}
                            className="btn-press flex items-center justify-center gap-1.5 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium disabled:opacity-50"
                            title="已在系统设置打开开关但点了“以后”时，点此重启 Isola 即可生效"
                          >
                            <RotateCw className={`w-3.5 h-3.5 ${restarting ? "animate-spin" : ""}`} />
                            {restarting ? "正在重启..." : "已开启，重启生效"}
                          </button>
                          <button
                            onClick={() => void handleRevealAppFromGate()}
                            className="btn-press flex items-center justify-center gap-1.5 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium"
                            title="在访达中定位 Isola.app，方便拖入或通过「+」添加到 App 管理"
                          >
                            <FolderOpen className="w-3.5 h-3.5" />
                            在访达中定位 Isola
                          </button>
                        </div>
                      </>
                    )}

                    <div className="flex items-center justify-center gap-1.5 pt-1 text-[11.5px] text-[#86868b]">
                      <Loader2 className="w-3 h-3 animate-spin" />
                      <span>
                        {appManagementNeedsRestart
                          ? "重启 Isola 后将自动检测权限并进入主界面"
                          : "正在持续检测授权状态，开启并重启后自动解锁"}
                      </span>
                    </div>
                  </div>
                </>
              ) : !singboxInstalled ? (
                <>
                  <div className="flex items-start gap-3.5">
                    <div className="w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 bg-[#0071e3]/10 text-[#0071e3]">
                      <Download className="w-5 h-5" />
                    </div>
                    <div className="space-y-1">
                      <h2
                        id="permission-gate-title"
                        className="text-[16px] font-semibold tracking-[-0.02em] text-[#1d1d1f]"
                      >
                        下载内置 sing-box 代理内核以继续
                      </h2>
                      <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
                        首次在新 Mac 上运行需先从 SagerNet 官方 Release 下载匹配本机架构的{" "}
                        <code className="font-mono text-[#1d1d1f]">sing-box</code>，完成后即可进入下一步开启开机自启。
                      </p>
                    </div>
                  </div>

                  <div className="rounded-xl bg-[#f5f5f7]/80 border border-black/[0.05] divide-y divide-black/[0.05] text-[12.5px]">
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">1. macOS「App 管理」权限</span>
                      <span className="text-emerald-700 font-medium">
                        {runningInAppBundle ? "已授权生效" : "开发模式跳过"}
                      </span>
                    </div>
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">2. 内置 sing-box 代理内核</span>
                      <span className="text-amber-700 font-medium">未安装（必需）</span>
                    </div>
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">3. macOS 开机后台自启权限</span>
                      <span className="text-[#86868b]">待开启</span>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label
                      htmlFor="gate-download-proxy"
                      className="block text-[11.5px] text-[#6e6e73]"
                    >
                      下载代理（可选，留空将自动探测本机系统代理或直连 GitHub）
                    </label>
                    <input
                      id="gate-download-proxy"
                      type="text"
                      value={gateDownloadProxy}
                      onChange={(e) => setGateDownloadProxy(e.target.value)}
                      disabled={gateBusy}
                      placeholder={
                        startupPerms.detectedDownloadProxy
                          ? `自动检测到 ${startupPerms.detectedDownloadProxy}（留空自动使用）`
                          : "例如 http://127.0.0.1:7897（留空直连/自动探测）"
                      }
                      className="w-full px-3 py-2 rounded-xl bg-[#f5f5f7] border border-black/[0.08] text-[12.5px] text-[#1d1d1f] placeholder:text-[#86868b] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/30"
                    />
                  </div>

                  {gateError && (
                    <div className="rounded-xl px-3.5 py-2.5 bg-rose-50 border border-rose-200/80 text-[12px] text-rose-800 break-words">
                      {gateError}
                    </div>
                  )}

                  <div className="space-y-2">
                    <button
                      onClick={() => void handleInstallSingboxFromGate()}
                      disabled={gateBusy}
                      className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13.5px] font-medium disabled:opacity-50"
                    >
                      {gateBusy ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <Download className="w-4 h-4" />
                      )}
                      {gateBusy ? "正在下载并校验 sing-box..." : "一键下载内置 sing-box"}
                    </button>
                    <div className="flex items-center justify-center gap-1.5 pt-1 text-[11.5px] text-[#86868b]">
                      <Loader2 className="w-3 h-3 animate-spin" />
                      <span>下载完成后将自动进入下一步（开启开机自启）</span>
                    </div>
                  </div>
                </>
              ) : (
                <>
                  <div className="flex items-start gap-3.5">
                    <div
                      className={`w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 ${
                        autostartDisabledBySystem
                          ? "bg-amber-50 text-amber-600"
                          : "bg-[#0071e3]/10 text-[#0071e3]"
                      }`}
                    >
                      <Power className="w-5 h-5" />
                    </div>
                    <div className="space-y-1">
                      <h2
                        id="permission-gate-title"
                        className="text-[16px] font-semibold tracking-[-0.02em] text-[#1d1d1f]"
                      >
                        {autostartDisabledBySystem
                          ? "请在系统设置中允许后台自启"
                          : "开启开机自启权限以继续"}
                      </h2>
                      <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
                        本软件的 <code className="font-mono text-[#1d1d1f]">sing-box</code> 承载所有 AI 代理流量。必须先开启开机自启权限，确保重启电脑自动拉起、随时关闭界面也不会中断代理连接。
                      </p>
                    </div>
                  </div>

                  {/* Compact live readiness status */}
                  <div className="rounded-xl bg-[#f5f5f7]/80 border border-black/[0.05] divide-y divide-black/[0.05] text-[12.5px]">
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">1. macOS「App 管理」权限</span>
                      <span className="text-emerald-700 font-medium">
                        {runningInAppBundle ? "已授权生效" : "开发模式跳过"}
                      </span>
                    </div>
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">2. 内置 sing-box 代理内核</span>
                      <span className="text-emerald-700 font-medium">已就绪</span>
                    </div>
                    <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <span className="text-[#424245]">3. 后台常驻权限与运行状态</span>
                      <span
                        className={
                          autostartDisabledBySystem
                            ? "text-amber-700 font-medium"
                            : autostartLoaded
                            ? "text-emerald-700 font-medium"
                            : "text-[#86868b]"
                        }
                      >
                        {autostartDisabledBySystem
                          ? "系统设置中已关闭"
                          : autostartLoaded
                          ? "已授权生效"
                          : autostartInstalled
                          ? "已写入 · 未启动"
                          : "待开启"}
                      </span>
                    </div>
                  </div>

                  {autostartDisabledBySystem && (
                    <div className="rounded-xl px-3.5 py-2.5 bg-amber-50/90 border border-amber-200/80 text-[12px] text-amber-900 leading-relaxed space-y-1">
                      <div className="font-medium">开启方法（设置好后本窗口会自动解锁）：</div>
                      <div>
                        点击下方按钮进入 <strong>系统设置 → 通用 → 登录项与扩展</strong>，在{" "}
                        <strong>允许在后台</strong> 中打开 <strong>Isola</strong>。
                      </div>
                    </div>
                  )}

                  {gateError && (
                    <div className="rounded-xl px-3.5 py-2.5 bg-rose-50 border border-rose-200/80 text-[12px] text-rose-800 break-words">
                      {gateError}
                    </div>
                  )}

                  <div className="space-y-2">
                    {autostartDisabledBySystem ? (
                      <>
                        <button
                          onClick={async () => {
                            setGateBusy(true);
                            try {
                              const res = await api.openMacosLoginItems();
                              showToast(res.ok, res.message, res.detail);
                            } catch (err) {
                              setGateError(String(err));
                            } finally {
                              setGateBusy(false);
                            }
                          }}
                          disabled={gateBusy}
                          className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13.5px] font-medium disabled:opacity-50"
                        >
                          <ExternalLink className="w-4 h-4" />
                          打开系统「登录项与扩展」
                        </button>
                        <button
                          onClick={() => void handleEnableAutostartFromGate()}
                          disabled={gateBusy}
                          className="btn-press w-full flex items-center justify-center gap-1.5 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12.5px] font-medium disabled:opacity-50"
                        >
                          {gateBusy ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <RotateCw className="w-3.5 h-3.5" />
                          )}
                          {gateBusy ? "正在检测..." : "我已开启，立即检测"}
                        </button>
                      </>
                    ) : (
                      <button
                        onClick={() => void handleEnableAutostartFromGate()}
                        disabled={gateBusy}
                        className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13.5px] font-medium disabled:opacity-50"
                      >
                        {gateBusy ? (
                          <Loader2 className="w-4 h-4 animate-spin" />
                        ) : (
                          <Power className="w-4 h-4" />
                        )}
                        {gateBusy ? "正在设置并启动后台..." : "一键开启开机自启"}
                      </button>
                    )}

                    <div className="flex items-center justify-center gap-1.5 pt-1 text-[11.5px] text-[#86868b]">
                      <Loader2 className="w-3 h-3 animate-spin" />
                      <span>检测到开机自启生效后将自动关闭此遮罩</span>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Proactive Install / Replace-in-Applications Prompt (above Permission Gate) */}
      {installContext?.shouldPromptInstall && !installPromptDismissed && (
        <div
          className="fixed inset-0 z-[55] bg-[#f5f5f7]/85 backdrop-blur-md flex flex-col"
          role="dialog"
          aria-modal="true"
          aria-labelledby="install-apps-title"
        >
          <div data-tauri-drag-region="deep" className="drag-region h-11 shrink-0" />
          <div className="flex-1 flex items-center justify-center p-6 -mt-6">
            <div className="w-full max-w-[440px] bg-white rounded-2xl border border-black/[0.08] shadow-[0_24px_64px_rgba(0,0,0,0.12)] p-6 space-y-5">
              <div className="flex items-start gap-3.5">
                <img
                  src={ISOLA_ICON_SRC}
                  alt="Isola"
                  draggable={false}
                  className="w-11 h-11 rounded-[11px] shadow-[0_4px_14px_rgba(0,0,0,0.16)] shrink-0 select-none"
                />
                <div className="space-y-1 min-w-0">
                  <h2
                    id="install-apps-title"
                    className="text-[16px] font-semibold tracking-[-0.02em] text-[#1d1d1f]"
                  >
                    {installContext.targetExists
                      ? "更新并替换「应用程序」中的 Isola"
                      : "将 Isola 移至「应用程序」"}
                  </h2>
                  <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
                    {installContext.otherRunningInstances.length > 0
                      ? "检测到另一份 Isola 正在后台运行。两份副本并存会导致 macOS「App 管理」权限互相覆盖并反复弹窗；点击将自动退出旧版、替换应用并重启，后台代理不断线。"
                      : installContext.targetExists
                      ? "检测到「应用程序」中已存在另一份 Isola。多份副本并存会导致 macOS「App 管理」权限互相覆盖；点击将替换旧版并自动重启，后台代理不断线。"
                      : "移入「应用程序」后可保持系统权限稳定并支持一键更新。"}
                  </p>
                  {installContext.currentBundlePath && (
                    <div className="pt-1 text-[11px] font-mono text-[#86868b] break-all">
                      当前路径：{installContext.currentBundlePath}
                    </div>
                  )}
                </div>
              </div>

              {installPromptError && (
                <div className="rounded-xl px-3.5 py-2.5 bg-rose-50 border border-rose-200/80 text-[12px] text-rose-800 break-words">
                  {installPromptError}
                </div>
              )}

              <div className="space-y-2">
                <button
                  type="button"
                  disabled={installingUpdate}
                  onClick={() => void handleInstallToApplications()}
                  className="btn-press w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13.5px] font-medium disabled:opacity-50"
                >
                  {installingUpdate ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <Download className="w-4 h-4" />
                  )}
                  {installingUpdate
                    ? "正在替换并重启..."
                    : installContext.targetExists
                    ? "替换旧版并重启"
                    : "移动到「应用程序」并重启"}
                </button>
                <button
                  type="button"
                  disabled={installingUpdate}
                  onClick={() => setInstallPromptDismissed(true)}
                  className="btn-press w-full py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[#424245] text-[12.5px] font-medium disabled:opacity-50"
                >
                  暂不移动
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Floating Apple-style Toast (below header so titlebar drag & buttons stay unobstructed) */}
      {toast && (
        <div
          role="status"
          data-tauri-drag-region="false"
          className="no-drag fixed top-16 right-5 z-[60] max-w-md bg-white/95 backdrop-blur-md rounded-2xl pl-4 pr-2.5 py-3 flex items-start gap-2.5 shadow-[0_10px_30px_rgba(0,0,0,0.12)] border border-black/[0.08]"
        >
          {toast.ok ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-500 mt-0.5 shrink-0" />
          ) : (
            <XCircle className="w-4 h-4 text-rose-500 mt-0.5 shrink-0" />
          )}
          <div className="min-w-0 flex-1 pr-1">
            <div className="text-[13px] font-semibold text-[#1d1d1f]">
              {toast.message}
            </div>
            {toast.detail && (
              <div className="text-[12px] text-[#6e6e73] mt-0.5 break-all">
                {toast.detail}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={dismissToast}
            className="btn-press p-1 rounded-lg hover:bg-black/[0.06] text-[#86868b] hover:text-[#1d1d1f] shrink-0"
            aria-label="关闭提示"
            title="关闭"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}

export default App;
