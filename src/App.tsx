import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Loader2,
  Network,
  Power,
  RotateCw,
  ShieldCheck,
  Stethoscope,
  Users,
  X,
  XCircle,
} from "lucide-react";
import { api } from "./api";
import { AccountsView } from "./components/AccountsView";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { NodesView } from "./components/NodesView";
import { PreflightView } from "./components/PreflightView";
import type {
  AccountRuntimeInfo,
  ActionFeedback,
  AppState,
  EngineStatus,
  FullDiagnosticReport,
  MagpieBridgeStatus,
  PendingLoginUrl,
  PreflightReport,
  SecurityGuardReport,
} from "./types";

type Tab = "preflight" | "accounts" | "nodes" | "diagnostics";

interface Toast {
  id: number;
  ok: boolean;
  message: string;
  detail?: string | null;
}

export function App() {
  const [tab, setTab] = useState<Tab>("accounts");
  const [state, setState] = useState<AppState | null>(null);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [engine, setEngine] = useState<EngineStatus | null>(null);
  const [runtime, setRuntime] = useState<AccountRuntimeInfo[]>([]);
  const [magpieBridge, setMagpieBridge] = useState<MagpieBridgeStatus | null>(null);
  const [diagnostics, setDiagnostics] = useState<FullDiagnosticReport | null>(null);
  const [securityGuards, setSecurityGuards] = useState<SecurityGuardReport | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [pendingLogin, setPendingLogin] = useState<PendingLoginUrl | null>(null);
  const [toast, setToast] = useState<Toast | null>(null);
  const [restarting, setRestarting] = useState(false);
  const [syncReloading, setSyncReloading] = useState(false);
  const [engineChecked, setEngineChecked] = useState(false);
  const [gateBusy, setGateBusy] = useState(false);
  const [gateError, setGateError] = useState<string | null>(null);
  const prevSigninActiveRef = useRef(false);
  const prevBtmDisabledRef = useRef(false);
  const autoReenablingRef = useRef(false);
  const toastTimerRef = useRef<number | null>(null);

  const handleRestartApp = async () => {
    setRestarting(true);
    try {
      await api.restartApp();
    } catch (err) {
      setRestarting(false);
      showToast(false, "重启应用失败", String(err));
    }
  };

  const handleSyncReloadEngine = async () => {
    setSyncReloading(true);
    try {
      const eng = await api.startOrReloadEngine();
      setEngine(eng);
      await refreshAll();
      showToast(true, "已同步配置并重载后台 sing-box 引擎");
    } catch (err) {
      showToast(false, "同步重载引擎失败", String(err));
    } finally {
      setSyncReloading(false);
    }
  };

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

  const refreshAll = useCallback(async () => {
    try {
      const [st, pf, eng, rt, pl, sg, mb] = await Promise.all([
        api.getState(),
        api.getPreflight(),
        api.getEngineStatus(),
        api.getAccountsRuntime(),
        api.getPendingLoginUrl(),
        api.getSecurityGuards(),
        api.getMagpieBridgeStatus(),
      ]);
      setState(st);
      setPreflight(pf);
      setEngine(eng);
      setEngineChecked(true);
      setRuntime(rt);
      setPendingLogin(pl);
      setSecurityGuards(sg);
      setMagpieBridge(mb);
      prevSigninActiveRef.current = !!mb.activeSigninSlot;
      prevBtmDisabledRef.current = !!eng.autostartDisabledBySystem;
    } catch (err) {
      setEngineChecked(true);
      showToast(false, "加载状态失败", String(err));
    }
  }, [showToast]);

  const autostartReady = Boolean(
    engine &&
      engine.autostartInstalled &&
      engine.autostartLoaded &&
      !engine.autostartDisabledBySystem
  );
  const showAutostartGate = engineChecked && !autostartReady;

  const handleEnableAutostartFromGate = useCallback(async () => {
    setGateBusy(true);
    setGateError(null);
    try {
      const res = await api.setSingboxAutostart(true);
      await refreshAll();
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
  }, [refreshAll, showToast]);

  // While the mandatory autostart gate is blocking the app:
  // 1) Hide any native child checker webview so nothing sits above the mask.
  // 2) Poll every 1.5s; if user just flipped macOS Login Items back ON, auto-register & unlock!
  useEffect(() => {
    if (!showAutostartGate) return;
    void api.embedHideCheckerView().catch(() => {});
    const timer = setInterval(() => {
      void api
        .getEngineStatus()
        .then(async (eng) => {
          const wasDisabled = prevBtmDisabledRef.current;
          prevBtmDisabledRef.current = eng.autostartDisabledBySystem;
          setEngine(eng);
          if (eng.autostartInstalled && eng.autostartLoaded && !eng.autostartDisabledBySystem) {
            setGateError(null);
            await refreshAll();
            return;
          }
          // User just turned the switch ON in macOS System Settings -> auto-bootstrap & close mask!
          if (
            wasDisabled &&
            !eng.autostartDisabledBySystem &&
            eng.autostartInstalled &&
            !eng.autostartLoaded &&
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
        })
        .catch(() => {});
    }, 1500);
    return () => clearInterval(timer);
  }, [showAutostartGate, refreshAll]);

  useEffect(() => {
    void (async () => {
      await refreshAll();
      // If critical dependencies like sing-box or LuLu are missing, guide user to Preflight first
      try {
        const pf = await api.getPreflight();
        if (!pf.allCriticalReady) {
          setTab("preflight");
        }
      } catch {
        // ignore
      }
    })();
  }, [refreshAll]);

  // Light polling for engine status, Magpie bridge drift/auto-bind & captured AdsPower /login URL
  useEffect(() => {
    const timer = setInterval(() => {
      void Promise.all([
        api.getEngineStatus().then(setEngine).catch(() => {}),
        api.getAccountsRuntime().then(setRuntime).catch(() => {}),
        api.getPendingLoginUrl().then(setPendingLogin).catch(() => {}),
        api
          .getMagpieBridgeStatus()
          .then((mb) => {
            const wasActive = prevSigninActiveRef.current;
            const nowActive = !!mb.activeSigninSlot;
            prevSigninActiveRef.current = nowActive;
            setMagpieBridge(mb);
            if (wasActive && !nowActive) {
              // Sign-in slot completed or expired -> refresh state & engine ports immediately
              void api.getState().then(setState).catch(() => {});
              void api.getEngineStatus().then(setEngine).catch(() => {});
            }
          })
          .catch(() => {}),
      ]);
    }, 4000);
    return () => clearInterval(timer);
  }, []);

  const handlePreflightAction = async (
    actionId: string,
    downloadProxy?: string
  ): Promise<ActionFeedback> => {
    try {
      const res = await api.executePreflightAction(actionId, downloadProxy);
      showToast(res.ok, res.message, res.detail);
      await refreshAll();
      return res;
    } catch (err) {
      const msg = String(err);
      showToast(false, "操作未完成", msg);
      return { ok: false, message: msg, detail: null };
    }
  };

  const handleImportLegacy = async () => {
    try {
      const res = await api.importLegacyNodes();
      if (res.imported.length > 0) {
        showToast(
          true,
          `成功导入 ${res.imported.length} 个旧节点` +
            (res.skippedDuplicates > 0
              ? `（跳过 ${res.skippedDuplicates} 个已存在节点）`
              : ""),
          "前往「IP 节点池」或「账号与 IP 绑定」即可绑定并测试"
        );
      } else {
        showToast(
          true,
          `全部 ${res.skippedDuplicates} 个旧节点已在节点池中，未重复导入`
        );
      }
      await refreshAll();
    } catch (err) {
      showToast(false, "导入旧节点失败", String(err));
    }
  };

  const handleCopyText = (text: string, label: string) => {
    void navigator.clipboard.writeText(text);
    showToast(true, `已复制${label}`, text);
  };

  const handleProbeNode = async (nodeId: string) => {
    try {
      const res = await api.probeNode(nodeId);
      await refreshAll();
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
  };

  const handleOpenCheckers = async (nodeId: string, urls?: string[]) => {
    try {
      const res = await api.openNodeCheckerBrowsers(nodeId, urls);
      await refreshAll();
      showToast(res.ok, res.message, res.detail);
    } catch (err) {
      showToast(false, "打开隔离复核网页失败", String(err));
    }
  };

  const handleAddCheckerSite = async (
    name: string,
    url: string,
    requiresHumanVerification: boolean
  ) => {
    try {
      const next = await api.addCheckerSite(name, url, requiresHumanVerification);
      setState(next);
      showToast(true, `已添加自定义检测站「${name}」`, url);
    } catch (err) {
      showToast(false, "添加检测站失败", String(err));
      throw err;
    }
  };

  const handleToggleCheckerSite = async (siteId: string, enabled: boolean) => {
    try {
      const next = await api.toggleCheckerSite(siteId, enabled);
      setState(next);
    } catch (err) {
      showToast(false, "切换状态失败", String(err));
    }
  };

  const handleDeleteCheckerSite = async (siteId: string) => {
    try {
      const next = await api.deleteCheckerSite(siteId);
      setState(next);
      showToast(true, "已移除自定义检测站");
    } catch (err) {
      showToast(false, "移除检测站失败", String(err));
    }
  };

  const missingCount =
    preflight?.items.filter((i) => i.status === "missing").length ?? 0;

  const navItems: {
    id: Tab;
    label: string;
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
      id: "accounts",
      label: "账号与 IP",
      icon: Users,
      badge:
        state
          ? state.accounts.filter((a) => a.kind === "official").length +
            (magpieBridge?.accounts.length ?? 0)
          : undefined,
      hasAlert: Boolean(magpieBridge?.magpieInstalled && magpieBridge.driftCount > 0),
    },
    {
      id: "nodes",
      label: "IP 节点池",
      icon: Network,
      badge: state?.nodes.length,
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
  ];

  const tabTitles: Record<Tab, string> = {
    preflight: "环境引导",
    accounts: "账号与 IP 绑定",
    nodes: "IP 节点池",
    diagnostics: "体检与日志",
  };

  return (
    <div className="relative h-screen w-screen flex overflow-hidden bg-[#f5f5f7]">
      {/* Left macOS Translucent Sidebar */}
      <aside
        className={`mac-sidebar w-[212px] shrink-0 border-r border-black/[0.06] flex flex-col justify-between ${
          showAutostartGate || !engineChecked ? "pointer-events-none select-none" : ""
        }`}
        aria-hidden={showAutostartGate || !engineChecked}
        inert={showAutostartGate || !engineChecked}
      >
        <div>
          {/* Traffic lights safe spacing + Minimal Brand */}
          <div className="drag-region pt-10 px-4 pb-5">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-lg bg-[#1d1d1f] flex items-center justify-center text-white font-semibold text-[11.5px] tracking-tight">
                CH
              </div>
              <div className="text-[13.5px] font-semibold tracking-[-0.015em] text-[#1d1d1f]">
                Claude Proxy Hub
              </div>
            </div>
          </div>

          <nav className="px-2.5 space-y-0.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setTab(item.id);
                    if (item.id === "diagnostics") {
                      void api.getLogs(200).then(setLogs).catch(() => {});
                    }
                  }}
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
              );
            })}
          </nav>
        </div>

        {/* Calm Bottom Status & In-App Restart */}
        <div className="p-3 m-2.5 rounded-xl bg-white/75 border border-black/[0.05] space-y-2">
          <div className="flex items-center justify-between text-[11.5px]">
            <span
              className={`inline-flex items-center gap-1.5 ${
                engine?.running && !engine.configInSync
                  ? "text-amber-700 font-medium"
                  : "text-[#515154]"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  engine?.running
                    ? engine.configInSync
                      ? "bg-emerald-500"
                      : "bg-amber-500"
                    : "bg-slate-300"
                }`}
              />
              {engine?.running
                ? engine.configInSync
                  ? "引擎运行中"
                  : "配置待同步"
                : "引擎已停止"}
            </span>
            <span className="font-mono text-[11px] text-[#86868b] tabular-nums">
              {engine?.activePorts.filter((p) => p.listening).length ?? 0} 端口
            </span>
          </div>
          <div className="text-[11px] text-[#86868b] leading-tight">
            {engine?.autostartDisabledBySystem
              ? "需在系统设置允许后台自启"
              : engine?.autostartInstalled && engine?.autostartLoaded
              ? "开机自启 · 退出界面不断网"
              : "退出界面不中断后台 sing-box"}
          </div>
          <button
            onClick={handleRestartApp}
            disabled={restarting}
            className="btn-press w-full flex items-center justify-center gap-1.5 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245] disabled:opacity-50"
            title="重启管理界面（后台 sing-box 保持运行不中断）"
          >
            <RotateCw className={`w-3.5 h-3.5 ${restarting ? "animate-spin" : ""}`} />
            {restarting ? "正在重启..." : "重启应用"}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main
        className={`flex-1 flex flex-col min-w-0 overflow-hidden ${
          showAutostartGate || !engineChecked ? "pointer-events-none select-none" : ""
        }`}
        aria-hidden={showAutostartGate || !engineChecked}
        inert={showAutostartGate || !engineChecked}
      >
        {/* Clean Single-Line Sticky Header */}
        <header className="mac-header drag-region px-7 h-14 border-b border-black/[0.05] shrink-0 flex items-center justify-between">
          <h1 className="text-[17px] font-semibold tracking-[-0.02em] text-[#1d1d1f]">
            {tabTitles[tab]}
          </h1>
          <div className="no-drag flex items-center gap-2">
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
              onRefresh={refreshAll}
              onRunAction={handlePreflightAction}
              onImportLegacy={handleImportLegacy}
              onQuickSetupNode={async (rawLink, useClash, clashPort) => {
                const res = await api.quickSetupFirstNode(rawLink, useClash, clashPort);
                showToast(res.ok, res.message, res.detail);
                await refreshAll();
                return res;
              }}
              onGoToAccounts={() => setTab("accounts")}
            />
          )}

          {tab === "accounts" && state && (
            <AccountsView
              state={state}
              runtime={runtime}
              engine={engine}
              magpieDetected={preflight?.magpieDetected ?? false}
              magpieBridge={magpieBridge}
              legacyAvailable={preflight?.legacyImportAvailable ?? false}
              onImportLegacy={handleImportLegacy}
              pendingLogin={pendingLogin}
              onHardenMagpieBridge={async () => {
                try {
                  const res = await api.hardenMagpieBridge();
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "加固 Magpie 协同防护失败", String(err));
                }
              }}
              onSyncMagpieProxies={async () => {
                try {
                  const res = await api.syncMagpieProxies();
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "同步代理端口到 Magpie 失败", String(err));
                }
              }}
              onSetMagpieAutoGuard={async (enabled) => {
                try {
                  const res = await api.setMagpieAutoGuard(enabled);
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "切换防漂移自动守护失败", String(err));
                }
              }}
              onBindMagpieAccount={async (input) => {
                try {
                  const mb = await api.bindMagpieAccount(input);
                  setMagpieBridge(mb);
                  await refreshAll();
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
              }}
              onStartMagpieSafeSignin={async (nodeId, browserMode, timezone) => {
                try {
                  const res = await api.startMagpieSafeSignin(nodeId, browserMode, timezone);
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "启动 Magpie 安全登录失败", String(err));
                  throw err;
                }
              }}
              onCancelMagpieSignin={async () => {
                try {
                  const mb = await api.cancelMagpieSignin();
                  setMagpieBridge(mb);
                  await refreshAll();
                  showToast(true, "已关闭 Magpie 临时登录通道");
                } catch (err) {
                  showToast(false, "取消登录通道失败", String(err));
                }
              }}
              onTerminateMagpieBindingSessions={async (bindingId) => {
                try {
                  const res = await api.terminateMagpieBindingSessions(bindingId);
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "关闭 Magpie 后台 Claude 会话失败", String(err));
                }
              }}
              onDismissPendingLogin={async () => {
                await api.dismissPendingLoginUrl();
                setPendingLogin(null);
              }}
              onStartOrReload={async () => {
                try {
                  const eng = await api.startOrReloadEngine();
                  setEngine(eng);
                  await refreshAll();
                  const detail =
                    eng.autoReassignedNotes.length > 0
                      ? eng.autoReassignedNotes.join("；")
                      : `已监听 ${eng.activePorts.length} 个独立端口`;
                  showToast(true, "sing-box 多账号代理引擎已启动", detail);
                } catch (err) {
                  showToast(false, "启动代理引擎失败", String(err));
                }
              }}
              onOpenLoginItems={async () => {
                try {
                  const res = await api.openMacosLoginItems();
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "打开系统登录项设置失败", String(err));
                }
              }}
              onCreateAccount={async (input) => {
                try {
                  const next = await api.createAccount(input);
                  setState(next);
                  await refreshAll();
                  showToast(true, `已创建账号「${input.name}」`, `专属命令 claude-${input.alias.toLowerCase()} 已生成`);
                } catch (err) {
                  showToast(false, "创建账号失败", String(err));
                  throw err;
                }
              }}
              onUpdateAccount={async (input) => {
                try {
                  const next = await api.updateAccount(input);
                  setState(next);
                  await refreshAll();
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
              }}
              onTerminateSessions={async (id) => {
                try {
                  const res = await api.terminateAccountSessions(id);
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "关闭旧会话失败", String(err));
                }
              }}
              onDeleteAccount={async (id) => {
                try {
                  const next = await api.deleteAccount(id);
                  setState(next);
                  await refreshAll();
                  showToast(true, "已删除该账号配置");
                } catch (err) {
                  showToast(false, "删除失败", String(err));
                }
              }}
              onSetDefault={async (id) => {
                try {
                  const next = await api.setDefaultAccount(id);
                  setState(next);
                  const target = next.accounts.find((a) => a.id === id);
                  showToast(true, `默认 claude 已切换至「${target?.name ?? id}」`);
                } catch (err) {
                  showToast(false, "切换默认账号失败", String(err));
                }
              }}
              onLaunchTerminal={async (id, forLogin) => {
                try {
                  const res = await api.launchAccountTerminal(id, forLogin);
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "启动终端失败", String(err));
                }
              }}
              onLaunchBrowser={async (id) => {
                try {
                  const res = await api.launchAccountBrowser(id);
                  showToast(res.ok, res.message, res.detail);
                } catch (err) {
                  showToast(false, "启动浏览器失败", String(err));
                }
              }}
              onAuditIsolation={async () => {
                const report = await api.auditMultiAccountIsolation();
                return report;
              }}
              onProbeNode={handleProbeNode}
              onOpenCheckers={handleOpenCheckers}
              onAddCheckerSite={handleAddCheckerSite}
              onToggleCheckerSite={handleToggleCheckerSite}
              onDeleteCheckerSite={handleDeleteCheckerSite}
              onCopyText={handleCopyText}
              onGoToNodes={() => setTab("nodes")}
            />
          )}

          {tab === "nodes" && state && (
            <NodesView
              state={state}
              engine={engine}
              detectedClashPort={preflight?.clashPort ?? null}
              clashDetected={preflight?.clashDetected ?? false}
              legacyAvailable={preflight?.legacyImportAvailable ?? false}
              onImportBatch={async (rawText, options) => {
                try {
                  const res = await api.importNodesBatch(rawText, options);
                  await refreshAll();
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
              }}
              onAddResidentialNode={async (input) => {
                try {
                  const next = await api.addResidentialNode(input);
                  setState(next);
                  await refreshAll();
                  const added = next.nodes[next.nodes.length - 1];
                  showToast(
                    true,
                    `已添加住宅出口 IP「${added?.name ?? input.server}」`,
                    added?.localSocksEnabled && added.localSocksPort
                      ? `本地 SOCKS5 已就绪：socks5://127.0.0.1:${added.localSocksPort}（可直接填入指纹浏览器或绑定 Claude 账号）`
                      : "可在「账号与 IP」绑定给任意 Claude 账号，或随时一键开放本地 SOCKS5"
                  );
                } catch (err) {
                  showToast(false, "添加住宅出口 IP 失败", String(err));
                  throw err;
                }
              }}
              onToggleNodeLocalSocks={async (nodeId, enabled, customPort) => {
                try {
                  const next = await api.toggleNodeLocalSocks(nodeId, enabled, customPort);
                  setState(next);
                  await refreshAll();
                  const target = next.nodes.find((n) => n.id === nodeId);
                  if (enabled && target?.localSocksPort) {
                    showToast(
                      true,
                      `已开放本地 SOCKS5：127.0.0.1:${target.localSocksPort}`,
                      "指纹浏览器选择 SOCKS5，主机 127.0.0.1，账密留空即可使用"
                    );
                  } else {
                    showToast(true, "已关闭该节点的本地 SOCKS5 端口");
                  }
                } catch (err) {
                  showToast(false, "切换本地 SOCKS5 端口失败", String(err));
                }
              }}
              onTestNodeLocalSocks={async (nodeId) => {
                try {
                  const res = await api.testNodeLocalSocks(nodeId);
                  await refreshAll();
                  showToast(res.ok, res.message, res.detail);
                } catch (err) {
                  showToast(false, "实测本地 SOCKS5 失败", String(err));
                }
              }}
              onCopyText={handleCopyText}
              onImportLegacy={handleImportLegacy}
              onProbeNode={handleProbeNode}
              onOpenCheckers={handleOpenCheckers}
              onAddCheckerSite={handleAddCheckerSite}
              onToggleCheckerSite={handleToggleCheckerSite}
              onDeleteCheckerSite={handleDeleteCheckerSite}
              onUpdateNode={async (input) => {
                try {
                  const next = await api.updateNode(input);
                  setState(next);
                  await refreshAll();
                  showToast(true, `已更新节点「${input.name}」`);
                } catch (err) {
                  showToast(false, "更新节点失败", String(err));
                }
              }}
              onDeleteNode={async (nodeId) => {
                try {
                  const next = await api.deleteNode(nodeId);
                  setState(next);
                  await refreshAll();
                  showToast(true, "已删除节点");
                } catch (err) {
                  showToast(false, "删除节点失败", String(err));
                }
              }}
            />
          )}

          {tab === "diagnostics" && (
            <DiagnosticsView
              diagnostics={diagnostics}
              securityGuards={securityGuards}
              logs={logs}
              onRunDiagnostics={async () => {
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
              }}
              onRefreshGuards={async () => {
                const sg = await api.getSecurityGuards();
                setSecurityGuards(sg);
              }}
              onIsolateShellProxies={async () => {
                try {
                  const res = await api.isolateShellProxies();
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "隔离 Shell 代理失败", String(err));
                }
              }}
              onRemoveAccountMcp={async (accountId, serverName) => {
                try {
                  const res = await api.removeAccountMcp(accountId, serverName);
                  showToast(res.ok, res.message, res.detail);
                  await refreshAll();
                } catch (err) {
                  showToast(false, "移除 MCP 失败", String(err));
                }
              }}
              onRefreshLogs={async () => {
                const lines = await api.getLogs(250);
                setLogs(lines);
              }}
            />
          )}
          </div>
        </div>
      </main>

      {/* Initial 20ms Status Check Veil (prevents flashing unlocked UI before autostart check resolves) */}
      {!engineChecked && (
        <div className="fixed inset-0 z-50 bg-[#f5f5f7]/90 backdrop-blur-md flex items-center justify-center">
          <div className="flex items-center gap-2.5 text-[13px] text-[#6e6e73]">
            <Loader2 className="w-4 h-4 animate-spin text-[#0071e3]" />
            正在检查开机自启与后台常驻状态...
          </div>
        </div>
      )}

      {/* Mandatory Un-dismissable Autostart Permission Gate Overlay */}
      {showAutostartGate && (
        <div
          className="fixed inset-0 z-50 bg-[#f5f5f7]/78 backdrop-blur-md flex flex-col"
          role="dialog"
          aria-modal="true"
          aria-labelledby="autostart-gate-title"
        >
          {/* Keep macOS window drag bar usable */}
          <div className="drag-region h-11 shrink-0" />

          <div className="flex-1 flex items-center justify-center p-6 -mt-6">
            <div className="w-full max-w-[440px] bg-white rounded-2xl border border-black/[0.08] shadow-[0_24px_64px_rgba(0,0,0,0.12)] p-6 space-y-5">
              <div className="flex items-start gap-3.5">
                <div
                  className={`w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 ${
                    engine?.autostartDisabledBySystem
                      ? "bg-amber-50 text-amber-600"
                      : "bg-[#0071e3]/10 text-[#0071e3]"
                  }`}
                >
                  <Power className="w-5 h-5" />
                </div>
                <div className="space-y-1">
                  <h2
                    id="autostart-gate-title"
                    className="text-[16px] font-semibold tracking-[-0.02em] text-[#1d1d1f]"
                  >
                    {engine?.autostartDisabledBySystem
                      ? "请在系统设置中允许后台自启"
                      : "开启开机自启权限以继续"}
                  </h2>
                  <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
                    本软件的 <code className="font-mono text-[#1d1d1f]">sing-box</code> 承载所有 Claude 代理流量。必须先开启开机自启权限，确保重启电脑自动拉起、随时关闭界面也不会中断 Claude。
                  </p>
                </div>
              </div>

              {/* Compact 2-item live readiness status */}
              <div className="rounded-xl bg-[#f5f5f7]/80 border border-black/[0.05] divide-y divide-black/[0.05] text-[12.5px]">
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">macOS 开机自启配置</span>
                  <span
                    className={
                      engine?.autostartInstalled
                        ? "text-emerald-700 font-medium"
                        : "text-[#86868b]"
                    }
                  >
                    {engine?.autostartInstalled ? "已写入" : "待开启"}
                  </span>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">后台常驻权限与运行状态</span>
                  <span
                    className={
                      engine?.autostartDisabledBySystem
                        ? "text-amber-700 font-medium"
                        : engine?.autostartLoaded
                        ? "text-emerald-700 font-medium"
                        : "text-[#86868b]"
                    }
                  >
                    {engine?.autostartDisabledBySystem
                      ? "系统设置中已关闭"
                      : engine?.autostartLoaded
                      ? "已授权生效"
                      : "未启动"}
                  </span>
                </div>
              </div>

              {engine?.autostartDisabledBySystem && (
                <div className="rounded-xl px-3.5 py-2.5 bg-amber-50/90 border border-amber-200/80 text-[12px] text-amber-900 leading-relaxed space-y-1">
                  <div className="font-medium">开启方法（设置好后本窗口会自动解锁）：</div>
                  <div>
                    点击下方按钮进入 <strong>系统设置 → 通用 → 登录项与扩展</strong>，在{" "}
                    <strong>允许在后台</strong> 中打开 <strong>Claude Proxy Hub</strong>。
                  </div>
                </div>
              )}

              {gateError && (
                <div className="rounded-xl px-3.5 py-2.5 bg-rose-50 border border-rose-200/80 text-[12px] text-rose-800 break-words">
                  {gateError}
                </div>
              )}

              <div className="space-y-2">
                {engine?.autostartDisabledBySystem ? (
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
            </div>
          </div>
        </div>
      )}

      {/* Floating Apple-style Toast (top-right with close button) */}
      {toast && (
        <div
          role="status"
          className="no-drag fixed top-4 right-5 z-[60] max-w-md bg-white/95 backdrop-blur-md rounded-2xl pl-4 pr-2.5 py-3 flex items-start gap-2.5 shadow-[0_10px_30px_rgba(0,0,0,0.12)] border border-black/[0.08]"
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
