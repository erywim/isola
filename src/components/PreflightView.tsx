import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Download,
  FolderInput,
  ListChecks,
  Loader2,
  RefreshCw,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import type { ActionFeedback, AppState, EngineStatus, PreflightReport } from "../types";

interface Props {
  state: AppState | null;
  engine: EngineStatus | null;
  preflight: PreflightReport | null;
  onRefresh: () => Promise<void>;
  onPollRefresh?: () => Promise<void>;
  onRunAction: (actionId: string, downloadProxy?: string) => Promise<ActionFeedback>;
  onImportLegacy: () => Promise<void>;
  onQuickSetupNode: (
    rawLink: string,
    enableClashDetour?: boolean,
    clashPort?: number | null
  ) => Promise<ActionFeedback>;
  onGoToAccounts: () => void;
  antigravityNeedsAdoption?: boolean;
  antigravityDiscoverySummary?: string | null;
  onGoToAntigravity?: () => void;
}

export const PreflightView: React.FC<Props> = React.memo(({
  state,
  engine,
  preflight,
  onRefresh,
  onPollRefresh,
  onRunAction,
  onImportLegacy,
  onQuickSetupNode,
  onGoToAccounts,
  antigravityNeedsAdoption = false,
  antigravityDiscoverySummary = null,
  onGoToAntigravity,
}) => {
  const [mode, setMode] = useState<"wizard" | "detail">("wizard");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [downloadProxy, setDownloadProxy] = useState("");
  const [proxyTouched, setProxyTouched] = useState(false);
  const [step2Open, setStep2Open] = useState(false);
  const [step3Open, setStep3Open] = useState(false);

  const [quickLink, setQuickLink] = useState("");
  const [quickError, setQuickError] = useState<string | null>(null);
  const [quickBusy, setQuickBusy] = useState(false);

  const effectiveProxy = proxyTouched
    ? downloadProxy
    : preflight?.detectedLocalProxy ?? "";

  const pollRefreshRef = useRef(onPollRefresh ?? onRefresh);
  pollRefreshRef.current = onPollRefresh ?? onRefresh;

  const brokerEnabledInSettings = state?.persistence?.browserBrokerEnabled ?? true;
  const singboxAutostartInSettings = state?.persistence?.singboxAutostart ?? true;
  const notifNotApp = preflight?.notificationPermission === "not_app_bundle";
  const notifReady = Boolean(preflight?.notificationGranted || notifNotApp);
  const waiting = Boolean(
    preflight &&
      (!preflight.pfGuard?.active ||
        (Boolean(preflight.clashGuard?.vergeDetected) && !preflight.clashGuard?.effective) ||
        (brokerEnabledInSettings && !preflight.browserBrokerLoaded) ||
        !preflight.claudeCliInstalled ||
        !notifReady ||
        (singboxAutostartInSettings && engine?.autostartDisabledBySystem === true))
  );

  useEffect(() => {
    if (!waiting) return;
    let cancelled = false;
    let timer: number | null = null;
    const schedule = () => {
      if (cancelled || document.hidden) return;
      timer = window.setTimeout(async () => {
        if (cancelled || document.hidden) return;
        try {
          await pollRefreshRef.current();
        } catch {
          // ignore transient poll errors
        }
        if (!cancelled && !document.hidden) schedule();
      }, 2500);
    };
    const onVisibility = () => {
      if (document.hidden) {
        if (timer !== null) {
          window.clearTimeout(timer);
          timer = null;
        }
      } else if (!cancelled && timer === null) {
        void pollRefreshRef.current().finally(() => {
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
  }, [waiting]);

  const handleAction = async (actionId: string) => {
    setBusyId(actionId);
    try {
      await onRunAction(actionId, effectiveProxy || undefined);
    } finally {
      setBusyId(null);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const handleQuickConnect = async (useClashDetour: boolean) => {
    if (!quickLink.trim()) return;
    setQuickBusy(true);
    setQuickError(null);
    try {
      const res = await onQuickSetupNode(
        quickLink.trim(),
        useClashDetour,
        preflight?.clashPort ?? 7897
      );
      if (res.ok) {
        setQuickLink("");
      } else {
        setQuickError(res.message);
      }
    } catch (err) {
      setQuickError(String(err));
    } finally {
      setQuickBusy(false);
    }
  };

  const okCount = preflight?.items.filter((i) => i.status === "ok").length ?? 0;
  const totalCount = preflight?.items.length ?? 0;
  const pct = totalCount > 0 ? Math.round((okCount / totalCount) * 100) : 0;

  const hasBoundNode = (state?.nodes.length ?? 0) > 0;
  const step1Done = Boolean(preflight?.singboxReady && hasBoundNode && engine?.running);
  const pfOk = Boolean(preflight?.pfGuard?.active);
  const clashVergeDetected = Boolean(preflight?.clashGuard?.vergeDetected);
  const clashOk = !clashVergeDetected || Boolean(preflight?.clashGuard?.effective);
  const brokerOk = Boolean(preflight?.browserBrokerLoaded || !brokerEnabledInSettings);
  const sbSandboxOk = Boolean(preflight?.singboxSandboxActive);
  const step2Done = Boolean(pfOk && clashOk && brokerOk && (!engine?.running || sbSandboxOk));
  const step3Done = Boolean(
    preflight?.claudeCliInstalled &&
      preflight?.shellPathReady &&
      (preflight?.unguardedShellCount ?? 0) === 0 &&
      preflight?.shimInstalled &&
      notifReady
  );

  return (
    <div className="space-y-5">
      {/* Slim Readiness Top Bar */}
      <div className="mac-card rounded-2xl px-4 py-3.5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4 flex-1 min-w-[220px]">
          <div className="space-y-1.5 flex-1">
            <div className="flex items-center gap-2.5">
              <span className="text-[14px] font-semibold text-[#1d1d1f]">环境就绪度</span>
              <span
                className={`text-[12px] font-medium tabular-nums ${
                  preflight?.allCriticalReady ? "text-emerald-700" : "text-amber-700"
                }`}
              >
                {okCount} / {totalCount}
              </span>
            </div>
            <div className="w-full max-w-xs h-1.5 bg-black/[0.06] rounded-full overflow-hidden">
              <div
                className="h-full w-full bg-[#0071e3] rounded-full origin-left transition-transform duration-300"
                style={{ transform: `scaleX(${pct / 100})` }}
              />
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <div className="inline-flex rounded-lg bg-black/[0.05] p-0.5">
            <button
              onClick={() => setMode("wizard")}
              className={`btn-press inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[12px] font-medium ${
                mode === "wizard"
                  ? "bg-white text-[#1d1d1f] shadow-xs"
                  : "text-[#6e6e73] hover:text-[#1d1d1f]"
              }`}
            >
              <Sparkles className="w-3.5 h-3.5 text-[#0071e3]" />
              向导
            </button>
            <button
              onClick={() => setMode("detail")}
              className={`btn-press inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[12px] font-medium ${
                mode === "detail"
                  ? "bg-white text-[#1d1d1f] shadow-xs"
                  : "text-[#6e6e73] hover:text-[#1d1d1f]"
              }`}
            >
              <ListChecks className="w-3.5 h-3.5" />
              清单
            </button>
          </div>
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73]"
            title="刷新检测"
          >
            <RefreshCw className={`w-4 h-4 ${refreshing ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* Critical Shadowed Claude Path Warning */}
      {(preflight?.shadowedClaudePaths.length ?? 0) > 0 && (
        <div className="rounded-xl px-4 py-3 bg-rose-50 border border-rose-200 text-[12.5px] text-rose-900 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-rose-600 mt-0.5 shrink-0" />
          <div>
            检测到冲突路径的旧版 claude（<span className="font-mono">{preflight?.shadowedClaudePaths.join("、")}</span>），请卸载 Homebrew / npm 版以免绕过垫片。
          </div>
        </div>
      )}

      {/* Compact Legacy ~/claude-proxy Strip */}
      {preflight?.legacyInfo.detected && (
        <div className="rounded-xl px-4 py-2.5 bg-white border border-black/[0.06] flex flex-wrap items-center justify-between gap-3 text-[12.5px]">
          <div className="flex items-center gap-2 text-[#515154]">
            <FolderInput className="w-4 h-4 text-[#0071e3] shrink-0" />
            <span>
              旧脚本 <span className="font-mono text-[#1d1d1f]">~/claude-proxy</span>
              {preflight.legacyInfo.legacyDockerRunning
                ? ` · Docker :${preflight.legacyInfo.legacyPort ?? 2080} 运行中`
                : ""}
              {preflight.legacyNodesRemaining === 0 && preflight.legacyInfo.legacyNodeCount > 0
                ? ` · ${preflight.legacyInfo.legacyNodeCount} 个节点已导入`
                : ""}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {preflight.legacyImportAvailable && preflight.legacyNodesRemaining > 0 && (
              <button
                onClick={async () => {
                  setBusyId("import_legacy");
                  try {
                    await onImportLegacy();
                  } finally {
                    setBusyId(null);
                  }
                }}
                disabled={busyId !== null}
                className="btn-press px-3 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-50"
              >
                {busyId === "import_legacy"
                  ? "导入中..."
                  : `导入 ${preflight.legacyNodesRemaining} 个旧节点`}
              </button>
            )}
            {(preflight.legacyInfo.legacyDockerRunning ||
              preflight.legacyInfo.legacyAutostartExists) && (
              <button
                onClick={() => handleAction("stop_legacy_docker")}
                disabled={busyId !== null}
                className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-rose-50 text-[#515154] hover:text-rose-700 text-[12px] font-medium disabled:opacity-50"
                title="仅停止 claude-proxy-local 容器，不影响其他 Docker 容器"
              >
                {busyId === "stop_legacy_docker" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Trash2 className="w-3.5 h-3.5" />
                )}
                停用旧 Docker
              </button>
            )}
          </div>
        </div>
      )}

      {/* Compact Existing Antigravity Setup Adoption Strip */}
      {antigravityNeedsAdoption && onGoToAntigravity && (
        <div className="rounded-xl px-4 py-2.5 bg-white border border-black/[0.06] flex flex-wrap items-center justify-between gap-3 text-[12.5px]">
          <div className="flex items-center gap-2 text-[#515154] min-w-0 flex-1">
            <Sparkles className="w-4 h-4 text-[#0071e3] shrink-0" />
            <span className="truncate">
              检测到本机已有 Antigravity 账号与配置
              {antigravityDiscoverySummary ? ` · ${antigravityDiscoverySummary}` : ""}
            </span>
          </div>
          <button
            onClick={onGoToAntigravity}
            className="btn-press inline-flex items-center gap-1 px-3 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium shrink-0"
          >
            去接管 <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* ==================== MODE A: CALM 4-STEP WIZARD ==================== */}
      {mode === "wizard" ? (
        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
          {/* STEP 1 */}
          <div className="px-4 py-3.5 space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <span
                  className={`w-6 h-6 rounded-full flex items-center justify-center text-[12px] font-semibold shrink-0 ${
                    step1Done ? "bg-emerald-500 text-white" : "bg-[#0071e3] text-white"
                  }`}
                >
                  {step1Done ? "✓" : "1"}
                </span>
                <span className="text-[14px] font-medium text-[#1d1d1f]">
                  连接专属代理节点
                </span>
              </div>
              {step1Done && (
                <span className="text-[12px] text-emerald-700 font-medium">已连通</span>
              )}
            </div>

            {!step1Done && (
              <div className="pl-9 space-y-2.5">
                {!preflight?.singboxReady ? (
                  <button
                    onClick={() => handleAction("install_singbox")}
                    disabled={busyId !== null}
                    className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#0071e3] text-white text-[12.5px] font-medium"
                  >
                    {busyId === "install_singbox" ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Download className="w-3.5 h-3.5" />
                    )}
                    下载内置代理内核
                  </button>
                ) : hasBoundNode && !engine?.running ? (
                  <div className="flex items-center justify-between gap-3 text-[12.5px] text-[#6e6e73]">
                    <span>已有 {state?.nodes.length} 个节点，前往「Claude 配置」或「Antigravity 配置」启动代理引擎即可。</span>
                    <button
                      onClick={onGoToAccounts}
                      className="btn-press inline-flex items-center gap-1 px-3 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium shrink-0"
                    >
                      去启动 <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ) : (
                  <div className="space-y-2">
                    <textarea
                      value={quickLink}
                      onChange={(e) => setQuickLink(e.target.value)}
                      rows={2}
                      placeholder='粘贴 vless://、vmess://、http://、socks5:// 或 curl --proxy "http://user:pass@ip:port/" ...'
                      className="w-full rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[12px] font-mono focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                    />
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => void handleQuickConnect(false)}
                        disabled={quickBusy || !quickLink.trim()}
                        className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#0071e3] text-white text-[12.5px] font-medium disabled:opacity-40"
                      >
                        {quickBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                        {quickBusy ? "连接中..." : "测试并连接"}
                      </button>
                    </div>
                    {quickError && (
                      <div className="rounded-lg px-3 py-2 bg-rose-50 text-[12px] text-rose-800 flex items-center justify-between gap-2">
                        <span>{quickError}</span>
                        {preflight?.clashDetected && (
                          <button
                            onClick={() => void handleQuickConnect(true)}
                            disabled={quickBusy}
                            className="btn-press px-2.5 py-1 rounded-md bg-rose-600 text-white text-[11.5px] font-medium shrink-0"
                          >
                            用 Clash 跳板重试
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* STEP 2: Built-in Kernel Guards (L2 pf + L3 Clash + L4 sing-box sandbox + broker) */}
          <div className="px-4 py-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => setStep2Open((v) => !v)}
                className="flex items-center gap-3 text-left"
              >
                <span
                  className={`w-6 h-6 rounded-full flex items-center justify-center text-[12px] font-semibold shrink-0 ${
                    step2Done
                      ? "bg-emerald-500 text-white"
                      : step1Done
                      ? "bg-[#0071e3] text-white"
                      : "bg-black/[0.08] text-[#86868b]"
                  }`}
                >
                  {step2Done ? "✓" : "2"}
                </span>
                <span className="text-[14px] font-medium text-[#1d1d1f]">
                  内置内核物理防护（免第三方防火墙）
                </span>
              </button>
              <button
                type="button"
                onClick={() => setStep2Open((v) => !v)}
                className="inline-flex items-center gap-1 text-[12px] font-medium text-[#6e6e73]"
              >
                {step2Done ? (
                  <span className="text-emerald-700">已生效</span>
                ) : (
                  <span>待启用</span>
                )}
                <ChevronDown
                  className={`w-3.5 h-3.5 transition-transform ${
                    !step2Done || step2Open ? "rotate-180" : ""
                  }`}
                />
              </button>
            </div>

            {(!step2Done || step2Open) && (
              <div className="pl-9 divide-y divide-black/[0.05] text-[12.5px]">
                {/* 2a. L2 pf guard */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[#424245]">L2 系统级断网护栏 (pf)</div>
                    {!pfOk && preflight?.pfGuard?.detail && (
                      <div className="text-[11.5px] text-[#86868b] mt-0.5">
                        {preflight.pfGuard.detail}
                      </div>
                    )}
                  </div>
                  {pfOk ? (
                    <span className="text-emerald-700 shrink-0">内核拦截中</span>
                  ) : (
                    <button
                      onClick={() =>
                        handleAction(
                          preflight?.pfGuard?.daemonInstalled
                            ? "repair_pf_guard"
                            : "install_pf_guard"
                        )
                      }
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium shrink-0 disabled:opacity-50"
                    >
                      {busyId === "install_pf_guard" || busyId === "repair_pf_guard"
                        ? "授权中..."
                        : preflight?.pfGuard?.daemonInstalled
                        ? "一键修复护栏"
                        : "一键安装（输一次密码）"}
                    </button>
                  )}
                </div>

                {/* 2b. L3 Clash guard */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[#424245]">L3 Clash Claude 拦截规则</div>
                    {(!clashOk || preflight?.clashGuard?.otherClashClient) &&
                      preflight?.clashGuard?.detail && (
                        <div
                          className={`text-[11.5px] mt-0.5 ${
                            !clashOk ? "text-rose-700" : "text-amber-700"
                          }`}
                        >
                          {preflight.clashGuard.detail}
                        </div>
                      )}
                  </div>
                  {!clashVergeDetected ? (
                    <span
                      className={`shrink-0 ${
                        preflight?.clashGuard?.otherClashClient
                          ? "text-amber-700"
                          : "text-emerald-700"
                      }`}
                    >
                      {preflight?.clashGuard?.otherClashClient ? "需手动配置" : "无需配置"}
                    </span>
                  ) : clashOk ? (
                    <span className="text-emerald-700 shrink-0">已生效（规则模式）</span>
                  ) : (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        onClick={() => handleAction("apply_clash_guard")}
                        disabled={busyId !== null}
                        className="btn-press px-2 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#424245] text-[12px] font-medium disabled:opacity-50"
                      >
                        {busyId === "apply_clash_guard" ? "写入中..." : "仅写入"}
                      </button>
                      <button
                        onClick={() => handleAction("apply_and_restart_clash_guard")}
                        disabled={busyId !== null}
                        className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-50"
                      >
                        {busyId === "apply_and_restart_clash_guard"
                          ? "重启 Clash 中..."
                          : preflight?.clashGuard?.injected
                          ? "一键重启 Clash 生效"
                          : "一键写入并重启 Clash"}
                      </button>
                    </div>
                  )}
                </div>

                {/* 2c. L4 sing-box sandbox */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[#424245]">L4 sing-box 内核网络沙箱 (sandbox-exec)</div>
                    {!sbSandboxOk && preflight?.singboxSandboxDetail && (
                      <div className="text-[11.5px] text-[#86868b] mt-0.5">
                        {preflight.singboxSandboxDetail}
                      </div>
                    )}
                  </div>
                  {sbSandboxOk ? (
                    <span className="text-emerald-700 shrink-0">已生效</span>
                  ) : engine?.running ? (
                    <button
                      onClick={() => handleAction("reload_singbox_sandbox")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium shrink-0 disabled:opacity-50"
                    >
                      {busyId === "reload_singbox_sandbox" ? "重载中..." : "重载并启用沙箱"}
                    </button>
                  ) : (
                    <span className="text-[#86868b] shrink-0">启动引擎后自动启用</span>
                  )}
                </div>

                {/* 2d. Browser broker */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">沙箱外浏览器中转 (LaunchAgent)</span>
                  {preflight?.browserBrokerLoaded ? (
                    <span className="text-emerald-700 shrink-0">已加载</span>
                  ) : !brokerEnabledInSettings ? (
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[#86868b]">已在设置中关闭</span>
                      <button
                        onClick={() => handleAction("ensure_browser_broker")}
                        disabled={busyId !== null}
                        className="btn-press px-2 py-0.5 rounded-md bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] text-[#515154] disabled:opacity-50"
                      >
                        重新开启
                      </button>
                    </div>
                  ) : (
                    <button
                      onClick={() => handleAction("ensure_browser_broker")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium shrink-0 disabled:opacity-50"
                    >
                      {busyId === "ensure_browser_broker" ? "注册中..." : "一键注册中转"}
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* STEP 3 */}
          <div className="px-4 py-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => setStep3Open((v) => !v)}
                className="flex items-center gap-3 text-left"
              >
                <span
                  className={`w-6 h-6 rounded-full flex items-center justify-center text-[12px] font-semibold shrink-0 ${
                    step3Done
                      ? "bg-emerald-500 text-white"
                      : step2Done
                      ? "bg-[#0071e3] text-white"
                      : "bg-black/[0.08] text-[#86868b]"
                  }`}
                >
                  {step3Done ? "✓" : "3"}
                </span>
                <span className="text-[14px] font-medium text-[#1d1d1f]">
                  CLI、隔离浏览器、L1 沙箱垫片与后台常驻
                </span>
              </button>
              <button
                type="button"
                onClick={() => setStep3Open((v) => !v)}
                className="inline-flex items-center gap-1 text-[12px] font-medium text-[#6e6e73]"
              >
                {step3Done ? (
                  <span className="text-emerald-700">全部就位</span>
                ) : (
                  <span>待完成</span>
                )}
                <ChevronDown
                  className={`w-3.5 h-3.5 transition-transform ${
                    !step3Done || step3Open ? "rotate-180" : ""
                  }`}
                />
              </button>
            </div>

            {(!step3Done || step3Open) && (
              <div className="pl-9 divide-y divide-black/[0.05] text-[12.5px]">
                {/* 3a. Claude CLI */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[#424245]">Claude Code CLI</div>
                    {busyId === "install_claude_cli" && (
                      <div className="text-[11.5px] text-[#86868b] mt-0.5">
                        正在经住宅节点后台下载安装（约 340 MB），请稍候...
                      </div>
                    )}
                  </div>
                  {preflight?.claudeCliInstalled ? (
                    <span className="text-emerald-700 shrink-0">
                      已安装{preflight.claudeCliVersion ? ` v${preflight.claudeCliVersion}` : ""}
                    </span>
                  ) : (
                    <button
                      onClick={() => handleAction("install_claude_cli")}
                      disabled={busyId !== null}
                      className="btn-press shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-60"
                    >
                      {busyId === "install_claude_cli" && (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      )}
                      {busyId === "install_claude_cli" ? "安装中..." : "安全安装"}
                    </button>
                  )}
                </div>

                {/* 3b. PATH */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">终端 PATH 配置</span>
                  {preflight?.shellPathReady ? (
                    <span className="text-emerald-700">已就绪</span>
                  ) : (
                    <button
                      onClick={() => handleAction("fix_shell_path")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium"
                    >
                      一键配置
                    </button>
                  )}
                </div>

                {/* 3c. Browser */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">隔离登录浏览器</span>
                  {preflight?.hasChromiumBrowser ? (
                    <span className="text-emerald-700">
                      {preflight.detectedBrowsers.join("、")}
                    </span>
                  ) : preflight?.hasAdspower ? (
                    <span className="text-emerald-700">AdsPower</span>
                  ) : (
                    <button
                      onClick={() => handleAction("install_chrome")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium"
                    >
                      {busyId === "install_chrome" ? "安装中..." : "安装 Chrome"}
                    </button>
                  )}
                </div>

                {/* 3d. Shell proxy pollution */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">Shell 代理冲突</span>
                  {(preflight?.unguardedShellCount ?? 0) === 0 ? (
                    <span className="text-emerald-700">干净</span>
                  ) : (
                    <button
                      onClick={() => handleAction("isolate_shell_proxies")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-rose-600 text-white text-[12px] font-medium"
                    >
                      一键隔离 ({preflight?.unguardedShellCount})
                    </button>
                  )}
                </div>

                {/* 3f. Shim */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">全局防泄露垫片</span>
                  {preflight?.shimInstalled ? (
                    <span className="text-emerald-700">已接管</span>
                  ) : (
                    <button
                      onClick={() => handleAction("install_shim")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium"
                    >
                      一键启用
                    </button>
                  )}
                </div>

                {/* 3g. Boot autostart & background persistence */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">sing-box 开机自启与后台常驻</span>
                  {!singboxAutostartInSettings && !engine?.autostartLoaded ? (
                    <div className="flex items-center gap-2">
                      <span className="text-[#86868b]">已在设置中关闭</span>
                      <button
                        onClick={() => handleAction("enable_autostart")}
                        disabled={busyId !== null}
                        className="btn-press px-2 py-0.5 rounded-md bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] text-[#515154]"
                      >
                        重新开启
                      </button>
                    </div>
                  ) : engine?.autostartDisabledBySystem ? (
                    <button
                      onClick={() => handleAction("open_login_items_settings")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-amber-600 text-white text-[12px] font-medium"
                    >
                      去系统设置允许
                    </button>
                  ) : engine?.autostartInstalled && engine?.autostartLoaded ? (
                    <div className="flex items-center gap-2">
                      <span className="text-emerald-700">已托管（退出软件不断网）</span>
                      <button
                        onClick={() => handleAction("open_login_items_settings")}
                        disabled={busyId !== null}
                        className="btn-press px-2 py-0.5 rounded-md bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] text-[#515154]"
                      >
                        查看权限
                      </button>
                    </div>
                  ) : (
                    <button
                      onClick={() => handleAction("enable_autostart")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-40"
                    >
                      {busyId === "enable_autostart" ? "开启中..." : "一键开启开机自启"}
                    </button>
                  )}
                </div>

                {/* 3h. System notification permission & interactive test */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">系统通知弹窗（Clash 异常一键换节点）</span>
                  <div className="flex items-center gap-2 shrink-0">
                    {notifNotApp ? (
                      <span className="text-[#86868b]">打包后生效</span>
                    ) : preflight?.notificationGranted ? (
                      <span className="text-emerald-700">已允许</span>
                    ) : (
                      <button
                        onClick={() =>
                          handleAction(
                            preflight?.notificationPermission === "denied"
                              ? "open_notification_settings"
                              : "request_notification_permission"
                          )
                        }
                        disabled={busyId !== null}
                        className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-40"
                      >
                        {busyId === "request_notification_permission" ||
                        busyId === "open_notification_settings"
                          ? "处理中..."
                          : "开启权限"}
                      </button>
                    )}
                    {!notifNotApp && (
                      <button
                        onClick={() => handleAction("send_test_notification")}
                        disabled={busyId !== null}
                        className="btn-press px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#424245] text-[12px] font-medium disabled:opacity-40"
                      >
                        {busyId === "send_test_notification" ? "发送中..." : "测试弹窗"}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* STEP 4 */}
          <div className="px-4 py-3.5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span
                className={`w-6 h-6 rounded-full flex items-center justify-center text-[12px] font-semibold shrink-0 ${
                  step1Done && step2Done && step3Done
                    ? "bg-emerald-500 text-white"
                    : "bg-black/[0.08] text-[#86868b]"
                }`}
              >
                4
              </span>
              <span className="text-[14px] font-medium text-[#1d1d1f]">
                前往「Claude 配置」/「Antigravity 配置」绑定并开始使用
              </span>
            </div>
            <button
              onClick={onGoToAccounts}
              className="btn-press inline-flex items-center gap-1 px-3.5 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium shrink-0"
            >
              进入账号台 <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      ) : (
        /* ==================== MODE B: FULL CHECKLIST ==================== */
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-3 px-1 text-[12px] text-[#6e6e73]">
            <span>下载加速代理（仅用于下载 sing-box / Chrome，绝不用于 claude.ai）</span>
            <input
              value={effectiveProxy}
              onChange={(e) => {
                setProxyTouched(true);
                setDownloadProxy(e.target.value);
              }}
              placeholder="留空自动"
              className="w-52 rounded-lg border border-black/[0.1] bg-white px-2.5 py-1 text-[12px] font-mono text-[#1d1d1f] focus:outline-none"
            />
          </div>

          <div className="mac-card rounded-2xl divide-y divide-black/[0.06] overflow-hidden">
            {preflight?.items.map((item) => {
              const isOk = item.status === "ok";
              const isWarn = item.status === "warning";
              return (
                <div
                  key={item.id}
                  className="px-4 py-3 flex items-center justify-between gap-4"
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <div className="mt-0.5 shrink-0">
                      {isOk ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                      ) : isWarn ? (
                        <AlertTriangle className="w-4 h-4 text-amber-500" />
                      ) : (
                        <XCircle className="w-4 h-4 text-rose-500" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="text-[13.5px] font-medium text-[#1d1d1f]">
                        {item.title}
                      </div>
                      <p className="text-[12px] text-[#86868b] mt-0.5 break-all selectable">
                        {item.detail}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {item.secondaryActionId && item.secondaryActionLabel && (
                      <button
                        onClick={() => handleAction(item.secondaryActionId!)}
                        disabled={busyId !== null}
                        className="btn-press px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245]"
                      >
                        {item.secondaryActionLabel}
                      </button>
                    )}
                    {item.actionId && item.actionLabel && (
                      <button
                        onClick={() => handleAction(item.actionId!)}
                        disabled={busyId !== null}
                        className={`btn-press px-3 py-1 rounded-lg text-[12px] font-medium disabled:opacity-50 ${
                          item.status === "missing"
                            ? "bg-[#0071e3] text-white"
                            : "bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f]"
                        }`}
                      >
                        {busyId === item.actionId ? "处理中..." : item.actionLabel}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Collapsible Built-in 4-Layer Kernel Protection Guide */}
      <details className="rounded-xl px-4 py-2.5 bg-black/[0.025] text-[12px] text-[#6e6e73]">
        <summary className="cursor-pointer font-medium text-[#424245] select-none">
          内置四层内核物理防泄露架构（免装 LuLu）
        </summary>
        <ol className="mt-2 space-y-1 list-decimal list-inside leading-relaxed">
          <li>
            <strong>L1 进程树内核沙箱 (sandbox-exec)</strong>：经垫片启动的 Claude 及全部 MCP / Bash 子进程只能连接当前账号专属本地端口，内核直接拒绝一切直连、DNS 与 Clash 本地端口。
          </li>
          <li>
            <strong>L2 系统级断网护栏 (pf)</strong>：root 守护进程常驻拦截本机所有进程直连 Anthropic 官方 IP 段，即使绕过垫片也无法直连。
          </li>
          <li>
            <strong>L3 Clash 拦截规则</strong>：在 Clash Verge 置顶 REJECT 全部 Claude / Anthropic 域名，启动前自动校验是否处于「规则模式」，防止误切全局模式泄露。
          </li>
          <li>
            <strong>L4 sing-box 内核网络沙箱 (sandbox-exec)</strong>：代理引擎自身同样运行在内核网络沙箱内，全跳板模式下零公网直连与零本机 DNS，仅放行已配置端口。
          </li>
        </ol>
      </details>
    </div>
  );
});
