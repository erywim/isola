import React, { useEffect, useState } from "react";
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
  onRunAction: (actionId: string, downloadProxy?: string) => Promise<ActionFeedback>;
  onImportLegacy: () => Promise<void>;
  onQuickSetupNode: (
    rawLink: string,
    enableClashDetour?: boolean,
    clashPort?: number | null
  ) => Promise<ActionFeedback>;
  onGoToAccounts: () => void;
}

export const PreflightView: React.FC<Props> = ({
  state,
  engine,
  preflight,
  onRefresh,
  onRunAction,
  onImportLegacy,
  onQuickSetupNode,
  onGoToAccounts,
}) => {
  const [mode, setMode] = useState<"wizard" | "detail">("wizard");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [downloadProxy, setDownloadProxy] = useState("");
  const [proxyTouched, setProxyTouched] = useState(false);
  const [step3Open, setStep3Open] = useState(false);

  const [quickLink, setQuickLink] = useState("");
  const [quickError, setQuickError] = useState<string | null>(null);
  const [quickBusy, setQuickBusy] = useState(false);

  const effectiveProxy = proxyTouched
    ? downloadProxy
    : preflight?.detectedLocalProxy ?? "";

  useEffect(() => {
    if (!preflight) return;
    const waiting =
      (preflight.luluInstalled && !preflight.luluExtensionActive) ||
      preflight.firewall?.luluDisabled === true ||
      !preflight.claudeCliInstalled ||
      engine?.autostartDisabledBySystem === true ||
      (preflight.luluExtensionActive &&
        !preflight.luluRulesActive &&
        preflight.luluRulesGenerated);
    if (!waiting) return;
    const timer = setInterval(() => {
      void onRefresh();
    }, 2500);
    return () => clearInterval(timer);
  }, [preflight, engine?.autostartDisabledBySystem, onRefresh]);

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
  const step2Done = Boolean(
    preflight?.luluInstalled &&
      preflight?.luluExtensionActive &&
      preflight?.firewall?.luluDisabled !== true
  );
  const step3Done = Boolean(
    preflight?.claudeCliInstalled &&
      preflight?.shellPathReady &&
      preflight?.luluRulesActive &&
      (preflight?.unguardedShellCount ?? 0) === 0 &&
      preflight?.shimInstalled
  );
  const fw = preflight?.firewall;
  const passiveModeDanger = Boolean(
    fw?.luluPassiveMode === true && fw?.luluRulesReadable && !fw?.claudePublicBlocked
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
                className="h-full bg-[#0071e3] rounded-full transition-all duration-300"
                style={{ width: `${pct}%` }}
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
                    <span>已有 {state?.nodes.length} 个节点，前往「账号与 IP」启动代理引擎即可。</span>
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

          {/* STEP 2 */}
          <div className="px-4 py-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-3">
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
                  系统防火墙（LuLu）
                </span>
              </div>
              {step2Done && (
                <span className="text-[12px] text-emerald-700 font-medium">
                  {fw?.extensionKind === "little_snitch" && !fw?.luluAppInstalled
                    ? "Little Snitch 已生效"
                    : "已生效"}
                </span>
              )}
            </div>

            {passiveModeDanger && (
              <div className="ml-9 rounded-lg px-3 py-2 bg-rose-50 text-[12px] text-rose-800">
                LuLu 处于被动模式但尚未导入 claude 阻断规则，请先完成第 3 步规则导入。
              </div>
            )}

            {!step2Done && (
              <div className="pl-9 flex flex-wrap items-center gap-2.5">
                {fw?.luluDisabled === true ? (
                  <button
                    onClick={() => handleAction("open_lulu_activation")}
                    disabled={busyId !== null}
                    className="btn-press px-3.5 py-1.5 rounded-lg bg-rose-600 text-white text-[12.5px] font-medium"
                  >
                    LuLu 已暂停，点击重新启用
                  </button>
                ) : !preflight?.luluInstalled ? (
                  <button
                    onClick={() => handleAction("install_lulu")}
                    disabled={busyId !== null}
                    className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#0071e3] text-white text-[12.5px] font-medium disabled:opacity-50"
                  >
                    {busyId === "install_lulu" ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Download className="w-3.5 h-3.5" />
                    )}
                    {busyId === "install_lulu" ? "安装中..." : "一键安装 LuLu"}
                  </button>
                ) : (
                  <>
                    <button
                      onClick={() => handleAction("open_lulu_activation")}
                      disabled={busyId !== null}
                      className="btn-press px-3.5 py-1.5 rounded-lg bg-[#0071e3] text-white text-[12.5px] font-medium"
                    >
                      去系统设置开启扩展
                    </button>
                    <span className="inline-flex items-center gap-1 text-[12px] text-amber-700">
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      等待授权...
                    </span>
                  </>
                )}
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
                  CLI、隔离浏览器、LuLu 规则与垫片接管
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
                  <span className="text-[#424245]">Claude Code CLI</span>
                  {preflight?.claudeCliInstalled ? (
                    <span className="text-emerald-700">
                      已安装{preflight.claudeCliVersion ? ` v${preflight.claudeCliVersion}` : ""}
                    </span>
                  ) : (
                    <button
                      onClick={() => handleAction("install_claude_cli")}
                      disabled={busyId !== null}
                      className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium"
                    >
                      安全安装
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

                {/* 3d. LuLu rules */}
                <div className="py-2 flex items-center justify-between gap-3">
                  <span className="text-[#424245]">LuLu 防漏规则</span>
                  <div className="flex items-center gap-2">
                    {preflight?.luluRulesActive && (
                      <span className="text-emerald-700">
                        {preflight.luluRulesHardened ? "已强化生效" : "已生效"}
                      </span>
                    )}
                    {preflight?.luluRulesGenerated && !preflight?.luluRulesActive && (
                      <button
                        onClick={() => handleAction("copy_lulu_rules_path")}
                        disabled={busyId !== null}
                        className="btn-press px-2.5 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium"
                      >
                        复制规则路径
                      </button>
                    )}
                    <button
                      onClick={() => handleAction("generate_and_reveal_lulu_rules")}
                      disabled={busyId !== null || !preflight?.claudeCliInstalled}
                      className={`btn-press px-2.5 py-1 rounded-lg text-[12px] font-medium disabled:opacity-40 ${
                        !preflight?.luluRulesActive && !preflight?.luluRulesGenerated
                          ? "bg-[#0071e3] text-white"
                          : "bg-black/[0.05] text-[#424245]"
                      }`}
                    >
                      {preflight?.luluRulesActive ? "更新规则" : "生成规则"}
                    </button>
                  </div>
                </div>

                {/* 3e. Shell proxy pollution */}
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
                  {engine?.autostartDisabledBySystem ? (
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
                前往「账号与 IP」绑定并开始使用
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
            <span>下载加速代理（仅用于下载 LuLu / Chrome，绝不用于 claude.ai）</span>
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

      {/* Collapsible LuLu Manual Authorization Guide */}
      <details className="rounded-xl px-4 py-2.5 bg-black/[0.025] text-[12px] text-[#6e6e73]">
        <summary className="cursor-pointer font-medium text-[#424245] select-none">
          LuLu 防火墙手动授权说明
        </summary>
        <ol className="mt-2 space-y-1 list-decimal list-inside leading-relaxed">
          <li>
            启用扩展：<strong>系统设置 → 通用 → 登录项与扩展 → 端点安全扩展</strong> 开启 LuLu。
          </li>
          <li>
            导入规则：顶部菜单栏 <strong>LuLu → Rules → Import</strong>，按{" "}
            <kbd className="px-1 py-0.5 rounded bg-black/[0.06] text-[11px]">⌘⇧G</kbd> 粘贴规则路径。
          </li>
          <li>
            确认 <code className="font-mono">claude</code> 的 <code className="font-mono">*:* Block</code> 规则生效后，再考虑开启被动模式。
          </li>
        </ol>
      </details>
    </div>
  );
};
