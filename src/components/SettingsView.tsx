import React, { useState } from "react";
import {
  AlertTriangle,
  ExternalLink,
  Globe,
  Loader2,
  LogOut,
  Power,
  RefreshCw,
  Shield,
  ShieldOff,
  Square,
} from "lucide-react";
import type {
  ActionFeedback,
  AppState,
  EngineStatus,
  PreflightReport,
} from "../types";

interface Props {
  state: AppState | null;
  engine: EngineStatus | null;
  preflight: PreflightReport | null;
  onUpdatePersistence: (input: {
    keepAppInBackground?: boolean;
    singboxAutostart?: boolean;
    browserBrokerEnabled?: boolean;
  }) => Promise<ActionFeedback>;
  onRunPreflightAction: (actionId: string) => Promise<ActionFeedback>;
  onOpenLoginItems: () => Promise<void>;
  onStopEngine: () => Promise<void>;
  onStartOrReloadEngine: () => Promise<void>;
  onQuitApp: () => Promise<void>;
  onRefresh: () => Promise<void>;
}

const ToggleSwitch: React.FC<{
  checked: boolean;
  disabled?: boolean;
  loading?: boolean;
  ariaLabel: string;
  onChange: (next: boolean) => void;
}> = ({ checked, disabled, loading, ariaLabel, onChange }) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={ariaLabel}
    disabled={disabled || loading}
    onClick={() => onChange(!checked)}
    className={`relative inline-flex h-[24px] w-[42px] shrink-0 items-center rounded-full transition-colors duration-200 focus:outline-none focus:ring-2 focus:ring-[#0071e3]/35 disabled:opacity-50 ${
      checked ? "bg-[#0071e3]" : "bg-black/[0.16]"
    }`}
  >
    <span
      className={`inline-flex h-[20px] w-[20px] items-center justify-center rounded-full bg-white shadow-[0_1px_3px_rgba(0,0,0,0.22)] transition-transform duration-200 ${
        checked ? "translate-x-[20px]" : "translate-x-[2px]"
      }`}
    >
      {loading && <Loader2 className="w-2.5 h-2.5 animate-spin text-[#0071e3]" />}
    </span>
  </button>
);

export const SettingsView: React.FC<Props> = React.memo(({
  state,
  engine,
  preflight,
  onUpdatePersistence,
  onRunPreflightAction,
  onOpenLoginItems,
  onStopEngine,
  onStartOrReloadEngine,
  onQuitApp,
  onRefresh,
}) => {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const keepApp = state?.persistence?.keepAppInBackground ?? true;
  const singboxAuto = state?.persistence?.singboxAutostart ?? true;
  const brokerEnabled = state?.persistence?.browserBrokerEnabled ?? true;

  const allOn = keepApp && singboxAuto && brokerEnabled;
  const anyOn = keepApp || singboxAuto || brokerEnabled;
  const isPartial = anyOn && !allOn;

  const pfGuard = preflight?.pfGuard;
  const pfInstalled = Boolean(pfGuard?.daemonInstalled || pfGuard?.active);

  const runBusy = async (key: string, fn: () => Promise<unknown>) => {
    setBusyKey(key);
    try {
      await fn();
    } finally {
      setBusyKey(null);
    }
  };

  const handleMasterToggle = (next: boolean) =>
    void runBusy("master", () =>
      onUpdatePersistence({
        keepAppInBackground: next,
        singboxAutostart: next,
        browserBrokerEnabled: next,
      })
    );

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Master Background Persistence Card */}
      <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
        <div className="px-5 py-4 flex items-start justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="text-[15px] font-semibold tracking-[-0.015em] text-[#1d1d1f]">
                后台常驻与自启保护
              </span>
              {allOn ? (
                <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/12 text-emerald-700">
                  默认开启 · 全面常驻
                </span>
              ) : isPartial ? (
                <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-amber-500/12 text-amber-700">
                  部分开启
                </span>
              ) : (
                <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-black/[0.06] text-[#515154]">
                  已关闭 · 退出后无常驻
                </span>
              )}
            </div>
            <p className="text-[12.5px] leading-relaxed text-[#6e6e73]">
              {anyOn
                ? "默认开启，保持 Isola 在菜单栏后台运行（看门狗、30 秒健康巡检与流量统计），并由 macOS LaunchAgent 托管 sing-box 与浏览器中转。若不希望在电脑上保留常驻后台，可一键关闭。"
                : "已关闭所有应用级后台常驻与开机自启：已卸载 sing-box 与浏览器中转 LaunchAgent；关闭窗口、按 Cmd+Q 或点击托盘退出将彻底退出 Isola 并自动停止 sing-box。"}
            </p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0 pt-0.5">
            {isPartial && (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() => handleMasterToggle(true)}
                className="btn-press px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[12px] font-medium text-[#1d1d1f] disabled:opacity-50"
              >
                恢复默认全开
              </button>
            )}
            <button
              type="button"
              onClick={handleRefresh}
              disabled={refreshing || busyKey !== null}
              className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73]"
              title="刷新常驻状态"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
            <ToggleSwitch
              checked={anyOn}
              loading={busyKey === "master"}
              disabled={busyKey !== null}
              ariaLabel="后台常驻与自启保护总开关"
              onChange={handleMasterToggle}
            />
          </div>
        </div>

        {/* Live runtime summary & immediate stop/quit actions */}
        <div className="px-5 py-3 bg-[#fbfbfd] flex flex-wrap items-center justify-between gap-3 text-[12px]">
          <div className="flex items-center gap-2 text-[#515154]">
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                engine?.running ? "bg-emerald-500" : "bg-slate-300"
              }`}
            />
            <span>
              当前代理内核 sing-box：
              {engine?.running
                ? `运行中${engine.pid ? ` (PID ${engine.pid})` : ""} · ${
                    engine.autostartLoaded ? "LaunchAgent 托管" : "随应用运行"
                  }`
                : "已停止"}
            </span>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {engine?.running ? (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() => void runBusy("stop_engine", onStopEngine)}
                className="btn-press inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-rose-50 text-[#424245] hover:text-rose-700 text-[12px] font-medium disabled:opacity-50"
              >
                {busyKey === "stop_engine" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Square className="w-3 h-3" />
                )}
                立即停止 sing-box
              </button>
            ) : (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() => void runBusy("start_engine", onStartOrReloadEngine)}
                className="btn-press inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#424245] text-[12px] font-medium disabled:opacity-50"
              >
                {busyKey === "start_engine" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Power className="w-3 h-3" />
                )}
                启动 sing-box
              </button>
            )}

            {!keepApp && (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() => void runBusy("quit", onQuitApp)}
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium disabled:opacity-50"
                title={
                  singboxAuto
                    ? "退出 Isola 界面（sing-box 仍保持自启常驻）"
                    : "彻底退出 Isola 并同步停止 sing-box 后台进程"
                }
              >
                <LogOut className="w-3.5 h-3.5" />
                {singboxAuto ? "退出 Isola 界面" : "彻底退出并停止引擎"}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Granular Sub-Toggles Card */}
      <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
        <div className="px-5 py-3 bg-[#fbfbfd]">
          <div className="text-[12.5px] font-semibold text-[#1d1d1f]">
            后台常驻分项控制
          </div>
          <div className="text-[11.5px] text-[#86868b] mt-0.5">
            可按需单独关闭某一项；默认全部开启以提供完整防泄露保护
          </div>
        </div>

        {/* Sub-item 1: Keep App in Background */}
        <div className="px-5 py-4 flex items-start justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[13.5px] font-medium text-[#1d1d1f]">
                应用常驻菜单栏（防误退出保护）
              </span>
              <span
                className={`px-1.5 py-0.5 rounded text-[10.5px] font-medium ${
                  keepApp
                    ? "bg-emerald-500/10 text-emerald-700"
                    : "bg-black/[0.05] text-[#6e6e73]"
                }`}
              >
                {keepApp ? "关闭 / Cmd+Q 时隐藏至托盘" : "关闭 / Cmd+Q 时直接退出"}
              </span>
            </div>
            <p className="text-[12px] leading-relaxed text-[#6e6e73]">
              开启时，点击窗口红叉（×）、按 Cmd+Q 或托盘菜单仅隐藏界面，后台继续运行 5 秒看门狗、30 秒代理健康巡检与流量统计；关闭后将允许随时彻底退出 Isola。
            </p>
          </div>
          <div className="pt-0.5 shrink-0">
            <ToggleSwitch
              checked={keepApp}
              loading={busyKey === "keep_app"}
              disabled={busyKey !== null}
              ariaLabel="应用常驻菜单栏开关"
              onChange={(next) =>
                void runBusy("keep_app", () =>
                  onUpdatePersistence({ keepAppInBackground: next })
                )
              }
            />
          </div>
        </div>

        {/* Sub-item 2: sing-box Autostart LaunchAgent */}
        <div className="px-5 py-4 flex items-start justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[13.5px] font-medium text-[#1d1d1f]">
                sing-box 开机自启与退出后后台运行
              </span>
              <span
                className={`px-1.5 py-0.5 rounded text-[10.5px] font-medium ${
                  engine?.autostartDisabledBySystem
                    ? "bg-amber-500/12 text-amber-700"
                    : engine?.autostartInstalled && engine?.autostartLoaded
                    ? "bg-emerald-500/10 text-emerald-700"
                    : "bg-black/[0.05] text-[#6e6e73]"
                }`}
              >
                {engine?.autostartDisabledBySystem
                  ? "系统登录项中已禁用"
                  : engine?.autostartInstalled && engine?.autostartLoaded
                  ? "LaunchAgent 已加载"
                  : engine?.autostartInstalled
                  ? "LaunchAgent 已写入未运行"
                  : "已卸载（随应用启停）"}
              </span>
            </div>
            <p className="text-[12px] leading-relaxed text-[#6e6e73]">
              开启时，通过用户级 LaunchAgent（<code className="font-mono text-[11px] text-[#424245]">RunAtLoad + KeepAlive</code>）开机自动拉起 sing-box，退出 Isola 后代理不中断；关闭后将卸载自启项、取消启动时的自启强制检查，并在退出 Isola 时自动停止 sing-box。
            </p>
            {(engine?.autostartInstalled || engine?.autostartDisabledBySystem) && (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() => void runBusy("login_items", onOpenLoginItems)}
                className="btn-press inline-flex items-center gap-1 text-[11.5px] font-medium text-[#0071e3] hover:underline"
              >
                <ExternalLink className="w-3 h-3" />
                打开 macOS「登录项与扩展」查看
              </button>
            )}
          </div>
          <div className="pt-0.5 shrink-0">
            <ToggleSwitch
              checked={singboxAuto}
              loading={busyKey === "singbox_auto"}
              disabled={busyKey !== null}
              ariaLabel="sing-box 开机自启与退出后后台运行开关"
              onChange={(next) =>
                void runBusy("singbox_auto", () =>
                  onUpdatePersistence({ singboxAutostart: next })
                )
              }
            />
          </div>
        </div>

        {/* Sub-item 3: Browser Broker LaunchAgent */}
        <div className="px-5 py-4 flex items-start justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[13.5px] font-medium text-[#1d1d1f]">
                沙箱外浏览器中转后台服务（LaunchAgent）
              </span>
              <span
                className={`px-1.5 py-0.5 rounded text-[10.5px] font-medium ${
                  preflight?.browserBrokerLoaded
                    ? "bg-emerald-500/10 text-emerald-700"
                    : "bg-black/[0.05] text-[#6e6e73]"
                }`}
              >
                {preflight?.browserBrokerLoaded ? "LaunchAgent 已加载" : "已卸载"}
              </span>
            </div>
            <p className="text-[12px] leading-relaxed text-[#6e6e73]">
              开启时，注册 <code className="font-mono text-[11px] text-[#424245]">WatchPaths</code> LaunchAgent 监听沙箱内 Claude 的 <code className="font-mono text-[11px] text-[#424245]">/login</code> 队列，在沙箱外自动唤起对应隔离浏览器；关闭后将卸载该 LaunchAgent，不再自动重建。
            </p>
          </div>
          <div className="pt-0.5 shrink-0">
            <ToggleSwitch
              checked={brokerEnabled}
              loading={busyKey === "broker"}
              disabled={busyKey !== null}
              ariaLabel="沙箱外浏览器中转后台服务开关"
              onChange={(next) =>
                void runBusy("broker", () =>
                  onUpdatePersistence({ browserBrokerEnabled: next })
                )
              }
            />
          </div>
        </div>
      </div>

      {/* Separate Root-Privileged System Guard Card (pf LaunchDaemon) */}
      <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
        <div className="px-5 py-3 bg-[#fbfbfd] flex items-center justify-between gap-2">
          <div>
            <div className="text-[12.5px] font-semibold text-[#1d1d1f]">
              系统级常驻守护（独立管理 · 需管理员密码）
            </div>
            <div className="text-[11.5px] text-[#86868b] mt-0.5">
              位于系统目录的 root LaunchDaemon 不会随上方总开关静默卸载，需在此单独确认操作
            </div>
          </div>
        </div>

        <div className="px-5 py-4 flex items-start justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <Shield className="w-4 h-4 text-[#0071e3] shrink-0" />
              <span className="text-[13.5px] font-medium text-[#1d1d1f]">
                系统级 L2 pf 断网护栏（LaunchDaemon）
              </span>
              <span
                className={`px-1.5 py-0.5 rounded text-[10.5px] font-medium ${
                  pfGuard?.active
                    ? "bg-emerald-500/10 text-emerald-700"
                    : pfGuard?.daemonInstalled
                    ? "bg-amber-500/12 text-amber-700"
                    : "bg-black/[0.05] text-[#6e6e73]"
                }`}
              >
                {pfGuard?.active
                  ? "内核拦截生效中"
                  : pfGuard?.daemonInstalled
                  ? "已安装 · 未生效"
                  : "未安装"}
              </span>
            </div>
            <p className="text-[12px] leading-relaxed text-[#6e6e73]">
              通过 <code className="font-mono text-[11px] text-[#424245]">/Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist</code> 每 60 秒复核 pf 锚点，物理阻断本机任意进程直连 Anthropic 官方 IP 段。卸载时仅清空本软件自身锚点，不会改动系统其他防火墙规则。
            </p>
            {pfGuard?.detail && (
              <div className="text-[11.5px] text-[#86868b] flex items-center gap-1.5">
                <Globe className="w-3 h-3 shrink-0" />
                <span>{pfGuard.detail}</span>
              </div>
            )}
            {pfInstalled && (
              <div className="rounded-lg px-3 py-2 bg-amber-50/80 border border-amber-200/70 text-[11.5px] text-amber-900 flex items-start gap-2 mt-1">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                <span>
                  卸载后将彻底移除开机系统守护与 pf 锚点；注意：为防直连封号，Isola 垫片在护栏卸载期间会拒绝启动受保护的 Claude 会话，重新安装即可恢复。
                </span>
              </div>
            )}
          </div>

          <div className="shrink-0 pt-0.5">
            {pfInstalled ? (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() =>
                  void runBusy("pf_guard", () =>
                    onRunPreflightAction("uninstall_pf_guard")
                  )
                }
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200/80 text-[12px] font-medium disabled:opacity-50"
              >
                {busyKey === "pf_guard" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <ShieldOff className="w-3.5 h-3.5" />
                )}
                {busyKey === "pf_guard" ? "卸载中..." : "卸载 pf 护栏"}
              </button>
            ) : (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={() =>
                  void runBusy("pf_guard", () =>
                    onRunPreflightAction("install_pf_guard")
                  )
                }
                className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
              >
                {busyKey === "pf_guard" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Shield className="w-3.5 h-3.5" />
                )}
                {busyKey === "pf_guard" ? "安装中..." : "安装 pf 护栏"}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
});
