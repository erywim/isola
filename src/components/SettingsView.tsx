import React, { useState } from "react";
import { Loader2 } from "lucide-react";
import type {
  ActionFeedback,
  AppInstallContext,
  AppState,
  AppUpdateCheckResult,
  EngineStatus,
  PreflightReport,
} from "../types";

interface Props {
  state: AppState | null;
  engine: EngineStatus | null;
  preflight: PreflightReport | null;
  installContext: AppInstallContext | null;
  updateInfo: AppUpdateCheckResult | null;
  updateProgress?: string | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  onUpdatePersistence: (input: {
    keepAppInBackground?: boolean;
    singboxAutostart?: boolean;
    browserBrokerEnabled?: boolean;
  }) => Promise<ActionFeedback>;
  onRunPreflightAction: (actionId: string) => Promise<ActionFeedback>;
  onOpenLoginItems: () => Promise<void>;
  onStopEngine: () => Promise<void>;
  onQuitApp: () => Promise<void>;
  onCheckAppUpdate: () => Promise<void>;
  onDownloadAndInstallUpdate: (tag?: string | null) => Promise<void>;
  onPickLocalAppUpdate: () => Promise<void>;
  onInstallToApplications: () => Promise<void>;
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
    className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full transition-colors duration-200 focus:outline-none focus:ring-2 focus:ring-[#0071e3]/35 disabled:opacity-50 ${
      checked ? "bg-[#0071e3]" : "bg-black/[0.16]"
    }`}
  >
    <span
      className={`inline-flex h-[18px] w-[18px] items-center justify-center rounded-full bg-white shadow-[0_1px_2px_rgba(0,0,0,0.22)] transition-transform duration-200 ${
        checked ? "translate-x-[18px]" : "translate-x-[2px]"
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
  installContext,
  updateInfo,
  updateProgress,
  checkingUpdate,
  installingUpdate,
  onUpdatePersistence,
  onRunPreflightAction,
  onOpenLoginItems,
  onStopEngine,
  onQuitApp,
  onCheckAppUpdate,
  onDownloadAndInstallUpdate,
  onPickLocalAppUpdate,
  onInstallToApplications,
}) => {
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const keepApp = state?.persistence?.keepAppInBackground ?? true;
  const singboxAuto = state?.persistence?.singboxAutostart ?? true;
  const brokerEnabled = state?.persistence?.browserBrokerEnabled ?? true;

  const anyOn = keepApp || singboxAuto || brokerEnabled;
  const isPartial = anyOn && !(keepApp && singboxAuto && brokerEnabled);

  const pfGuard = preflight?.pfGuard;
  const pfInstalled = Boolean(pfGuard?.daemonInstalled || pfGuard?.active);
  const currentVersion =
    updateInfo?.currentVersion ?? installContext?.currentVersion ?? "0.1.0";
  const showInstallToAppsRow = Boolean(
    installContext?.runningInBundle && !installContext.runningFromTarget
  );
  const anyBusy = busyKey !== null || checkingUpdate || installingUpdate;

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

  return (
    <div className="space-y-6">
      {/* Section 1: Background Persistence */}
      <section>
        <h2 className="px-1 mb-2 text-[12px] font-medium text-[#6e6e73]">
          后台常驻
        </h2>
        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
          <div className="px-4 py-3.5 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13.5px] font-semibold text-[#1d1d1f]">
                保持后台常驻与开机自启
              </div>
              <div className="text-[12px] text-[#86868b] mt-0.5">
                默认开启；退出或更新应用时代理内核保持运行
              </div>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              {isPartial && (
                <button
                  type="button"
                  disabled={anyBusy}
                  onClick={() => handleMasterToggle(true)}
                  className="btn-press text-[12px] font-medium text-[#0071e3] hover:underline disabled:opacity-50"
                >
                  全部开启
                </button>
              )}
              <ToggleSwitch
                checked={anyOn}
                loading={busyKey === "master"}
                disabled={anyBusy}
                ariaLabel="保持后台常驻与开机自启"
                onChange={handleMasterToggle}
              />
            </div>
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[#1d1d1f]">
                关闭窗口时隐藏到菜单栏
              </div>
              <div className="text-[11.5px] text-[#86868b] mt-0.5">
                点关闭按钮隐藏到菜单栏；菜单栏或 Cmd+Q 可随时退出
              </div>
            </div>
            <ToggleSwitch
              checked={keepApp}
              loading={busyKey === "keep_app"}
              disabled={anyBusy}
              ariaLabel="关闭窗口时隐藏到菜单栏"
              onChange={(next) =>
                void runBusy("keep_app", () =>
                  onUpdatePersistence({ keepAppInBackground: next })
                )
              }
            />
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[#1d1d1f]">
                开机自启代理内核
              </div>
              <div className="text-[11.5px] text-[#86868b] mt-0.5">
                关闭后退出应用时同步停止 sing-box
                {engine?.autostartDisabledBySystem && singboxAuto && (
                  <>
                    {" · "}
                    <button
                      type="button"
                      disabled={anyBusy}
                      onClick={() => void runBusy("login_items", onOpenLoginItems)}
                      className="text-amber-700 font-medium hover:underline"
                    >
                      系统登录项中已禁用，去开启
                    </button>
                  </>
                )}
              </div>
            </div>
            <ToggleSwitch
              checked={singboxAuto}
              loading={busyKey === "singbox_auto"}
              disabled={anyBusy}
              ariaLabel="开机自启代理内核"
              onChange={(next) =>
                void runBusy("singbox_auto", () =>
                  onUpdatePersistence({ singboxAutostart: next })
                )
              }
            />
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[#1d1d1f]">
                沙箱登录浏览器中转
              </div>
              <div className="text-[11.5px] text-[#86868b] mt-0.5">
                在终端登录时自动唤起对应隔离浏览器
              </div>
            </div>
            <ToggleSwitch
              checked={brokerEnabled}
              loading={busyKey === "broker"}
              disabled={anyBusy}
              ariaLabel="沙箱登录浏览器中转"
              onChange={(next) =>
                void runBusy("broker", () =>
                  onUpdatePersistence({ browserBrokerEnabled: next })
                )
              }
            />
          </div>

          <div className="px-4 py-2.5 bg-[#fbfbfd] flex items-center justify-end gap-2">
            {engine?.running && !singboxAuto && (
              <button
                type="button"
                disabled={anyBusy}
                onClick={() => void runBusy("stop_engine", onStopEngine)}
                className="btn-press px-3 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium disabled:opacity-50"
              >
                {busyKey === "stop_engine" ? "停止中..." : "停止代理内核"}
              </button>
            )}
            <button
              type="button"
              disabled={anyBusy}
              onClick={() => void runBusy("quit", onQuitApp)}
              className="btn-press px-3 py-1 rounded-lg bg-black/[0.05] hover:bg-rose-50 text-[#424245] hover:text-rose-700 text-[12px] font-medium disabled:opacity-50"
            >
              {singboxAuto ? "退出 Isola" : "退出并停止后台"}
            </button>
          </div>
        </div>
      </section>

      {/* Section 2: App Updates */}
      <section>
        <h2 className="px-1 mb-2 text-[12px] font-medium text-[#6e6e73]">
          软件更新
        </h2>
        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
          <div className="px-4 py-3.5 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[#1d1d1f]">
                Isola v{currentVersion}
              </div>
              <div className="text-[11.5px] text-[#86868b] mt-0.5 truncate">
                {(checkingUpdate || installingUpdate) && updateProgress
                  ? updateProgress
                  : updateInfo
                  ? updateInfo.message
                  : "在线检查并原子替换新版本，更新期间代理不断线"}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {updateInfo?.hasUpdate && updateInfo.latestTag ? (
                <>
                  <button
                    type="button"
                    disabled={anyBusy}
                    onClick={() => void onCheckAppUpdate()}
                    className="btn-press px-2.5 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#424245] text-[12px] font-medium disabled:opacity-50"
                  >
                    {checkingUpdate ? "检查中..." : "重新检查"}
                  </button>
                  <button
                    type="button"
                    disabled={anyBusy}
                    onClick={() =>
                      void onDownloadAndInstallUpdate(updateInfo.latestTag)
                    }
                    className="btn-press px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
                  >
                    {installingUpdate ? "下载替换中..." : "更新并重启"}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  disabled={anyBusy}
                  onClick={() => void onCheckAppUpdate()}
                  className="btn-press px-3 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium disabled:opacity-50"
                >
                  {checkingUpdate ? "检查中..." : "检查更新"}
                </button>
              )}
            </div>
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[#1d1d1f]">
                本地安装包更新
              </div>
              <div className="text-[11.5px] text-[#86868b] mt-0.5">
                选择 .app、.zip 或 .dmg，自动退出旧版并覆盖安装
              </div>
            </div>
            <button
              type="button"
              disabled={anyBusy}
              onClick={() => void onPickLocalAppUpdate()}
              className="btn-press shrink-0 px-3 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium disabled:opacity-50"
            >
              {installingUpdate ? "替换中..." : "选择文件"}
            </button>
          </div>

          {showInstallToAppsRow && (
            <div className="px-4 py-3 flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-[#1d1d1f]">
                  安装到「应用程序」
                </div>
                <div className="text-[11.5px] text-[#86868b] mt-0.5">
                  {installContext?.targetExists
                    ? "自动退出旧版并替换「应用程序」中的 Isola"
                    : "移入「应用程序」以保持权限稳定并支持一键更新"}
                </div>
              </div>
              <button
                type="button"
                disabled={anyBusy}
                onClick={() => void onInstallToApplications()}
                className="btn-press shrink-0 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
              >
                {installingUpdate
                  ? "替换中..."
                  : installContext?.targetExists
                  ? "替换并重启"
                  : "移动并重启"}
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Section 3: Root System Guard */}
      <section>
        <h2 className="px-1 mb-2 text-[12px] font-medium text-[#6e6e73]">
          系统护栏
        </h2>
        <div className="mac-card rounded-2xl overflow-hidden">
          <div className="px-4 py-3.5 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[#1d1d1f]">
                系统级断网护栏 (pf)
              </div>
              <div className="text-[11.5px] text-[#86868b] mt-0.5">
                {pfInstalled
                  ? "阻断本机直连官方 IP；卸载需管理员密码，卸载后将暂停受保护会话"
                  : "未安装；安装后阻断直连官方 IP（需管理员密码）"}
              </div>
            </div>
            <button
              type="button"
              disabled={anyBusy}
              onClick={() =>
                void runBusy("pf_guard", () =>
                  onRunPreflightAction(
                    pfInstalled ? "uninstall_pf_guard" : "install_pf_guard"
                  )
                )
              }
              className={`btn-press shrink-0 px-3 py-1.5 rounded-lg text-[12px] font-medium disabled:opacity-50 ${
                pfInstalled
                  ? "bg-black/[0.05] hover:bg-rose-50 text-[#424245] hover:text-rose-700"
                  : "bg-[#0071e3] hover:bg-[#0077ed] text-white"
              }`}
            >
              {busyKey === "pf_guard"
                ? pfInstalled
                  ? "卸载中..."
                  : "安装中..."
                : pfInstalled
                ? "卸载"
                : "安装"}
            </button>
          </div>
        </div>
      </section>
    </div>
  );
});
