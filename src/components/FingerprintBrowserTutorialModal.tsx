import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  HelpCircle,
  Image as ImageIcon,
  Loader2,
  Network,
  ShieldCheck,
  X,
  ZoomIn,
} from "lucide-react";
import type { EngineStatus, ProxyNode } from "../types";

export interface FingerprintBrowserTutorialModalProps {
  open: boolean;
  onClose: () => void;
  /** Live node selected in the current sign-in flow (if any) */
  node?: ProxyNode | null;
  /** Live engine status to inspect whether the node's local SOCKS5 port is healthy */
  engine?: EngineStatus | null;
  /** Active OAuth authorization URL so the user can also copy it inside Step 5 */
  oauthUrl?: string | null;
  /** Optional context label such as "Magpie 官方账号" or "硬件隔离槽" */
  contextLabel?: string | null;
  onCopyText: (text: string, label: string) => void;
  onToggleNodeLocalSocks?: (
    nodeId: string,
    enabled: boolean,
    customPort?: number | null
  ) => Promise<void>;
  onGoToNodes?: () => void;
}

interface DiscoveredScreenshot {
  src: string;
  filename: string;
  alt: string;
}

interface TutorialStepSpec {
  id: string;
  stepNum: number;
  prefix: string;
  shortTitle: string;
  title: string;
  summary: string;
  suggestedFilename: string;
  placeholderCaption: string;
}

const SCREENSHOT_MODULES = import.meta.glob<string>(
  "../assets/tutorial/adspower/*.{png,jpg,jpeg,webp,gif,PNG,JPG,JPEG,WEBP,GIF}",
  { eager: true, import: "default" }
);

function getScreenshotsForStep(
  prefix: string,
  stepTitle: string
): DiscoveredScreenshot[] {
  const num = Number(prefix);
  const matcher = new RegExp(`^(?:0?${num}|step[-_]?0?${num})(?:[-_.]|$)`, "i");
  return Object.entries(SCREENSHOT_MODULES)
    .map(([path, src]) => {
      const filename = path.split("/").pop() ?? path;
      return { filename, src };
    })
    .filter(({ filename }) => matcher.test(filename))
    .sort((a, b) => a.filename.localeCompare(b.filename, undefined, { numeric: true }))
    .map(({ filename, src }, idx) => ({
      src,
      filename,
      alt: `${stepTitle} 截图 ${idx + 1}`,
    }));
}

const TUTORIAL_STEPS: TutorialStepSpec[] = [
  {
    id: "step-1",
    stepNum: 1,
    prefix: "01",
    shortTitle: "开启本地 SOCKS5",
    title: "在 Isola 开启该节点的本地 SOCKS5 端口",
    summary: "先让 Isola 在本机 127.0.0.1 开放一个专属 SOCKS5 出口，再给 AdsPower 连接。",
    suggestedFilename: "01-open-socks5.png",
    placeholderCaption:
      "在「IP 节点池」找到对应节点，点击「开放 SOCKS5」后显示绿色 127.0.0.1:端口，并可点「实测」核验出口 IP",
  },
  {
    id: "step-2",
    stepNum: 2,
    prefix: "02",
    shortTitle: "新建 AdsPower 环境",
    title: "在 AdsPower 新建一个独立浏览器环境",
    summary: "坚持「一 Claude 账号 = 一独享 IP = 一独立环境」，绝不共用日常浏览器或其他账号环境。",
    suggestedFilename: "02-adspower-new-profile.png",
    placeholderCaption:
      "打开 AdsPower，点击左上角「新建浏览器」，填写带账号/节点标识的环境名称",
  },
  {
    id: "step-3",
    stepNum: 3,
    prefix: "03",
    shortTitle: "填入 SOCKS5 并检测",
    title: "在 AdsPower 代理配置中填入本地 SOCKS5 并检测通过",
    summary: "选择 SOCKS5 协议，主机填 127.0.0.1、端口填 Isola 分配的本地端口，账号密码全部留空。",
    suggestedFilename: "03-adspower-proxy-config.png",
    placeholderCaption:
      "代理配置选「自定义 → SOCKS5」，主机 127.0.0.1、填入端口号、账密留空，点击「检查代理」显示绿色通过且出口 IP 一致",
  },
  {
    id: "step-4",
    stepNum: 4,
    prefix: "04",
    shortTitle: "核对指纹并启动",
    title: "检查防关联指纹项并打开指纹浏览器",
    summary: "确保时区、语言随 IP 自动匹配，且 WebRTC 不暴露本机真实 IP，保存后启动浏览器。",
    suggestedFilename: "04-adspower-fingerprint-launch.png",
    placeholderCaption:
      "指纹设置核对「基于 IP 匹配时区/语言」与「WebRTC 替换/禁用」，保存后点击「打开」启动独立浏览器窗口",
  },
  {
    id: "step-5",
    stepNum: 5,
    prefix: "05",
    shortTitle: "打开链接并授权",
    title: "在 AdsPower 浏览器粘贴 OAuth 链接并完成 Claude 授权",
    summary: "把 Isola 复制出来的登录链接粘贴到刚才打开的 AdsPower 地址栏中，登录 Claude 并点击授权。",
    suggestedFilename: "05-browser-oauth-authorize.png",
    placeholderCaption:
      "将 OAuth 登录链接粘贴到 AdsPower 地址栏回车，完成 Claude 账号登录并点击「Authorize / 授权」",
  },
  {
    id: "step-6",
    stepNum: 6,
    prefix: "06",
    shortTitle: "复制回调完成登录",
    title: "复制跳转后的回调链接，回到 Isola 完成登录",
    summary: "授权后会跳到 http://localhost:xxxxx/callback?code=...，页面打不开完全正常，直接复制整条网址回来粘贴即可。",
    suggestedFilename: "06-copy-callback-finish.png",
    placeholderCaption:
      "复制 AdsPower 地址栏里的整条 http://localhost:... 回调网址，切回 Isola 粘贴到第 2 步输入框并点「完成登录」",
  },
];

const FAQ_ITEMS = [
  {
    q: "AdsPower 点「检查代理」失败或提示连接超时怎么办？",
    a: "先确认三件事：① Isola 代理引擎处于「运行中」；② 该节点已开启本地 SOCKS5 且指示灯为绿色在线；③ 如果该节点开启了 Clash 跳板，确认 Clash Verge 正在运行且当前代理节点可用（可在「IP 节点池」点击「实测」验证）。",
  },
  {
    q: "点完「授权」后，浏览器显示「无法访问此网站 / ERR_CONNECTION_REFUSED」是不是失败了？",
    a: "不是失败，这是完全正常的！因为回调地址指向本地 localhost，指纹浏览器走代理时无法直接连到回调页。直接全选复制浏览器顶部地址栏里的整条 http://localhost:.../callback?code=... 网址，粘回 Isola 即可完成登录。",
  },
  {
    q: "粘贴回调链接后提示「会话已过期」或换取凭据失败？",
    a: "单次 OAuth 登录会话有效期约 10 分钟，且回调 code 只能使用一次。关闭本教程后在 Isola 登录弹窗点击左下角「重新生成」，复制新链接重新授权即可。",
  },
  {
    q: "登录成功后，以后日常用 Claude 还需要一直开着 AdsPower 吗？",
    a: "不需要。AdsPower 仅在首次 OAuth 登录、重新授权或你想访问网页版 Claude 时使用；日常终端 / Magpie 运行全程由 Isola 后台的独立代理通道接管。",
  },
];

export const FingerprintBrowserTutorialModal: React.FC<
  FingerprintBrowserTutorialModalProps
> = ({
  open,
  onClose,
  node = null,
  engine = null,
  oauthUrl = null,
  contextLabel = null,
  onCopyText,
  onToggleNodeLocalSocks,
  onGoToNodes,
}) => {
  const [activeStepId, setActiveStepId] = useState<string>(TUTORIAL_STEPS[0].id);
  const [enablingSocks, setEnablingSocks] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [lightboxImage, setLightboxImage] = useState<DiscoveredScreenshot | null>(
    null
  );
  const [openFaqIdx, setOpenFaqIdx] = useState<number | null>(0);

  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const stepElsRef = useRef<Record<string, HTMLElement | null>>({});

  const screenshotsByStep = useMemo(() => {
    const map: Record<string, DiscoveredScreenshot[]> = {};
    for (const step of TUTORIAL_STEPS) {
      map[step.id] = getScreenshotsForStep(step.prefix, step.title);
    }
    return map;
  }, []);

  const socksBinding = useMemo(() => {
    if (!node) return null;
    return (
      engine?.activePorts.find((p) => p.accountId === `socks-${node.id}`) ?? null
    );
  }, [engine?.activePorts, node]);

  const socksEnabled = Boolean(node?.localSocksEnabled && node?.localSocksPort);
  const livePort = socksEnabled && node?.localSocksPort ? String(node.localSocksPort) : null;
  const socksUnhealthy = socksBinding?.health === "unhealthy";
  const socksHealthy =
    socksEnabled &&
    !socksUnhealthy &&
    (socksBinding ? socksBinding.listening : true);

  const copyWithFlash = useCallback(
    (key: string, text: string, label: string) => {
      onCopyText(text, label);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    },
    [onCopyText]
  );

  // Reset active step whenever modal opens
  useEffect(() => {
    if (open) {
      setActiveStepId(TUTORIAL_STEPS[0].id);
      setLightboxImage(null);
    }
  }, [open]);

  // Capture Escape at highest priority so closing the tutorial NEVER cancels the underlying OAuth modal
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      if (lightboxImage) {
        setLightboxImage(null);
      } else {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [open, lightboxImage, onClose]);

  const scrollToStep = useCallback((stepId: string) => {
    setActiveStepId(stepId);
    const el = stepElsRef.current[stepId];
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, []);

  const handleScroll = useCallback(() => {
    const container = scrollContainerRef.current;
    if (!container) return;
    const containerTop = container.getBoundingClientRect().top;
    let current = TUTORIAL_STEPS[0].id;
    for (const step of TUTORIAL_STEPS) {
      const el = stepElsRef.current[step.id];
      if (!el) continue;
      const offset = el.getBoundingClientRect().top - containerTop;
      if (offset <= 88) {
        current = step.id;
      }
    }
    setActiveStepId(current);
  }, []);

  const handleEnableSocksHere = async () => {
    if (!node || !onToggleNodeLocalSocks || enablingSocks) return;
    setEnablingSocks(true);
    try {
      await onToggleNodeLocalSocks(node.id, true);
    } finally {
      setEnablingSocks(false);
    }
  };

  if (!open) return null;

  const renderScreenshotSlot = (step: TutorialStepSpec) => {
    const shots = screenshotsByStep[step.id] ?? [];
    if (shots.length === 0) {
      return (
        <div className="rounded-xl border border-dashed border-black/[0.14] bg-[#f8f8fa] px-4 py-5 flex flex-col items-center justify-center text-center gap-1.5">
          <div className="w-8 h-8 rounded-lg bg-black/[0.04] text-[#86868b] flex items-center justify-center">
            <ImageIcon className="w-4 h-4" />
          </div>
          <div className="text-[12px] font-medium text-[#515154]">
            待补充操作截图
          </div>
          <p className="text-[11.5px] text-[#86868b] max-w-lg leading-relaxed">
            {step.placeholderCaption}
          </p>
          <code className="mt-1 px-2 py-0.5 rounded-md bg-white border border-black/[0.07] text-[10.5px] font-mono text-[#6e6e73] selectable">
            src/assets/tutorial/adspower/{step.suggestedFilename}
          </code>
        </div>
      );
    }

    return (
      <div
        className={
          shots.length > 1 ? "grid grid-cols-1 sm:grid-cols-2 gap-3" : "space-y-2"
        }
      >
        {shots.map((shot) => (
          <figure
            key={shot.filename}
            className="group relative rounded-xl overflow-hidden border border-black/[0.08] bg-[#f5f5f7]"
          >
            <button
              type="button"
              onClick={() => setLightboxImage(shot)}
              className="block w-full text-left cursor-zoom-in focus:outline-none"
              title="点击查看大图"
            >
              <img
                src={shot.src}
                alt={shot.alt}
                className="w-full h-auto max-h-[340px] object-contain bg-[#f5f5f7]"
              />
              <span className="absolute top-2 right-2 inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-black/60 text-white text-[11px] font-medium opacity-0 group-hover:opacity-100 transition-opacity">
                <ZoomIn className="w-3 h-3" />
                放大
              </span>
            </button>
          </figure>
        ))}
      </div>
    );
  };

  return (
    <>
      <div
        className="fixed inset-0 z-[60] bg-black/35 backdrop-blur-[3px] flex items-center justify-center p-4"
        onClick={(e) => {
          if (e.target === e.currentTarget) onClose();
        }}
      >
        <div className="mac-card modal-enter w-full max-w-4xl h-[86vh] max-h-[820px] rounded-2xl flex flex-col overflow-hidden shadow-2xl border border-black/[0.08]">
          {/* Header */}
          <div className="px-5 py-3.5 border-b border-black/[0.06] bg-[#fbfbfd] flex items-center justify-between gap-3 shrink-0">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-xl bg-[#0071e3]/10 text-[#0071e3] flex items-center justify-center shrink-0">
                <BookOpen className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 className="text-[15.5px] font-semibold text-[#1d1d1f] truncate">
                    指纹浏览器（AdsPower）保姆级配置教程
                  </h3>
                  {contextLabel && (
                    <span className="px-2 py-0.5 rounded-md bg-black/[0.05] text-[#515154] text-[11px] font-medium shrink-0">
                      {contextLabel}
                    </span>
                  )}
                </div>
                <p className="text-[12px] text-[#6e6e73] mt-0.5 truncate">
                  按顺序走完 6 步：开启本地 SOCKS5 → AdsPower 填入代理 → 浏览器授权 → 粘贴回调完成登录
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="btn-press p-1.5 rounded-lg hover:bg-black/[0.06] text-[#6e6e73] shrink-0"
              title="关闭教程"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Main 2-column body */}
          <div className="flex-1 flex min-h-0 overflow-hidden bg-[#f5f5f7]">
            {/* Left Step Navigation Rail */}
            <aside className="hidden md:flex w-[236px] shrink-0 flex-col justify-between border-r border-black/[0.06] bg-[#f8f8fa] p-3.5 overflow-y-auto">
              <nav className="space-y-1" aria-label="教程步骤目录">
                <div className="px-2 pb-1.5 text-[11px] font-semibold text-[#86868b] tracking-wide">
                  操作步骤（共 6 步）
                </div>
                {TUTORIAL_STEPS.map((step) => {
                  const isActive = activeStepId === step.id;
                  const step1Ready = step.stepNum === 1 && socksHealthy;
                  return (
                    <button
                      key={step.id}
                      type="button"
                      onClick={() => scrollToStep(step.id)}
                      className={`btn-press w-full flex items-center gap-2.5 px-2.5 py-2 rounded-xl text-left text-[12.5px] transition-colors ${
                        isActive
                          ? "bg-white text-[#1d1d1f] font-semibold shadow-xs border border-black/[0.06]"
                          : "text-[#515154] hover:bg-black/[0.04]"
                      }`}
                    >
                      <span
                        className={`w-5 h-5 rounded-full text-[11px] font-semibold flex items-center justify-center shrink-0 tabular-nums ${
                          step1Ready
                            ? "bg-emerald-500 text-white"
                            : isActive
                            ? "bg-[#0071e3] text-white"
                            : "bg-black/[0.07] text-[#6e6e73]"
                        }`}
                      >
                        {step1Ready ? <Check className="w-3 h-3" /> : step.stepNum}
                      </span>
                      <span className="truncate">{step.shortTitle}</span>
                    </button>
                  );
                })}
              </nav>

              {/* Persistent Live Proxy Quick-Reference Card */}
              <div className="mt-4 rounded-xl bg-white border border-black/[0.07] p-3 space-y-2 text-[11.5px]">
                <div className="flex items-center justify-between gap-1">
                  <span className="font-semibold text-[#1d1d1f] truncate">
                    {node ? node.name : "当前代理速查"}
                  </span>
                  {node && (
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        socksUnhealthy
                          ? "bg-rose-500"
                          : socksEnabled
                          ? "bg-emerald-500"
                          : "bg-amber-400"
                      }`}
                    />
                  )}
                </div>

                {node ? (
                  <>
                    <div className="space-y-1 text-[#6e6e73] tabular-nums">
                      <div className="flex items-center justify-between gap-2">
                        <span>协议</span>
                        <span className="font-mono font-medium text-[#1d1d1f]">
                          SOCKS5
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span>主机</span>
                        <button
                          type="button"
                          onClick={() =>
                            copyWithFlash("sidebar-host", "127.0.0.1", "代理主机")
                          }
                          className="inline-flex items-center gap-1 font-mono font-medium text-[#0071e3] hover:underline"
                          title="点击复制主机地址"
                        >
                          127.0.0.1
                          {copiedKey === "sidebar-host" ? (
                            <Check className="w-3 h-3 text-emerald-600" />
                          ) : (
                            <Copy className="w-2.5 h-2.5 opacity-70" />
                          )}
                        </button>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span>端口</span>
                        {livePort ? (
                          <button
                            type="button"
                            onClick={() =>
                              copyWithFlash("sidebar-port", livePort, "本地 SOCKS5 端口")
                            }
                            className="inline-flex items-center gap-1 font-mono font-medium text-[#0071e3] hover:underline"
                            title="点击复制端口号"
                          >
                            {livePort}
                            {copiedKey === "sidebar-port" ? (
                              <Check className="w-3 h-3 text-emerald-600" />
                            ) : (
                              <Copy className="w-2.5 h-2.5 opacity-70" />
                            )}
                          </button>
                        ) : (
                          <span className="text-amber-700 font-medium">未开放</span>
                        )}
                      </div>
                      {node.lastProbe?.exitIp && (
                        <div className="flex items-center justify-between gap-2 pt-1 border-t border-black/[0.05]">
                          <span>出口 IP</span>
                          <span className="font-mono text-[#1d1d1f]">
                            {node.lastProbe.exitIp}
                          </span>
                        </div>
                      )}
                    </div>
                    {!socksEnabled && onToggleNodeLocalSocks && (
                      <button
                        type="button"
                        onClick={handleEnableSocksHere}
                        disabled={enablingSocks}
                        className="btn-press w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[11.5px] font-medium disabled:opacity-50"
                      >
                        {enablingSocks ? (
                          <Loader2 className="w-3 h-3 animate-spin" />
                        ) : (
                          <Network className="w-3 h-3" />
                        )}
                        {enablingSocks ? "正在开放..." : "一键开放 SOCKS5"}
                      </button>
                    )}
                  </>
                ) : (
                  <p className="text-[#86868b] leading-relaxed">
                    在「IP 节点池」为节点开启本地 SOCKS5 后，填入 <code className="font-mono text-[#1d1d1f]">127.0.0.1</code> 与分配的端口，账密留空。
                  </p>
                )}
              </div>
            </aside>

            {/* Right Scrollable Step-by-Step Content */}
            <div
              ref={scrollContainerRef}
              onScroll={handleScroll}
              className="flex-1 overflow-y-auto px-5 py-5 space-y-5"
            >
              {/* Compact step pills for narrow widths (< md) */}
              <div className="flex md:hidden items-center gap-1.5 overflow-x-auto pb-1">
                {TUTORIAL_STEPS.map((step) => (
                  <button
                    key={step.id}
                    type="button"
                    onClick={() => scrollToStep(step.id)}
                    className={`btn-press shrink-0 px-2.5 py-1 rounded-lg text-[11.5px] font-medium ${
                      activeStepId === step.id
                        ? "bg-[#0071e3] text-white"
                        : "bg-white text-[#515154] border border-black/[0.07]"
                    }`}
                  >
                    {step.stepNum}. {step.shortTitle}
                  </button>
                ))}
              </div>

              {/* ==================== STEP 1 ==================== */}
              <section
                ref={(el) => {
                  stepElsRef.current["step-1"] = el;
                }}
                className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-3.5 scroll-mt-4"
              >
                <div className="flex items-start gap-3">
                  <span
                    className={`w-6 h-6 rounded-full text-[12px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums ${
                      socksHealthy
                        ? "bg-emerald-500 text-white"
                        : "bg-[#0071e3] text-white"
                    }`}
                  >
                    {socksHealthy ? <Check className="w-3.5 h-3.5" /> : "1"}
                  </span>
                  <div className="min-w-0">
                    <h4 className="text-[14.5px] font-semibold text-[#1d1d1f]">
                      {TUTORIAL_STEPS[0].title}
                    </h4>
                    <p className="text-[12.5px] text-[#6e6e73] mt-0.5">
                      {TUTORIAL_STEPS[0].summary}
                    </p>
                  </div>
                </div>

                {/* Live SOCKS5 status / 1-click enable card when node is known */}
                {node && (
                  <div
                    className={`rounded-xl px-3.5 py-3 border flex flex-wrap items-center justify-between gap-3 text-[12.5px] ${
                      socksUnhealthy
                        ? "bg-rose-50/80 border-rose-200 text-rose-900"
                        : socksEnabled
                        ? "bg-emerald-50/75 border-emerald-200/80 text-emerald-950"
                        : "bg-amber-50/75 border-amber-200/80 text-amber-950"
                    }`}
                  >
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-medium flex items-center gap-1.5 flex-wrap">
                        {socksUnhealthy ? (
                          <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
                        ) : socksEnabled ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                        ) : (
                          <Network className="w-4 h-4 text-amber-600 shrink-0" />
                        )}
                        <span>
                          当前节点「{node.name}」
                          {socksUnhealthy
                            ? `本地 SOCKS5 (:${livePort}) 通道异常`
                            : socksEnabled
                            ? `已开放本地 SOCKS5：127.0.0.1:${livePort}`
                            : "尚未开启本地 SOCKS5 端口"}
                        </span>
                      </div>
                      <div className="text-[11.5px] opacity-80 pl-5.5">
                        {socksUnhealthy
                          ? socksBinding?.healthDetail ??
                            "请先到「IP 节点池」排查上游住宅代理或 Clash 跳板后再继续。"
                          : socksEnabled
                          ? "端口已就绪，可直接进入第 2 步在 AdsPower 中填入该地址。"
                          : "你可以直接点右侧按钮一键开启，无需离开当前登录弹窗。"}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {socksEnabled && livePort ? (
                        <button
                          type="button"
                          onClick={() =>
                            copyWithFlash(
                              "step1-socks",
                              `socks5://127.0.0.1:${livePort}`,
                              "本地 SOCKS5 地址"
                            )
                          }
                          className="btn-press inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white hover:bg-emerald-50 border border-emerald-200 text-emerald-800 text-[12px] font-mono"
                        >
                          {copiedKey === "step1-socks" ? (
                            <Check className="w-3.5 h-3.5" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          127.0.0.1:{livePort}
                        </button>
                      ) : onToggleNodeLocalSocks ? (
                        <button
                          type="button"
                          onClick={handleEnableSocksHere}
                          disabled={enablingSocks}
                          className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
                        >
                          {enablingSocks ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <Network className="w-3.5 h-3.5" />
                          )}
                          {enablingSocks ? "正在开放..." : "立即开放 SOCKS5"}
                        </button>
                      ) : null}
                      {onGoToNodes && (
                        <button
                          type="button"
                          onClick={() => {
                            onClose();
                            onGoToNodes();
                          }}
                          className="btn-press px-2.5 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium"
                        >
                          去节点池
                        </button>
                      )}
                    </div>
                  </div>
                )}

                <ol className="list-decimal list-inside space-y-1.5 text-[13px] text-[#3a3a3c] leading-relaxed">
                  <li>
                    打开 Isola 左侧菜单的 <strong>「IP 节点池」</strong>，找到你要绑定给这个 Claude 账号的独享节点。
                  </li>
                  <li>
                    点击该节点右侧的 <strong>「开放 SOCKS5」</strong> 按钮（或直接点击上方一键开放按钮）。
                  </li>
                  <li>
                    开启后节点下方会出现绿色标签{" "}
                    <code className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 font-mono text-[12px]">
                      SOCKS5 127.0.0.1:{livePort ?? "10801"}
                    </code>
                    ，建议顺手点旁边的 <strong>「实测」</strong> 确认端到端连通与出口 IP 正常。
                  </li>
                </ol>

                {renderScreenshotSlot(TUTORIAL_STEPS[0])}
              </section>

              {/* ==================== STEP 2 ==================== */}
              <section
                ref={(el) => {
                  stepElsRef.current["step-2"] = el;
                }}
                className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-3.5 scroll-mt-4"
              >
                <div className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-full bg-[#0071e3] text-white text-[12px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                    2
                  </span>
                  <div>
                    <h4 className="text-[14.5px] font-semibold text-[#1d1d1f]">
                      {TUTORIAL_STEPS[1].title}
                    </h4>
                    <p className="text-[12.5px] text-[#6e6e73] mt-0.5">
                      {TUTORIAL_STEPS[1].summary}
                    </p>
                  </div>
                </div>

                <ol className="list-decimal list-inside space-y-1.5 text-[13px] text-[#3a3a3c] leading-relaxed">
                  <li>
                    打开 <strong>AdsPower</strong> 客户端，点击左上角蓝色按钮 <strong>「新建浏览器」</strong>。
                  </li>
                  <li>
                    在「名称」栏填入好辨认的名字（建议写清账号和节点，例如{" "}
                    <code className="px-1.5 py-0.5 rounded bg-black/[0.04] font-mono text-[12px] text-[#1d1d1f]">
                      Claude-{node ? node.name : "美西1"}
                    </code>
                    ），方便以后一一对应。
                  </li>
                  <li>
                    浏览器内核保持默认 <strong>SunBrowser（Chrome 内核）</strong>、操作系统选 <strong>macOS</strong> 即可。
                  </li>
                </ol>

                <div className="rounded-xl bg-[#f7f7f9] border border-black/[0.06] px-3.5 py-2.5 flex items-start gap-2 text-[12px] text-[#515154]">
                  <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                  <span>
                    <strong>隔离原则：</strong>如果你有多个 Claude 账号，必须为每个账号新建独立的 AdsPower 环境并绑定不同 IP，切勿在同一个浏览器环境里切换登录多个账号。
                  </span>
                </div>

                {renderScreenshotSlot(TUTORIAL_STEPS[1])}
              </section>

              {/* ==================== STEP 3 ==================== */}
              <section
                ref={(el) => {
                  stepElsRef.current["step-3"] = el;
                }}
                className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-3.5 scroll-mt-4"
              >
                <div className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-full bg-[#0071e3] text-white text-[12px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                    3
                  </span>
                  <div>
                    <h4 className="text-[14.5px] font-semibold text-[#1d1d1f]">
                      {TUTORIAL_STEPS[2].title}
                    </h4>
                    <p className="text-[12.5px] text-[#6e6e73] mt-0.5">
                      {TUTORIAL_STEPS[2].summary}
                    </p>
                  </div>
                </div>

                {/* Copyable AdsPower Proxy Parameter Table */}
                <div className="rounded-xl border border-black/[0.08] overflow-hidden text-[12.5px]">
                  <div className="px-3.5 py-2 bg-[#f8f8fa] border-b border-black/[0.06] flex items-center justify-between">
                    <span className="font-medium text-[#1d1d1f]">
                      AdsPower「代理配置 → 自定义」填写对照表
                    </span>
                    {livePort && (
                      <span className="text-[11px] text-emerald-700 font-medium">
                        已自动填入当前节点参数
                      </span>
                    )}
                  </div>
                  <div className="divide-y divide-black/[0.05] bg-white">
                    <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                      <span className="text-[#6e6e73] w-24 shrink-0">代理类型</span>
                      <span className="flex-1 font-mono font-semibold text-[#1d1d1f]">
                        SOCKS5
                      </span>
                      <span className="text-[11px] text-[#86868b]">必选 SOCKS5</span>
                    </div>
                    <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                      <span className="text-[#6e6e73] w-24 shrink-0">代理主机</span>
                      <span className="flex-1 font-mono font-semibold text-[#1d1d1f] selectable">
                        127.0.0.1
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          copyWithFlash("step3-host", "127.0.0.1", "代理主机 127.0.0.1")
                        }
                        className="btn-press inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] font-medium text-[#1d1d1f]"
                      >
                        {copiedKey === "step3-host" ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-600" />
                            已复制
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3 opacity-70" />
                            复制
                          </>
                        )}
                      </button>
                    </div>
                    <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                      <span className="text-[#6e6e73] w-24 shrink-0">代理端口</span>
                      <span className="flex-1 font-mono font-semibold text-[#1d1d1f] selectable tabular-nums">
                        {livePort ?? "如 10801（填节点池显示的本地端口）"}
                      </span>
                      {livePort ? (
                        <button
                          type="button"
                          onClick={() =>
                            copyWithFlash("step3-port", livePort, `代理端口 ${livePort}`)
                          }
                          className="btn-press inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-black/[0.04] hover:bg-black/[0.08] text-[11.5px] font-medium text-[#1d1d1f]"
                        >
                          {copiedKey === "step3-port" ? (
                            <>
                              <Check className="w-3 h-3 text-emerald-600" />
                              已复制
                            </>
                          ) : (
                            <>
                              <Copy className="w-3 h-3 opacity-70" />
                              复制
                            </>
                          )}
                        </button>
                      ) : (
                        <span className="text-[11px] text-amber-700">请先完成第 1 步</span>
                      )}
                    </div>
                    <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                      <span className="text-[#6e6e73] w-24 shrink-0">代理账号</span>
                      <span className="flex-1 text-[#86868b]">留空（不要填写）</span>
                      <span className="text-[11px] text-[#86868b]">本地免认证</span>
                    </div>
                    <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                      <span className="text-[#6e6e73] w-24 shrink-0">代理密码</span>
                      <span className="flex-1 text-[#86868b]">留空（不要填写）</span>
                      <span className="text-[11px] text-[#86868b]">本地免认证</span>
                    </div>
                  </div>
                </div>

                <ol className="list-decimal list-inside space-y-1.5 text-[13px] text-[#3a3a3c] leading-relaxed">
                  <li>
                    在 AdsPower「代理配置」中选择 <strong>「自定义」</strong>，严格按照上表填入主机和端口，<strong>账号密码务必留空</strong>。
                  </li>
                  <li>
                    点击下方的 <strong>「检查代理」</strong> 按钮，等待出现绿色提示「连接测试成功」。
                  </li>
                  <li>
                    核对检测显示的出口 IP 是否与 Isola 节点出口 IP 一致
                    {node?.lastProbe?.exitIp ? (
                      <>
                        （应为{" "}
                        <code className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 font-mono text-[12px]">
                          {node.lastProbe.exitIp}
                        </code>
                        ）
                      </>
                    ) : (
                      "（确认不是国内本机 IP 或受限地区 IP）"
                    )}
                    。
                  </li>
                </ol>

                {renderScreenshotSlot(TUTORIAL_STEPS[2])}
              </section>

              {/* ==================== STEP 4 ==================== */}
              <section
                ref={(el) => {
                  stepElsRef.current["step-4"] = el;
                }}
                className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-3.5 scroll-mt-4"
              >
                <div className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-full bg-[#0071e3] text-white text-[12px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                    4
                  </span>
                  <div>
                    <h4 className="text-[14.5px] font-semibold text-[#1d1d1f]">
                      {TUTORIAL_STEPS[3].title}
                    </h4>
                    <p className="text-[12.5px] text-[#6e6e73] mt-0.5">
                      {TUTORIAL_STEPS[3].summary}
                    </p>
                  </div>
                </div>

                <ol className="list-decimal list-inside space-y-1.5 text-[13px] text-[#3a3a3c] leading-relaxed">
                  <li>
                    向下滚动到「高级设置 / 指纹配置」，确认以下 3 项（AdsPower 默认通常已开启）：
                    <ul className="list-disc list-inside pl-5 mt-1 space-y-1 text-[12.5px] text-[#515154]">
                      <li>
                        <strong>时区 / 语言 / 地理位置</strong>：勾选 <strong>「基于 IP」</strong>（自动对齐出口所在国家）
                      </li>
                      <li>
                        <strong>WebRTC</strong>：选择 <strong>「替换」</strong> 或 <strong>「禁用」</strong>（切勿选「真实」，防止泄露本机真实 IP）
                      </li>
                      <li>
                        其余 Canvas / WebGL / 字体等保持 AdsPower 自动生成的独立指纹即可
                      </li>
                    </ul>
                  </li>
                  <li>
                    点击底部 <strong>「确定」</strong> 保存环境，回到环境列表后点击该环境右侧的 <strong>「打开」</strong> 启动浏览器窗口。
                  </li>
                  <li>
                    （可选复核）打开窗口后，可先访问{" "}
                    <button
                      type="button"
                      onClick={() =>
                        copyWithFlash(
                          "step4-check",
                          "https://ip.net.coffee/claude/",
                          "IP 检测网址"
                        )
                      }
                      className="inline-flex items-center gap-1 font-mono text-[12px] text-[#0071e3] hover:underline"
                      title="点击复制检测网址"
                    >
                      https://ip.net.coffee/claude/
                      {copiedKey === "step4-check" ? (
                        <Check className="w-3 h-3 text-emerald-600" />
                      ) : (
                        <Copy className="w-3 h-3 opacity-70" />
                      )}
                    </button>{" "}
                    确认出口 IP、地区、DNS 均正常。
                  </li>
                </ol>

                {renderScreenshotSlot(TUTORIAL_STEPS[3])}
              </section>

              {/* ==================== STEP 5 ==================== */}
              <section
                ref={(el) => {
                  stepElsRef.current["step-5"] = el;
                }}
                className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-3.5 scroll-mt-4"
              >
                <div className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-full bg-[#0071e3] text-white text-[12px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                    5
                  </span>
                  <div className="flex-1 min-w-0">
                    <h4 className="text-[14.5px] font-semibold text-[#1d1d1f]">
                      {TUTORIAL_STEPS[4].title}
                    </h4>
                    <p className="text-[12.5px] text-[#6e6e73] mt-0.5">
                      {TUTORIAL_STEPS[4].summary}
                    </p>
                  </div>
                </div>

                {oauthUrl && (
                  <div className="rounded-xl bg-[#f5f9ff] border border-[#0071e3]/20 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="text-[11.5px] font-medium text-[#1d1d1f]">
                        当前已生成的 OAuth 登录链接
                      </div>
                      <div className="text-[11px] font-mono text-[#6e6e73] truncate selectable mt-0.5">
                        {oauthUrl}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        copyWithFlash(
                          "step5-oauth",
                          oauthUrl,
                          "OAuth 登录链接（指纹浏览器）"
                        )
                      }
                      className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium shrink-0"
                    >
                      {copiedKey === "step5-oauth" ? (
                        <>
                          <Check className="w-3.5 h-3.5" />
                          已复制链接
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          复制当前登录链接
                        </>
                      )}
                    </button>
                  </div>
                )}

                <ol className="list-decimal list-inside space-y-1.5 text-[13px] text-[#3a3a3c] leading-relaxed">
                  <li>
                    点击 <strong>「复制登录链接（给指纹浏览器）」</strong>（或在上方直接复制）。
                  </li>
                  <li>
                    切换到刚才打开的 <strong>AdsPower 浏览器窗口</strong>，在顶部地址栏粘贴链接并按回车访问（<strong>严禁</strong>在日常 Safari / Chrome 中打开）。
                  </li>
                  <li>
                    按页面提示完成 Claude 账号登录（输入邮箱、填写邮箱验证码或密码登录）。
                  </li>
                  <li>
                    看到 Claude Code 授权确认页面后，点击 <strong>「Authorize / 授权」</strong> 按钮。
                  </li>
                </ol>

                {renderScreenshotSlot(TUTORIAL_STEPS[4])}
              </section>

              {/* ==================== STEP 6 ==================== */}
              <section
                ref={(el) => {
                  stepElsRef.current["step-6"] = el;
                }}
                className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-3.5 scroll-mt-4"
              >
                <div className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-full bg-[#0071e3] text-white text-[12px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                    6
                  </span>
                  <div>
                    <h4 className="text-[14.5px] font-semibold text-[#1d1d1f]">
                      {TUTORIAL_STEPS[5].title}
                    </h4>
                    <p className="text-[12.5px] text-[#6e6e73] mt-0.5">
                      {TUTORIAL_STEPS[5].summary}
                    </p>
                  </div>
                </div>

                <div className="rounded-xl bg-amber-50/85 border border-amber-200/80 px-3.5 py-2.5 flex items-start gap-2 text-[12.5px] text-amber-950">
                  <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                  <span>
                    <strong>最常见误区：</strong>点完「授权」后，浏览器会跳转到{" "}
                    <code className="font-mono text-[11.5px] bg-white/80 px-1 rounded">
                      http://localhost:xxxxx/callback?code=...
                    </code>{" "}
                    并提示 <strong>「无法访问此网站」</strong>——这<strong>完全正常</strong>，说明授权已经成功拿到 code，千万不要关掉页面！
                  </span>
                </div>

                <ol className="list-decimal list-inside space-y-1.5 text-[13px] text-[#3a3a3c] leading-relaxed">
                  <li>
                    点击 AdsPower 浏览器顶部的 <strong>地址栏</strong>，按{" "}
                    <kbd className="px-1.5 py-0.5 rounded bg-black/[0.06] font-mono text-[11.5px]">
                      ⌘A
                    </kbd>{" "}
                    全选再{" "}
                    <kbd className="px-1.5 py-0.5 rounded bg-black/[0.06] font-mono text-[11.5px]">
                      ⌘C
                    </kbd>{" "}
                    复制<strong>整条完整回调网址</strong>（如果页面直接给出了一段授权码，也可以复制该授权码）。
                  </li>
                  <li>
                    关闭本教程，回到 Isola 的登录弹窗，把复制的内容粘贴到第 2 步的「回调链接」输入框中。
                  </li>
                  <li>
                    点击 <strong>「完成登录」</strong>（或直接按回车），等待几秒换取凭据成功后，账号就会自动绑定到该独享 IP 节点。
                  </li>
                </ol>

                {renderScreenshotSlot(TUTORIAL_STEPS[5])}
              </section>

              {/* ==================== FAQ ==================== */}
              <section className="rounded-2xl bg-white border border-black/[0.07] p-5 space-y-2.5">
                <div className="flex items-center gap-2 text-[13.5px] font-semibold text-[#1d1d1f]">
                  <HelpCircle className="w-4 h-4 text-[#0071e3]" />
                  <span>常见问题排查</span>
                </div>
                <div className="divide-y divide-black/[0.06]">
                  {FAQ_ITEMS.map((item, idx) => {
                    const isOpen = openFaqIdx === idx;
                    return (
                      <div key={item.q} className="py-2 first:pt-1 last:pb-0">
                        <button
                          type="button"
                          onClick={() => setOpenFaqIdx(isOpen ? null : idx)}
                          className="w-full flex items-center justify-between gap-2 text-left text-[12.5px] font-medium text-[#1d1d1f] hover:text-[#0071e3] transition-colors"
                        >
                          <span>{item.q}</span>
                          {isOpen ? (
                            <ChevronDown className="w-4 h-4 text-[#86868b] shrink-0" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-[#86868b] shrink-0" />
                          )}
                        </button>
                        {isOpen && (
                          <p className="mt-1.5 text-[12px] text-[#515154] leading-relaxed">
                            {item.a}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            </div>
          </div>

          {/* Footer */}
          <div className="px-5 py-3 border-t border-black/[0.06] bg-[#fbfbfd] flex items-center justify-between gap-3 shrink-0">
            <span className="text-[11.5px] text-[#86868b]">
              按 Esc 可随时关闭教程，不会中断当前登录会话
            </span>
            <button
              type="button"
              onClick={onClose}
              className="btn-press px-4 py-1.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium"
            >
              我已了解，返回继续登录
            </button>
          </div>
        </div>
      </div>

      {/* Click-to-Zoom Lightbox for Screenshots */}
      {lightboxImage && (
        <div
          className="fixed inset-0 z-[70] bg-black/80 backdrop-blur-[2px] flex items-center justify-center p-6"
          onClick={() => setLightboxImage(null)}
        >
          <button
            type="button"
            onClick={() => setLightboxImage(null)}
            className="btn-press fixed top-5 right-5 p-2 rounded-full bg-white/15 hover:bg-white/25 text-white"
            title="关闭大图"
          >
            <X className="w-5 h-5" />
          </button>
          <img
            src={lightboxImage.src}
            alt={lightboxImage.alt}
            onClick={(e) => e.stopPropagation()}
            className="max-w-[92vw] max-h-[88vh] rounded-xl shadow-2xl object-contain"
          />
        </div>
      )}
    </>
  );
};
