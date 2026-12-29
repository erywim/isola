import React, { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  ArrowDownCircle,
  ArrowUpCircle,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Download,
  FileSearch,
  Fingerprint,
  KeyRound,
  Layers,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import type {
  ActionFeedback,
  AppState,
  BrowserMode,
  DownloadNetworkMode,
  EngineStatus,
  HardwareSlot,
  HardwareSlotComponentKey,
  HardwareSlotDownloadProgress,
  HardwareSlotRuntime,
  HardwareSlotSelfTestReport,
  HardwareSlotSigninSessionInfo,
  HardwareSlotsOverview,
  MagpieBridgeStatus,
} from "../types";
import { FingerprintBrowserTutorialModal } from "./FingerprintBrowserTutorialModal";

export interface HardwareSlotsSectionProps {
  state: AppState;
  engine?: EngineStatus | null;
  overview: HardwareSlotsOverview | null;
  magpieBridge: MagpieBridgeStatus | null;
  componentsPanelSignal: number;
  onPrepareComponent: (
    component: HardwareSlotComponentKey,
    downloadMode: DownloadNetworkMode,
    downloadProxy?: string | null
  ) => Promise<void>;
  onCreateSlot: (input: {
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
  onSwitchSlotMode: (slotId: string, enabled: boolean) => Promise<void>;
  onDowngradeAllSlots: () => Promise<void>;
  onUpdateSlot: (input: {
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
  onRegenerateFingerprint: (slotId: string) => Promise<void>;
  onDeleteSlot: (slotId: string) => Promise<void>;
  onStartSignin: (slotId: string) => Promise<HardwareSlotSigninSessionInfo>;
  onSubmitSignin: (slotId: string, callbackInput: string) => Promise<ActionFeedback>;
  onCancelSignin: (slotId: string) => Promise<void>;
  onLaunchSignin: (slotId: string) => Promise<void>;
  onOpenBrowser: (slotId: string, url?: string | null) => Promise<void>;
  onSelfTestSlot: (slotId: string) => Promise<HardwareSlotSelfTestReport>;
  onSyncMagpie: (slotId: string) => Promise<void>;
  onOpenNodeReport: (nodeId: string) => void;
  onCopyText: (text: string, label: string) => void;
  onGoToNodes: () => void;
  onToggleNodeLocalSocks?: (
    nodeId: string,
    enabled: boolean,
    customPort?: number | null
  ) => Promise<void>;
}

const EMPTY_SLOTS: HardwareSlot[] = [];

function formatEstimatedSize(mb: number): string {
  if (mb <= 0) return "0 MB";
  if (mb >= 1000) return `${(mb / 1024).toFixed(2)} GB`;
  return `${Math.round(mb)} MB`;
}

function formatBytesMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatSpeed(bytesPerSec: number): string {
  if (bytesPerSec <= 0) return "";
  const mb = bytesPerSec / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(1)} MB/s`;
  return `${Math.round(bytesPerSec / 1024)} KB/s`;
}

export const HardwareSlotsSection: React.FC<HardwareSlotsSectionProps> = React.memo(({
  state,
  engine = null,
  overview,
  magpieBridge,
  componentsPanelSignal,
  onPrepareComponent,
  onCreateSlot,
  onSwitchSlotMode,
  onDowngradeAllSlots,
  onUpdateSlot,
  onRegenerateFingerprint,
  onDeleteSlot,
  onStartSignin,
  onSubmitSignin,
  onCancelSignin,
  onLaunchSignin: _onLaunchSignin,
  onOpenBrowser: _onOpenBrowser,
  onSelfTestSlot,
  onSyncMagpie,
  onOpenNodeReport,
  onCopyText,
  onGoToNodes,
  onToggleNodeLocalSocks,
}) => {
  const slots = state.hardwareSlots ?? EMPTY_SLOTS;
  const components = overview?.components;
  const allReady = components?.allReady ?? false;

  const [componentsOpen, setComponentsOpen] = useState(false);
  const [downloadMode, setDownloadMode] = useState<DownloadNetworkMode>("auto");
  const [downloadProxy, setDownloadProxy] = useState("");
  const [proxyTouched, setProxyTouched] = useState(false);
  const [downloadProgress, setDownloadProgress] =
    useState<HardwareSlotDownloadProgress | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [expandedFpId, setExpandedFpId] = useState<string | null>(null);
  const [selfTests, setSelfTests] = useState<Record<string, HardwareSlotSelfTestReport>>({});
  const [confirmDeleteSlot, setConfirmDeleteSlot] = useState<HardwareSlot | null>(null);

  // In-app Docker OAuth sign-in modal state (zero Terminal popup)
  const [signinModalSlot, setSigninModalSlot] = useState<HardwareSlot | null>(null);
  const [signinSession, setSigninSession] = useState<HardwareSlotSigninSessionInfo | null>(null);
  const [signinLoading, setSigninLoading] = useState(false);
  const [signinCallbackInput, setSigninCallbackInput] = useState("");
  const [signinSubmitting, setSigninSubmitting] = useState(false);
  const [signinError, setSigninError] = useState<string | null>(null);
  const [tutorialOpen, setTutorialOpen] = useState(false);
  const signinReqIdRef = useRef(0);
  const activeSigninSlotIdRef = useRef<string | null>(null);
  const onCancelSigninRef = useRef(onCancelSignin);
  onCancelSigninRef.current = onCancelSignin;

  useEffect(() => {
    return () => {
      signinReqIdRef.current += 1;
      if (activeSigninSlotIdRef.current) {
        void onCancelSigninRef.current(activeSigninSlotIdRef.current);
        activeSigninSlotIdRef.current = null;
      }
    };
  }, []);

  const openInAppSignin = async (slot: HardwareSlot) => {
    const reqId = ++signinReqIdRef.current;
    activeSigninSlotIdRef.current = slot.id;
    setSigninModalSlot(slot);
    setSigninSession(null);
    setSigninCallbackInput("");
    setSigninError(null);
    setSigninLoading(true);
    try {
      const info = await onStartSignin(slot.id);
      if (signinReqIdRef.current !== reqId) {
        void onCancelSignin(slot.id);
        return;
      }
      setSigninSession(info);
    } catch (err) {
      if (signinReqIdRef.current !== reqId) return;
      setSigninError(String(err));
    } finally {
      if (signinReqIdRef.current === reqId) {
        setSigninLoading(false);
      }
    }
  };

  const closeInAppSignin = () => {
    signinReqIdRef.current += 1;
    const slotId = signinModalSlot?.id ?? activeSigninSlotIdRef.current;
    activeSigninSlotIdRef.current = null;
    setSigninModalSlot(null);
    setSigninSession(null);
    setSigninCallbackInput("");
    setSigninError(null);
    setSigninLoading(false);
    setSigninSubmitting(false);
    setTutorialOpen(false);
    if (slotId) {
      void onCancelSignin(slotId);
    }
  };

  const handleSubmitInAppSignin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!signinModalSlot || !signinCallbackInput.trim()) return;
    setSigninSubmitting(true);
    setSigninError(null);
    try {
      const res = await onSubmitSignin(signinModalSlot.id, signinCallbackInput.trim());
      if (res.ok) {
        signinReqIdRef.current += 1;
        activeSigninSlotIdRef.current = null;
        setSigninModalSlot(null);
        setSigninSession(null);
        setSigninCallbackInput("");
        setSigninError(null);
      } else {
        setSigninError(res.detail || res.message);
      }
    } catch (err) {
      setSigninError(String(err));
    } finally {
      setSigninSubmitting(false);
    }
  };

  // Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<HardwareSlot | null>(null);
  const [name, setName] = useState("");
  const [alias, setAlias] = useState("");
  const [nodeId, setNodeId] = useState("");
  const [timezone, setTimezone] = useState("");
  const [browserMode, setBrowserMode] = useState<BrowserMode>("copy_url");
  const [joinUnifiedGroup, setJoinUnifiedGroup] = useState(true);
  const [hideSingleProvider, setHideSingleProvider] = useState(false);
  const [startImmediately, setStartImmediately] = useState(true);
  const [cpus, setCpus] = useState(2);
  const [memoryMb, setMemoryMb] = useState(1024);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!proxyTouched && components?.downloadProxyHint) {
      setDownloadProxy(components.downloadProxyHint);
    }
  }, [components?.downloadProxyHint, proxyTouched]);

  useEffect(() => {
    if (componentsPanelSignal > 0) {
      setComponentsOpen(true);
    }
  }, [componentsPanelSignal]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    let lastEmitAt = 0;
    let pending: HardwareSlotDownloadProgress | null = null;
    let flushTimer: number | null = null;

    const flush = () => {
      flushTimer = null;
      if (!active || !pending) return;
      const next = pending;
      pending = null;
      lastEmitAt = performance.now();
      setDownloadProgress(next);
    };

    void listen<HardwareSlotDownloadProgress>(
      "hardware-slot-download-progress",
      (event) => {
        if (!active) return;
        const p = event.payload;
        const now = performance.now();
        const isMilestone =
          p.stage !== "downloading" ||
          (p.totalBytes != null && p.totalBytes > 0 && p.downloadedBytes >= p.totalBytes);
        if (isMilestone || now - lastEmitAt >= 100) {
          if (flushTimer !== null) {
            window.clearTimeout(flushTimer);
            flushTimer = null;
          }
          pending = null;
          lastEmitAt = now;
          setDownloadProgress(p);
        } else {
          pending = p;
          if (flushTimer === null) {
            flushTimer = window.setTimeout(flush, Math.max(16, 100 - (now - lastEmitAt)));
          }
        }
      }
    )
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});
    return () => {
      active = false;
      if (flushTimer !== null) window.clearTimeout(flushTimer);
      if (unlisten) unlisten();
    };
  }, []);

  // Real measured download estimates (arm64 vs amd64)
  const sizeEstimates = useMemo(() => {
    const isAmd64 = components?.dockerArch === "amd64";
    const dockerMb = 550; // Docker.dmg (~577 MB)
    const singboxMb = isAmd64 ? 30 : 28; // sing-box linux tar.gz
    const magpieMb = isAmd64 ? 126 : 116; // magpie-cli-linux-{arch}
    const claudeMb = isAmd64 ? 311 : 334; // official Linux claude binary (via residential proxy)
    const imagesMb = 45; // debian:13-slim base layer + apt packages

    const dockerPresent = Boolean(
      components?.dockerRunning || components?.dockerAppInstalled
    );
    const remainingMb = components
      ? (dockerPresent ? 0 : dockerMb) +
        (components.singboxLinuxReady ? 0 : singboxMb) +
        (components.magpieLinuxReady ? 0 : magpieMb) +
        (components.claudeLinuxReady ? 0 : claudeMb) +
        (components.egressImageReady && components.slotImageReady ? 0 : imagesMb)
      : dockerMb + singboxMb + magpieMb + claudeMb + imagesMb;

    const remainingResidentialMb =
      components && components.claudeLinuxReady ? 0 : claudeMb;

    return {
      dockerMb,
      singboxMb,
      magpieMb,
      claudeMb,
      imagesMb,
      remainingMb,
      remainingResidentialMb,
    };
  }, [components]);

  const runtimeMap = useMemo(() => {
    const m = new Map<string, HardwareSlotRuntime>();
    for (const r of overview?.slots ?? []) {
      m.set(r.slotId, r);
    }
    return m;
  }, [overview?.slots]);

  const nodeMap = useMemo(() => {
    return new Map(state.nodes.map((n) => [n.id, n]));
  }, [state.nodes]);

  const claudeNodeUsage = useMemo(() => {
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
    for (const s of slots) {
      if (s.enabled && s.nodeId) {
        const list = m.get(s.nodeId) ?? [];
        list.push(`硬件槽 ${s.name}`);
        m.set(s.nodeId, list);
      }
    }
    return m;
  }, [state.accounts, magpieBridge?.accounts, slots]);

  const otherProviderUsage = useMemo(() => {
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

  const runBusy = async (key: string, fn: () => Promise<void>) => {
    setBusyKey(key);
    try {
      await fn();
    } finally {
      setBusyKey(null);
      if (key.startsWith("prep-")) {
        setDownloadProgress(null);
      }
    }
  };

  const triggerPrepare = (
    key: string,
    component: HardwareSlotComponentKey
  ) => {
    const px = downloadMode === "proxy" ? downloadProxy || null : null;
    void runBusy(key, () => onPrepareComponent(component, downloadMode, px));
  };

  const openCreateModal = () => {
    if (!allReady) {
      setComponentsOpen(true);
    }
    setEditing(null);
    const nextIdx = slots.length + 1;
    const freeNode =
      state.nodes.find((n) => !claudeNodeUsage.has(n.id)) ?? state.nodes[0];
    setName(`硬件槽 ${nextIdx}`);
    setAlias(`slot${nextIdx}`);
    setNodeId(freeNode?.id ?? "");
    setTimezone(freeNode?.lastProbe?.timezone ?? "");
    setBrowserMode("copy_url");
    setJoinUnifiedGroup(true);
    setHideSingleProvider(false);
    setStartImmediately(allReady);
    setCpus(2);
    setMemoryMb(1024);
    setModalOpen(true);
  };

  const openEditModal = (slot: HardwareSlot) => {
    setEditing(slot);
    setName(slot.name);
    setAlias(slot.alias);
    setNodeId(slot.nodeId ?? "");
    setTimezone(slot.timezone ?? "");
    setBrowserMode("copy_url");
    setJoinUnifiedGroup(Boolean(slot.magpieGroupId));
    setHideSingleProvider(slot.hideSingleProvider);
    setStartImmediately(slot.enabled);
    setCpus(slot.fingerprint.cpus || 2);
    setMemoryMb(slot.fingerprint.memoryMb || 1024);
    setModalOpen(true);
  };

  const handleSubmitModal = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      if (editing) {
        await onUpdateSlot({
          id: editing.id,
          name,
          nodeId: nodeId || null,
          timezone: timezone.trim() || null,
          browserMode,
          joinUnifiedGroup,
          hideSingleProvider,
          cpus,
          memoryMb,
        });
      } else {
        if (!nodeId) return;
        await onCreateSlot({
          name,
          alias,
          nodeId,
          timezone: timezone.trim() || null,
          browserMode,
          joinUnifiedGroup,
          hideSingleProvider,
          startImmediately,
          cpus,
          memoryMb,
        });
      }
      setModalOpen(false);
    } finally {
      setSubmitting(false);
    }
  };

  const dockerInstalledOrRunning = Boolean(
    components?.dockerRunning || components?.dockerAppInstalled
  );
  const readyComponentCount = components
    ? [
        components.dockerRunning,
        components.singboxLinuxReady,
        components.magpieLinuxReady,
        components.claudeLinuxReady,
        components.egressImageReady && components.slotImageReady,
      ].filter(Boolean).length
    : 0;

  return (
    <section id="hardware-slots-section" className="space-y-2.5">
      {/* Calm Section Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-1">
        <div className="flex items-center gap-2">
          <h2 className="text-[13px] font-semibold text-[#1d1d1f]">
            硬件隔离槽
          </h2>
          <span className="text-[11px] text-[#86868b]">进阶 · Docker</span>
          {(overview?.activeCount ?? 0) > 0 && (
            <span className="inline-flex items-center gap-1.5 text-[12px] text-emerald-700">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
              {overview?.activeCount}/{overview?.totalCount} 运行中
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {(overview?.activeCount ?? 0) > 0 && (
            <button
              onClick={() => runBusy("downgrade-all", onDowngradeAllSlots)}
              disabled={busyKey !== null}
              className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 text-[12px] font-medium disabled:opacity-50"
              title="全部降级回本机模式（保留硬件指纹与槽内登录卷）"
            >
              {busyKey === "downgrade-all" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <ArrowDownCircle className="w-3.5 h-3.5" />
              )}
              全部降级
            </button>
          )}

          <button
            onClick={() => setComponentsOpen((v) => !v)}
            className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium ${
              componentsOpen
                ? "bg-black/[0.08] text-[#1d1d1f]"
                : "bg-black/[0.04] hover:bg-black/[0.08] text-[#424245]"
            }`}
          >
            <Download className="w-3.5 h-3.5 opacity-75" />
            {allReady
              ? "组件"
              : `组件 ${readyComponentCount}/5`}
            {componentsOpen ? (
              <ChevronUp className="w-3 h-3 opacity-60" />
            ) : (
              <ChevronDown className="w-3 h-3 opacity-60" />
            )}
          </button>

          <button
            onClick={openCreateModal}
            disabled={state.nodes.length === 0 || busyKey !== null}
            className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" />
            新建槽位
          </button>
        </div>
      </div>

      {/* Collapsible Component Readiness & Estimated Download Panel */}
      {componentsOpen && (
        <div className="mac-card rounded-2xl p-4 space-y-3 bg-[#fbfbfd]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-baseline gap-2 flex-wrap">
              <span className="text-[13px] font-semibold text-[#1d1d1f]">
                组件准备
              </span>
              <span className="text-[12px] text-[#6e6e73] tabular-nums">
                {allReady
                  ? "已全部就绪"
                  : sizeEstimates.remainingMb > 0
                  ? `预估下载 ≈ ${formatEstimatedSize(sizeEstimates.remainingMb)}`
                  : "无需下载，启动 Docker 即可"}
              </span>
            </div>

            {!allReady && (
              <button
                onClick={() => triggerPrepare("prep-all", "all")}
                disabled={busyKey !== null}
                className="btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-50"
              >
                {busyKey === "prep-all" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Download className="w-3.5 h-3.5" />
                )}
                {busyKey === "prep-all"
                  ? "准备中..."
                  : sizeEstimates.remainingMb > 0
                  ? `一键准备（约 ${formatEstimatedSize(sizeEstimates.remainingMb)}）`
                  : "一键准备"}
              </button>
            )}
          </div>

          {/* Live Download / Build Progress Strip */}
          {busyKey?.startsWith("prep-") && downloadProgress && (
            <div className="rounded-xl bg-white border border-black/[0.06] px-3.5 py-2.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[12px] tabular-nums">
                <div className="flex items-center gap-2 min-w-0">
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#0071e3] shrink-0" />
                  <span className="font-medium text-[#1d1d1f] truncate">
                    {downloadProgress.label}
                  </span>
                  <span className="text-[#86868b] shrink-0">
                    · {downloadProgress.route}
                  </span>
                </div>
                <div className="text-[11.5px] font-mono text-[#515154] shrink-0">
                  {downloadProgress.stage === "probing"
                    ? "测速选路中..."
                    : downloadProgress.stage === "verifying"
                    ? "校验 SHA-256..."
                    : downloadProgress.stage === "building"
                    ? `构建中 (${downloadProgress.downloadedBytes}/${downloadProgress.totalBytes ?? 2})`
                    : downloadProgress.totalBytes
                    ? `${formatBytesMb(downloadProgress.downloadedBytes)} / ${formatBytesMb(
                        downloadProgress.totalBytes
                      )}${
                        downloadProgress.speedBytesPerSec > 0
                          ? ` · ${formatSpeed(downloadProgress.speedBytesPerSec)}`
                          : ""
                      }`
                    : `${formatBytesMb(downloadProgress.downloadedBytes)}${
                        downloadProgress.speedBytesPerSec > 0
                          ? ` · ${formatSpeed(downloadProgress.speedBytesPerSec)}`
                          : ""
                      }`}
                </div>
              </div>
              <div className="h-1.5 w-full rounded-full bg-black/[0.06] overflow-hidden">
                {downloadProgress.stage === "downloading" &&
                downloadProgress.totalBytes &&
                downloadProgress.totalBytes > 0 ? (
                  <div
                    className="h-full w-full rounded-full bg-[#0071e3] origin-left transition-transform duration-200"
                    style={{
                      transform: `scaleX(${Math.min(
                        1,
                        downloadProgress.downloadedBytes / downloadProgress.totalBytes
                      )})`,
                    }}
                  />
                ) : (
                  <div className="h-full w-1/3 rounded-full bg-[#0071e3]/75 animate-pulse" />
                )}
              </div>
            </div>
          )}

          {/* 5 Clean Component Rows with Estimated Download Size */}
          <div className="rounded-xl bg-white border border-black/[0.06] divide-y divide-black/[0.05] text-[12.5px]">
            {/* 1. Docker / OrbStack */}
            <div className="px-3.5 py-2 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    components?.dockerRunning
                      ? "bg-emerald-500"
                      : "bg-amber-400"
                  }`}
                />
                <span className="font-medium text-[#1d1d1f] shrink-0">
                  Docker / OrbStack
                </span>
                <span className="text-[11.5px] text-[#86868b] truncate">
                  {components?.dockerRunning
                    ? `${components.dockerVersion ?? "运行中"} · ${components.dockerArch ?? "未知"}`
                    : components?.dockerAppInstalled
                    ? "已安装 · 未启动"
                    : "未安装"}
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-[11.5px] font-mono text-[#86868b] tabular-nums">
                  {dockerInstalledOrRunning
                    ? "已安装"
                    : `≈ ${formatEstimatedSize(sizeEstimates.dockerMb)}`}
                </span>
                {!dockerInstalledOrRunning ? (
                  <button
                    onClick={() => triggerPrepare("prep-docker", "docker")}
                    disabled={busyKey !== null}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[11.5px] font-medium disabled:opacity-50"
                  >
                    {busyKey === "prep-docker" && (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    )}
                    安装
                  </button>
                ) : !components?.dockerRunning ? (
                  <button
                    onClick={() => triggerPrepare("prep-start-docker", "start_docker")}
                    disabled={busyKey !== null}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[11.5px] font-medium disabled:opacity-50"
                  >
                    {busyKey === "prep-start-docker" ? (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    ) : (
                      <Play className="w-3 h-3" />
                    )}
                    启动
                  </button>
                ) : (
                  <span className="text-[11.5px] text-emerald-700 font-medium w-10 text-right">
                    就绪
                  </span>
                )}
              </div>
            </div>

            {/* 2. Linux sing-box */}
            <div className="px-3.5 py-2 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    components?.singboxLinuxReady ? "bg-emerald-500" : "bg-amber-400"
                  }`}
                />
                <span className="font-medium text-[#1d1d1f] shrink-0">
                  Linux sing-box
                </span>
                <span className="text-[11.5px] text-[#86868b] truncate">
                  {components?.singboxLinuxReady
                    ? components.singboxLinuxVersion ?? "已缓存"
                    : "出口容器网关"}
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-[11.5px] font-mono text-[#86868b] tabular-nums">
                  ≈ {formatEstimatedSize(sizeEstimates.singboxMb)}
                </span>
                <button
                  onClick={() => triggerPrepare("prep-singbox", "singbox_linux")}
                  disabled={busyKey !== null}
                  className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium disabled:opacity-50 ${
                    components?.singboxLinuxReady
                      ? "bg-black/[0.04] hover:bg-black/[0.08] text-[#515154]"
                      : "bg-[#0071e3] hover:bg-[#0077ed] text-white"
                  }`}
                >
                  {busyKey === "prep-singbox" && (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  )}
                  {components?.singboxLinuxReady ? "更新" : "下载"}
                </button>
              </div>
            </div>

            {/* 3. Linux magpie-cli */}
            <div className="px-3.5 py-2 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    components?.magpieLinuxReady ? "bg-emerald-500" : "bg-amber-400"
                  }`}
                />
                <span className="font-medium text-[#1d1d1f] shrink-0">
                  Linux magpie-cli
                </span>
                <span className="text-[11.5px] text-[#86868b] truncate">
                  {components?.magpieLinuxReady
                    ? components.magpieLinuxVersion ?? "已校验"
                    : "槽内远端网关"}
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-[11.5px] font-mono text-[#86868b] tabular-nums">
                  ≈ {formatEstimatedSize(sizeEstimates.magpieMb)}
                </span>
                <button
                  onClick={() => triggerPrepare("prep-magpie", "magpie_linux")}
                  disabled={busyKey !== null}
                  className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium disabled:opacity-50 ${
                    components?.magpieLinuxReady
                      ? "bg-black/[0.04] hover:bg-black/[0.08] text-[#515154]"
                      : "bg-[#0071e3] hover:bg-[#0077ed] text-white"
                  }`}
                >
                  {busyKey === "prep-magpie" && (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  )}
                  {components?.magpieLinuxReady ? "更新" : "下载"}
                </button>
              </div>
            </div>

            {/* 4. Official Linux claude CLI */}
            <div className="px-3.5 py-2 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    components?.claudeLinuxReady ? "bg-emerald-500" : "bg-amber-400"
                  }`}
                />
                <span className="font-medium text-[#1d1d1f] shrink-0">
                  Linux claude
                </span>
                <span
                  className="text-[11.5px] text-[#86868b] truncate"
                  title="官方公开 CDN 静态二进制（不含任何账号凭证），只经住宅节点下载，下载后校验官方 manifest SHA-256"
                >
                  {components?.claudeLinuxReady
                    ? `v${components.claudeLinuxVersion ?? "latest"}`
                    : "官方原生二进制"}
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-[11.5px] font-mono text-[#86868b] tabular-nums">
                  ≈ {formatEstimatedSize(sizeEstimates.claudeMb)}
                </span>
                <button
                  onClick={() => triggerPrepare("prep-claude", "claude_linux")}
                  disabled={busyKey !== null}
                  className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium disabled:opacity-40 ${
                    components?.claudeLinuxReady
                      ? "bg-black/[0.04] hover:bg-black/[0.08] text-[#515154]"
                      : "bg-[#0071e3] hover:bg-[#0077ed] text-white"
                  }`}
                >
                  {busyKey === "prep-claude" && (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  )}
                  {components?.claudeLinuxReady ? "更新" : "下载"}
                </button>
              </div>
            </div>

            {/* 5. Local Docker Images */}
            <div className="px-3.5 py-2 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    components?.egressImageReady && components?.slotImageReady
                      ? "bg-emerald-500"
                      : "bg-amber-400"
                  }`}
                />
                <span className="font-medium text-[#1d1d1f] shrink-0">
                  本地隔离镜像
                </span>
                <span className="text-[11.5px] text-[#86868b] truncate">
                  {components?.egressImageReady && components?.slotImageReady
                    ? "egress + slot 已就绪"
                    : "debian:13-slim 基础层"}
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-[11.5px] font-mono text-[#86868b] tabular-nums">
                  ≈ {formatEstimatedSize(sizeEstimates.imagesMb)}
                </span>
                <button
                  onClick={() => triggerPrepare("prep-images", "images")}
                  disabled={
                    busyKey !== null ||
                    !components?.dockerRunning ||
                    !components?.singboxLinuxReady ||
                    !components?.magpieLinuxReady ||
                    !components?.claudeLinuxReady
                  }
                  className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium disabled:opacity-40 ${
                    components?.egressImageReady && components?.slotImageReady
                      ? "bg-black/[0.04] hover:bg-black/[0.08] text-[#515154]"
                      : "bg-[#0071e3] hover:bg-[#0077ed] text-white"
                  }`}
                >
                  {busyKey === "prep-images" ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <Layers className="w-3 h-3" />
                  )}
                  {components?.egressImageReady && components?.slotImageReady
                    ? "重建"
                    : "构建"}
                </button>
              </div>
            </div>
          </div>

          {/* Claude traffic never follows the selector below: node port only (backend enforced). */}
          <div className="rounded-lg bg-amber-50 border border-amber-200/70 px-2.5 py-1.5 text-[11.5px] text-amber-800">
            Linux claude 只经住宅节点下载，会消耗住宅流量（约 {formatEstimatedSize(sizeEstimates.claudeMb)}
            ）；节点不可用时直接失败，不会改走直连。
          </div>

          {/* Clean 3-Mode Download Network Selector (Auto / Direct / Proxy) */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[#6e6e73] px-0.5">
            <div className="flex items-center gap-2">
              <span className="shrink-0">其他组件下载网络</span>
              <div className="inline-flex rounded-lg bg-black/[0.05] p-0.5">
                {(
                  [
                    { id: "auto", label: "自动" },
                    { id: "direct", label: "直连" },
                    { id: "proxy", label: "代理" },
                  ] as { id: DownloadNetworkMode; label: string }[]
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setDownloadMode(opt.id)}
                    className={`px-2.5 py-0.5 rounded-md text-[11.5px] font-medium transition-colors ${
                      downloadMode === opt.id
                        ? "bg-white text-[#1d1d1f] shadow-xs"
                        : "text-[#6e6e73] hover:text-[#1d1d1f]"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            {downloadMode === "proxy" ? (
              <input
                value={downloadProxy}
                onChange={(e) => {
                  setProxyTouched(true);
                  setDownloadProxy(e.target.value);
                }}
                placeholder={
                  components?.downloadProxyHint ?? "普通代理（如 http://127.0.0.1:7897，不走住宅节点）"
                }
                className="flex-1 min-w-[200px] max-w-[320px] rounded-lg bg-white border border-black/[0.08] px-2.5 py-1 font-mono text-[11.5px] text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/20"
              />
            ) : (
              <span className="text-[11px] text-[#86868b]">
                {downloadMode === "auto"
                  ? "直连/TUN 优先，不通切本机普通代理（不消耗住宅流量）"
                  : "强制直连，不走任何代理"}
              </span>
            )}
          </div>
        </div>
      )}

      {/* Slots List (hide redundant empty card while component drawer is already open) */}
      {slots.length === 0 ? (
        !componentsOpen && (
          <div className="mac-card rounded-2xl px-4 py-4 flex flex-wrap items-center justify-between gap-3">
            <span className="text-[12.5px] text-[#6e6e73]">
              {allReady
                ? "点击右上角「新建槽位」，或在上方 Magpie 账号行一键升级（与本机共存，随时可降级）。"
                : "独立 Linux 容器隔离硬件与网络，与本机 Magpie 无感共存，随时可无损降级。"}
            </span>
            {!allReady && (
              <button
                onClick={() => setComponentsOpen(true)}
                className="btn-press shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium tabular-nums"
              >
                <Download className="w-3.5 h-3.5 text-[#0071e3]" />
                {sizeEstimates.remainingMb > 0
                  ? `准备组件 · 约 ${formatEstimatedSize(sizeEstimates.remainingMb)}`
                  : "启动 Docker 组件"}
              </button>
            )}
            {allReady && state.nodes.length === 0 && (
              <button
                onClick={onGoToNodes}
                className="btn-press shrink-0 px-2.5 py-1 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12px] font-medium"
              >
                去节点池
              </button>
            )}
          </div>
        )
      ) : (
        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
          {slots.map((slot) => {
            const rt = runtimeMap.get(slot.id);
            const node = slot.nodeId ? nodeMap.get(slot.nodeId) : undefined;
            const healthy = Boolean(
              slot.enabled &&
                rt?.egressRunning &&
                rt?.slotRunning &&
                rt?.networkInternalVerified &&
                rt?.gatewayListening
            );
            const hasConflict = (rt?.ipConflictWith.length ?? 0) > 0;
            const fpOpen = expandedFpId === slot.id;
            const report = selfTests[slot.id];
            const fpOk = Boolean(
              report?.machineIdVerified &&
                report?.hostnameVerified &&
                report?.macVerified &&
                report?.dmiVerified
            );

            return (
              <div key={slot.id} className="px-4 py-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  {/* Left: Calm Identity & Status */}
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          !slot.enabled
                            ? "bg-slate-300"
                            : healthy
                            ? "bg-emerald-500"
                            : "bg-amber-500"
                        }`}
                      />
                      <span className="text-[14px] font-semibold text-[#1d1d1f] truncate">
                        {slot.name}
                      </span>
                      <button
                        onClick={() =>
                          onCopyText(slot.magpieProviderId, "Provider ID")
                        }
                        className="btn-press inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/[0.04] hover:bg-black/[0.08] font-mono text-[11px] text-[#515154]"
                        title="复制 Magpie Provider ID"
                      >
                        {slot.magpieProviderId}
                        <Copy className="w-2.5 h-2.5 opacity-60" />
                      </button>
                      {!slot.enabled && (
                        <span className="text-[11px] text-[#86868b]">已降级</span>
                      )}
                      {slot.sourceMagpieDirHash && (
                        <span className="text-[11px] text-sky-700 bg-sky-50 px-1.5 py-0.5 rounded font-medium">
                          本机升级
                        </span>
                      )}
                    </div>

                    <div className="text-[12px] text-[#86868b] pl-4 mt-0.5 flex items-center gap-1.5 flex-wrap tabular-nums">
                      <span
                        className={
                          rt?.loggedIn
                            ? "text-emerald-700"
                            : slot.enabled
                            ? "text-amber-700"
                            : ""
                        }
                      >
                        {rt?.loggedIn
                          ? rt.loggedInEmailMasked ?? "已登录"
                          : "待登录"}
                      </span>
                      <span>·</span>
                      <span className="font-mono text-[#515154]">
                        :{slot.gatewayPort ?? "—"}
                      </span>
                      {(rt?.exitIp ?? node?.lastProbe?.exitIp) && (
                        <>
                          <span>·</span>
                          <span className="font-mono text-emerald-700">
                            {rt?.exitIp ?? node?.lastProbe?.exitIp}
                          </span>
                        </>
                      )}
                      {node && (
                        <>
                          <span>·</span>
                          <span>{node.name}</span>
                        </>
                      )}
                      {slot.enabled && rt?.magpieRegistered && (
                        <>
                          <span>·</span>
                          <span className="text-[#515154]">
                            {rt.magpieGroupJoined ? "group/cph-hw-claude" : "Magpie"}
                          </span>
                        </>
                      )}
                      {(rt?.sharedWithOtherProviders.length ?? 0) > 0 && (
                        <>
                          <span>·</span>
                          <span className="px-1.5 py-0.2 rounded bg-violet-50 text-violet-700 text-[11px] font-medium">
                            共用：{rt!.sharedWithOtherProviders.join("/")}
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Right: Compact Icon-First Toolbar */}
                  <div className="flex items-center gap-1 shrink-0">
                    {slot.enabled ? (
                      <>
                        {!rt?.loggedIn ? (
                          <button
                            onClick={() => void openInAppSignin(slot)}
                            disabled={busyKey !== null}
                            className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium disabled:opacity-45"
                            title="生成官方 OAuth 登录链接（软件内完成，不弹终端）"
                          >
                            <KeyRound className="w-3.5 h-3.5" />
                            登录
                          </button>
                        ) : (
                          <button
                            onClick={() => void openInAppSignin(slot)}
                            disabled={busyKey !== null}
                            className="btn-press p-1.5 rounded-lg hover:bg-[#0071e3]/10 text-[#0071e3] disabled:opacity-40"
                            title="重新 OAuth 登录（软件内完成，不弹终端）"
                          >
                            <KeyRound className="w-4 h-4" />
                          </button>
                        )}

                        <button
                          onClick={() =>
                            runBusy(`selftest-${slot.id}`, async () => {
                              const res = await onSelfTestSlot(slot.id);
                              setSelfTests((prev) => ({ ...prev, [slot.id]: res }));
                            })
                          }
                          disabled={busyKey !== null}
                          className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#0071e3] disabled:opacity-40"
                          title="5 项隔离实测（直连断绝 / 出口 IP / 遥测拦截 / 硬件指纹 / 网关）"
                        >
                          {busyKey === `selftest-${slot.id}` ? (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          ) : (
                            <ShieldCheck className="w-4 h-4" />
                          )}
                        </button>

                        {overview?.hostMagpieInstalled && (
                          <button
                            onClick={() =>
                              runBusy(`sync-${slot.id}`, () =>
                                onSyncMagpie(slot.id)
                              )
                            }
                            disabled={busyKey !== null}
                            className={`btn-press p-1.5 rounded-lg disabled:opacity-40 ${
                              rt?.magpieRegistered
                                ? "hover:bg-black/[0.05] text-[#6e6e73]"
                                : "bg-amber-50 hover:bg-amber-100 text-amber-700"
                            }`}
                            title={
                              rt?.magpieRegistered
                                ? "刷新宿主机 Magpie 远端模型"
                                : "同步注册到宿主机 Magpie"
                            }
                          >
                            {busyKey === `sync-${slot.id}` ? (
                              <Loader2 className="w-4 h-4 animate-spin" />
                            ) : (
                              <RefreshCw className="w-4 h-4" />
                            )}
                          </button>
                        )}

                        <button
                          onClick={() =>
                            runBusy(`downgrade-${slot.id}`, () =>
                              onSwitchSlotMode(slot.id, false)
                            )
                          }
                          disabled={busyKey !== null}
                          className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-800 text-[12px] font-medium disabled:opacity-45"
                          title="一键无损降级回本机模式（保留指纹与登录卷）"
                        >
                          {busyKey === `downgrade-${slot.id}` ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <ArrowDownCircle className="w-3.5 h-3.5" />
                          )}
                          降级
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          onClick={() => {
                            if (!allReady) {
                              setComponentsOpen(true);
                              return;
                            }
                            void runBusy(`enable-${slot.id}`, () =>
                              onSwitchSlotMode(slot.id, true)
                            );
                          }}
                          disabled={busyKey !== null || !slot.nodeId}
                          className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[12px] font-medium disabled:opacity-45"
                          title={allReady ? "一键启用硬件隔离槽" : "请先准备组件"}
                        >
                          {busyKey === `enable-${slot.id}` ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <ArrowUpCircle className="w-3.5 h-3.5" />
                          )}
                          启用
                        </button>
                        <button
                          onClick={() =>
                            runBusy(`regen-${slot.id}`, () =>
                              onRegenerateFingerprint(slot.id)
                            )
                          }
                          disabled={busyKey !== null}
                          className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] disabled:opacity-40"
                          title="重新生成硬件指纹"
                        >
                          {busyKey === `regen-${slot.id}` ? (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          ) : (
                            <Fingerprint className="w-4 h-4" />
                          )}
                        </button>
                      </>
                    )}

                    <button
                      onClick={() =>
                        setExpandedFpId((prev) =>
                          prev === slot.id ? null : slot.id
                        )
                      }
                      className={`btn-press p-1.5 rounded-lg ${
                        fpOpen
                          ? "bg-[#0071e3]/10 text-[#0071e3]"
                          : "hover:bg-black/[0.05] text-[#6e6e73]"
                      }`}
                      title="查看硬件指纹"
                    >
                      <Cpu className="w-4 h-4" />
                    </button>

                    {node && (
                      <button
                        onClick={() => onOpenNodeReport(node.id)}
                        className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3]"
                        title="查看节点 IP 报告"
                      >
                        <FileSearch className="w-4 h-4" />
                      </button>
                    )}

                    <button
                      onClick={() => openEditModal(slot)}
                      className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#86868b] hover:text-[#1d1d1f]"
                      title="设置"
                    >
                      <Settings2 className="w-4 h-4" />
                    </button>

                    <button
                      onClick={() => setConfirmDeleteSlot(slot)}
                      disabled={busyKey !== null}
                      className="btn-press p-1.5 rounded-lg hover:bg-rose-50 text-[#86868b] hover:text-rose-600 disabled:opacity-40"
                      title="删除"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                {/* Live Warning / Conflict */}
                {slot.enabled && rt && !healthy && (
                  <div className="pl-4 text-[12px] text-amber-800 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-600" />
                    <span>{rt.detail}</span>
                  </div>
                )}
                {hasConflict && (
                  <div className="pl-4 text-[12px] text-rose-600 flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                    <span>与 {rt!.ipConflictWith.join("、")} 共用同一 IP，建议更换节点</span>
                  </div>
                )}

                {/* Expandable Hardware Fingerprint Profile */}
                {fpOpen && (
                  <div className="ml-4 rounded-xl bg-[#f5f5f7]/80 border border-black/[0.05] px-3.5 py-2.5 text-[11.5px] grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-1.5">
                    <div>
                      <span className="text-[#86868b]">machine-id </span>
                      <span className="font-mono text-[#1d1d1f] break-all selectable">
                        {slot.fingerprint.machineId}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#86868b]">主机名 </span>
                      <span className="font-mono text-[#1d1d1f] selectable">
                        {slot.fingerprint.hostname}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#86868b]">MAC </span>
                      <span className="font-mono text-[#1d1d1f] selectable">
                        {slot.fingerprint.macAddress}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#86868b]">机型 </span>
                      <span className="text-[#1d1d1f]">
                        {slot.fingerprint.sysVendor} {slot.fingerprint.productName}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#86868b]">内网 </span>
                      <span className="font-mono text-[#1d1d1f]">
                        172.30.{slot.subnetOctet}.0/29
                      </span>
                    </div>
                    <div>
                      <span className="text-[#86868b]">配额 </span>
                      <span className="font-mono text-[#1d1d1f]">
                        {slot.fingerprint.cpus}C / {slot.fingerprint.memoryMb}MB · {slot.timezone ?? "UTC"}
                      </span>
                    </div>
                  </div>
                )}

                {/* Compact 5-Item Self-Test Strip */}
                {report && (
                  <div className="ml-4 rounded-xl bg-[#f5f5f7]/80 border border-black/[0.06] px-3 py-2 flex items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
                      <CheckCircle2
                        className={`w-3.5 h-3.5 shrink-0 ${
                          report.ok ? "text-emerald-600" : "text-amber-600"
                        }`}
                      />
                      <span
                        className={`px-2 py-0.5 rounded-md ${
                          report.directEgressBlocked
                            ? "bg-emerald-50 text-emerald-700"
                            : "bg-rose-50 text-rose-700"
                        }`}
                      >
                        直连断绝 {report.directEgressBlocked ? "✓" : "✗"}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-md font-mono ${
                          report.proxiedExitIp
                            ? "bg-emerald-50 text-emerald-700"
                            : "bg-rose-50 text-rose-700"
                        }`}
                      >
                        出口 {report.proxiedExitIp ?? "失败"}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-md ${
                          report.telemetryBlocked
                            ? "bg-emerald-50 text-emerald-700"
                            : "bg-rose-50 text-rose-700"
                        }`}
                      >
                        遥测拦截 {report.telemetryBlocked ? "✓" : "✗"}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-md ${
                          fpOk
                            ? "bg-emerald-50 text-emerald-700"
                            : "bg-rose-50 text-rose-700"
                        }`}
                      >
                        指纹 {fpOk ? "✓" : "✗"}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-md ${
                          report.gatewayHealthy
                            ? "bg-emerald-50 text-emerald-700"
                            : "bg-rose-50 text-rose-700"
                        }`}
                      >
                        网关 {report.gatewayHealthy ? "✓" : "✗"}
                      </span>
                    </div>
                    <button
                      onClick={() =>
                        setSelfTests((prev) => {
                          const next = { ...prev };
                          delete next[slot.id];
                          return next;
                        })
                      }
                      className="p-0.5 rounded hover:bg-black/[0.06] text-[#86868b] shrink-0"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Confirm Delete Modal */}
      {confirmDeleteSlot && (
        <div className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4">
          <div className="mac-card modal-enter w-full max-w-md rounded-2xl p-5 space-y-4">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-xl bg-rose-50 text-rose-600 shrink-0">
                <Trash2 className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-[15px] font-semibold text-[#1d1d1f]">
                  删除硬件槽「{confirmDeleteSlot.name}」？
                </h3>
                <p className="text-[12.5px] text-[#515154] mt-1 leading-relaxed">
                  将销毁容器与槽内登录卷（不影响本机原有 Magpie 账号）。如仅临时切回本机，点「降级」即可保留数据。
                </p>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteSlot(null)}
                className="btn-press px-3.5 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#1d1d1f]"
              >
                取消
              </button>
              <button
                type="button"
                onClick={async () => {
                  const target = confirmDeleteSlot;
                  setConfirmDeleteSlot(null);
                  await runBusy(`delete-${target.id}`, () =>
                    onDeleteSlot(target.id)
                  );
                }}
                className="btn-press px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-[12.5px] font-medium"
              >
                确认删除
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Hardware Slot Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4">
          <div className="mac-card modal-enter w-full max-w-lg rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-[15.5px] font-semibold text-[#1d1d1f]">
                {editing ? `编辑 · ${editing.name}` : "新建硬件隔离槽"}
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {!editing && !allReady && (
              <div className="rounded-xl px-3.5 py-2 bg-amber-50 border border-amber-200/70 text-[12px] text-amber-900">
                组件未就绪（{readyComponentCount}/5，预估还需下载 ≈{" "}
                {formatEstimatedSize(sizeEstimates.remainingMb)}），将先创建为待命槽。
              </div>
            )}

            <form onSubmit={handleSubmitModal} className="space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    槽位名称
                  </label>
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="如：美西槽 1"
                    required
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    别名
                  </label>
                  <div className="flex items-center rounded-xl border border-black/[0.12] bg-[#fafafa] overflow-hidden">
                    <span className="pl-2.5 pr-1 text-[11.5px] font-mono text-[#86868b]">
                      cph-slot-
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
                    if (picked?.lastProbe?.timezone) {
                      setTimezone(picked.lastProbe.timezone);
                    }
                  }}
                  required={!editing}
                  className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                >
                  <option value="">
                    {editing ? "-- 解绑并停机 --" : "-- 选择 IP 节点 --"}
                  </option>
                  {state.nodes.map((n) => {
                    const selfTag = editing ? `硬件槽 ${editing.name}` : "";
                    const usedBy = (claudeNodeUsage.get(n.id) ?? []).filter(
                      (u) => u !== selfTag
                    );
                    const otherUsed = otherProviderUsage.get(n.id) ?? [];
                    const ipLabel = n.lastProbe?.exitIp ? ` · ${n.lastProbe.exitIp}` : "";
                    return (
                      <option key={n.id} value={n.id}>
                        {n.name}
                        {ipLabel}
                        {usedBy.length > 0
                          ? ` ⚠️冲突`
                          : otherUsed.length > 0
                          ? ` · 跨平台可共用`
                          : ""}
                      </option>
                    );
                  })}
                </select>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    时区
                  </label>
                  <input
                    value={timezone}
                    onChange={(e) => setTimezone(e.target.value)}
                    placeholder="自动跟随 IP"
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px]"
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    CPU
                  </label>
                  <select
                    value={cpus}
                    onChange={(e) => setCpus(Number(e.target.value))}
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] bg-white"
                  >
                    <option value={1}>1 核</option>
                    <option value={2}>2 核</option>
                    <option value={4}>4 核</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    内存
                  </label>
                  <select
                    value={memoryMb}
                    onChange={(e) => setMemoryMb(Number(e.target.value))}
                    className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px] bg-white"
                  >
                    <option value={768}>768 MB</option>
                    <option value={1024}>1024 MB</option>
                    <option value={2048}>2048 MB</option>
                    <option value={4096}>4096 MB</option>
                  </select>
                </div>
              </div>

              <div className="rounded-xl bg-[#f5f5f7] px-3.5 py-2.5 space-y-2 text-[12.5px]">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={joinUnifiedGroup}
                    onChange={(e) => setJoinUnifiedGroup(e.target.checked)}
                    className="rounded border-black/20"
                  />
                  <span className="text-[#1d1d1f]">
                    加入统一路由组{" "}
                    <code className="font-mono text-[11.5px] text-[#515154]">
                      group/cph-hw-claude
                    </code>
                  </span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={hideSingleProvider}
                    onChange={(e) => setHideSingleProvider(e.target.checked)}
                    className="rounded border-black/20"
                  />
                  <span className="text-[#515154]">
                    隐藏单槽直连（仅通过统一组调度）
                  </span>
                </label>
                {!editing && (
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={startImmediately}
                      disabled={!allReady}
                      onChange={(e) => setStartImmediately(e.target.checked)}
                      className="rounded border-black/20"
                    />
                    <span className={allReady ? "text-[#1d1d1f]" : "text-[#86868b]"}>
                      创建后立即启动并接入 Magpie
                    </span>
                  </label>
                )}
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
                  disabled={submitting || (!editing && !nodeId)}
                  className="btn-press inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13px] font-medium disabled:opacity-50"
                >
                  {submitting ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      {editing ? "保存中..." : "创建中..."}
                    </>
                  ) : editing ? (
                    "保存"
                  ) : startImmediately && allReady ? (
                    "创建并启动"
                  ) : (
                    "创建待命槽"
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* ==================== In-App Docker Slot OAuth Sign-In Modal ==================== */}
      {signinModalSlot && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 backdrop-blur-[2px] p-4"
          onClick={(e) => {
            if (e.target === e.currentTarget && !signinSubmitting) {
              closeInAppSignin();
            }
          }}
        >
          <div className="w-full max-w-lg rounded-2xl bg-white shadow-2xl border border-black/[0.08] overflow-hidden">
            <div className="px-5 py-4 border-b border-black/[0.06] flex items-center justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-[15px] font-semibold text-[#1d1d1f] truncate">
                  安全 OAuth 登录 · {signinModalSlot.name}
                </h3>
                <p className="text-[11.5px] text-[#86868b] mt-0.5">
                  在容器内后台生成一次性链接，全程免弹终端、绝不打开日常浏览器
                </p>
              </div>
              <button
                type="button"
                onClick={closeInAppSignin}
                disabled={signinSubmitting}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b] shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSubmitInAppSignin} className="p-5 space-y-4">
              {signinLoading ? (
                <div className="py-8 flex flex-col items-center justify-center gap-2.5 text-[13px] text-[#6e6e73]">
                  <Loader2 className="w-5 h-5 animate-spin text-[#0071e3]" />
                  <span>正在容器内生成官方 OAuth 登录链接...</span>
                </div>
              ) : signinSession ? (
                <>
                  {/* Step 1: OAuth URL + Copy / Isolated Chrome */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-medium text-[#1d1d1f]">
                        1. 打开官方授权链接（节点：{signinSession.nodeName}）
                      </span>
                    </div>
                    <div className="rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[11.5px] font-mono text-[#515154] break-all max-h-20 overflow-y-auto selectable">
                      {signinSession.oauthUrl}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          onCopyText(signinSession.oauthUrl, "OAuth 登录链接（指纹浏览器）")
                        }
                        className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12px] font-medium"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        复制登录链接（给指纹浏览器）
                      </button>
                      <button
                        type="button"
                        onClick={() => setTutorialOpen(true)}
                        className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3]/10 hover:bg-[#0071e3]/16 text-[#0071e3] text-[12px] font-medium"
                        title="查看从开启 SOCKS5 到 AdsPower 填入代理及完成授权的保姆级教程"
                      >
                        <BookOpen className="w-3.5 h-3.5" />
                        保姆级教程
                      </button>
                      {(() => {
                        const pickedNode = signinModalSlot.nodeId
                          ? nodeMap.get(signinModalSlot.nodeId)
                          : undefined;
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

                  {/* Step 2: Paste callback URL */}
                  <div className="space-y-1.5">
                    <label className="block text-[12px] font-medium text-[#1d1d1f]">
                      2. 授权完成后，粘贴浏览器地址栏的回调链接
                    </label>
                    <textarea
                      rows={2}
                      value={signinCallbackInput}
                      onChange={(e) => setSigninCallbackInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !e.shiftKey) {
                          e.preventDefault();
                          if (signinCallbackInput.trim() && !signinSubmitting) {
                            void handleSubmitInAppSignin(e);
                          }
                        }
                      }}
                      placeholder="授权后页面会跳转到无法打开的 http://localhost:xxxxx/callback?code=...，复制整个地址栏粘贴到这里并回车"
                      className="w-full rounded-xl border border-black/[0.12] bg-white px-3 py-2 text-[12px] font-mono text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25 resize-none"
                    />
                  </div>
                </>
              ) : null}

              {signinError && (
                <div className="rounded-xl bg-rose-50 border border-rose-200 px-3 py-2 text-[12px] text-rose-800 break-all">
                  {signinError}
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-1">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={signinLoading || signinSubmitting}
                    onClick={() => void openInAppSignin(signinModalSlot)}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[12px] text-[#6e6e73] hover:text-[#1d1d1f] hover:bg-black/[0.04] disabled:opacity-40"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    重新生成
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={closeInAppSignin}
                    disabled={signinSubmitting}
                    className="btn-press px-3.5 py-1.5 rounded-xl bg-black/[0.05] hover:bg-black/[0.08] text-[12.5px] font-medium text-[#1d1d1f]"
                  >
                    取消
                  </button>
                  {signinSession && (
                    <button
                      type="submit"
                      disabled={signinSubmitting || !signinCallbackInput.trim()}
                      className="btn-press inline-flex items-center gap-1.5 px-4 py-1.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-45"
                    >
                      {signinSubmitting ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          换取凭据中...
                        </>
                      ) : (
                        "完成登录"
                      )}
                    </button>
                  )}
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Beginner-Friendly Fingerprint Browser (AdsPower) Tutorial Modal */}
      <FingerprintBrowserTutorialModal
        open={tutorialOpen && signinModalSlot !== null}
        onClose={() => setTutorialOpen(false)}
        node={
          signinModalSlot?.nodeId
            ? nodeMap.get(signinModalSlot.nodeId) ?? null
            : null
        }
        engine={engine}
        oauthUrl={signinSession?.oauthUrl ?? null}
        contextLabel={signinModalSlot ? `硬件槽 · ${signinModalSlot.name}` : null}
        onCopyText={onCopyText}
        onToggleNodeLocalSocks={onToggleNodeLocalSocks}
        onGoToNodes={onGoToNodes}
      />
    </section>
  );
});
