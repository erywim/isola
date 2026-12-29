import React, { useDeferredValue, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  Copy,
  Download,
  FileSearch,
  FolderInput,
  Globe,
  Loader2,
  Network,
  Plus,
  RotateCw,
  Search,
  Settings2,
  Sparkles,
  Trash2,
  TrendingUp,
  X,
} from "lucide-react";
import type {
  AppState,
  EngineStatus,
  ExportedNodeItem,
  ExportNodesResult,
  PortBinding,
  ProxyNode,
  TrafficSnapshot,
} from "../types";
import { NetCoffeeReportModal } from "./NetCoffeeReportModal";
import {
  TrafficHistoryChart,
  type TrafficHistoryDays,
} from "./TrafficHistoryChart";

function formatTrafficBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(val)} B`;
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

function formatTrafficRate(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 B/s";
  return `${formatTrafficBytes(bps)}/s`;
}

interface Props {
  state: AppState;
  engine: EngineStatus | null;
  traffic: TrafficSnapshot | null;
  onResetTrafficStats?: (
    scope: "all" | "today" | "node" | "ip",
    target?: string | null
  ) => Promise<void>;
  detectedClashPort: number | null;
  clashDetected: boolean;
  legacyAvailable: boolean;
  onImportBatch: (
    rawText: string,
    options?: {
      defaultDetourForProxy?: boolean;
      detourHost?: string;
      detourPort?: number;
      enableLocalSocks?: boolean;
    }
  ) => Promise<void>;
  onAddResidentialNode: (input: {
    name?: string | null;
    protocol: "http" | "socks";
    server: string;
    serverPort: number;
    username?: string | null;
    password?: string | null;
    useTls?: boolean;
    detourEnabled: boolean;
    detourHost: string;
    detourPort: number;
    localSocksEnabled: boolean;
    localSocksPort?: number | null;
  }) => Promise<void>;
  onToggleNodeLocalSocks: (
    nodeId: string,
    enabled: boolean,
    customPort?: number | null
  ) => Promise<void>;
  onTestNodeLocalSocks: (nodeId: string) => Promise<void>;
  onSwitchClashDetour?: (preferredProxy?: string | null) => Promise<void>;
  switchingClashDetour?: boolean;
  onReloadEngine?: () => Promise<void>;
  reloadingEngine?: boolean;
  onCopyText: (text: string, label: string) => void;
  onExportNodes: (nodeIds?: string[] | null) => Promise<ExportNodesResult>;
  onImportLegacy: () => Promise<void>;
  onProbeNode: (nodeId: string) => Promise<void>;
  onOpenCheckers: (nodeId: string, urls?: string[]) => Promise<void>;
  onAddCheckerSite: (
    name: string,
    url: string,
    requiresHumanVerification: boolean
  ) => Promise<void>;
  onToggleCheckerSite: (siteId: string, enabled: boolean) => Promise<void>;
  onDeleteCheckerSite: (siteId: string) => Promise<void>;
  onUpdateNode: (input: {
    id: string;
    name: string;
    protocol?: "http" | "socks";
    detourEnabled: boolean;
    detourHost: string;
    detourPort: number;
    localSocksEnabled?: boolean;
    localSocksPort?: number | null;
  }) => Promise<void>;
  onDeleteNode: (nodeId: string) => Promise<void>;
  focusNodeRequest?: { nodeId: string; nonce: number } | null;
}

interface ParsedProxySnippet {
  protocol: "http" | "socks";
  useTls: boolean;
  server: string;
  serverPort: number;
  username: string;
  password: string;
  name?: string;
}

function splitShellTokens(input: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let esc = false;
  for (const ch of input) {
    if (esc) {
      cur += ch;
      esc = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      else cur += ch;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      else if (ch === "\\") esc = true;
      else cur += ch;
      continue;
    }
    if (ch === "\\") esc = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function parseProxyUrlSnippet(
  rawUrl: string,
  fallbackUser = "",
  fallbackPass = "",
  defaultProto: "http" | "socks" = "http"
): ParsedProxySnippet | null {
  const cleaned = rawUrl.trim().replace(/^['"]|['"]$/g, "");
  if (!cleaned) return null;
  const hasScheme = cleaned.includes("://");
  const normalized = hasScheme
    ? cleaned
    : `${defaultProto === "socks" ? "socks5" : "http"}://${cleaned}`;
  try {
    const u = new URL(normalized);
    const scheme = u.protocol.replace(/:$/, "").toLowerCase();
    let protocol: "http" | "socks" = "http";
    let useTls = false;
    if (scheme === "http") {
      protocol = "http";
    } else if (scheme === "https") {
      protocol = "http";
      useTls = true;
    } else if (scheme === "socks" || scheme === "socks5" || scheme === "socks5h") {
      protocol = "socks";
    } else {
      return null;
    }
    const server = u.hostname.replace(/^\[|\]$/g, "");
    const serverPort = Number(u.port);
    if (!server || !Number.isInteger(serverPort) || serverPort < 1 || serverPort > 65535) {
      return null;
    }
    const username = u.username ? decodeURIComponent(u.username) : fallbackUser;
    const password = u.password ? decodeURIComponent(u.password) : fallbackPass;
    const frag = u.hash ? decodeURIComponent(u.hash.slice(1)).trim() : "";
    return {
      protocol,
      useTls,
      server,
      serverPort,
      username,
      password,
      name: frag || undefined,
    };
  } catch {
    return null;
  }
}

function parseProxySnippet(raw: string): ParsedProxySnippet | null {
  const joined = raw.replace(/\\\s*\r?\n/g, " ").trim();
  if (!joined) return null;

  if (/^curl\s+/i.test(joined)) {
    const tokens = splitShellTokens(joined);
    let proxyArg = "";
    let defaultProto: "http" | "socks" = "http";
    let user = "";
    let pass = "";

    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i];
      if ((tok === "--proxy" || tok === "-x") && tokens[i + 1]) {
        proxyArg = tokens[++i];
        defaultProto = "http";
      } else if (tok.startsWith("--proxy=")) {
        proxyArg = tok.slice("--proxy=".length);
        defaultProto = "http";
      } else if (tok.startsWith("-x") && tok.length > 2) {
        proxyArg = tok.slice(2);
        defaultProto = "http";
      } else if ((tok === "--socks5" || tok === "--socks5-hostname") && tokens[i + 1]) {
        proxyArg = tokens[++i];
        defaultProto = "socks";
      } else if (tok.startsWith("--socks5=") || tok.startsWith("--socks5-hostname=")) {
        proxyArg = tok.slice(tok.indexOf("=") + 1);
        defaultProto = "socks";
      } else if ((tok === "-U" || tok === "--proxy-user") && tokens[i + 1]) {
        const up = tokens[++i];
        const idx = up.indexOf(":");
        if (idx >= 0) {
          user = up.slice(0, idx);
          pass = up.slice(idx + 1);
        } else {
          user = up;
        }
      } else if (tok.startsWith("--proxy-user=")) {
        const up = tok.slice("--proxy-user=".length);
        const idx = up.indexOf(":");
        if (idx >= 0) {
          user = up.slice(0, idx);
          pass = up.slice(idx + 1);
        } else {
          user = up;
        }
      }
    }
    if (!proxyArg) return null;
    return parseProxyUrlSnippet(proxyArg, user, pass, defaultProto);
  }

  if (/^(https?|socks5h?|socks):\/\//i.test(joined) || (joined.includes("@") && !/\s/.test(joined))) {
    return parseProxyUrlSnippet(joined);
  }

  const parts = joined.split(":");
  if (parts.length === 4) {
    const port = Number(parts[1].trim());
    if (parts[0].trim() && Number.isInteger(port) && port >= 1 && port <= 65535) {
      return {
        protocol: "http",
        useTls: false,
        server: parts[0].trim(),
        serverPort: port,
        username: parts[2].trim(),
        password: parts[3].trim(),
      };
    }
  }
  return null;
}

const HEARTBEAT_TIME_FMT = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export const NodesView: React.FC<Props> = React.memo(({
  state,
  engine,
  traffic,
  onResetTrafficStats,
  detectedClashPort,
  clashDetected,
  legacyAvailable,
  onImportBatch,
  onAddResidentialNode,
  onToggleNodeLocalSocks,
  onTestNodeLocalSocks,
  onSwitchClashDetour,
  switchingClashDetour = false,
  onReloadEngine,
  reloadingEngine = false,
  onCopyText,
  onExportNodes,
  onImportLegacy,
  onProbeNode,
  onOpenCheckers,
  onAddCheckerSite,
  onToggleCheckerSite,
  onDeleteCheckerSite,
  onUpdateNode,
  onDeleteNode,
  focusNodeRequest,
}) => {
  const defaultClashPort = detectedClashPort ?? 7897;

  const [importOpen, setImportOpen] = useState(state.nodes.length === 0);
  const [importTab, setImportTab] = useState<"residential" | "batch">("residential");

  // Visual Homeport Residential IP Form
  const [smartPaste, setSmartPaste] = useState("");
  const [smartHint, setSmartHint] = useState<string | null>(null);
  const [resProto, setResProto] = useState<"http" | "socks">("http");
  const [resUseTls, setResUseTls] = useState(false);
  const [resServer, setResServer] = useState("");
  const [resPort, setResPort] = useState("");
  const [resUser, setResUser] = useState("");
  const [resPass, setResPass] = useState("");
  const [resName, setResName] = useState("");
  const [resNameTouched, setResNameTouched] = useState(false);
  const [resDetourEnabled, setResDetourEnabled] = useState(true);
  const [resDetourHost, setResDetourHost] = useState("127.0.0.1");
  const [resDetourPort, setResDetourPort] = useState(defaultClashPort);
  const [resSocksEnabled, setResSocksEnabled] = useState(false);
  const [resSocksPort, setResSocksPort] = useState("");
  const [savingRes, setSavingRes] = useState(false);

  // Batch Paste Form
  const [rawLinks, setRawLinks] = useState("");
  const [batchDetour, setBatchDetour] = useState(true);
  const [batchSocks, setBatchSocks] = useState(false);
  const [importing, setImporting] = useState(false);

  const [search, setSearch] = useState("");
  const deferredSearch = useDeferredValue(search);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [socksBusyId, setSocksBusyId] = useState<string | null>(null);
  const [testingSocksId, setTestingSocksId] = useState<string | null>(null);
  const [openingBrowserId, setOpeningBrowserId] = useState<string | null>(null);
  const [reportModal, setReportModal] = useState<{
    nodeId: string;
    initialTab: "summary" | "web";
  } | null>(null);
  const [editing, setEditing] = useState<ProxyNode | null>(null);

  const [editName, setEditName] = useState("");
  const [editProto, setEditProto] = useState<"http" | "socks">("socks");
  const [detourEnabled, setDetourEnabled] = useState(false);
  const [detourHost, setDetourHost] = useState("127.0.0.1");
  const [detourPort, setDetourPort] = useState(defaultClashPort);
  const [editSocksEnabled, setEditSocksEnabled] = useState(false);
  const [editSocksPort, setEditSocksPort] = useState("");
  const [trafficPeriod, setTrafficPeriod] = useState<"today" | "total">("today");
  const [historyChartOpen, setHistoryChartOpen] = useState(false);
  const [historyDays, setHistoryDays] = useState<TrafficHistoryDays>(7);
  const [historyScope, setHistoryScope] = useState<string>("all");
  const [ipTrafficOpen, setIpTrafficOpen] = useState(false);
  const [expandedIpChart, setExpandedIpChart] = useState<string | null>(null);
  const [expandedNodeTrafficId, setExpandedNodeTrafficId] = useState<string | null>(null);
  const [confirmResetAll, setConfirmResetAll] = useState(false);
  const [resettingTraffic, setResettingTraffic] = useState(false);
  const [exportingSingleId, setExportingSingleId] = useState<string | null>(null);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportLoading, setExportLoading] = useState(false);
  const [exportedItems, setExportedItems] = useState<ExportedNodeItem[]>([]);
  const [exportErrors, setExportErrors] = useState<string[]>([]);
  const [selectedExportIds, setSelectedExportIds] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (!focusNodeRequest) return;
    setSearch("");
  }, [focusNodeRequest]);

  useEffect(() => {
    if (!editing && !exportModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setEditing(null);
        setExportModalOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [editing, exportModalOpen]);

  // Map nodeId -> structured per-provider occupancy badges (Claude / Antigravity / Hardware Slot / OpenAI)
  const boundMap = useMemo(() => {
    const m = new Map<
      string,
      {
        provider: "claude" | "antigravity" | "openai" | "hardware";
        label: string;
        active?: boolean;
      }[]
    >();
    for (const acc of state.accounts) {
      if (acc.kind === "official" && acc.nodeId) {
        const list = m.get(acc.nodeId) ?? [];
        list.push({ provider: "claude", label: `Claude · ${acc.name}` });
        m.set(acc.nodeId, list);
      }
    }
    for (const b of state.magpieBindings ?? []) {
      if (b.nodeId) {
        const list = m.get(b.nodeId) ?? [];
        list.push({ provider: "claude", label: `Claude · ${b.label}` });
        m.set(b.nodeId, list);
      }
    }
    const activeAgId = state.antigravity?.activeAccountId;
    for (const sa of state.serviceAccounts ?? []) {
      if (sa.nodeId) {
        const list = m.get(sa.nodeId) ?? [];
        const pLabel =
          sa.provider === "antigravity"
            ? "Antigravity"
            : sa.provider === "openai"
            ? "OpenAI"
            : "Claude";
        list.push({
          provider: sa.provider,
          label: `${pLabel} · ${sa.name}`,
          active: sa.provider === "antigravity" && sa.id === activeAgId,
        });
        m.set(sa.nodeId, list);
      }
    }
    for (const slot of state.hardwareSlots ?? []) {
      if (slot.nodeId) {
        const list = m.get(slot.nodeId) ?? [];
        const baseName = slot.name.includes("硬件") ? slot.name : `硬件槽 · ${slot.name}`;
        const label = slot.sourceMagpieEmail
          ? `${baseName} (${slot.sourceMagpieEmail})`
          : baseName;
        list.push({
          provider: "hardware",
          label,
          active: slot.enabled,
        });
        m.set(slot.nodeId, list);
      }
    }
    return m;
  }, [
    state.accounts,
    state.magpieBindings,
    state.serviceAccounts,
    state.antigravity?.activeAccountId,
    state.hardwareSlots,
  ]);

  const activePortNodeIdsKey = (() => {
    const ids: string[] = [];
    for (const p of engine?.activePorts ?? []) {
      if (p.nodeId) ids.push(p.nodeId);
    }
    if (state.magpieSigninSlot?.nodeId) {
      ids.push(state.magpieSigninSlot.nodeId);
    }
    ids.sort();
    return ids.join("|");
  })();

  const activePortNodeIds = useMemo(() => {
    return new Set(activePortNodeIdsKey ? activePortNodeIdsKey.split("|") : []);
  }, [activePortNodeIdsKey]);

  // Live health & listening status for dedicated node SOCKS5 ports and any active bindings
  const socksBindingMap = useMemo(() => {
    const m = new Map<string, PortBinding>();
    for (const p of engine?.activePorts ?? []) {
      if (p.accountId.startsWith("socks-")) {
        m.set(p.nodeId, p);
      }
    }
    return m;
  }, [engine?.activePorts]);

  const nodeUnhealthyBindingMap = useMemo(() => {
    const m = new Map<string, PortBinding>();
    for (const p of engine?.activePorts ?? []) {
      if (p.health === "unhealthy" && !m.has(p.nodeId)) {
        m.set(p.nodeId, p);
      }
    }
    return m;
  }, [engine?.activePorts]);

  const nodeStandbyBindingMap = useMemo(() => {
    const m = new Map<string, PortBinding>();
    for (const p of engine?.activePorts ?? []) {
      if (p.health === "standby" && !m.has(p.nodeId)) {
        m.set(p.nodeId, p);
      }
    }
    return m;
  }, [engine?.activePorts]);

  const formatProbeAge = (checkedAt?: string | null): string | null => {
    if (!checkedAt) return null;
    const ms = Date.now() - Date.parse(checkedAt);
    if (!Number.isFinite(ms) || ms < 30 * 60 * 1000) return null;
    const mins = Math.floor(ms / 60000);
    if (mins < 60) return `${mins}分钟前测速`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}小时前测速`;
    return `${Math.floor(hours / 24)}天前测速`;
  };

  const { filteredNodes, inUseCount } = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    const getPriority = (node: ProxyNode): number => {
      const bound = boundMap.get(node.id) ?? [];
      const hasBound = bound.length > 0;
      const hasActiveBound = bound.some((b) => b.active);
      const socksOn = Boolean(node.localSocksEnabled);
      const hasActivePort = activePortNodeIds.has(node.id);

      if (socksOn && hasBound) return 0;
      if (socksOn) return 1;
      if (hasBound && hasActiveBound) return 2;
      if (hasBound) return 3;
      if (hasActivePort) return 4;
      return 5;
    };

    const indexed = state.nodes
      .map((node, origIndex) => ({
        node,
        origIndex,
        priority: getPriority(node),
      }))
      .filter(({ node }) => {
        if (!q) return true;
        const exitIp = node.lastProbe?.exitIp ?? "";
        const socksStr = node.localSocksPort ? String(node.localSocksPort) : "";
        const boundMatch = (boundMap.get(node.id) ?? []).some((b) =>
          b.label.toLowerCase().includes(q)
        );
        return (
          node.name.toLowerCase().includes(q) ||
          node.server.toLowerCase().includes(q) ||
          exitIp.toLowerCase().includes(q) ||
          socksStr.includes(q) ||
          boundMatch
        );
      });

    indexed.sort((a, b) => a.priority - b.priority || a.origIndex - b.origIndex);

    return {
      filteredNodes: indexed.map((item) => item.node),
      inUseCount: indexed.filter((item) => item.priority < 5).length,
    };
  }, [state.nodes, deferredSearch, boundMap, activePortNodeIds]);

  const handleSmartPasteChange = (val: string) => {
    setSmartPaste(val);
    const parsed = parseProxySnippet(val);
    if (parsed) {
      const isWebshare = /webshare\.io/i.test(val);
      const preferredProto: "http" | "socks" =
        isWebshare && parsed.protocol === "http" && !parsed.useTls ? "socks" : parsed.protocol;
      setResProto(preferredProto);
      setResUseTls(preferredProto === "http" ? parsed.useTls : false);
      setResServer(parsed.server);
      setResPort(String(parsed.serverPort));
      setResUser(parsed.username);
      setResPass(parsed.password);
      if (!resNameTouched) {
        setResName(
          parsed.name ||
            `${preferredProto === "socks" ? "住宅SOCKS5" : "住宅IP"}-${parsed.server}`
        );
      }
      setSmartHint(
        isWebshare && parsed.protocol === "http"
          ? `已识别 Webshare 代理 ${parsed.server}:${parsed.serverPort}（已自动优选 SOCKS5 协议，避免 HTTP CONNECT 在 Claude / 检测站握手断开）`
          : `已自动识别 ${preferredProto === "socks" ? "SOCKS5" : "HTTP"} 代理 ${parsed.server}:${parsed.serverPort}${
              parsed.username ? `（账号 ${parsed.username}）` : ""
            }`
      );
    } else if (val.trim()) {
      setSmartHint(null);
    } else {
      setSmartHint(null);
    }
  };

  const resetResidentialForm = () => {
    setSmartPaste("");
    setSmartHint(null);
    setResProto("http");
    setResUseTls(false);
    setResServer("");
    setResPort("");
    setResUser("");
    setResPass("");
    setResName("");
    setResNameTouched(false);
    setResDetourEnabled(true);
    setResDetourHost("127.0.0.1");
    setResDetourPort(defaultClashPort);
    setResSocksEnabled(false);
    setResSocksPort("");
  };

  const handleSaveResidential = async (e: React.FormEvent) => {
    e.preventDefault();
    const portNum = Number(resPort.trim());
    if (!resServer.trim() || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return;
    }
    const customSocks = resSocksPort.trim() ? Number(resSocksPort.trim()) : null;
    setSavingRes(true);
    try {
      await onAddResidentialNode({
        name: resName.trim() || null,
        protocol: resProto,
        server: resServer.trim(),
        serverPort: portNum,
        username: resUser.trim() || null,
        password: resPass.trim() || null,
        useTls: resUseTls,
        detourEnabled: resDetourEnabled,
        detourHost: resDetourHost.trim() || "127.0.0.1",
        detourPort: Number(resDetourPort) || defaultClashPort,
        localSocksEnabled: resSocksEnabled,
        localSocksPort:
          resSocksEnabled && customSocks && Number.isInteger(customSocks) ? customSocks : null,
      });
      resetResidentialForm();
      setImportOpen(false);
    } finally {
      setSavingRes(false);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawLinks.trim()) return;
    setImporting(true);
    try {
      await onImportBatch(rawLinks, {
        defaultDetourForProxy: batchDetour,
        detourHost: "127.0.0.1",
        detourPort: defaultClashPort,
        enableLocalSocks: batchSocks,
      });
      setRawLinks("");
      setImportOpen(false);
    } finally {
      setImporting(false);
    }
  };

  const handleProbe = async (id: string) => {
    setProbingId(id);
    try {
      await onProbeNode(id);
    } finally {
      setProbingId(null);
    }
  };

  const handleToggleSocks = async (node: ProxyNode, enabled: boolean) => {
    setSocksBusyId(node.id);
    try {
      await onToggleNodeLocalSocks(node.id, enabled);
    } finally {
      setSocksBusyId(null);
    }
  };

  const handleTestSocks = async (nodeId: string) => {
    setTestingSocksId(nodeId);
    try {
      await onTestNodeLocalSocks(nodeId);
    } finally {
      setTestingSocksId(null);
    }
  };

  const handleOpenBrowser = async (id: string, urls?: string[]) => {
    setOpeningBrowserId(id);
    try {
      await onOpenCheckers(id, urls);
    } finally {
      setOpeningBrowserId(null);
    }
  };

  const reportNode = reportModal
    ? state.nodes.find((n) => n.id === reportModal.nodeId) ?? null
    : null;

  const handleExportSingle = async (node: ProxyNode) => {
    setExportingSingleId(node.id);
    try {
      const res = await onExportNodes([node.id]);
      const link = res.items[0]?.link;
      if (link) {
        onCopyText(link, `节点「${node.name}」链接`);
      }
    } finally {
      setExportingSingleId(null);
    }
  };

  const openBatchExport = async () => {
    setExportModalOpen(true);
    setExportLoading(true);
    setExportedItems([]);
    setExportErrors([]);
    try {
      const res = await onExportNodes(null);
      setExportedItems(res.items);
      setExportErrors(res.errors);
      const visibleIds = new Set(filteredNodes.map((n) => n.id));
      const initialIds = res.items
        .filter((item) => visibleIds.size === 0 || visibleIds.has(item.id))
        .map((item) => item.id);
      setSelectedExportIds(new Set(initialIds));
    } finally {
      setExportLoading(false);
    }
  };

  const selectedExportText = useMemo(
    () =>
      exportedItems
        .filter((item) => selectedExportIds.has(item.id))
        .map((item) => item.link)
        .join("\n"),
    [exportedItems, selectedExportIds]
  );

  const selectedExportCount = useMemo(
    () => exportedItems.filter((item) => selectedExportIds.has(item.id)).length,
    [exportedItems, selectedExportIds]
  );

  const handleDownloadExportFile = () => {
    if (!selectedExportText) return;
    const now = new Date();
    const ymd = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(
      now.getDate()
    ).padStart(2, "0")}`;
    const blob = new Blob([`${selectedExportText}\n`], {
      type: "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `isola-nodes-${ymd}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const openEdit = (n: ProxyNode) => {
    setEditing(n);
    setEditName(n.name);
    setEditProto(n.protocol === "http" ? "http" : "socks");
    setDetourEnabled(n.detourEnabled);
    setDetourHost(n.detourHost || "127.0.0.1");
    setDetourPort(n.detourPort || defaultClashPort);
    setEditSocksEnabled(n.localSocksEnabled);
    setEditSocksPort(n.localSocksPort ? String(n.localSocksPort) : "");
  };

  const saveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    const parsedSocks = editSocksPort.trim() ? Number(editSocksPort.trim()) : null;
    await onUpdateNode({
      id: editing.id,
      name: editName,
      protocol:
        editing.protocol === "http" || editing.protocol === "socks" ? editProto : undefined,
      detourEnabled,
      detourHost,
      detourPort,
      localSocksEnabled: editSocksEnabled,
      localSocksPort:
        editSocksEnabled && parsedSocks && Number.isInteger(parsedSocks) ? parsedSocks : null,
    });
    setEditing(null);
  };

  return (
    <div className="space-y-4">
      {/* Clean Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 flex-wrap">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#86868b] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={`筛选 ${state.nodes.length} 个节点（名称 / IP / 端口 / 账号）`}
              className="pl-8 pr-3 py-1.5 rounded-xl bg-white border border-black/[0.08] text-[12.5px] w-72 focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
            />
          </div>
          <span
            className="inline-flex items-center gap-1.5 text-[12px] text-[#6e6e73] tabular-nums"
            title="住宅出口 IP 通过本地 Clash 加密握手，不改动你的 Clash 配置"
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                clashDetected ? "bg-emerald-500" : "bg-slate-300"
              }`}
            />
            {clashDetected ? `本地 Clash :${defaultClashPort} 在线` : "未检测到本地 Clash"}
          </span>
        </div>

        <div className="flex items-center gap-2">
          {state.nodes.length > 0 && (
            <button
              type="button"
              onClick={() => void openBatchExport()}
              className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245] text-[12.5px] font-medium"
            >
              <Download className="w-3.5 h-3.5" />
              批量导出
            </button>
          )}
          {legacyAvailable && (
            <button
              type="button"
              onClick={onImportLegacy}
              className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#424245] text-[12.5px] font-medium"
            >
              <FolderInput className="w-3.5 h-3.5" />
              导入旧节点
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setResDetourPort(defaultClashPort);
              setImportOpen((v) => !v);
            }}
            className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium"
          >
            <Plus className="w-4 h-4" />
            添加 IP 节点
          </button>
        </div>
      </div>

      {/* Collapsible Add Node Drawer: Tab 1 Visual Homeport Residential IP / Tab 2 Batch Paste */}
      {importOpen && (
        <div className="mac-card rounded-2xl p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-lg bg-black/[0.05] p-0.5">
              <button
                type="button"
                onClick={() => setImportTab("residential")}
                className={`btn-press px-3 py-1 rounded-md text-[12.5px] font-medium ${
                  importTab === "residential"
                    ? "bg-white text-[#1d1d1f] shadow-xs"
                    : "text-[#6e6e73] hover:text-[#1d1d1f]"
                }`}
              >
                住宅出口 IP（Clash 跳板）
              </button>
              <button
                type="button"
                onClick={() => setImportTab("batch")}
                className={`btn-press px-3 py-1 rounded-md text-[12.5px] font-medium ${
                  importTab === "batch"
                    ? "bg-white text-[#1d1d1f] shadow-xs"
                    : "text-[#6e6e73] hover:text-[#1d1d1f]"
                }`}
              >
                批量粘贴（VLESS / VMess / 代理）
              </button>
            </div>
            {state.nodes.length > 0 && (
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b]"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>

          {importTab === "residential" ? (
            <form onSubmit={handleSaveResidential} className="space-y-3.5">
              {/* Smart Paste Auto-Fill Bar */}
              <div className="space-y-1.5">
                <label className="flex items-center gap-1.5 text-[12px] font-medium text-[#424245]">
                  <Sparkles className="w-3.5 h-3.5 text-[#0071e3]" />
                  粘贴服务商命令或代理链接，自动识别填表
                </label>
                <input
                  value={smartPaste}
                  onChange={(e) => handleSmartPasteChange(e.target.value)}
                  placeholder='例如：curl --proxy "http://user:pass@198.51.100.88:7365/" https://ipv4.webshare.io/ 或 IP:端口:用户名:密码'
                  className="w-full rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[12px] font-mono text-[#1d1d1f] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                />
                {smartHint && (
                  <div className="text-[11.5px] text-emerald-700 font-medium">{smartHint}</div>
                )}
              </div>

              {/* Clean Visual Fields */}
              <div className="grid grid-cols-12 gap-2.5">
                <div className="col-span-3">
                  <label className="block text-[11.5px] text-[#6e6e73] mb-1">出口协议</label>
                  <select
                    value={resProto}
                    onChange={(e) => setResProto(e.target.value as "http" | "socks")}
                    className="w-full rounded-xl border border-black/[0.1] bg-white px-2.5 py-1.5 text-[12.5px] text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  >
                    <option value="http">HTTP</option>
                    <option value="socks">SOCKS5</option>
                  </select>
                </div>
                <div className="col-span-6">
                  <label className="block text-[11.5px] text-[#6e6e73] mb-1">
                    出口服务器 IP / 域名
                  </label>
                  <input
                    value={resServer}
                    onChange={(e) => setResServer(e.target.value)}
                    required
                    placeholder="198.51.100.88"
                    className="w-full rounded-xl border border-black/[0.1] bg-white px-3 py-1.5 text-[12.5px] font-mono text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
                <div className="col-span-3">
                  <label className="block text-[11.5px] text-[#6e6e73] mb-1">端口</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={resPort}
                    onChange={(e) => setResPort(e.target.value)}
                    required
                    placeholder="7365"
                    className="w-full rounded-xl border border-black/[0.1] bg-white px-3 py-1.5 text-[12.5px] font-mono text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>

                <div className="col-span-4">
                  <label className="block text-[11.5px] text-[#6e6e73] mb-1">
                    用户名（可选）
                  </label>
                  <input
                    value={resUser}
                    onChange={(e) => setResUser(e.target.value)}
                    placeholder="username"
                    className="w-full rounded-xl border border-black/[0.1] bg-white px-3 py-1.5 text-[12.5px] font-mono text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
                <div className="col-span-4">
                  <label className="block text-[11.5px] text-[#6e6e73] mb-1">密码（可选）</label>
                  <input
                    type="password"
                    value={resPass}
                    onChange={(e) => setResPass(e.target.value)}
                    placeholder="password"
                    className="w-full rounded-xl border border-black/[0.1] bg-white px-3 py-1.5 text-[12.5px] font-mono text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
                <div className="col-span-4">
                  <label className="block text-[11.5px] text-[#6e6e73] mb-1">
                    备注名称（可选）
                  </label>
                  <input
                    value={resName}
                    onChange={(e) => {
                      setResNameTouched(true);
                      setResName(e.target.value);
                    }}
                    placeholder="美国住宅-01"
                    className="w-full rounded-xl border border-black/[0.1] bg-white px-3 py-1.5 text-[12.5px] text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
                  />
                </div>
              </div>

              {/* Homeport Clash Relay + Local SOCKS5 Gateway Inset Panel */}
              <div className="rounded-xl bg-[#f7f7f9] border border-black/[0.05] divide-y divide-black/[0.05]">
                <div className="p-3 flex flex-wrap items-center justify-between gap-3">
                  <label className="flex items-start gap-2.5 cursor-pointer flex-1 min-w-[220px]">
                    <input
                      type="checkbox"
                      checked={resDetourEnabled}
                      onChange={(e) => setResDetourEnabled(e.target.checked)}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="text-[12.5px] font-medium text-[#1d1d1f]">
                        用本地 Clash 跳板握手出口 IP（加密链式转发）
                      </div>
                      <p className="text-[11.5px] text-[#86868b] mt-0.5">
                        {clashDetected
                          ? `已检测到本地 Clash :${defaultClashPort}，由 Clash 加密转发，最终出口仍是该住宅 IP。`
                          : "由你日常使用的 Clash/机场节点加密连向住宅出口 IP，断线不泄露真实 IP。"}
                      </p>
                    </div>
                  </label>
                  {resDetourEnabled && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <input
                        value={resDetourHost}
                        onChange={(e) => setResDetourHost(e.target.value)}
                        className="w-24 rounded-lg border border-black/[0.1] bg-white px-2 py-1 text-[12px] font-mono"
                        title="本地 Clash 地址"
                      />
                      <span className="text-[#86868b]">:</span>
                      <input
                        type="number"
                        value={resDetourPort}
                        onChange={(e) => setResDetourPort(Number(e.target.value))}
                        className="w-20 rounded-lg border border-black/[0.1] bg-white px-2 py-1 text-[12px] font-mono"
                        title="本地 Clash 端口"
                      />
                    </div>
                  )}
                </div>

                <div className="p-3 flex flex-wrap items-center justify-between gap-3">
                  <label className="flex items-start gap-2.5 cursor-pointer flex-1 min-w-[220px]">
                    <input
                      type="checkbox"
                      checked={resSocksEnabled}
                      onChange={(e) => setResSocksEnabled(e.target.checked)}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="text-[12.5px] font-medium text-[#1d1d1f]">
                        同时开放本地 SOCKS5 端口（可选，供指纹浏览器 / 其他应用）
                      </div>
                      <p className="text-[11.5px] text-[#86868b] mt-0.5">
                        不勾选也可直接绑定给 Claude 账号；需要给 AdsPower 等外部应用使用时勾选（或稍后在节点列表单独开启）。
                      </p>
                    </div>
                  </label>
                  {resSocksEnabled && (
                    <input
                      type="number"
                      min={1024}
                      max={65535}
                      value={resSocksPort}
                      onChange={(e) => setResSocksPort(e.target.value)}
                      placeholder="自动 10801+"
                      className="w-28 rounded-lg border border-black/[0.1] bg-white px-2.5 py-1 text-[12px] font-mono shrink-0"
                      title="留空自动分配 10801+"
                    />
                  )}
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="submit"
                  disabled={savingRes || !resServer.trim() || !resPort.trim()}
                  className="btn-press inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-45"
                >
                  {savingRes ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Plus className="w-3.5 h-3.5" />
                  )}
                  保存并启用
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleImport} className="space-y-3">
              <textarea
                value={rawLinks}
                onChange={(e) => setRawLinks(e.target.value)}
                rows={4}
                placeholder={'支持每行一条混合粘贴：\ncurl --proxy "http://user:pass@198.51.100.88:7365/" https://ipv4.webshare.io/\nsocks5://user:pass@ip:port\n198.51.100.88:7365:user:pass\nvless://... 或 vmess://...'}
                className="w-full rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[12px] font-mono text-[#1d1d1f] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25 resize-y"
              />
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-4 text-[12px] text-[#515154]">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={batchDetour}
                      onChange={(e) => setBatchDetour(e.target.checked)}
                    />
                    住宅代理经 Clash 跳板 (:{defaultClashPort})
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={batchSocks}
                      onChange={(e) => setBatchSocks(e.target.checked)}
                    />
                    同时开放本地 SOCKS5 端口
                  </label>
                </div>
                <button
                  type="submit"
                  disabled={importing || !rawLinks.trim()}
                  className="btn-press inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-45"
                >
                  {importing ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Plus className="w-3.5 h-3.5" />
                  )}
                  批量导入
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* Fixed-Geometry Traffic Summary Card (zero layout shift on live numeric updates) */}
      {state.nodes.length > 0 && (() => {
        const todayUp = traffic?.grandToday.uploadBytes ?? 0;
        const todayDown = traffic?.grandToday.downloadBytes ?? 0;
        const totalUp = traffic?.grandTotal.uploadBytes ?? 0;
        const totalDown = traffic?.grandTotal.downloadBytes ?? 0;
        const liveUp = traffic?.grandLive.uploadBps ?? 0;
        const liveDown = traffic?.grandLive.downloadBps ?? 0;
        const liveConns = traffic?.grandLive.activeConnections ?? 0;
        const hasLiveFlow = liveUp > 0 || liveDown > 0;

        return (
          <div className="mac-card rounded-2xl overflow-hidden">
            {/* Compact single-line header */}
            <div className="px-4 h-10 flex items-center justify-between gap-3 border-b border-black/[0.05]">
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    traffic?.collectorConnected
                      ? "bg-emerald-500"
                      : engine?.running
                      ? "bg-amber-400"
                      : "bg-slate-300"
                  }`}
                />
                <span className="text-[12.5px] font-semibold text-[#1d1d1f] whitespace-nowrap">
                  流量统计
                </span>
                {traffic?.activeSlotCollectors ? (
                  <span className="px-1.5 py-0.5 rounded bg-teal-500/10 text-teal-700 text-[10.5px] font-medium whitespace-nowrap">
                    含 {traffic.activeSlotCollectors} 个硬件槽
                  </span>
                ) : null}
                {engine?.running && traffic && !traffic.collectorConnected && (
                  <span className="text-[11px] text-amber-700 truncate">
                    重载代理引擎后自动启用
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <div className="inline-flex rounded-lg bg-black/[0.045] p-0.5 text-[11.5px]">
                  <button
                    type="button"
                    onClick={() => setTrafficPeriod("today")}
                    className={`btn-press px-2.5 py-0.5 rounded-md font-medium ${
                      trafficPeriod === "today"
                        ? "bg-white text-[#1d1d1f] shadow-xs"
                        : "text-[#6e6e73] hover:text-[#1d1d1f]"
                    }`}
                  >
                    今日
                  </button>
                  <button
                    type="button"
                    onClick={() => setTrafficPeriod("total")}
                    className={`btn-press px-2.5 py-0.5 rounded-md font-medium ${
                      trafficPeriod === "total"
                        ? "bg-white text-[#1d1d1f] shadow-xs"
                        : "text-[#6e6e73] hover:text-[#1d1d1f]"
                    }`}
                  >
                    累计
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => setHistoryChartOpen((v) => !v)}
                  className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium whitespace-nowrap ${
                    historyChartOpen
                      ? "bg-[#0071e3]/12 text-[#0071e3]"
                      : "bg-black/[0.04] hover:bg-black/[0.08] text-[#424245]"
                  }`}
                >
                  <TrendingUp className="w-3 h-3" />
                  <span>历史曲线</span>
                  <ChevronDown
                    className={`w-3 h-3 transition-transform duration-150 ${
                      historyChartOpen ? "rotate-180" : ""
                    }`}
                  />
                </button>

                <button
                  type="button"
                  onClick={() => setIpTrafficOpen((v) => !v)}
                  className={`btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium whitespace-nowrap ${
                    ipTrafficOpen
                      ? "bg-[#0071e3]/12 text-[#0071e3]"
                      : "bg-black/[0.04] hover:bg-black/[0.08] text-[#424245]"
                  }`}
                >
                  <Globe className="w-3 h-3" />
                  <span>按 IP 明细</span>
                  <span className="font-mono tabular-nums text-[11px] opacity-75">
                    ({traffic?.ips.length ?? 0})
                  </span>
                  <ChevronDown
                    className={`w-3 h-3 transition-transform duration-150 ${
                      ipTrafficOpen ? "rotate-180" : ""
                    }`}
                  />
                </button>

                {onResetTrafficStats && (
                  confirmResetAll ? (
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        disabled={resettingTraffic}
                        onClick={async () => {
                          setResettingTraffic(true);
                          try {
                            await onResetTrafficStats(
                              trafficPeriod === "today" ? "today" : "all"
                            );
                          } finally {
                            setResettingTraffic(false);
                            setConfirmResetAll(false);
                          }
                        }}
                        className="btn-press px-2 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-medium whitespace-nowrap disabled:opacity-50"
                      >
                        {trafficPeriod === "today" ? "确认清零今日" : "确认全部清零"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmResetAll(false)}
                        className="btn-press px-1.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[#6e6e73] text-[11px]"
                      >
                        取消
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmResetAll(true)}
                      className="btn-press px-2 py-1 rounded-lg hover:bg-black/[0.06] text-[#86868b] hover:text-[#1d1d1f] text-[11.5px] whitespace-nowrap"
                      title={
                        trafficPeriod === "today"
                          ? "清零今日上传与下载流量"
                          : "清零所有节点与出口 IP 的累计流量"
                      }
                    >
                      清零
                    </button>
                  )
                )}
              </div>
            </div>

            {/* 3 equal fixed-geometry metric boxes — zero reflow when numbers update */}
            <div className="grid grid-cols-3 divide-x divide-black/[0.06] bg-[#fafafc]/55 tabular-nums">
              {/* Box 1: Today */}
              <div className="px-4 py-2.5 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-[#86868b] font-medium">今日流量</span>
                  <span className="font-mono font-semibold text-[#1d1d1f] w-[76px] text-right whitespace-nowrap">
                    {formatTrafficBytes(todayUp + todayDown)}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11.5px] font-mono">
                  <span className="inline-flex items-center gap-1 text-[#515154] whitespace-nowrap">
                    <ArrowUp className="w-3 h-3 text-sky-600 shrink-0" />
                    <span className="inline-block w-[68px] text-right">
                      {formatTrafficBytes(todayUp)}
                    </span>
                  </span>
                  <span className="inline-flex items-center gap-1 text-[#515154] whitespace-nowrap">
                    <ArrowDown className="w-3 h-3 text-emerald-600 shrink-0" />
                    <span className="inline-block w-[68px] text-right">
                      {formatTrafficBytes(todayDown)}
                    </span>
                  </span>
                </div>
              </div>

              {/* Box 2: Cumulative */}
              <div className="px-4 py-2.5 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-[#86868b] font-medium">累计流量</span>
                  <span className="font-mono font-semibold text-[#1d1d1f] w-[76px] text-right whitespace-nowrap">
                    {formatTrafficBytes(totalUp + totalDown)}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11.5px] font-mono">
                  <span className="inline-flex items-center gap-1 text-[#515154] whitespace-nowrap">
                    <ArrowUp className="w-3 h-3 text-sky-600 shrink-0" />
                    <span className="inline-block w-[68px] text-right">
                      {formatTrafficBytes(totalUp)}
                    </span>
                  </span>
                  <span className="inline-flex items-center gap-1 text-[#515154] whitespace-nowrap">
                    <ArrowDown className="w-3 h-3 text-emerald-600 shrink-0" />
                    <span className="inline-block w-[68px] text-right">
                      {formatTrafficBytes(totalDown)}
                    </span>
                  </span>
                </div>
              </div>

              {/* Box 3: Live Speed (always mounted at fixed size — never appears/disappears) */}
              <div className="px-4 py-2.5 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="inline-flex items-center gap-1.5 text-[#86868b] font-medium">
                    <span
                      className={`w-1.5 h-1.5 rounded-full shrink-0 transition-colors duration-200 ${
                        hasLiveFlow
                          ? "bg-emerald-500"
                          : liveConns > 0
                          ? "bg-emerald-500/45"
                          : "bg-black/15"
                      }`}
                    />
                    实时速率
                  </span>
                  <span className="font-mono text-[#86868b] w-[64px] text-right whitespace-nowrap">
                    {liveConns > 0 ? `${liveConns} 连接` : "空闲"}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11.5px] font-mono">
                  <span
                    className={`inline-flex items-center gap-1 whitespace-nowrap ${
                      liveUp > 0 ? "text-sky-700 font-medium" : "text-[#a1a1a6]"
                    }`}
                  >
                    <ArrowUp className="w-3 h-3 shrink-0" />
                    <span className="inline-block w-[76px] text-right">
                      {formatTrafficRate(liveUp)}
                    </span>
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 whitespace-nowrap ${
                      liveDown > 0 ? "text-emerald-700 font-medium" : "text-[#a1a1a6]"
                    }`}
                  >
                    <ArrowDown className="w-3 h-3 shrink-0" />
                    <span className="inline-block w-[76px] text-right">
                      {formatTrafficRate(liveDown)}
                    </span>
                  </span>
                </div>
              </div>
            </div>

            {historyChartOpen && (() => {
              const recordedNodes = Object.values(traffic?.nodes ?? {})
                .filter((n) => n.total.uploadBytes + n.total.downloadBytes > 0)
                .sort(
                  (a, b) =>
                    b.total.uploadBytes +
                    b.total.downloadBytes -
                    (a.total.uploadBytes + a.total.downloadBytes)
                );
              const recordedIps = traffic?.ips ?? [];

              let chartPoints = traffic?.daily ?? [];
              let chartTitle = "全部节点每日流量";
              let effectiveScope = historyScope;
              if (historyScope.startsWith("node:")) {
                const nid = historyScope.slice(5);
                const found = traffic?.nodes[nid];
                if (found) {
                  chartPoints = found.daily ?? [];
                  chartTitle = `${found.nodeName} · 每日流量`;
                } else {
                  effectiveScope = "all";
                }
              } else if (historyScope.startsWith("ip:")) {
                const ip = historyScope.slice(3);
                const found = recordedIps.find((x) => x.ip === ip);
                if (found) {
                  chartPoints = found.daily ?? [];
                  chartTitle = `出口 IP ${found.ip} · 每日流量`;
                } else {
                  effectiveScope = "all";
                }
              }

              return (
                <div className="border-t border-black/[0.06] bg-white px-4 py-3.5 space-y-3">
                  {(recordedNodes.length > 0 || recordedIps.length > 0) && (
                    <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
                      <button
                        type="button"
                        onClick={() => setHistoryScope("all")}
                        className={`btn-press px-2 py-0.5 rounded-md font-medium ${
                          effectiveScope === "all"
                            ? "bg-[#0071e3]/12 text-[#0071e3]"
                            : "bg-black/[0.04] hover:bg-black/[0.07] text-[#515154]"
                        }`}
                      >
                        全部汇总
                      </button>
                      {recordedNodes.map((n) => {
                        const key = `node:${n.nodeId}`;
                        return (
                          <button
                            key={key}
                            type="button"
                            onClick={() => setHistoryScope(key)}
                            className={`btn-press px-2 py-0.5 rounded-md font-medium max-w-[160px] truncate ${
                              effectiveScope === key
                                ? "bg-[#0071e3]/12 text-[#0071e3]"
                                : "bg-black/[0.04] hover:bg-black/[0.07] text-[#515154]"
                            }`}
                            title={n.nodeName}
                          >
                            {n.nodeName}
                          </button>
                        );
                      })}
                      {recordedIps.length > 0 && (
                        <span className="text-black/15 px-0.5">|</span>
                      )}
                      {recordedIps.map((ip) => {
                        const key = `ip:${ip.ip}`;
                        return (
                          <button
                            key={key}
                            type="button"
                            onClick={() => setHistoryScope(key)}
                            className={`btn-press px-2 py-0.5 rounded-md font-mono ${
                              effectiveScope === key
                                ? "bg-emerald-500/12 text-emerald-700 font-medium"
                                : "bg-black/[0.035] hover:bg-black/[0.07] text-[#6e6e73]"
                            }`}
                          >
                            {ip.ip}
                          </button>
                        );
                      })}
                    </div>
                  )}

                  <TrafficHistoryChart
                    points={chartPoints}
                    todayDate={traffic?.todayDate}
                    days={historyDays}
                    onChangeDays={setHistoryDays}
                    title={chartTitle}
                    height={158}
                  />
                </div>
              );
            })()}

            {ipTrafficOpen && (
              <div className="border-t border-black/[0.06] bg-white px-4 py-3">
                {!traffic || traffic.ips.length === 0 ? (
                  <div className="text-[12px] text-[#86868b] text-center py-3">
                    暂无按出口 IP 归档的流量记录（有流量经过节点且已获取出口 IP 后会自动展示）
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full table-fixed text-left text-[12px] tabular-nums">
                      <thead>
                        <tr className="text-[11px] text-[#86868b] border-b border-black/[0.06]">
                          <th className="py-1.5 pr-3 w-[220px] font-medium">出口 IP（点击看曲线）</th>
                          <th className="py-1.5 pr-3 w-[140px] font-medium">归属节点</th>
                          <th className="py-1.5 pr-3 w-[176px] font-medium">今日 ↑ / ↓</th>
                          <th className="py-1.5 pr-3 w-[176px] font-medium">累计 ↑ / ↓</th>
                          <th className="py-1.5 pr-3 w-[84px] text-right font-medium">累计总计</th>
                          <th className="py-1.5 w-[52px] text-right font-medium">操作</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-black/[0.04]">
                        {traffic.ips.map((entry) => {
                          const loc = [entry.country, entry.city]
                            .filter(Boolean)
                            .join("/");
                          const ipTotal =
                            entry.total.uploadBytes + entry.total.downloadBytes;
                          const isLive =
                            entry.live.uploadBps > 0 || entry.live.downloadBps > 0;
                          const ipChartExpanded = expandedIpChart === entry.ip;
                          return (
                            <React.Fragment key={entry.ip}>
                              <tr
                                onClick={() =>
                                  setExpandedIpChart(ipChartExpanded ? null : entry.ip)
                                }
                                className={`cursor-pointer transition-colors ${
                                  ipChartExpanded
                                    ? "bg-[#0071e3]/[0.04]"
                                    : "hover:bg-black/[0.02]"
                                }`}
                              >
                                <td className="py-2 pr-3">
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <ChevronDown
                                      className={`w-3 h-3 text-[#86868b] shrink-0 transition-transform duration-150 ${
                                        ipChartExpanded ? "rotate-180 text-[#0071e3]" : "-rotate-90"
                                      }`}
                                    />
                                    <span
                                      className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                                        isLive ? "bg-emerald-500" : "bg-black/15"
                                      }`}
                                    />
                                    <span className="font-mono font-medium text-[#1d1d1f] shrink-0">
                                      {entry.ip}
                                    </span>
                                    {loc && (
                                      <span className="text-[11px] text-[#86868b] truncate">
                                        {loc}
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2 pr-3 text-[#515154] truncate">
                                  {entry.nodeNames.length > 0
                                    ? entry.nodeNames.join("、")
                                    : "历史节点"}
                                </td>
                                <td className="py-2 pr-3 font-mono text-[11.5px] whitespace-nowrap">
                                  <span className="inline-block w-[74px] text-right text-sky-700">
                                    ↑ {formatTrafficBytes(entry.today.uploadBytes)}
                                  </span>
                                  <span className="mx-1 text-black/15">/</span>
                                  <span className="inline-block w-[74px] text-right text-emerald-700">
                                    ↓ {formatTrafficBytes(entry.today.downloadBytes)}
                                  </span>
                                </td>
                                <td className="py-2 pr-3 font-mono text-[11.5px] whitespace-nowrap">
                                  <span className="inline-block w-[74px] text-right text-[#515154]">
                                    ↑ {formatTrafficBytes(entry.total.uploadBytes)}
                                  </span>
                                  <span className="mx-1 text-black/15">/</span>
                                  <span className="inline-block w-[74px] text-right text-[#515154]">
                                    ↓ {formatTrafficBytes(entry.total.downloadBytes)}
                                  </span>
                                </td>
                                <td className="py-2 pr-3 font-mono font-semibold text-[#1d1d1f] text-right whitespace-nowrap">
                                  {formatTrafficBytes(ipTotal)}
                                </td>
                                <td
                                  className="py-2 text-right"
                                  onClick={(e) => e.stopPropagation()}
                                >
                                  {onResetTrafficStats && (
                                    <button
                                      type="button"
                                      onClick={() =>
                                        void onResetTrafficStats("ip", entry.ip)
                                      }
                                      className="btn-press px-1.5 py-0.5 rounded hover:bg-rose-50 text-[#86868b] hover:text-rose-600 text-[11px]"
                                      title={`清零 IP ${entry.ip} 的流量记录`}
                                    >
                                      清零
                                    </button>
                                  )}
                                </td>
                              </tr>
                              {ipChartExpanded && (
                                <tr className="bg-[#fafafc]/85">
                                  <td colSpan={6} className="px-3 py-3">
                                    <TrafficHistoryChart
                                      points={entry.daily ?? []}
                                      todayDate={traffic.todayDate}
                                      days={historyDays}
                                      onChangeDays={setHistoryDays}
                                      title={`出口 IP ${entry.ip} 历史趋势`}
                                      height={126}
                                      compact
                                    />
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })()}

      {/* Calm Inset Grouped Node List */}
      {state.nodes.length === 0 ? (
        <div className="mac-card rounded-2xl p-10 text-center text-[#86868b] text-[13px]">
          节点池为空，点击右上角「添加 IP 节点」粘贴住宅代理命令（curl --proxy）或 VLESS / VMess 链接。
        </div>
      ) : filteredNodes.length === 0 ? (
        <div className="mac-card rounded-2xl p-8 text-center text-[#86868b] text-[13px]">
          没有匹配「{search}」的节点
        </div>
      ) : (
        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.05]">
          {filteredNodes.map((node, nodeIdx) => {
            const boundItems = boundMap.get(node.id) ?? [];
            const showGroupHeaders = inUseCount > 0 && inUseCount < filteredNodes.length;
            const probe = node.lastProbe;
            const score = probe?.ipReport?.compositeScore ?? probe?.netCoffee?.trustScore ?? null;
            const restricted = Boolean(
              probe?.ipReport?.regionRestricted || probe?.netCoffee?.regionRestricted
            );
            const socksBinding = socksBindingMap.get(node.id) ?? null;
            const unhealthyBinding =
              (socksBinding?.health === "unhealthy" ? socksBinding : null) ??
              nodeUnhealthyBindingMap.get(node.id) ??
              null;
            const standbyBinding =
              (socksBinding?.health === "standby" ? socksBinding : null) ??
              nodeStandbyBindingMap.get(node.id) ??
              null;
            const socksLive = socksBinding?.listening ?? false;
            const socksUnhealthy = Boolean(
              socksBinding && (socksBinding.health === "unhealthy" || !socksBinding.listening)
            );
            const socksChecking = Boolean(
              socksBinding && socksBinding.listening && socksBinding.health === "checking"
            );
            const socksStandby = Boolean(
              socksBinding && socksBinding.listening && socksBinding.health === "standby"
            );
            const socksHeartbeatTime = socksBinding?.lastHeartbeatAt
              ? HEARTBEAT_TIME_FMT.format(socksBinding.lastHeartbeatAt * 1000)
              : null;
            const isHomeportProxy = node.protocol === "http" || node.protocol === "socks";
            const clashDetourBadForNode = Boolean(
              node.detourEnabled &&
                engine?.clashDetour?.checked &&
                !engine.clashDetour.ok
            );
            const probeAge = formatProbeAge(probe?.checkedAt);
            const nodeTraffic = traffic?.nodes[node.id] ?? null;
            const shownTraffic = nodeTraffic
              ? trafficPeriod === "today"
                ? nodeTraffic.today
                : nodeTraffic.total
              : null;
            const shownSlotTraffic = nodeTraffic
              ? trafficPeriod === "today"
                ? nodeTraffic.hardwareSlotToday
                : nodeTraffic.hardwareSlotTotal
              : null;
            const nodeInUse = boundItems.length > 0 || node.localSocksEnabled;
            const nodeTrafficHasBytes = Boolean(
              nodeTraffic &&
                (nodeTraffic.total.uploadBytes > 0 ||
                  nodeTraffic.total.downloadBytes > 0)
            );
            const showNodeTrafficRow = nodeInUse || nodeTrafficHasBytes;
            const displayTraffic = shownTraffic ?? { uploadBytes: 0, downloadBytes: 0 };
            const displayLive = nodeTraffic?.live ?? {
              uploadBps: 0,
              downloadBps: 0,
              activeConnections: 0,
            };
            const hasNodeLiveRate =
              displayLive.uploadBps > 0 || displayLive.downloadBps > 0;
            const nodeTrafficExpanded = expandedNodeTrafficId === node.id;

            return (
              <React.Fragment key={node.id}>
                {showGroupHeaders && nodeIdx === 0 && (
                  <div className="px-4 py-1.5 bg-[#f5f5f7]/80 text-[11px] font-medium text-[#6e6e73]">
                    已启用 / 已绑定账号（{inUseCount}）
                  </div>
                )}
                {showGroupHeaders && nodeIdx === inUseCount && (
                  <div className="px-4 py-1.5 bg-[#f5f5f7]/80 text-[11px] font-medium text-[#86868b]">
                    空闲节点（{filteredNodes.length - inUseCount}）
                  </div>
                )}
                <div
                  data-focus-target={`node:${node.id}`}
                  className="group px-4 py-3 flex flex-wrap items-center justify-between gap-3 hover:bg-black/[0.015] transition-colors"
                >
                {/* Left: Identity, Clash Relay & Local SOCKS5 */}
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        unhealthyBinding || clashDetourBadForNode
                          ? "bg-rose-500 animate-pulse"
                          : socksChecking || standbyBinding
                          ? "bg-amber-400"
                          : !probe
                          ? "bg-slate-300"
                          : probe.ok && !restricted
                          ? "bg-emerald-500"
                          : "bg-rose-500"
                      }`}
                    />
                    <span className="text-[13.5px] font-semibold text-[#1d1d1f]">
                      {node.name}
                    </span>
                    <span className="text-[11.5px] font-mono text-[#86868b] tabular-nums">
                      {node.protocol === "socks" ? "SOCKS5" : node.protocol.toUpperCase()} ·{" "}
                      {node.server}:{node.serverPort}
                    </span>
                    {node.detourEnabled && (
                      <span
                        className={`text-[11px] font-medium ${
                          clashDetourBadForNode
                            ? "text-rose-600"
                            : standbyBinding
                            ? "text-amber-700"
                            : "text-violet-700"
                        }`}
                      >
                        · {isHomeportProxy ? "Clash 握手" : "跳板"} :{node.detourPort}
                        {clashDetourBadForNode
                          ? "（异常）"
                          : standbyBinding
                          ? "（待命）"
                          : ""}
                      </span>
                    )}
                    {boundItems.map((b, idx) => (
                      <span
                        key={idx}
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-medium ${
                          b.provider === "antigravity"
                            ? "bg-violet-500/12 text-violet-700"
                            : b.provider === "openai"
                            ? "bg-emerald-500/12 text-emerald-700"
                            : b.provider === "hardware"
                            ? b.active
                              ? "bg-teal-500/12 text-teal-700"
                              : "bg-slate-500/10 text-slate-600"
                            : "bg-[#0071e3]/10 text-[#0071e3]"
                        }`}
                      >
                        {b.active && (
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              b.provider === "hardware" ? "bg-teal-600" : "bg-violet-600"
                            }`}
                          />
                        )}
                        {b.label}
                      </span>
                    ))}
                  </div>

                  {/* Local SOCKS5 endpoint row (kept separate from probe line to avoid awkward wrapping) */}
                  {node.localSocksEnabled && node.localSocksPort && (
                    <div className="pl-4 flex items-center gap-1.5 tabular-nums">
                      <button
                        type="button"
                        onClick={() =>
                          onCopyText(
                            `socks5://127.0.0.1:${node.localSocksPort}`,
                            "本地 SOCKS5 地址（指纹浏览器选 SOCKS5，账密留空）"
                          )
                        }
                        className={`btn-press inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md font-mono text-[11.5px] ${
                          socksUnhealthy
                            ? "bg-rose-50 hover:bg-rose-100/80 text-rose-800 border border-rose-200/90"
                            : socksChecking
                            ? "bg-amber-50 hover:bg-amber-100/80 text-amber-800 border border-amber-200/80"
                            : socksStandby
                            ? "bg-black/[0.04] hover:bg-black/[0.07] text-[#515154] border border-black/[0.08]"
                            : "bg-emerald-50 hover:bg-emerald-100/80 text-emerald-800"
                        }`}
                        title={
                          socksUnhealthy
                            ? socksBinding?.healthDetail ?? "本地 SOCKS5 通道已掉线"
                            : socksChecking
                            ? "正在执行端到端心跳验证..."
                            : socksStandby
                            ? socksBinding?.healthDetail ?? "待命：当前未使用，使用前请开启 Clash"
                            : `点击复制 socks5://127.0.0.1:${node.localSocksPort}${
                                socksHeartbeatTime
                                  ? `（最近心跳通过：${socksHeartbeatTime}${
                                      socksBinding?.latencyMs
                                        ? ` · ${socksBinding.latencyMs}ms`
                                        : ""
                                    }）`
                                  : ""
                              }`
                        }
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            socksUnhealthy
                              ? "bg-rose-500 animate-pulse"
                              : socksChecking
                              ? "bg-amber-400"
                              : socksStandby
                              ? "bg-slate-400"
                              : socksLive
                              ? "bg-emerald-500"
                              : "bg-amber-400"
                          }`}
                        />
                        SOCKS5 127.0.0.1:{node.localSocksPort}
                        {socksUnhealthy ? (
                          <span className="font-sans font-semibold text-[10.5px]">· 已掉线</span>
                        ) : socksChecking ? (
                          <span className="font-sans font-medium text-[10.5px]">· 检测中</span>
                        ) : socksStandby ? (
                          <span className="font-sans font-medium text-[10.5px]">· 待命</span>
                        ) : socksBinding?.latencyMs ? (
                          <span className="font-sans text-[10.5px] opacity-85">
                            · 在线 {socksBinding.latencyMs}ms
                          </span>
                        ) : null}
                        <Copy className="w-3 h-3 opacity-70" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleTestSocks(node.id)}
                        disabled={testingSocksId !== null}
                        className="btn-press px-1.5 py-0.5 rounded-md bg-black/[0.04] hover:bg-black/[0.08] text-[11px] font-medium text-[#515154] disabled:opacity-45"
                        title="直接走该本地 SOCKS5 端口实测实际出口 IP 与延迟"
                      >
                        {testingSocksId === node.id ? "实测中..." : "实测"}
                      </button>
                    </div>
                  )}

                  {/* Concise 1-line probe summary */}
                  <div className="pl-4 text-[12px] text-[#86868b] flex items-center gap-2 flex-wrap tabular-nums">
                    {!probe ? (
                      <span>未测速</span>
                    ) : !probe.ok ? (
                      <span className="text-rose-600">{probe.error ?? "探测失败"}</span>
                    ) : (
                      <>
                        {probe.exitIp && (
                          <span className="font-mono text-[#1d1d1f]">{probe.exitIp}</span>
                        )}
                        {probe.country && (
                          <span>
                            · {[probe.country, probe.city].filter(Boolean).join("/")}
                          </span>
                        )}
                        {probe.apiLatencyMs !== null && <span>· {probe.apiLatencyMs}ms</span>}
                        {score !== null && (
                          <span
                            className={`font-medium ${
                              restricted || score < 60
                                ? "text-rose-600"
                                : score < 80
                                ? "text-amber-700"
                                : "text-emerald-700"
                            }`}
                          >
                            · 纯净分 {score}
                          </span>
                        )}
                        {probe.ipReport?.ipTypeConsensus === "residential" && (
                          <span className="text-emerald-700">· 住宅</span>
                        )}
                        {probe.ipReport?.ipTypeConsensus === "datacenter" && (
                          <span className="text-amber-700">· 机房</span>
                        )}
                        {probeAge && (
                          <span className="text-[11px] text-[#a1a1a6]">· {probeAge}</span>
                        )}
                      </>
                    )}
                  </div>

                  {/* Live channel failure detail (never hidden behind stale probe green) */}
                  {(unhealthyBinding || clashDetourBadForNode) && (() => {
                    const needsEngineReload =
                      !engine?.running || unhealthyBinding?.listening === false;
                    return (
                      <div className="pl-4 pt-0.5 flex items-center gap-2 flex-wrap text-[11.5px] text-rose-700">
                        <span className="inline-flex items-center gap-1 leading-snug">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-600" />
                          {unhealthyBinding?.healthDetail ??
                            engine?.clashDetour?.detail ??
                            "代理通道异常，实际连接无法通过"}
                        </span>
                        {needsEngineReload && onReloadEngine && (
                          <button
                            type="button"
                            onClick={() => void onReloadEngine()}
                            disabled={reloadingEngine}
                            className="btn-press inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-medium disabled:opacity-50"
                          >
                            {reloadingEngine ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : (
                              <RotateCw className="w-3 h-3" />
                            )}
                            {reloadingEngine
                              ? engine?.running
                                ? "重载中..."
                                : "启动中..."
                              : engine?.running
                              ? "重载代理引擎"
                              : "启动代理引擎"}
                          </button>
                        )}
                        {!needsEngineReload &&
                          node.detourEnabled &&
                          (clashDetourBadForNode || Boolean(unhealthyBinding)) &&
                          (!engine?.clashDetour?.checked ||
                            (engine.clashDetour.clashRunning &&
                              engine.clashDetour.mode !== "direct")) &&
                          onSwitchClashDetour && (
                            <button
                              type="button"
                              onClick={() =>
                                void onSwitchClashDetour(
                                  engine?.clashDetour?.recommendedProxy ?? null
                                )
                              }
                              disabled={switchingClashDetour}
                              className="btn-press inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-medium disabled:opacity-50"
                            >
                              {switchingClashDetour ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <RotateCw className="w-3 h-3" />
                              )}
                              {switchingClashDetour
                                ? "切换中..."
                                : engine?.clashDetour?.recommendedProxy
                                ? `一键切换 Clash 至 ${engine.clashDetour.recommendedProxy}`
                                : "一键切换 Clash 节点"}
                            </button>
                          )}
                      </div>
                    );
                  })()}

                  {/* Quiet inline standby explanation (no false green dot, no panic banner) */}
                  {!unhealthyBinding &&
                    !clashDetourBadForNode &&
                    standbyBinding?.healthDetail && (
                      <div className="pl-4 pt-0.5 flex items-center gap-1.5 text-[11.5px] text-amber-700/90">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-500" />
                        <span className="leading-snug">
                          {standbyBinding.healthDetail}
                        </span>
                      </div>
                    )}

                  {/* Fixed-Geometry Per-Node Traffic Strip (aligned columns, zero reflow on rate/byte ticks) */}
                  {showNodeTrafficRow && (
                    <div className="pl-4 pt-1 space-y-1.5">
                      <div className="flex items-center gap-2 tabular-nums">
                        <div
                          className="inline-flex items-center h-[26px] rounded-lg bg-[#f5f5f7]/85 border border-black/[0.05] divide-x divide-black/[0.06] text-[11px] shrink-0"
                          title={`今日 ↑ ${formatTrafficBytes(
                            nodeTraffic?.today.uploadBytes ?? 0
                          )} / ↓ ${formatTrafficBytes(
                            nodeTraffic?.today.downloadBytes ?? 0
                          )} · 累计 ↑ ${formatTrafficBytes(
                            nodeTraffic?.total.uploadBytes ?? 0
                          )} / ↓ ${formatTrafficBytes(
                            nodeTraffic?.total.downloadBytes ?? 0
                          )}`}
                        >
                          <span className="px-2 text-[10.5px] text-[#86868b] font-medium whitespace-nowrap">
                            {trafficPeriod === "today" ? "今日" : "累计"}
                          </span>
                          <span className="inline-flex items-center justify-between gap-1 px-2 w-[90px] shrink-0 font-mono">
                            <ArrowUp className="w-2.5 h-2.5 text-sky-600 shrink-0" />
                            <span className="text-[#1d1d1f] font-medium text-right whitespace-nowrap">
                              {formatTrafficBytes(displayTraffic.uploadBytes)}
                            </span>
                          </span>
                          <span className="inline-flex items-center justify-between gap-1 px-2 w-[90px] shrink-0 font-mono">
                            <ArrowDown className="w-2.5 h-2.5 text-emerald-600 shrink-0" />
                            <span className="text-[#1d1d1f] font-medium text-right whitespace-nowrap">
                              {formatTrafficBytes(displayTraffic.downloadBytes)}
                            </span>
                          </span>
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 w-[196px] shrink-0 font-mono ${
                              hasNodeLiveRate ? "text-[#1d1d1f]" : "text-[#a1a1a6]"
                            }`}
                            title={
                              displayLive.activeConnections > 0
                                ? `实时速率 · ${displayLive.activeConnections} 条活跃连接`
                                : "实时速率 · 空闲"
                            }
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full shrink-0 transition-colors duration-200 ${
                                hasNodeLiveRate ? "bg-emerald-500" : "bg-black/15"
                              }`}
                            />
                            <span className="inline-block w-[76px] text-right whitespace-nowrap">
                              ↑{formatTrafficRate(displayLive.uploadBps)}
                            </span>
                            <span className="inline-block w-[76px] text-right whitespace-nowrap">
                              ↓{formatTrafficRate(displayLive.downloadBps)}
                            </span>
                          </span>
                        </div>

                        {shownSlotTraffic &&
                          shownSlotTraffic.uploadBytes +
                            shownSlotTraffic.downloadBytes >
                            0 && (
                            <span
                              className="inline-flex items-center gap-1 px-1.5 h-[22px] rounded-md bg-teal-500/10 text-teal-700 font-mono text-[10.5px] whitespace-nowrap shrink-0"
                              title="其中由 Docker 硬件隔离槽产生的流量"
                            >
                              <span className="font-sans">硬件槽</span>
                              <span>
                                {formatTrafficBytes(
                                  shownSlotTraffic.uploadBytes +
                                    shownSlotTraffic.downloadBytes
                                )}
                              </span>
                            </span>
                          )}

                        <button
                          type="button"
                          onClick={() =>
                            setExpandedNodeTrafficId(
                              nodeTrafficExpanded ? null : node.id
                            )
                          }
                          className={`btn-press inline-flex items-center gap-1 px-2 h-[26px] rounded-lg text-[11px] font-medium whitespace-nowrap shrink-0 ${
                            nodeTrafficExpanded
                              ? "bg-[#0071e3]/12 text-[#0071e3]"
                              : "bg-black/[0.035] hover:bg-black/[0.07] text-[#6e6e73] hover:text-[#1d1d1f]"
                          }`}
                          title="展开查看该节点历史天数流量曲线"
                        >
                          <TrendingUp className="w-3 h-3" />
                          <span>曲线</span>
                          <ChevronDown
                            className={`w-3 h-3 transition-transform duration-150 ${
                              nodeTrafficExpanded ? "rotate-180" : ""
                            }`}
                          />
                        </button>

                        {onResetTrafficStats && nodeTrafficHasBytes && (
                          <button
                            type="button"
                            onClick={() =>
                              void onResetTrafficStats("node", node.id)
                            }
                            className="btn-press text-[11px] text-[#a1a1a6] hover:text-rose-600 opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity duration-150 whitespace-nowrap shrink-0"
                            title="清零该节点的流量统计"
                          >
                            清零
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                {/* Right: Quiet Action Cluster */}
                <div className="flex items-center gap-1 shrink-0">
                  {node.localSocksEnabled ? (
                    <button
                      onClick={() => handleToggleSocks(node, false)}
                      disabled={socksBusyId !== null}
                      className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-rose-50 text-emerald-700 hover:text-rose-700 text-[12px] font-medium disabled:opacity-45"
                      title="关闭并回收该节点的本地 SOCKS5 端口（不影响 Claude 账号绑定）"
                    >
                      {socksBusyId === node.id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Network className="w-3.5 h-3.5" />
                      )}
                      关闭 SOCKS5
                    </button>
                  ) : (
                    <button
                      onClick={() => handleToggleSocks(node, true)}
                      disabled={socksBusyId !== null}
                      className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245] disabled:opacity-45"
                      title="单独为该节点开放本地 SOCKS5 端口，供指纹浏览器或本机应用使用"
                    >
                      {socksBusyId === node.id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Network className="w-3.5 h-3.5 text-emerald-600" />
                      )}
                      开放 SOCKS5
                    </button>
                  )}
                  <button
                    onClick={() => handleProbe(node.id)}
                    disabled={probingId !== null}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#424245] disabled:opacity-45"
                  >
                    {probingId === node.id ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Activity className="w-3.5 h-3.5 text-[#0071e3]" />
                    )}
                    {probingId === node.id ? "检测中" : "测速"}
                  </button>
                  <button
                    onClick={() => setReportModal({ nodeId: node.id, initialTab: "summary" })}
                    className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3]"
                    title="查看多源 IP 风险报告"
                  >
                    <FileSearch className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => setReportModal({ nodeId: node.id, initialTab: "web" })}
                    disabled={restricted}
                    className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3] disabled:opacity-35"
                    title="应用内代理网页复核"
                  >
                    <Globe className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => void handleExportSingle(node)}
                    disabled={exportingSingleId !== null}
                    className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73] hover:text-[#0071e3] disabled:opacity-45"
                    title="导出节点链接（可直接导入）"
                  >
                    {exportingSingleId === node.id ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Download className="w-4 h-4" />
                    )}
                  </button>
                  <button
                    onClick={() => openEdit(node)}
                    className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#86868b] hover:text-[#1d1d1f]"
                    title="备注、Clash 跳板与 SOCKS5 设置"
                  >
                    <Settings2 className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => onDeleteNode(node.id)}
                    className="btn-press p-1.5 rounded-lg hover:bg-rose-50 text-[#86868b] hover:text-rose-600"
                    title="删除节点"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>

                {showNodeTrafficRow && nodeTrafficExpanded && (
                  <div className="w-full basis-full pt-1 pl-4">
                    <div className="rounded-xl bg-[#f5f5f7]/75 border border-black/[0.05] p-3 space-y-2.5">
                      <TrafficHistoryChart
                        points={nodeTraffic?.daily ?? []}
                        todayDate={traffic?.todayDate}
                        days={historyDays}
                        onChangeDays={setHistoryDays}
                        title={`${node.name} 历史流量曲线`}
                        height={132}
                        compact
                      />
                      {nodeTraffic && nodeTraffic.byIp.length > 1 && (
                        <div className="pt-2 border-t border-black/[0.06] space-y-1 text-[11px] tabular-nums">
                          <div className="text-[10.5px] text-[#86868b] font-medium">
                            节点历史出口 IP 分布（{nodeTraffic.byIp.length}）
                          </div>
                          {nodeTraffic.byIp.map((ipRow) => {
                            const ipShown =
                              trafficPeriod === "today"
                                ? ipRow.today
                                : ipRow.total;
                            const loc = [ipRow.country, ipRow.city]
                              .filter(Boolean)
                              .join("/");
                            return (
                              <div
                                key={ipRow.ip}
                                className="flex items-center justify-between gap-3"
                              >
                                <span className="inline-flex items-center gap-1.5 min-w-0">
                                  <span className="font-mono font-medium text-[#1d1d1f]">
                                    {ipRow.ip}
                                  </span>
                                  {loc && (
                                    <span className="text-[#86868b] truncate">
                                      {loc}
                                    </span>
                                  )}
                                </span>
                                <span className="font-mono shrink-0 flex items-center gap-2 whitespace-nowrap">
                                  <span className="inline-block w-[68px] text-right text-sky-700">
                                    ↑ {formatTrafficBytes(ipShown.uploadBytes)}
                                  </span>
                                  <span className="inline-block w-[68px] text-right text-emerald-700">
                                    ↓ {formatTrafficBytes(ipShown.downloadBytes)}
                                  </span>
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
              </React.Fragment>
            );
          })}
        </div>
      )}

      {/* Multi-Source Risk Report Modal */}
      {reportNode && reportModal && (
        <NetCoffeeReportModal
          node={reportNode}
          checkerSites={state.checkerSites ?? []}
          initialTab={reportModal.initialTab}
          probing={probingId === reportNode.id}
          openingBrowser={openingBrowserId === reportNode.id}
          onClose={() => setReportModal(null)}
          onReprobe={handleProbe}
          onOpenCheckers={handleOpenBrowser}
          onAddCheckerSite={onAddCheckerSite}
          onToggleCheckerSite={onToggleCheckerSite}
          onDeleteCheckerSite={onDeleteCheckerSite}
        />
      )}

      {/* Batch Export Nodes Modal */}
      {exportModalOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={(e) => {
            if (e.target === e.currentTarget) setExportModalOpen(false);
          }}
        >
          <div className="mac-card modal-enter w-full max-w-xl rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-[15px] font-semibold text-[#1d1d1f] flex items-center gap-2">
                <Download className="w-4 h-4 text-[#0071e3]" />
                批量导出节点
              </h3>
              <button
                type="button"
                onClick={() => setExportModalOpen(false)}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {exportLoading ? (
              <div className="py-10 flex items-center justify-center gap-2 text-[13px] text-[#6e6e73]">
                <Loader2 className="w-4 h-4 animate-spin text-[#0071e3]" />
                正在生成可导入链接...
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex items-center justify-between text-[12px] text-[#6e6e73]">
                  <span>已选 {selectedExportCount} / {exportedItems.length} 个节点（每行一条，可直接批量导入）</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        setSelectedExportIds(new Set(exportedItems.map((i) => i.id)))
                      }
                      className="text-[#0071e3] hover:underline font-medium"
                    >
                      全选
                    </button>
                    <button
                      type="button"
                      onClick={() => setSelectedExportIds(new Set())}
                      className="text-[#6e6e73] hover:text-[#1d1d1f]"
                    >
                      清空
                    </button>
                  </div>
                </div>

                <div className="max-h-44 overflow-y-auto rounded-xl border border-black/[0.08] divide-y divide-black/[0.05]">
                  {exportedItems.map((item) => {
                    const checked = selectedExportIds.has(item.id);
                    const node = state.nodes.find((n) => n.id === item.id);
                    return (
                      <label
                        key={item.id}
                        className="px-3 py-2 flex items-center justify-between gap-3 text-[12.5px] cursor-pointer hover:bg-black/[0.02]"
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              setSelectedExportIds((prev) => {
                                const next = new Set(prev);
                                if (e.target.checked) next.add(item.id);
                                else next.delete(item.id);
                                return next;
                              });
                            }}
                          />
                          <span className="font-medium text-[#1d1d1f] truncate">
                            {item.name}
                          </span>
                          <span className="text-[11px] uppercase font-mono text-[#86868b] shrink-0">
                            {item.protocol}
                          </span>
                        </span>
                        {node && (
                          <span className="font-mono text-[11.5px] text-[#86868b] shrink-0">
                            {node.server}:{node.serverPort}
                          </span>
                        )}
                      </label>
                    );
                  })}
                </div>

                {exportErrors.length > 0 && (
                  <div className="text-[11.5px] text-rose-600">
                    {exportErrors.join("；")}
                  </div>
                )}

                <textarea
                  readOnly
                  rows={5}
                  value={selectedExportText}
                  placeholder="请至少选择一个节点"
                  className="w-full rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[11.5px] font-mono text-[#1d1d1f] focus:outline-none selectable"
                />

                <div className="flex items-center justify-end gap-2 pt-1">
                  <button
                    type="button"
                    disabled={!selectedExportText}
                    onClick={handleDownloadExportFile}
                    className="btn-press inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[#1d1d1f] text-[12.5px] font-medium disabled:opacity-40"
                  >
                    <Download className="w-3.5 h-3.5" />
                    导出 .txt
                  </button>
                  <button
                    type="button"
                    disabled={!selectedExportText}
                    onClick={() => {
                      onCopyText(
                        selectedExportText,
                        `${selectedExportCount} 个节点链接`
                      );
                      setExportModalOpen(false);
                    }}
                    className="btn-press inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-40"
                  >
                    <Copy className="w-3.5 h-3.5" />
                    复制全部 ({selectedExportCount})
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Node Settings Modal */}
      {editing && (
        <div
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4"
          onClick={(e) => {
            if (e.target === e.currentTarget) setEditing(null);
          }}
        >
          <div className="mac-card modal-enter w-full max-w-md rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-[15px] font-semibold text-[#1d1d1f] flex items-center gap-2">
                <Network className="w-4 h-4 text-[#0071e3]" />
                节点设置
              </h3>
              <button
                onClick={() => setEditing(null)}
                className="p-1 rounded-lg hover:bg-black/[0.05] text-[#86868b]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={saveEdit} className="space-y-3.5">
              <div>
                <label className="block text-[12px] font-medium text-[#515154] mb-1">
                  节点备注名称
                </label>
                <input
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  required
                  className="w-full rounded-xl border border-black/[0.12] px-3 py-2 text-[13px]"
                />
              </div>

              {(editing.protocol === "http" || editing.protocol === "socks") && (
                <div>
                  <label className="block text-[12px] font-medium text-[#515154] mb-1">
                    上游住宅代理协议（Webshare 等服务商推荐 SOCKS5）
                  </label>
                  <select
                    value={editProto}
                    onChange={(e) => setEditProto(e.target.value as "http" | "socks")}
                    className="w-full rounded-xl border border-black/[0.12] bg-white px-3 py-2 text-[13px]"
                  >
                    <option value="socks">SOCKS5（推荐：兼容 Claude 与 IPv4/IPv6 站点）</option>
                    <option value="http">HTTP（部分服务商在部分域名可能断连）</option>
                  </select>
                </div>
              )}

              <div className="rounded-xl p-3.5 bg-[#f7f7f9] space-y-2.5">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={detourEnabled}
                    onChange={(e) => setDetourEnabled(e.target.checked)}
                    className="mt-0.5"
                  />
                  <div>
                    <div className="text-[13px] font-medium text-[#1d1d1f]">
                      {editing.protocol === "http" || editing.protocol === "socks"
                        ? "经本地 Clash 跳板握手（加密链式转发）"
                        : "启用本地 Clash 跳板兜底"}
                    </div>
                    <p className="text-[11.5px] text-[#6e6e73] mt-0.5">
                      {editing.protocol === "http" || editing.protocol === "socks"
                        ? "强制经本地 Clash 加密连向该住宅出口 IP，绝不直连发送明文凭据；出口始终是你的住宅 IP。"
                        : "节点入口被阻断时经 Clash 转发到入口，出口 IP 仍是你的住宅节点。"}
                    </p>
                  </div>
                </label>

                {detourEnabled && (
                  <div className="grid grid-cols-3 gap-2 pt-1">
                    <div className="col-span-2">
                      <label className="block text-[11px] text-[#6e6e73] mb-1">主机</label>
                      <input
                        value={detourHost}
                        onChange={(e) => setDetourHost(e.target.value)}
                        className="w-full rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12.5px] font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-[#6e6e73] mb-1">端口</label>
                      <input
                        type="number"
                        value={detourPort}
                        onChange={(e) => setDetourPort(Number(e.target.value))}
                        className="w-full rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12.5px] font-mono"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="rounded-xl p-3.5 bg-[#f7f7f9] space-y-2.5">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editSocksEnabled}
                    onChange={(e) => setEditSocksEnabled(e.target.checked)}
                    className="mt-0.5"
                  />
                  <div>
                    <div className="text-[13px] font-medium text-[#1d1d1f]">
                      开放本地 SOCKS5 / HTTP 端口
                    </div>
                    <p className="text-[11.5px] text-[#6e6e73] mt-0.5">
                      监听 127.0.0.1 专有端口供 AdsPower 等指纹浏览器或本地软件直接连接。
                    </p>
                  </div>
                </label>

                {editSocksEnabled && (
                  <div className="pt-1">
                    <label className="block text-[11px] text-[#6e6e73] mb-1">
                      本地端口（留空自动分配 10801+）
                    </label>
                    <input
                      type="number"
                      min={1024}
                      max={65535}
                      value={editSocksPort}
                      onChange={(e) => setEditSocksPort(e.target.value)}
                      placeholder="自动 10801+"
                      className="w-full rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12.5px] font-mono"
                    />
                  </div>
                )}
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setEditing(null)}
                  className="btn-press px-4 py-2 rounded-xl bg-black/[0.05] text-[13px] font-medium"
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="btn-press px-4 py-2 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13px] font-medium"
                >
                  保存
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
});
