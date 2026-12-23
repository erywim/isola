import React, { useMemo, useState } from "react";
import {
  Activity,
  FileSearch,
  FolderInput,
  Globe,
  Loader2,
  Network,
  Plus,
  Search,
  Settings2,
  Trash2,
  X,
} from "lucide-react";
import type { AppState, ProxyNode } from "../types";
import { NetCoffeeReportModal } from "./NetCoffeeReportModal";

interface Props {
  state: AppState;
  legacyAvailable: boolean;
  onImportBatch: (rawText: string) => Promise<void>;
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
    detourEnabled: boolean;
    detourHost: string;
    detourPort: number;
  }) => Promise<void>;
  onDeleteNode: (nodeId: string) => Promise<void>;
}

export const NodesView: React.FC<Props> = ({
  state,
  legacyAvailable,
  onImportBatch,
  onImportLegacy,
  onProbeNode,
  onOpenCheckers,
  onAddCheckerSite,
  onToggleCheckerSite,
  onDeleteCheckerSite,
  onUpdateNode,
  onDeleteNode,
}) => {
  const [importOpen, setImportOpen] = useState(state.nodes.length === 0);
  const [rawLinks, setRawLinks] = useState("");
  const [importing, setImporting] = useState(false);
  const [search, setSearch] = useState("");
  const [probingId, setProbingId] = useState<string | null>(null);
  const [openingBrowserId, setOpeningBrowserId] = useState<string | null>(null);
  const [reportModal, setReportModal] = useState<{
    nodeId: string;
    initialTab: "summary" | "web";
  } | null>(null);
  const [editing, setEditing] = useState<ProxyNode | null>(null);

  const [editName, setEditName] = useState("");
  const [detourEnabled, setDetourEnabled] = useState(false);
  const [detourHost, setDetourHost] = useState("127.0.0.1");
  const [detourPort, setDetourPort] = useState(7897);

  // Map nodeId -> bound account labels (both standalone & Magpie)
  const boundMap = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const acc of state.accounts) {
      if (acc.kind === "official" && acc.nodeId) {
        const list = m.get(acc.nodeId) ?? [];
        list.push(acc.name);
        m.set(acc.nodeId, list);
      }
    }
    for (const b of state.magpieBindings ?? []) {
      if (b.nodeId) {
        const list = m.get(b.nodeId) ?? [];
        list.push(b.label);
        m.set(b.nodeId, list);
      }
    }
    return m;
  }, [state.accounts, state.magpieBindings]);

  const filteredNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return state.nodes;
    return state.nodes.filter((n) => {
      const exitIp = n.lastProbe?.exitIp ?? "";
      return (
        n.name.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        exitIp.toLowerCase().includes(q)
      );
    });
  }, [state.nodes, search]);

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawLinks.trim()) return;
    setImporting(true);
    try {
      await onImportBatch(rawLinks);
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

  const openEdit = (n: ProxyNode) => {
    setEditing(n);
    setEditName(n.name);
    setDetourEnabled(n.detourEnabled);
    setDetourHost(n.detourHost || "127.0.0.1");
    setDetourPort(n.detourPort || 7897);
  };

  const saveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    await onUpdateNode({
      id: editing.id,
      name: editName,
      detourEnabled,
      detourHost,
      detourPort,
    });
    setEditing(null);
  };

  return (
    <div className="space-y-4">
      {/* Clean Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#86868b] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={`筛选 ${state.nodes.length} 个节点（名称 / IP）`}
              className="pl-8 pr-3 py-1.5 rounded-xl bg-white border border-black/[0.08] text-[12.5px] w-60 focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
            />
          </div>
        </div>

        <div className="flex items-center gap-2">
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
            onClick={() => setImportOpen((v) => !v)}
            className="btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium"
          >
            <Plus className="w-4 h-4" />
            添加节点
          </button>
        </div>
      </div>

      {/* Collapsible Import Drawer */}
      {importOpen && (
        <form onSubmit={handleImport} className="mac-card rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-[13.5px] font-semibold text-[#1d1d1f]">
              粘贴 VLESS / VMess 链接（支持多行批量导入）
            </span>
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
          <textarea
            value={rawLinks}
            onChange={(e) => setRawLinks(e.target.value)}
            rows={3}
            placeholder="vless://... 或 vmess://...（每行一条）"
            className="w-full rounded-xl border border-black/[0.1] bg-[#fafafa] px-3 py-2 text-[12px] font-mono text-[#1d1d1f] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25 resize-y"
          />
          <div className="flex justify-end gap-2">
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
              导入节点池
            </button>
          </div>
        </form>
      )}

      {/* Calm Inset Grouped Node List */}
      {state.nodes.length === 0 ? (
        <div className="mac-card rounded-2xl p-10 text-center text-[#86868b] text-[13px]">
          节点池为空，点击右上角「添加节点」粘贴 VLESS / VMess 链接。
        </div>
      ) : filteredNodes.length === 0 ? (
        <div className="mac-card rounded-2xl p-8 text-center text-[#86868b] text-[13px]">
          没有匹配「{search}」的节点
        </div>
      ) : (
        <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.05]">
          {filteredNodes.map((node) => {
            const boundNames = boundMap.get(node.id) ?? [];
            const probe = node.lastProbe;
            const score = probe?.ipReport?.compositeScore ?? probe?.netCoffee?.trustScore ?? null;
            const restricted = Boolean(
              probe?.ipReport?.regionRestricted || probe?.netCoffee?.regionRestricted
            );

            return (
              <div
                key={node.id}
                className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 hover:bg-black/[0.015] transition-colors"
              >
                {/* Left: Identity & Binding */}
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        !probe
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
                      {node.protocol.toUpperCase()} · {node.server}:{node.serverPort}
                    </span>
                    {node.detourEnabled && (
                      <span className="text-[11px] text-violet-700 font-medium">
                        · 跳板 :{node.detourPort}
                      </span>
                    )}
                    {boundNames.length > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-[#0071e3]/10 text-[#0071e3] text-[11px] font-medium">
                        {boundNames.join(" / ")}
                      </span>
                    )}
                  </div>

                  {/* Concise 1-line probe summary */}
                  <div className="pl-4 mt-0.5 text-[12px] text-[#86868b] flex items-center gap-2 flex-wrap tabular-nums">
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
                      </>
                    )}
                  </div>
                </div>

                {/* Right: Quiet Action Cluster */}
                <div className="flex items-center gap-1 shrink-0">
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
                    onClick={() => openEdit(node)}
                    className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#86868b] hover:text-[#1d1d1f]"
                    title="备注与跳板设置"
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
              </div>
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

      {/* Node Settings Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] flex items-center justify-center p-4">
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
                      启用本地 Clash 跳板兜底
                    </div>
                    <p className="text-[11.5px] text-[#6e6e73] mt-0.5">
                      节点入口被阻断时经 Clash 转发到入口，出口 IP 仍是你的住宅节点。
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
};
