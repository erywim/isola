import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  CheckCircle2,
  ExternalLink,
  Globe,
  Layers,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserCheck,
  X,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type {
  AggregatedIpReport,
  CustomCheckerSite,
  IpProviderResult,
  NetCoffeeCheckResult,
  ProxyNode,
} from "../types";

export function verdictTone(verdict: string): {
  pillClass: string;
  bannerClass: string;
  textClass: string;
} {
  switch (verdict) {
    case "safe":
      return {
        pillClass: "bg-emerald-50 text-emerald-700 border border-emerald-200/80",
        bannerClass: "bg-emerald-50/70 border-emerald-200",
        textClass: "text-emerald-600",
      };
    case "caution":
      return {
        pillClass: "bg-amber-50 text-amber-800 border border-amber-200/80",
        bannerClass: "bg-amber-50/70 border-amber-200",
        textClass: "text-amber-600",
      };
    case "high_risk":
    case "restricted":
      return {
        pillClass: "bg-rose-100 text-rose-800 border border-rose-200",
        bannerClass: "bg-rose-50/80 border-rose-200",
        textClass: "text-rose-600",
      };
    default:
      return {
        pillClass: "bg-slate-100 text-slate-600 border border-slate-200",
        bannerClass: "bg-slate-50 border-slate-200",
        textClass: "text-slate-500",
      };
  }
}

function scoreColorClass(score: number | null): string {
  if (score === null) return "text-slate-400";
  if (score >= 80) return "text-emerald-600";
  if (score >= 50) return "text-amber-600";
  return "text-rose-600";
}

/** Compact inline multi-source summary pills for Node Cards / Account Cards / Audit Tables / Wizard */
export const NetCoffeeInlineBadges: React.FC<{
  report?: AggregatedIpReport | null;
  nc?: NetCoffeeCheckResult | null;
  compact?: boolean;
}> = React.memo(({ report, nc, compact = false }) => {
  if (report) {
    const tone = verdictTone(report.verdict);
    return (
      <span className="inline-flex flex-wrap items-center gap-1.5 text-[11px]">
        <span className={`px-2 py-0.5 rounded-md font-semibold tabular-nums ${tone.pillClass}`}>
          {report.regionRestricted
            ? "受限地区 · 0分"
            : report.compositeScore !== null
            ? `多源综合 ${report.compositeScore} 分 · ${report.verdictLabel.split(" · ")[0]}`
            : report.verdictLabel}
        </span>

        {report.ipTypeConsensus === "residential" && (
          <span className="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200/70 font-medium">
            家庭住宅IP{!compact ? " (多源一致)" : ""}
          </span>
        )}
        {report.ipTypeConsensus === "datacenter" && (
          <span className="px-2 py-0.5 rounded-md bg-amber-50 text-amber-800 border border-amber-200/80 font-medium">
            机房IP
          </span>
        )}
        {report.ipTypeConsensus === "mixed" && (
          <span className="px-2 py-0.5 rounded-md bg-amber-100 text-amber-900 font-medium">
            ⚠️ 住宅/机房分歧
          </span>
        )}

        {!compact && report.hasDisagreement && report.ipTypeConsensus !== "mixed" && (
          <span className="px-2 py-0.5 rounded-md bg-amber-100 text-amber-900 font-medium">
            ⚠️ 多源评分分歧
          </span>
        )}

        {!compact && report.riskFlags.length > 0 && (
          <span className="px-2 py-0.5 rounded-md bg-rose-50 text-rose-700 border border-rose-200/80 font-medium">
            风险：{report.riskFlags.slice(0, 3).join(" / ")}
            {report.riskFlags.length > 3 ? ` +${report.riskFlags.length - 3}` : ""}
          </span>
        )}

        {!compact && report.anyDnsLeaked && (
          <span className="px-2 py-0.5 rounded-md bg-rose-100 text-rose-800 font-medium">
            ⚠️ DNS 泄露
          </span>
        )}
        {!compact && !report.anyDnsLeaked && report.dnsSources.length > 0 && (
          <span className="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 font-medium">
            双DNS无泄露
          </span>
        )}

        {!compact && report.totalAutoProviders > 0 && (
          <span className="text-[10.5px] text-[#86868b] tabular-nums">
            ({report.respondingProviders}/{report.totalAutoProviders} 源)
          </span>
        )}
      </span>
    );
  }

  // Fallback for cached probes saved prior to multi-source upgrade
  if (!nc) return null;
  if (!nc.ok && !nc.regionRestricted && nc.trustScore === null) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-100 text-slate-600 text-[11px]">
        ip.net.coffee 暂不可达
      </span>
    );
  }
  const pill = nc.regionRestricted
    ? "bg-rose-100 text-rose-800"
    : (nc.trustScore ?? 0) >= 80
    ? "bg-emerald-50 text-emerald-700"
    : (nc.trustScore ?? 0) >= 50
    ? "bg-sky-50 text-sky-700"
    : "bg-rose-100 text-rose-800";

  return (
    <span className="inline-flex flex-wrap items-center gap-1.5 text-[11px]">
      <span className={`px-2 py-0.5 rounded-md font-semibold tabular-nums ${pill}`}>
        {nc.regionRestricted
          ? "受限地区 · 0分"
          : `信任分 ${nc.trustScore ?? "-"} · ${nc.trustLabel ?? ""}`}
      </span>
      {nc.isResidential === true && (
        <span className="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 font-medium">
          家庭住宅IP
        </span>
      )}
      {nc.isResidential === false && (
        <span className="px-2 py-0.5 rounded-md bg-amber-50 text-amber-800 font-medium">
          机房IP
        </span>
      )}
    </span>
  );
});

interface ModalProps {
  node: ProxyNode;
  checkerSites: CustomCheckerSite[];
  initialTab?: "summary" | "web";
  probing: boolean;
  openingBrowser: boolean;
  onClose: () => void;
  onReprobe: (nodeId: string) => Promise<void>;
  onOpenCheckers: (nodeId: string, urls?: string[]) => Promise<void>;
  onAddCheckerSite: (
    name: string,
    url: string,
    requiresHumanVerification: boolean
  ) => Promise<void>;
  onToggleCheckerSite: (siteId: string, enabled: boolean) => Promise<void>;
  onDeleteCheckerSite: (siteId: string) => Promise<void>;
}

const LatencyBadge: React.FC<{
  ok: boolean | null;
  ms: number | null;
  restricted: boolean;
}> = ({ ok, ms, restricted }) => {
  if (restricted || ok === false) {
    return (
      <span className="px-2 py-0.5 rounded-md bg-rose-100 text-rose-800 text-[11.5px] font-medium">
        不可访问
      </span>
    );
  }
  if (ok === true) {
    const latency = ms ?? 0;
    const tone =
      latency < 250
        ? "bg-emerald-100 text-emerald-800"
        : latency < 500
        ? "bg-emerald-50 text-emerald-700"
        : "bg-amber-50 text-amber-800";
    const label = latency < 250 ? "正常" : latency < 500 ? "良好" : "较慢";
    return (
      <span className="inline-flex items-center gap-1.5 text-[11.5px] tabular-nums">
        <span className={`px-2 py-0.5 rounded-md font-medium ${tone}`}>{label}</span>
        {ms !== null && <span className="text-[#6e6e73] font-mono">{ms}ms</span>}
      </span>
    );
  }
  return (
    <span className="px-2 py-0.5 rounded-md bg-slate-100 text-slate-600 text-[11.5px]">
      未测
    </span>
  );
};

const ProviderRow: React.FC<{
  p: IpProviderResult;
  onEmbedSite: (url: string, label: string) => void;
  regionRestricted: boolean;
}> = React.memo(({ p, onEmbedSite, regionRestricted }) => {
  const flags: string[] = [];
  if (p.isTor) flags.push("Tor");
  if (p.isProxy) flags.push("Proxy");
  if (p.isVpn) flags.push("VPN");
  if (p.isAbuser) flags.push("滥用记录");
  if (p.isCrawler) flags.push("Crawler");

  return (
    <div className="p-3.5 flex flex-wrap items-start justify-between gap-3 hover:bg-black/[0.012]">
      <div className="space-y-1.5 min-w-0 flex-1">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-[13.5px] font-semibold text-[#1d1d1f]">
            {p.providerName}
          </span>

          {p.status === "ok" && (
            <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10.5px] font-medium">
              已并发完成{p.latencyMs ? ` · ${p.latencyMs}ms` : ""}
            </span>
          )}
          {p.status === "human_verify_required" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200/80 text-[10.5px] font-medium">
              <UserCheck className="w-3 h-3" />
              需人工完成 Turnstile 验证
            </span>
          )}
          {p.status === "error" && (
            <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10.5px] font-medium">
              请求失败：{p.error ?? "超时"}
            </span>
          )}

          {p.ipTypeLabel && (
            <span
              className={`px-2 py-0.5 rounded-md text-[11px] font-medium ${
                p.isResidential === true
                  ? "bg-emerald-50 text-emerald-700"
                  : p.isDatacenter === true || p.isResidential === false
                  ? "bg-amber-50 text-amber-800"
                  : "bg-slate-100 text-slate-700"
              }`}
            >
              {p.ipTypeLabel}
            </span>
          )}

          {p.status === "ok" && flags.length === 0 && (
            <span className="px-2 py-0.5 rounded-md bg-emerald-50/70 text-emerald-700 text-[11px]">
              无 VPN/Proxy/Tor/滥用标记
            </span>
          )}
          {flags.map((f) => (
            <span
              key={f}
              className="px-2 py-0.5 rounded-md bg-rose-100 text-rose-800 text-[11px] font-medium"
            >
              命中 {f}
            </span>
          ))}
        </div>

        {(p.country || p.asn || p.org) && (
          <div className="text-[11.5px] text-[#515154] flex flex-wrap gap-x-3 gap-y-0.5">
            {(p.country || p.city) && (
              <span>{[p.country, p.region, p.city].filter(Boolean).join(" / ")}</span>
            )}
            {p.asn && <span className="font-mono">{p.asn}</span>}
            {p.org && <span>{p.org}</span>}
            {p.timezone && <span className="font-mono text-[#6e6e73]">{p.timezone}</span>}
          </div>
        )}

        {p.notes.length > 0 && (
          <div className="text-[11.5px] text-[#6e6e73] leading-relaxed">
            {p.notes.join(" · ")}
          </div>
        )}
      </div>

      <div className="flex items-center gap-2 shrink-0">
        {p.status === "ok" && (
          <div className="text-right tabular-nums mr-1">
            <div className={`text-[22px] leading-none font-bold ${scoreColorClass(p.trustScore)}`}>
              {p.trustScore !== null ? p.trustScore : "—"}
            </div>
            <div className="text-[10.5px] text-[#6e6e73] mt-0.5">
              {p.trustLabel ?? "评分"}
            </div>
          </div>
        )}
        {p.status === "human_verify_required" ? (
          <button
            type="button"
            onClick={() => onEmbedSite(p.siteUrl, p.providerName)}
            disabled={regionRestricted}
            className="btn-press inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-[12px] font-medium disabled:opacity-45"
            title="直接在应用内通过该节点代理打开原网页并手点完成 Turnstile 验证"
          >
            <AppWindow className="w-3.5 h-3.5" />
            应用内打开验证
          </button>
        ) : (
          p.siteUrl && (
            <button
              type="button"
              onClick={() => onEmbedSite(p.siteUrl, p.providerName)}
              disabled={regionRestricted}
              className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[#0071e3]/10 hover:bg-[#0071e3]/15 text-[#0071e3] text-[11.5px] font-medium disabled:opacity-40"
              title="直接在应用内通过该节点代理查看原网页"
            >
              <AppWindow className="w-3.5 h-3.5" />
              应用内看原页
            </button>
          )
        )}
      </div>
    </div>
  );
});

export const NetCoffeeReportModal: React.FC<ModalProps> = ({
  node,
  checkerSites,
  initialTab = "summary",
  probing,
  openingBrowser,
  onClose,
  onReprobe,
  onOpenCheckers,
  onAddCheckerSite,
  onToggleCheckerSite,
  onDeleteCheckerSite,
}) => {
  const [activeTab, setActiveTab] = useState<"summary" | "web">(initialTab);
  const [showAddSite, setShowAddSite] = useState(false);
  const [newSiteName, setNewSiteName] = useState("");
  const [newSiteUrl, setNewSiteUrl] = useState("");
  const [newSiteHuman, setNewSiteHuman] = useState(false);
  const [siteBusy, setSiteBusy] = useState(false);

  // Embedded native proxy-bound WKWebView state
  const webSlotRef = useRef<HTMLDivElement | null>(null);
  const [selectedWebUrl, setSelectedWebUrl] = useState<string>(
    () => checkerSites[0]?.url ?? "https://ip.net.coffee/claude/"
  );
  const [adhocSite, setAdhocSite] = useState<{ url: string; name: string } | null>(null);
  const [embedLoading, setEmbedLoading] = useState(false);
  const [embedError, setEmbedError] = useState<string | null>(null);
  const [embedMeta, setEmbedMeta] = useState<{ port: number; timezone: string } | null>(
    null
  );

  const probe = node.lastProbe;
  const nc = probe?.netCoffee ?? null;
  const report = probe?.ipReport ?? null;
  const regionRestricted = Boolean(report?.regionRestricted || nc?.regionRestricted);
  const enabledSiteCount = checkerSites.filter((s) => s.enabled).length;

  const embedOpenedRef = useRef(false);
  const closedRef = useRef(false);
  const resizeRafRef = useRef<number | null>(null);
  const lastBoundsRef = useRef<string>("");

  const closeEmbeddedOnce = useCallback(() => {
    if (closedRef.current) return;
    closedRef.current = true;
    if (resizeRafRef.current !== null) {
      cancelAnimationFrame(resizeRafRef.current);
      resizeRafRef.current = null;
    }
    if (embedOpenedRef.current) {
      embedOpenedRef.current = false;
      void api.embedCloseAllCheckers().catch(() => {});
    }
  }, []);

  // Cleanup all mounted native child webviews + ephemeral proxy when modal closes / unmounts!
  useEffect(() => {
    closedRef.current = false;
    return () => {
      closeEmbeddedOnce();
    };
  }, [closeEmbeddedOnce]);

  const syncEmbeddedBounds = useCallback(() => {
    if (resizeRafRef.current !== null) return;
    resizeRafRef.current = requestAnimationFrame(() => {
      resizeRafRef.current = null;
      const el = webSlotRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      if (rect.width >= 80 && rect.height >= 80) {
        const key = `${Math.round(rect.left)},${Math.round(rect.top)},${Math.round(rect.width)},${Math.round(rect.height)}`;
        if (key === lastBoundsRef.current) return;
        lastBoundsRef.current = key;
        void api
          .embedResizeCheckerView(rect.left, rect.top, rect.width, rect.height)
          .catch(() => {});
      }
    });
  }, []);

  // Mount / show / hide embedded WKWebView whenever tab, URL, node, or add-site form changes
  useEffect(() => {
    if (activeTab !== "web" || showAddSite || regionRestricted) {
      if (embedOpenedRef.current) {
        void api.embedHideCheckerView().catch(() => {});
      }
      return;
    }

    let cancelled = false;
    const rafId = requestAnimationFrame(() => {
      const el = webSlotRef.current;
      if (!el || cancelled) return;
      const rect = el.getBoundingClientRect();
      if (rect.width < 100 || rect.height < 100) return;

      embedOpenedRef.current = true;
      lastBoundsRef.current = `${Math.round(rect.left)},${Math.round(rect.top)},${Math.round(rect.width)},${Math.round(rect.height)}`;
      setEmbedLoading(true);
      setEmbedError(null);
      void api
        .embedOpenCheckerView(
          node.id,
          selectedWebUrl,
          rect.left,
          rect.top,
          rect.width,
          rect.height
        )
        .then((info) => {
          if (cancelled) return;
          setEmbedMeta({ port: info.port, timezone: info.timezone });
          setEmbedLoading(false);
        })
        .catch((err) => {
          if (cancelled) return;
          setEmbedError(String(err));
          setEmbedLoading(false);
        });
    });

    const el = webSlotRef.current;
    const ro = el ? new ResizeObserver(() => syncEmbeddedBounds()) : null;
    if (el && ro) ro.observe(el);
    window.addEventListener("resize", syncEmbeddedBounds);

    return () => {
      cancelled = true;
      cancelAnimationFrame(rafId);
      if (resizeRafRef.current !== null) {
        cancelAnimationFrame(resizeRafRef.current);
        resizeRafRef.current = null;
      }
      ro?.disconnect();
      window.removeEventListener("resize", syncEmbeddedBounds);
    };
  }, [activeTab, showAddSite, selectedWebUrl, node.id, regionRestricted, syncEmbeddedBounds]);

  const openInEmbeddedTab = useCallback((url: string, name: string) => {
    if (!checkerSites.some((s) => s.url === url)) {
      setAdhocSite({ url, name });
    }
    setSelectedWebUrl(url);
    setShowAddSite(false);
    setActiveTab("web");
  }, [checkerSites]);

  const handleCloseModal = useCallback(() => {
    closeEmbeddedOnce();
    onClose();
  }, [closeEmbeddedOnce, onClose]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        handleCloseModal();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleCloseModal]);

  const statusTone = (ind: string | null) => {
    if (ind === "none") return "bg-emerald-100 text-emerald-800";
    if (ind === "minor" || ind === "maintenance") return "bg-amber-50 text-amber-800";
    return "bg-rose-100 text-rose-800";
  };

  const handleAddSite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSiteName.trim() || !newSiteUrl.trim()) return;
    setSiteBusy(true);
    try {
      await onAddCheckerSite(newSiteName.trim(), newSiteUrl.trim(), newSiteHuman);
      setNewSiteName("");
      setNewSiteUrl("");
      setNewSiteHuman(false);
      setShowAddSite(false);
    } finally {
      setSiteBusy(false);
    }
  };

  const compositeTone = verdictTone(report?.verdict ?? "unknown");
  const displayScore = report?.compositeScore ?? nc?.trustScore ?? null;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/30 backdrop-blur-[3px] flex items-center justify-center p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) handleCloseModal();
      }}
    >
      <div
        className={`mac-card rounded-2xl flex flex-col overflow-hidden shadow-2xl border border-black/[0.08] ${
          activeTab === "web"
            ? "w-[94vw] max-w-[1100px] h-[88vh]"
            : "w-full max-w-4xl max-h-[90vh]"
        }`}
      >
        {/* Header */}
        <div className="px-5 py-3.5 border-b border-black/[0.06] flex flex-wrap items-center justify-between gap-3 bg-[#fbfbfd] shrink-0">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <Layers className="w-5 h-5 text-[#0071e3] shrink-0" />
              <h3 className="text-[16px] font-semibold text-[#1d1d1f] truncate">
                多源并发 IP 风险检测 · {node.name}
              </h3>
              <span className="px-2 py-0.5 rounded-md bg-slate-900 text-white text-[10.5px] font-mono uppercase">
                {node.protocol}
              </span>
            </div>
            <p className="text-[11.5px] text-[#6e6e73] mt-0.5 truncate">
              全程经此节点 fail-closed sing-box 代理，零真实 IP 暴露；可随时在汇总结论与应用内原网页之间秒切。
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <div className="inline-flex rounded-xl bg-black/[0.05] p-0.5">
              <button
                type="button"
                onClick={() => setActiveTab("summary")}
                className={`btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12px] font-medium ${
                  activeTab === "summary"
                    ? "bg-white text-[#1d1d1f] shadow-xs"
                    : "text-[#6e6e73] hover:text-[#1d1d1f]"
                }`}
              >
                <Layers className="w-3.5 h-3.5 text-[#0071e3]" />
                综合汇总
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("web")}
                className={`btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12px] font-medium ${
                  activeTab === "web"
                    ? "bg-white text-[#1d1d1f] shadow-xs"
                    : "text-[#6e6e73] hover:text-[#1d1d1f]"
                }`}
              >
                <AppWindow className="w-3.5 h-3.5 text-[#0071e3]" />
                原网页内嵌
              </button>
            </div>
            <button
              onClick={handleCloseModal}
              className="btn-press p-1.5 rounded-lg hover:bg-black/[0.06] text-[#6e6e73]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        {activeTab === "web" ? (
          <div className="flex-1 flex flex-col min-h-0 bg-[#f5f5f7]">
            {/* In-App Browser Toolbar (always sits ABOVE the native WKWebView viewport slot) */}
            <div className="px-4 py-2.5 bg-white border-b border-black/[0.07] space-y-2 shrink-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {checkerSites.map((site) => {
                    const active = selectedWebUrl === site.url;
                    return (
                      <button
                        key={site.id}
                        type="button"
                        onClick={() => {
                          setSelectedWebUrl(site.url);
                          setShowAddSite(false);
                        }}
                        className={`btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12px] font-medium transition-colors ${
                          active
                            ? "bg-[#1d1d1f] text-white shadow-xs"
                            : "bg-black/[0.04] hover:bg-black/[0.08] text-[#424245]"
                        }`}
                      >
                        <Globe className="w-3.5 h-3.5 opacity-80" />
                        {site.name}
                        {site.requiresHumanVerification && (
                          <span
                            className={`px-1 py-0.2 rounded text-[9.5px] ${
                              active
                                ? "bg-amber-400/25 text-amber-200"
                                : "bg-amber-100 text-amber-800"
                            }`}
                          >
                            验证
                          </span>
                        )}
                      </button>
                    );
                  })}
                  {adhocSite && !checkerSites.some((s) => s.url === adhocSite.url) && (
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedWebUrl(adhocSite.url);
                        setShowAddSite(false);
                      }}
                      className={`btn-press inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12px] font-medium ${
                        selectedWebUrl === adhocSite.url
                          ? "bg-[#1d1d1f] text-white"
                          : "bg-black/[0.04] text-[#424245]"
                      }`}
                    >
                      <Globe className="w-3.5 h-3.5" />
                      {adhocSite.name}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setShowAddSite((v) => !v)}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[#0071e3]/10 hover:bg-[#0071e3]/15 text-[#0071e3] text-[12px] font-medium"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    添加检测站
                  </button>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => void api.embedReloadCheckerView().catch(() => {})}
                    disabled={embedLoading || regionRestricted}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#1d1d1f] disabled:opacity-40"
                    title="刷新当前内嵌网页"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${embedLoading ? "animate-spin" : ""}`} />
                    刷新
                  </button>
                  <button
                    type="button"
                    onClick={() => void onOpenCheckers(node.id, [selectedWebUrl])}
                    disabled={openingBrowser || regionRestricted}
                    className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-black/[0.04] hover:bg-black/[0.08] text-[12px] font-medium text-[#515154] disabled:opacity-40"
                    title="也可以在外置零 Cookie 隔离 Chrome 中打开此页"
                  >
                    外置 Chrome
                    <ExternalLink className="w-3 h-3" />
                  </button>
                </div>
              </div>

              {/* Address & Hardening Status Strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#6e6e73]">
                <div className="flex items-center gap-1.5 font-mono truncate selectable">
                  <Lock className="w-3 h-3 text-emerald-600 shrink-0" />
                  <span className="truncate">{selectedWebUrl}</span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {embedMeta ? (
                    <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-medium tabular-nums">
                      已隔离代理 127.0.0.1:{embedMeta.port} · {embedMeta.timezone} · en-US · WebRTC 已禁用
                    </span>
                  ) : (
                    <span className="text-[#86868b]">
                      零 Cookie 无痕数据存储 · WebRTC UDP 已禁用 · 切换标签页保留已加载状态
                    </span>
                  )}
                </div>
              </div>

              {showAddSite && (
                <form
                  onSubmit={handleAddSite}
                  className="rounded-xl p-3 bg-[#f7f7f9] border border-black/[0.07] space-y-2.5"
                >
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                    <input
                      value={newSiteName}
                      onChange={(e) => setNewSiteName(e.target.value)}
                      placeholder="站点名称（如 Ping0 / Scamalytics）"
                      required
                      className="rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12px]"
                    />
                    <input
                      value={newSiteUrl}
                      onChange={(e) => setNewSiteUrl(e.target.value)}
                      placeholder="https://... 完整检测网址"
                      required
                      className="md:col-span-2 rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12px] font-mono"
                    />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-1.5 text-[12px] text-[#515154] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={newSiteHuman}
                        onChange={(e) => setNewSiteHuman(e.target.checked)}
                      />
                      该站点包含人机验证（如 Turnstile / Cloudflare）
                    </label>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setShowAddSite(false)}
                        className="btn-press px-3 py-1 rounded-lg bg-black/[0.05] text-[12px]"
                      >
                        取消
                      </button>
                      <button
                        type="submit"
                        disabled={siteBusy}
                        className="btn-press px-3 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-50"
                      >
                        {siteBusy ? "保存中..." : "加入并可直接在应用内浏览"}
                      </button>
                    </div>
                  </div>
                </form>
              )}
            </div>

            {/* Native Child WKWebView Mount Slot */}
            <div
              ref={webSlotRef}
              className="flex-1 relative min-h-[380px] bg-white flex items-center justify-center"
            >
              {regionRestricted ? (
                <div className="max-w-md text-center p-6 space-y-2">
                  <XCircle className="w-8 h-8 text-rose-500 mx-auto" />
                  <div className="text-[14px] font-semibold text-rose-900">
                    安全拦截：该节点出口位于受限地区
                  </div>
                  <p className="text-[12.5px] text-[#6e6e73]">
                    为防止将受限地区出口暴露给 claude.ai，已禁止内嵌打开该节点的原检测网页。
                  </p>
                </div>
              ) : showAddSite ? (
                <div className="text-[12.5px] text-[#86868b]">
                  请先在上方完成添加自定义检测站（保存或取消后自动恢复内嵌网页显示）。
                </div>
              ) : embedError ? (
                <div className="max-w-lg text-center p-6 space-y-3">
                  <AlertTriangle className="w-7 h-7 text-amber-500 mx-auto" />
                  <div className="text-[13.5px] font-semibold text-[#1d1d1f]">
                    应用内嵌网页加载未完成
                  </div>
                  <p className="text-[12px] text-rose-700 break-all">{embedError}</p>
                  <button
                    type="button"
                    onClick={() => void onOpenCheckers(node.id, [selectedWebUrl])}
                    disabled={openingBrowser}
                    className="btn-press inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0071e3] text-white text-[12.5px] font-medium"
                  >
                    <Globe className="w-4 h-4" />
                    改用外置零 Cookie 隔离 Chrome 打开
                  </button>
                </div>
              ) : (
                <div className="flex flex-col items-center gap-2 text-[#6e6e73] text-[12.5px]">
                  <Loader2 className="w-5 h-5 animate-spin text-[#0071e3]" />
                  <span>
                    {embedLoading
                      ? `正在经「${node.name}」安全代理加载原网页...`
                      : "正在呈现内嵌原网页..."}
                  </span>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto p-5 space-y-4 bg-[#f5f5f7]">
            {!probe || (!report && !nc) ? (
            <div className="mac-card rounded-2xl p-8 text-center space-y-3">
              <div className="text-[14px] font-medium text-[#1d1d1f]">
                该节点尚未执行多源并发风险检测
              </div>
              <p className="text-[12.5px] text-[#6e6e73]">
                点击「立即并发检测」将同时通过该节点代理拉取 ip.net.coffee、IPQuery、ProxyCheck、双 DNS 泄露探针与 Claude 可用性并汇总成统一报告。
              </p>
              <button
                onClick={() => void onReprobe(node.id)}
                disabled={probing}
                className="btn-press inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[13px] font-medium disabled:opacity-50"
              >
                {probing ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <RefreshCw className="w-4 h-4" />
                )}
                立即并发检测
              </button>
            </div>
          ) : (
            <>
              {/* 1. Unified Aggregated Verdict Hero Card */}
              <div
                className={`mac-card rounded-2xl p-4 border space-y-3 ${compositeTone.bannerClass}`}
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5 flex-1 min-w-[260px]">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[12px] font-semibold ${compositeTone.pillClass}`}
                      >
                        {report?.verdictLabel ?? nc?.trustLabel ?? "已检测"}
                      </span>
                      {report && (
                        <span className="text-[11.5px] text-[#515154] tabular-nums">
                          {report.respondingProviders}/{report.totalAutoProviders} 个自动风控源已响应 ·{" "}
                          {report.dnsSources.length} 个 DNS 探针
                        </span>
                      )}
                    </div>
                    <p className="text-[13px] text-[#1d1d1f] leading-relaxed">
                      {report?.verdictSummary ??
                        "旧缓存报告，点击下方「重新并发检测」即可升级为多源交叉汇总报告。"}
                    </p>
                  </div>

                  {/* Composite Gauge */}
                  <div className="w-56 shrink-0 bg-white/85 rounded-xl p-3 border border-black/[0.06] space-y-1.5">
                    <div className="flex items-baseline justify-between">
                      <span className="text-[11.5px] font-medium text-[#6e6e73]">
                        多源综合评分
                      </span>
                      <span
                        className={`text-[26px] leading-none font-bold tabular-nums ${scoreColorClass(
                          displayScore
                        )}`}
                      >
                        {displayScore !== null ? displayScore : "—"}
                        <span className="text-[12px] font-normal text-[#86868b]"> / 100</span>
                      </span>
                    </div>
                    <div className="relative h-2 rounded-full bg-gradient-to-r from-rose-500 via-amber-400 to-emerald-500">
                      <div
                        className="absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-3 h-3 rounded-full bg-white border-2 border-[#1d1d1f] shadow-sm"
                        style={{
                          left: `${Math.min(100, Math.max(0, displayScore ?? 0))}%`,
                          opacity: displayScore === null ? 0.35 : 1,
                        }}
                      />
                    </div>
                    <div className="flex justify-between text-[10px] text-[#86868b] tabular-nums">
                      <span>0 高危</span>
                      <span>50</span>
                      <span>80</span>
                      <span>100 推荐</span>
                    </div>
                  </div>
                </div>

                {/* Disagreements Callout */}
                {report && report.disagreements.length > 0 && (
                  <div className="rounded-xl p-3 bg-white/90 border border-amber-300/80 space-y-1 text-[12px] text-amber-950">
                    <div className="font-semibold flex items-center gap-1.5 text-amber-800">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      多源检测分歧预警（不同风控库观点不一致）
                    </div>
                    <ul className="list-disc pl-5 space-y-0.5 text-amber-900">
                      {report.disagreements.map((d, i) => (
                        <li key={i}>{d}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Dual Exit IP Row */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 pt-1">
                  <div className="rounded-xl bg-white/85 border border-black/[0.06] px-3 py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[11px] text-[#6e6e73]">常规出口 IP (ipify)</div>
                      <div className="font-mono font-semibold text-[14px] text-[#1d1d1f] selectable">
                        {probe.exitIp ?? "未知"}
                      </div>
                    </div>
                    <div className="text-right text-[11.5px] text-[#515154] truncate">
                      {[probe.country, probe.city].filter(Boolean).join(" / ")}
                    </div>
                  </div>
                  <div className="rounded-xl bg-white/85 border border-black/[0.06] px-3 py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[11px] text-[#6e6e73] flex items-center gap-1.5">
                        Claude AI 实测出口 (claude.ai/cdn-cgi/trace)
                        {nc?.claudeTraceIp && !nc.ipMismatch && (
                          <span className="px-1.5 py-0.2 rounded bg-emerald-50 text-emerald-700 text-[10px]">
                            一致
                          </span>
                        )}
                        {nc?.ipMismatch && (
                          <span className="px-1.5 py-0.2 rounded bg-amber-100 text-amber-900 text-[10px] font-medium">
                            分流不一致
                          </span>
                        )}
                      </div>
                      <div className="font-mono font-semibold text-[14px] text-[#1d1d1f] selectable">
                        {nc?.claudeTraceIp ?? report?.targetIp ?? probe.exitIp ?? "未探测"}
                      </div>
                    </div>
                    <div className="text-right text-[11.5px] text-[#515154] font-mono">
                      {probe.timezone ?? nc?.timezone ?? "未知时区"}
                    </div>
                  </div>
                </div>
              </div>

              {/* 2. Per-Provider Concurrent Comparison Table */}
              {report && report.providers.length > 0 && (
                <div className="mac-card rounded-2xl overflow-hidden">
                  <div className="px-4 py-3 border-b border-black/[0.06] bg-[#fbfbfd] flex items-center justify-between gap-2">
                    <div className="text-[13.5px] font-semibold text-[#1d1d1f] flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-[#0071e3]" />
                      各检测源并发明细对比（可扩展架构）
                    </div>
                    <span className="text-[11.5px] text-[#6e6e73]">
                      所有自动源并发请求、互不阻塞
                    </span>
                  </div>
                  <div className="divide-y divide-black/[0.06]">
                    {report.providers.map((p) => (
                      <ProviderRow
                        key={p.providerId}
                        p={p}
                        regionRestricted={regionRestricted}
                        onEmbedSite={openInEmbeddedTab}
                      />
                    ))}
                  </div>
                </div>
              )}

              {/* 3. Claude Availability + Dual DNS Leak Cross-Check */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="mac-card rounded-xl p-4 space-y-2">
                  <div className="text-[13px] font-semibold text-[#1d1d1f]">
                    Claude 可用性与遥测隔离
                  </div>
                  <div className="divide-y divide-black/[0.05] text-[12px]">
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-[#6e6e73] font-mono">claude.ai</span>
                      <LatencyBadge
                        ok={nc?.claudeAiOk ?? null}
                        ms={nc?.claudeAiLatencyMs ?? null}
                        restricted={regionRestricted}
                      />
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-[#6e6e73] font-mono">anthropic.com</span>
                      <LatencyBadge
                        ok={nc?.anthropicOk ?? null}
                        ms={nc?.anthropicLatencyMs ?? null}
                        restricted={regionRestricted}
                      />
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-[#6e6e73] font-mono">api.anthropic.com (401)</span>
                      <LatencyBadge
                        ok={probe.apiOk}
                        ms={probe.apiLatencyMs}
                        restricted={regionRestricted}
                      />
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-[#6e6e73]">Claude 官方服务状态</span>
                      {nc?.claudeServiceStatus ? (
                        <span
                          className={`px-2 py-0.5 rounded-md text-[11.5px] font-medium ${statusTone(
                            nc.claudeServiceIndicator
                          )}`}
                        >
                          {nc.claudeServiceStatus}
                        </span>
                      ) : (
                        <span className="text-[#86868b]">未知</span>
                      )}
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-[#6e6e73]">Sentry + Datadog 遥测阻断</span>
                      {probe.telemetryBlocked ? (
                        <span className="inline-flex items-center gap-1 text-emerald-700 font-medium text-[11.5px]">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          全部拦截生效
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-600 font-medium text-[11.5px]">
                          <XCircle className="w-3.5 h-3.5" />
                          未拦截
                        </span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Dual DNS Leak Cross-Check */}
                <div className="mac-card rounded-xl p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[#1d1d1f]">
                      双引擎 DNS 泄露交叉检测
                    </span>
                    {report?.anyDnsLeaked ? (
                      <span className="px-2 py-0.5 rounded-md bg-rose-100 text-rose-800 text-[11px] font-medium">
                        发现泄露
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 text-[11px] font-medium">
                        未见泄露
                      </span>
                    )}
                  </div>
                  <div className="space-y-2">
                    {(report?.dnsSources ?? []).map((ds) => (
                      <div
                        key={ds.sourceId}
                        className="rounded-lg bg-[#f7f7f9] border border-black/[0.05] p-2.5 text-[12px] space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-[#1d1d1f]">{ds.sourceName}</span>
                          <div className="flex items-center gap-1.5">
                            {ds.status === "leaked" ? (
                              <span className="px-2 py-0.5 rounded bg-rose-100 text-rose-800 text-[11px] font-medium">
                                受限地区泄露
                              </span>
                            ) : ds.status === "safe" || ds.status === "encrypted" ? (
                              <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[11px] font-medium">
                                {ds.status === "encrypted" ? "加密/未暴露" : "正常"}
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 text-[11px]">
                                暂未获取
                              </span>
                            )}
                          </div>
                        </div>
                        {ds.sampleIp && (
                          <div className="font-mono text-[11px] text-[#515154]">
                            解析器：{ds.sampleIp}
                            {ds.sampleCountry ? ` (${ds.sampleCountry})` : ""}
                            {ds.sampleIsp ? ` · ${ds.sampleIsp}` : ""}
                          </div>
                        )}
                        {ds.detail && (
                          <div className="text-[11px] text-[#6e6e73]">{ds.detail}</div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* 4. Extensible Multi-Tab Isolated Browser Checkers (ip.net.coffee + ipinfo.cv + User Custom URLs!) */}
          <div className="mac-card rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-[13.5px] font-semibold text-[#1d1d1f] flex items-center gap-2">
                  <Globe className="w-4 h-4 text-[#0071e3]" />
                  检测站原网页清单（支持自定义添加，应用内直接浏览）
                </div>
                <p className="text-[11.5px] text-[#6e6e73] mt-0.5">
                  点击「应用内查看」可直接在本窗口经此节点代理渲染原网页（零 Cookie 无痕存储 + 锁定节点时区 + en-US + 禁 WebRTC）；也支持可选在外置隔离 Chrome 中打开。
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowAddSite((v) => !v)}
                className="btn-press inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-black/[0.05] hover:bg-black/[0.09] text-[12px] font-medium text-[#1d1d1f] shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                添加自定义检测站
              </button>
            </div>

            {showAddSite && (
              <form
                onSubmit={handleAddSite}
                className="rounded-xl p-3 bg-[#f7f7f9] border border-black/[0.07] space-y-2.5"
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <input
                    value={newSiteName}
                    onChange={(e) => setNewSiteName(e.target.value)}
                    placeholder="站点名称（如 Ping0 / Scamalytics）"
                    required
                    className="rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12px]"
                  />
                  <input
                    value={newSiteUrl}
                    onChange={(e) => setNewSiteUrl(e.target.value)}
                    placeholder="https://... 完整检测网址"
                    required
                    className="md:col-span-2 rounded-lg border border-black/[0.12] bg-white px-2.5 py-1.5 text-[12px] font-mono"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="inline-flex items-center gap-1.5 text-[12px] text-[#515154] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newSiteHuman}
                      onChange={(e) => setNewSiteHuman(e.target.checked)}
                    />
                    该站点包含人机验证（如 Turnstile / Cloudflare）
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowAddSite(false)}
                      className="btn-press px-3 py-1 rounded-lg bg-black/[0.05] text-[12px]"
                    >
                      取消
                    </button>
                    <button
                      type="submit"
                      disabled={siteBusy}
                      className="btn-press px-3 py-1 rounded-lg bg-[#0071e3] text-white text-[12px] font-medium disabled:opacity-50"
                    >
                      {siteBusy ? "保存中..." : "加入联检清单"}
                    </button>
                  </div>
                </div>
              </form>
            )}

            <div className="divide-y divide-black/[0.05] rounded-xl border border-black/[0.06] bg-[#fafafa]">
              {checkerSites.map((site) => (
                <div
                  key={site.id}
                  className="px-3 py-2 flex flex-wrap items-center justify-between gap-2"
                >
                  <label className="flex items-start gap-2.5 min-w-0 flex-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={site.enabled}
                      onChange={(e) => void onToggleCheckerSite(site.id, e.target.checked)}
                      className="mt-1"
                    />
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 flex-wrap text-[12.5px]">
                        <span className="font-medium text-[#1d1d1f]">{site.name}</span>
                        {site.requiresHumanVerification && (
                          <span className="px-1.5 py-0.2 rounded bg-amber-50 text-amber-800 text-[10.5px]">
                            需手点验证
                          </span>
                        )}
                        {!site.builtin && (
                          <span className="px-1.5 py-0.2 rounded bg-sky-50 text-sky-700 text-[10.5px]">
                            自定义
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-[#6e6e73] truncate">
                        {site.url}
                      </div>
                    </div>
                  </label>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => openInEmbeddedTab(site.url, site.name)}
                      disabled={regionRestricted}
                      className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0071e3]/10 hover:bg-[#0071e3]/15 text-[#0071e3] text-[11.5px] font-medium disabled:opacity-40"
                    >
                      <AppWindow className="w-3 h-3" />
                      应用内查看
                    </button>
                    <button
                      type="button"
                      onClick={() => void onOpenCheckers(node.id, [site.url])}
                      disabled={openingBrowser || regionRestricted}
                      className="btn-press inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-white hover:bg-black/[0.04] border border-black/[0.08] text-[11.5px] font-medium text-[#515154] disabled:opacity-40"
                      title="在外置零 Cookie 隔离 Chrome 中打开"
                    >
                      外置
                      <ExternalLink className="w-3 h-3 opacity-70" />
                    </button>
                    {!site.builtin && (
                      <button
                        type="button"
                        onClick={() => void onDeleteCheckerSite(site.id)}
                        className="btn-press p-1 rounded-lg hover:bg-rose-50 text-[#86868b] hover:text-rose-600"
                        title="移除此自定义网址"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
          </div>
        )}

        {/* Footer Actions */}
        <div className="px-5 py-3 border-t border-black/[0.06] bg-white flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="text-[11.5px] text-[#86868b] tabular-nums">
            {report?.checkedAt || nc?.checkedAt
              ? `上次检测：${new Date(report?.checkedAt ?? nc!.checkedAt).toLocaleString()}`
              : "尚未检测"}
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => void onReprobe(node.id)}
              disabled={probing}
              className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[12.5px] font-medium text-[#1d1d1f] disabled:opacity-50"
            >
              {probing ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <RefreshCw className="w-3.5 h-3.5" />
              )}
              重新并发检测
            </button>
            {activeTab !== "web" ? (
              <button
                onClick={() => setActiveTab("web")}
                disabled={regionRestricted}
                className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-45"
              >
                <AppWindow className="w-3.5 h-3.5" />
                应用内查看原网页 ({checkerSites.length})
              </button>
            ) : (
              <button
                onClick={() => void onOpenCheckers(node.id)}
                disabled={openingBrowser || regionRestricted || enabledSiteCount === 0}
                className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-black/[0.06] hover:bg-black/[0.1] text-[#1d1d1f] text-[12.5px] font-medium disabled:opacity-45"
                title="可选：也在外置零 Cookie 隔离 Chrome 中并发多标签打开"
              >
                {openingBrowser ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Globe className="w-3.5 h-3.5" />
                )}
                外置 Chrome 并发打开 ({enabledSiteCount})
                <ExternalLink className="w-3 h-3 opacity-80" />
              </button>
            )}
            <button
              onClick={handleCloseModal}
              className="btn-press px-3.5 py-1.5 rounded-xl bg-black/[0.05] hover:bg-black/[0.09] text-[12.5px] font-medium text-[#1d1d1f]"
            >
              关闭
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
