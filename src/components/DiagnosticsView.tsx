import React, { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  RefreshCw,
  Search,
  Stethoscope,
  Terminal,
  Trash2,
  Wrench,
  XCircle,
} from "lucide-react";
import type { FullDiagnosticReport, SecurityGuardReport } from "../types";

interface Props {
  diagnostics: FullDiagnosticReport | null;
  securityGuards: SecurityGuardReport | null;
  logs: string[];
  onRunDiagnostics: () => Promise<void>;
  onRefreshGuards: () => Promise<void>;
  onIsolateShellProxies: () => Promise<void>;
  onRemoveAccountMcp: (accountId: string, serverName: string) => Promise<void>;
  onRefreshLogs: () => Promise<void>;
}

export const DiagnosticsView: React.FC<Props> = React.memo(({
  diagnostics,
  securityGuards,
  logs,
  onRunDiagnostics,
  onRefreshGuards,
  onIsolateShellProxies,
  onRemoveAccountMcp,
  onRefreshLogs,
}) => {
  const [running, setRunning] = useState(false);
  const [guardBusy, setGuardBusy] = useState(false);
  const [guardsExpanded, setGuardsExpanded] = useState(false);
  const [filter, setFilter] = useState("");
  const deferredFilter = useDeferredValue(filter);
  const [hideProbeEof, setHideProbeEof] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const onRefreshGuardsRef = useRef(onRefreshGuards);
  onRefreshGuardsRef.current = onRefreshGuards;
  const onRefreshLogsRef = useRef(onRefreshLogs);
  onRefreshLogsRef.current = onRefreshLogs;

  useEffect(() => {
    void onRefreshGuardsRef.current();
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    let cancelled = false;
    let timer: number | null = null;
    const schedule = () => {
      if (cancelled || document.hidden) return;
      timer = window.setTimeout(async () => {
        if (cancelled || document.hidden) return;
        try {
          await onRefreshLogsRef.current();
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
        void onRefreshLogsRef.current().finally(() => {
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
  }, [autoRefresh]);

  const riskCount =
    (securityGuards?.unguardedShellCount ?? 0) + (securityGuards?.highRiskMcpCount ?? 0);

  const showGuardDetails = guardsExpanded || riskCount > 0;

  const handleCheck = async () => {
    setRunning(true);
    try {
      await Promise.all([onRunDiagnostics(), onRefreshGuards()]);
    } finally {
      setRunning(false);
    }
  };

  const handleIsolateShell = async () => {
    setGuardBusy(true);
    try {
      await onIsolateShellProxies();
    } finally {
      setGuardBusy(false);
    }
  };

  const filteredLogs = useMemo(() => {
    const q = deferredFilter.trim().toLowerCase();
    return logs.filter((line) => {
      if (
        hideProbeEof &&
        (line.includes("read http request: EOF") ||
          line.includes("inbound connection from 127.0.0.1:"))
      ) {
        return false;
      }
      if (q && !line.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, deferredFilter, hideProbeEof]);

  return (
    <div className="space-y-5">
      {/* Top Health & Guard Summary Bar */}
      <div className="mac-card rounded-2xl overflow-hidden divide-y divide-black/[0.06]">
        <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 flex-wrap">
            <Stethoscope className="w-4 h-4 text-[#0071e3]" />
            <span className="text-[14px] font-semibold text-[#1d1d1f]">全链路安全体检</span>
            {diagnostics && (
              <span className="text-[12px] text-[#6e6e73] tabular-nums">
                {diagnostics.passed} 通过
                {diagnostics.warned > 0 ? ` · ${diagnostics.warned} 提醒` : ""}
                {diagnostics.failed > 0 ? ` · ${diagnostics.failed} 失败` : ""}
              </span>
            )}
          </div>
          <button
            onClick={handleCheck}
            disabled={running}
            className="btn-press inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#0071e3] hover:bg-[#0077ed] text-white text-[12.5px] font-medium disabled:opacity-50"
          >
            {running ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Stethoscope className="w-3.5 h-3.5" />
            )}
            {running ? "体检中..." : "开始体检"}
          </button>
        </div>

        {/* Diagnostic results (only rendered when run) */}
        {diagnostics && (
          <div className="divide-y divide-black/[0.05] bg-[#fbfbfd]">
            {diagnostics.checks.map((c, idx) => (
              <div key={idx} className="px-4 py-2.5 flex items-start gap-2.5">
                <div className="mt-0.5 shrink-0">
                  {c.status === "ok" ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                  ) : c.status === "warning" ? (
                    <AlertTriangle className="w-4 h-4 text-amber-500" />
                  ) : (
                    <XCircle className="w-4 h-4 text-rose-500" />
                  )}
                </div>
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[#1d1d1f]">{c.name}</div>
                  <div className="text-[12px] text-[#6e6e73] selectable">{c.detail}</div>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Collapsible Shell & MCP Risk Row */}
        <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setGuardsExpanded((v) => !v)}
            className="flex items-center gap-2 text-[13px] font-medium text-[#1d1d1f] text-left"
          >
            {showGuardDetails ? (
              <ChevronDown className="w-4 h-4 text-[#86868b]" />
            ) : (
              <ChevronRight className="w-4 h-4 text-[#86868b]" />
            )}
            <span>Shell 代理与 MCP 审计</span>
            {securityGuards && (
              <span className="text-[12px] font-normal text-[#86868b] ml-1">
                {riskCount === 0
                  ? "未发现高风险项"
                  : `${securityGuards.unguardedShellCount} 处 Shell 代理 · ${securityGuards.highRiskMcpCount} 项远端 MCP`}
              </span>
            )}
          </button>

          <div className="flex items-center gap-2">
            {(securityGuards?.unguardedShellCount ?? 0) > 0 && (
              <button
                onClick={handleIsolateShell}
                disabled={guardBusy}
                className="btn-press inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium disabled:opacity-50"
              >
                {guardBusy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Wrench className="w-3.5 h-3.5" />
                )}
                隔离 Shell 代理
              </button>
            )}
            <button
              onClick={() => void onRefreshGuards()}
              className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#86868b] hover:text-[#1d1d1f]"
              title="重新扫描"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {showGuardDetails && securityGuards && (
          <div className="px-4 py-3.5 bg-[#fbfbfd] grid grid-cols-1 lg:grid-cols-2 gap-4 text-[12px]">
            {/* Shell & System Proxy */}
            <div className="space-y-2">
              <div className="font-medium text-[#515154]">Shell 配置 & 系统代理</div>
              <div className="text-[#6e6e73]">
                macOS 系统代理：
                {securityGuards.systemProxy.enabled
                  ? [
                      securityGuards.systemProxy.httpsProxy &&
                        `HTTPS ${securityGuards.systemProxy.httpsProxy}`,
                      securityGuards.systemProxy.httpProxy &&
                        `HTTP ${securityGuards.systemProxy.httpProxy}`,
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : "未开启"}
              </div>
              {securityGuards.shellFindings.length === 0 ? (
                <div className="text-emerald-700">Shell RC 无硬编码代理污染 ✓</div>
              ) : (
                <div className="space-y-1.5">
                  {securityGuards.shellFindings.map((f, i) => (
                    <div
                      key={i}
                      className={`rounded-lg px-2.5 py-1.5 border ${
                        f.guarded
                          ? "bg-white border-black/[0.06] text-[#515154]"
                          : "bg-rose-50 border-rose-200 text-rose-900"
                      }`}
                    >
                      <div className="font-mono text-[11px] truncate">
                        {f.filePath}:{f.lineNumber} · {f.guarded ? "已保护" : "未隔离"}
                      </div>
                      <div className="font-mono text-[11px] opacity-80 truncate selectable">
                        {f.preview}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* MCP */}
            <div className="space-y-2">
              <div className="font-medium text-[#515154]">MCP 外联审计</div>
              {securityGuards.mcpFindings.length === 0 ? (
                <div className="text-emerald-700">未检测到外联 MCP ✓</div>
              ) : (
                <div className="space-y-1.5 max-h-48 overflow-y-auto">
                  {securityGuards.mcpFindings.map((m, idx) => (
                    <div
                      key={idx}
                      className="rounded-lg bg-white border border-black/[0.06] px-2.5 py-1.5 flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[#1d1d1f] truncate">
                          {m.serverName}{" "}
                          <span className="text-[#86868b] font-normal">({m.accountName})</span>
                        </div>
                        <div className="text-[11px] text-[#6e6e73] truncate">
                          {m.risk === "high" ? "远端高风险" : m.risk === "medium" ? "子进程" : "本机"} ·{" "}
                          {m.target}
                        </div>
                      </div>
                      {m.scope === "account" && m.accountId && (
                        <button
                          onClick={() => void onRemoveAccountMcp(m.accountId!, m.serverName)}
                          className="btn-press p-1 rounded hover:bg-rose-50 text-rose-600 shrink-0"
                          title="移除"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Live sing-box Traffic Logs (noise-filtered by default!) */}
      <div className="mac-card rounded-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-black/[0.06] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-[13.5px] font-semibold text-[#1d1d1f]">
            <Terminal className="w-4 h-4 text-[#0071e3]" />
            实时代理流量日志
          </div>
          <div className="flex items-center gap-3 flex-wrap">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#86868b] absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="筛选 anthropic / reject"
                className="pl-8 pr-3 py-1 rounded-lg border border-black/[0.1] text-[12px] w-48 focus:outline-none focus:ring-2 focus:ring-[#0071e3]/25"
              />
            </div>
            <label className="inline-flex items-center gap-1.5 text-[12px] text-[#6e6e73] cursor-pointer">
              <input
                type="checkbox"
                checked={hideProbeEof}
                onChange={(e) => setHideProbeEof(e.target.checked)}
              />
              隐藏探测噪音
            </label>
            <label className="inline-flex items-center gap-1.5 text-[12px] text-[#6e6e73] cursor-pointer">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              自动刷新
            </label>
            <button
              onClick={onRefreshLogs}
              className="btn-press p-1.5 rounded-lg hover:bg-black/[0.05] text-[#6e6e73]"
              title="刷新日志"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
        <div className="bg-[#15171c] text-[#d6dbe6] font-mono text-[11.5px] leading-relaxed p-4 h-80 overflow-auto selectable">
          {filteredLogs.length === 0 ? (
            <div className="text-slate-500">
              暂无有效代理连接记录。发起对话后可在此确认连接命中对应的独享出口节点。
            </div>
          ) : (
            filteredLogs.map((line, i) => (
              <div
                key={i}
                className={`whitespace-pre-wrap break-all ${
                  line.includes("reject")
                    ? "text-amber-300"
                    : line.includes("error") || line.includes("ERROR")
                    ? "text-rose-400"
                    : line.includes("anthropic.com") || line.includes("claude.ai")
                    ? "text-emerald-300"
                    : "text-slate-300"
                }`}
              >
                {line}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
});
