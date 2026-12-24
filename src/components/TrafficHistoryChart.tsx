import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import type { DailyTrafficPoint } from "../types";

export type TrafficHistoryDays = 7 | 14 | 30;

interface Props {
  points: DailyTrafficPoint[];
  todayDate?: string | null;
  days: TrafficHistoryDays;
  onChangeDays?: (days: TrafficHistoryDays) => void;
  title?: string;
  height?: number;
  compact?: boolean;
}

function formatBytes(bytes: number): string {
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

function formatAxisBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(val)} B`;
  return `${val >= 10 || Number.isInteger(val) ? Math.round(val) : val.toFixed(1)} ${units[idx]}`;
}

function getLocalTodayStr(): string {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function parseYmdToUtcNoon(ymd: string): Date {
  const parts = ymd.split("-").map((n) => Number.parseInt(n, 10));
  if (parts.length === 3 && parts.every((n) => Number.isFinite(n))) {
    return new Date(Date.UTC(parts[0], parts[1] - 1, parts[2], 12, 0, 0));
  }
  const now = new Date();
  return new Date(Date.UTC(now.getFullYear(), now.getMonth(), now.getDate(), 12, 0, 0));
}

function formatDateYmdUtc(d: Date): string {
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, "0");
  const day = String(d.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function formatShortDate(ymd: string, isToday: boolean): string {
  if (isToday) return "今日";
  const parts = ymd.split("-");
  if (parts.length === 3) {
    return `${Number.parseInt(parts[1], 10)}/${Number.parseInt(parts[2], 10)}`;
  }
  return ymd;
}

/** Quantize Y-axis maximum to clean 1/1.5/2/3/4/5/6/8/10 * 1024^k steps so axis never jitters. */
function niceBinaryCeiling(rawMax: number): number {
  if (rawMax <= 0) return 1024;
  let unit = 1;
  while (rawMax / unit >= 1024) {
    unit *= 1024;
  }
  const scaled = rawMax / unit;
  const steps = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10, 15, 20, 25, 30, 40, 50, 60, 80, 100, 150, 200, 250, 300, 400, 500, 600, 800, 1024];
  const chosen = steps.find((s) => s >= scaled * 1.08) ?? Math.ceil(scaled * 1.1);
  return chosen * unit;
}

/** Fritsch-Carlson monotone cubic Hermite spline — silky smooth curves that never dip below y=0. */
function buildMonotoneSplinePath(coords: { x: number; y: number }[]): string {
  const n = coords.length;
  if (n === 0) return "";
  if (n === 1) return `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;
  if (n === 2) {
    return `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)} L ${coords[1].x.toFixed(2)} ${coords[1].y.toFixed(2)}`;
  }

  const dx: number[] = new Array(n - 1);
  const dy: number[] = new Array(n - 1);
  const slope: number[] = new Array(n - 1);
  for (let i = 0; i < n - 1; i++) {
    dx[i] = coords[i + 1].x - coords[i].x;
    dy[i] = coords[i + 1].y - coords[i].y;
    slope[i] = dx[i] === 0 ? 0 : dy[i] / dx[i];
  }

  const tangents: number[] = new Array(n);
  tangents[0] = slope[0];
  tangents[n - 1] = slope[n - 2];
  for (let i = 1; i < n - 1; i++) {
    if (slope[i - 1] * slope[i] <= 0) {
      tangents[i] = 0;
    } else {
      tangents[i] = (slope[i - 1] + slope[i]) / 2;
    }
  }

  // Enforce strict monotonicity (prevents overshooting below baseline on flat/zero neighbors)
  for (let i = 0; i < n - 1; i++) {
    if (slope[i] === 0) {
      tangents[i] = 0;
      tangents[i + 1] = 0;
    } else {
      const a = tangents[i] / slope[i];
      const b = tangents[i + 1] / slope[i];
      const h = Math.hypot(a, b);
      if (h > 3) {
        const t = 3 / h;
        tangents[i] = t * a * slope[i];
        tangents[i + 1] = t * b * slope[i];
      }
    }
  }

  let d = `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;
  for (let i = 0; i < n - 1; i++) {
    const seg = dx[i] / 3;
    const cp1x = coords[i].x + seg;
    const cp1y = coords[i].y + tangents[i] * seg;
    const cp2x = coords[i + 1].x - seg;
    const cp2y = coords[i + 1].y - tangents[i + 1] * seg;
    d += ` C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ${coords[i + 1].x.toFixed(2)} ${coords[i + 1].y.toFixed(2)}`;
  }
  return d;
}

export const TrafficHistoryChart: React.FC<Props> = React.memo(
  ({
    points,
    todayDate,
    days,
    onChangeDays,
    title,
    height = 152,
    compact = false,
  }) => {
    const uid = useId().replace(/:/g, "");
    const containerRef = useRef<HTMLDivElement | null>(null);
    const [chartWidth, setChartWidth] = useState<number>(680);
    const [hoverIdx, setHoverIdx] = useState<number | null>(null);

    useEffect(() => {
      const el = containerRef.current;
      if (!el) return;
      const measure = () => {
        const w = Math.floor(el.getBoundingClientRect().width);
        if (w >= 200) setChartWidth(w);
      };
      measure();
      if (typeof ResizeObserver === "undefined") return;
      const ro = new ResizeObserver(measure);
      ro.observe(el);
      return () => ro.disconnect();
    }, []);

    const anchorDate =
      todayDate && /^\d{4}-\d{2}-\d{2}$/.test(todayDate)
        ? todayDate
        : getLocalTodayStr();

    const series = useMemo(() => {
      const byDate = new Map<string, DailyTrafficPoint>();
      for (const p of points) {
        byDate.set(p.date, p);
      }
      const end = parseYmdToUtcNoon(anchorDate);
      const out: {
        date: string;
        label: string;
        isToday: boolean;
        uploadBytes: number;
        downloadBytes: number;
      }[] = [];
      for (let offset = days - 1; offset >= 0; offset--) {
        const dt = new Date(end.getTime() - offset * 86_400_000);
        const ymd = formatDateYmdUtc(dt);
        const hit = byDate.get(ymd);
        const isToday = offset === 0;
        out.push({
          date: ymd,
          label: formatShortDate(ymd, isToday),
          isToday,
          uploadBytes: hit?.uploadBytes ?? 0,
          downloadBytes: hit?.downloadBytes ?? 0,
        });
      }
      return out;
    }, [points, anchorDate, days]);

    const { periodUp, periodDown, maxVal, activeDays } = useMemo(() => {
      let up = 0;
      let down = 0;
      let peak = 0;
      let active = 0;
      for (const s of series) {
        up += s.uploadBytes;
        down += s.downloadBytes;
        if (s.uploadBytes > peak) peak = s.uploadBytes;
        if (s.downloadBytes > peak) peak = s.downloadBytes;
        if (s.uploadBytes > 0 || s.downloadBytes > 0) active += 1;
      }
      return {
        periodUp: up,
        periodDown: down,
        maxVal: niceBinaryCeiling(peak),
        activeDays: active,
      };
    }, [series]);

    const vbWidth = chartWidth;
    const vbHeight = height;
    const padLeft = 56;
    const padRight = 14;
    const padTop = 12;
    const padBottom = 24;
    const plotW = vbWidth - padLeft - padRight;
    const plotH = vbHeight - padTop - padBottom;
    const baselineY = padTop + plotH;

    const { downCoords, upCoords, downLine, upLine, downArea, upArea } =
      useMemo(() => {
        const n = series.length;
        const stepX = n > 1 ? plotW / (n - 1) : 0;
        const toY = (val: number) => {
          const ratio = maxVal > 0 ? Math.min(1, Math.max(0, val / maxVal)) : 0;
          return baselineY - ratio * plotH;
        };
        const dPts = series.map((s, i) => ({
          x: padLeft + i * stepX,
          y: toY(s.downloadBytes),
        }));
        const uPts = series.map((s, i) => ({
          x: padLeft + i * stepX,
          y: toY(s.uploadBytes),
        }));
        const dLine = buildMonotoneSplinePath(dPts);
        const uLine = buildMonotoneSplinePath(uPts);
        const firstX = dPts[0]?.x ?? padLeft;
        const lastX = dPts[dPts.length - 1]?.x ?? padLeft + plotW;
        const dArea = dLine
          ? `${dLine} L ${lastX.toFixed(2)} ${baselineY.toFixed(2)} L ${firstX.toFixed(2)} ${baselineY.toFixed(2)} Z`
          : "";
        const uArea = uLine
          ? `${uLine} L ${lastX.toFixed(2)} ${baselineY.toFixed(2)} L ${firstX.toFixed(2)} ${baselineY.toFixed(2)} Z`
          : "";
        return {
          downCoords: dPts,
          upCoords: uPts,
          downLine: dLine,
          upLine: uLine,
          downArea: dArea,
          upArea: uArea,
        };
      }, [series, maxVal, plotW, plotH, baselineY, padLeft]);

    const xTickIndices = useMemo(() => {
      const n = series.length;
      if (days <= 7) return Array.from({ length: n }, (_, i) => i);
      const step = days <= 14 ? 2 : 5;
      const ticks: number[] = [];
      for (let i = 0; i < n; i += step) {
        ticks.push(i);
      }
      if (ticks[ticks.length - 1] !== n - 1) {
        if (n - 1 - ticks[ticks.length - 1] < Math.ceil(step / 2)) {
          ticks[ticks.length - 1] = n - 1;
        } else {
          ticks.push(n - 1);
        }
      }
      return ticks;
    }, [series.length, days]);

    const hovered = hoverIdx !== null ? series[hoverIdx] ?? null : null;
    const hoveredDownPt = hoverIdx !== null ? downCoords[hoverIdx] ?? null : null;
    const hoveredUpPt = hoverIdx !== null ? upCoords[hoverIdx] ?? null : null;

    const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width <= 0 || series.length === 0) return;
      const relX = ((e.clientX - rect.left) / rect.width) * vbWidth;
      const ratio = Math.min(1, Math.max(0, (relX - padLeft) / plotW));
      const idx = Math.round(ratio * (series.length - 1));
      setHoverIdx(idx);
    };

    const tooltipOnLeft = hoverIdx !== null && hoverIdx > series.length * 0.62;

    return (
      <div className="space-y-2 tabular-nums">
        {/* Header bar: title/legend + fixed period totals + 7d/14d/30d selector */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
          <div className="flex items-center gap-3 flex-wrap min-w-0">
            {title && (
              <span className="font-medium text-[#1d1d1f] truncate max-w-[240px]">
                {title}
              </span>
            )}
            <span className="inline-flex items-center gap-2.5 text-[11px] text-[#6e6e73]">
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-[2px] rounded-full bg-emerald-500" />
                下载
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-[2px] rounded-full bg-sky-600" />
                上传
              </span>
            </span>
            <span className="inline-flex items-center gap-2 font-mono text-[11px] text-[#515154]">
              <span className="font-sans text-[#86868b]">近 {days} 天</span>
              <span className="text-sky-700">↑ {formatBytes(periodUp)}</span>
              <span className="text-emerald-700">↓ {formatBytes(periodDown)}</span>
              <span className="text-[#86868b]">
                · 共 {formatBytes(periodUp + periodDown)}
              </span>
            </span>
          </div>

          {onChangeDays && (
            <div className="inline-flex rounded-lg bg-black/[0.045] p-0.5 text-[11px] shrink-0">
              {([7, 14, 30] as TrafficHistoryDays[]).map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => onChangeDays(d)}
                  className={`btn-press px-2 py-0.5 rounded-md font-medium ${
                    days === d
                      ? "bg-white text-[#1d1d1f] shadow-xs"
                      : "text-[#6e6e73] hover:text-[#1d1d1f]"
                  }`}
                >
                  {d}天
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Fixed-height SVG Chart Container */}
        <div
          ref={containerRef}
          className={`relative w-full select-none rounded-xl border border-black/[0.05] ${
            compact ? "bg-white/90" : "bg-[#fafafc]/75"
          }`}
          style={{ height }}
        >
          <svg
            viewBox={`0 0 ${vbWidth} ${vbHeight}`}
            width={vbWidth}
            height={vbHeight}
            className="w-full h-full block cursor-crosshair"
            onPointerMove={handlePointerMove}
            onPointerLeave={() => setHoverIdx(null)}
          >
            <defs>
              <linearGradient id={`down-grad-${uid}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#10b981" stopOpacity="0.20" />
                <stop offset="100%" stopColor="#10b981" stopOpacity="0.01" />
              </linearGradient>
              <linearGradient id={`up-grad-${uid}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#0284c7" stopOpacity="0.16" />
                <stop offset="100%" stopColor="#0284c7" stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {/* Horizontal reference gridlines (0, 50%, 100%) */}
            {[0, 0.5, 1].map((frac) => {
              const y = baselineY - frac * plotH;
              const val = frac * maxVal;
              return (
                <g key={frac}>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={vbWidth - padRight}
                    y2={y}
                    stroke={frac === 0 ? "rgba(0,0,0,0.10)" : "rgba(0,0,0,0.06)"}
                    strokeDasharray={frac === 0 ? undefined : "3 3"}
                    strokeWidth="1"
                  />
                  <text
                    x={padLeft - 8}
                    y={y + 3.5}
                    textAnchor="end"
                    fontSize="10"
                    fill="#86868b"
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  >
                    {formatAxisBytes(val)}
                  </text>
                </g>
              );
            })}

            {/* Area fills */}
            {downArea && <path d={downArea} fill={`url(#down-grad-${uid})`} />}
            {upArea && <path d={upArea} fill={`url(#up-grad-${uid})`} />}

            {/* Crisp monotone curves */}
            {downLine && (
              <path
                d={downLine}
                fill="none"
                stroke="#10b981"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}
            {upLine && (
              <path
                d={upLine}
                fill="none"
                stroke="#0284c7"
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            {/* Subtle data point dots on days with recorded traffic */}
            {series.map((s, i) => {
              const hasUp = s.uploadBytes > 0;
              const hasDown = s.downloadBytes > 0;
              if (!hasUp && !hasDown) return null;
              const r = days <= 14 ? 2.6 : 2.1;
              return (
                <g key={s.date}>
                  {hasDown && (
                    <circle
                      cx={downCoords[i].x}
                      cy={downCoords[i].y}
                      r={r}
                      fill="#10b981"
                      stroke="#ffffff"
                      strokeWidth="1.2"
                    />
                  )}
                  {hasUp && (
                    <circle
                      cx={upCoords[i].x}
                      cy={upCoords[i].y}
                      r={r}
                      fill="#0284c7"
                      stroke="#ffffff"
                      strokeWidth="1.2"
                    />
                  )}
                </g>
              );
            })}

            {/* Hover vertical guide + active highlight dots */}
            {hovered && hoveredDownPt && hoveredUpPt && (
              <g>
                <line
                  x1={hoveredDownPt.x}
                  y1={padTop}
                  x2={hoveredDownPt.x}
                  y2={baselineY}
                  stroke="rgba(0,113,227,0.35)"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <circle
                  cx={hoveredDownPt.x}
                  cy={hoveredDownPt.y}
                  r="4"
                  fill="#10b981"
                  stroke="#ffffff"
                  strokeWidth="1.8"
                />
                <circle
                  cx={hoveredUpPt.x}
                  cy={hoveredUpPt.y}
                  r="4"
                  fill="#0284c7"
                  stroke="#ffffff"
                  strokeWidth="1.8"
                />
              </g>
            )}

            {/* X-axis calendar date labels */}
            {xTickIndices.map((idx) => {
              const pt = downCoords[idx];
              const item = series[idx];
              if (!pt || !item) return null;
              const anchor =
                idx === 0 ? "start" : idx === series.length - 1 ? "end" : "middle";
              return (
                <text
                  key={item.date}
                  x={pt.x}
                  y={vbHeight - 6}
                  textAnchor={anchor}
                  fontSize="10"
                  fill={item.isToday ? "#1d1d1f" : "#86868b"}
                  fontWeight={item.isToday ? "600" : "400"}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {item.label}
                </text>
              );
            })}
          </svg>

          {/* Subtle empty-history note when zero days recorded in window */}
          {activeDays === 0 && (
            <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
              <span className="px-2.5 py-1 rounded-lg bg-white/90 border border-black/[0.06] text-[11.5px] text-[#86868b]">
                近 {days} 天暂无流量记录
              </span>
            </div>
          )}

          {/* Hover Tooltip (solid floating card — avoids macOS WKWebView backdrop-filter dirty-rect clipping on dynamic hover text updates) */}
          {hovered && hoveredDownPt && (
            <div
              className="pointer-events-none absolute top-2 z-10 rounded-xl bg-white/[0.98] border border-black/[0.09] shadow-[0_6px_20px_rgba(0,0,0,0.10)] px-2.5 py-2 text-[11px] w-[154px]"
              style={{
                left: tooltipOnLeft
                  ? `max(8px, calc(${(hoveredDownPt.x / vbWidth) * 100}% - 166px))`
                  : `min(calc(100% - 162px), calc(${(hoveredDownPt.x / vbWidth) * 100}% + 12px))`,
              }}
            >
              <div className="flex items-center justify-between gap-2 pb-1 mb-1 border-b border-black/[0.06]">
                <span className="font-mono font-semibold text-[#1d1d1f] whitespace-nowrap">
                  {hovered.date}
                </span>
                {hovered.isToday && (
                  <span className="px-1 py-[1px] rounded bg-[#0071e3]/10 text-[#0071e3] text-[9.5px] font-medium whitespace-nowrap">
                    今日
                  </span>
                )}
              </div>
              <div className="space-y-0.5 font-mono">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-sans text-[#6e6e73] whitespace-nowrap">↑ 上传</span>
                  <span className="text-sky-700 font-medium whitespace-nowrap">
                    {formatBytes(hovered.uploadBytes)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-sans text-[#6e6e73] whitespace-nowrap">↓ 下载</span>
                  <span className="text-emerald-700 font-medium whitespace-nowrap">
                    {formatBytes(hovered.downloadBytes)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 pt-0.5 mt-0.5 border-t border-black/[0.05]">
                  <span className="font-sans text-[#86868b] whitespace-nowrap">合计</span>
                  <span className="text-[#1d1d1f] font-semibold whitespace-nowrap">
                    {formatBytes(hovered.uploadBytes + hovered.downloadBytes)}
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }
);
