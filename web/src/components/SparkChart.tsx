import { useId, useState } from "react";

/** Appkit colour tokens a chart series or bar segment may use. */
export type ChartColor = "primary" | "accent-cyan" | "danger" | "warning" | "success" | "info" | "fg-muted";

const tokenColor = (c: ChartColor): string => `rgb(var(--ch-${c}))`;

export interface ChartSeries {
  label: string;
  color: ChartColor;
  values: number[];
}

interface SparkChartProps {
  series: ChartSeries[];
  /** One label per bucket (shown in the hover tooltip), same length as the values. */
  labels?: string[];
  /** Short per-bucket text for the X-axis ticks (e.g. `HH:MM`); falls back to `labels`. */
  xLabels?: string[];
  /** Formats a value for the axis and tooltips. */
  format?: (n: number) => string;
  /** Accessible name for the chart. */
  title: string;
  height?: number;
  /** Fill under the first series. */
  area?: boolean;
}

const W = 600;
const PAD = { l: 56, r: 12, t: 8, b: 24 };

/** Up to `count` evenly spaced, distinct bucket indices including the first and last. */
export function tickIndices(n: number, count = 5): number[] {
  if (n <= 0) return [];
  if (n === 1) return [0];
  const k = Math.min(n, count);
  return [...new Set(Array.from({ length: k }, (_, j) => Math.round((j / (k - 1)) * (n - 1))))];
}

/**
 * Zero-dependency SVG line chart in appkit tokens, so it follows the dark and
 * light themes. It scales with its container (viewBox), draws crisp gridlines,
 * and exposes each bucket as a `<title>` tooltip. Empty and single-point series
 * render a calm placeholder or a dot rather than a broken path.
 */
export function SparkChart({ series, labels, xLabels, format = (n) => String(Math.round(n)), title, height = 160, area = true }: SparkChartProps) {
  const uid = useId();
  const [active, setActive] = useState<number | null>(null);
  const n = Math.max(0, ...series.map((s) => s.values.length));
  const max = Math.max(0, ...series.flatMap((s) => s.values));
  const innerW = W - PAD.l - PAD.r;
  const innerH = height - PAD.t - PAD.b;
  const x = (i: number) => PAD.l + (n <= 1 ? innerW / 2 : (i / (n - 1)) * innerW);
  const y = (v: number) => PAD.t + innerH - (max === 0 ? 0 : (v / max) * innerH);

  if (n === 0 || max === 0) {
    return (
      <div
        data-testid="spark-chart"
        role="img"
        aria-label={`${title}: no data in this range`}
        className="flex items-center justify-center rounded-lg border border-dashed text-sm text-muted-foreground"
        style={{ height }}
      >
        No data in this range
      </div>
    );
  }

  const path = (vals: number[]) => vals.map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(" ");
  const grid = [0, 0.25, 0.5, 0.75, 1];
  const yTicks = [1, 0.5, 0]; // peak, half, zero
  const ticks = tickIndices(n);
  const tickText = (i: number) => xLabels?.[i] ?? labels?.[i] ?? "";
  const hi = active !== null && active < n ? active : null;
  const step = innerW / Math.max(1, n - 1);

  return (
    <div data-testid="spark-chart" className="w-full">
      <div data-testid="chart-readout" aria-live="polite" className="mb-1 flex min-h-5 flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
        {hi === null ? (
          <span>Hover or focus a point for exact values</span>
        ) : (
          <>
            <span className="font-medium tabular-nums text-[rgb(var(--ch-fg))]">{labels?.[hi] ?? `#${hi + 1}`}</span>
            {series.map((s) => (
              <span key={s.label} className="inline-flex items-center gap-1 tabular-nums">
                <span aria-hidden className="inline-block h-2 w-2 rounded-full" style={{ background: tokenColor(s.color) }} />
                {s.label} {format(s.values[hi] ?? 0)}
              </span>
            ))}
          </>
        )}
      </div>
      <svg viewBox={`0 0 ${W} ${height}`} role="img" aria-label={title} className="h-auto w-full">
        <title>{title}</title>
        {grid.map((g) => (
          <line
            key={g}
            x1={PAD.l}
            x2={W - PAD.r}
            y1={PAD.t + innerH * g}
            y2={PAD.t + innerH * g}
            stroke="rgb(var(--ch-border))"
            strokeWidth={1}
            strokeDasharray={g === 1 ? undefined : "3 4"}
            vectorEffect="non-scaling-stroke"
          />
        ))}
        {yTicks.map((g) => (
          <text key={g} data-axis="y" x={PAD.l - 6} y={PAD.t + innerH * (1 - g)} textAnchor="end" dominantBaseline="middle" fontSize={10} fill="currentColor" className="tabular-nums text-muted-foreground">
            {format(max * g)}
          </text>
        ))}
        {ticks.map((i, j) => (
          <text
            key={i}
            data-axis="x"
            x={x(i)}
            y={height - 6}
            textAnchor={ticks.length === 1 ? "middle" : j === 0 ? "start" : j === ticks.length - 1 ? "end" : "middle"}
            fontSize={10}
            fill="currentColor"
            className="tabular-nums text-muted-foreground"
          >
            {tickText(i)}
          </text>
        ))}
        {area && series[0] && n > 1 && (
          <>
            <defs>
              <linearGradient id={`${uid}-fill`} x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor={tokenColor(series[0].color)} stopOpacity={0.28} />
                <stop offset="100%" stopColor={tokenColor(series[0].color)} stopOpacity={0} />
              </linearGradient>
            </defs>
            <path d={`${path(series[0].values)} L${x(series[0].values.length - 1).toFixed(1)} ${PAD.t + innerH} L${x(0).toFixed(1)} ${PAD.t + innerH} Z`} fill={`url(#${uid}-fill)`} />
          </>
        )}
        {series.map((s) =>
          s.values.length === 1 ? (
            <circle key={s.label} cx={x(0)} cy={y(s.values[0]!)} r={3.5} fill={tokenColor(s.color)} />
          ) : (
            <path key={s.label} d={path(s.values)} fill="none" stroke={tokenColor(s.color)} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" data-series={s.label} />
          ),
        )}
        {hi !== null && (
          <>
            <line data-testid="chart-cursor" x1={x(hi)} x2={x(hi)} y1={PAD.t} y2={PAD.t + innerH} stroke="rgb(var(--ch-fg-muted))" strokeWidth={1} vectorEffect="non-scaling-stroke" />
            {series.map((s) => (
              <circle key={s.label} cx={x(hi)} cy={y(s.values[hi] ?? 0)} r={3.5} fill={tokenColor(s.color)} />
            ))}
          </>
        )}
        {Array.from({ length: n }, (_, i) => (
          <g key={i}>
            <rect
              data-bucket={i}
              tabIndex={0}
              aria-label={`${labels?.[i] ?? `#${i + 1}`}: ${series.map((s) => `${s.label} ${format(s.values[i] ?? 0)}`).join(", ")}`}
              onMouseEnter={() => setActive(i)}
              onMouseLeave={() => setActive(null)}
              onFocus={() => setActive(i)}
              onBlur={() => setActive(null)}
              x={x(i) - step / 2}
              y={PAD.t}
              width={Math.max(step, 4)}
              height={innerH}
              fill="transparent"
              style={{ outline: "none" }}
            >
              <title>{`${labels?.[i] ?? `#${i + 1}`}\n${series.map((s) => `${s.label}: ${format(s.values[i] ?? 0)}`).join("\n")}`}</title>
            </rect>
          </g>
        ))}
      </svg>
      <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        {series.map((s) => (
          <span key={s.label} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="inline-block h-0.5 w-4 rounded" style={{ background: tokenColor(s.color) }} />
            {s.label}
          </span>
        ))}
        <span className="ml-auto tabular-nums">peak {format(max)}</span>
      </div>
    </div>
  );
}

export interface BarSegment {
  label: string;
  value: number;
  color: ChartColor;
  /** Formatted value for the legend; defaults to the raw number. */
  text?: string;
}

/** Proportional stacked bar with an optional legend. Zero-width segments are skipped. */
export function SegmentBar({ segments, title, legend = true, className = "" }: { segments: BarSegment[]; title: string; legend?: boolean; className?: string }) {
  const total = segments.reduce((a, s) => a + Math.max(0, s.value), 0);
  return (
    <div className={`flex flex-col gap-1.5 ${className}`} data-testid="segment-bar">
      <div role="img" aria-label={`${title}: ${segments.map((s) => `${s.label} ${s.text ?? s.value}`).join(", ")}`} className="flex h-2.5 w-full overflow-hidden rounded-full bg-[rgb(var(--ch-elevated))]">
        {total > 0 &&
          segments
            .filter((s) => s.value > 0)
            .map((s) => <span key={s.label} title={`${s.label}: ${s.text ?? s.value}`} style={{ width: `${(s.value / total) * 100}%`, background: tokenColor(s.color) }} />)}
      </div>
      {legend && (
        <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
          {segments.map((s) => (
            <span key={s.label} className="inline-flex items-center gap-1.5">
              <span aria-hidden className="inline-block h-2 w-2 rounded-full" style={{ background: tokenColor(s.color) }} />
              {s.label} <span className="tabular-nums text-[rgb(var(--ch-fg))]">{s.text ?? s.value}</span>
              {total > 0 && <span className="tabular-nums">({Math.round((s.value / total) * 100)}%)</span>}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
