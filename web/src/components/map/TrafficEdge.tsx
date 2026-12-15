import { BaseEdge, EdgeLabelRenderer, getBezierPath, type Edge, type EdgeProps } from "@xyflow/react";
import { memo } from "react";
import { bytes, num } from "../../format";
import type { MapEdge } from "../../types";

export type TrafficEdgeData = {
  edge: MapEdge;
  dimmed: boolean;
  highlighted: boolean;
  hovered: boolean;
};

export type TrafficFlowEdge = Edge<TrafficEdgeData, "traffic">;

export type EdgeLayer = "http" | "flow" | "declared" | "internet";

export const DECLARED_KINDS = new Set(["cloudflare_dns", "cloudflare_tunnel", "proxy_route"]);

/** The toolbar layer an edge belongs to (internet edges also have their kind's layer). */
export function edgeLayer(e: MapEdge): Exclude<EdgeLayer, "internet"> {
  if (e.kind === "http_trace") return "http";
  if (e.kind === "flow") return "flow";
  return "declared";
}

/** Stroke width grows with the log of the load, 1.25px to 6px. */
export function strokeWidth(e: MapEdge): number {
  const v = e.kind === "flow" ? e.bytes / 1e4 : e.requests;
  if (v <= 0) return 1.25;
  return Math.min(6, 1.25 + Math.log10(1 + v) * 0.95);
}

export function edgeLabel(e: MapEdge): string | undefined {
  if (e.kind === "http_trace") {
    if (e.requests === 0) return undefined;
    return `${num(e.requests)} req${e.errors_5xx > 0 ? ` · ${num(e.errors_5xx)} 5xx` : ""}`;
  }
  if (e.kind === "flow") return e.bytes > 0 ? bytes(e.bytes) : undefined;
  return e.kind.replace(/_/g, " ");
}

function edgeColor(e: MapEdge): string {
  if (e.kind === "http_trace") return e.errors_5xx > 0 ? "rgb(var(--ch-danger))" : "rgb(var(--ch-primary))";
  if (e.kind === "flow") return "rgb(var(--ch-accent-cyan))";
  return "rgb(var(--ch-border-strong))";
}

function TrafficEdgeInner({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data, selected, markerEnd }: EdgeProps<TrafficFlowEdge>) {
  const [path, lx, ly] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition });
  if (!data) return null;
  const { edge: e, dimmed, highlighted, hovered } = data;
  const live = e.observed && (e.requests > 0 || e.flows > 0 || e.bytes > 0);
  const animated = live && (e.kind === "http_trace" || e.kind === "flow") && !dimmed;
  const label = edgeLabel(e);
  const showLabel = label !== undefined && (selected || hovered || highlighted);
  const color = edgeColor(e);
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={markerEnd}
        interactionWidth={18}
        className={animated ? "wayline-edge-animated" : undefined}
        style={{
          stroke: color,
          strokeWidth: strokeWidth(e) + (selected ? 1 : 0),
          strokeDasharray: e.kind === "flow" ? "6 5" : undefined,
          opacity: dimmed ? 0.12 : e.kind === "http_trace" || e.kind === "flow" ? 0.9 : 0.75,
          transition: "opacity 150ms",
        }}
      />
      {showLabel && (
        <EdgeLabelRenderer>
          <div
            data-testid="edge-label"
            style={{ transform: `translate(-50%, -50%) translate(${lx}px, ${ly}px)` }}
            className="nodrag nopan pointer-events-none absolute rounded-full border border-[rgb(var(--ch-border))] bg-[rgb(var(--ch-elevated))] px-2 py-0.5 text-[10px] font-medium text-[rgb(var(--ch-fg))] shadow-sm"
          >
            <span style={{ color: e.errors_5xx > 0 ? "rgb(var(--ch-danger))" : undefined }}>{label}</span>
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const TrafficEdge = memo(TrafficEdgeInner);
