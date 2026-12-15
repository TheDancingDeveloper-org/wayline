import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Activity, Box, Cloud, Cpu, Globe, Server, ShieldAlert, ShieldCheck, Waypoints } from "lucide-react";
import { memo, type ReactNode } from "react";
import { bytes, num } from "../../format";
import type { MapNode, MapTier, MapVPN } from "../../types";
import { NODE_HEIGHT, NODE_WIDTH } from "./layout";

export type MapNodeData = {
  node: MapNode;
  /** Another node or edge is focused and this one is not on its route. */
  dimmed: boolean;
  /** On the focused route. */
  highlighted: boolean;
};

export type MapFlowNode = Node<MapNodeData, "map">;

const TIER_ICON: Record<MapTier, typeof Cloud> = {
  internet: Cloud,
  domain: Globe,
  edge: Waypoints,
  host: Server,
  workload: Box,
};

export type NodeStatus = "error" | "active" | "idle";

/** Chip label for a node's VPN state. */
export function vpnLabel(v: MapVPN): string {
  if (v.compliance === "non_compliant") return "VPN non-compliant";
  return v.compliance === "compliant" ? "VPN compliant" : "VPN";
}

/** Chip tooltip: gateway, tunnel and the plugin's compliance reason. */
export function vpnTitle(v: MapVPN): string {
  const base = `VPN ${v.gateway} · tunnel ${v.tunnel_status ?? "unknown"}`;
  return v.reason ? `${base} · ${v.reason}` : base;
}

/** Red on 5xx, a threat verdict or a non-compliant VPN, green when carrying traffic, muted otherwise. */
export function nodeStatus(n: MapNode): NodeStatus {
  if (n.threat || n.metrics.errors_5xx > 0 || n.vpn?.compliance === "non_compliant") return "error";
  return n.active ? "active" : "idle";
}

const STATUS_DOT: Record<NodeStatus, string> = {
  error: "bg-[rgb(var(--ch-danger))]",
  active: "bg-[rgb(var(--ch-success))]",
  idle: "bg-[rgb(var(--ch-fg-muted))] opacity-50",
};

function Chip({ children, tone = "neutral", title }: { children: ReactNode; tone?: "neutral" | "danger" | "success" | "primary"; title?: string }) {
  const tones = {
    neutral: "border-[rgb(var(--ch-border))] text-[rgb(var(--ch-fg-muted))]",
    danger: "border-[rgb(var(--ch-danger)/0.5)] bg-[rgb(var(--ch-danger)/0.12)] text-[rgb(var(--ch-danger))]",
    success: "border-[rgb(var(--ch-success)/0.5)] bg-[rgb(var(--ch-success)/0.12)] text-[rgb(var(--ch-success))]",
    primary: "border-[rgb(var(--ch-primary)/0.5)] bg-[rgb(var(--ch-primary)/0.12)] text-[rgb(var(--ch-primary))]",
  } as const;
  return (
    <span title={title} className={`inline-flex items-center gap-1 rounded-full border px-1.5 py-px text-[10px] font-medium leading-4 ${tones[tone]}`}>
      {children}
    </span>
  );
}

function NodeCard({ data, selected }: NodeProps<MapFlowNode>) {
  const { node: n, dimmed, highlighted } = data;
  const Icon = n.tier === "workload" && n.kind !== "container" ? Cpu : TIER_ICON[n.tier];
  const status = nodeStatus(n);
  const ip = n.ips[0];
  const hm = n.host_metrics;
  const ring = selected
    ? "border-[rgb(var(--ch-primary))] ring-2 ring-[rgb(var(--ch-primary)/0.35)]"
    : highlighted
      ? "border-[rgb(var(--ch-primary)/0.7)]"
      : "border-[rgb(var(--ch-border))] hover:border-[rgb(var(--ch-border-strong))]";
  return (
    <div
      data-testid="map-node"
      data-node-id={n.id}
      data-tier={n.tier}
      data-status={status}
      data-threat={n.threat ? "true" : undefined}
      data-dimmed={dimmed ? "true" : "false"}
      style={{ width: NODE_WIDTH, height: NODE_HEIGHT }}
      className={`flex flex-col gap-1.5 overflow-hidden rounded-xl border bg-[rgb(var(--ch-surface))] px-3 py-2 text-[rgb(var(--ch-fg))] shadow-sm transition-[opacity,border-color] duration-150 ${ring} ${dimmed ? "opacity-25" : "opacity-100"}`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-[rgb(var(--ch-border-strong))]" />
      <div className="flex min-w-0 items-center gap-2">
        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-[rgb(var(--ch-elevated))] text-[rgb(var(--ch-fg-muted))]">
          <Icon size={14} aria-hidden />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm font-semibold leading-tight" title={n.hostname ? `${n.hostname} (${n.name})` : n.name}>
            {n.hostname || n.name}
          </span>
          <span className="block truncate text-[11px] leading-tight text-[rgb(var(--ch-fg-muted))]">
            {n.kind}
            {n.source ? ` · ${n.source}` : ""}
          </span>
        </span>
        <span className={`h-2 w-2 shrink-0 rounded-full ${STATUS_DOT[status]}`} aria-label={`status ${status}`} role="img" />
      </div>
      <div className="flex min-w-0 flex-wrap items-center gap-1">
        {ip && (
          <span className="truncate rounded bg-[rgb(var(--ch-elevated))] px-1.5 font-mono text-[10px] leading-4 text-[rgb(var(--ch-fg-muted))]" title={n.ips.join(", ")}>
            {ip}
            {n.ips.length > 1 ? ` +${n.ips.length - 1}` : ""}
          </span>
        )}
        {n.metrics.requests > 0 && (
          <Chip tone="primary" title="Requests">
            <Activity size={10} aria-hidden />
            {num(n.metrics.requests)} req
          </Chip>
        )}
        {n.metrics.errors_5xx > 0 && <Chip tone="danger">{num(n.metrics.errors_5xx)} 5xx</Chip>}
        {n.metrics.bytes > 0 && <Chip>{bytes(n.metrics.bytes)}</Chip>}
        {hm && (hm.cpu_percent > 0 || hm.mem_total_bytes > 0) && <Chip title="CPU">{hm.cpu_percent.toFixed(0)}% CPU</Chip>}
        {hm?.netdata_detected && <Chip tone="success">Netdata</Chip>}
        {n.threat && (
          <Chip tone="danger" title={`Threat: ${n.threat.status}${n.threat.source ? ` · ${n.threat.source}` : ""}`}>
            <ShieldAlert size={10} aria-hidden />
            <span data-testid="threat-badge">{n.threat.action ?? n.threat.status}</span>
          </Chip>
        )}
        {n.vpn && (
          <Chip tone={n.vpn.compliance === "non_compliant" ? "danger" : "success"} title={vpnTitle(n.vpn)}>
            {n.vpn.compliance === "non_compliant" ? <ShieldAlert size={10} aria-hidden /> : <ShieldCheck size={10} aria-hidden />}
            <span data-testid="vpn-badge">{vpnLabel(n.vpn)}</span>
          </Chip>
        )}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-[rgb(var(--ch-border-strong))]" />
    </div>
  );
}

export const MapNodeCard = memo(NodeCard);

export type LaneData = {
  label: string;
  count: number;
  width: number;
  hidden: number;
  collapsible: boolean;
  expanded: boolean;
  onToggle?: () => void;
};
export type LaneFlowNode = Node<LaneData, "lane">;

/** Floating column header spanning every sub-column of its tier. */
function LaneHeaderInner({ data }: NodeProps<LaneFlowNode>) {
  return (
    <div
      data-testid="map-lane"
      style={{ width: data.width }}
      className="flex items-center justify-between border-b border-[rgb(var(--ch-border))] pb-1.5 text-[11px] font-semibold uppercase tracking-wide text-[rgb(var(--ch-fg-muted))]"
    >
      <span>{data.label}</span>
      <span className="flex items-center gap-2">
        {data.collapsible && data.expanded && (
          <button
            type="button"
            data-testid="lane-collapse"
            className="nodrag nopan rounded border border-[rgb(var(--ch-border))] px-1.5 normal-case hover:bg-[rgb(var(--ch-surface-hover))]"
            onClick={(e) => {
              e.stopPropagation();
              data.onToggle?.();
            }}
          >
            Collapse
          </button>
        )}
        <span className="rounded-full bg-[rgb(var(--ch-elevated))] px-1.5 font-mono">{data.count}</span>
      </span>
    </div>
  );
}

export const LaneHeader = memo(LaneHeaderInner);

export type MoreData = { label: string; hidden: number; onToggle?: () => void };
export type MoreFlowNode = Node<MoreData, "more">;

/** `+K more` footer that expands a collapsed lane. */
function LaneMoreInner({ data }: NodeProps<MoreFlowNode>) {
  return (
    <button
      type="button"
      data-testid="lane-more"
      aria-label={`Show ${data.hidden} more in ${data.label}`}
      className="nodrag nopan w-full rounded-lg border border-dashed border-[rgb(var(--ch-border-strong))] px-3 py-2 text-sm text-[rgb(var(--ch-fg-muted))] hover:bg-[rgb(var(--ch-surface-hover))]"
      onClick={(e) => {
        e.stopPropagation();
        data.onToggle?.();
      }}
    >
      +{data.hidden} more
    </button>
  );
}

export const LaneMore = memo(LaneMoreInner);
