import { Badge, Button, Drawer, toast, EmptyState, Input, PageContainer, PageHeader } from "@braedonsaunders/appkit-ui";
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import { ExternalLink, Maximize2, ShieldX, Move, Search, ShieldAlert, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError } from "../api";
import { Async } from "../components/Async";
import { safeHttpUrl } from "../components/EntityAnnotations";
import { decisionFor, ttlLeft } from "../components/Threat";
import {
  LaneHeader,
  LaneMore,
  MapNodeCard,
  nodeStatus,
  vpnLabel,
  vpnTitle,
  type LaneFlowNode,
  type MapFlowNode,
  type MoreFlowNode,
} from "../components/map/MapNodeCard";
import { RangeSelect } from "../components/RangeSelect";
import {
  capLanes,
  connectedRoute,
  edgeRoute,
  MORE_HEIGHT,
  HEADER_HEIGHT,
  layoutMap,
  NODE_HEIGHT,
  NODE_WIDTH,
  TIERS,
} from "../components/map/layout";
import { TrafficEdge, edgeLayer, type EdgeLayer, type TrafficFlowEdge } from "../components/map/TrafficEdge";
import { bps, bytes, num, pct, rangeSeconds, rate, time } from "../format";
import { useLoad } from "../hooks";
import type { MapEdge, MapNode, MapResponse, MapTier, RangeKey, RequestTrace } from "../types";

export const INTERNET_ID = "internet:wan";

export type Scope = "active" | "connected" | "all";

export interface ViewOptions {
  scope: Scope;
  search: string;
  hiddenLayers: ReadonlySet<EdgeLayer>;
  hiddenTiers: ReadonlySet<MapTier>;
  /** Spotlight nodes that carry a threat verdict (and their routes). */
  threatsOnly?: boolean;
}

export interface View {
  nodes: MapNode[];
  edges: MapEdge[];
  /** Search matched nothing. */
  noMatch: boolean;
}

const touchesInternet = (e: MapEdge) => e.from === INTERNET_ID || e.to === INTERNET_ID;

/** Whether a node belongs in the Active scope: traffic, a live agent or a VPN client. */
export const inActiveScope = (n: MapNode) => n.active || n.host_metrics !== undefined || n.vpn !== undefined;

export function matchesSearch(n: MapNode, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  const hay = [n.id, n.name, n.hostname ?? "", n.kind, n.source ?? "", ...n.ips, n.labels.hostname ?? "", n.labels.fqdn ?? ""];
  return hay.some((h) => h.toLowerCase().includes(s));
}

/** Edges that survive the layer pills. */
function layerEdges(m: MapResponse, hidden: ReadonlySet<EdgeLayer>): MapEdge[] {
  return m.edges.filter((e) => !hidden.has(edgeLayer(e)) && !(hidden.has("internet") && touchesInternet(e)));
}

/** Counts per scope, before search, with the current tier and layer filters. */
export function scopeCounts(m: MapResponse, o: Omit<ViewOptions, "scope" | "search">): Record<Scope, number> {
  const edges = layerEdges(m, o.hiddenLayers);
  const nodes = m.nodes.filter((n) => !o.hiddenTiers.has(n.tier) && !(o.hiddenLayers.has("internet") && n.id === INTERNET_ID));
  const linked = new Set(edges.flatMap((e) => [e.from, e.to]));
  return {
    active: nodes.filter(inActiveScope).length,
    connected: nodes.filter((n) => linked.has(n.id)).length,
    all: nodes.length,
  };
}

/** Applies layers, tiers, scope and search (route isolation) to the map. */
export function viewOf(m: MapResponse, o: ViewOptions): View {
  let edges = layerEdges(m, o.hiddenLayers);
  let nodes = m.nodes.filter((n) => !o.hiddenTiers.has(n.tier) && !(o.hiddenLayers.has("internet") && n.id === INTERNET_ID));
  const linked = new Set(edges.flatMap((e) => [e.from, e.to]));
  if (o.scope === "active") nodes = nodes.filter(inActiveScope);
  else if (o.scope === "connected") nodes = nodes.filter((n) => linked.has(n.id));
  let ids = new Set(nodes.map((n) => n.id));
  edges = edges.filter((e) => ids.has(e.from) && ids.has(e.to));

  let noMatch = false;
  if (o.threatsOnly) {
    const hits = nodes.filter((n) => n.threat).map((n) => n.id);
    noMatch = hits.length === 0;
    const route = connectedRoute(hits, edges);
    nodes = nodes.filter((n) => route.has(n.id));
    ids = new Set(nodes.map((n) => n.id));
    edges = edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  }
  if (o.search.trim()) {
    const hits = nodes.filter((n) => matchesSearch(n, o.search)).map((n) => n.id);
    noMatch = hits.length === 0;
    const route = connectedRoute(hits, edges);
    nodes = nodes.filter((n) => route.has(n.id));
    ids = new Set(nodes.map((n) => n.id));
    edges = edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  }
  return { nodes, edges, noMatch };
}

/** The map nodes a stitched trace passes through, in order. */
export function tracePath(t: RequestTrace, nodes: MapNode[]): string[] {
  const ids = new Set(nodes.map((n) => n.id));
  const byName = new Map(nodes.map((n) => [n.name.toLowerCase(), n.id]));
  const path: string[] = [];
  const push = (id: string | undefined) => {
    if (id && ids.has(id) && path[path.length - 1] !== id) path.push(id);
  };
  const domain = nodes.find((n) => n.tier === "domain" && n.name.toLowerCase() === t.host.toLowerCase());
  if (domain) push(domain.id);
  for (const h of t.hops) {
    if (h.entity_id && ids.has(h.entity_id)) push(h.entity_id);
    else if (h.side !== "domain" && h.side !== "landing") push(byName.get(h.observer.toLowerCase()) ?? `observer:${h.observer.toLowerCase()}`);
  }
  return path;
}

export function tracesThroughNode(traces: RequestTrace[], nodes: MapNode[], id: string): RequestTrace[] {
  return traces.filter((t) => tracePath(t, nodes).includes(id));
}

export function tracesAcrossEdge(traces: RequestTrace[], nodes: MapNode[], e: Pick<MapEdge, "from" | "to">): RequestTrace[] {
  return traces.filter((t) => {
    const p = tracePath(t, nodes);
    const i = p.indexOf(e.from);
    // Internet ingress edges carry every request to the domain.
    if (e.from === INTERNET_ID) return p[0] === e.to;
    return i >= 0 && p.indexOf(e.to) > i;
  });
}

type Selection = { kind: "node" | "edge"; id: string } | null;

const LAYERS: { id: EdgeLayer; label: string }[] = [
  { id: "http", label: "HTTP" },
  { id: "flow", label: "Flows" },
  { id: "declared", label: "DNS / Routes" },
  { id: "internet", label: "Internet" },
];

const nodeTypes = { map: MapNodeCard, lane: LaneHeader, more: LaneMore };
const edgeTypes = { traffic: TrafficEdge };

function toggle<T>(set: ReadonlySet<T>, v: T): Set<T> {
  const n = new Set(set);
  if (n.has(v)) n.delete(v);
  else n.add(v);
  return n;
}

function Pill({ pressed, onClick, children, label }: { pressed: boolean; onClick: () => void; children: ReactNode; label?: string }) {
  return (
    <Button size="sm" variant={pressed ? "default" : "outline"} aria-pressed={pressed} aria-label={label} onClick={onClick}>
      {children}
    </Button>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-[rgb(var(--ch-border))] bg-[rgb(var(--ch-surface))] p-2">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm font-semibold tabular-nums">{value}</dd>
    </div>
  );
}

function MetricGrid({ m, range }: { m: { requests: number; errors_5xx: number; bytes: number; flows: number; packets: number }; range: RangeKey }) {
  const secs = rangeSeconds[range];
  return (
    <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4" aria-label="Metrics">
      <Stat label="Requests" value={num(m.requests)} />
      <Stat label="Req/s" value={rate(m.requests / secs)} />
      <Stat label="5xx" value={num(m.errors_5xx)} />
      <Stat label="Error rate" value={m.requests > 0 ? pct((100 * m.errors_5xx) / m.requests) : "–"} />
      <Stat label="Bytes" value={bytes(m.bytes)} />
      <Stat label="Throughput" value={bps(m.bytes / secs)} />
      <Stat label="Flows" value={num(m.flows)} />
      <Stat label="Packets" value={num(m.packets)} />
    </dl>
  );
}

function VpnBadge({ n }: { n: MapNode }) {
  if (!n.vpn) return null;
  const bad = n.vpn.compliance === "non_compliant";
  return (
    <Badge variant={bad ? "destructive" : "success"} title={vpnTitle(n.vpn)}>
      <span className="inline-flex items-center gap-1">
        {bad ? <ShieldAlert size={12} aria-hidden /> : <ShieldCheck size={12} aria-hidden />}
        {vpnLabel(n.vpn)}
      </span>
    </Badge>
  );
}

const joinLabel: Record<string, string> = { cf_ray: "CF-Ray", request_id: "X-Request-Id", heuristic: "heuristic", declared: "declared" };

function statusVariant(s?: number): "success" | "warning" | "destructive" | "secondary" {
  if (!s) return "secondary";
  if (s >= 500) return "destructive";
  if (s >= 400) return "warning";
  return "success";
}

/** Recent stitched traces, fetched when the drawer opens. */
function TraceSection({ range, pick, names }: { range: RangeKey; pick: (ts: RequestTrace[]) => RequestTrace[]; names: Map<string, string> }) {
  const state = useLoad(() => api.traces(range), [range]);
  return (
    <section className="flex flex-col gap-2" aria-label="Recent traces">
      <h3 className="text-sm font-medium">Recent traces</h3>
      <Async state={state}>
        {({ traces }) => {
          const ts = pick(traces).slice(0, 8);
          if (ts.length === 0) return <p className="text-sm text-muted-foreground">No stitched traces cross this in the selected range.</p>;
          return (
            <ul className="flex flex-col gap-2">
              {ts.map((t) => {
                const last = t.hops[t.hops.length - 1];
                return (
                  <li key={t.id} className="rounded-lg border border-[rgb(var(--ch-border))] p-2 text-sm" data-testid="map-trace">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium">
                        {t.host}
                        <span className="text-muted-foreground">{t.path}</span>
                      </span>
                      {last?.status ? <Badge variant={statusVariant(last.status)}>{last.status}</Badge> : null}
                    </div>
                    <ol className="mt-1 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
                      {t.hops.map((h, i) => (
                        <li key={i} className="inline-flex items-center gap-1">
                          {i > 0 && <span aria-hidden>→</span>}
                          <span>{h.entity_id ? (names.get(h.entity_id) ?? h.entity_id) : h.observer}</span>
                          {h.joined_by === "cf_ray" && (
                            <Badge variant="outline" data-testid="cf-ray-badge">
                              CF-Ray
                            </Badge>
                          )}
                          {h.joined_by && h.joined_by !== "cf_ray" && <span className="opacity-70">({joinLabel[h.joined_by] ?? h.joined_by})</span>}
                        </li>
                      ))}
                    </ol>
                    {t.hops[0] && <div className="mt-0.5 text-[11px] text-muted-foreground">{time(t.hops[0].time)}</div>}
                  </li>
                );
              })}
            </ul>
          );
        }}
      </Async>
    </section>
  );
}

function HopList({ title, hops, names, onJump }: { title: string; hops: { id: string; kind: string }[]; names: Map<string, string>; onJump: (id: string) => void }) {
  return (
    <section aria-label={title} className="flex flex-col gap-1">
      <h3 className="text-sm font-medium">{title}</h3>
      {hops.length === 0 ? (
        <p className="text-sm text-muted-foreground">None.</p>
      ) : (
        <ul className="flex flex-col gap-1">
          {hops.map((h) => (
            <li key={`${h.id}-${h.kind}`}>
              <button
                type="button"
                className="w-full rounded-md border border-[rgb(var(--ch-border))] px-2 py-1 text-left text-sm hover:bg-[rgb(var(--ch-surface-hover))] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))]"
                onClick={() => onJump(h.id)}
              >
                {names.get(h.id) ?? h.id} <span className="text-muted-foreground">· {h.kind.replace(/_/g, " ")}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** One entry per neighbour, listing every link kind to it. */
function neighbourHops(pairs: [string, string][]): { id: string; kind: string }[] {
  const kinds = new Map<string, string[]>();
  for (const [id, kind] of pairs) {
    const k = kinds.get(id) ?? [];
    if (!k.includes(kind)) k.push(kind);
    kinds.set(id, k);
  }
  return [...kinds].map(([id, k]) => ({ id, kind: k.join(", ") }));
}

function SecuritySection({ node }: { node: MapNode }) {
  const t = node.threat!;
  const ip = node.ips[0];
  const link = safeHttpUrl(t.url);
  const state = useLoad(async () => {
    const [d, e] = await Promise.all([api.security.decisions({ status: "active" }), api.security.enforcers()]);
    return { decisions: d.decisions, enforcers: e.enforcers };
  }, [node.id]).data;
  const decision = state && node.ips.map((i) => decisionFor(state.decisions, i)).find(Boolean);
  const canAct = !!state && state.enforcers.length > 0 && !!ip;
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string>();
  const run = async (fn: () => Promise<unknown>, msg: string) => {
    setBusy(true);
    try {
      await fn();
      setDone(msg);
      toast.success(msg);
    } catch (e) {
      toast.error(e instanceof ApiError || e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section aria-label="Security" className="flex flex-col gap-2 rounded-lg border border-[rgb(var(--ch-danger)/0.4)] p-3">
      <h3 className="flex items-center gap-1.5 text-sm font-medium">
        <ShieldX size={14} aria-hidden /> Security
      </h3>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="destructive">{t.action ?? t.status}</Badge>
        <Badge variant="outline">{t.status}</Badge>
        {t.source && <Badge variant="secondary">{t.source}</Badge>}
        {t.category && <Badge variant="outline">{t.category}</Badge>}
        {t.simulated && <Badge variant="info">simulated</Badge>}
        {t.expires_at && <span className="text-xs text-muted-foreground">{ttlLeft(t.expires_at)}</span>}
      </div>
      {link && (
        <a href={link} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-sm text-[rgb(var(--ch-primary))] underline-offset-2 hover:underline">
          Threat details <ExternalLink size={12} aria-hidden />
        </a>
      )}
      {done && <p className="text-xs text-muted-foreground">{done}</p>}
      {canAct && !done && (
        <div className="flex flex-wrap gap-2" role="group" aria-label="Security actions">
          {decision ? (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(() => api.security.revokeDecision(decision.id), `Revoked ${decision.target}`)}>
              Revoke
            </Button>
          ) : (
            <Button size="sm" disabled={busy} onClick={() => void run(() => api.security.createDecision({ target: ip!, action: "block", ttl_sec: 3600, reason: "Blocked from the traffic map" }), `Blocked ${ip}`)}>
              Block
            </Button>
          )}
          <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(() => api.security.addAllowlist(ip!, "Allowlisted from the traffic map"), `${ip} allowlisted`)}>
            Allowlist
          </Button>
        </div>
      )}
    </section>
  );
}

function NodeDetail({ map, node, range, onJump }: { map: MapResponse; node: MapNode; range: RangeKey; onJump: (id: string) => void }) {
  const names = new Map(map.nodes.map((n) => [n.id, n.name]));
  const up = neighbourHops(map.edges.filter((e) => e.to === node.id).map((e) => [e.from, e.kind]));
  const down = neighbourHops(map.edges.filter((e) => e.from === node.id).map((e) => [e.to, e.kind]));
  const hm = node.host_metrics;
  const netdata = safeHttpUrl(hm?.netdata_url);
  const labels = Object.entries(node.labels).sort(([a], [b]) => a.localeCompare(b));
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="outline">{node.tier}</Badge>
        <Badge variant="outline">{node.kind}</Badge>
        {node.source && <Badge variant="secondary">{node.source}</Badge>}
        <VpnBadge n={node} />
      </div>
      {node.threat && <SecuritySection node={node} />}
      <MetricGrid m={node.metrics} range={range} />
      {node.hostname && (
        <p className="text-sm text-muted-foreground" data-testid="node-ptr">
          Reverse DNS: <span className="text-foreground">{node.hostname}</span>
        </p>
      )}
      {node.ips.length > 0 && (
        <section aria-label="Bound IPs" className="flex flex-col gap-1">
          <h3 className="text-sm font-medium">Bound IPs</h3>
          <div className="flex flex-wrap gap-1">
            {node.ips.map((ip) => (
              <code key={ip} className="rounded bg-[rgb(var(--ch-elevated))] px-1.5 py-0.5 text-xs">
                {ip}
              </code>
            ))}
          </div>
        </section>
      )}
      {hm && (
        <section aria-label="Host" className="flex flex-col gap-2">
          <h3 className="text-sm font-medium">Host</h3>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            <Stat label="CPU" value={pct(hm.cpu_percent)} />
            <Stat label="Memory" value={hm.mem_total_bytes > 0 ? `${bytes(hm.mem_used_bytes)} / ${bytes(hm.mem_total_bytes)}` : "–"} />
            <Stat label="TCP established" value={num(hm.tcp_established)} />
          </dl>
          {netdata ? (
            <a href={netdata} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-sm text-[rgb(var(--ch-primary))] underline-offset-2 hover:underline">
              Open Netdata <ExternalLink size={12} aria-hidden />
            </a>
          ) : hm.netdata_detected ? (
            <p className="text-sm text-muted-foreground">Netdata detected (no browsable URL).</p>
          ) : null}
        </section>
      )}
      {node.vpn && (
        <section aria-label="VPN" className="flex flex-col gap-1 text-sm">
          <h3 className="font-medium">VPN gateway</h3>
          <p>
            {node.vpn.gateway} · compliance <strong>{node.vpn.compliance ?? "unknown"}</strong> · tunnel <strong>{node.vpn.tunnel_status ?? "unknown"}</strong>
          </p>
          {node.vpn.reason ? (
            <p data-testid="vpn-reason" className={node.vpn.compliance === "non_compliant" ? "font-medium text-destructive" : "text-muted-foreground"}>
              {node.vpn.reason}
            </p>
          ) : (
            node.vpn.compliance === "non_compliant" && (
              <p data-testid="vpn-reason" className="text-muted-foreground">
                This workload is enrolled in the VPN/egress gateway but is not meeting its compliance policy; the plugin gave no reason.
              </p>
            )
          )}
        </section>
      )}
      <div className="grid gap-3 sm:grid-cols-2">
        <HopList title="Upstream" hops={up} names={names} onJump={onJump} />
        <HopList title="Downstream" hops={down} names={names} onJump={onJump} />
      </div>
      {labels.length > 0 && (
        <section aria-label="Labels" className="flex flex-col gap-1">
          <h3 className="text-sm font-medium">Labels</h3>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
            {labels.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-muted-foreground">{k}</dt>
                <dd className="break-all font-mono">{v}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}
      <TraceSection range={range} names={names} pick={(ts) => tracesThroughNode(ts, map.nodes, node.id)} />
    </div>
  );
}

function EdgeDetail({ map, edge, range, onJump }: { map: MapResponse; edge: MapEdge; range: RangeKey; onJump: (id: string) => void }) {
  const names = new Map(map.nodes.map((n) => [n.id, n.name]));
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="outline">{edge.kind.replace(/_/g, " ")}</Badge>
        {edge.declared && <Badge variant="secondary">declared</Badge>}
        {edge.observed && <Badge variant="success">observed</Badge>}
        {edge.protocols?.map((p) => (
          <Badge key={p} variant="outline">
            {p}
          </Badge>
        ))}
        {edge.top_ports && edge.top_ports.length > 0 && <span className="text-muted-foreground">ports {edge.top_ports.join(", ")}</span>}
      </div>
      <MetricGrid m={edge} range={range} />
      <div className="grid gap-3 sm:grid-cols-2">
        <HopList title="Upstream" hops={[{ id: edge.from, kind: "source" }]} names={names} onJump={onJump} />
        <HopList title="Downstream" hops={[{ id: edge.to, kind: "target" }]} names={names} onJump={onJump} />
      </div>
      <TraceSection range={range} names={names} pick={(ts) => tracesAcrossEdge(ts, map.nodes, edge)} />
    </div>
  );
}

function Legend() {
  const line = (style: React.CSSProperties, label: string) => (
    <span className="inline-flex items-center gap-1.5">
      <svg width="28" height="8" aria-hidden>
        <line x1="1" y1="4" x2="27" y2="4" style={style} />
      </svg>
      {label}
    </span>
  );
  const dot = (cls: string, label: string) => (
    <span className="inline-flex items-center gap-1.5">
      <span className={`h-2 w-2 rounded-full ${cls}`} aria-hidden />
      {label}
    </span>
  );
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-label="Legend">
      {line({ stroke: "rgb(var(--ch-primary))", strokeWidth: 2.5 }, "HTTP requests")}
      {line({ stroke: "rgb(var(--ch-danger))", strokeWidth: 2.5 }, "HTTP with 5xx")}
      {line({ stroke: "rgb(var(--ch-accent-cyan))", strokeWidth: 2, strokeDasharray: "5 4" }, "Flows")}
      {line({ stroke: "rgb(var(--ch-border-strong))", strokeWidth: 1.5 }, "DNS / declared route")}
      {dot("bg-[rgb(var(--ch-success))]", "active")}
      {dot("bg-[rgb(var(--ch-danger))]", "5xx / non-compliant / threat")}
      {dot("bg-[rgb(var(--ch-fg-muted))] opacity-50", "idle")}
    </div>
  );
}

interface CanvasProps {
  view: View;
  selection: Selection;
  onSelect: (s: Selection) => void;
  fitKey: string;
  search: string;
  /** Pan-first by default: nodes only move when the operator turns Arrange on. */
  arrange: boolean;
}

function Canvas({ view: full, selection, onSelect, fitKey, search, arrange }: CanvasProps) {
  const [hover, setHover] = useState<Selection>(null);
  // Touch taps emit emulated mouseenter events that never get a mouseleave, which
  // would leave a route stuck dimmed on iOS Safari. Hover only follows a real mouse.
  const touching = useRef(false);
  const hoverTo = (s: Selection) => {
    if (!touching.current) setHover(s);
  };
  const flow = useReactFlow();
  const [expanded, setExpanded] = useState<ReadonlySet<MapTier>>(new Set());
  const toggleLane = (t: MapTier) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (!next.delete(t)) next.add(t);
      return next;
    });
  // Per-lane cap: selected, selected-route, search-hit and threat nodes are never hidden.
  const lanesView = useMemo(() => {
    const pinned = new Set<string>();
    if (selection?.kind === "node") {
      for (const id of connectedRoute([selection.id], full.edges)) pinned.add(id);
    } else if (selection?.kind === "edge") {
      const e = full.edges.find((x) => x.id === selection.id);
      if (e) for (const id of edgeRoute(e, full.edges)) pinned.add(id);
    }
    if (search.trim()) for (const n of full.nodes) if (matchesSearch(n, search)) pinned.add(n.id);
    return capLanes(full.nodes, { expanded, pinned });
  }, [full, selection, search, expanded]);
  const view = useMemo<View>(() => {
    const ids = new Set(lanesView.nodes.map((n) => n.id));
    return { ...full, nodes: lanesView.nodes, edges: full.edges.filter((e) => ids.has(e.from) && ids.has(e.to)) };
  }, [full, lanesView]);
  const layout = useMemo(() => layoutMap(view.nodes, view.edges, lanesView), [view, lanesView]);
  const focus = hover ?? selection;
  const route = useMemo(() => {
    if (!focus) return null;
    if (focus.kind === "node") return connectedRoute([focus.id], view.edges);
    const e = view.edges.find((x) => x.id === focus.id);
    return e ? edgeRoute(e, view.edges) : null;
  }, [focus, view.edges]);

  const [positions, setPositions] = useState(layout.positions);
  useEffect(() => setPositions(layout.positions), [layout]);

  const nodes = useMemo<Node[]>(() => {
    const lanes: LaneFlowNode[] = layout.lanes.map((l) => ({
      id: `lane:${l.tier}`,
      type: "lane",
      position: { x: l.x, y: 0 },
      data: { label: l.label, count: l.count, width: l.width, hidden: l.hidden, collapsible: l.collapsible, expanded: l.expanded, onToggle: () => toggleLane(l.tier) },
      draggable: false,
      selectable: false,
      focusable: false,
      width: l.width,
      height: 28,
    }));
    const mores: MoreFlowNode[] = layout.lanes
      .filter((l) => l.hidden > 0)
      .map((l) => ({
        id: `more:${l.tier}`,
        type: "more",
        position: { x: l.x, y: l.moreY },
        data: { label: l.label, hidden: l.hidden, onToggle: () => toggleLane(l.tier) },
        draggable: false,
        selectable: false,
        width: NODE_WIDTH,
        height: MORE_HEIGHT,
      }));
    const cards: MapFlowNode[] = view.nodes.map((n) => {
      const p = positions.get(n.id) ?? layout.positions.get(n.id) ?? { x: 0, y: HEADER_HEIGHT };
      return {
        id: n.id,
        type: "map",
        position: { x: p.x, y: p.y },
        data: { node: n, dimmed: route !== null && !route.has(n.id), highlighted: route?.has(n.id) ?? false },
        selected: selection?.kind === "node" && selection.id === n.id,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        // Fixed handle geometry lets edges draw before (or without) DOM measurement.
        handles: [
          { type: "target", position: Position.Left, x: -4, y: NODE_HEIGHT / 2 - 4, width: 8, height: 8, id: null },
          { type: "source", position: Position.Right, x: NODE_WIDTH - 4, y: NODE_HEIGHT / 2 - 4, width: 8, height: 8, id: null },
        ],
        ariaLabel: `${n.name}, ${n.kind}, ${nodeStatus(n)}`,
      };
    });
    return [...lanes, ...mores, ...cards];
  }, [layout, positions, view.nodes, route, selection]);

  const edges = useMemo<TrafficFlowEdge[]>(
    () =>
      view.edges.map((e) => {
        const on = route !== null && route.has(e.from) && route.has(e.to);
        return {
          id: e.id,
          source: e.from,
          target: e.to,
          type: "traffic",
          selected: selection?.kind === "edge" && selection.id === e.id,
          markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: "rgb(var(--ch-border-strong))" },
          data: { edge: e, dimmed: route !== null && !on, highlighted: on && focus?.kind === "edge" && focus.id === e.id, hovered: hover?.kind === "edge" && hover.id === e.id },
          ariaLabel: `${e.kind} from ${e.from} to ${e.to}`,
        };
      }),
    [view.edges, route, selection, hover, focus],
  );

  useEffect(() => {
    const id = requestAnimationFrame(() => void flow.fitView({ padding: 0.12, duration: 250, minZoom: 0.4 }));
    return () => cancelAnimationFrame(id);
  }, [fitKey, flow, expanded]);

  return (
    <div
      className="wayline-map relative h-[62dvh] min-h-[380px] w-full overflow-hidden rounded-xl border border-[rgb(var(--ch-border))] bg-[rgb(var(--ch-bg))] md:h-[calc(100dvh-14rem)] md:min-h-[520px]"
      data-testid="map-canvas"
      data-arrange={arrange}
      onPointerDownCapture={(e) => {
        touching.current = e.pointerType !== "mouse";
        if (touching.current) setHover(null);
      }}
    >
      <ReactFlow
        nodes={nodes}
        edges={edges as Edge[]}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={{ padding: 0.12, minZoom: 0.4 }}
        minZoom={0.15}
        maxZoom={2}
        nodesConnectable={false}
        nodesDraggable={arrange}
        panOnDrag
        zoomOnPinch
        zoomOnScroll
        zoomOnDoubleClick
        preventScrolling
        elementsSelectable
        onlyRenderVisibleElements={false}
        proOptions={{ hideAttribution: false }}
        onNodesChange={(changes) => {
          setPositions((prev) => {
            let next = prev;
            for (const c of changes) {
              if (c.type === "position" && c.position && !c.id.startsWith("lane:") && !c.id.startsWith("more:")) {
                if (next === prev) next = new Map(prev);
                next.set(c.id, { id: c.id, x: c.position.x, y: c.position.y });
              }
            }
            return next;
          });
        }}
        onNodeClick={(_, n) => {
          if (n.id.startsWith("lane:") || n.id.startsWith("more:")) return;
          if (touching.current) setHover(null);
          onSelect({ kind: "node", id: n.id });
        }}
        onEdgeClick={(_, e) => {
          if (touching.current) setHover(null);
          onSelect({ kind: "edge", id: e.id });
        }}
        onNodeMouseEnter={(_, n) => !n.id.startsWith("lane:") && !n.id.startsWith("more:") && hoverTo({ kind: "node", id: n.id })}
        onNodeMouseLeave={() => setHover(null)}
        onEdgeMouseEnter={(_, e) => hoverTo({ kind: "edge", id: e.id })}
        onEdgeMouseLeave={() => setHover(null)}
        onPaneClick={() => {
          setHover(null);
          onSelect(null);
        }}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} />
        <Controls showInteractive={false} position="bottom-left" />
        <MiniMap
          className="hidden md:block"
          pannable
          zoomable
          position="bottom-right"
          nodeColor={(n) => {
            const d = n.data as { node?: MapNode };
            if (!d.node) return "transparent";
            const s = nodeStatus(d.node);
            return s === "error" ? "rgb(var(--ch-danger))" : s === "active" ? "rgb(var(--ch-primary))" : "rgb(var(--ch-border-strong))";
          }}
          nodeStrokeWidth={0}
          maskColor="rgb(var(--ch-bg) / 0.6)"
        />
      </ReactFlow>
    </div>
  );
}

function FitButton({ onFit }: { onFit: () => void }) {
  return (
    <Button size="sm" variant="outline" onClick={onFit} aria-label="Fit view">
      <Maximize2 size={14} aria-hidden />
      <span className="ml-1">Fit view</span>
    </Button>
  );
}

function ArrangeButton({ on, onToggle }: { on: boolean; onToggle: () => void }) {
  return (
    <Button size="sm" variant={on ? "default" : "outline"} aria-pressed={on} onClick={onToggle} title="Drag nodes to reposition them. Off: dragging pans the map.">
      <Move size={14} aria-hidden />
      <span className="ml-1">Arrange</span>
    </Button>
  );
}

function MapView({ map, range }: { map: MapResponse; range: RangeKey }) {
  const [scope, setScope] = useState<Scope>(map.summary.active_nodes > 0 ? "active" : "all");
  const [search, setSearch] = useState("");
  const [hiddenLayers, setHiddenLayers] = useState<ReadonlySet<EdgeLayer>>(new Set());
  const [hiddenTiers, setHiddenTiers] = useState<ReadonlySet<MapTier>>(new Set());
  const [selection, setSelection] = useState<Selection>(null);
  const [fitNonce, setFitNonce] = useState(0);
  const [arrange, setArrange] = useState(false);
  const [threatsOnly, setThreatsOnly] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const threatCount = map.nodes.filter((n) => n.threat).length;
  const activeFilters = hiddenLayers.size + hiddenTiers.size + (threatsOnly ? 1 : 0);
  const flow = useReactFlow();

  const view = useMemo(() => viewOf(map, { scope, search, hiddenLayers, hiddenTiers, threatsOnly }), [map, scope, search, hiddenLayers, hiddenTiers, threatsOnly]);
  const counts = useMemo(() => scopeCounts(map, { hiddenLayers, hiddenTiers }), [map, hiddenLayers, hiddenTiers]);
  const fitKey = `${scope}|${search}|${[...hiddenLayers].join()}|${[...hiddenTiers].join()}|${threatsOnly}|${fitNonce}`;

  const jump = (id: string) => {
    if (!view.nodes.some((n) => n.id === id)) {
      // Bring the target into view: widen to the whole estate and clear the search.
      setScope("all");
      setSearch("");
    }
    setSelection({ kind: "node", id });
    requestAnimationFrame(() => void flow.fitView({ nodes: [{ id }], padding: 0.6, duration: 300, maxZoom: 1.2 }));
  };

  const selectedNode = selection?.kind === "node" ? map.nodes.find((n) => n.id === selection.id) : undefined;
  const selectedEdge = selection?.kind === "edge" ? map.edges.find((e) => e.id === selection.id) : undefined;
  const name = (id: string) => map.nodes.find((n) => n.id === id)?.name ?? id;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label="Map controls">
        <div className="relative w-full max-w-sm">
          <Search size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input
            aria-label="Search map"
            placeholder="Filter by domain, host, IP, or container…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-8"
          />
        </div>
        <div className="inline-flex overflow-hidden rounded-md border border-[rgb(var(--ch-border))]" role="radiogroup" aria-label="Scope">
          {(["active", "connected", "all"] as const).map((s) => (
            <button
              key={s}
              type="button"
              role="radio"
              aria-checked={scope === s}
              onClick={() => setScope(s)}
              className={`px-3 py-1 text-sm capitalize transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))] ${
                scope === s ? "bg-[rgb(var(--ch-primary))] text-[rgb(var(--ch-primary-fg))]" : "bg-[rgb(var(--ch-surface))] text-[rgb(var(--ch-fg-muted))] hover:bg-[rgb(var(--ch-surface-hover))]"
              }`}
            >
              {s} <span className="tabular-nums opacity-80">{counts[s]}</span>
            </button>
          ))}
        </div>
        <div className="ml-auto flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            className="md:hidden"
            aria-expanded={filtersOpen}
            aria-controls="map-filters"
            onClick={() => setFiltersOpen((o) => !o)}
          >
            <SlidersHorizontal size={14} aria-hidden />
            <span className="ml-1">Filters</span>
            {activeFilters > 0 && (
              <span className="ml-1 rounded-full bg-[rgb(var(--ch-primary))] px-1.5 text-xs text-[rgb(var(--ch-primary-fg))]" data-testid="filter-count">
                {activeFilters}
              </span>
            )}
          </Button>
          <ArrangeButton on={arrange} onToggle={() => setArrange((a) => !a)} />
          <FitButton onFit={() => setFitNonce((n) => n + 1)} />
        </div>
      </div>
      <div id="map-filters" data-open={filtersOpen} className={`${filtersOpen ? "flex" : "hidden"} flex-wrap items-center gap-2 md:flex`}>
        <div className="flex flex-wrap gap-1" role="group" aria-label="Edge layers">
          {LAYERS.map((l) => (
            <Pill key={l.id} pressed={!hiddenLayers.has(l.id)} onClick={() => setHiddenLayers(toggle(hiddenLayers, l.id))}>
              {l.label}
            </Pill>
          ))}
        </div>
        <span className="h-5 w-px bg-[rgb(var(--ch-border))]" aria-hidden />
        <Pill pressed={threatsOnly} onClick={() => setThreatsOnly((v) => !v)} label="Threats only">
          Threats{threatCount > 0 && <span className="ml-1 tabular-nums opacity-80">{threatCount}</span>}
        </Pill>
        <span className="h-5 w-px bg-[rgb(var(--ch-border))]" aria-hidden />
        <div className="flex flex-wrap gap-1" role="group" aria-label="Tiers">
          {TIERS.map((t) => (
            <Pill key={t.id} pressed={!hiddenTiers.has(t.id)} onClick={() => setHiddenTiers(toggle(hiddenTiers, t.id))}>
              {t.label}
            </Pill>
          ))}
        </div>
      </div>
      {view.nodes.length === 0 ? (
        <EmptyState
          title={map.nodes.length === 0 ? "No topology yet" : "Nothing to draw"}
          description={
            map.nodes.length === 0
              ? "Enable a connector or deploy wayline-agent to populate the traffic map."
              : view.noMatch && threatsOnly && !search.trim()
                ? "No nodes carry a threat verdict in this scope."
                : view.noMatch
                  ? `Nothing matches “${search}”.`
                : "No nodes match the current scope and filters."
          }
        />
      ) : (
        <Canvas view={view} selection={selection} onSelect={setSelection} fitKey={fitKey} search={search} arrange={arrange} />
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Legend />
        <span className="text-xs text-muted-foreground" data-testid="map-summary">
          {num(map.summary.active_nodes)} active of {num(map.summary.total_nodes)} nodes · {num(map.summary.total_edges)} edges
          {map.summary.external_flows > 0 && ` · ${num(map.summary.external_flows)} internet flows (${bytes(map.summary.external_bytes)})`}
        </span>
      </div>
      <Drawer
        open={selection !== null}
        onClose={() => setSelection(null)}
        size="lg"
        title={selectedNode ? selectedNode.name : selectedEdge ? `${name(selectedEdge.from)} → ${name(selectedEdge.to)}` : "Traffic map"}
        description={selectedEdge ? "Link between two hops" : selectedNode ? `${selectedNode.kind} in ${selectedNode.tier} tier` : undefined}
      >
        {selectedNode && <NodeDetail map={map} node={selectedNode} range={range} onJump={jump} />}
        {selectedEdge && <EdgeDetail map={map} edge={selectedEdge} range={range} onJump={jump} />}
      </Drawer>
    </div>
  );
}

export function TrafficMap() {
  const [range, setRange] = useState<RangeKey>("24h");
  const state = useLoad(() => api.map(range), [range], 30_000);
  return (
    <PageContainer className="flex flex-col gap-4">
      <PageHeader
        title="Traffic Map"
        description="Internet to Cloudflare domains, edge proxies and tunnels, hosts and LAN workloads, with live request and flow load"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <Async state={state}>
        {(map) => (
          <ReactFlowProvider>
            <MapView map={map} range={range} />
          </ReactFlowProvider>
        )}
      </Async>
    </PageContainer>
  );
}
