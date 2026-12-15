import { Badge, Button, Drawer, EmptyState, Input, PageHeader } from "@braedonsaunders/appkit-ui";
import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import { useMemo, useState } from "react";
import { api, isDedup } from "../api";
import { Async } from "../components/Async";
import { RangeSelect } from "../components/RangeSelect";
import { bps, bytes, num, pct, rate, rangeSeconds, time } from "../format";
import { useLoad } from "../hooks";
import type {
  DedupFlow,
  DomainSummary,
  EntitiesResponse,
  Entity,
  RangeKey,
  RequestTrace,
} from "../types";

/** Left-to-right tiers of the estate's request and flow graph. */
export const TIERS = [
  { id: 0, label: "Domains (Cloudflare)" },
  { id: 1, label: "Tunnels / Edge proxies" },
  { id: 2, label: "Hosts / Tailscale" },
  { id: 3, label: "LAN devices / Upstreams" },
] as const;

/** Which column an entity belongs in. */
export function tierOf(e: Entity): number {
  switch (e.kind) {
    case "domain":
      return 0;
    case "tunnel":
    case "proxy":
    case "load_balancer":
    case "gateway":
      return 1;
    case "device":
    case "service":
      return 3;
    default:
      // Hosts on the edge or the overlay face the internet; the rest are upstreams.
      return e.zone_id === "edge" || e.zone_id === "overlay" || e.source === "tailscale" ? 2 : 3;
  }
}

export interface Metrics {
  requests: number;
  errors5xx: number;
  bytes: number;
  /** requests is exact (domain summary) rather than a count of sampled traces. */
  exact: boolean;
}

export interface MapNode {
  id: string;
  entity: Entity;
  tier: number;
  metrics: Metrics;
}

export interface MapEdge {
  id: string;
  from: string;
  to: string;
  kind: string;
  /** Declared in topology (true) or only seen as a flow (false). */
  declared: boolean;
  metrics: Metrics;
  flows: number;
}

export interface Graph {
  nodes: MapNode[];
  edges: MapEdge[];
  /** Flows with an endpoint outside the known entities (internet, unknown). */
  externalFlows: number;
}

const hopIndex = (t: RequestTrace, id: string) => t.hops.findIndex((h) => h.entity_id === id);
const is5xx = (s?: number) => (s ?? 0) >= 500;

/** Traces that pass through an entity. */
export function tracesThrough(traces: RequestTrace[], id: string): RequestTrace[] {
  return traces.filter((t) => hopIndex(t, id) >= 0);
}

/** Traces that reach `to` after `from`; a skipped hop (a tunnel) does not break the match. */
export function tracesBetween(traces: RequestTrace[], from: string, to: string): RequestTrace[] {
  return traces.filter((t) => {
    const a = hopIndex(t, from);
    const b = hopIndex(t, to);
    return a >= 0 && b > a;
  });
}

function traceMetrics(ts: RequestTrace[], id: string): Pick<Metrics, "requests" | "errors5xx"> {
  return {
    requests: ts.length,
    errors5xx: ts.filter((t) => is5xx(t.hops[hopIndex(t, id)]?.status)).length,
  };
}

/** Joins topology, per-domain counters, stitched traces and merged flows into one graph. */
export function buildGraph(
  topo: EntitiesResponse,
  domains: DomainSummary[],
  traces: RequestTrace[],
  flows: DedupFlow[],
): Graph {
  const byIp = new Map<string, Entity>();
  for (const e of topo.entities) if (e.labels?.ip) byIp.set(e.labels.ip, e);
  const domainByHost = new Map(domains.map((d) => [d.host, d]));
  const tierById = new Map(topo.entities.map((e) => [e.id, tierOf(e)]));

  const flowBytes = new Map<string, number>(); // entity id -> bytes
  const pairs = new Map<string, { from: string; to: string; bytes: number; flows: number }>();
  let externalFlows = 0;
  for (const f of flows) {
    const a = byIp.get(f.src_ip);
    const b = byIp.get(f.dst_ip);
    if (!a || !b) {
      externalFlows++;
      if (a) flowBytes.set(a.id, (flowBytes.get(a.id) ?? 0) + f.bytes);
      if (b) flowBytes.set(b.id, (flowBytes.get(b.id) ?? 0) + f.bytes);
      continue;
    }
    for (const e of [a, b]) flowBytes.set(e.id, (flowBytes.get(e.id) ?? 0) + f.bytes);
    // Orient left to right; a flow inside one tier has no place in a layered map.
    const [from, to] = (tierById.get(a.id) ?? 0) <= (tierById.get(b.id) ?? 0) ? [a, b] : [b, a];
    if (tierById.get(from.id) === tierById.get(to.id)) continue;
    const k = `${from.id}>${to.id}`;
    const p = pairs.get(k) ?? { from: from.id, to: to.id, bytes: 0, flows: 0 };
    p.bytes += f.bytes;
    p.flows += 1;
    pairs.set(k, p);
  }

  const nodes: MapNode[] = topo.entities.map((entity) => {
    const d = entity.kind === "domain" ? domainByHost.get(entity.name) : undefined;
    const ts = traceMetrics(tracesThrough(traces, entity.id), entity.id);
    return {
      id: entity.id,
      entity,
      tier: tierOf(entity),
      metrics: d
        ? { requests: d.requests, errors5xx: d.status_5xx, bytes: d.bytes, exact: true }
        : { ...ts, bytes: flowBytes.get(entity.id) ?? 0, exact: false },
    };
  });

  const known = new Set(nodes.map((n) => n.id));
  const edges: MapEdge[] = [];
  const seen = new Set<string>();
  for (const e of topo.edges) {
    if (!known.has(e.from_entity_id) || !known.has(e.to_entity_id)) continue;
    const k = `${e.from_entity_id}>${e.to_entity_id}`;
    seen.add(k);
    const ts = tracesBetween(traces, e.from_entity_id, e.to_entity_id);
    const p = pairs.get(k);
    edges.push({
      id: e.id,
      from: e.from_entity_id,
      to: e.to_entity_id,
      kind: e.kind ?? "route",
      declared: true,
      flows: p?.flows ?? 0,
      metrics: { ...traceMetrics(ts, e.to_entity_id), bytes: p?.bytes ?? 0, exact: false },
    });
  }
  for (const [k, p] of pairs) {
    if (seen.has(k)) continue;
    const ts = tracesBetween(traces, p.from, p.to);
    edges.push({
      id: `flow:${k}`,
      from: p.from,
      to: p.to,
      kind: "flow",
      declared: false,
      flows: p.flows,
      metrics: { ...traceMetrics(ts, p.to), bytes: p.bytes, exact: false },
    });
  }
  return { nodes, edges, externalFlows };
}

/** Nodes upstream and downstream of every match: the whole route of a name. */
export function routeOf(g: Graph, text: string): Set<string> | null {
  const q = text.trim().toLowerCase();
  if (!q) return null;
  const hit = g.nodes.filter((n) => n.entity.name.toLowerCase().includes(q) || n.id.toLowerCase().includes(q));
  const keep = new Set(hit.map((n) => n.id));
  for (const dir of ["down", "up"] as const) {
    const todo = hit.map((n) => n.id);
    const walked = new Set(todo);
    while (todo.length) {
      const cur = todo.pop()!;
      for (const e of g.edges) {
        const next = dir === "down" ? (e.from === cur ? e.to : null) : e.to === cur ? e.from : null;
        if (next && !walked.has(next)) {
          walked.add(next);
          keep.add(next);
          todo.push(next);
        }
      }
    }
  }
  return keep;
}

// ---- layout ---------------------------------------------------------------

const COL_W = 250;
const NODE_W = 190;
const NODE_H = 44;
const ROW_H = 64;
const TOP = 48;
const PAD = 20;

interface Placed extends MapNode {
  x: number;
  y: number;
}

function layout(nodes: MapNode[]): { placed: Map<string, Placed>; width: number; height: number } {
  const placed = new Map<string, Placed>();
  let rows = 1;
  for (const t of TIERS) {
    const col = nodes.filter((n) => n.tier === t.id).sort((a, b) => a.entity.name.localeCompare(b.entity.name));
    rows = Math.max(rows, col.length);
    col.forEach((n, i) => placed.set(n.id, { ...n, x: PAD + t.id * COL_W, y: TOP + i * ROW_H }));
  }
  return { placed, width: PAD * 2 + (TIERS.length - 1) * COL_W + NODE_W, height: TOP + rows * ROW_H + PAD };
}

const MIN_ZOOM = 0.5;
const MAX_ZOOM = 2;
const clampZoom = (z: number) => Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(z * 100) / 100));

type Selection = { kind: "node"; id: string } | { kind: "edge"; id: string } | null;

function edgeTone(m: Metrics): string {
  if (m.errors5xx > 0) return "stroke-destructive";
  return m.requests > 0 || m.bytes > 0 ? "stroke-primary" : "stroke-muted-foreground";
}

function MapCanvas({
  graph,
  zoom,
  selection,
  onSelect,
}: {
  graph: Graph;
  zoom: number;
  selection: Selection;
  onSelect: (s: Selection) => void;
}) {
  const { placed, width, height } = useMemo(() => layout(graph.nodes), [graph.nodes]);
  const maxLoad = Math.max(1, ...graph.edges.map((e) => e.metrics.requests + e.flows));
  const name = (id: string) => placed.get(id)?.entity.name ?? id;
  return (
    <div className="overflow-auto rounded-lg border bg-card">
      <svg
        role="group"
        aria-label="Traffic map"
        width={width * zoom}
        height={height * zoom}
        viewBox={`0 0 ${width} ${height}`}
        className="block text-foreground"
        data-testid="map-svg"
        data-zoom={zoom}
      >
        {TIERS.map((t) => (
          <text key={t.id} x={PAD + t.id * COL_W} y={24} className="fill-muted-foreground text-[11px] font-medium uppercase tracking-wide">
            {t.label}
          </text>
        ))}
        {graph.edges.map((e) => {
          const a = placed.get(e.from);
          const b = placed.get(e.to);
          if (!a || !b) return null;
          const x1 = a.x + NODE_W;
          const y1 = a.y + NODE_H / 2;
          const x2 = b.x;
          const y2 = b.y + NODE_H / 2;
          const mid = (x1 + x2) / 2;
          const d = `M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`;
          const load = e.metrics.requests + e.flows;
          const active = selection?.kind === "edge" && selection.id === e.id;
          return (
            <g
              key={e.id}
              role="button"
              tabIndex={0}
              aria-label={`Edge ${name(e.from)} to ${name(e.to)}`}
              aria-pressed={active}
              data-testid="map-edge"
              className="cursor-pointer outline-none focus-visible:[&>path:last-of-type]:stroke-ring"
              onClick={() => onSelect({ kind: "edge", id: e.id })}
              onKeyDown={(ev) => {
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  onSelect({ kind: "edge", id: e.id });
                }
              }}
            >
              <path d={d} fill="none" stroke="transparent" strokeWidth={14} />
              <path
                d={d}
                fill="none"
                className={edgeTone(e.metrics)}
                strokeWidth={active ? 4 : 1.5 + (2.5 * load) / maxLoad}
                strokeDasharray={e.declared ? undefined : "5 4"}
                strokeLinecap="round"
                opacity={active ? 1 : 0.75}
              />
            </g>
          );
        })}
        {[...placed.values()].map((n) => {
          const active = selection?.kind === "node" && selection.id === n.id;
          const bad = n.metrics.errors5xx > 0;
          return (
            <g
              key={n.id}
              role="button"
              tabIndex={0}
              aria-label={`${n.entity.kind} ${n.entity.name}`}
              aria-pressed={active}
              data-testid="map-node"
              data-node-id={n.id}
              transform={`translate(${n.x},${n.y})`}
              className="cursor-pointer outline-none focus-visible:[&>rect]:stroke-ring"
              onClick={() => onSelect({ kind: "node", id: n.id })}
              onKeyDown={(ev) => {
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  onSelect({ kind: "node", id: n.id });
                }
              }}
            >
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={8}
                className={`fill-background ${active ? "stroke-primary" : bad ? "stroke-destructive" : "stroke-border"}`}
                strokeWidth={active ? 2.5 : 1.5}
              />
              <text x={12} y={19} className="fill-foreground text-[13px] font-medium">
                {n.entity.name.length > 24 ? `${n.entity.name.slice(0, 23)}…` : n.entity.name}
              </text>
              <text x={12} y={34} className="fill-muted-foreground text-[11px]">
                {n.entity.kind}
                {n.metrics.requests > 0 ? ` · ${num(n.metrics.requests)} req` : ""}
                {bad ? ` · ${num(n.metrics.errors5xx)} 5xx` : ""}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border p-3">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-lg font-semibold">{value}</dd>
    </div>
  );
}

function MetricGrid({ m, range, flows }: { m: Metrics; range: RangeKey; flows?: number }) {
  const secs = rangeSeconds[range];
  const label = m.exact ? "Requests" : "Traced requests";
  return (
    <dl className="grid grid-cols-2 gap-2" aria-label="Metrics">
      <Stat label={label} value={num(m.requests)} />
      <Stat label="Requests / s" value={rate(m.requests / secs)} />
      <Stat label="5xx" value={num(m.errors5xx)} />
      <Stat label="Error rate" value={m.requests > 0 ? pct((100 * m.errors5xx) / m.requests) : "–"} />
      <Stat label="Bytes" value={bytes(m.bytes)} />
      <Stat label="Throughput" value={bps(m.bytes / secs)} />
      {flows !== undefined && <Stat label="Flows" value={num(flows)} />}
    </dl>
  );
}

function statusVariant(s?: number): "success" | "warning" | "destructive" | "secondary" {
  if (!s) return "secondary";
  if (s >= 500) return "destructive";
  if (s >= 400) return "warning";
  return "success";
}

function TraceList({ traces, names }: { traces: RequestTrace[]; names: Map<string, string> }) {
  if (traces.length === 0) {
    return <p className="text-sm text-muted-foreground">No stitched traces cross this in the selected range.</p>;
  }
  return (
    <ul className="flex flex-col gap-2" aria-label="Recent traces">
      {traces.slice(0, 8).map((t) => {
        const last = t.hops[t.hops.length - 1];
        return (
          <li key={t.id} className="rounded-lg border p-2 text-sm" data-testid="map-trace">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium">
                {t.host}
                <span className="text-muted-foreground">{t.path}</span>
              </span>
              {last?.status ? <Badge variant={statusVariant(last.status)}>{last.status}</Badge> : null}
            </div>
            <div className="mt-1 text-xs text-muted-foreground">
              {t.hops.map((h) => (h.entity_id ? (names.get(h.entity_id) ?? h.entity_id) : h.observer)).join(" → ")}
              {t.hops[0] ? ` · ${time(t.hops[0].time)}` : ""}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function Detail({
  graph,
  traces,
  selection,
  range,
  onSelect,
}: {
  graph: Graph;
  traces: RequestTrace[];
  selection: Exclude<Selection, null>;
  range: RangeKey;
  onSelect: (s: Selection) => void;
}) {
  const names = new Map(graph.nodes.map((n) => [n.id, n.entity.name]));
  if (selection.kind === "node") {
    const node = graph.nodes.find((n) => n.id === selection.id);
    if (!node) return null;
    const ins = graph.edges.filter((e) => e.to === node.id);
    const outs = graph.edges.filter((e) => e.from === node.id);
    const hop = (e: (typeof ins)[number], otherId: string) => (
      <li key={e.id}>
        <button
          type="button"
          className="w-full rounded-md border px-2 py-1 text-left text-sm hover:bg-muted"
          onClick={() => onSelect({ kind: "node", id: otherId })}
        >
          {names.get(otherId) ?? otherId} <span className="text-muted-foreground">· {e.kind}</span>
        </button>
      </li>
    );
    return (
      <div className="flex flex-col gap-4">
        <MetricGrid m={node.metrics} range={range} />
        <section aria-label="Connected hops" className="flex flex-col gap-2">
          <h3 className="text-sm font-medium">Connected hops</h3>
          {ins.length + outs.length === 0 ? (
            <p className="text-sm text-muted-foreground">No declared or observed connections.</p>
          ) : (
            <ul className="flex flex-col gap-1">
              {ins.map((e) => hop(e, e.from))}
              {outs.map((e) => hop(e, e.to))}
            </ul>
          )}
        </section>
        <section className="flex flex-col gap-2">
          <h3 className="text-sm font-medium">Recent traces</h3>
          <TraceList traces={tracesThrough(traces, node.id)} names={names} />
        </section>
      </div>
    );
  }
  const edge = graph.edges.find((e) => e.id === selection.id);
  if (!edge) return null;
  return (
    <div className="flex flex-col gap-4">
      <MetricGrid m={edge.metrics} range={range} flows={edge.flows} />
      <section aria-label="Connected hops" className="flex flex-wrap items-center gap-2 text-sm">
        <Button size="sm" variant="outline" onClick={() => onSelect({ kind: "node", id: edge.from })}>
          {names.get(edge.from)}
        </Button>
        →
        <Button size="sm" variant="outline" onClick={() => onSelect({ kind: "node", id: edge.to })}>
          {names.get(edge.to)}
        </Button>
        <Badge variant="outline">{edge.declared ? edge.kind : "observed flow"}</Badge>
      </section>
      <section className="flex flex-col gap-2">
        <h3 className="text-sm font-medium">Recent traces</h3>
        <TraceList traces={tracesBetween(traces, edge.from, edge.to)} names={names} />
      </section>
    </div>
  );
}

function Pill({ pressed, onClick, children }: { pressed: boolean; onClick: () => void; children: string }) {
  return (
    <Button size="sm" variant={pressed ? "default" : "outline"} aria-pressed={pressed} onClick={onClick}>
      {children}
    </Button>
  );
}

function toggle<T>(set: Set<T>, v: T): Set<T> {
  const n = new Set(set);
  if (n.has(v)) n.delete(v);
  else n.add(v);
  return n;
}

export function TrafficMap() {
  const [range, setRange] = useState<RangeKey>("24h");
  const [filter, setFilter] = useState("");
  const [hiddenTiers, setHiddenTiers] = useState<Set<number>>(new Set());
  const [zones, setZones] = useState<Set<string>>(new Set());
  const [zoom, setZoom] = useState(1);
  const [selection, setSelection] = useState<Selection>(null);

  const state = useLoad(
    async () => {
      const [topo, domains, traces, flows] = await Promise.all([
        api.entities(),
        api.domains(range),
        api.traces(range),
        api.flows(range, { dedup: true }),
      ]);
      const merged = isDedup(flows.flows) ? flows.flows : [];
      return { graph: buildGraph(topo, domains.domains, traces.traces, merged), traces: traces.traces };
    },
    [range],
    15_000,
  );

  return (
    <div className="flex flex-col gap-4 p-6">
      <PageHeader
        title="Traffic Map"
        description="Domains to tunnels and proxies, hosts and LAN upstreams, with live request and flow load"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <Async state={state}>
        {({ graph, traces }) => {
          const allZones = [...new Set(graph.nodes.map((n) => n.entity.zone_id).filter((z): z is string => !!z))].sort();
          const route = routeOf(graph, filter);
          const visible = new Set(
            graph.nodes
              .filter((n) => !hiddenTiers.has(n.tier))
              .filter((n) => zones.size === 0 || !n.entity.zone_id || zones.has(n.entity.zone_id))
              .filter((n) => route === null || route.has(n.id))
              .map((n) => n.id),
          );
          const shown: Graph = {
            ...graph,
            nodes: graph.nodes.filter((n) => visible.has(n.id)),
            edges: graph.edges.filter((e) => visible.has(e.from) && visible.has(e.to)),
          };
          return (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  aria-label="Filter map"
                  placeholder="Filter by domain or name…"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  className="max-w-xs"
                />
                <div className="flex flex-wrap gap-1" role="group" aria-label="Tiers">
                  {TIERS.map((t) => (
                    <Pill key={t.id} pressed={!hiddenTiers.has(t.id)} onClick={() => setHiddenTiers(toggle(hiddenTiers, t.id))}>
                      {t.label}
                    </Pill>
                  ))}
                </div>
                {allZones.length > 0 && (
                  <div className="flex flex-wrap gap-1" role="group" aria-label="Zones">
                    {allZones.map((z) => (
                      <Pill key={z} pressed={zones.has(z)} onClick={() => setZones(toggle(zones, z))}>
                        {z}
                      </Pill>
                    ))}
                  </div>
                )}
                <div className="ml-auto flex items-center gap-1" role="group" aria-label="Zoom">
                  <Button size="sm" variant="outline" aria-label="Zoom out" disabled={zoom <= MIN_ZOOM} onClick={() => setZoom(clampZoom(zoom - 0.25))}>
                    <ZoomOut size={14} />
                  </Button>
                  <span className="w-12 text-center text-xs text-muted-foreground" aria-live="polite">
                    {Math.round(zoom * 100)}%
                  </span>
                  <Button size="sm" variant="outline" aria-label="Zoom in" disabled={zoom >= MAX_ZOOM} onClick={() => setZoom(clampZoom(zoom + 0.25))}>
                    <ZoomIn size={14} />
                  </Button>
                  <Button size="sm" variant="outline" aria-label="Reset view" onClick={() => setZoom(1)}>
                    <Maximize2 size={14} />
                  </Button>
                </div>
              </div>
              {shown.nodes.length === 0 ? (
                <EmptyState title="Nothing to draw" description="No entities match the current filters." />
              ) : (
                <MapCanvas graph={shown} zoom={zoom} selection={selection} onSelect={setSelection} />
              )}
              <p className="text-xs text-muted-foreground">
                Solid lines are declared routes, dashed lines are flows seen between known hosts. Red marks 5xx.
                {graph.externalFlows > 0 && ` ${num(graph.externalFlows)} flows to or from addresses outside the estate are not drawn.`}
              </p>
              <Drawer
                open={selection !== null}
                onClose={() => setSelection(null)}
                size="lg"
                title={drawerTitle(graph, selection)}
                description={selection?.kind === "edge" ? "Route between two hops" : selection ? "Hop in the request path" : undefined}
              >
                {selection && (
                  <Detail graph={graph} traces={traces} selection={selection} range={range} onSelect={setSelection} />
                )}
              </Drawer>
            </>
          );
        }}
      </Async>
    </div>
  );
}

function drawerTitle(g: Graph, s: Selection): string {
  if (!s) return "Traffic map";
  const name = (id: string) => g.nodes.find((n) => n.id === id)?.entity.name ?? id;
  if (s.kind === "node") return name(s.id);
  const e = g.edges.find((x) => x.id === s.id);
  return e ? `${name(e.from)} → ${name(e.to)}` : "Route";
}
