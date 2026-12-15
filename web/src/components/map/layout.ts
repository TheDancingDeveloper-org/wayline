import type { MapEdge, MapNode, MapTier } from "../../types";

/** The five columns of the traffic map, left to right. */
export const TIERS: { id: MapTier; label: string }[] = [
  { id: "internet", label: "Internet / WAN" },
  { id: "domain", label: "Cloudflare Domains" },
  { id: "edge", label: "Edge Proxies & Tunnels" },
  { id: "host", label: "Hosts & Tailscale" },
  { id: "workload", label: "LAN Devices & Containers" },
];

export const NODE_WIDTH = 236;
export const NODE_HEIGHT = 104;
export const COLUMN_GAP = 132;
export const ROW_GAP = 28;
/** Space above the first row for the column header. */
export const HEADER_HEIGHT = 56;

export const tierIndex = (t: MapTier): number => {
  const i = TIERS.findIndex((x) => x.id === t);
  return i < 0 ? TIERS.length - 1 : i;
};

/** Traffic load used to rank nodes: requests dominate, bytes break ties. */
export const load = (n: Pick<MapNode, "metrics">): number => n.metrics.requests * 1e6 + n.metrics.bytes;

export interface Placed {
  id: string;
  x: number;
  y: number;
}

export interface Lane {
  tier: MapTier;
  label: string;
  x: number;
  count: number;
}

export interface Layout {
  positions: Map<string, Placed>;
  lanes: Lane[];
}

const SWEEPS = 4;

/**
 * Deterministic left-to-right layered layout. Nodes go in their tier's
 * column; a few barycenter sweeps (alternating direction) order each column
 * by the mean row of its neighbours to cut crossings, with traffic load and
 * then id as tie-breaks so the busiest paths sit at the top.
 */
export function layoutMap(nodes: MapNode[], edges: MapEdge[]): Layout {
  const columns: MapNode[][] = TIERS.map(() => []);
  for (const n of nodes) columns[tierIndex(n.tier)]!.push(n);
  const byLoad = (a: MapNode, b: MapNode) => load(b) - load(a) || a.id.localeCompare(b.id);
  for (const c of columns) c.sort(byLoad);

  const ids = new Set(nodes.map((n) => n.id));
  const neighbours = new Map<string, string[]>();
  for (const e of edges) {
    if (!ids.has(e.from) || !ids.has(e.to) || e.from === e.to) continue;
    neighbours.set(e.from, [...(neighbours.get(e.from) ?? []), e.to]);
    neighbours.set(e.to, [...(neighbours.get(e.to) ?? []), e.from]);
  }
  const tierOf = new Map(nodes.map((n) => [n.id, tierIndex(n.tier)]));
  const row = new Map<string, number>();
  const index = () => columns.forEach((c) => c.forEach((n, i) => row.set(n.id, i)));
  index();

  for (let sweep = 0; sweep < SWEEPS; sweep++) {
    const forward = sweep % 2 === 0;
    const order = forward ? [...columns.keys()] : [...columns.keys()].reverse();
    for (const ci of order) {
      // Reference the adjacent column we came from, or failing that the
      // nearest neighbours on that side (edges may skip a tier).
      const side = (m: string) => (forward ? tierOf.get(m)! < ci : tierOf.get(m)! > ci);
      const ref = forward ? ci - 1 : ci + 1;
      const bary = new Map<string, number>();
      for (const n of columns[ci]!) {
        const ns = (neighbours.get(n.id) ?? []).filter(side);
        const near = ns.filter((m) => tierOf.get(m) === ref);
        const pool = near.length > 0 ? near : ns;
        // No neighbours on this side: hold the current row.
        bary.set(n.id, pool.length > 0 ? pool.reduce((sum, m) => sum + row.get(m)!, 0) / pool.length : row.get(n.id)!);
      }
      columns[ci]!.sort((a, b) => bary.get(a.id)! - bary.get(b.id)! || byLoad(a, b));
      columns[ci]!.forEach((n, i) => row.set(n.id, i));
    }
  }

  const positions = new Map<string, Placed>();
  const lanes: Lane[] = [];
  let col = 0;
  TIERS.forEach((t, ci) => {
    const c = columns[ci]!;
    if (c.length === 0) return;
    const x = col * (NODE_WIDTH + COLUMN_GAP);
    lanes.push({ tier: t.id, label: t.label, x, count: c.length });
    c.forEach((n, i) => positions.set(n.id, { id: n.id, x, y: HEADER_HEIGHT + i * (NODE_HEIGHT + ROW_GAP) }));
    col++;
  });
  return { positions, lanes };
}

export type RouteDirection = "both" | "up" | "down";

/** Every node reachable from the seeds along edge direction (down), against it (up), or both. */
export function connectedRoute(seeds: Iterable<string>, edges: MapEdge[], direction: RouteDirection = "both"): Set<string> {
  const out = new Map<string, string[]>();
  const inc = new Map<string, string[]>();
  for (const e of edges) {
    out.set(e.from, [...(out.get(e.from) ?? []), e.to]);
    inc.set(e.to, [...(inc.get(e.to) ?? []), e.from]);
  }
  const start = [...seeds];
  const seen = new Set<string>(start);
  const walks = direction === "both" ? [out, inc] : direction === "down" ? [out] : [inc];
  for (const adj of walks) {
    const stack = [...start];
    const visited = new Set(stack);
    while (stack.length > 0) {
      const id = stack.pop()!;
      for (const m of adj.get(id) ?? []) {
        if (visited.has(m)) continue;
        visited.add(m);
        seen.add(m);
        stack.push(m);
      }
    }
  }
  return seen;
}

/** Nodes on the route through one edge: everything upstream of its source and downstream of its target. */
export function edgeRoute(e: Pick<MapEdge, "from" | "to">, edges: MapEdge[]): Set<string> {
  return new Set([...connectedRoute([e.from], edges, "up"), ...connectedRoute([e.to], edges, "down")]);
}
