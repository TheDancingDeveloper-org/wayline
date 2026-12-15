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
  /** Total nodes in the tier, including any hidden behind the overflow control. */
  count: number;
  /** Lane width: one node wide per sub-column. */
  width: number;
  subCols: number;
  /** Nodes hidden behind `+N more`. */
  hidden: number;
  /** The lane can be expanded or collapsed (it has more than the default limit). */
  collapsible: boolean;
  expanded: boolean;
  /** Y of the `+N more` footer, when `hidden > 0`. */
  moreY: number;
}

/** Visible nodes per tier before the rest collapses behind `+N more`. */
export const LANE_DEFAULT_LIMIT = 10;
/** Rows per sub-column before a lane wraps into another sub-column. */
export const MAX_ROWS_PER_COL = 10;
export const MAX_SUBCOLS = 4;
export const SUBCOL_GAP = 24;
/** Height reserved for the `+N more` footer. */
export const MORE_HEIGHT = 40;

export interface LaneView {
  nodes: MapNode[];
  /** Hidden node count per tier (absent when nothing is hidden). */
  hidden: Map<MapTier, number>;
  /** Tiers holding more than the limit, so they can be expanded or collapsed. */
  collapsible: Set<MapTier>;
  expanded: ReadonlySet<MapTier>;
}

const threatRank = (n: MapNode) => (n.threat ? 1 : 0);
const liveRank = (n: MapNode) => (n.host_metrics ? 1 : 0) + (n.vpn ? 1 : 0) + (n.active ? 1 : 0);

/** Priority order: threats, then traffic load, then live host or VPN state, then id. */
export const byPriority = (a: MapNode, b: MapNode): number =>
  threatRank(b) - threatRank(a) || load(b) - load(a) || liveRank(b) - liveRank(a) || a.id.localeCompare(b.id);

/**
 * Caps each tier at `limit` nodes by priority. Pinned nodes (selected, on the
 * selected route, search hits) and threat-carrying nodes are always kept, even
 * past the limit. An expanded tier is shown whole.
 */
export function capLanes(
  nodes: MapNode[],
  opts: { expanded?: ReadonlySet<MapTier>; pinned?: ReadonlySet<string>; limit?: number } = {},
): LaneView {
  const limit = opts.limit ?? LANE_DEFAULT_LIMIT;
  const expanded = opts.expanded ?? new Set<MapTier>();
  const pinned = opts.pinned ?? new Set<string>();
  const byTier = new Map<MapTier, MapNode[]>();
  for (const n of nodes) byTier.set(n.tier, [...(byTier.get(n.tier) ?? []), n]);
  const out: MapNode[] = [];
  const hidden = new Map<MapTier, number>();
  const collapsible = new Set<MapTier>();
  for (const [tier, list] of byTier) {
    if (list.length <= limit) {
      out.push(...list);
      continue;
    }
    collapsible.add(tier);
    if (expanded.has(tier)) {
      out.push(...list);
      continue;
    }
    const must = list.filter((n) => pinned.has(n.id) || n.threat);
    const mustIds = new Set(must.map((n) => n.id));
    const rest = [...list].filter((n) => !mustIds.has(n.id)).sort(byPriority);
    const keep = [...must, ...rest.slice(0, Math.max(0, limit - must.length))];
    out.push(...keep);
    if (list.length > keep.length) hidden.set(tier, list.length - keep.length);
  }
  return { nodes: out, hidden, collapsible, expanded };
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
export function layoutMap(nodes: MapNode[], edges: MapEdge[], lanes?: Pick<LaneView, "hidden" | "collapsible" | "expanded">): Layout {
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
  const laneList: Lane[] = [];
  let x = 0;
  TIERS.forEach((t, ci) => {
    const c = columns[ci]!;
    if (c.length === 0) return;
    // Wrap a long lane into sub-columns, filled top to bottom in column order.
    const subCols = Math.min(MAX_SUBCOLS, Math.ceil(c.length / MAX_ROWS_PER_COL));
    const rows = Math.ceil(c.length / subCols);
    const width = subCols * NODE_WIDTH + (subCols - 1) * SUBCOL_GAP;
    const hidden = lanes?.hidden.get(t.id) ?? 0;
    c.forEach((n, i) => {
      const sub = Math.floor(i / rows);
      positions.set(n.id, {
        id: n.id,
        x: x + sub * (NODE_WIDTH + SUBCOL_GAP),
        y: HEADER_HEIGHT + (i % rows) * (NODE_HEIGHT + ROW_GAP),
      });
    });
    laneList.push({
      tier: t.id,
      label: t.label,
      x,
      count: c.length + hidden,
      width,
      subCols,
      hidden,
      collapsible: lanes?.collapsible.has(t.id) ?? false,
      expanded: lanes?.expanded.has(t.id) ?? false,
      moreY: HEADER_HEIGHT + rows * (NODE_HEIGHT + ROW_GAP),
    });
    x += width + COLUMN_GAP;
  });
  return { positions, lanes: laneList };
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
