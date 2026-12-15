import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as apiModule from "../api";
import {
  LANE_DEFAULT_LIMIT,
  MAX_ROWS_PER_COL,
  MAX_SUBCOLS,
  NODE_HEIGHT,
  NODE_WIDTH,
  SUBCOL_GAP,
  capLanes,
  layoutMap,
} from "../components/map/layout";
import { mapResponse } from "../mock/fixtures";
import { TrafficMap } from "../pages/TrafficMap";
import type { MapNode, MapResponse, MapThreat, MapTier } from "../types";

const mk = (tier: MapTier, i: number, extra: Partial<MapNode> = {}): MapNode => ({
  id: `${tier}:${String(i).padStart(3, "0")}`,
  kind: "container",
  name: `${tier}-${i}`,
  tier,
  ips: [],
  labels: {},
  metrics: { requests: 0, errors_5xx: 0, bytes: 0, flows: 0, packets: 0 } as MapNode["metrics"],
  active: false,
  ...extra,
});
const many = (tier: MapTier, n: number) => Array.from({ length: n }, (_, i) => mk(tier, i));
const withLoad = (n: MapNode, requests: number): MapNode => ({ ...n, metrics: { ...n.metrics, requests } });
const threat: MapThreat = { status: "blocked" } as MapThreat;

const overlaps = (a: { x: number; y: number }, b: { x: number; y: number }) =>
  Math.abs(a.x - b.x) < NODE_WIDTH && Math.abs(a.y - b.y) < NODE_HEIGHT;

describe("layoutMap multi-column lanes", () => {
  it("keeps a short lane in one column", () => {
    const { lanes } = layoutMap(many("workload", MAX_ROWS_PER_COL), []);
    expect(lanes[0]!.subCols).toBe(1);
    expect(lanes[0]!.width).toBe(NODE_WIDTH);
  });

  it("wraps a long lane into sub-columns with no overlap and offsets later tiers", () => {
    const nodes = [...many("host", 3), ...many("workload", 35)];
    const { positions, lanes } = layoutMap(nodes, []);
    const wl = lanes.find((l) => l.tier === "workload")!;
    expect(wl.subCols).toBe(4);
    expect(wl.subCols).toBeLessThanOrEqual(MAX_SUBCOLS);
    expect(wl.width).toBe(4 * NODE_WIDTH + 3 * SUBCOL_GAP);
    const host = lanes.find((l) => l.tier === "host")!;
    expect(wl.x).toBeGreaterThanOrEqual(host.x + host.width);
    const ps = [...positions.values()];
    for (let i = 0; i < ps.length; i++) for (let j = i + 1; j < ps.length; j++) expect(overlaps(ps[i]!, ps[j]!)).toBe(false);
    for (const n of nodes.filter((n) => n.tier === "workload")) {
      const p = positions.get(n.id)!;
      expect(p.x).toBeGreaterThanOrEqual(wl.x);
      expect(p.x + NODE_WIDTH).toBeLessThanOrEqual(wl.x + wl.width);
    }
  });

  it("never builds a single-column skyscraper for hundreds of nodes", () => {
    const { positions } = layoutMap(many("workload", 400), []);
    const maxY = Math.max(...[...positions.values()].map((p) => p.y));
    const cols = new Set([...positions.values()].map((p) => p.x));
    expect(cols.size).toBe(MAX_SUBCOLS);
    expect(maxY).toBeLessThan(400 * (NODE_HEIGHT + 28) / 2);
  });
});

describe("capLanes", () => {
  it("caps a tier at the limit by traffic and reports the hidden count", () => {
    const nodes = many("workload", 25).map((n, i) => withLoad(n, i));
    const v = capLanes(nodes);
    expect(v.nodes).toHaveLength(LANE_DEFAULT_LIMIT);
    expect(v.hidden.get("workload")).toBe(15);
    expect(v.collapsible.has("workload")).toBe(true);
    // Busiest nodes are kept.
    expect(v.nodes.map((n) => n.id)).toContain("workload:024");
    expect(v.nodes.map((n) => n.id)).not.toContain("workload:000");
    const { lanes } = layoutMap(v.nodes, [], v);
    expect(lanes[0]!.hidden).toBe(15);
    expect(lanes[0]!.count).toBe(25);
  });

  it("leaves small tiers alone and shows everything when expanded", () => {
    const nodes = [...many("host", 4), ...many("workload", 25)];
    expect(capLanes(nodes).nodes.filter((n) => n.tier === "host")).toHaveLength(4);
    const v = capLanes(nodes, { expanded: new Set<MapTier>(["workload"]) });
    expect(v.nodes).toHaveLength(29);
    expect(v.hidden.size).toBe(0);
    expect(v.collapsible.has("workload")).toBe(true);
    expect(layoutMap(v.nodes, [], v).lanes.find((l) => l.tier === "workload")!.expanded).toBe(true);
  });

  it("always keeps threat, pinned (selected / search / route) nodes", () => {
    const nodes = many("workload", 30);
    nodes[28] = { ...nodes[28]!, threat };
    const v = capLanes(nodes, { pinned: new Set(["workload:020", "workload:029"]) });
    const ids = v.nodes.map((n) => n.id);
    expect(ids).toEqual(expect.arrayContaining(["workload:028", "workload:020", "workload:029"]));
    expect(v.nodes).toHaveLength(LANE_DEFAULT_LIMIT);
    expect(v.hidden.get("workload")).toBe(20);
  });

  it("ranks threats above traffic", () => {
    const nodes = many("workload", 12).map((n, i) => withLoad(n, i + 1));
    nodes[0] = { ...nodes[0]!, threat };
    expect(capLanes(nodes, { limit: 3 }).nodes.map((n) => n.id)).toContain("workload:000");
  });
});

describe("Traffic Map lane overflow", () => {
  const big: MapResponse = {
    ...mapResponse,
    nodes: [...mapResponse.nodes.filter((n) => n.tier !== "workload"), ...many("workload", 30).map((n) => ({ ...n, active: true }))],
    edges: [],
  };
  beforeEach(() => {
    vi.stubEnv("MODE", "mock");
    vi.spyOn(apiModule.api, "map").mockResolvedValue(big);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("collapses a big lane behind +N more and expands and collapses it", async () => {
    render(
      <MemoryRouter initialEntries={["/map"]}>
        <TrafficMap />
      </MemoryRouter>,
    );
    const more = await screen.findByTestId("lane-more");
    expect(more.textContent).toBe("+20 more");
    const count = () => screen.getAllByTestId("map-node").filter((n) => n.getAttribute("data-node-id")!.startsWith("workload:")).length;
    expect(count()).toBe(LANE_DEFAULT_LIMIT);
    fireEvent.click(more);
    await waitFor(() => expect(count()).toBe(30));
    expect(screen.queryByTestId("lane-more")).toBeNull();
    fireEvent.click(screen.getByTestId("lane-collapse"));
    await waitFor(() => expect(count()).toBe(LANE_DEFAULT_LIMIT));
  });
});
