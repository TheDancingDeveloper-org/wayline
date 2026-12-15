import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, NAV } from "../App";
import { dedupFlows, domains, entities, flows, traces } from "../mock/fixtures";
import { TrafficMap, buildGraph, routeOf, tierOf, tracesBetween } from "../pages/TrafficMap";
import type { DedupFlow } from "../types";

function at(ui: React.ReactElement, path = "/map") {
  return render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
}

const graph = () => buildGraph(entities, domains, traces, dedupFlows(flows).flows as DedupFlow[]);
const nodeIds = () => screen.getAllByTestId("map-node").map((n) => n.getAttribute("data-node-id"));

beforeEach(() => {
  vi.stubEnv("MODE", "mock");
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("graph model", () => {
  it("places every entity in a left-to-right tier", () => {
    const tiers = Object.fromEntries(entities.entities.map((e) => [e.id, tierOf(e)]));
    expect(tiers).toMatchObject({
      "dom-app": 0,
      "tun-1": 1,
      "proxy-edge": 1,
      "host-edge": 2,
      "ts-laptop": 2,
      "host-app": 3,
      "lan-printer": 3,
      "svc-billing": 3,
    });
  });

  it("takes domain load from the domain summary and other hops from stitched traces", () => {
    const g = graph();
    const app = g.nodes.find((n) => n.id === "dom-app")!;
    expect(app.metrics).toMatchObject({ requests: 48210, errors5xx: 30, exact: true });
    const proxy = g.nodes.find((n) => n.id === "proxy-edge")!;
    // three traces cross the proxy, one of which answered 502 there
    expect(proxy.metrics).toMatchObject({ requests: 3, errors5xx: 1, exact: false });
  });

  it("matches an edge's traces even when a tunnel hop is skipped", () => {
    expect(tracesBetween(traces, "dom-app", "proxy-edge").map((t) => t.id)).toEqual(["trace-8f3a", "trace-1c9d"]);
    expect(tracesBetween(traces, "proxy-edge", "dom-app")).toEqual([]);
  });

  it("adds observed flow edges across tiers and counts external flows", () => {
    const g = graph();
    const flow = g.edges.find((e) => e.id === "flow:ts-laptop>host-app")!;
    expect(flow).toMatchObject({ declared: false, kind: "flow", flows: 1 });
    expect(flow.metrics.bytes).toBe(350_000);
    // the same-tier app-01 -> nas-01 flow is not drawn; the others leave the estate
    expect(g.edges.some((e) => e.from === "host-app" && e.to === "host-nas")).toBe(false);
    expect(g.externalFlows).toBe(3);
    // a flow along a declared edge adds its bytes to that edge instead of duplicating it
    const withFlow = buildGraph(entities, domains, traces, [
      { bucket: "", src_ip: "203.0.113.10", dst_ip: "192.0.2.21", protocol: "tcp", bytes: 10, packets: 1, observers: [], per_observer: [] },
    ]);
    expect(withFlow.edges.filter((e) => e.from === "host-edge" && e.to === "host-app")).toHaveLength(1);
  });

  it("follows a name's whole route upstream and downstream", () => {
    const g = graph();
    expect([...routeOf(g, "blog")!].sort()).toEqual(["dom-blog", "host-app", "host-nas", "proxy-edge"]);
    expect([...routeOf(g, "edge-caddy")!].sort()).toEqual(["dom-app", "dom-blog", "host-app", "host-nas", "proxy-edge", "tun-1"]);
    expect(routeOf(g, "  ")).toBeNull();
    expect(routeOf(g, "nothing-like-this")!.size).toBe(0);
  });
});

describe("Traffic Map page", () => {
  it("renders the layered map with tier headings, nodes and edges", async () => {
    at(<TrafficMap />);
    expect(await screen.findAllByTestId("map-node")).toHaveLength(entities.entities.length);
    const svg = screen.getByRole("group", { name: "Traffic map" });
    for (const label of ["Domains (Cloudflare)", "Tunnels / Edge proxies", "Hosts / Tailscale", "LAN devices / Upstreams"]) {
      expect(within(svg).getByText(label)).toBeInTheDocument();
    }
    expect(screen.getAllByTestId("map-edge").length).toBe(graph().edges.length);
    expect(screen.getByText(/flows to or from addresses outside the estate/)).toBeInTheDocument();
  });

  it("opens a node drawer with metrics, connected hops and traces", async () => {
    at(<TrafficMap />);
    await userEvent.click(await screen.findByRole("button", { name: "proxy edge-caddy" }));
    expect(await screen.findByText("Hop in the request path")).toBeInTheDocument();
    const metrics = screen.getByLabelText("Metrics");
    expect(within(metrics).getByText("Traced requests")).toBeInTheDocument();
    expect(within(metrics).getByText("33%")).toBeInTheDocument(); // 1 of 3
    const hops = screen.getByLabelText("Connected hops");
    expect(within(hops).getByRole("button", { name: /edge-tunnel/ })).toBeInTheDocument();
    expect(within(hops).getByRole("button", { name: /app-01/ })).toBeInTheDocument();
    expect(screen.getAllByTestId("map-trace")).toHaveLength(3);

    // a connected hop is one click away
    await userEvent.click(within(hops).getByRole("button", { name: /app-01/ }));
    expect(await screen.findAllByText("app-01")).not.toHaveLength(0);
    expect(screen.getAllByTestId("map-trace")).toHaveLength(1);
  });

  it("shows exact request counts for a domain node", async () => {
    at(<TrafficMap />);
    await userEvent.click(await screen.findByRole("button", { name: "domain app.example.test" }));
    const metrics = await screen.findByLabelText("Metrics");
    expect(within(metrics).getByText("Requests")).toBeInTheDocument();
    expect(within(metrics).getByText("48,210")).toBeInTheDocument();
    expect(within(metrics).getByText("0.1%")).toBeInTheDocument(); // 30 / 48210
    expect(within(metrics).getByText("Requests / s")).toBeInTheDocument();
  });

  it("opens an edge drawer with the traces that crossed it", async () => {
    at(<TrafficMap />);
    await userEvent.click(await screen.findByRole("button", { name: "Edge edge-caddy to app-01" }));
    expect(await screen.findByText("Route between two hops")).toBeInTheDocument();
    const metrics = screen.getByLabelText("Metrics");
    expect(within(metrics).getByText("Traced requests")).toBeInTheDocument();
    expect(screen.getAllByTestId("map-trace")).toHaveLength(1);
    expect(screen.getAllByText(/app\.example\.test/).length).toBeGreaterThan(0);
    // the observed-only flow edge is labelled as such
    await userEvent.click(screen.getByRole("button", { name: "Edge laptop to app-01" }));
    expect(await screen.findByText("observed flow")).toBeInTheDocument();
    expect(screen.getByText("Flows")).toBeInTheDocument();
    expect(screen.getByText("No stitched traces cross this in the selected range.")).toBeInTheDocument();
  });

  it("is operable from the keyboard", async () => {
    at(<TrafficMap />);
    const node = await screen.findByRole("button", { name: "domain blog.example.test" });
    node.focus();
    await userEvent.keyboard("{Enter}");
    expect(await screen.findByText("Hop in the request path")).toBeInTheDocument();
  });

  it("filters by name down to that route", async () => {
    at(<TrafficMap />);
    await screen.findAllByTestId("map-node");
    await userEvent.type(screen.getByLabelText("Filter map"), "blog");
    await waitFor(() => expect(nodeIds().sort()).toEqual(["dom-blog", "host-app", "host-nas", "proxy-edge"]));
    await userEvent.clear(screen.getByLabelText("Filter map"));
    await userEvent.type(screen.getByLabelText("Filter map"), "zzz");
    expect(await screen.findByText("Nothing to draw")).toBeInTheDocument();
  });

  it("hides and shows tiers with the tier pills", async () => {
    at(<TrafficMap />);
    await screen.findAllByTestId("map-node");
    const pill = screen.getByRole("button", { name: "Domains (Cloudflare)" });
    expect(pill).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(pill);
    expect(pill).toHaveAttribute("aria-pressed", "false");
    expect(nodeIds()).not.toContain("dom-app");
    expect(screen.getAllByTestId("map-edge").length).toBeLessThan(graph().edges.length);
    await userEvent.click(pill);
    expect(nodeIds()).toContain("dom-app");
  });

  it("filters by zone but keeps entities that have none", async () => {
    at(<TrafficMap />);
    await screen.findAllByTestId("map-node");
    const zones = within(screen.getByRole("group", { name: "Zones" }));
    await userEvent.click(zones.getByRole("button", { name: "overlay" }));
    const ids = nodeIds();
    expect(ids).toContain("ts-laptop");
    expect(ids).toContain("dom-app"); // no zone: always shown
    expect(ids).not.toContain("host-app"); // lan
    expect(ids).not.toContain("host-edge"); // edge
  });

  it("zooms and resets", async () => {
    at(<TrafficMap />);
    const svg = await screen.findByTestId("map-svg");
    expect(svg).toHaveAttribute("data-zoom", "1");
    await userEvent.click(screen.getByRole("button", { name: "Zoom in" }));
    expect(svg).toHaveAttribute("data-zoom", "1.25");
    expect(screen.getByText("125%")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Zoom out" }));
    await userEvent.click(screen.getByRole("button", { name: "Zoom out" }));
    expect(svg).toHaveAttribute("data-zoom", "0.75");
    await userEvent.click(screen.getByRole("button", { name: "Reset view" }));
    expect(svg).toHaveAttribute("data-zoom", "1");
    for (let i = 0; i < 4; i++) await userEvent.click(screen.getByRole("button", { name: "Zoom out" }));
    expect(screen.getByRole("button", { name: "Zoom out" })).toBeDisabled(); // floor at 50%
  });

  it("re-queries when the range changes", async () => {
    at(<TrafficMap />);
    await screen.findAllByTestId("map-node");
    await userEvent.click(screen.getByRole("tab", { name: "15m" }));
    expect(await screen.findAllByTestId("map-node")).toHaveLength(entities.entities.length);
  });

  it("uses semantic tokens only, so it follows the light and dark themes", async () => {
    at(<TrafficMap />);
    const svg = await screen.findByTestId("map-svg");
    expect(svg.outerHTML).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgb\(|hsl\(|(?:slate|gray|zinc|red|green|blue)-\d{2,3}/);
  });
});

describe("navigation", () => {
  it("lists Traffic Map under Observe and routes /map to it", async () => {
    expect(NAV[0]!.label).toBe("Observe");
    expect(NAV[0]!.items.map((i) => i.href)).toEqual(["/", "/map"]);
    at(<App />, "/map");
    expect(await screen.findAllByTestId("map-node")).not.toHaveLength(0);
    expect(screen.getAllByText("Traffic Map").length).toBeGreaterThan(0);
  });
});
