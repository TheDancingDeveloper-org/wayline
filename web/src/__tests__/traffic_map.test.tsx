import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as apiModule from "../api";
import { App } from "../App";
import { connectedRoute, edgeRoute, layoutMap, load, tierIndex } from "../components/map/layout";
import { edgeLabel, strokeWidth } from "../components/map/TrafficEdge";
import { mapResponse, traces } from "../mock/fixtures";
import {
  TrafficMap,
  scopeCounts,
  tracePath,
  tracesAcrossEdge,
  tracesThroughNode,
  viewOf,
  type ViewOptions,
} from "../pages/TrafficMap";
import { resetSecurityMock } from "../mock/security";
import type { MapResponse } from "../types";

function at(ui: React.ReactElement, path = "/map") {
  return render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
}

const opts = (o: Partial<ViewOptions> = {}): ViewOptions => ({
  scope: "all",
  search: "",
  hiddenLayers: new Set(),
  hiddenTiers: new Set(),
  ...o,
});
const nodeIds = () => screen.getAllByTestId("map-node").map((n) => n.getAttribute("data-node-id"));
const nodeEl = (id: string) => screen.getAllByTestId("map-node").find((n) => n.getAttribute("data-node-id") === id)!;
const ready = async () => {
  await screen.findByTestId("map-canvas");
  await screen.findAllByTestId("map-lane");
  await screen.findAllByTestId("map-node");
  await waitFor(() => expect(document.querySelectorAll(".react-flow__edge").length).toBeGreaterThan(0));
};

beforeEach(() => {
  vi.stubEnv("MODE", "mock");
  resetSecurityMock();
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("layout", () => {
  it("places nodes in five left-to-right tier columns with lane headers", () => {
    const { positions, lanes } = layoutMap(mapResponse.nodes, mapResponse.edges);
    expect(lanes.map((l) => l.label)).toEqual([
      "Internet / WAN",
      "Cloudflare Domains",
      "Edge Proxies & Tunnels",
      "Hosts & Tailscale",
      "LAN Devices & Containers",
    ]);
    for (const n of mapResponse.nodes) {
      const lane = lanes.find((l) => l.tier === n.tier)!;
      expect(positions.get(n.id)!.x).toBe(lane.x);
    }
    const xs = lanes.map((l) => l.x);
    expect([...xs].sort((a, b) => a - b)).toEqual(xs);
  });

  it("is deterministic and puts the busiest connected path on top", () => {
    const a = layoutMap(mapResponse.nodes, mapResponse.edges);
    const b = layoutMap([...mapResponse.nodes].reverse(), [...mapResponse.edges].reverse());
    expect([...a.positions.entries()].sort()).toEqual([...b.positions.entries()].sort());
    const domains = mapResponse.nodes.filter((n) => n.tier === "domain").sort((x, y) => a.positions.get(x.id)!.y - a.positions.get(y.id)!.y);
    expect(domains[0]!.id).toBe("dom-app");
    // The idle, unconnected domain sinks to the bottom.
    expect(domains[domains.length - 1]!.id).toBe("dom-old");
    expect(load(domains[0]!)).toBeGreaterThan(load(domains[1]!));
  });

  it("orders a column by its neighbours to avoid crossings", () => {
    const n = (id: string, tier: "domain" | "edge", requests = 0) => ({
      ...mapResponse.nodes[0]!,
      id,
      name: id,
      tier,
      metrics: { requests, errors_5xx: 0, bytes: 0, flows: 0, packets: 0 },
    });
    const nodes = [n("d1", "domain", 10), n("d2", "domain", 5), n("p-low", "edge", 100), n("p-high", "edge", 1)];
    const e = (from: string, to: string) => ({ ...mapResponse.edges[0]!, id: `${from}>${to}`, from, to });
    const { positions } = layoutMap(nodes, [e("d1", "p-high"), e("d2", "p-low")]);
    // p-low carries more load but sits beside d2, so it goes below p-high.
    expect(positions.get("p-high")!.y).toBeLessThan(positions.get("p-low")!.y);
    expect(tierIndex("workload")).toBe(4);
  });

  it("follows routes upstream and downstream", () => {
    const r = connectedRoute(["proxy-edge"], mapResponse.edges);
    expect(r).toContain("dom-app");
    expect(r).toContain("internet:wan");
    expect(r).toContain("host-nas");
    expect(r).not.toContain("ts-phone");
    const er = edgeRoute({ from: "dom-blog", to: "proxy-edge" }, mapResponse.edges);
    expect(er).toContain("internet:wan");
    expect(er).toContain("host-app");
    expect(er).not.toContain("dom-app");
  });

  it("labels and scales edges by kind and load", () => {
    const http = mapResponse.edges.find((e) => e.id === "http_trace:dom-app->proxy-edge")!;
    expect(edgeLabel(http)).toBe("2 req · 1 5xx");
    const flow = mapResponse.edges.find((e) => e.id === "flow:internet:wan->lan-tv")!;
    expect(edgeLabel(flow)).toMatch(/MB/);
    expect(edgeLabel(mapResponse.edges[0]!)).toBe("cloudflare tunnel");
    expect(strokeWidth(mapResponse.edges[0]!)).toBe(1.25);
    expect(strokeWidth(flow)).toBeGreaterThan(strokeWidth(http));
    expect(strokeWidth(flow)).toBeLessThanOrEqual(6);
  });
});

describe("view model", () => {
  it("scopes to active nodes, connected nodes or the whole estate", () => {
    const counts = scopeCounts(mapResponse, { hiddenLayers: new Set(), hiddenTiers: new Set() });
    expect(counts.all).toBe(mapResponse.nodes.length);
    expect(counts.active).toBe(mapResponse.nodes.filter((n) => n.active).length);
    const active = viewOf(mapResponse, opts({ scope: "active" })).nodes.map((n) => n.id);
    expect(active).toContain("container:vpn-leaky");
    expect(active).not.toContain("svc-billing");
    const connected = viewOf(mapResponse, opts({ scope: "connected" })).nodes.map((n) => n.id);
    expect(connected).not.toContain("container:vpn-dl");
    expect(connected).toContain("lan-tv");
  });

  it("isolates the full route of a search match", () => {
    const v = viewOf(mapResponse, opts({ search: "blog" }));
    expect(v.nodes.map((n) => n.id).sort()).toEqual(["dom-blog", "host-app", "host-nas", "internet:wan", "proxy-edge"].sort());
    expect(v.edges.every((e) => v.nodes.some((n) => n.id === e.from) && v.nodes.some((n) => n.id === e.to))).toBe(true);
    expect(viewOf(mapResponse, opts({ search: "192.0.2.88" })).nodes.map((n) => n.id)).toContain("lan-tv");
    expect(viewOf(mapResponse, opts({ search: "zzz" })).noMatch).toBe(true);
  });

  it("drops edge layers and tiers", () => {
    const noFlows = viewOf(mapResponse, opts({ hiddenLayers: new Set(["flow"]) }));
    expect(noFlows.edges.some((e) => e.kind === "flow")).toBe(false);
    const noInternet = viewOf(mapResponse, opts({ hiddenLayers: new Set(["internet"]) }));
    expect(noInternet.nodes.some((n) => n.id === "internet:wan")).toBe(false);
    const noDomains = viewOf(mapResponse, opts({ hiddenTiers: new Set(["domain"]) }));
    expect(noDomains.nodes.some((n) => n.tier === "domain")).toBe(false);
  });

  it("matches traces to the nodes and edges they cross", () => {
    expect(tracePath(traces[0]!, mapResponse.nodes)).toEqual(["dom-app", "proxy-edge", "host-app"]);
    expect(tracesThroughNode(traces, mapResponse.nodes, "host-nas").map((t) => t.id)).toEqual(["trace-77be"]);
    expect(tracesAcrossEdge(traces, mapResponse.nodes, { from: "dom-app", to: "proxy-edge" }).map((t) => t.id)).toEqual(["trace-8f3a", "trace-1c9d"]);
    expect(tracesAcrossEdge(traces, mapResponse.nodes, { from: "proxy-edge", to: "dom-app" })).toEqual([]);
    expect(tracesAcrossEdge(traces, mapResponse.nodes, { from: "internet:wan", to: "dom-blog" }).map((t) => t.id)).toEqual(["trace-77be"]);
  });
});

describe("Traffic Map page", () => {
  it("is reachable from the app and renders the React Flow canvas with lanes", async () => {
    at(<App />);
    await ready();
    expect(screen.getAllByTestId("map-lane").map((l) => l.textContent)).toEqual([
      expect.stringContaining("Internet / WAN"),
      expect.stringContaining("Cloudflare Domains"),
      expect.stringContaining("Edge Proxies & Tunnels"),
      expect.stringContaining("Hosts & Tailscale"),
      expect.stringContaining("LAN Devices & Containers"),
    ]);
    expect(screen.getByRole("radio", { name: /active/i })).toHaveAttribute("aria-checked", "true");
    expect(nodeIds()).not.toContain("svc-billing");
    await waitFor(() => expect(document.querySelectorAll(".react-flow__edge").length).toBeGreaterThan(0));
    expect(screen.getByLabelText("Legend")).toBeInTheDocument();
  });

  it("switches scope with counts", async () => {
    at(<TrafficMap />);
    await ready();
    const all = screen.getByRole("radio", { name: new RegExp(`all ${mapResponse.nodes.length}`, "i") });
    await userEvent.click(all);
    expect(nodeIds()).toContain("svc-billing");
    await userEvent.click(screen.getByRole("radio", { name: /connected/i }));
    expect(nodeIds()).not.toContain("container:vpn-dl");
    expect(nodeIds()).toContain("lan-tv");
  });

  it("isolates a searched route", async () => {
    at(<TrafficMap />);
    await ready();
    await userEvent.type(screen.getByRole("textbox", { name: "Search map" }), "blog");
    await waitFor(() => expect(nodeIds().sort()).toEqual(["dom-blog", "host-app", "host-nas", "internet:wan", "proxy-edge"].sort()));
    await userEvent.clear(screen.getByRole("textbox", { name: "Search map" }));
    await userEvent.type(screen.getByRole("textbox", { name: "Search map" }), "nothing-here");
    expect(await screen.findByText(/Nothing matches/)).toBeInTheDocument();
  });

  it("filters tiers and edge layers with pills", async () => {
    at(<TrafficMap />);
    await ready();
    const tiers = within(screen.getByRole("group", { name: "Tiers" }));
    const pill = tiers.getByRole("button", { name: "Cloudflare Domains" });
    await userEvent.click(pill);
    expect(pill).toHaveAttribute("aria-pressed", "false");
    expect(screen.getAllByTestId("map-node").some((n) => n.dataset.tier === "domain")).toBe(false);
    const layers = within(screen.getByRole("group", { name: "Edge layers" }));
    await userEvent.click(layers.getByRole("button", { name: "Internet" }));
    expect(nodeIds()).not.toContain("internet:wan");
    const before = document.querySelectorAll(".react-flow__edge").length;
    await userEvent.click(layers.getByRole("button", { name: "Flows" }));
    expect(document.querySelectorAll(".react-flow__edge").length).toBeLessThan(before);
  });

  it("dims nodes off the hovered route", async () => {
    at(<TrafficMap />);
    await ready();
    await userEvent.hover(nodeEl("dom-blog"));
    await waitFor(() => expect(nodeEl("lan-tv").dataset.dimmed).toBe("true"));
    expect(nodeEl("proxy-edge").dataset.dimmed).toBe("false");
    expect(nodeEl("lan-tv").className).toContain("opacity-25");
  });

  it("wraps the page in a PageContainer scroller and sizes the canvas with dvh", async () => {
    const { container } = at(<TrafficMap />);
    await ready();
    const scroller = container.querySelector(".app-scroll");
    expect(scroller).toHaveClass("overflow-y-auto");
    expect(scroller).toContainElement(screen.getByTestId("map-canvas"));
    expect(screen.getByTestId("map-canvas").className).toContain("h-[62dvh]");
    expect(screen.getByTestId("map-canvas").className).toContain("md:h-[calc(100dvh-14rem)]");
  });

  it("is pan-first: nodes are not draggable until Arrange is on", async () => {
    at(<TrafficMap />);
    await ready();
    const draggable = () => nodeEl("host-app").closest(".react-flow__node")!.classList.contains("draggable");
    const arrange = screen.getByRole("button", { name: /Arrange/ });
    expect(arrange).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByTestId("map-canvas")).toHaveAttribute("data-arrange", "false");
    expect(draggable()).toBe(false);
    await userEvent.click(arrange);
    expect(arrange).toHaveAttribute("aria-pressed", "true");
    await waitFor(() => expect(draggable()).toBe(true));
    await userEvent.click(arrange);
    await waitFor(() => expect(draggable()).toBe(false));
  });

  it("collapses filters behind a Filters toggle on small screens and counts active filters", async () => {
    at(<TrafficMap />);
    await ready();
    const toggle = screen.getByRole("button", { name: /Filters/ });
    const panel = document.getElementById("map-filters")!;
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(panel).toHaveClass("hidden", "md:flex");
    expect(screen.queryByTestId("filter-count")).toBeNull();
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(panel).toHaveClass("flex");
    expect(panel).not.toHaveClass("hidden");
    await userEvent.click(within(screen.getByRole("group", { name: "Tiers" })).getByRole("button", { name: "Cloudflare Domains" }));
    expect(screen.getByTestId("filter-count")).toHaveTextContent("1");
    await userEvent.click(toggle);
    expect(panel).toHaveClass("hidden");
  });

  it("hides the minimap below md and keeps it for md+", async () => {
    at(<TrafficMap />);
    await ready();
    const mini = document.querySelector(".react-flow__minimap")!;
    expect(mini).toHaveClass("hidden", "md:block");
  });

  it("ignores touch-emulated hover so a tap cannot leave a route dimmed", async () => {
    at(<TrafficMap />);
    await ready();
    const el = nodeEl("dom-blog");
    fireEvent.pointerDown(el, { pointerType: "touch" });
    fireEvent.mouseEnter(el); // emulated hover after a tap, never followed by mouseleave
    expect(nodeEl("lan-tv").dataset.dimmed).toBe("false");
    // A real mouse still dims off-route nodes.
    fireEvent.pointerDown(el, { pointerType: "mouse" });
    fireEvent.mouseLeave(el);
    fireEvent.mouseEnter(el);
    await waitFor(() => expect(nodeEl("lan-tv").dataset.dimmed).toBe("true"));
  });

  it("opens the inspector when a node is tapped", async () => {
    at(<TrafficMap />);
    await ready();
    const el = nodeEl("host-app");
    fireEvent.pointerDown(el, { pointerType: "touch" });
    fireEvent.click(el);
    expect(within(await screen.findByRole("dialog")).getByRole("heading", { name: "app-01" })).toBeInTheDocument();
  });

  it("inspects a host node: metrics, IPs, safe Netdata link, hops and traces", async () => {
    at(<TrafficMap />);
    await ready();
    fireEvent.click(nodeEl("host-app"));
    const dialog = await screen.findByRole("dialog");
    const d = within(dialog);
    expect(d.getByRole("heading", { name: "app-01" })).toBeInTheDocument();
    expect(d.getByLabelText("Metrics")).toHaveTextContent("Requests");
    expect(within(d.getByLabelText("Bound IPs")).getByText("192.0.2.21")).toBeInTheDocument();
    expect(d.getByRole("link", { name: /Open Netdata/ })).toHaveAttribute("href", "http://192.0.2.21:19999/");
    expect(within(d.getByRole("region", { name: "Upstream" })).getByRole("button", { name: /edge-caddy/ })).toBeInTheDocument();
    expect(within(d.getByRole("region", { name: "Downstream" })).getByRole("button", { name: /nas-01/ })).toBeInTheDocument();
    await waitFor(() => expect(d.getAllByTestId("map-trace").length).toBeGreaterThan(0));
    expect(d.getAllByTestId("cf-ray-badge").length).toBeGreaterThan(0);
    // Jump to a connected hop.
    await userEvent.click(within(d.getByRole("region", { name: "Downstream" })).getByRole("button", { name: /nas-01/ }));
    expect(await within(await screen.findByRole("dialog")).findByRole("heading", { name: "nas-01" })).toBeInTheDocument();
  });

  it("refuses an unsafe Netdata URL", async () => {
    const bad: MapResponse = structuredClone(mapResponse);
    bad.nodes.find((n) => n.id === "host-app")!.host_metrics!.netdata_url = "javascript:alert(1)";
    vi.spyOn(apiModule.api, "map").mockResolvedValue(bad);
    at(<TrafficMap />);
    await ready();
    fireEvent.click(nodeEl("host-app"));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("link", { name: /Open Netdata/ })).toBeNull();
    expect(within(dialog).getByText(/Netdata detected/)).toBeInTheDocument();
  });

  it("shows the Egressy VPN badge on nodes and in the drawer", async () => {
    at(<TrafficMap />);
    await ready();
    const leaky = nodeEl("container:vpn-leaky");
    expect(leaky.dataset.status).toBe("error");
    expect(within(leaky).getByTestId("vpn-badge")).toHaveTextContent("VPN non-compliant");
    expect(within(leaky).getByTestId("vpn-badge").closest("[title]")).toHaveAttribute("title", expect.stringContaining("enrolled pod is not running"));
    expect(within(nodeEl("container:vpn-dl")).getByTestId("vpn-badge")).toHaveTextContent("compliant");
    fireEvent.click(leaky);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("region", { name: "VPN" })).toHaveTextContent(/non_compliant.*tunnel down/);
    expect(within(dialog).getByTestId("vpn-reason")).toHaveTextContent("enrolled pod is not running");
  });

  it("inspects an edge with its traces", async () => {
    at(<TrafficMap />);
    await ready();
    const edge = document.querySelector('.react-flow__edge[data-id="http_trace:dom-app->proxy-edge"]');
    expect(edge).not.toBeNull();
    fireEvent.click(edge!);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { name: "app.example.test → edge-caddy" })).toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getAllByTestId("map-trace").map((t) => t.textContent)).toEqual([
      expect.stringContaining("/api/items"),
      expect.stringContaining("/login"),
    ]));
  });

  it("shows an empty state when the estate has no topology", async () => {
    vi.spyOn(apiModule.api, "map").mockResolvedValue({
      since: "", until: "", nodes: [], edges: [],
      summary: { total_nodes: 0, active_nodes: 0, total_edges: 0, external_flows: 0, external_bytes: 0 },
    });
    at(<TrafficMap />);
    expect(await screen.findByText("No topology yet")).toBeInTheDocument();
    expect(screen.queryByTestId("map-canvas")).toBeNull();
  });

  it("re-queries when the range changes", async () => {
    const spy = vi.spyOn(apiModule.api, "map");
    at(<TrafficMap />);
    await ready();
    await userEvent.click(screen.getByRole("tab", { name: "15m" }));
    await waitFor(() => expect(spy).toHaveBeenCalledWith("15m"));
  });
});

describe("threat overlay", () => {
  const showAll = async () => {
    await userEvent.click(screen.getByRole("radio", { name: new RegExp(`all ${mapResponse.nodes.length}`, "i") }));
  };

  it("viewOf spotlights flagged nodes and their route", () => {
    const v = viewOf(mapResponse, opts({ threatsOnly: true }));
    expect(v.nodes.map((n) => n.id)).toEqual(["ts-phone"]);
    expect(v.noMatch).toBe(false);
    const none = viewOf({ ...mapResponse, nodes: mapResponse.nodes.map(({ threat: _t, ...n }) => n) }, opts({ threatsOnly: true }));
    expect(none.nodes).toEqual([]);
    expect(none.noMatch).toBe(true);
  });

  it("marks a flagged node as error with a generic threat badge", async () => {
    at(<TrafficMap />);
    await ready();
    await showAll();
    const phone = await waitFor(() => nodeEl("ts-phone"));
    expect(phone.dataset.status).toBe("error");
    expect(phone.dataset.threat).toBe("true");
    expect(within(phone).getByTestId("threat-badge")).toHaveTextContent("block");
    expect(within(nodeEl("ts-laptop")).queryByTestId("threat-badge")).toBeNull();
  });

  it("filters to threats with the Threats pill", async () => {
    at(<TrafficMap />);
    await ready();
    await showAll();
    const pill = screen.getByRole("button", { name: "Threats only" });
    expect(pill).toHaveAttribute("aria-pressed", "false");
    await userEvent.click(pill);
    expect(pill).toHaveAttribute("aria-pressed", "true");
    await waitFor(() => expect(nodeIds()).toEqual(["ts-phone"]));
    await userEvent.click(pill);
    await waitFor(() => expect(nodeIds().length).toBeGreaterThan(1));
  });

  it("shows a Security section in the drawer with source, safe link and a working Revoke", async () => {
    at(<TrafficMap />);
    await ready();
    await showAll();
    fireEvent.click(await waitFor(() => nodeEl("ts-phone")));
    const d = within(await screen.findByRole("dialog"));
    const sec = within(d.getByRole("region", { name: "Security" }));
    expect(sec.getByText("intel-feed")).toBeInTheDocument();
    expect(sec.getByText("listed-by-feed")).toBeInTheDocument();
    expect(sec.getByRole("link", { name: /Threat details/ })).toHaveAttribute("href", "https://intel.example.test/ip/198.51.100.8");
    expect(sec.getByRole("button", { name: "Allowlist" })).toBeInTheDocument();
    await userEvent.click(await sec.findByRole("button", { name: "Revoke" }));
    await waitFor(async () => {
      const { decisions } = await apiModule.api.security.decisions({ status: "revoked" });
      expect(decisions.map((x) => x.target)).toContain("198.51.100.8");
    });
  });

  it("offers Block when the verdict has no decision, and Allowlist", async () => {
    const m: MapResponse = structuredClone(mapResponse);
    m.nodes.find((n) => n.id === "ts-phone")!.ips = ["198.51.100.99"];
    vi.spyOn(apiModule.api, "map").mockResolvedValue(m);
    at(<TrafficMap />);
    await ready();
    await showAll();
    fireEvent.click(await waitFor(() => nodeEl("ts-phone")));
    const sec = within(within(await screen.findByRole("dialog")).getByRole("region", { name: "Security" }));
    await userEvent.click(await sec.findByRole("button", { name: "Block" }));
    await waitFor(async () => {
      const { decisions } = await apiModule.api.security.decisions({ status: "active" });
      expect(decisions.map((x) => x.target)).toContain("198.51.100.99");
    });
  });

  it("hides actions when no enforcer exists and refuses an unsafe threat URL", async () => {
    resetSecurityMock({ enforcers: [] });
    const m: MapResponse = structuredClone(mapResponse);
    m.nodes.find((n) => n.id === "ts-phone")!.threat!.url = "javascript:alert(1)";
    vi.spyOn(apiModule.api, "map").mockResolvedValue(m);
    at(<TrafficMap />);
    await ready();
    await showAll();
    fireEvent.click(await waitFor(() => nodeEl("ts-phone")));
    const sec = within(within(await screen.findByRole("dialog")).getByRole("region", { name: "Security" }));
    expect(sec.getByText("intel-feed")).toBeInTheDocument();
    expect(sec.queryByRole("link")).toBeNull();
    await new Promise((r) => setTimeout(r, 50));
    expect(sec.queryByRole("button")).toBeNull();
  });
});
