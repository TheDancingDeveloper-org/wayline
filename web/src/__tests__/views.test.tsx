import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, NAV } from "../App";
import { api, getToken } from "../api";
import { declaredChain } from "../pages/Domains";
import { Domains } from "../pages/Domains";
import { Flows } from "../pages/Flows";
import type { MapNode } from "../types";
import { HostCard, Hosts, VpnCompliance, safeHttpUrl, vpnWorkloads } from "../pages/Hosts";
import { SparkChart } from "../components/SparkChart";
import { Overview } from "../pages/Overview";
import { Plugins } from "../pages/Plugins";
import { entities as topo } from "../mock/fixtures";
import { resetSecurityMock } from "../mock/security";
import { Security } from "../pages/Security";

function at(ui: React.ReactElement, path = "/") {
  return render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
}

beforeEach(() => {
  vi.stubEnv("MODE", "mock");
  resetSecurityMock();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("shell", () => {
  it("groups navigation as Observe / Traffic / Estate / System and renders the active view", async () => {
    expect(NAV.map((g) => g.label)).toEqual(["Observe", "Traffic", "Estate", "System"]);
    expect(NAV[0]!.items.map((i) => i.href)).toContain("/security");
    at(<App />, "/flows");
    expect((await screen.findAllByText("Flows")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Domains & Ingress").length).toBeGreaterThan(0);
    expect(screen.getByText("Mock data")).toBeInTheDocument();
  });
});

describe("page scrolling", () => {
  // AppShell's <main> is overflow-hidden; every page must bring its own scroller.
  const pages: [string, React.ReactElement][] = [
    ["Overview", <Overview key="o" />],
    ["Domains", <Domains key="d" />],
    ["Flows", <Flows key="f" />],
    ["Hosts", <Hosts key="h" />],
    ["Plugins", <Plugins key="p" />],
    ["Security", <Security key="s" />],
  ];
  it.each(pages)("%s renders inside a PageContainer scroll wrapper", async (_name, ui) => {
    const { container } = at(ui);
    await screen.findByRole("heading", { level: 1 });
    const scroller = container.querySelector(".app-scroll");
    expect(scroller).not.toBeNull();
    expect(scroller).toHaveClass("overflow-y-auto", "flex-1");
    expect(scroller!.firstElementChild).toHaveClass("p-4");
    expect(container.firstElementChild).toBe(scroller);
  });
});

describe("Overview", () => {
  it("shows KPIs, top domains and anomalies, and re-queries on range change", async () => {
    at(<Overview />);
    expect(await screen.findByText("Flow traffic")).toBeInTheDocument();
    expect(screen.getByText("HTTP requests")).toBeInTheDocument();
    expect(screen.getByText(/Netdata on 2 of 3/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "app.example.test" }).length).toBeGreaterThan(0);
    expect(screen.getByText(/CNAME target tunnel no longer exists/)).toBeInTheDocument(); // anomaly
    expect(screen.getByText(/req\/s/)).toBeInTheDocument();
    const before = screen.getByText(/flows · avg/).textContent;
    await userEvent.click(screen.getByRole("tab", { name: "7d" }));
    await waitFor(() => expect(screen.getByText(/flows · avg/).textContent).not.toBe(before));
  });

  it("renders the four KPI cards with their detail", async () => {
    at(<Overview />);
    const strip = await screen.findByTestId("kpi-strip");
    expect(within(strip).getByText("Flow traffic")).toBeInTheDocument();
    expect(strip).toHaveTextContent(/In .* \/ Out /);
    expect(within(strip).getByText("HTTP requests")).toBeInTheDocument();
    expect(strip).toHaveTextContent(/avg latency 87 ms/);
    expect(strip).toHaveTextContent(/5xx \(/);
    expect(within(strip).getByText("Estate coverage")).toBeInTheDocument();
    expect(strip).toHaveTextContent(/entities/);
    expect(within(strip).getByText("Security posture")).toBeInTheDocument();
    expect(strip).toHaveTextContent("1 High/Critical");
    expect(within(strip).getByRole("link", { name: "Open Security" })).toHaveAttribute("href", "/security");
  });

  it("draws throughput and HTTP trend charts from the series", async () => {
    const { container } = at(<Overview />);
    const charts = await screen.findAllByTestId("spark-chart");
    expect(charts).toHaveLength(2);
    expect(within(charts[0]!).getByRole("img", { name: /throughput over time/ })).toBeInTheDocument();
    expect(charts[0]!.querySelector('[data-series="Ingress"]')).not.toBeNull();
    expect(charts[0]!.querySelector('[data-series="Egress"]')).not.toBeNull();
    expect(charts[1]!.querySelector('[data-series="Requests"]')).not.toBeNull();
    expect(charts[1]!.querySelector('[data-series="5xx errors"]')).not.toBeNull();
    // Themed with appkit tokens only.
    expect(charts[0]!.innerHTML).toContain("var(--ch-primary)");
    expect(charts[0]!.innerHTML).toContain("var(--ch-accent-cyan)");
    expect(charts[1]!.innerHTML).toContain("var(--ch-danger)");
    expect(container.querySelector(".app-scroll")).not.toBeNull(); // inside PageContainer
  });

  it("shows the direction split and the HTTP status breakdown", async () => {
    at(<Overview />);
    const dir = await screen.findByTestId("direction-split");
    for (const l of ["Ingress", "Egress", "East-West"]) expect(dir).toHaveTextContent(l);
    expect(dir).toHaveTextContent(/%/);
    const http = screen.getByTestId("http-status");
    for (const l of ["2xx", "3xx", "4xx", "5xx"]) expect(http).toHaveTextContent(l);
  });

  it("lists top talkers linking to /flows, and top domains with a status bar", async () => {
    at(<Overview />);
    const talkers = await screen.findAllByTestId("talker-row");
    expect(talkers.length).toBeGreaterThan(0);
    expect(talkers[0]).toHaveTextContent("living-room-tv");
    expect(talkers[0]).toHaveTextContent("egress");
    expect(within(talkers[0]!).getByRole("link", { name: "living-room-tv" })).toHaveAttribute("href", "/flows?ip=192.0.2.88");
    expect(talkers.some((r) => r.textContent?.includes("east-west"))).toBe(true);
    const withTarget = talkers.find((r) => r.textContent?.includes("198.51.100.23"))!;
    expect(within(withTarget).getByTestId("talker-port")).toHaveTextContent("tcp/563");
    const target = within(withTarget).getByTestId("talker-target");
    expect(target).toHaveTextContent("app-01");
    expect(target).toHaveTextContent("192.0.2.21");
    expect(target).toHaveAttribute("href", "/hosts");
    expect(screen.getByRole("link", { name: "All flows" })).toHaveAttribute("href", "/flows");
    const rows = screen.getAllByTestId("domain-health-row");
    expect(rows[0]).toHaveTextContent("app.example.test");
    expect(within(rows[0]!).getByTestId("segment-bar")).toBeInTheDocument();
    expect(within(rows[0]!).getByRole("link", { name: "app.example.test" })).toHaveAttribute("href", "/domains?host=app.example.test");
  });

  it("shows fleet health and discovered sources", async () => {
    at(<Overview />);
    const fleet = await screen.findAllByTestId("fleet-host");
    expect(fleet).toHaveLength(3);
    const nas = fleet.find((r) => r.textContent?.includes("nas-01"))!;
    expect(nas).toHaveTextContent("/proc");
    expect(nas).toHaveTextContent(/CPU/);
    expect(fleet.find((r) => r.textContent?.includes("edge-01"))).toHaveTextContent("Netdata");
    const src = screen.getByTestId("discovery-sources");
    expect(src).toHaveTextContent("cloudflare");
    expect(src).toHaveTextContent("tailscale");
    expect(src).toHaveTextContent("opnsense");
  });

  it("lists open incidents by severity with impacted domains and hosts, then anomalies", async () => {
    at(<Overview />);
    const rows = await screen.findAllByTestId("overview-incident");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("198.51.100.23");
    expect(rows[0]).toHaveTextContent("critical");
    expect(rows[0]).toHaveTextContent("Multi-domain (3)");
    expect(within(rows[0]!).getByRole("group", { name: "Hosts / Edges" })).toHaveTextContent("edge-01");
    expect(within(rows[0]!).getByRole("group", { name: "Domains" })).toHaveTextContent("blog.example.test");
    expect(rows[1]).toHaveTextContent("203.0.113.200");
    expect(screen.getByTestId("anomalies")).toHaveTextContent("old.example.test");
  });

  it("degrades to empty states when the deep fields are missing", async () => {
    const { api } = await import("../api");
    const real = api.overview;
    vi.spyOn(api, "overview").mockImplementation(async (r) => {
      const o = await real(r);
      delete o.series;
      delete o.direction_totals;
      delete o.http_status;
      delete o.top_talkers;
      delete o.entity_counts;
      return o;
    });
    at(<Overview />);
    expect(await screen.findByText("No flows in this range.")).toBeInTheDocument();
    expect(screen.getAllByText("No data in this range")).toHaveLength(2);
    expect(screen.getByText("No entities discovered yet.")).toBeInTheDocument();
  });
});

describe("SparkChart", () => {
  it("handles empty, single-point and flat series", () => {
    const { rerender } = render(<SparkChart title="t" series={[{ label: "a", color: "primary", values: [] }]} />);
    expect(screen.getByTestId("spark-chart")).toHaveTextContent("No data in this range");
    rerender(<SparkChart title="t" series={[{ label: "a", color: "primary", values: [0, 0, 0] }]} />);
    expect(screen.getByTestId("spark-chart")).toHaveTextContent("No data in this range");
    rerender(<SparkChart title="t" series={[{ label: "a", color: "primary", values: [5] }]} />);
    const svg = screen.getByRole("img", { name: "t" });
    expect(svg.querySelector("circle")).not.toBeNull();
    expect(svg.innerHTML).not.toContain("NaN");
    rerender(<SparkChart title="t" labels={["x", "y"]} format={(n) => `${n}!`} series={[{ label: "a", color: "danger", values: [1, 4] }]} />);
    expect(screen.getByTestId("spark-chart").innerHTML).toContain("a: 4!");
    expect(screen.getByTestId("spark-chart")).toHaveTextContent("peak 4!");
  });
});

describe("Domains & Request Trace drawer", () => {
  it("lists domains with status breakdown and the declared hop chain", async () => {
    at(<Domains />);
    const rows = await screen.findAllByTestId("domain-row");
    expect(rows).toHaveLength(3);
    const route = within(rows[0]!).getByLabelText("Route for app.example.test");
    expect(route.textContent).toMatch(/app\.example\.test.*edge-tunnel.*edge-caddy.*app-01/);
    expect(within(rows[0]!).getByText(/5xx 30/)).toBeInTheDocument();
  });

  it("filters by name", async () => {
    at(<Domains />);
    await screen.findAllByTestId("domain-row");
    await userEvent.type(screen.getByLabelText("Filter domains"), "blog");
    expect(screen.getAllByTestId("domain-row")).toHaveLength(1);
  });

  it("opens the drawer with a hop-by-hop timeline and switches traces", async () => {
    at(<Domains />);
    await userEvent.click(await screen.findByRole("button", { name: /^blog\.example\.test/ }));
    const hops = await screen.findAllByTestId("trace-hop");
    expect(hops).toHaveLength(3);
    expect(hops[0]).toHaveTextContent("CF-Ray");
    expect(hops[2]).toHaveTextContent("heuristic");
    expect(hops[2]).toHaveTextContent("backend");
  });

  it("shows several traces for a busy domain and opens the selected one", async () => {
    at(<Domains />);
    await userEvent.click(await screen.findByRole("button", { name: /^app\.example\.test/ }));
    expect(await screen.findAllByTestId("trace-hop")).toHaveLength(3);
    await userEvent.click(screen.getByRole("tab", { name: /\/login/ }));
    const hops = screen.getAllByTestId("trace-hop");
    expect(hops).toHaveLength(2);
    expect(hops[0]).toHaveTextContent("502");
  });

  it("declaredChain follows declared edges and stops at unknown domains", () => {
    expect(declaredChain("blog.example.test", topo).map((e) => e.name)).toEqual([
      "blog.example.test",
      "edge-caddy",
      "app-01",
    ]);
    expect(declaredChain("nope.example.test", topo)).toEqual([]);
  });
});

describe("Flows", () => {
  it("defaults to deduplicated flows with multi-observer badges and per-observer bytes", async () => {
    at(<Flows />);
    const rows = await screen.findAllByTestId("flow-row");
    expect(rows).toHaveLength(5); // 7 raw flows, two pairs merged
    expect(screen.getAllByText("2 observers").length).toBe(2);
    expect(screen.getByLabelText("Observer totals")).toHaveTextContent("opnsense");
    expect(screen.getByRole("button", { name: "Deduplicated" })).toHaveAttribute("aria-pressed", "true");
  });

  it("shows every raw flow when dedup is off", async () => {
    at(<Flows />);
    await screen.findAllByTestId("flow-row");
    await userEvent.click(screen.getByRole("button", { name: "Deduplicated" }));
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(7));
    expect(screen.queryByText("2 observers")).not.toBeInTheDocument();
  });

  it("filters by direction and by IP/observer search, and names known entities", async () => {
    at(<Flows />);
    await screen.findAllByTestId("flow-row");
    await userEvent.click(screen.getByRole("tab", { name: "egress" }));
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(2));
    await userEvent.click(screen.getByRole("tab", { name: "all" }));
    await userEvent.type(screen.getByLabelText("Search IP or observer"), "app-01");
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(1));
    expect(screen.getAllByText(/app-01/).length).toBeGreaterThan(0);
  });
});

describe("Flows direction filter", () => {
  it("asks the server for the chosen direction instead of filtering stored directions client-side", async () => {
    const spy = vi.spyOn(api, "flows");
    at(<Flows />);
    await screen.findAllByTestId("flow-row");
    expect(spy.mock.calls.at(-1)![1].direction).toBeUndefined();
    await userEvent.click(screen.getByRole("tab", { name: "egress" }));
    await waitFor(() => expect(spy.mock.calls.at(-1)![1].direction).toBe("egress"));
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(2));
    await userEvent.click(screen.getByRole("tab", { name: "ingress" }));
    await waitFor(() => expect(spy.mock.calls.at(-1)![1].direction).toBe("ingress"));
    await waitFor(() => screen.getAllByTestId("flow-row"));
    const f = (await api.flows("1h", { dedup: false, direction: "egress" })).flows as { direction?: string }[];
    expect(f.length).toBeGreaterThan(0);
    expect(f.every((x) => x.direction === "egress")).toBe(true);
  });
});

describe("Hosts & Devices", () => {
  it("shows the Netdata badge and link vs the /proc fallback, with metrics", async () => {
    at(<Hosts />);
    const cards = await screen.findAllByTestId("host-card");
    expect(cards).toHaveLength(3);
    const edge = cards.find((c) => within(c).queryByText("edge-01"))!;
    expect(within(edge).getByText("Netdata")).toBeInTheDocument();
    expect(within(edge).getByRole("link", { name: /Open Netdata for edge-01/ })).toHaveAttribute(
      "href",
      "http://203.0.113.10:19999/",
    );
    expect(edge).toHaveTextContent("Conntrack");
    expect(edge).toHaveTextContent("1,840");
    const nas = cards.find((c) => within(c).queryByText("nas-01"))!;
    expect(within(nas).getByText("/proc")).toBeInTheDocument();
    expect(within(nas).queryByRole("link")).not.toBeInTheDocument();
  });

  it("shows every discovered entity under All, including unknown plugin kinds", async () => {
    at(<Hosts />);
    await screen.findAllByTestId("entity-row");
    expect(screen.getAllByTestId("entity-row")).toHaveLength(13);
    expect(screen.getByText("billing")).toBeInTheDocument(); // kind "service" from a plugin
  });

  it("filters by the backend's real kinds: host, device, proxy, tunnel, domain", async () => {
    at(<Hosts />);
    await screen.findAllByTestId("entity-row");
    const expectRows = async (tab: string, n: number) => {
      await userEvent.click(screen.getByRole("tab", { name: tab }));
      expect(screen.getAllByTestId("entity-row")).toHaveLength(n);
    };
    await expectRows("Hosts & Tailscale", 5); // 3 agent hosts + 2 tailnet peers
    expect(screen.getByText("laptop")).toBeInTheDocument();
    await expectRows("LAN devices", 2);
    expect(screen.getByText("printer")).toBeInTheDocument();
    await expectRows("Proxies", 1);
    await expectRows("Tunnels", 1);
    await expectRows("Domains", 3);
  });

  it("never renders a non-http(s) netdata_url as a link", async () => {
    expect(safeHttpUrl("javascript:alert(1)")).toBeUndefined();
    expect(safeHttpUrl("data:text/html,x")).toBeUndefined();
    expect(safeHttpUrl("not a url")).toBeUndefined();
    expect(safeHttpUrl("http://192.0.2.21:19999")).toBe("http://192.0.2.21:19999/");

    const { hosts } = await import("../mock/fixtures");
    const evil = structuredClone(hosts[0]!);
    evil.latest.host = "evil-01";
    evil.latest.netdata_url = "javascript:alert(document.cookie)";
    render(<HostCard h={evil} />);
    expect(screen.getByText("Netdata")).toBeInTheDocument(); // badge stays, link does not
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(document.querySelector('a[href^="javascript"]')).toBeNull();
  });
});

describe("Plugins & Agents", () => {
  it("shows connector state, the agent fleet, external plugins and redacted config", async () => {
    at(<Plugins />);
    const conns = await screen.findAllByTestId("connector");
    expect(conns).toHaveLength(6);
    expect(within(conns.find((c) => c.textContent?.includes("netdata"))!).getByText("disabled")).toBeInTheDocument();
    expect(within(conns.find((c) => c.textContent?.includes("cloudflare"))!).getByText("enabled")).toBeInTheDocument();
    const agents = screen.getAllByTestId("agent-row");
    expect(agents).toHaveLength(3);
    expect(agents[2]).toHaveTextContent("not detected");
    expect(screen.getByText("billing-enricher")).toBeInTheDocument();
    expect(screen.getAllByText(/\[redacted\]/).length).toBeGreaterThan(0);
  });
});

describe("401 handling (real API client)", () => {
  it("prompts for an operator token, keeps it in sessionStorage and retries with a bearer header", async () => {
    vi.stubEnv("MODE", "test");
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      const auth = (init?.headers as Record<string, string>)?.Authorization;
      if (auth !== "Bearer s3cret") return new Response("{}", { status: 401 });
      return new Response(JSON.stringify({ hosts: [] }), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);
    // Hosts also needs /entities; answer by path.
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const auth = (init?.headers as Record<string, string>)?.Authorization;
      if (auth !== "Bearer s3cret") return new Response("{}", { status: 401 });
      return new Response(JSON.stringify(url.includes("entities") ? { entities: [], edges: [] } : { hosts: [] }), {
        status: 200,
      });
    });

    at(<Hosts />);
    const input = await screen.findByLabelText("Operator token");
    expect(screen.getByText(/Operator token required/)).toBeInTheDocument();
    await userEvent.type(input, "s3cret");
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByText("No agent hosts")).toBeInTheDocument();
    expect(getToken()).toBe("s3cret");
    expect(localStorage.getItem("wayline.operatorToken")).toBeNull();
  });

  it("surfaces non-auth errors with a retry", async () => {
    vi.stubEnv("MODE", "test");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "internal error" }), { status: 500 })));
    at(<Hosts />);
    expect(await screen.findByRole("alert")).toHaveTextContent("internal error");
  });
});

describe("security overlays", () => {
  it("Overview shows a security posture panel linking to /security", async () => {
    at(<Overview />);
    const panel = await screen.findByLabelText("Security posture");
    expect(panel).toHaveTextContent("Active blocks");
    expect(panel).toHaveTextContent("Open incidents");
    expect(panel).toHaveTextContent("1/1");
    const names = await screen.findByTestId("overview-enforcers");
    expect(names).toHaveTextContent("edge-waf · enforce");
    expect(within(names).getByTitle("Edge firewall IP access rules (block)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open Security" })).toHaveAttribute("href", "/security");
  });

  it("Overview notes observe-only when no enforcer is registered", async () => {
    resetSecurityMock({ enforcers: [] });
    at(<Overview />);
    expect(await screen.findByText(/none \(observe-only\)/)).toBeInTheDocument();
  });

  it("Overview still renders when the security API is unavailable", async () => {
    const { api } = await import("../api");
    vi.spyOn(api.security, "overview").mockRejectedValue(new Error("503"));
    at(<Overview />);
    expect(await screen.findByText("Top domains health")).toBeInTheDocument();
    expect(screen.queryByLabelText("Security posture")).toBeNull();
    expect(screen.getByText("Security API unavailable")).toBeInTheDocument();
  });

  it("Flows badges flagged addresses and filters to flagged only", async () => {
    at(<Flows />);
    await screen.findAllByTestId("flow-row");
    const rows = await waitFor(() => {
      const r = screen.getAllByTestId("flow-row").filter((x) => within(x).queryByTestId("threat-badge"));
      expect(r.length).toBeGreaterThan(0);
      return r;
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toHaveTextContent("203.0.113.50");
    expect(rows[0]).toHaveTextContent("challenge");
    const btn = screen.getByRole("button", { name: "Flagged only" });
    await userEvent.click(btn);
    expect(btn).toHaveAttribute("aria-pressed", "true");
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(1));
  });

  it("Flows degrades gracefully without the security API", async () => {
    const { api } = await import("../api");
    vi.spyOn(api.security, "decisions").mockRejectedValue(new Error("503"));
    at(<Flows />);
    expect((await screen.findAllByTestId("flow-row")).length).toBe(5);
    expect(screen.queryByTestId("threat-badge")).toBeNull();
  });

  it("Flows takes an initial IP search from the URL", async () => {
    at(<Flows />, "/flows?ip=198.51.100.23");
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(1));
    expect(screen.getByLabelText("Search IP or observer")).toHaveValue("198.51.100.23");
  });

  it("Domains badges flagged domains and filters to flagged only", async () => {
    at(<Domains />);
    const rows = await screen.findAllByTestId("domain-row");
    const flagged = await waitFor(() => {
      const f = screen.getAllByTestId("domain-row").filter((r) => within(r).queryByTestId("threat-badge"));
      expect(f.length).toBeGreaterThan(0);
      return f;
    });
    expect(flagged.map((r) => r.textContent)).toEqual(expect.arrayContaining([expect.stringContaining("app.example.test")]));
    expect(flagged.length).toBeLessThan(rows.length);
    await userEvent.click(screen.getByRole("button", { name: "Flagged only" }));
    await waitFor(() => expect(screen.getAllByTestId("domain-row")).toHaveLength(flagged.length));
    expect(screen.queryByText("old.example.test")).toBeNull();
  });
});

describe("VPN compliance", () => {
  const node = (id: string, name: string, vpn?: MapNode["vpn"]) => ({ id, name, vpn }) as MapNode;

  it("lists non-compliant workloads first with their reason, and renders nothing without VPN data", () => {
    const sorted = vpnWorkloads([
      node("a", "alpha", { gateway: "gw", compliance: "compliant", tunnel_status: "up" }),
      node("b", "beta", { gateway: "gw", compliance: "non_compliant", tunnel_status: "down", reason: "enrolled pod is not running" }),
      node("c", "plain"),
    ]);
    expect(sorted.map((n) => n.id)).toEqual(["b", "a"]);
    const { unmount } = render(<VpnCompliance nodes={sorted} />);
    const rows = screen.getAllByTestId("vpn-row");
    expect(rows[0]).toHaveTextContent("beta");
    expect(rows[0]).toHaveTextContent("non-compliant");
    expect(rows[0]).toHaveTextContent("enrolled pod is not running");
    expect(screen.getByTestId("vpn-summary")).toHaveTextContent("1 of 2 non-compliant");
    unmount();
    const { container } = render(<VpnCompliance nodes={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
});
