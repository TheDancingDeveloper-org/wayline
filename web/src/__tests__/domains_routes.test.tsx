import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api";
import { Domains, declaredChain, observedChain } from "../pages/Domains";
import { resetSecurityMock } from "../mock/security";
import type { EntitiesResponse, RequestTrace, SecurityIncident } from "../types";

const at = "2026-03-10T12:00:00Z";
const ent = (id: string, kind: string, name: string) => ({ id, kind, name, source: "t", updated_at: at });
const edge = (id: string, from: string, to: string) => ({
  id, from_entity_id: from, to_entity_id: to, kind: "cloudflare_dns", protocol: "https", port: 0, source: "t", updated_at: at,
});

const topo = {
  entities: [
    ent("w-root", "domain", "*.example.com"),
    ent("w-bar", "domain", "*.bar.example.com"),
    ent("d-exact", "domain", "exact.example.com"),
    ent("proxy", "edge_proxy", "edge-caddy"),
    ent("ip", "address", "203.0.113.9"),
    ent("up", "upstream", "app-01"),
  ],
  edges: [edge("e1", "w-root", "ip"), edge("e2", "w-bar", "proxy"), edge("e3", "proxy", "up")],
} as unknown as EntitiesResponse;

describe("declaredChain wildcard DNS", () => {
  it("matches the closest wildcard parent", () => {
    expect(declaredChain("foo.bar.example.com", topo).map((e) => e.name)).toEqual(["*.bar.example.com", "edge-caddy", "app-01"]);
  });
  it("walks up to a broader wildcard", () => {
    expect(declaredChain("foo.example.com", topo).map((e) => e.name)).toEqual(["*.example.com", "203.0.113.9"]);
  });
  it("falls back to wildcard when the exact entity has no edges", () => {
    expect(declaredChain("exact.example.com", topo).map((e) => e.name)).toEqual(["*.example.com", "203.0.113.9"]);
  });
  it("returns [] with no exact or wildcard match", () => {
    expect(declaredChain("foo.other.org", topo)).toEqual([]);
  });
});

const trace = (id: string, host: string, hops: [string | undefined, string, string][]): RequestTrace => ({
  id, host, path: "/",
  hops: hops.map(([entity_id, observer, time]) => ({ entity_id, observer, time })),
});

describe("observedChain", () => {
  it("uses the newest trace, mapping entity ids to names and falling back to the observer", () => {
    const traces = [
      trace("old", "x.test", [[undefined, "stale", "2026-03-10T10:00:00Z"]]),
      trace("new", "x.test", [
        ["proxy", "caddy", "2026-03-10T11:00:00Z"],
        [undefined, "upstream-obs", "2026-03-10T11:00:01Z"],
      ]),
    ];
    expect(observedChain("x.test", traces, topo)).toEqual(["edge-caddy", "upstream-obs"]);
    expect(observedChain("y.test", traces, topo)).toEqual([]);
  });
});

describe("Domains page route display", () => {
  beforeEach(() => {
    vi.stubEnv("MODE", "mock");
    resetSecurityMock();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  function mockApi(hosts: string[], traces: RequestTrace[]) {
    const summary = (host: string) => ({
      host, requests: 5, status_2xx: 5, status_3xx: 0, status_4xx: 0, status_5xx: 0, last_seen: at,
    });
    vi.spyOn(api, "domains").mockResolvedValue({ domains: hosts.map(summary) } as never);
    vi.spyOn(api, "entities").mockResolvedValue(topo);
    vi.spyOn(api, "traces").mockResolvedValue({ traces } as never);
    render(
      <MemoryRouter>
        <Domains />
      </MemoryRouter>,
    );
  }

  it("renders the wildcard DNS route for a subdomain", async () => {
    mockApi(["foo.bar.example.com"], []);
    const route = await screen.findByLabelText("Route for foo.bar.example.com");
    expect(route).toHaveTextContent("*.bar.example.com");
    expect(route).toHaveTextContent("app-01");
    expect(route).not.toHaveTextContent("No declared route");
  });

  it("shows an observed route badge when only traces exist", async () => {
    mockApi(["seen.other.org", "none.other.org"], [
      trace("t1", "seen.other.org", [
        ["proxy", "caddy", "2026-03-10T11:00:00Z"],
        [undefined, "upstream-obs", "2026-03-10T11:00:01Z"],
      ]),
    ]);
    const seen = await screen.findByLabelText("Route for seen.other.org");
    expect(within(seen).getByText("observed")).toBeInTheDocument();
    expect(seen).toHaveTextContent("edge-caddy");
    expect(seen).toHaveTextContent("upstream-obs");
    expect(seen).not.toHaveTextContent("No declared route");
    expect(screen.getByLabelText("Route for none.other.org")).toHaveTextContent("No declared route");
  });

  it("opens flagged events from the flagged badge, even with zero traces, and switches tabs", async () => {
    const inc: SecurityIncident = {
      id: "inc-x", rule_id: "path-probe-x", category: "scanner", severity: "high", source: "local-detector",
      target: "198.51.100.77", target_host: "scanner.example.net", status: "open",
      summary: "198.51.100.77 probed sensitive paths", domains: ["flag.other.org"], hosts: ["edge-01"],
      sample_paths: ["/.env", "/wp-login.php"], hit_count: 12, first_seen: "2026-03-10T11:00:00Z", last_seen: "2026-03-10T11:30:00Z",
    };
    vi.spyOn(api.security, "incidents").mockResolvedValue({ incidents: [inc] });
    vi.spyOn(api.security, "decisions").mockResolvedValue({ decisions: [] });
    mockApi(["flag.other.org", "clean.other.org"], []);
    const user = userEvent.setup();
    const badge = await screen.findByRole("button", { name: "View 1 flagged events for flag.other.org" });
    expect(screen.queryByRole("button", { name: /clean.other.org flagged/ })).toBeNull();
    await user.click(badge);
    const panel = await screen.findByRole("list", { name: "Flagged events" });
    expect(panel).toHaveTextContent("198.51.100.77");
    expect(panel).toHaveTextContent("scanner.example.net");
    expect(panel).toHaveTextContent("path-probe-x");
    expect(panel).toHaveTextContent("198.51.100.77 probed sensitive paths");
    expect(panel).toHaveTextContent("/.env");
    expect(panel).toHaveTextContent("/wp-login.php");
    expect(panel).toHaveTextContent(new Date("2026-03-10T11:00:00Z").toLocaleString());
    expect(panel).toHaveTextContent(new Date("2026-03-10T11:30:00Z").toLocaleString());
    expect(within(panel).getByRole("link", { name: "Open in Security" })).toHaveAttribute("href", "/security?q=flag.other.org&status=all");
    expect(within(panel).getByRole("link", { name: "View flows" })).toHaveAttribute("href", "/flows?ip=198.51.100.77");

    await user.click(screen.getByRole("tab", { name: "Request traces (0)" }));
    expect(screen.getByText(/No stitched traces/)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Flagged events" })).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Flagged events (1)" }));
    expect(screen.getByRole("list", { name: "Flagged events" })).toBeInTheDocument();
  });
});
