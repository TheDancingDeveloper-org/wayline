import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api";
import { Domains, declaredChain, observedChain } from "../pages/Domains";
import { resetSecurityMock } from "../mock/security";
import type { EntitiesResponse, RequestTrace } from "../types";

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
});
