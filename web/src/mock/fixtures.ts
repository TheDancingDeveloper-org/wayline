// Estate-agnostic mock data for `pnpm dev:mock` and the vitest suite. Every
// address is RFC 5737 / RFC 1918 documentation space and every name is under
// example.test; nothing here describes a real estate.
import type {
  Anomaly,
  DedupFlow,
  DomainSummary,
  EntitiesResponse,
  FlowEvent,
  FlowsResponse,
  HostSummary,
  HttpEvent,
  ObserverView,
  OverviewSummary,
  PluginsResponse,
  RequestTrace,
  ServerConfig,
} from "../types";

const MIN = 60_000;
const ago = (min: number): string => new Date(Date.now() - min * MIN).toISOString();

export const entities: EntitiesResponse = {
  entities: [
    { id: "dom-app", kind: "domain", name: "app.example.test", source: "cloudflare", updated_at: ago(5) },
    { id: "dom-blog", kind: "domain", name: "blog.example.test", source: "cloudflare", updated_at: ago(5) },
    { id: "dom-old", kind: "domain", name: "old.example.test", source: "cloudflare", updated_at: ago(5) },
    { id: "tun-1", kind: "tunnel", name: "edge-tunnel", source: "cloudflare", updated_at: ago(5) },
    { id: "proxy-edge", kind: "proxy", name: "edge-caddy", zone_id: "edge", source: "caddy", updated_at: ago(2) },
    { id: "host-edge", kind: "host", name: "edge-01", zone_id: "edge", labels: { ip: "203.0.113.10" }, source: "agent", updated_at: ago(1) },
    { id: "host-app", kind: "host", name: "app-01", zone_id: "lan", labels: { ip: "192.0.2.21" }, source: "agent", updated_at: ago(1) },
    { id: "host-nas", kind: "host", name: "nas-01", zone_id: "lan", labels: { ip: "192.0.2.40" }, source: "agent", updated_at: ago(1) },
    { id: "ts-laptop", kind: "host", name: "laptop", zone_id: "overlay", labels: { ip: "198.51.100.7" }, source: "tailscale", updated_at: ago(3) },
    { id: "ts-phone", kind: "host", name: "phone", zone_id: "overlay", labels: { ip: "198.51.100.8" }, source: "tailscale", updated_at: ago(3) },
    { id: "lan-printer", kind: "device", name: "printer", zone_id: "lan", labels: { ip: "192.0.2.77", mac: "02:00:5e:00:53:77" }, source: "opnsense", updated_at: ago(4) },
    { id: "svc-billing", kind: "service", name: "billing", source: "billing-enricher", updated_at: ago(8) },
    { id: "lan-tv", kind: "device", name: "living-room-tv", zone_id: "lan", labels: { ip: "192.0.2.88", mac: "02:00:5e:00:53:88" }, source: "opnsense", updated_at: ago(4) },
  ],
  edges: [
    { id: "e1", from_entity_id: "dom-app", to_entity_id: "tun-1", kind: "dns_tunnel", observed: false, source: "cloudflare", updated_at: ago(5) },
    { id: "e2", from_entity_id: "tun-1", to_entity_id: "proxy-edge", kind: "tunnel", observed: false, source: "cloudflare", updated_at: ago(5) },
    { id: "e3", from_entity_id: "proxy-edge", to_entity_id: "host-app", kind: "reverse_proxy", protocol: "http", port: 8080, observed: true, source: "caddy", updated_at: ago(2) },
    { id: "e4", from_entity_id: "dom-blog", to_entity_id: "proxy-edge", kind: "dns_proxy", observed: false, source: "cloudflare", updated_at: ago(5) },
    { id: "e5", from_entity_id: "proxy-edge", to_entity_id: "host-nas", kind: "reverse_proxy", protocol: "http", port: 2368, observed: true, source: "caddy", updated_at: ago(2) },
  ],
};

export const domains: DomainSummary[] = [
  { host: "app.example.test", requests: 48210, bytes: 912_000_000, status_2xx: 45800, status_3xx: 1900, status_4xx: 480, status_5xx: 30, last_seen: ago(0) },
  { host: "blog.example.test", requests: 12650, bytes: 301_000_000, status_2xx: 12200, status_3xx: 300, status_4xx: 140, status_5xx: 10, last_seen: ago(1) },
  { host: "old.example.test", requests: 214, bytes: 2_400_000, status_2xx: 20, status_3xx: 4, status_4xx: 10, status_5xx: 180, last_seen: ago(7) },
];

export const traces: RequestTrace[] = [
  {
    id: "trace-8f3a",
    host: "app.example.test",
    path: "/api/items",
    hops: [
      { entity_id: "dom-app", observer: "cloudflare", side: "edge", time: ago(1), status: 200, joined_by: "cf_ray" },
      { entity_id: "proxy-edge", observer: "caddy", side: "edge", time: ago(1), status: 200, joined_by: "cf_ray" },
      { entity_id: "host-app", observer: "traefik", side: "backend", time: ago(1), status: 200, joined_by: "request_id" },
    ],
  },
  {
    id: "trace-1c9d",
    host: "app.example.test",
    path: "/login",
    hops: [
      { entity_id: "dom-app", observer: "cloudflare", side: "edge", time: ago(4), status: 502, joined_by: "cf_ray" },
      { entity_id: "proxy-edge", observer: "caddy", side: "edge", time: ago(4), status: 502, joined_by: "heuristic" },
    ],
  },
  {
    id: "trace-77be",
    host: "blog.example.test",
    path: "/posts/hello",
    hops: [
      { entity_id: "dom-blog", observer: "cloudflare", side: "edge", time: ago(2), status: 200, joined_by: "cf_ray" },
      { entity_id: "proxy-edge", observer: "caddy", side: "edge", time: ago(2), status: 200, joined_by: "cf_ray" },
      { entity_id: "host-nas", observer: "nginx", side: "backend", time: ago(2), status: 200, joined_by: "heuristic" },
    ],
  },
];

export const httpEvents: HttpEvent[] = [
  { time: ago(1), observer: "caddy", side: "edge", host: "app.example.test", method: "GET", path: "/api/items", status: 200, bytes: 2048, duration_ms: 42, client_ip: "198.51.100.23", upstream_ip: "192.0.2.21", cf_ray: "8a1b2c3d4e5f-AMS" },
  { time: ago(4), observer: "caddy", side: "edge", host: "app.example.test", method: "POST", path: "/login", status: 502, bytes: 120, duration_ms: 3001, client_ip: "198.51.100.99", upstream_ip: "192.0.2.21" },
];

const flowBase: FlowEvent[] = [
  { time: ago(1), observer: "opnsense", src_ip: "198.51.100.23", dst_ip: "192.0.2.21", src_port: 51514, dst_port: 443, protocol: "tcp", bytes: 4_200_000, packets: 3100, direction: "ingress" },
  { time: ago(1), observer: "edge-01", src_ip: "198.51.100.23", dst_ip: "192.0.2.21", src_port: 51514, dst_port: 443, protocol: "tcp", bytes: 4_150_000, packets: 3090, direction: "ingress" },
  { time: ago(2), observer: "opnsense", src_ip: "192.0.2.88", dst_ip: "203.0.113.50", src_port: 40222, dst_port: 443, protocol: "tcp", bytes: 88_000_000, packets: 61000, direction: "egress" },
  { time: ago(3), observer: "opnsense", src_ip: "192.0.2.21", dst_ip: "192.0.2.40", src_port: 55000, dst_port: 2049, protocol: "tcp", bytes: 12_000_000, packets: 9000, direction: "east_west" },
  { time: ago(3), observer: "app-01", src_ip: "192.0.2.21", dst_ip: "192.0.2.40", src_port: 55000, dst_port: 2049, protocol: "tcp", bytes: 11_900_000, packets: 8950, direction: "east_west" },
  { time: ago(5), observer: "opnsense", src_ip: "198.51.100.7", dst_ip: "192.0.2.21", src_port: 39000, dst_port: 22, protocol: "tcp", bytes: 350_000, packets: 900, direction: "ingress" },
  { time: ago(6), observer: "opnsense", src_ip: "192.0.2.77", dst_ip: "203.0.113.99", src_port: 5353, dst_port: 53, protocol: "udp", bytes: 4_000, packets: 20, direction: "egress" },
];

export const flows: FlowEvent[] = flowBase;

export function dedupFlows(src: FlowEvent[]): FlowsResponse {
  const groups = new Map<string, FlowEvent[]>();
  for (const f of src) {
    const k = [f.protocol, f.src_ip, f.src_port, f.dst_ip, f.dst_port].join("|");
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }
  const totals: Record<string, ObserverView> = {};
  const out: DedupFlow[] = [];
  for (const g of groups.values()) {
    const per = new Map<string, ObserverView>();
    for (const f of g) {
      const v = per.get(f.observer) ?? { observer: f.observer, flows: 0, bytes: 0, packets: 0 };
      v.flows += 1;
      v.bytes += f.bytes;
      v.packets += f.packets;
      per.set(f.observer, v);
    }
    const views = [...per.values()].sort((a, b) => a.observer.localeCompare(b.observer));
    for (const v of views) {
      const t = totals[v.observer] ?? { observer: v.observer, flows: 0, bytes: 0, packets: 0 };
      t.flows += v.flows;
      t.bytes += v.bytes;
      t.packets += v.packets;
      totals[v.observer] = t;
    }
    const f0 = g[0]!;
    out.push({
      bucket: f0.time,
      src_ip: f0.src_ip,
      dst_ip: f0.dst_ip,
      src_port: f0.src_port,
      dst_port: f0.dst_port,
      protocol: f0.protocol,
      bytes: Math.max(...views.map((v) => v.bytes)),
      packets: Math.max(...views.map((v) => v.packets)),
      observers: views.map((v) => v.observer),
      per_observer: views,
    });
  }
  return { flows: out, observer_totals: totals };
}

const GB = 1024 ** 3;
export const hosts: HostSummary[] = [
  {
    latest: {
      time: ago(0), host: "edge-01", cpu_percent: 23.5, mem_used_bytes: 1.4 * GB, mem_total_bytes: 4 * GB, load1: 0.62,
      net_rx_bytes: 18_400_000, net_tx_bytes: 9_100_000, disk_used_bytes: 21 * GB, source: "netdata",
      conntrack_active: 1840, tcp_established: 612, netdata_detected: true, netdata_url: "http://203.0.113.10:19999",
    },
  },
  {
    latest: {
      time: ago(0), host: "app-01", cpu_percent: 61.2, mem_used_bytes: 11.2 * GB, mem_total_bytes: 16 * GB, load1: 2.41,
      net_rx_bytes: 7_800_000, net_tx_bytes: 21_600_000, disk_used_bytes: 180 * GB, source: "netdata",
      conntrack_active: 920, tcp_established: 301, netdata_detected: true, netdata_url: "http://192.0.2.21:19999",
    },
  },
  {
    latest: {
      time: ago(1), host: "nas-01", cpu_percent: 4.8, mem_used_bytes: 5.5 * GB, mem_total_bytes: 32 * GB, load1: 0.15,
      net_rx_bytes: 1_100_000, net_tx_bytes: 600_000, disk_used_bytes: 4200 * GB, source: "proc",
      conntrack_active: 120, tcp_established: 44, netdata_detected: false,
    },
  },
];

export const anomalies: Anomaly[] = [
  { id: 2, kind: "dangling_dns", subject: "old.example.test", detail: "CNAME target tunnel no longer exists", severity: "warning", detected_at: ago(30) },
  { id: 1, kind: "unmapped_host", subject: "192.0.2.199", detail: "Proxy upstream with no known entity", severity: "info", detected_at: ago(95) },
];

export const pluginsResponse: PluginsResponse = {
  connectors: [
    { name: "caddy", enabled: true },
    { name: "cloudflare", enabled: true },
    { name: "netdata", enabled: false },
    { name: "opnsense", enabled: true },
    { name: "tailscale", enabled: true },
    { name: "traefik", enabled: false },
  ],
  agents: [
    { id: "agent-edge", name: "edge-01", hostname: "edge-01", version: "v0.1.0", last_seen: ago(0), netdata_detected: true, netdata_url: "http://203.0.113.10:19999" },
    { id: "agent-app", name: "app-01", hostname: "app-01", version: "v0.1.0", last_seen: ago(0), netdata_detected: true, netdata_url: "http://192.0.2.21:19999" },
    { id: "agent-nas", name: "nas-01", hostname: "nas-01", version: "v0.1.0", last_seen: ago(12), netdata_detected: false },
  ],
  plugins: [{ id: "p-billing", kind: "external", name: "billing-enricher", last_seen: ago(8) }],
};

export const serverConfig: ServerConfig = {
  server: { listen: "0.0.0.0:8470", shutdown_timeout: 10_000_000_000 },
  storage: { path: "/data/wayline.db", retention_days: 30 },
  auth: { operator_token: "[redacted]", trusted_proxy: { enabled: false, header: "", sources: null } },
  connectors: {
    cloudflare: { enabled: true, settings: { account_id: "example-account" }, secrets: { api_token: "[redacted]" } },
    opnsense: { enabled: true, settings: { url: "https://192.0.2.1" }, secrets: { api_secret: "[redacted]" } },
  },
};

export function overview(since: string): OverviewSummary {
  const scale = { "15m": 0.02, "1h": 0.08, "24h": 1, "168h": 6.4 }[since] ?? 1;
  const reqs = domains.reduce((n, d) => n + d.requests, 0);
  const errs = domains.reduce((n, d) => n + d.status_5xx, 0);
  return {
    entities: entities.entities.length,
    domains: domains.length,
    agents: pluginsResponse.agents.length,
    plugins: pluginsResponse.plugins.length,
    anomalies: anomalies.length,
    flow_bytes: Math.round(2_400_000_000 * scale),
    flow_count: Math.round(182_000 * scale),
    http_requests: Math.round(reqs * scale),
    http_errors: Math.round(errs * scale),
    since: ago(0),
    until: ago(0),
  };
}

type Query = Record<string, string | number | boolean | undefined>;

/** Stands in for the server in mock mode. */
export async function mockFetch<T>(path: string, q: Query): Promise<T> {
  await Promise.resolve();
  let body: unknown;
  switch (path) {
    case "overview":
      body = overview(String(q.since ?? "24h"));
      break;
    case "entities":
      body = entities;
      break;
    case "domains":
      body = { domains };
      break;
    case "traces":
      body = { traces: q.host ? traces.filter((t) => t.host === q.host) : traces };
      break;
    case "flows": {
      const ip = typeof q.ip === "string" ? q.ip : "";
      const src = ip ? flows.filter((f) => f.src_ip === ip || f.dst_ip === ip) : flows;
      body = q.dedup === true || q.dedup === "true" ? dedupFlows(src) : { flows: src };
      break;
    }
    case "http":
      body = { events: q.host ? httpEvents.filter((e) => e.host === q.host) : httpEvents };
      break;
    case "hosts":
      body = { hosts };
      break;
    case "plugins":
      body = pluginsResponse;
      break;
    case "anomalies":
      body = { anomalies };
      break;
    case "config":
      body = serverConfig;
      break;
    default:
      throw new Error(`mock: unknown endpoint ${path}`);
  }
  return structuredClone(body) as T;
}
