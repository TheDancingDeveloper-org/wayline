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
  LogEntry,
  MapEdge,
  MapNode,
  MapResponse,
  ObserverView,
  OverviewSummary,
  OverviewPoint,
  PluginsResponse,
  RequestTrace,
  AllowlistEntry,
  EnforcerStatus,
  SecurityDecision,
  SecurityIncident,
  SecurityRule,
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
  bindings: [
    { entity_id: "host-app", ip: "192.0.2.21", source: "opnsense", priority: 10, first_seen: ago(600), last_seen: ago(1) },
    { entity_id: "lan-tv", ip: "192.0.2.88", source: "opnsense", priority: 5, first_seen: ago(600), last_seen: ago(4) },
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

const logAt = (seq: number, sec: number, level: LogEntry["level"], msg: string, attrs?: Record<string, unknown>): LogEntry => ({
  seq,
  time: new Date(Date.now() - sec * 1000).toISOString(),
  level,
  msg,
  attrs,
});

export const logEntries: LogEntry[] = [
  logAt(1, 120, "info", "server started", { listen: ":8080" }),
  logAt(2, 100, "info", "http request", { method: "POST", path: "/api/v1/ingest/flows", status: 202 }),
  logAt(3, 90, "info", "http request", { method: "GET", path: "/readyz", status: 200 }),
  logAt(4, 80, "info", "http request", { method: "POST", path: "/api/v1/agents/heartbeat", status: 204 }),
  logAt(5, 60, "warn", "connector slow", { connector: "edge-proxy", took_ms: 2400 }),
  logAt(6, 40, "error", "enforcer unreachable", { enforcer: "edge-fw", err: "connection refused" }),
  logAt(7, 20, "info", "incident opened", { ip: "198.51.100.99", rule: "auth-bruteforce" }),
  logAt(8, 5, "debug", "retention sweep", { removed: 0 }),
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
    direction_totals: scaleDirection(scale),
    http_status: {
      s2xx: Math.round(domains.reduce((n, d) => n + d.status_2xx, 0) * scale),
      s3xx: Math.round(domains.reduce((n, d) => n + d.status_3xx, 0) * scale),
      s4xx: Math.round(domains.reduce((n, d) => n + d.status_4xx, 0) * scale),
      s5xx: Math.round(errs * scale),
      avg_duration_ms: 87.4,
    },
    series: overviewSeries(scale),
    top_talkers: topTalkers(scale),
    entity_counts: {
      by_source: { cloudflare: 4, agent: 3, tailscale: 2, opnsense: 2, caddy: 1, "billing-enricher": 1 },
      by_kind: { domain: 3, host: 5, device: 2, tunnel: 1, proxy: 1, service: 1 },
    },
  };
}

function scaleDirection(scale: number) {
  const s = (n: number) => Math.round(n * scale);
  return {
    ingress_bytes: s(1_150_000_000), egress_bytes: s(820_000_000), east_west_bytes: s(430_000_000),
    ingress_flows: s(96_000), egress_flows: s(61_000), east_west_flows: s(25_000),
  };
}

/** 24 time buckets with a daytime bulge, deterministic so tests stay stable. */
function overviewSeries(scale: number): OverviewPoint[] {
  return Array.from({ length: 24 }, (_, i) => {
    const wave = 0.55 + 0.45 * Math.sin(((i - 6) / 24) * Math.PI * 2);
    const ingress = Math.round(60_000_000 * wave * scale);
    const egress = Math.round(40_000_000 * (0.6 + 0.4 * Math.cos((i / 24) * Math.PI * 2)) * scale);
    const reqs = Math.round(3_000 * wave * scale);
    return {
      time: new Date(Date.now() - (23 - i) * 60 * MIN).toISOString(),
      flow_bytes: ingress + egress,
      ingress_bytes: ingress,
      egress_bytes: egress,
      http_requests: reqs,
      http_errors: i % 7 === 3 ? Math.round(reqs * 0.04) : Math.round(reqs * 0.002),
    };
  });
}

function topTalkers(scale: number) {
  const s = (n: number) => Math.round(n * scale);
  return [
    { entity_id: "lan-tv", name: "living-room-tv", kind: "device", ip: "192.0.2.88", direction: "egress", bytes: s(88_000_000), flows: s(1_200) },
    { entity_id: "host-app", name: "app-01", kind: "host", ip: "192.0.2.21", direction: "ingress", bytes: s(54_000_000), flows: s(9_800) },
    { entity_id: "host-nas", name: "nas-01", kind: "host", ip: "192.0.2.40", direction: "east_west", bytes: s(12_000_000), flows: s(430) },
    { ip: "198.51.100.23", direction: "ingress", bytes: s(4_200_000), flows: s(310),
      top_ports: [{ port: "tcp/563", bytes: s(4_200_000), flows: s(310) }],
      targets: [{ entity_id: "host-app", name: "app-01", kind: "host", ip: "192.0.2.21", bytes: s(4_200_000), flows: s(310) }] },
    { entity_id: "ts-laptop", name: "laptop", kind: "host", ip: "198.51.100.7", direction: "ingress", bytes: s(350_000), flows: s(12) },
  ];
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
    case "map":
      body = mapResponse;
      break;
    case "domains":
      body = { domains };
      break;
    case "traces":
      body = { traces: q.host ? traces.filter((t) => t.host === q.host) : traces };
      break;
    case "flows": {
      const ip = typeof q.ip === "string" ? q.ip : "";
      const dir = typeof q.direction === "string" ? q.direction : "";
      const src = flows.filter((f) => (!ip || f.src_ip === ip || f.dst_ip === ip) && (!dir || f.direction === dir));
      body = q.dedup === true || q.dedup === "true" ? dedupFlows(src) : { flows: src };
      break;
    }
    case "http":
      body = { events: q.host ? httpEvents.filter((e) => e.host === q.host) : httpEvents };
      break;
    case "logs": {
      const rank = { debug: 0, info: 1, warn: 2, error: 3 } as const;
      const min = typeof q.level === "string" && q.level in rank ? rank[q.level as keyof typeof rank] : 0;
      const needle = typeof q.q === "string" ? q.q.toLowerCase() : "";
      const noIngest = q.exclude_ingest === true || q.exclude_ingest === "true";
      const ingest = (e: LogEntry) => /\/api\/v1\/ingest\/|\/readyz|\/api\/v1\/agents\/heartbeat/.test(JSON.stringify(e.attrs ?? {}));
      const out = logEntries.filter(
        (e) =>
          rank[e.level] >= min &&
          (!needle || `${e.msg} ${JSON.stringify(e.attrs ?? {})}`.toLowerCase().includes(needle)) &&
          !(noIngest && ingest(e)),
      );
      body = { entries: typeof q.limit === "number" ? out.slice(-q.limit) : out };
      break;
    }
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

const zeroMetrics = { requests: 0, errors_5xx: 0, bytes: 0, flows: 0, packets: 0 };
type MockNode = Omit<MapNode, "metrics" | "ips" | "labels" | "active"> & Partial<MapNode>;
const mapNode = (n: MockNode): MapNode => ({
  ips: [],
  labels: {},
  active: false,
  ...n,
  metrics: { ...zeroMetrics, ...n.metrics },
});
const declared = (id: string, from: string, to: string, kind: string): MapEdge => ({
  id, from, to, kind, declared: true, observed: false, requests: 0, errors_5xx: 0, bytes: 0, flows: 0, packets: 0,
});
const observed = (kind: string, from: string, to: string, m: Partial<MapEdge>): MapEdge => ({
  id: `${kind}:${from}->${to}`, from, to, kind, declared: false, observed: true,
  requests: 0, errors_5xx: 0, bytes: 0, flows: 0, packets: 0, ...m,
});
const hostMetrics = (host: string) => {
  const h = hosts.find((x) => x.latest.host === host)!.latest;
  return {
    cpu_percent: h.cpu_percent, mem_used_bytes: h.mem_used_bytes, mem_total_bytes: h.mem_total_bytes,
    netdata_detected: !!h.netdata_detected, netdata_url: h.netdata_url, tcp_established: h.tcp_established ?? 0,
  };
};

/** /api/v1/map for the mock estate above. */
export const mapResponse: MapResponse = (() => {
  const nodes: MapNode[] = [
    mapNode({ id: "internet:wan", kind: "internet", name: "Internet", source: "wayline", tier: "internet", active: true,
      metrics: { ...zeroMetrics, requests: 60_860, errors_5xx: 40, flows: 3, bytes: 92_204_000, packets: 64_120 } }),
    mapNode({ id: "dom-app", kind: "domain", name: "app.example.test", source: "cloudflare", tier: "domain", active: true,
      metrics: { ...zeroMetrics, requests: 48_210, errors_5xx: 30, bytes: 912_000_000 } }),
    mapNode({ id: "dom-blog", kind: "domain", name: "blog.example.test", source: "cloudflare", tier: "domain", active: true,
      metrics: { ...zeroMetrics, requests: 12_650, errors_5xx: 10, bytes: 301_000_000 } }),
    mapNode({ id: "dom-old", kind: "domain", name: "old.example.test", source: "cloudflare", tier: "domain" }),
    mapNode({ id: "tun-1", kind: "tunnel", name: "edge-tunnel", source: "cloudflare", tier: "edge", active: true }),
    mapNode({ id: "proxy-edge", kind: "proxy", name: "edge-caddy", zone_id: "edge", source: "caddy", tier: "edge", active: true,
      metrics: { ...zeroMetrics, requests: 3, errors_5xx: 1, bytes: 2_168 } }),
    mapNode({ id: "host-edge", kind: "host", name: "edge-01", zone_id: "edge", source: "agent", tier: "host", active: true,
      ips: ["203.0.113.10"], labels: { ip: "203.0.113.10" }, host_metrics: hostMetrics("edge-01") }),
    mapNode({ id: "ts-laptop", kind: "host", name: "laptop", zone_id: "overlay", source: "tailscale", tier: "host", active: true,
      ips: ["198.51.100.7"], labels: { ip: "198.51.100.7" }, metrics: { ...zeroMetrics, flows: 1, bytes: 350_000, packets: 900 } }),
    mapNode({ id: "ts-phone", kind: "host", name: "phone", zone_id: "overlay", source: "tailscale", tier: "host",
      ips: ["198.51.100.8"], labels: { ip: "198.51.100.8" },
      threat: { status: "blocked", category: "listed-by-feed", source: "intel-feed", action: "block",
        expires_at: new Date(Date.now() + 5 * 3_600_000).toISOString(), url: "https://intel.example.test/ip/198.51.100.8" } }),
    mapNode({ id: "host-app", kind: "host", name: "app-01", zone_id: "lan", source: "agent", tier: "host", active: true,
      ips: ["192.0.2.21"], labels: { ip: "192.0.2.21" }, host_metrics: hostMetrics("app-01"),
      metrics: { ...zeroMetrics, requests: 2, errors_5xx: 1, flows: 3, bytes: 16_550_000, packets: 13_000 } }),
    mapNode({ id: "host-nas", kind: "host", name: "nas-01", zone_id: "lan", source: "agent", tier: "host", active: true,
      ips: ["192.0.2.40"], labels: { ip: "192.0.2.40" }, host_metrics: hostMetrics("nas-01"),
      metrics: { ...zeroMetrics, requests: 1, flows: 1, bytes: 12_000_000, packets: 9_000 } }),
    mapNode({ id: "lan-printer", kind: "device", name: "printer", zone_id: "lan", source: "opnsense", tier: "workload", active: true,
      ips: ["192.0.2.77"], labels: { ip: "192.0.2.77", mac: "02:00:5e:00:53:77" }, metrics: { ...zeroMetrics, flows: 1, bytes: 4_000, packets: 20 } }),
    mapNode({ id: "lan-tv", kind: "device", name: "living-room-tv", zone_id: "lan", source: "opnsense", tier: "workload", active: true,
      ips: ["192.0.2.88"], labels: { ip: "192.0.2.88", mac: "02:00:5e:00:53:88" }, metrics: { ...zeroMetrics, flows: 1, bytes: 88_000_000, packets: 61_000 } }),
    mapNode({ id: "container:vpn-dl", kind: "container", name: "downloader", source: "egressy", tier: "workload", active: true,
      ips: ["192.0.2.120"], labels: { vpn_gateway: "egressy", vpn_compliance: "compliant", vpn_tunnel_status: "up" },
      vpn: { gateway: "egressy", compliance: "compliant", tunnel_status: "up" } }),
    mapNode({ id: "container:vpn-leaky", kind: "container", name: "leaky-client", source: "egressy", tier: "workload", active: true,
      ips: ["192.0.2.121"], labels: { vpn_gateway: "egressy", vpn_compliance: "non_compliant", vpn_tunnel_status: "down" },
      vpn: { gateway: "egressy", compliance: "non_compliant", tunnel_status: "down", reason: "enrolled pod is not running" } }),
    mapNode({ id: "svc-billing", kind: "service", name: "billing", source: "billing-enricher", tier: "workload" }),
  ];
  const edges: MapEdge[] = [
    declared("e1", "dom-app", "tun-1", "cloudflare_tunnel"),
    declared("e2", "tun-1", "proxy-edge", "cloudflare_tunnel"),
    declared("e3", "proxy-edge", "host-app", "proxy_route"),
    declared("e4", "dom-blog", "proxy-edge", "cloudflare_dns"),
    declared("e5", "proxy-edge", "host-nas", "proxy_route"),
    observed("http_trace", "internet:wan", "dom-app", { requests: 48_210, errors_5xx: 30, bytes: 912_000_000 }),
    observed("http_trace", "internet:wan", "dom-blog", { requests: 12_650, errors_5xx: 10, bytes: 301_000_000 }),
    observed("http_trace", "dom-app", "proxy-edge", { requests: 2, errors_5xx: 1, bytes: 2_168 }),
    observed("http_trace", "proxy-edge", "host-app", { requests: 2, errors_5xx: 1, bytes: 2_168 }),
    observed("http_trace", "dom-blog", "proxy-edge", { requests: 1, bytes: 900 }),
    observed("http_trace", "proxy-edge", "host-nas", { requests: 1, bytes: 900 }),
    observed("flow", "internet:wan", "host-app", { flows: 1, bytes: 4_200_000, packets: 3_100, protocols: ["tcp"], top_ports: [443] }),
    observed("flow", "internet:wan", "lan-tv", { flows: 1, bytes: 88_000_000, packets: 61_000, protocols: ["tcp"], top_ports: [443] }),
    observed("flow", "internet:wan", "lan-printer", { flows: 1, bytes: 4_000, packets: 20, protocols: ["udp"], top_ports: [53] }),
    observed("flow", "host-app", "host-nas", { flows: 1, bytes: 12_000_000, packets: 9_000, protocols: ["tcp"], top_ports: [2049] }),
    observed("flow", "ts-laptop", "host-app", { flows: 1, bytes: 350_000, packets: 900, protocols: ["tcp"], top_ports: [22] }),
  ];
  return {
    since: ago(24 * 60),
    until: ago(0),
    nodes,
    edges,
    summary: {
      total_nodes: nodes.length,
      active_nodes: nodes.filter((n) => n.active).length,
      total_edges: edges.length,
      external_flows: 3,
      external_bytes: 92_204_000,
    },
  };
})();

// ---- Security fixtures (vendor-agnostic: sources are plain names) ----

const soon = (min: number): string => new Date(Date.now() + min * MIN).toISOString();

export const securityRules: SecurityRule[] = [
  { id: "multi-domain-scan", name: "Multi-domain scanner", description: "One address probing several domains for sensitive paths.",
    category: "scanner", enabled: true, mode: "approve", window_sec: 300, threshold: 20, min_domains: 2, action: "block", ttl_sec: 3600, updated_at: ago(600) },
  { id: "auth-burst", name: "Auth failure burst", description: "Many 401/403 responses from one address.",
    category: "bruteforce", enabled: true, mode: "observe", window_sec: 120, threshold: 30, action: "challenge", ttl_sec: 1800, updated_at: ago(600) },
  { id: "error-storm", name: "5xx storm", description: "An address that keeps triggering server errors.",
    category: "abuse", enabled: false, mode: "observe", window_sec: 300, threshold: 50, action: "block", ttl_sec: 0, updated_at: ago(600) },
];

export const securityIncidents: SecurityIncident[] = [
  { id: "inc-1", rule_id: "multi-domain-scan", category: "scanner", severity: "critical", source: "wayline-detector", target: "198.51.100.23",
    status: "open", summary: "198.51.100.23 probed 2 domains for sensitive paths (46 hits in 5m)",
    domains: ["app.example.test", "blog.example.test", "api.example.test"], hosts: ["edge-01", "app-01"],
    sample_paths: ["/.env", "/wp-login.php", "/.git/config", "/admin"],
    hit_count: 46, first_seen: ago(9), last_seen: ago(1) },
  { id: "inc-2", rule_id: "auth-burst", category: "bruteforce", severity: "medium", source: "wayline-detector", target: "203.0.113.200",
    status: "open", summary: "203.0.113.200 failed authentication 41 times in 2m",
    domains: ["app.example.test"], hosts: ["app-01"], sample_paths: ["/login", "/api/session"], hit_count: 41, first_seen: ago(30), last_seen: ago(28) },
  { id: "inc-3", rule_id: "multi-domain-scan", category: "scanner", severity: "high", source: "wayline-detector", target: "198.51.100.8",
    status: "enforced", summary: "198.51.100.8 flagged by an external feed", domains: ["blog.example.test"], hosts: ["nas-01"], sample_paths: ["/xmlrpc.php"],
    hit_count: 12, first_seen: ago(180), last_seen: ago(120), decision_id: "dec-2", external_url: "https://intel.example.test/ip/198.51.100.8" },
  { id: "inc-4", rule_id: "error-storm", category: "abuse", severity: "low", source: "wayline-detector", target: "203.0.113.77",
    status: "dismissed", summary: "203.0.113.77 caused 55 5xx responses", domains: ["old.example.test"], sample_paths: ["/search?q=%"],
    hit_count: 55, first_seen: ago(1500), last_seen: ago(1490) },
];

export const securityDecisions: SecurityDecision[] = [
  { id: "dec-1", target: "203.0.113.150", scope: "ip", action: "block", source: "operator", reason: "Manual block after abuse report", category: "manual",
    simulated: false, status: "active", created_at: ago(40), expires_at: soon(20), domains: ["app.example.test"], hosts: ["app-01"],
    receipts: [{ id: "rc-1", decision_id: "dec-1", enforcer: "edge-waf", status: "applied", external_id: "edge-rule-17", updated_at: ago(40) }] },
  { id: "dec-2", target: "198.51.100.8", scope: "ip", action: "block", source: "intel-feed", reason: "Listed by threat feed", category: "listed-by-feed",
    simulated: false, status: "active", created_at: ago(120), expires_at: soon(300), external_url: "https://intel.example.test/ip/198.51.100.8", incident_id: "inc-3",
    receipts: [{ id: "rc-2", decision_id: "dec-2", enforcer: "edge-waf", status: "failed", error: "upstream rejected the rule", updated_at: ago(119) }] },
  { id: "dec-3", target: "203.0.113.48/28", scope: "cidr", action: "challenge", source: "wayline-detector", rule_id: "auth-burst", reason: "Credential stuffing range", category: "bruteforce",
    simulated: true, status: "active", created_at: ago(15), expires_at: soon(45),
    receipts: [{ id: "rc-3", decision_id: "dec-3", enforcer: "edge-waf", status: "dry_run", updated_at: ago(15) }] },
  { id: "dec-5", target: "203.0.113.61", scope: "ip", action: "block", source: "operator", reason: "Multi-domain scanner, blocked until revoked", category: "scanner",
    simulated: false, status: "active", created_at: ago(5), domains: ["app.example.test", "blog.example.test", "api.example.test"], hosts: ["edge-01", "app-01"],
    receipts: [{ id: "rc-5", decision_id: "dec-5", enforcer: "edge-waf", status: "applied", external_id: "edge-rule-21", updated_at: ago(5) }] },
  { id: "dec-4", target: "203.0.113.9", scope: "ip", action: "block", source: "wayline-detector", rule_id: "multi-domain-scan", reason: "Scanner", category: "scanner",
    simulated: false, status: "expired", created_at: ago(3000), expires_at: ago(2000), receipts: [] },
];

export const securityAllowlist: AllowlistEntry[] = [
  { id: "al-1", cidr: "10.0.0.0/8", comment: "private range (built in)", source: "config", created_at: ago(5000) },
  { id: "al-2", cidr: "192.168.0.0/16", comment: "private range (built in)", source: "config", created_at: ago(5000) },
  { id: "al-3", cidr: "198.51.100.7", comment: "operator laptop", source: "operator", created_at: ago(1000) },
];

export const securityEnforcers: EnforcerStatus[] = [
  { name: "edge-waf", healthy: true, mode: "enforce", scopes: ["ip", "cidr"], actions: ["block", "challenge"], active_count: 2, description: "Edge firewall IP access rules (block)", last_checked: ago(1) },
];
