// Response shapes of Wayline's /api/v1 (internal/api/api.go, internal/model,
// pkg/plugin, internal/correlator). Keep in step with the Go side.

export type Direction = "ingress" | "egress" | "east_west";

export interface Entity {
  id: string;
  kind: string;
  name: string;
  zone_id?: string;
  labels?: Record<string, string>;
  source?: string;
  updated_at: string;
}

export interface RouteEdge {
  id: string;
  from_entity_id: string;
  to_entity_id: string;
  kind?: string;
  protocol?: string;
  port?: number;
  source?: string;
  observed: boolean;
  updated_at: string;
}

export interface AddressBinding {
  entity_id: string;
  ip: string;
  mac?: string;
  hostname?: string;
  iface?: string;
  source: string;
  priority: number;
  first_seen: string;
  last_seen: string;
}

export interface EntitiesResponse {
  entities: Entity[];
  edges: RouteEdge[];
  bindings: AddressBinding[];
}

/** Traffic map column, left to right (internal/correlator/map.go). */
export type MapTier = "internet" | "domain" | "edge" | "host" | "workload";

export type MapEdgeKind = "cloudflare_dns" | "cloudflare_tunnel" | "proxy_route" | "http_trace" | "flow";

export interface MapMetrics {
  requests: number;
  errors_5xx: number;
  bytes: number;
  flows: number;
  packets: number;
}

export interface MapHostMetrics {
  cpu_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  netdata_detected: boolean;
  netdata_url?: string;
  tcp_established: number;
}

export interface MapVPN {
  gateway: string;
  compliance?: "compliant" | "non_compliant" | string;
  tunnel_status?: string;
}

export interface MapNode {
  id: string;
  kind: string;
  name: string;
  source?: string;
  zone_id?: string;
  tier: MapTier;
  ips: string[];
  labels: Record<string, string>;
  metrics: MapMetrics;
  host_metrics?: MapHostMetrics;
  vpn?: MapVPN;
  active: boolean;
}

export interface MapEdge {
  id: string;
  from: string;
  to: string;
  kind: MapEdgeKind | string;
  declared: boolean;
  observed: boolean;
  requests: number;
  errors_5xx: number;
  bytes: number;
  flows: number;
  packets: number;
  protocols?: string[];
  top_ports?: number[];
}

export interface MapSummary {
  total_nodes: number;
  active_nodes: number;
  total_edges: number;
  external_flows: number;
  external_bytes: number;
}

/** /api/v1/map */
export interface MapResponse {
  since: string;
  until: string;
  nodes: MapNode[];
  edges: MapEdge[];
  summary: MapSummary;
}

export interface OverviewSummary {
  entities: number;
  domains: number;
  agents: number;
  plugins: number;
  anomalies: number;
  flow_bytes: number;
  flow_count: number;
  http_requests: number;
  http_errors: number;
  since: string;
  until: string;
}

export interface DomainSummary {
  host: string;
  requests: number;
  bytes: number;
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  last_seen: string;
}

export interface TraceHop {
  entity_id?: string;
  observer: string;
  side?: string;
  time: string;
  status?: number;
  joined_by?: "cf_ray" | "request_id" | "heuristic" | string;
}

export interface RequestTrace {
  id: string;
  host: string;
  path: string;
  hops: TraceHop[];
}

export interface FlowEvent {
  time: string;
  observer: string;
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  protocol: string;
  bytes: number;
  packets: number;
  duration_ms?: number;
  direction?: Direction;
  conn_count?: number;
}

export interface ObserverView {
  observer: string;
  flows: number;
  bytes: number;
  packets: number;
}

export interface DedupFlow {
  bucket: string;
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  protocol: string;
  bytes: number;
  packets: number;
  observers: string[];
  per_observer: ObserverView[];
}

/** /api/v1/flows: raw flows, or with dedup=true merged flows plus totals. */
export interface FlowsResponse {
  flows: FlowEvent[] | DedupFlow[];
  observer_totals?: Record<string, ObserverView>;
}

export interface HttpEvent {
  time: string;
  observer: string;
  side?: "edge" | "backend" | string;
  host: string;
  method: string;
  path: string;
  status: number;
  bytes: number;
  duration_ms?: number;
  client_ip?: string;
  upstream_ip?: string;
  request_id?: string;
  cf_ray?: string;
}

export interface HostMetricSnapshot {
  time: string;
  host: string;
  cpu_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  load1: number;
  net_rx_bytes: number;
  net_tx_bytes: number;
  disk_used_bytes: number;
  source?: string;
  conntrack_active?: number;
  tcp_established?: number;
  netdata_detected?: boolean;
  netdata_url?: string;
  extra?: Record<string, number>;
}

export interface HostSummary {
  latest: HostMetricSnapshot;
}

export interface AgentRecord {
  id: string;
  name: string;
  hostname?: string;
  version?: string;
  last_seen: string;
  netdata_detected?: boolean;
  netdata_url?: string;
}

export interface PluginRecord {
  id: string;
  kind: string;
  name: string;
  last_seen: string;
}

export interface ConnectorView {
  name: string;
  enabled: boolean;
}

export interface PluginsResponse {
  plugins: PluginRecord[];
  agents: AgentRecord[];
  connectors: ConnectorView[];
}

export interface Anomaly {
  id: number;
  kind: "dangling_dns" | "unmapped_host" | string;
  subject: string;
  detail?: string;
  severity?: string;
  detected_at: string;
}

/** Redacted server configuration (config.Config.Redacted). */
export interface ServerConfig {
  server: { listen: string; shutdown_timeout: number };
  storage: { path: string; retention_days: number };
  auth: {
    operator_token: string;
    trusted_proxy: { enabled: boolean; header: string; sources: string[] | null };
  };
  connectors: Record<
    string,
    { enabled: boolean; settings: Record<string, string>; secrets: Record<string, string> }
  >;
}

export type RangeKey = "15m" | "1h" | "24h" | "7d";
