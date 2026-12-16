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
  /** Human-readable explanation for `compliance`, when the plugin reports one. */
  reason?: string;
}

export interface MapNode {
  id: string;
  kind: string;
  name: string;
  source?: string;
  zone_id?: string;
  tier: MapTier;
  ips: string[];
  /** Reverse-DNS name for an address node that has no richer name. */
  hostname?: string;
  labels: Record<string, string>;
  metrics: MapMetrics;
  host_metrics?: MapHostMetrics;
  vpn?: MapVPN;
  /** Threat verdict from an active security decision or generic annotations (internal/correlator/threat.go). */
  threat?: MapThreat;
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
  /** Deep-overview fields (internal/model OverviewSummary). Older servers omit them. */
  direction_totals?: DirectionTotals;
  http_status?: HttpStatusTotals;
  series?: OverviewPoint[];
  top_talkers?: TopTalker[];
  entity_counts?: EntityCounts;
}

export interface DirectionTotals {
  ingress_bytes: number;
  egress_bytes: number;
  east_west_bytes: number;
  ingress_flows: number;
  egress_flows: number;
  east_west_flows: number;
}

export interface HttpStatusTotals {
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  avg_duration_ms: number;
}

/** One time bucket of the overview series. */
export interface OverviewPoint {
  time: string;
  flow_bytes: number;
  ingress_bytes: number;
  egress_bytes: number;
  http_requests: number;
  http_errors: number;
}

export interface TopTalker {
  entity_id?: string;
  name?: string;
  kind?: string;
  ip: string;
  /** Reverse-DNS name, present only when no entity name is known. */
  hostname?: string;
  direction: Direction | string;
  bytes: number;
  flows: number;
  /** Estate addresses this talker exchanged the most bytes with. */
  targets?: TalkerTarget[];
  /** Service ports used, busiest first, written protocol/port. */
  top_ports?: TalkerPort[];
}

export interface TalkerTarget {
  entity_id?: string;
  name?: string;
  kind?: string;
  ip: string;
  /** Reverse-DNS name, present only when no entity name is known. */
  hostname?: string;
  bytes: number;
  flows: number;
}

export interface TalkerPort {
  port: string;
  bytes: number;
  flows: number;
}

export interface EntityCounts {
  by_source: Record<string, number>;
  by_kind: Record<string, number>;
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
  /** Reverse-DNS names, absent for addresses discovery already names. */
  src_host?: string;
  dst_host?: string;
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
  src_host?: string;
  dst_host?: string;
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

// ---- Security (pkg/plugin/security.go, internal/api/security.go) ----

export type RuleMode = "observe" | "approve" | "enforce";
export type DecisionAction = "block" | "challenge" | "watch";
export type IncidentStatus = "open" | "approved" | "enforced" | "dismissed" | "allowlisted";
export type DecisionStatus = "active" | "expired" | "revoked";
export type ReceiptStatus = "applied" | "dry_run" | "failed" | "revoked";
export type Severity = "low" | "medium" | "high" | "critical";

/** Threat verdict on a map node. `source` is whatever the decision names; never a fixed vendor. */
export interface MapThreat {
  status: string;
  category?: string;
  source?: string;
  action?: string;
  expires_at?: string;
  simulated?: boolean;
  url?: string;
}

export interface SecurityRule {
  id: string;
  name: string;
  description?: string;
  category: string;
  enabled: boolean;
  mode: RuleMode;
  window_sec: number;
  threshold: number;
  min_domains?: number;
  action: "block" | "challenge";
  ttl_sec: number;
  updated_at: string;
}

/** A rule a plugin reports; Wayline only shows it, never edits it. */
export interface ExternalSecurityRule {
  id: string;
  source: string;
  /** Group the rule belongs to. A rule whose category is "collection" describes the group itself. */
  collection?: string;
  name: string;
  description?: string;
  category?: string;
  version?: string;
  enabled: boolean;
  read_only: boolean;
  updated_at: string;
}

export interface SecurityIncident {
  id: string;
  rule_id: string;
  category: string;
  severity: Severity;
  source: string;
  target: string;
  /** Reverse-DNS name when the target is a single address. */
  target_host?: string;
  status: IncidentStatus;
  summary: string;
  note?: string;
  domains: string[];
  /** Hosts or edges the traffic crossed. */
  hosts?: string[];
  sample_paths: string[];
  hit_count: number;
  first_seen: string;
  last_seen: string;
  decision_id?: string;
  external_url?: string;
}

export interface EnforcementReceipt {
  id: string;
  decision_id: string;
  enforcer: string;
  status: ReceiptStatus;
  external_id?: string;
  error?: string;
  updated_at: string;
}

export interface SecurityDecision {
  id: string;
  target: string;
  /** Reverse-DNS name when the target is a single address. */
  target_host?: string;
  scope: "ip" | "cidr";
  action: DecisionAction;
  source: string;
  rule_id?: string;
  incident_id?: string;
  reason?: string;
  category?: string;
  simulated: boolean;
  status: DecisionStatus;
  created_at: string;
  /** Absent for a permanent decision, which only a revoke or allowlist lifts. */
  expires_at?: string;
  domains?: string[];
  hosts?: string[];
  revoked_at?: string;
  external_url?: string;
  receipts: EnforcementReceipt[];
}

export interface AllowlistEntry {
  id: string;
  cidr: string;
  /** Reverse-DNS name when the entry is a single address. */
  host?: string;
  comment?: string;
  /** "operator" entries can be removed; "config" entries are protected. */
  source: string;
  created_at: string;
}

/** A suppression rule: matching incidents are dismissed instead of raised. Not the allowlist, which keeps an address from being blocked. */
export interface SecurityIgnoreRule {
  id: string;
  name: string;
  reason?: string;
  enabled: boolean;
  /** "operator" rules are editable here; "config" rules come from configuration. */
  source: "operator" | "config";
  rule_id?: string;
  incident_source?: string;
  target_cidrs: string[];
  host_prefixes: string[];
  dest_cidrs: string[];
  dest_ports: number[];
  domains: string[];
  path_prefixes: string[];
  expires_at?: string;
  match_count: number;
  last_matched_at?: string;
  created_at: string;
  updated_at: string;
}

/** Body of POST /security/ignores. */
export interface CreateIgnoreRuleRequest {
  name: string;
  reason?: string;
  enabled?: boolean;
  rule_id?: string;
  incident_source?: string;
  target_cidrs?: string[];
  host_prefixes?: string[];
  dest_cidrs?: string[];
  dest_ports?: number[];
  domains?: string[];
  path_prefixes?: string[];
  expires_at?: string;
  /** Also dismiss open incidents the new rule matches. */
  apply_existing?: boolean;
}

/** Body of PATCH /security/ignores/{id}: any field of the rule, plus `clear_expires_at` to drop the expiry. */
export type UpdateIgnoreRuleRequest = Partial<Omit<CreateIgnoreRuleRequest, "apply_existing">> & { clear_expires_at?: boolean };

/** Result of POST /security/ignores/{id}/apply. With dry_run nothing is dismissed. */
export interface IgnoreApplyResult {
  matched_count: number;
  dismissed_count: number;
  incident_ids: string[];
}

export interface EnforcerStatus {
  name: string;
  healthy: boolean;
  mode: "enforce" | "dry_run";
  scopes: string[];
  actions: string[];
  active_count: number;
  /** What the enforcer says it blocks, as it reports it. */
  description?: string;
  last_error?: string;
  last_checked?: string;
}

/** Lightweight enforcer entry on the security overview. */
export interface EnforcerSummary {
  name: string;
  mode: "enforce" | "dry_run";
  healthy: boolean;
  description?: string;
  active_count: number;
}

export interface SecurityOverview {
  active_decisions: number;
  open_incidents: number;
  pending_approvals: number;
  enforcers_total: number;
  enforcers_healthy: number;
  breaker_tripped: string[];
  allowlist_count: number;
  /** Number of ignore (suppression) rules; absent on servers without them. */
  ignore_rules_count?: number;
  auto_unblock?: boolean;
  auto_block_min_severity?: AutoBlockSeverity;
  enforcers?: EnforcerSummary[];
}

/** Lowest severity an enforcing rule blocks on its own; "off" disables auto-block. */
export type AutoBlockSeverity = "off" | "low" | "medium" | "high" | "critical";

/** GET/PATCH /security/policy. */
export interface SecurityPolicy {
  auto_block_min_severity: AutoBlockSeverity;
  auto_unblock: boolean;
}

/** Body of POST /security/decisions. */
export interface BlockRequest {
  target: string;
  action: "block" | "challenge";
  ttl_sec?: number;
  reason?: string;
  category?: string;
}

/** Actions POST /security/incidents/{id}/action accepts. */
export type IncidentActionName = "approve" | "dismiss" | "allowlist";

export type LogLevel = "debug" | "info" | "warn" | "error";

export interface LogEntry {
  seq: number;
  time: string;
  level: LogLevel;
  msg: string;
  attrs?: Record<string, unknown>;
}

export interface LogsQuery {
  limit?: number;
  level?: LogLevel;
  q?: string;
  exclude_ingest?: boolean;
}
