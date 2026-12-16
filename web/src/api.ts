import { mockFetch } from "./mock/fixtures";
import { mockSecurity } from "./mock/security";
import type {
  Direction,
  AllowlistEntry,
  Anomaly,
  BlockRequest,
  CreateIgnoreRuleRequest,
  IgnoreApplyResult,
  SecurityIgnoreRule,
  UpdateIgnoreRuleRequest,
  EnforcerStatus,
  IncidentActionName,
  SecurityDecision,
  SecurityIncident,
  SecurityOverview,
  SecurityPolicy,
  ExternalSecurityRule,
  SecurityRule,
  DedupFlow,
  DomainSummary,
  EntitiesResponse,
  FlowEvent,
  FlowsResponse,
  HostSummary,
  HttpEvent,
  LogEntry,
  LogLevel,
  MapResponse,
  OverviewSummary,
  PluginsResponse,
  RangeKey,
  RequestTrace,
  ServerConfig,
} from "./types";

const TOKEN_KEY = "wayline.operatorToken";

export const isMock = (): boolean => import.meta.env.MODE === "mock";

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}
export function setToken(token: string): void {
  sessionStorage.setItem(TOKEN_KEY, token);
}
export function clearToken(): void {
  sessionStorage.removeItem(TOKEN_KEY);
}

/** Raised on a 401: the UI prompts for an operator token and retries. */
export class AuthRequiredError extends Error {
  constructor() {
    super("operator token required");
    this.name = "AuthRequiredError";
  }
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type Query = Record<string, string | number | boolean | undefined>;

function qs(q: Query): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

async function fail(res: Response): Promise<never> {
  let msg = res.statusText;
  try {
    msg = ((await res.json()) as { error?: string }).error ?? msg;
  } catch {
    /* not JSON */
  }
  throw new ApiError(res.status, msg);
}

async function request<T>(method: string, path: string, q: Query = {}, body?: unknown): Promise<T> {
  if (isMock()) {
    if (path.startsWith("security/")) {
      const r = mockSecurity(method, path, q, body);
      if (r.status >= 400) throw new ApiError(r.status, (r.body as { error?: string }).error ?? "error");
      return structuredClone(r.body) as T;
    }
    if (method !== "GET") throw new ApiError(404, `mock: unknown endpoint ${method} ${path}`);
    return mockFetch<T>(path, q);
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api/v1/${path}${qs(q)}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) throw new AuthRequiredError();
  if (!res.ok) return fail(res);
  return (await res.json()) as T;
}

const get = <T>(path: string, q: Query = {}): Promise<T> => request<T>("GET", path, q);

export const rangeParam = (r: RangeKey): string => (r === "7d" ? "168h" : r);

export const api = {
  overview: (range: RangeKey) => get<OverviewSummary>("overview", { since: rangeParam(range) }),
  entities: () => get<EntitiesResponse>("entities"),
  map: (range: RangeKey) => get<MapResponse>("map", { since: rangeParam(range) }),
  domains: (range: RangeKey) =>
    get<{ domains: DomainSummary[] }>("domains", { since: rangeParam(range) }),
  traces: (range: RangeKey, host?: string) =>
    get<{ traces: RequestTrace[] }>("traces", { since: rangeParam(range), host, limit: 200 }),
  flows: (range: RangeKey, o: { dedup: boolean; ip?: string; direction?: Direction }) =>
    get<FlowsResponse>("flows", {
      since: rangeParam(range),
      dedup: o.dedup,
      ip: o.ip,
      direction: o.direction,
      limit: 500,
    }),
  http: (range: RangeKey, host?: string) =>
    get<{ events: HttpEvent[] }>("http", { since: rangeParam(range), host, limit: 200 }),
  logs: (o: { limit?: number; level?: LogLevel; q?: string; exclude_ingest?: boolean } = {}) =>
    get<{ entries: LogEntry[] }>("logs", { limit: o.limit ?? 500, level: o.level, q: o.q, exclude_ingest: o.exclude_ingest }),
  /** SSE endpoint for the live server log. EventSource cannot send an Authorization header. */
  logsStreamUrl: (o: { tail?: number; level?: LogLevel; q?: string; exclude_ingest?: boolean } = {}): string =>
    `/api/v1/logs/stream${qs({ tail: o.tail, level: o.level, q: o.q, exclude_ingest: o.exclude_ingest })}`,
  hosts: () => get<{ hosts: HostSummary[] }>("hosts"),
  plugins: () => get<PluginsResponse>("plugins"),
  anomalies: () => get<{ anomalies: Anomaly[] }>("anomalies", { limit: 100 }),
  config: () => get<ServerConfig>("config"),
  security: {
    overview: () => get<SecurityOverview>("security/overview"),
    incidents: (o: { status?: string } = {}) => get<{ incidents: SecurityIncident[] }>("security/incidents", { status: o.status, limit: 500 }),
    incidentAction: (id: string, o: { action: IncidentActionName }) =>
      request<{ incident: SecurityIncident; decision?: SecurityDecision }>("POST", `security/incidents/${encodeURIComponent(id)}/action`, {}, o),
    decisions: (o: { status?: string; target?: string } = {}) =>
      get<{ decisions: SecurityDecision[] }>("security/decisions", { status: o.status, target: o.target, limit: 500 }),
    createDecision: (b: BlockRequest) => request<SecurityDecision>("POST", "security/decisions", {}, b),
    revokeDecision: (id: string) => request<SecurityDecision>("DELETE", `security/decisions/${encodeURIComponent(id)}`),
    policy: () => get<SecurityPolicy>("security/policy"),
    updatePolicy: (patch: Partial<SecurityPolicy>) => request<SecurityPolicy>("PATCH", "security/policy", {}, patch),
    rules: () => get<{ rules: SecurityRule[]; external_rules?: ExternalSecurityRule[]; detector_enabled: boolean }>("security/rules"),
    updateRule: (id: string, patch: { enabled?: boolean; mode?: string; ttl_sec?: number }) =>
      request<SecurityRule>("PATCH", `security/rules/${encodeURIComponent(id)}`, {}, patch),
    allowlist: () => get<{ allowlist: AllowlistEntry[] }>("security/allowlist"),
    addAllowlist: (cidr: string, comment: string) => request<AllowlistEntry>("POST", "security/allowlist", {}, { cidr, comment }),
    deleteAllowlist: (id: string) => request<{ deleted: boolean }>("DELETE", `security/allowlist/${encodeURIComponent(id)}`),
    ignores: () => get<{ ignores: SecurityIgnoreRule[] }>("security/ignores"),
    createIgnore: (b: CreateIgnoreRuleRequest) => request<{ ignore: SecurityIgnoreRule; dismissed_count: number }>("POST", "security/ignores", {}, b),
    updateIgnore: (id: string, patch: UpdateIgnoreRuleRequest) => request<SecurityIgnoreRule>("PATCH", `security/ignores/${encodeURIComponent(id)}`, {}, patch),
    deleteIgnore: (id: string) => request<{ deleted: boolean }>("DELETE", `security/ignores/${encodeURIComponent(id)}`),
    applyIgnore: (id: string, dryRun: boolean) =>
      request<IgnoreApplyResult>("POST", `security/ignores/${encodeURIComponent(id)}/apply`, { dry_run: dryRun }),
    enforcers: () => get<{ enforcers: EnforcerStatus[] }>("security/enforcers"),
  },
};

export function isDedup(flows: FlowEvent[] | DedupFlow[]): flows is DedupFlow[] {
  return flows.length > 0 && "per_observer" in flows[0]!;
}
