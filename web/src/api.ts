import { mockFetch } from "./mock/fixtures";
import type {
  Anomaly,
  DedupFlow,
  DomainSummary,
  EntitiesResponse,
  FlowEvent,
  FlowsResponse,
  HostSummary,
  HttpEvent,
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

async function get<T>(path: string, q: Query = {}): Promise<T> {
  if (isMock()) return mockFetch<T>(path, q);
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`/api/v1/${path}${qs(q)}`, { headers });
  if (res.status === 401) throw new AuthRequiredError();
  if (!res.ok) {
    let msg = res.statusText;
    try {
      msg = ((await res.json()) as { error?: string }).error ?? msg;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg);
  }
  return (await res.json()) as T;
}

export const rangeParam = (r: RangeKey): string => (r === "7d" ? "168h" : r);

export const api = {
  overview: (range: RangeKey) => get<OverviewSummary>("overview", { since: rangeParam(range) }),
  entities: () => get<EntitiesResponse>("entities"),
  map: (range: RangeKey) => get<MapResponse>("map", { since: rangeParam(range) }),
  domains: (range: RangeKey) =>
    get<{ domains: DomainSummary[] }>("domains", { since: rangeParam(range) }),
  traces: (range: RangeKey, host?: string) =>
    get<{ traces: RequestTrace[] }>("traces", { since: rangeParam(range), host, limit: 200 }),
  flows: (range: RangeKey, o: { dedup: boolean; ip?: string }) =>
    get<FlowsResponse>("flows", { since: rangeParam(range), dedup: o.dedup, ip: o.ip, limit: 500 }),
  http: (range: RangeKey, host?: string) =>
    get<{ events: HttpEvent[] }>("http", { since: rangeParam(range), host, limit: 200 }),
  hosts: () => get<{ hosts: HostSummary[] }>("hosts"),
  plugins: () => get<PluginsResponse>("plugins"),
  anomalies: () => get<{ anomalies: Anomaly[] }>("anomalies", { limit: 100 }),
  config: () => get<ServerConfig>("config"),
};

export function isDedup(flows: FlowEvent[] | DedupFlow[]): flows is DedupFlow[] {
  return flows.length > 0 && "per_observer" in flows[0]!;
}
