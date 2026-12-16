// In-memory stand-in for /api/v1/security/* in mock mode. It mirrors the
// server's rules closely enough that every operator action works in
// `pnpm dev:mock` and in tests: incident actions, manual blocks (with the
// safety gate's 409 refusals), revokes, rule edits and the allowlist.
import type {
  AllowlistEntry,
  BlockRequest,
  EnforcerStatus,
  CreateIgnoreRuleRequest,
  ExternalSecurityRule,
  SecurityIgnoreRule,
  SecurityDecision,
  SecurityIncident,
  SecurityOverview,
  SecurityPolicy,
  SecurityRule,
} from "../types";
import {
  securityAllowlist,
  securityDecisions,
  securityEnforcers,
  securityIncidents,
  securityRules,
} from "./fixtures";

export interface MockResult {
  status: number;
  body: unknown;
}

interface State {
  rules: SecurityRule[];
  externalRules: ExternalSecurityRule[];
  incidents: SecurityIncident[];
  decisions: SecurityDecision[];
  allowlist: AllowlistEntry[];
  ignores: SecurityIgnoreRule[];
  enforcers: EnforcerStatus[];
  policy: SecurityPolicy;
  seq: number;
}

const ext = (collection: string, name: string, description: string, category = "scenario"): ExternalSecurityRule => ({
  id: `${collection}#${name}`,
  source: "intel-feed",
  collection,
  name,
  description,
  category,
  enabled: true,
  read_only: true,
  updated_at: "2026-01-01T00:00:00Z",
});

/** Rules a plugin reports, grouped by collection. */
const externalRules: ExternalSecurityRule[] = [
  { ...ext("acme/web-scenarios", "acme/web-scenarios", "Web attack scenarios", "collection"), id: "collection:acme/web-scenarios" },
  ext("acme/web-scenarios", "acme/http-probing", "Detect URL probing"),
  ext("acme/web-scenarios", "acme/http-crawl", "Detect aggressive crawlers"),
  { ...ext("acme/remote-login", "acme/remote-login", "Remote login protection", "collection"), id: "collection:acme/remote-login" },
  ext("acme/remote-login", "acme/login-bf", "Detect login brute force"),
];

const seedIgnores = (): SecurityIgnoreRule[] => [
  {
    id: "ig-1", name: "Lab scanner", reason: "Weekly vulnerability scan from the lab", enabled: true, source: "operator",
    rule_id: "multi-domain-scan", target_cidrs: ["198.51.100.0/28"], host_prefixes: [], dest_cidrs: [], dest_ports: [], domains: [], path_prefixes: [],
    match_count: 12, last_matched_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
    created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "ig-2", name: "Built-in health probe", reason: "Set in configuration", enabled: false, source: "config",
    incident_source: "wayline-detector", target_cidrs: [], host_prefixes: ["probe/"], dest_cidrs: ["192.0.2.10/32"], dest_ports: [8080], domains: [], path_prefixes: ["/healthz"],
    expires_at: new Date(Date.now() + 2 * 86400_000).toISOString(), match_count: 0,
    created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
  },
];

const fresh = (): State => ({
  policy: { auto_block_min_severity: "medium", auto_unblock: false },
  rules: structuredClone(securityRules),
  externalRules: structuredClone(externalRules),
  incidents: structuredClone(securityIncidents),
  decisions: structuredClone(securityDecisions),
  allowlist: structuredClone(securityAllowlist),
  ignores: seedIgnores(),
  enforcers: structuredClone(securityEnforcers),
  seq: 100,
});

let state = fresh();

/** Tests: back to the fixtures. `enforcers` overrides the registered set. */
export function resetSecurityMock(o: { enforcers?: EnforcerStatus[]; externalRules?: ExternalSecurityRule[]; incidents?: SecurityIncident[]; ignores?: SecurityIgnoreRule[] } = {}): void {
  state = fresh();
  if (o.incidents) state.incidents = structuredClone(o.incidents);
  if (o.ignores) state.ignores = structuredClone(o.ignores);
  if (o.externalRules) state.externalRules = structuredClone(o.externalRules);
  if (o.enforcers) state.enforcers = structuredClone(o.enforcers);
}

const ok = (body: unknown, status = 200): MockResult => ({ status, body });
const err = (status: number, error: string, extra: object = {}): MockResult => ({ status, body: { error, ...extra } });
const refuse = (code: string, reason: string): MockResult => err(409, reason, { code, refused: true });

function v4(ip: string): number | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return undefined;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return undefined;
  return ((o[0]! << 24) | (o[1]! << 16) | (o[2]! << 8) | o[3]!) >>> 0;
}

/** Canonical target and scope, or undefined when it is not an IPv4 address or CIDR. */
function parseTarget(raw: string): { target: string; scope: "ip" | "cidr"; lo: number; hi: number } | undefined {
  const [addr, bitsRaw] = raw.trim().split("/");
  const a = v4(addr ?? "");
  if (a === undefined) return undefined;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return undefined;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const lo = (a & mask) >>> 0;
  const hi = (lo | (~mask >>> 0)) >>> 0;
  const dotted = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  return bits === 32 ? { target: dotted(lo), scope: "ip", lo, hi } : { target: `${dotted(lo)}/${bits}`, scope: "cidr", lo, hi };
}

const overlaps = (a: { lo: number; hi: number }, b: { lo: number; hi: number }) => a.lo <= b.hi && b.lo <= a.hi;

/** The safety gate: refuses targets that must never be blocked. */
function gate(raw: string): MockResult | undefined {
  const t = parseTarget(raw);
  if (!t) return err(400, "target is not a valid IP or CIDR");
  if (t.lo === 0 && t.hi === 0) return err(400, "the unspecified address cannot be blocked");
  const reserved = ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"].map((c) => parseTarget(c)!);
  if (reserved.some((r) => overlaps(t, r))) return refuse("reserved_range", `${t.target} is a reserved range and cannot be blocked`);
  const estate = parseTarget("192.0.2.0/24")!;
  if (overlaps(t, estate)) return refuse("estate_address", `${t.target} is an address of this estate and cannot be blocked`);
  for (const e of state.allowlist) {
    const p = parseTarget(e.cidr);
    if (p && overlaps(t, p)) {
      return refuse(e.source === "config" ? "protected_range" : "allowlisted", `${t.target} overlaps the allowlist entry ${e.cidr}`);
    }
  }
  return undefined;
}

const nextId = (p: string) => `${p}-${++state.seq}`;
const nowIso = () => new Date().toISOString();

function receipts(decisionId: string, simulated: boolean) {
  return state.enforcers.map((e) => ({
    id: nextId("rc"),
    decision_id: decisionId,
    enforcer: e.name,
    status: simulated || e.mode === "dry_run" ? ("dry_run" as const) : ("applied" as const),
    updated_at: nowIso(),
  }));
}

function createDecision(o: { target: string; action: "block" | "challenge"; ttlSec: number; source: string; reason?: string; category?: string; ruleId?: string; incidentId?: string; domains?: string[]; hosts?: string[] }): SecurityDecision {
  const t = parseTarget(o.target)!;
  const id = nextId("dec");
  const d: SecurityDecision = {
    id, target: t.target, scope: t.scope, action: o.action, source: o.source, rule_id: o.ruleId, incident_id: o.incidentId,
    reason: o.reason, category: o.category, simulated: false, status: "active",
    created_at: nowIso(), receipts: [],
  };
  // ttl 0 is a permanent decision: no expires_at, only a revoke or allowlist lifts it.
  if (o.ttlSec > 0) d.expires_at = new Date(Date.now() + o.ttlSec * 1000).toISOString();
  if (o.domains?.length) d.domains = [...o.domains];
  if (o.hosts?.length) d.hosts = [...o.hosts];
  d.receipts = receipts(id, false);
  state.decisions.unshift(d);
  return d;
}

function overview(): SecurityOverview {
  const now = Date.now();
  return {
    active_decisions: state.decisions.filter((d) => d.status === "active" && (!d.expires_at || Date.parse(d.expires_at) > now)).length,
    open_incidents: state.incidents.filter((i) => i.status === "open").length,
    pending_approvals: state.incidents.filter((i) => i.status === "open" && state.rules.find((r) => r.id === i.rule_id)?.mode === "approve").length,
    enforcers_total: state.enforcers.length,
    enforcers_healthy: state.enforcers.filter((e) => e.healthy).length,
    enforcers: state.enforcers.map((e) => ({ name: e.name, mode: e.mode, healthy: e.healthy, description: e.description, active_count: e.active_count })),
    breaker_tripped: [],
    allowlist_count: state.allowlist.length,
    ignore_rules_count: state.ignores.length,
    auto_unblock: state.policy.auto_unblock,
    auto_block_min_severity: state.policy.auto_block_min_severity,
  };
}

function incidentAction(id: string, action: string): MockResult {
  const inc = state.incidents.find((i) => i.id === id);
  if (!inc) return err(404, "not found");
  switch (action) {
    case "approve": {
      if (inc.status !== "open") return err(409, `incident is ${inc.status}, not open`);
      const refused = gate(inc.target);
      if (refused) return refused;
      const rule = state.rules.find((r) => r.id === inc.rule_id);
      const act = rule?.action ?? "block";
      let d = state.decisions.find((x) => x.status === "active" && x.target === inc.target && x.action === act);
      d ??= createDecision({ target: inc.target, action: act, ttlSec: rule?.ttl_sec ?? 0, source: "operator", reason: inc.summary, category: inc.category, ruleId: inc.rule_id, incidentId: inc.id, domains: inc.domains, hosts: inc.hosts });
      // An adopted decision takes on the impact the incident observed.
      if (!d.domains?.length && inc.domains.length) d.domains = [...inc.domains];
      if (!d.hosts?.length && inc.hosts?.length) d.hosts = [...inc.hosts];
      inc.status = "approved";
      inc.decision_id = d.id;
      return ok({ incident: inc, decision: d });
    }
    case "dismiss":
      if (inc.status !== "open") return err(409, `incident is ${inc.status}, not open`);
      inc.status = "dismissed";
      return ok({ incident: inc });
    case "allowlist": {
      const r = addAllowlist(inc.target, `allowlisted from incident ${inc.id}`);
      if (r.status >= 300) return r;
      inc.status = "allowlisted";
      return ok({ incident: inc });
    }
  }
  return err(400, "action must be approve, dismiss or allowlist");
}

function addAllowlist(cidr: string, comment: string): MockResult {
  const t = parseTarget(cidr);
  if (!t) return err(400, "cidr is not a valid IP or CIDR");
  if (state.allowlist.some((e) => e.cidr === t.target)) return err(409, "already on the allowlist");
  const e: AllowlistEntry = { id: nextId("al"), cidr: t.target, comment: comment || undefined, source: "operator", created_at: nowIso() };
  state.allowlist.push(e);
  // Allowlisting an address revokes the active blocks that overlap it.
  for (const d of state.decisions) {
    const p = parseTarget(d.target);
    if (d.status === "active" && p && overlaps(p, t)) {
      d.status = "revoked";
      d.revoked_at = nowIso();
      for (const r of d.receipts) if (r.status === "applied") r.status = "revoked";
    }
  }
  return ok(e, 201);
}

const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const portList = (v: unknown): number[] => (Array.isArray(v) ? v.filter((x): x is number => typeof x === "number") : []);

/** `ip:port[/proto]` the way an incident reports a destination in its sample paths. */
function destOf(path: string): { ip: string; port?: number } | undefined {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(?:\/\w+)?$/.exec(path.trim());
  return m ? { ip: m[1]!, port: m[2] ? Number(m[2]) : undefined } : undefined;
}

/** Whether an enabled, unexpired rule matches an incident: every matcher it sets must hold. */
function ignoreMatches(r: SecurityIgnoreRule, inc: SecurityIncident): boolean {
  if (r.expires_at && Date.parse(r.expires_at) <= Date.now()) return false;
  if (r.rule_id && r.rule_id !== inc.rule_id) return false;
  if (r.incident_source && r.incident_source !== inc.source) return false;
  const t = parseTarget(inc.target);
  if (r.target_cidrs.length && !r.target_cidrs.some((c) => { const p = parseTarget(c); return !!p && !!t && p.lo <= t.lo && t.hi <= p.hi; })) return false;
  if (r.host_prefixes.length && !r.host_prefixes.some((p) => (inc.hosts ?? []).some((h) => h.startsWith(p)))) return false;
  if (r.domains.length && !r.domains.some((d) => inc.domains.includes(d))) return false;
  if (r.path_prefixes.length && !r.path_prefixes.some((p) => inc.sample_paths.some((s) => s.startsWith(p)))) return false;
  if (r.dest_cidrs.length || r.dest_ports.length) {
    const ok = inc.sample_paths.map(destOf).some((d) => {
      if (!d) return false;
      const ip = v4(d.ip);
      const cidrOk = !r.dest_cidrs.length || r.dest_cidrs.some((c) => { const p = parseTarget(c); return !!p && ip !== undefined && p.lo <= ip && ip <= p.hi; });
      const portOk = !r.dest_ports.length || (d.port !== undefined && r.dest_ports.includes(d.port));
      return cidrOk && portOk;
    });
    if (!ok) return false;
  }
  return true;
}

/** Dismisses (or, in a dry run, only counts) the open incidents a rule matches. */
function applyIgnore(r: SecurityIgnoreRule, dryRun: boolean): { matched_count: number; dismissed_count: number; incident_ids: string[] } {
  const hit = state.incidents.filter((i) => i.status === "open" && ignoreMatches(r, i));
  if (!dryRun && hit.length) {
    for (const i of hit) i.status = "dismissed";
    r.match_count += hit.length;
    r.last_matched_at = nowIso();
  }
  return { matched_count: hit.length, dismissed_count: dryRun ? 0 : hit.length, incident_ids: hit.map((i) => i.id) };
}

function validateIgnore(b: Record<string, unknown>, partial: boolean): string | undefined {
  if (!partial || b.name !== undefined) if (typeof b.name !== "string" || !b.name.trim()) return "name is required";
  for (const c of [...strList(b.target_cidrs), ...strList(b.dest_cidrs)]) if (!parseTarget(c)) return `${c} is not a valid IP or CIDR`;
  for (const p of portList(b.dest_ports)) if (!Number.isInteger(p) || p < 1 || p > 65535) return `${p} is not a valid port`;
  if (typeof b.expires_at === "string" && b.expires_at && Number.isNaN(Date.parse(b.expires_at))) return "expires_at is not a valid time";
  return undefined;
}

const hasMatcher = (r: Pick<SecurityIgnoreRule, "rule_id" | "incident_source" | "target_cidrs" | "host_prefixes" | "dest_cidrs" | "dest_ports" | "domains" | "path_prefixes">) =>
  !!(r.rule_id || r.incident_source || r.target_cidrs.length || r.host_prefixes.length || r.dest_cidrs.length || r.dest_ports.length || r.domains.length || r.path_prefixes.length);

function createIgnore(b: CreateIgnoreRuleRequest): MockResult {
  const bad = validateIgnore(b as unknown as Record<string, unknown>, false);
  if (bad) return err(400, bad);
  const now = nowIso();
  const r: SecurityIgnoreRule = {
    id: nextId("ig"), name: b.name.trim(), reason: (b.reason ?? "").trim(), enabled: b.enabled ?? true, source: "operator",
    rule_id: b.rule_id || undefined, incident_source: b.incident_source || undefined,
    target_cidrs: strList(b.target_cidrs).map((c) => parseTarget(c)!.target), host_prefixes: strList(b.host_prefixes),
    dest_cidrs: strList(b.dest_cidrs).map((c) => parseTarget(c)!.target), dest_ports: portList(b.dest_ports),
    domains: strList(b.domains), path_prefixes: strList(b.path_prefixes), expires_at: b.expires_at || undefined,
    match_count: 0, created_at: now, updated_at: now,
  };
  if (!hasMatcher(r)) return err(400, "an ignore rule needs at least one matcher");
  state.ignores.unshift(r);
  const dismissed = b.apply_existing && r.enabled ? applyIgnore(r, false).dismissed_count : 0;
  return ok({ ignore: r, dismissed_count: dismissed }, 201);
}

function patchIgnore(r: SecurityIgnoreRule, b: Record<string, unknown>): MockResult {
  if (r.source === "config" && Object.keys(b).some((k) => k !== "enabled")) return err(409, "built-in rules can only be switched on or off");
  const bad = validateIgnore(b, true);
  if (bad) return err(400, bad);
  const next: SecurityIgnoreRule = { ...r };
  if (typeof b.name === "string") next.name = b.name.trim();
  if (typeof b.reason === "string") next.reason = b.reason.trim();
  if (typeof b.enabled === "boolean") next.enabled = b.enabled;
  if (typeof b.rule_id === "string") next.rule_id = b.rule_id || undefined;
  if (typeof b.incident_source === "string") next.incident_source = b.incident_source || undefined;
  if (b.target_cidrs !== undefined) next.target_cidrs = strList(b.target_cidrs).map((c) => parseTarget(c)!.target);
  if (b.host_prefixes !== undefined) next.host_prefixes = strList(b.host_prefixes);
  if (b.dest_cidrs !== undefined) next.dest_cidrs = strList(b.dest_cidrs).map((c) => parseTarget(c)!.target);
  if (b.dest_ports !== undefined) next.dest_ports = portList(b.dest_ports);
  if (b.domains !== undefined) next.domains = strList(b.domains);
  if (b.path_prefixes !== undefined) next.path_prefixes = strList(b.path_prefixes);
  if (typeof b.expires_at === "string" && b.expires_at) next.expires_at = b.expires_at;
  if (b.clear_expires_at === true) next.expires_at = undefined;
  if (!hasMatcher(next)) return err(400, "an ignore rule needs at least one matcher");
  next.updated_at = nowIso();
  Object.assign(r, next);
  if (b.clear_expires_at === true) delete r.expires_at;
  return ok(r);
}

/** Routes one security request. `path` is relative to /api/v1 (`security/...`). */
export function mockSecurity(method: string, path: string, q: Record<string, unknown>, body: unknown): MockResult {
  const parts = path.split("/").slice(1); // after "security"
  const [res, id, sub] = parts;
  const b = (body ?? {}) as Record<string, unknown>;
  const str = (v: unknown) => (typeof v === "string" ? v : "");
  const route = `${method} ${res}${id ? "/:id" : ""}${sub ? `/${sub}` : ""}`;
  switch (route) {
    case "GET overview":
      return ok(overview());
    case "GET incidents": {
      const st = str(q.status);
      return ok({ incidents: state.incidents.filter((i) => !st || i.status === st) });
    }
    case "POST incidents/:id/action":
      return incidentAction(id!, str(b.action));
    case "GET decisions": {
      const st = str(q.status);
      const now = Date.now();
      // An active decision past its expiry reads as expired, as the server's sweep does.
      for (const d of state.decisions) if (d.status === "active" && d.expires_at && Date.parse(d.expires_at) <= now) d.status = "expired";
      return ok({ decisions: state.decisions.filter((d) => !st || d.status === st) });
    }
    case "POST decisions": {
      const req = b as unknown as BlockRequest;
      const ttl = req.ttl_sec ?? 0;
      if (ttl < 0 || ttl > 30 * 86400) return err(400, "ttl_sec must be between 0 (permanent) and 30 days");
      const refused = gate(str(req.target));
      if (refused) return refused;
      const action = req.action === "challenge" ? "challenge" : "block";
      return ok(createDecision({ target: req.target, action, ttlSec: ttl, source: "operator", reason: req.reason, category: req.category }), 201);
    }
    case "DELETE decisions/:id": {
      const d = state.decisions.find((x) => x.id === id);
      if (!d) return err(404, "not found");
      if (d.status === "active") {
        d.status = "revoked";
        d.revoked_at = nowIso();
        for (const r of d.receipts) if (r.status === "applied") r.status = "revoked";
      }
      return ok(d);
    }
    case "GET policy":
      return ok(state.policy);
    case "PATCH policy": {
      if (b.auto_block_min_severity !== undefined && !["off", "low", "medium", "high", "critical"].includes(str(b.auto_block_min_severity)))
        return err(400, "auto_block_min_severity must be off, low, medium, high or critical");
      if (b.auto_block_min_severity === undefined && typeof b.auto_unblock !== "boolean") return err(400, "nothing to change");
      if (b.auto_block_min_severity !== undefined) state.policy.auto_block_min_severity = b.auto_block_min_severity as SecurityPolicy["auto_block_min_severity"];
      if (typeof b.auto_unblock === "boolean") state.policy.auto_unblock = b.auto_unblock;
      return ok(state.policy);
    }
    case "GET rules":
      return ok({ rules: state.rules, external_rules: state.externalRules, detector_enabled: true });
    case "PATCH rules/:id": {
      const r = state.rules.find((x) => x.id === id);
      if (!r && state.externalRules.some((x) => x.id === decodeURIComponent(id ?? ""))) return err(403, "this rule is managed by an external plugin and is read-only");
      if (!r) return err(404, "not found");
      if (typeof b.mode === "string") {
        if (!["observe", "approve", "enforce"].includes(b.mode)) return err(400, "mode must be observe, approve or enforce");
        r.mode = b.mode as SecurityRule["mode"];
      }
      if (typeof b.enabled === "boolean") r.enabled = b.enabled;
      if (typeof b.ttl_sec === "number") {
        if (b.ttl_sec < 0 || b.ttl_sec > 30 * 86400) return err(400, "ttl_sec must be between 0 (permanent) and 30 days");
        r.ttl_sec = b.ttl_sec;
      }
      r.updated_at = nowIso();
      return ok(r);
    }
    case "GET allowlist":
      return ok({ allowlist: state.allowlist });
    case "POST allowlist":
      return addAllowlist(str(b.cidr), str(b.comment));
    case "DELETE allowlist/:id": {
      const i = state.allowlist.findIndex((e) => e.id === id);
      if (i < 0) return err(404, "not found");
      if (state.allowlist[i]!.source === "config") return err(409, "built-in entries cannot be removed");
      state.allowlist.splice(i, 1);
      return ok({ deleted: true });
    }
    case "GET ignores":
      return ok({ ignores: state.ignores });
    case "POST ignores":
      return createIgnore(b as unknown as CreateIgnoreRuleRequest);
    case "PATCH ignores/:id": {
      const r = state.ignores.find((x) => x.id === id);
      return r ? patchIgnore(r, b) : err(404, "not found");
    }
    case "DELETE ignores/:id": {
      const i = state.ignores.findIndex((x) => x.id === id);
      if (i < 0) return err(404, "not found");
      if (state.ignores[i]!.source === "config") return err(409, "built-in rules cannot be removed");
      state.ignores.splice(i, 1);
      return ok({ deleted: true });
    }
    case "POST ignores/:id/apply": {
      const r = state.ignores.find((x) => x.id === id);
      if (!r) return err(404, "not found");
      return ok(applyIgnore(r, q.dry_run === true || q.dry_run === "true"));
    }
    case "GET enforcers":
      return ok({ enforcers: state.enforcers });
  }
  return err(404, `mock: unknown endpoint ${method} ${path}`);
}
