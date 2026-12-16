import {
  Badge,
  Button,
  Dialog,
  Drawer,
  EmptyState,
  Input,
  PageContainer,
  PageHeader,
  Switch,
  Tabs,
  toast,
} from "@braedonsaunders/appkit-ui";
import { DashboardMetricCard } from "@braedonsaunders/appkit-dashboard/primitives";
import { AlertTriangle, BellOff, EyeOff, ExternalLink, Gavel, Info, Lock, Plus, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api";
import { Async } from "../components/Async";
import { safeHttpUrl } from "../components/EntityAnnotations";
import { bySeverityThenRecent, Impacted, isMultiDomain, SeverityBadges } from "../components/Impact";
import { HostIp } from "../components/HostIp";
import { IgnoreFormDialog, IgnoresPanel, ignoreDraftFromIncident, saveIgnore, type IgnoreDraft, type IgnoreOps } from "../components/IgnoresPanel";
import { EnforcerCards, ExternalRules, When } from "../components/RulesPanel";
import { ttlLeft } from "../components/Threat";
import { dateTime, num } from "../format";
import { useLoad } from "../hooks";
import type {
  AllowlistEntry,
  EnforcerStatus,
  EnforcementReceipt,
  IgnoreApplyResult,
  SecurityIgnoreRule,
  UpdateIgnoreRuleRequest,
  IncidentActionName,
  IncidentStatus,
  RuleMode,
  SecurityDecision,
  SecurityIncident,
  AutoBlockSeverity,
  SecurityOverview,
  ExternalSecurityRule,
  SecurityPolicy,
  SecurityRule,
} from "../types";

type TabKey = "incidents" | "decisions" | "rules" | "ignores" | "allowlist";
const TAB_KEYS: readonly TabKey[] = ["incidents", "decisions", "rules", "ignores", "allowlist"];
/** Permanent decisions (ttl_sec 0) never lapse; only a revoke or allowlist lifts them. */
const PERMANENT = 0;
const TTL_CHOICES = [
  { label: "1h", sec: 3600 },
  { label: "4h", sec: 4 * 3600 },
  { label: "24h", sec: 24 * 3600 },
] as const;
const INCIDENT_FILTERS = ["open", "all", "enforced", "dismissed", "allowlisted"] as const;
type IncidentFilter = (typeof INCIDENT_FILTERS)[number];

const selectClass =
  "h-9 rounded-md border border-[rgb(var(--ch-border))] bg-[rgb(var(--ch-surface))] px-2 text-sm text-[rgb(var(--ch-fg))] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))]";

const errMsg = (e: unknown): string => (e instanceof ApiError || e instanceof Error ? e.message : String(e));

const statusVariant = (s: IncidentStatus): "destructive" | "success" | "secondary" | "info" | "warning" =>
  s === "open" ? "warning" : s === "enforced" || s === "approved" ? "destructive" : s === "allowlisted" ? "success" : "secondary";

const receiptVariant = (s: EnforcementReceipt["status"]): "success" | "info" | "destructive" | "secondary" =>
  s === "applied" ? "success" : s === "dry_run" ? "info" : s === "failed" ? "destructive" : "secondary";

function SourceBadge({ source }: { source: string }) {
  return (
    <Badge variant="secondary" title="Where this verdict came from">
      {source}
    </Badge>
  );
}

function ExtLink({ url }: { url?: string }) {
  const href = safeHttpUrl(url);
  if (!href) return null;
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      className="inline-flex items-center gap-1 text-xs text-[rgb(var(--ch-primary))] underline-offset-2 hover:underline"
    >
      Details <ExternalLink size={11} aria-hidden />
    </a>
  );
}

/** How long a decision lasts: a countdown, or the Permanent badge when it has no expiry. */
function Lifetime({ d }: { d: SecurityDecision }) {
  if (d.status !== "active")
    return d.revoked_at ? (
      <span className="inline-flex flex-col leading-tight">
        <span>revoked</span>
        <When iso={d.revoked_at} />
      </span>
    ) : (
      <>{d.status}</>
    );
  if (!d.expires_at) {
    return (
      <Badge variant="destructive" title="No auto-unblock: stays in force until revoked or allowlisted">
        <span className="inline-flex items-center gap-1" data-testid="permanent-badge">
          <Lock size={11} aria-hidden />
          Permanent · manual revoke
        </span>
      </Badge>
    );
  }
  return (
    <span className="inline-flex flex-col leading-tight">
      <span>{ttlLeft(d.expires_at)}</span>
      <span className="text-xs text-muted-foreground">{dateTime(d.expires_at)}</span>
    </span>
  );
}

function Receipts({ d }: { d: SecurityDecision }) {
  if (d.receipts.length === 0) return <span className="text-xs text-muted-foreground">no enforcer receipts</span>;
  return (
    <span className="inline-flex items-center gap-1">
      {d.receipts.map((r) => (
        <Badge key={r.id} variant={receiptVariant(r.status)} title={r.error ?? r.external_id ?? r.enforcer}>
          <span data-testid="receipt-pill">
            {r.enforcer}: {r.status}
          </span>
        </Badge>
      ))}
    </span>
  );
}

function Table({ children, label }: { children: ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto rounded-lg border">
      <table className="w-full text-sm" aria-label={label}>
        {children}
      </table>
    </div>
  );
}
const Th = ({ children, right }: { children?: ReactNode; right?: boolean }) => (
  <th className={`whitespace-nowrap px-2 py-1.5 font-medium ${right ? "text-right" : "text-left"} text-muted-foreground`}>{children}</th>
);

const TD = "whitespace-nowrap px-2 py-1.5 align-middle";

// ---------------------------------------------------------------- incidents

function IncidentDrawer({
  inc,
  onClose,
  act,
}: {
  inc: SecurityIncident | undefined;
  onClose: () => void;
  act: Actions;
}) {
  return (
    <Drawer open={inc !== undefined} onClose={onClose} size="lg" title={inc ? (inc.target_host ? `${inc.target_host} (${inc.target})` : inc.target) : "Incident"} description={inc?.summary}>
      {inc && (
        <div className="flex flex-col gap-4 text-sm" data-testid="incident-drawer">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadges severity={inc.severity} domains={inc.domains} />
            <Badge variant={statusVariant(inc.status)}>{inc.status}</Badge>
            <Badge variant="outline">{inc.category}</Badge>
            <Badge variant="outline">rule {inc.rule_id}</Badge>
            <SourceBadge source={inc.source} />
            <ExtLink url={inc.external_url} />
          </div>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {[
              ["Hits", num(inc.hit_count)],
              ["Domains", num(inc.domains.length)],
              ["Hosts / Edges", num(inc.hosts?.length ?? 0)],
              ["First seen", <When key="f" iso={inc.first_seen} className="flex flex-col font-semibold" />],
              ["Last seen", <When key="l" iso={inc.last_seen} className="flex flex-col font-semibold" />],
            ].map(([k, v]) => (
              <div key={k as string} className="rounded-lg border p-2">
                <dt className="text-xs text-muted-foreground">{k}</dt>
                <dd className="font-semibold tabular-nums">{v}</dd>
              </div>
            ))}
          </dl>
          <section aria-label="Affected domains" className="flex flex-col gap-1">
            <h3 className="font-medium">Affected domains</h3>
            <div className="flex flex-wrap gap-1">
              {inc.domains.map((d) => (
                <Link key={d} to={`/domains?host=${encodeURIComponent(d)}`}>
                  <Badge variant="outline">{d}</Badge>
                </Link>
              ))}
            </div>
          </section>
          <section aria-label="Affected hosts" className="flex flex-col gap-1">
            <h3 className="font-medium">Affected hosts / edges</h3>
            <div className="flex flex-wrap gap-1">
              {(inc.hosts ?? []).length === 0 && <span className="text-muted-foreground">None observed</span>}
              {(inc.hosts ?? []).map((h) => (
                <Badge key={h} variant="outline">
                  {h}
                </Badge>
              ))}
            </div>
          </section>
          <section aria-label="Sample paths" className="flex flex-col gap-1">
            <h3 className="font-medium">Sample paths</h3>
            <ul className="flex flex-col gap-0.5">
              {inc.sample_paths.map((p) => (
                <li key={p}>
                  <code className="break-all rounded bg-[rgb(var(--ch-elevated))] px-1.5 py-0.5 text-xs">{p}</code>
                </li>
              ))}
            </ul>
          </section>
          {inc.note && <p className="text-muted-foreground">{inc.note}</p>}
          <div className="flex flex-wrap items-center gap-2">
            <Link className="text-[rgb(var(--ch-primary))] hover:underline" to={`/flows?ip=${encodeURIComponent(inc.target.split("/")[0]!)}`}>
              View flows for {inc.target}
            </Link>
          </div>
          {inc.status === "open" && <IncidentActions inc={inc} act={act} onDone={onClose} />}
        </div>
      )}
    </Drawer>
  );
}

function IncidentActions({ inc, act, onDone, compact = false }: { inc: SecurityIncident; act: Actions; onDone?: () => void; compact?: boolean }) {
  const run = (fn: () => Promise<unknown>, ok: string, edit?: Edit<never>) => void act.run(fn, ok, edit as Edit<unknown>).then((good) => good && onDone?.());
  const block = (ttl: number, label: string) => run(() => act.blockIncident(inc, ttl), `Blocked ${inc.target} ${label}`, incidentEdit(inc, "approve") as Edit<never>);
  const dismiss = () => run(() => api.security.incidentAction(inc.id, { action: "dismiss" }), "Incident dismissed", incidentEdit(inc, "dismiss") as Edit<never>);
  const allow = () => run(() => api.security.incidentAction(inc.id, { action: "allowlist" }), `${inc.target} allowlisted`, incidentEdit(inc, "allowlist") as Edit<never>);
  const ignore = () => {
    act.ignore(inc);
    onDone?.();
  };
  if (compact) {
    return (
      <span className="inline-flex items-center gap-1" role="group" aria-label={`Actions for ${inc.target}`}>
        <Button size="sm" aria-label={`Block ${inc.target} permanently`} title="Block permanently: stays blocked until you revoke it. Open the incident for timed blocks." onClick={() => block(PERMANENT, "permanently")}>
          Block
        </Button>
        <Button size="sm" variant="outline" aria-label={`Dismiss ${inc.target}`} onClick={dismiss}>
          Dismiss
        </Button>
        <Button size="sm" variant="outline" aria-label={`Allow ${inc.target}`} title="Allowlist this address" onClick={allow}>
          Allow
        </Button>
        <Button size="sm" variant="outline" aria-label={`Ignore ${inc.target}`} title="Create an ignore rule from this incident" onClick={ignore}>
          Ignore…
        </Button>
      </span>
    );
  }
  return (
    <div className="flex flex-wrap items-center gap-2" role="group" aria-label={`Actions for ${inc.target}`}>
      <Button size="sm" aria-label={`Block ${inc.target} permanently`} title="No auto-unblock: stays blocked until you revoke it" onClick={() => block(PERMANENT, "permanently")}>
        <Lock size={13} aria-hidden />
        <span className="ml-1">Block · Permanent</span>
      </Button>
      <span className="flex items-center gap-1" role="group" aria-label="Timed block">
        <span className="text-xs text-muted-foreground">or for</span>
        {TTL_CHOICES.map((t) => (
          <Button key={t.label} size="sm" variant="outline" aria-label={`Block ${inc.target} for ${t.label}`} onClick={() => block(t.sec, `for ${t.label}`)}>
            {t.label}
          </Button>
        ))}
      </span>
      <Button size="sm" variant="outline" onClick={dismiss}>
        Dismiss
      </Button>
      <Button size="sm" variant="outline" onClick={allow}>
        Allowlist
      </Button>
      <Button size="sm" variant="outline" aria-label={`Ignore ${inc.target}`} title="Create an ignore rule from this incident" onClick={ignore}>
        <EyeOff size={13} aria-hidden />
        <span className="ml-1">Ignore…</span>
      </Button>
    </div>
  );
}

const uniq = (xs: string[]): string[] => [...new Set(xs)];

function ImpactSummary({ incidents, autoUnblock }: { incidents: SecurityIncident[]; autoUnblock?: boolean }) {
  const open = incidents.filter((i) => i.status === "open");
  const stats = [
    ["Critical / High", num(open.filter((i) => i.severity === "critical" || i.severity === "high").length)],
    ["Multi-domain", num(open.filter((i) => isMultiDomain(i.domains)).length)],
    ["Impacted domains", num(uniq(open.flatMap((i) => i.domains)).length)],
    ["Impacted hosts", num(uniq(open.flatMap((i) => i.hosts ?? [])).length)],
  ];
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border px-3 py-1.5" data-testid="impact-summary" role="group" aria-label="Impact summary">
      {stats.map(([k, v]) => (
        <div key={k} className="flex items-baseline gap-1.5 whitespace-nowrap">
          <span className="text-xs text-muted-foreground">{k}</span>
          <span className="text-sm font-semibold tabular-nums">{v}</span>
        </div>
      ))}
      {autoUnblock === false && (
        <Badge variant="warning" title="Decisions never lapse by themselves; revoke them by hand">
          Auto-unblock: Off (manual revoke)
        </Badge>
      )}
    </div>
  );
}

function IncidentsTab({
  incidents,
  act,
  autoUnblock,
  initialQuery = "",
  initialFilter = "open",
}: {
  incidents: SecurityIncident[];
  act: Actions;
  autoUnblock?: boolean;
  initialQuery?: string;
  initialFilter?: IncidentFilter;
}) {
  const [filter, setFilter] = useState<IncidentFilter>(initialFilter);
  const [query, setQuery] = useState(initialQuery);
  // A link that changes the URL while this tab is mounted re-applies its filters.
  useEffect(() => setFilter(initialFilter), [initialFilter]);
  useEffect(() => setQuery(initialQuery), [initialQuery]);
  const [openId, setOpenId] = useState<string | null>(null);
  const q = query.trim().toLowerCase();
  const rows = incidents
    .filter((i) => {
      if (filter === "enforced") {
        if (i.status !== "enforced" && i.status !== "approved") return false;
      } else if (filter !== "all" && i.status !== filter) return false;
      if (!q) return true;
      return [i.target, i.target_host ?? "", i.category, i.rule_id, i.source, i.summary, ...i.domains, ...(i.hosts ?? []), ...i.sample_paths].some((s) => s.toLowerCase().includes(q));
    })
    .sort(bySeverityThenRecent);
  const open = incidents.find((i) => i.id === openId);
  return (
    <div className="flex flex-col gap-3">
      <ImpactSummary incidents={incidents} autoUnblock={autoUnblock} />
      <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label="Incident filters">
        <div className="flex flex-wrap gap-1" role="group" aria-label="Incident status">
          {INCIDENT_FILTERS.map((f) => (
            <Button key={f} size="sm" variant={filter === f ? "default" : "outline"} aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {f}
            </Button>
          ))}
        </div>
        <Input aria-label="Search incidents" placeholder="Search IP, domain, path…" value={query} onChange={(e) => setQuery(e.target.value)} className="max-w-xs" />
      </div>
      {rows.length === 0 ? (
        <EmptyState title={filter === "open" ? "No open incidents" : "No incidents"} description="Nothing matches these filters." />
      ) : (
        <Table label="Incidents">
          <thead>
            <tr>
              <Th>Target</Th>
              <Th>Severity</Th>
              <Th>Status</Th>
              <Th>Category / Rule</Th>
              <Th>Impacted</Th>
              <Th>Summary</Th>
              <Th right>Hits</Th>
              <Th>Last seen</Th>
              <Th>Actions</Th>
            </tr>
          </thead>
          <tbody>
            {rows.map((i) => {
              const note = i.status === "open" ? i.note : undefined;
              const stop = (e: { stopPropagation: () => void }) => e.stopPropagation();
              return (
                <tr key={i.id} className="cursor-pointer border-t hover:bg-[rgb(var(--ch-elevated))]" data-testid="incident-row" onClick={() => setOpenId(i.id)}>
                  <td className={`${TD} font-mono font-medium`}>
                    <button type="button" className="font-mono hover:underline" aria-label={`Inspect incident ${i.target}`} onClick={() => setOpenId(i.id)}>
                      <HostIp ip={i.target} host={i.target_host} className="font-medium" />
                    </button>
                  </td>
                  <td className={TD}>
                    <span className="inline-flex items-center gap-1">
                      <SeverityBadges severity={i.severity} domains={i.domains} />
                    </span>
                  </td>
                  <td className={TD}>
                    <span className="inline-flex items-center gap-1">
                      <Badge variant={statusVariant(i.status)}>{i.status}</Badge>
                      {note && (
                        <span data-testid="incident-note" title={note} aria-label={`Note: ${note}`} className="text-[rgb(var(--ch-warning,var(--ch-fg)))]">
                          <Info size={13} aria-hidden />
                        </span>
                      )}
                    </span>
                  </td>
                  <td className={TD}>
                    <span className="inline-flex items-center gap-1" title={`${i.category} · rule ${i.rule_id} · ${i.source}`}>
                      <Badge variant="outline">{i.category}</Badge>
                      <span className="text-xs text-muted-foreground">{i.rule_id}</span>
                      <SourceBadge source={i.source} />
                    </span>
                  </td>
                  <td className={TD} onClick={stop}>
                    <Impacted domains={i.domains} hosts={i.hosts} compact />
                  </td>
                  <td className={`${TD} max-w-[260px] truncate text-muted-foreground`} title={note ? `${i.summary} — ${note}` : i.summary}>
                    {i.summary}
                  </td>
                  <td className={`${TD} text-right tabular-nums`}>{num(i.hit_count)}</td>
                  <td className={`${TD} text-xs`}>
                    <When iso={i.last_seen} />
                  </td>
                  <td className={TD} onClick={stop}>
                    {i.status === "open" && <IncidentActions inc={i} act={act} compact />}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      )}
      <IncidentDrawer inc={open} onClose={() => setOpenId(null)} act={act} />
    </div>
  );
}

// ---------------------------------------------------------------- decisions

function BlockDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (d: SecurityDecision) => void }) {
  const [target, setTarget] = useState("");
  const [action, setAction] = useState<"block" | "challenge">("block");
  const [ttl, setTtl] = useState(PERMANENT);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const close = () => {
    setError(undefined);
    onClose();
  };
  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const created = await api.security.createDecision({ target: target.trim(), action, ttl_sec: ttl, reason: reason.trim() || undefined });
      toast.success(`${action === "block" ? "Blocked" : "Challenging"} ${target.trim()}`);
      setTarget("");
      setReason("");
      onDone(created);
      onClose();
    } catch (e) {
      // A 409 is the safety gate refusing; its message says why.
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open={open}
      onClose={close}
      title="Block IP / CIDR"
      description="Record a decision for an address or range. Registered enforcers apply it; the safety gate refuses protected targets."
      footer={
        <>
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button disabled={busy || target.trim() === ""} onClick={() => void submit()}>
            Create decision
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (target.trim()) void submit();
        }}
      >
        <label className="flex flex-col gap-1 text-sm">
          Target IP or CIDR
          <Input aria-label="Target IP or CIDR" placeholder="203.0.113.7 or 203.0.113.0/24" value={target} onChange={(e) => setTarget(e.target.value)} />
        </label>
        <div className="flex flex-wrap gap-3">
          <label className="flex flex-col gap-1 text-sm">
            Action
            <select aria-label="Action" className={selectClass} value={action} onChange={(e) => setAction(e.target.value as "block" | "challenge")}>
              <option value="block">block</option>
              <option value="challenge">challenge</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            Duration
            <select aria-label="Duration" className={selectClass} value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
              <option value={PERMANENT}>Permanent (no auto-unblock)</option>
              {TTL_CHOICES.map((t) => (
                <option key={t.sec} value={t.sec}>
                  {t.label}
                </option>
              ))}
              <option value={7 * 86400}>7d</option>
              <option value={30 * 86400}>30d</option>
            </select>
          </label>
        </div>
        <label className="flex flex-col gap-1 text-sm">
          Reason (optional)
          <Input aria-label="Reason" value={reason} onChange={(e) => setReason(e.target.value)} />
        </label>
        {error && (
          <div role="alert" data-testid="block-error" className="rounded-md border border-destructive/40 p-2 text-sm text-[rgb(var(--ch-danger))]">
            {error}
          </div>
        )}
      </form>
    </Dialog>
  );
}

function DecisionsTab({ decisions, act, onCreated }: { decisions: SecurityDecision[]; act: Actions; onCreated: (d: SecurityDecision) => void }) {
  const [activeOnly, setActiveOnly] = useState(true);
  const [dialog, setDialog] = useState(false);
  const rows = decisions
    .filter((d) => !activeOnly || (d.status === "active" && (!d.expires_at || Date.parse(d.expires_at) > Date.now())))
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label="Decision controls">
        <div className="flex gap-1" role="group" aria-label="Decision scope">
          <Button size="sm" variant={activeOnly ? "default" : "outline"} aria-pressed={activeOnly} onClick={() => setActiveOnly(true)}>
            Active only
          </Button>
          <Button size="sm" variant={!activeOnly ? "default" : "outline"} aria-pressed={!activeOnly} onClick={() => setActiveOnly(false)}>
            All
          </Button>
        </div>
        <Button size="sm" className="ml-auto" onClick={() => setDialog(true)}>
          <Plus size={14} aria-hidden />
          <span className="ml-1">Block IP / CIDR</span>
        </Button>
      </div>
      {rows.length === 0 ? (
        <EmptyState title="No decisions" description={activeOnly ? "Nothing is blocked or challenged right now." : "No decisions recorded yet."} />
      ) : (
        <Table label="Decisions">
          <thead>
            <tr>
              <Th>Target</Th>
              <Th>Action</Th>
              <Th>Source</Th>
              <Th>Impacted</Th>
              <Th>Reason</Th>
              <Th>Created</Th>
              <Th>Expires / Revoked</Th>
              <Th>Enforcers</Th>
              <Th />
            </tr>
          </thead>
          <tbody>
            {rows.map((d) => (
              <tr key={d.id} className="border-t" data-testid="decision-row">
                <td className={`${TD} font-mono`}>
                  <HostIp ip={d.target} host={d.target_host} />
                </td>
                <td className={TD}>
                  <span className="inline-flex items-center gap-1">
                    <Badge variant={d.action === "block" ? "destructive" : "warning"}>{d.action}</Badge>
                    <SeverityBadges domains={d.domains} />
                    {d.simulated && <Badge variant="info">simulated</Badge>}
                    {d.status !== "active" && <Badge variant="secondary">{d.status}</Badge>}
                  </span>
                </td>
                <td className={TD}>
                  <span className="inline-flex items-center gap-1">
                    <SourceBadge source={d.source} />
                    <ExtLink url={d.external_url} />
                  </span>
                </td>
                <td className={TD}>
                  <Impacted domains={d.domains} hosts={d.hosts} compact />
                </td>
                <td className={`${TD} max-w-[240px] truncate text-muted-foreground`} title={[d.category, d.reason].filter(Boolean).join(" · ")}>
                  {d.category && <Badge variant="outline">{d.category}</Badge>} {d.reason}
                </td>
                <td className={`${TD} text-xs`}>
                  <When iso={d.created_at} />
                </td>
                <td className={`${TD} tabular-nums`} title={d.revoked_at ?? d.expires_at ?? "Permanent: no auto-unblock"}>
                  <Lifetime d={d} />
                </td>
                <td className={TD}>
                  <Receipts d={d} />
                </td>
                <td className={`${TD} text-right`}>
                  {d.status === "active" && (
                    <Button size="sm" variant="outline" aria-label={`Revoke ${d.target}`} onClick={() => void act.run(() => api.security.revokeDecision(d.id), `Revoked ${d.target}`, revokeEdit(d))}>
                      Revoke
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <BlockDialog open={dialog} onClose={() => setDialog(false)} onDone={onCreated} />
    </div>
  );
}

// ------------------------------------------------------- rules & enforcers

const RULE_TTLS = [
  { label: "15m", sec: 900 },
  { label: "30m", sec: 1800 },
  ...TTL_CHOICES.map((t) => ({ label: t.label, sec: t.sec })),
  { label: "7d", sec: 7 * 86400 },
];
/** Timed options, plus the rule's current value when it is not one of the presets. */
const ruleTtls = (current: number) =>
  current === PERMANENT || RULE_TTLS.some((t) => t.sec === current) ? RULE_TTLS : [...RULE_TTLS, { label: `${Math.round(current / 60)}m`, sec: current }];

function RulesTab({ rules, externalRules, detectorEnabled, enforcers, tripped, act }: { rules: SecurityRule[]; externalRules: ExternalSecurityRule[]; detectorEnabled: boolean; enforcers: EnforcerStatus[]; tripped: string[]; act: Actions }) {
  return (
    <div className="flex flex-col gap-8">
      <EnforcerCards enforcers={enforcers} />
      <section className="flex flex-col gap-2" aria-label="Detection rules">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 className="text-base font-semibold">Built-in detection rules</h2>
          <span className="text-xs text-muted-foreground tabular-nums">{num(rules.length)} rules</span>
          <Badge variant={detectorEnabled ? "success" : "default"}>{detectorEnabled ? "detector on" : "detector off"}</Badge>
        </div>
        {!detectorEnabled && <p className="text-sm text-muted-foreground">The built-in detector is switched off; rules below apply when it is enabled.</p>}
        <Table label="Rules">
          <thead>
            <tr>
              <Th>Rule</Th>
              <Th>Trigger</Th>
              <Th>Action</Th>
              <Th>Duration</Th>
              <Th>Mode</Th>
              <Th>Enabled</Th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id} className="border-t" data-testid="rule-row">
                <td className="min-w-56 px-3 py-2.5 align-middle">
                  <div className="flex flex-wrap items-center gap-1.5 font-medium">
                    {r.name}
                    {tripped.includes(r.id) && (
                      <Badge variant="destructive" title="The circuit breaker stopped this rule from enforcing. Set the mode to enforce again to reset it.">
                        breaker tripped
                      </Badge>
                    )}
                  </div>
                  {r.description && <div className="mt-0.5 text-xs text-muted-foreground">{r.description}</div>}
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 align-middle">
                  <Badge variant="outline">
                    ≥{num(r.threshold)} in {r.window_sec}s{r.min_domains ? ` · ${r.min_domains}+ domains` : ""}
                  </Badge>
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 align-middle text-xs">
                  <span className="inline-flex items-center gap-1.5">
                    <Badge variant={r.action === "block" ? "destructive" : "warning"}>{r.action}</Badge>
                    {r.ttl_sec === PERMANENT ? <Badge variant="destructive">Permanent</Badge> : <span className="tabular-nums text-muted-foreground">{Math.round(r.ttl_sec / 60)}m</span>}
                  </span>
                </td>
                <td className="px-3 py-2.5 align-middle">
                  <select
                    aria-label={`Duration for ${r.name}`}
                    className={selectClass}
                    value={r.ttl_sec}
                    onChange={(e) => {
                      const patch = { ttl_sec: Number(e.target.value) };
                      void act.run(() => api.security.updateRule(r.id, patch), `${r.name}: ${patch.ttl_sec === PERMANENT ? "permanent" : "timed"}`, ruleEdit(r.id, patch));
                    }}
                  >
                    <option value={PERMANENT}>Permanent (no auto-unblock)</option>
                    {ruleTtls(r.ttl_sec).map((t) => (
                      <option key={t.sec} value={t.sec}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="px-3 py-2.5 align-middle">
                  <select
                    aria-label={`Mode for ${r.name}`}
                    className={selectClass}
                    value={r.mode}
                    onChange={(e) => {
                      const patch = { mode: e.target.value as RuleMode };
                      void act.run(() => api.security.updateRule(r.id, patch), `${r.name}: ${patch.mode}`, ruleEdit(r.id, patch));
                    }}
                  >
                    <option value="observe">observe</option>
                    <option value="approve">approve</option>
                    <option value="enforce">enforce</option>
                  </select>
                </td>
                <td className="px-3 py-2.5 align-middle">
                  <Switch
                    aria-label={`Enable ${r.name}`}
                    checked={r.enabled}
                    onChange={(e) => {
                      const patch = { enabled: e.target.checked };
                      void act.run(() => api.security.updateRule(r.id, patch), `${r.name} ${patch.enabled ? "enabled" : "disabled"}`, ruleEdit(r.id, patch));
                    }}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      </section>
      <ExternalRules rules={externalRules} />
    </div>
  );
}

// ---------------------------------------------------------------- allowlist

function AllowlistTab({ entries, act }: { entries: AllowlistEntry[]; act: Actions }) {
  const [cidr, setCidr] = useState("");
  const [comment, setComment] = useState("");
  const protectedEntries = entries.filter((e) => e.source === "config");
  const operator = entries.filter((e) => e.source !== "config");
  const add = async () => {
    const ok = await act.run(() => api.security.addAllowlist(cidr.trim(), comment.trim()), `${cidr.trim()} added to the allowlist`, {
      apply: (d, entry) => ({ ...d, allowlist: [...d.allowlist.filter((x) => x.id !== entry.id), entry] }),
    });
    if (ok) {
      setCidr("");
      setComment("");
    }
  };
  return (
    <div className="flex flex-col gap-4">
      <form
        className="flex flex-wrap items-end gap-2"
        aria-label="Add allowlist entry"
        onSubmit={(e) => {
          e.preventDefault();
          if (cidr.trim()) void add();
        }}
      >
        <label className="flex flex-col gap-1 text-sm">
          IP or CIDR
          <Input aria-label="Allowlist IP or CIDR" placeholder="198.51.100.0/24" value={cidr} onChange={(e) => setCidr(e.target.value)} />
        </label>
        <label className="flex min-w-48 flex-1 flex-col gap-1 text-sm">
          Comment
          <Input aria-label="Allowlist comment" placeholder="Why this must never be blocked" value={comment} onChange={(e) => setComment(e.target.value)} />
        </label>
        <Button type="submit" disabled={cidr.trim() === ""}>
          Add to allowlist
        </Button>
      </form>
      <p className="text-sm text-muted-foreground">Allowlisted addresses are never blocked. Adding one also revokes any active block that overlaps it. To only quiet noisy incidents without protecting an address, use an ignore rule on the Ignores tab.</p>
      <Table label="Allowlist">
        <thead>
          <tr>
            <Th>IP / CIDR</Th>
            <Th>Source</Th>
            <Th>Comment</Th>
            <Th>Added</Th>
            <Th />
          </tr>
        </thead>
        <tbody>
          {[...protectedEntries, ...operator].map((e) => (
            <tr key={e.id} className="border-t" data-testid="allowlist-row">
              <td className="px-2 py-1.5 align-middle font-mono">
                <HostIp ip={e.cidr} host={e.host} />
              </td>
              <td className="px-2 py-1.5 align-middle">
                {e.source === "config" ? (
                  <Badge variant="info" title="Protected: set in configuration and cannot be removed here">
                    protected
                  </Badge>
                ) : (
                  <Badge variant="secondary">{e.source}</Badge>
                )}
              </td>
              <td className="px-2 py-1.5 align-middle text-muted-foreground">{e.comment}</td>
              <td className="whitespace-nowrap px-2 py-1.5 align-middle text-xs">
                <When iso={e.created_at} />
              </td>
              <td className="px-2 py-1.5 align-middle text-right">
                {e.source !== "config" && (
                  <Button size="sm" variant="outline" aria-label={`Remove ${e.cidr}`} onClick={() =>
                      void act.run(() => api.security.deleteAllowlist(e.id), `${e.cidr} removed`, {
                        optimistic: (d) => ({ ...d, allowlist: d.allowlist.filter((x) => x.id !== e.id) }),
                        revert: ["allowlist"],
                      })
                    }>
                    <Trash2 size={13} aria-hidden />
                    <span className="ml-1">Remove</span>
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
    </div>
  );
}

// ------------------------------------------------------------------ policy

const SEVERITY_CHOICES: { value: AutoBlockSeverity; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "low", label: "Low+" },
  { value: "medium", label: "Medium+" },
  { value: "high", label: "High+" },
  { value: "critical", label: "Critical" },
];

function PolicyBar({ minSeverity, autoUnblock, act }: { minSeverity: AutoBlockSeverity; autoUnblock: boolean; act: Actions }) {
  return (
    <section className="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-lg border p-3" aria-label="Auto-block policy" data-testid="policy-bar">
      <div className="flex flex-col gap-1">
        <h2 className="text-sm font-semibold">Auto-block policy</h2>
        <p className="text-xs text-muted-foreground">
          {minSeverity === "off"
            ? "Nothing is blocked automatically; incidents wait for review."
            : `Rules in enforce mode block incidents of ${minSeverity} severity or higher; lower ones stay open for review.`}
        </p>
      </div>
      <div className="flex flex-wrap gap-1" role="group" aria-label="Auto-block severity">
        {SEVERITY_CHOICES.map((c) => (
          <Button
            key={c.value}
            size="sm"
            variant={minSeverity === c.value ? "default" : "outline"}
            aria-pressed={minSeverity === c.value}
            onClick={() => {
              if (minSeverity === c.value) return;
              const patch = { auto_block_min_severity: c.value };
              void act.run(() => api.security.updatePolicy(patch), `Auto-block threshold: ${c.label}`, policyEdit(patch));
            }}
          >
            {c.label}
          </Button>
        ))}
      </div>
      <label className="flex items-center gap-2 text-sm">
        <Switch
          aria-label="Auto-unblock"
          checked={autoUnblock}
          onChange={(e) => {
            const patch = { auto_unblock: e.target.checked };
            void act.run(() => api.security.updatePolicy(patch), `Auto-unblock ${patch.auto_unblock ? "on" : "off"}`, policyEdit(patch));
          }}
        />
        <span>{autoUnblock ? "Auto-unblock on · expire by TTL" : "Auto-unblock off · permanent until revoked"}</span>
      </label>
    </section>
  );
}

// --------------------------------------------------------------------- page

/** How a mutation shows up in the page data, ahead of and instead of a full reload. */
interface Edit<R> {
  /** Applied at once, before the request resolves. */
  optimistic?: (d: SecurityData) => SecurityData;
  /** Folds the server's answer into the data. */
  apply?: (d: SecurityData, result: R) => SecurityData;
  /** Slices of the data put back as they were if the request fails. */
  revert?: (keyof SecurityData)[];
}

interface Actions {
  /** Runs a mutation and toasts the result. Applies `edit` to the page data at once, then reloads in the background. Resolves true on success. */
  run: <R>(fn: () => Promise<R>, success: string, edit?: Edit<R>) => Promise<boolean>;
  /** Blocks an incident's target for a chosen time, then marks the incident approved. */
  blockIncident: (inc: SecurityIncident, ttlSec: number) => Promise<{ incident: SecurityIncident; decision?: SecurityDecision }>;
  /** Opens the ignore-rule form pre-filled from an incident. */
  ignore: (inc: SecurityIncident) => void;
}

const replaceById = <T extends { id: string }>(xs: T[], x: T): T[] => xs.map((o) => (o.id === x.id ? x : o));

const ruleEdit = (id: string, patch: { mode?: RuleMode; ttl_sec?: number; enabled?: boolean }): Edit<SecurityRule> => ({
  optimistic: (d) => ({
    ...d,
    rules: d.rules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    // Setting a rule back to enforce is what resets its tripped breaker.
    overview: patch.mode === "enforce" ? { ...d.overview, breaker_tripped: d.overview.breaker_tripped.filter((x) => x !== id) } : d.overview,
  }),
  apply: (d, rule) => (rule?.id ? { ...d, rules: replaceById(d.rules, rule) } : d),
  revert: ["rules", "overview"],
});

const policyEdit = (patch: Partial<SecurityPolicy>): Edit<SecurityPolicy> => ({
  optimistic: (d) => ({ ...d, overview: { ...d.overview, ...patch } }),
  apply: (d, policy) => (policy ? { ...d, overview: { ...d.overview, ...policy } } : d),
  revert: ["overview"],
});

const INCIDENT_STATUS_AFTER: Record<IncidentActionName, IncidentStatus> = { approve: "approved", dismiss: "dismissed", allowlist: "allowlisted" };

const incidentEdit = (inc: SecurityIncident, action: IncidentActionName): Edit<{ incident?: SecurityIncident; decision?: SecurityDecision }> => ({
  optimistic: (d) => ({ ...d, incidents: d.incidents.map((i) => (i.id === inc.id ? { ...i, status: INCIDENT_STATUS_AFTER[action] } : i)) }),
  apply: (d, res) => ({
    ...d,
    incidents: res?.incident ? replaceById(d.incidents, res.incident) : d.incidents,
    decisions: res?.decision ? [res.decision, ...d.decisions.filter((x) => x.id !== res.decision!.id)] : d.decisions,
  }),
  revert: ["incidents", "decisions"],
});

const revokeEdit = (dec: SecurityDecision): Edit<SecurityDecision> => ({
  optimistic: (d) => ({ ...d, decisions: d.decisions.map((x) => (x.id === dec.id ? { ...x, status: "revoked", revoked_at: new Date().toISOString() } : x)) }),
  apply: (d, res) => (res?.id ? { ...d, decisions: replaceById(d.decisions, res) } : d),
  revert: ["decisions"],
});

const dismissIncidents = (d: SecurityData, ids: string[]): SecurityData => {
  const open = d.incidents.filter((i) => ids.includes(i.id) && i.status === "open").length;
  return {
    ...d,
    incidents: d.incidents.map((i) => (ids.includes(i.id) && i.status === "open" ? { ...i, status: "dismissed" as const } : i)),
    overview: { ...d.overview, open_incidents: Math.max(0, d.overview.open_incidents - open) },
  };
};

const withIgnoreCount = (d: SecurityData, ignores: SecurityIgnoreRule[]): SecurityData => ({ ...d, ignores, overview: { ...d.overview, ignore_rules_count: ignores.length } });

/** A new rule: the source incident disappears from the open list at once; the server's count and a reload settle the rest. */
const createIgnoreEdit = (incidentId: string | undefined, dismissesSource: boolean): Edit<{ ignore: SecurityIgnoreRule; dismissed_count: number }> => {
  const early = dismissesSource && incidentId !== undefined;
  return {
    optimistic: early ? (d) => dismissIncidents(d, [incidentId]) : undefined,
    apply: (d, res) => {
      const next = withIgnoreCount(d, [res.ignore, ...d.ignores.filter((x) => x.id !== res.ignore.id)]);
      const extra = res.dismissed_count - (early ? 1 : 0);
      return extra > 0 ? { ...next, overview: { ...next.overview, open_incidents: Math.max(0, next.overview.open_incidents - extra) } } : next;
    },
    revert: ["incidents", "overview", "ignores"],
  };
};

const ignoreEdit = (id: string, patch: UpdateIgnoreRuleRequest): Edit<SecurityIgnoreRule> => {
  const { clear_expires_at, ...fields } = patch;
  return {
    optimistic: (d) => ({
      ...d,
      ignores: d.ignores.map((r) => {
        if (r.id !== id) return r;
        const next = { ...r, ...fields };
        if (clear_expires_at) delete next.expires_at;
        return next;
      }),
    }),
    apply: (d, rule) => (rule?.id ? { ...d, ignores: replaceById(d.ignores, rule) } : d),
    revert: ["ignores"],
  };
};

const deleteIgnoreEdit = (id: string): Edit<{ deleted: boolean }> => ({
  optimistic: (d) => withIgnoreCount(d, d.ignores.filter((r) => r.id !== id)),
  revert: ["ignores", "overview"],
});

const applyIgnoreEdit = (id: string): Edit<IgnoreApplyResult> => ({
  apply: (d, res) => {
    const next = dismissIncidents(d, res.incident_ids);
    return { ...next, ignores: next.ignores.map((r) => (r.id === id ? { ...r, match_count: r.match_count + res.dismissed_count, last_matched_at: res.dismissed_count > 0 ? new Date().toISOString() : r.last_matched_at } : r)) };
  },
});

interface SecurityData {
  overview: SecurityOverview;
  incidents: SecurityIncident[];
  decisions: SecurityDecision[];
  rules: SecurityRule[];
  externalRules: ExternalSecurityRule[];
  detectorEnabled: boolean;
  allowlist: AllowlistEntry[];
  ignores: SecurityIgnoreRule[];
  enforcers: EnforcerStatus[];
}

export function Security() {
  const [params] = useSearchParams();
  const tabParam = params.get("tab");
  const statusParam = params.get("status");
  const urlTab: TabKey = TAB_KEYS.find((k) => k === tabParam) ?? "incidents";
  const urlFilter: IncidentFilter = INCIDENT_FILTERS.find((f) => f === statusParam) ?? "open";
  const urlQuery = params.get("q") ?? "";
  const [tab, setTab] = useState<TabKey>(urlTab);
  // `?tab=` is read on mount and whenever a link changes it.
  useEffect(() => setTab(urlTab), [urlTab]);
  const state = useLoad<SecurityData>(
    async () => {
      const [overview, incidents, decisions, rules, allowlist, ignores, enforcers] = await Promise.all([
        api.security.overview(),
        api.security.incidents(),
        api.security.decisions(),
        api.security.rules(),
        api.security.allowlist(),
        api.security.ignores(),
        api.security.enforcers(),
      ]);
      return {
        overview,
        incidents: incidents.incidents,
        decisions: decisions.decisions,
        rules: rules.rules,
        externalRules: rules.external_rules ?? [],
        detectorEnabled: rules.detector_enabled,
        allowlist: allowlist.allowlist,
        ignores: ignores.ignores,
        enforcers: enforcers.enforcers,
      };
    },
    [],
    15_000,
  );

  const [incidentDraft, setIncidentDraft] = useState<IgnoreDraft>();

  const ignoreOps: IgnoreOps = {
    create: (req, incidentId) => act.run(() => api.security.createIgnore(req), `Ignore rule "${req.name}" created`, createIgnoreEdit(incidentId, !!req.apply_existing && req.enabled !== false)),
    update: (id, patch) => act.run(() => api.security.updateIgnore(id, patch), "Ignore rule updated", ignoreEdit(id, patch)),
    remove: (rule) => act.run(() => api.security.deleteIgnore(rule.id), `Ignore rule "${rule.name}" deleted`, deleteIgnoreEdit(rule.id)),
    apply: async (rule, dryRun) => {
      if (dryRun) {
        try {
          return await api.security.applyIgnore(rule.id, true);
        } catch (e) {
          toast.error(errMsg(e));
          return undefined;
        }
      }
      const box: { res?: IgnoreApplyResult } = {};
      const ok = await act.run(
        async () => {
          box.res = await api.security.applyIgnore(rule.id, false);
          return box.res;
        },
        `Applied "${rule.name}" to open incidents`,
        applyIgnoreEdit(rule.id),
      );
      return ok ? box.res : undefined;
    },
  };

  const act: Actions = {
    ignore: (inc) => setIncidentDraft(ignoreDraftFromIncident(inc)),
    run: async (fn, success, edit) => {
      const before = state.data;
      if (edit?.optimistic) state.mutate(edit.optimistic);
      try {
        const result = await fn();
        if (edit?.apply) state.mutate((d) => edit.apply!(d, result));
        toast.success(success);
        return true;
      } catch (e) {
        if (before && edit?.revert) {
          const keys = edit.revert;
          state.mutate((d) => ({ ...d, ...Object.fromEntries(keys.map((k) => [k, before[k]])) }));
        }
        toast.error(errMsg(e));
        return false;
      } finally {
        // Background refresh keeps counts and the overview honest; the page already shows the change.
        state.reload();
      }
    },
    blockIncident: async (inc, ttlSec) => {
      // The server applies the rule's own lifetime when it approves, so record
      // the chosen duration first; approving then adopts that active decision.
      const rule = state.data?.rules.find((r) => r.id === inc.rule_id);
      await api.security.createDecision({
        target: inc.target,
        action: rule?.action ?? "block",
        ttl_sec: ttlSec,
        reason: inc.summary,
        category: inc.category,
      });
      return api.security.incidentAction(inc.id, { action: "approve" });
    },
  };

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader title="Security" description="Detections, decisions and the enforcers that apply them" />
      <Async state={state}>
        {(d) => {
          const o = d.overview;
          const observeOnly = d.enforcers.length === 0;
          return (
            <>
              {observeOnly && (
                <div role="status" className="flex items-start gap-2 rounded-lg border border-[rgb(var(--ch-primary)/0.4)] bg-[rgb(var(--ch-primary)/0.08)] p-3 text-sm" data-testid="observe-banner">
                  <ShieldCheck size={16} className="mt-0.5 shrink-0" aria-hidden />
                  <span>No enforcer plugins registered — detections run in observe mode; register any enforcer plugin to enable blocking.</span>
                </div>
              )}
              {o.breaker_tripped.length > 0 && (
                <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-[rgb(var(--ch-danger)/0.08)] p-3 text-sm" data-testid="breaker-banner">
                  <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />
                  <span>
                    Circuit breaker tripped for {o.breaker_tripped.join(", ")}: automatic enforcement is paused. Set the rule&apos;s mode to enforce again to reset it.
                  </span>
                </div>
              )}
              {d.enforcers.length > 0 && (
                <div className="flex flex-wrap items-center gap-2" aria-label="Active enforcers" data-testid="enforcer-chips">
                  {d.enforcers.map((e) => (
                    <button
                      key={e.name}
                      type="button"
                      title={e.description || undefined}
                      onClick={() => setTab("rules")}
                      className="inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs hover:bg-muted"
                      data-testid="enforcer-chip"
                    >
                      <span className={`inline-block size-2 rounded-full ${e.healthy ? "bg-[rgb(var(--ch-success))]" : "bg-[rgb(var(--ch-warning))]"}`} aria-label={e.healthy ? "healthy" : "unhealthy"} />
                      <span className="font-medium">{e.name} · {e.mode}</span>
                      {e.description && <span className="text-muted-foreground">{e.description}</span>}
                    </button>
                  ))}
                </div>
              )}
              <PolicyBar minSeverity={o.auto_block_min_severity ?? "medium"} autoUnblock={o.auto_unblock ?? true} act={act} />
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
                <DashboardMetricCard label="Active decisions" icon={<Gavel size={16} />} value={num(o.active_decisions)} detail="blocked or challenged now" tone={o.active_decisions > 0 ? "warning" : "success"} />
                <DashboardMetricCard label="Open incidents" icon={<ShieldAlert size={16} />} value={num(o.open_incidents)} detail="awaiting a decision" tone={o.open_incidents > 0 ? "warning" : "success"} />
                <DashboardMetricCard label="Pending approvals" icon={<AlertTriangle size={16} />} value={num(o.pending_approvals)} detail="rules in approve mode" tone={o.pending_approvals > 0 ? "info" : "success"} />
                <DashboardMetricCard label="Ignore rules" icon={<BellOff size={16} />} value={num(o.ignore_rules_count ?? d.ignores.length)} detail="suppress known-noisy incidents" tone="primary" />
                <DashboardMetricCard
                  label="Healthy enforcers"
                  icon={<ShieldCheck size={16} />}
                  value={`${num(o.enforcers_healthy)}/${num(o.enforcers_total)}`}
                  detail={observeOnly ? "observe-only" : "registered enforcers"}
                  tone={observeOnly ? "primary" : o.enforcers_healthy < o.enforcers_total ? "warning" : "success"}
                />
              </div>
              <Tabs
                tabs={[
                  { value: "incidents", label: "Incidents" },
                  { value: "decisions", label: "Active Decisions" },
                  { value: "rules", label: "Rules & Enforcers" },
                  { value: "ignores", label: "Ignores" },
                  { value: "allowlist", label: "Allowlist" },
                ]}
                value={tab}
                onValueChange={(v) => setTab(v as TabKey)}
              />
              {tab === "incidents" && <IncidentsTab incidents={d.incidents} act={act} autoUnblock={o.auto_unblock} initialQuery={urlQuery} initialFilter={urlFilter} />}
              {tab === "decisions" && <DecisionsTab
                  decisions={d.decisions}
                  act={act}
                  onCreated={(dec) => {
                    state.mutate((x) => ({ ...x, decisions: [dec, ...x.decisions.filter((y) => y.id !== dec.id)] }));
                    state.reload();
                  }}
                />}
              {tab === "rules" && <RulesTab rules={d.rules} externalRules={d.externalRules} detectorEnabled={d.detectorEnabled} enforcers={d.enforcers} tripped={o.breaker_tripped} act={act} />}
              {tab === "ignores" && <IgnoresPanel rules={d.ignores} ops={ignoreOps} />}
              {tab === "allowlist" && <AllowlistTab entries={d.allowlist} act={act} />}
              <IgnoreFormDialog draft={incidentDraft} onClose={() => setIncidentDraft(undefined)} onSave={(dr, req) => saveIgnore(ignoreOps, dr, req)} />
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}
