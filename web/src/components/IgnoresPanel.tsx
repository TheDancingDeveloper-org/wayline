import { Badge, Button, Dialog, EmptyState, Input, Switch } from "@braedonsaunders/appkit-ui";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { num } from "../format";
import type { CreateIgnoreRuleRequest, IgnoreApplyResult, SecurityIgnoreRule, SecurityIncident, UpdateIgnoreRuleRequest } from "../types";
import { When } from "./RulesPanel";
import { ttlLeft } from "./Threat";

/** What the panel and the form need from the page; the page owns the data and the toasts. */
export interface IgnoreOps {
  create: (req: CreateIgnoreRuleRequest, incidentId?: string) => Promise<boolean>;
  update: (id: string, patch: UpdateIgnoreRuleRequest) => Promise<boolean>;
  remove: (rule: SecurityIgnoreRule) => Promise<boolean>;
  /** A dry run only counts the open incidents the rule matches; otherwise it dismisses them. */
  apply: (rule: SecurityIgnoreRule, dryRun: boolean) => Promise<IgnoreApplyResult | undefined>;
}

/** A rule being created or edited: the matchers as lists, plus where it came from. */
export interface IgnoreDraft {
  /** Set when editing an existing rule. */
  id?: string;
  /** The rule already has an expiry, so clearing the field must send `clear_expires_at`. */
  hadExpiry?: boolean;
  /** The incident the draft was started from, so it can be dismissed at once. */
  incidentId?: string;
  name: string;
  reason: string;
  enabled: boolean;
  rule_id: string;
  incident_source: string;
  target_cidrs: string[];
  host_prefixes: string[];
  dest_cidrs: string[];
  dest_ports: number[];
  domains: string[];
  path_prefixes: string[];
  expires_at: string;
  apply_existing: boolean;
}

const emptyDraft = (): IgnoreDraft => ({
  name: "", reason: "", enabled: true, rule_id: "", incident_source: "", target_cidrs: [], host_prefixes: [], dest_cidrs: [], dest_ports: [],
  domains: [], path_prefixes: [], expires_at: "", apply_existing: false,
});

export const newIgnoreDraft = emptyDraft;

export function draftFromRule(r: SecurityIgnoreRule): IgnoreDraft {
  return {
    id: r.id, hadExpiry: !!r.expires_at, name: r.name, reason: r.reason ?? "", enabled: r.enabled, rule_id: r.rule_id ?? "", incident_source: r.incident_source ?? "",
    target_cidrs: [...r.target_cidrs], host_prefixes: [...r.host_prefixes], dest_cidrs: [...r.dest_cidrs], dest_ports: [...r.dest_ports],
    domains: [...r.domains], path_prefixes: [...r.path_prefixes], expires_at: r.expires_at ?? "", apply_existing: false,
  };
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** A single address as a CIDR: a bare IPv4 becomes /32, a bare IPv6 /128. */
export function asCidr(addr: string): string {
  const a = addr.trim();
  if (a.includes("/")) return a;
  return a.includes(":") ? `${a}/128` : `${a}/32`;
}

/** `ip:port[/proto]` from an incident's sample paths, e.g. `192.168.1.160:6443/tcp`. */
export function parseDest(path: string): { cidr: string; port?: number } | undefined {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?:\/[A-Za-z]+)?$/.exec(path.trim());
  if (!m) return undefined;
  const ip = m[1]!;
  if (!IPV4.test(ip) || ip.split(".").some((o) => Number(o) > 255)) return undefined;
  const port = m[2] ? Number(m[2]) : undefined;
  return { cidr: `${ip}/32`, port: port !== undefined && port >= 1 && port <= 65535 ? port : undefined };
}

const uniq = <T,>(xs: T[]): T[] => [...new Set(xs)];

/** The namespace prefix (`arc-systems/`) of a `namespace/pod` host name. */
export const hostPrefix = (host: string): string | undefined => {
  const i = host.indexOf("/");
  return i > 0 ? host.slice(0, i + 1) : undefined;
};

/** Pre-fills an ignore rule from an incident so one click can suppress its noise. */
export function ignoreDraftFromIncident(inc: SecurityIncident): IgnoreDraft {
  const prefixes = uniq((inc.hosts ?? []).map(hostPrefix).filter((p): p is string => !!p));
  const dests = inc.sample_paths.map(parseDest).filter((d): d is NonNullable<ReturnType<typeof parseDest>> => !!d);
  return {
    ...emptyDraft(),
    incidentId: inc.id,
    name: `Ignore ${inc.rule_id} · ${prefixes[0] ?? inc.target}`,
    reason: `Noise from incident ${inc.id}: ${inc.summary}`,
    rule_id: inc.rule_id,
    incident_source: inc.source,
    // The source address is only an editable default when no host scope narrows the rule.
    target_cidrs: prefixes.length === 0 ? [asCidr(inc.target)] : [],
    host_prefixes: prefixes,
    dest_cidrs: uniq(dests.map((d) => d.cidr)),
    dest_ports: uniq(dests.flatMap((d) => (d.port === undefined ? [] : [d.port]))),
    apply_existing: true,
  };
}

const splitList = (s: string): string[] => uniq(s.split(/[\s,]+/).filter(Boolean));

const validCidr = (c: string): boolean => {
  const [addr, bits, extra] = c.split("/");
  if (extra !== undefined || !addr) return false;
  const v6 = addr.includes(":");
  if (v6) {
    if (!/^[0-9a-fA-F:.]+$/.test(addr) || !addr.includes("::") && addr.split(":").length !== 8) return false;
  } else {
    const m = IPV4.exec(addr);
    if (!m || m.slice(1).some((o) => Number(o) > 255)) return false;
  }
  if (bits === undefined) return true;
  return /^\d{1,3}$/.test(bits) && Number(bits) <= (v6 ? 128 : 32);
};

/** "YYYY-MM-DDTHH:mm" in local time, the value a datetime-local input takes. */
function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

interface FormState {
  name: string;
  reason: string;
  enabled: boolean;
  rule_id: string;
  incident_source: string;
  target_cidrs: string;
  host_prefixes: string;
  dest_cidrs: string;
  dest_ports: string;
  domains: string;
  path_prefixes: string;
  expires_at: string;
  apply_existing: boolean;
}

const toForm = (d: IgnoreDraft): FormState => ({
  name: d.name, reason: d.reason, enabled: d.enabled, rule_id: d.rule_id, incident_source: d.incident_source,
  target_cidrs: d.target_cidrs.join(", "), host_prefixes: d.host_prefixes.join(", "), dest_cidrs: d.dest_cidrs.join(", "),
  dest_ports: d.dest_ports.join(", "), domains: d.domains.join(", "), path_prefixes: d.path_prefixes.join(", "),
  expires_at: toLocalInput(d.expires_at), apply_existing: d.apply_existing,
});

/** The request a form describes, or the problems that stop it being sent. */
export function buildIgnoreRequest(f: FormState): { req?: CreateIgnoreRuleRequest; errors: string[] } {
  const errors: string[] = [];
  const name = f.name.trim();
  if (!name) errors.push("Give the rule a name.");
  const rawCidrs = [...splitList(f.target_cidrs), ...splitList(f.dest_cidrs)];
  for (const c of rawCidrs) if (!validCidr(asCidr(c))) errors.push(`${c} is not a valid IP or CIDR.`);
  const target_cidrs = splitList(f.target_cidrs).map(asCidr);
  const dest_cidrs = splitList(f.dest_cidrs).map(asCidr);
  const dest_ports = splitList(f.dest_ports).map(Number);
  for (const p of dest_ports) if (!Number.isInteger(p) || p < 1 || p > 65535) errors.push(`${Number.isNaN(p) ? "A port" : p} is not a valid port (1–65535).`);
  const rule_id = f.rule_id.trim();
  const incident_source = f.incident_source.trim();
  const host_prefixes = splitList(f.host_prefixes);
  const domains = splitList(f.domains);
  const path_prefixes = splitList(f.path_prefixes);
  if (!rule_id && !incident_source && !target_cidrs.length && !host_prefixes.length && !dest_cidrs.length && !dest_ports.length && !domains.length && !path_prefixes.length) {
    errors.push("Add at least one matcher, or the rule would ignore every incident.");
  }
  let expires_at: string | undefined;
  if (f.expires_at) {
    const t = new Date(f.expires_at);
    if (Number.isNaN(t.getTime())) errors.push("Expiry is not a valid date and time.");
    else expires_at = t.toISOString();
  }
  if (errors.length) return { errors: uniq(errors) };
  return {
    errors,
    req: {
      name, reason: (f.reason ?? "").trim(), enabled: f.enabled, rule_id, incident_source, target_cidrs, host_prefixes, dest_cidrs,
      dest_ports, domains, path_prefixes, expires_at, apply_existing: f.apply_existing,
    },
  };
}

/** Saves a form: a new rule, or a patch of an edited one (an emptied expiry clears it). */
export function saveIgnore(ops: IgnoreOps, draft: IgnoreDraft, req: CreateIgnoreRuleRequest): Promise<boolean> {
  if (!draft.id) return ops.create(req, draft.incidentId);
  const { apply_existing: _drop, expires_at, ...rest } = req;
  void _drop;
  const patch: UpdateIgnoreRuleRequest = { ...rest };
  if (expires_at) patch.expires_at = expires_at;
  else if (draft.hadExpiry) patch.clear_expires_at = true;
  return ops.update(draft.id, patch);
}

const selectInput =
  "h-9 w-full rounded-md border border-[rgb(var(--ch-border))] bg-[rgb(var(--ch-surface))] px-2 text-sm text-[rgb(var(--ch-fg))] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))]";

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span>{label}</span>
      {children}
      {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
    </label>
  );
}

/** Create or edit form for an ignore rule. Closed while `draft` is undefined. */
export function IgnoreFormDialog({
  draft,
  onClose,
  onSave,
}: {
  draft: IgnoreDraft | undefined;
  onClose: () => void;
  onSave: (draft: IgnoreDraft, req: CreateIgnoreRuleRequest) => Promise<boolean>;
}) {
  return (
    <Dialog
      open={draft !== undefined}
      onClose={onClose}
      title={draft?.id ? "Edit ignore rule" : "New ignore rule"}
      description="Incidents that match every matcher you set are dismissed instead of raised. Empty matchers match anything."
    >
      {draft && <IgnoreForm key={draft.id ?? draft.incidentId ?? "new"} draft={draft} onClose={onClose} onSave={onSave} />}
    </Dialog>
  );
}

function IgnoreForm({ draft, onClose, onSave }: { draft: IgnoreDraft; onClose: () => void; onSave: (draft: IgnoreDraft, req: CreateIgnoreRuleRequest) => Promise<boolean> }) {
  const [f, setF] = useState<FormState>(() => toForm(draft));
  const [errors, setErrors] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setF((x) => ({ ...x, [k]: v }));
  const submit = async () => {
    const { req, errors: errs } = buildIgnoreRequest(f);
    setErrors(errs);
    if (!req) return;
    setBusy(true);
    try {
      if (await onSave(draft, req)) onClose();
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      className="flex flex-col gap-3"
      aria-label="Ignore rule form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <Field label="Name">
        <Input aria-label="Ignore rule name" value={f.name} onChange={(e) => set("name", e.target.value)} />
      </Field>
      <Field label="Reason (optional)">
        <Input aria-label="Ignore reason" placeholder="Why this noise is safe to drop" value={f.reason} onChange={(e) => set("reason", e.target.value)} />
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Detection rule">
          <Input aria-label="Ignore detection rule" placeholder="e.g. multi-domain-scan" value={f.rule_id} onChange={(e) => set("rule_id", e.target.value)} />
        </Field>
        <Field label="Incident source">
          <Input aria-label="Ignore incident source" placeholder="e.g. wayline-detector" value={f.incident_source} onChange={(e) => set("incident_source", e.target.value)} />
        </Field>
        <Field label="Source IPs / CIDRs" hint="Comma or space separated">
          <Input aria-label="Ignore target CIDRs" placeholder="198.51.100.0/24" value={f.target_cidrs} onChange={(e) => set("target_cidrs", e.target.value)} />
        </Field>
        <Field label="Host prefixes" hint="Such as a namespace: arc-systems/">
          <Input aria-label="Ignore host prefixes" placeholder="arc-systems/" value={f.host_prefixes} onChange={(e) => set("host_prefixes", e.target.value)} />
        </Field>
        <Field label="Destination CIDRs">
          <Input aria-label="Ignore destination CIDRs" placeholder="192.168.1.160/32" value={f.dest_cidrs} onChange={(e) => set("dest_cidrs", e.target.value)} />
        </Field>
        <Field label="Destination ports">
          <Input aria-label="Ignore destination ports" placeholder="6443" value={f.dest_ports} onChange={(e) => set("dest_ports", e.target.value)} />
        </Field>
        <Field label="Domains">
          <Input aria-label="Ignore domains" placeholder="app.example.test" value={f.domains} onChange={(e) => set("domains", e.target.value)} />
        </Field>
        <Field label="Path prefixes">
          <Input aria-label="Ignore path prefixes" placeholder="/healthz" value={f.path_prefixes} onChange={(e) => set("path_prefixes", e.target.value)} />
        </Field>
      </div>
      <Field label="Expires (optional)" hint="Leave empty to keep the rule until you remove it">
        <input type="datetime-local" aria-label="Ignore expires at" className={selectInput} value={f.expires_at} onChange={(e) => set("expires_at", e.target.value)} />
      </Field>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <label className="flex items-center gap-2 text-sm">
          <Switch aria-label="Rule enabled" checked={f.enabled} onChange={(e) => set("enabled", e.target.checked)} />
          <span>Enabled</span>
        </label>
        {!draft.id && (
          <label className="flex items-center gap-2 text-sm">
            <Switch aria-label="Apply to open incidents now" checked={f.apply_existing} onChange={(e) => set("apply_existing", e.target.checked)} />
            <span>Dismiss matching open incidents now</span>
          </label>
        )}
      </div>
      {errors.length > 0 && (
        <ul role="alert" data-testid="ignore-form-errors" className="list-disc rounded-md border border-destructive/40 p-2 pl-6 text-sm text-[rgb(var(--ch-danger))]">
          {errors.map((e) => (
            <li key={e}>{e}</li>
          ))}
        </ul>
      )}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={busy}>
          {draft.id ? "Save changes" : "Create ignore rule"}
        </Button>
      </div>
    </form>
  );
}

// ------------------------------------------------------------------- panel

function Chip({ kind, value }: { kind: string; value: string }) {
  return (
    <Badge variant="outline" title={`${kind}: ${value}`}>
      <span data-testid="ignore-chip">
        <span className="text-muted-foreground">{kind} </span>
        {value}
      </span>
    </Badge>
  );
}

function Matchers({ r }: { r: SecurityIgnoreRule }) {
  const chips = [
    ...r.target_cidrs.map((v) => ["src", v]),
    ...r.host_prefixes.map((v) => ["host", v]),
    ...r.dest_cidrs.map((v) => ["dst", v]),
    ...r.dest_ports.map((v) => ["port", String(v)]),
    ...r.domains.map((v) => ["domain", v]),
    ...r.path_prefixes.map((v) => ["path", v]),
  ] as [string, string][];
  if (chips.length === 0) return <span className="text-xs text-muted-foreground">any</span>;
  return (
    <span className="flex flex-wrap gap-1" role="group" aria-label={`Matchers for ${r.name}`}>
      {chips.map(([k, v]) => (
        <Chip key={`${k}:${v}`} kind={k} value={v} />
      ))}
    </span>
  );
}

function Expiry({ iso }: { iso?: string }) {
  if (!iso) return <span className="text-xs text-muted-foreground">never</span>;
  const left = ttlLeft(iso);
  return (
    <Badge variant={left === "expired" ? "warning" : "info"} title={iso}>
      <span data-testid="ignore-expiry">{left === "expired" ? "expired" : `expires · ${left}`}</span>
    </Badge>
  );
}

const TD = "px-2 py-1.5 align-middle";
const TH = "whitespace-nowrap px-2 py-1.5 text-left font-medium text-muted-foreground";

export function IgnoresPanel({ rules, ops }: { rules: SecurityIgnoreRule[]; ops: IgnoreOps }) {
  const [draft, setDraft] = useState<IgnoreDraft>();
  const [preview, setPreview] = useState<Record<string, IgnoreApplyResult>>({});
  const [busy, setBusy] = useState<string>();
  const clearPreview = (id: string) =>
    setPreview((p) => {
      const { [id]: _gone, ...rest } = p;
      void _gone;
      return rest;
    });
  const test = async (r: SecurityIgnoreRule) => {
    setBusy(r.id);
    try {
      const res = await ops.apply(r, true);
      if (res) setPreview((p) => ({ ...p, [r.id]: res }));
    } finally {
      setBusy(undefined);
    }
  };
  const applyNow = async (r: SecurityIgnoreRule) => {
    setBusy(r.id);
    try {
      if (await ops.apply(r, false)) clearPreview(r.id);
    } finally {
      setBusy(undefined);
    }
  };
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start gap-3">
        <p className="min-w-64 flex-1 text-sm text-muted-foreground" data-testid="ignores-help">
          <strong className="text-foreground">Ignore rules</strong> suppress noisy incidents: a matching incident is dismissed instead of raised, but nothing is unblocked. The{" "}
          <strong className="text-foreground">Allowlist</strong> is different: it makes an IP or CIDR never blockable. Use an ignore to quiet a known-benign pattern, and the allowlist to protect an address.
        </p>
        <Button size="sm" onClick={() => setDraft(emptyDraft())}>
          <Plus size={14} aria-hidden />
          <span className="ml-1">New ignore rule</span>
        </Button>
      </div>
      {rules.length === 0 ? (
        <EmptyState title="No ignore rules" description="Create one here, or choose Ignore… on an incident to start from its details." />
      ) : (
        <div className="overflow-x-auto rounded-lg border">
          <table className="w-full text-sm" aria-label="Ignore rules">
            <thead>
              <tr>
                <th className={TH}>Rule</th>
                <th className={TH}>Scope</th>
                <th className={TH}>Matchers</th>
                <th className={TH}>Matches</th>
                <th className={TH}>Expiry</th>
                <th className={TH}>Enabled</th>
                <th className={TH}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => {
                const p = preview[r.id];
                return (
                  <FragmentRows key={r.id}>
                    <tr className="border-t" data-testid="ignore-row">
                      <td className={`${TD} min-w-44`}>
                        <div className="flex flex-wrap items-center gap-1.5 font-medium">
                          {r.name}
                          {r.source === "config" && (
                            <Badge variant="info" title="Set in configuration: it can be switched on or off here, not edited or removed">
                              config
                            </Badge>
                          )}
                        </div>
                        {r.reason && <div className="mt-0.5 text-xs text-muted-foreground">{r.reason}</div>}
                      </td>
                      <td className={TD}>
                        <span className="flex flex-wrap gap-1">
                          {r.rule_id ? <Chip kind="rule" value={r.rule_id} /> : <span className="text-xs text-muted-foreground">any rule</span>}
                          {r.incident_source && <Chip kind="source" value={r.incident_source} />}
                        </span>
                      </td>
                      <td className={`${TD} max-w-sm`}>
                        <Matchers r={r} />
                      </td>
                      <td className={`${TD} whitespace-nowrap text-xs`}>
                        <span className="tabular-nums font-medium" data-testid="ignore-match-count">
                          {num(r.match_count)} {r.match_count === 1 ? "match" : "matches"}
                        </span>
                        <div className="text-muted-foreground">{r.last_matched_at ? <When iso={r.last_matched_at} /> : "never matched"}</div>
                      </td>
                      <td className={TD}>
                        <Expiry iso={r.expires_at} />
                      </td>
                      <td className={TD}>
                        <Switch aria-label={`Enable ignore ${r.name}`} checked={r.enabled} onChange={(e) => void ops.update(r.id, { enabled: e.target.checked })} />
                      </td>
                      <td className={`${TD} whitespace-nowrap`}>
                        <span className="inline-flex items-center gap-1" role="group" aria-label={`Actions for ignore ${r.name}`}>
                          <Button size="sm" variant="outline" disabled={busy === r.id} aria-label={`Test ${r.name} against open incidents`} title="Dry run: count the open incidents this rule would dismiss" onClick={() => void test(r)}>
                            Test / Apply to open
                          </Button>
                          {r.source !== "config" && (
                            <>
                              <Button size="sm" variant="outline" aria-label={`Edit ${r.name}`} onClick={() => setDraft(draftFromRule(r))}>
                                <Pencil size={13} aria-hidden />
                                <span className="ml-1">Edit</span>
                              </Button>
                              <Button size="sm" variant="outline" aria-label={`Delete ${r.name}`} onClick={() => void ops.remove(r)}>
                                <Trash2 size={13} aria-hidden />
                                <span className="ml-1">Delete</span>
                              </Button>
                            </>
                          )}
                        </span>
                      </td>
                    </tr>
                    {p && (
                      <tr className="border-t bg-[rgb(var(--ch-elevated))]" data-testid="ignore-preview">
                        <td colSpan={7} className="px-3 py-2">
                          <div className="flex flex-wrap items-center gap-3 text-sm" role="status">
                            <span>
                              {p.matched_count === 0
                                ? `Dry run: ${r.name} matches no open incidents.`
                                : `Dry run: ${r.name} would dismiss ${num(p.matched_count)} open incident${p.matched_count === 1 ? "" : "s"}.`}
                            </span>
                            {p.matched_count > 0 && (
                              <Button size="sm" disabled={busy === r.id || !r.enabled} title={r.enabled ? undefined : "Enable the rule to apply it"} aria-label={`Apply ${r.name} to ${p.matched_count} open incidents`} onClick={() => void applyNow(r)}>
                                Apply now
                              </Button>
                            )}
                            <Button size="sm" variant="outline" onClick={() => clearPreview(r.id)}>
                              Close
                            </Button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </FragmentRows>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <IgnoreFormDialog draft={draft} onClose={() => setDraft(undefined)} onSave={(d, req) => saveIgnore(ops, d, req)} />
    </div>
  );
}

/** Groups a row with its preview row under one key. */
function FragmentRows({ children }: { children: ReactNode }) {
  return <>{children}</>;
}
