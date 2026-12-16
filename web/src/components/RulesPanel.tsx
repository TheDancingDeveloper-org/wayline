import { Badge, Button, EmptyState, Input } from "@braedonsaunders/appkit-ui";
import { ChevronDown, ChevronRight, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { ago, dateTime, num } from "../format";
import type { EnforcerStatus, ExternalSecurityRule } from "../types";

/** A date-time with a subtle relative age after it; the tooltip carries the full ISO value. */
export function When({ iso, className = "" }: { iso?: string; className?: string }) {
  if (!iso) return <span className={className}>–</span>;
  return (
    <span className={`whitespace-nowrap tabular-nums ${className}`} title={iso}>
      {dateTime(iso)} <span className="text-muted-foreground">· {ago(iso)}</span>
    </span>
  );
}

// ---------------------------------------------------------------- enforcers

function Pills({ label, items }: { label: string; items: string[] }) {
  return (
    <div className="flex items-center gap-1.5 text-xs">
      <span className="text-muted-foreground">{label}</span>
      <Badge variant="outline">{items.length === 0 ? "–" : items.join(", ")}</Badge>
    </div>
  );
}

/** Registered enforcers as a responsive grid of status cards. */
export function EnforcerCards({ enforcers }: { enforcers: EnforcerStatus[] }) {
  return (
    <section className="flex flex-col gap-2" aria-label="Enforcers">
      <div className="flex items-baseline gap-2">
        <h2 className="text-base font-semibold">Enforcers</h2>
        <span className="text-xs text-muted-foreground">{num(enforcers.length)} registered</span>
      </div>
      {enforcers.length === 0 ? (
        <EmptyState title="No enforcers registered" description="Enforcers are optional external plugins that apply decisions elsewhere. Without one, Wayline records and shows decisions only." />
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {enforcers.map((e) => (
            <article key={e.name} className="flex flex-col gap-2 rounded-lg border p-3" data-testid="enforcer-row" aria-label={`Enforcer ${e.name}`}>
              <header className="flex items-start gap-2">
                <span
                  className={`mt-1.5 inline-block size-2.5 shrink-0 rounded-full ${e.healthy ? "bg-[rgb(var(--ch-success))]" : "bg-[rgb(var(--ch-danger))]"}`}
                  aria-hidden
                />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{e.name}</div>
                  {e.description && (
                    <div className="text-xs text-muted-foreground" data-testid="enforcer-description">
                      {e.description}
                    </div>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Badge variant={e.healthy ? "success" : "destructive"}>{e.healthy ? "healthy" : "unhealthy"}</Badge>
                  <Badge variant={e.mode === "enforce" ? "default" : "info"}>{e.mode}</Badge>
                </div>
              </header>
              <div className="flex items-end justify-between gap-2">
                <div>
                  <div className="text-2xl font-semibold tabular-nums leading-none">{num(e.active_count)}</div>
                  <div className="text-xs text-muted-foreground">active</div>
                </div>
                <div className="flex flex-col items-end gap-1">
                  <Pills label="Scopes" items={e.scopes} />
                  <Pills label="Actions" items={e.actions} />
                </div>
              </div>
              <div className="flex items-baseline justify-between gap-2 border-t pt-2 text-xs">
                <span className="text-muted-foreground">Last check</span>
                <When iso={e.last_checked} />
              </div>
              {e.last_error && (
                <div role="alert" className="rounded-md border border-destructive/40 bg-[rgb(var(--ch-danger)/0.08)] p-2 text-xs text-[rgb(var(--ch-danger))]">
                  {e.last_error}
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

// ----------------------------------------------------------- external rules

const COLLECTION = "collection";
const collectionOf = (r: ExternalSecurityRule) => r.collection || "ungrouped";
const keyOf = (source: string, name: string) => `${source}\u0000${name}`;
const matches = (r: ExternalSecurityRule, q: string) => [r.name, r.id, r.collection ?? "", r.description ?? ""].some((s) => s.toLowerCase().includes(q));

interface Group {
  source: string;
  collections: { name: string; header?: ExternalSecurityRule; items: ExternalSecurityRule[] }[];
}

function ExternalCollection({ source, name, header, items, open, onToggle }: { source: string; name: string; header?: ExternalSecurityRule; items: ExternalSecurityRule[]; open: boolean; onToggle: () => void }) {
  const enabled = items.filter((r) => r.enabled).length;
  const panel = `rules-${source}-${name}`.replace(/[^A-Za-z0-9_-]/g, "_");
  return (
    <li className="rounded-md border" data-testid="external-collection">
      <button type="button" className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm" aria-expanded={open} aria-controls={panel} onClick={onToggle}>
        {open ? <ChevronDown size={14} aria-hidden /> : <ChevronRight size={14} aria-hidden />}
        <span className="font-medium">{name}</span>
        <Badge variant={header && !header.enabled ? "default" : "success"}>{header && !header.enabled ? "disabled" : "enabled"}</Badge>
        <span className="rounded-full bg-[rgb(var(--ch-elevated))] px-2 py-0.5 text-xs tabular-nums text-muted-foreground">
          {enabled} enabled {enabled === 1 ? "scenario" : "scenarios"}
        </span>
        {header?.description && <span className="min-w-0 truncate text-xs text-muted-foreground">{header.description}</span>}
      </button>
      {open && (
        <ul id={panel} className="divide-y border-t">
          {items.length === 0 && <li className="px-3 py-2 text-xs text-muted-foreground">No scenarios listed.</li>}
          {items.map((r) => (
            <li key={r.id} className="grid gap-x-3 gap-y-0.5 px-3 py-1.5 text-xs sm:grid-cols-[minmax(12rem,20rem)_1fr]" data-testid="external-rule">
              <span className="flex flex-wrap items-center gap-1.5">
                <span className="break-all font-mono">{r.name}</span>
                {r.category && r.category !== COLLECTION && <Badge variant="outline">{r.category}</Badge>}
                {r.version && <Badge variant="secondary">v{r.version}</Badge>}
                {!r.enabled && <Badge variant="default">disabled</Badge>}
              </span>
              <span className="text-muted-foreground">{r.description || "No description."}</span>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

/** Rules reported by plugins: read-only, filterable by source, searchable, collapsible by collection. */
export function ExternalRules({ rules }: { rules: ExternalSecurityRule[] }) {
  const [query, setQuery] = useState("");
  const [source, setSource] = useState<string | null>(null);
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set());
  const q = query.trim().toLowerCase();

  const sourceCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of rules) counts.set(r.source, (counts.get(r.source) ?? 0) + (r.category === COLLECTION ? 0 : 1));
    return [...counts.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [rules]);

  const groups: Group[] = useMemo(() => {
    const bySource = new Map<string, Map<string, ExternalSecurityRule[]>>();
    for (const r of rules) {
      if (source && r.source !== source) continue;
      const cols = bySource.get(r.source) ?? new Map<string, ExternalSecurityRule[]>();
      const name = collectionOf(r);
      cols.set(name, [...(cols.get(name) ?? []), r]);
      bySource.set(r.source, cols);
    }
    return [...bySource.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([src, cols]) => ({
        source: src,
        collections: [...cols.entries()]
          .sort(([a], [b]) => a.localeCompare(b))
          .flatMap(([name, rs]) => {
            const header = rs.find((r) => r.category === COLLECTION);
            const all = rs.filter((r) => r.category !== COLLECTION);
            if (!q) return [{ name, header, items: all }];
            // A collection that matches by itself keeps every scenario; otherwise only matching ones.
            const own = name.toLowerCase().includes(q) || (header ? matches(header, q) : false);
            const items = own ? all : all.filter((r) => matches(r, q));
            return own || items.length > 0 ? [{ name, header, items }] : [];
          }),
      }))
      .filter((g) => g.collections.length > 0);
  }, [rules, source, q]);

  if (rules.length === 0) return null;
  const totalRules = rules.filter((r) => r.category !== COLLECTION).length;
  const totalCollections = new Set(rules.map((r) => keyOf(r.source, collectionOf(r)))).size;
  const shownKeys = groups.flatMap((g) => g.collections.map((c) => keyOf(g.source, c.name)));
  const shownRules = groups.reduce((n, g) => n + g.collections.reduce((m, c) => m + c.items.length, 0), 0);
  const toggle = (k: string) =>
    setOpenKeys((prev) => {
      const next = new Set(prev);
      if (!next.delete(k)) next.add(k);
      return next;
    });

  return (
    <section className="flex flex-col gap-3" aria-label="External plugin rules">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="text-base font-semibold">External plugin rules</h2>
        <span className="text-xs text-muted-foreground tabular-nums" data-testid="external-summary">
          {num(totalRules)} {totalRules === 1 ? "rule" : "rules"} · {num(totalCollections)} {totalCollections === 1 ? "collection" : "collections"} · {num(sourceCounts.length)} {sourceCounts.length === 1 ? "source" : "sources"}
        </span>
      </div>
      <p className="text-sm text-muted-foreground">Reported by plugins and read-only here; change them in the system that owns them.</p>
      <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label="External rule filters">
        <div className="flex flex-wrap gap-1" role="group" aria-label="Rule source">
          <Button size="sm" variant={source === null ? "default" : "outline"} aria-pressed={source === null} onClick={() => setSource(null)}>
            All <span className="ml-1 tabular-nums opacity-80">{num(totalRules)}</span>
          </Button>
          {sourceCounts.map(([name, n]) => (
            <Button key={name} size="sm" variant={source === name ? "default" : "outline"} aria-pressed={source === name} onClick={() => setSource(source === name ? null : name)}>
              {name} <span className="ml-1 tabular-nums opacity-80">{num(n)}</span>
            </Button>
          ))}
        </div>
        <div className="relative max-w-xs flex-1">
          <Search size={14} className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input aria-label="Search external rules" placeholder="Search name, id, collection…" value={query} onChange={(e) => setQuery(e.target.value)} className="pl-7" />
        </div>
        <div className="ml-auto flex gap-1">
          <Button size="sm" variant="outline" onClick={() => setOpenKeys(new Set(shownKeys))}>
            Expand all
          </Button>
          <Button size="sm" variant="outline" onClick={() => setOpenKeys(new Set())}>
            Collapse all
          </Button>
        </div>
      </div>
      {(q || source) && (
        <p className="text-xs text-muted-foreground tabular-nums" role="status">
          Showing {num(shownRules)} of {num(totalRules)} rules
        </p>
      )}
      {groups.length === 0 ? (
        <EmptyState title="No matching rules" description="No external rule matches this search and source filter." />
      ) : (
        groups.map((g) => (
          <div key={g.source} className="flex flex-col gap-1" data-testid="external-source">
            <h3 className="text-sm font-medium">{g.source}</h3>
            <ul className="flex flex-col gap-1">
              {g.collections.map((c) => {
                const k = keyOf(g.source, c.name);
                return <ExternalCollection key={k} source={g.source} name={c.name} header={c.header} items={c.items} open={openKeys.has(k)} onToggle={() => toggle(k)} />;
              })}
            </ul>
          </div>
        ))
      )}
    </section>
  );
}
