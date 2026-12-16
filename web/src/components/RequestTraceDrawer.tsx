import { Badge, Drawer } from "@braedonsaunders/appkit-ui";
import { ArrowDown } from "lucide-react";
import { useState } from "react";
import { ago, time } from "../format";
import type { Entity, IncidentStatus, RequestTrace, SecurityDecision, SecurityIncident, TraceHop } from "../types";
import { SeverityBadges } from "./Impact";
import { HostIp } from "./HostIp";
import { decisionFor } from "./Threat";

export type DrawerTab = "traces" | "flagged";

const incidentStatusVariant = (s: IncidentStatus): "destructive" | "success" | "secondary" | "info" | "warning" =>
  s === "open" ? "destructive" : s === "enforced" ? "success" : s === "approved" ? "info" : "secondary";

const dateTime = (iso: string): string => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
};

function FlaggedIncident({ inc, host, blocked }: { inc: SecurityIncident; host: string; blocked: boolean }) {
  const ip = inc.target.split("/")[0]!;
  return (
    <li className="flex flex-col gap-2 rounded-lg border p-3 text-sm" data-testid="flagged-incident">
      <div className="flex flex-wrap items-center gap-1.5">
        <SeverityBadges severity={inc.severity} domains={inc.domains} />
        <Badge variant={incidentStatusVariant(inc.status)}>{inc.status}</Badge>
        {blocked && <Badge variant="destructive">Blocked</Badge>}
        <span className="font-mono text-xs">{inc.rule_id}</span>
        <span className="text-xs text-muted-foreground">
          {inc.category} · {inc.source}
        </span>
      </div>
      <div>
        <HostIp ip={inc.target} host={inc.target_host} />
      </div>
      <p>{inc.summary}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-muted-foreground">
        <dt>Hits</dt>
        <dd>{inc.hit_count}</dd>
        <dt>First seen</dt>
        <dd>
          {dateTime(inc.first_seen)} ({ago(inc.first_seen)})
        </dd>
        <dt>Last seen</dt>
        <dd>
          {dateTime(inc.last_seen)} ({ago(inc.last_seen)})
        </dd>
        {inc.hosts && inc.hosts.length > 0 && (
          <>
            <dt>Hosts</dt>
            <dd>{inc.hosts.join(", ")}</dd>
          </>
        )}
        <dt>Sample paths</dt>
        <dd className="flex flex-wrap gap-1">
          {inc.sample_paths.length === 0 ? "–" : inc.sample_paths.map((p) => (
            <code key={p} className="rounded bg-muted px-1 py-0.5 text-xs text-foreground">
              {p}
            </code>
          ))}
        </dd>
      </dl>
      <div className="flex gap-3 text-xs">
        <a className="underline" href={`/security?q=${encodeURIComponent(host)}&status=all`}>
          Open in Security
        </a>
        <a className="underline" href={`/flows?ip=${encodeURIComponent(ip)}`}>
          View flows
        </a>
      </div>
    </li>
  );
}

const joinLabel: Record<string, string> = {
  cf_ray: "CF-Ray",
  request_id: "X-Request-Id",
  heuristic: "heuristic",
};

function statusVariant(s?: number): "success" | "warning" | "destructive" | "secondary" {
  if (!s) return "secondary";
  if (s >= 500) return "destructive";
  if (s >= 400) return "warning";
  return "success";
}

function traceStatus(t: RequestTrace): number | undefined {
  for (let i = t.hops.length - 1; i >= 0; i--) {
    const st = t.hops[i].status;
    if (st) return st;
  }
  return undefined;
}

function statusDot(s?: number): string {
  if (!s) return "bg-muted-foreground";
  if (s >= 500) return "bg-red-500";
  if (s >= 400) return "bg-amber-500";
  return "bg-green-500";
}

function TraceTab({ t, selected, onSelect }: { t: RequestTrace; selected: boolean; onSelect: (id: string) => void }) {
  const status = traceStatus(t);
  const at = t.hops[0]?.time;
  const when = at ? time(at) : "–";
  const title = `${status ?? "no status"} ${t.path}${at ? ` · ${when} (${ago(at)})` : ""} · ${t.hops.length} hops`;
  return (
    <button
      type="button"
      role="tab"
      aria-selected={selected}
      title={title}
      data-testid="trace-tab"
      className="flex min-w-0 max-w-full items-center gap-1.5 rounded-md border px-2 py-1 text-xs aria-selected:bg-muted aria-selected:font-medium"
      onClick={() => onSelect(t.id)}
    >
      <span className={`h-2 w-2 shrink-0 rounded-full ${statusDot(status)}`} aria-hidden />
      <span className="shrink-0 font-mono">{status ?? "–"}</span>
      <span className="max-w-[160px] truncate">{t.path}</span>
      <span className="shrink-0 text-muted-foreground">· {when}</span>
    </button>
  );
}

function Hop({ hop, entity, index }: { hop: TraceHop; entity?: Entity; index: number }) {
  return (
    <li className="flex flex-col items-start gap-1">
      {index > 0 && <ArrowDown size={14} className="ml-3 text-muted-foreground" aria-hidden />}
      <div className="w-full rounded-lg border p-3 text-sm" data-testid="trace-hop">
        <div className="flex items-center justify-between gap-2">
          <span className="font-medium">{entity?.name ?? hop.entity_id ?? "unresolved"}</span>
          {hop.status ? <Badge variant={statusVariant(hop.status)}>{hop.status}</Badge> : null}
        </div>
        <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-muted-foreground">
          <dt>Observer</dt>
          <dd>{hop.observer}</dd>
          <dt>Side</dt>
          <dd>{hop.side ?? "–"}</dd>
          <dt>Time</dt>
          <dd>{time(hop.time)}</dd>
          <dt>Joined by</dt>
          <dd>{hop.joined_by ? (joinLabel[hop.joined_by] ?? hop.joined_by) : "origin"}</dd>
          {entity && (
            <>
              <dt>Entity</dt>
              <dd>
                {entity.kind} · {entity.id}
              </dd>
            </>
          )}
        </dl>
      </div>
    </li>
  );
}

/**
 * Hop-by-hop timeline of stitched requests (CF-Ray / X-Request-Id / heuristic)
 * for one domain. Opens on the newest trace; the others are one click away.
 */
export function RequestTraceDrawer({
  host,
  traces,
  entities,
  selectedId,
  onSelect,
  onClose,
  incidents = [],
  decisions = [],
  initialTab,
}: {
  host: string | null;
  traces: RequestTrace[];
  entities: Entity[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  onClose: () => void;
  incidents?: SecurityIncident[];
  decisions?: SecurityDecision[];
  initialTab?: DrawerTab;
}) {
  const [pick, setPick] = useState<{ key: string; tab: DrawerTab } | null>(null);
  const key = `${host}|${initialTab ?? ""}`;
  const hasFlagged = incidents.length > 0;
  const fallback: DrawerTab = hasFlagged && (initialTab === "flagged" || (initialTab === undefined && traces.length === 0)) ? "flagged" : "traces";
  const tab: DrawerTab = hasFlagged ? (pick?.key === key ? pick.tab : fallback) : "traces";
  const byId = new Map(entities.map((e) => [e.id, e]));
  const trace = traces.find((t) => t.id === selectedId) ?? traces[0];
  return (
    <Drawer
      open={host !== null}
      onClose={onClose}
      size="lg"
      title={host ? `Request trace · ${host}` : "Request trace"}
      description={trace ? `${trace.path} · ${trace.id} · ${trace.hops.length} hops` : undefined}
    >
      {hasFlagged && (
        <div className="mb-4 flex gap-1" role="tablist" aria-label="Drawer view">
          {([
            ["flagged", `Flagged events (${incidents.length})`],
            ["traces", `Request traces (${traces.length})`],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className="rounded-md border px-3 py-1 text-sm aria-selected:bg-muted aria-selected:font-medium"
              onClick={() => setPick({ key, tab: id })}
            >
              {label}
            </button>
          ))}
        </div>
      )}
      {tab === "flagged" ? (
        <ul className="flex flex-col gap-3" aria-label="Flagged events">
          {incidents.map((inc) => (
            <FlaggedIncident key={inc.id} inc={inc} host={host ?? ""} blocked={decisionFor(decisions, inc.target.split("/")[0]!) !== undefined} />
          ))}
        </ul>
      ) : traces.length === 0 ? (
        <p className="text-sm text-muted-foreground">No stitched traces for this domain in the selected range.</p>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="flex max-h-36 flex-wrap gap-1 overflow-y-auto" role="tablist" aria-label="Traces">
            {traces.map((t) => (
              <TraceTab key={t.id} t={t} selected={t.id === trace?.id} onSelect={onSelect} />
            ))}
          </div>
          {trace && (
            <ol className="flex flex-col gap-1" aria-label="Request hops">
              {trace.hops.map((h, i) => (
                <Hop key={`${h.observer}-${i}`} hop={h} index={i} entity={h.entity_id ? byId.get(h.entity_id) : undefined} />
              ))}
            </ol>
          )}
        </div>
      )}
    </Drawer>
  );
}
