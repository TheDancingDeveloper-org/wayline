import { Badge, Button, EmptyState, Input, PageContainer, PageHeader } from "@braedonsaunders/appkit-ui";
import { ChevronRight } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { Async } from "../components/Async";
import { ThreatBadge } from "../components/Threat";
import { RangeSelect } from "../components/RangeSelect";
import { RequestTraceDrawer, type DrawerTab } from "../components/RequestTraceDrawer";
import { ago, num } from "../format";
import { useLoad } from "../hooks";
import type { DomainSummary, Entity, EntitiesResponse, RangeKey, RequestTrace, SecurityIncident } from "../types";

function followEdges(start: Entity, topo: EntitiesResponse): Entity[] {
  const byId = new Map(topo.entities.map((e) => [e.id, e]));
  const chain = [start];
  const seen = new Set([start.id]);
  for (let cur = start; ; ) {
    const edge = topo.edges.find((e) => e.from_entity_id === cur.id && !seen.has(e.to_entity_id));
    const next = edge && byId.get(edge.to_entity_id);
    if (!next) break;
    chain.push(next);
    seen.add(next.id);
    cur = next;
  }
  return chain;
}

/**
 * Declared hop chain for a domain: Domain -> Edge Proxy -> Upstream -> Landing.
 * With no exact domain entity carrying edges, falls back to the nearest wildcard
 * DNS record (foo.bar.example.com -> *.bar.example.com -> *.example.com).
 */
export function declaredChain(host: string, topo: EntitiesResponse): Entity[] {
  const domains = topo.entities.filter((e) => e.kind === "domain");
  const hasEdges = (e: Entity) => topo.edges.some((x) => x.from_entity_id === e.id);
  const exact = domains.find((e) => e.name === host);
  if (exact && hasEdges(exact)) return followEdges(exact, topo);
  const labels = host.split(".");
  for (let i = 1; i < labels.length - 1; i++) {
    const wild = `*.${labels.slice(i).join(".")}`;
    const hit = domains.find((e) => e.name === wild && hasEdges(e));
    if (hit) return followEdges(hit, topo);
  }
  return exact ? [exact] : [];
}

/** Hop chain taken from the newest live trace for a host, or [] when none. */
export function observedChain(host: string, traces: RequestTrace[], topo: EntitiesResponse): string[] {
  let best: { t: number; names: string[] } | undefined;
  for (const tr of traces) {
    if (tr.host !== host || tr.hops.length === 0) continue;
    const t = Math.max(...tr.hops.map((h) => Date.parse(h.time) || 0));
    if (best && t <= best.t) continue;
    const names: string[] = [];
    for (const h of [...tr.hops].sort((a, b) => (Date.parse(a.time) || 0) - (Date.parse(b.time) || 0))) {
      const name = (h.entity_id && topo.entities.find((e) => e.id === h.entity_id)?.name) || h.observer;
      if (names[names.length - 1] !== name) names.push(name);
    }
    best = { t, names };
  }
  return best?.names ?? [];
}

/** Incidents that still matter (not dismissed or allowlisted) naming a domain. */
export function incidentsFor(host: string, incidents: SecurityIncident[]): SecurityIncident[] {
  return incidents.filter((i) => i.domains.includes(host) && i.status !== "dismissed" && i.status !== "allowlisted");
}

function Breakdown({ d }: { d: DomainSummary }) {
  return (
    <span className="flex gap-1 text-xs">
      <Badge variant="success">2xx {num(d.status_2xx)}</Badge>
      <Badge variant="info">3xx {num(d.status_3xx)}</Badge>
      <Badge variant="warning">4xx {num(d.status_4xx)}</Badge>
      <Badge variant={d.status_5xx > 0 ? "destructive" : "secondary"}>5xx {num(d.status_5xx)}</Badge>
    </span>
  );
}

export function Domains() {
  const [range, setRange] = useState<RangeKey>("24h");
  const [params] = useSearchParams();
  const [filter, setFilter] = useState("");
  const [openHost, setOpenHost] = useState<string | null>(params.get("host"));
  const [openTab, setOpenTab] = useState<DrawerTab>("traces");
  const [traceId, setTraceId] = useState<string | null>(null);
  const [flaggedOnly, setFlaggedOnly] = useState(false);

  const state = useLoad(
    async () => {
      const [domains, topo, traces] = await Promise.all([
        api.domains(range),
        api.entities(),
        api.traces(range),
      ]);
      // Threat overlay is best effort: no security API just means no badges.
      const [sec, decs] = await Promise.all([
        api.security.incidents().catch(() => undefined),
        api.security.decisions({ status: "active" }).catch(() => undefined),
      ]);
      return { domains: domains.domains, topo, traces: traces.traces, incidents: sec?.incidents ?? [], decisions: decs?.decisions ?? [] };
    },
    [range],
    30_000,
  );

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader
        title="Domains & Ingress"
        description="Public names and the path their requests take to a landing host"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <Async state={state}>
        {({ domains, topo, traces, incidents, decisions }) => {
          const rows = domains.filter(
            (d) => d.host.includes(filter.trim().toLowerCase()) && (!flaggedOnly || incidentsFor(d.host, incidents).length > 0),
          );
          return (
            <>
              <Input
                aria-label="Filter domains"
                placeholder="Filter domains…"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                className="max-w-sm"
              />
              <Button variant={flaggedOnly ? "default" : "outline"} className="w-fit" aria-pressed={flaggedOnly} onClick={() => setFlaggedOnly((v) => !v)}>
                Flagged only
              </Button>
              {rows.length === 0 ? (
                <EmptyState title="No domains" description="No HTTP traffic matches in this range." />
              ) : (
                <ul className="flex flex-col gap-2">
                  {rows.map((d) => {
                    const declared = declaredChain(d.host, topo);
                    const chain = declared.length > 1 ? declared : [];
                    const observed = chain.length === 0 ? observedChain(d.host, traces, topo) : [];
                    const flagged = incidentsFor(d.host, incidents);
                    const blocked = new Set(flagged.map((i) => i.target).filter((t) => decisions.some((x) => x.target === t)));
                    return (
                      <li key={d.host} className="rounded-lg border" data-testid="domain-row">
                        <div className="flex flex-wrap items-center justify-between gap-3 p-3">
                          <button
                            type="button"
                            className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-3 text-left"
                            onClick={() => {
                              setTraceId(null);
                              setOpenTab("traces");
                              setOpenHost(d.host);
                            }}
                          >
                            <div>
                              <div className="font-medium">{d.host}</div>
                              <div className="text-xs text-muted-foreground">
                                {num(d.requests)} requests · last seen {ago(d.last_seen)}
                              </div>
                            </div>
                            <Breakdown d={d} />
                          </button>
                          {flagged.length > 0 && (
                            <button
                              type="button"
                              aria-label={`View ${flagged.length} flagged events for ${d.host}`}
                              onClick={() => {
                                setTraceId(null);
                                setOpenTab("flagged");
                                setOpenHost(d.host);
                              }}
                            >
                              <ThreatBadge
                                action={`${flagged.length} flagged`}
                                title={`Flagged sources: ${[...new Set(flagged.map((i) => i.target))].join(", ")}${blocked.size ? ` (${blocked.size} blocked)` : ""}`}
                              />
                            </button>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1 border-t px-3 py-2 text-sm" aria-label={`Route for ${d.host}`}>
                          {chain.length === 0 && observed.length > 0 ? (
                            <>
                              <Badge variant="secondary">observed</Badge>
                              <span className="sr-only">Observed:</span>
                              {observed.map((name, i) => (
                                <span key={`${i}:${name}`} className="flex items-center gap-1">
                                  {i > 0 && <ChevronRight size={14} className="text-muted-foreground" aria-hidden />}
                                  <Badge variant="outline">{name}</Badge>
                                </span>
                              ))}
                            </>
                          ) : chain.length === 0 ? (
                            <span className="text-muted-foreground">No declared route</span>
                          ) : (
                            chain.map((e, i) => (
                              <span key={e.id} className="flex items-center gap-1">
                                {i > 0 && <ChevronRight size={14} className="text-muted-foreground" aria-hidden />}
                                <Badge variant="outline">
                                  {e.name} <span className="ml-1 text-muted-foreground">{e.kind}</span>
                                </Badge>
                              </span>
                            ))
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
              <RequestTraceDrawer
                host={openHost}
                traces={traces.filter((t) => t.host === openHost)}
                entities={topo.entities}
                selectedId={traceId}
                onSelect={setTraceId}
                incidents={openHost ? incidentsFor(openHost, incidents) : []}
                decisions={decisions}
                initialTab={openTab}
                onClose={() => setOpenHost(null)}
              />
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}
