import { Badge, Button, EmptyState, Input, PageContainer, PageHeader } from "@braedonsaunders/appkit-ui";
import { ChevronRight } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { Async } from "../components/Async";
import { ThreatBadge } from "../components/Threat";
import { RangeSelect } from "../components/RangeSelect";
import { RequestTraceDrawer } from "../components/RequestTraceDrawer";
import { ago, num } from "../format";
import { useLoad } from "../hooks";
import type { DomainSummary, Entity, EntitiesResponse, RangeKey, SecurityIncident } from "../types";

/** Declared hop chain for a domain: Domain -> Edge Proxy -> Upstream -> Landing. */
export function declaredChain(host: string, topo: EntitiesResponse): Entity[] {
  const byId = new Map(topo.entities.map((e) => [e.id, e]));
  const start = topo.entities.find((e) => e.kind === "domain" && e.name === host);
  if (!start) return [];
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
                    const chain = declaredChain(d.host, topo);
                    const flagged = incidentsFor(d.host, incidents);
                    const blocked = new Set(flagged.map((i) => i.target).filter((t) => decisions.some((x) => x.target === t)));
                    return (
                      <li key={d.host} className="rounded-lg border" data-testid="domain-row">
                        <button
                          type="button"
                          className="flex w-full flex-wrap items-center justify-between gap-3 p-3 text-left"
                          onClick={() => {
                            setTraceId(null);
                            setOpenHost(d.host);
                          }}
                        >
                          <div>
                            <div className="flex flex-wrap items-center gap-2 font-medium">
                              {d.host}
                              {flagged.length > 0 && (
                                <ThreatBadge
                                  action={`${flagged.length} flagged`}
                                  title={`Flagged sources: ${[...new Set(flagged.map((i) => i.target))].join(", ")}${blocked.size ? ` (${blocked.size} blocked)` : ""}`}
                                />
                              )}
                            </div>
                            <div className="text-xs text-muted-foreground">
                              {num(d.requests)} requests · last seen {ago(d.last_seen)}
                            </div>
                          </div>
                          <Breakdown d={d} />
                        </button>
                        <div className="flex flex-wrap items-center gap-1 border-t px-3 py-2 text-sm" aria-label={`Route for ${d.host}`}>
                          {chain.length === 0 ? (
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
                onClose={() => setOpenHost(null)}
              />
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}
