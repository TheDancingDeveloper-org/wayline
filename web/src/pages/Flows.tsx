import { Badge, Button, EmptyState, Input, PageContainer, PageHeader, Tabs } from "@braedonsaunders/appkit-ui";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { Async } from "../components/Async";
import { HostIp } from "../components/HostIp";
import { ThreatBadge, decisionFor } from "../components/Threat";
import { RangeSelect } from "../components/RangeSelect";
import { bytes, num, time } from "../format";
import { useLoad } from "../hooks";
import type { DedupFlow, Direction, Entity, FlowEvent, RangeKey, SecurityDecision } from "../types";

type DirFilter = "all" | Direction;
const DIRS: DirFilter[] = ["all", "ingress", "egress", "east_west"];

/** Entity (LAN device, tailnet peer, host...) that holds an address, via its `ip` label. */
export function entityByIp(entities: Entity[], ip: string): Entity | undefined {
  return entities.find((e) => e.labels?.ip === ip);
}

function Who({ ip, host, entities, decisions }: { ip: string; host?: string; entities: Entity[]; decisions: SecurityDecision[] }) {
  const e = entityByIp(entities, ip);
  const d = decisionFor(decisions, ip);
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {e ? (
        <span title={`${e.kind} · ${e.source ?? ""}`}>
          {e.name} <span className="text-muted-foreground">({ip})</span>
        </span>
      ) : (
        <HostIp ip={ip} host={host} className="font-normal" />
      )}
      {d && <ThreatBadge action={d.action} source={d.source} title={`${d.action} · ${d.source}${d.reason ? ` · ${d.reason}` : ""}`} />}
    </span>
  );
}

export function Flows() {
  const [range, setRange] = useState<RangeKey>("1h");
  const [dedup, setDedup] = useState(true);
  const [dir, setDir] = useState<DirFilter>("all");
  const [params] = useSearchParams();
  const [query, setQuery] = useState(params.get("ip") ?? "");
  const [flaggedOnly, setFlaggedOnly] = useState(false);

  const state = useLoad(
    async () => {
      // The server filters by direction, using the stored one or inferring it from the endpoints.
      const direction = dir === "all" ? undefined : dir;
      const [flows, topo] = await Promise.all([api.flows(range, { dedup, direction }), api.entities()]);
      // Threat overlay is best effort: no security API just means no badges.
      const sec = await api.security.decisions({ status: "active" }).catch(() => undefined);
      return { flows, entities: topo.entities, decisions: sec?.decisions ?? [] };
    },
    [range, dedup, dir],
    30_000,
  );

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader
        title="Flows"
        description="L3/L4 traffic seen by every observer"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <div className="flex flex-wrap items-center gap-3">
        <Tabs
          tabs={DIRS.map((d) => ({ value: d, label: d === "east_west" ? "east-west" : d }))}
          value={dir}
          onValueChange={(v) => setDir(v as DirFilter)}
        />
        <Input
          aria-label="Search IP or observer"
          placeholder="Search IP or observer…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="max-w-xs"
        />
        <Button
          variant={dedup ? "default" : "outline"}
          aria-pressed={dedup}
          onClick={() => setDedup((d) => !d)}
        >
          Deduplicated
        </Button>
        <Button variant={flaggedOnly ? "default" : "outline"} aria-pressed={flaggedOnly} onClick={() => setFlaggedOnly((v) => !v)}>
          Flagged only
        </Button>
      </div>
      <Async state={state}>
        {({ flows, entities, decisions }) => {
          const q = query.trim().toLowerCase();
          const list = flows.flows as (FlowEvent | DedupFlow)[];
          const rows = list.filter((f) => {
            if (flaggedOnly && !decisionFor(decisions, f.src_ip) && !decisionFor(decisions, f.dst_ip)) return false;
            if (!q) return true;
            const observers = "per_observer" in f ? f.observers : [f.observer];
            return (
              f.src_ip.includes(q) ||
              f.dst_ip.includes(q) ||
              (f.src_host ?? "").includes(q) ||
              (f.dst_host ?? "").includes(q) ||
              observers.some((o) => o.toLowerCase().includes(q))
            );
          });
          return (
            <>
              {flows.observer_totals && (
                <div className="flex flex-wrap gap-2 text-sm" aria-label="Observer totals">
                  {Object.values(flows.observer_totals).map((t) => (
                    <Badge key={t.observer} variant="outline">
                      {t.observer}: {bytes(t.bytes)}
                    </Badge>
                  ))}
                </div>
              )}
              {rows.length === 0 ? (
                <EmptyState title="No flows" description="Nothing matches these filters." />
              ) : (
                <div className="overflow-x-auto rounded-lg border">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="text-left text-muted-foreground">
                        <th className="p-2 font-medium">Time</th>
                        <th className="p-2 font-medium">Source</th>
                        <th className="p-2 font-medium">Destination</th>
                        <th className="p-2 font-medium">Proto</th>
                        <th className="p-2 text-right font-medium">Bytes</th>
                        <th className="p-2 font-medium">{dedup ? "Observers" : "Observer"}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((f, i) => {
                        const merged = "per_observer" in f;
                        const when = merged ? f.bucket : f.time;
                        return (
                          <tr key={`${when}-${i}`} className="border-t align-top" data-testid="flow-row">
                            <td className="p-2 tabular-nums">{time(when)}</td>
                            <td className="p-2">
                              <Who ip={f.src_ip} host={f.src_host} entities={entities} decisions={decisions} />
                              {f.src_port ? <span className="text-muted-foreground">:{f.src_port}</span> : null}
                            </td>
                            <td className="p-2">
                              <Who ip={f.dst_ip} host={f.dst_host} entities={entities} decisions={decisions} />
                              {f.dst_port ? <span className="text-muted-foreground">:{f.dst_port}</span> : null}
                            </td>
                            <td className="p-2 uppercase">{f.protocol}</td>
                            <td className="p-2 text-right tabular-nums">{bytes(f.bytes)}</td>
                            <td className="p-2">
                              {merged ? (
                                <div className="flex flex-col gap-0.5">
                                  {f.per_observer.length > 1 && (
                                    <Badge variant="info" className="w-fit">
                                      {f.per_observer.length} observers
                                    </Badge>
                                  )}
                                  {f.per_observer.map((v) => (
                                    <span key={v.observer} className="text-xs text-muted-foreground">
                                      {v.observer}: {bytes(v.bytes)} · {num(v.packets)} pkts
                                    </span>
                                  ))}
                                </div>
                              ) : (
                                f.observer
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}
