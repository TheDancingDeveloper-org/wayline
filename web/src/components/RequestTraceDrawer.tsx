import { Badge, Drawer } from "@braedonsaunders/appkit-ui";
import { ArrowDown } from "lucide-react";
import { time } from "../format";
import type { Entity, RequestTrace, TraceHop } from "../types";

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
}: {
  host: string | null;
  traces: RequestTrace[];
  entities: Entity[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  onClose: () => void;
}) {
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
      {traces.length === 0 ? (
        <p className="text-sm text-muted-foreground">No stitched traces for this domain in the selected range.</p>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap gap-1" role="tablist" aria-label="Traces">
            {traces.map((t) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={t.id === trace?.id}
                className="rounded-md border px-2 py-1 text-xs aria-selected:bg-muted aria-selected:font-medium"
                onClick={() => onSelect(t.id)}
              >
                {t.path}
              </button>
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
