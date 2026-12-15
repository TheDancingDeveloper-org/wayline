import { Badge, EmptyState, PageHeader, Progress, Tabs } from "@braedonsaunders/appkit-ui";
import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { api } from "../api";
import { Async } from "../components/Async";
import { ago, bytes, num, pct } from "../format";
import { useLoad } from "../hooks";
import type { Entity, HostSummary } from "../types";

// Entity kinds emitted by the built-in connectors and the agent
// (internal/connectors/common). External plugins may add others; those show
// under "All" and are labelled by their own kind.
const KIND_LABEL: Record<string, string> = {
  host: "Hosts & Tailscale",
  device: "LAN devices",
  domain: "Domains",
  tunnel: "Tunnels",
  proxy: "Proxies",
  upstream: "Upstreams",
  address: "Addresses",
};
const TABS = [
  { value: "all", label: "All" },
  ...["host", "device", "domain", "tunnel", "proxy"].map((value) => ({ value, label: KIND_LABEL[value]! })),
];

/** Only http(s) URLs from an untrusted agent payload may become links. */
export function safeHttpUrl(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : undefined;
  } catch {
    return undefined;
  }
}

export function HostCard({ h }: { h: HostSummary }) {
  const m = h.latest;
  const netdataHref = safeHttpUrl(m.netdata_url);
  const memPct = m.mem_total_bytes > 0 ? (m.mem_used_bytes / m.mem_total_bytes) * 100 : 0;
  return (
    <div className="flex flex-col gap-3 rounded-lg border p-4" data-testid="host-card">
      <div className="flex items-center justify-between gap-2">
        <div className="font-medium">{m.host}</div>
        {m.netdata_detected ? (
          <Badge variant="success">
            Netdata
            {netdataHref && (
              <a
                href={netdataHref}
                target="_blank"
                rel="noreferrer noopener"
                aria-label={`Open Netdata for ${m.host}`}
                className="ml-1 inline-flex"
              >
                <ExternalLink size={12} />
              </a>
            )}
          </Badge>
        ) : (
          <Badge variant="secondary">/proc</Badge>
        )}
      </div>
      <div>
        <div className="mb-1 flex justify-between text-xs text-muted-foreground">
          <span>CPU</span>
          <span>{pct(m.cpu_percent)}</span>
        </div>
        <Progress value={m.cpu_percent} aria-label={`CPU ${m.host}`} />
      </div>
      <div>
        <div className="mb-1 flex justify-between text-xs text-muted-foreground">
          <span>RAM</span>
          <span>
            {bytes(m.mem_used_bytes)} / {bytes(m.mem_total_bytes)}
          </span>
        </div>
        <Progress value={memPct} aria-label={`RAM ${m.host}`} />
      </div>
      <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-sm">
        <dt className="text-muted-foreground">Load (1m)</dt>
        <dd className="text-right tabular-nums">{m.load1.toFixed(2)}</dd>
        <dt className="text-muted-foreground">Net RX / TX</dt>
        <dd className="text-right tabular-nums">
          {bytes(m.net_rx_bytes)} / {bytes(m.net_tx_bytes)}
        </dd>
        <dt className="text-muted-foreground">Conntrack</dt>
        <dd className="text-right tabular-nums">{m.conntrack_active != null ? num(m.conntrack_active) : "–"}</dd>
        <dt className="text-muted-foreground">TCP established</dt>
        <dd className="text-right tabular-nums">{m.tcp_established != null ? num(m.tcp_established) : "–"}</dd>
      </dl>
      <div className="text-xs text-muted-foreground">Updated {ago(m.time)}</div>
    </div>
  );
}

export function Hosts() {
  const [kind, setKind] = useState("all");
  const state = useLoad(
    async () => {
      const [hosts, topo] = await Promise.all([api.hosts(), api.entities()]);
      return { hosts: hosts.hosts, entities: topo.entities };
    },
    [],
    15_000,
  );

  return (
    <div className="flex flex-col gap-6 p-6">
      <PageHeader title="Hosts & Devices" description="Agent hosts, tailnet peers and LAN devices" />
      <Async state={state}>
        {({ hosts, entities }) => {
          const list: Entity[] = entities.filter((e) => kind === "all" || e.kind === kind);
          return (
            <>
              <section aria-label="Managed hosts" className="flex flex-col gap-3">
                <h2 className="text-sm font-medium text-muted-foreground">Managed hosts</h2>
                {hosts.length === 0 ? (
                  <EmptyState title="No agent hosts" description="Enroll a wayline-agent to see host metrics here." />
                ) : (
                  <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                    {hosts.map((h) => (
                      <HostCard key={h.latest.host} h={h} />
                    ))}
                  </div>
                )}
              </section>
              <section aria-label="Discovered entities" className="flex flex-col gap-3">
                <h2 className="text-sm font-medium text-muted-foreground">Discovered entities</h2>
                <Tabs
                  tabs={TABS}
                  value={kind}
                  onValueChange={setKind}
                />
                {list.length === 0 ? (
                  <EmptyState title="Nothing discovered" description="No entities of this kind yet." />
                ) : (
                  <div className="overflow-x-auto rounded-lg border">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-muted-foreground">
                          <th className="p-2 font-medium">Name</th>
                          <th className="p-2 font-medium">Kind</th>
                          <th className="p-2 font-medium">Address</th>
                          <th className="p-2 font-medium">Source</th>
                          <th className="p-2 font-medium">Updated</th>
                        </tr>
                      </thead>
                      <tbody>
                        {list.map((e) => (
                          <tr key={e.id} className="border-t" data-testid="entity-row">
                            <td className="p-2">{e.name}</td>
                            <td className="p-2">{KIND_LABEL[e.kind] ?? e.kind}</td>
                            <td className="p-2 tabular-nums">{e.labels?.ip ?? "–"}</td>
                            <td className="p-2">{e.source ?? "–"}</td>
                            <td className="p-2 text-muted-foreground">{ago(e.updated_at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          );
        }}
      </Async>
    </div>
  );
}
