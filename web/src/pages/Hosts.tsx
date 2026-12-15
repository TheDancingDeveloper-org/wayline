import { Badge, Drawer, EmptyState, PageContainer, PageHeader, Progress, Tabs } from "@braedonsaunders/appkit-ui";
import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { api } from "../api";
import { Async } from "../components/Async";
import { EntityAnnotations, safeHttpUrl } from "../components/EntityAnnotations";
import { ago, bytes, num, pct } from "../format";
import { useLoad } from "../hooks";
import type { Entity, HostSummary, MapNode } from "../types";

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

export { safeHttpUrl };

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

/** Map nodes that report VPN/egress compliance metadata, non-compliant first. */
export function vpnWorkloads(nodes: MapNode[]): MapNode[] {
  const bad = (n: MapNode) => (n.vpn?.compliance === "non_compliant" ? 0 : 1);
  return nodes
    .filter((n) => n.vpn !== undefined)
    .sort((a, b) => bad(a) - bad(b) || a.name.localeCompare(b.name));
}

/** VPN / egress compliance summary; renders nothing when no plugin reports VPN state. */
export function VpnCompliance({ nodes, onSelect }: { nodes: MapNode[]; onSelect?: (id: string) => void }) {
  if (nodes.length === 0) return null;
  const nonCompliant = nodes.filter((n) => n.vpn?.compliance === "non_compliant").length;
  return (
    <section aria-label="VPN / Egress Compliance" className="flex flex-col gap-3">
      <h2 className="text-sm font-medium text-muted-foreground">
        VPN / Egress Compliance
        <span className="ml-2" data-testid="vpn-summary">
          {nonCompliant > 0 ? `${nonCompliant} of ${nodes.length} non-compliant` : `all ${nodes.length} compliant`}
        </span>
      </h2>
      <div className="overflow-x-auto rounded-lg border">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="p-2 font-medium">Workload</th>
              <th className="p-2 font-medium">Gateway</th>
              <th className="p-2 font-medium">Compliance</th>
              <th className="p-2 font-medium">Tunnel</th>
              <th className="p-2 font-medium">Reason</th>
            </tr>
          </thead>
          <tbody>
            {nodes.map((n) => {
              const bad = n.vpn?.compliance === "non_compliant";
              return (
                <tr key={n.id} className="border-t" data-testid="vpn-row">
                  <td className="p-2">
                    <button type="button" className="underline-offset-2 hover:underline" onClick={() => onSelect?.(n.id)}>
                      {n.name}
                    </button>
                  </td>
                  <td className="p-2">{n.vpn?.gateway}</td>
                  <td className="p-2">
                    <Badge variant={bad ? "destructive" : "success"}>{bad ? "non-compliant" : (n.vpn?.compliance ?? "unknown")}</Badge>
                  </td>
                  <td className="p-2">{n.vpn?.tunnel_status ?? "unknown"}</td>
                  <td className="p-2">{n.vpn?.reason ?? "–"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function Hosts() {
  const [kind, setKind] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const state = useLoad(
    async () => {
      // The map only adds the optional VPN section, so its failure must not break the page.
      const [hosts, topo, vpn] = await Promise.all([
        api.hosts(),
        api.entities(),
        api.map("24h").then((m) => vpnWorkloads(m.nodes ?? []), () => [] as MapNode[]),
      ]);
      return { hosts: hosts.hosts, entities: topo.entities, vpn };
    },
    [],
    15_000,
  );

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader title="Hosts & Devices" description="Agent hosts, tailnet peers and LAN devices" />
      <Async state={state}>
        {({ hosts, entities, vpn }) => {
          const list: Entity[] = entities.filter((e) => kind === "all" || e.kind === kind);
          return (
            <>
              <VpnCompliance nodes={vpn} onSelect={setSelectedId} />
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
                          <tr
                            key={e.id}
                            className="cursor-pointer border-t hover:bg-muted/50"
                            data-testid="entity-row"
                            tabIndex={0}
                            aria-label={`Show details for ${e.name}`}
                            onClick={() => setSelectedId(e.id)}
                            onKeyDown={(ev) => {
                              if (ev.key === "Enter" || ev.key === " ") {
                                ev.preventDefault();
                                setSelectedId(e.id);
                              }
                            }}
                          >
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
              <EntityDrawer entity={entities.find((e) => e.id === selectedId)} onClose={() => setSelectedId(null)} />
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}

/** Entity metadata plus any plugin-supplied annotations and links. */
export function EntityDrawer({ entity, onClose }: { entity?: Entity; onClose: () => void }) {
  const core = Object.entries(entity?.labels ?? {})
    .filter(([k]) => !k.startsWith("annotation.") && !k.startsWith("link."))
    .sort(([a], [b]) => a.localeCompare(b));
  return (
    <Drawer open={entity !== undefined} onClose={onClose} size="md" title={entity?.name ?? "Entity"} description={entity?.id}>
      {entity && (
        <div className="flex flex-col gap-4">
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm" aria-label="Entity metadata">
            <dt className="text-muted-foreground">Kind</dt>
            <dd>{KIND_LABEL[entity.kind] ?? entity.kind}</dd>
            <dt className="text-muted-foreground">Source</dt>
            <dd>{entity.source ?? "–"}</dd>
            <dt className="text-muted-foreground">Zone</dt>
            <dd>{entity.zone_id ?? "–"}</dd>
            <dt className="text-muted-foreground">Updated</dt>
            <dd>{ago(entity.updated_at)}</dd>
            {core.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-muted-foreground">{k}</dt>
                <dd className="break-all">{v}</dd>
              </div>
            ))}
          </dl>
          <section aria-label="Plugin annotations" className="flex flex-col gap-2">
            <h3 className="text-sm font-medium">Plugin annotations</h3>
            <EntityAnnotations labels={entity.labels} />
          </section>
        </div>
      )}
    </Drawer>
  );
}
