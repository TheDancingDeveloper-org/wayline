import { Badge, PageContainer, PageHeader } from "@braedonsaunders/appkit-ui";
import { DashboardMetricCard, DashboardPanel } from "@braedonsaunders/appkit-dashboard/primitives";
import { Activity, AlertTriangle, ArrowDownUp, BarChart3, Database, Globe, Network, Server, Shield, ShieldAlert, TrendingUp } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Async } from "../components/Async";
import { bySeverityThenRecent, Impacted, SeverityBadges } from "../components/Impact";
import { RangeSelect } from "../components/RangeSelect";
import { SegmentBar, SparkChart } from "../components/SparkChart";
import { ago, bps, bytes, num, pct, rangeSeconds, rate, time } from "../format";
import { useLoad } from "../hooks";
import type { DirectionTotals, HttpStatusTotals, OverviewPoint, RangeKey, TopTalker } from "../types";

const ZERO_DIRECTION: DirectionTotals = { ingress_bytes: 0, egress_bytes: 0, east_west_bytes: 0, ingress_flows: 0, egress_flows: 0, east_west_flows: 0 };
const ZERO_STATUS: HttpStatusTotals = { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, avg_duration_ms: 0 };
const EMPTY_SERIES: OverviewPoint[] = [];
const EMPTY_TALKERS: TopTalker[] = [];

const directionVariant = (d: string): "info" | "success" | "secondary" => (d === "ingress" ? "info" : d === "egress" ? "success" : "secondary");
const directionLabel = (d: string): string => d.replace("_", "-");
/** Short X-axis tick text: `HH:MM` up to 24h, `MMM D` for 7d. */
export function axisTime(iso: string, range: RangeKey): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return range === "7d" ? d.toLocaleDateString("en-US", { month: "short", day: "numeric" }) : d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" });
}
const sumBy = <T,>(xs: T[], f: (x: T) => number): number => xs.reduce((n, x) => n + f(x), 0);

function Empty({ children }: { children: string }) {
  return <p className="text-sm text-muted-foreground">{children}</p>;
}

export function Overview() {
  const [range, setRange] = useState<RangeKey>("1h");
  const state = useLoad(
    async () => {
      const [overview, domains, anomalies, plugins, hosts, security, incidents] = await Promise.all([
        api.overview(range),
        api.domains(range),
        api.anomalies(),
        api.plugins(),
        // The rest are optional: an older server or an empty store just hides the panel.
        api.hosts().catch(() => undefined),
        api.security.overview().catch(() => undefined),
        api.security.incidents({ status: "open" }).catch(() => undefined),
      ]);
      return {
        overview,
        domains: domains.domains,
        anomalies: anomalies.anomalies,
        plugins,
        hosts: hosts?.hosts,
        security,
        incidents: incidents?.incidents,
      };
    },
    [range],
    15_000,
  );
  const secs = rangeSeconds[range];

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader title="Overview" description="Traffic, estate coverage and security at a glance" actions={<RangeSelect value={range} onChange={setRange} />} />
      <Async state={state}>
        {({ overview: o, domains, anomalies, plugins, hosts, security, incidents }) => {
          const dir = o.direction_totals ?? ZERO_DIRECTION;
          const status = o.http_status ?? ZERO_STATUS;
          const series = o.series ?? EMPTY_SERIES;
          const talkers = (o.top_talkers ?? EMPTY_TALKERS).slice(0, 8);
          const sources = Object.entries(o.entity_counts?.by_source ?? {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
          const entityTotal = sumBy(sources, ([, n]) => n) || o.entities;
          const agents = plugins.agents;
          const withNetdata = agents.filter((a) => a.netdata_detected).length;
          const topDomains = [...domains].sort((a, b) => b.requests - a.requests).slice(0, 8);
          const dirTotal = dir.ingress_bytes + dir.egress_bytes + dir.east_west_bytes;
          const errRate = o.http_requests > 0 ? (o.http_errors / o.http_requests) * 100 : 0;
          const openIncidents = [...(incidents ?? [])].sort(bySeverityThenRecent);
          const hot = openIncidents.filter((i) => i.severity === "critical" || i.severity === "high").length;
          const enforcerOk = security && (security.enforcers_total === 0 || security.enforcers_healthy === security.enforcers_total);
          const labels = series.map((p) => time(p.time));
          const xLabels = series.map((p) => axisTime(p.time, range));
          const maxTalker = Math.max(1, ...talkers.map((t) => t.bytes));
          const maxDomain = Math.max(1, ...topDomains.map((d) => d.requests));
          return (
            <>
              {/* Row 1: KPI strip */}
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4" data-testid="kpi-strip">
                <DashboardMetricCard
                  label="Flow traffic"
                  icon={<ArrowDownUp size={16} />}
                  value={bytes(o.flow_bytes)}
                  detail={
                    <span className="flex flex-col">
                      <span>
                        {num(o.flow_count)} flows · avg {bps(o.flow_bytes / secs)}
                      </span>
                      <span>
                        In {bytes(dir.ingress_bytes)} / Out {bytes(dir.egress_bytes)}
                      </span>
                    </span>
                  }
                  tone="info"
                />
                <DashboardMetricCard
                  label="HTTP requests"
                  icon={<Activity size={16} />}
                  value={num(o.http_requests)}
                  detail={
                    <span className="flex flex-col">
                      <span>
                        {rate(o.http_requests / secs)} req/s · {num(o.http_errors)} 5xx ({pct(errRate)})
                      </span>
                      <span>avg latency {status.avg_duration_ms > 0 ? `${Math.round(status.avg_duration_ms)} ms` : "–"}</span>
                    </span>
                  }
                  tone={o.http_errors > 0 ? "warning" : "success"}
                />
                <DashboardMetricCard
                  label="Estate coverage"
                  icon={<Server size={16} />}
                  value={`${num(agents.length)} agents`}
                  detail={
                    <span className="flex flex-col">
                      <span>Netdata on {withNetdata} of {agents.length}</span>
                      <span>
                        {num(entityTotal)} entities · {num(o.domains)} domains
                      </span>
                    </span>
                  }
                  tone="primary"
                />
                {security ? (
                  <Link to="/security" aria-label="Open Security" className="block rounded-xl focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))]">
                    <DashboardMetricCard
                      label="Security posture"
                      icon={<Shield size={16} />}
                      value={`${num(security.active_decisions)} blocks`}
                      detail={
                        <span className="flex flex-col" aria-label="Security posture">
                          <span>
                            Active blocks {num(security.active_decisions)} · Open incidents {num(security.open_incidents)}
                          </span>
                          <span>{hot > 0 ? `${num(hot)} High/Critical` : "no High/Critical"}</span>
                          <span>Enforcers {security.enforcers_total === 0 ? "none (observe-only)" : `${num(security.enforcers_healthy)}/${num(security.enforcers_total)}`}</span>
                          {(security.enforcers?.length ?? 0) > 0 && (
                            <span data-testid="overview-enforcers" className="flex flex-wrap gap-x-2">
                              {security.enforcers!.map((e) => (
                                <span key={e.name} title={e.description || undefined}>
                                  <span aria-hidden>{e.healthy ? "●" : "○"}</span> {e.name} · {e.mode}
                                </span>
                              ))}
                            </span>
                          )}
                        </span>
                      }
                      tone={hot > 0 ? "danger" : security.open_incidents > 0 || !enforcerOk ? "warning" : "success"}
                      className="h-full"
                    />
                  </Link>
                ) : (
                  <DashboardMetricCard label="Security posture" icon={<Shield size={16} />} value="–" detail="Security API unavailable" tone="primary" />
                )}
              </div>

              {/* Row 2: trend charts */}
              <div className="grid gap-4 lg:grid-cols-2">
                <DashboardPanel title="Traffic throughput over time" icon={<TrendingUp size={16} />}>
                  <div className="flex flex-col gap-3">
                    <SparkChart
                      title="L3/L4 throughput over time, ingress versus egress"
                      labels={labels}
                      xLabels={xLabels}
                      format={bytes}
                      series={[
                        { label: "Ingress", color: "primary", values: series.map((p) => p.ingress_bytes) },
                        { label: "Egress", color: "accent-cyan", values: series.map((p) => p.egress_bytes) },
                      ]}
                    />
                    <div className="flex flex-col gap-1.5" data-testid="direction-split">
                      <h3 className="text-xs font-medium text-muted-foreground">Direction split</h3>
                      <SegmentBar
                        title="Direction split"
                        segments={[
                          { label: "Ingress", value: dir.ingress_bytes, color: "primary", text: bytes(dir.ingress_bytes) },
                          { label: "Egress", value: dir.egress_bytes, color: "accent-cyan", text: bytes(dir.egress_bytes) },
                          { label: "East-West", value: dir.east_west_bytes, color: "fg-muted", text: bytes(dir.east_west_bytes) },
                        ]}
                      />
                      {dirTotal === 0 && <Empty>No flow traffic in this range.</Empty>}
                    </div>
                  </div>
                </DashboardPanel>
                <DashboardPanel title="HTTP traffic and errors over time" icon={<BarChart3 size={16} />}>
                  <div className="flex flex-col gap-3">
                    <SparkChart
                      title="L7 HTTP requests and 5xx errors over time"
                      labels={labels}
                      xLabels={xLabels}
                      format={num}
                      series={[
                        { label: "Requests", color: "primary", values: series.map((p) => p.http_requests) },
                        { label: "5xx errors", color: "danger", values: series.map((p) => p.http_errors) },
                      ]}
                    />
                    <div className="flex flex-col gap-1.5" data-testid="http-status">
                      <h3 className="text-xs font-medium text-muted-foreground">HTTP status breakdown</h3>
                      <SegmentBar
                        title="HTTP status breakdown"
                        segments={[
                          { label: "2xx", value: status.s2xx, color: "success", text: num(status.s2xx) },
                          { label: "3xx", value: status.s3xx, color: "info", text: num(status.s3xx) },
                          { label: "4xx", value: status.s4xx, color: "warning", text: num(status.s4xx) },
                          { label: "5xx", value: status.s5xx, color: "danger", text: num(status.s5xx) },
                        ]}
                      />
                    </div>
                  </div>
                </DashboardPanel>
              </div>

              {/* Row 3: domains and talkers */}
              <div className="grid gap-4 lg:grid-cols-2">
                <DashboardPanel title="Top domains health" icon={<Globe size={16} />}>
                  {topDomains.length === 0 ? (
                    <Empty>No HTTP traffic in this range.</Empty>
                  ) : (
                    <ul className="flex flex-col gap-3" aria-label="Top domains health">
                      {topDomains.map((d) => (
                        <li key={d.host} className="flex flex-col gap-1" data-testid="domain-health-row">
                          <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                            <Link className="min-w-0 break-all font-medium hover:underline" to={`/domains?host=${encodeURIComponent(d.host)}`}>
                              {d.host}
                            </Link>
                            <span className="text-xs tabular-nums text-muted-foreground">
                              {num(d.requests)} req · {bytes(d.bytes)}
                              {d.requests > 0 ? ` · ${pct((d.status_5xx / d.requests) * 100)} 5xx` : ""}
                            </span>
                          </div>
                          <div style={{ width: `${Math.max(6, (d.requests / maxDomain) * 100)}%` }}>
                            <SegmentBar
                              title={`Status mix for ${d.host}`}
                              legend={false}
                              segments={[
                                { label: "2xx", value: d.status_2xx, color: "success" },
                                { label: "3xx", value: d.status_3xx, color: "info" },
                                { label: "4xx", value: d.status_4xx, color: "warning" },
                                { label: "5xx", value: d.status_5xx, color: "danger" },
                              ]}
                            />
                          </div>
                          <div className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                            <span>5xx {num(d.status_5xx)}</span>
                            <span>4xx {num(d.status_4xx)}</span>
                            <span>last {ago(d.last_seen)}</span>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </DashboardPanel>
                <DashboardPanel title="Top talkers" icon={<Network size={16} />} actions={<Link className="text-xs text-[rgb(var(--ch-primary))] hover:underline" to="/flows">All flows</Link>}>
                  {talkers.length === 0 ? (
                    <Empty>No flows in this range.</Empty>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-sm" aria-label="Top talkers">
                        <thead>
                          <tr className="text-left text-muted-foreground">
                            <th className="py-1 pr-2 font-medium">Talker</th>
                            <th className="py-1 pr-2 font-medium">Direction</th>
                            <th className="py-1 pr-2 text-right font-medium">Flows</th>
                            <th className="py-1 font-medium">Volume</th>
                          </tr>
                        </thead>
                        <tbody>
                          {talkers.map((t) => (
                            <tr key={`${t.ip}-${t.direction}`} className="border-t" data-testid="talker-row">
                              <td className="py-1.5 pr-2">
                                <Link className="hover:underline" to={`/flows?ip=${encodeURIComponent(t.ip)}`}>
                                  {t.name || t.hostname || t.ip}
                                </Link>
                                {(t.name || t.hostname) && (
                                  <div className="truncate font-mono text-xs text-muted-foreground" data-testid="talker-ip">
                                    {t.ip}
                                  </div>
                                )}
                                {((t.top_ports?.length ?? 0) > 0 || (t.targets?.length ?? 0) > 0) && (
                                  <div className="mt-1 flex flex-wrap items-center gap-1 text-xs" data-testid="talker-detail">
                                    {t.top_ports?.map((p) => (
                                      <span key={p.port} className="rounded bg-[rgb(var(--ch-elevated))] px-1.5 py-0.5 font-mono" data-testid="talker-port">
                                        {p.port}
                                      </span>
                                    ))}
                                    {(t.targets?.length ?? 0) > 0 && <span aria-hidden="true">→</span>}
                                    {t.targets?.map((g) => (
                                      <Link
                                        key={g.ip}
                                        className="max-w-full break-all rounded border px-1.5 py-0.5 hover:underline"
                                        to={g.entity_id ? "/hosts" : `/flows?ip=${encodeURIComponent(g.ip)}`}
                                        title={`${g.ip}: ${bytes(g.bytes)}, ${num(g.flows)} flows`}
                                        data-testid="talker-target"
                                      >
                                        {g.name || g.hostname ? `${g.name || g.hostname} ` : ""}
                                        <span className="font-mono text-muted-foreground">{g.ip}</span>
                                      </Link>
                                    ))}
                                  </div>
                                )}
                              </td>
                              <td className="py-1.5 pr-2">
                                <Badge variant={directionVariant(t.direction)}>{directionLabel(t.direction)}</Badge>
                              </td>
                              <td className="py-1.5 pr-2 text-right tabular-nums">{num(t.flows)}</td>
                              <td className="min-w-28 py-1.5">
                                <div className="text-xs tabular-nums">{bytes(t.bytes)}</div>
                                <div className="h-1.5 overflow-hidden rounded-full bg-[rgb(var(--ch-elevated))]">
                                  <div className="h-full rounded-full" style={{ width: `${(t.bytes / maxTalker) * 100}%`, background: "rgb(var(--ch-primary))" }} />
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </DashboardPanel>
              </div>

              {/* Row 4: fleet, discovery, security */}
              <div className="grid gap-4 lg:grid-cols-2">
                <DashboardPanel title="Fleet and discovery" icon={<Database size={16} />} actions={<Link className="text-xs text-[rgb(var(--ch-primary))] hover:underline" to="/hosts">All hosts</Link>}>
                  <div className="flex flex-col gap-4">
                    {hosts === undefined || hosts.length === 0 ? (
                      <Empty>No host metrics reported yet.</Empty>
                    ) : (
                      <ul className="flex flex-col gap-2" aria-label="Managed hosts">
                        {hosts.map(({ latest: h }) => {
                          const mem = h.mem_total_bytes > 0 ? (h.mem_used_bytes / h.mem_total_bytes) * 100 : 0;
                          return (
                            <li key={h.host} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-sm" data-testid="fleet-host">
                              <Link className="font-medium hover:underline" to="/hosts">
                                {h.host}
                              </Link>
                              <span className="flex flex-wrap items-center gap-2 text-xs tabular-nums text-muted-foreground">
                                <span>CPU {pct(h.cpu_percent)}</span>
                                <span>RAM {pct(mem)}</span>
                                <Badge variant={h.netdata_detected ? "success" : "secondary"}>{h.netdata_detected ? "Netdata" : "/proc"}</Badge>
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                    <div className="flex flex-col gap-1.5" data-testid="discovery-sources">
                      <h3 className="text-xs font-medium text-muted-foreground">Discovered sources</h3>
                      {sources.length === 0 ? (
                        <Empty>No entities discovered yet.</Empty>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {sources.map(([name, n]) => (
                            <Badge key={name} variant="outline">
                              {name} <span className="ml-1 tabular-nums">{num(n)}</span>
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </DashboardPanel>
                <DashboardPanel title="Security incidents and anomalies" icon={<ShieldAlert size={16} />} actions={security ? <Link className="text-xs text-[rgb(var(--ch-primary))] hover:underline" to="/security">View in Security</Link> : undefined}>
                  <div className="flex flex-col gap-4">
                    {incidents === undefined ? (
                      <Empty>Security data is unavailable.</Empty>
                    ) : openIncidents.length === 0 ? (
                      <Empty>No open security incidents.</Empty>
                    ) : (
                      <ul className="flex flex-col gap-3" aria-label="Open security incidents">
                        {openIncidents.slice(0, 5).map((i) => (
                          <li key={i.id} className="flex flex-col gap-1.5 rounded-lg border p-2" data-testid="overview-incident">
                            <div className="flex flex-wrap items-center gap-2">
                              <Link className="font-mono text-sm font-medium hover:underline" to="/security">
                                {i.target}
                              </Link>
                              <SeverityBadges severity={i.severity} domains={i.domains} />
                              <span className="text-xs text-muted-foreground">
                                {num(i.hit_count)} hits · {ago(i.last_seen)}
                              </span>
                            </div>
                            <Impacted domains={i.domains} hosts={i.hosts} />
                          </li>
                        ))}
                      </ul>
                    )}
                    <div className="flex flex-col gap-2" data-testid="anomalies">
                      <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                        <AlertTriangle size={12} aria-hidden /> Active anomalies
                      </h3>
                      {anomalies.length === 0 ? (
                        <Empty>No anomalies detected.</Empty>
                      ) : (
                        <ul className="flex flex-col gap-2 text-sm">
                          {anomalies.slice(0, 5).map((a) => (
                            <li key={a.id} className="flex items-start justify-between gap-3">
                              <div className="min-w-0">
                                <div className="break-all font-medium">{a.subject}</div>
                                <div className="text-muted-foreground">{a.detail}</div>
                              </div>
                              <div className="flex shrink-0 flex-col items-end gap-1">
                                <Badge variant={a.severity === "warning" ? "warning" : "info"}>{a.kind.replace("_", " ")}</Badge>
                                <span className="text-xs text-muted-foreground">{ago(a.detected_at)}</span>
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </DashboardPanel>
              </div>
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}
