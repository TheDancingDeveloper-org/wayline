import { Badge, PageContainer, PageHeader } from "@braedonsaunders/appkit-ui";
import {
  DashboardMetricCard,
  DashboardPanel,
} from "@braedonsaunders/appkit-dashboard/primitives";
import { Activity, AlertTriangle, ArrowDownUp, Globe, Radio, Server } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Async } from "../components/Async";
import { RangeSelect } from "../components/RangeSelect";
import { ago, bps, bytes, num, rangeSeconds, rate } from "../format";
import { useLoad } from "../hooks";
import type { RangeKey } from "../types";

export function Overview() {
  const [range, setRange] = useState<RangeKey>("1h");
  const state = useLoad(
    async () => {
      const [overview, domains, anomalies, plugins] = await Promise.all([
        api.overview(range),
        api.domains(range),
        api.anomalies(),
        api.plugins(),
      ]);
      return { overview, domains: domains.domains, anomalies: anomalies.anomalies, plugins };
    },
    [range],
    15_000,
  );
  const secs = rangeSeconds[range];

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader
        title="Overview"
        description="Ingress and egress at a glance"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <Async state={state}>
        {({ overview: o, domains, anomalies, plugins }) => {
          const agents = plugins.agents;
          const withNetdata = agents.filter((a) => a.netdata_detected).length;
          const top = [...domains].sort((a, b) => b.requests - a.requests).slice(0, 5);
          return (
            <>
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <DashboardMetricCard
                  label="Flow traffic"
                  icon={<ArrowDownUp size={16} />}
                  value={bytes(o.flow_bytes)}
                  detail={`${num(o.flow_count)} flows · avg ${bps(o.flow_bytes / secs)}`}
                  tone="info"
                />
                <DashboardMetricCard
                  label="HTTP requests"
                  icon={<Activity size={16} />}
                  value={num(o.http_requests)}
                  detail={`${rate(o.http_requests / secs)} req/s · ${num(o.http_errors)} 5xx`}
                  tone={o.http_errors > 0 ? "warning" : "success"}
                />
                <DashboardMetricCard
                  label="Active domains"
                  icon={<Globe size={16} />}
                  value={num(o.domains)}
                  detail={`${num(o.entities)} entities known`}
                  tone="primary"
                />
                <DashboardMetricCard
                  label="Connected agents"
                  icon={<Server size={16} />}
                  value={num(agents.length)}
                  detail={`Netdata on ${withNetdata} of ${agents.length}`}
                  tone="success"
                />
              </div>
              <div className="grid gap-4 lg:grid-cols-2">
                <DashboardPanel title="Top domains" icon={<Radio size={16} />}>
                  {top.length === 0 ? (
                    <p className="text-sm text-muted-foreground">No HTTP traffic in this range.</p>
                  ) : (
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-muted-foreground">
                          <th className="py-1 font-medium">Domain</th>
                          <th className="py-1 text-right font-medium">Requests</th>
                          <th className="py-1 text-right font-medium">5xx</th>
                        </tr>
                      </thead>
                      <tbody>
                        {top.map((d) => (
                          <tr key={d.host} className="border-t">
                            <td className="py-1.5">
                              <Link className="hover:underline" to={`/domains?host=${encodeURIComponent(d.host)}`}>
                                {d.host}
                              </Link>
                            </td>
                            <td className="py-1.5 text-right tabular-nums">{num(d.requests)}</td>
                            <td className="py-1.5 text-right tabular-nums">{num(d.status_5xx)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </DashboardPanel>
                <DashboardPanel title="Active anomalies" icon={<AlertTriangle size={16} />}>
                  {anomalies.length === 0 ? (
                    <p className="text-sm text-muted-foreground">No anomalies detected.</p>
                  ) : (
                    <ul className="flex flex-col gap-2 text-sm">
                      {anomalies.map((a) => (
                        <li key={a.id} className="flex items-start justify-between gap-3">
                          <div>
                            <div className="font-medium">{a.subject}</div>
                            <div className="text-muted-foreground">{a.detail}</div>
                          </div>
                          <div className="flex flex-col items-end gap-1">
                            <Badge variant={a.severity === "warning" ? "warning" : "info"}>
                              {a.kind.replace("_", " ")}
                            </Badge>
                            <span className="text-xs text-muted-foreground">{ago(a.detected_at)}</span>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </DashboardPanel>
              </div>
            </>
          );
        }}
      </Async>
    </PageContainer>
  );
}
