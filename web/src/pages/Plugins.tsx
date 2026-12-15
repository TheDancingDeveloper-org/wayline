import { Badge, EmptyState, PageContainer, PageHeader } from "@braedonsaunders/appkit-ui";
import { api } from "../api";
import { Async } from "../components/Async";
import { ago } from "../format";
import { useLoad } from "../hooks";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section aria-label={title} className="flex flex-col gap-3">
      <h2 className="text-sm font-medium text-muted-foreground">{title}</h2>
      {children}
    </section>
  );
}

export function Plugins() {
  const state = useLoad(
    async () => {
      const [plugins, config] = await Promise.all([api.plugins(), api.config()]);
      return { plugins, config };
    },
    [],
    30_000,
  );

  return (
    <PageContainer className="flex flex-col gap-6">
      <PageHeader title="Plugins & Agents" description="Connector health, agent enrollment and server configuration" />
      <Async state={state}>
        {({ plugins, config }) => (
          <>
            <Section title="Connectors">
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {plugins.connectors.map((c) => (
                  <div key={c.name} className="flex items-center justify-between rounded-lg border p-3" data-testid="connector">
                    <span className="font-medium">{c.name}</span>
                    <Badge variant={c.enabled ? "success" : "secondary"}>{c.enabled ? "enabled" : "disabled"}</Badge>
                  </div>
                ))}
              </div>
            </Section>
            <Section title="Agents">
              {plugins.agents.length === 0 ? (
                <EmptyState
                  title="No agents enrolled"
                  description="Create a token with `wayline-server token create -kind agent -name HOST` and point wayline-agent at this server."
                />
              ) : (
                <div className="overflow-x-auto rounded-lg border">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="text-left text-muted-foreground">
                        <th className="p-2 font-medium">Hostname</th>
                        <th className="p-2 font-medium">Version</th>
                        <th className="p-2 font-medium">Netdata</th>
                        <th className="p-2 font-medium">Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {plugins.agents.map((a) => (
                        <tr key={a.id} className="border-t" data-testid="agent-row">
                          <td className="p-2">{a.hostname || a.name}</td>
                          <td className="p-2">{a.version ?? "–"}</td>
                          <td className="p-2">
                            <Badge variant={a.netdata_detected ? "success" : "secondary"}>
                              {a.netdata_detected ? "detected" : "not detected"}
                            </Badge>
                          </td>
                          <td className="p-2 text-muted-foreground">{ago(a.last_seen)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
            <Section title="External plugins">
              {plugins.plugins.length === 0 ? (
                <p className="text-sm text-muted-foreground">No external plugins have reported in.</p>
              ) : (
                <ul className="flex flex-col gap-2 text-sm">
                  {plugins.plugins.map((p) => (
                    <li key={p.id} className="flex justify-between rounded-lg border p-3">
                      <span className="font-medium">{p.name}</span>
                      <span className="text-muted-foreground">{ago(p.last_seen)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Section>
            <Section title="Server configuration">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-lg border p-3 text-sm">
                <dt className="text-muted-foreground">Listen</dt>
                <dd>{config.server.listen}</dd>
                <dt className="text-muted-foreground">Storage</dt>
                <dd>
                  {config.storage.path} · {config.storage.retention_days} day retention
                </dd>
                <dt className="text-muted-foreground">Operator token</dt>
                <dd>{config.auth.operator_token || "not set"}</dd>
                <dt className="text-muted-foreground">Trusted proxy</dt>
                <dd>{config.auth.trusted_proxy.enabled ? `header ${config.auth.trusted_proxy.header}` : "off"}</dd>
                {Object.entries(config.connectors).map(([name, c]) => (
                  <div key={name} className="contents">
                    <dt className="text-muted-foreground">{name}</dt>
                    <dd>
                      {c.enabled ? "enabled" : "disabled"}
                      {Object.keys(c.secrets).length > 0 && ` · secrets ${Object.values(c.secrets).join(", ")}`}
                    </dd>
                  </div>
                ))}
              </dl>
            </Section>
          </>
        )}
      </Async>
    </PageContainer>
  );
}
