# Contrib plugins

Eight standalone Wayline plugins built only on `pkg/pluginsdk`. None of them
changes Wayline core, and none carries a hostname, address or secret: every
endpoint and token comes from the environment. Each is its own `main` package:

```sh
go build -o bin/ ./contrib/plugins/...
```

Token variables follow one convention. A `*_TOKEN_FILE` variable names a file
holding the token; a `*_TOKEN_ENV` variable names *the environment variable*
that holds it. Tokens are never logged or put in an error.

## cadastre: inventory annotations

A pull-webhook enricher. It matches Wayline entities by name, id, a
`hostname`/`host`/`ip`/`address` label, or an alias, case-insensitively, and
adds `annotation.canonical_name`, `role`, `site`, `services` and an optional
`link.inventory` (http(s) only).

```sh
CADASTRE_FILE=/etc/cadastre/inventory.yaml LISTEN=127.0.0.1:9101 \
PLUGIN_BEARER_TOKEN_ENV=CADASTRE_HOOK_TOKEN ./bin/cadastre
# or an HTTP JSON endpoint:
CADASTRE_URL=https://inventory.example.test/export CADASTRE_TOKEN_ENV=INVENTORY_TOKEN ./bin/cadastre
```

```yaml
hosts:
  - name: host-a.example.test
    aliases: [host-a, edge-a]
    ips: [192.0.2.10]
    role: edge
    site: site-1
    services: [proxy, dns]
    inventory_url: https://inventory.example.test/hosts/host-a
```

The HTTP endpoint returns the same document as JSON. The inventory is cached
for `CADASTRE_TTL` (default 5m); a failed reload keeps the last good copy.
Wayline connector:

```yaml
connectors:
  cadastre:
    enabled: true
    type: webhook
    url: http://127.0.0.1:9101
    allow_insecure_http: true
    capabilities: enrich
    bearer_token_env: CADASTRE_HOOK_TOKEN
```

## loki-goflow2: flows from Loki

A push plugin. It polls Loki's `query_range`, parses goflow2 JSON lines into
flow events and pushes them with a `wl_plug_` token. When goflow2 leaves
`bytes`/`packets` at 0 it uses `in_bytes`/`in_packets`. A nanosecond
watermark (last timestamp + 1ns) keeps a flow from being pushed twice.

```sh
WAYLINE_URL=https://wayline.example.test \
WAYLINE_PLUGIN_TOKEN_FILE=/run/secrets/wayline-plugin-token \
LOKI_URL=https://loki.example.test \
LOKI_QUERY='{job="docker/goflow2"}' \
LOKI_BEARER_TOKEN_ENV=LOKI_TOKEN ./bin/loki-goflow2
```

Optional: `LOKI_ORG_ID`, `LOKI_INTERVAL` (15s), `LOKI_LOOKBACK` (5m on first
start), `FLOW_OBSERVER` (used when a record has no `sampler_address`).

## egressy: VPN compliance badges

A pull-webhook enricher. It reads `GET /api/v2/status` from an Egressy
gateway and, for entities that match an enrolled client by container name,
short container id or IP, adds `annotation.vpn_gateway=egressy`,
`vpn_compliance` (`compliant` or `non_compliant`), `vpn_tunnel_status` and an
optional `link.egressy`. If Egressy is unreachable it answers with no
enrichments instead of failing.

```sh
EGRESSY_URL=http://192.0.2.5:8080 EGRESSY_PUBLIC_URL=https://egressy.example.test \
PLUGIN_BEARER_TOKEN_ENV=EGRESSY_HOOK_TOKEN LISTEN=127.0.0.1:9102 ./bin/egressy
```

`EGRESSY_TOKEN_FILE` / `EGRESSY_TOKEN_ENV` supply an optional bearer token for
Egressy itself; `EGRESSY_TTL` (15s) caches the status.

## k8s: Kubernetes / k3s discovery

Kubernetes and k3s discovery is an external plugin, not part of Wayline core.
It talks to the Kubernetes REST API with the standard library only (no
`client-go`) and is strictly read-only: it lists `nodes`, `pods`, `services`,
`endpointslices` and `ingresses`, and never reads Secrets.

It emits pod and service entities (`k8s:<cluster>:pod:<ns>/<name>`,
`k8s:<cluster>:svc:<ns>/<name>`), `domain:<host>` entities for ingress hosts,
address bindings (pod IP at priority 65; ClusterIP and LoadBalancer IPs at 60)
and declared route edges: `k8s_ingress` (domain to service, `https` when a TLS
block covers the host) and `k8s_service` (service to pod, from EndpointSlices).
Pods with `hostNetwork: true` are not bound, so a node's IP stays on its host
entity; headless services (`clusterIP: None`) get no binding. `POST /enrich`
adds `annotation.k8s_cluster`, `k8s_namespace`, `k8s_node`, `k8s_workload`,
`k8s_service` and `k8s_ingress_class`. EndpointSlices and Ingresses are
optional: a 403 or 404 on them is tolerated.

Push mode (`WAYLINE_URL` set; registers as `k8s`, kind `topology`, capabilities
`entities` and `routes`):

```sh
WAYLINE_URL=https://wayline.example.test \
WAYLINE_PLUGIN_TOKEN_FILE=/run/secrets/wayline-plugin-token \
K8S_CLUSTER_NAME=estate ./bin/k8s
```

Pull-webhook mode (no `WAYLINE_URL`; `LISTEN` defaults to `127.0.0.1:9103`):

```sh
K8S_API_URL=https://k8s.example.test:6443 K8S_TOKEN_FILE=/run/secrets/k8s-token \
K8S_CA_FILE=/run/secrets/k8s-ca.crt PLUGIN_BEARER_TOKEN_ENV=K8S_HOOK_TOKEN ./bin/k8s
```

| Variable | Meaning |
| --- | --- |
| `K8S_API_URL` | API server URL. Empty in a pod: use `KUBERNETES_SERVICE_HOST`/`_PORT` |
| `K8S_TOKEN_FILE` / `K8S_TOKEN_ENV` | bearer token file, or the variable holding it. In a pod the ServiceAccount token is read, and re-read on every request so projected-token rotation works |
| `K8S_CA_FILE` | CA bundle (in a pod: the ServiceAccount `ca.crt`) |
| `K8S_INSECURE_SKIP_VERIFY` | skip TLS verification (default `false`) |
| `K8S_CLUSTER_NAME` | cluster name in entity ids (default `default`) |
| `K8S_NAMESPACES` / `K8S_EXCLUDE_NAMESPACES` | comma-separated allowlist / denylist |
| `K8S_TTL` | webhook cache lifetime (default `30s`) |
| `K8S_INTERVAL` | push interval (default `60s`) |

Minimal read-only RBAC. It grants no access to Secrets:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: wayline-plugin-k8s, namespace: wayline}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: wayline-plugin-k8s}
rules:
  - apiGroups: [""]
    resources: [nodes, pods, services]
    verbs: [get, list]
  - apiGroups: [discovery.k8s.io]
    resources: [endpointslices]
    verbs: [get, list]
  - apiGroups: [networking.k8s.io]
    resources: [ingresses]
    verbs: [get, list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: wayline-plugin-k8s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: wayline-plugin-k8s}
subjects:
  - {kind: ServiceAccount, name: wayline-plugin-k8s, namespace: wayline}
```

## docker: Docker discovery

Docker workload discovery is an external plugin, not part of Wayline core. It
uses the standard library only and is strictly read-only and secret-safe: it
calls `GET /containers/json` and `GET /info` and nothing else. It never
inspects a container, so `Config.Env` is never fetched, and it exports only
these labels: `com.docker.compose.project`, `com.docker.compose.service`,
`org.opencontainers.image.title` and `org.opencontainers.image.version`.

It emits `docker:<host>:<name>` container entities, address bindings for every
bridge or overlay IP (priority 60; `network_mode: host` and empty IPs are
skipped so host IPs stay on the host) and `docker_publish` route edges from
`host:<host>` for published ports. Wayline creates the `host:<host>` node when
no entity of that name exists. `POST /enrich` adds `annotation.docker_host`,
`docker_image`, `docker_state`, `docker_compose_project` and
`docker_compose_service`, matching by container IP, name or 12-character id.

Push mode suits a remote Docker host (`WAYLINE_URL` set; registers as
`docker-<host>`, kind `topology`):

```sh
WAYLINE_URL=https://wayline.example.test \
WAYLINE_PLUGIN_TOKEN_FILE=/run/secrets/wayline-plugin-token ./bin/docker
```

Pull-webhook mode (no `WAYLINE_URL`; `LISTEN` defaults to `127.0.0.1:9104`):

```sh
PLUGIN_BEARER_TOKEN_ENV=DOCKER_HOOK_TOKEN ./bin/docker
```

| Variable | Meaning |
| --- | --- |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` (default) or an `http(s)://` read-only socket proxy |
| `DOCKER_CA_FILE`, `DOCKER_INSECURE_SKIP_VERIFY` | TLS settings for an `https://` proxy |
| `DOCKER_TOKEN_FILE` / `DOCKER_TOKEN_ENV` | bearer token for the proxy |
| `DOCKER_HOST_NAME` | host name override (default: `/info` `Name`, then the OS host name) |
| `DOCKER_INCLUDE_STOPPED` | also list stopped containers (default `false`) |
| `DOCKER_TTL` / `DOCKER_INTERVAL` | webhook cache (`30s`) / push interval (`60s`) |

Access to the socket: mounting `/var/run/docker.sock` or joining the `docker`
group is root-equivalent on the host, even though this plugin only issues two
GET requests. Prefer a read-only socket proxy that allows only
`GET /containers/json` and `GET /info`, for example a Tecnativa
`docker-socket-proxy` with `CONTAINERS=1 INFO=1` and every write and
`POST=0`, and point `DOCKER_HOST` at it. Run the plugin as a non-root user.

## crowdsec: active LAPI decisions and threat badges

A pull-webhook enricher (or push plugin when `WAYLINE_URL` is set), read-only
unless you opt in to the enforcer below.
It reads `GET /v1/decisions` from a CrowdSec Local API with a bouncer key
(`cscli bouncers add wayline -o raw`). `/enrich` matches every entity's IPs
against all active IP and CIDR decisions and adds `annotation.crowdsec_status`,
`crowdsec_scenario`, `crowdsec_origin`, `crowdsec_scope`, `crowdsec_duration`,
`crowdsec_simulated` and an optional `link.crowdsec`. `/sync` emits a capped
set of `address` entities (local decisions first) with low-priority bindings.
If the LAPI is unreachable it keeps serving the last good snapshot.

```sh
CROWDSEC_LAPI_URL=http://crowdsec.example.test:8080 \
CROWDSEC_API_KEY_FILE=/run/secrets/crowdsec-bouncer-key \
LISTEN=127.0.0.1:9105 PLUGIN_BEARER_TOKEN_ENV=CROWDSEC_HOOK_TOKEN ./bin/crowdsec
```

All settings (origin, scenario and simulated filters, entity cap, TLS, push
mode) are in [`crowdsec/README.md`](crowdsec/README.md).

The same decisions are also pushed as generic Wayline security decisions
(`PushDecisions`), so they appear on the `/security` page: in push mode, or
when both `LISTEN` and `WAYLINE_URL` are set (a sidecar serves `/sync` and
`/enrich` and feeds `/api/v1/ingest/decisions`).

**Opt-in enforcer.** With `CROWDSEC_ENFORCE_ENABLED=true` (default `false`) and
a LAPI watcher login (`CROWDSEC_MACHINE_LOGIN` plus
`CROWDSEC_MACHINE_PASSWORD_FILE` or `_ENV`) the plugin also serves
`GET /status`, `POST /enforce` and `POST /revoke`, creating and deleting
`origin: wayline` decisions. Disabled, `/enforce` and `/revoke` answer 501.
Register it as a `type: enforcer` connector; see
[`crowdsec/README.md`](crowdsec/README.md).

## cloudflare-waf: Cloudflare enforcer

An enforcer plugin (`pluginsdk.EnforcerHandler`) that applies Wayline block
and challenge decisions on Cloudflare with the standard library only. Two
modes:

- `list` (recommended): items of an account Custom IP List. Create one WAF
  custom rule that matches the list and it protects every zone.
- `access_rule`: zone or account IP Access Rules (`block`, `managed_challenge`).

```sh
CLOUDFLARE_ACCOUNT_ID=<account id> CLOUDFLARE_LIST_NAME=wayline \
CLOUDFLARE_WAF_TOKEN_FILE=/run/secrets/cloudflare-waf-token \
LISTEN=127.0.0.1:9106 PLUGIN_BEARER_TOKEN_ENV=CLOUDFLARE_HOOK_TOKEN ./bin/cloudflare-waf
```

It refuses private, loopback, CGNAT/Tailscale, link-local and multicast
targets, and CIDRs wider than /24 (IPv4) or /48 (IPv6), before it calls
Cloudflare. All settings are in [`cloudflare-waf/README.md`](cloudflare-waf/README.md).

## falco-rules: Falco rulesets without a Falco daemon

Loads the `falcosecurity/rules` YAML, lists its rules on the Security page and
evaluates the network-observable ones against Wayline's flows. See
[falco-rules/README.md](falco-rules/README.md).

## sigma-rules: Sigma rule database without a SIEM

Loads Sigma rules (the SigmaHQ web server, proxy and firewall rules by default,
or your own directory), lists them on the Security page and evaluates the ones
that can be seen in Wayline's HTTP and flow events. Rules it cannot evaluate
are listed as unsupported, never as active. See
[sigma-rules/README.md](sigma-rules/README.md).
