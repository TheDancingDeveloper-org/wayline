# Contrib plugins

Three standalone Wayline plugins built only on `pkg/pluginsdk`. None of them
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
