# External plugins

Wayline is extended without forking core through two protocols:

- **Push ingest**: your plugin calls Wayline's API with a scoped plugin token.
- **Pull webhook**: Wayline calls your plugin's `GET /sync` and `POST /enrich`.

Both use JSON over HTTP, versioned under `/api/v1`. The wire types are those
of `pkg/plugin` (`Entity`, `RouteEdge`, `FlowEvent`, `HttpEvent`,
`HostMetricSnapshot`, `Topology`). Go plugins use `pkg/pluginsdk`; other
languages need only an HTTP client.

Starter templates:

- `examples/plugins/go-enricher`: a pull-webhook enricher built on
  `pluginsdk.EnricherHandler`.
- `examples/plugins/python-push`: a standard-library-only Python 3 push
  plugin.

Both are exercised by the test suite.

Kubernetes/k3s and Docker workload discovery are external plugins built on
this SDK (`contrib/plugins/k8s` and `contrib/plugins/docker`), not part of
Wayline core: `wayline-server` and `wayline-agent` stay container- and
orchestrator-agnostic. See `contrib/plugins/README.md`.

A gRPC transport is not provided yet; the HTTP/JSON contract below is the
stable surface.

## 1. Push ingest

### Tokens

Create a plugin token (prefix `wl_plug_`) for each plugin. The plaintext is
shown once; only its hash is stored. Send it as `Authorization: Bearer
wl_plug_...`. A plugin's identity is its token's name, never a name sent in a
body.

| Token | `/api/v1/plugins/register` | `/api/v1/ingest/*` | Read API |
| --- | --- | --- | --- |
| plugin `wl_plug_` | yes | yes | 403 |
| agent `wl_agt_` | 403 | yes | 403 |
| operator | 403 | 403 | yes |

An unknown or revoked token gets 401.

### Routes

| Route | Body | Success |
| --- | --- | --- |
| `POST /api/v1/plugins/register` | `{"name","kind","version","capabilities":[...]}` | 200 `{"plugin":{...},"manifest":{...}}` |
| `POST /api/v1/ingest/entities` | `Topology`: `{"zones","entities","bindings","edges"}` | 202 `{"accepted":n}` |
| `POST /api/v1/ingest/routes` | `{"edges":[RouteEdge]}` | 202 |
| `POST /api/v1/ingest/flows` | `{"flows":[FlowEvent]}` | 202 |
| `POST /api/v1/ingest/http` | `{"events":[HttpEvent]}` | 202 |
| `POST /api/v1/ingest/metrics` | `{"snapshots":[HostMetricSnapshot]}` | 202 |
| `POST /api/v1/ingest/decisions` | `{"decisions":[SecurityDecision]}` (plugin tokens only, at most 1,000) | 202 |
| `POST /api/v1/ingest/incidents` | `{"incidents":[SecurityIncident]}` (plugin tokens only, at most 500) | 202 `{"accepted":N,"created":M}` |

Manifest fields `name`, `kind` and `version` are 1–64 characters of letters,
digits, `.`, `_` and `-`. `capabilities` is a subset of `entities`, `routes`,
`flows`, `http`, `metrics`, `topology`, `enrich`. Bodies are limited to 8 MiB
and 10,000 records; unknown JSON fields are refused with 400.

Strip query strings and the `Authorization`, `Cookie` and `Set-Cookie`
headers from HTTP events before you push them.

### Go

```go
c, err := pluginsdk.NewClient("https://wayline.example.test", pluginsdk.NewToken(os.Getenv("WAYLINE_PLUGIN_TOKEN")))
_, err = c.Register(ctx, pluginsdk.Manifest{Name: "cmdb", Version: "1.0.0", Capabilities: []string{"entities"}})
n, err := c.PushTopology(ctx, plugin.Topology{Entities: entities})
```

`pluginsdk.Token` never prints, logs or marshals its value. Errors name the
method, path and status only.

## 2. Pull webhook

Configure a connector with `type: webhook`:

```yaml
connectors:
  cmdb:
    enabled: true
    type: webhook
    url: https://cmdb-enricher.example.test
    capabilities: topology,enrich   # default: both
    interval: 5m                    # default 5m
    timeout: 10s                    # per request, default 10s
    batch_size: 100                 # entities per POST /enrich, max 500
    failure_threshold: 3            # consecutive failed rounds before backing off
    cooldown: 5m                    # how long the breaker stays open
    # allow_insecure_http: true     # only for a private in-cluster service
    bearer_token_env: CMDB_ENRICHER_TOKEN
```

`url` must be `https:`. Plain `http:` is accepted only for a loopback host or
with `allow_insecure_http: true`. URLs with credentials, a query or a fragment
are refused. `bearer_token` (or `bearer_token_env` / `bearer_token_file`) is
sent as `Authorization: Bearer ...` and is never logged, returned by the API,
or included in an error.

### `GET /sync`

Answers `200` with a `Topology` JSON object. Wayline upserts it; an entity
without a `source` gets the connector name. Any `annotation.*` or `link.*`
labels in `/sync` are dropped: annotations arrive through `/enrich`, where
they are validated.

### `POST /enrich`

Request: `{"entities":[Entity, ...]}`, at most `batch_size` per call. Wayline
sends each entity the first time it sees it and again whenever its
`updated_at` changes.

Response: `200`

```json
{"enrichments": [
  {"entity_id": "host:db-1",
   "annotations": {"owner": "team-db"},
   "links": [{"label": "runbook", "url": "https://wiki.example.test/db-1"}]}
]}
```

Wayline merges each enrichment onto the entity as labels:

- `annotations[k]` becomes `annotation.<k>`;
- `links[i]` becomes `link.<label>` = `url`.

Keys and link labels must match `[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}`; values
are at most 1024 bytes; at most 64 labels per enrichment. Link URLs must be
absolute `http:` or `https:` URLs without credentials. Anything else (for
example `javascript:` or `data:`) is dropped. Enrichment never changes an
entity's `id`, `kind`, `name`, `zone_id`, `source` or any other label.

### Go

```go
http.ListenAndServe(":9100", &pluginsdk.EnricherHandler{
    Token:    pluginsdk.NewToken(os.Getenv("CMDB_ENRICHER_TOKEN")),
    Syncer:   pluginsdk.SyncFunc(mySync),
    Enricher: pluginsdk.EnrichFunc(myEnrich),
})
```

The handler answers 401 without the configured token, 404 for a capability it
does not implement, and 405 for the wrong method.

### Fault isolation

Each webhook plugin runs on its own goroutine. Every request has the
connector's `timeout`. After `failure_threshold` consecutive failed rounds the
plugin's circuit breaker opens and Wayline makes no calls to it for
`cooldown`; then one trial round runs, and success closes the breaker. A slow
or broken plugin never delays core or any other plugin.

## 3. UI rendering

The Hosts & Devices view opens a drawer when an entity row is clicked. It
shows the entity's metadata and, under "Plugin annotations":

- every `annotation.<key>` label as a key/value row;
- every `link.<label>` label whose value is an `http:` or `https:` URL as an
  external link badge (opened with `rel="noreferrer noopener"`).

No frontend code is needed for a new plugin. Push plugins may set
`annotation.*` and `link.*` labels directly on the entities they ingest; the
UI applies the same http(s)-only rule to them.

## 4. Security rules

- Wayline is read-only by default. Plugins report what they observe; Wayline
  never acts on a plugin's answer beyond storing it. The one exception is an
  enforcer plugin (section 5), which an operator registers and promotes
  explicitly.
- Use one plugin token per plugin, and revoke it when the plugin is retired.
- Never log a token. Connector secrets never appear in logs, API responses or
  error strings.
- Plugin-supplied links are untrusted: only http(s) URLs are stored by the
  enricher runner or rendered by the UI.

## 5. Security domain and enforcer plugins

Wayline has a vendor-agnostic Security domain: incidents, decisions,
enforcement receipts, rules and an allowlist (`/api/v1/security/*`, stored in
SQLite). Core names no firewall, CDN or ban daemon. Anything that really
blocks traffic is an external **enforcer** plugin.

### Safe by default

- The four built-in rules (`multi-domain-scanner`, `http-4xx-spray`,
  `auth-bruteforce`, `port-scan-burst`) start in `observe` mode: they record
  incidents and do nothing else. The detector runs only with
  `security.enabled: true`; the read-only API is served either way.
- A rule enforces only when an operator promotes it to `approve` (an operator
  approves each incident) or `enforce` (automatic, with the safety gate and
  circuit breaker below), and only through registered enforcers. With no
  enforcer a decision is a `simulated` record.
- A new `type: enforcer` connector defaults to `mode: dry_run`: it is sent
  the decision with `dry_run: true` and must change nothing.

### Safety gate and circuit breaker

Nothing can create a decision for an invalid, unspecified or too-wide target
(automatic: wider than /24 or /48; manual: wider than /16 or /32), private
(RFC 1918, ULA), CGNAT/overlay (`100.64.0.0/10`), loopback, link-local or
multicast space, an address bound to a known estate entity (priority 40 and
up), a public CDN/proxy edge range or a `security.protected_cidrs` range, or
anything on the allowlist. A refusal is a 409 that says why. The breaker caps
automatic enforcements per rule (default 20 per 10 minutes); on a spike it
demotes the rule to `approve` and records a `security_breaker_tripped`
anomaly. Revoking or allowlisting lifts the decision on every enforcer that
applied it; expired decisions are lifted by a periodic sweep that retries
failed revokes.

### Configuration

```yaml
security:
  enabled: true            # run the detector (default false)
  interval: 30s            # detector, expiry sweep and enforcer polling
  default_ttl: 1h          # 0, 0s or never: permanent decisions (implies auto_unblock: false)
  auto_unblock: true       # false: no decision Wayline makes ever expires (default true)
  auto_block_min_severity: medium  # off|low|medium|high|critical: lowest severity an enforce-mode rule blocks on its own (default medium)
  max_auto_blocks_per_10m: 20
  breaker_window: 10m
  protected_cidrs: [198.51.100.0/24]
  allowlist: [203.0.113.5]
  rules:
    # Named fields are applied on every start, so editing server.yaml takes
    # effect; fields you do not name keep what the operator set in the API.
    http-4xx-spray: {mode: approve, threshold: 50}
    port-scan-burst: {mode: enforce, ttl: never}      # ttl 0, 0s or never: permanent
connectors:
  edge-fw:
    enabled: true
    type: enforcer
    url: https://fw.internal.example
    bearer_token_env: WAYLINE_FW_TOKEN
    mode: enforce          # or dry_run (default)
    timeout: 10s
    scopes: ip,cidr        # optional filters
    actions: block,challenge
```

**Auto-block policy.** `auto_block_min_severity` gates which incidents an
enforce-mode rule blocks on its own (`medium` blocks medium, high and critical;
`off` blocks nothing). Lower incidents stay open with a note saying why, and an
incident that escalates across the threshold is blocked on the pass that sees
it. Observe and approve rules never auto-block. The setting and `auto_unblock`
are editable at runtime with `GET/PATCH /api/v1/security/policy` (and from the
Security page). A saved value is stored in SQLite and wins over the config file
after a restart; the file only supplies the value until one is saved.

**Permanent decisions.** With `auto_unblock: false` (or `default_ttl: never`) every
decision Wayline creates is permanent: `expires_at` is omitted, enforcers get
`ttl_sec: 0`, and the expiry sweep never lifts it. Only an operator Revoke or an
allowlist entry does. A rule with `ttl: never` (or `ttl_sec: 0` through
`PATCH /api/v1/security/rules/{id}`) makes that rule's decisions permanent while
others keep their TTL, and `ttl_sec` 0 or omitted on a manual block follows the
default. `GET /api/v1/security/overview` reports `auto_unblock`. Enforcers must
accept `ttl_sec: 0`: Cloudflare entries already persist until revoked, and the
CrowdSec enforcer sends `87600h` (ten years) to the LAPI. Decisions carry the
`domains` and `hosts` of the incident they came from; incidents list the `hosts`
(observers and upstreams) a client touched, and severity rises with the number
of domains (2+: one tier, 4+: critical) and hosts (3+: at least high).

### Enforcer protocol

Wayline calls the enforcer with its bearer token, never following redirects:

| Call | Body | Answer |
| --- | --- | --- |
| `GET /status` | none | `EnforcerStatusResponse`: `healthy`, `scopes`, `actions`, `active_count`, `version` |
| `POST /enforce` | `EnforceRequest`: `decision_id`, `target`, `scope`, `action`, `ttl_sec`, `reason`, `category`, `dry_run` | `EnforceResponse`: `applied`, `dry_run`, `external_id`, `expires_at` |
| `POST /revoke` | `RevokeRequest`: `decision_id`, `target`, `external_id` | `RevokeResponse`: `revoked` |

`pluginsdk.EnforcerHandler` serves this for an `Enforcer` implementation:
constant-time bearer check (an unset token refuses everything), strict JSON,
size limit and 405 on a wrong method. It validates requests with
`EnforceRequest.Validate`. Each enforcer has a timeout and a circuit breaker;
what each did is stored as an `EnforcementReceipt`.

Two contrib plugins are worked examples:

- `contrib/plugins/cloudflare-waf` is a dedicated enforcer. It adds block and
  challenge decisions to a Cloudflare account Custom IP List (one WAF custom
  rule matches the list on every zone) or as IP Access Rules, using the
  standard library only. It refuses private, CGNAT/Tailscale, loopback and
  too-wide targets itself, as defense in depth behind the safety gate.
- `contrib/plugins/crowdsec` is read-only by default. Set
  `CROWDSEC_ENFORCE_ENABLED=true` and give it a CrowdSec watcher login and it
  also serves the enforcer routes, writing `origin: wayline` decisions to the
  CrowdSec Local API.

### Push detection plugins

A plugin with a `wl_plug_` token may read `GET /api/v1/flows`, `GET
/api/v1/entities` and `GET /api/v1/http` (the SDK's `ListFlows`,
`ListEntities` and `ListHTTPEvents`), so a detection plugin can match flows
and HTTP events against the topology without an operator token. Agent
tokens stay refused with 403. The plugin then reports what it found with
`PushIncidents` (`POST /api/v1/ingest/incidents`).

- `source` is the token's name; a body that names another source is refused
  with 400, and a token named `wayline`, `operator`, `wayline-detector` or
  `config` gets 403.
- Each incident needs `rule_id`, a `target` that is an IP or CIDR, a
  `severity` of `low`, `medium`, `high` or `critical`, and a non-empty
  `summary` (at most 1,000 characters). `category`, `domains`, `hosts` and
  `sample_paths` are length-bounded. The server sets `id`, `status` (`open`),
  and the times.
- A repeat of one `(rule_id, target)` within 15 minutes merges into the
  existing incident, so a plugin may report the same finding on every poll.
- Incidents are observed only. Nothing blocks a target unless an operator acts
  or an existing policy already handles it.

### Push threat-intel plugins

A plugin with a `wl_plug_` token can `PushDecisions` (`POST
/api/v1/ingest/decisions`). The source is the token's name. Wayline stores and
shows these decisions (and puts a `threat` on matching map nodes) but does not
enforce them. `contrib/plugins/crowdsec` pushes its active decisions this way,
so they show on the generic security page. Generic `annotation.threat_*` entity labels (`status`,
`category`, `source`, `action`, `url`, `expires_at`) also surface as a map
node's `threat`.
