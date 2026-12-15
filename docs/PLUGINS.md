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

- Wayline is read-only. Plugins report what they observe; Wayline never acts
  on a plugin's answer beyond storing it.
- Use one plugin token per plugin, and revoke it when the plugin is retired.
- Never log a token. Connector secrets never appear in logs, API responses or
  error strings.
- Plugin-supplied links are untrusted: only http(s) URLs are stored by the
  enricher runner or rendered by the UI.
