# crowdsec plugin

A read-only Wayline plugin that surfaces active [CrowdSec](https://www.crowdsec.net/)
decisions. Wayline core stays CrowdSec-agnostic: this plugin builds only on
`pkg/plugin` and `pkg/pluginsdk` and talks to the CrowdSec Local API (LAPI)
with the Go standard library.

It only ever calls `GET /v1/decisions` with a bouncer key (`X-Api-Key`). It
never changes decisions or alerts. The key is held in a `pluginsdk.Token`, so it
is never logged, printed or placed in an error. Redirects are not followed, so
the key can't be forwarded elsewhere.

## Create the bouncer key

On the CrowdSec host (or `kubectl exec` into the LAPI pod):

```sh
cscli bouncers add wayline -o raw
```

Store the printed key as a secret and give it to the plugin through
`CROWDSEC_API_KEY_FILE` (preferred) or `CROWDSEC_API_KEY_ENV`.

## What it does

- `/sync` (topology): one `address` entity per active `Ip` or `Range` decision
  (`crowdsec:ip:<ip>` / `crowdsec:range:<cidr>`, `source: crowdsec`) with
  `crowdsec_*` labels, plus a low-priority (30) address binding for each `Ip`
  decision, so host, LAN and container bindings always win and only unknown
  external IPs resolve to CrowdSec. The list is capped at
  `CROWDSEC_MAX_ENTITIES`; local `crowdsec`/`cscli` decisions come first, then
  the rest in a stable order, so a large community blocklist can't flood the map.
- `/enrich`: checks **every** entity's IPs (`ip:<addr>` or `crowdsec:ip:<addr>`
  IDs, `ip`/`address`/`ipv4`/`ipv6` labels, or a name that is an IP) against
  the **full** decision set, uncapped: exact IPs first, then the most specific
  CIDR. It adds `annotation.crowdsec_status`, `_scenario`, `_origin`, `_scope`,
  `_duration` and `_simulated`, and `link.crowdsec` when `CROWDSEC_PUBLIC_URL`
  is set.
- Decisions are cached for `CROWDSEC_TTL`. If LAPI fails, the last good
  snapshot keeps being served; with no snapshot yet the answer is empty. Wayline
  is never given an error because CrowdSec is down.
- When an IP has several decisions, a local (`crowdsec`/`cscli`) one beats
  `CAPI`/`lists`. Decisions with other scopes (`Country`, `AS`) are ignored.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `CROWDSEC_LAPI_URL` | required | LAPI base URL, e.g. `http://crowdsec.crowdsec.svc:8080` (no credentials) |
| `CROWDSEC_API_KEY_FILE` | | file holding the bouncer key |
| `CROWDSEC_API_KEY_ENV` | `CROWDSEC_API_KEY` | name of the variable holding the key |
| `CROWDSEC_CA_FILE` | | PEM CA bundle to trust for the LAPI |
| `CROWDSEC_INSECURE_SKIP_VERIFY` | `false` | skip LAPI TLS verification |
| `CROWDSEC_ORIGINS` | all | comma-separated `/sync` origin allowlist, e.g. `crowdsec,cscli` (does not limit `/enrich`) |
| `CROWDSEC_SCENARIOS` | all | comma-separated, case-insensitive scenario substrings; limits both `/sync` and `/enrich` |
| `CROWDSEC_INCLUDE_SIMULATED` | `true` | keep simulated decisions (detect-only setups); they carry `crowdsec_simulated=true` |
| `CROWDSEC_MAX_ENTITIES` | `500` | `/sync` entity cap (`0` emits none, leaving enrichment only) |
| `CROWDSEC_PUBLIC_URL` | | http(s) URL for `link.crowdsec`; invalid values (e.g. `javascript:`, embedded credentials) fail startup |
| `CROWDSEC_TTL` | `30s` | decision cache lifetime |
| `CROWDSEC_INTERVAL` | `60s` | push interval (push mode) |

### Pull-webhook mode (default, when `WAYLINE_URL` is unset)

| Variable | Default | Meaning |
| --- | --- | --- |
| `LISTEN` | `127.0.0.1:9105` | listen address |
| `PLUGIN_BEARER_TOKEN_FILE` / `PLUGIN_BEARER_TOKEN_ENV` | | the token Wayline must present |

Register it in Wayline as an enricher pointing at `http://<host>:9105`.

### Push mode (when `WAYLINE_URL` is set)

| Variable | Default | Meaning |
| --- | --- | --- |
| `WAYLINE_URL` | | Wayline server base URL |
| `WAYLINE_PLUGIN_TOKEN_FILE` | | file holding the plugin token (`wl_plug_...`) |
| `WAYLINE_PLUGIN_TOKEN_ENV` | `WAYLINE_PLUGIN_TOKEN` | name of the variable holding it |

It registers as `crowdsec` (`kind: enricher`, capability `entities`) and pushes
topology every `CROWDSEC_INTERVAL`. Annotations need pull mode, because
Wayline only calls `/enrich` on webhook enrichers.

## Build

```sh
go build -o wayline-plugin-crowdsec ./contrib/plugins/crowdsec
```
