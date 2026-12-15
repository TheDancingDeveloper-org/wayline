# crowdsec plugin

A Wayline plugin that surfaces active [CrowdSec](https://www.crowdsec.net/)
decisions. Wayline core stays CrowdSec-agnostic: this plugin builds only on
`pkg/plugin` and `pkg/pluginsdk` and talks to the CrowdSec Local API (LAPI)
with the Go standard library.

By default it only ever calls `GET /v1/decisions` with a bouncer key
(`X-Api-Key`) and never changes decisions or alerts. Writing is an explicit
opt-in (see [Enforcer](#opt-in-enforcer)). The key is held in a `pluginsdk.Token`, so it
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

- Security decisions feed: the same decisions (capped at
  `CROWDSEC_MAX_ENTITIES`, local origins first) are pushed with
  `Client.PushDecisions` as `plugin.SecurityDecision` records, so they show on
  Wayline's generic `/security` page. `ban` maps to `block`, `captcha` to
  `challenge` and anything else to `watch`; the expiry is the decision's
  remaining duration. Decisions with `origin: wayline` (made by the enforcer)
  are left out, so Wayline's own blocks aren't reported back as CrowdSec's.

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
| `CROWDSEC_COLLECTIONS_DIR` | `/etc/crowdsec/collections` | enabled hub collections, mounted read-only; reported to Wayline's Security rules view |
| `CROWDSEC_SCENARIOS_DIR` | `/etc/crowdsec/scenarios` | enabled hub scenarios, same |
| `CROWDSEC_HUB_ENABLED` | auto | `false` stops rule reporting; unset reads the hub when either directory exists |

### Pull-webhook mode (default, when `WAYLINE_URL` is unset)

| Variable | Default | Meaning |
| --- | --- | --- |
| `LISTEN` | `127.0.0.1:9105` | listen address |
| `PLUGIN_BEARER_TOKEN_FILE` / `PLUGIN_BEARER_TOKEN_ENV` | | the token Wayline must present |

Register it in Wayline as an enricher pointing at `http://<host>:9105`.

**Sidecar mode.** Set `WAYLINE_URL` and a plugin token *and* `LISTEN`: the
plugin serves `/sync` and `/enrich` for Wayline to pull and also pushes the
security decisions every `CROWDSEC_INTERVAL`. Topology is not pushed in this
mode (it is pulled through `/sync`).

### Push mode (when `WAYLINE_URL` is set)

| Variable | Default | Meaning |
| --- | --- | --- |
| `WAYLINE_URL` | | Wayline server base URL |
| `WAYLINE_PLUGIN_TOKEN_FILE` | | file holding the plugin token (`wl_plug_...`) |
| `WAYLINE_PLUGIN_TOKEN_ENV` | `WAYLINE_PLUGIN_TOKEN` | name of the variable holding it |

It registers as `crowdsec` (`kind: enricher`, capability `entities`) and pushes
topology and security decisions every `CROWDSEC_INTERVAL`. If `LISTEN` is also
set, the plugin serves the webhook instead and pushes only decisions. Annotations need pull mode, because
Wayline only calls `/enrich` on webhook enrichers.

## Opt-in enforcer

Off by default. With `CROWDSEC_ENFORCE_ENABLED=true` the plugin also serves the
Wayline enforcer protocol next to `/sync` and `/enrich`, on the same listener
and with the same `PLUGIN_BEARER_TOKEN_*` token (required in this mode, and so
is `LISTEN`):

- `GET /status`: healthy when the watcher login works; actions `block` and
  `challenge`; scopes `ip` and `cidr`; `active_count` is the number of
  `origin: wayline` decisions seen.
- `POST /enforce`: refuses unsafe targets, then (unless `dry_run`) sends
  `POST /v1/alerts` with one alert and one decision (`origin: wayline`, `type`
  `ban` or `captcha`, `scope` `Ip` or `Range`, `scenario: wayline/<category>`,
  `simulated: CROWDSEC_SIMULATED`). The created decision id is the
  `external_id`. A `dry_run` request makes no LAPI write.
- `POST /revoke`: `DELETE /v1/decisions/{external_id}`, or, when there is no
  `external_id`, `DELETE /v1/decisions?ip=<target>&origin=wayline` (`range=`
  for a CIDR). A missing decision (404) counts as revoked.

With enforcement off, `GET /status` reports `healthy` with no actions and
`/enforce` and `/revoke` answer `501`.

Create the machine login on the CrowdSec host (a bouncer key cannot write):

```sh
cscli machines add wayline --password "$(openssl rand -hex 24)" --force
```

The plugin logs in with `POST /v1/watchers/login`, caches the JWT, and logs in
again before it expires or after a 401. The password is held in a
`pluginsdk.Token`, never logged, and never part of an error.

Defense in depth: even though Wayline's safety gate runs first, the plugin
itself refuses private (RFC 1918, ULA), loopback, Tailscale/CGNAT
(`100.64.0.0/10`), link-local, multicast and reserved targets, and CIDRs wider
than /24 (IPv4) or /48 (IPv6).

| Variable | Default | Meaning |
| --- | --- | --- |
| `CROWDSEC_ENFORCE_ENABLED` | `false` | serve `/enforce` and `/revoke` |
| `CROWDSEC_MACHINE_LOGIN` | | LAPI machine (watcher) login; required when enabled |
| `CROWDSEC_MACHINE_PASSWORD_FILE` | | file holding the machine password |
| `CROWDSEC_MACHINE_PASSWORD_ENV` | `CROWDSEC_MACHINE_PASSWORD` | name of the variable holding it |
| `CROWDSEC_SIMULATED` | `false` | create simulated decisions (not enforced by bouncers) |

Wayline connector:

```yaml
connectors:
  crowdsec-enforce:
    enabled: true
    type: enforcer
    url: http://127.0.0.1:9105
    allow_insecure_http: true
    bearer_token_env: CROWDSEC_HOOK_TOKEN
    mode: dry_run          # promote to enforce when ready
    scopes: ip,cidr
    actions: block,challenge
```

## Build

```sh
go build -o wayline-plugin-crowdsec ./contrib/plugins/crowdsec
```
