# cloudflare-waf plugin

A Wayline **enforcer** plugin for Cloudflare. Wayline calls it to apply and lift
`block` and `challenge` decisions; Wayline core never names Cloudflare. It uses
only the Go standard library (no Cloudflare SDK) and `pkg/pluginsdk`
(`EnforcerHandler`), and calls the Cloudflare API v4.

Wayline registers it as a `type: enforcer` connector, which starts in
`dry_run`. Promote it to `enforce` only when you trust the rules behind it.

## Modes

### `list`: account Custom IP List (recommended)

Decisions become items of one account-level Custom IP List. Create one WAF
custom rule that matches the list (`ip.src in $wayline` with action Block) and
it protects every zone in the account.

- `Enforce`: `POST /accounts/{account}/rules/lists/{list}/items` with
  `[{"ip": target, "comment": "wayline:<decision_id> <reason>"}]`. An IP already
  in the list is not added twice. The list item id is the `external_id`; because
  Cloudflare applies list changes asynchronously, the target itself is returned
  when the item is not listed yet.
- `Revoke`: deletes the item by id, or finds it by target, with
  `DELETE .../items` and `{"items":[{"id": ...}]}`. An unknown target is not an
  error.
- `Status`: `GET /accounts/{account}/rules/lists/{list}`; healthy when it is an
  IP list; `active_count` is its `num_items`. Actions: `block` only (a list has
  no per-item action; use a second rule or access-rule mode for challenges).

The list is `CLOUDFLARE_LIST_ID`, or the IP list called `CLOUDFLARE_LIST_NAME`
(resolved once through `GET /accounts/{account}/rules/lists`).

### `access_rule`: IP Access Rules

Zone-level (`/zones/{zone}/firewall/access_rules/rules`) when
`CLOUDFLARE_ZONE_ID` is set, else account-level.

- `Enforce`: `POST` a rule with `mode`, `configuration: {target: ip | ip6 |
  ip_range, value}` and `notes: "wayline:<decision_id> <reason>"`. `block` maps
  to `CLOUDFLARE_BLOCK_MODE` (default `block`); `challenge` maps to
  `managed_challenge`. A duplicate rule returns the existing rule's id.
  Cloudflare accepts only IPv4 `/24` and IPv6 `/48` or `/64` ranges, so other
  CIDRs are refused.
- `Revoke`: `DELETE .../rules/{id}`; 404 counts as already revoked. Without an
  `external_id` it looks for rules for the target whose note starts with
  `wayline:<decision_id>`. It never deletes a rule it did not create.
- `Status`: `GET .../rules?per_page=1&notes=wayline:`; `active_count` is the
  number of Wayline-noted rules. Actions: `block`, `challenge`.

The default mode is `list` when `CLOUDFLARE_LIST_ID` or `CLOUDFLARE_LIST_NAME`
is set and `CLOUDFLARE_ZONE_ID` is not; otherwise `access_rule`. Set
`CLOUDFLARE_MODE` to choose explicitly.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `LISTEN` | `127.0.0.1:9106` | listen address |
| `PLUGIN_BEARER_TOKEN_FILE` / `PLUGIN_BEARER_TOKEN_ENV` | required | the token Wayline must present (an enforcer is never served open) |
| `CLOUDFLARE_WAF_TOKEN_FILE` | | file holding the Cloudflare API token |
| `CLOUDFLARE_WAF_TOKEN_ENV` | `CLOUDFLARE_WAF_TOKEN` | name of the variable holding it |
| `CLOUDFLARE_API_BASE` | `https://api.cloudflare.com/client/v4` | API base URL |
| `CLOUDFLARE_MODE` | see above | `list` or `access_rule` |
| `CLOUDFLARE_ACCOUNT_ID` | | account id (required for `list`) |
| `CLOUDFLARE_ZONE_ID` | | zone id (zone access rules) |
| `CLOUDFLARE_LIST_ID` / `CLOUDFLARE_LIST_NAME` | | the IP list, by id or name |
| `CLOUDFLARE_BLOCK_MODE` | `block` | access-rule mode for `block`: `block`, `challenge`, `managed_challenge`, `js_challenge` |
| `CLOUDFLARE_DRY_RUN` | `false` | never write to Cloudflare, whatever Wayline sends |
| `CLOUDFLARE_CA_FILE` | | PEM CA bundle for the API |

### Token permissions

Create an API token with only what the mode needs: **Account > Account Filter
Lists > Edit** for `list`; **Account (or Zone) > Firewall Services > Edit** (and
Zone > Firewall Services > Edit for a zone) for `access_rule`.

## Safety

- **Dry run.** A request with `dry_run: true` (Wayline's default for a new
  enforcer) is validated and checked against the guard below, then answered with
  `applied: false, dry_run: true` and **no** call that changes Cloudflare.
  `CLOUDFLARE_DRY_RUN=true` forces this for every request, and makes
  `/revoke` a no-op too.
- **Guard.** Whatever Wayline's own safety gate decided, the plugin itself
  refuses private (RFC 1918, ULA), loopback, Tailscale/CGNAT (`100.64.0.0/10`),
  link-local, multicast and reserved targets, and CIDRs wider than /24 (IPv4) or
  /48 (IPv6), before any Cloudflare call.
- **Secrets.** Both tokens are `pluginsdk.Token`s: never logged, printed or
  placed in an error. The Cloudflare client does not follow redirects and bounds
  every response read.
- **Expiry.** Cloudflare list items and access rules do not expire; Wayline
  lifts an expired decision by calling `/revoke`.

## Wayline connector

```yaml
connectors:
  cloudflare:
    enabled: true
    type: enforcer
    url: http://127.0.0.1:9106
    allow_insecure_http: true
    bearer_token_env: CLOUDFLARE_HOOK_TOKEN
    mode: dry_run          # promote to enforce when ready
    scopes: ip,cidr
    actions: block
```

## Build

```sh
go build -o wayline-plugin-cloudflare-waf ./contrib/plugins/cloudflare-waf
```
