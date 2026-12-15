# falco-rules plugin

An optional Wayline plugin that uses the
[falcosecurity/rules](https://github.com/falcosecurity/rules) rulesets
directly. It needs no Falco daemon, kernel module or eBPF probe. Wayline core
stays Falco-agnostic: the plugin builds only on `pkg/plugin` and
`pkg/pluginsdk`, and it talks to Wayline with a plugin token (`wl_plug_...`).

It does three things:

1. **Loads and parses the rulesets.** `list`, `macro` and `rule` entries, with
   `append: true`, `override:` (`append` or `replace` per field) and `enabled:`
   applied in load order. Nested list references are expanded.
2. **Reports every rule to Wayline's Security page**
   (`POST /api/v1/plugins/rules`), grouped by collection (`falco_rules`,
   `falco-incubating_rules`, `falco-sandbox_rules`, or your file's name),
   with one `collection` header per group.
3. **Evaluates the network rules** against flows from `GET /api/v1/flows` and
   `GET /api/v1/entities`, and reports matches as incidents
   (`POST /api/v1/ingest/incidents`).

## Which rules are really checked

| Category | `enabled` | Meaning |
| --- | --- | --- |
| `network-rule` | as the YAML says | Wayline evaluates it against flows. |
| `host-syscall` | always `false` | Needs the host Falco runtime. The description ends with ` [requires host Falco runtime — syscall rule]`. |

Every upstream rule is listed, so you see the full set, but only the
`network-rule` ones are watched. A host-syscall rule never looks active.

Evaluated rules (all by upstream name; a rule that is not loaded, or is
`enabled: false` after your overrides, is not evaluated):

| Upstream rule | Match |
| --- | --- |
| Detect outbound connections to common miner pool ports | TCP from a known entity to a non-private address on a port in the upstream `miner_ports` list |
| Contact cloud metadata service from container | container or pod to `169.254.169.254`, `169.254.170.2`, `169.254.169.253` or `fd00:ec2::254` |
| Contact EC2 Instance Metadata Service From Container | the same addresses |
| Contact K8S API Server From Container | container or pod to `FALCO_K8S_API_ADDRS` on 443 or 6443; with none set, to a known or private address on 6443 |
| Unexpected K8s NodePort Connection | TCP or UDP `30000-32767` from an unknown public source to a known or private address |
| Disallowed SSH Connection Non Standard Port | TCP from a known entity to a port in `FALCO_DISALLOWED_SSH_PORTS` |

Falco priorities map to severities: Emergency, Alert and Critical to
`critical`; Error to `high`; Warning to `medium`; Notice, Informational and
Debug to `low`.

Flow matching is a heuristic, not Falco's process-level view. Tune it with the
allowlists below. Incidents are observed only; Wayline never blocks on one by
itself. One incident is reported per rule and source address, with the
destinations as sample paths. A finding is not resent within `FALCO_COOLDOWN`,
and Wayline merges repeats within 15 minutes.

## Run it

```sh
WAYLINE_URL=https://wayline.example.test WAYLINE_PLUGIN_TOKEN_FILE=/run/secrets/wayline-token \
  ./bin/falco-rules
```

The container image's `plugins` target carries it as
`wayline-plugin-falco-rules`. Create the token with a name that is not
`wayline`, `operator`, `wayline-detector` or `config`; the token's name is the
incident source.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WAYLINE_URL` | required | Wayline base URL |
| `WAYLINE_PLUGIN_TOKEN_FILE` / `WAYLINE_PLUGIN_TOKEN_ENV` | env `WAYLINE_PLUGIN_TOKEN` | file holding the token, or the name of the variable that does |
| `FALCO_RULES_DIR` | | directory of `*.yaml`/`*.yml` rules files |
| `FALCO_RULES_FILES` | | comma-separated rules files |
| `FALCO_RULES_URLS` | the three upstream `raw.githubusercontent.com` files, when no dir, file or URL is set | comma-separated https URLs |
| `FALCO_RULES_REFRESH` | `1h` | reload and resync interval (at least `1m`) |
| `FALCO_EVAL_INTERVAL` | `60s` | flow poll interval |
| `FALCO_EVAL_WINDOW` | `5m` | how far back each poll reads |
| `FALCO_FLOW_LIMIT` | `5000` | most flows read per poll |
| `FALCO_COOLDOWN` | `10m` | do not resend one finding sooner |
| `FALCO_K8S_API_ADDRS` | | API server IPs or CIDRs |
| `FALCO_DISALLOWED_SSH_PORTS` | `2222,22222` | ports or `lo-hi` ranges |
| `FALCO_ALLOWLIST_IPS` / `FALCO_ALLOWLIST_CIDRS` | | a flow with either end listed is ignored |
| `FALCO_ALLOWLIST_ENTITIES` | | entity-name prefixes (such as `kube-system/`) never reported as a source |
| `FALCO_WEBHOOK_LISTEN` | off | address for the optional Falco `http_output` receiver |
| `FALCO_WEBHOOK_TOKEN` | | bearer token the receiver requires |
| `FALCO_WEBHOOK_TARGET` | `0.0.0.0` | target for an alert that carries no peer address |

Files load in Falco's order: `falco_rules`, `falco-incubating_rules`,
`falco-sandbox_rules`. Remote URLs load first and local files after, so a
local file can override and append to upstream. To turn a rule off or widen a
list, put it in a local file:

```yaml
- rule: Contact K8S API Server From Container
  enabled: false
- list: miner_ports
  append: true
  items: ['9999']
```

### Fetching

Each URL is fetched with `If-None-Match` and its ETag, capped at 4 MiB with a
15 second timeout, https only, no credentials. A failed refresh keeps the last
good copy. A file that fails to parse is skipped. If nothing usable loads, the
previous rules stay.

## Optional webhook

Set `FALCO_WEBHOOK_LISTEN` (for example `127.0.0.1:2801`) and point a real
Falco's `http_output.url` at it, and its alerts arrive as `host-syscall`
incidents. The target is the first of `fd.cip`, `fd.sip`, `fd.rip` and
`fd.lip` in `output_fields` that is a usable address. A listener on a
non-loopback address requires `FALCO_WEBHOOK_TOKEN` (`Authorization: Bearer`).
It is off by default.

## Tests

```sh
GOMAXPROCS=2 go test -race -p 2 -parallel 2 ./contrib/plugins/falco-rules/...
```
