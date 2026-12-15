# sigma-rules plugin

An optional Wayline plugin that uses [Sigma](https://github.com/SigmaHQ/sigma)
rules directly, with no SIEM or Sigma converter. Wayline core stays
Sigma-agnostic: the plugin builds only on `pkg/plugin` and `pkg/pluginsdk`, and
it talks to Wayline with a plugin token (`wl_plug_...`). The token's name must
be `sigma-rules`.

It does three things:

1. **Loads rules** from local files and directories, from the SigmaHQ
   repository tarball, or both.
2. **Reports every rule to Wayline's Security page**
   (`POST /api/v1/plugins/rules`), grouped by collection (`webserver_generic`,
   `proxy_generic`, `firewall`, or your directory name), with one `collection`
   header per group. Sigma level, description and MITRE `tags` are kept in the
   description.
3. **Evaluates the rules it can** against HTTP events (`GET /api/v1/http`) and
   flows (`GET /api/v1/flows`), and reports matches as incidents
   (`POST /api/v1/ingest/incidents`). Incidents are observations; the plugin
   never blocks anything.

## Which rules are really checked

| Category | `enabled` | Meaning |
| --- | --- | --- |
| `web-rule` | `true`, unless disabled or below `SIGMA_MIN_LEVEL` | Evaluated against HTTP events. |
| `network-rule` | the same | Evaluated against flow events. |
| `unsupported` | always `false` | Wayline has no telemetry for it, or the engine cannot evaluate it. The description ends with ` [unsupported logsource/condition]` and says why. |

Logsources: `category: webserver` and `proxy` (and `product: apache` or `nginx`
with no category) read HTTP events; `category: firewall` and a product-less
`network_connection` read flows. Anything else (`process_creation`, `windows`,
`linux`, ...) is unsupported. A rule that names a field Wayline does not carry
is unsupported too, so a rule never half-matches.

| Sigma field | Wayline source |
| --- | --- |
| `cs-method` | HTTP method |
| `cs-uri`, `c-uri` | request path |
| `cs-uri-stem`, `c-uri-stem` | path before `?` |
| `cs-uri-query`, `c-uri-query` | path after `?` |
| `cs-host`, `cs-hostname`, `r-dns` | `Host` |
| `sc-status`, `sc-bytes` | status, bytes |
| `c-ip`, `src_ip` (web) | client IP |
| `src_ip`/`source.ip`, `dst_ip`/`destination.ip`, `src_port`, `dst_port`, `proto`/`protocol`, `direction` (flows) | the flow |

Not available, so rules using them are unsupported: `c-useragent` and
`cs-user-agent` (Wayline's HTTP events carry no user agent), referers, cookies
and bodies. The Wayline agent strips query strings before anything leaves the
host, so `cs-uri-query` rules rarely fire.

## Engine

Selections: a map (AND across fields), a list of maps (OR), a list of values
(OR, or AND with `|all`). Matching is case-insensitive unless `|cased`, with
`*` and `?` wildcards (escape with `\`). Modifiers: `contains`, `startswith`,
`endswith`, `all`, `re` (Go RE2, runs in linear time, flags `|re|i|m|s`),
`cidr`, `cased`, `windash`, `exists`, `lt`, `lte`, `gt`, `gte`. Conditions:
`and`, `or`, `not`, parentheses, `1 of`/`all of` a pattern or `them`, and a
list of conditions (OR). Not supported, and reported as unsupported: aggregation
pipes (`| count()`), `timeframe`, `near`, keyword searches, and the `base64`,
`utf16` and `expand` family of modifiers.

## Sources

| Variable | Default | Meaning |
| --- | --- | --- |
| `SIGMA_RULES_DIR` | | Directory of `.yml`/`.yaml` rules, read recursively. Symlinks are not followed. |
| `SIGMA_RULES_FILES` | | Comma-separated rule files (collection `local`). |
| `SIGMA_UPSTREAM_ENABLED` | `true` when no local path is set | Also (or only) sync the SigmaHQ tarball. |
| `SIGMA_REPO` | `SigmaHQ/sigma` | `owner/name` on GitHub. |
| `SIGMA_REF` | `master` | Branch, tag or commit. |
| `SIGMA_PATHS` | `rules/web/webserver_generic,rules/web/proxy_generic,rules/network/firewall` | Repository directories to extract. |
| `SIGMA_ARCHIVE_URL` | `https://codeload.github.com/<repo>/tar.gz/<ref>` | Override, for a mirror or an offline test. https, or http on loopback only. |
| `SIGMA_RULES_REFRESH` | `1h` (min `1m`) | How often to reload and re-sync. |

The tarball is fetched with `If-None-Match`, a 30 s timeout and a 64 MiB limit
(4 MiB per file). Entries are read in memory and matched by name; nothing from
the archive is written to disk. A failed refresh keeps the last good rules.
Local rules load first, so a local rule overrides an upstream rule with the
same `id`.

## Evaluation

| Variable | Default | Meaning |
| --- | --- | --- |
| `SIGMA_EVAL_INTERVAL` | `60s` | How often to read events and evaluate. |
| `SIGMA_EVAL_WINDOW` | `5m` | How far back each read looks. |
| `SIGMA_EVENT_LIMIT` | `5000` | Events read per kind per poll (max 100000). |
| `SIGMA_MIN_LEVEL` | `low` | Lowest Sigma level that fires: `low`, `medium`, `high`, `critical`. |
| `SIGMA_ALLOWLIST_IPS` | | Source or client addresses never reported. |
| `SIGMA_ALLOWLIST_CIDRS` | | The same, as prefixes. |
| `SIGMA_DISABLED_IDS` | | Sigma rule ids (or `sigma:<id>`) to switch off. |
| `SIGMA_COOLDOWN` | `10m` | A rule and target is reported once per cooldown. |

Sigma `level` maps to the Wayline severity: `critical`, `high`, `medium`,
`low`; `informational` becomes `low`; a missing level is `medium`. One incident
is raised per rule and target (the HTTP client IP, or the flow's source), with
a hit count and sample paths (query strings removed).

## Run

```sh
WAYLINE_URL=https://wayline.example.test \
WAYLINE_PLUGIN_TOKEN=wl_plug_... \
wayline-plugin-sigma-rules
```

`WAYLINE_PLUGIN_TOKEN_FILE` reads the token from a file, and
`WAYLINE_PLUGIN_TOKEN_ENV` names another environment variable. The image's
`plugins` target contains the binary as `wayline-plugin-sigma-rules`.
