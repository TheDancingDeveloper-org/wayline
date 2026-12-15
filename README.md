# Wayline

Open-source, plugin-extensible estate ingress/egress and request-path pane of
glass. Wayline is semi-standalone: it shows where traffic enters, crosses and
leaves your estate (L3/L4 flows) and traces L7 HTTP requests from Cloudflare
through your edge proxies to the backend that served them.

- **Server**: a single Go binary (`wayline-server`) with an embedded React 19
  UI built on `@braedonsaunders/appkit-*`.
- **Agent**: a static Linux binary (`wayline-agent`). It auto-detects a local
  Netdata on `:19999` and falls back to `/proc/net` when Netdata is absent.
- **Store**: zero-dependency SQLite (WAL) behind a pluggable `Store`
  interface.
- **Connectors**: built-in, opt-in connectors, plus an external HTTP/gRPC
  plugin protocol and a pull-webhook enricher protocol.
- **Read-only**: Wayline observes. It never changes host routing, firewall,
  proxy or tunnel configuration.

See [docs/DESIGN.md](docs/DESIGN.md) for the architecture,
[CONTRIBUTING.md](CONTRIBUTING.md) to contribute and
[AGENTS.md](AGENTS.md) for the contributor and agent guide.

## Status

Early bootstrap. The repository currently holds the design, license and CI.

## Build

```sh
make build      # Go server and agent
make web-build  # embedded UI
make test lint
```

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
