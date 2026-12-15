# Wayline contributor and agent guide

## Product invariants

- **Read-only observability.** Never mutate host routing, nftables, OPNsense,
  Caddy, Traefik or WireGuard. Connectors read; they do not write.
- **No homelab-specific hardcoding in core.** Every integration is an opt-in
  connector or an external plugin. Core code contains no private addresses,
  hostnames or vendor assumptions.
- **Privacy-first edge scrubbing.** The agent strips query strings and the
  `Authorization`, `Cookie` and `Set-Cookie` headers before anything leaves the
  host.
- **Never log or return connector secrets**, in logs, API responses or errors.

## Architecture map

| Path | Purpose |
| --- | --- |
| `cmd/wayline-server` | Server binary (API, correlator, embedded UI) |
| `cmd/wayline-agent` | Static Linux host agent |
| `pkg/plugin` | Public plugin interfaces and wire types |
| `internal/model` | Core model primitives |
| `internal/store` | `Store` implementations (SQLite WAL) |
| `internal/config` | Configuration loading |
| `internal/api` | HTTP API |
| `internal/connectors` | Built-in opt-in connectors |
| `internal/correlator` | Entity resolution and path stitching |
| `internal/agent` | Agent collectors, scrubbing, push and spool |
| `internal/web` | Embedded UI assets (`dist/` is generated) |
| `web/` | React 19 UI source |

## Required checks

- Go: `golangci-lint run` and `go test -race ./...`. In 6 GiB worker pods use
  `GOMAXPROCS=2 go test -p 2 -parallel 2 ./...`.
- Web: `cd web && pnpm typecheck && pnpm test && pnpm build`.

## Rules

- Never commit `web/dist/`, credentials or environment files.
- Do not add AI co-author metadata to commits.
- Keep changes small and scoped to one area. See [CONTRIBUTING.md](CONTRIBUTING.md).
