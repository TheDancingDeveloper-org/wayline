# Wayline design

Status: accepted, 2026-12-15.

Wayline is an estate-agnostic ingress/egress and request-path pane of glass.
It is read-only: it observes flows, requests and host metrics and never
changes routing, firewall, proxy or tunnel configuration.

## 1. Decisions (2026-12-15)

- Open source, **AGPL-3.0-or-later**.
- **Go server** (single binary) with an embedded **React 19 / Vite /
  Tailwind v4** UI using `@braedonsaunders/appkit-*`.
- **Static Linux Go agent** that auto-detects a local Netdata on `:19999`.
- **SQLite (WAL)** as the default store, behind a `Store` interface.
- No estate-specific logic in core. Integrations are opt-in connectors or
  external plugins.

## 2. Core model

- `Zone`: a named network or trust region (internet, edge, overlay, LAN, ...).
- `Entity`: a host, service, device or domain.
- `AddressBinding(first_seen, last_seen)`: a temporal binding of an address to
  an entity, so history resolves to whoever held the address at the time.
- `RouteEdge`: a declared or observed hop between entities.
- `FlowEvent`: an L3/L4 flow observation, tagged with its observer.
- `HttpEvent`: an L7 request observation (edge or backend side).
- `HostMetricSnapshot`: point-in-time host metrics.
- `Anomaly`: a detected inconsistency (see section 3).

## 3. Correlation and path stitching

- **Entity resolution** is priority-ordered and temporal: sources are ranked,
  and an address resolves using the binding valid at the event time.
- **Flow deduplication** merges the same flow seen by several observers into
  one record that keeps every observer.
- **End-to-end traces** are stitched as
  `Domain -> Edge Proxy -> Overlay/Internal Hop -> Landing Host/Service`.
  Hops come from declared topology and from observation, joined by `CF-Ray`,
  `X-Request-Id`, or a heuristic (time window, path, status, size) when no
  identifier survives.
- **Anomalies**: dangling DNS (a name pointing at nothing known) and unmapped
  hosts (traffic from or to an address with no entity).

## 4. Plugin architecture

`pkg/plugin` defines the interfaces:

- `TopologyProvider`: zones, entities, bindings, route edges.
- `FlowSource`: flow events.
- `HttpLogSource`: HTTP events.
- `MetricSource`: host metric snapshots.
- `Store`: persistence.

Built-in connectors, each opt-in and off by default: `cloudflare`, `opnsense`,
`netflow`, `tailscale`, `caddy`, `traefik`, `nginx`, `netdata`, and optional
`loki` and `prometheus`.

External plugins speak an HTTP/gRPC ingest protocol, and a pull-webhook
enricher protocol lets Wayline ask an external service to annotate an entity
or event. Kubernetes/k3s and Docker workload discovery are such external
plugins (`contrib/plugins/k8s`, `contrib/plugins/docker`), not built into
core. Connector secrets are never logged or returned by the API.

## 5. Host agent (`wayline-agent`)

- Metrics: auto-detects Netdata on `:19999`; falls back to `/proc/net`.
- Flows: conntrack read in 10 second windows, with a cardinality cap so port
  scans cannot blow up memory.
- Tailscale: probes the local socket if present.
- HTTP logs: rotation-safe JSON log tailer. It strips query strings and the
  `Authorization`, `Cookie` and `Set-Cookie` headers before transmission.
- Transport: outbound HTTPS push with a bounded offline spool.

## 6. Storage and retention

SQLite in WAL mode. Raw tables are partitioned by day
(`flows_raw_YYYYMMDD`, `http_events_raw_YYYYMMDD`). 1-minute and 1-hour
rollups serve long ranges. Retention drops whole daily tables rather than
deleting rows.

## 7. Embedded UI views

- Overview
- Domains & Ingress, with a Request Trace drawer
- Flows
- Hosts & Devices, with inline Netdata metrics
- Plugins & Agents
- Traffic Map (phase 2)

## 8. Verification plan

| ID | Check |
| --- | --- |
| T1 | Temporal lease resolution (historical flow resolves to DHCP owner at event time) |
| T2 | Daily partition creation and drop-based retention pruning |
| T3 | 1m and 1h rollup accuracy against raw flows/HTTP events |
| T4 | Auth rejection and connector secret redaction in logs/API |
| T5 | Agent Netdata (:19999) auto-detect and /proc/net fallback |
| T6 | Conntrack flow window aggregation and port-scan cardinality cap |
| T7 | JSON log tailer rotation and edge query/cookie/Authorization scrubbing |
| T8 | Agent offline spool bounds and duplicate-free replay on reconnect |
| T9 | Tailscale local socket probe and graceful absence |
| T10 | Cloudflare DNS + Tunnel sync into RouteEdge records |
| T11 | OPNsense ARP/DHCP + NetFlow v9 LAN device resolution |
| T12 | Multi-observer flow deduplication preserving per-observer views |
| T13 | 3-hop CF-Ray end-to-end request path stitching (Cloudflare -> Edge -> Internal -> Landing) |
| T14 | Dangling Cloudflare DNS and unmapped proxy Host anomaly detection |
| T15 | Embedded UI component and mock-mode tests across all 5 v1 views |
| T16 | wayline-server embedded SPA asset serving and fallback routing |
| T17 | Live estate dry-run tracing a real public domain request end-to-end |
