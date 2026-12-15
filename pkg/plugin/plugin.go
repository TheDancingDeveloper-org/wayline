// Package plugin defines Wayline's public, estate-agnostic plugin contracts:
// the sources that feed topology, flows, HTTP logs and metrics into the
// server, and the Store they are persisted in.
//
// The wire types are aliases of Wayline's canonical model, so a plugin and the
// server always agree on the JSON shape.
package plugin

import (
	"context"
	"errors"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
)

// Wire types shared by plugins and the server.
type (
	Zone               = model.Zone
	Entity             = model.Entity
	AddressBinding     = model.AddressBinding
	RouteEdge          = model.RouteEdge
	FlowEvent          = model.FlowEvent
	HttpEvent          = model.HttpEvent
	HostMetricSnapshot = model.HostMetricSnapshot
	Anomaly            = model.Anomaly
	AgentRecord        = model.AgentRecord
	PluginRecord       = model.PluginRecord
	OverviewSummary    = model.OverviewSummary
	DirectionTotals    = model.DirectionTotals
	HTTPStatusTotals   = model.HTTPStatusTotals
	OverviewPoint      = model.OverviewPoint
	TopTalker          = model.TopTalker
	TalkerTarget       = model.TalkerTarget
	TalkerPort         = model.TalkerPort
	EntityCounts       = model.EntityCounts
	DomainSummary      = model.DomainSummary
	RequestTrace       = model.RequestTrace
	TraceHop           = model.TraceHop
)

// ErrNotFound is returned when a lookup has no result.
var ErrNotFound = errors.New("not found")

// ErrUnauthorized is returned when a token is unknown or revoked.
var ErrUnauthorized = errors.New("unauthorized")

// Topology is one batch of topology from a provider.
type Topology struct {
	Zones    []Zone           `json:"zones,omitempty"`
	Entities []Entity         `json:"entities,omitempty"`
	Bindings []AddressBinding `json:"bindings,omitempty"`
	Edges    []RouteEdge      `json:"edges,omitempty"`
}

// TopologySink receives topology from a TopologyProvider.
type TopologySink interface {
	PutTopology(ctx context.Context, t Topology) error
}

// FlowSink receives flow events from a FlowSource.
type FlowSink interface {
	PutFlows(ctx context.Context, flows []FlowEvent) error
}

// HttpSink receives HTTP events from an HttpLogSource.
type HttpSink interface {
	PutHTTP(ctx context.Context, events []HttpEvent) error
}

// MetricSink receives host metric snapshots from a MetricSource.
type MetricSink interface {
	PutMetrics(ctx context.Context, snaps []HostMetricSnapshot) error
}

// TopologyProvider syncs zones, entities, address bindings and route edges.
type TopologyProvider interface {
	ID() string
	Sync(ctx context.Context, sink TopologySink) error
}

// FlowSource streams flow events until ctx is done.
type FlowSource interface {
	ID() string
	Run(ctx context.Context, sink FlowSink) error
}

// HttpLogSource streams HTTP events until ctx is done.
type HttpLogSource interface {
	ID() string
	Run(ctx context.Context, sink HttpSink) error
}

// MetricSource collects one round of host metric snapshots.
type MetricSource interface {
	ID() string
	Collect(ctx context.Context, sink MetricSink) error
}

// Rollup resolutions.
const (
	Resolution1m = time.Minute
	Resolution1h = time.Hour
)

// TokenKind is the scope of an ingest token.
type TokenKind string

// Token kinds and their plaintext prefixes.
const (
	TokenAgent  TokenKind = "agent"
	TokenPlugin TokenKind = "plugin"

	AgentTokenPrefix  = "wl_agt_"
	PluginTokenPrefix = "wl_plug_"
)

// TokenInfo describes a verified token. It never carries the token itself.
type TokenInfo struct {
	ID   string    `json:"id"`
	Kind TokenKind `json:"kind"`
	Name string    `json:"name"`
}

// TimeRange is a half-open interval [From, To).
type TimeRange struct {
	From time.Time
	To   time.Time
}

// FlowQuery selects raw flows.
type FlowQuery struct {
	TimeRange
	IP        string // matches either side when set
	Direction string // ingress, egress or east_west; the stored direction, else inferred from the endpoints
	Observer  string // matches the observer when set
	Limit     int
}

// HTTPQuery selects raw HTTP events.
type HTTPQuery struct {
	TimeRange
	Host  string
	Limit int
}

// FlowRollup is one aggregated flow bucket.
type FlowRollup struct {
	Bucket   time.Time `json:"bucket"`
	Observer string    `json:"observer"`
	SrcIP    string    `json:"src_ip"`
	DstIP    string    `json:"dst_ip"`
	DstPort  int       `json:"dst_port"`
	Protocol string    `json:"protocol"`
	Flows    int64     `json:"flows"`
	Bytes    int64     `json:"bytes"`
	Packets  int64     `json:"packets"`
}

// HTTPRollup is one aggregated HTTP bucket.
type HTTPRollup struct {
	Bucket        time.Time `json:"bucket"`
	Host          string    `json:"host"`
	Requests      int64     `json:"requests"`
	Bytes         int64     `json:"bytes"`
	Status2xx     int64     `json:"status_2xx"`
	Status3xx     int64     `json:"status_3xx"`
	Status4xx     int64     `json:"status_4xx"`
	Status5xx     int64     `json:"status_5xx"`
	DurationMSSum int64     `json:"duration_ms_sum"`
}

// HostMetricRollup is one aggregated host metric bucket.
type HostMetricRollup struct {
	Bucket        time.Time `json:"bucket"`
	Host          string    `json:"host"`
	Samples       int64     `json:"samples"`
	CPUPercentAvg float64   `json:"cpu_percent_avg"`
	MemUsedMax    int64     `json:"mem_used_max"`
	Load1Avg      float64   `json:"load1_avg"`
}

// HostSummary is the latest snapshot of one host.
type HostSummary struct {
	Latest HostMetricSnapshot `json:"latest"`
}

// Store persists everything Wayline observes.
type Store interface {
	// Ping reports whether the store is usable.
	Ping(ctx context.Context) error
	Close() error

	// Topology.
	UpsertZones(ctx context.Context, zones []Zone) error
	UpsertEntities(ctx context.Context, entities []Entity) error
	UpsertBindings(ctx context.Context, bindings []AddressBinding) error
	UpsertRouteEdges(ctx context.Context, edges []RouteEdge) error
	// ResolveAddress returns the highest-priority binding of ip active at
	// at, or ErrNotFound.
	ResolveAddress(ctx context.Context, ip string, at time.Time) (AddressBinding, error)
	ListEntities(ctx context.Context) ([]Entity, error)
	ListRouteEdges(ctx context.Context) ([]RouteEdge, error)
	// ListCurrentBindings returns the latest binding of each (entity, ip),
	// ordered by priority, then most recent last_seen.
	ListCurrentBindings(ctx context.Context) ([]AddressBinding, error)

	// Raw events, written in one batch per call.
	WriteFlows(ctx context.Context, flows []FlowEvent) error
	WriteHTTP(ctx context.Context, events []HttpEvent) error
	WriteMetrics(ctx context.Context, snaps []HostMetricSnapshot) error
	QueryFlows(ctx context.Context, q FlowQuery) ([]FlowEvent, error)
	QueryHTTP(ctx context.Context, q HTTPQuery) ([]HttpEvent, error)

	// Rollups at Resolution1m or Resolution1h.
	FlowRollups(ctx context.Context, res time.Duration, r TimeRange) ([]FlowRollup, error)
	HTTPRollups(ctx context.Context, res time.Duration, r TimeRange) ([]HTTPRollup, error)
	HostMetricRollups(ctx context.Context, host string, r TimeRange) ([]HostMetricRollup, error)

	// PrunePartitions drops every daily raw partition whose whole day is
	// before olderThan, and returns the dropped table names.
	PrunePartitions(ctx context.Context, olderThan time.Time) ([]string, error)

	// Tokens. CreateToken returns the plaintext once; only its hash is kept.
	CreateToken(ctx context.Context, kind TokenKind, name string) (plaintext string, info TokenInfo, err error)
	VerifyToken(ctx context.Context, plaintext string) (TokenInfo, error)
	// EnsureToken registers a caller-supplied token idempotently, for GitOps
	// provisioning. It fails if the token exists revoked or with another kind.
	EnsureToken(ctx context.Context, kind TokenKind, name, plaintext string) (TokenInfo, error)
	RevokeToken(ctx context.Context, id string) error

	// Agents and plugins.
	RecordAgentHeartbeat(ctx context.Context, a AgentRecord) error
	TouchPlugin(ctx context.Context, p PluginRecord) error
	ListAgents(ctx context.Context) ([]AgentRecord, error)
	ListPlugins(ctx context.Context) ([]PluginRecord, error)

	// Views.
	Overview(ctx context.Context, r TimeRange) (OverviewSummary, error)
	Domains(ctx context.Context, r TimeRange) ([]DomainSummary, error)
	Hosts(ctx context.Context) ([]HostSummary, error)

	// Anomalies.
	RecordAnomaly(ctx context.Context, a Anomaly) error
	ListAnomalies(ctx context.Context, limit int) ([]Anomaly, error)
}
