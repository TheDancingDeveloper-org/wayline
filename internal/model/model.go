// Package model holds Wayline's canonical domain types.
package model

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ErrInvalid marks a value that failed validation.
var ErrInvalid = errors.New("invalid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func checkIP(field, v string, required bool) error {
	if v == "" {
		if required {
			return invalid("%s is required", field)
		}
		return nil
	}
	if _, err := netip.ParseAddr(v); err != nil {
		return invalid("%s is not an IP address", field)
	}
	return nil
}

// NormalizeIP returns the canonical text form of an IP address, or the input
// unchanged when it does not parse.
func NormalizeIP(v string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil {
		return v
	}
	return a.Unmap().String()
}

// Zone is a named network or trust region.
type Zone struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind,omitempty"`
	Description string `json:"description,omitempty"`
}

// Validate reports whether z can be stored.
func (z Zone) Validate() error {
	if z.ID == "" {
		return invalid("zone id is required")
	}
	return nil
}

// Entity is a host, service, device or domain.
type Entity struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	ZoneID    string            `json:"zone_id,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Source    string            `json:"source,omitempty"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// Validate reports whether e can be stored.
func (e Entity) Validate() error {
	if e.ID == "" {
		return invalid("entity id is required")
	}
	if e.Kind == "" {
		return invalid("entity %q: kind is required", e.ID)
	}
	return nil
}

// AddressBinding binds an address to an entity for a period of time, so
// history resolves to whoever held the address at the time.
type AddressBinding struct {
	EntityID  string    `json:"entity_id"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Iface     string    `json:"iface,omitempty"`
	Source    string    `json:"source"`
	Priority  int       `json:"priority"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Validate reports whether b can be stored.
func (b AddressBinding) Validate() error {
	if b.EntityID == "" {
		return invalid("binding entity_id is required")
	}
	if err := checkIP("binding ip", b.IP, true); err != nil {
		return err
	}
	if b.Source == "" {
		return invalid("binding source is required")
	}
	if b.FirstSeen.IsZero() || b.LastSeen.IsZero() {
		return invalid("binding first_seen and last_seen are required")
	}
	if b.LastSeen.Before(b.FirstSeen) {
		return invalid("binding last_seen is before first_seen")
	}
	return nil
}

// RouteEdge is a declared or observed hop between two entities.
type RouteEdge struct {
	ID           string    `json:"id"`
	FromEntityID string    `json:"from_entity_id"`
	ToEntityID   string    `json:"to_entity_id"`
	Kind         string    `json:"kind,omitempty"`
	Protocol     string    `json:"protocol,omitempty"`
	Port         int       `json:"port,omitempty"`
	Source       string    `json:"source,omitempty"`
	Observed     bool      `json:"observed"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Validate reports whether r can be stored.
func (r RouteEdge) Validate() error {
	if r.ID == "" || r.FromEntityID == "" || r.ToEntityID == "" {
		return invalid("route edge id, from_entity_id and to_entity_id are required")
	}
	if r.Port < 0 || r.Port > 65535 {
		return invalid("route edge %q: port out of range", r.ID)
	}
	return nil
}

// FlowEvent is an L3/L4 flow observation, tagged with its observer.
type FlowEvent struct {
	Time       time.Time `json:"time"`
	Observer   string    `json:"observer"`
	SrcIP      string    `json:"src_ip"`
	DstIP      string    `json:"dst_ip"`
	SrcPort    int       `json:"src_port,omitempty"`
	DstPort    int       `json:"dst_port,omitempty"`
	Protocol   string    `json:"protocol"`
	Bytes      int64     `json:"bytes"`
	Packets    int64     `json:"packets"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Direction  string    `json:"direction,omitempty"`
	ConnCount  int64     `json:"conn_count,omitempty"`
	// SrcHost and DstHost are reverse-DNS names the server adds when it
	// serves a flow. They are never stored.
	SrcHost string `json:"src_host,omitempty"`
	DstHost string `json:"dst_host,omitempty"`
}

// Flow directions.
const (
	DirectionIngress  = "ingress"
	DirectionEgress   = "egress"
	DirectionEastWest = "east_west"
)

// Validate reports whether f can be stored.
func (f FlowEvent) Validate() error {
	if f.Time.IsZero() {
		return invalid("flow time is required")
	}
	if f.Observer == "" {
		return invalid("flow observer is required")
	}
	if err := checkIP("flow src_ip", f.SrcIP, true); err != nil {
		return err
	}
	if err := checkIP("flow dst_ip", f.DstIP, true); err != nil {
		return err
	}
	if f.SrcPort < 0 || f.SrcPort > 65535 || f.DstPort < 0 || f.DstPort > 65535 {
		return invalid("flow port out of range")
	}
	switch f.Direction {
	case "", DirectionIngress, DirectionEgress, DirectionEastWest:
	default:
		return invalid("flow direction must be ingress, egress or east_west")
	}
	if f.Bytes < 0 || f.Packets < 0 || f.DurationMS < 0 || f.ConnCount < 0 {
		return invalid("flow counters must not be negative")
	}
	return nil
}

// HttpEvent is an L7 request observation, from the edge or the backend side.
type HttpEvent struct {
	Time       time.Time `json:"time"`
	Observer   string    `json:"observer"`
	Side       string    `json:"side,omitempty"` // "edge" or "backend"
	Host       string    `json:"host"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	Bytes      int64     `json:"bytes"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	ClientIP   string    `json:"client_ip,omitempty"`
	UpstreamIP string    `json:"upstream_ip,omitempty"`
	RequestID  string    `json:"request_id,omitempty"`
	CFRay      string    `json:"cf_ray,omitempty"`
}

// Validate reports whether h can be stored.
func (h HttpEvent) Validate() error {
	if h.Time.IsZero() {
		return invalid("http time is required")
	}
	if h.Observer == "" || h.Host == "" {
		return invalid("http observer and host are required")
	}
	if h.Status < 100 || h.Status > 599 {
		return invalid("http status out of range")
	}
	if strings.Contains(h.Path, "?") {
		return invalid("http path must not carry a query string")
	}
	if err := checkIP("http client_ip", h.ClientIP, false); err != nil {
		return err
	}
	if err := checkIP("http upstream_ip", h.UpstreamIP, false); err != nil {
		return err
	}
	if h.Bytes < 0 || h.DurationMS < 0 {
		return invalid("http counters must not be negative")
	}
	return nil
}

// HostMetricSnapshot is a point-in-time set of host metrics.
type HostMetricSnapshot struct {
	Time          time.Time `json:"time"`
	Host          string    `json:"host"`
	CPUPercent    float64   `json:"cpu_percent"`
	MemUsedBytes  int64     `json:"mem_used_bytes"`
	MemTotalBytes int64     `json:"mem_total_bytes"`
	Load1         float64   `json:"load1"`
	NetRxBytes    int64     `json:"net_rx_bytes"`
	NetTxBytes    int64     `json:"net_tx_bytes"`
	DiskUsedBytes int64     `json:"disk_used_bytes"`
	Source        string    `json:"source,omitempty"`

	ConntrackActive int64              `json:"conntrack_active,omitempty"`
	TCPEstablished  int64              `json:"tcp_established,omitempty"`
	NetdataDetected bool               `json:"netdata_detected,omitempty"`
	NetdataURL      string             `json:"netdata_url,omitempty"`
	Extra           map[string]float64 `json:"extra,omitempty"`
}

// Validate reports whether m can be stored.
func (m HostMetricSnapshot) Validate() error {
	if m.Time.IsZero() || m.Host == "" {
		return invalid("metric time and host are required")
	}
	return nil
}

// Anomaly kinds.
const (
	AnomalyDanglingDNS  = "dangling_dns"
	AnomalyUnmappedHost = "unmapped_host"
)

// Anomaly is a detected inconsistency.
type Anomaly struct {
	ID         int64     `json:"id"`
	Kind       string    `json:"kind"`
	Subject    string    `json:"subject"`
	Detail     string    `json:"detail,omitempty"`
	Severity   string    `json:"severity,omitempty"`
	DetectedAt time.Time `json:"detected_at"`
}

// Validate reports whether a can be stored.
func (a Anomaly) Validate() error {
	if a.Kind == "" || a.Subject == "" || a.DetectedAt.IsZero() {
		return invalid("anomaly kind, subject and detected_at are required")
	}
	return nil
}

// AgentRecord is a host agent known to the server.
type AgentRecord struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Hostname string    `json:"hostname,omitempty"`
	Version  string    `json:"version,omitempty"`
	LastSeen time.Time `json:"last_seen"`

	NetdataDetected bool   `json:"netdata_detected,omitempty"`
	NetdataURL      string `json:"netdata_url,omitempty"`
}

// PluginRecord is a connector or external plugin known to the server.
type PluginRecord struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	LastSeen time.Time `json:"last_seen"`
}

// OverviewSummary is the landing view's headline numbers.
type OverviewSummary struct {
	Entities     int64     `json:"entities"`
	Domains      int64     `json:"domains"`
	Agents       int64     `json:"agents"`
	Plugins      int64     `json:"plugins"`
	Anomalies    int64     `json:"anomalies"`
	FlowBytes    int64     `json:"flow_bytes"`
	FlowCount    int64     `json:"flow_count"`
	HTTPRequests int64     `json:"http_requests"`
	HTTPErrors   int64     `json:"http_errors"`
	Since        time.Time `json:"since"`
	Until        time.Time `json:"until"`

	// The fields below extend the overview without changing the ones above.
	DirectionTotals DirectionTotals  `json:"direction_totals"`
	HTTPStatus      HTTPStatusTotals `json:"http_status"`
	Series          []OverviewPoint  `json:"series"`
	TopTalkers      []TopTalker      `json:"top_talkers"`
	EntityCounts    EntityCounts     `json:"entity_counts"`
}

// DirectionTotals splits flow traffic by direction. A flow is ingress when an
// external address reaches an internal one, egress for the reverse, and east
// west when both ends are internal.
type DirectionTotals struct {
	IngressBytes  int64 `json:"ingress_bytes"`
	EgressBytes   int64 `json:"egress_bytes"`
	EastWestBytes int64 `json:"east_west_bytes"`
	IngressFlows  int64 `json:"ingress_flows"`
	EgressFlows   int64 `json:"egress_flows"`
	EastWestFlows int64 `json:"east_west_flows"`
}

// HTTPStatusTotals counts HTTP responses by class.
type HTTPStatusTotals struct {
	S2xx          int64   `json:"s2xx"`
	S3xx          int64   `json:"s3xx"`
	S4xx          int64   `json:"s4xx"`
	S5xx          int64   `json:"s5xx"`
	AvgDurationMS float64 `json:"avg_duration_ms"`
}

// OverviewPoint is one time bucket of the overview series.
type OverviewPoint struct {
	Time         time.Time `json:"time"`
	FlowBytes    int64     `json:"flow_bytes"`
	IngressBytes int64     `json:"ingress_bytes"`
	EgressBytes  int64     `json:"egress_bytes"`
	HTTPRequests int64     `json:"http_requests"`
	HTTPErrors   int64     `json:"http_errors"`
}

// TopTalker is an address that moved a lot of traffic, with the entity that
// holds it when one is known.
type TopTalker struct {
	EntityID string `json:"entity_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
	IP       string `json:"ip"`
	// Hostname is a reverse-DNS name, set only when no entity name is known.
	Hostname  string `json:"hostname,omitempty"`
	Direction string `json:"direction"`
	Bytes     int64  `json:"bytes"`
	Flows     int64  `json:"flows"`
	// Targets are the estate addresses this talker exchanged the most bytes
	// with; TopPorts are the service ports it used, busiest first.
	Targets  []TalkerTarget `json:"targets"`
	TopPorts []TalkerPort   `json:"top_ports"`
}

// TalkerTarget is an estate address a top talker communicated with.
type TalkerTarget struct {
	EntityID string `json:"entity_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
	IP       string `json:"ip"`
	// Hostname is a reverse-DNS name, set only when no entity name is known.
	Hostname string `json:"hostname,omitempty"`
	Bytes    int64  `json:"bytes"`
	Flows    int64  `json:"flows"`
}

// TalkerPort is a service port, written protocol/port such as tcp/563.
type TalkerPort struct {
	Port  string `json:"port"`
	Bytes int64  `json:"bytes"`
	Flows int64  `json:"flows"`
}

// EntityCounts counts entities by the source that reported them and by kind.
type EntityCounts struct {
	BySource map[string]int `json:"by_source"`
	ByKind   map[string]int `json:"by_kind"`
}

// DomainSummary aggregates HTTP traffic for one host name.
type DomainSummary struct {
	Host      string    `json:"host"`
	Requests  int64     `json:"requests"`
	Bytes     int64     `json:"bytes"`
	Status2xx int64     `json:"status_2xx"`
	Status3xx int64     `json:"status_3xx"`
	Status4xx int64     `json:"status_4xx"`
	Status5xx int64     `json:"status_5xx"`
	LastSeen  time.Time `json:"last_seen"`
}

// TraceHop is one hop of a stitched request path.
type TraceHop struct {
	EntityID string    `json:"entity_id,omitempty"`
	Observer string    `json:"observer"`
	Side     string    `json:"side,omitempty"`
	Time     time.Time `json:"time"`
	Status   int       `json:"status,omitempty"`
	JoinedBy string    `json:"joined_by,omitempty"` // cf_ray, request_id or heuristic
}

// RequestTrace is an end-to-end stitched request path.
type RequestTrace struct {
	ID   string     `json:"id"`
	Host string     `json:"host"`
	Path string     `json:"path"`
	Hops []TraceHop `json:"hops"`
}
