package alerts

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/enrich/geoip"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
)

// FromAnomaly maps a correlator anomaly to an alert. Unknown kinds pass
// through unchanged so a new detector is not silently dropped.
func FromAnomaly(a model.Anomaly) Alert {
	out := Alert{Kind: Kind(a.Kind), Subject: a.Subject, Detail: a.Detail, Severity: Severity(a.Severity), At: a.DetectedAt}
	switch a.Kind {
	case model.AnomalyDanglingDNS:
		out.Kind = KindDanglingDNS
	case model.AnomalyUnmappedHost:
		out.Kind = KindUnmappedProxyHost
	}
	return out
}

// HostErrors is one host's request counts over an evaluation window.
type HostErrors struct {
	Host     string
	Requests int64
	Errors   int64 // 5xx responses
}

// SpikeConfig sets when a host's 5xx rate is an anomaly.
type SpikeConfig struct {
	MinRequests int64   // ignore windows with less traffic than this
	Ratio       float64 // alert when errors/requests reaches this, 0 < Ratio <= 1
}

// DefaultSpike alerts at a 10% error rate once a host has 20 requests.
var DefaultSpike = SpikeConfig{MinRequests: 20, Ratio: 0.10}

// Spike5xx returns one alert per host whose 5xx ratio reached the threshold.
// Output is ordered by host for stable notifications.
func Spike5xx(stats []HostErrors, cfg SpikeConfig) []Alert {
	if cfg.Ratio <= 0 || cfg.Ratio > 1 {
		cfg = DefaultSpike
	}
	var out []Alert
	for _, s := range stats {
		if s.Requests < cfg.MinRequests || s.Requests <= 0 {
			continue
		}
		r := float64(s.Errors) / float64(s.Requests)
		if r < cfg.Ratio {
			continue
		}
		sev := SeverityWarning
		if r >= 0.5 {
			sev = SeverityCritical
		}
		out = append(out, Alert{Kind: KindHTTP5xxSpike, Subject: s.Host, Severity: sev,
			Detail: fmt.Sprintf("%d of %d requests returned 5xx (%.0f%%)", s.Errors, s.Requests, r*100)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// OfflineAgents returns an alert for each agent not heard from within grace.
func OfflineAgents(agents []model.AgentRecord, now time.Time, grace time.Duration) []Alert {
	var out []Alert
	for _, a := range agents {
		silent := now.Sub(a.LastSeen)
		if silent <= grace {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.ID
		}
		out = append(out, Alert{Kind: KindAgentOffline, Subject: name, Severity: SeverityWarning,
			Detail: fmt.Sprintf("no heartbeat for %s", silent.Round(time.Second))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// EgressPolicy lists the ASNs outbound traffic is expected to reach. An empty
// policy disables the rule: with no baseline everything would look unexpected.
type EgressPolicy struct {
	AllowedASNs map[uint32]bool
}

// UnexpectedEgressASN reports an alert when dst belongs to an AS outside the
// policy. Addresses the dataset does not know, and non-public addresses, never
// alert: absence of data is not evidence of an anomaly.
func UnexpectedEgressASN(r geoip.Reader, p EgressPolicy, dst netip.Addr, source string) (Alert, bool) {
	if r == nil || len(p.AllowedASNs) == 0 {
		return Alert{}, false
	}
	info, ok := r.Lookup(dst)
	if !ok || info.ASN == 0 || p.AllowedASNs[info.ASN] {
		return Alert{}, false
	}
	subject := fmt.Sprintf("AS%d", info.ASN)
	detail := fmt.Sprintf("%s sent traffic to %s", source, dst)
	if info.ASOrg != "" {
		subject += " " + info.ASOrg
	}
	if info.Country != "" {
		detail += " (" + info.Country + ")"
	}
	return Alert{Kind: KindUnexpectedEgressASN, Subject: subject, Detail: detail, Severity: SeverityWarning}, true
}
