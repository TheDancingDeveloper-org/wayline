package correlator

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// AnomalyStore is what DetectAnomalies reads and writes.
type AnomalyStore interface {
	Reader
	RecordAnomaly(ctx context.Context, a plugin.Anomaly) error
}

// DetectAnomalies checks the declared topology and the given HTTP events and
// records (idempotently, keyed by kind and subject):
//
//   - dangling_dns: a Cloudflare DNS record or Tunnel ingress whose target
//     matches no known proxy route, binding or entity;
//   - unmapped_host: an observed HTTP Host with no declared domain.
//
// It returns the anomalies it recorded, in a stable order.
func DetectAnomalies(ctx context.Context, s AnomalyStore, events []plugin.HttpEvent, now time.Time) ([]plugin.Anomaly, error) {
	t, err := LoadTopology(ctx, s)
	if err != nil {
		return nil, err
	}
	found := map[string]plugin.Anomaly{}
	for _, e := range t.Edges {
		if e.Kind != common.EdgeCloudflareDNS && e.Kind != common.EdgeCloudflareTunnel {
			continue
		}
		ok, err := known(ctx, s, t, e.ToEntityID, now)
		if err != nil {
			return nil, err
		}
		if ok {
			continue
		}
		subject := e.FromEntityID
		if ent, has := t.Entities[e.FromEntityID]; has && ent.Name != "" {
			subject = ent.Name
		}
		target := e.ToEntityID
		if ent, has := t.Entities[e.ToEntityID]; has && ent.Name != "" {
			target = ent.Name
		}
		found[model.AnomalyDanglingDNS+"|"+subject] = plugin.Anomaly{Kind: model.AnomalyDanglingDNS, Subject: subject, Severity: "warning", DetectedAt: now,
			Detail: e.Kind + " record points at " + target + ", which matches no known proxy route or entity"}
	}
	for _, ev := range events {
		host := common.NormalizeHost(ev.Host)
		if host == "" {
			continue
		}
		if _, ok := t.Entities[common.DomainID(host)]; ok {
			continue
		}
		key := model.AnomalyUnmappedHost + "|" + host
		if _, dup := found[key]; dup {
			continue
		}
		found[key] = plugin.Anomaly{Kind: model.AnomalyUnmappedHost, Subject: host, Severity: "info", DetectedAt: now,
			Detail: "HTTP traffic for this host was observed by " + ev.Observer + " but no DNS record or proxy route declares it"}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]plugin.Anomaly, 0, len(keys))
	for _, k := range keys {
		a := found[k]
		if err := s.RecordAnomaly(ctx, a); err != nil {
			return out, err
		}
		out = append(out, a)
	}
	return out, nil
}

// known reports whether a Cloudflare target leads somewhere Wayline knows.
func known(ctx context.Context, r Reader, t *Topology, id string, now time.Time) (bool, error) {
	if len(t.EdgesFrom(id)) > 0 {
		return true, nil // it routes onward: a tunnel with ingress, a CNAME with its own record
	}
	ent, ok := t.Entities[id]
	if !ok {
		return false, nil
	}
	switch ent.Kind {
	case common.KindAddress:
		return knownIP(ctx, r, t, ent.Labels["ip"], now)
	case common.KindUpstream:
		host := common.UpstreamHost(ent.Name)
		if ip := common.IPOnly(host); ip != "" {
			return knownIP(ctx, r, t, ip, now)
		}
		if host == "localhost" {
			return true, nil // the connector host itself
		}
		if targetOfProxy(t, id) || len(otherNamed(t, host)) > 0 {
			return true, nil
		}
		short, _, _ := strings.Cut(host, ".")
		return len(otherNamed(t, short)) > 0, nil
	case common.KindDomain:
		// A CNAME to a name outside every managed zone is an external
		// service, not a dangling record.
		for _, e := range t.Entities {
			if z := e.Labels["zone"]; z != "" && (ent.Name == z || strings.HasSuffix(ent.Name, "."+z)) {
				return len(otherNamed(t, ent.Name)) > 0, nil
			}
		}
		return true, nil
	}
	return false, nil
}

func knownIP(ctx context.Context, r Reader, t *Topology, ip string, now time.Time) (bool, error) {
	if ip == "" {
		return false, nil
	}
	if _, err := r.ResolveAddress(ctx, ip, now); err == nil {
		return true, nil
	} else if !errors.Is(err, plugin.ErrNotFound) {
		return false, err
	}
	if upstreamByIP(t, ip) != "" {
		return true, nil
	}
	for _, e := range t.Entities {
		if e.Source != "cloudflare" && e.Labels["ip"] == ip {
			return true, nil
		}
	}
	return false, nil
}

func targetOfProxy(t *Topology, id string) bool {
	for _, e := range t.Edges {
		if e.Kind == common.EdgeProxyRoute && e.ToEntityID == id {
			return true
		}
	}
	return false
}

// otherNamed returns entities named name that some source other than
// Cloudflare declared.
func otherNamed(t *Topology, name string) []plugin.Entity {
	var out []plugin.Entity
	for _, e := range t.Named(name) {
		if e.Source != "cloudflare" {
			out = append(out, e)
		}
	}
	return out
}
