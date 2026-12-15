// Package correlator links observations to entities and to each other:
// temporal entity resolution, multi-observer flow deduplication, end-to-end
// request path stitching and anomaly detection.
package correlator

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Reader is the part of plugin.Store the correlator reads.
type Reader interface {
	ResolveAddress(ctx context.Context, ip string, at time.Time) (plugin.AddressBinding, error)
	ListEntities(ctx context.Context) ([]plugin.Entity, error)
	ListRouteEdges(ctx context.Context) ([]plugin.RouteEdge, error)
}

// Resolution is the entity an address belonged to at a point in time.
type Resolution struct {
	Binding plugin.AddressBinding `json:"binding"`
	Entity  *plugin.Entity        `json:"entity,omitempty"`
}

// Topology is a snapshot of declared entities and route edges, indexed for
// lookups.
type Topology struct {
	Entities map[string]plugin.Entity
	Edges    []plugin.RouteEdge
	from     map[string][]plugin.RouteEdge
	byName   map[string][]plugin.Entity
}

// NewTopology indexes entities and edges.
func NewTopology(entities []plugin.Entity, edges []plugin.RouteEdge) *Topology {
	t := &Topology{Entities: map[string]plugin.Entity{}, Edges: edges,
		from: map[string][]plugin.RouteEdge{}, byName: map[string][]plugin.Entity{}}
	for _, e := range entities {
		t.Entities[e.ID] = e
		for _, n := range []string{e.Name, e.Labels["hostname"], e.Labels["fqdn"]} {
			if n = strings.ToLower(n); n != "" {
				t.byName[n] = append(t.byName[n], e)
			}
		}
	}
	for _, e := range edges {
		t.from[e.FromEntityID] = append(t.from[e.FromEntityID], e)
	}
	return t
}

// LoadTopology reads the current topology from r.
func LoadTopology(ctx context.Context, r Reader) (*Topology, error) {
	es, err := r.ListEntities(ctx)
	if err != nil {
		return nil, err
	}
	edges, err := r.ListRouteEdges(ctx)
	if err != nil {
		return nil, err
	}
	return NewTopology(es, edges), nil
}

// EdgesFrom returns the edges leaving id.
func (t *Topology) EdgesFrom(id string) []plugin.RouteEdge { return t.from[id] }

// Named returns the entities whose name, hostname or fqdn label is name.
func (t *Topology) Named(name string) []plugin.Entity { return t.byName[strings.ToLower(name)] }

// ObserverEntity maps an observer name to an entity: by ID, then by name.
func (t *Topology) ObserverEntity(observer string) string {
	if _, ok := t.Entities[observer]; ok {
		return observer
	}
	if es := t.Named(observer); len(es) > 0 {
		return es[0].ID
	}
	return ""
}

// Resolve returns the highest-priority binding of ip valid at at, with its
// entity when the topology knows it. It returns plugin.ErrNotFound when no
// binding covers that time.
func Resolve(ctx context.Context, r Reader, t *Topology, ip string, at time.Time) (Resolution, error) {
	b, err := r.ResolveAddress(ctx, ip, at)
	if err != nil {
		return Resolution{}, err
	}
	res := Resolution{Binding: b}
	if t != nil {
		if e, ok := t.Entities[b.EntityID]; ok {
			res.Entity = &e
		}
	}
	return res, nil
}

// resolveEntity resolves ip to an entity ID: a temporal binding first, then
// a declared upstream or address entity carrying that IP.
func resolveEntity(ctx context.Context, r Reader, t *Topology, ip string, at time.Time) (string, error) {
	if ip == "" {
		return "", nil
	}
	b, err := r.ResolveAddress(ctx, ip, at)
	if err == nil {
		return b.EntityID, nil
	}
	if !errors.Is(err, plugin.ErrNotFound) {
		return "", err
	}
	if _, ok := t.Entities[common.AddressID(ip)]; ok {
		return common.AddressID(ip), nil
	}
	return "", nil
}
