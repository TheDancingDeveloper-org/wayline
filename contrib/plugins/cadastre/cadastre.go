// Package main implements a Wayline pull-webhook enricher that annotates
// entities from a host and service inventory (a CMDB). The inventory comes
// from an HTTP JSON endpoint or a local YAML file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	maxInventoryBytes = 4 << 20
	maxValueBytes     = 1024
)

// Host is one inventory record.
type Host struct {
	Name         string   `json:"name" yaml:"name"`
	Aliases      []string `json:"aliases" yaml:"aliases"`
	IPs          []string `json:"ips" yaml:"ips"`
	Role         string   `json:"role" yaml:"role"`
	Site         string   `json:"site" yaml:"site"`
	Services     []string `json:"services" yaml:"services"`
	InventoryURL string   `json:"inventory_url" yaml:"inventory_url"`
}

// Inventory is the document served by the endpoint or read from the file.
type Inventory struct {
	Hosts []Host `json:"hosts" yaml:"hosts"`
}

// Index resolves entity identifiers to inventory hosts, case-insensitively.
type Index struct {
	byKey map[string]*Host
}

// NewIndex builds an Index. When two hosts claim one key the first wins.
func NewIndex(inv Inventory) *Index {
	idx := &Index{byKey: map[string]*Host{}}
	for i := range inv.Hosts {
		h := &inv.Hosts[i]
		keys := append([]string{h.Name}, h.Aliases...)
		keys = append(keys, h.IPs...)
		for _, k := range keys {
			k = normalize(k)
			if k == "" {
				continue
			}
			if _, taken := idx.byKey[k]; !taken {
				idx.byKey[k] = h
			}
		}
	}
	return idx
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// identifiers lists the strings an entity may be known by.
func identifiers(e plugin.Entity) []string {
	ids := []string{e.Name, e.ID}
	if _, rest, ok := strings.Cut(e.ID, ":"); ok {
		ids = append(ids, rest)
	}
	for _, k := range []string{"hostname", "host", "ip", "address"} {
		if v := e.Labels[k]; v != "" {
			ids = append(ids, v)
		}
	}
	return ids
}

// Lookup returns the inventory host matching e.
func (x *Index) Lookup(e plugin.Entity) (*Host, bool) {
	for _, id := range identifiers(e) {
		if h, ok := x.byKey[normalize(id)]; ok {
			return h, true
		}
	}
	return nil, false
}

// Enrich annotates every entity that matches an inventory host.
func (x *Index) Enrich(entities []plugin.Entity) []pluginsdk.Enrichment {
	var out []pluginsdk.Enrichment
	for _, e := range entities {
		h, ok := x.Lookup(e)
		if !ok {
			continue
		}
		en := pluginsdk.Enrichment{EntityID: e.ID, Annotations: map[string]string{}}
		set := func(k, v string) {
			if v = strings.TrimSpace(v); v != "" {
				en.Annotations[k] = clip(v)
			}
		}
		set("canonical_name", h.Name)
		set("role", h.Role)
		set("site", h.Site)
		set("services", strings.Join(h.Services, ","))
		if safeLink(h.InventoryURL) {
			en.Links = []pluginsdk.Link{{Label: "inventory", URL: h.InventoryURL}}
		}
		out = append(out, en)
	}
	return out
}

func clip(s string) string {
	if len(s) <= maxValueBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxValueBytes], "")
}

// safeLink accepts only absolute http(s) URLs without credentials.
func safeLink(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// Loader fetches the current inventory.
type Loader interface {
	Load(ctx context.Context) (Inventory, error)
}

// FileLoader reads a YAML (or JSON) inventory file.
type FileLoader struct{ Path string }

// Load implements Loader.
func (l FileLoader) Load(context.Context) (Inventory, error) {
	f, err := os.Open(l.Path)
	if err != nil {
		return Inventory{}, errors.New("cannot open inventory file")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInventoryBytes))
	if err != nil {
		return Inventory{}, errors.New("cannot read inventory file")
	}
	var inv Inventory
	if err := yaml.Unmarshal(b, &inv); err != nil {
		return Inventory{}, errors.New("invalid inventory file")
	}
	return inv, nil
}

// HTTPLoader fetches a JSON inventory. Errors never include the URL or token.
type HTTPLoader struct {
	URL    string
	Token  pluginsdk.Token
	Client *http.Client
}

// Load implements Loader.
func (l HTTPLoader) Load(ctx context.Context) (Inventory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return Inventory{}, errors.New("bad inventory URL")
	}
	req.Header.Set("Accept", "application/json")
	if l.Token.IsSet() {
		l.Token.Authorize(req)
	}
	c := l.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return Inventory{}, errors.New("inventory request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Inventory{}, fmt.Errorf("inventory request: HTTP %d", resp.StatusCode)
	}
	var inv Inventory
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxInventoryBytes)).Decode(&inv); err != nil {
		return Inventory{}, errors.New("invalid inventory JSON")
	}
	return inv, nil
}

// Plugin serves the enricher, reloading the inventory when the cache expires.
// A failed reload keeps the last good inventory.
type Plugin struct {
	Loader Loader
	TTL    time.Duration
	Now    func() time.Time

	mu      sync.Mutex
	idx     *Index
	loaded  time.Time
	hasLoad bool
}

func (p *Plugin) index(ctx context.Context) (*Index, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	if p.hasLoad && now().Sub(p.loaded) < p.TTL {
		return p.idx, nil
	}
	inv, err := p.Loader.Load(ctx)
	if err != nil {
		if p.idx != nil {
			return p.idx, nil
		}
		return nil, err
	}
	p.idx, p.loaded, p.hasLoad = NewIndex(inv), now(), true
	return p.idx, nil
}

// Enrich implements pluginsdk.Enricher.
func (p *Plugin) Enrich(ctx context.Context, es []plugin.Entity) ([]pluginsdk.Enrichment, error) {
	idx, err := p.index(ctx)
	if err != nil {
		return nil, err
	}
	return idx.Enrich(es), nil
}

// Sync implements pluginsdk.Syncer. The plugin only annotates entities that
// Wayline discovers elsewhere, so it contributes no topology of its own.
func (p *Plugin) Sync(context.Context) (plugin.Topology, error) { return plugin.Topology{}, nil }
