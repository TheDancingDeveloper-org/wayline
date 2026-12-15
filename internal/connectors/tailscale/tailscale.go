// Package tailscale is the opt-in Tailscale topology connector. It reads the
// tailnet's devices through API v2 and emits each peer with high-priority
// bindings for its tailnet addresses.
package tailscale

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultBase is the Tailscale control API.
const DefaultBase = "https://api.tailscale.com"

// Priority of a tailnet address binding: tailnet IPs are assigned by the
// coordination server, so they outrank LAN observations.
const Priority = 80

// Connector syncs tailnet devices.
type Connector struct {
	id       string
	tailnet  string
	client   *common.Client
	validity time.Duration
	now      func() time.Time
}

// Option configures a Connector.
type Option func(*Connector)

// WithHTTPClient sets the HTTP client.
func WithHTTPClient(h *http.Client) Option { return func(c *Connector) { c.client.HTTP = h } }

// WithSleeper sets the retry sleeper.
func WithSleeper(s common.Sleeper) Option { return func(c *Connector) { c.client.Sleep = s } }

// WithClock sets the clock.
func WithClock(now func() time.Time) Option { return func(c *Connector) { c.now = now } }

// New builds a connector. Settings: api_base, tailnet (default "-", the
// token's tailnet), binding_validity (default 10m). Secret: api_key.
func New(id string, cfg config.Connector, opts ...Option) (*Connector, error) {
	key := cfg.Secrets["api_key"]
	if !key.IsSet() {
		return nil, errors.New("tailscale: api_key is required")
	}
	validity, err := common.DurationSetting(cfg, "binding_validity", 10*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("tailscale: %w", err)
	}
	c := &Connector{id: id, tailnet: common.Setting(cfg, "tailnet", "-"), validity: validity, now: time.Now,
		client: &common.Client{Base: common.Setting(cfg, "api_base", DefaultBase),
			Auth: func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key.Reveal()) }}}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// ID implements plugin.TopologyProvider.
func (c *Connector) ID() string { return c.id }

type device struct {
	ID                 string   `json:"id"`
	NodeID             string   `json:"nodeId"`
	Name               string   `json:"name"`
	Hostname           string   `json:"hostname"`
	OS                 string   `json:"os"`
	Addresses          []string `json:"addresses"`
	Tags               []string `json:"tags"`
	AdvertisedRoutes   []string `json:"advertisedRoutes"`
	EnabledRoutes      []string `json:"enabledRoutes"`
	ConnectedToControl *bool    `json:"connectedToControl"`
	Online             *bool    `json:"online"`
	LastSeen           string   `json:"lastSeen"`
}

// DeviceID is the entity ID of a tailnet device.
func DeviceID(nodeID string) string { return "tailscale:" + nodeID }

// Sync implements plugin.TopologyProvider.
func (c *Connector) Sync(ctx context.Context, sink plugin.TopologySink) error {
	t, err := c.Fetch(ctx)
	if err != nil {
		return err
	}
	return sink.PutTopology(ctx, t)
}

// Fetch reads the current tailnet topology.
func (c *Connector) Fetch(ctx context.Context) (plugin.Topology, error) {
	var body struct {
		Devices []device `json:"devices"`
	}
	if err := c.client.GetJSON(ctx, "/api/v2/tailnet/"+url.PathEscape(c.tailnet)+"/devices?fields=all", &body); err != nil {
		return plugin.Topology{}, fmt.Errorf("tailscale: list devices: %w", err)
	}
	now := c.now().UTC()
	t := plugin.Topology{Zones: []plugin.Zone{{ID: "tailnet", Name: "Tailnet", Kind: "overlay"}}}
	for _, d := range body.Devices {
		node := d.NodeID
		if node == "" {
			node = d.ID
		}
		if node == "" {
			continue
		}
		short, _, _ := strings.Cut(d.Name, ".")
		name := d.Hostname
		if short != "" {
			name = short
		}
		labels := map[string]string{"os": d.OS, "fqdn": strings.TrimSuffix(d.Name, "."), "hostname": d.Hostname}
		if len(d.Tags) > 0 {
			tags := slices.Clone(d.Tags)
			slices.Sort(tags)
			labels["tags"] = strings.Join(tags, ",")
		}
		if routes := d.EnabledRoutes; len(routes) > 0 {
			labels["routes"] = strings.Join(routes, ",")
		} else if len(d.AdvertisedRoutes) > 0 {
			labels["advertised_routes"] = strings.Join(d.AdvertisedRoutes, ",")
		}
		online := d.Online
		if online == nil {
			online = d.ConnectedToControl
		}
		if online != nil {
			labels["online"] = strconv.FormatBool(*online)
		}
		if d.LastSeen != "" {
			labels["last_seen"] = d.LastSeen
		}
		id := DeviceID(node)
		t.Entities = append(t.Entities, plugin.Entity{ID: id, Kind: common.KindHost, Name: name, ZoneID: "tailnet",
			Labels: labels, Source: "tailscale", UpdatedAt: now})
		for _, a := range d.Addresses {
			t.Bindings = append(t.Bindings, plugin.AddressBinding{EntityID: id, IP: a, Hostname: name, Iface: "tailscale",
				Source: "tailscale", Priority: Priority, FirstSeen: now, LastSeen: now.Add(c.validity)})
		}
	}
	common.SortTopology(&t)
	return t, nil
}
