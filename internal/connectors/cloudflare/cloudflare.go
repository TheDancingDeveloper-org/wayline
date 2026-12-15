// Package cloudflare is the opt-in Cloudflare topology connector. It reads
// zones, DNS records and Cloudflare Tunnel ingress rules through the v4 API
// and never writes anything.
package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// DefaultBase is the Cloudflare v4 API.
const DefaultBase = "https://api.cloudflare.com/client/v4"

const source = "cloudflare"

// Connector syncs Cloudflare DNS and Tunnel topology.
type Connector struct {
	id        string
	client    *common.Client
	accountID string
	zones     map[string]bool // optional zone-name filter
	now       func() time.Time
}

// Option configures a Connector.
type Option func(*Connector)

// WithHTTPClient sets the HTTP client.
func WithHTTPClient(h *http.Client) Option { return func(c *Connector) { c.client.HTTP = h } }

// WithSleeper sets the retry sleeper.
func WithSleeper(s common.Sleeper) Option { return func(c *Connector) { c.client.Sleep = s } }

// WithClock sets the clock.
func WithClock(now func() time.Time) Option { return func(c *Connector) { c.now = now } }

// New builds a connector from its config. Settings: api_base, account_id,
// zones (comma-separated names). Secret: api_token.
func New(id string, cfg config.Connector, opts ...Option) (*Connector, error) {
	tok := cfg.Secrets["api_token"]
	if !tok.IsSet() {
		return nil, errors.New("cloudflare: api_token is required")
	}
	c := &Connector{
		id:        id,
		accountID: common.Setting(cfg, "account_id", ""),
		zones:     map[string]bool{},
		now:       time.Now,
		client: &common.Client{
			Base: common.Setting(cfg, "api_base", DefaultBase),
			Auth: func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok.Reveal()) },
		},
	}
	for z := range strings.SplitSeq(common.Setting(cfg, "zones", ""), ",") {
		if z = common.NormalizeHost(z); z != "" {
			c.zones[z] = true
		}
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// ID implements plugin.TopologyProvider.
func (c *Connector) ID() string { return c.id }

type resultInfo struct {
	Page       int `json:"page"`
	TotalPages int `json:"total_pages"`
}

type envelope[T any] struct {
	Success    bool        `json:"success"`
	Result     T           `json:"result"`
	ResultInfo *resultInfo `json:"result_info"`
}

type zone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

type account struct {
	ID string `json:"id"`
}

type dnsRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

type tunnel struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type tunnelConfig struct {
	Config struct {
		Ingress []struct {
			Hostname string `json:"hostname"`
			Service  string `json:"service"`
			Path     string `json:"path"`
		} `json:"ingress"`
	} `json:"config"`
}

// paged fetches every page of a list endpoint.
func paged[T any](ctx context.Context, c *common.Client, path string) ([]T, error) {
	var out []T
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page <= 1000; page++ {
		var env envelope[[]T]
		if err := c.GetJSON(ctx, path+sep+"per_page=100&page="+strconv.Itoa(page), &env); err != nil {
			return nil, err
		}
		out = append(out, env.Result...)
		if env.ResultInfo == nil || env.ResultInfo.Page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
			break
		}
	}
	return out, nil
}

// Sync implements plugin.TopologyProvider.
func (c *Connector) Sync(ctx context.Context, sink plugin.TopologySink) error {
	t, err := c.Fetch(ctx)
	if err != nil {
		return err
	}
	return sink.PutTopology(ctx, t)
}

type builder struct {
	now      time.Time
	entities map[string]plugin.Entity
	edges    map[string]plugin.RouteEdge
}

func (b *builder) entity(id, kind, name string, labels map[string]string) {
	if e, ok := b.entities[id]; ok {
		for k, v := range labels {
			if e.Labels == nil {
				e.Labels = map[string]string{}
			}
			e.Labels[k] = v
		}
		b.entities[id] = e
		return
	}
	b.entities[id] = plugin.Entity{ID: id, Kind: kind, Name: name, Labels: labels, Source: source, UpdatedAt: b.now}
}

func (b *builder) edge(id, from, to, kind string, port int) {
	b.edges[id] = plugin.RouteEdge{ID: id, FromEntityID: from, ToEntityID: to, Kind: kind,
		Protocol: "https", Port: port, Source: source, UpdatedAt: b.now}
}

// Fetch reads the current topology without writing it anywhere.
func (c *Connector) Fetch(ctx context.Context) (plugin.Topology, error) {
	b := &builder{now: c.now().UTC(), entities: map[string]plugin.Entity{}, edges: map[string]plugin.RouteEdge{}}
	zones, err := paged[zone](ctx, c.client, "/zones")
	if err != nil {
		return plugin.Topology{}, fmt.Errorf("cloudflare: list zones: %w", err)
	}
	var zoneAccounts []string
	for _, z := range zones {
		if len(c.zones) > 0 && !c.zones[common.NormalizeHost(z.Name)] {
			continue
		}
		if z.Account.ID != "" && !slices.Contains(zoneAccounts, z.Account.ID) {
			zoneAccounts = append(zoneAccounts, z.Account.ID)
		}
		recs, err := paged[dnsRecord](ctx, c.client, "/zones/"+url.PathEscape(z.ID)+"/dns_records")
		if err != nil {
			return plugin.Topology{}, fmt.Errorf("cloudflare: list dns records for zone %s: %w", z.Name, err)
		}
		for _, r := range recs {
			c.addRecord(b, z, r)
		}
	}
	if c.accountID != "" {
		if err := c.addTunnelsFor(ctx, b, c.accountID); err != nil {
			return plugin.Topology{}, err
		}
	} else {
		// No account_id configured: discover it. Tunnel discovery is then
		// best-effort, since a token with only Zone DNS Read cannot list tunnels.
		for _, acct := range c.discoverAccounts(ctx, zoneAccounts) {
			if err := c.addTunnelsFor(ctx, b, acct); err != nil {
				if isAuthDenied(err) {
					slog.Warn("cloudflare: skipping tunnel discovery; token lacks Cloudflare Tunnel: Read",
						"connector", c.id, "account", acct, "error", err)
					continue
				}
				return plugin.Topology{}, err
			}
		}
	}
	t := plugin.Topology{}
	for _, e := range b.entities {
		t.Entities = append(t.Entities, e)
	}
	for _, e := range b.edges {
		t.Edges = append(t.Edges, e)
	}
	common.SortTopology(&t)
	return t, nil
}

func (c *Connector) addRecord(b *builder, z zone, r dnsRecord) {
	typ := strings.ToUpper(r.Type)
	if typ != "A" && typ != "AAAA" && typ != "CNAME" {
		return
	}
	name := common.NormalizeHost(r.Name)
	mode := "dns_only"
	if r.Proxied {
		mode = "proxied"
	}
	from := common.DomainID(name)
	b.entity(from, common.KindDomain, name, map[string]string{"zone": common.NormalizeHost(z.Name), "record_type": typ, "cloudflare": mode})
	var to string
	switch {
	case typ == "CNAME" && strings.HasSuffix(common.NormalizeHost(r.Content), ".cfargotunnel.com"):
		tid := strings.TrimSuffix(common.NormalizeHost(r.Content), ".cfargotunnel.com")
		to = tunnelID(tid)
		b.entity(to, common.KindTunnel, tid, nil)
	case typ == "CNAME":
		target := common.NormalizeHost(r.Content)
		to = common.DomainID(target)
		b.entity(to, common.KindDomain, target, nil)
	default:
		to = common.AddressID(r.Content)
		b.entity(to, common.KindAddress, r.Content, map[string]string{"ip": r.Content})
	}
	b.edge("cf-dns:"+r.ID, from, to, common.EdgeCloudflareDNS, 0)
}

func tunnelID(id string) string { return "cf-tunnel:" + strings.ToLower(id) }

// discoverAccounts returns the account IDs seen on the listed zones, or, when
// no zone carries one, those returned by GET /accounts (best-effort).
func (c *Connector) discoverAccounts(ctx context.Context, fromZones []string) []string {
	if len(fromZones) > 0 {
		return fromZones
	}
	accts, err := paged[account](ctx, c.client, "/accounts")
	if err != nil {
		slog.Warn("cloudflare: could not discover account id; skipping tunnels", "connector", c.id, "error", err)
		return nil
	}
	var ids []string
	for _, a := range accts {
		if a.ID != "" && !slices.Contains(ids, a.ID) {
			ids = append(ids, a.ID)
		}
	}
	return ids
}

// isAuthDenied reports whether err is an HTTP 401 or 403.
func isAuthDenied(err error) bool {
	var se *common.StatusError
	return errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden)
}

func (c *Connector) addTunnelsFor(ctx context.Context, b *builder, accountID string) error {
	acct := "/accounts/" + url.PathEscape(accountID) + "/cfd_tunnel"
	tunnels, err := paged[tunnel](ctx, c.client, acct+"?is_deleted=false")
	if err != nil {
		return fmt.Errorf("cloudflare: list tunnels: %w", err)
	}
	for _, tn := range tunnels {
		tid := tunnelID(tn.ID)
		b.entity(tid, common.KindTunnel, tn.Name, map[string]string{"tunnel_name": tn.Name, "status": tn.Status})
		var env envelope[tunnelConfig]
		if err := c.client.GetJSON(ctx, acct+"/"+url.PathEscape(tn.ID)+"/configurations", &env); err != nil {
			if common.IsNotFound(err) {
				continue // locally managed tunnel: no remote config
			}
			return fmt.Errorf("cloudflare: tunnel %s config: %w", tn.Name, err)
		}
		for _, in := range env.Result.Config.Ingress {
			if in.Hostname == "" || !strings.Contains(in.Service, "://") {
				continue // catch-all such as http_status:404
			}
			host := common.NormalizeHost(in.Hostname)
			dom := common.DomainID(host)
			b.entity(dom, common.KindDomain, host, map[string]string{"tunnel": tn.Name})
			up := common.UpstreamID(in.Service)
			b.entity(up, common.KindUpstream, common.UpstreamHostPort(in.Service), map[string]string{"service": in.Service})
			port := common.UpstreamPort(in.Service)
			b.edge("cf-tunnel:"+strings.ToLower(tn.ID)+":"+host+in.Path, dom, up, common.EdgeCloudflareTunnel, port)
		}
	}
	return nil
}
