// Package caddy is the opt-in Caddy connector. It reads the running config
// from the admin API (GET only) into proxy_route edges, and parses Caddy's
// structured JSON access log into HTTP events.
package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultAdmin is Caddy's default admin endpoint.
const DefaultAdmin = "http://localhost:2019"

// Connector syncs Caddy vhosts.
type Connector struct {
	id     string
	client *common.Client
	now    func() time.Time
}

// Option configures a Connector.
type Option func(*Connector)

// WithHTTPClient sets the HTTP client.
func WithHTTPClient(h *http.Client) Option { return func(c *Connector) { c.client.HTTP = h } }

// WithClock sets the clock.
func WithClock(now func() time.Time) Option { return func(c *Connector) { c.now = now } }

// New builds a connector. Settings: admin_url.
func New(id string, cfg config.Connector, opts ...Option) *Connector {
	c := &Connector{id: id, now: time.Now, client: &common.Client{Base: common.Setting(cfg, "admin_url", DefaultAdmin), MaxRetries: 2}}
	for _, o := range opts {
		o(c)
	}
	return c
}

// ID implements plugin.TopologyProvider.
func (c *Connector) ID() string { return c.id }

// ProxyID is the entity ID of a proxy instance.
func ProxyID(id string) string { return "proxy:" + id }

type route struct {
	Match []struct {
		Host []string `json:"host"`
	} `json:"match"`
	Handle []handler `json:"handle"`
}

type handler struct {
	Handler   string `json:"handler"`
	Upstreams []struct {
		Dial string `json:"dial"`
	} `json:"upstreams"`
	Routes []route `json:"routes"`
}

// Config is the subset of a Caddy JSON config Wayline reads.
type Config struct {
	Apps struct {
		HTTP struct {
			Servers map[string]struct {
				Routes []route `json:"routes"`
			} `json:"servers"`
		} `json:"http"`
	} `json:"apps"`
}

// Sync implements plugin.TopologyProvider.
func (c *Connector) Sync(ctx context.Context, sink plugin.TopologySink) error {
	t, err := c.Fetch(ctx)
	if err != nil {
		return err
	}
	return sink.PutTopology(ctx, t)
}

// Fetch reads the current vhost topology.
func (c *Connector) Fetch(ctx context.Context) (plugin.Topology, error) {
	var cfg Config
	if err := c.client.GetJSON(ctx, "/config/", &cfg); err != nil {
		return plugin.Topology{}, fmt.Errorf("caddy: read config: %w", err)
	}
	return Routes(c.id, cfg, c.now().UTC()), nil
}

// Routes converts a decoded config into topology.
func Routes(id string, cfg Config, now time.Time) plugin.Topology {
	b := common.NewRouteBuilder(id, "caddy", now)
	for _, srv := range cfg.Apps.HTTP.Servers {
		for _, r := range srv.Routes {
			walk(b, r, nil)
		}
	}
	return b.Topology()
}

// ParseConfig decodes a Caddy JSON config document.
func ParseConfig(b []byte) (Config, error) {
	var c Config
	err := json.Unmarshal(b, &c)
	return c, err
}

func walk(b *common.RouteBuilder, r route, inherited []string) {
	hosts := inherited
	for _, m := range r.Match {
		if len(m.Host) > 0 {
			hosts = m.Host
		}
	}
	for _, h := range r.Handle {
		switch h.Handler {
		case "reverse_proxy":
			for _, u := range h.Upstreams {
				for _, host := range hosts {
					b.Route(host, u.Dial)
				}
			}
		case "subroute":
			for _, sub := range h.Routes {
				walk(b, sub, hosts)
			}
		}
	}
}

type logLine struct {
	TS      float64 `json:"ts"`
	Request struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Host     string              `json:"host"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
	Status   int                 `json:"status"`
	Size     int64               `json:"size"`
	Duration float64             `json:"duration"`
	Upstream string              `json:"upstream_addr"`
	RespHdr  map[string][]string `json:"resp_headers"`
}

// ParseAccessLog parses one line of Caddy's JSON access log. The query string
// is stripped and no request headers other than CF-Ray and X-Request-Id are
// read.
func ParseAccessLog(line []byte, observer, side string) (plugin.HttpEvent, error) {
	var l logLine
	if err := json.Unmarshal(line, &l); err != nil {
		return plugin.HttpEvent{}, errors.New("caddy: access log line is not JSON")
	}
	if l.Request.Host == "" || l.Status == 0 {
		return plugin.HttpEvent{}, errors.New("caddy: not an access log line")
	}
	sec, frac := math.Modf(l.TS)
	client := l.Request.ClientIP
	if client == "" {
		client = l.Request.RemoteIP
	}
	ev := plugin.HttpEvent{
		Time:       time.Unix(int64(sec), int64(frac*1e9)).UTC().Truncate(time.Microsecond),
		Observer:   observer,
		Side:       side,
		Host:       common.NormalizeHost(l.Request.Host),
		Method:     l.Request.Method,
		Path:       common.StripQuery(l.Request.URI),
		Status:     l.Status,
		Bytes:      l.Size,
		DurationMS: int64(l.Duration * 1000),
		ClientIP:   common.IPOnly(client),
		UpstreamIP: common.IPOnly(common.UpstreamHost(l.Upstream)),
		CFRay:      header(l.Request.Headers, "Cf-Ray"),
		RequestID:  header(l.Request.Headers, "X-Request-Id"),
	}
	if ev.RequestID == "" {
		ev.RequestID = header(l.RespHdr, "X-Request-Id")
	}
	return ev, nil
}

func header(h map[string][]string, name string) string {
	v := http.Header(h).Values(name)
	if len(v) == 0 {
		for k, vs := range h {
			if http.CanonicalHeaderKey(k) == http.CanonicalHeaderKey(name) && len(vs) > 0 {
				return vs[0]
			}
		}
		return ""
	}
	return v[0]
}
