// Package traefik is the opt-in Traefik connector. It reads HTTP routers and
// services from the read-only API into proxy_route edges, and parses
// Traefik's JSON access log into HTTP events.
package traefik

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultAPI is Traefik's default API endpoint.
const DefaultAPI = "http://localhost:8080"

// Connector syncs Traefik routers.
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

// New builds a connector. Settings: api_url. Optional secrets username and
// password for a basic-auth protected API.
func New(id string, cfg config.Connector, opts ...Option) *Connector {
	c := &Connector{id: id, now: time.Now, client: &common.Client{Base: common.Setting(cfg, "api_url", DefaultAPI), MaxRetries: 2}}
	if pw := cfg.Secrets["password"]; pw.IsSet() {
		user := common.Setting(cfg, "username", "")
		c.client.Auth = func(r *http.Request) { r.SetBasicAuth(user, pw.Reveal()) }
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// ID implements plugin.TopologyProvider.
func (c *Connector) ID() string { return c.id }

// Router is one Traefik HTTP router.
type Router struct {
	Name    string `json:"name"`
	Rule    string `json:"rule"`
	Service string `json:"service"`
	Status  string `json:"status"`
}

// Service is one Traefik HTTP service.
type Service struct {
	Name         string `json:"name"`
	LoadBalancer *struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
	} `json:"loadBalancer"`
}

// Sync implements plugin.TopologyProvider.
func (c *Connector) Sync(ctx context.Context, sink plugin.TopologySink) error {
	t, err := c.Fetch(ctx)
	if err != nil {
		return err
	}
	return sink.PutTopology(ctx, t)
}

// Fetch reads the current router topology.
func (c *Connector) Fetch(ctx context.Context) (plugin.Topology, error) {
	var routers []Router
	if err := c.client.GetJSON(ctx, "/api/http/routers", &routers); err != nil {
		return plugin.Topology{}, fmt.Errorf("traefik: routers: %w", err)
	}
	var services []Service
	if err := c.client.GetJSON(ctx, "/api/http/services", &services); err != nil {
		return plugin.Topology{}, fmt.Errorf("traefik: services: %w", err)
	}
	return Routes(c.id, routers, services, c.now().UTC()), nil
}

var (
	hostRule = regexp.MustCompile(`Host\(([^)]*)\)`)
	backtick = regexp.MustCompile("`([^`]*)`")
)

// RuleHosts returns the host names in a router rule's Host(...) matchers.
func RuleHosts(rule string) []string {
	var out []string
	for _, m := range hostRule.FindAllStringSubmatch(rule, -1) {
		for _, h := range backtick.FindAllStringSubmatch(m[1], -1) {
			out = append(out, h[1])
		}
	}
	return out
}

// Routes converts routers and services into topology.
func Routes(id string, routers []Router, services []Service, now time.Time) plugin.Topology {
	svc := map[string][]string{}
	for _, s := range services {
		if s.LoadBalancer == nil {
			continue
		}
		for _, srv := range s.LoadBalancer.Servers {
			svc[s.Name] = append(svc[s.Name], srv.URL)
		}
	}
	b := common.NewRouteBuilder(id, "traefik", now)
	for _, r := range routers {
		if r.Status != "" && r.Status != "enabled" {
			continue
		}
		name := r.Service
		if _, ok := svc[name]; !ok && !strings.Contains(name, "@") {
			// A router names its service without the provider suffix
			// when both live in the same provider.
			if _, prov, ok := strings.Cut(r.Name, "@"); ok {
				name += "@" + prov
			}
		}
		for _, host := range RuleHosts(r.Rule) {
			for _, u := range svc[name] {
				b.Route(host, u)
			}
		}
	}
	return b.Topology()
}

type logLine struct {
	Time        string `json:"time"`
	StartUTC    string `json:"StartUTC"`
	ClientHost  string `json:"ClientHost"`
	RequestHost string `json:"RequestHost"`
	Method      string `json:"RequestMethod"`
	Path        string `json:"RequestPath"`
	Status      int    `json:"DownstreamStatus"`
	Size        int64  `json:"DownstreamContentSize"`
	Duration    int64  `json:"Duration"`
	ServiceAddr string `json:"ServiceAddr"`
	ServiceURL  string `json:"ServiceURL"`
	CFRay       string `json:"request_Cf-Ray"`
	RequestID   string `json:"request_X-Request-Id"`
}

// ParseAccessLog parses one line of Traefik's JSON access log, stripping the
// query string.
func ParseAccessLog(line []byte, observer, side string) (plugin.HttpEvent, error) {
	var l logLine
	if err := json.Unmarshal(line, &l); err != nil {
		return plugin.HttpEvent{}, errors.New("traefik: access log line is not JSON")
	}
	if l.RequestHost == "" || l.Status == 0 {
		return plugin.HttpEvent{}, errors.New("traefik: not an access log line")
	}
	ts := l.StartUTC
	if ts == "" {
		ts = l.Time
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return plugin.HttpEvent{}, errors.New("traefik: access log line has no valid time")
	}
	up := l.ServiceAddr
	if up == "" {
		up = l.ServiceURL
	}
	return plugin.HttpEvent{
		Time:       t.UTC(),
		Observer:   observer,
		Side:       side,
		Host:       common.NormalizeHost(l.RequestHost),
		Method:     l.Method,
		Path:       common.StripQuery(l.Path),
		Status:     l.Status,
		Bytes:      l.Size,
		DurationMS: l.Duration / int64(time.Millisecond),
		ClientIP:   common.IPOnly(l.ClientHost),
		UpstreamIP: common.IPOnly(common.UpstreamHost(up)),
		CFRay:      l.CFRay,
		RequestID:  l.RequestID,
	}, nil
}
