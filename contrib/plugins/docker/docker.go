// Package main implements Wayline's Docker discovery plugin. It reads running
// containers from the Docker Engine API with the standard library only. It is
// strictly read-only: it calls GET /containers/json and GET /info, never the
// per-container inspect endpoint (which would expose Config.Env), and exports
// only an allowlist of non-secret labels.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const maxBody = 32 << 20

// Label keys that are safe to export. Every other container label is ignored.
const (
	labelComposeProject = "com.docker.compose.project"
	labelComposeService = "com.docker.compose.service"
	labelImageTitle     = "org.opencontainers.image.title"
	labelImageVersion   = "org.opencontainers.image.version"
)

// ---- Docker API shapes (only the fields we read) ----

type port struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

type endpoint struct {
	IPAddress         string `json:"IPAddress"`
	GlobalIPv6Address string `json:"GlobalIPv6Address"`
	MacAddress        string `json:"MacAddress"`
}

// Container is one entry of GET /containers/json.
type Container struct {
	ID         string            `json:"Id"`
	Names      []string          `json:"Names"`
	Image      string            `json:"Image"`
	State      string            `json:"State"`
	Labels     map[string]string `json:"Labels"`
	Ports      []port            `json:"Ports"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Networks map[string]endpoint `json:"Networks"`
	} `json:"NetworkSettings"`
}

func (c Container) name() string {
	for _, n := range c.Names {
		if n = strings.TrimPrefix(strings.TrimSpace(n), "/"); n != "" {
			// A legacy link alias looks like "/other/alias"; the real name has no slash.
			if !strings.Contains(n, "/") {
				return n
			}
		}
	}
	if len(c.ID) >= 12 {
		return c.ID[:12]
	}
	return c.ID
}

func (c Container) shortID() string {
	if len(c.ID) >= 12 {
		return c.ID[:12]
	}
	return c.ID
}

func (c Container) hostNet() bool { return c.HostConfig.NetworkMode == "host" }

// Fetcher reads containers and the daemon's host name.
type Fetcher interface {
	Containers(ctx context.Context, all bool) ([]Container, error)
	HostName(ctx context.Context) (string, error)
}

// ---- Engine API client ----

// Client talks to the Docker Engine API over a Unix socket or a read-only
// http(s) socket proxy. Errors never include the address or token.
type Client struct {
	base  string // http://docker for unix sockets, else the proxy URL
	http  *http.Client
	token pluginsdk.Token
}

// ClientConfig is the environment-derived client configuration.
type ClientConfig struct {
	Host         string // DOCKER_HOST
	CAFile       string
	Token        pluginsdk.Token
	InsecureSkip bool
}

// NewClient builds a Client from cfg.
func NewClient(cfg ClientConfig) (*Client, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}
	u, err := url.Parse(host)
	if err != nil {
		return nil, errors.New("DOCKER_HOST is not a valid URL")
	}
	switch u.Scheme {
	case "unix":
		sock := u.Path
		if sock == "" {
			return nil, errors.New("DOCKER_HOST unix path is empty")
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		}
		return &Client{base: "http://docker", http: &http.Client{Transport: tr, Timeout: 15 * time.Second}}, nil
	case "http", "https", "tcp":
		if u.Host == "" || u.User != nil {
			return nil, errors.New("DOCKER_HOST must be a host without credentials")
		}
		scheme := u.Scheme
		if scheme == "tcp" {
			scheme = "http"
		}
		tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkip} //nolint:gosec // opt-in, documented
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, errors.New("cannot read DOCKER_CA_FILE")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("DOCKER_CA_FILE holds no valid certificate")
			}
			tc.RootCAs = pool
		}
		return &Client{
			base:  scheme + "://" + u.Host + strings.TrimRight(u.Path, "/"),
			token: cfg.Token,
			http:  &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 15 * time.Second},
		}, nil
	}
	return nil, errors.New("DOCKER_HOST must be unix://, http:// or https://")
}

func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return errors.New("bad Docker URL")
	}
	req.Header.Set("Accept", "application/json")
	if c.token.IsSet() {
		c.token.Authorize(req)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: transport error", path)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); err != nil {
		return fmt.Errorf("GET %s: invalid JSON response", path)
	}
	return nil
}

// Containers implements Fetcher: GET /containers/json.
func (c *Client) Containers(ctx context.Context, all bool) ([]Container, error) {
	q := url.Values{}
	if all {
		q.Set("all", "1")
	} else {
		q.Set("all", "0")
	}
	var out []Container
	if err := c.get(ctx, "/containers/json", q, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// HostName implements Fetcher: GET /info, .Name.
func (c *Client) HostName(ctx context.Context) (string, error) {
	var info struct {
		Name string `json:"Name"`
	}
	if err := c.get(ctx, "/info", nil, &info); err != nil {
		return "", err
	}
	return info.Name, nil
}

// ---- topology and enrichment ----

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SanitizeName reduces s to [A-Za-z0-9._-].
func SanitizeName(s string) string { return strings.Trim(unsafeName.ReplaceAllString(s, "-"), "-") }

func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Provider turns Docker state into Wayline topology and enrichments.
type Provider struct {
	Fetcher        Fetcher
	HostOverride   string // DOCKER_HOST_NAME
	IncludeStopped bool
	TTL            time.Duration
	Now            func() time.Time
	Logger         *slog.Logger

	mu         sync.Mutex
	containers []Container
	host       string
	at         time.Time
	have       bool
}

func (p *Provider) log() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.Default()
}

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// resolveHost picks the host name: override, then /info, then os.Hostname.
func (p *Provider) resolveHost(ctx context.Context) string {
	if h := strings.TrimSpace(p.HostOverride); h != "" {
		return h
	}
	if h, err := p.Fetcher.HostName(ctx); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "docker"
}

// Host returns the resolved host name (cached after the first snapshot).
func (p *Provider) Host(ctx context.Context) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.host == "" {
		p.host = p.resolveHost(ctx)
	}
	return p.host
}

func (p *Provider) snapshot(ctx context.Context) ([]Container, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.have && p.now().Sub(p.at) < p.TTL {
		return p.containers, p.host, true
	}
	cs, err := p.Fetcher.Containers(ctx, p.IncludeStopped)
	if err != nil {
		p.log().Warn("docker API unavailable", "err", err)
		p.have = false
		return nil, "", false
	}
	if p.host == "" {
		p.host = p.resolveHost(ctx)
	}
	p.containers, p.at, p.have = cs, p.now(), true
	return cs, p.host, true
}

func entityID(host, name string) string { return "docker:" + host + ":" + name }

// HostEntityID is the id the correlator uses for a host named name; Wayline
// synthesizes a host node of that name when no entity holds it.
func HostEntityID(host string) string { return "host:" + host }

func publishedPorts(c Container) []string {
	var out []string
	for _, pt := range c.Ports {
		if pt.PublicPort > 0 {
			out = append(out, fmt.Sprintf("%d/%s", pt.PublicPort, protoOf(pt.Type)))
		}
	}
	sort.Strings(out)
	return out
}

func protoOf(t string) string {
	if t = strings.ToLower(t); t != "" {
		return t
	}
	return "tcp"
}

func containerLabels(host string, c Container) map[string]string {
	nets := make([]string, 0, len(c.NetworkSettings.Networks))
	for n := range c.NetworkSettings.Networks {
		nets = append(nets, n)
	}
	sort.Strings(nets)
	labels := map[string]string{
		"docker_host":     host,
		"container_id":    c.shortID(),
		"image":           c.Image,
		"state":           c.State,
		"networks":        strings.Join(nets, ","),
		"published_ports": strings.Join(publishedPorts(c), ","),
	}
	// Allowlist only: never copy arbitrary labels.
	for dst, src := range map[string]string{
		"compose_project": labelComposeProject,
		"compose_service": labelComposeService,
		"image_title":     labelImageTitle,
		"image_version":   labelImageVersion,
	} {
		if v := c.Labels[src]; v != "" {
			labels[dst] = v
		}
	}
	return labels
}

// Sync implements pluginsdk.Syncer. When Docker is unreachable it returns an
// empty topology.
func (p *Provider) Sync(ctx context.Context) (plugin.Topology, error) {
	cs, host, ok := p.snapshot(ctx)
	if !ok {
		return plugin.Topology{}, nil
	}
	return p.topology(cs, host), nil
}

func (p *Provider) topology(cs []Container, host string) plugin.Topology {
	now := p.now()
	seen := now.Add(5 * time.Minute)
	var t plugin.Topology
	edgeSeen := map[string]bool{}
	for _, c := range cs {
		name := c.name()
		if name == "" {
			continue
		}
		id := entityID(host, name)
		t.Entities = append(t.Entities, plugin.Entity{
			ID: id, Kind: "container", Name: name, Source: "docker",
			Labels: containerLabels(host, c), UpdatedAt: now,
		})
		if !c.hostNet() {
			nets := make([]string, 0, len(c.NetworkSettings.Networks))
			for n := range c.NetworkSettings.Networks {
				nets = append(nets, n)
			}
			sort.Strings(nets)
			done := map[string]bool{}
			for _, n := range nets {
				if n == "host" {
					continue
				}
				ep := c.NetworkSettings.Networks[n]
				for _, ip := range []string{ep.IPAddress, ep.GlobalIPv6Address} {
					if ip == "" || done[ip] {
						continue
					}
					if _, err := netip.ParseAddr(ip); err != nil {
						continue
					}
					done[ip] = true
					t.Bindings = append(t.Bindings, plugin.AddressBinding{
						EntityID: id, IP: ip, MAC: ep.MacAddress, Hostname: name, Source: "docker",
						Priority: 60, FirstSeen: now, LastSeen: seen,
					})
				}
			}
		}
		for _, pt := range c.Ports {
			if pt.PublicPort <= 0 {
				continue
			}
			proto := protoOf(pt.Type)
			eid := "docker_publish:" + HostEntityID(host) + "->" + id + ":" + strconv.Itoa(pt.PublicPort) + "/" + proto
			if edgeSeen[eid] {
				continue
			}
			edgeSeen[eid] = true
			t.Edges = append(t.Edges, plugin.RouteEdge{
				ID: eid, FromEntityID: HostEntityID(host), ToEntityID: id, Kind: "docker_publish",
				Protocol: proto, Port: pt.PublicPort, Source: "docker", Observed: false, UpdatedAt: now,
			})
		}
	}
	return t
}

// Enrich implements pluginsdk.Enricher. When Docker is unreachable it returns
// no enrichments rather than an error.
func (p *Provider) Enrich(ctx context.Context, entities []plugin.Entity) ([]pluginsdk.Enrichment, error) {
	cs, host, ok := p.snapshot(ctx)
	if !ok {
		return nil, nil
	}
	byKey := map[string]*Container{}
	for i := range cs {
		c := &cs[i]
		keys := []string{c.name(), c.shortID(), entityID(host, c.name())}
		if !c.hostNet() {
			for n, ep := range c.NetworkSettings.Networks {
				if n == "host" {
					continue
				}
				keys = append(keys, ep.IPAddress, ep.GlobalIPv6Address)
			}
		}
		for _, k := range keys {
			if k = norm(k); k != "" {
				if _, taken := byKey[k]; !taken {
					byKey[k] = c
				}
			}
		}
	}
	var out []pluginsdk.Enrichment
	for _, en := range entities {
		keys := []string{en.Name, en.ID}
		if _, rest, ok := strings.Cut(en.ID, ":"); ok {
			keys = append(keys, rest)
		}
		for _, k := range []string{"ip", "address", "ipv4_address", "ipv6_address", "container", "container_name", "container_id", "hostname"} {
			if v := en.Labels[k]; v != "" {
				keys = append(keys, v)
			}
		}
		var c *Container
		for _, k := range keys {
			if m, hit := byKey[norm(k)]; hit {
				c = m
				break
			}
		}
		if c == nil {
			continue
		}
		ann := map[string]string{
			"docker_host":  host,
			"docker_image": c.Image,
			"docker_state": c.State,
		}
		if v := c.Labels[labelComposeProject]; v != "" {
			ann["docker_compose_project"] = v
		}
		if v := c.Labels[labelComposeService]; v != "" {
			ann["docker_compose_service"] = v
		}
		out = append(out, pluginsdk.Enrichment{EntityID: en.ID, Annotations: ann})
	}
	return out, nil
}
