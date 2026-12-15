// Package common holds what the built-in connectors share: canonical entity
// IDs, a read-only JSON HTTP client with jittered retry, and small helpers.
package common

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Entity kinds used by the built-in connectors.
const (
	KindDomain   = "domain"
	KindAddress  = "address"
	KindUpstream = "upstream"
	KindTunnel   = "tunnel"
	KindDevice   = "device"
	KindHost     = "host"
	KindProxy    = "proxy"
)

// Route edge kinds used by the built-in connectors.
const (
	EdgeCloudflareDNS    = "cloudflare_dns"
	EdgeCloudflareTunnel = "cloudflare_tunnel"
	EdgeProxyRoute       = "proxy_route"
)

// NormalizeHost lowercases a host name and drops a trailing dot and port.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

// DomainID is the entity ID of a DNS name.
func DomainID(name string) string { return "domain:" + NormalizeHost(name) }

// AddressID is the entity ID of a bare IP address target.
func AddressID(ip string) string { return "ip:" + model.NormalizeIP(ip) }

// UpstreamID is the entity ID of a proxy or tunnel upstream (host:port or URL).
func UpstreamID(target string) string { return "upstream:" + UpstreamHostPort(target) }

// UpstreamHostPort reduces a URL or dial address to lowercased host:port (or
// host when no port is given).
func UpstreamHostPort(target string) string {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			t = u.Host
		}
	}
	return strings.ToLower(t)
}

// UpstreamHost returns the host part of an upstream target, without port.
func UpstreamHost(target string) string {
	hp := UpstreamHostPort(target)
	if h, _, err := net.SplitHostPort(hp); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hp, "[]")
}

// StripQuery removes a query string and fragment from a request URI.
func StripQuery(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if uri == "" {
		return "/"
	}
	return uri
}

// Setting returns a connector setting or def.
func Setting(c config.Connector, key, def string) string {
	if v, ok := c.Settings[key]; ok && v != "" {
		return v
	}
	return def
}

// DurationSetting parses a duration setting, falling back to def.
func DurationSetting(c config.Connector, key string, def time.Duration) (time.Duration, error) {
	v := Setting(c, key, "")
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return d, nil
}

// Sleeper waits for d or until ctx is done. Tests inject an instant one.
type Sleeper func(ctx context.Context, d time.Duration) error

// RealSleep is the production Sleeper.
func RealSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// StatusError is a non-success HTTP response. It never carries headers or
// request credentials.
type StatusError struct {
	Path   string
	Status int
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.Path, e.Status) }

// IsNotFound reports whether err is an HTTP 404.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}

// Client is a read-only JSON client. It only issues GET requests.
type Client struct {
	Base  string
	HTTP  *http.Client
	Auth  func(*http.Request) // sets credentials; never logged
	Sleep Sleeper
	// Jitter returns a value in [0,1); nil uses math/rand.
	Jitter     func() float64
	MaxRetries int
	BaseDelay  time.Duration
	MaxDelay   time.Duration
}

const maxResponse = 32 << 20

func (c *Client) defaults() {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if c.Sleep == nil {
		c.Sleep = RealSleep
	}
	if c.Jitter == nil {
		c.Jitter = rand.Float64
	}
	if c.MaxRetries == 0 {
		c.MaxRetries = 5
	}
	if c.BaseDelay == 0 {
		c.BaseDelay = 500 * time.Millisecond
	}
	if c.MaxDelay == 0 {
		c.MaxDelay = 30 * time.Second
	}
}

// Backoff returns the delay before retry attempt n (0-based): exponential
// with full-range jitter in [d/2, d), capped at MaxDelay, or the server's
// Retry-After when it asks for longer.
func (c *Client) Backoff(n int, retryAfter time.Duration) time.Duration {
	c.defaults()
	d := c.BaseDelay << min(n, 16)
	if d > c.MaxDelay || d <= 0 {
		d = c.MaxDelay
	}
	d = d/2 + time.Duration(c.Jitter()*float64(d/2))
	if retryAfter > d {
		d = min(retryAfter, c.MaxDelay)
	}
	return d
}

// GetJSON fetches Base+path and decodes the JSON body into out. HTTP 429 and
// 5xx responses and transport errors are retried with jittered backoff.
func (c *Client) GetJSON(ctx context.Context, path string, out any) error {
	c.defaults()
	logPath := path
	if i := strings.IndexByte(logPath, '?'); i >= 0 {
		logPath = logPath[:i]
	}
	var lastErr error
	for attempt := 0; ; attempt++ {
		retryAfter, err := c.once(ctx, path, logPath, out)
		if err == nil {
			return nil
		}
		lastErr = err
		var se *StatusError
		retryable := !errors.As(err, &se) || se.Status == http.StatusTooManyRequests || se.Status >= 500
		if !retryable || attempt >= c.MaxRetries || ctx.Err() != nil {
			return lastErr
		}
		if err := c.Sleep(ctx, c.Backoff(attempt, retryAfter)); err != nil {
			return err
		}
	}
}

func (c *Client) once(ctx context.Context, path, logPath string, out any) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Base, "/")+path, nil)
	if err != nil {
		return 0, fmt.Errorf("GET %s: bad request", logPath)
	}
	req.Header.Set("Accept", "application/json")
	if c.Auth != nil {
		c.Auth(req)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// url.Error can embed the URL; report only the path.
		return 0, fmt.Errorf("GET %s: transport error", logPath)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		var ra time.Duration
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			ra = time.Duration(s) * time.Second
		}
		return ra, &StatusError{Path: logPath, Status: resp.StatusCode}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(out); err != nil {
		return 0, fmt.Errorf("GET %s: invalid JSON response", logPath)
	}
	return 0, nil
}

// UpstreamPort returns the port of an upstream target, inferring 80/443 from
// an http/https scheme, or 0.
func UpstreamPort(target string) int {
	if _, p, err := net.SplitHostPort(UpstreamHostPort(target)); err == nil {
		n, _ := strconv.Atoi(p)
		return n
	}
	switch {
	case strings.HasPrefix(strings.ToLower(target), "https://"):
		return 443
	case strings.HasPrefix(strings.ToLower(target), "http://"):
		return 80
	}
	return 0
}

// SortTopology orders a topology batch deterministically.
func SortTopology(t *plugin.Topology) {
	slices.SortFunc(t.Entities, func(a, b plugin.Entity) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(t.Edges, func(a, b plugin.RouteEdge) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(t.Bindings, func(a, b plugin.AddressBinding) int {
		return strings.Compare(a.EntityID+"|"+a.IP+"|"+a.Source, b.EntityID+"|"+b.IP+"|"+b.Source)
	})
}
