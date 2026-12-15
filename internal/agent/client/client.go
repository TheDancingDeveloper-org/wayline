// Package client pushes the agent's data to wayline-server over HTTPS with a
// per-agent bearer token. Every ingest batch goes through a bounded spool
// first and leaves it only after the server accepts it, so an outage costs
// at most the oldest batches (when the spool overflows) and a recovery
// replays each spooled batch once, in order.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// API paths.
const (
	PathHeartbeat = "/api/v1/agents/heartbeat"
	PathEntities  = "/api/v1/ingest/entities"
	PathFlows     = "/api/v1/ingest/flows"
	PathHTTP      = "/api/v1/ingest/http"
	PathMetrics   = "/api/v1/ingest/metrics"
)

// MaxItems is the server's per-request batch limit.
const MaxItems = 10000

// Token is an agent bearer token. Its String and log forms are redacted.
type Token struct{ v string }

// String implements fmt.Stringer without revealing the token.
func (Token) String() string { return "[redacted]" }

// LogValue implements slog.LogValuer without revealing the token.
func (Token) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// IsSet reports whether a token is present.
func (t Token) IsSet() bool { return t.v != "" }

// ErrBadToken means the token is missing or not an agent token.
var ErrBadToken = errors.New("agent token must start with " + plugin.AgentTokenPrefix)

// ParseToken validates an agent token.
func ParseToken(s string) (Token, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, plugin.AgentTokenPrefix) || len(s) == len(plugin.AgentTokenPrefix) {
		return Token{}, ErrBadToken
	}
	return Token{v: s}, nil
}

// LoadToken reads the token from file when set, else from the env variable.
// Errors never include the token.
func LoadToken(file, env string) (Token, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return Token{}, fmt.Errorf("read token file: %w", err)
		}
		return ParseToken(string(b))
	}
	if env != "" {
		return ParseToken(os.Getenv(env))
	}
	return Token{}, ErrBadToken
}

// Options configures a Client.
type Options struct {
	BaseURL string // e.g. https://wayline.example.com
	Token   Token
	Spool   Spool        // a MemSpool by default
	HTTP    *http.Client // a 15s-timeout client by default
	Logger  *slog.Logger
}

// Client delivers batches. It implements the plugin sinks.
type Client struct {
	base  string
	tok   Token
	spool Spool
	hc    *http.Client
	log   *slog.Logger

	flushMu sync.Mutex // one flush at a time

	statsMu sync.Mutex
	evicted int64
	sent    int64
	dropped int64
}

// New builds a Client.
func New(o Options) (*Client, error) {
	if !o.Token.IsSet() {
		return nil, ErrBadToken
	}
	if o.BaseURL == "" {
		return nil, errors.New("client: server URL is required")
	}
	c := &Client{base: strings.TrimRight(o.BaseURL, "/"), tok: o.Token, spool: o.Spool, hc: o.HTTP, log: o.Logger}
	if c.spool == nil {
		c.spool = NewMemSpool(Limits{})
	}
	if c.hc == nil {
		c.hc = &http.Client{Timeout: 15 * time.Second}
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	return c, nil
}

// Stats are delivery counters.
type Stats struct {
	Sent, Evicted, Rejected int64
	Spooled                 int
	SpooledBytes            int64
}

// Stats reports delivery counters.
func (c *Client) Stats() Stats {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return Stats{Sent: c.sent, Evicted: c.evicted, Rejected: c.dropped, Spooled: c.spool.Len(), SpooledBytes: c.spool.Bytes()}
}

// statusError is a non-2xx answer.
type statusError struct{ code int }

func (e *statusError) Error() string { return "server answered " + strconv.Itoa(e.code) }

// retryable reports whether a failed delivery should stay spooled.
func retryable(err error) bool {
	var se *statusError
	if !errors.As(err, &se) {
		return true // transport error: the server is unreachable
	}
	switch {
	case se.code >= 500, se.code == http.StatusTooManyRequests, se.code == http.StatusRequestTimeout,
		se.code == http.StatusUnauthorized, se.code == http.StatusForbidden:
		// Auth failures keep data: an operator may fix the token.
		return true
	}
	return false // 400, 413 and the like: this batch will never be accepted
}

func (c *Client) post(ctx context.Context, path string, body []byte, idem string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.tok.v)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wayline-agent")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// url.Error carries only the URL, never headers.
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &statusError{code: resp.StatusCode}
	}
	return out, nil
}

// Enqueue spools a body for path and then tries to deliver the backlog. A
// delivery failure is not an error: the batch stays spooled.
func (c *Client) Enqueue(ctx context.Context, path string, body []byte) error {
	n, err := c.spool.Push(path, body)
	if n > 0 {
		c.statsMu.Lock()
		c.evicted += int64(n)
		c.statsMu.Unlock()
		c.log.Warn("spool full: evicted oldest batches", "evicted", n)
	}
	if err != nil {
		return err
	}
	_ = c.Flush(ctx)
	return nil
}

// Flush delivers spooled batches oldest first and stops at the first
// retryable failure, which it returns. Concurrent calls are serialised, so a
// batch is never in flight twice.
func (c *Client) Flush(ctx context.Context) error {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	for ctx.Err() == nil {
		b, ok := c.spool.Peek()
		if !ok {
			return nil
		}
		_, err := c.post(ctx, b.Path, b.Body, "wl-"+strconv.FormatUint(b.Seq, 10))
		if err != nil && retryable(err) {
			return err
		}
		if err != nil {
			c.log.Warn("server rejected batch; dropping it", "path", b.Path, "err", err)
			c.statsMu.Lock()
			c.dropped++
			c.statsMu.Unlock()
		} else {
			c.statsMu.Lock()
			c.sent++
			c.statsMu.Unlock()
		}
		if err := c.spool.Remove(b.Seq); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func chunked[T any](ctx context.Context, c *Client, path, field string, items []T) error {
	for len(items) > 0 {
		n := min(len(items), MaxItems)
		body, err := json.Marshal(map[string][]T{field: items[:n]})
		if err != nil {
			return err
		}
		if err := c.Enqueue(ctx, path, body); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

// PutFlows implements plugin.FlowSink.
func (c *Client) PutFlows(ctx context.Context, flows []plugin.FlowEvent) error {
	return chunked(ctx, c, PathFlows, "flows", flows)
}

// PutHTTP implements plugin.HttpSink.
func (c *Client) PutHTTP(ctx context.Context, events []plugin.HttpEvent) error {
	return chunked(ctx, c, PathHTTP, "events", events)
}

// PutMetrics implements plugin.MetricSink.
func (c *Client) PutMetrics(ctx context.Context, snaps []plugin.HostMetricSnapshot) error {
	return chunked(ctx, c, PathMetrics, "snapshots", snaps)
}

// PutTopology implements plugin.TopologySink.
func (c *Client) PutTopology(ctx context.Context, t plugin.Topology) error {
	body, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return c.Enqueue(ctx, PathEntities, body)
}

// Heartbeat is the agent's liveness report.
type Heartbeat struct {
	Hostname        string `json:"hostname"`
	Version         string `json:"version"`
	NetdataDetected bool   `json:"netdata_detected"`
	NetdataURL      string `json:"netdata_url"`
}

// SendHeartbeat posts a heartbeat directly; heartbeats are never spooled,
// since a stale one carries no information. A success also flushes the spool.
func (c *Client) SendHeartbeat(ctx context.Context, h Heartbeat) (plugin.AgentRecord, error) {
	body, err := json.Marshal(h)
	if err != nil {
		return plugin.AgentRecord{}, err
	}
	out, err := c.post(ctx, PathHeartbeat, body, "")
	if err != nil {
		return plugin.AgentRecord{}, fmt.Errorf("heartbeat: %w", err)
	}
	var resp struct {
		Agent plugin.AgentRecord `json:"agent"`
	}
	_ = json.Unmarshal(out, &resp)
	_ = c.Flush(ctx)
	return resp.Agent, nil
}
