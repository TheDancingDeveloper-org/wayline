// Package pluginsdk is the Go SDK for external Wayline plugins.
//
// A push plugin uses Client to register itself and send topology, route
// edges, flows, HTTP events and host metrics to a Wayline server with a
// scoped plugin token (wl_plug_...). A pull-webhook plugin serves
// EnricherHandler, which Wayline calls on GET /sync and POST /enrich.
//
// See docs/PLUGINS.md for the wire contract.
package pluginsdk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// APIVersion is the plugin protocol version this SDK speaks.
const APIVersion = "v1"

// Token is a bearer token. It never prints, logs or marshals its value.
type Token struct{ v string }

// NewToken wraps a token value.
func NewToken(v string) Token { return Token{v: strings.TrimSpace(v)} }

// IsSet reports whether the token has a value.
func (t Token) IsSet() bool { return t.v != "" }

// IsPluginToken reports whether the token carries the plugin scope prefix.
func (t Token) IsPluginToken() bool { return strings.HasPrefix(t.v, plugin.PluginTokenPrefix) }

// Reveal returns the token value. Call it only where the value is sent.
func (t Token) Reveal() string { return t.v }

func (t Token) redacted() string {
	if t.v == "" {
		return ""
	}
	return "[redacted]"
}

func (t Token) String() string               { return t.redacted() }
func (t Token) GoString() string             { return t.redacted() }
func (t Token) LogValue() slog.Value         { return slog.StringValue(t.redacted()) }
func (t Token) MarshalJSON() ([]byte, error) { return json.Marshal(t.redacted()) }
func (t Token) MarshalText() ([]byte, error) { return []byte(t.redacted()), nil }

// Format keeps %v, %s, %q and %#v from printing the value.
func (t Token) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, t.redacted()) }

// Authorize sets the token as the request's bearer credential.
func (t Token) Authorize(r *http.Request) { r.Header.Set("Authorization", "Bearer "+t.v) }

// MatchesRequest reports, in constant time, whether r carries this token as
// its bearer credential.
func (t Token) MatchesRequest(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || t.v == "" {
		return false
	}
	a := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	b := sha256.Sum256([]byte(t.v))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// Manifest describes a plugin when it registers.
type Manifest struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind,omitempty"`
	Version      string   `json:"version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// Registration is the server's answer to Register.
type Registration struct {
	Plugin   plugin.PluginRecord `json:"plugin"`
	Manifest Manifest            `json:"manifest"`
}

// APIError is a non-success response. It never carries the token.
type APIError struct {
	Method  string
	Path    string
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Message)
	}
	return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
}

// Client pushes data to a Wayline server.
type Client struct {
	BaseURL string
	Token   Token
	HTTP    *http.Client // nil uses a client with a 30s timeout
}

// NewClient returns a Client. The token must be a plugin token (wl_plug_...).
func NewClient(baseURL string, tok Token) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("pluginsdk: base URL must be an absolute http(s) URL")
	}
	if !tok.IsPluginToken() {
		return nil, fmt.Errorf("pluginsdk: token must start with %s", plugin.PluginTokenPrefix)
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: tok}, nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Register records the plugin's manifest with the server.
func (c *Client) Register(ctx context.Context, m Manifest) (Registration, error) {
	var out Registration
	err := c.post(ctx, "/api/"+APIVersion+"/plugins/register", m, http.StatusOK, &out)
	return out, err
}

// PushTopology sends zones, entities, bindings and edges. It returns the
// number of records the server accepted.
func (c *Client) PushTopology(ctx context.Context, t plugin.Topology) (int, error) {
	return c.ingest(ctx, "entities", t)
}

// PushRoutes sends route edges.
func (c *Client) PushRoutes(ctx context.Context, edges []plugin.RouteEdge) (int, error) {
	return c.ingest(ctx, "routes", map[string]any{"edges": edges})
}

// PushFlows sends flow events.
func (c *Client) PushFlows(ctx context.Context, flows []plugin.FlowEvent) (int, error) {
	return c.ingest(ctx, "flows", map[string]any{"flows": flows})
}

// PushHTTP sends HTTP events. Strip query strings and credentials first.
func (c *Client) PushHTTP(ctx context.Context, events []plugin.HttpEvent) (int, error) {
	return c.ingest(ctx, "http", map[string]any{"events": events})
}

// PushMetrics sends host metric snapshots.
func (c *Client) PushMetrics(ctx context.Context, snaps []plugin.HostMetricSnapshot) (int, error) {
	return c.ingest(ctx, "metrics", map[string]any{"snapshots": snaps})
}

func (c *Client) ingest(ctx context.Context, kind string, body any) (int, error) {
	var out struct {
		Accepted int `json:"accepted"`
	}
	err := c.post(ctx, "/api/"+APIVersion+"/ingest/"+kind, body, http.StatusAccepted, &out)
	return out.Accepted, err
}

const maxResponse = 4 << 20

func (c *Client) post(ctx context.Context, path string, body any, want int, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("POST %s: encode body: %w", path, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(buf))
	if err != nil {
		return fmt.Errorf("POST %s: bad request", path)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	c.Token.Authorize(req)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		// A url.Error embeds the URL; report only the path.
		return fmt.Errorf("POST %s: transport error", path)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		return &APIError{Method: http.MethodPost, Path: path, Status: resp.StatusCode, Message: e.Error}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(out); err != nil {
		return fmt.Errorf("POST %s: invalid JSON response", path)
	}
	return nil
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	base := path
	if i := strings.IndexByte(base, '?'); i >= 0 {
		base = base[:i]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return fmt.Errorf("GET %s: bad request", base)
	}
	req.Header.Set("Accept", "application/json")
	c.Token.Authorize(req)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: transport error", base)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		return &APIError{Method: http.MethodGet, Path: base, Status: resp.StatusCode, Message: e.Error}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out); err != nil {
		return fmt.Errorf("GET %s: invalid JSON response", base)
	}
	return nil
}
