// Package main implements a Wayline pull-webhook enricher that badges
// entities enrolled in an Egressy VPN gateway with their compliance state.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const maxStatusBytes = 8 << 20

// Client is one enrolled container in the /api/v2/status snapshot.
type Client struct {
	ContainerID string `json:"container_id"`
	Name        string `json:"name"`
	IPv4        string `json:"ipv4_address"`
	IPv6        string `json:"ipv6_address"`
	Compliant   bool   `json:"compliant"`
	UsageID     string `json:"usage_id"`
	Running     bool   `json:"running"`
	// ComplianceMessage is Egressy's human-readable reason for the state.
	ComplianceMessage string `json:"compliance_message"`
}

// ClientList decodes the snapshot's clients, which Egressy v2 serves as an
// object keyed by container_id. A JSON array and null are also accepted.
type ClientList []Client

// UnmarshalJSON implements json.Unmarshaler.
func (l *ClientList) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	switch {
	case len(b) == 0 || string(b) == "null":
		*l = nil
		return nil
	case b[0] == '[':
		var arr []Client
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	case b[0] == '{':
		var m map[string]Client
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]Client, 0, len(keys))
		for _, k := range keys {
			c := m[k]
			if c.ContainerID == "" {
				c.ContainerID = k
			}
			out = append(out, c)
		}
		*l = out
		return nil
	}
	return errors.New("clients must be an object, array or null")
}

// Status is the part of the Egressy v2 snapshot this plugin reads.
type Status struct {
	Protection   string     `json:"protection"`
	Availability string     `json:"availability"`
	Clients      ClientList `json:"clients"`
}

// Fetcher gets the current Egressy status.
type Fetcher interface {
	Fetch(ctx context.Context) (Status, error)
}

// HTTPFetcher reads GET <BaseURL>/api/v2/status. Errors never include the URL
// or token.
type HTTPFetcher struct {
	BaseURL string
	Token   pluginsdk.Token
	HTTP    *http.Client
}

// Fetch implements Fetcher.
func (f HTTPFetcher) Fetch(ctx context.Context) (Status, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(f.BaseURL, "/")+"/api/v2/status", nil)
	if err != nil {
		return Status{}, errors.New("bad Egressy URL")
	}
	req.Header.Set("Accept", "application/json")
	if f.Token.IsSet() {
		f.Token.Authorize(req)
	}
	hc := f.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Status{}, errors.New("egressy request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Status{}, fmt.Errorf("egressy status: HTTP %d", resp.StatusCode)
	}
	var st Status
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxStatusBytes)).Decode(&st); err != nil {
		return Status{}, errors.New("invalid Egressy status JSON")
	}
	return st, nil
}

func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Enricher badges entities that match an enrolled client.
type Enricher struct {
	Fetcher   Fetcher
	PublicURL string // optional deep link
	TTL       time.Duration
	Now       func() time.Time
	Logger    *slog.Logger

	mu     sync.Mutex
	status Status
	at     time.Time
	have   bool
}

func (e *Enricher) log() *slog.Logger {
	if e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

// snapshot returns a fresh status, or false when Egressy is unreachable.
func (e *Enricher) snapshot(ctx context.Context) (Status, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	if e.have && now().Sub(e.at) < e.TTL {
		return e.status, true
	}
	st, err := e.Fetcher.Fetch(ctx)
	if err != nil {
		e.log().Warn("egressy status unavailable", "err", err)
		e.have = false
		return Status{}, false
	}
	e.status, e.at, e.have = st, now(), true
	return st, true
}

func entityKeys(en plugin.Entity) []string {
	keys := []string{en.Name, en.ID}
	if _, rest, ok := strings.Cut(en.ID, ":"); ok {
		keys = append(keys, rest)
	}
	for _, k := range []string{"ip", "address", "ipv4_address", "ipv6_address", "container", "container_name", "hostname"} {
		if v := en.Labels[k]; v != "" {
			keys = append(keys, v)
		}
	}
	return keys
}

func clientKeys(c Client) []string {
	keys := []string{c.Name, c.UsageID, c.IPv4, c.IPv6}
	if len(c.ContainerID) >= 12 {
		keys = append(keys, c.ContainerID, c.ContainerID[:12])
	}
	return keys
}

// Sync implements pluginsdk.Syncer: one entity per enrolled client, with
// address bindings. When Egressy is unreachable it returns an empty topology.
func (e *Enricher) Sync(ctx context.Context) (plugin.Topology, error) {
	st, ok := e.snapshot(ctx)
	if !ok {
		return plugin.Topology{}, nil
	}
	nowFn := time.Now
	if e.Now != nil {
		nowFn = e.Now
	}
	now := nowFn()
	link := safePublicURL(e.PublicURL)
	tunnel := st.Availability
	if tunnel == "" {
		tunnel = "unknown"
	}
	var t plugin.Topology
	for _, c := range st.Clients {
		id := c.ContainerID
		if id == "" {
			id = c.UsageID
		}
		if id == "" {
			continue
		}
		name := c.Name
		if name == "" {
			name = c.UsageID
		}
		if name == "" {
			name = id
		}
		compliance := "non_compliant"
		if c.Compliant {
			compliance = "compliant"
		}
		labels := map[string]string{
			"container_id":      c.ContainerID,
			"running":           fmt.Sprint(c.Running),
			"vpn_gateway":       "egressy",
			"vpn_compliance":    compliance,
			"vpn_tunnel_status": tunnel,
			"vpn_running":       fmt.Sprint(c.Running),
		}
		if msg := strings.TrimSpace(c.ComplianceMessage); msg != "" {
			labels["vpn_compliance_reason"] = msg
		}
		if c.UsageID != "" {
			labels["usage_id"] = c.UsageID
		}
		if c.IPv4 != "" {
			labels["ipv4_address"] = c.IPv4
		}
		if c.IPv6 != "" {
			labels["ipv6_address"] = c.IPv6
		}
		if link != "" {
			labels["link.egressy"] = link
		}
		entityID := "egressy:" + id
		t.Entities = append(t.Entities, plugin.Entity{
			ID: entityID, Kind: "container", Name: name, Source: "egressy", Labels: labels, UpdatedAt: now,
		})
		for _, raw := range []string{c.IPv4, c.IPv6} {
			if _, err := netip.ParseAddr(raw); err != nil {
				continue
			}
			t.Bindings = append(t.Bindings, plugin.AddressBinding{
				EntityID: entityID, IP: raw, Hostname: c.Name, Source: "egressy",
				Priority: 55, FirstSeen: now, LastSeen: now.Add(5 * time.Minute),
			})
		}
	}
	return t, nil
}

// Enrich implements pluginsdk.Enricher. When Egressy cannot be reached it
// returns no enrichments rather than an error, so Wayline keeps working.
func (e *Enricher) Enrich(ctx context.Context, entities []plugin.Entity) ([]pluginsdk.Enrichment, error) {
	st, ok := e.snapshot(ctx)
	if !ok {
		return nil, nil
	}
	byKey := map[string]*Client{}
	for i := range st.Clients {
		for _, k := range clientKeys(st.Clients[i]) {
			if k = norm(k); k != "" {
				if _, taken := byKey[k]; !taken {
					byKey[k] = &st.Clients[i]
				}
			}
		}
	}
	link := safePublicURL(e.PublicURL)
	var out []pluginsdk.Enrichment
	for _, en := range entities {
		var c *Client
		for _, k := range entityKeys(en) {
			if m, hit := byKey[norm(k)]; hit {
				c = m
				break
			}
		}
		if c == nil {
			continue
		}
		compliance := "non_compliant"
		if c.Compliant {
			compliance = "compliant"
		}
		tunnel := st.Availability
		if tunnel == "" {
			tunnel = "unknown"
		}
		enr := pluginsdk.Enrichment{
			EntityID: en.ID,
			Annotations: map[string]string{
				"vpn_gateway":       "egressy",
				"vpn_compliance":    compliance,
				"vpn_tunnel_status": tunnel,
				"vpn_running":       fmt.Sprint(c.Running),
			},
		}
		if msg := strings.TrimSpace(c.ComplianceMessage); msg != "" {
			enr.Annotations["vpn_compliance_reason"] = msg
		}
		if link != "" {
			enr.Links = []pluginsdk.Link{{Label: "egressy", URL: link}}
		}
		out = append(out, enr)
	}
	return out, nil
}

// safePublicURL returns raw when it is an absolute http(s) URL without
// credentials, else "".
func safePublicURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.String()
}
