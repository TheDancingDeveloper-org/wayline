// Package opnsense is the opt-in OPNsense topology connector. It reads the
// ARP table, DHCP leases (dnsmasq or Kea) and Unbound host overrides through
// the REST API and emits LAN devices with temporal address bindings. It never
// changes the firewall.
//
// Flow export from OPNsense is received by the generic netflow connector; set
// netflow_listen on this connector and the server starts one with the
// observer "opnsense".
package opnsense

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Binding priorities: a DHCP lease names a device more reliably than an ARP
// entry; an Unbound override is a declared name, lowest.
const (
	PriorityDHCP    = 60
	PriorityARP     = 50
	PriorityUnbound = 40
)

const (
	pathARP           = "/api/diagnostics/interface/getArp"
	pathDnsmasqLeases = "/api/dnsmasq/leases/search"
	pathKeaLeases     = "/api/kea/leases4/search"
	pathUnbound       = "/api/unbound/settings/searchHostOverride"
)

// Connector syncs OPNsense LAN topology.
type Connector struct {
	id       string
	client   *common.Client
	dhcp     string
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

// New builds a connector. Settings: url (required), dhcp (dnsmasq, kea or
// none; default dnsmasq), binding_validity (how long an observation holds
// without being seen again; default 10m), insecure_skip_verify (true or
// false; default false) and ca_file (a PEM CA bundle to trust). Secrets: api_key, api_secret.
func New(id string, cfg config.Connector, opts ...Option) (*Connector, error) {
	base := common.Setting(cfg, "url", "")
	if base == "" {
		return nil, errors.New("opnsense: url is required")
	}
	key, sec := cfg.Secrets["api_key"], cfg.Secrets["api_secret"]
	if !key.IsSet() || !sec.IsSet() {
		return nil, errors.New("opnsense: api_key and api_secret are required")
	}
	validity, err := common.DurationSetting(cfg, "binding_validity", 10*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("opnsense: %w", err)
	}
	dhcp := common.Setting(cfg, "dhcp", "dnsmasq")
	switch dhcp {
	case "dnsmasq", "kea", "none":
	default:
		return nil, errors.New("opnsense: dhcp must be dnsmasq, kea or none")
	}
	c := &Connector{id: id, dhcp: dhcp, validity: validity, now: time.Now,
		client: &common.Client{Base: base, Auth: func(r *http.Request) { r.SetBasicAuth(key.Reveal(), sec.Reveal()) }}}
	tlsCfg, err := tlsConfig(cfg)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		// Clone the default transport so the global one is never changed.
		tr, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, errors.New("opnsense: default transport is not an *http.Transport")
		}
		tr = tr.Clone()
		tr.TLSClientConfig = tlsCfg
		c.client.HTTP = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// tlsConfig builds the TLS settings from insecure_skip_verify and ca_file. It
// returns nil when neither is set.
func tlsConfig(cfg config.Connector) (*tls.Config, error) {
	var insecure bool
	switch v := strings.ToLower(common.Setting(cfg, "insecure_skip_verify", "")); v {
	case "", "false":
	case "true":
		insecure = true
	default:
		return nil, errors.New("opnsense: insecure_skip_verify must be true or false")
	}
	caFile := common.Setting(cfg, "ca_file", "")
	if !insecure && caFile == "" {
		return nil, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure} //nolint:gosec // operator opt-in for a self-signed appliance
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, errors.New("opnsense: cannot read ca_file")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("opnsense: ca_file holds no valid PEM certificate")
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

// ID implements plugin.TopologyProvider.
func (c *Connector) ID() string { return c.id }

// Sync implements plugin.TopologyProvider.
func (c *Connector) Sync(ctx context.Context, sink plugin.TopologySink) error {
	t, err := c.Fetch(ctx)
	if err != nil {
		return err
	}
	return sink.PutTopology(ctx, t)
}

type arpEntry struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Intf     string `json:"intf"`
	Hostname string `json:"hostname"`
	Vendor   string `json:"manufacturer"`
	Expired  bool   `json:"expired"`
}

type lease struct {
	Address  string          `json:"address"`
	HWAddr   string          `json:"hwaddr"`
	Hostname string          `json:"hostname"`
	Expire   json.RawMessage `json:"expire"`
	If       string          `json:"if"`
}

type override struct {
	Enabled  string `json:"enabled"`
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
	RR       string `json:"rr"`
	Server   string `json:"server"`
}

type rows[T any] struct {
	Rows []T `json:"rows"`
}

// DeviceID is the entity ID of a LAN device keyed by MAC.
func DeviceID(mac string) string { return "device:" + normMAC(mac) }

func normMAC(m string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(m), "-", ":"))
}

type builder struct {
	now      time.Time
	until    time.Time
	entities map[string]plugin.Entity
	bindings []plugin.AddressBinding
}

func (b *builder) device(mac, host, vendor string) string {
	id := DeviceID(mac)
	e, ok := b.entities[id]
	if !ok {
		e = plugin.Entity{ID: id, Kind: common.KindDevice, Name: normMAC(mac), Source: "opnsense",
			Labels: map[string]string{"mac": normMAC(mac)}, UpdatedAt: b.now}
	}
	if host != "" && host != "?" {
		e.Name = host
		e.Labels["hostname"] = host
	}
	if vendor != "" {
		e.Labels["vendor"] = vendor
	}
	b.entities[id] = e
	return id
}

// Fetch reads the current LAN topology.
func (c *Connector) Fetch(ctx context.Context) (plugin.Topology, error) {
	now := c.now().UTC()
	b := &builder{now: now, until: now.Add(c.validity), entities: map[string]plugin.Entity{}}

	var raw json.RawMessage
	if err := c.client.GetJSON(ctx, pathARP, &raw); err != nil {
		return plugin.Topology{}, fmt.Errorf("opnsense: arp table: %w", err)
	}
	// Older releases return a bare array; newer ones wrap it in rows.
	var arp []arpEntry
	if err := json.Unmarshal(raw, &arp); err != nil {
		var wrapped rows[arpEntry]
		if err := json.Unmarshal(raw, &wrapped); err != nil {
			return plugin.Topology{}, errors.New("opnsense: arp table: unexpected shape")
		}
		arp = wrapped.Rows
	}
	for _, a := range arp {
		if a.Expired || a.MAC == "" || !validIP(a.IP) {
			continue
		}
		id := b.device(a.MAC, a.Hostname, a.Vendor)
		b.bindings = append(b.bindings, plugin.AddressBinding{EntityID: id, IP: a.IP, MAC: normMAC(a.MAC),
			Hostname: clean(a.Hostname), Iface: a.Intf, Source: "opnsense_arp", Priority: PriorityARP, FirstSeen: now, LastSeen: b.until})
	}

	if c.dhcp != "none" {
		path := pathDnsmasqLeases
		if c.dhcp == "kea" {
			path = pathKeaLeases
		}
		var ls rows[lease]
		switch err := c.client.GetJSON(ctx, path, &ls); {
		case common.IsNotFound(err):
			// The DHCP service plugin is not installed.
		case err != nil:
			return plugin.Topology{}, fmt.Errorf("opnsense: dhcp leases: %w", err)
		}
		for _, l := range ls.Rows {
			if l.HWAddr == "" || !validIP(l.Address) {
				continue
			}
			id := b.device(l.HWAddr, l.Hostname, "")
			until := b.until
			if exp := parseExpire(l.Expire); exp.After(until) {
				until = exp
			}
			b.bindings = append(b.bindings, plugin.AddressBinding{EntityID: id, IP: l.Address, MAC: normMAC(l.HWAddr),
				Hostname: clean(l.Hostname), Iface: l.If, Source: "opnsense_dhcp", Priority: PriorityDHCP, FirstSeen: now, LastSeen: until})
		}
	}

	var ov rows[override]
	switch err := c.client.GetJSON(ctx, pathUnbound, &ov); {
	case common.IsNotFound(err):
	case err != nil:
		return plugin.Topology{}, fmt.Errorf("opnsense: unbound overrides: %w", err)
	}
	for _, o := range ov.Rows {
		if o.Enabled == "0" || !validIP(o.Server) || (o.RR != "" && o.RR != "A" && o.RR != "AAAA") {
			continue
		}
		fqdn := common.NormalizeHost(strings.Trim(o.Hostname+"."+o.Domain, "."))
		if fqdn == "" {
			continue
		}
		id := "host:" + fqdn
		if _, ok := b.entities[id]; !ok {
			b.entities[id] = plugin.Entity{ID: id, Kind: common.KindHost, Name: fqdn, Source: "opnsense",
				Labels: map[string]string{"unbound_override": "true"}, UpdatedAt: now}
		}
		b.bindings = append(b.bindings, plugin.AddressBinding{EntityID: id, IP: o.Server, Hostname: fqdn,
			Source: "opnsense_unbound", Priority: PriorityUnbound, FirstSeen: now, LastSeen: b.until})
	}

	t := plugin.Topology{Bindings: b.bindings}
	for _, e := range b.entities {
		t.Entities = append(t.Entities, e)
	}
	common.SortTopology(&t)
	return t, nil
}

func validIP(s string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil
}

func clean(h string) string {
	if h == "?" || h == "*" {
		return ""
	}
	return h
}

// parseExpire reads a lease expiry given as epoch seconds (number or string)
// or an RFC 3339 / "2006/01/02 15:04:05" timestamp.
func parseExpire(raw json.RawMessage) time.Time {
	s := strings.Trim(string(raw), `"`)
	if s == "" || s == "null" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0).UTC()
	}
	for _, layout := range []string{time.RFC3339, "2006/01/02 15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
