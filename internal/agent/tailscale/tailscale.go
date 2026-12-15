// Package tailscale reads the local tailscaled status over its Unix socket,
// read-only, to report tailnet peers and whether each path is direct or
// relayed through DERP. An absent socket is not an error for the agent.
package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultSocket is tailscaled's local API socket on Linux.
const DefaultSocket = "/var/run/tailscale/tailscaled.sock"

// ErrAbsent means no tailscaled socket exists; Tailscale is not installed or
// not running. Callers treat it as "no data", not a failure.
var ErrAbsent = errors.New("tailscale: local socket absent")

// Node is self or a peer.
type Node struct {
	ID          string   `json:"id"`
	HostName    string   `json:"hostname"`
	DNSName     string   `json:"dns_name,omitempty"`
	OS          string   `json:"os,omitempty"`
	TailscaleIP []string `json:"tailscale_ips"`
	Tags        []string `json:"tags,omitempty"`
	Online      bool     `json:"online"`
	Direct      bool     `json:"direct"`
	CurAddr     string   `json:"cur_addr,omitempty"`
	Relay       string   `json:"relay,omitempty"` // DERP region when relayed
	RxBytes     int64    `json:"rx_bytes"`
	TxBytes     int64    `json:"tx_bytes"`
}

// Status is the probed tailnet view.
type Status struct {
	BackendState string `json:"backend_state"`
	Self         Node   `json:"self"`
	Peers        []Node `json:"peers"`
}

// Client is a read-only local API client.
type Client struct {
	socket string
	hc     *http.Client
}

// New builds a Client for socket (DefaultSocket when empty).
func New(socket string) *Client {
	if socket == "" {
		socket = DefaultSocket
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}
	return &Client{socket: socket, hc: &http.Client{Transport: tr, Timeout: 5 * time.Second}}
}

type rawPeer struct {
	ID           string   `json:"ID"`
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	OS           string   `json:"OS"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	Tags         []string `json:"Tags"`
	Online       bool     `json:"Online"`
	CurAddr      string   `json:"CurAddr"`
	Relay        string   `json:"Relay"`
	RxBytes      int64    `json:"RxBytes"`
	TxBytes      int64    `json:"TxBytes"`
}

func (p rawPeer) node() Node {
	return Node{ID: p.ID, HostName: p.HostName, DNSName: p.DNSName, OS: p.OS, TailscaleIP: p.TailscaleIPs,
		Tags: p.Tags, Online: p.Online, Direct: p.CurAddr != "", CurAddr: p.CurAddr, Relay: p.Relay,
		RxBytes: p.RxBytes, TxBytes: p.TxBytes}
}

// Status fetches /localapi/v0/status. It returns ErrAbsent when the socket
// does not exist.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	if _, err := os.Stat(c.socket); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrAbsent
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tailscale: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tailscale: status %d", resp.StatusCode)
	}
	var raw struct {
		BackendState string             `json:"BackendState"`
		Self         *rawPeer           `json:"Self"`
		Peer         map[string]rawPeer `json:"Peer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("tailscale: bad status: %w", err)
	}
	st := &Status{BackendState: raw.BackendState}
	if raw.Self != nil {
		st.Self = raw.Self.node()
		st.Self.Direct = true
	}
	for _, p := range raw.Peer {
		st.Peers = append(st.Peers, p.node())
	}
	sort.Slice(st.Peers, func(i, j int) bool { return st.Peers[i].HostName < st.Peers[j].HostName })
	return st, nil
}

// Topology maps the status to entities and address bindings: one host
// entity per node, bound to its tailnet addresses, labelled with its online
// state, its path (direct or DERP relay) and its tags.
func (st *Status) Topology(now time.Time) plugin.Topology {
	var t plugin.Topology
	add := func(n Node, self bool) {
		if n.ID == "" {
			return
		}
		id := "tailscale:" + n.ID
		labels := map[string]string{"online": strconv.FormatBool(n.Online), "path": "direct"}
		if !n.Direct {
			labels["path"] = "derp"
		}
		if n.Relay != "" {
			labels["derp_region"] = n.Relay
		}
		if len(n.Tags) > 0 {
			labels["tags"] = strings.Join(n.Tags, ",")
		}
		if self {
			labels["self"] = "true"
		}
		t.Entities = append(t.Entities, plugin.Entity{ID: id, Kind: "host", Name: n.HostName, Labels: labels,
			Source: "agent-tailscale", UpdatedAt: now})
		for _, ip := range n.TailscaleIP {
			t.Bindings = append(t.Bindings, plugin.AddressBinding{EntityID: id, IP: ip, Hostname: n.HostName,
				Iface: "tailscale", Source: "agent-tailscale", Priority: 50, FirstSeen: now, LastSeen: now})
		}
	}
	add(st.Self, true)
	for _, p := range st.Peers {
		add(p, false)
	}
	return t
}
