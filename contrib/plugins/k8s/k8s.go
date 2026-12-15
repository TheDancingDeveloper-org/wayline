// Package main implements Wayline's Kubernetes/k3s discovery plugin. It reads
// nodes, pods, services, endpoint slices and ingresses over the Kubernetes
// REST API with the standard library only, and never reads Secrets.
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
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	maxListBytes = 64 << 20
	pageLimit    = 500

	saTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// The only API paths this plugin ever requests. All are read-only lists.
const (
	pathNodes          = "/api/v1/nodes"
	pathPods           = "/api/v1/pods"
	pathServices       = "/api/v1/services"
	pathEndpointSlices = "/apis/discovery.k8s.io/v1/endpointslices"
	pathIngresses      = "/apis/networking.k8s.io/v1/ingresses"
)

// ---- minimal Kubernetes object shapes (only the fields we read) ----

type objectMeta struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
	Labels map[string]string `json:"labels"`
}

type listMeta struct {
	Continue string `json:"continue"`
}

type node struct {
	Metadata objectMeta `json:"metadata"`
	Status   struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

type pod struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		NodeName    string `json:"nodeName"`
		HostNetwork bool   `json:"hostNetwork"`
	} `json:"spec"`
	Status struct {
		Phase  string `json:"phase"`
		PodIP  string `json:"podIP"`
		PodIPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
	} `json:"status"`
}

type service struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Type       string   `json:"type"`
		ClusterIP  string   `json:"clusterIP"`
		ClusterIPs []string `json:"clusterIPs"`
		Ports      []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP string `json:"ip"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

type endpointSlice struct {
	Metadata  objectMeta `json:"metadata"`
	Endpoints []struct {
		Addresses []string `json:"addresses"`
		TargetRef *struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"targetRef"`
	} `json:"endpoints"`
}

type ingress struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		IngressClassName string `json:"ingressClassName"`
		TLS              []struct {
			Hosts []string `json:"hosts"`
		} `json:"tls"`
		Rules []struct {
			Host string `json:"host"`
			HTTP *struct {
				Paths []struct {
					Backend struct {
						Service *struct {
							Name string `json:"name"`
							Port struct {
								Number int `json:"number"`
							} `json:"port"`
						} `json:"service"`
					} `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

// Snapshot is one consistent read of the cluster.
type Snapshot struct {
	Nodes     []node
	Pods      []pod
	Services  []service
	Slices    []endpointSlice
	Ingresses []ingress
}

// Fetcher reads a cluster snapshot.
type Fetcher interface {
	Fetch(ctx context.Context) (Snapshot, error)
}

// ---- REST client ----

// TokenSource returns the current bearer token. In-cluster it re-reads the
// projected file so token rotation works.
type TokenSource func() (string, error)

// Client is a read-only Kubernetes REST client. Errors never include the
// token, and URLs are reported by path only.
type Client struct {
	BaseURL    string
	Token      TokenSource
	HTTP       *http.Client
	Namespaces []string // optional allowlist; empty means all
}

// ClientConfig is the environment-derived client configuration.
type ClientConfig struct {
	APIURL        string
	TokenFile     string
	TokenEnv      string
	CAFile        string
	InsecureSkip  bool
	Namespaces    []string
	InClusterHost string
	InClusterPort string
}

// NewClient builds a Client from cfg. With no APIURL and an in-cluster host
// it uses the ServiceAccount token and CA.
func NewClient(cfg ClientConfig) (*Client, error) {
	base := strings.TrimSpace(cfg.APIURL)
	tokenFile, caFile := cfg.TokenFile, cfg.CAFile
	if base == "" {
		if cfg.InClusterHost == "" {
			return nil, errors.New("K8S_API_URL is required outside a cluster")
		}
		port := cfg.InClusterPort
		if port == "" {
			port = "443"
		}
		hostPort := cfg.InClusterHost + ":" + port
		if a, err := netip.ParseAddr(cfg.InClusterHost); err == nil && a.Is6() {
			hostPort = "[" + cfg.InClusterHost + "]:" + port
		}
		base = "https://" + hostPort
		if tokenFile == "" && cfg.TokenEnv == "" {
			tokenFile = saTokenFile
		}
		if caFile == "" {
			caFile = saCAFile
		}
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("K8S_API_URL must be an absolute http(s) URL without credentials")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkip} //nolint:gosec // opt-in, documented
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, errors.New("cannot read K8S_CA_FILE")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("K8S_CA_FILE holds no valid certificate")
		}
		tc.RootCAs = pool
	}
	var ts TokenSource
	switch {
	case tokenFile != "":
		ts = func() (string, error) {
			b, err := os.ReadFile(tokenFile)
			if err != nil {
				return "", errors.New("cannot read token file")
			}
			return strings.TrimSpace(string(b)), nil
		}
	case cfg.TokenEnv != "":
		name := cfg.TokenEnv
		ts = func() (string, error) { return strings.TrimSpace(os.Getenv(name)), nil }
	}
	return &Client{
		BaseURL:    strings.TrimRight(u.String(), "/"),
		Token:      ts,
		Namespaces: cfg.Namespaces,
		HTTP: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil},
		},
	}, nil
}

// errForbidden marks 401/403/404 on an optional resource.
type apiStatusError struct {
	Path   string
	Status int
}

func (e *apiStatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.Path, e.Status) }

func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	u := c.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return errors.New("bad Kubernetes API URL")
	}
	req.Header.Set("Accept", "application/json")
	if c.Token != nil {
		tok, err := c.Token()
		if err != nil {
			return err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: transport error", path)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return &apiStatusError{Path: path, Status: resp.StatusCode}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxListBytes)).Decode(out); err != nil {
		return fmt.Errorf("GET %s: invalid JSON response", path)
	}
	return nil
}

// list pages through one list endpoint, calling add for every page's items.
func (c *Client) list(ctx context.Context, path string, add func(items json.RawMessage) error) error {
	cont := ""
	for range 1000 {
		q := url.Values{"limit": {strconv.Itoa(pageLimit)}}
		if cont != "" {
			q.Set("continue", cont)
		}
		var page struct {
			Metadata listMeta        `json:"metadata"`
			Items    json.RawMessage `json:"items"`
		}
		if err := c.get(ctx, path, q, &page); err != nil {
			return err
		}
		if err := add(page.Items); err != nil {
			return fmt.Errorf("GET %s: invalid items", path)
		}
		if page.Metadata.Continue == "" {
			return nil
		}
		cont = page.Metadata.Continue
	}
	return nil
}

func listInto[T any](ctx context.Context, c *Client, paths []string, dst *[]T) error {
	for _, p := range paths {
		err := c.list(ctx, p, func(raw json.RawMessage) error {
			var items []T
			if err := json.Unmarshal(raw, &items); err != nil {
				return err
			}
			*dst = append(*dst, items...)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// namespaced returns the cluster-wide path, or one per allowed namespace.
func (c *Client) namespaced(resource, clusterPath string) []string {
	if len(c.Namespaces) == 0 {
		return []string{clusterPath}
	}
	out := make([]string, 0, len(c.Namespaces))
	for _, ns := range c.Namespaces {
		switch resource {
		case "pods", "services":
			out = append(out, "/api/v1/namespaces/"+url.PathEscape(ns)+"/"+resource)
		case "endpointslices":
			out = append(out, "/apis/discovery.k8s.io/v1/namespaces/"+url.PathEscape(ns)+"/endpointslices")
		case "ingresses":
			out = append(out, "/apis/networking.k8s.io/v1/namespaces/"+url.PathEscape(ns)+"/ingresses")
		}
	}
	return out
}

func tolerable(err error) bool {
	var se *apiStatusError
	if !errors.As(err, &se) {
		return false
	}
	return se.Status == http.StatusNotFound || se.Status == http.StatusForbidden || se.Status == http.StatusUnauthorized
}

// Fetch implements Fetcher. Nodes, pods and services are required; endpoint
// slices and ingresses are optional so minimal RBAC still works.
func (c *Client) Fetch(ctx context.Context) (Snapshot, error) {
	var s Snapshot
	// Nodes are cluster-scoped; tolerate a namespace-restricted token.
	if err := listInto(ctx, c, []string{pathNodes}, &s.Nodes); err != nil && !tolerable(err) {
		return Snapshot{}, err
	}
	if err := listInto(ctx, c, c.namespaced("pods", pathPods), &s.Pods); err != nil {
		return Snapshot{}, err
	}
	if err := listInto(ctx, c, c.namespaced("services", pathServices), &s.Services); err != nil {
		return Snapshot{}, err
	}
	if err := listInto(ctx, c, c.namespaced("endpointslices", pathEndpointSlices), &s.Slices); err != nil && !tolerable(err) {
		return Snapshot{}, err
	}
	if err := listInto(ctx, c, c.namespaced("ingresses", pathIngresses), &s.Ingresses); err != nil && !tolerable(err) {
		return Snapshot{}, err
	}
	return s, nil
}

// ---- topology and enrichment ----

func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Provider turns cluster snapshots into Wayline topology and enrichments.
type Provider struct {
	Fetcher    Fetcher
	Cluster    string
	Namespaces []string // allowlist (empty = all)
	Exclude    []string // denylist
	TTL        time.Duration
	Now        func() time.Time
	Logger     *slog.Logger

	mu   sync.Mutex
	snap Snapshot
	at   time.Time
	have bool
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

func (p *Provider) cluster() string {
	if p.Cluster == "" {
		return "default"
	}
	return p.Cluster
}

func (p *Provider) allowed(ns string) bool {
	for _, x := range p.Exclude {
		if x == ns {
			return false
		}
	}
	if len(p.Namespaces) == 0 {
		return true
	}
	for _, x := range p.Namespaces {
		if x == ns {
			return true
		}
	}
	return false
}

func (p *Provider) snapshot(ctx context.Context) (Snapshot, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.have && p.now().Sub(p.at) < p.TTL {
		return p.snap, true
	}
	s, err := p.Fetcher.Fetch(ctx)
	if err != nil {
		p.log().Warn("kubernetes API unavailable", "err", err)
		p.have = false
		return Snapshot{}, false
	}
	p.snap, p.at, p.have = s, p.now(), true
	return s, true
}

func (p *Provider) podID(ns, name string) string {
	return "k8s:" + p.cluster() + ":pod:" + ns + "/" + name
}

func (p *Provider) svcID(ns, name string) string {
	return "k8s:" + p.cluster() + ":svc:" + ns + "/" + name
}

func validIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func owner(m objectMeta) (kind, name string) {
	if len(m.OwnerReferences) == 0 {
		return "", ""
	}
	return m.OwnerReferences[0].Kind, m.OwnerReferences[0].Name
}

func routeEdge(kind, from, to, proto string, port int, now time.Time) plugin.RouteEdge {
	return plugin.RouteEdge{
		ID: kind + ":" + from + "->" + to, FromEntityID: from, ToEntityID: to,
		Kind: kind, Protocol: proto, Port: port, Source: "k8s", Observed: false, UpdatedAt: now,
	}
}

// Sync implements pluginsdk.Syncer. When the API is unreachable it returns an
// empty topology so a push or pull round never fails the whole plugin.
func (p *Provider) Sync(ctx context.Context) (plugin.Topology, error) {
	s, ok := p.snapshot(ctx)
	if !ok {
		return plugin.Topology{}, nil
	}
	return p.topology(s), nil
}

func (p *Provider) topology(s Snapshot) plugin.Topology {
	now := p.now()
	seen := now.Add(5 * time.Minute)
	cl := p.cluster()
	var t plugin.Topology

	podByIP := map[string]string{}
	podByName := map[string]string{}
	for _, pd := range s.Pods {
		ns := pd.Metadata.Namespace
		if !p.allowed(ns) {
			continue
		}
		if pd.Status.Phase != "Running" && pd.Status.Phase != "Pending" {
			continue
		}
		if pd.Status.PodIP == "" {
			continue
		}
		id := p.podID(ns, pd.Metadata.Name)
		ok, on := owner(pd.Metadata)
		labels := map[string]string{
			"cluster": cl, "namespace": ns, "node": pd.Spec.NodeName, "phase": pd.Status.Phase,
		}
		if ok != "" {
			labels["owner_kind"], labels["owner_name"] = ok, on
		}
		t.Entities = append(t.Entities, plugin.Entity{
			ID: id, Kind: "pod", Name: ns + "/" + pd.Metadata.Name, Source: "k8s", Labels: labels, UpdatedAt: now,
		})
		podByName[ns+"/"+pd.Metadata.Name] = id
		if pd.Spec.HostNetwork {
			// The pod IP is the node's own address; it stays bound to the host.
			continue
		}
		ips := []string{pd.Status.PodIP}
		for _, x := range pd.Status.PodIPs {
			if x.IP != pd.Status.PodIP {
				ips = append(ips, x.IP)
			}
		}
		for _, ip := range ips {
			if !validIP(ip) {
				continue
			}
			podByIP[ip] = id
			t.Bindings = append(t.Bindings, plugin.AddressBinding{
				EntityID: id, IP: ip, Hostname: pd.Metadata.Name, Source: "k8s",
				Priority: 65, FirstSeen: now, LastSeen: seen,
			})
		}
	}

	svcIDs := map[string]bool{}
	for _, sv := range s.Services {
		ns := sv.Metadata.Namespace
		if !p.allowed(ns) {
			continue
		}
		id := p.svcID(ns, sv.Metadata.Name)
		svcIDs[ns+"/"+sv.Metadata.Name] = true
		ports := make([]string, 0, len(sv.Spec.Ports))
		for _, pt := range sv.Spec.Ports {
			proto := strings.ToLower(pt.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			ports = append(ports, fmt.Sprintf("%d/%s", pt.Port, proto))
		}
		t.Entities = append(t.Entities, plugin.Entity{
			ID: id, Kind: "service", Name: ns + "/" + sv.Metadata.Name, Source: "k8s",
			Labels: map[string]string{
				"cluster": cl, "namespace": ns, "service_type": sv.Spec.Type, "ports": strings.Join(ports, ","),
			},
			UpdatedAt: now,
		})
		ips := append([]string{sv.Spec.ClusterIP}, sv.Spec.ClusterIPs...)
		done := map[string]bool{}
		for _, ip := range ips {
			if ip == "" || ip == "None" || done[ip] || !validIP(ip) {
				continue
			}
			done[ip] = true
			t.Bindings = append(t.Bindings, plugin.AddressBinding{
				EntityID: id, IP: ip, Hostname: sv.Metadata.Name, Source: "k8s",
				Priority: 60, FirstSeen: now, LastSeen: seen,
			})
		}
		for _, in := range sv.Status.LoadBalancer.Ingress {
			if in.IP == "" || done[in.IP] || !validIP(in.IP) {
				continue
			}
			done[in.IP] = true
			t.Bindings = append(t.Bindings, plugin.AddressBinding{
				EntityID: id, IP: in.IP, Hostname: sv.Metadata.Name, Source: "k8s",
				Priority: 60, FirstSeen: now, LastSeen: seen,
			})
		}
	}

	// Service -> Pod from EndpointSlices.
	edgeSeen := map[string]bool{}
	for _, sl := range s.Slices {
		ns := sl.Metadata.Namespace
		svcName := sl.Metadata.Labels["kubernetes.io/service-name"]
		if svcName == "" || !p.allowed(ns) || !svcIDs[ns+"/"+svcName] {
			continue
		}
		from := p.svcID(ns, svcName)
		for _, ep := range sl.Endpoints {
			to := ""
			if ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" {
				pns := ep.TargetRef.Namespace
				if pns == "" {
					pns = ns
				}
				to = podByName[pns+"/"+ep.TargetRef.Name]
			}
			if to == "" {
				for _, a := range ep.Addresses {
					if id, hit := podByIP[a]; hit {
						to = id
						break
					}
				}
			}
			if to == "" {
				continue
			}
			e := routeEdge("k8s_service", from, to, "", 0, now)
			if !edgeSeen[e.ID] {
				edgeSeen[e.ID] = true
				t.Edges = append(t.Edges, e)
			}
		}
	}

	// Domain -> Service from Ingresses.
	domainSeen := map[string]bool{}
	for _, ig := range s.Ingresses {
		ns := ig.Metadata.Namespace
		if !p.allowed(ns) {
			continue
		}
		tlsHosts := map[string]bool{}
		for _, tl := range ig.Spec.TLS {
			for _, h := range tl.Hosts {
				tlsHosts[norm(h)] = true
			}
		}
		for _, r := range ig.Spec.Rules {
			host := norm(r.Host)
			if host == "" || r.HTTP == nil {
				continue
			}
			did := "domain:" + host
			if !domainSeen[did] {
				domainSeen[did] = true
				t.Entities = append(t.Entities, plugin.Entity{
					ID: did, Kind: "domain", Name: host, Source: "k8s",
					Labels: map[string]string{
						"k8s_cluster": cl, "k8s_namespace": ns, "k8s_ingress": ig.Metadata.Name,
						"ingress_class": ig.Spec.IngressClassName,
					},
					UpdatedAt: now,
				})
			}
			proto := "http"
			if tlsHosts[host] {
				proto = "https"
			}
			for _, path := range r.HTTP.Paths {
				b := path.Backend.Service
				if b == nil || !svcIDs[ns+"/"+b.Name] {
					continue
				}
				e := routeEdge("k8s_ingress", did, p.svcID(ns, b.Name), proto, b.Port.Number, now)
				if !edgeSeen[e.ID] {
					edgeSeen[e.ID] = true
					t.Edges = append(t.Edges, e)
				}
			}
		}
	}
	sort.Slice(t.Entities, func(i, j int) bool { return t.Entities[i].ID < t.Entities[j].ID })
	sort.Slice(t.Edges, func(i, j int) bool { return t.Edges[i].ID < t.Edges[j].ID })
	return t
}

// Enrich implements pluginsdk.Enricher. When the API cannot be reached it
// returns no enrichments rather than an error.
func (p *Provider) Enrich(ctx context.Context, entities []plugin.Entity) ([]pluginsdk.Enrichment, error) {
	s, ok := p.snapshot(ctx)
	if !ok {
		return nil, nil
	}
	cl := p.cluster()

	type info map[string]string
	byKey := map[string]info{}
	put := func(key string, in info) {
		if k := norm(key); k != "" {
			if _, taken := byKey[k]; !taken {
				byKey[k] = in
			}
		}
	}
	svcIngressClass := map[string]string{}
	for _, ig := range s.Ingresses {
		for _, r := range ig.Spec.Rules {
			if r.HTTP == nil {
				continue
			}
			for _, path := range r.HTTP.Paths {
				if b := path.Backend.Service; b != nil {
					svcIngressClass[ig.Metadata.Namespace+"/"+b.Name] = ig.Spec.IngressClassName
				}
			}
		}
	}
	for _, n := range s.Nodes {
		in := info{"k8s_cluster": cl, "k8s_node": n.Metadata.Name}
		put(n.Metadata.Name, in)
		put(p.cluster()+":node:"+n.Metadata.Name, in)
		for _, a := range n.Status.Addresses {
			if a.Type == "Hostname" || a.Type == "InternalIP" || a.Type == "ExternalIP" {
				put(a.Address, in)
			}
		}
	}
	for _, pd := range s.Pods {
		ns := pd.Metadata.Namespace
		if !p.allowed(ns) {
			continue
		}
		in := info{"k8s_cluster": cl, "k8s_namespace": ns, "k8s_node": pd.Spec.NodeName}
		if k, nm := owner(pd.Metadata); k != "" {
			in["k8s_workload"] = k + "/" + nm
		}
		put(p.podID(ns, pd.Metadata.Name), in)
		if !pd.Spec.HostNetwork {
			put(pd.Status.PodIP, in)
		}
	}
	for _, sv := range s.Services {
		ns := sv.Metadata.Namespace
		if !p.allowed(ns) {
			continue
		}
		in := info{"k8s_cluster": cl, "k8s_namespace": ns, "k8s_service": sv.Metadata.Name}
		if c := svcIngressClass[ns+"/"+sv.Metadata.Name]; c != "" {
			in["k8s_ingress_class"] = c
		}
		put(p.svcID(ns, sv.Metadata.Name), in)
		if sv.Spec.ClusterIP != "" && sv.Spec.ClusterIP != "None" {
			put(sv.Spec.ClusterIP, in)
		}
		for _, l := range sv.Status.LoadBalancer.Ingress {
			put(l.IP, in)
		}
	}

	var out []pluginsdk.Enrichment
	for _, en := range entities {
		keys := []string{en.ID, en.Name}
		for _, k := range []string{"ip", "address", "ipv4_address", "ipv6_address", "hostname"} {
			if v := en.Labels[k]; v != "" {
				keys = append(keys, v)
			}
		}
		var hit info
		for _, k := range keys {
			if m, found := byKey[norm(k)]; found {
				hit = m
				break
			}
		}
		if hit == nil {
			continue
		}
		ann := make(map[string]string, len(hit))
		for k, v := range hit {
			if v != "" {
				ann[k] = v
			}
		}
		out = append(out, pluginsdk.Enrichment{EntityID: en.ID, Annotations: ann})
	}
	return out, nil
}
