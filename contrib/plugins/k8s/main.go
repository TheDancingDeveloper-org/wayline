// Command k8s is a Wayline plugin that discovers Kubernetes/k3s workloads. It
// is strictly read-only and never reads Secrets.
//
// With WAYLINE_URL set it runs in push mode: it registers and pushes topology
// every K8S_INTERVAL. Otherwise it serves the pull-webhook protocol (GET /sync,
// POST /enrich).
//
// Environment:
//
//	K8S_API_URL                  API server URL (default: in-cluster, from
//	                             KUBERNETES_SERVICE_HOST/PORT)
//	K8S_TOKEN_FILE               file holding a bearer token (default in-cluster:
//	                             the ServiceAccount token, re-read per request)
//	K8S_TOKEN_ENV                name of the variable holding the token
//	K8S_CA_FILE                  CA bundle (default in-cluster: ca.crt)
//	K8S_INSECURE_SKIP_VERIFY     skip TLS verification (default false)
//	K8S_CLUSTER_NAME             cluster name used in entity ids (default "default")
//	K8S_NAMESPACES               optional comma-separated namespace allowlist
//	K8S_EXCLUDE_NAMESPACES       optional comma-separated namespace denylist
//	K8S_TTL                      webhook cache lifetime (default 30s)
//	K8S_INTERVAL                 push interval (default 60s)
//	WAYLINE_URL                  Wayline base URL; selects push mode
//	WAYLINE_PLUGIN_TOKEN_FILE    file holding the plugin token (wl_plug_...)
//	WAYLINE_PLUGIN_TOKEN_ENV     name of the variable holding it
//	                             (default WAYLINE_PLUGIN_TOKEN)
//	LISTEN                       webhook listen address (default 127.0.0.1:9103)
//	PLUGIN_BEARER_TOKEN_FILE     file holding the token Wayline must present
//	PLUGIN_BEARER_TOKEN_ENV      name of the variable holding that token
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

func tokenFrom(file, envName string) (pluginsdk.Token, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return pluginsdk.Token{}, errors.New("cannot read token file")
		}
		return pluginsdk.NewToken(string(b)), nil
	}
	if envName != "" {
		return pluginsdk.NewToken(os.Getenv(envName)), nil
	}
	return pluginsdk.Token{}, nil
}

func durationEnv(name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, errors.New(name + " must be a positive duration")
	}
	return d, nil
}

func listEnv(name string) []string {
	var out []string
	for _, p := range strings.Split(os.Getenv(name), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	if err := run(); err != nil {
		slog.Error("k8s plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	skip := false
	if v := strings.TrimSpace(os.Getenv("K8S_INSECURE_SKIP_VERIFY")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("K8S_INSECURE_SKIP_VERIFY must be a boolean")
		}
		skip = b
	}
	ns := listEnv("K8S_NAMESPACES")
	client, err := NewClient(ClientConfig{
		APIURL: os.Getenv("K8S_API_URL"), TokenFile: os.Getenv("K8S_TOKEN_FILE"),
		TokenEnv: os.Getenv("K8S_TOKEN_ENV"), CAFile: os.Getenv("K8S_CA_FILE"),
		InsecureSkip: skip, Namespaces: ns,
		InClusterHost: os.Getenv("KUBERNETES_SERVICE_HOST"), InClusterPort: os.Getenv("KUBERNETES_SERVICE_PORT"),
	})
	if err != nil {
		return err
	}
	ttl, err := durationEnv("K8S_TTL", 30*time.Second)
	if err != nil {
		return err
	}
	interval, err := durationEnv("K8S_INTERVAL", 60*time.Second)
	if err != nil {
		return err
	}
	cluster := strings.TrimSpace(os.Getenv("K8S_CLUSTER_NAME"))
	if cluster == "" {
		cluster = "default"
	}
	prov := &Provider{
		Fetcher: client, Cluster: cluster, Namespaces: ns,
		Exclude: listEnv("K8S_EXCLUDE_NAMESPACES"), TTL: ttl,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if waylineURL := os.Getenv("WAYLINE_URL"); waylineURL != "" {
		envName := os.Getenv("WAYLINE_PLUGIN_TOKEN_ENV")
		if envName == "" {
			envName = "WAYLINE_PLUGIN_TOKEN"
		}
		tok, err := tokenFrom(os.Getenv("WAYLINE_PLUGIN_TOKEN_FILE"), envName)
		if err != nil {
			return err
		}
		pc, err := pluginsdk.NewClient(waylineURL, tok)
		if err != nil {
			return err
		}
		return push(ctx, pc, prov, interval)
	}

	tok, err := tokenFrom(os.Getenv("PLUGIN_BEARER_TOKEN_FILE"), os.Getenv("PLUGIN_BEARER_TOKEN_ENV"))
	if err != nil {
		return err
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9103"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           &pluginsdk.EnricherHandler{Token: tok, Syncer: prov, Enricher: prov},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sc)
	}()
	slog.Info("k8s plugin listening", "addr", addr, "cluster", cluster)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// topologyPusher is the part of pluginsdk.Client that push mode uses.
type topologyPusher interface {
	Register(ctx context.Context, m pluginsdk.Manifest) (pluginsdk.Registration, error)
	PushTopology(ctx context.Context, t plugin.Topology) (int, error)
}

// push registers the plugin and pushes topology every interval until ctx ends.
func push(ctx context.Context, c topologyPusher, prov *Provider, interval time.Duration) error {
	if _, err := c.Register(ctx, pluginsdk.Manifest{
		Name: "k8s", Kind: "topology", Version: "1.0.0", Capabilities: []string{"entities", "routes"},
	}); err != nil {
		return err
	}
	slog.Info("k8s plugin pushing", "interval", interval.String(), "cluster", prov.cluster())
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := pushOnce(ctx, c, prov); err != nil {
			slog.Warn("push failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func pushOnce(ctx context.Context, c topologyPusher, prov *Provider) error {
	topo, err := prov.Sync(ctx)
	if err != nil {
		return err
	}
	if len(topo.Entities)+len(topo.Bindings)+len(topo.Edges) == 0 {
		return nil
	}
	n, err := c.PushTopology(ctx, topo)
	if err != nil {
		return err
	}
	slog.Info("topology pushed", "accepted", n)
	return nil
}
