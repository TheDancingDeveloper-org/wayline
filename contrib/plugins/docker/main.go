// Command docker is a Wayline plugin that discovers Docker containers. It is
// strictly read-only: GET /containers/json and GET /info only, never inspect,
// and only an allowlist of non-secret labels leaves the host.
//
// With WAYLINE_URL set it runs in push mode (the usual choice for a remote
// Docker host): it registers and pushes topology every DOCKER_INTERVAL.
// Otherwise it serves the pull-webhook protocol (GET /sync, POST /enrich).
//
// Environment:
//
//	DOCKER_HOST                  unix:///var/run/docker.sock (default), or an
//	                             http(s):// read-only socket proxy
//	DOCKER_CA_FILE               CA bundle for an https proxy
//	DOCKER_TOKEN_FILE            file holding a bearer token for the proxy
//	DOCKER_TOKEN_ENV             name of the variable holding that token
//	DOCKER_INSECURE_SKIP_VERIFY  skip TLS verification (default false)
//	DOCKER_HOST_NAME             host name override (default: /info Name, then
//	                             the OS host name)
//	DOCKER_INCLUDE_STOPPED       also list stopped containers (default false)
//	DOCKER_TTL                   webhook cache lifetime (default 30s)
//	DOCKER_INTERVAL              push interval (default 60s)
//	WAYLINE_URL                  Wayline base URL; selects push mode
//	WAYLINE_PLUGIN_TOKEN_FILE    file holding the plugin token (wl_plug_...)
//	WAYLINE_PLUGIN_TOKEN_ENV     name of the variable holding it
//	                             (default WAYLINE_PLUGIN_TOKEN)
//	LISTEN                       webhook listen address (default 127.0.0.1:9104)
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

func boolEnv(name string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, errors.New(name + " must be a boolean")
	}
	return b, nil
}

func main() {
	if err := run(); err != nil {
		slog.Error("docker plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	dtok, err := tokenFrom(os.Getenv("DOCKER_TOKEN_FILE"), os.Getenv("DOCKER_TOKEN_ENV"))
	if err != nil {
		return err
	}
	skip, err := boolEnv("DOCKER_INSECURE_SKIP_VERIFY")
	if err != nil {
		return err
	}
	stopped, err := boolEnv("DOCKER_INCLUDE_STOPPED")
	if err != nil {
		return err
	}
	ttl, err := durationEnv("DOCKER_TTL", 30*time.Second)
	if err != nil {
		return err
	}
	interval, err := durationEnv("DOCKER_INTERVAL", 60*time.Second)
	if err != nil {
		return err
	}
	client, err := NewClient(ClientConfig{
		Host: os.Getenv("DOCKER_HOST"), CAFile: os.Getenv("DOCKER_CA_FILE"), Token: dtok, InsecureSkip: skip,
	})
	if err != nil {
		return err
	}
	prov := &Provider{
		Fetcher: client, HostOverride: os.Getenv("DOCKER_HOST_NAME"), IncludeStopped: stopped, TTL: ttl,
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
		addr = "127.0.0.1:9104"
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
	slog.Info("docker plugin listening", "addr", addr)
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

// pluginName is "docker-<host>" reduced to [A-Za-z0-9._-].
func pluginName(host string) string {
	if n := SanitizeName(host); n != "" {
		return "docker-" + n
	}
	return "docker"
}

// push registers the plugin and pushes topology every interval until ctx ends.
func push(ctx context.Context, c topologyPusher, prov *Provider, interval time.Duration) error {
	host := prov.Host(ctx)
	if _, err := c.Register(ctx, pluginsdk.Manifest{
		Name: pluginName(host), Kind: "topology", Version: "1.0.0", Capabilities: []string{"entities", "routes"},
	}); err != nil {
		return err
	}
	slog.Info("docker plugin pushing", "interval", interval.String(), "host", host)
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
