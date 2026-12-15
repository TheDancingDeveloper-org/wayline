// Command loki-goflow2 is a Wayline push plugin that polls Loki for goflow2
// flow records and pushes them to Wayline.
//
// Environment:
//
//	WAYLINE_URL                  Wayline server base URL (required)
//	WAYLINE_PLUGIN_TOKEN_FILE    file holding the plugin token (wl_plug_...)
//	WAYLINE_PLUGIN_TOKEN_ENV     name of the variable holding that token
//	                             (default WAYLINE_PLUGIN_TOKEN)
//	LOKI_URL                     Loki base URL (required)
//	LOKI_QUERY                   LogQL query (default {job="docker/goflow2"})
//	LOKI_BEARER_TOKEN_FILE       optional file holding a Loki bearer token
//	LOKI_BEARER_TOKEN_ENV        optional name of the variable holding it
//	LOKI_ORG_ID                  optional X-Scope-OrgID tenant
//	LOKI_INTERVAL                poll interval (default 15s)
//	LOKI_LOOKBACK                history read on first start (default 5m)
//	FLOW_OBSERVER                observer name when a record has no sampler
//	                             address (default goflow2)
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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

func main() {
	if err := run(); err != nil {
		slog.Error("loki-goflow2 plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	waylineURL, lokiURL := os.Getenv("WAYLINE_URL"), os.Getenv("LOKI_URL")
	if waylineURL == "" || lokiURL == "" {
		return errors.New("WAYLINE_URL and LOKI_URL are required")
	}
	envName := os.Getenv("WAYLINE_PLUGIN_TOKEN_ENV")
	if envName == "" {
		envName = "WAYLINE_PLUGIN_TOKEN"
	}
	tok, err := tokenFrom(os.Getenv("WAYLINE_PLUGIN_TOKEN_FILE"), envName)
	if err != nil {
		return err
	}
	lokiTok, err := tokenFrom(os.Getenv("LOKI_BEARER_TOKEN_FILE"), os.Getenv("LOKI_BEARER_TOKEN_ENV"))
	if err != nil {
		return err
	}
	interval, err := durationEnv("LOKI_INTERVAL", 15*time.Second)
	if err != nil {
		return err
	}
	lookback, err := durationEnv("LOKI_LOOKBACK", 5*time.Minute)
	if err != nil {
		return err
	}
	query := os.Getenv("LOKI_QUERY")
	if query == "" {
		query = defaultQuery
	}
	observer := os.Getenv("FLOW_OBSERVER")
	if observer == "" {
		observer = "goflow2"
	}
	client, err := pluginsdk.NewClient(waylineURL, tok)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if _, err := client.Register(ctx, pluginsdk.Manifest{
		Name: "loki-goflow2", Kind: "flow-source", Version: "1.0.0", Capabilities: []string{"flows"},
	}); err != nil {
		return err
	}
	p := &Poller{
		Source:    &LokiClient{BaseURL: lokiURL, Query: query, Token: lokiTok, OrgID: os.Getenv("LOKI_ORG_ID")},
		Pusher:    client,
		Observer:  observer,
		Watermark: time.Now().Add(-lookback),
	}
	slog.Info("loki-goflow2 polling", "interval", interval.String())
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		n, err := p.Poll(ctx)
		if err != nil {
			slog.Warn("poll failed", "err", err)
		} else if n > 0 {
			slog.Info("flows pushed", "count", n)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
