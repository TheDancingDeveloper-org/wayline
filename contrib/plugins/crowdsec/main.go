// Command crowdsec is a Wayline plugin that surfaces active CrowdSec
// decisions. It is read-only: it only calls GET /v1/decisions on the CrowdSec
// Local API with a bouncer key.
//
// Pull-webhook mode (default) serves GET /sync and POST /enrich. Push mode
// runs when WAYLINE_URL is set: it registers and pushes topology.
//
// Environment:
//
//	CROWDSEC_LAPI_URL            CrowdSec LAPI base URL (required)
//	CROWDSEC_API_KEY_FILE        file holding the bouncer key
//	CROWDSEC_API_KEY_ENV         name of the variable holding it
//	                             (default CROWDSEC_API_KEY)
//	CROWDSEC_CA_FILE             optional PEM CA bundle for the LAPI
//	CROWDSEC_INSECURE_SKIP_VERIFY skip LAPI TLS verification (default false)
//	CROWDSEC_ORIGINS             optional /sync origin allowlist, e.g. crowdsec,cscli
//	CROWDSEC_SCENARIOS           optional scenario substring filter
//	CROWDSEC_INCLUDE_SIMULATED   keep simulated decisions (default true)
//	CROWDSEC_MAX_ENTITIES        /sync entity cap (default 500)
//	CROWDSEC_PUBLIC_URL          optional URL for the "crowdsec" deep link
//	CROWDSEC_TTL                 decision cache lifetime (default 30s)
//	CROWDSEC_INTERVAL            push interval (default 60s)
//
// Pull mode:
//
//	LISTEN                       listen address (default 127.0.0.1:9105)
//	PLUGIN_BEARER_TOKEN_FILE     file holding the token Wayline must present
//	PLUGIN_BEARER_TOKEN_ENV      name of the variable holding that token
//
// Push mode:
//
//	WAYLINE_URL                  Wayline server base URL
//	WAYLINE_PLUGIN_TOKEN_FILE    file holding the plugin token (wl_plug_...)
//	WAYLINE_PLUGIN_TOKEN_ENV     name of the variable holding it
//	                             (default WAYLINE_PLUGIN_TOKEN)
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

func main() {
	if err := run(); err != nil {
		slog.Error("crowdsec plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	p, err := NewPlugin(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if waylineURL := os.Getenv("WAYLINE_URL"); waylineURL != "" {
		envName := os.Getenv("WAYLINE_PLUGIN_TOKEN_ENV")
		if envName == "" {
			envName = "WAYLINE_PLUGIN_TOKEN"
		}
		tok, err := tokenFrom(os.Getenv("WAYLINE_PLUGIN_TOKEN_FILE"), envName, os.Getenv)
		if err != nil {
			return err
		}
		client, err := pluginsdk.NewClient(waylineURL, tok)
		if err != nil {
			return err
		}
		if _, err := client.Register(ctx, pluginsdk.Manifest{
			Name: "crowdsec", Kind: "enricher", Version: "1.0.0", Capabilities: []string{"entities"},
		}); err != nil {
			return err
		}
		slog.Info("crowdsec plugin pushing", "interval", cfg.Interval.String())
		RunPush(ctx, p, client, cfg.Interval, slog.Default())
		return nil
	}

	tok, err := tokenFrom(os.Getenv("PLUGIN_BEARER_TOKEN_FILE"), os.Getenv("PLUGIN_BEARER_TOKEN_ENV"), os.Getenv)
	if err != nil {
		return err
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9105"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           &pluginsdk.EnricherHandler{Token: tok, Syncer: p, Enricher: p},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	slog.Info("crowdsec plugin listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
