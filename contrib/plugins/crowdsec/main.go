// Command crowdsec is a Wayline plugin that surfaces active CrowdSec
// decisions. By default it is read-only: it only calls GET /v1/decisions on
// the CrowdSec Local API with a bouncer key.
//
// Pull-webhook mode (default) serves GET /sync and POST /enrich. Push mode
// runs when WAYLINE_URL is set and LISTEN is not: it registers, pushes
// topology and pushes the decisions as generic Wayline security decisions.
// With both WAYLINE_URL and LISTEN set it serves the webhook and pushes only
// the decisions. With CROWDSEC_ENFORCE_ENABLED=true it also serves the
// enforcer routes (GET /status, POST /enforce, POST /revoke).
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
//	CROWDSEC_COLLECTIONS_DIR     enabled hub collections (default /etc/crowdsec/collections)
//	CROWDSEC_SCENARIOS_DIR       enabled hub scenarios (default /etc/crowdsec/scenarios)
//	CROWDSEC_HUB_ENABLED         false disables rule reporting (default: auto-detect)
//
// Opt-in enforcement (off by default):
//
//	CROWDSEC_ENFORCE_ENABLED     serve /enforce and /revoke (default false)
//	CROWDSEC_MACHINE_LOGIN       LAPI watcher (machine) login
//	CROWDSEC_MACHINE_PASSWORD_FILE  file holding the machine password
//	CROWDSEC_MACHINE_PASSWORD_ENV   name of the variable holding it
//	                             (default CROWDSEC_MACHINE_PASSWORD)
//	CROWDSEC_SIMULATED           create simulated decisions (default false)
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

	var client *pluginsdk.Client
	if waylineURL := os.Getenv("WAYLINE_URL"); waylineURL != "" {
		envName := os.Getenv("WAYLINE_PLUGIN_TOKEN_ENV")
		if envName == "" {
			envName = "WAYLINE_PLUGIN_TOKEN"
		}
		tok, err := tokenFrom(os.Getenv("WAYLINE_PLUGIN_TOKEN_FILE"), envName, os.Getenv)
		if err != nil {
			return err
		}
		if client, err = pluginsdk.NewClient(waylineURL, tok); err != nil {
			return err
		}
	}
	addr := os.Getenv("LISTEN")

	// Push mode: WAYLINE_URL without LISTEN. Topology and decisions are pushed.
	if client != nil && addr == "" {
		if cfg.EnforceEnabled {
			return errors.New("CROWDSEC_ENFORCE_ENABLED needs LISTEN: Wayline calls the enforcer over HTTP")
		}
		if _, err := client.Register(ctx, pluginsdk.Manifest{
			Name: "crowdsec", Kind: "enricher", Version: "1.0.0", Capabilities: []string{"entities"},
		}); err != nil {
			return err
		}
		slog.Info("crowdsec plugin pushing", "interval", cfg.Interval.String())
		go RunDecisionPush(ctx, p, client, cfg.Interval, slog.Default())
		go RunRulesPush(ctx, cfg.Hub, client, cfg.Interval, slog.Default())
		RunPush(ctx, p, client, cfg.Interval, slog.Default())
		return nil
	}

	tok, err := tokenFrom(os.Getenv("PLUGIN_BEARER_TOKEN_FILE"), os.Getenv("PLUGIN_BEARER_TOKEN_ENV"), os.Getenv)
	if err != nil {
		return err
	}
	var enf pluginsdk.Enforcer
	if e, err := NewEnforcer(cfg, p); err != nil {
		return err
	} else if e != nil {
		if !tok.IsSet() {
			return errors.New("PLUGIN_BEARER_TOKEN_FILE or PLUGIN_BEARER_TOKEN_ENV is required when the enforcer is enabled")
		}
		enf = e
	}
	if addr == "" {
		addr = "127.0.0.1:9105"
	}
	if client != nil {
		// Sidecar: Wayline pulls /sync and /enrich; decisions are pushed.
		if _, err := client.Register(ctx, pluginsdk.Manifest{
			Name: "crowdsec", Kind: "enricher", Version: Version, Capabilities: []string{"enrich"},
		}); err != nil {
			slog.Warn("crowdsec plugin registration failed", "err", err)
		}
		go RunDecisionPush(ctx, p, client, cfg.Interval, slog.Default())
		go RunRulesPush(ctx, cfg.Hub, client, cfg.Interval, slog.Default())
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           NewHandler(p, enf, tok),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	slog.Info("crowdsec plugin listening", "addr", addr, "enforce", enf != nil, "decision_push", client != nil)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
