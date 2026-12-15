// Command cloudflare-waf is a Wayline enforcer plugin for Cloudflare. It
// serves GET /status, POST /enforce and POST /revoke (pluginsdk.EnforcerHandler)
// and applies decisions to a Cloudflare Custom IP List or to IP Access Rules.
//
// Environment:
//
//	LISTEN                       listen address (default 127.0.0.1:9106)
//	PLUGIN_BEARER_TOKEN_FILE     file holding the token Wayline must present
//	PLUGIN_BEARER_TOKEN_ENV      name of the variable holding that token
//	CLOUDFLARE_WAF_TOKEN_FILE    file holding the Cloudflare API token
//	CLOUDFLARE_WAF_TOKEN_ENV     name of the variable holding it
//	                             (default CLOUDFLARE_WAF_TOKEN)
//	CLOUDFLARE_API_BASE          API base (default https://api.cloudflare.com/client/v4)
//	CLOUDFLARE_MODE              list or access_rule (see README for the default)
//	CLOUDFLARE_ACCOUNT_ID        account id (list mode; account access rules)
//	CLOUDFLARE_ZONE_ID           zone id (zone access rules)
//	CLOUDFLARE_LIST_ID           custom IP list id
//	CLOUDFLARE_LIST_NAME         custom IP list name, resolved to an id
//	CLOUDFLARE_BLOCK_MODE        access_rule mode for "block" (default block)
//	CLOUDFLARE_DRY_RUN           true: never write to Cloudflare
//	CLOUDFLARE_CA_FILE           optional PEM CA bundle for the API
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
		slog.Error("cloudflare-waf plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	enf, err := NewEnforcer(cfg)
	if err != nil {
		return err
	}
	tok, err := tokenFrom(os.Getenv("PLUGIN_BEARER_TOKEN_FILE"), os.Getenv("PLUGIN_BEARER_TOKEN_ENV"), os.Getenv)
	if err != nil {
		return err
	}
	if !tok.IsSet() {
		return errors.New("PLUGIN_BEARER_TOKEN_FILE or PLUGIN_BEARER_TOKEN_ENV is required: an enforcer is never served unauthenticated")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9106"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           &pluginsdk.EnforcerHandler{Enforcer: enf, Token: tok},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	slog.Info("cloudflare-waf plugin listening", "addr", addr, "mode", cfg.Mode, "dry_run", cfg.DryRun)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
