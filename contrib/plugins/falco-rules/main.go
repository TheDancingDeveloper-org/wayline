// Command wayline-plugin-falco-rules loads the falcosecurity/rules rulesets,
// reports them to Wayline's security view and evaluates the rules that can be
// seen in network flows. It needs no Falco daemon.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

func main() {
	if err := run(); err != nil {
		slog.Error("falco-rules plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	waylineURL := os.Getenv("WAYLINE_URL")
	if waylineURL == "" {
		return errors.New("WAYLINE_URL is required")
	}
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := client.Register(ctx, pluginsdk.Manifest{
		Name: "falco-rules", Kind: "detector", Version: Version, Capabilities: []string{"entities", "flows"},
	}); err != nil {
		return err
	}
	p := NewPlugin(cfg, slog.Default())
	if cfg.WebhookListen != "" {
		wh := &Webhook{Push: client, Token: cfg.WebhookToken, Fallback: cfg.WebhookTarget, Log: slog.Default().Warn}
		errc := make(chan error, 1)
		go func() { errc <- ListenWebhook(ctx, cfg.WebhookListen, wh) }()
		go func() {
			if err := <-errc; err != nil {
				slog.Error("falco webhook stopped", "err", err)
				stop()
			}
		}()
		slog.Info("falco webhook listening", "addr", cfg.WebhookListen)
	}
	slog.Info("falco-rules plugin running", "eval_interval", cfg.EvalInterval.String())
	p.Run(ctx, client)
	return nil
}
