// Command wayline-plugin-sigma-rules loads Sigma rules (SigmaHQ's rule
// database or your own directory), reports them to Wayline's security view
// and evaluates the web server, proxy and firewall rules against Wayline's
// HTTP and flow events. Rules it cannot evaluate are listed as unsupported.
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
		slog.Error("sigma-rules plugin stopped", "err", err)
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
		Name: "sigma-rules", Kind: "detector", Version: Version, Capabilities: []string{"flows", "http"},
	}); err != nil {
		return err
	}
	p := NewPlugin(cfg, slog.Default())
	slog.Info("sigma-rules plugin running", "eval_interval", cfg.EvalInterval.String(), "min_level", cfg.Eval.MinLevel)
	p.Run(ctx, client)
	return nil
}
