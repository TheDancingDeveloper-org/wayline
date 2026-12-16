// Command wayline-server serves the Wayline API and embedded UI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/api"
	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/enrich"
	"github.com/TheDancingDeveloper-org/wayline/internal/logbuf"
	"github.com/TheDancingDeveloper-org/wayline/internal/security"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/internal/web"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const usage = `usage:
  wayline-server [-config wayline.yaml]
  wayline-server token create -kind agent|plugin -name NAME [-config wayline.yaml]
  wayline-server token revoke -id ID [-config wayline.yaml]
  wayline-server token ensure -kind agent|plugin -name NAME -out PATH [-config wayline.yaml]
`

var errBadToken = errors.New("usage: wayline-server token create|ensure -kind agent|plugin -name NAME [-out PATH] | token revoke -id ID")

// serverLogs is the live log buffer served at /api/v1/logs. It is set by main
// and nil when serve runs without it (tests), which disables the endpoints.
var serverLogs *logbuf.Buffer

func main() {
	serverLogs = logbuf.NewBuffer(2000)
	log := slog.New(logbuf.TeeHandler(slog.NewJSONHandler(os.Stderr, nil), serverLogs))
	if err := run(os.Args[1:], os.Stdout, log); err != nil {
		log.Error("wayline-server failed", "err", err)
		os.Exit(1)
	}
}

func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		return config.Loader{}.Parse(nil)
	}
	return config.LoadFile(path)
}

func run(args []string, stdout io.Writer, log *slog.Logger) error {
	if len(args) > 0 && args[0] == "token" {
		return tokenCmd(args[1:], stdout)
	}
	fs := flag.NewFlagSet("wayline-server", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to the YAML config file")
	fs.Usage = func() { _, _ = fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, cfg, log)
}

func serve(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	conns, err := buildConnectors(cfg, log)
	if err != nil {
		return err
	}
	store, err := sqlite.Open(ctx, cfg.Storage.Path, sqlite.WithEstateNets(cfg.Network.EstateNets))
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	for _, bt := range cfg.Auth.BootstrapTokens {
		info, err := store.EnsureToken(ctx, plugin.TokenKind(bt.Kind), bt.Name, bt.Token.Reveal())
		if err != nil {
			return fmt.Errorf("bootstrap token %q: %w", bt.Name, err)
		}
		log.Info("bootstrap token ready", "id", info.ID, "kind", info.Kind, "name", info.Name)
	}
	// Connectors write to the store, so they stop (and are waited for)
	// before it closes: this defer runs before the one above.
	stopConnectors := runConnectors(ctx, conns, store, log)
	defer stopConnectors()

	if !cfg.Auth.OperatorToken.IsSet() && !cfg.Auth.TrustedProxy.Enabled {
		log.Warn("no operator authentication configured; the read API will refuse every request")
	}
	log.Info("starting", "config", cfg.Redacted())

	// The retention loop must stop before the store closes: cancel it, then
	// wait for it, on every return path (defers run in reverse order).
	retainCtx, stopRetain := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stopRetain()
	wg.Add(1)
	go func() {
		defer wg.Done()
		retain(retainCtx, store, cfg.Storage.RetentionDays, log)
	}()

	// The Security service always exists, so the read-only endpoints work
	// with the detector off. Its loop detects only when security.enabled,
	// and acts only through enforcers an operator registered.
	var disp *security.Dispatcher
	if len(conns.enforcers) > 0 {
		disp = &security.Dispatcher{Enforcers: conns.enforcers, Log: log}
	}
	secSvc, err := security.New(security.Options{Store: store, Config: cfg.Security, Dispatcher: disp, Logger: log})
	if err != nil {
		return err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		secSvc.Run(retainCtx)
	}()

	var ptr *enrich.PTR
	if cfg.Enrich.PTREnabled {
		ptr = enrich.NewPTR(enrich.PTROptions{TTL: cfg.Enrich.PTRTTL, NegTTL: cfg.Enrich.PTRNegTTL})
		defer ptr.Close()
	}

	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           api.New(api.Options{Config: cfg, Store: store, Logger: log, UI: web.Handler(nil), Security: secSvc, PTR: ptr, Logs: serverLogs}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Server.Listen)
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// retain drops expired daily partitions now and then hourly.
func retain(ctx context.Context, store plugin.Store, days int, log *slog.Logger) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		cutoff := time.Now().UTC().AddDate(0, 0, -days)
		dropped, err := store.PrunePartitions(ctx, cutoff)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Error("retention prune failed", "err", err)
		case len(dropped) > 0:
			log.Info("retention pruned partitions", "tables", dropped)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func tokenCmd(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errBadToken
	}
	fs := flag.NewFlagSet("token "+args[0], flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to the YAML config file")
	kind := fs.String("kind", "", "agent or plugin")
	name := fs.String("name", "", "token name (the agent or plugin identity)")
	id := fs.String("id", "", "token id")
	out := fs.String("out", "", "file to hold the token (ensure)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	store, err := sqlite.Open(ctx, cfg.Storage.Path, sqlite.WithEstateNets(cfg.Network.EstateNets))
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	switch args[0] {
	case "create":
		tok, info, err := store.CreateToken(ctx, plugin.TokenKind(*kind), *name)
		if err != nil {
			return err
		}
		// The plaintext is shown once, on stdout only, never in logs.
		_, err = fmt.Fprintf(stdout, "id: %s\nkind: %s\nname: %s\ntoken: %s\n", info.ID, info.Kind, info.Name, tok)
		return err
	case "ensure":
		return ensureTokenFile(ctx, store, plugin.TokenKind(*kind), *name, *out, stdout)
	case "revoke":
		return store.RevokeToken(ctx, *id)
	}
	return errBadToken
}

// ensureTokenFile makes path hold a valid token of the given kind and name.
// A file whose token already verifies is left alone; otherwise a new token is
// minted and written atomically with mode 0600. The plaintext is never
// printed.
func ensureTokenFile(ctx context.Context, store plugin.Store, kind plugin.TokenKind, name, path string, stdout io.Writer) error {
	if path == "" {
		return errors.New("token ensure: -out is required")
	}
	if kind != plugin.TokenAgent && kind != plugin.TokenPlugin {
		return errors.New("token ensure: -kind must be agent or plugin")
	}
	if name == "" {
		return errors.New("token ensure: -name is required")
	}
	var info plugin.TokenInfo
	ok := false
	if b, err := os.ReadFile(path); err == nil {
		if i, err := store.VerifyToken(ctx, strings.TrimSpace(string(b))); err == nil && i.Kind == kind && i.Name == name {
			info, ok = i, true
		}
	}
	if !ok {
		tok, i, err := store.CreateToken(ctx, kind, name)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(path, []byte(tok+"\n")); err != nil {
			return err
		}
		info = i
	}
	_, err := fmt.Fprintf(stdout, "id: %s\nkind: %s\nname: %s\npath: %s\n", info.ID, info.Kind, info.Name, path)
	return err
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
