// Command egressy is a Wayline pull-webhook plugin that badges entities
// enrolled in an Egressy VPN gateway.
//
// Environment:
//
//	LISTEN                      listen address (default 127.0.0.1:9102)
//	EGRESSY_URL                 Egressy base URL (required)
//	EGRESSY_PUBLIC_URL          optional URL for the "egressy" deep link
//	EGRESSY_TOKEN_FILE          optional file holding an Egressy bearer token
//	EGRESSY_TOKEN_ENV           optional name of the variable holding it
//	EGRESSY_TTL                 status cache lifetime (default 15s)
//	PLUGIN_BEARER_TOKEN_FILE    file holding the token Wayline must present
//	PLUGIN_BEARER_TOKEN_ENV     name of the variable holding that token
package main

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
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

func main() {
	if err := run(); err != nil {
		slog.Error("egressy plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	raw := os.Getenv("EGRESSY_URL")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("EGRESSY_URL must be an absolute http(s) URL without credentials")
	}
	upstream, err := tokenFrom(os.Getenv("EGRESSY_TOKEN_FILE"), os.Getenv("EGRESSY_TOKEN_ENV"))
	if err != nil {
		return err
	}
	ttl := 15 * time.Second
	if v := strings.TrimSpace(os.Getenv("EGRESSY_TTL")); v != "" {
		if ttl, err = time.ParseDuration(v); err != nil || ttl <= 0 {
			return errors.New("EGRESSY_TTL must be a positive duration")
		}
	}
	tok, err := tokenFrom(os.Getenv("PLUGIN_BEARER_TOKEN_FILE"), os.Getenv("PLUGIN_BEARER_TOKEN_ENV"))
	if err != nil {
		return err
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9102"
	}
	enr := &Enricher{
		Fetcher:   HTTPFetcher{BaseURL: raw, Token: upstream},
		PublicURL: os.Getenv("EGRESSY_PUBLIC_URL"),
		TTL:       ttl,
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           &pluginsdk.EnricherHandler{Token: tok, Syncer: enr, Enricher: enr},
		ReadHeaderTimeout: 5 * time.Second,
	}
	slog.Info("egressy plugin listening", "addr", addr)
	return srv.ListenAndServe()
}
