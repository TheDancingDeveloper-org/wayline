// Command cadastre is a Wayline pull-webhook plugin that annotates entities
// from a host/service inventory.
//
// Environment:
//
//	LISTEN                      listen address (default 127.0.0.1:9101)
//	CADASTRE_URL                HTTP JSON inventory endpoint, or
//	CADASTRE_FILE               local YAML inventory file
//	CADASTRE_TOKEN_FILE         file holding the inventory endpoint bearer token
//	CADASTRE_TOKEN_ENV          name of the variable holding that token
//	CADASTRE_TTL                inventory cache lifetime (default 5m)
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

// tokenFrom reads a token from a file, else from the environment variable
// that envName names. It returns an unset token when neither is configured.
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

func loaderFromEnv() (Loader, error) {
	file, raw := os.Getenv("CADASTRE_FILE"), os.Getenv("CADASTRE_URL")
	switch {
	case file != "" && raw != "":
		return nil, errors.New("set only one of CADASTRE_FILE and CADASTRE_URL")
	case file != "":
		return FileLoader{Path: file}, nil
	case raw != "":
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("CADASTRE_URL must be an absolute http(s) URL without credentials")
		}
		tok, err := tokenFrom(os.Getenv("CADASTRE_TOKEN_FILE"), os.Getenv("CADASTRE_TOKEN_ENV"))
		if err != nil {
			return nil, err
		}
		return HTTPLoader{URL: raw, Token: tok}, nil
	}
	return nil, errors.New("set CADASTRE_FILE or CADASTRE_URL")
}

func main() {
	if err := run(); err != nil {
		slog.Error("cadastre plugin stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	loader, err := loaderFromEnv()
	if err != nil {
		return err
	}
	ttl := 5 * time.Minute
	if v := strings.TrimSpace(os.Getenv("CADASTRE_TTL")); v != "" {
		if ttl, err = time.ParseDuration(v); err != nil || ttl <= 0 {
			return errors.New("CADASTRE_TTL must be a positive duration")
		}
	}
	tok, err := tokenFrom(os.Getenv("PLUGIN_BEARER_TOKEN_FILE"), os.Getenv("PLUGIN_BEARER_TOKEN_ENV"))
	if err != nil {
		return err
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9101"
	}
	p := &Plugin{Loader: loader, TTL: ttl}
	srv := &http.Server{
		Addr:              addr,
		Handler:           &pluginsdk.EnricherHandler{Token: tok, Syncer: p, Enricher: p},
		ReadHeaderTimeout: 5 * time.Second,
	}
	slog.Info("cadastre plugin listening", "addr", addr)
	return srv.ListenAndServe()
}
