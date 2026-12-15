package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	fetchTimeout = 15 * time.Second
	userAgent    = "wayline-plugin-falco-rules"
)

// upstreamURLs are the rulesets used when no directory, file or URL is set.
var upstreamURLs = []string{
	"https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml",
	"https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco-incubating_rules.yaml",
	"https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco-sandbox_rules.yaml",
}

// Fetcher downloads rules files with conditional requests and keeps the last
// good copy of each, so a failed refresh never drops a ruleset.
type Fetcher struct {
	URLs   []string
	Client *http.Client // nil uses a client with a 15s timeout

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	etag string
	data []byte
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: fetchTimeout}
}

// Fetch refreshes every URL. It returns the current copy of each file that
// has one and an error per URL that failed. Errors never carry the URL query.
func (f *Fetcher) Fetch(ctx context.Context) ([]SourceFile, []error) {
	var out []SourceFile
	var errs []error
	for _, u := range f.URLs {
		data, err := f.fetchOne(ctx, u)
		if err != nil {
			errs = append(errs, err)
		}
		if data != nil {
			out = append(out, SourceFile{Collection: collectionOf(u), Data: data})
		}
	}
	return out, errs
}

func (f *Fetcher) fetchOne(ctx context.Context, raw string) ([]byte, error) {
	name := collectionOf(raw)
	f.mu.Lock()
	if f.cache == nil {
		f.cache = map[string]cached{}
	}
	prev := f.cache[raw]
	f.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return prev.data, fmt.Errorf("rules URL %s: bad request", name)
	}
	req.Header.Set("User-Agent", userAgent)
	if prev.etag != "" {
		req.Header.Set("If-None-Match", prev.etag)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return prev.data, fmt.Errorf("rules URL %s: transport error", name)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNotModified:
		if prev.data == nil {
			return nil, fmt.Errorf("rules URL %s: unexpected 304", name)
		}
		return prev.data, nil
	case http.StatusOK:
	default:
		return prev.data, fmt.Errorf("rules URL %s: HTTP %d", name, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFileBytes+1))
	if err != nil {
		return prev.data, fmt.Errorf("rules URL %s: read error", name)
	}
	if len(b) > maxFileBytes {
		return prev.data, fmt.Errorf("rules URL %s: larger than %d bytes", name, maxFileBytes)
	}
	f.mu.Lock()
	f.cache[raw] = cached{etag: resp.Header.Get("ETag"), data: b}
	f.mu.Unlock()
	return b, nil
}

// validateURL accepts only absolute https URLs without credentials.
func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("rules URLs must be absolute https URLs without credentials")
	}
	return nil
}
