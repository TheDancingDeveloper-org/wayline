package security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Enforcer defaults.
const (
	DefaultEnforcerTimeout  = 10 * time.Second
	DefaultEnforcerFailures = 3
	DefaultEnforcerCooldown = time.Minute
	maxEnforcerResponse     = 1 << 20
)

// Enforcer is one registered `type: enforcer` connector: a webhook service
// that applies and lifts decisions. It never follows redirects and never
// logs or returns its bearer token.
type Enforcer struct {
	name      string
	base      string
	token     config.Secret
	mode      string
	scopes    []string
	actions   []string
	http      *http.Client
	threshold int
	cooldown  time.Duration

	mu        sync.Mutex
	failures  int
	openUntil time.Time
	status    plugin.EnforcerStatus
}

// EnforcerOptions are test seams.
type EnforcerOptions struct {
	HTTP *http.Client // nil builds one from the timeout
}

// NewEnforcer builds an Enforcer from connectors.<name> with type: enforcer.
//
// Settings: url (required), mode (enforce or dry_run; default dry_run, so a
// new enforcer changes nothing until the operator says enforce), timeout,
// scopes and actions (comma-separated filters; default everything the
// enforcer reports), allow_insecure_http, failure_threshold, cooldown.
// Secrets: bearer_token (also _env, _file).
func NewEnforcer(name string, c config.Connector, o EnforcerOptions) (*Enforcer, error) {
	e := &Enforcer{name: name, token: c.Secrets["bearer_token"], mode: plugin.EnforcerModeDryRun,
		threshold: DefaultEnforcerFailures, cooldown: DefaultEnforcerCooldown}
	allowInsecure := false
	if v := c.Settings["allow_insecure_http"]; v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("allow_insecure_http must be a boolean")
		}
		allowInsecure = b
	}
	base, err := validateEnforcerURL(c.Settings["url"], allowInsecure)
	if err != nil {
		return nil, err
	}
	e.base = base
	if !e.token.IsSet() {
		return nil, errors.New("an enforcer needs a bearer_token, bearer_token_env or bearer_token_file")
	}
	switch m := c.Settings["mode"]; m {
	case "":
	case plugin.EnforcerModeEnforce, plugin.EnforcerModeDryRun:
		e.mode = m
	default:
		return nil, errors.New("mode must be enforce or dry_run")
	}
	timeout := DefaultEnforcerTimeout
	if v := c.Settings["timeout"]; v != "" {
		if timeout, err = time.ParseDuration(v); err != nil || timeout <= 0 {
			return nil, errors.New("timeout must be a positive duration")
		}
	}
	if v := c.Settings["cooldown"]; v != "" {
		if e.cooldown, err = time.ParseDuration(v); err != nil || e.cooldown <= 0 {
			return nil, errors.New("cooldown must be a positive duration")
		}
	}
	if v := c.Settings["failure_threshold"]; v != "" {
		if e.threshold, err = strconv.Atoi(v); err != nil || e.threshold < 1 {
			return nil, errors.New("failure_threshold must be a positive integer")
		}
	}
	if e.scopes, err = csvOf(c.Settings["scopes"], plugin.ValidScope, "scopes"); err != nil {
		return nil, err
	}
	if e.actions, err = csvOf(c.Settings["actions"], func(a string) bool { return a == plugin.ActionBlock || a == plugin.ActionChallenge }, "actions"); err != nil {
		return nil, err
	}
	e.http = o.HTTP
	if e.http == nil {
		e.http = &http.Client{Timeout: timeout}
	}
	// Never follow a redirect: it could carry the bearer token elsewhere.
	hc := *e.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e.http = &hc
	e.status = plugin.EnforcerStatus{Name: name, Mode: e.mode, Scopes: slices.Clone(e.scopes), Actions: slices.Clone(e.actions)}
	if e.status.Scopes == nil {
		e.status.Scopes = []string{}
	}
	if e.status.Actions == nil {
		e.status.Actions = []string{}
	}
	return e, nil
}

func csvOf(v string, valid func(string) bool, field string) ([]string, error) {
	var out []string
	for s := range strings.SplitSeq(v, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if !valid(s) {
			return nil, fmt.Errorf("%s: unknown value %q", field, s)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

func validateEnforcerURL(raw string, allowInsecure bool) (string, error) {
	if raw == "" {
		return "", errors.New("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("url must be an absolute http(s) URL without credentials, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecure && !isLoopbackHost(u.Hostname()) {
			return "", errors.New("url must use https unless it is loopback or allow_insecure_http is true")
		}
	default:
		return "", errors.New("url must use http or https")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Name is the connector name.
func (e *Enforcer) Name() string { return e.name }

// Mode is enforce or dry_run.
func (e *Enforcer) Mode() string { return e.mode }

// Supports reports whether the enforcer accepts the decision's scope and
// action, from the operator's filters and what it last reported.
func (e *Enforcer) Supports(d plugin.SecurityDecision) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return (len(e.scopes) == 0 || slices.Contains(e.scopes, d.Scope)) &&
		(len(e.actions) == 0 || slices.Contains(e.actions, d.Action))
}

func (e *Enforcer) allow(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !now.Before(e.openUntil)
}

func (e *Enforcer) record(err error, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := now
	e.status.LastChecked = &t
	if err == nil {
		e.failures = 0
		e.openUntil = time.Time{}
		e.status.LastError = ""
		return
	}
	e.status.LastError = err.Error()
	e.failures++
	if e.failures >= e.threshold {
		e.openUntil = now.Add(e.cooldown)
	}
}

// errCircuitOpen is reported while an enforcer's breaker is open.
var errCircuitOpen = errors.New("circuit open after repeated failures")

// call sends one request. Errors name the enforcer's path and status only:
// never the URL, a header or a response body.
func (e *Enforcer) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return errors.New("encode request")
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.base+path, rd)
	if err != nil {
		return errors.New("bad request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token.Reveal())
	resp, err := e.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s %s: %w", method, path, ctx.Err())
		}
		return fmt.Errorf("%s %s: transport error", method, path)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEnforcerResponse)).Decode(out); err != nil {
		return fmt.Errorf("%s %s: invalid JSON response", method, path)
	}
	return nil
}

// Dispatcher calls the registered enforcers and records what each did.
type Dispatcher struct {
	Store     plugin.SecurityStore
	Enforcers []*Enforcer
	Log       *slog.Logger
	Now       func() time.Time
}

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *Dispatcher) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.Default()
}

// Len is the number of registered enforcers.
func (d *Dispatcher) Len() int {
	if d == nil {
		return 0
	}
	return len(d.Enforcers)
}

// Enforcing reports whether any registered enforcer really enforces. With
// none, a decision is only a record: it is Simulated.
func (d *Dispatcher) Enforcing() bool {
	if d == nil {
		return false
	}
	for _, e := range d.Enforcers {
		if e.mode == plugin.EnforcerModeEnforce {
			return true
		}
	}
	return false
}

// EnforceAll sends dec to every enforcer that supports it and stores one
// receipt per enforcer. A failing enforcer never stops the others.
func (d *Dispatcher) EnforceAll(ctx context.Context, dec plugin.SecurityDecision) []plugin.EnforcementReceipt {
	if d == nil {
		return nil
	}
	ttl := 0 // permanent: the enforcer keeps it until revoked
	if !dec.Permanent() {
		ttl = max(int(dec.ExpiresAt.Sub(dec.CreatedAt).Seconds()), 1)
	}
	out := []plugin.EnforcementReceipt{}
	for _, e := range d.Enforcers {
		if !e.Supports(dec) {
			continue
		}
		rc := plugin.EnforcementReceipt{DecisionID: dec.ID, Enforcer: e.name, UpdatedAt: d.now()}
		if !e.allow(d.now()) {
			rc.Status, rc.Error = plugin.ReceiptFailed, errCircuitOpen.Error()
		} else {
			req := plugin.EnforceRequest{DecisionID: dec.ID, Target: dec.Target, Scope: dec.Scope, Action: dec.Action,
				TTLSec: ttl, Reason: dec.Reason, Category: dec.Category, DryRun: e.mode == plugin.EnforcerModeDryRun}
			var resp plugin.EnforceResponse
			err := e.call(ctx, http.MethodPost, "/enforce", req, &resp)
			e.record(err, d.now())
			switch {
			case err != nil:
				rc.Status, rc.Error = plugin.ReceiptFailed, err.Error()
			case req.DryRun:
				rc.Status, rc.ExternalID = plugin.ReceiptDryRun, resp.ExternalID
			case !resp.Applied:
				rc.Status, rc.Error = plugin.ReceiptFailed, "enforcer did not apply the decision"
			default:
				rc.Status, rc.ExternalID = plugin.ReceiptApplied, resp.ExternalID
			}
		}
		if err := d.Store.PutReceipt(ctx, rc); err != nil {
			d.log().Error("store receipt failed", "enforcer", e.name, "err", err)
		}
		out = append(out, rc)
	}
	return out
}

// RevokeAll lifts dec on every enforcer that applied it. A receipt turns
// revoked only once the enforcer confirms; a failure leaves it applied with
// the error, so the next sweep retries. It reports whether every enforcer is
// now clear.
func (d *Dispatcher) RevokeAll(ctx context.Context, dec plugin.SecurityDecision) bool {
	if d == nil {
		return true
	}
	rcs, err := d.Store.ListReceipts(ctx, dec.ID)
	if err != nil {
		d.log().Error("list receipts failed", "decision", dec.ID, "err", err)
		return false
	}
	allClear := true
	for _, rc := range rcs {
		switch rc.Status {
		case plugin.ReceiptDryRun:
			// Nothing was applied; just close the receipt.
			rc.Status, rc.Error = plugin.ReceiptRevoked, ""
		case plugin.ReceiptApplied:
			e := d.byName(rc.Enforcer)
			if e == nil {
				rc.Error = "enforcer is no longer registered"
				allClear = false
				break
			}
			if !e.allow(d.now()) {
				rc.Error = errCircuitOpen.Error()
				allClear = false
				break
			}
			var resp plugin.RevokeResponse
			err := e.call(ctx, http.MethodPost, "/revoke",
				plugin.RevokeRequest{DecisionID: dec.ID, Target: dec.Target, ExternalID: rc.ExternalID}, &resp)
			e.record(err, d.now())
			switch {
			case err != nil:
				rc.Error = err.Error()
				allClear = false
			case !resp.Revoked:
				rc.Error = "enforcer did not confirm the revoke"
				allClear = false
			default:
				rc.Status, rc.Error = plugin.ReceiptRevoked, ""
			}
		default:
			continue
		}
		rc.UpdatedAt = d.now()
		if err := d.Store.PutReceipt(ctx, rc); err != nil {
			d.log().Error("store receipt failed", "enforcer", rc.Enforcer, "err", err)
			allClear = false
		}
	}
	return allClear
}

func (d *Dispatcher) byName(name string) *Enforcer {
	for _, e := range d.Enforcers {
		if e.name == name {
			return e
		}
	}
	return nil
}

// PollStatus asks every enforcer for its status, updates what the server
// knows about it, and returns the result.
func (d *Dispatcher) PollStatus(ctx context.Context) []plugin.EnforcerStatus {
	if d == nil {
		return []plugin.EnforcerStatus{}
	}
	var wg sync.WaitGroup
	for _, e := range d.Enforcers {
		wg.Go(func() {
			if !e.allow(d.now()) {
				return
			}
			var resp plugin.EnforcerStatusResponse
			err := e.call(ctx, http.MethodGet, "/status", nil, &resp)
			e.record(err, d.now())
			e.mu.Lock()
			defer e.mu.Unlock()
			if err != nil {
				e.status.Healthy = false
				return
			}
			e.status.Healthy = resp.Healthy
			e.status.ActiveCount = resp.ActiveCount
			e.status.Description = cleanDescription(resp.Description)
			if len(e.scopes) == 0 {
				e.status.Scopes = nonNil(resp.Scopes)
			}
			if len(e.actions) == 0 {
				e.status.Actions = nonNil(resp.Actions)
			}
			if !resp.Healthy {
				e.status.LastError = "enforcer reports itself unhealthy"
			}
		})
	}
	wg.Wait()
	return d.Statuses()
}

// cleanDescription strips control characters and bounds the length of a
// plugin-reported description.
func cleanDescription(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// Statuses returns the last known status of every enforcer, by name.
func (d *Dispatcher) Statuses() []plugin.EnforcerStatus {
	out := []plugin.EnforcerStatus{}
	if d == nil {
		return out
	}
	for _, e := range d.Enforcers {
		e.mu.Lock()
		st := e.status
		st.Scopes, st.Actions = nonNil(st.Scopes), nonNil(st.Actions)
		e.mu.Unlock()
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b plugin.EnforcerStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// ExpireDecisions marks decisions past their expiry as expired and lifts them
// on every enforcer that applied them, then retries any earlier revoke an
// enforcer did not confirm. It returns the decisions it expired.
func (d *Dispatcher) ExpireDecisions(ctx context.Context) ([]plugin.SecurityDecision, error) {
	expired, err := d.Store.ExpireDecisions(ctx)
	if err != nil {
		return nil, err
	}
	for _, dec := range expired {
		d.RevokeAll(ctx, dec)
	}
	pending, err := d.Store.PendingRevokes(ctx, 200)
	if err != nil {
		return expired, err
	}
	for _, dec := range pending {
		// Decisions just expired were tried above; trying again now would
		// double the calls to a failing enforcer.
		if slices.ContainsFunc(expired, func(e plugin.SecurityDecision) bool { return e.ID == dec.ID }) {
			continue
		}
		d.RevokeAll(ctx, dec)
	}
	return expired, nil
}
