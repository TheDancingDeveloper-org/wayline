package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	// Version is reported by GET /status.
	Version = "1.1.0"

	maxLAPIBody  = 1 << 20
	jwtSkew      = 30 * time.Second
	jwtFallback  = 4 * time.Minute
	errReadOnly  = "crowdsec enforcement is disabled (read-only); set CROWDSEC_ENFORCE_ENABLED=true to enable it"
	scenarioBase = "wayline/"
)

var errUnauthorized = errors.New("crowdsec LAPI: unauthorized")

// CheckTarget is the defense-in-depth guard run before any LAPI write. It
// refuses private, loopback, CGNAT/Tailscale, link-local, multicast and
// reserved space, and CIDRs wider than /24 (IPv4) or /48 (IPv6).
func CheckTarget(target string) error {
	canon, scope, err := plugin.ParseTarget(target)
	if err != nil {
		return err
	}
	if canon != target {
		return errors.New("target must be a canonical IP or CIDR")
	}
	var addr netip.Addr
	if scope == plugin.ScopeCIDR {
		p, err := netip.ParsePrefix(canon)
		if err != nil {
			return errors.New("target is not a valid IP or CIDR")
		}
		if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48) {
			return errors.New("refusing a CIDR wider than /24 (IPv4) or /48 (IPv6)")
		}
		addr = p.Addr()
	} else if addr, err = netip.ParseAddr(canon); err != nil {
		return errors.New("target is not a valid IP or CIDR")
	}
	if !isPublic(addr) {
		return errors.New("refusing a private, loopback, CGNAT, link-local, multicast or reserved target")
	}
	return nil
}

var (
	cgnat    = netip.MustParsePrefix("100.64.0.0/10")
	reserved = netip.MustParsePrefix("240.0.0.0/4")
	zeroNet  = netip.MustParsePrefix("0.0.0.0/8")
)

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsPrivate(), a.IsMulticast(),
		a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast():
		return false
	case a.Is4() && (cgnat.Contains(a) || reserved.Contains(a) || zeroNet.Contains(a)):
		return false
	}
	return true
}

// LAPIEnforcer applies Wayline decisions to a CrowdSec Local API with watcher
// (machine) credentials. It implements pluginsdk.Enforcer. Its errors never
// carry the URL, the machine password or the JWT.
type LAPIEnforcer struct {
	BaseURL   string
	Login     string
	Password  pluginsdk.Token
	Simulated bool
	HTTP      *http.Client
	// Active reports how many Wayline-origin decisions are active, for
	// Status. Nil reports zero.
	Active func(ctx context.Context) int
	Now    func() time.Time

	mu     sync.Mutex
	jwt    pluginsdk.Token
	jwtExp time.Time
}

func (e *LAPIEnforcer) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *LAPIEnforcer) httpClient() *http.Client {
	if e.HTTP != nil {
		return e.HTTP
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// send performs one request and returns the status and a bounded body.
func (e *LAPIEnforcer) send(ctx context.Context, method, path string, q url.Values, body any, jwt pluginsdk.Token) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, errors.New("crowdsec LAPI: cannot encode request")
		}
		rd = bytes.NewReader(b)
	}
	u := strings.TrimRight(e.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, errors.New("bad CrowdSec LAPI URL")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if jwt.IsSet() {
		jwt.Authorize(req)
	}
	resp, err := e.httpClient().Do(req)
	if err != nil {
		return 0, nil, errors.New("crowdsec LAPI request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLAPIBody))
	if err != nil {
		return 0, nil, errors.New("crowdsec LAPI: cannot read response")
	}
	return resp.StatusCode, b, nil
}

// token returns a cached JWT, logging in when it is missing or about to
// expire. force discards the cache first (after a 401).
func (e *LAPIEnforcer) token(ctx context.Context, force bool) (pluginsdk.Token, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !force && e.jwt.IsSet() && e.now().Add(jwtSkew).Before(e.jwtExp) {
		return e.jwt, nil
	}
	e.jwt = pluginsdk.Token{}
	body := map[string]any{"machine_id": e.Login, "password": e.Password.Reveal(), "scenarios": []string{}}
	status, b, err := e.send(ctx, http.MethodPost, "/v1/watchers/login", nil, body, pluginsdk.Token{})
	if err != nil {
		return pluginsdk.Token{}, err
	}
	if status != http.StatusOK {
		return pluginsdk.Token{}, fmt.Errorf("crowdsec LAPI login: HTTP %d", status)
	}
	var out struct {
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	if json.Unmarshal(b, &out) != nil || out.Token == "" {
		return pluginsdk.Token{}, errors.New("crowdsec LAPI login: invalid response")
	}
	exp, err := time.Parse(time.RFC3339, out.Expire)
	if err != nil {
		exp = e.now().Add(jwtFallback)
	}
	e.jwt, e.jwtExp = pluginsdk.NewToken(out.Token), exp
	return e.jwt, nil
}

// do calls the LAPI with a JWT, logging in again once on a 401.
func (e *LAPIEnforcer) do(ctx context.Context, method, path string, q url.Values, body any) (int, []byte, error) {
	for attempt := 0; ; attempt++ {
		jwt, err := e.token(ctx, attempt > 0)
		if err != nil {
			return 0, nil, err
		}
		status, b, err := e.send(ctx, method, path, q, body, jwt)
		if err != nil {
			return 0, nil, err
		}
		if status == http.StatusUnauthorized {
			if attempt == 0 {
				continue
			}
			return status, b, errUnauthorized
		}
		return status, b, nil
	}
}

// Status implements pluginsdk.Enforcer. It is healthy only when the watcher
// credentials log in.
func (e *LAPIEnforcer) Status(ctx context.Context) (plugin.EnforcerStatusResponse, error) {
	st := plugin.EnforcerStatusResponse{
		Scopes:      []string{plugin.ScopeIP, plugin.ScopeCIDR},
		Actions:     []string{plugin.ActionBlock, plugin.ActionChallenge},
		Version:     Version,
		Description: "CrowdSec LAPI bans (origin: " + waylineOrigin + ")",
	}
	if _, err := e.token(ctx, false); err != nil {
		return st, err
	}
	st.Healthy = true
	if e.Active != nil {
		st.ActiveCount = e.Active(ctx)
	}
	return st, nil
}

func cleanText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

func lapiScope(scope string) string {
	if scope == plugin.ScopeCIDR {
		return "Range"
	}
	return "Ip"
}

// Enforce implements pluginsdk.Enforcer.
func (e *LAPIEnforcer) Enforce(ctx context.Context, req plugin.EnforceRequest) (plugin.EnforceResponse, error) {
	if err := CheckTarget(req.Target); err != nil {
		return plugin.EnforceResponse{}, err
	}
	var typ string
	switch req.Action {
	case plugin.ActionBlock:
		typ = "ban"
	case plugin.ActionChallenge:
		typ = "captcha"
	default:
		return plugin.EnforceResponse{}, errors.New("unsupported action")
	}
	ttl := time.Duration(req.TTLSec) * time.Second
	now := e.now().UTC()
	// The LAPI needs a duration on every decision, so a permanent request
	// (ttl_sec 0) is sent as ten years: it never lapses before Wayline
	// revokes it, and Wayline reports no expiry for it.
	var respExp *time.Time
	if req.TTLSec > 0 {
		t := now.Add(ttl)
		respExp = &t
	} else {
		ttl = PermanentDuration
	}
	exp := now.Add(ttl)
	if req.DryRun {
		return plugin.EnforceResponse{DryRun: true, ExpiresAt: respExp}, nil
	}
	category := cleanText(req.Category, 64)
	if category == "" {
		category = typ
	}
	scenario := scenarioBase + category
	scope := lapiScope(req.Scope)
	msg := cleanText("wayline:"+req.DecisionID+" "+req.Reason, 512)
	start, stop := now.Format(time.RFC3339), exp.Format(time.RFC3339)
	alert := map[string]any{
		"scenario": scenario, "scenario_hash": "", "scenario_version": "", "message": msg,
		"events_count": 1, "events": []any{}, "capacity": 0, "leakspeed": "0s",
		"simulated": e.Simulated, "start_at": start, "stop_at": stop,
		"source": map[string]any{"scope": scope, "value": req.Target},
		"decisions": []map[string]any{{
			"origin": waylineOrigin, "type": typ, "scope": scope, "value": req.Target,
			"duration": lapiDuration(req.TTLSec, ttl), "scenario": scenario, "simulated": e.Simulated,
			"start_at": start, "stop_at": stop,
		}},
	}
	status, b, err := e.do(ctx, http.MethodPost, "/v1/alerts", nil, []any{alert})
	if err != nil {
		return plugin.EnforceResponse{}, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return plugin.EnforceResponse{}, fmt.Errorf("crowdsec LAPI: create alert: HTTP %d", status)
	}
	// POST /v1/alerts answers with alert IDs; the decision ID is on the alert.
	var alertIDs []string
	_ = json.Unmarshal(b, &alertIDs)
	extID := ""
	if len(alertIDs) > 0 {
		extID = e.decisionID(ctx, alertIDs[0])
	}
	return plugin.EnforceResponse{Applied: true, ExternalID: extID, ExpiresAt: respExp}, nil
}

// decisionID reads the first decision of an alert, or "" when it cannot.
// Revoke then falls back to the target.
func (e *LAPIEnforcer) decisionID(ctx context.Context, alertID string) string {
	if _, err := strconv.ParseUint(alertID, 10, 64); err != nil {
		return ""
	}
	status, b, err := e.do(ctx, http.MethodGet, "/v1/alerts/"+alertID, nil, nil)
	if err != nil || status != http.StatusOK {
		return ""
	}
	var a struct {
		Decisions []struct {
			ID int64 `json:"id"`
		} `json:"decisions"`
	}
	if json.Unmarshal(b, &a) != nil || len(a.Decisions) == 0 || a.Decisions[0].ID <= 0 {
		return ""
	}
	return strconv.FormatInt(a.Decisions[0].ID, 10)
}

// Revoke implements pluginsdk.Enforcer. A numeric ExternalID deletes that
// decision; otherwise decisions Wayline created for the target are deleted
// (the origin filter keeps operator and community decisions safe).
func (e *LAPIEnforcer) Revoke(ctx context.Context, req plugin.RevokeRequest) (plugin.RevokeResponse, error) {
	var (
		status int
		err    error
	)
	if _, perr := strconv.ParseUint(req.ExternalID, 10, 64); perr == nil && req.ExternalID != "" {
		status, _, err = e.do(ctx, http.MethodDelete, "/v1/decisions/"+req.ExternalID, nil, nil)
	} else {
		canon, scope, perr := plugin.ParseTarget(req.Target)
		if perr != nil {
			return plugin.RevokeResponse{}, perr
		}
		key := "ip"
		if scope == plugin.ScopeCIDR {
			key = "range"
		}
		q := url.Values{key: {canon}, "origin": {waylineOrigin}}
		status, _, err = e.do(ctx, http.MethodDelete, "/v1/decisions", q, nil)
	}
	if err != nil {
		return plugin.RevokeResponse{}, err
	}
	if status == http.StatusOK || status == http.StatusNoContent || status == http.StatusNotFound {
		return plugin.RevokeResponse{Revoked: true}, nil
	}
	return plugin.RevokeResponse{}, fmt.Errorf("crowdsec LAPI: delete decision: HTTP %d", status)
}

// NewHandler serves /sync and /enrich (always) and the enforcer routes
// /status, /enforce and /revoke. With enf nil the enforcer routes are
// read-only: /status reports healthy with no actions, and /enforce and
// /revoke answer 501. The enforcer routes always require tok; an unset token
// refuses them.
func NewHandler(p *Plugin, enf pluginsdk.Enforcer, tok pluginsdk.Token) http.Handler {
	enricher := &pluginsdk.EnricherHandler{Token: tok, Syncer: p, Enricher: p}
	var enforcer http.Handler
	if enf != nil {
		enforcer = &pluginsdk.EnforcerHandler{Enforcer: enf, Token: tok}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status", "/enforce", "/revoke":
		default:
			enricher.ServeHTTP(w, r)
			return
		}
		if enforcer != nil {
			enforcer.ServeHTTP(w, r)
			return
		}
		if !tok.IsSet() || !tok.MatchesRequest(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wayline-enforcer"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if r.URL.Path == "/status" && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, plugin.EnforcerStatusResponse{Healthy: true, Version: Version})
			return
		}
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": errReadOnly})
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// waylineActive counts the active decisions Wayline's enforcer created.
func (p *Plugin) waylineActive(ctx context.Context) int {
	return len(p.current(ctx).ordered(func(d Decision) bool { return strings.EqualFold(d.Origin, waylineOrigin) }))
}

// PermanentDuration is the lifetime sent to the LAPI for a permanent decision
// (ten years).
const PermanentDuration = 87600 * time.Hour

// lapiDuration is the LAPI duration string: the plain ttl, or "87600h" for a
// permanent decision.
func lapiDuration(ttlSec int, ttl time.Duration) string {
	if ttlSec <= 0 {
		return fmt.Sprintf("%dh", int64(PermanentDuration/time.Hour))
	}
	return ttl.String()
}
