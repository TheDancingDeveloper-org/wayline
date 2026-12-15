// Package main implements a Wayline enforcer plugin for Cloudflare. It applies
// block and challenge decisions either as items of an account-level Custom IP
// List (one WAF custom rule then matches the list across every zone) or as
// zone / account IP Access Rules. It uses only the standard library and the
// Cloudflare API v4.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	// Version is reported by GET /status.
	Version = "1.0.0"

	defaultAPIBase = "https://api.cloudflare.com/client/v4"
	maxResponse    = 4 << 20
	notePrefix     = "wayline:"
	maxComment     = 400

	// ModeList and ModeAccessRule are the two Cloudflare modes.
	ModeList       = "list"
	ModeAccessRule = "access_rule"

	cfDuplicateRule = 10009 // firewallaccessrules.api.duplicate_of_existing
)

var hexID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Config is the plugin's environment configuration.
type Config struct {
	APIBase   string
	Token     pluginsdk.Token
	Mode      string
	AccountID string
	ZoneID    string
	ListID    string
	ListName  string
	BlockMode string // Cloudflare mode used for Wayline "block" (access_rule mode)
	DryRun    bool
	CAFile    string
}

func tokenFrom(file, envName string, getenv func(string) string) (pluginsdk.Token, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return pluginsdk.Token{}, errors.New("cannot read token file")
		}
		return pluginsdk.NewToken(string(b)), nil
	}
	if envName != "" {
		return pluginsdk.NewToken(getenv(envName)), nil
	}
	return pluginsdk.Token{}, nil
}

// LoadConfig reads and validates the CLOUDFLARE_* environment.
func LoadConfig(getenv func(string) string) (Config, error) {
	var c Config
	c.APIBase = strings.TrimRight(strings.TrimSpace(getenv("CLOUDFLARE_API_BASE")), "/")
	if c.APIBase == "" {
		c.APIBase = defaultAPIBase
	}
	u, err := url.Parse(c.APIBase)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return c, errors.New("CLOUDFLARE_API_BASE must be an absolute http(s) URL without credentials")
	}
	envName := getenv("CLOUDFLARE_WAF_TOKEN_ENV")
	if envName == "" && getenv("CLOUDFLARE_WAF_TOKEN_FILE") == "" {
		envName = "CLOUDFLARE_WAF_TOKEN"
	}
	if c.Token, err = tokenFrom(getenv("CLOUDFLARE_WAF_TOKEN_FILE"), envName, getenv); err != nil {
		return c, err
	}
	if !c.Token.IsSet() {
		return c, errors.New("a Cloudflare API token is required (CLOUDFLARE_WAF_TOKEN_FILE or CLOUDFLARE_WAF_TOKEN_ENV)")
	}
	c.AccountID = strings.TrimSpace(getenv("CLOUDFLARE_ACCOUNT_ID"))
	c.ZoneID = strings.TrimSpace(getenv("CLOUDFLARE_ZONE_ID"))
	c.ListID = strings.TrimSpace(getenv("CLOUDFLARE_LIST_ID"))
	c.ListName = strings.TrimSpace(getenv("CLOUDFLARE_LIST_NAME"))
	for _, id := range []string{c.AccountID, c.ZoneID, c.ListID} {
		if id != "" && !hexID.MatchString(id) {
			return c, errors.New("cloudflare account, zone and list IDs must be 32 lowercase hex characters")
		}
	}
	c.CAFile = getenv("CLOUDFLARE_CA_FILE")

	c.Mode = strings.ToLower(strings.TrimSpace(getenv("CLOUDFLARE_MODE")))
	if c.Mode == "" {
		if c.ZoneID == "" && (c.ListID != "" || c.ListName != "") {
			c.Mode = ModeList
		} else {
			c.Mode = ModeAccessRule
		}
	}
	switch c.Mode {
	case ModeList:
		if c.AccountID == "" {
			return c, errors.New("list mode requires CLOUDFLARE_ACCOUNT_ID")
		}
		if c.ListID == "" && c.ListName == "" {
			return c, errors.New("list mode requires CLOUDFLARE_LIST_ID or CLOUDFLARE_LIST_NAME")
		}
	case ModeAccessRule:
		if c.ZoneID == "" && c.AccountID == "" {
			return c, errors.New("access_rule mode requires CLOUDFLARE_ZONE_ID or CLOUDFLARE_ACCOUNT_ID")
		}
	default:
		return c, errors.New("CLOUDFLARE_MODE must be list or access_rule")
	}

	c.BlockMode = strings.ToLower(strings.TrimSpace(getenv("CLOUDFLARE_BLOCK_MODE")))
	if c.BlockMode == "" {
		c.BlockMode = "block"
	}
	switch c.BlockMode {
	case "block", "challenge", "managed_challenge", "js_challenge":
	default:
		return c, errors.New("CLOUDFLARE_BLOCK_MODE must be block, challenge, managed_challenge or js_challenge")
	}
	if v := strings.TrimSpace(getenv("CLOUDFLARE_DRY_RUN")); v != "" {
		if c.DryRun, err = strconv.ParseBool(v); err != nil {
			return c, errors.New("CLOUDFLARE_DRY_RUN must be a boolean")
		}
	}
	return c, nil
}

// NewHTTPClient builds the Cloudflare HTTP client. It never follows
// redirects, so the token cannot be forwarded to another host.
func NewHTTPClient(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pool, err := loadCA(caFile)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// CheckTarget is the defense-in-depth guard run before any upstream call.
// It refuses private, loopback, CGNAT/Tailscale, link-local, multicast and
// unspecified space, and CIDRs wider than /24 (IPv4) or /48 (IPv6).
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

// apiError is a Cloudflare failure. It never carries the token or URL.
type apiError struct {
	Status int
	Code   int
	Msg    string
}

func (e *apiError) Error() string {
	s := fmt.Sprintf("cloudflare: HTTP %d", e.Status)
	if e.Code != 0 {
		s += fmt.Sprintf(" code %d", e.Code)
	}
	if e.Msg != "" {
		s += ": " + e.Msg
	}
	return s
}

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		TotalCount int `json:"total_count"`
	} `json:"result_info"`
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// clean drops control characters so a reason cannot break a log line or
// note, and bounds its length.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return truncate(strings.TrimSpace(s), n)
}

// Enforcer applies Wayline decisions on Cloudflare. It implements
// pluginsdk.Enforcer.
type Enforcer struct {
	Cfg  Config
	HTTP *http.Client
	Now  func() time.Time

	mu     sync.Mutex
	listID string
}

// NewEnforcer builds the Enforcer for cfg.
func NewEnforcer(cfg Config) (*Enforcer, error) {
	hc, err := NewHTTPClient(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	return &Enforcer{Cfg: cfg, HTTP: hc, listID: cfg.ListID}, nil
}

func (e *Enforcer) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Enforcer) call(ctx context.Context, method, path string, q url.Values, body any) (envelope, error) {
	var env envelope
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return env, errors.New("cloudflare: cannot encode request")
		}
		rd = bytes.NewReader(b)
	}
	u := e.Cfg.APIBase + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return env, errors.New("cloudflare: bad request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	e.Cfg.Token.Authorize(req)
	hc := e.HTTP
	if hc == nil {
		return env, errors.New("cloudflare: no HTTP client")
	}
	resp, err := hc.Do(req)
	if err != nil {
		// A url.Error embeds the URL; report neither it nor the cause.
		return env, errors.New("cloudflare: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return env, errors.New("cloudflare: cannot read response")
	}
	jerr := json.Unmarshal(raw, &env)
	if resp.StatusCode < 200 || resp.StatusCode > 299 || (jerr == nil && !env.Success) {
		ae := &apiError{Status: resp.StatusCode}
		if jerr == nil && len(env.Errors) > 0 {
			ae.Code, ae.Msg = env.Errors[0].Code, clean(env.Errors[0].Message, 200)
		}
		return env, ae
	}
	if jerr != nil {
		return env, errors.New("cloudflare: invalid JSON response")
	}
	return env, nil
}

func isStatus(err error, status int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == status
}

func (e *Enforcer) dryRun(req bool) bool { return req || e.Cfg.DryRun }

func note(decisionID, reason string) string {
	return truncate(clean(notePrefix+decisionID+" "+reason, maxComment+len(notePrefix)+128), maxComment+len(notePrefix)+128)
}

// describe says what this enforcer blocks, from its configuration.
func (e *Enforcer) describe() string {
	if e.Cfg.Mode == ModeList {
		if e.Cfg.ListName != "" {
			return "Cloudflare custom IP list (" + e.Cfg.ListName + ")"
		}
		return "Cloudflare custom IP list"
	}
	if e.Cfg.ZoneID != "" {
		return "Cloudflare zone IP access rules (block)"
	}
	return "Cloudflare account IP access rules (block)"
}

// Status implements pluginsdk.Enforcer.
func (e *Enforcer) Status(ctx context.Context) (plugin.EnforcerStatusResponse, error) {
	st := plugin.EnforcerStatusResponse{Scopes: []string{plugin.ScopeIP, plugin.ScopeCIDR}, Version: Version}
	st.Description = e.describe()
	if e.Cfg.Mode == ModeList {
		id, err := e.resolveList(ctx)
		if err != nil {
			return st, err
		}
		env, err := e.call(ctx, http.MethodGet, e.listPath(id), nil, nil)
		if err != nil {
			return st, err
		}
		var l struct {
			Kind     string `json:"kind"`
			NumItems int    `json:"num_items"`
		}
		if json.Unmarshal(env.Result, &l) != nil {
			return st, errors.New("cloudflare: invalid list response")
		}
		if l.Kind != "ip" {
			return st, errors.New("cloudflare: the configured list is not an IP list")
		}
		st.Healthy, st.Actions, st.ActiveCount = true, []string{plugin.ActionBlock}, l.NumItems
		return st, nil
	}
	q := url.Values{"per_page": {"1"}, "notes": {notePrefix}}
	env, err := e.call(ctx, http.MethodGet, e.rulesPath(), q, nil)
	if err != nil {
		return st, err
	}
	st.Healthy, st.Actions = true, []string{plugin.ActionBlock, plugin.ActionChallenge}
	st.ActiveCount = env.ResultInfo.TotalCount
	return st, nil
}

// Enforce implements pluginsdk.Enforcer.
func (e *Enforcer) Enforce(ctx context.Context, req plugin.EnforceRequest) (plugin.EnforceResponse, error) {
	if err := CheckTarget(req.Target); err != nil {
		return plugin.EnforceResponse{}, err
	}
	// Cloudflare list items and access rules do not expire by themselves, so
	// a request with ttl_sec 0 (permanent) is applied as it is and no expiry
	// is reported. Wayline lifts the entry with Revoke.
	var exp *time.Time
	if req.TTLSec > 0 {
		t := e.now().Add(time.Duration(req.TTLSec) * time.Second)
		exp = &t
	}
	if e.Cfg.Mode == ModeList && req.Action != plugin.ActionBlock {
		return plugin.EnforceResponse{}, errors.New("list mode supports only the block action")
	}
	var cfMode, ruleTarget string
	if e.Cfg.Mode == ModeAccessRule {
		var err error
		if cfMode, err = e.accessMode(req.Action); err != nil {
			return plugin.EnforceResponse{}, err
		}
		if ruleTarget, err = ruleTargetFor(req.Target); err != nil {
			return plugin.EnforceResponse{}, err
		}
	}
	if e.dryRun(req.DryRun) {
		return plugin.EnforceResponse{DryRun: true, ExpiresAt: exp}, nil
	}
	var id string
	var err error
	if e.Cfg.Mode == ModeList {
		id, err = e.enforceList(ctx, req)
	} else {
		id, err = e.enforceRule(ctx, req, cfMode, ruleTarget)
	}
	if err != nil {
		return plugin.EnforceResponse{}, err
	}
	return plugin.EnforceResponse{Applied: true, ExternalID: id, ExpiresAt: exp}, nil
}

// Revoke implements pluginsdk.Enforcer. It makes no write while the global
// dry-run override is on.
func (e *Enforcer) Revoke(ctx context.Context, req plugin.RevokeRequest) (plugin.RevokeResponse, error) {
	if e.Cfg.DryRun {
		return plugin.RevokeResponse{}, nil
	}
	var err error
	if e.Cfg.Mode == ModeList {
		err = e.revokeList(ctx, req)
	} else {
		err = e.revokeRule(ctx, req)
	}
	if err != nil {
		return plugin.RevokeResponse{}, err
	}
	return plugin.RevokeResponse{Revoked: true}, nil
}

// ---- list mode ----

func (e *Enforcer) resolveList(ctx context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.listID != "" {
		return e.listID, nil
	}
	env, err := e.call(ctx, http.MethodGet, "/accounts/"+e.Cfg.AccountID+"/rules/lists", nil, nil)
	if err != nil {
		return "", err
	}
	var ls []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if json.Unmarshal(env.Result, &ls) != nil {
		return "", errors.New("cloudflare: invalid lists response")
	}
	for _, l := range ls {
		if l.Name == e.Cfg.ListName && l.Kind == "ip" {
			e.listID = l.ID
			return l.ID, nil
		}
	}
	return "", errors.New("cloudflare: no IP list with the configured CLOUDFLARE_LIST_NAME")
}

func (e *Enforcer) listPath(id string) string {
	return "/accounts/" + e.Cfg.AccountID + "/rules/lists/" + id
}

// findItem returns the ID of the list item holding target, or "".
func (e *Enforcer) findItem(ctx context.Context, listID, target string) (string, error) {
	q := url.Values{"search": {target}, "per_page": {"100"}}
	env, err := e.call(ctx, http.MethodGet, e.listPath(listID)+"/items", q, nil)
	if err != nil {
		return "", err
	}
	var items []struct {
		ID string `json:"id"`
		IP string `json:"ip"`
	}
	if json.Unmarshal(env.Result, &items) != nil {
		return "", errors.New("cloudflare: invalid list items response")
	}
	for _, it := range items {
		if c, _, err := plugin.ParseTarget(it.IP); err == nil && c == target {
			return it.ID, nil
		}
	}
	return "", nil
}

func (e *Enforcer) enforceList(ctx context.Context, req plugin.EnforceRequest) (string, error) {
	lid, err := e.resolveList(ctx)
	if err != nil {
		return "", err
	}
	if id, err := e.findItem(ctx, lid, req.Target); err != nil {
		return "", err
	} else if id != "" {
		return id, nil // already present: idempotent
	}
	body := []map[string]string{{"ip": req.Target, "comment": note(req.DecisionID, req.Reason)}}
	if _, err := e.call(ctx, http.MethodPost, e.listPath(lid)+"/items", nil, body); err != nil {
		return "", err
	}
	// Cloudflare applies list changes asynchronously; the item may not be
	// listed yet, in which case the target itself is the handle.
	if id, err := e.findItem(ctx, lid, req.Target); err == nil && id != "" {
		return id, nil
	}
	return req.Target, nil
}

func (e *Enforcer) revokeList(ctx context.Context, req plugin.RevokeRequest) error {
	lid, err := e.resolveList(ctx)
	if err != nil {
		return err
	}
	id := req.ExternalID
	if !hexID.MatchString(id) {
		if id, err = e.findItem(ctx, lid, req.Target); err != nil {
			return err
		}
		if id == "" {
			return nil // nothing to lift
		}
	}
	body := map[string]any{"items": []map[string]string{{"id": id}}}
	if _, err := e.call(ctx, http.MethodDelete, e.listPath(lid)+"/items", nil, body); err != nil && !isStatus(err, http.StatusNotFound) {
		return err
	}
	return nil
}

// ---- access rule mode ----

func (e *Enforcer) rulesPath() string {
	if e.Cfg.ZoneID != "" {
		return "/zones/" + e.Cfg.ZoneID + "/firewall/access_rules/rules"
	}
	return "/accounts/" + e.Cfg.AccountID + "/firewall/access_rules/rules"
}

func (e *Enforcer) accessMode(action string) (string, error) {
	switch action {
	case plugin.ActionBlock:
		return e.Cfg.BlockMode, nil
	case plugin.ActionChallenge:
		return "managed_challenge", nil
	}
	return "", errors.New("unsupported action")
}

// ruleTargetFor maps a canonical target to a Cloudflare configuration target.
// Cloudflare accepts only IPv4 /16 and /24 ranges and IPv6 /32, /48 and /64.
func ruleTargetFor(target string) (string, error) {
	if !strings.Contains(target, "/") {
		if a, err := netip.ParseAddr(target); err == nil && a.Is6() {
			return "ip6", nil
		}
		return "ip", nil
	}
	p, err := netip.ParsePrefix(target)
	if err != nil {
		return "", errors.New("target is not a valid IP or CIDR")
	}
	if (p.Addr().Is4() && p.Bits() == 24) || (p.Addr().Is6() && (p.Bits() == 48 || p.Bits() == 64)) {
		return "ip_range", nil
	}
	return "", errors.New("cloudflare IP Access Rules accept only IPv4 /24 and IPv6 /48 or /64 ranges")
}

type accessRule struct {
	ID    string `json:"id"`
	Notes string `json:"notes"`
	Conf  struct {
		Value string `json:"value"`
	} `json:"configuration"`
}

// findRules lists Wayline-owned access rules for target. When decisionID is
// set, only rules noted for that decision match.
func (e *Enforcer) findRules(ctx context.Context, target, decisionID string) ([]accessRule, error) {
	q := url.Values{"per_page": {"50"}, "configuration.value": {target}, "match": {"all"}}
	env, err := e.call(ctx, http.MethodGet, e.rulesPath(), q, nil)
	if err != nil {
		return nil, err
	}
	var rs []accessRule
	if json.Unmarshal(env.Result, &rs) != nil {
		return nil, errors.New("cloudflare: invalid access rules response")
	}
	var out []accessRule
	for _, r := range rs {
		if !strings.HasPrefix(r.Notes, notePrefix) {
			continue // never touch a rule Wayline did not create
		}
		if c, _, err := plugin.ParseTarget(r.Conf.Value); err != nil || c != target {
			continue
		}
		if decisionID != "" && !strings.HasPrefix(r.Notes, notePrefix+decisionID+" ") && r.Notes != notePrefix+decisionID {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (e *Enforcer) enforceRule(ctx context.Context, req plugin.EnforceRequest, mode, ruleTarget string) (string, error) {
	body := map[string]any{
		"mode":          mode,
		"configuration": map[string]string{"target": ruleTarget, "value": req.Target},
		"notes":         note(req.DecisionID, req.Reason),
	}
	env, err := e.call(ctx, http.MethodPost, e.rulesPath(), nil, body)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Code == cfDuplicateRule {
			rs, ferr := e.findRules(ctx, req.Target, "")
			if ferr == nil && len(rs) > 0 {
				return rs[0].ID, nil
			}
		}
		return "", err
	}
	var r accessRule
	if json.Unmarshal(env.Result, &r) != nil || r.ID == "" {
		return "", errors.New("cloudflare: access rule response has no id")
	}
	return r.ID, nil
}

func (e *Enforcer) revokeRule(ctx context.Context, req plugin.RevokeRequest) error {
	ids := []string{}
	if hexID.MatchString(req.ExternalID) {
		ids = append(ids, req.ExternalID)
	} else {
		rs, err := e.findRules(ctx, req.Target, req.DecisionID)
		if err != nil {
			return err
		}
		for _, r := range rs {
			ids = append(ids, r.ID)
		}
	}
	for _, id := range ids {
		if _, err := e.call(ctx, http.MethodDelete, e.rulesPath()+"/"+id, nil, nil); err != nil && !isStatus(err, http.StatusNotFound) {
			return err
		}
	}
	return nil
}

func loadCA(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.New("cannot read CLOUDFLARE_CA_FILE")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CLOUDFLARE_CA_FILE holds no PEM certificates")
	}
	return pool, nil
}
