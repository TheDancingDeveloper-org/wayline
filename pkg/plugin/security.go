package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Rule modes. A rule defaults to ModeObserve: it records incidents and never
// enforces anything.
const (
	ModeObserve = "observe"
	ModeApprove = "approve"
	ModeEnforce = "enforce"
)

// Decision and rule actions.
const (
	ActionBlock     = "block"
	ActionChallenge = "challenge"
	ActionWatch     = "watch"
)

// Decision scopes.
const (
	ScopeIP   = "ip"
	ScopeCIDR = "cidr"
)

// Incident severities.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Incident statuses.
const (
	IncidentOpen        = "open"
	IncidentApproved    = "approved"
	IncidentEnforced    = "enforced"
	IncidentDismissed   = "dismissed"
	IncidentAllowlisted = "allowlisted"
)

// Decision statuses.
const (
	DecisionActive  = "active"
	DecisionExpired = "expired"
	DecisionRevoked = "revoked"
)

// Receipt statuses.
const (
	ReceiptApplied = "applied"
	ReceiptDryRun  = "dry_run"
	ReceiptFailed  = "failed"
	ReceiptRevoked = "revoked"
)

// Sources of incidents, decisions and allowlist entries that are not plugins.
const (
	SourceDetector = "wayline-detector"
	SourceOperator = "operator"
	SourceConfig   = "config"
)

// Enforcer modes.
const (
	EnforcerModeEnforce = "enforce"
	EnforcerModeDryRun  = "dry_run"
)

// MaxDecisionTTL is the longest lifetime any decision may have.
const MaxDecisionTTL = 30 * 24 * time.Hour

// ErrConflict is returned when a request conflicts with current state.
var ErrConflict = errors.New("conflict")

// SecurityRule is one detection rule and its enforcement mode.
type SecurityRule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Category    string    `json:"category"`
	Enabled     bool      `json:"enabled"`
	Mode        string    `json:"mode"` // observe, approve or enforce
	WindowSec   int       `json:"window_sec"`
	Threshold   int       `json:"threshold"`
	MinDomains  int       `json:"min_domains,omitempty"`
	Action      string    `json:"action"`  // block or challenge
	TTLSec      int       `json:"ttl_sec"` // 0 means permanent decisions
	UpdatedAt   time.Time `json:"updated_at"`
}

// SourceWayline is the source of Wayline's own built-in, editable rules.
const SourceWayline = "wayline"

// MaxExternalRules bounds the rules one source may report.
const MaxExternalRules = 1000

// ExternalSecurityRule is a detection rule, collection member or scenario a
// plugin reports from the system it watches. Wayline only displays it: it is
// always read-only and is replaced wholesale on each report.
type ExternalSecurityRule struct {
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Collection  string    `json:"collection,omitempty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Category    string    `json:"category,omitempty"`
	Version     string    `json:"version,omitempty"`
	Enabled     bool      `json:"enabled"`
	ReadOnly    bool      `json:"read_only"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SecurityIncident is something suspicious a rule or a plugin noticed.
type SecurityIncident struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	// TargetHost is a reverse-DNS name for a single-address target, added when served.
	TargetHost  string    `json:"target_host,omitempty"`
	Status      string    `json:"status"`
	Summary     string    `json:"summary"`
	Note        string    `json:"note,omitempty"`
	Domains     []string  `json:"domains"`
	Hosts       []string  `json:"hosts,omitempty"`
	SamplePaths []string  `json:"sample_paths"`
	HitCount    int64     `json:"hit_count"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	DecisionID  string    `json:"decision_id,omitempty"`
	ExternalURL string    `json:"external_url,omitempty"`
}

// SecurityDecision is a verdict about a target, from Wayline or a plugin.
type SecurityDecision struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	// TargetHost is a reverse-DNS name for a single-address target, added when served.
	TargetHost string    `json:"target_host,omitempty"`
	Scope      string    `json:"scope"`  // ip or cidr
	Action     string    `json:"action"` // block, challenge or watch
	Source     string    `json:"source"`
	RuleID     string    `json:"rule_id,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Category   string    `json:"category,omitempty"`
	Simulated  bool      `json:"simulated"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	// ExpiresAt is when the decision lapses by itself. The zero time marks a
	// permanent decision: it never expires and only an explicit revoke or an
	// allowlist entry lifts it. JSON omits expires_at for such a decision.
	ExpiresAt   time.Time            `json:"expires_at"`
	Domains     []string             `json:"domains,omitempty"`
	Hosts       []string             `json:"hosts,omitempty"`
	RevokedAt   *time.Time           `json:"revoked_at,omitempty"`
	ExternalURL string               `json:"external_url,omitempty"`
	Receipts    []EnforcementReceipt `json:"receipts"`
}

// Permanent reports whether the decision never expires by itself.
func (d SecurityDecision) Permanent() bool { return d.ExpiresAt.IsZero() }

// MarshalJSON omits expires_at for a permanent decision.
func (d SecurityDecision) MarshalJSON() ([]byte, error) {
	type plain SecurityDecision
	out := struct {
		plain
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
	}{plain: plain(d)}
	if !d.ExpiresAt.IsZero() {
		t := d.ExpiresAt
		out.ExpiresAt = &t
	}
	return json.Marshal(out)
}

// EnforcementReceipt records what one enforcer did with one decision.
type EnforcementReceipt struct {
	ID         string    `json:"id"`
	DecisionID string    `json:"decision_id"`
	Enforcer   string    `json:"enforcer"`
	Status     string    `json:"status"`
	ExternalID string    `json:"external_id,omitempty"`
	Error      string    `json:"error,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AllowlistEntry is a target that must never be blocked.
type AllowlistEntry struct {
	ID   string `json:"id"`
	CIDR string `json:"cidr"`
	// Host is a reverse-DNS name for a single-address entry, added when served.
	Host      string    `json:"host,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	Source    string    `json:"source"` // operator or config
	CreatedAt time.Time `json:"created_at"`
}

// EnforcerStatus is the server's view of one registered enforcer.
type EnforcerStatus struct {
	Name        string   `json:"name"`
	Healthy     bool     `json:"healthy"`
	Mode        string   `json:"mode"` // enforce or dry_run
	Scopes      []string `json:"scopes"`
	Actions     []string `json:"actions"`
	ActiveCount int      `json:"active_count"`
	// Description is what the enforcer says it blocks, as it reports it.
	Description string     `json:"description,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastChecked *time.Time `json:"last_checked,omitempty"`
}

// SecurityOverview totals the security state.
type SecurityOverview struct {
	ActiveDecisions  int      `json:"active_decisions"`
	OpenIncidents    int      `json:"open_incidents"`
	PendingApprovals int      `json:"pending_approvals"`
	EnforcersTotal   int      `json:"enforcers_total"`
	EnforcersHealthy int      `json:"enforcers_healthy"`
	BreakerTripped   []string `json:"breaker_tripped"`
	AllowlistCount   int      `json:"allowlist_count"`
	// AutoUnblock is false when decisions never lapse by themselves and new
	// blocks are permanent until an operator revokes or allowlists them.
	AutoUnblock bool `json:"auto_unblock"`
	// AutoBlockMinSeverity is the lowest severity an enforcing rule blocks
	// on its own: off, low, medium, high or critical.
	AutoBlockMinSeverity string `json:"auto_block_min_severity"`
	// Enforcers lists the registered enforcers so the UI can name them.
	Enforcers []EnforcerSummary `json:"enforcers,omitempty"`
	// IgnoreRulesCount is the number of stored ignore rules.
	IgnoreRulesCount int `json:"ignore_rules_count"`
}

// SecurityIgnoreRule suppresses incidents that match every matcher it names.
// It tunes noisy detection without touching the safety allowlist.
type SecurityIgnoreRule struct {
	ID      string `json:"id"` // ign_<16 hex>, or cfg_<slug> when seeded from the configuration
	Name    string `json:"name"`
	Reason  string `json:"reason,omitempty"`
	Enabled bool   `json:"enabled"`
	Source  string `json:"source"` // operator or config
	// RuleID is an exact rule id or a prefix glob ending in "*".
	RuleID string `json:"rule_id,omitempty"`
	// IncidentSource is matched case-insensitively against the incident source.
	IncidentSource string `json:"incident_source,omitempty"`
	// TargetCIDRs match the incident target.
	TargetCIDRs []string `json:"target_cidrs"`
	// HostPrefixes match incident hosts; every host must match one.
	HostPrefixes []string `json:"host_prefixes"`
	// DestCIDRs and DestPorts match ip:port[/proto] entries of sample_paths.
	DestCIDRs []string `json:"dest_cidrs"`
	DestPorts []int    `json:"dest_ports"`
	// Domains are exact names or "*.domain"; every incident domain must match.
	Domains []string `json:"domains"`
	// PathPrefixes match sample_paths entries.
	PathPrefixes  []string   `json:"path_prefixes"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	MatchCount    int64      `json:"match_count"`
	LastMatchedAt *time.Time `json:"last_matched_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// Ignore rule sources.
const (
	IgnoreSourceOperator = SourceOperator
	IgnoreSourceConfig   = SourceConfig
)

// SecurityIgnorePatch is a partial ignore rule change; nil fields are kept.
// ExpiresAt is an RFC3339 time, or "" to clear the expiry, as ClearExpiresAt does.
type SecurityIgnorePatch struct {
	Name           *string   `json:"name"`
	Reason         *string   `json:"reason"`
	Enabled        *bool     `json:"enabled"`
	RuleID         *string   `json:"rule_id"`
	IncidentSource *string   `json:"incident_source"`
	TargetCIDRs    *[]string `json:"target_cidrs"`
	HostPrefixes   *[]string `json:"host_prefixes"`
	DestCIDRs      *[]string `json:"dest_cidrs"`
	DestPorts      *[]int    `json:"dest_ports"`
	Domains        *[]string `json:"domains"`
	PathPrefixes   *[]string `json:"path_prefixes"`
	ExpiresAt      *string   `json:"expires_at"`
	ClearExpiresAt bool      `json:"clear_expires_at"`
}

// IgnoreApplyResult is the outcome of applying an ignore rule to open incidents.
type IgnoreApplyResult struct {
	MatchedCount   int      `json:"matched_count"`
	DismissedCount int      `json:"dismissed_count"`
	IncidentIDs    []string `json:"incident_ids"`
}

// Auto-block severity thresholds. Off disables automatic blocking.
const SeverityOff = "off"

// SecurityPolicy is the operator-editable auto-block policy.
type SecurityPolicy struct {
	AutoBlockMinSeverity string `json:"auto_block_min_severity"`
	AutoUnblock          bool   `json:"auto_unblock"`
}

// SecurityPolicyPatch is a partial policy change; nil fields are kept.
type SecurityPolicyPatch struct {
	AutoBlockMinSeverity *string `json:"auto_block_min_severity"`
	AutoUnblock          *bool   `json:"auto_unblock"`
}

// EnforceRequest is the body of an enforcer's POST /enforce.
type EnforceRequest struct {
	DecisionID string `json:"decision_id"`
	Target     string `json:"target"`
	Scope      string `json:"scope"`
	Action     string `json:"action"`
	// TTLSec is the lifetime in seconds. Zero means permanent: the enforcer
	// keeps the entry until Wayline revokes it.
	TTLSec   int    `json:"ttl_sec"`
	Reason   string `json:"reason,omitempty"`
	Category string `json:"category,omitempty"`
	DryRun   bool   `json:"dry_run,omitempty"`
}

// EnforceResponse is the answer to POST /enforce.
type EnforceResponse struct {
	Applied    bool       `json:"applied"`
	DryRun     bool       `json:"dry_run,omitempty"`
	ExternalID string     `json:"external_id,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// RevokeRequest is the body of an enforcer's POST /revoke.
type RevokeRequest struct {
	DecisionID string `json:"decision_id"`
	Target     string `json:"target"`
	ExternalID string `json:"external_id,omitempty"`
}

// RevokeResponse is the answer to POST /revoke.
type RevokeResponse struct {
	Revoked bool `json:"revoked"`
}

// EnforcerStatusResponse is the answer to an enforcer's GET /status.
type EnforcerStatusResponse struct {
	Healthy     bool     `json:"healthy"`
	Scopes      []string `json:"scopes,omitempty"`
	Actions     []string `json:"actions,omitempty"`
	ActiveCount int      `json:"active_count"`
	Version     string   `json:"version,omitempty"`
	// Description says what the enforcer blocks; optional.
	Description string `json:"description,omitempty"`
}

// EnforcerSummary is the lightweight view of one enforcer on the overview.
type EnforcerSummary struct {
	Name        string `json:"name"`
	Mode        string `json:"mode"`
	Healthy     bool   `json:"healthy"`
	Description string `json:"description,omitempty"`
	ActiveCount int    `json:"active_count"`
}

// ParseTarget parses an IP or CIDR and returns its canonical form (an
// unmapped address, or a masked prefix) and scope.
func ParseTarget(s string) (canonical, scope string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", errors.New("target is required")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", "", errors.New("target is not a valid IP or CIDR")
		}
		a := p.Addr().Unmap()
		bits := p.Bits()
		if p.Addr().Is4In6() {
			bits -= 96
		}
		if bits < 0 {
			return "", "", errors.New("target is not a valid IP or CIDR")
		}
		p = netip.PrefixFrom(a, bits).Masked()
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String(), ScopeIP, nil
		}
		return p.String(), ScopeCIDR, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", "", errors.New("target is not a valid IP or CIDR")
	}
	return a.Unmap().String(), ScopeIP, nil
}

// ValidAction reports whether a is a decision action.
func ValidAction(a string) bool {
	return a == ActionBlock || a == ActionChallenge || a == ActionWatch
}

// ValidScope reports whether s is a decision scope.
func ValidScope(s string) bool { return s == ScopeIP || s == ScopeCIDR }

// Validate reports whether the enforce request is well formed. Enforcers
// should call it before acting.
func (r EnforceRequest) Validate() error {
	if r.DecisionID == "" || len(r.DecisionID) > 128 {
		return errors.New("decision_id is required (at most 128 characters)")
	}
	canon, scope, err := ParseTarget(r.Target)
	if err != nil {
		return err
	}
	if canon != r.Target {
		return errors.New("target must be a canonical IP or CIDR")
	}
	if scope != r.Scope {
		return fmt.Errorf("scope %q does not match target", r.Scope)
	}
	if r.Action != ActionBlock && r.Action != ActionChallenge {
		return errors.New("action must be block or challenge")
	}
	if r.TTLSec < 0 || time.Duration(r.TTLSec)*time.Second > MaxDecisionTTL {
		return errors.New("ttl_sec must be between 0 (permanent) and 30 days")
	}
	if len(r.Reason) > 1024 || len(r.Category) > 128 {
		return errors.New("reason or category too long")
	}
	return nil
}

// Validate reports whether the revoke request is well formed.
func (r RevokeRequest) Validate() error {
	if r.DecisionID == "" || len(r.DecisionID) > 128 {
		return errors.New("decision_id is required (at most 128 characters)")
	}
	if _, _, err := ParseTarget(r.Target); err != nil {
		return err
	}
	if len(r.ExternalID) > 256 {
		return errors.New("external_id too long")
	}
	return nil
}

// SafeExternalURL reports whether raw is an absolute http(s) URL without
// credentials, fit to show as a link.
func SafeExternalURL(raw string) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// DecisionQuery selects decisions.
type DecisionQuery struct {
	Status string // empty means every status
	Target string // exact canonical target when set
	Limit  int
}

// IncidentQuery selects incidents.
type IncidentQuery struct {
	Status string
	Limit  int
}

// SecurityCounts are the totals behind SecurityOverview.
type SecurityCounts struct {
	ActiveDecisions  int
	OpenIncidents    int
	PendingApprovals int
	Allowlist        int
	IgnoreRules      int
}

// SecurityStore persists the Security domain. It is separate from Store so
// existing Store implementations need not change; the SQLite store
// implements both.
type SecurityStore interface {
	// SeedSecurityRules inserts rules that do not exist yet and leaves
	// existing rules (and so operator changes) untouched.
	SeedSecurityRules(ctx context.Context, rules []SecurityRule) error
	ListSecurityRules(ctx context.Context) ([]SecurityRule, error)
	GetSecurityRule(ctx context.Context, id string) (SecurityRule, error)
	UpdateSecurityRule(ctx context.Context, r SecurityRule) error

	// ReplaceExternalRules atomically replaces every rule the source
	// reported with rules, so a rule left out disappears.
	ReplaceExternalRules(ctx context.Context, source string, rules []ExternalSecurityRule) error
	// ListExternalRules returns the reported rules ordered by source,
	// collection and name.
	ListExternalRules(ctx context.Context) ([]ExternalSecurityRule, error)

	// UpsertIncident merges inc into the latest incident for the same
	// (rule_id, target) seen within cooldown before inc.LastSeen, else
	// inserts it. It returns the stored incident and whether it is new.
	UpsertIncident(ctx context.Context, inc SecurityIncident, cooldown time.Duration) (SecurityIncident, bool, error)
	GetIncident(ctx context.Context, id string) (SecurityIncident, error)
	ListIncidents(ctx context.Context, q IncidentQuery) ([]SecurityIncident, error)
	UpdateIncidentStatus(ctx context.Context, id, status, decisionID, note string) error

	// PutDecision inserts or replaces a decision (receipts are separate).
	PutDecision(ctx context.Context, d SecurityDecision) error
	GetDecision(ctx context.Context, id string) (SecurityDecision, error)
	ListDecisions(ctx context.Context, q DecisionQuery) ([]SecurityDecision, error)
	// ActiveDecisions lists decisions that are active and unexpired now.
	ActiveDecisions(ctx context.Context) ([]SecurityDecision, error)
	// RevokeDecision marks an active decision revoked at the given time.
	RevokeDecision(ctx context.Context, id string, at time.Time) error
	// ExpireDecisions marks active decisions past their expiry as expired
	// and returns them.
	ExpireDecisions(ctx context.Context) ([]SecurityDecision, error)
	// PendingRevokes lists decisions that are no longer active but still
	// have an applied receipt, so an enforcer may still hold them.
	PendingRevokes(ctx context.Context, limit int) ([]SecurityDecision, error)

	PutReceipt(ctx context.Context, r EnforcementReceipt) error
	ListReceipts(ctx context.Context, decisionID string) ([]EnforcementReceipt, error)

	AddAllowlist(ctx context.Context, e AllowlistEntry) (AllowlistEntry, error)
	ListAllowlist(ctx context.Context) ([]AllowlistEntry, error)
	DeleteAllowlist(ctx context.Context, id string) error

	SecurityCounts(ctx context.Context) (SecurityCounts, error)

	// SeedIgnoreRules inserts ignore rules that do not exist yet and leaves
	// existing ones (and so API edits) untouched.
	SeedIgnoreRules(ctx context.Context, rules []SecurityIgnoreRule) error
	// ListIgnoreRules returns every ignore rule ordered by creation.
	ListIgnoreRules(ctx context.Context) ([]SecurityIgnoreRule, error)
	// GetIgnoreRule returns one rule or ErrNotFound.
	GetIgnoreRule(ctx context.Context, id string) (SecurityIgnoreRule, error)
	// CreateIgnoreRule stores a new rule, filling id and timestamps when empty.
	CreateIgnoreRule(ctx context.Context, r SecurityIgnoreRule) (SecurityIgnoreRule, error)
	// UpdateIgnoreRule replaces the mutable fields of a rule or returns ErrNotFound.
	UpdateIgnoreRule(ctx context.Context, r SecurityIgnoreRule) (SecurityIgnoreRule, error)
	// DeleteIgnoreRule removes a rule or returns ErrNotFound.
	DeleteIgnoreRule(ctx context.Context, id string) error
	// RecordIgnoreMatch adds n to the rule's match_count and sets last_matched_at.
	RecordIgnoreMatch(ctx context.Context, id string, n int64, at time.Time) error

	// GetSecuritySetting reads a persisted policy setting; ok is false when
	// it was never set.
	GetSecuritySetting(ctx context.Context, key string) (value string, ok bool, err error)
	// SetSecuritySetting persists a policy setting.
	SetSecuritySetting(ctx context.Context, key, value string) error
}
