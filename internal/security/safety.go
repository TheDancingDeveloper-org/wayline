// Package security is Wayline's vendor-agnostic Security domain: a safety
// gate that decides what may never be blocked, a circuit breaker for
// automatic enforcement, a detector over normalized HTTP and flow events, and
// a dispatcher that hands decisions to external enforcer plugins.
//
// Nothing here knows any vendor. Enforcement happens only when an operator
// registers an enforcer and promotes a rule beyond observe mode.
package security

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Refusal codes returned by the safety gate.
const (
	RefuseInvalid   = "invalid_target"
	RefuseTooBroad  = "too_broad"
	RefuseReserved  = "reserved_range"
	RefuseEstate    = "estate_address"
	RefuseProtected = "protected_range"
	RefuseAllowlist = "allowlisted"
)

// Refusal explains why a target may not be blocked. It is an error so a
// caller can pass it up, and the API maps it to 409.
type Refusal struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

func (r *Refusal) Error() string { return "refused (" + r.Code + "): " + r.Reason }

func refuse(code, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Reason: fmt.Sprintf(format, a...)}
}

// Minimum prefix lengths. An automatic block may cover at most a /24 (IPv4)
// or /48 (IPv6); an operator's manual block may be wider but never a
// continent: /16 and /32.
const (
	autoMinBits4   = 24
	autoMinBits6   = 48
	manualMinBits4 = 16
	manualMinBits6 = 32
)

// MinBindingPriority is the lowest address binding priority that counts as
// an estate address. Lower-priority bindings are guesses, such as a threat
// annotation, and must not pin an address as ours.
const MinBindingPriority = 40

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// reserved are the ranges nothing may ever block: private, overlay,
// loopback, link-local, multicast and other non-public space.
var reserved = mustPrefixes(
	"0.0.0.0/8",      // "this network"
	"10.0.0.0/8",     // RFC 1918
	"100.64.0.0/10",  // CGNAT, includes common overlay networks
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local
	"172.16.0.0/12",  // RFC 1918
	"192.168.0.0/16", // RFC 1918
	"224.0.0.0/4",    // multicast
	"240.0.0.0/4",    // reserved, includes broadcast
	"::/128",         // unspecified
	"::1/128",        // loopback
	"fc00::/7",       // unique local
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
)

// DefaultProtectedCIDRs are the published edge ranges of common public
// CDN and reverse-proxy services. When a client address is read from a
// forwarding header, a misconfiguration could name one of these edges; the
// gate refuses them so an upstream edge is never banned for its clients.
// Operators extend the list with security.protected_cidrs.
var DefaultProtectedCIDRs = mustPrefixes(
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

// BindingLister lists the addresses bound to known estate entities.
type BindingLister interface {
	ListCurrentBindings(ctx context.Context) ([]plugin.AddressBinding, error)
}

// AllowlistLister lists the operator allowlist.
type AllowlistLister interface {
	ListAllowlist(ctx context.Context) ([]plugin.AllowlistEntry, error)
}

// SafetyGate refuses targets that must never be blocked. It is the last
// check before any decision is created, for automatic and manual blocks
// alike. A nil lister is skipped.
type SafetyGate struct {
	Bindings  BindingLister
	Allowlist AllowlistLister
	// Protected are extra ranges to refuse, on top of DefaultProtectedCIDRs.
	Protected []netip.Prefix
}

// ParsePrefix parses an IP or CIDR into a masked, unmapped prefix.
func ParsePrefix(target string) (netip.Prefix, error) {
	canon, _, err := plugin.ParseTarget(target)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p, err := netip.ParsePrefix(canon); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(canon)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Check returns nil when target may be blocked, else a *Refusal. auto
// applies the stricter automatic-block width limits.
func (g *SafetyGate) Check(ctx context.Context, target string, auto bool) error {
	p, err := ParsePrefix(target)
	if err != nil {
		return refuse(RefuseInvalid, "%s", err.Error())
	}
	if p.Addr().IsUnspecified() && p.IsSingleIP() {
		return refuse(RefuseInvalid, "the unspecified address cannot be blocked")
	}
	limit := manualMinBits4
	switch {
	case auto && p.Addr().Is4():
		limit = autoMinBits4
	case auto:
		limit = autoMinBits6
	case !p.Addr().Is4():
		limit = manualMinBits6
	}
	if p.Bits() < limit {
		return refuse(RefuseTooBroad, "%s is wider than /%d; refusing to block so much address space", p, limit)
	}
	for _, r := range reserved {
		if r.Overlaps(p) {
			return refuse(RefuseReserved, "%s overlaps %s, a private, overlay, loopback, link-local or multicast range", p, r)
		}
	}
	for _, r := range DefaultProtectedCIDRs {
		if r.Overlaps(p) {
			return refuse(RefuseProtected, "%s overlaps %s, a protected proxy range", p, r)
		}
	}
	for _, r := range g.Protected {
		if r.Overlaps(p) {
			return refuse(RefuseProtected, "%s overlaps the configured protected range %s", p, r)
		}
	}
	if g.Bindings != nil {
		bs, err := g.Bindings.ListCurrentBindings(ctx)
		if err != nil {
			// Fail closed: without the estate's addresses, block nothing.
			return refuse(RefuseEstate, "estate addresses could not be read, so the target cannot be checked")
		}
		for _, b := range bs {
			if b.Priority < MinBindingPriority {
				continue
			}
			if a, err := netip.ParseAddr(b.IP); err == nil && p.Contains(a.Unmap()) {
				return refuse(RefuseEstate, "%s covers %s, which belongs to estate entity %s", p, b.IP, b.EntityID)
			}
		}
	}
	if g.Allowlist != nil {
		es, err := g.Allowlist.ListAllowlist(ctx)
		if err != nil {
			return refuse(RefuseAllowlist, "the allowlist could not be read, so the target cannot be checked")
		}
		for _, e := range es {
			if ap, err := ParsePrefix(e.CIDR); err == nil && ap.Overlaps(p) {
				return refuse(RefuseAllowlist, "%s overlaps allowlist entry %s", p, e.CIDR)
			}
		}
	}
	return nil
}

// IsExternal reports whether ip is a public internet address: not private,
// overlay, loopback, link-local, multicast or otherwise reserved. The
// detector only watches external clients.
func IsExternal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	p := netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	for _, r := range reserved {
		if r.Overlaps(p) {
			return false
		}
	}
	return true
}
