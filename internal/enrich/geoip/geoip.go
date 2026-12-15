// Package geoip annotates external IP addresses with an autonomous system and
// a country, entirely offline.
//
// Wayline never calls an external API per packet or per event. Enrichment
// reads a local dataset that the operator supplies and refreshes on their own
// schedule. When no dataset is configured the package degrades to [Noop],
// which resolves nothing, and callers carry on without annotations.
//
// Two dataset families are supported:
//
//   - CSV/TSV prefix tables loaded by [Load] (see [ParseTable] for the accepted
//     layouts), searched by binary search with no allocation per lookup.
//   - Anything else that implements [Reader], such as a MaxMind-format (.mmdb)
//     adapter supplied through [WithMMDB]. The standard library has no .mmdb
//     decoder and Wayline's module graph is kept minimal, so the adapter is a
//     plug-in point rather than a built-in.
package geoip

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Info is what a dataset knows about an address.
type Info struct {
	ASN     uint32 // autonomous system number, 0 when unknown
	ASOrg   string // organisation that owns the AS, empty when unknown
	Country string // ISO 3166-1 alpha-2 code, upper case, empty when unknown
}

// Reader resolves addresses against an offline dataset. Implementations must
// be safe for concurrent use and must never touch the network.
type Reader interface {
	// Lookup reports what is known about ip. The second result is false when
	// the dataset has no entry, or the address is not publicly routable.
	Lookup(ip netip.Addr) (Info, bool)
}

type noop struct{}

func (noop) Lookup(netip.Addr) (Info, bool) { return Info{}, false }

// Noop returns a Reader that resolves nothing. It is the behaviour when no
// dataset is configured.
func Noop() Reader { return noop{} }

// IsNoop reports whether r is the disabled reader.
func IsNoop(r Reader) bool {
	_, ok := r.(noop)
	return ok || r == nil
}

// Public reports whether ip is a globally routable address worth looking up.
// Loopback, RFC 1918 / ULA private space, link-local, multicast and the
// unspecified address are never annotated, even if a dataset covers them.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	switch {
	case ip.IsPrivate(), ip.IsLoopback(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
		ip.IsInterfaceLocalMulticast(), ip.IsMulticast(), ip.IsUnspecified():
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		// 100.64.0.0/10 carrier-grade NAT (also Tailscale's range).
		if b[0] == 100 && b[1]&0xc0 == 0x40 {
			return false
		}
	}
	return true
}

// LookupString parses s and looks it up in r. It returns false for anything
// that is not an IP address, so callers can pass log fields straight through.
func LookupString(r Reader, s string) (Info, bool) {
	if r == nil {
		return Info{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return Info{}, false
	}
	return r.Lookup(ip)
}

// Option configures [Open].
type Option func(*options)

type options struct {
	mmdb func(path string) (Reader, error)
}

// WithMMDB registers the adapter used for files ending in .mmdb.
func WithMMDB(open func(path string) (Reader, error)) Option {
	return func(o *options) { o.mmdb = open }
}

// ErrMMDBUnsupported is returned for a .mmdb path when no adapter was given.
var ErrMMDBUnsupported = errors.New("geoip: .mmdb dataset needs an adapter (WithMMDB); convert it to a CSV prefix table or register one")

// Open loads the dataset at path. An empty path is not an error: it returns
// [Noop], meaning enrichment is off.
func Open(path string, opts ...Option) (Reader, error) {
	if strings.TrimSpace(path) == "" {
		return Noop(), nil
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if strings.EqualFold(filepath.Ext(path), ".mmdb") {
		if o.mmdb == nil {
			return nil, ErrMMDBUnsupported
		}
		r, err := o.mmdb(path)
		if err != nil {
			return nil, fmt.Errorf("geoip: open %s: %w", filepath.Base(path), err)
		}
		return r, nil
	}
	return Load(path)
}

// OpenOrNoop is [Open] for callers that must keep running. It always returns
// a usable Reader: when the dataset cannot be loaded it returns [Noop]
// together with the reason, for the caller to log once.
func OpenOrNoop(path string, opts ...Option) (Reader, error) {
	r, err := Open(path, opts...)
	if err != nil || r == nil {
		return Noop(), err
	}
	return r, nil
}

// Load reads a CSV/TSV prefix table from path.
func Load(path string) (*Table, error) {
	f, err := os.Open(path) //nolint:gosec // operator-configured dataset path
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) { // keep the cause, drop the directory
			err = fmt.Errorf("open %s: %w", filepath.Base(path), pe.Err)
		}
		return nil, fmt.Errorf("geoip: %w", err)
	}
	defer func() { _ = f.Close() }()
	t, err := ParseTable(f)
	if err != nil {
		return nil, fmt.Errorf("geoip: %s: %w", filepath.Base(path), err)
	}
	return t, nil
}
