package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Principal is who a request authenticated as.
type Principal struct {
	Kind string // "operator", "agent" or "plugin"
	Name string
	ID   string
}

type principalKey struct{}

// PrincipalFrom returns the request's principal, if any.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", false
	}
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

func isScoped(tok string) bool {
	return strings.HasPrefix(tok, plugin.AgentTokenPrefix) || strings.HasPrefix(tok, plugin.PluginTokenPrefix)
}

// operatorMatch compares in constant time over fixed-length digests, so
// neither the content nor the length of the configured token leaks.
func (s *Server) operatorMatch(tok string) bool {
	if len(s.operatorDigest) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(sum[:], s.operatorDigest) == 1
}

func (s *Server) fromTrustedProxy(r *http.Request) (string, bool) {
	tp := s.cfg.Auth.TrustedProxy
	if !tp.Enabled || tp.Header == "" {
		return "", false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	for _, p := range tp.Sources {
		if p.Contains(addr) {
			user := strings.TrimSpace(r.Header.Get(tp.Header))
			return user, user != ""
		}
	}
	return "", false
}

// requireOperator admits the operator token or a trusted proxy identity.
// Scoped ingest tokens are refused with 403 when valid, 401 otherwise.
func (s *Server) requireOperator(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		switch {
		case ok && s.operatorMatch(tok):
			next.ServeHTTP(w, withPrincipal(r, Principal{Kind: "operator", Name: "token"}))
			return
		case ok && isScoped(tok):
			if _, err := s.store.VerifyToken(r.Context(), tok); err == nil {
				writeError(w, http.StatusForbidden, "this token cannot read the API")
				return
			}
		case !ok:
			if user, ok := s.fromTrustedProxy(r); ok {
				next.ServeHTTP(w, withPrincipal(r, Principal{Kind: "operator", Name: user}))
				return
			}
		}
		unauthorized(w)
	})
}

// requireOperatorOrPlugin admits the operator token, a trusted-proxy user or a
// plugin token. It guards read-only routes detection plugins evaluate
// against; an agent token is refused with 403.
func (s *Server) requireOperatorOrPlugin(next http.Handler) http.Handler {
	scoped := s.requireScoped(plugin.TokenPlugin)(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok, ok := bearer(r); ok && isScoped(tok) {
			scoped.ServeHTTP(w, r)
			return
		}
		s.requireOperator(next).ServeHTTP(w, r)
	})
}

// requireScoped admits agent or plugin tokens (only kinds in allowed).
func (s *Server) requireScoped(allowed ...plugin.TokenKind) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := bearer(r)
			if !ok {
				unauthorized(w)
				return
			}
			if !isScoped(tok) {
				if s.operatorMatch(tok) {
					writeError(w, http.StatusForbidden, "ingest needs an agent or plugin token")
					return
				}
				unauthorized(w)
				return
			}
			info, err := s.store.VerifyToken(r.Context(), tok)
			if err != nil {
				if !errors.Is(err, plugin.ErrUnauthorized) {
					s.log.Error("token verification failed", "err", err)
				}
				unauthorized(w)
				return
			}
			permitted := false
			for _, k := range allowed {
				permitted = permitted || info.Kind == k
			}
			if !permitted {
				writeError(w, http.StatusForbidden, "this token's scope does not allow this route")
				return
			}
			next.ServeHTTP(w, withPrincipal(r, Principal{Kind: string(info.Kind), Name: info.Name, ID: info.ID}))
		})
	}
}

func withPrincipal(r *http.Request, p Principal) *http.Request {
	if rec, ok := r.Context().Value(logInfoKey{}).(*logInfo); ok {
		rec.principal = p.Kind
	}
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="wayline"`)
	writeError(w, http.StatusUnauthorized, "authentication required")
}
