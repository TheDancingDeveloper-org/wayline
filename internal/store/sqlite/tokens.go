package sqlite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func hashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

func prefixFor(kind plugin.TokenKind) (string, error) {
	switch kind {
	case plugin.TokenAgent:
		return plugin.AgentTokenPrefix, nil
	case plugin.TokenPlugin:
		return plugin.PluginTokenPrefix, nil
	}
	return "", fmt.Errorf("sqlite: unknown token kind %q", kind)
}

// KindOfToken returns the kind a token's prefix claims, or "" if none.
func KindOfToken(plaintext string) plugin.TokenKind {
	switch {
	case strings.HasPrefix(plaintext, plugin.AgentTokenPrefix):
		return plugin.TokenAgent
	case strings.HasPrefix(plaintext, plugin.PluginTokenPrefix):
		return plugin.TokenPlugin
	}
	return ""
}

// CreateToken mints a scoped token. Only its SHA-256 hash is stored; the
// plaintext is returned once.
func (s *Store) CreateToken(ctx context.Context, kind plugin.TokenKind, name string) (string, plugin.TokenInfo, error) {
	prefix, err := prefixFor(kind)
	if err != nil {
		return "", plugin.TokenInfo{}, err
	}
	if name == "" {
		return "", plugin.TokenInfo{}, errors.New("sqlite: token name is required")
	}
	secret := make([]byte, 32)
	idb := make([]byte, 8)
	if _, err := rand.Read(secret); err != nil {
		return "", plugin.TokenInfo{}, err
	}
	if _, err := rand.Read(idb); err != nil {
		return "", plugin.TokenInfo{}, err
	}
	plaintext := prefix + base64.RawURLEncoding.EncodeToString(secret)
	info := plugin.TokenInfo{ID: hex.EncodeToString(idb), Kind: kind, Name: name}
	err = s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tokens (id, kind, name, hash, created_at) VALUES (?, ?, ?, ?, ?)`,
			info.ID, string(kind), name, hashToken(plaintext), ns(s.now()))
		return err
	})
	if err != nil {
		return "", plugin.TokenInfo{}, fmt.Errorf("sqlite: store token: %w", err)
	}
	return plaintext, info, nil
}

// MinTokenLength is the shortest plaintext EnsureToken accepts.
const MinTokenLength = 16

// EnsureToken registers a caller-supplied token. It is idempotent: an active
// token with the same hash and kind is returned unchanged. A hash that exists
// revoked, or with another kind, is an error.
func (s *Store) EnsureToken(ctx context.Context, kind plugin.TokenKind, name, plaintext string) (plugin.TokenInfo, error) {
	prefix, err := prefixFor(kind)
	if err != nil {
		return plugin.TokenInfo{}, err
	}
	if name == "" {
		return plugin.TokenInfo{}, errors.New("sqlite: token name is required")
	}
	if !strings.HasPrefix(plaintext, prefix) {
		return plugin.TokenInfo{}, fmt.Errorf("sqlite: %s token must start with %s", kind, prefix)
	}
	if len(plaintext) < MinTokenLength {
		return plugin.TokenInfo{}, fmt.Errorf("sqlite: token must be at least %d characters", MinTokenLength)
	}
	hash := hashToken(plaintext)
	var info plugin.TokenInfo
	err = s.write(ctx, func(tx *sql.Tx) error {
		var k string
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT id, kind, name, revoked_at FROM tokens WHERE hash = ?`, hash).
			Scan(&info.ID, &k, &info.Name, &revoked)
		switch {
		case err == nil:
			if revoked.Valid {
				return errors.New("sqlite: token exists but is revoked")
			}
			if plugin.TokenKind(k) != kind {
				return errors.New("sqlite: token exists with a different kind")
			}
			info.Kind = kind
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return errors.New("sqlite: token lookup failed")
		}
		idb := make([]byte, 8)
		if _, err := rand.Read(idb); err != nil {
			return err
		}
		info = plugin.TokenInfo{ID: hex.EncodeToString(idb), Kind: kind, Name: name}
		_, err = tx.ExecContext(ctx, `INSERT INTO tokens (id, kind, name, hash, created_at) VALUES (?, ?, ?, ?, ?)`,
			info.ID, string(kind), name, hash, ns(s.now()))
		return err
	})
	if err != nil {
		return plugin.TokenInfo{}, err
	}
	return info, nil
}

// VerifyToken returns the token's info, or plugin.ErrUnauthorized when it is
// unknown, revoked, or its prefix disagrees with its stored kind.
func (s *Store) VerifyToken(ctx context.Context, plaintext string) (plugin.TokenInfo, error) {
	claimed := KindOfToken(plaintext)
	if claimed == "" {
		return plugin.TokenInfo{}, plugin.ErrUnauthorized
	}
	var info plugin.TokenInfo
	var kind string
	var revoked sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT id, kind, name, revoked_at FROM tokens WHERE hash = ?`, hashToken(plaintext)).
		Scan(&info.ID, &kind, &info.Name, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return plugin.TokenInfo{}, plugin.ErrUnauthorized
	}
	if err != nil {
		return plugin.TokenInfo{}, errors.New("sqlite: token lookup failed")
	}
	info.Kind = plugin.TokenKind(kind)
	if revoked.Valid || info.Kind != claimed {
		return plugin.TokenInfo{}, plugin.ErrUnauthorized
	}
	return info, nil
}

// RevokeToken marks a token revoked.
func (s *Store) RevokeToken(ctx context.Context, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, ns(s.now()), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
}
