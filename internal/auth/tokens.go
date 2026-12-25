package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/domain"
)

// RefreshTokenTTL returns how long a refresh token (session) lives:
// 30 days for customers, 7 days for sensitive roles (seller/admin).
func RefreshTokenTTL(role domain.Role) time.Duration {
	if role.IsSensitive() {
		return 7 * 24 * time.Hour
	}
	return 30 * 24 * time.Hour
}

// NewOpaqueToken returns a random URL-safe token (refresh tokens, email
// verification tokens). 32 bytes = 256 bits of entropy.
func NewOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken returns the SHA-256 hex digest stored in the database.
// The raw token only ever exists in the client's HttpOnly cookie.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// NewID returns a random hex identifier for users and sessions.
// (Swap for UUIDv7 when the shared platform library lands.)
func NewID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
