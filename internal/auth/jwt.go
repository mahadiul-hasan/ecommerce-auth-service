package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AccessTokenTTL is the lifetime of a JWT access token. Short by design:
// revocation happens through the refresh-token/session layer, and the
// gateway re-validates the session for sensitive operations.
const AccessTokenTTL = 15 * time.Minute

var (
	ErrTokenMalformed = errors.New("token is malformed")
	ErrTokenSignature = errors.New("token signature is invalid")
	ErrTokenExpired   = errors.New("token has expired")
)

// Claims is the JWT payload. Permissions are embedded so the API gateway
// can authorize "resource:action" without a database round trip.
type Claims struct {
	Subject     string   `json:"sub"` // user ID
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
	SessionID   string   `json:"sid"`
	IssuedAt    int64    `json:"iat"`
	ExpiresAt   int64    `json:"exp"`
}

// TokenIssuer signs and verifies HS256 JWTs with a shared secret.
// Implemented on the standard library only; swap the secret for an
// asymmetric key (RS256/EdDSA) when other services must verify tokens
// without being able to mint them.
type TokenIssuer struct {
	secret []byte
	now    func() time.Time
}

func NewTokenIssuer(secret string) *TokenIssuer {
	return &TokenIssuer{secret: []byte(secret), now: time.Now}
}

var b64 = base64.RawURLEncoding

func (t *TokenIssuer) sign(signingInput string) string {
	mac := hmac.New(sha256.New, t.secret)
	mac.Write([]byte(signingInput))
	return b64.EncodeToString(mac.Sum(nil))
}

// Issue creates a signed access token valid for AccessTokenTTL.
func (t *TokenIssuer) Issue(userID, role string, permissions []string, sessionID string) (string, error) {
	now := t.now()
	claims := Claims{
		Subject:     userID,
		Role:        role,
		Permissions: permissions,
		SessionID:   sessionID,
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(AccessTokenTTL).Unix(),
	}
	headerJSON, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64.EncodeToString(headerJSON) + "." + b64.EncodeToString(payloadJSON)
	return signingInput + "." + t.sign(signingInput), nil
}

// Verify checks the signature (constant-time), the alg header, and the
// expiry, then returns the claims.
func (t *TokenIssuer) Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrTokenMalformed
	}
	headerJSON, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, ErrTokenMalformed
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg != "HS256" {
		// Reject alg confusion (e.g. "none") outright.
		return nil, fmt.Errorf("%w: unexpected alg", ErrTokenMalformed)
	}
	expected := t.sign(parts[0] + "." + parts[1])
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return nil, ErrTokenSignature
	}
	payloadJSON, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrTokenMalformed
	}
	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, ErrTokenMalformed
	}
	if t.now().Unix() >= claims.ExpiresAt {
		return nil, ErrTokenExpired
	}
	return &claims, nil
}
