package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestIssueAndVerify(t *testing.T) {
	issuer := NewTokenIssuer("test-secret-test-secret-test-secret-32")
	token, err := issuer.Issue("user-1", "seller", []string{"product:create"}, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" || claims.Role != "seller" || claims.SessionID != "sess-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.ExpiresAt-claims.IssuedAt != int64(AccessTokenTTL.Seconds()) {
		t.Fatalf("access token TTL = %ds, want %v", claims.ExpiresAt-claims.IssuedAt, AccessTokenTTL)
	}
}

func TestVerifyRejectsTamperedAndExpired(t *testing.T) {
	issuer := NewTokenIssuer("test-secret-test-secret-test-secret-32")
	token, err := issuer.Issue("user-1", "customer", nil, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	tampered := parts[0] + "." + parts[1] + ".invalidsignature"
	if _, err := issuer.Verify(tampered); !errors.Is(err, ErrTokenSignature) {
		t.Fatalf("tampered token err = %v, want ErrTokenSignature", err)
	}

	// Move the issuer clock past expiry.
	issuer.now = func() time.Time { return time.Now().Add(AccessTokenTTL + time.Minute) }
	if _, err := issuer.Verify(token); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrTokenExpired", err)
	}
}
