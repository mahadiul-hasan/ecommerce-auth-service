package service

import (
	"context"
	"errors"
	"testing"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/auth"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/lockout"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/store"
)

func newTestService() (*AuthService, *store.MemoryStore, *LogPublisher) {
	st := store.NewMemoryStore()
	pub := &LogPublisher{}
	svc := New(st, auth.NewTokenIssuer("test-secret-test-secret-test-secret-32"), lockout.NewLocker(lockout.NewMemoryStore()), pub)
	return svc, st, pub
}

func registerAndLogin(t *testing.T, svc *AuthService) *Tokens {
	t.Helper()
	ctx := context.Background()
	if _, err := svc.Register(ctx, "User@Example.com", "Test User", "correct horse battery"); err != nil {
		t.Fatalf("register: %v", err)
	}
	tokens, err := svc.Login(ctx, "user@example.com", "correct horse battery",
		LoginContext{IP: "203.0.113.1", DeviceID: "dev-1"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return tokens
}

func TestRegisterPublishesVerificationEvent(t *testing.T) {
	svc, _, pub := newTestService()
	if _, err := svc.Register(context.Background(), "a@example.com", "A", "password-123"); err != nil {
		t.Fatal(err)
	}
	if len(pub.Events) != 1 || pub.Events[0] != "user.registered" {
		t.Fatalf("events = %v, want [user.registered]", pub.Events)
	}
}

func TestRefreshRotationAndReuseDetection(t *testing.T) {
	svc, _, pub := newTestService()
	ctx := context.Background()
	first := registerAndLogin(t, svc)
	lc := LoginContext{IP: "203.0.113.1", DeviceID: "dev-1"}

	// Normal rotation: old token replaced by a new one.
	second, err := svc.Refresh(ctx, first.RefreshToken, lc)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if second.RefreshToken == first.RefreshToken {
		t.Fatal("refresh token was not rotated")
	}
	if _, err := svc.ValidateToken(ctx, second.AccessToken); err != nil {
		t.Fatalf("new access token should validate: %v", err)
	}

	// Reuse: presenting the already-rotated first token again must
	// revoke ALL sessions, including the current one.
	if _, err := svc.Refresh(ctx, first.RefreshToken, lc); !errors.Is(err, ErrTokenReuse) {
		t.Fatalf("reuse error = %v, want ErrTokenReuse", err)
	}
	if _, err := svc.Refresh(ctx, second.RefreshToken, lc); err == nil {
		t.Fatal("current session should be revoked after reuse detection")
	}
	if _, err := svc.ValidateToken(ctx, second.AccessToken); err == nil {
		t.Fatal("access token should stop validating after reuse detection")
	}
	found := false
	for _, e := range pub.Events {
		if e == "auth.refresh_token_reuse" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected auth.refresh_token_reuse event, got %v", pub.Events)
	}
}

func TestLoginLockoutAfterRepeatedFailures(t *testing.T) {
	svc, _, _ := newTestService()
	ctx := context.Background()
	if _, err := svc.Register(ctx, "b@example.com", "B", "password-123"); err != nil {
		t.Fatal(err)
	}
	lc := LoginContext{IP: "203.0.113.2", DeviceID: "dev-2"}
	for i := 1; i <= 4; i++ {
		if _, err := svc.Login(ctx, "b@example.com", "wrong-password", lc); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: err = %v, want ErrInvalidCredentials", i, err)
		}
	}
	// 5th attempt (even with the right password) is locked out for 30s.
	_, err := svc.Login(ctx, "b@example.com", "password-123", lc)
	var locked *LockedError
	if !errors.As(err, &locked) {
		t.Fatalf("5th attempt: err = %v, want LockedError", err)
	}
}

func TestDeviceLimitEvictsOldestSession(t *testing.T) {
	svc, _, _ := newTestService()
	ctx := context.Background()
	if _, err := svc.Register(ctx, "c@example.com", "C", "password-123"); err != nil {
		t.Fatal(err)
	}
	var first *Tokens
	for i := 0; i < 6; i++ { // customer limit is 5
		tokens, err := svc.Login(ctx, "c@example.com", "password-123",
			LoginContext{IP: "203.0.113.3", DeviceID: string(rune('a' + i))})
		if err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
		if i == 0 {
			first = tokens
		}
	}
	// The oldest session was evicted by the 6th login.
	if _, err := svc.ValidateToken(ctx, first.AccessToken); err == nil {
		t.Fatal("oldest session should have been evicted at the device limit")
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	svc, _, _ := newTestService()
	ctx := context.Background()
	tokens := registerAndLogin(t, svc)
	if err := svc.Logout(ctx, tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateToken(ctx, tokens.AccessToken); err == nil {
		t.Fatal("access token should not validate after logout")
	}
}
