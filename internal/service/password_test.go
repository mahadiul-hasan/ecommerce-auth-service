package service

import (
	"context"
	"errors"
	"testing"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/auth"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/lockout"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/store"
)

type capturingPublisher struct {
	events []string
	last   map[string]any
}

func (p *capturingPublisher) Publish(_ context.Context, eventType string, payload map[string]any) error {
	p.events = append(p.events, eventType)
	p.last = payload
	return nil
}

func TestPasswordResetAndChangeFlow(t *testing.T) {
	pub := &capturingPublisher{}
	svc := New(store.NewMemoryStore(),
		auth.NewTokenIssuer("test-secret-test-secret-test-secret-32"),
		lockout.NewLocker(lockout.NewMemoryStore()), pub)
	ctx := context.Background()

	if _, err := svc.Register(ctx, "reset@example.com", "Reset User", "password-123"); err != nil {
		t.Fatal(err)
	}
	// user.registered payload follows the contract (camelCase).
	if pub.last["userId"] == "" || pub.last["fullName"] != "Reset User" ||
		pub.last["role"] != "customer" || pub.last["verificationToken"] == "" {
		t.Fatalf("user.registered payload = %+v", pub.last)
	}
	tokens, err := svc.Login(ctx, "reset@example.com", "password-123", LoginContext{IP: "203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}

	// Unknown email: same outward answer, no event.
	before := len(pub.events)
	if err := svc.RequestPasswordReset(ctx, "ghost@example.com"); err != nil {
		t.Fatal(err)
	}
	if len(pub.events) != before {
		t.Fatal("reset event published for unknown email")
	}

	if err := svc.RequestPasswordReset(ctx, "reset@example.com"); err != nil {
		t.Fatal(err)
	}
	if pub.events[len(pub.events)-1] != "user.password_reset_requested" {
		t.Fatalf("events = %v", pub.events)
	}
	resetToken, _ := pub.last["resetToken"].(string)
	if resetToken == "" {
		t.Fatal("reset token missing from event payload")
	}
	if err := svc.ResetPassword(ctx, resetToken, "brand-new-password"); err != nil {
		t.Fatal(err)
	}
	// Token is single-use; old sessions are revoked; old password fails.
	if err := svc.ResetPassword(ctx, resetToken, "brand-new-password"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("second reset err=%v, want ErrInvalidToken", err)
	}
	if _, err := svc.ValidateToken(ctx, tokens.AccessToken); err == nil {
		t.Fatal("session should be revoked after password reset")
	}
	if _, err := svc.Login(ctx, "reset@example.com", "password-123", LoginContext{IP: "203.0.113.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password login err=%v", err)
	}
	fresh, err := svc.Login(ctx, "reset@example.com", "brand-new-password", LoginContext{IP: "203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}

	// ChangePassword: wrong current password rejected, right one works
	// and revokes sessions.
	userID := fresh.User.ID
	if err := svc.ChangePassword(ctx, userID, "wrong-password", "final-password-1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("change with wrong current err=%v", err)
	}
	if err := svc.ChangePassword(ctx, userID, "brand-new-password", "final-password-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateToken(ctx, fresh.AccessToken); err == nil {
		t.Fatal("session should be revoked after password change")
	}
	if _, err := svc.Login(ctx, "reset@example.com", "final-password-1", LoginContext{IP: "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
}
