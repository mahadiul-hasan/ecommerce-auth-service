// Package service holds the auth business logic: register, login
// (with gradual lockout), refresh-token rotation with reuse detection,
// logout, and token validation. Transport layers (HTTP, gRPC) are thin
// wrappers around this package.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/auth"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/domain"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/lockout"
	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/store"
)

var (
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrInvalidToken       = errors.New("invalid or expired token")
	// ErrTokenReuse means an already-rotated refresh token was presented
	// again — treat as token theft: every session of the user is revoked.
	ErrTokenReuse  = errors.New("refresh token reuse detected; all sessions revoked")
	ErrWeakInput   = errors.New("invalid input")
	ErrEmailExists = store.ErrEmailExists
)

// LockedError is returned when gradual lockout blocks a login attempt.
type LockedError struct{ RetryAfter time.Duration }

func (e *LockedError) Error() string {
	return fmt.Sprintf("too many failed attempts; try again in %s", e.RetryAfter.Round(time.Second))
}

// EventPublisher emits domain events (RabbitMQ/Kafka in production).
// The notification service consumes "user.registered" to send the
// verification email.
type EventPublisher interface {
	Publish(ctx context.Context, eventType string, payload map[string]any) error
}

// LogPublisher is the development publisher: it just records events.
type LogPublisher struct{ Events []string }

func (p *LogPublisher) Publish(_ context.Context, eventType string, _ map[string]any) error {
	p.Events = append(p.Events, eventType)
	return nil
}

// Tokens is what a successful login/refresh returns to the transport.
type Tokens struct {
	AccessToken  string
	RefreshToken string // raw value; goes into the HttpOnly cookie only
	RefreshTTL   time.Duration
	// Unix seconds, for the gRPC TokenPair message.
	AccessExpiresAt  int64
	RefreshExpiresAt int64
	User             *domain.User
	SessionID        string
}

// LoginContext carries request metadata used for lockout and sessions.
type LoginContext struct {
	IP        string
	DeviceID  string
	UserAgent string
}

type AuthService struct {
	store     store.Store
	issuer    *auth.TokenIssuer
	locker    *lockout.Locker
	publisher EventPublisher
	now       func() time.Time
}

func New(store store.Store, issuer *auth.TokenIssuer, locker *lockout.Locker, publisher EventPublisher) *AuthService {
	s := &AuthService{store: store, issuer: issuer, locker: locker, publisher: publisher, now: time.Now}
	// 10+ failures: publish a security alert for the admin/notification side.
	locker.OnAlert = func(keys lockout.Keys, failures int) {
		_ = publisher.Publish(context.Background(), "auth.lockout_alert", map[string]any{
			"email": keys.Account, "ip": keys.IP, "deviceId": keys.Device, "failures": failures,
		})
	}
	return s
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// Register creates a customer account and issues an email-verification
// token. The raw token travels in the "user.registered" event so the
// notification service can email the verification link; only its hash
// is stored here.
func (s *AuthService) Register(ctx context.Context, email, name, password string) (*domain.User, error) {
	return s.createUser(ctx, email, name, password, domain.RoleCustomer)
}

// RegisterAccount is Register plus an immediate session (the gRPC
// Register RPC returns an AuthResponse with tokens). Self-registration
// is customer or seller only; admin roles are granted by an existing
// admin, never through registration.
func (s *AuthService) RegisterAccount(ctx context.Context, email, name, password string, role domain.Role, lc LoginContext) (*Tokens, error) {
	if role == "" {
		role = domain.RoleCustomer
	}
	if role != domain.RoleCustomer && role != domain.RoleSeller {
		return nil, fmt.Errorf("%w: self-registration is customer or seller only", ErrWeakInput)
	}
	user, err := s.createUser(ctx, email, name, password, role)
	if err != nil {
		return nil, err
	}
	familyID, err := auth.NewID()
	if err != nil {
		return nil, err
	}
	return s.startSession(ctx, user, familyID, lc)
}

func (s *AuthService) createUser(ctx context.Context, email, name, password string, role domain.Role) (*domain.User, error) {
	email = normalizeEmail(email)
	if !strings.Contains(email, "@") || len(password) < 8 || strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("%w: valid email, name, and a password of 8+ characters are required", ErrWeakInput)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	id, err := auth.NewID()
	if err != nil {
		return nil, err
	}
	now := s.now()
	user := &domain.User{
		ID: id, Email: email, Name: name, PasswordHash: hash,
		Role: role, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.store.CreateUser(ctx, user); err != nil {
		return nil, err
	}

	verifyToken, err := auth.NewOpaqueToken()
	if err != nil {
		return nil, err
	}
	if err := s.store.CreateEmailVerification(ctx, user.ID, auth.HashToken(verifyToken), now.Add(24*time.Hour)); err != nil {
		return nil, err
	}
	// Verification email is critical-path: notification service sends it
	// from its high-priority queue. Payload keys follow the contract
	// schema (camelCase). NOTE: master/contracts/events/user.registered.json
	// does not yet declare verificationToken (additionalProperties: false);
	// the token must ride this event or no verification email can be sent,
	// so the schema needs that one field added in the master repo.
	// Publish is best-effort here (no transactional outbox in this service
	// yet): the RabbitMQ publisher retries/reconnects, and a failure is
	// returned by Publish but does not roll back the created account.
	_ = s.publisher.Publish(ctx, "user.registered", map[string]any{
		"userId": user.ID, "email": user.Email, "fullName": user.Name,
		"role": string(user.Role), "verificationToken": verifyToken,
	})
	return user, nil
}

// VerifyEmail consumes a verification token and marks the email verified.
func (s *AuthService) VerifyEmail(ctx context.Context, rawToken string) error {
	userID, err := s.store.ConsumeEmailVerification(ctx, auth.HashToken(rawToken), s.now())
	if err != nil {
		return ErrInvalidToken
	}
	return s.store.SetEmailVerified(ctx, userID)
}

// Login verifies credentials under gradual lockout and starts a session,
// enforcing the multi-device limit (oldest session is evicted).
func (s *AuthService) Login(ctx context.Context, email, password string, lc LoginContext) (*Tokens, error) {
	email = normalizeEmail(email)
	keys := lockout.Keys{Account: email, IP: lc.IP, Device: lc.DeviceID}
	if locked, retryAfter := s.locker.Check(keys); locked {
		return nil, &LockedError{RetryAfter: retryAfter}
	}

	user, err := s.store.GetUserByEmail(ctx, email)
	// Always run a bcrypt comparison (against a dummy hash when the user
	// does not exist) so response timing does not reveal registered emails.
	// Precomputed bcrypt hash of a throwaway password (cost 12).
	hashToCheck := "$2a$12$YsjwmM.CP8pI05wmBUDE8OQc6JQjTwfSqtrOw3ZlBjm2xcMYmM.ve"
	if err == nil {
		hashToCheck = user.PasswordHash
	}
	passwordOK := auth.CheckPassword(hashToCheck, password)
	if err != nil || !passwordOK {
		s.locker.RecordFailure(keys)
		_ = s.store.RecordLoginAttempt(ctx, email, lc.IP, lc.DeviceID, false, s.now())
		return nil, ErrInvalidCredentials
	}

	s.locker.RecordSuccess(keys)
	_ = s.store.RecordLoginAttempt(ctx, email, lc.IP, lc.DeviceID, true, s.now())

	// Multi-device limit: evict oldest sessions beyond the role's limit.
	active, err := s.store.ListActiveSessions(ctx, user.ID, s.now())
	if err != nil {
		return nil, err
	}
	for len(active) >= user.Role.MaxDevices() {
		oldest := active[0]
		if err := s.store.RevokeSession(ctx, oldest.ID, "device_limit", s.now()); err != nil {
			return nil, err
		}
		active = active[1:]
	}

	familyID, err := auth.NewID()
	if err != nil {
		return nil, err
	}
	return s.startSession(ctx, user, familyID, lc)
}

// startSession creates a session row + token pair in the given family.
func (s *AuthService) startSession(ctx context.Context, user *domain.User, familyID string, lc LoginContext) (*Tokens, error) {
	rawRefresh, err := auth.NewOpaqueToken()
	if err != nil {
		return nil, err
	}
	sessionID, err := auth.NewID()
	if err != nil {
		return nil, err
	}
	now := s.now()
	ttl := auth.RefreshTokenTTL(user.Role)
	session := &domain.Session{
		ID: sessionID, UserID: user.ID, FamilyID: familyID,
		RefreshTokenHash: auth.HashToken(rawRefresh),
		DeviceID:         lc.DeviceID, IPAddress: lc.IP, UserAgent: lc.UserAgent,
		CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(ttl),
	}
	if err := s.store.CreateSession(ctx, session); err != nil {
		return nil, err
	}
	access, err := s.issuer.Issue(user.ID, string(user.Role), user.Role.Permissions(), session.ID)
	if err != nil {
		return nil, err
	}
	return &Tokens{
		AccessToken: access, RefreshToken: rawRefresh, RefreshTTL: ttl,
		AccessExpiresAt:  now.Add(auth.AccessTokenTTL).Unix(),
		RefreshExpiresAt: now.Add(ttl).Unix(),
		User:             user, SessionID: session.ID,
	}, nil
}

// Refresh rotates a refresh token: the presented token is revoked and a
// new pair is issued in the same family. Presenting an already-rotated
// (or otherwise revoked) token is reuse — every session of the user is
// revoked and an alert event is published.
func (s *AuthService) Refresh(ctx context.Context, rawRefresh string, lc LoginContext) (*Tokens, error) {
	session, err := s.store.GetSessionByRefreshHash(ctx, auth.HashToken(rawRefresh))
	if err != nil {
		return nil, ErrInvalidToken
	}
	now := s.now()
	if session.RevokedAt != nil {
		// Reuse of a rotated/revoked token: possible theft.
		_ = s.store.RevokeAllUserSessions(ctx, session.UserID, "reuse_detected", now)
		_ = s.publisher.Publish(ctx, "auth.refresh_token_reuse", map[string]any{
			"userId": session.UserID, "familyId": session.FamilyID, "ip": lc.IP,
		})
		return nil, ErrTokenReuse
	}
	if now.After(session.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	user, err := s.store.GetUserByID(ctx, session.UserID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if err := s.store.RevokeSession(ctx, session.ID, "rotated", now); err != nil {
		return nil, err
	}
	if lc.DeviceID == "" {
		lc.DeviceID = session.DeviceID
	}
	return s.startSession(ctx, user, session.FamilyID, lc)
}

// Logout revokes the session behind the presented refresh token.
func (s *AuthService) Logout(ctx context.Context, rawRefresh string) error {
	session, err := s.store.GetSessionByRefreshHash(ctx, auth.HashToken(rawRefresh))
	if err != nil {
		return nil // already gone; logout is idempotent
	}
	return s.store.RevokeSession(ctx, session.ID, "logout", s.now())
}

// ValidateToken verifies a JWT access token and confirms its session is
// still active, so logout/revocation takes effect immediately for
// callers that check (the gateway does this for sensitive operations).
func (s *AuthService) ValidateToken(ctx context.Context, accessToken string) (*auth.Claims, error) {
	claims, err := s.issuer.Verify(accessToken)
	if err != nil {
		return nil, err
	}
	session, err := s.store.GetSessionByID(ctx, claims.SessionID)
	if err != nil || !session.IsActive(s.now()) {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// RequestPasswordReset issues a single-use reset token (1 hour) and
// publishes "user.password_reset_requested" for the notification
// service's critical lane. It always returns nil for unknown emails so
// the endpoint cannot be used to enumerate registered addresses.
func (s *AuthService) RequestPasswordReset(ctx context.Context, email string) error {
	user, err := s.store.GetUserByEmail(ctx, normalizeEmail(email))
	if err != nil {
		return nil // unknown email: same outward answer
	}
	rawToken, err := auth.NewOpaqueToken()
	if err != nil {
		return err
	}
	if err := s.store.CreatePasswordReset(ctx, user.ID, auth.HashToken(rawToken), s.now().Add(time.Hour)); err != nil {
		return err
	}
	_ = s.publisher.Publish(ctx, "user.password_reset_requested", map[string]any{
		"userId": user.ID, "email": user.Email, "fullName": user.Name,
		"resetToken": rawToken,
	})
	return nil
}

// ResetPassword consumes a reset token, sets the new password, and
// revokes every session (a reset usually means the old password leaked).
func (s *AuthService) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	if len(newPassword) < 8 {
		return fmt.Errorf("%w: password of 8+ characters is required", ErrWeakInput)
	}
	userID, err := s.store.ConsumePasswordReset(ctx, auth.HashToken(rawToken), s.now())
	if err != nil {
		return ErrInvalidToken
	}
	hash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.store.UpdatePassword(ctx, userID, hash); err != nil {
		return err
	}
	return s.store.RevokeAllUserSessions(ctx, userID, "password_reset", s.now())
}

// ChangePassword verifies the current password, sets the new one, and
// revokes every session, so all devices must sign in again. (The RPC
// carries no session id, so there is no "keep this device" option.)
func (s *AuthService) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if len(newPassword) < 8 {
		return fmt.Errorf("%w: password of 8+ characters is required", ErrWeakInput)
	}
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		return ErrInvalidCredentials
	}
	if !auth.CheckPassword(user.PasswordHash, currentPassword) {
		return ErrInvalidCredentials
	}
	hash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.store.UpdatePassword(ctx, userID, hash); err != nil {
		return err
	}
	return s.store.RevokeAllUserSessions(ctx, userID, "password_changed", s.now())
}

// ValidateAccessToken is ValidateToken plus the fresh user record, for
// the gRPC ValidateToken response (email, name, email_verified).
func (s *AuthService) ValidateAccessToken(ctx context.Context, accessToken string) (*auth.Claims, *domain.User, error) {
	claims, err := s.ValidateToken(ctx, accessToken)
	if err != nil {
		return nil, nil, err
	}
	user, err := s.store.GetUserByID(ctx, claims.Subject)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	return claims, user, nil
}
