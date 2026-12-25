// Package store defines the persistence interface for auth-service and
// provides Postgres and in-memory implementations.
//
// SQL injection rule for this codebase: every query is parameterized
// ($1, $2, ... placeholders). User input is NEVER concatenated into SQL.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/domain"
)

var (
	ErrNotFound    = errors.New("record not found")
	ErrEmailExists = errors.New("email already registered")
)

// Store is everything the service layer needs from persistence.
type Store interface {
	CreateUser(ctx context.Context, user *domain.User) error
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	GetUserByID(ctx context.Context, id string) (*domain.User, error)
	SetEmailVerified(ctx context.Context, userID string) error
	// UpdatePassword replaces the bcrypt hash (password reset/change).
	UpdatePassword(ctx context.Context, userID, passwordHash string) error

	CreateSession(ctx context.Context, session *domain.Session) error
	GetSessionByRefreshHash(ctx context.Context, hash string) (*domain.Session, error)
	GetSessionByID(ctx context.Context, id string) (*domain.Session, error)
	// ListActiveSessions returns non-revoked, non-expired sessions,
	// oldest first (used for the multi-device limit).
	ListActiveSessions(ctx context.Context, userID string, now time.Time) ([]*domain.Session, error)
	RevokeSession(ctx context.Context, sessionID, reason string, now time.Time) error
	RevokeAllUserSessions(ctx context.Context, userID, reason string, now time.Time) error

	// Email verification tokens are stored hashed, like refresh tokens.
	CreateEmailVerification(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	// ConsumeEmailVerification marks the token used and returns the
	// user ID. ErrNotFound if unknown, expired, or already used.
	ConsumeEmailVerification(ctx context.Context, tokenHash string, now time.Time) (string, error)

	// Password-reset tokens are stored hashed, like refresh tokens.
	CreatePasswordReset(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	// ConsumePasswordReset marks the token used and returns the user ID.
	// ErrNotFound if unknown, expired, or already used.
	ConsumePasswordReset(ctx context.Context, tokenHash string, now time.Time) (string, error)

	// RecordLoginAttempt appends to the audit log (login_attempts).
	RecordLoginAttempt(ctx context.Context, email, ip, deviceID string, success bool, now time.Time) error

	Ping(ctx context.Context) error
}
