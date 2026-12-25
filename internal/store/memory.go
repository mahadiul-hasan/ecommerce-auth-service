package store

import (
	"context"
	"sync"
	"time"

	"github.com/mahadiul-hasan/ecommerce-auth-service/internal/domain"
)

// MemoryStore is an in-memory Store for local development and tests.
// Data is lost on restart; production uses PostgresStore.
type MemoryStore struct {
	mu             sync.Mutex
	usersByID      map[string]*domain.User
	usersByEmail   map[string]*domain.User
	sessionsByID   map[string]*domain.Session
	verifications  map[string]*verification // token hash -> record
	passwordResets map[string]*verification // token hash -> record
}

type verification struct {
	userID    string
	expiresAt time.Time
	used      bool
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		usersByID:      make(map[string]*domain.User),
		usersByEmail:   make(map[string]*domain.User),
		sessionsByID:   make(map[string]*domain.Session),
		verifications:  make(map[string]*verification),
		passwordResets: make(map[string]*verification),
	}
}

func cloneUser(u *domain.User) *domain.User { c := *u; return &c }
func cloneSession(s *domain.Session) *domain.Session {
	c := *s
	if s.RevokedAt != nil {
		t := *s.RevokedAt
		c.RevokedAt = &t
	}
	return &c
}

func (m *MemoryStore) CreateUser(_ context.Context, user *domain.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.usersByEmail[user.Email]; exists {
		return ErrEmailExists
	}
	stored := cloneUser(user)
	m.usersByID[stored.ID] = stored
	m.usersByEmail[stored.Email] = stored
	return nil
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usersByEmail[email]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id string) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usersByID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) SetEmailVerified(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usersByID[userID]
	if !ok {
		return ErrNotFound
	}
	u.EmailVerified = true
	u.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryStore) UpdatePassword(_ context.Context, userID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usersByID[userID]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = passwordHash
	u.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryStore) CreateSession(_ context.Context, session *domain.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionsByID[session.ID] = cloneSession(session)
	return nil
}

func (m *MemoryStore) GetSessionByRefreshHash(_ context.Context, hash string) (*domain.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessionsByID {
		if s.RefreshTokenHash == hash {
			return cloneSession(s), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetSessionByID(_ context.Context, id string) (*domain.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessionsByID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneSession(s), nil
}

func (m *MemoryStore) ListActiveSessions(_ context.Context, userID string, now time.Time) ([]*domain.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domain.Session
	for _, s := range m.sessionsByID {
		if s.UserID == userID && s.IsActive(now) {
			out = append(out, cloneSession(s))
		}
	}
	// Oldest first so the device limit evicts the oldest session.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.Before(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) RevokeSession(_ context.Context, sessionID, reason string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessionsByID[sessionID]
	if !ok {
		return ErrNotFound
	}
	if s.RevokedAt == nil {
		s.RevokedAt = &now
		s.RevokeReason = reason
	}
	return nil
}

func (m *MemoryStore) RevokeAllUserSessions(_ context.Context, userID, reason string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessionsByID {
		if s.UserID == userID && s.RevokedAt == nil {
			s.RevokedAt = &now
			s.RevokeReason = reason
		}
	}
	return nil
}

func (m *MemoryStore) CreateEmailVerification(_ context.Context, userID, tokenHash string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifications[tokenHash] = &verification{userID: userID, expiresAt: expiresAt}
	return nil
}

func (m *MemoryStore) ConsumeEmailVerification(_ context.Context, tokenHash string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.verifications[tokenHash]
	if !ok || v.used || now.After(v.expiresAt) {
		return "", ErrNotFound
	}
	v.used = true
	return v.userID, nil
}

func (m *MemoryStore) CreatePasswordReset(_ context.Context, userID, tokenHash string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.passwordResets[tokenHash] = &verification{userID: userID, expiresAt: expiresAt}
	return nil
}

func (m *MemoryStore) ConsumePasswordReset(_ context.Context, tokenHash string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.passwordResets[tokenHash]
	if !ok || v.used || now.After(v.expiresAt) {
		return "", ErrNotFound
	}
	v.used = true
	return v.userID, nil
}

func (m *MemoryStore) RecordLoginAttempt(_ context.Context, email, ip, deviceID string, success bool, now time.Time) error {
	return nil // audit log only exists in Postgres
}

func (m *MemoryStore) Ping(_ context.Context) error { return nil }
