// Package lockout implements gradual login lockout: repeated failed
// logins lock the account for progressively longer periods, tracked
// independently at three levels — account, IP address, and device —
// so neither credential stuffing (many IPs, one account) nor password
// spraying (one IP, many accounts) slips through.
//
// Schedule (consecutive failures -> lock duration):
//
//	1-3: no lock    4: 30s    5: 2m    6: 5m    7: 15m
//	8: 1h           9: 6h     10+: 24h and a security alert event
//
// A successful login resets all three counters.
package lockout

import (
	"sync"
	"time"
)

// AlertThreshold is the failure count at which a security alert fires
// (event "auth.lockout_alert") in addition to the 24h lock.
const AlertThreshold = 10

// LockDuration returns how long to lock after the given number of
// consecutive failures. Zero means "not locked yet".
func LockDuration(failures int) time.Duration {
	switch {
	case failures <= 3:
		return 0
	case failures == 4:
		return 30 * time.Second
	case failures == 5:
		return 2 * time.Minute
	case failures == 6:
		return 5 * time.Minute
	case failures == 7:
		return 15 * time.Minute
	case failures == 8:
		return 1 * time.Hour
	case failures == 9:
		return 6 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// CounterStore persists failure counters. The in-memory implementation
// below is for local development and tests; production uses Redis
// (keys "lockout:acct:<email>", "lockout:ip:<ip>", "lockout:dev:<id>"
// with INCR + EXPIRE, lock expiry stored alongside), which keeps the
// counters consistent across auth-service replicas.
type CounterStore interface {
	// Increment records one failure for key and returns the new
	// consecutive-failure count and the resulting lock expiry
	// (zero time when not locked).
	Increment(key string, now time.Time) (failures int, lockedUntil time.Time)
	// LockedUntil returns the current lock expiry for key, if any.
	LockedUntil(key string, now time.Time) (time.Time, bool)
	// Reset clears the counter (successful login).
	Reset(key string)
}

// decayAfter: a counter with no failure for this long is forgotten, so
// an occasional typo months apart never accumulates into a lock.
const decayAfter = 24 * time.Hour

type counter struct {
	failures    int
	lockedUntil time.Time
	lastFailure time.Time
}

// MemoryStore is a goroutine-safe in-memory CounterStore.
type MemoryStore struct {
	mu       sync.Mutex
	counters map[string]*counter
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{counters: make(map[string]*counter)}
}

func (m *MemoryStore) Increment(key string, now time.Time) (int, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.counters[key]
	if !ok || now.Sub(c.lastFailure) > decayAfter {
		c = &counter{}
		m.counters[key] = c
	}
	c.failures++
	c.lastFailure = now
	if d := LockDuration(c.failures); d > 0 {
		c.lockedUntil = now.Add(d)
	}
	return c.failures, c.lockedUntil
}

func (m *MemoryStore) LockedUntil(key string, now time.Time) (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.counters[key]
	if !ok || c.lockedUntil.IsZero() || !now.Before(c.lockedUntil) {
		return time.Time{}, false
	}
	return c.lockedUntil, true
}

func (m *MemoryStore) Reset(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.counters, key)
}

// Keys are the three counter keys checked for one login attempt.
type Keys struct {
	Account string // normalized email
	IP      string
	Device  string // device fingerprint / device ID cookie; may be empty
}

func (k Keys) all() []string {
	keys := []string{"acct:" + k.Account, "ip:" + k.IP}
	if k.Device != "" {
		keys = append(keys, "dev:"+k.Device)
	}
	return keys
}

// Locker applies the gradual-lockout policy across the three levels.
type Locker struct {
	store CounterStore
	now   func() time.Time
	// OnAlert, when set, is called once per failure that reaches the
	// alert threshold (wire it to publish "auth.lockout_alert").
	OnAlert func(keys Keys, failures int)
}

func NewLocker(store CounterStore) *Locker {
	return &Locker{store: store, now: time.Now}
}

// Check reports whether any of the three levels is currently locked,
// and how long the caller must wait (the longest remaining lock).
func (l *Locker) Check(keys Keys) (locked bool, retryAfter time.Duration) {
	now := l.now()
	for _, key := range keys.all() {
		if until, ok := l.store.LockedUntil(key, now); ok {
			if remaining := until.Sub(now); remaining > retryAfter {
				retryAfter = remaining
				locked = true
			}
		}
	}
	return locked, retryAfter
}

// RecordFailure counts one failed attempt at all three levels and
// returns the lock duration now in force (0 if still in the grace
// range) and whether the alert threshold was reached.
func (l *Locker) RecordFailure(keys Keys) (lockFor time.Duration, alert bool) {
	now := l.now()
	for _, key := range keys.all() {
		failures, lockedUntil := l.store.Increment(key, now)
		if !lockedUntil.IsZero() && lockedUntil.After(now) {
			if d := lockedUntil.Sub(now); d > lockFor {
				lockFor = d
			}
		}
		if failures >= AlertThreshold {
			alert = true
		}
	}
	if alert && l.OnAlert != nil {
		l.OnAlert(keys, AlertThreshold)
	}
	return lockFor, alert
}

// RecordSuccess resets all three counters after a successful login.
func (l *Locker) RecordSuccess(keys Keys) {
	for _, key := range keys.all() {
		l.store.Reset(key)
	}
}
