package lockout

import (
	"testing"
	"time"
)

func TestLockDurationSchedule(t *testing.T) {
	cases := []struct {
		failures int
		want     time.Duration
	}{
		{1, 0}, {2, 0}, {3, 0},
		{4, 30 * time.Second},
		{5, 2 * time.Minute},
		{6, 5 * time.Minute},
		{7, 15 * time.Minute},
		{8, 1 * time.Hour},
		{9, 6 * time.Hour},
		{10, 24 * time.Hour},
		{25, 24 * time.Hour},
	}
	for _, tc := range cases {
		if got := LockDuration(tc.failures); got != tc.want {
			t.Errorf("LockDuration(%d) = %v, want %v", tc.failures, got, tc.want)
		}
	}
}

func TestLockerGraceThenLockThenReset(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	locker := NewLocker(NewMemoryStore())
	locker.now = func() time.Time { return now }
	keys := Keys{Account: "a@example.com", IP: "203.0.113.1", Device: "dev-1"}

	// First 3 failures: no lock.
	for i := 1; i <= 3; i++ {
		if lockFor, _ := locker.RecordFailure(keys); lockFor != 0 {
			t.Fatalf("failure %d: lockFor = %v, want 0", i, lockFor)
		}
		if locked, _ := locker.Check(keys); locked {
			t.Fatalf("failure %d: unexpectedly locked", i)
		}
	}

	// 4th failure: 30s lock.
	lockFor, alert := locker.RecordFailure(keys)
	if lockFor != 30*time.Second || alert {
		t.Fatalf("4th failure: lockFor=%v alert=%v, want 30s/false", lockFor, alert)
	}
	locked, retryAfter := locker.Check(keys)
	if !locked || retryAfter != 30*time.Second {
		t.Fatalf("Check after 4th failure: locked=%v retryAfter=%v", locked, retryAfter)
	}

	// After the lock expires the next failure escalates to 2m.
	now = now.Add(31 * time.Second)
	if locked, _ := locker.Check(keys); locked {
		t.Fatal("lock should have expired after 30s")
	}
	if lockFor, _ := locker.RecordFailure(keys); lockFor != 2*time.Minute {
		t.Fatalf("5th failure: lockFor=%v, want 2m", lockFor)
	}

	// Successful login resets everything.
	locker.RecordSuccess(keys)
	if locked, _ := locker.Check(keys); locked {
		t.Fatal("counters should be reset after success")
	}
	if lockFor, _ := locker.RecordFailure(keys); lockFor != 0 {
		t.Fatalf("first failure after reset: lockFor=%v, want 0", lockFor)
	}
}

func TestLockerLevelsAreIndependent(t *testing.T) {
	locker := NewLocker(NewMemoryStore())
	attacker := Keys{Account: "victim@example.com", IP: "198.51.100.9", Device: "dev-x"}
	for i := 0; i < 4; i++ {
		locker.RecordFailure(attacker)
	}
	// Same account from a clean IP/device is still locked (account level).
	if locked, _ := locker.Check(Keys{Account: "victim@example.com", IP: "203.0.113.5", Device: "dev-y"}); !locked {
		t.Error("account-level lock should apply from any IP")
	}
	// A different account from the attacker's IP is locked (IP level).
	if locked, _ := locker.Check(Keys{Account: "other@example.com", IP: "198.51.100.9", Device: "dev-z"}); !locked {
		t.Error("IP-level lock should apply to other accounts")
	}
	// A completely clean combination is not locked.
	if locked, _ := locker.Check(Keys{Account: "other@example.com", IP: "203.0.113.5", Device: "dev-y"}); locked {
		t.Error("clean account/IP/device should not be locked")
	}
}

func TestLockerAlertAtThreshold(t *testing.T) {
	locker := NewLocker(NewMemoryStore())
	alerts := 0
	locker.OnAlert = func(keys Keys, failures int) { alerts++ }
	keys := Keys{Account: "a@example.com", IP: "203.0.113.1"}
	for i := 1; i <= 9; i++ {
		if _, alert := locker.RecordFailure(keys); alert {
			t.Fatalf("alert fired early at failure %d", i)
		}
	}
	lockFor, alert := locker.RecordFailure(keys) // 10th
	if !alert || lockFor != 24*time.Hour {
		t.Fatalf("10th failure: lockFor=%v alert=%v, want 24h/true", lockFor, alert)
	}
	if alerts != 1 {
		t.Fatalf("OnAlert called %d times, want 1", alerts)
	}
}
