package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterAllowDenyRefillCleanup(t *testing.T) {
	lim := New(60, 2)
	defer lim.Stop()
	now := time.Unix(0, 0)
	if !lim.AllowAt("1.2.3.4", now) || !lim.AllowAt("1.2.3.4", now) {
		t.Fatal("first burst requests should be allowed")
	}
	if lim.AllowAt("1.2.3.4", now) {
		t.Fatal("third immediate request should be denied")
	}
	if !lim.AllowAt("1.2.3.4", now.Add(time.Second)) {
		t.Fatal("request should be allowed after refill")
	}
	if removed := lim.Cleanup(now.Add(10 * time.Minute)); removed != 1 {
		t.Fatalf("cleanup removed %d buckets, want 1", removed)
	}
}

func TestLimiterBackgroundCleanup(t *testing.T) {
	lim := newWithCleanupInterval(60, 1, 5*time.Millisecond)
	defer lim.Stop()
	lim.idleTTL = 5 * time.Millisecond

	if !lim.Allow("1.2.3.4") {
		t.Fatal("first request should be allowed")
	}

	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if lim.Len() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("background cleanup did not remove idle bucket, len=%d", lim.Len())
}
