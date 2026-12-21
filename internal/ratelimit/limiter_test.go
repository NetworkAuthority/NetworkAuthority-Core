package ratelimit

import (
	"testing"
	"time"
)

func TestTokenBucketBurstAndRefill(t *testing.T) {
	limiter := New(2, 2, 10)
	now := time.Unix(100, 0)
	limiter.now = func() time.Time { return now }

	if !limiter.Allow("client-a") || !limiter.Allow("client-a") {
		t.Fatal("initial burst should be available")
	}
	if limiter.Allow("client-a") {
		t.Fatal("burst should be exhausted")
	}
	now = now.Add(500 * time.Millisecond)
	if !limiter.Allow("client-a") {
		t.Fatal("one token should refill after half a second")
	}
}

func TestLimiterBoundsClientStateAndExpiresIdleEntries(t *testing.T) {
	limiter := New(1, 1, 2)
	now := time.Unix(100, 0)
	limiter.now = func() time.Time { return now }

	if !limiter.Allow("client-a") || !limiter.Allow("client-b") {
		t.Fatal("first two clients should be admitted")
	}
	if limiter.Allow("client-c") {
		t.Fatal("new clients should be denied when the state table is full")
	}
	now = now.Add(idleTTL + time.Second)
	if !limiter.Allow("client-c") {
		t.Fatal("idle entries should be evicted to admit a new client")
	}
	if limiter.Clients() != 1 {
		t.Fatalf("client state count = %d, want 1", limiter.Clients())
	}
}

func TestDisabledLimiterAllowsRequests(t *testing.T) {
	limiter := New(0, 1, 1)
	for i := 0; i < 100; i++ {
		if !limiter.Allow("client") {
			t.Fatal("disabled limiter must allow requests")
		}
	}
}
