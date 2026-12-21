package ratelimit

import (
	"sync"
	"time"
)

const idleTTL = 10 * time.Minute

type bucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

type Limiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	maxItems int
	items    map[string]*bucket
	now      func() time.Time
}

func New(ratePerSecond float64, burst, maxItems int) *Limiter {
	if burst < 1 {
		burst = 1
	}
	if maxItems < 1 {
		maxItems = 1
	}
	return &Limiter{
		rate: ratePerSecond, burst: float64(burst), maxItems: maxItems,
		items: make(map[string]*bucket), now: time.Now,
	}
}

func (l *Limiter) Allow(key string) bool {
	if l.rate <= 0 {
		return true
	}
	if key == "" {
		key = "unknown"
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	current, exists := l.items[key]
	if !exists {
		if len(l.items) >= l.maxItems {
			for candidate, item := range l.items {
				if now.Sub(item.lastSeen) > idleTTL {
					delete(l.items, candidate)
				}
			}
		}
		if len(l.items) >= l.maxItems {
			return false
		}
		current = &bucket{tokens: l.burst, last: now, lastSeen: now}
		l.items[key] = current
	} else {
		elapsed := now.Sub(current.last).Seconds()
		if elapsed > 0 {
			current.tokens += elapsed * l.rate
			if current.tokens > l.burst {
				current.tokens = l.burst
			}
		}
		current.last = now
		current.lastSeen = now
	}

	if current.tokens < 1 {
		return false
	}
	current.tokens--
	return true
}

func (l *Limiter) Clients() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.items)
}
