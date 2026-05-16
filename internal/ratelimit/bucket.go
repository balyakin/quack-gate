package ratelimit

import (
	"sync"
	"time"
)

type Limiter struct {
	mu        sync.Mutex
	stopOnce  sync.Once
	rate      float64
	burst     float64
	buckets   map[string]*bucket
	idleTTL   time.Duration
	lastClean time.Time
	cleanup   time.Duration
	done      chan struct{}
}

type bucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

func New(requestsPerMinute, burst int) *Limiter {
	return newWithCleanupInterval(requestsPerMinute, burst, time.Minute)
}

func newWithCleanupInterval(requestsPerMinute, burst int, cleanupInterval time.Duration) *Limiter {
	rate := float64(requestsPerMinute) / 60.0
	if cleanupInterval <= 0 {
		cleanupInterval = time.Minute
	}
	l := &Limiter{
		rate:      rate,
		burst:     float64(burst),
		buckets:   map[string]*bucket{},
		idleTTL:   5 * time.Minute,
		lastClean: time.Now(),
		cleanup:   cleanupInterval,
		done:      make(chan struct{}),
	}
	go l.cleanupLoop()
	return l
}

func (l *Limiter) Stop() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() {
		close(l.done)
	})
}

func (l *Limiter) Allow(key string) bool {
	return l.AllowAt(key, time.Now())
}

func (l *Limiter) AllowAt(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastClean) >= time.Minute {
		l.cleanupLocked(now)
	}
	if l.burst <= 0 {
		return false
	}

	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now, lastSeen: now}
		l.buckets[key] = b
	}
	if l.rate > 0 && now.After(b.last) {
		elapsed := now.Sub(b.last).Seconds()
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.last = now
	b.lastSeen = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

func (l *Limiter) Cleanup(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cleanupLocked(now)
}

func (l *Limiter) cleanupLocked(now time.Time) int {
	removed := 0
	for key, b := range l.buckets {
		if now.Sub(b.lastSeen) > l.idleTTL {
			delete(l.buckets, key)
			removed++
		}
	}
	l.lastClean = now
	return removed
}

func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(l.cleanup)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			l.Cleanup(now)
		case <-l.done:
			return
		}
	}
}
