package auth

import (
	"os"
	"strconv"
	"sync"
	"time"
)

type ipLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

func newIPLimiter(limit int, window time.Duration) *ipLimiter {
	return &ipLimiter{limit: limit, window: window, hits: map[string][]time.Time{}}
}

func loginLimitFromEnv() int {
	if n, err := strconv.Atoi(os.Getenv("HG_LOGIN_RATE_PER_MIN")); err == nil && n > 0 {
		return n
	}
	return 10
}

var loginLimiter = newIPLimiter(loginLimitFromEnv(), time.Minute)

func (l *ipLimiter) allow(key string) bool {
	now := time.Now()
	cut := now.Add(-l.window)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 50000 {
		for k, v := range l.hits {
			if len(v) == 0 || v[len(v)-1].Before(cut) {
				delete(l.hits, k)
			}
		}
	}
	h := l.hits[key]
	i := 0
	for i < len(h) && h[i].Before(cut) {
		i++
	}
	h = h[i:]
	if len(h) >= l.limit {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}
