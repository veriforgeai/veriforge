package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Per-IP sliding-window limits for anonymous coding sandbox requests
// (POST /v1/open/coding/turns and POST /v1/open/coding/run). They layer on
// top of the shared open per-IP limiter and the global anonymous budget in
// open_budget.go: a request is admitted only when every layer allows it.
//
// Each window reuses the ipRateLimiter sliding-window store. Bucket keys are
// HMAC-SHA256 of the client IP under a per-process random salt, so limiter
// state never holds a raw client IP and never logs one. A limiter that cannot
// initialise its key or store fails closed with the existing rate-limit error
// shape (429 rate_limited).
const (
	defaultCodingRateHourlyLimit = 10
	defaultCodingRateDailyLimit  = 30
	maxCodingRateLimit           = 1000000
	codingRateHourlyWindow       = time.Hour
	codingRateDailyWindow        = 24 * time.Hour
	codingRateUnavailableRetry   = 60 * time.Second
)

const (
	codingRateHourlyEnv = "VERIFORGE_CODING_RATE_LIMIT_PER_IP_HOURLY"
	codingRateDailyEnv  = "VERIFORGE_CODING_RATE_LIMIT_PER_IP_DAILY"
)

type codingRateCharge struct {
	key    string
	hourly uint64
	daily  uint64
}

type codingRateStatus struct {
	HourlyLimit     int
	HourlyRemaining int
	HourlyResetAt   time.Time
	DailyLimit      int
	DailyRemaining  int
	DailyResetAt    time.Time
}

type codingRateDenial struct {
	hourly      bool
	retryAfter  time.Duration
	status      codingRateStatus
	unavailable bool
}

type codingRateLimiter struct {
	mu       sync.Mutex
	hourly   *ipRateLimiter
	daily    *ipRateLimiter
	salt     []byte
	storeErr error
}

func codingRateLimitFromEnv(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 0 || parsed > maxCodingRateLimit {
		return fallback
	}
	return parsed
}

func codingRateLimitNow() time.Time {
	return time.Now().UTC()
}

func newCodingRateLimiterFromEnv() *codingRateLimiter {
	return newCodingRateLimiter(
		codingRateLimitFromEnv(codingRateHourlyEnv, defaultCodingRateHourlyLimit),
		codingRateLimitFromEnv(codingRateDailyEnv, defaultCodingRateDailyLimit),
		codingRateLimitNow,
	)
}

// newCodingRateLimiter builds the two windows. A limit of 0 disables that
// window, matching the global budget env convention. The caller's now
// function drives both windows so tests can advance the rolling clock.
func newCodingRateLimiter(hourlyLimit, dailyLimit int, now func() time.Time) *codingRateLimiter {
	if now == nil {
		now = codingRateLimitNow
	}
	limiter := &codingRateLimiter{}
	if hourlyLimit > 0 {
		limiter.hourly = newIPRateLimiter(hourlyLimit, codingRateHourlyWindow)
		limiter.hourly.now = now
	}
	if dailyLimit > 0 {
		limiter.daily = newIPRateLimiter(dailyLimit, codingRateDailyWindow)
		limiter.daily.now = now
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		limiter.storeErr = err
		return limiter
	}
	limiter.salt = salt
	return limiter
}

func (l *codingRateLimiter) bucketKey(ip string) string {
	mac := hmac.New(sha256.New, l.salt)
	mac.Write([]byte(strings.TrimSpace(ip)))
	return hex.EncodeToString(mac.Sum(nil))
}

// admit checks both windows and records one request only when both allow it.
// A denied call charges nothing; a partial admission (hourly allowed, daily
// denied) refunds the hourly charge before returning.
func (l *codingRateLimiter) admit(ip string) (codingRateCharge, *codingRateDenial) {
	if l == nil {
		return codingRateCharge{}, &codingRateDenial{unavailable: true, retryAfter: codingRateUnavailableRetry}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.storeErr != nil || len(l.salt) == 0 {
		return codingRateCharge{}, &codingRateDenial{unavailable: true, retryAfter: codingRateUnavailableRetry}
	}
	key := l.bucketKey(ip)
	charge := codingRateCharge{key: key}
	if l.hourly != nil {
		allowed, _, retryAfter, seq := l.hourly.allowWithCharge(key)
		if !allowed {
			if retryAfter < time.Second {
				retryAfter = time.Second
			}
			return codingRateCharge{}, &codingRateDenial{hourly: true, retryAfter: retryAfter, status: l.statusLocked(key)}
		}
		charge.hourly = seq
	}
	if l.daily != nil {
		allowed, _, retryAfter, seq := l.daily.allowWithCharge(key)
		if !allowed {
			if l.hourly != nil && charge.hourly != 0 {
				l.hourly.refund(key, charge.hourly)
			}
			if retryAfter < time.Second {
				retryAfter = time.Second
			}
			return codingRateCharge{}, &codingRateDenial{hourly: false, retryAfter: retryAfter, status: l.statusLocked(key)}
		}
		charge.daily = seq
	}
	return charge, nil
}

// refund gives back an admission charge when the request is later rejected
// before a job or sandbox run is admitted.
func (l *codingRateLimiter) refund(charge codingRateCharge) {
	if l == nil || charge.key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hourly != nil && charge.hourly != 0 {
		l.hourly.refund(charge.key, charge.hourly)
	}
	if l.daily != nil && charge.daily != 0 {
		l.daily.refund(charge.key, charge.daily)
	}
}

func (l *codingRateLimiter) status(ip string) codingRateStatus {
	if l == nil || l.storeErr != nil || len(l.salt) == 0 {
		return codingRateStatus{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.statusLocked(l.bucketKey(ip))
}

func (l *codingRateLimiter) statusLocked(key string) codingRateStatus {
	var status codingRateStatus
	if l.hourly != nil {
		rate := l.hourly.status(key)
		status.HourlyLimit = rate.Limit
		status.HourlyRemaining = rate.Remaining
		status.HourlyResetAt = rate.ResetAt
	}
	if l.daily != nil {
		rate := l.daily.status(key)
		status.DailyLimit = rate.Limit
		status.DailyRemaining = rate.Remaining
		status.DailyResetAt = rate.ResetAt
	}
	return status
}

func setCodingRateHeaders(w http.ResponseWriter, status codingRateStatus) {
	if status.HourlyLimit > 0 {
		w.Header().Set("X-Veriforge-Coding-RateLimit-Hourly-Limit", strconv.Itoa(status.HourlyLimit))
		w.Header().Set("X-Veriforge-Coding-RateLimit-Hourly-Remaining", strconv.Itoa(status.HourlyRemaining))
	}
	if status.DailyLimit > 0 {
		w.Header().Set("X-Veriforge-Coding-RateLimit-Daily-Limit", strconv.Itoa(status.DailyLimit))
		w.Header().Set("X-Veriforge-Coding-RateLimit-Daily-Remaining", strconv.Itoa(status.DailyRemaining))
	}
}
