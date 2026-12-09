package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	webSessionCookie = "kbox_auth"
	webSessionTTL    = 7 * 24 * time.Hour
	maxWebSessions   = 64

	loginFreeFailures = 5                // failures allowed before backoff starts
	loginBaseLockout  = 30 * time.Second // first lockout; doubles per further failure
	loginMaxLockout   = 5 * time.Minute
	loginFailureReset = 15 * time.Minute // forget a client after this long without failures
	maxLoginClients   = 1024
)

// webSessionStore holds random, server-side console sessions. A cookie is only a
// random handle, so it reveals nothing about the password, expires on its own, and
// every session is dropped when the console secret changes or kbox restarts.
type webSessionStore struct {
	mu       sync.Mutex
	sessions map[[32]byte]time.Time // sha256(token) -> expiry
	now      func() time.Time
}

func newWebSessionStore() *webSessionStore {
	return &webSessionStore{sessions: make(map[[32]byte]time.Time), now: time.Now}
}

func (st *webSessionStore) Issue() string {
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	tok := hex.EncodeToString(rnd[:])
	now := st.now()

	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(now)
	for len(st.sessions) >= maxWebSessions {
		var oldestKey [32]byte
		var oldest time.Time
		first := true
		for k, exp := range st.sessions {
			if first || exp.Before(oldest) {
				oldestKey, oldest, first = k, exp, false
			}
		}
		delete(st.sessions, oldestKey)
	}
	st.sessions[sha256.Sum256([]byte(tok))] = now.Add(webSessionTTL)
	return tok
}

func (st *webSessionStore) Valid(tok string) bool {
	if tok == "" {
		return false
	}
	key := sha256.Sum256([]byte(tok))
	st.mu.Lock()
	defer st.mu.Unlock()
	exp, ok := st.sessions[key]
	if !ok {
		return false
	}
	if !st.now().Before(exp) {
		delete(st.sessions, key)
		return false
	}
	return true
}

func (st *webSessionStore) Revoke(tok string) {
	st.mu.Lock()
	delete(st.sessions, sha256.Sum256([]byte(tok)))
	st.mu.Unlock()
}

func (st *webSessionStore) RevokeAll() {
	st.mu.Lock()
	st.sessions = make(map[[32]byte]time.Time)
	st.mu.Unlock()
}

func (st *webSessionStore) pruneLocked(now time.Time) {
	for k, exp := range st.sessions {
		if !now.Before(exp) {
			delete(st.sessions, k)
		}
	}
}

func setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     webSessionCookie,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(webSessionTTL / time.Second),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     webSessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// loginLimiter applies exponential backoff per client address after repeated wrong
// passwords, covering both the login form and Bearer / X-Ghost-Token headers.
type loginLimiter struct {
	mu      sync.Mutex
	clients map[string]*loginFailState
	now     func() time.Time
}

type loginFailState struct {
	failures    int
	lastFailure time.Time
	lockedUntil time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{clients: make(map[string]*loginFailState), now: time.Now}
}

// Blocked reports whether the client must wait, and for how long.
func (l *loginLimiter) Blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.clients[key]
	if !ok {
		return false, 0
	}
	now := l.now()
	if now.Sub(st.lastFailure) >= loginFailureReset {
		delete(l.clients, key)
		return false, 0
	}
	if now.Before(st.lockedUntil) {
		return true, st.lockedUntil.Sub(now)
	}
	return false, 0
}

func (l *loginLimiter) Failure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	st, ok := l.clients[key]
	if !ok || now.Sub(st.lastFailure) >= loginFailureReset {
		if !ok && len(l.clients) >= maxLoginClients {
			l.pruneLocked(now)
		}
		st = &loginFailState{}
		l.clients[key] = st
	}
	st.failures++
	st.lastFailure = now
	if st.failures >= loginFreeFailures {
		lock := loginBaseLockout
		for i := loginFreeFailures; i < st.failures && lock < loginMaxLockout; i++ {
			lock *= 2
		}
		if lock > loginMaxLockout {
			lock = loginMaxLockout
		}
		st.lockedUntil = now.Add(lock)
	}
}

func (l *loginLimiter) Success(key string) {
	l.mu.Lock()
	delete(l.clients, key)
	l.mu.Unlock()
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for k, st := range l.clients {
		if now.Sub(st.lastFailure) >= loginFailureReset {
			delete(l.clients, k)
		}
	}
	// Still full: drop the stalest entries so memory stays bounded.
	for len(l.clients) >= maxLoginClients {
		var stalestKey string
		var stalest time.Time
		first := true
		for k, st := range l.clients {
			if first || st.lastFailure.Before(stalest) {
				stalestKey, stalest, first = k, st.lastFailure, false
			}
		}
		delete(l.clients, stalestKey)
	}
}

// loginClientKey identifies the client by its TCP peer address. Requests relayed by
// uhttpd's /kbox/ proxy all share the loopback key, which only slows guessing further.
func loginClientKey(r *http.Request) string {
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

// presentedHeaderSecret reports whether the request carries a password-equivalent
// header credential (as opposed to a session cookie).
func presentedHeaderSecret(r *http.Request) bool {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return true
	}
	return strings.TrimSpace(r.Header.Get("X-Ghost-Token")) != ""
}

func writeTooManyAttempts(w http.ResponseWriter, wait time.Duration) {
	secs := int((wait + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"ok":          false,
		"error":       "口令错误次数过多，请 " + strconv.Itoa(secs) + " 秒后再试",
		"retry_after": secs,
	})
}
