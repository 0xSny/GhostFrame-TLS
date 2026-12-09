package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestWebSessionStoreIssueValidRevokeExpire(t *testing.T) {
	st := newWebSessionStore()
	now := time.Unix(1_700_000_000, 0)
	st.now = func() time.Time { return now }

	a, b := st.Issue(), st.Issue()
	if a == b || len(a) != 64 {
		t.Fatalf("expected distinct 32-byte hex tokens, got %q %q", a, b)
	}
	if !st.Valid(a) || !st.Valid(b) || st.Valid("") || st.Valid("nope") {
		t.Fatal("unexpected validity results")
	}
	st.Revoke(a)
	if st.Valid(a) || !st.Valid(b) {
		t.Fatal("revoke must drop only that session")
	}
	now = now.Add(webSessionTTL)
	if st.Valid(b) {
		t.Fatal("session must expire after TTL")
	}

	c := st.Issue()
	st.RevokeAll()
	if st.Valid(c) {
		t.Fatal("RevokeAll must drop every session")
	}

	first := st.Issue()
	for i := 0; i < maxWebSessions; i++ {
		now = now.Add(time.Second)
		st.Issue()
	}
	if st.Valid(first) || len(st.sessions) != maxWebSessions {
		t.Fatalf("oldest session must be evicted at cap (len=%d)", len(st.sessions))
	}
}

func TestLoginLimiterBackoff(t *testing.T) {
	l := newLoginLimiter()
	now := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < loginFreeFailures-1; i++ {
		l.Failure("10.0.0.5")
		if blocked, _ := l.Blocked("10.0.0.5"); blocked {
			t.Fatalf("must not block before %d failures (at %d)", loginFreeFailures, i+1)
		}
	}
	l.Failure("10.0.0.5")
	blocked, wait := l.Blocked("10.0.0.5")
	if !blocked || wait != loginBaseLockout {
		t.Fatalf("expected %v lockout, got blocked=%v wait=%v", loginBaseLockout, blocked, wait)
	}
	if blocked, _ := l.Blocked("10.0.0.6"); blocked {
		t.Fatal("other clients must not be blocked")
	}

	now = now.Add(loginBaseLockout)
	l.Failure("10.0.0.5")
	if _, wait := l.Blocked("10.0.0.5"); wait != 2*loginBaseLockout {
		t.Fatalf("expected doubled lockout, got %v", wait)
	}
	for i := 0; i < 20; i++ {
		l.Failure("10.0.0.5")
	}
	if _, wait := l.Blocked("10.0.0.5"); wait != loginMaxLockout {
		t.Fatalf("lockout must cap at %v, got %v", loginMaxLockout, wait)
	}

	now = now.Add(loginFailureReset)
	if blocked, _ := l.Blocked("10.0.0.5"); blocked {
		t.Fatal("client must be forgotten after the reset window")
	}

	l.Failure("10.0.0.7")
	l.Success("10.0.0.7")
	if _, ok := l.clients["10.0.0.7"]; ok {
		t.Fatal("success must clear failure history")
	}
}

func TestConsoleLoginRateLimitAndSessionRevocation(t *testing.T) {
	svc, err := NewGatewayService("", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}
	defer svc.Stop()
	mux := svc.BuildHTTPMux()

	login := func(pwd, remote string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19080/api/auth/login", strings.NewReader(`{"password":"`+pwd+`"}`))
		req.Header.Set("Origin", "http://127.0.0.1:19080")
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Correct login yields a random session cookie unrelated to the secret.
	rec := login(svc.BootstrapToken(), "192.168.1.20:5000")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Value == "" || strings.Contains(cookies[0].Value, svc.BootstrapToken()) {
		t.Fatalf("expected opaque session cookie, got %+v", cookies)
	}
	sessionCookie := cookies[0]
	if second := login(svc.BootstrapToken(), "192.168.1.20:5000").Result().Cookies(); len(second) == 0 || second[0].Value == sessionCookie.Value {
		t.Fatal("each login must issue a fresh session")
	}

	// Wrong passwords: locked after loginFreeFailures attempts, even with the right one.
	for i := 0; i < loginFreeFailures; i++ {
		if c := login("wrong", "192.168.1.30:6000").Code; c != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, c)
		}
	}
	locked := login(svc.BootstrapToken(), "192.168.1.30:6000")
	if locked.Code != http.StatusTooManyRequests || locked.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After once locked, got %d", locked.Code)
	}
	if c := login(svc.BootstrapToken(), "192.168.1.31:6000").Code; c != http.StatusOK {
		t.Fatalf("other LAN clients must still log in, got %d", c)
	}

	// Wrong Bearer tokens on the API count toward the same lockout.
	for i := 0; i < loginFreeFailures; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19080/api/status", nil)
		req.Header.Set("Authorization", "Bearer guess")
		req.RemoteAddr = "192.168.1.40:7000"
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, req)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("bearer attempt %d: expected 401, got %d", i+1, r.Code)
		}
	}
	reqB := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19080/api/status", nil)
	reqB.Header.Set("Authorization", "Bearer "+svc.BootstrapToken())
	reqB.RemoteAddr = "192.168.1.40:7000"
	recB := httptest.NewRecorder()
	mux.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for locked bearer client, got %d", recB.Code)
	}

	// Setting a password signs out old sessions but keeps the caller signed in.
	reqSet := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19080/api/settings", strings.NewReader(`{"web_password":"new-secret","has_web_password":true}`))
	reqSet.Header.Set("Origin", "http://127.0.0.1:19080")
	reqSet.AddCookie(sessionCookie)
	recSet := httptest.NewRecorder()
	mux.ServeHTTP(recSet, reqSet)
	if recSet.Code != http.StatusOK {
		t.Fatalf("settings failed: %d %s", recSet.Code, recSet.Body.String())
	}
	newCookies := recSet.Result().Cookies()
	if len(newCookies) == 0 {
		t.Fatal("expected a fresh session cookie after changing the password")
	}
	status := func(c *http.Cookie) int {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19080/api/status", nil)
		req.AddCookie(c)
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, req)
		return r.Code
	}
	if c := status(sessionCookie); c != http.StatusUnauthorized {
		t.Fatalf("old session must be revoked after password change, got %d", c)
	}
	if c := status(newCookies[0]); c != http.StatusOK {
		t.Fatalf("new session must work, got %d", c)
	}

	// Logout revokes the session server-side.
	reqOut := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19080/api/auth/logout", nil)
	reqOut.Header.Set("Origin", "http://127.0.0.1:19080")
	reqOut.AddCookie(newCookies[0])
	mux.ServeHTTP(httptest.NewRecorder(), reqOut)
	if c := status(newCookies[0]); c != http.StatusUnauthorized {
		t.Fatalf("session must be invalid after logout, got %d", c)
	}
}

func TestApplyRuntimeMemoryDefaultsHonorsEnv(t *testing.T) {
	prevLimit := debug.SetMemoryLimit(-1)
	prevGC := debug.SetGCPercent(100)
	defer func() {
		debug.SetMemoryLimit(prevLimit)
		debug.SetGCPercent(prevGC)
	}()

	t.Setenv("GOMEMLIMIT", "")
	t.Setenv("GOGC", "")
	os.Unsetenv("GOMEMLIMIT")
	os.Unsetenv("GOGC")
	debug.SetMemoryLimit(1 << 40)
	debug.SetGCPercent(100)
	applyRuntimeMemoryDefaults()
	if got := debug.SetMemoryLimit(-1); got != defaultMemoryLimit {
		t.Fatalf("expected default memory limit %d, got %d", defaultMemoryLimit, got)
	}
	if got := debug.SetGCPercent(defaultGCPercent); got != defaultGCPercent {
		t.Fatalf("expected default GC percent %d, got %d", defaultGCPercent, got)
	}

	t.Setenv("GOMEMLIMIT", "300MiB")
	t.Setenv("GOGC", "80")
	debug.SetMemoryLimit(1 << 40)
	debug.SetGCPercent(100)
	applyRuntimeMemoryDefaults()
	if got := debug.SetMemoryLimit(-1); got != 1<<40 {
		t.Fatalf("GOMEMLIMIT from env must not be overridden, got %d", got)
	}
	if got := debug.SetGCPercent(100); got != 100 {
		t.Fatalf("GOGC from env must not be overridden, got %d", got)
	}
}
