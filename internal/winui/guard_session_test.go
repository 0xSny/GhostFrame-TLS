//go:build windows

package winui

import (
	"bufio"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ghostframe/internal/client"
)

type recordingTunCtrl struct {
	fakeTunCtrl
	enabled       bool
	lockdownMode  string
	lockdownApps  []string
	onEvent       func(string, map[string]any)
	enableCalls   int
	disableCalls  int
	setEnableCall int
}

func (r *recordingTunCtrl) Status() map[string]any {
	return map[string]any{
		"supported":       true,
		"service_state":   "running",
		"tun_enabled":     r.enabled,
		"tun_active":      r.enabled,
		"lockdown_active": r.lockdownMode != "" && r.lockdownMode != "none",
		"lockdown_mode":   r.lockdownMode,
		"lockdown_apps":   r.lockdownApps,
	}
}
func (r *recordingTunCtrl) SetEnabled(enabled bool) error {
	r.enabled = enabled
	r.setEnableCall++
	return nil
}
func (r *recordingTunCtrl) EnableLockdown(appPaths []string, _ uint32, mode string, _ bool) (map[string]any, error) {
	if mode == "" {
		mode = "tun_only"
	}
	r.lockdownMode = mode
	r.lockdownApps = append([]string(nil), appPaths...)
	r.enableCalls++
	res := map[string]any{"lockdown_active": true, "lockdown_mode": mode, "lockdown_apps": appPaths}
	if r.onEvent != nil {
		r.onEvent("lockdown_changed", res)
	}
	return res, nil
}
func (r *recordingTunCtrl) DisableLockdown() (map[string]any, error) {
	r.lockdownMode = "none"
	r.lockdownApps = nil
	r.disableCalls++
	res := map[string]any{"lockdown_active": false, "lockdown_mode": "none"}
	if r.onEvent != nil {
		r.onEvent("lockdown_changed", res)
	}
	return res, nil
}
func (r *recordingTunCtrl) SetOnEvent(fn func(string, map[string]any)) {
	r.onEvent = fn
}

func TestGuardSessionEnterHeartbeatExitAndSSE(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.OverrideListenAddrs("127.0.0.1:0", "127.0.0.1:0")
	if err := eng.StartServers(); err != nil {
		t.Fatal(err)
	}

	srv, err := startUIServer(eng, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	rtc := &recordingTunCtrl{lockdownMode: "none"}
	srv.SetTunCtrl(rtc)
	base := "http://" + srv.addr

	// 1. SSE without token -> 403
	respNoTok, err := http.Get(base + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoTok.Body.Close()
	if respNoTok.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/events without token, got %d", respNoTok.StatusCode)
	}

	// 2. Connect SSE client
	sseReq, _ := http.NewRequest(http.MethodGet, base+"/api/events", nil)
	sseReq.Header.Set("X-Kestrel-Token", srv.Token())
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	evCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event: ") {
				evCh <- strings.TrimPrefix(line, "event: ")
			}
		}
	}()

	postJSON := func(path, body string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("X-Kestrel-Token", srv.Token())
		req.Header.Set("Content-Type", "application/json")
		resp, perr := http.DefaultClient.Do(req)
		if perr != nil {
			t.Fatalf("POST %s: %v", path, perr)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode >= 300 {
			t.Fatalf("POST %s returned %d: %v", path, resp.StatusCode, out)
		}
		return out
	}

	// 3. Enter Guard Session
	enterRes := postJSON("/api/guard/session/enter", `{
		"caller_pid": 99999,
		"lease_ttl_sec": 10,
		"route_mode": "global",
		"enable_ipv6": false,
		"block_stun_bypass": true,
		"tun_enabled": true,
		"silence_local_proxy_ports": true,
		"lockdown_mode": "tun_only",
		"lockdown_apps": ["C:\\Windows\\System32\\cmd.exe"],
		"ui_lock": true,
		"ui_lock_label": "Test Guard"
	}`)
	gs, _ := enterRes["guard_session"].(map[string]any)
	if active, _ := gs["active"].(bool); !active {
		t.Fatalf("expected guard_session active=true, got %+v", gs)
	}
	if eng.ListenersActive() {
		t.Fatal("expected local proxy listeners silenced during guard session")
	}
	if !rtc.enabled || rtc.lockdownMode != "tun_only" {
		t.Fatalf("expected TUN enabled and lockdown tun_only, got enabled=%v mode=%q", rtc.enabled, rtc.lockdownMode)
	}

	// Wait for SSE guard_session_changed event promptly.
	gotGS := false
	deadline := time.After(500 * time.Millisecond)
	for !gotGS {
		select {
		case ev := <-evCh:
			if ev == "guard_session_changed" {
				gotGS = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for guard_session_changed SSE event")
		}
	}

	// 4. Heartbeat
	hbRes := postJSON("/api/guard/session/heartbeat", `{"caller_pid": 99999, "lease_ttl_sec": 15}`)
	if hbGS, _ := hbRes["guard_session"].(map[string]any); hbGS["active"] != true {
		t.Fatalf("expected active=true after heartbeat, got %+v", hbGS)
	}

	// 5. Exit restores baseline (re-opens listeners, switches to block_all as requested).
	postJSON("/api/guard/session/exit", `{
		"caller_pid": 99999,
		"post_lockdown_mode": "block_all",
		"post_lockdown_apps": ["C:\\Windows\\System32\\cmd.exe"]
	}`)
	if rtc.lockdownMode != "block_all" {
		t.Fatalf("expected post_lockdown_mode=block_all, got %q", rtc.lockdownMode)
	}
	if rtc.enabled {
		t.Fatal("expected TUN restored to false after exit")
	}
	if !eng.ListenersActive() {
		t.Fatal("expected local proxy listeners restored after exit")
	}
}

func TestGuardSessionLeaseTimeoutSafety(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	rtc := &recordingTunCtrl{lockdownMode: "none"}
	fakeNow := time.Unix(1_800_000_000, 0)
	appsAlive := true
	mgr := newGuardSessionManager(eng, rtc, nil, nil)
	mgr.nowFn = func() time.Time { return fakeNow }
	mgr.isPIDAliveFn = func(uint32) bool { return false } // caller crashed
	mgr.isAnyAppRunningFn = func([]string) bool { return appsAlive }

	tunOn := true
	lm := "tun_only"
	if _, err := mgr.Enter(guardSessionEnterRequest{
		CallerPID:    44444,
		LeaseTTLSec:  5,
		TunEnabled:   &tunOn,
		LockdownMode: &lm,
		LockdownApps: []string{`C:\Windows\System32\cmd.exe`},
	}); err != nil {
		t.Fatalf("Enter: %v", err)
	}

	// Advance past lease expiration while protected app is STILL alive -> must NOT drop protection!
	fakeNow = fakeNow.Add(10 * time.Second)
	mgr.checkLeaseOnce()
	if !mgr.Status().Active || mgr.Status().Warning == "" {
		t.Fatalf("expected session to stay active with warning while app is alive, got %+v", mgr.Status())
	}
	if !rtc.enabled || rtc.lockdownMode != "tun_only" {
		t.Fatalf("expected TUN/lockdown kept active while app alive, got enabled=%v mode=%q", rtc.enabled, rtc.lockdownMode)
	}

	// Once protected app exits -> lease timeout automatically rolls back baseline and unlocks!
	appsAlive = false
	mgr.checkLeaseOnce()
	if mgr.Status().Active {
		t.Fatalf("expected session rolled back after app exited, got %+v", mgr.Status())
	}
	if rtc.enabled || rtc.lockdownMode != "none" {
		t.Fatalf("expected TUN/lockdown restored to baseline, got enabled=%v mode=%q", rtc.enabled, rtc.lockdownMode)
	}
}
