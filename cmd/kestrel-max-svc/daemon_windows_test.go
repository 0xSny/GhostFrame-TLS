//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ghostframe/internal/tunsvc"
)

func TestDaemonDefaultBlockStunAndIdleBypassSync(t *testing.T) {
	d := newServiceDaemon()
	st := d.snapshotStatus()
	if !st.BlockStunBypass {
		t.Fatal("expected newServiceDaemon default BlockStunBypass=true")
	}

	body, _ := json.Marshal(tunsvc.BypassRequest{
		BypassDomains:   []string{"example.local"},
		BlockStunBypass: false,
	})
	req := httptest.NewRequest(http.MethodPost, "/routes/bypass", bytes.NewReader(body))
	req.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when TUN inactive, got %d", rec.Code)
	}
	if d.snapshotStatus().BlockStunBypass {
		t.Fatal("expected idle /routes/bypass to persist BlockStunBypass=false in /status")
	}
}

func TestDaemonActiveBypassCleansStunRoutesAndFlushesDNS(t *testing.T) {
	d := newServiceDaemon()
	cleaned := 0
	flushed := 0
	origFlush := flushDNSCacheFn
	flushDNSCacheFn = func() { flushed++ }
	defer func() { flushDNSCacheFn = origFlush }()

	d.cfg.BlockStunBypass = false
	d.rt = &activeTunRuntime{
		cleanStunRoutes: func() int {
			cleaned++
			return 2
		},
	}

	body, _ := json.Marshal(tunsvc.BypassRequest{
		BlockStunBypass: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/routes/bypass", bytes.NewReader(body))
	req.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when TUN active, got %d (%s)", rec.Code, rec.Body.String())
	}
	if cleaned != 1 {
		t.Fatalf("expected cleanStunRoutes called once, got %d", cleaned)
	}
	if flushed != 1 {
		t.Fatalf("expected flushDNSCacheFn called once, got %d", flushed)
	}
	if !d.snapshotStatus().BlockStunBypass {
		t.Fatal("expected BlockStunBypass=true after active /routes/bypass")
	}
}

func TestDaemonDualModeLockdownAndProtectedBypass(t *testing.T) {
	d := newServiceDaemon()
	fakeLD := &fakeLockdownController{}
	d.lockdown = fakeLD

	// 1. Enable block_all
	bAll, _ := json.Marshal(tunsvc.LockdownRequest{
		AppPaths:            []string{`C:\Windows\System32\cmd.exe`},
		CallerPID:           12345,
		Mode:                tunsvc.LockdownModeAll,
		PersistOnCallerExit: false,
	})
	req := httptest.NewRequest(http.MethodPost, "/lockdown/enable", bytes.NewReader(bAll))
	req.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for block_all, got %d (%s)", rec.Code, rec.Body.String())
	}
	var st tunsvc.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.LockdownActive || st.LockdownMode != tunsvc.LockdownModeAll {
		t.Fatalf("expected lockdown_mode=block_all, got active=%v mode=%q", st.LockdownActive, st.LockdownMode)
	}

	// 2. Atomic switch block_all -> tun_only
	bTun, _ := json.Marshal(tunsvc.LockdownRequest{
		AppPaths:  []string{`C:\Windows\System32\cmd.exe`},
		CallerPID: 12345,
		Mode:      tunsvc.LockdownModeTun,
	})
	req2 := httptest.NewRequest(http.MethodPost, "/lockdown/enable", bytes.NewReader(bTun))
	req2.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec2 := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for tun_only, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &st)
	if !st.LockdownActive || st.LockdownMode != tunsvc.LockdownModeTun {
		t.Fatalf("expected lockdown_mode=tun_only, got active=%v mode=%q", st.LockdownActive, st.LockdownMode)
	}

	// 3. Disable -> none
	req3 := httptest.NewRequest(http.MethodPost, "/lockdown/disable", nil)
	req3.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec3 := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 for disable, got %d", rec3.Code)
	}
	_ = json.Unmarshal(rec3.Body.Bytes(), &st)
	if st.LockdownActive || st.LockdownMode != tunsvc.LockdownModeNone {
		t.Fatalf("expected lockdown_mode=none, got active=%v mode=%q", st.LockdownActive, st.LockdownMode)
	}

	// 4. Reject protected domain in /routes/bypass and record last_error
	badByp, _ := json.Marshal(tunsvc.BypassRequest{
		BypassDomains: []string{"claude.ai"},
	})
	req4 := httptest.NewRequest(http.MethodPost, "/routes/bypass", bytes.NewReader(badByp))
	req4.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec4 := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for protected bypass domain, got %d", rec4.Code)
	}
	if d.snapshotStatus().LastError == "" {
		t.Fatal("expected last_error recorded when rejecting protected bypass domain")
	}
}

func TestStopTUNLockedWithOptionsKeepNRPT(t *testing.T) {
	d := newServiceDaemon()
	fullCalls := 0
	keepCalls := 0

	d.rt = &activeTunRuntime{
		stopPump:         make(chan struct{}),
		teardown:         func() { fullCalls++ },
		teardownKeepNRPT: func() { keepCalls++ },
	}
	d.stopTUNLockedWithOptions(true)
	if keepCalls != 1 || fullCalls != 0 {
		t.Fatalf("expected keepNRPT=true to invoke teardownKeepNRPT only, got keep=%d full=%d", keepCalls, fullCalls)
	}

	d.rt = &activeTunRuntime{
		stopPump:         make(chan struct{}),
		teardown:         func() { fullCalls++ },
		teardownKeepNRPT: func() { keepCalls++ },
	}
	d.stopTUNLockedWithOptions(false)
	if keepCalls != 1 || fullCalls != 1 {
		t.Fatalf("expected keepNRPT=false to invoke teardown only, got keep=%d full=%d", keepCalls, fullCalls)
	}
}

type fakeLockdownController struct {
	enabledApps []string
	lastMode    string
	lastLUID    uint64
	lastV6      bool
	updateCalls int
	disableCall int
}

func (f *fakeLockdownController) Enable(appPaths []string, tunLUID uint64, allowIPv6 bool) ([]string, error) {
	return f.EnableWithMode(appPaths, tunsvc.LockdownModeTun, tunLUID, allowIPv6)
}
func (f *fakeLockdownController) EnableWithMode(appPaths []string, mode string, tunLUID uint64, allowIPv6 bool) ([]string, error) {
	f.enabledApps = append([]string(nil), appPaths...)
	f.lastMode = mode
	f.lastLUID = tunLUID
	f.lastV6 = allowIPv6
	return append([]string(nil), appPaths...), nil
}
func (f *fakeLockdownController) Mode() string {
	if f.lastMode == "" {
		return tunsvc.LockdownModeNone
	}
	return f.lastMode
}
func (f *fakeLockdownController) UpdateTunLUID(tunLUID uint64, allowIPv6 bool) error {
	f.lastLUID = tunLUID
	f.lastV6 = allowIPv6
	f.updateCalls++
	return nil
}
func (f *fakeLockdownController) Disable() {
	f.disableCall++
}

func TestDaemonLockdownRetainsBlackholeOnTunStopAndReleasesOnDisable(t *testing.T) {
	origCleanup := cleanupStaleNetworkFn
	defer func() { cleanupStaleNetworkFn = origCleanup }()

	cleanedNetwork := 0
	cleanupStaleNetworkFn = func() { cleanedNetwork++ }

	fakeLD := &fakeLockdownController{}
	d := newServiceDaemon()
	d.lockdown = fakeLD

	// Enable lockdown via HTTP handler
	body, _ := json.Marshal(tunsvc.LockdownRequest{
		AppPaths:  []string{`C:\Program Files\Claude\claude.exe`},
		CallerPID: 1234,
	})
	req := httptest.NewRequest(http.MethodPost, "/lockdown/enable", bytes.NewReader(body))
	req.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /lockdown/enable, got %d (%s)", rec.Code, rec.Body.String())
	}

	fullCalls := 0
	keepCalls := 0
	d.rt = &activeTunRuntime{
		stopPump:         make(chan struct{}),
		teardown:         func() { fullCalls++ },
		teardownKeepNRPT: func() { keepCalls++ },
	}

	// Even with keepNRPT=false, active lockdown MUST keep NRPT as a DNS blackhole and zero TUN LUID.
	d.stopTUNLockedWithOptions(false)
	if keepCalls != 1 || fullCalls != 0 {
		t.Fatalf("expected lockdown to force keepNRPT on stop, got keep=%d full=%d", keepCalls, fullCalls)
	}
	if fakeLD.updateCalls != 1 || fakeLD.lastLUID != 0 {
		t.Fatalf("expected UpdateTunLUID(0, false) on stop, got calls=%d luid=%d", fakeLD.updateCalls, fakeLD.lastLUID)
	}
	if st := d.snapshotStatus(); !st.LockdownActive || !st.LockdownDNSBlackhole {
		t.Fatalf("expected lockdown active + DNS blackhole retained, got %+v", st)
	}

	// Disabling lockdown while TUN is stopped must remove the retained DNS blackhole.
	req2 := httptest.NewRequest(http.MethodPost, "/lockdown/disable", nil)
	req2.Header.Set(tunsvc.ClientHdr, tunsvc.ClientHdrV)
	rec2 := httptest.NewRecorder()
	d.httpSrv.Handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on /lockdown/disable, got %d", rec2.Code)
	}
	if fakeLD.disableCall != 1 || cleanedNetwork != 1 {
		t.Fatalf("expected Disable and cleanupStaleNetworkFn called once, got disable=%d cleanup=%d", fakeLD.disableCall, cleanedNetwork)
	}
	if st := d.snapshotStatus(); st.LockdownActive || st.LockdownDNSBlackhole {
		t.Fatalf("expected lockdown cleared after disable, got %+v", st)
	}
}
