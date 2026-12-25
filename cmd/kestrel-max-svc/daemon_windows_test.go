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
	lastLUID    uint64
	lastV6      bool
	updateCalls int
	disableCall int
}

func (f *fakeLockdownController) Enable(appPaths []string, tunLUID uint64, allowIPv6 bool) ([]string, error) {
	f.enabledApps = append([]string(nil), appPaths...)
	f.lastLUID = tunLUID
	f.lastV6 = allowIPv6
	return append([]string(nil), appPaths...), nil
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
