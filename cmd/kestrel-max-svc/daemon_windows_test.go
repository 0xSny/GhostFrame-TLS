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
