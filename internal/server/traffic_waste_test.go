package server

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditListPageKeepsBannedAndReportsTotal(t *testing.T) {
	a := NewAudit("")
	for i := 0; i < 10; i++ {
		a.Record(fmt.Sprintf("198.51.100.%d", i), "pre_tls_probe")
		time.Sleep(time.Millisecond)
	}
	if !a.SetBan("203.0.113.7", true) { // banned-only entry sorts last (zero Last time)
		t.Fatal("SetBan failed")
	}
	page, total, ver := a.ListPage(3)
	if total != 11 {
		t.Fatalf("total = %d, want 11", total)
	}
	if len(page) != 4 {
		t.Fatalf("page len = %d, want 3 newest + 1 banned", len(page))
	}
	if page[0].IP != "198.51.100.9" || page[3].IP != "203.0.113.7" || !page[3].Banned {
		t.Fatalf("unexpected page order: %+v", page)
	}
	a.Record("198.51.100.1", "pre_tls_probe")
	if _, _, ver2 := a.ListPage(3); ver2 == ver {
		t.Fatal("audit version must change after Record")
	}
	if all := a.List(); len(all) != 11 {
		t.Fatalf("List() len = %d, want 11", len(all))
	}
}

func TestPanelAuditConditionalAndGzip(t *testing.T) {
	srv := &Server{audit: NewAudit(""), started: time.Now()}
	for i := 0; i < 60; i++ {
		srv.audit.Record(fmt.Sprintf("192.0.2.%d", i), "pre_tls_probe")
	}
	p := &Panel{srv: srv}

	req := httptest.NewRequest(http.MethodGet, "/x/api/audit?limit=20", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	p.handleAudit(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("X-Audit-Total") != "60" {
		t.Fatalf("X-Audit-Total = %q", rec.Header().Get("X-Audit-Total"))
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("expected gzip-encoded audit body")
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	var list []AuditEntry
	if err := json.Unmarshal(raw, &list); err != nil || len(list) != 20 {
		t.Fatalf("decoded %d entries (err=%v), want 20", len(list), err)
	}

	etag := rec.Header().Get("ETag")
	req2 := httptest.NewRequest(http.MethodGet, "/x/api/audit?limit=20", nil)
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	p.handleAudit(rec2, req2)
	if rec2.Code != http.StatusNotModified || rec2.Body.Len() != 0 {
		t.Fatalf("unchanged audit: status=%d body=%d, want 304 empty", rec2.Code, rec2.Body.Len())
	}

	srv.audit.Record("192.0.2.200", "pre_tls_probe")
	rec3 := httptest.NewRecorder()
	p.handleAudit(rec3, req2)
	if rec3.Code != http.StatusOK {
		t.Fatalf("changed audit must return 200, got %d", rec3.Code)
	}
}

func TestCopyBoundedStopsAtByteCap(t *testing.T) {
	srcA, srcB := net.Pipe()
	dstA, dstB := net.Pipe()
	defer srcA.Close()
	defer srcB.Close()
	defer dstA.Close()
	defer dstB.Close()

	go func() {
		chunk := make([]byte, 4096)
		for {
			if _, err := srcA.Write(chunk); err != nil {
				return
			}
		}
	}()
	var got atomic.Int64
	go func() { n, _ := io.Copy(io.Discard, dstB); got.Store(n) }()

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan bool, 1)
	go func() {
		done <- copyBounded(dstA, srcB, 10_000, time.Second, time.Now().Add(5*time.Second), &last)
	}()
	select {
	case capped := <-done:
		if !capped {
			t.Fatal("expected byte cap to stop the copy")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("copyBounded did not stop at the byte cap")
	}
	_ = dstA.Close()
	time.Sleep(50 * time.Millisecond)
	if n := got.Load(); n != 10_000 {
		t.Fatalf("forwarded %d bytes, want exactly 10000", n)
	}
}

func TestCopyBoundedIdleTimeoutAndSharedActivity(t *testing.T) {
	srcA, srcB := net.Pipe()
	dstA, dstB := net.Pipe()
	defer srcA.Close()
	defer srcB.Close()
	defer dstA.Close()
	defer dstB.Close()
	go func() { _, _ = io.Copy(io.Discard, dstB) }()

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	// Keep the "other direction" active for ~300ms, then go silent.
	stopOther := time.Now().Add(300 * time.Millisecond)
	go func() {
		for time.Now().Before(stopOther) {
			last.Store(time.Now().UnixNano())
			time.Sleep(20 * time.Millisecond)
		}
	}()

	start := time.Now()
	capped := copyBounded(dstA, srcB, 1<<20, 150*time.Millisecond, time.Now().Add(5*time.Second), &last)
	el := time.Since(start)
	if capped {
		t.Fatal("idle stop must not report capped")
	}
	if el < 300*time.Millisecond {
		t.Fatalf("stopped after %v although the other direction was still active", el)
	}
	if el > 2*time.Second {
		t.Fatalf("idle timeout too slow: %v", el)
	}
}
