package client

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A CN-direct decision pins the probed CDN IP for up to 30 minutes. When that edge goes away, the
// connection must fall back to re-resolving the hostname instead of failing until the cache expires.
func TestDirectPinnedIPUnreachableFallsBackToHostname(t *testing.T) {
	SetNoSysProxy(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	const host = "cdn.unknown-cn.test"
	eng.fakeIPLookupMu.Lock()
	eng.systemLookupIPFn = func(_ context.Context, _ string, h string) ([]net.IP, error) {
		if strings.EqualFold(h, host) {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return nil, errors.New("unexpected host lookup")
	}
	eng.fakeIPLookupMu.Unlock()

	// Stale pinned edge: 127.0.0.2 has no listener on this port.
	eng.smartCache.Put(smartRouteEntry{host: host, act: ActionDirect, reason: "direct:cn-dns", directIP: "127.0.0.2"})
	dialTarget := net.JoinHostPort(host, port)
	pinned := net.JoinHostPort("127.0.0.2", port)

	st, act, err := eng.dialDirectWithPinnedFallback(pinned, dialTarget, dialTarget, dialTarget, []byte("ping"))
	if err != nil || act != ActionDirect {
		t.Fatalf("expected hostname fallback to succeed, act=%v err=%v", act, err)
	}
	defer st.Close()
	buf := make([]byte, 4)
	done := make(chan error, 1)
	go func() { _, rerr := io.ReadFull(st, buf); done <- rerr }()
	select {
	case rerr := <-done:
		if rerr != nil || string(buf) != "ping" {
			t.Fatalf("echo mismatch: %q err=%v", buf, rerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for echo over fallback connection")
	}
	if _, ok := eng.smartCache.Get(host); ok {
		t.Fatal("expected stale pinned smart-route entry to be dropped")
	}

	// A literal IP dial target has nothing to re-resolve: the original error is returned unchanged.
	if _, _, err := eng.dialDirectWithPinnedFallback(pinned, "127.0.0.2:"+port, "", "", nil); err == nil {
		t.Fatal("expected failure without hostname fallback for literal IP target")
	}
}
