package tproxy

import (
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"ghostframe/internal/client"
)

func buildTestAResponse(txID uint16, qname string, ip net.IP, ttl uint32) []byte {
	q, _ := client.BuildDNSQuery(txID, qname, 1)
	resp := make([]byte, len(q)+16)
	copy(resp, q)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	off := len(q)
	binary.BigEndian.PutUint16(resp[off:off+2], 0xC00C) // pointer to qname
	binary.BigEndian.PutUint16(resp[off+2:off+4], 1)    // TYPE A
	binary.BigEndian.PutUint16(resp[off+4:off+6], 1)    // CLASS IN
	binary.BigEndian.PutUint32(resp[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
	copy(resp[off+12:off+16], ip.To4())
	return resp
}

func extractFirstAnswerTTL(resp []byte) uint32 {
	_, pos := processDNSTTLs(resp, 0, false)
	if !pos {
		return 0
	}
	// Query section ends before 16-byte compressed answer RR.
	return binary.BigEndian.Uint32(resp[len(resp)-10 : len(resp)-6])
}

func TestSplitDNSShortTTLAndZeroTTLCaching(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// Start a mock direct UDP DNS server on localhost.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var directIP atomic.Pointer[net.IP]
	ip1 := net.ParseIP("223.5.5.5")
	ip2 := net.ParseIP("223.6.6.6")
	directIP.Store(&ip1)
	var directTTL atomic.Uint32
	directTTL.Store(5)
	var directQueries atomic.Int32

	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			directQueries.Add(1)
			txID := binary.BigEndian.Uint16(buf[:2])
			resp := buildTestAResponse(txID, "ddns.lan", *directIP.Load(), directTTL.Load())
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	nowVal := time.Now()
	srv := NewSplitDNSServer("127.0.0.1:0", eng, []string{pc.LocalAddr().String()}, true, func() GatewayMode {
		return ModeRule
	})
	srv.nowFn = func() time.Time { return nowVal }

	req, _ := client.BuildDNSQuery(0x1234, "ddns.lan", 1)

	// 1. Direct query with TTL=5s.
	r1 := srv.HandlePacket(req)
	if got := extractFirstAnswerTTL(r1); got != 5 {
		t.Fatalf("expected initial TTL=5, got %d", got)
	}
	if directQueries.Load() != 1 {
		t.Fatalf("expected 1 direct upstream query, got %d", directQueries.Load())
	}

	// 2. Cache hit at +2s must decrement returned TTL to 3s.
	nowVal = nowVal.Add(2 * time.Second)
	req2, _ := client.BuildDNSQuery(0x5678, "ddns.lan", 1)
	r2 := srv.HandlePacket(req2)
	if binary.BigEndian.Uint16(r2[:2]) != 0x5678 {
		t.Fatalf("expected rewritten txID 0x5678")
	}
	if got := extractFirstAnswerTTL(r2); got != 3 {
		t.Fatalf("expected decremented TTL=3 at +2s, got %d", got)
	}
	if directQueries.Load() != 1 {
		t.Fatalf("expected cache hit without upstream query, got %d", directQueries.Load())
	}

	// 3. At +6s (past 5s TTL), cache must expire and fetch new IP ip2.
	directIP.Store(&ip2)
	nowVal = nowVal.Add(4 * time.Second)
	r3 := srv.HandlePacket(req2)
	if directQueries.Load() != 2 {
		t.Fatalf("expected cache miss after 5s TTL expiry, got %d queries", directQueries.Load())
	}
	if !net.IP(r3[len(r3)-4:]).Equal(ip2.To4()) {
		t.Fatalf("expected switched IP %s, got %s", ip2, net.IP(r3[len(r3)-4:]))
	}

	// 4. TTL=0 response must skip cache completely.
	directTTL.Store(0)
	nowVal = nowVal.Add(10 * time.Second)
	_ = srv.HandlePacket(req2)
	_ = srv.HandlePacket(req2)
	if directQueries.Load() != 4 {
		t.Fatalf("expected TTL=0 to bypass cache (4 total queries), got %d", directQueries.Load())
	}

	// 5. Tunnel path cachePut / cacheGet also respects short TTL & remaining TTL decrement.
	tunnelReq, _ := client.BuildDNSQuery(0x9999, "cdn.example.org", 1)
	tunnelResp := buildTestAResponse(0x9999, "cdn.example.org", net.ParseIP("1.2.3.4"), 4)
	srv.cachePut("rule:1:cdn.example.org", tunnelResp)
	nowVal = nowVal.Add(2 * time.Second)
	hit, ok := srv.cacheGet("rule:1:cdn.example.org", tunnelReq[:2])
	if !ok || extractFirstAnswerTTL(hit) != 2 {
		t.Fatalf("expected tunnel cache hit with remaining TTL=2, ok=%v ttl=%d", ok, extractFirstAnswerTTL(hit))
	}
	nowVal = nowVal.Add(3 * time.Second)
	if _, ok := srv.cacheGet("rule:1:cdn.example.org", tunnelReq[:2]); ok {
		t.Fatal("expected tunnel cache entry expired after 4s TTL")
	}
}

func TestSplitDNSLeakDomainBlockingAndHTTPSVCBFilter(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	srv := NewSplitDNSServer("127.0.0.1:0", eng, []string{"127.0.0.1:9"}, true, func() GatewayMode { return ModeRule })
	srv.directMu.Lock()
	srv.directDNS = []string{"127.0.0.1:9"}
	srv.directMu.Unlock()

	blocked := []string{
		"_dns.resolver.arpa",
		"foo.resolver.arpa",
		"use-application-dns.net",
		"dns.alidns.com",
		"doh.pub",
		"dot.pub",
		"doh.360.cn",
		"dns.rubyfish.cn",
	}
	for i, domain := range blocked {
		q, err := client.BuildDNSQuery(uint16(0x2000+i), domain, 1)
		if err != nil {
			t.Fatal(err)
		}
		resp := srv.HandlePacket(q)
		if len(resp) < 12 || (resp[3]&0x0F) != 3 {
			t.Fatalf("expected NXDOMAIN (3) for blocked leak domain %s, got len=%d rcode=%d", domain, len(resp), resp[3]&0x0F)
		}
	}
	_, dirHits, tunHits, rejHits := srv.Counters()
	if dirHits != 0 || tunHits != 0 || rejHits != uint64(len(blocked)) {
		t.Fatalf("unexpected counters for blocked leak domains: dir=%d tun=%d rej=%d", dirHits, tunHits, rejHits)
	}

	// filterAAAA=true returns empty NOERROR (NODATA) for AAAA(28), HTTPS(65), and SVCB(64).
	for _, qt := range []uint16{28, 65, 64} {
		q, err := client.BuildDNSQuery(0x3000+qt, "www.google.com", qt)
		if err != nil {
			t.Fatal(err)
		}
		resp := srv.HandlePacket(q)
		if len(resp) < 12 || (resp[3]&0x0F) != 0 || binary.BigEndian.Uint16(resp[6:8]) != 0 {
			t.Fatalf("expected empty NOERROR for qtype=%d with filterAAAA=true, got rcode=%d an=%d", qt, resp[3]&0x0F, binary.BigEndian.Uint16(resp[6:8]))
		}
	}
}

func TestSplitDNSDirectPrefersHealthyOverServfailAndFakeIP(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	badPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badPC.Close()
	fakePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fakePC.Close()
	goodPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer goodPC.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := badPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := buildRCodeResponse(buf[:n], n, 2) // instant SERVFAIL
			_, _ = badPC.WriteTo(resp, addr)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := fakePC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			txID := binary.BigEndian.Uint16(buf[:2])
			resp := buildTestAResponse(txID, "printer.lan", net.ParseIP("198.18.0.42"), 60)
			_, _ = fakePC.WriteTo(resp, addr)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := goodPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			time.Sleep(40 * time.Millisecond)
			txID := binary.BigEndian.Uint16(buf[:2])
			resp := buildTestAResponse(txID, "printer.lan", net.ParseIP("192.168.1.99"), 60)
			_, _ = goodPC.WriteTo(resp, addr)
		}
	}()

	srv := NewSplitDNSServer("127.0.0.1:0", eng, nil, true, func() GatewayMode { return ModeRule })
	srv.directMu.Lock()
	srv.directDNS = []string{badPC.LocalAddr().String(), fakePC.LocalAddr().String(), goodPC.LocalAddr().String()}
	srv.directMu.Unlock()

	q, _ := client.BuildDNSQuery(0x4242, "printer.lan", 1)
	resp := srv.HandlePacket(q)
	if len(resp) < 12 || (resp[3]&0x0F) != 0 {
		t.Fatalf("expected NOERROR from healthy upstream, got len=%d rcode=%d", len(resp), resp[3]&0x0F)
	}
	v4, _, _, ok := client.ParseDNSResponse(resp)
	if !ok || len(v4) != 1 || !v4[0].Equal(net.ParseIP("192.168.1.99")) {
		t.Fatalf("expected 192.168.1.99 from healthy upstream, got %v (ok=%v)", v4, ok)
	}
}

func TestSplitDNSTCPMultiQueryReuse(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	srv := NewSplitDNSServer("127.0.0.1:0", eng, nil, true, func() GatewayMode { return ModeRule })
	c1, c2 := net.Pipe()
	defer c1.Close()
	go srv.handleTCPConn(c2)

	for i, name := range []string{"use-application-dns.net", "dns.alidns.com"} {
		q, err := client.BuildDNSQuery(uint16(0x6000+i), name, 1)
		if err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
		copy(frame[2:], q)
		if _, err := c1.Write(frame); err != nil {
			t.Fatalf("write query %d failed: %v", i, err)
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(c1, lenBuf[:]); err != nil {
			t.Fatalf("read reply len %d failed: %v", i, err)
		}
		resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(c1, resp); err != nil {
			t.Fatalf("read reply body %d failed: %v", i, err)
		}
		if binary.BigEndian.Uint16(resp[:2]) != uint16(0x6000+i) || (resp[3]&0x0F) != 3 {
			t.Fatalf("unexpected TCP reply %d: tx=%x rcode=%d", i, resp[:2], resp[3]&0x0F)
		}
	}
}

func TestIsLocalDomainPrivateReverseDNS(t *testing.T) {
	cases := []struct {
		domain string
		want   bool
	}{
		{"75.5.168.192.in-addr.arpa", true},
		{"1.0.16.172.in-addr.arpa", true},
		{"1.0.32.172.in-addr.arpa", false},
		{"8.8.8.8.in-addr.arpa", false},
	}
	for _, tc := range cases {
		if got := isLocalDomain(tc.domain); got != tc.want {
			t.Fatalf("isLocalDomain(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}
