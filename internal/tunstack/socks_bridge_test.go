package tunstack

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type noopPacketWriter struct{}

func (noopPacketWriter) WritePacket([]byte, int) {}

func buildTestDNSQuery(domain string, qtype uint16) []byte {
	var msg []byte
	msg = append(msg, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, part := range splitDomain(domain) {
		msg = append(msg, byte(len(part)))
		msg = append(msg, part...)
	}
	msg = append(msg, 0x00)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], qtype)
	binary.BigEndian.PutUint16(qt[2:4], 1)
	return append(msg, qt[:]...)
}

func splitDomain(d string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(d); i++ {
		if i == len(d) || d[i] == '.' {
			if i > start {
				out = append(out, d[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func TestFakeIPBypassSuffixes(t *testing.T) {
	fp := NewFakeIPPool(64)
	fp.SetBypassSuffixes([]string{".corp.example", "dev.*.internal.net"})

	mustBypass := []string{
		"nas",
		"router",
		"printer.local",
		"nas.lan",
		"www.msftconnecttest.com",
		"dns.msftncsi.com",
		"ntp.aliyun.com",
		"time.windows.com",
		"time.euro.apple.com",
		"stun.l.google.com",
		"stun.miwifi.com",
		"global.stun.twilio.com",
		"git.corp.example",
		"dev.api.internal.net",
	}
	for _, dom := range mustBypass {
		if !fp.ShouldBypass(dom) {
			t.Fatalf("expected %q to bypass Fake-IP", dom)
		}
	}

	mustNotBypass := []string{
		"www.google.com",
		"api.openai.com",
		"github.com",
		"youtube.com",
	}
	for _, dom := range mustNotBypass {
		if fp.ShouldBypass(dom) {
			t.Fatalf("did not expect %q to bypass Fake-IP", dom)
		}
	}

	calledUpstream := false
	q := buildTestDNSQuery("router.lan", 1)
	resp, ok := fp.HandleDNSQueryWithBypass(q, func(raw []byte) ([]byte, error) {
		calledUpstream = true
		r := append([]byte(nil), raw...)
		r[2] |= 0x80
		return r, nil
	})
	if !ok || !calledUpstream || len(resp) < 12 {
		t.Fatalf("expected bypass DNS query to hit upstream resolver (ok=%v called=%v)", ok, calledUpstream)
	}
}

func TestIsWindowsNoisePortOrMulticast(t *testing.T) {
	if !isWindowsNoisePortOrMulticast(net.IPv4(224, 0, 0, 251), 5353) {
		t.Fatal("expected mDNS 224.0.0.251:5353 to be filtered")
	}
	if !isWindowsNoisePortOrMulticast(net.IPv4(192, 168, 1, 255), 137) {
		t.Fatal("expected broadcast/NetBIOS to be filtered")
	}
	if isWindowsNoisePortOrMulticast(net.IPv4(198, 18, 1, 5), 443) {
		t.Fatal("did not expect Fake-IP QUIC 443 to be filtered")
	}
}

func TestDialSOCKS5TCPDomainName(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	gotTargetCh := make(chan string, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		var hs [3]byte
		_, _ = io.ReadFull(c, hs[:])
		_, _ = c.Write([]byte{0x05, 0x00})
		var req [4]byte
		_, _ = io.ReadFull(c, req[:])
		if req[3] == 0x03 {
			var l [1]byte
			_, _ = io.ReadFull(c, l[:])
			host := make([]byte, l[0])
			_, _ = io.ReadFull(c, host)
			var p [2]byte
			_, _ = io.ReadFull(c, p[:])
			gotTargetCh <- string(host)
		}
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_, _ = io.Copy(c, c)
	}()

	b, err := NewBridge(noopPacketWriter{}, BridgeConfig{
		MTU:            1500,
		UpstreamSOCKS:  ln.Addr().String(),
		DesktopProfile: true,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	conn, err := dialSOCKS5TCP(b.ctx, ln.Addr().String(), "example.com:443", "")
	if err != nil {
		t.Fatalf("dialSOCKS5TCP: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("ping"))
	var reply [4]byte
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "ping" {
		t.Fatalf("expected echo ping, got %q err=%v", string(reply[:]), err)
	}
	host := <-gotTargetCh
	if host != "example.com" {
		t.Fatalf("expected ATYP=0x03 domain example.com, got %q", host)
	}
}

type natCaptureWriter struct {
	pkts [][]byte
}

func (c *natCaptureWriter) WritePacket(pkt []byte, _ int) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	c.pkts = append(c.pkts, cp)
}

func verifyIPv4TCPChecksums(pkt []byte, ihl int) (uint16, uint16) {
	var ipSum uint32
	for i := 0; i < ihl; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for (ipSum >> 16) != 0 {
		ipSum = (ipSum & 0xFFFF) + (ipSum >> 16)
	}
	tcpLen := len(pkt) - ihl
	var tcpSum uint32
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[12:14]))
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[14:16]))
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[16:18]))
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[18:20]))
	tcpSum += 6
	tcpSum += uint32(tcpLen)
	for i := ihl; i+1 < len(pkt); i += 2 {
		tcpSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	if tcpLen%2 == 1 {
		tcpSum += uint32(pkt[len(pkt)-1]) << 8
	}
	for (tcpSum >> 16) != 0 {
		tcpSum = (tcpSum & 0xFFFF) + (tcpSum >> 16)
	}
	return ^uint16(ipSum), ^uint16(tcpSum)
}

func TestSystemTCPRedirectorNATRoundTrip(t *testing.T) {
	cw := &natCaptureWriter{}
	r, err := newSystemTCPRedirector(nil, cw, "127.0.0.1")
	if err != nil {
		t.Fatalf("newSystemTCPRedirector(127.0.0.1): %v", err)
	}
	defer r.Close()

	// Build a minimal 41-byte IPv4+TCP SYN packet (odd payload length tests checksum padding).
	pkt := make([]byte, 41)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 41)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{127, 0, 0, 1})
	copy(pkt[16:20], []byte{198, 18, 1, 10})
	binary.BigEndian.PutUint16(pkt[20:22], 54321) // origSrcPort
	binary.BigEndian.PutUint16(pkt[22:24], 443)   // origDstPort
	pkt[32] = 0x50
	pkt[33] = 0x02 // SYN
	pkt[40] = 0xAB
	recomputeIPv4TCPChecksums(pkt, 20)

	pktCopy := append([]byte(nil), pkt...)
	if !r.InterceptPacket(pktCopy) {
		t.Fatal("expected outbound SYN packet to be intercepted")
	}
	if len(cw.pkts) != 1 {
		t.Fatalf("expected 1 rewritten outbound packet, got %d", len(cw.pkts))
	}
	out := cw.pkts[0]
	if got := net.IP(out[12:16]).String(); got != "198.18.0.3" {
		t.Fatalf("expected peer NAT src 198.18.0.3, got %s", got)
	}
	if got := net.IP(out[16:20]).String(); got != "127.0.0.1" {
		t.Fatalf("expected tun dst 127.0.0.1, got %s", got)
	}
	natPort := binary.BigEndian.Uint16(out[20:22])
	dstPort := binary.BigEndian.Uint16(out[22:24])
	if dstPort != r.listenPort {
		t.Fatalf("expected dstPort=%d, got %d", r.listenPort, dstPort)
	}
	if ipRem, tcpRem := verifyIPv4TCPChecksums(out, 20); ipRem != 0 || tcpRem != 0 {
		t.Fatalf("invalid outbound checksums: ip=%#x tcp=%#x", ipRem, tcpRem)
	}

	// Simulate reverse packet from native listener: 127.0.0.1:listenPort -> 198.18.0.3:natPort
	rev := make([]byte, 40)
	rev[0] = 0x45
	binary.BigEndian.PutUint16(rev[2:4], 40)
	rev[8] = 64
	rev[9] = 6
	copy(rev[12:16], []byte{127, 0, 0, 1})
	copy(rev[16:20], []byte{198, 18, 0, 3})
	binary.BigEndian.PutUint16(rev[20:22], r.listenPort)
	binary.BigEndian.PutUint16(rev[22:24], natPort)
	rev[32] = 0x50
	rev[33] = 0x12 // SYN-ACK
	recomputeIPv4TCPChecksums(rev, 20)

	if !r.InterceptPacket(rev) {
		t.Fatal("expected reverse SYN-ACK packet to be intercepted")
	}
	if len(cw.pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(cw.pkts))
	}
	revOut := cw.pkts[1]
	if got := net.IP(revOut[12:16]).String(); got != "198.18.1.10" {
		t.Fatalf("expected restored origDstIP 198.18.1.10, got %s", got)
	}
	if got := binary.BigEndian.Uint16(revOut[20:22]); got != 443 {
		t.Fatalf("expected restored origDstPort 443, got %d", got)
	}
	if got := binary.BigEndian.Uint16(revOut[22:24]); got != 54321 {
		t.Fatalf("expected restored origSrcPort 54321, got %d", got)
	}
	if ipRem, tcpRem := verifyIPv4TCPChecksums(revOut, 20); ipRem != 0 || tcpRem != 0 {
		t.Fatalf("invalid reverse checksums: ip=%#x tcp=%#x", ipRem, tcpRem)
	}

	// Verify padded packet length (len > IPv4 TotalLength) is trimmed cleanly before checksum.
	padded := append(append([]byte(nil), pkt...), 0xFF, 0xEE, 0xDD)
	if !r.InterceptPacket(padded) {
		t.Fatal("expected padded SYN packet to be intercepted")
	}
	if len(cw.pkts) != 3 {
		t.Fatalf("expected 3 packets, got %d", len(cw.pkts))
	}
	if len(cw.pkts[2]) != 41 {
		t.Fatalf("expected trimmed IPv4 length 41, got %d", len(cw.pkts[2]))
	}
	if ipRem, tcpRem := verifyIPv4TCPChecksums(cw.pkts[2], 20); ipRem != 0 || tcpRem != 0 {
		t.Fatalf("invalid padded checksums: ip=%#x tcp=%#x", ipRem, tcpRem)
	}
}

func TestBridgeIPv6TCPDNSWhenIPv6Disabled(t *testing.T) {
	b, err := NewBridge(noopPacketWriter{}, BridgeConfig{
		MTU:           1500,
		UpstreamSOCKS: "127.0.0.1:10808",
		EnableIPv6:    false,
		StackMode:     "gvisor",
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	// Verify FakeIPPool returns NODATA for AAAA when EnableIPv6=false and A record for IPv4 queries.
	q6 := buildTestDNSQuery("example.com", 28)
	resp6, ok := b.fakeIP.HandleDNSQueryWithBypass(q6, nil)
	if !ok || len(resp6) < 12 {
		t.Fatalf("expected valid NODATA response for AAAA, ok=%v", ok)
	}
	if ancount := binary.BigEndian.Uint16(resp6[6:8]); ancount != 0 {
		t.Fatalf("expected 0 answers (NODATA) for AAAA when IPv6 disabled, got %d", ancount)
	}
}

func TestSystemTCPRedirectorClosingDoesNotReusePort(t *testing.T) {
	cw := &natCaptureWriter{}
	r, err := newSystemTCPRedirector(nil, cw, "127.0.0.1")
	if err != nil {
		t.Fatalf("newSystemTCPRedirector: %v", err)
	}
	defer r.Close()

	makeTCP := func(flags byte) []byte {
		p := make([]byte, 40)
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:4], 40)
		p[8] = 64
		p[9] = 6
		copy(p[12:16], []byte{127, 0, 0, 1})
		copy(p[16:20], []byte{198, 18, 1, 20})
		binary.BigEndian.PutUint16(p[20:22], 55000)
		binary.BigEndian.PutUint16(p[22:24], 443)
		p[32] = 0x50
		p[33] = flags
		recomputeIPv4TCPChecksums(p, 20)
		return p
	}

	if !r.InterceptPacket(makeTCP(0x02)) {
		t.Fatal("expected initial SYN to be intercepted")
	}
	oldPort := binary.BigEndian.Uint16(cw.pkts[0][20:22])

	if !r.InterceptPacket(makeTCP(0x01)) { // FIN marks closing
		t.Fatal("expected FIN to be intercepted")
	}
	if !r.InterceptPacket(makeTCP(0x02)) { // New SYN with same 3-tuple
		t.Fatal("expected second SYN to be intercepted")
	}
	newPort := binary.BigEndian.Uint16(cw.pkts[2][20:22])
	if newPort == oldPort {
		t.Fatalf("expected new natPort != oldPort (%d) while oldPort is closing", oldPort)
	}

	// Residual reverse packet to oldPort must still translate cleanly.
	rev := make([]byte, 40)
	rev[0] = 0x45
	binary.BigEndian.PutUint16(rev[2:4], 40)
	rev[8] = 64
	rev[9] = 6
	copy(rev[12:16], []byte{127, 0, 0, 1})
	copy(rev[16:20], []byte{198, 18, 0, 3})
	binary.BigEndian.PutUint16(rev[20:22], r.listenPort)
	binary.BigEndian.PutUint16(rev[22:24], oldPort)
	rev[32] = 0x50
	rev[33] = 0x04 // RST
	recomputeIPv4TCPChecksums(rev, 20)
	if !r.InterceptPacket(rev) {
		t.Fatal("expected residual reverse packet on oldPort to be translated")
	}
}

func TestBridgeICMPEchoReplyV4AndV6(t *testing.T) {
	cw := &natCaptureWriter{}
	b, err := NewBridge(cw, BridgeConfig{
		MTU:           1500,
		UpstreamSOCKS: "127.0.0.1:10808",
		EnableIPv6:    true,
		StackMode:     "gvisor",
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	// IPv4 ICMP Echo Request to 198.18.0.1
	v4 := make([]byte, 32)
	v4[0] = 0x45
	binary.BigEndian.PutUint16(v4[2:4], 32)
	v4[8] = 64
	v4[9] = 1
	copy(v4[12:16], []byte{198, 18, 0, 2})
	copy(v4[16:20], []byte{198, 18, 0, 1})
	v4[20] = 8 // Echo Request
	v4[21] = 0
	copy(v4[24:32], []byte("kestrel!"))
	binary.BigEndian.PutUint16(v4[22:24], internetChecksum(v4[20:32]))
	b.PushPacket(v4)

	if len(cw.pkts) != 1 {
		t.Fatalf("expected 1 ICMPv4 Echo Reply, got %d", len(cw.pkts))
	}
	rep4 := cw.pkts[0]
	if rep4[20] != 0 || internetChecksum(rep4[20:32]) != 0 {
		t.Fatalf("invalid ICMPv4 Echo Reply type=%d csum=%#x", rep4[20], internetChecksum(rep4[20:32]))
	}
	if internetChecksum(rep4[:20]) != 0 {
		t.Fatalf("invalid IPv4 header checksum in Echo Reply")
	}

	// IPv6 ICMPv6 Echo Request to fd18:c612::3
	v6 := make([]byte, 56)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 16)
	v6[6] = 58
	v6[7] = 64
	src6 := net.ParseIP("fd18:c612::2").To16()
	dst6 := net.ParseIP("fd18:c612::3").To16()
	copy(v6[8:24], src6)
	copy(v6[24:40], dst6)
	v6[40] = 128 // Echo Request
	copy(v6[48:56], []byte("pingv6!!"))
	b.PushPacket(v6)

	if len(cw.pkts) != 2 {
		t.Fatalf("expected 2nd packet ICMPv6 Echo Reply, got %d", len(cw.pkts))
	}
	rep6 := cw.pkts[1]
	if rep6[40] != 129 {
		t.Fatalf("expected ICMPv6 Echo Reply type 129, got %d", rep6[40])
	}
	// Verify ICMPv6 checksum == 0 over pseudo-header + payload
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(rep6[i : i+2]))
	}
	sum += 16 + 58
	for i := 40; i < 56; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(rep6[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	if ^uint16(sum) != 0 {
		t.Fatalf("invalid ICMPv6 Echo Reply checksum: %#x", ^uint16(sum))
	}
}

func TestFakeIPBypassDNSReverseMapAndCallback(t *testing.T) {
	fp := NewFakeIPPool(64)
	q := buildTestDNSQuery("www.msftconnecttest.com", 1)

	// Build DNS response with 13.107.4.52
	buildResp := func(raw []byte) ([]byte, error) {
		resp := make([]byte, len(raw)+16)
		copy(resp, raw)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
		off := len(raw)
		resp[off] = 0xC0
		resp[off+1] = 0x0C
		binary.BigEndian.PutUint16(resp[off+2:off+4], 1)
		binary.BigEndian.PutUint16(resp[off+4:off+6], 1)
		binary.BigEndian.PutUint32(resp[off+6:off+10], 60)
		binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
		copy(resp[off+12:off+16], []byte{13, 107, 4, 52})
		return resp, nil
	}

	var gotBypass []string
	resp, ok := fp.HandleDNSQueryWithBypassCallback(q, buildResp, func(ips []string) {
		gotBypass = append(gotBypass, ips...)
	})
	if !ok || len(resp) <= len(q) {
		t.Fatalf("expected bypass DNS response, ok=%v", ok)
	}
	dom, found := fp.LookupRealIP(net.IPv4(13, 107, 4, 52))
	if !found || dom != "www.msftconnecttest.com" {
		t.Fatalf("expected reverse map to www.msftconnecttest.com, got %q found=%v", dom, found)
	}
	if len(gotBypass) != 1 || gotBypass[0] != "13.107.4.52" {
		t.Fatalf("expected callback with [13.107.4.52], got %v", gotBypass)
	}
}

func TestFakeIPBlockStunBypass(t *testing.T) {
	fp := NewFakeIPPool(64)

	stunDomains := []string{
		"stun.cloudflare.com",
		"stun.l.google.com",
		"global.stun.twilio.com",
		"relay.turn.example.com",
	}
	reservedDomains := []string{
		"msftconnecttest.com",
		"www.msftconnecttest.com",
		"localhost",
		"printer.local",
		"time.windows.com",
		"foo.xboxlive.com",
		"localhost.ptlogin2.qq.com",
	}

	// Default blockStunBypass = false: both STUN and reserved domains bypass.
	for _, dom := range stunDomains {
		if !fp.ShouldBypass(dom) {
			t.Fatalf("default mode: expected %q to bypass Fake-IP", dom)
		}
	}
	for _, dom := range reservedDomains {
		if !fp.ShouldBypass(dom) {
			t.Fatalf("default mode: expected reserved %q to bypass Fake-IP", dom)
		}
	}

	// Record realIP mappings before enabling blockStunBypass.
	fp.RecordBypassIPs("stun.cloudflare.com", []net.IP{net.IPv4(162, 159, 136, 1)})
	fp.RecordBypassIPs("www.msftconnecttest.com", []net.IP{net.IPv4(13, 107, 4, 52)})

	// Enable blockStunBypass = true (also verify custom suffixes are preserved).
	fp.SetBypassSuffixes([]string{".corp.example"})
	evicted := fp.SetBlockStunBypass(true)
	if len(evicted) != 1 || evicted[0] != "162.159.136.1" {
		t.Fatalf("expected evicted [162.159.136.1], got %v", evicted)
	}
	if _, ok := fp.LookupRealIP(net.IPv4(162, 159, 136, 1)); ok {
		t.Fatal("expected STUN realIP mapping to be evicted")
	}
	if dom, ok := fp.LookupRealIP(net.IPv4(13, 107, 4, 52)); !ok || dom != "www.msftconnecttest.com" {
		t.Fatalf("expected reserved realIP mapping preserved, got %q ok=%v", dom, ok)
	}

	for _, dom := range stunDomains {
		if fp.ShouldBypass(dom) {
			t.Fatalf("blockStunBypass=true: did not expect %q to bypass Fake-IP", dom)
		}
	}
	for _, dom := range append(reservedDomains, "git.corp.example") {
		if !fp.ShouldBypass(dom) {
			t.Fatalf("blockStunBypass=true: expected %q to still bypass Fake-IP", dom)
		}
	}

	// DNS query for stun.cloudflare.com must allocate Fake-IP (198.18.x.x) without calling physical DNS.
	upstreamCalled := false
	q := buildTestDNSQuery("stun.cloudflare.com", 1)
	resp, ok := fp.HandleDNSQueryWithBypassDomainCallback(q, func(raw []byte) ([]byte, error) {
		upstreamCalled = true
		return raw, nil
	}, nil)
	if !ok || upstreamCalled || len(resp) < len(q)+16 {
		t.Fatalf("expected Fake-IP response without physical DNS (ok=%v upstreamCalled=%v len=%d)", ok, upstreamCalled, len(resp))
	}
	ansIP := net.IP(resp[len(resp)-4:])
	if !IsFakeIP(ansIP) {
		t.Fatalf("expected 198.18.x.x Fake-IP for stun.cloudflare.com, got %s", ansIP)
	}

	// Verify SetBypassSuffixes after SetBlockStunBypass(true) keeps blockStunBypass=true effective.
	fp.SetBypassSuffixes([]string{".corp.example", "dev.internal.net"})
	if fp.ShouldBypass("stun.cloudflare.com") {
		t.Fatal("expected SetBypassSuffixes to preserve blockStunBypass=true")
	}

	// Restore blockStunBypass = false.
	fp.SetBlockStunBypass(false)
	if !fp.ShouldBypass("stun.cloudflare.com") {
		t.Fatal("expected SetBlockStunBypass(false) to restore STUN bypass")
	}
}
