package tproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ghostframe/internal/client"
)

func TestSniffTCPDomainHTTPHost(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	req := "GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nUser-Agent: test\r\n\r\n"
	go func() {
		_, _ = c2.Write([]byte(req))
	}()

	domain, rewound := SniffTCPDomain(c1, 200*time.Millisecond)
	if domain != "cp.cloudflare.com" {
		t.Fatalf("expected sniffed host cp.cloudflare.com, got %q", domain)
	}
	buf := make([]byte, len(req))
	if _, err := io.ReadFull(rewound, buf); err != nil {
		t.Fatalf("read rewound failed: %v", err)
	}
	if string(buf) != req {
		t.Fatalf("rewound bytes altered: %q", string(buf))
	}
}

func TestSniffTCPDomainBinaryFastExit(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	payload := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	go func() {
		_, _ = c2.Write(payload)
	}()

	start := time.Now()
	domain, rewound := SniffTCPDomain(c1, 500*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("expected fast exit on non-TLS/non-HTTP protocol, took %v", elapsed)
	}
	if domain != "" {
		t.Fatalf("expected empty domain, got %q", domain)
	}
	out := make([]byte, len(payload))
	if _, err := io.ReadFull(rewound, out); err != nil {
		t.Fatalf("read rewound failed: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestSplitDNSFilterAAAAAndReject(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine("")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer eng.Close()
	if err := eng.SetCustomRules([]string{"DOMAIN-SUFFIX,doubleclick.net,REJECT"}); err != nil {
		t.Fatalf("SetCustomRules failed: %v", err)
	}

	srv := NewSplitDNSServer("127.0.0.1:0", eng, nil, true, func() GatewayMode { return ModeRule })

	qAAAA, err := client.BuildDNSQuery(0x1122, "www.google.com", 28)
	if err != nil {
		t.Fatalf("BuildDNSQuery AAAA failed: %v", err)
	}
	respAAAA := srv.HandlePacket(qAAAA)
	if len(respAAAA) < 12 || binary.BigEndian.Uint16(respAAAA[0:2]) != 0x1122 {
		t.Fatalf("invalid AAAA filtered response")
	}
	rcodeAAAA := binary.BigEndian.Uint16(respAAAA[2:4]) & 0x0F
	if rcodeAAAA != 0 || binary.BigEndian.Uint16(respAAAA[6:8]) != 0 {
		t.Fatalf("expected NOERROR with 0 answers for AAAA, got rcode=%d an=%d", rcodeAAAA, binary.BigEndian.Uint16(respAAAA[6:8]))
	}

	qRej, err := client.BuildDNSQuery(0x3344, "ad.doubleclick.net", 1)
	if err != nil {
		t.Fatalf("BuildDNSQuery reject failed: %v", err)
	}
	respRej := srv.HandlePacket(qRej)
	rcodeRej := binary.BigEndian.Uint16(respRej[2:4]) & 0x0F
	if rcodeRej != 3 {
		t.Fatalf("expected NXDOMAIN (3) for rejected domain, got %d", rcodeRej)
	}
}

func TestBuildNFTablesScriptOrderingAndSafety(t *testing.T) {
	spec := FirewallSpec{
		Mode:          ModeRule,
		DeviceMode:    DeviceOnly,
		DeviceIPs:     []string{"192.168.1.50", "192.168.1.51"},
		VPSIPs:        []string{"203.0.113.10"},
		TCPPort:       10880,
		UDPPort:       10881,
		DNSPort:       7853,
		WebPort:       19080,
		SocksPort:     10808,
		HTTPPort:      10809,
		FWMark:        0xff,
		TProxyMark:    0x1,
		RouteTable:    100,
		PreferTProxy:  true,
		FilterAAAA:    true,
		LANMasquerade: true,
	}
	script := BuildNFTablesScript(spec)

	required := []string{
		"table inet kestrel0 {",
		"set lan_bypass_v4",
		"set vps_bypass_v4",
		"203.0.113.10",
		"set cn_ipv4",
		"set device_filter_v4",
		"192.168.1.50",
		"meta mark 0xff return",
		"th dport { 22, 80, 443, 7681, 19080, 10808, 10809 } return",
		"ip daddr @lan_bypass_v4 return",
		"ip daddr @vps_bypass_v4 return",
		"ip saddr != @device_filter_v4 return",
		"ip daddr @cn_ipv4 return",
		"tproxy ip to 127.0.0.1:10880 meta mark set 0x1 accept",
		"tproxy ip to 127.0.0.1:10881 meta mark set 0x1 accept",
		"redirect to :7853",
		"chain forward_v6_guard",
		"meta nfproto ipv6 reject with icmpv6 port-unreachable",
		"chain postrouting_masq",
		"iifname != \"lo\" oifname != \"lo\" masquerade",
	}
	for _, needle := range required {
		if !strings.Contains(script, needle) {
			t.Fatalf("expected nftables script to contain %q", needle)
		}
	}

	// Verify management ports and mark bypass strictly precede @cn_ipv4 and tproxy inside mangle_prerouting.
	idxPre := strings.Index(script, "chain mangle_prerouting")
	preSection := script[idxPre:]
	posMark := strings.Index(preSection, "meta mark 0xff return")
	posMgmt := strings.Index(preSection, "22, 80, 443, 7681")
	posCN := strings.Index(preSection, "ip daddr @cn_ipv4 return")
	posTProxy := strings.Index(preSection, "tproxy ip to 127.0.0.1:10880")
	if !(posMark >= 0 && posMark < posMgmt && posMgmt < posCN && posCN < posTProxy) {
		t.Fatalf("unexpected rule precedence in mangle_prerouting: mark=%d mgmt=%d cn=%d tproxy=%d", posMark, posMgmt, posCN, posTProxy)
	}

	// Verify dns_output only bypasses local/loopback/multicast/broadcast (NOT private/CGNAT/link-local upstreams) before :7853 redirect.
	idxDNSOut := strings.Index(script, "chain dns_output")
	if idxDNSOut < 0 {
		t.Fatalf("missing chain dns_output in nftables script")
	}
	idxDNSOutEnd := strings.Index(script[idxDNSOut:], "  }")
	dnsOutSection := script[idxDNSOut : idxDNSOut+idxDNSOutEnd]
	if strings.Contains(dnsOutSection, "ip daddr @lan_bypass_v4 return") {
		t.Fatalf("dns_output must not bypass @lan_bypass_v4 (private/CGNAT upstream DNS would leak)")
	}
	posDNSLocal := strings.Index(dnsOutSection, "fib daddr type local return")
	posDNSV4 := strings.Index(dnsOutSection, "ip daddr { 127.0.0.0/8, 224.0.0.0/4, 255.255.255.255/32 } return")
	posDNSV6 := strings.Index(dnsOutSection, "ip6 daddr { ::1/128, ff00::/8 } return")
	posDNSRedir := strings.Index(dnsOutSection, "redirect to :7853")
	if !(posDNSLocal >= 0 && posDNSV4 > posDNSLocal && posDNSV6 > posDNSV4 && posDNSRedir > posDNSV6) {
		t.Fatalf("unexpected rule order in dns_output: local=%d v4=%d v6=%d redir=%d", posDNSLocal, posDNSV4, posDNSV6, posDNSRedir)
	}

	// Verify CN public DNS sets and forward/output DoH/DoT/DoQ guard chains are mounted.
	for _, needle := range []string{
		"set cn_dns_v4",
		"set cn_dns_v6",
		"223.5.5.5",
		"106.55.91.174",
		"101.91.111.153",
		"2400:3200::1",
		"chain forward_dns_guard",
		"chain output_dns_guard",
		"ip daddr @cn_dns_v4 tcp dport { 443, 853, 784 } reject with tcp reset",
		"ip daddr @cn_dns_v4 udp dport { 443, 853, 784 } reject with icmp port-unreachable",
		"ip6 daddr @cn_dns_v6 tcp dport { 443, 853, 784 } reject with tcp reset",
		"ip6 daddr @cn_dns_v6 udp dport { 443, 853, 784 } reject with icmpv6 port-unreachable",
		"ip daddr @cn_ipv4 tcp dport 853 reject with tcp reset",
		"ip daddr @cn_ipv4 udp dport 853 reject with icmp port-unreachable",
		"ip6 daddr { ::1/128, fe80::/10, fc00::/7, ff00::/8 } return",
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("expected nftables script to contain %q", needle)
		}
	}
	// Verify @cn_dns_v4 / @cn_ipv4:853 return rules precede @cn_ipv4 return in mangle_prerouting.
	posCNDNSRet := strings.Index(preSection, "ip daddr @cn_dns_v4 meta l4proto { tcp, udp } th dport { 443, 853, 784 } return")
	posCN853Ret := strings.Index(preSection, "ip daddr @cn_ipv4 meta l4proto { tcp, udp } th dport 853 return")
	if !(posCNDNSRet >= 0 && posCN853Ret > posCNDNSRet && posCN > posCN853Ret) {
		t.Fatalf("unexpected CN DoH/DoT return order in mangle_prerouting: cndns=%d cn853=%d cn=%d", posCNDNSRet, posCN853Ret, posCN)
	}
}

func TestBuildNFTablesScriptGlobalModeAndRedirUDPGuard(t *testing.T) {
	globalScript := BuildNFTablesScript(FirewallSpec{
		Mode:         ModeGlobal,
		DeviceMode:   DeviceAll,
		TCPPort:      10880,
		UDPPort:      10881,
		DNSPort:      7853,
		PreferTProxy: true,
		FilterAAAA:   true,
	})
	idxPre := strings.Index(globalScript, "chain mangle_prerouting")
	if idxPre < 0 {
		t.Fatal("missing mangle_prerouting in ModeGlobal script")
	}
	pre := globalScript[idxPre:]
	posCNDNS := strings.Index(pre, "ip daddr @cn_dns_v4 meta l4proto { tcp, udp } th dport { 443, 853, 784 } return")
	posTProxy := strings.Index(pre, "tproxy ip to 127.0.0.1:10880")
	if !(posCNDNS >= 0 && posTProxy > posCNDNS) {
		t.Fatalf("ModeGlobal must bypass @cn_dns_v4 into forward_dns_guard before TPROXY: cndns=%d tproxy=%d", posCNDNS, posTProxy)
	}

	// Verify !PreferTProxy ModeRule rejects overseas UDP 443/853/784 after @cn_ipv4 return.
	redirScript := BuildNFTablesScript(FirewallSpec{
		Mode:         ModeRule,
		DeviceMode:   DeviceAll,
		TCPPort:      10880,
		UDPPort:      10881,
		DNSPort:      7853,
		PreferTProxy: false,
		EnableIPv6:   true,
		FilterAAAA:   false,
	})
	idxFwd := strings.Index(redirScript, "chain forward_dns_guard")
	if idxFwd < 0 {
		t.Fatal("missing forward_dns_guard in REDIRECT fallback script")
	}
	idxFwdEnd := strings.Index(redirScript[idxFwd:], "  }")
	fwd := redirScript[idxFwd : idxFwd+idxFwdEnd]
	posCN := strings.Index(fwd, "ip daddr @cn_ipv4 return")
	posCN6 := strings.Index(fwd, "ip6 daddr @cn_ipv6 return")
	posRejectV4 := strings.Index(fwd, "meta nfproto ipv4 udp dport { 443, 853, 784 } reject with icmp port-unreachable")
	posRejectV6 := strings.Index(fwd, "meta nfproto ipv6 udp dport { 443, 853, 784 } reject with icmpv6 port-unreachable")
	if !(posCN >= 0 && posCN6 > posCN && posRejectV4 > posCN6 && posRejectV6 > posRejectV4) {
		t.Fatalf("unexpected REDIRECT fallback UDP guard ordering: cn=%d cn6=%d rej4=%d rej6=%d", posCN, posCN6, posRejectV4, posRejectV6)
	}
}

func TestEffectiveCNIPv4CIDRsAndOverride(t *testing.T) {
	// 1. Built-in APNIC/China-operator merged table should unpack >= 4000 valid IPv4 CIDRs.
	def := EffectiveCNIPv4CIDRs(filepath.Join(t.TempDir(), "nonexistent.txt"))
	if len(def) < 4000 {
		t.Fatalf("expected >= 4000 embedded APNIC CN CIDRs, got %d", len(def))
	}

	// 2. Router-side override (/etc/0ghost/cn_ipv4.txt equivalent) cleanly replaces embedded set.
	ovPath := filepath.Join(t.TempDir(), "cn_ipv4.txt")
	if err := os.WriteFile(ovPath, []byte("# comment\n223.5.5.5\n119.29.0.0/16 ; dnspod\ninvalid_cidr\n"), 0o644); err != nil {
		t.Fatalf("write override failed: %v", err)
	}
	ov := EffectiveCNIPv4CIDRs(ovPath)
	if len(ov) != 2 || ov[0] != "223.5.5.5/32" || ov[1] != "119.29.0.0/16" {
		t.Fatalf("unexpected override CIDRs: %v", ov)
	}

	// 3. Verify !PreferTProxy (REDIRECT fallback) never emits tproxy or socket transparent statements.
	redirSpec := FirewallSpec{
		Mode:         ModeRule,
		PreferTProxy: false,
		TCPPort:      10880,
		UDPPort:      10881,
		DNSPort:      7853,
	}
	redirScript := BuildNFTablesScript(redirSpec)
	for _, forbidden := range []string{"tproxy ip to", "socket transparent", "meta mark set 0x1"} {
		if strings.Contains(redirScript, forbidden) {
			t.Fatalf("unexpected TPROXY syntax %q inside PreferTProxy=false fallback script", forbidden)
		}
	}
	if !strings.Contains(redirScript, "chain tcp_redir_nat") || !strings.Contains(redirScript, "meta l4proto tcp redirect to :10880") {
		t.Fatalf("expected REDIRECT fallback chain in PreferTProxy=false script")
	}
}

func TestSplitDNSCacheBeforeSmartRouteAndClear(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine("")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer eng.Close()

	// Spin up local UDP responder for direct CN DNS queries
	dnsPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsPC.Close()
	var upstreamHits atomic.Int32
	started := make(chan struct{})
	go func() {
		close(started)
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := dnsPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				_, _ = dnsPC.WriteTo(buf[:n], addr)
				continue
			}
			upstreamHits.Add(1)
			// Minimal NOERROR response mirroring question with 1 answer
			resp := make([]byte, n+16)
			copy(resp, buf[:n])
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			off := n
			binary.BigEndian.PutUint16(resp[off:off+2], 0xc00c)
			binary.BigEndian.PutUint16(resp[off+2:off+4], 1)
			binary.BigEndian.PutUint16(resp[off+4:off+6], 1)
			binary.BigEndian.PutUint32(resp[off+6:off+10], 60)
			binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
			copy(resp[off+12:off+16], []byte{113, 108, 81, 189})
			_, _ = dnsPC.WriteTo(resp, addr)
		}
	}()

	if err := eng.SetCustomRules([]string{"DOMAIN-SUFFIX,direct.example,DIRECT"}); err != nil {
		t.Fatal(err)
	}

	srv := NewSplitDNSServer("127.0.0.1:0", eng, []string{dnsPC.LocalAddr().String()}, true, func() GatewayMode { return ModeRule })
	// Pin directDNS strictly to our local test socket so public 223.5.5.5/119.29.29.29 aren't raced in unit test.
	srv.directMu.Lock()
	srv.directDNS = []string{dnsPC.LocalAddr().String()}
	srv.directMu.Unlock()
	<-started
	// Warm up host UDP loopback path once (Windows WFP/AV can drop the very first UDP packet of a fresh test binary).
	for attempt := 0; attempt < 3; attempt++ {
		if wc, werr := net.Dial("udp4", dnsPC.LocalAddr().String()); werr == nil {
			_ = wc.SetDeadline(time.Now().Add(80 * time.Millisecond))
			_, _ = wc.Write([]byte("ping"))
			var pong [8]byte
			rn, _ := wc.Read(pong[:])
			_ = wc.Close()
			if rn > 0 {
				break
			}
		}
	}
	q1, err := client.BuildDNSQuery(0x1111, "www.direct.example", 1)
	if err != nil {
		t.Fatal(err)
	}
	r1 := srv.HandlePacket(q1)
	if len(r1) < 12 || binary.BigEndian.Uint16(r1[0:2]) != 0x1111 || (r1[3]&0x0F) != 0 {
		t.Fatalf("unexpected first DNS response (len=%d)", len(r1))
	}
	_, d1, _, _ := srv.Counters()
	if d1 != 1 || upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 direct hit & 1 upstream hit, got direct=%d upstream=%d", d1, upstreamHits.Load())
	}

	// Second query must hit SplitDNSServer cache BEFORE ResolveSmartDNS (directHits & upstreamHits unchanged, txID patched)
	q2, _ := client.BuildDNSQuery(0x2222, "www.direct.example", 1)
	r2 := srv.HandlePacket(q2)
	if len(r2) < 12 || binary.BigEndian.Uint16(r2[0:2]) != 0x2222 {
		t.Fatalf("expected cached response with patched txID 0x2222, got %x", r2[:2])
	}
	_, d2, _, _ := srv.Counters()
	if d2 != 1 || upstreamHits.Load() != 1 {
		t.Fatalf("expected cache hit before ResolveSmartDNS (directHits=%d, upstreamHits=%d)", d2, upstreamHits.Load())
	}

	// ClearCache invalidates cached DNS response
	srv.ClearCache()
	q3, _ := client.BuildDNSQuery(0x3333, "www.direct.example", 1)
	_ = srv.HandlePacket(q3)
	_, d3, _, _ := srv.Counters()
	if d3 != 2 || upstreamHits.Load() != 2 {
		t.Fatalf("expected cache miss after ClearCache, got direct=%d upstream=%d", d3, upstreamHits.Load())
	}
}

func TestSplitDNSTunnelFirstUnknownDomainZeroCNLeak(t *testing.T) {
	client.SetNoSysProxy(true)
	eng, err := client.NewEngine("")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer eng.Close()

	dnsPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsPC.Close()
	var localDirectUDPHits atomic.Int32
	started := make(chan struct{})
	go func() {
		close(started)
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := dnsPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				_, _ = dnsPC.WriteTo(buf[:n], addr)
				continue
			}
			localDirectUDPHits.Add(1)
			resp := make([]byte, n+16)
			copy(resp, buf[:n])
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			off := n
			binary.BigEndian.PutUint16(resp[off:off+2], 0xc00c)
			binary.BigEndian.PutUint16(resp[off+2:off+4], 1)
			binary.BigEndian.PutUint16(resp[off+4:off+6], 1)
			binary.BigEndian.PutUint32(resp[off+6:off+10], 60)
			binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
			copy(resp[off+12:off+16], []byte{81, 68, 10, 20})
			_, _ = dnsPC.WriteTo(resp, addr)
		}
	}()
	<-started
	for attempt := 0; attempt < 3; attempt++ {
		if wc, werr := net.Dial("udp4", dnsPC.LocalAddr().String()); werr == nil {
			_ = wc.SetDeadline(time.Now().Add(80 * time.Millisecond))
			_, _ = wc.Write([]byte("ping"))
			var pong [8]byte
			rn, _ := wc.Read(pong[:])
			_ = wc.Close()
			if rn > 0 {
				break
			}
		}
	}

	var cnProbeCalls atomic.Int32
	eng.SetTunnelDNSResolverForTest(func(ctx context.Context, host string) ([]net.IP, error) {
		switch host {
		case "minigame.cn-thirdparty.example":
			return []net.IP{net.ParseIP("81.68.10.20")}, nil // Tencent Cloud Shanghai
		case "leak-check-9981.unknown-overseas-test.org":
			return []net.IP{net.ParseIP("104.18.20.30")}, nil
		default:
			return nil, context.DeadlineExceeded
		}
	})
	eng.SetDirectCNResolverForTest(func(ctx context.Context, host string) ([]net.IP, []byte, error) {
		cnProbeCalls.Add(1)
		return nil, nil, context.DeadlineExceeded
	})

	srv := NewSplitDNSServer("127.0.0.1:0", eng, []string{dnsPC.LocalAddr().String()}, true, func() GatewayMode { return ModeRule })
	srv.directMu.Lock()
	srv.directDNS = []string{dnsPC.LocalAddr().String()}
	srv.directMu.Unlock()

	// 1. Unknown overseas domain: zero CN pre-probe AND zero local direct DNS socket hits.
	qOver, _ := client.BuildDNSQuery(0x4444, "leak-check-9981.unknown-overseas-test.org", 1)
	_ = srv.HandlePacket(qOver)
	_, dir1, tun1, _ := srv.Counters()
	if dir1 != 0 || tun1 != 1 || cnProbeCalls.Load() != 0 || localDirectUDPHits.Load() != 0 {
		t.Fatalf("overseas unknown DNS leaked! dir=%d tun=%d cnProbe=%d localUDP=%d",
			dir1, tun1, cnProbeCalls.Load(), localDirectUDPHits.Load())
	}

	// 2. Unknown CN domain returning 81.68.10.20 via tunnel DNS -> promoted to ActionDirect.
	qCN, _ := client.BuildDNSQuery(0x5555, "minigame.cn-thirdparty.example", 1)
	rCN := srv.HandlePacket(qCN)
	if len(rCN) < 12 || (rCN[3]&0x0F) != 0 {
		t.Fatalf("expected NOERROR direct DNS reply for confirmed CN domain, got len=%d", len(rCN))
	}
	_, dir2, tun2, _ := srv.Counters()
	if dir2 != 1 || tun2 != 1 || cnProbeCalls.Load() != 1 || localDirectUDPHits.Load() != 1 {
		t.Fatalf("expected confirmed CN promotion, got dir=%d tun=%d cnProbe=%d localUDP=%d",
			dir2, tun2, cnProbeCalls.Load(), localDirectUDPHits.Load())
	}
}

func TestBuildNFTablesScriptIPv6EnabledAndConfigSync(t *testing.T) {
	// 1. Legacy JSON {"filter_aaaa": false} migrates cleanly to EnableIPv6=true.
	var cfg GatewayConfig
	if err := json.Unmarshal([]byte(`{"gateway_mode":"rule","filter_aaaa":false}`), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Normalize()
	if !cfg.EnableIPv6 || cfg.FilterAAAA {
		t.Fatalf("expected legacy filter_aaaa=false -> EnableIPv6=true/FilterAAAA=false, got %+v", cfg)
	}

	// 2. Explicit {"enable_ipv6": false, "filter_aaaa": false} honors enable_ipv6=false.
	var cfg2 GatewayConfig
	if err := json.Unmarshal([]byte(`{"gateway_mode":"rule","enable_ipv6":false,"filter_aaaa":false}`), &cfg2); err != nil {
		t.Fatal(err)
	}
	cfg2.Normalize()
	if cfg2.EnableIPv6 || !cfg2.FilterAAAA {
		t.Fatalf("expected enable_ipv6=false -> EnableIPv6=false/FilterAAAA=true, got %+v", cfg2)
	}

	// 3. BuildNFTablesScript with EnableIPv6=true emits @cn_ipv6, @vps_bypass_v6, IPv6 TPROXY rules, and omits forward_v6_guard.
	spec := FirewallSpec{
		Mode:         ModeRule,
		DeviceMode:   DeviceAll,
		VPSIPs:       []string{"203.0.113.10"},
		VPSIPv6s:     []string{"2001:db8::10"},
		TCPPort:      10880,
		UDPPort:      10881,
		DNSPort:      7853,
		WebPort:      19080,
		SocksPort:    10808,
		HTTPPort:     10809,
		FWMark:       0xff,
		TProxyMark:   0x1,
		RouteTable:   100,
		PreferTProxy: true,
		EnableIPv6:   true,
		FilterAAAA:   false,
	}
	script := BuildNFTablesScript(spec)
	mustHave := []string{
		"set lan_bypass_v6",
		"set vps_bypass_v6",
		"2001:db8::10",
		"set cn_ipv6",
		"ip6 daddr @vps_bypass_v6 return",
		"ip6 daddr @cn_ipv6 return",
		"tproxy ip6 to [::1]:10880 meta mark set 0x1 accept",
		"tproxy ip6 to [::1]:10881 meta mark set 0x1 accept",
	}
	for _, needle := range mustHave {
		if !strings.Contains(script, needle) {
			t.Fatalf("expected IPv6-enabled nftables script to contain %q", needle)
		}
	}
	if strings.Contains(script, "chain forward_v6_guard") {
		t.Fatalf("IPv6-enabled nftables script MUST NOT mount forward_v6_guard")
	}

	// 4.CNPublicIPv6CIDRs decodes non-empty China IPv6 ranges.
	if v6cn := client.CNPublicIPv6CIDRs(); len(v6cn) < 500 {
		t.Fatalf("expected >= 500 embedded CN IPv6 CIDRs, got %d", len(v6cn))
	}
}

func TestBackendProxiesUDP(t *testing.T) {
	for backend, want := range map[string]bool{
		"nftables (fw4 TPROXY+DNS+IPv6)":               true,
		"nftables (fw4 TPROXY+DNS; IPv6 disabled (x))": true,
		"nftables (REDIRECT+DNS fallback)":             false,
		"nftables (fw4 REDIRECT+DNS)":                  false,
		"iptables (REDIRECT+DNS)":                      false,
		"standby (node disconnected)":                  false,
	} {
		if got := BackendProxiesUDP(backend); got != want {
			t.Errorf("BackendProxiesUDP(%q) = %v, want %v", backend, got, want)
		}
	}
}

func TestSniffTCPDomainLargePQCClientHello(t *testing.T) {
	var ext []byte
	ext = binary.BigEndian.AppendUint16(ext, 0x0015)
	ext = binary.BigEndian.AppendUint16(ext, 2200)
	ext = append(ext, make([]byte, 2200)...)

	nameBytes := []byte("api.anthropic.com")
	sniEntryLen := 3 + len(nameBytes)
	ext = binary.BigEndian.AppendUint16(ext, 0x0000)
	ext = binary.BigEndian.AppendUint16(ext, uint16(2+sniEntryLen))
	ext = binary.BigEndian.AppendUint16(ext, uint16(sniEntryLen))
	ext = append(ext, 0x00)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(nameBytes)))
	ext = append(ext, nameBytes...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c2.Write(rec[:1400])
		time.Sleep(4 * time.Millisecond)
		_, _ = c2.Write(rec[1400:])
		_ = c2.Close()
	}()

	domain, rewound := SniffTCPDomain(c1, 200*time.Millisecond)
	if domain != "api.anthropic.com" {
		t.Fatalf("expected api.anthropic.com from >2KB ClientHello, got %q", domain)
	}
	replayed, err := io.ReadAll(rewound)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replayed, rec) {
		t.Fatalf("lossless rewind mismatch: got %dB want %dB", len(replayed), len(rec))
	}
}
