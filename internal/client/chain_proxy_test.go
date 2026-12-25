package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ghostframe/internal/gft"
)

func TestParseChainProxyURI(t *testing.T) {
	cfg1, err := ParseChainProxyURI("socks5://alice:s3cr3t@1.2.3.4:1080#US-Home")
	if err != nil {
		t.Fatalf("ParseChainProxyURI socks5 failed: %v", err)
	}
	if !cfg1.Enabled || cfg1.Protocol != "socks5" || cfg1.Host != "1.2.3.4" || cfg1.Port != 1080 || cfg1.Username != "alice" || cfg1.Password != "s3cr3t" || cfg1.Remark != "US-Home" {
		t.Fatalf("unexpected socks5 config: %+v", cfg1)
	}

	cfg2, err := ParseChainProxyURI("http://bob:pass@proxy.example.com:8080")
	if err != nil {
		t.Fatalf("ParseChainProxyURI http failed: %v", err)
	}
	if cfg2.Protocol != "http" || cfg2.Host != "proxy.example.com" || cfg2.Port != 8080 || cfg2.Username != "bob" || cfg2.Password != "pass" {
		t.Fatalf("unexpected http config: %+v", cfg2)
	}

	cfg3, err := ParseChainProxyURI("5.6.7.8:9090:resuser:respass")
	if err != nil {
		t.Fatalf("ParseChainProxyURI colon format failed: %v", err)
	}
	if cfg3.Protocol != "socks5" || cfg3.Host != "5.6.7.8" || cfg3.Port != 9090 || cfg3.Username != "resuser" || cfg3.Password != "respass" {
		t.Fatalf("unexpected colon config: %+v", cfg3)
	}
}

func TestChainSOCKS5HandshakeWithAuth(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan error, 1)
	go func() {
		var buf [64]byte
		// 1. Greeting: VER=5, NMETHODS=2, METHODS=[0,2]
		if _, err := io.ReadFull(c2, buf[:4]); err != nil {
			done <- err
			return
		}
		if buf[0] != 0x05 || buf[1] != 0x02 {
			done <- io.ErrUnexpectedEOF
			return
		}
		_, _ = c2.Write([]byte{0x05, 0x02})

		// 2. Auth: VER=1, ULEN=4 ("user"), PLEN=4 ("pass")
		if _, err := io.ReadFull(c2, buf[:11]); err != nil {
			done <- err
			return
		}
		if string(buf[2:6]) != "user" || string(buf[7:11]) != "pass" {
			done <- io.ErrShortBuffer
			return
		}
		_, _ = c2.Write([]byte{0x01, 0x00})

		// 3. CONNECT example.com:443 -> VER=5 CMD=1 RSV=0 ATYP=3 LEN=11 + "example.com" + port(443)
		if _, err := io.ReadFull(c2, buf[:5]); err != nil {
			done <- err
			return
		}
		dlen := int(buf[4])
		if _, err := io.ReadFull(c2, buf[5:5+dlen+2]); err != nil {
			done <- err
			return
		}
		if string(buf[5:5+dlen]) != "example.com" || buf[5+dlen] != 0x01 || buf[5+dlen+1] != 0xBB {
			done <- io.ErrShortBuffer
			return
		}
		_, _ = c2.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		done <- nil
	}()

	cfg := ChainProxyConfig{
		Enabled:  true,
		Protocol: "socks5",
		Host:     "127.0.0.1",
		Port:     1080,
		Username: "user",
		Password: "pass",
	}
	if err := chainProxyHandshake(c1, cfg, "example.com:443"); err != nil {
		t.Fatalf("chainProxyHandshake socks5 failed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("mock socks5 server error: %v", err)
	}
}

func TestChainHTTPConnectHandshakeZeroOverread(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	errCh := make(chan error, 1)
	go func() {
		var req [512]byte
		n, err := c2.Read(req[:])
		if err != nil {
			errCh <- err
			return
		}
		s := string(req[:n])
		if !strings.Contains(s, "CONNECT api.ipify.org:443 HTTP/1.1") || !strings.Contains(s, wantAuth) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		_, err = c2.Write([]byte("HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\nPAYLOAD"))
		errCh <- err
	}()

	cfg := ChainProxyConfig{
		Enabled:  true,
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     8080,
		Username: "u",
		Password: "p",
	}
	if err := chainProxyHandshake(c1, cfg, "api.ipify.org:443"); err != nil {
		t.Fatalf("chainProxyHandshake http failed: %v", err)
	}
	var tail [7]byte
	if _, err := io.ReadFull(c1, tail[:]); err != nil {
		t.Fatalf("read trailing payload failed: %v", err)
	}
	if !bytes.Equal(tail[:], []byte("PAYLOAD")) {
		t.Fatalf("overread occurred: got %q, want PAYLOAD", tail[:])
	}
	if err := <-errCh; err != nil {
		t.Fatalf("mock http proxy error: %v", err)
	}
}

func TestEngineSetChainProxyPersists(t *testing.T) {
	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	err = eng.SetChainProxy(ChainProxyConfig{
		Enabled:  true,
		Protocol: "socks5",
		Host:     "203.0.113.10",
		Port:     10808,
		Username: "res",
		Password: "pwd",
		Remark:   "Residential-1",
	})
	if err != nil {
		t.Fatalf("SetChainProxy failed: %v", err)
	}
	eng.Close()

	eng2, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("reload NewEngine failed: %v", err)
	}
	defer eng2.Close()
	got := eng2.ChainProxy()
	if !got.Enabled || got.Host != "203.0.113.10" || got.Port != 10808 || got.Username != "res" || got.Remark != "Residential-1" {
		t.Fatalf("reloaded ChainProxy mismatch: %+v", got)
	}
}

func TestChainProxyUDPAntiLeakAndSOCKS5Reply(t *testing.T) {
	t.Setenv("KSL_NO_SYSPROXY", "1")
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Disconnect()

	// Default BlockUDP is true when ChainProxy is enabled.
	if err := eng.SetChainProxy(ChainProxyConfig{
		Enabled:  true,
		Protocol: "socks5",
		Host:     "203.0.113.10",
		Port:     10808,
	}); err != nil {
		t.Fatal(err)
	}
	if !eng.IsUDPBlockedByChainProxy() {
		t.Fatal("expected IsUDPBlockedByChainProxy=true by default when enabled")
	}
	if _, err := eng.OpenUDPAssociation(); !errors.Is(err, ErrUDPBlockedByChainProxy) {
		t.Fatalf("expected ErrUDPBlockedByChainProxy, got %v", err)
	}

	// SOCKS5 UDP ASSOCIATE (0x03) must return 0x02 (not allowed) when connected & blocked.
	sched := gft.NewApexScheduler(nil, nil, 1, nil)
	eng.mu.Lock()
	eng.state = StateConnected
	eng.sched = sched
	eng.mu.Unlock()
	defer func() {
		eng.mu.Lock()
		eng.sched = nil
		eng.state = StateDisconnected
		eng.mu.Unlock()
		sched.Close()
	}()
	s5 := NewSOCKS5Server("127.0.0.1:0", eng)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go s5.handleUDPAssociate(c2, "")
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c1, rep); err != nil {
		t.Fatal(err)
	}
	if rep[0] != 0x05 || rep[1] != 0x02 {
		t.Fatalf("expected SOCKS5 reply 0x05 0x02, got %x", rep[:2])
	}

	// Explicit block_udp=false disables UDP blocking.
	f := false
	if err := eng.SetChainProxy(ChainProxyConfig{
		Enabled:  true,
		Protocol: "socks5",
		Host:     "203.0.113.10",
		Port:     10808,
		BlockUDP: &f,
	}); err != nil {
		t.Fatal(err)
	}
	if eng.IsUDPBlockedByChainProxy() {
		t.Fatal("expected IsUDPBlockedByChainProxy=false when block_udp=false")
	}
}

func TestChainProxyDNSUsesChainDoHAndBlocksVPSFallback(t *testing.T) {
	t.Setenv("KSL_NO_SYSPROXY", "1")
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	if err := eng.SetChainProxy(ChainProxyConfig{
		Enabled:  true,
		Protocol: "socks5",
		Host:     "203.0.113.10",
		Port:     10808,
	}); err != nil {
		t.Fatal(err)
	}

	var chainDoHCalls atomic.Int32
	var returnErr atomic.Bool
	eng.chainDoHMu.Lock()
	eng.chainDoHForwardFn = func(ctx context.Context, query []byte, cfg ChainProxyConfig) ([]byte, error) {
		chainDoHCalls.Add(1)
		if returnErr.Load() {
			return nil, errors.New("chain doh unreachable")
		}
		txID := binary.BigEndian.Uint16(query[:2])
		return buildMockAResponse(txID, "unknown-overseas.test", net.ParseIP("104.18.20.30")), nil
	}
	eng.chainDoHMu.Unlock()

	q, err := BuildDNSQuery(0x1357, "unknown-overseas.test", 1)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := eng.ForwardRawDNSThroughTunnel(context.Background(), q)
	if err != nil {
		t.Fatalf("expected ChainProxy DoH response, got err=%v", err)
	}
	if binary.BigEndian.Uint16(resp[:2]) != 0x1357 || chainDoHCalls.Load() != 1 {
		t.Fatalf("unexpected ChainProxy DoH result: tx=%x calls=%d", resp[:2], chainDoHCalls.Load())
	}

	// probeUnknownDomainSmart must route through ForwardRawDNSThroughTunnel (chainDoHForwardFn), not raw VPS UDP.
	ent := eng.probeUnknownDomainSmart("unknown-overseas.test")
	if ent.act != ActionProxy || ent.reason != "proxy:geoip-overseas" || chainDoHCalls.Load() != 2 {
		t.Fatalf("expected probeUnknownDomainSmart via chain DoH, got act=%v reason=%q calls=%d", ent.act, ent.reason, chainDoHCalls.Load())
	}

	// With default ShouldBlockUDP()=true, chain DoH failure MUST return error rather than falling back to VPS UDP.
	returnErr.Store(true)
	if _, err := eng.ForwardRawDNSThroughTunnel(context.Background(), q); err == nil || err.Error() != "chain doh unreachable" {
		t.Fatalf("expected strict chain doh error without VPS UDP fallback, got %v", err)
	}
}

type pipeDataStream struct {
	net.Conn
}

func (p pipeDataStream) CloseWrite() error    { return nil }
func (p pipeDataStream) RemoteTarget() string { return "mock" }

func TestParseChainProxyURIHTTPSAndWrapStream(t *testing.T) {
	cfg, err := ParseChainProxyURI("https://u:p@edge.bringyour.com:7161#US-Home")
	if err != nil {
		t.Fatalf("ParseChainProxyURI https failed: %v", err)
	}
	if cfg.Protocol != "https" || cfg.Host != "edge.bringyour.com" || cfg.Port != 7161 || cfg.Remark != "US-Home" {
		t.Fatalf("unexpected https config: %+v", cfg)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "edge.bringyour.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"edge.bringyour.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	parsedCert, _ := x509.ParseCertificate(der)
	pool.AddCert(parsedCert)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvErr := make(chan error, 1)
	go func() {
		tlsSrv := tls.Server(c2, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := tlsSrv.Handshake(); err != nil {
			srvErr <- err
			return
		}
		var req [512]byte
		n, err := tlsSrv.Read(req[:])
		if err != nil {
			srvErr <- err
			return
		}
		if !strings.Contains(string(req[:n]), "CONNECT example.com:443 HTTP/1.1") {
			srvErr <- io.ErrUnexpectedEOF
			return
		}
		_, err = tlsSrv.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nOKDATA"))
		srvErr <- err
	}()

	wrapped, err := wrapChainProxyStreamWithTLS(pipeDataStream{c1}, cfg, "example.com:443", &tls.Config{
		RootCAs:    pool,
		ServerName: "edge.bringyour.com",
	})
	if err != nil {
		t.Fatalf("wrapChainProxyStreamWithTLS failed: %v", err)
	}
	var tail [6]byte
	if _, err := io.ReadFull(wrapped, tail[:]); err != nil {
		t.Fatalf("read wrapped failed: %v", err)
	}
	if string(tail[:]) != "OKDATA" {
		t.Fatalf("unexpected tail %q", string(tail[:]))
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("tls server err: %v", err)
	}
}

func TestWrapChainProxyStreamWithTLSCurvePreferences(t *testing.T) {
	cfg := ChainProxyConfig{Protocol: "https", Host: "edge.bringyour.com", Port: 7161}

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "edge.bringyour.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"edge.bringyour.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	parsedCert, _ := x509.ParseCertificate(der)
	pool.AddCert(parsedCert)

	for _, tc := range []struct {
		name  string
		curve tls.CurveID
	}{
		{name: "x25519_only", curve: tls.X25519},
		{name: "p384_only", curve: tls.CurveP384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			srvErr := make(chan error, 1)
			go func() {
				c2, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer c2.Close()
				tlsSrv := tls.Server(c2, &tls.Config{
					Certificates:     []tls.Certificate{cert},
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tc.curve},
				})
				if err := tlsSrv.Handshake(); err != nil {
					srvErr <- err
					return
				}
				var req [512]byte
				if _, err := tlsSrv.Read(req[:]); err != nil {
					srvErr <- err
					return
				}
				_, err = tlsSrv.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nOK"))
				srvErr <- err
			}()

			c1, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c1.Close()

			wrapped, err := wrapChainProxyStreamWithTLS(pipeDataStream{c1}, cfg, "claude.ai:443", &tls.Config{
				RootCAs:    pool,
				ServerName: "edge.bringyour.com",
			})
			if err != nil {
				t.Fatalf("wrapChainProxyStreamWithTLS failed for %s: %v", tc.name, err)
			}
			var tail [2]byte
			if _, err := io.ReadFull(wrapped, tail[:]); err != nil {
				t.Fatalf("read tail failed: %v", err)
			}
			if string(tail[:]) != "OK" {
				t.Fatalf("unexpected tail %q", string(tail[:]))
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("tls server err for %s: %v", tc.name, err)
			}
		})
	}
}

func TestEngineNodeGroupsAndResidentialCRUD(t *testing.T) {
	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Legacy ChainProxy migration check on reload
	if err := eng.SetChainProxy(ChainProxyConfig{
		Enabled:  true,
		Protocol: "https",
		Host:     "legacy.example.com",
		Port:     7161,
		Remark:   "Legacy-Home",
	}); err != nil {
		t.Fatal(err)
	}
	eng.Close()

	eng, err = NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	resList, activeID := eng.ResidentialNodes()
	if len(resList) != 1 || activeID != "res-migrated-1" || resList[0].Protocol != "https" || resList[0].Name != "Legacy-Home" {
		t.Fatalf("expected migrated residential node, got list=%+v active=%q", resList, activeID)
	}

	// Import 2 regular nodes
	for _, host := range []string{"1.1.1.1", "2.2.2.2"} {
		uri := (&gft.Link{
			V: 4, Host: host, Port: 443, SNI: "example.com",
			PSK: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Verify: "ca", Remark: host,
		}).Encode()
		if _, err := eng.ImportLink(uri, false); err != nil {
			t.Fatal(err)
		}
	}

	// Group CRUD
	if err := eng.AddNodeGroup("美国"); err != nil {
		t.Fatal(err)
	}
	if err := eng.AddNodeGroup("家宽"); err == nil {
		t.Fatal("expected reserved group name error")
	}
	if err := eng.SetNodeGroup(1, "美国"); err != nil {
		t.Fatal(err)
	}

	// Pin residential node to front node index 1, activate, then delete node 0 -> front index should shift to 0
	rn, err := eng.ImportResidentialURI("https://by-us.example.com:7161#US-Spectrum", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, needSwitch, err := eng.ActivateResidentialNode(rn.ID); err != nil || !needSwitch {
		t.Fatalf("expected needSwitch=true, got needSwitch=%v err=%v", needSwitch, err)
	}
	if err := eng.DeleteNode(0); err != nil {
		t.Fatal(err)
	}
	resList, _ = eng.ResidentialNodes()
	var found *ResidentialNode
	for i := range resList {
		if resList[i].ID == rn.ID {
			found = &resList[i]
		}
	}
	if found == nil || found.FrontNodeIdx != 0 {
		t.Fatalf("expected FrontNodeIdx adjusted to 0 after deleting node 0, got %+v", found)
	}
	if err := eng.DeleteNodeGroup("美国"); err != nil {
		t.Fatal(err)
	}
	eng.Close()

	// Reload and verify persistence
	eng2, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()
	if len(eng2.NodeGroups()) != 0 {
		t.Fatalf("expected 0 groups after delete, got %v", eng2.NodeGroups())
	}
	resList2, active2 := eng2.ResidentialNodes()
	if active2 != rn.ID || len(resList2) != 2 {
		t.Fatalf("unexpected reloaded residential state: active=%q len=%d", active2, len(resList2))
	}
}

func TestClassifyAndParseScamalytics(t *testing.T) {
	if got := classifyResidentialIP(false, false, false); got != "纯净ISP" {
		t.Fatalf("expected 纯净ISP, got %q", got)
	}
	if got := classifyResidentialIP(false, false, true); got != "移动家宽" {
		t.Fatalf("expected 移动家宽, got %q", got)
	}
	if got := classifyResidentialIP(false, true, false); got != "代理池" {
		t.Fatalf("expected 代理池, got %q", got)
	}
	if got := classifyResidentialIP(true, false, false); got != "机房" {
		t.Fatalf("expected 机房, got %q", got)
	}

	sampleClean := `<div class="score">Fraud Score: 12</div><script>{"risk":"low"}</script>
		<table><tr><th>Hostname</th><td>syn-076-050-020-127.res.spectrum.com</td></tr>
		<tr><th>ASN</th><td>20001</td></tr><tr><th>ISP Name</th><td>Charter Communications</td></tr>
		<tr><th>Country Code</th><td>US</td><tr><th>City</th><td>Brea</td></tr>
		<tr><th>Datacenter</th><td><div class="risk low">No</div></td></tr>
		<tr><th>Firehol</th><td>No</td></tr><tr><th>IP2ProxyLite</th><td>No</td></tr>
		<tr><th>IPsum</th><td>No</td></tr><tr><th>Spamhaus</th><td>No</td></tr><tr><th>X4Bnet Spambot</th><td>No</td></tr>
		<tr><th>Public Proxy</th><td><div class="risk low">No</div></td></tr></table>`
	rep := parseScamalyticsHTML(sampleClean)
	if rep.Score != 12 || rep.Risk != "low" || rep.PublicProxy != "No" || rep.ISP != "Charter Communications" || rep.CountryCode != "US" || rep.City != "Brea" || rep.Datacenter || rep.Hostname == "" || rep.BlacklistsChecked != 5 || len(rep.BlacklistsHit) != 0 {
		t.Fatalf("clean parse mismatch: %+v", rep)
	}
	if got := classifyRDNS(rep.Hostname); got != "住宅 rDNS" {
		t.Fatalf("expected 住宅 rDNS, got %q", got)
	}
	if got := classifyRDNS("23-246-184-30.ewr.static.as835.net"); got != "静态/机房 rDNS" {
		t.Fatalf("expected 静态/机房 rDNS, got %q", got)
	}

	sampleBad := `<div>Fraud Score: 64</div>{"risk":"high"}
		<tr><th>Datacenter</th><td>Unknown</td></tr>
		<tr><th>Firehol</th><td>Yes</td></tr><tr><th>Spamhaus</th><td>No</td></tr>
		<tr><th>Public Proxy</th><td><div>Yes</div></td></tr>
		<tr><th>Datacenter</th><td><div>Yes</div></td></tr>`
	rep = parseScamalyticsHTML(sampleBad)
	if rep.Score != 64 || rep.Risk != "high" || rep.PublicProxy != "Yes" || !rep.Datacenter || rep.BlacklistsChecked != 2 || len(rep.BlacklistsHit) != 1 {
		t.Fatalf("bad parse mismatch: %+v", rep)
	}

	// Composite scoring: clean Spectrum IP
	bFalse, bTrue := false, true
	cleanRes := ResidentialCheckResult{
		SharedDevicesIP:     0,
		SharedDevicesSubnet: 49,
		Sources: []IPSourceResult{
			{Source: "Scamalytics", OK: true, RiskScore: 12, CountryCode: "US", IsHosting: &bFalse, IsProxy: &bFalse},
			{Source: "ip-api", OK: true, RiskScore: -1, CountryCode: "US", IsHosting: &bFalse, IsProxy: &bFalse},
			{Source: "ipquery", OK: true, RiskScore: 0, CountryCode: "US", IsHosting: &bFalse, IsProxy: &bFalse},
			{Source: "proxycheck", OK: true, RiskScore: 0, CountryCode: "US", IsProxy: &bFalse},
			{Source: "ipinfo", OK: true, RiskScore: -1, CountryCode: "US"},
		},
	}
	computeCompositeCheck(&cleanRes)
	if cleanRes.CompositeScore > 15 || cleanRes.Verdict != "纯净家宽 · 优秀" || !cleanRes.GeoConsistent || cleanRes.CleanSourceCount != 4 {
		t.Fatalf("unexpected clean composite check: %+v", cleanRes)
	}

	// Composite scoring: dirty GoCodeIT IP
	dirtyRes := ResidentialCheckResult{
		Hosting:         true,
		Proxy:           true,
		SharedDevicesIP: 17,
		Sources: []IPSourceResult{
			{Source: "Scamalytics", OK: true, RiskScore: 64, CountryCode: "US", IsHosting: &bTrue, IsProxy: &bTrue},
			{Source: "ip-api", OK: true, RiskScore: -1, CountryCode: "US", IsHosting: &bFalse, IsProxy: &bTrue},
			{Source: "ipquery", OK: true, RiskScore: 0, CountryCode: "CA", IsHosting: &bTrue, IsProxy: &bFalse},
		},
	}
	computeCompositeCheck(&dirtyRes)
	if dirtyRes.CompositeScore < 80 || dirtyRes.Verdict != "高风险 · 机房/代理" || dirtyRes.GeoConsistent {
		t.Fatalf("unexpected dirty composite check: %+v", dirtyRes)
	}
}

func registerTestStreamWithPeer(t *testing.T, eng *Engine, action, target string) (*trackedDataStream, net.Conn) {
	t.Helper()
	c1, c2 := net.Pipe()
	ts := eng.registerTrackedStream(&trackedDataStream{
		DataStream: &stubDataStream{Conn: c1, target: target},
		eng:        eng,
		source:     "main",
		target:     target,
		action:     action,
	}, 0)
	return ts, c2
}

func assertPeerClosed(t *testing.T, peer net.Conn, name string) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := peer.Read(buf); err == nil {
		t.Fatalf("expected %s peer read to fail after close", name)
	}
	_ = peer.Close()
}

func assertPeerOpen(t *testing.T, peer net.Conn, name string) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	buf := make([]byte, 1)
	_, err := peer.Read(buf)
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected %s to remain open (timeout), got err=%v", name, err)
	}
	_ = peer.SetReadDeadline(time.Time{})
}

func TestDisableAndSwitchChainProxyClosesActiveChainStreamsOnly(t *testing.T) {
	SetNoSysProxy(true)
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	for _, host := range []string{"1.1.1.1", "2.2.2.2"} {
		uri := (&gft.Link{
			V: 4, Host: host, Port: 443, SNI: "example.com",
			PSK: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Verify: "ca", Remark: host,
		}).Encode()
		if _, err := eng.ImportLink(uri, false); err != nil {
			t.Fatal(err)
		}
	}

	rn1, err := eng.ImportResidentialURI("http://user1:pass1@10.0.0.1:10000#Home-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	rn2, err := eng.ImportResidentialURI("http://user2:pass2@10.0.0.2:10000#Home-2", -1)
	if err != nil {
		t.Fatal(err)
	}

	proxyStream, proxyPeer := registerTestStreamWithPeer(t, eng, "PROXY", "api.github.com:443")
	defer proxyStream.Close()
	defer proxyPeer.Close()
	directStream, directPeer := registerTestStreamWithPeer(t, eng, "DIRECT", "www.baidu.com:443")
	defer directStream.Close()
	defer directPeer.Close()

	// 1. Deactivating residential node closes CHAIN streams, keeps PROXY/DIRECT open.
	if _, _, err := eng.ActivateResidentialNode(rn1.ID); err != nil {
		t.Fatal(err)
	}
	_, chainPeer1 := registerTestStreamWithPeer(t, eng, "CHAIN", "claude.ai:443")
	if _, _, err := eng.ActivateResidentialNode(""); err != nil {
		t.Fatal(err)
	}
	assertPeerClosed(t, chainPeer1, "chain-deactivate")
	assertPeerOpen(t, proxyPeer, "proxy")
	assertPeerOpen(t, directPeer, "direct")
	if got := eng.ActiveStreams(); len(got) != 2 {
		t.Fatalf("expected 2 non-chain active streams remaining, got %d", len(got))
	}

	// 2. Switching residential node closes old CHAIN streams.
	if _, _, err := eng.ActivateResidentialNode(rn1.ID); err != nil {
		t.Fatal(err)
	}
	_, chainPeer2 := registerTestStreamWithPeer(t, eng, "CHAIN", "claude.ai:443")
	if _, _, err := eng.ActivateResidentialNode(rn2.ID); err != nil {
		t.Fatal(err)
	}
	assertPeerClosed(t, chainPeer2, "chain-switch")
	assertPeerOpen(t, proxyPeer, "proxy")

	// 3. Disabling via SetChainProxy closes CHAIN streams.
	_, chainPeer3 := registerTestStreamWithPeer(t, eng, "CHAIN", "claude.ai:443")
	if err := eng.SetChainProxy(ChainProxyConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	assertPeerClosed(t, chainPeer3, "chain-setchainproxy-off")
	assertPeerOpen(t, proxyPeer, "proxy")

	// 4. DeactivateResidentialIfPinnedFront closes CHAIN streams.
	if _, _, err := eng.ActivateResidentialNode(rn1.ID); err != nil {
		t.Fatal(err)
	}
	_, chainPeer4 := registerTestStreamWithPeer(t, eng, "CHAIN", "claude.ai:443")
	if !eng.DeactivateResidentialIfPinnedFront() {
		t.Fatal("expected DeactivateResidentialIfPinnedFront to return true")
	}
	assertPeerClosed(t, chainPeer4, "chain-pinned-front")
	assertPeerOpen(t, proxyPeer, "proxy")

	// 5. Deleting active residential node closes CHAIN streams.
	if _, _, err := eng.ActivateResidentialNode(rn2.ID); err != nil {
		t.Fatal(err)
	}
	_, chainPeer5 := registerTestStreamWithPeer(t, eng, "CHAIN", "claude.ai:443")
	if err := eng.DeleteResidentialNode(rn2.ID); err != nil {
		t.Fatal(err)
	}
	assertPeerClosed(t, chainPeer5, "chain-delete")
	assertPeerOpen(t, proxyPeer, "proxy")
	assertPeerOpen(t, directPeer, "direct")
}

func TestRegisterTrackedChainStreamRejectsStaleEpoch(t *testing.T) {
	SetNoSysProxy(true)
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	if err := eng.SetChainProxy(ChainProxyConfig{
		Enabled:  true,
		Protocol: "http",
		Host:     "10.0.0.1",
		Port:     10000,
	}); err != nil {
		t.Fatal(err)
	}

	cfg, epoch := eng.activeChainProxyWithEpoch()
	if !cfg.Enabled {
		t.Fatal("expected active chain proxy")
	}

	// Simulate disabling chain proxy while a handshake is in flight.
	if err := eng.SetChainProxy(ChainProxyConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c2.Close()

	tracked, rerr := eng.registerTrackedChainStream(&trackedDataStream{
		DataStream: &stubDataStream{Conn: c1, target: "claude.ai:443"},
		eng:        eng,
		source:     "main",
		target:     "claude.ai:443",
		action:     "CHAIN",
	}, 0, epoch)
	if !errors.Is(rerr, errChainProxyChanged) {
		t.Fatalf("expected errChainProxyChanged, got %v", rerr)
	}
	if tracked != nil {
		t.Fatalf("expected nil tracked stream on stale epoch, got %+v", tracked)
	}
	assertPeerClosed(t, c2, "stale-epoch-stream")
	if got := eng.ActiveStreams(); len(got) != 0 {
		t.Fatalf("expected 0 active streams after stale epoch rejection, got %d", len(got))
	}
}
