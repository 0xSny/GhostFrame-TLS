package client

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"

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
	go s5.handleUDPAssociate(c2)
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
