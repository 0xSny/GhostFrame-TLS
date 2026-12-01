package client

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"ghostframe/internal/gft"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort listen failed: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestPortBindingsValidationPersistenceAndNodeDelete(t *testing.T) {
	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer eng.Close()

	pMainSocks := freeTCPPort(t)
	pMainHTTP := freeTCPPort(t)
	eng.OverrideListenAddrs(fmt.Sprintf("127.0.0.1:%d", pMainSocks), fmt.Sprintf("127.0.0.1:%d", pMainHTTP))

	l0 := (&gft.Link{V: 4, Host: "198.51.100.10", Port: 443, SNI: "cdn0.example.com", PSK: "11111111111111111111111111111111", Remark: "Node0"}).Encode()
	l1 := (&gft.Link{V: 4, Host: "198.51.100.11", Port: 443, SNI: "cdn1.example.com", PSK: "22222222222222222222222222222222", Remark: "Node1"}).Encode()
	l2 := (&gft.Link{V: 4, Host: "198.51.100.12", Port: 443, SNI: "cdn2.example.com", PSK: "33333333333333333333333333333333", Remark: "Node2"}).Encode()
	if _, err := eng.ImportLink(l0, true); err != nil {
		t.Fatalf("ImportLink 0: %v", err)
	}
	if _, err := eng.ImportLink(l1, false); err != nil {
		t.Fatalf("ImportLink 1: %v", err)
	}
	if _, err := eng.ImportLink(l2, false); err != nil {
		t.Fatalf("ImportLink 2: %v", err)
	}

	pExtra1 := freeTCPPort(t)
	pExtra2 := freeTCPPort(t)

	// Reject collision with main HTTP port
	if err := eng.SetPortBindings([]PortBindingConfig{{Port: pMainHTTP, NodeIndex: 1, Enabled: true}}); err == nil {
		t.Fatal("expected error when port collides with main HTTP port")
	}
	// Reject out-of-range node index
	if err := eng.SetPortBindings([]PortBindingConfig{{Port: pExtra1, NodeIndex: 9, Enabled: true}}); err == nil {
		t.Fatal("expected error for invalid node index")
	}

	// Valid bindings succeed and persist
	if err := eng.SetPortBindings([]PortBindingConfig{
		{Port: pExtra1, NodeIndex: 1, Enabled: true, Remark: "Browser1"},
		{Port: pExtra2, NodeIndex: 2, Enabled: true, Remark: "Browser2"},
	}); err != nil {
		t.Fatalf("SetPortBindings failed: %v", err)
	}

	// Verify occupied port fails atomically without dropping existing bindings
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	busyPort := blocker.Addr().(*net.TCPAddr).Port
	defer blocker.Close()

	if err := eng.SetPortBindings([]PortBindingConfig{
		{Port: pExtra1, NodeIndex: 1, Enabled: true},
		{Port: busyPort, NodeIndex: 2, Enabled: true},
	}); err == nil {
		t.Fatal("expected SetPortBindings to fail when a new port is occupied")
	}
	stAfterFail := eng.PortBindingsStatus()
	if len(stAfterFail) != 2 || stAfterFail[0].Port != pExtra1 || stAfterFail[1].Port != pExtra2 {
		t.Fatalf("existing bindings were corrupted after failed atomic swap: %+v", stAfterFail)
	}

	// SetProxyPorts must reject collision with enabled extra binding
	if err := eng.SetProxyPorts(pMainSocks, pExtra1); err == nil {
		t.Fatal("expected SetProxyPorts to reject collision with enabled port binding")
	}

	// Deleting Node 0 must shift NodeIndex 1->0 and 2->1
	if err := eng.DeleteNode(0); err != nil {
		t.Fatalf("DeleteNode(0) failed: %v", err)
	}
	shifted := eng.PortBindingsStatus()
	if len(shifted) != 2 || shifted[0].NodeIndex != 0 || shifted[0].NodeName != "Node1" || shifted[1].NodeIndex != 1 || shifted[1].NodeName != "Node2" {
		t.Fatalf("unexpected bindings after DeleteNode(0): %+v", shifted)
	}

	eng.Close()

	// Reload config and confirm persistence
	eng2, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("reload NewEngine failed: %v", err)
	}
	defer eng2.Close()
	reloaded := eng2.PortBindingsStatus()
	if len(reloaded) != 2 || reloaded[0].Port != pExtra1 || reloaded[0].NodeIndex != 0 || reloaded[1].Port != pExtra2 || reloaded[1].NodeIndex != 1 {
		t.Fatalf("reloaded PortBindings mismatch: %+v", reloaded)
	}
}

func TestMixedProxyServerGlobalRoutingAndProtocolDispatch(t *testing.T) {
	SetNoSysProxy(true)
	eng, err := NewEngine("")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer eng.Close()

	l0 := (&gft.Link{V: 4, Host: "203.0.113.50", Port: 443, SNI: "cdn0.example.com", PSK: "11111111111111111111111111111111", Remark: "Node0"}).Encode()
	if _, err := eng.ImportLink(l0, true); err != nil {
		t.Fatalf("ImportLink failed: %v", err)
	}

	slot := newPortBindingSlot(eng, PortBindingConfig{
		Port:      0,
		NodeIndex: 0,
		Enabled:   true,
	}, "127.0.0.1")
	if err := slot.srv.Start(); err != nil {
		t.Fatalf("mixedProxyServer Start failed: %v", err)
	}
	defer slot.close()
	addr := slot.srv.Addr().String()

	// 1. Routing policy on slot MUST be Global (CN site -> ActionProxy, loopback -> ActionDirect, node host -> ActionReject).
	if act, _, _ := slot.DecideSmartRoute("www.baidu.com:443", "www.baidu.com:443"); act != ActionProxy {
		t.Fatalf("expected ActionProxy (Global) for www.baidu.com on extra port, got %v", act)
	}
	if act, _, _ := slot.DecideSmartRoute("127.0.0.1:8080", "127.0.0.1:8080"); act != ActionDirect {
		t.Fatalf("expected ActionDirect for loopback on extra port, got %v", act)
	}
	if act, _, _ := slot.DecideSmartRoute("203.0.113.50:443", "203.0.113.50:443"); act != ActionReject {
		t.Fatalf("expected ActionReject for node host anti-loop on extra port, got %v", act)
	}

	// 2. While slot is disconnected, HTTP request to baidu.com MUST return 503 (never leak direct!).
	cHTTP, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial HTTP on mixed port failed: %v", err)
	}
	_, _ = io.WriteString(cHTTP, "CONNECT www.baidu.com:443 HTTP/1.1\r\nHost: www.baidu.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(cHTTP), &http.Request{Method: http.MethodConnect})
	_ = cHTTP.Close()
	if err != nil {
		t.Fatalf("read HTTP response failed: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while disconnected on Global extra port, got %d", resp.StatusCode)
	}

	// 3. While slot is disconnected, SOCKS5 handshake on the SAME mixed port succeeds method negotiation and rejects CONNECT with 0x05 (host unreachable / not connected).
	cS5, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial SOCKS5 on mixed port failed: %v", err)
	}
	defer cS5.Close()
	_, _ = cS5.Write([]byte{0x05, 0x01, 0x00})
	var mrep [2]byte
	if _, err := io.ReadFull(cS5, mrep[:]); err != nil {
		t.Fatalf("read SOCKS5 method reply failed: %v", err)
	}
	if mrep != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected SOCKS5 method reply: %v", mrep)
	}
	host := "www.baidu.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	req = append(req, 0x01, 0xBB)
	_, _ = cS5.Write(req)
	var crep [10]byte
	if _, err := io.ReadFull(cS5, crep[:]); err != nil {
		t.Fatalf("read SOCKS5 connect reply failed: %v", err)
	}
	if crep[0] != 0x05 || crep[1] != 0x05 {
		t.Fatalf("expected SOCKS5 error reply (0x05,0x05) while disconnected, got %v", crep[:4])
	}

	// 4. Loopback HTTP request works even while disconnected via ActionDirect.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen failed: %v", err)
	}
	defer echoLn.Close()
	go func() {
		conn, aerr := echoLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HELLO-LOOPBACK")
	}()

	cLoop, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial loopback via mixed port failed: %v", err)
	}
	defer cLoop.Close()
	echoAddr := echoLn.Addr().String()
	_, _ = fmt.Fprintf(cLoop, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	br := bufio.NewReader(cLoop)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected HTTP 200 for loopback CONNECT, got %q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n') // blank line
	got, _ := io.ReadAll(br)
	if string(got) != "HELLO-LOOPBACK" {
		t.Fatalf("loopback relay mismatch: got %q", string(got))
	}
}
