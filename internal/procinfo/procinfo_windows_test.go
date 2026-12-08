//go:build windows

package procinfo

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLookupTCPAndUDPSelf(t *testing.T) {
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	wantExe := filepath.Base(exePath)

	// TCP loopback test
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, aerr := ln.Accept()
		if aerr == nil {
			_ = c.Close()
		}
	}()

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial failed: %v", err)
	}
	defer conn.Close()

	la := conn.LocalAddr().(*net.TCPAddr)
	gotTCP := LookupTCP(la.IP, uint16(la.Port))
	if !strings.EqualFold(gotTCP, wantExe) {
		t.Fatalf("LookupTCP(%s, %d) = %q, want %q", la.IP, la.Port, gotTCP, wantExe)
	}
	<-done

	// UDP test
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket failed: %v", err)
	}
	defer pc.Close()

	ua := pc.LocalAddr().(*net.UDPAddr)
	gotUDP := LookupUDP(ua.IP, uint16(ua.Port))
	if !strings.EqualFold(gotUDP, wantExe) {
		t.Fatalf("LookupUDP(%s, %d) = %q, want %q", ua.IP, ua.Port, gotUDP, wantExe)
	}
}
