//go:build windows

package netbind

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestEncodeIPUnicastIFBigEndian(t *testing.T) {
	val := encodeIPUnicastIF(0x01020304)
	u := uint32(val)
	raw := (*[4]byte)(unsafe.Pointer(&u))
	got := binary.BigEndian.Uint32(raw[:])
	if got != 0x01020304 {
		t.Fatalf("expected big-endian memory bytes for 0x01020304, got 0x%08x", got)
	}
}

func TestIsWindowsVirtualInterface(t *testing.T) {
	virtualCases := [][2]string{
		{"KestrelMax", "Wintun Userspace Tunnel"},
		{"vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"},
		{"VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter"},
		{"Tailscale", "Tailscale Tunnel"},
		{"wg0", "WireGuard Tunnel"},
	}
	for _, tc := range virtualCases {
		if !isWindowsVirtualInterface(tc[0], tc[1], 6) {
			t.Fatalf("expected virtual adapter (%q, %q) to be excluded", tc[0], tc[1])
		}
	}

	if !isWindowsVirtualInterface("Loopback Pseudo-Interface 1", "Software Loopback", ifTypeSoftwareLoopback) {
		t.Fatal("expected loopback ifType to be excluded")
	}

	physicalCases := [][2]string{
		{"以太网", "Realtek PCIe GbE Family Controller"},
		{"WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz"},
	}
	for _, tc := range physicalCases {
		if isWindowsVirtualInterface(tc[0], tc[1], 6) {
			t.Fatalf("expected physical adapter (%q, %q) to be allowed", tc[0], tc[1])
		}
	}
}

func TestWindowsControlBlocksFakeIP(t *testing.T) {
	SetWindowsBindActive(true)
	t.Cleanup(func() { SetWindowsBindActive(false) })

	err := Control("tcp4", "198.18.1.10:443", nil)
	if !errors.Is(err, windows.WSAEADDRNOTAVAIL) {
		t.Fatalf("expected WSAEADDRNOTAVAIL for Fake-IP, got %v", err)
	}

	if err := Control("tcp4", "127.0.0.1:10808", nil); err != nil {
		t.Fatalf("expected loopback to bypass Control, got %v", err)
	}
}

func TestGetWindowsDefaultInterfaceProbe(t *testing.T) {
	iface, ok := RefreshWindowsDefaultInterface()
	if !ok {
		t.Skip("no active physical adapter detected in this test environment")
	}
	if iface.IfIndex == 0 || iface.Name == "" {
		t.Fatalf("invalid detected interface: %+v", iface)
	}
	if !iface.HasV4 && !iface.HasV6 {
		t.Fatalf("expected routable IPv4 or IPv6 on %+v", iface)
	}
	if ip := net.ParseIP("198.18.0.2"); !IsFakeIP(ip) {
		t.Fatal("sanity check failed")
	}
}
