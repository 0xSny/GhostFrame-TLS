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

func TestWindowsDefaultInterfaceChanged(t *testing.T) {
	base := WindowsDefaultInterface{
		IfIndex:    12,
		IfIndexV6:  12,
		LUID:       1001,
		Name:       "Ethernet",
		GatewayV4:  net.ParseIP("192.168.5.1"),
		GatewayV6:  net.ParseIP("fe80::1"),
		DNSServers: []string{"223.5.5.5", "119.29.29.29"},
		HasV4:      true,
		HasV6:      true,
	}

	if windowsDefaultInterfaceChanged(false, WindowsDefaultInterface{}, false, WindowsDefaultInterface{}) {
		t.Fatal("expected two invalid interfaces to report unchanged")
	}
	if !windowsDefaultInterfaceChanged(false, WindowsDefaultInterface{}, true, base) {
		t.Fatal("expected invalid->valid to report changed")
	}
	if !windowsDefaultInterfaceChanged(true, base, false, WindowsDefaultInterface{}) {
		t.Fatal("expected valid->invalid to report changed")
	}

	same := base
	same.GatewayV4 = net.ParseIP("192.168.5.1")
	same.GatewayV6 = net.ParseIP("fe80::1")
	same.DNSServers = []string{"223.5.5.5", "119.29.29.29"}
	if windowsDefaultInterfaceChanged(true, base, true, same) {
		t.Fatal("expected identical interface to report unchanged")
	}

	cases := []struct {
		name   string
		mutate func(w *WindowsDefaultInterface)
	}{
		{"LUID", func(w *WindowsDefaultInterface) { w.LUID = 2002 }},
		{"IfIndex", func(w *WindowsDefaultInterface) { w.IfIndex = 13 }},
		{"IfIndexV6", func(w *WindowsDefaultInterface) { w.IfIndexV6 = 14 }},
		{"HasV4", func(w *WindowsDefaultInterface) { w.HasV4 = false }},
		{"HasV6", func(w *WindowsDefaultInterface) { w.HasV6 = false }},
		{"GatewayV4", func(w *WindowsDefaultInterface) { w.GatewayV4 = net.ParseIP("192.168.5.254") }},
		{"GatewayV6", func(w *WindowsDefaultInterface) { w.GatewayV6 = net.ParseIP("fe80::2") }},
		{"DNSLen", func(w *WindowsDefaultInterface) { w.DNSServers = []string{"223.5.5.5"} }},
		{"DNSItem", func(w *WindowsDefaultInterface) { w.DNSServers = []string{"223.5.5.5", "8.8.8.8"} }},
	}
	for _, tc := range cases {
		next := base
		next.DNSServers = append([]string(nil), base.DNSServers...)
		tc.mutate(&next)
		if !windowsDefaultInterfaceChanged(true, base, true, next) {
			t.Fatalf("expected change in %s to report changed", tc.name)
		}
	}
}
