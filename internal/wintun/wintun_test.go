//go:build windows

package wintun

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(mibUnicastIPAddressRow{}); got != 80 {
		t.Fatalf("mibUnicastIPAddressRow size=%d want 80", got)
	}
	if got := unsafe.Sizeof(mibIPForwardRow2{}); got != 104 {
		t.Fatalf("mibIPForwardRow2 size=%d want 104", got)
	}
}

func TestNormalizeBypassCIDR(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4":          "1.2.3.4/32",
		"192.168.1.0/24":   "192.168.1.0/24",
		"[2001:db8::1]":    "2001:db8::1/128",
		"2001:db8::/32":    "2001:db8::/32",
		"invalid-host.com": "",
		"":                 "",
	}
	for in, want := range cases {
		if got := normalizeBypassCIDR(in); got != want {
			t.Fatalf("normalizeBypassCIDR(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEmbeddedWintunPayloadHashIfPresent(t *testing.T) {
	rawZlib, err := os.ReadFile("wintun_amd64.zlib")
	if err != nil {
		t.Skip("wintun_amd64.zlib not present; run scripts/fetch_wintun.go to verify")
	}
	zr, err := zlib.NewReader(bytes.NewReader(rawZlib))
	if err != nil {
		t.Fatalf("zlib open: %v", err)
	}
	defer zr.Close()
	dll, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("zlib read: %v", err)
	}
	sum := sha256.Sum256(dll)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, ExpectedWintunAMD64SHA256) {
		t.Fatalf("wintun sha256 mismatch: got %s want %s", got, ExpectedWintunAMD64SHA256)
	}
}

func TestRemoveDynamicBypassRoutesByDomain(t *testing.T) {
	origAdd := addRouteFn
	origDel := deleteRouteFn
	origSave := saveTunStateFn
	defer func() {
		addRouteFn = origAdd
		deleteRouteFn = origDel
		saveTunStateFn = origSave
	}()

	var deletedCIDRs []string
	addRouteFn = func(uint64, *net.IPNet, net.IP, uint32) error { return nil }
	deleteRouteFn = func(_ uint64, dst *net.IPNet, _ net.IP) error {
		deletedCIDRs = append(deletedCIDRs, dst.String())
		return nil
	}
	saveTunStateFn = func(*persistedTunState) {}

	st := &persistedTunState{
		PhysLUID: 12345,
		PhysGW4:  "192.168.1.1",
	}

	// Static routes (LAN + proxy server + exclude CIDR), including 1.1.1.1 which a STUN domain might also resolve to.
	AddBypassRoutes(st, []string{"192.168.0.0/16", "1.1.1.1", "8.8.8.8/32"})
	// Pure STUN dynamic IP -> must be removed.
	AddDynamicBypassRoutesForDomain(st, "stun.cloudflare.com", []string{"162.159.136.1"})
	// STUN resolving to static proxy IP -> must NOT be removed.
	AddDynamicBypassRoutesForDomain(st, "stun.l.google.com", []string{"1.1.1.1"})
	// Shared IP between STUN and non-STUN domain -> must NOT be removed.
	AddDynamicBypassRoutesForDomain(st, "www.msftconnecttest.com", []string{"13.107.4.52"})
	AddDynamicBypassRoutesForDomain(st, "stun.shared.example", []string{"13.107.4.52"})

	removed := RemoveDynamicBypassRoutesByDomain(st, func(dom string) bool {
		return strings.HasPrefix(dom, "stun.")
	})
	if removed != 1 {
		t.Fatalf("expected 1 removed route, got %d (deleted=%v)", removed, deletedCIDRs)
	}
	if len(deletedCIDRs) != 1 || deletedCIDRs[0] != "162.159.136.1/32" {
		t.Fatalf("expected deleted [162.159.136.1/32], got %v", deletedCIDRs)
	}

	joined := strings.Join(st.BypassRoutes, ",")
	for _, keep := range []string{"192.168.0.0/16", "1.1.1.1/32", "8.8.8.8/32", "13.107.4.52/32"} {
		if !strings.Contains(joined, keep) {
			t.Fatalf("expected %s to be preserved in BypassRoutes=%v", keep, st.BypassRoutes)
		}
	}
	if strings.Contains(joined, "162.159.136.1/32") {
		t.Fatalf("expected 162.159.136.1/32 removed from BypassRoutes=%v", st.BypassRoutes)
	}
}

func TestNRPTPolicyLifecycleAndFallback(t *testing.T) {
	origPS := runNRPTPowerShellFn
	origRefresh := refreshDNSPolicyFn
	origFlush := flushDNSCacheFn
	origRemove := removeNRPTPolicyFn
	defer func() {
		runNRPTPowerShellFn = origPS
		refreshDNSPolicyFn = origRefresh
		flushDNSCacheFn = origFlush
		removeNRPTPolicyFn = origRemove
	}()

	var scripts []string
	var psErr error
	refreshCount := 0
	flushCount := 0
	removeCount := 0

	runNRPTPowerShellFn = func(_ time.Duration, script string) ([]byte, error) {
		scripts = append(scripts, script)
		return nil, psErr
	}
	refreshDNSPolicyFn = func() { refreshCount++ }
	flushDNSCacheFn = func() { flushCount++ }

	if err := applyNRPTPolicy("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid NRPT DNS server IP")
	}
	if len(scripts) != 0 {
		t.Fatalf("expected PowerShell not invoked for invalid IP, got %d calls", len(scripts))
	}

	if err := applyNRPTPolicy("198.18.0.1"); err != nil {
		t.Fatalf("applyNRPTPolicy(198.18.0.1) failed: %v", err)
	}
	if len(scripts) != 1 || !strings.Contains(scripts[0], "Add-DnsClientNrptRule") ||
		!strings.Contains(scripts[0], "KestrelMaxTun") || !strings.Contains(scripts[0], "198.18.0.1") {
		t.Fatalf("unexpected applyNRPTPolicy script: %v", scripts)
	}

	removeNRPTPolicy()
	if len(scripts) != 2 || !strings.Contains(scripts[1], "Remove-DnsClientNrptRule") ||
		!strings.Contains(scripts[1], "Get-DnsClientNrptPolicy") {
		t.Fatalf("unexpected removeNRPTPolicy script: %v", scripts)
	}

	psErr = errors.New("powershell unavailable")
	removeNRPTPolicy()
	if refreshCount != 1 {
		t.Fatalf("expected refreshDNSPolicyFn fallback when PowerShell fails, got %d", refreshCount)
	}

	removeNRPTPolicyFn = func() { removeCount++ }
	TeardownAdapterConfig(nil)
	if removeCount != 1 || flushCount != 1 {
		t.Fatalf("expected TeardownAdapterConfig to remove NRPT and flush DNS, got remove=%d flush=%d", removeCount, flushCount)
	}
	CleanupStaleNetworkState()
	if removeCount != 2 || flushCount != 2 {
		t.Fatalf("expected CleanupStaleNetworkState to remove NRPT and flush DNS, got remove=%d flush=%d", removeCount, flushCount)
	}
}
