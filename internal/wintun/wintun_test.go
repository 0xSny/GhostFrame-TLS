//go:build windows

package wintun

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"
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
