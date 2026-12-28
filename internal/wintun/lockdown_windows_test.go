//go:build windows

package wintun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func TestWFPLockdownStructSizesAMD64(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("amd64 layout assertions only")
	}
	if got := unsafe.Sizeof(fwpmDisplayData0{}); got != 16 {
		t.Fatalf("fwpmDisplayData0 size=%d want 16", got)
	}
	if got := unsafe.Sizeof(fwpByteBlob{}); got != 16 {
		t.Fatalf("fwpByteBlob size=%d want 16", got)
	}
	if got := unsafe.Sizeof(fwpValue0{}); got != 16 {
		t.Fatalf("fwpValue0 size=%d want 16", got)
	}
	if got := unsafe.Sizeof(fwpmAction0{}); got != 20 {
		t.Fatalf("fwpmAction0 size=%d want 20", got)
	}
	if got := unsafe.Sizeof(fwpmFilterCondition0{}); got != 40 {
		t.Fatalf("fwpmFilterCondition0 size=%d want 40", got)
	}
	if got := unsafe.Sizeof(fwpmSubLayer0{}); got != 72 {
		t.Fatalf("fwpmSubLayer0 size=%d want 72", got)
	}
	if got := unsafe.Sizeof(fwpmSession0{}); got != 72 {
		t.Fatalf("fwpmSession0 size=%d want 72", got)
	}
	if got := unsafe.Sizeof(fwpmFilter0{}); got != 200 {
		t.Fatalf("fwpmFilter0 size=%d want 200", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.RawContext); got != 152 {
		t.Fatalf("fwpmFilter0.RawContext offset=%d want 152", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.FilterId); got != 176 {
		t.Fatalf("fwpmFilter0.FilterId offset=%d want 176", got)
	}
}

func TestNormalizeLockdownPaths(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "test-app.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o644); err != nil {
		t.Fatalf("write temp exe: %v", err)
	}

	got := normalizeLockdownPaths([]string{
		"",
		dir, // directory must be skipped
		filepath.Join(dir, "missing.exe"),
		`"` + exe + `"`,
		strings.ToUpper(exe), // duplicate case-insensitive
	})
	if len(got) != 1 {
		t.Fatalf("expected 1 normalized path, got %d (%v)", len(got), got)
	}
	if !strings.EqualFold(got[0], exe) {
		t.Fatalf("expected %q, got %q", exe, got[0])
	}
}

func TestIPv6BlackholeStructSizeAndModes(t *testing.T) {
	if got := unsafe.Sizeof(fwpV6AddrAndMask{}); got != 17 {
		t.Fatalf("fwpV6AddrAndMask size=%d want 17", got)
	}
	m := NewLockdownManager()
	if m.Mode() != LockdownModeNone {
		t.Fatalf("expected initial mode %q, got %q", LockdownModeNone, m.Mode())
	}
}
