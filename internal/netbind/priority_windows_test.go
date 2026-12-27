//go:build windows

package netbind

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestBoostProcessPriority(t *testing.T) {
	h := windows.CurrentProcess()
	orig, err := windows.GetPriorityClass(h)
	if err != nil {
		t.Fatalf("GetPriorityClass: %v", err)
	}
	t.Cleanup(func() {
		_ = windows.SetPriorityClass(h, orig)
	})

	if err := windows.SetPriorityClass(h, windows.NORMAL_PRIORITY_CLASS); err != nil {
		t.Fatalf("set NORMAL_PRIORITY_CLASS: %v", err)
	}
	if !BoostProcessPriority() {
		t.Fatal("expected BoostProcessPriority to return true from NORMAL_PRIORITY_CLASS")
	}
	got, err := windows.GetPriorityClass(h)
	if err != nil {
		t.Fatalf("GetPriorityClass after boost: %v", err)
	}
	if got != windows.ABOVE_NORMAL_PRIORITY_CLASS {
		t.Fatalf("expected ABOVE_NORMAL_PRIORITY_CLASS, got 0x%x", got)
	}
	// Second call must preserve already-boosted priority without changing it.
	if BoostProcessPriority() {
		t.Fatal("expected second BoostProcessPriority call to be a no-op")
	}
}
