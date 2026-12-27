//go:build windows

package netbind

import "golang.org/x/sys/windows"

// BoostProcessPriority raises the current process from NORMAL_PRIORITY_CLASS to
// ABOVE_NORMAL_PRIORITY_CLASS so packet forwarding does not starve under CPU load.
// Any custom priority class already set by the user or supervisor is preserved.
func BoostProcessPriority() bool {
	h := windows.CurrentProcess()
	class, err := windows.GetPriorityClass(h)
	if err != nil || class != windows.NORMAL_PRIORITY_CLASS {
		return false
	}
	return windows.SetPriorityClass(h, windows.ABOVE_NORMAL_PRIORITY_CLASS) == nil
}
