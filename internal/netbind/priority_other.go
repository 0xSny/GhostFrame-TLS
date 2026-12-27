//go:build !windows

package netbind

// BoostProcessPriority is a no-op outside Windows.
func BoostProcessPriority() bool {
	return false
}
