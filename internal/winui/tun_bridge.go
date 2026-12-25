//go:build windows

package winui

// TunController abstracts the privileged Windows TUN service bridge for Kestrel Max.
// When nil, all TUN UI/API endpoints remain inactive.
type TunController interface {
	Status() map[string]any
	InstallService() error
	UninstallService() error
	SetEnabled(enabled bool) error
	UpdateOptions(mtu int, strictRoute bool, stackMode string, bypassDomains, excludeCIDRs []string) error
	EnableLockdown(appPaths []string, callerPID uint32) (map[string]any, error)
	DisableLockdown() (map[string]any, error)
	SyncEngineState()
	SyncEngineStateStrict() error
	Close()
}
