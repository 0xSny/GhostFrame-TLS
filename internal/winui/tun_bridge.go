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
	EnableLockdown(appPaths []string, callerPID uint32, mode string, persistOnCallerExit bool) (map[string]any, error)
	DisableLockdown() (map[string]any, error)
	SyncEngineState()
	SyncEngineStateStrict() error
	SetOnEvent(fn func(eventType string, payload map[string]any))
	Close()
}
