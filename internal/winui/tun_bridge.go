//go:build windows

package winui

// TunController abstracts the privileged Windows TUN service bridge for Kestrel Max.
// When nil (Kestrel Pro), all TUN UI/API endpoints remain inactive.
type TunController interface {
	Status() map[string]any
	InstallService() error
	UninstallService() error
	SetEnabled(enabled bool) error
	UpdateOptions(mtu int, strictRoute bool, stackMode string, bypassDomains, excludeCIDRs []string) error
	SyncEngineState()
	SyncEngineStateStrict() error
	Close()
}
