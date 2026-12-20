//go:build windows

package wintun

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	nrptRegPath         = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\KestrelMaxTun`
	nrptRuleComment     = "KestrelMaxTun"
	nrptSyncComment     = "KestrelMaxTunSync"
	nrptCommandTimeout  = 5 * time.Second
	rpForce             = 0x1
	tunIPv4Addr         = "198.18.0.2"
	tunIPv4DNS          = "198.18.0.1"
	tunIPv4Mask         = 15
	tunIPv6Addr         = "fd18:c612::2"
	tunIPv6DNS          = "fd18:c612::1"
	tunIPv6Mask         = 64
	fwRuleNameSystemTCP = "KestrelMaxService-TUN-TCP"

	mibIpRouteMetricDefault = 5
	ipProtocolStatic        = 3 // MIB_IPPROTO_NETMGMT
)

var defaultLANBypassCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
	"fc00::/7",
}

var (
	iphlpapi                         = windows.NewLazySystemDLL("iphlpapi.dll")
	dnsapi                           = windows.NewLazySystemDLL("dnsapi.dll")
	userenv                          = windows.NewLazySystemDLL("userenv.dll")
	pInitializeUnicastIpAddressEntry = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	pCreateUnicastIpAddressEntry     = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	pInitializeIpInterfaceEntry      = iphlpapi.NewProc("InitializeIpInterfaceEntry")
	pGetIpInterfaceEntry             = iphlpapi.NewProc("GetIpInterfaceEntry")
	pSetIpInterfaceEntry             = iphlpapi.NewProc("SetIpInterfaceEntry")
	pInitializeIpForwardEntry        = iphlpapi.NewProc("InitializeIpForwardEntry")
	pCreateIpForwardEntry2           = iphlpapi.NewProc("CreateIpForwardEntry2")
	pDeleteIpForwardEntry2           = iphlpapi.NewProc("DeleteIpForwardEntry2")
	pConvertInterfaceLuidToGuid      = iphlpapi.NewProc("ConvertInterfaceLuidToGuid")
	pDnsFlushResolverCache           = dnsapi.NewProc("DnsFlushResolverCache")
	pRefreshPolicyEx                 = userenv.NewProc("RefreshPolicyEx")
)

type sockaddrInet [28]byte

func setSockaddrIP(sa *sockaddrInet, ip net.IP) {
	*sa = sockaddrInet{}
	if ip == nil {
		return
	}
	if v4 := ip.To4(); v4 != nil {
		*(*uint16)(unsafe.Pointer(&sa[0])) = windows.AF_INET
		copy(sa[4:8], v4)
		return
	}
	if v6 := ip.To16(); v6 != nil {
		*(*uint16)(unsafe.Pointer(&sa[0])) = windows.AF_INET6
		copy(sa[8:24], v6)
	}
}

// mibUnicastIPAddressRow matches Windows MIB_UNICASTIPADDRESS_ROW (80 bytes on amd64).
type mibUnicastIPAddressRow struct {
	Address            sockaddrInet
	Pad0               uint32
	InterfaceLuid      uint64
	InterfaceIndex     uint32
	PrefixOrigin       int32
	SuffixOrigin       int32
	ValidLifetime      uint32
	PreferredLifetime  uint32
	OnLinkPrefixLength uint8
	SkipAsSource       uint8
	Pad1               uint16
	DadState           int32
	ScopeId            uint32
	CreationTimeStamp  int64
}

// mibIPForwardRow2 matches Windows MIB_IPFORWARD_ROW2 (104 bytes on amd64).
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    sockaddrInet
	DestinationPrefixLen uint8
	Pad0                 [3]byte
	NextHop              sockaddrInet
	SitePrefixLength     uint8
	Pad1                 [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             int32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               int32
}

// mibIPInterfaceRow wraps MIB_IPINTERFACE_ROW (256-byte buffer covering all fields safely).
type mibIPInterfaceRow [256]byte

func (r *mibIPInterfaceRow) setFamily(fam uint16) {
	*(*uint16)(unsafe.Pointer(&r[0])) = fam
}
func (r *mibIPInterfaceRow) setLUID(luid uint64) {
	*(*uint64)(unsafe.Pointer(&r[8])) = luid
}
func (r *mibIPInterfaceRow) setUseAutomaticMetric(v uint8) {
	r[44] = v
}
func (r *mibIPInterfaceRow) setMetric(v uint32) {
	*(*uint32)(unsafe.Pointer(&r[148])) = v
}
func (r *mibIPInterfaceRow) setNlMtu(v uint32) {
	*(*uint32)(unsafe.Pointer(&r[152])) = v
}

// NetConfigOptions specifies how Wintun IP, routes, and DNS are configured.
type NetConfigOptions struct {
	MTU           int
	EnableIPv6    bool
	StrictRoute   bool
	PhysLUID      uint64
	PhysGatewayV4 net.IP
	PhysGatewayV6 net.IP
	BypassCIDRs   []string
}

const maxDynamicHostRoutes = 256

type persistedTunState struct {
	mu             sync.Mutex                     `json:"-"`
	closed         bool                           `json:"-"`
	dynamicRoutes  int                            `json:"-"`
	staticRoutes   map[string]struct{}            `json:"-"`
	dynamicDomains map[string]map[string]struct{} `json:"-"`
	NRPTActive     bool                           `json:"nrpt_active"`
	BypassRoutes   []string                       `json:"bypass_routes,omitempty"`
	PhysLUID       uint64                         `json:"phys_luid,omitempty"`
	PhysGW4        string                         `json:"phys_gw4,omitempty"`
	PhysGW6        string                         `json:"phys_gw6,omitempty"`
}

var (
	addRouteFn          = addRoute
	deleteRouteFn       = deleteRoute
	saveTunStateFn      = saveTunState
	applyNRPTPolicyFn   = applyNRPTPolicy
	removeNRPTPolicyFn  = removeNRPTPolicy
	refreshDNSPolicyFn  = refreshWindowsDNSPolicy
	flushDNSCacheFn     = FlushDNSCache
	runNRPTPowerShellFn = runPowerShellHidden
)

func stateFilePath() string {
	return filepath.Join(ProgramDataDir(), "tun_state.json")
}

func saveTunState(st *persistedTunState) {
	if st == nil {
		return
	}
	_ = os.MkdirAll(ProgramDataDir(), 0o755)
	disk := struct {
		NRPTActive   bool     `json:"nrpt_active"`
		BypassRoutes []string `json:"bypass_routes,omitempty"`
		PhysLUID     uint64   `json:"phys_luid,omitempty"`
		PhysGW4      string   `json:"phys_gw4,omitempty"`
		PhysGW6      string   `json:"phys_gw6,omitempty"`
	}{
		NRPTActive:   st.NRPTActive,
		BypassRoutes: st.BypassRoutes,
		PhysLUID:     st.PhysLUID,
		PhysGW4:      st.PhysGW4,
		PhysGW6:      st.PhysGW6,
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return
	}
	_ = os.WriteFile(stateFilePath(), b, 0o600)
}

func clearTunStateFile() {
	_ = os.Remove(stateFilePath())
}

// FlushDNSCache flushes Windows DNS resolver cache via dnsapi.dll.
func FlushDNSCache() {
	if pDnsFlushResolverCache.Find() == nil {
		_, _, _ = pDnsFlushResolverCache.Call()
	}
}

// CleanupStaleNetworkState idempotently removes any leftover NRPT policy and bypass static routes.
func CleanupStaleNetworkState() {
	removeNRPTPolicyFn()

	raw, err := os.ReadFile(stateFilePath())
	if err == nil {
		var st persistedTunState
		if json.Unmarshal(raw, &st) == nil && st.PhysLUID != 0 {
			gw4 := net.ParseIP(st.PhysGW4)
			gw6 := net.ParseIP(st.PhysGW6)
			for _, cidr := range st.BypassRoutes {
				_, ipNet, perr := net.ParseCIDR(cidr)
				if perr != nil {
					continue
				}
				gw := gw4
				if ipNet.IP.To4() == nil {
					gw = gw6
				}
				_ = deleteRoute(st.PhysLUID, ipNet, gw)
			}
		}
	}
	clearTunStateFile()
	flushDNSCacheFn()
}

// ConfigureAdapter applies IPv4/IPv6 addresses, MTU, low metric, default routes,
// DNS settings, bypass routes, and optional NRPT DNS leak protection to the Wintun adapter.
func ConfigureAdapter(luid uint64, opts NetConfigOptions) (*persistedTunState, error) {
	if luid == 0 {
		return nil, fmt.Errorf("wintun: invalid adapter LUID")
	}
	mtu := opts.MTU
	if mtu < 576 || mtu > 9000 {
		mtu = 1500
	}

	if err := addUnicastIP(luid, net.ParseIP(tunIPv4Addr), tunIPv4Mask); err != nil {
		return nil, fmt.Errorf("assign IPv4 %s/%d: %w", tunIPv4Addr, tunIPv4Mask, err)
	}
	if err := configureInterfaceMetricMTU(luid, windows.AF_INET, uint32(mtu), mibIpRouteMetricDefault); err != nil {
		return nil, fmt.Errorf("set IPv4 interface metric/mtu: %w", err)
	}
	if err := setInterfaceDNS(luid, false, tunIPv4DNS); err != nil {
		return nil, fmt.Errorf("set IPv4 DNS: %w", err)
	}

	// Always configure IPv6 on Wintun regardless of EnableIPv6:
	// - When EnableIPv6=false, gVisor intercepts AAAA -> 0ms NODATA and IPv6 -> 0ms RST/drop,
	//   eliminating physical IPv6 leaks and dual-stack connection stalls.
	// - When EnableIPv6=true, hot-toggling works immediately without recreating the adapter.
	_ = addUnicastIP(luid, net.ParseIP(tunIPv6Addr), tunIPv6Mask)
	_ = configureInterfaceMetricMTU(luid, windows.AF_INET6, uint32(mtu), mibIpRouteMetricDefault)
	_ = setInterfaceDNS(luid, true, tunIPv6DNS)

	// Default split-0.0.0.0/0 and ::/0 routes so Wintun captures all non-exempt traffic cleanly.
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_, ipNet, _ := net.ParseCIDR(cidr)
		if err := addRoute(luid, ipNet, nil, 1); err != nil {
			return nil, fmt.Errorf("add default route %s: %w", cidr, err)
		}
	}
	for _, cidr := range []string{"::/1", "8000::/1"} {
		_, ipNet, _ := net.ParseCIDR(cidr)
		_ = addRoute(luid, ipNet, nil, 1)
	}

	st := &persistedTunState{
		PhysLUID: opts.PhysLUID,
	}
	if opts.PhysGatewayV4 != nil {
		st.PhysGW4 = opts.PhysGatewayV4.String()
	}
	if opts.PhysGatewayV6 != nil {
		st.PhysGW6 = opts.PhysGatewayV6.String()
	}

	// Pin default LAN/RDP bypass CIDRs + proxy server IPs + user route-excludes onto physical interface.
	combinedBypass := make([]string, 0, len(defaultLANBypassCIDRs)+len(opts.BypassCIDRs))
	combinedBypass = append(combinedBypass, defaultLANBypassCIDRs...)
	combinedBypass = append(combinedBypass, opts.BypassCIDRs...)
	AddBypassRoutes(st, combinedBypass)

	if opts.StrictRoute {
		if err := applyNRPTPolicyFn(tunIPv4DNS); err == nil {
			st.NRPTActive = true
		}
	}

	saveTunState(st)
	flushDNSCacheFn()
	return st, nil
}

// TeardownAdapterConfig removes NRPT policies and static bypass routes added during ConfigureAdapter.
func TeardownAdapterConfig(st *persistedTunState) {
	removeNRPTPolicyFn()
	if st != nil {
		st.mu.Lock()
		st.closed = true
		physLUID := st.PhysLUID
		gw4 := net.ParseIP(st.PhysGW4)
		gw6 := net.ParseIP(st.PhysGW6)
		routes := append([]string(nil), st.BypassRoutes...)
		st.mu.Unlock()
		if physLUID != 0 {
			for _, cidr := range routes {
				_, ipNet, err := net.ParseCIDR(cidr)
				if err != nil {
					continue
				}
				gw := gw4
				if ipNet.IP.To4() == nil {
					gw = gw6
				}
				_ = deleteRoute(physLUID, ipNet, gw)
			}
		}
	}
	clearTunStateFile()
	flushDNSCacheFn()
}

func normalizeBypassCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		if _, ipNet, err := net.ParseCIDR(s); err == nil {
			return ipNet.String()
		}
		return ""
	}
	ip := net.ParseIP(strings.Trim(s, "[]"))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32"
	}
	return ip.String() + "/128"
}

func addUnicastIP(luid uint64, ip net.IP, prefixLen uint8) error {
	var row mibUnicastIPAddressRow
	_, _, _ = pInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	setSockaddrIP(&row.Address, ip)
	row.OnLinkPrefixLength = prefixLen
	row.DadState = 4 // IpDadStatePreferred
	r1, _, _ := pCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	// ERROR_OBJECT_ALREADY_EXISTS = 5010
	if r1 != 0 && r1 != 5010 {
		return windows.Errno(r1)
	}
	return nil
}

func configureInterfaceMetricMTU(luid uint64, family uint16, mtu uint32, metric uint32) error {
	var row mibIPInterfaceRow
	_, _, _ = pInitializeIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row[0])))
	row.setFamily(family)
	row.setLUID(luid)
	r1, _, _ := pGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row[0])))
	if r1 != 0 {
		return windows.Errno(r1)
	}
	row.setUseAutomaticMetric(0)
	row.setMetric(metric)
	row.setNlMtu(mtu)
	if family == windows.AF_INET {
		// Windows requires SitePrefixLength == 0 for AF_INET in SetIpInterfaceEntry.
		*(*uint32)(unsafe.Pointer(&row[144])) = 0
	}
	r2, _, _ := pSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row[0])))
	if r2 != 0 {
		return windows.Errno(r2)
	}
	return nil
}

func addRoute(luid uint64, dst *net.IPNet, gw net.IP, metric uint32) error {
	row := buildForwardRow(luid, dst, gw, metric)
	r1, _, _ := pCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	// ERROR_OBJECT_ALREADY_EXISTS = 5010
	if r1 != 0 && r1 != 5010 {
		return windows.Errno(r1)
	}
	return nil
}

func deleteRoute(luid uint64, dst *net.IPNet, gw net.IP) error {
	row := buildForwardRow(luid, dst, gw, 0)
	r1, _, _ := pDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 && r1 != uintptr(windows.ERROR_NOT_FOUND) {
		return windows.Errno(r1)
	}
	return nil
}

func buildForwardRow(luid uint64, dst *net.IPNet, gw net.IP, metric uint32) mibIPForwardRow2 {
	var row mibIPForwardRow2
	_, _, _ = pInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	ones, _ := dst.Mask.Size()
	setSockaddrIP(&row.DestinationPrefix, dst.IP)
	row.DestinationPrefixLen = uint8(ones)
	if gw != nil {
		setSockaddrIP(&row.NextHop, gw)
	} else if dst.IP.To4() != nil {
		setSockaddrIP(&row.NextHop, net.IPv4zero)
	} else {
		setSockaddrIP(&row.NextHop, net.IPv6zero)
	}
	row.Metric = metric
	row.Protocol = ipProtocolStatic
	return row
}

func luidToGUIDString(luid uint64) (string, error) {
	var g windows.GUID
	r1, _, _ := pConvertInterfaceLuidToGuid.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&g)),
	)
	if r1 != 0 {
		return "", windows.Errno(r1)
	}
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		g.Data1, g.Data2, g.Data3,
		g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
		g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]), nil
}

func setInterfaceDNS(luid uint64, isIPv6 bool, dnsServer string) error {
	guidStr, err := luidToGUIDString(luid)
	if err != nil {
		return err
	}
	sub := `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\` + guidStr
	if isIPv6 {
		sub = `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\` + guidStr
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, sub, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("NameServer", dnsServer)
}

func runPowerShellHidden(timeout time.Duration, script string) ([]byte, error) {
	if timeout <= 0 {
		timeout = nrptCommandTimeout
	}
	psPath := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(psPath); err != nil {
		psPath = "powershell.exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	const createNoWindow = 0x08000000
	cmd := exec.CommandContext(ctx, psPath, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	return cmd.CombinedOutput()
}

func refreshWindowsDNSPolicy() {
	if pRefreshPolicyEx.Find() != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = pRefreshPolicyEx.Call(1, rpForce)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
	}
}

func applyNRPTPolicy(dnsServer string) error {
	ip := net.ParseIP(strings.TrimSpace(dnsServer))
	if ip == nil {
		return fmt.Errorf("wintun: invalid NRPT DNS server %q", dnsServer)
	}
	cleanDNS := ip.String()
	// Remove any legacy non-GUID key written by older versions.
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, nrptRegPath)

	script := fmt.Sprintf(
		`$ErrorActionPreference='Stop'; `+
			`Get-DnsClientNrptRule -ErrorAction SilentlyContinue | `+
			`Where-Object { $_.Comment -eq '%s' -or $_.Comment -eq '%s' -or ($_.Namespace -contains '.' -and $_.NameServers -contains '%s') } | `+
			`ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }; `+
			`Add-DnsClientNrptRule -Namespace '.' -NameServers '%s' -Comment '%s' -ErrorAction Stop | Out-Null`,
		nrptRuleComment, nrptSyncComment, tunIPv4DNS, cleanDNS, nrptRuleComment,
	)
	if _, err := runNRPTPowerShellFn(nrptCommandTimeout, script); err == nil {
		return nil
	}

	// Fallback if PowerShell/DnsClient module is unavailable.
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("Version", 2); err != nil {
		return err
	}
	if err := k.SetStringsValue("Name", []string{"."}); err != nil {
		return err
	}
	if err := k.SetStringValue("GenericDNSServers", cleanDNS); err != nil {
		return err
	}
	if err := k.SetDWordValue("ConfigOptions", 0x8); err != nil {
		return err
	}
	refreshDNSPolicyFn()
	return nil
}

func removeNRPTPolicy() {
	legacyDeleted := registry.DeleteKey(registry.LOCAL_MACHINE, nrptRegPath) == nil

	script := fmt.Sprintf(
		`$ErrorActionPreference='SilentlyContinue'; `+
			`Get-DnsClientNrptRule -ErrorAction SilentlyContinue | `+
			`Where-Object { $_.Comment -eq '%s' -or $_.Comment -eq '%s' -or ($_.Namespace -contains '.' -and $_.NameServers -contains '%s') } | `+
			`ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }; `+
			`$ghost = Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -eq '.' -and $_.NameServers -contains '%s' }; `+
			`if ($ghost) { `+
			`$r = Add-DnsClientNrptRule -Namespace '.kestrel-nrpt-sync.invalid' -NameServers '127.0.0.1' -Comment '%s' -PassThru -ErrorAction SilentlyContinue; `+
			`if ($r) { Remove-DnsClientNrptRule -Name $r.Name -Force -ErrorAction SilentlyContinue } `+
			`}`,
		nrptRuleComment, nrptSyncComment, tunIPv4DNS, tunIPv4DNS, nrptSyncComment,
	)
	_, psErr := runNRPTPowerShellFn(nrptCommandTimeout, script)
	if legacyDeleted || psErr != nil {
		refreshDNSPolicyFn()
	}
}

// AddBypassRoutes idempotently installs static bypass routes onto the active physical interface
// and persists them to tun_state.json for clean teardown.
func AddBypassRoutes(st *persistedTunState, cidrs []string) {
	addBypassRoutesInternal(st, "", cidrs, false)
}

// AddDynamicBypassRoutes installs host bypass routes resolved from Bypass DNS queries,
// enforcing a cap of maxDynamicHostRoutes (256) to prevent unbounded route table growth.
func AddDynamicBypassRoutes(st *persistedTunState, cidrs []string) {
	addBypassRoutesInternal(st, "", cidrs, true)
}

// AddDynamicBypassRoutesForDomain installs host bypass routes attributed to domain so
// runtime policy toggles (e.g. block_stun_bypass) can safely remove only STUN-owned routes.
func AddDynamicBypassRoutesForDomain(st *persistedTunState, domain string, cidrs []string) {
	addBypassRoutesInternal(st, domain, cidrs, true)
}

func addBypassRoutesInternal(st *persistedTunState, domain string, cidrs []string, dynamic bool) {
	if st == nil || len(cidrs) == 0 {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.PhysLUID == 0 {
		return
	}
	if st.staticRoutes == nil {
		st.staticRoutes = make(map[string]struct{})
	}
	if st.dynamicDomains == nil {
		st.dynamicDomains = make(map[string]map[string]struct{})
	}
	if dynamic {
		domain = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(domain)), ".")
		if domain == "" {
			domain = "_dynamic"
		}
	}
	seen := make(map[string]struct{}, len(st.BypassRoutes))
	for _, existing := range st.BypassRoutes {
		seen[existing] = struct{}{}
	}
	gw4 := net.ParseIP(st.PhysGW4)
	gw6 := net.ParseIP(st.PhysGW6)
	added := false
	for _, rawCIDR := range cidrs {
		cidr := normalizeBypassCIDR(rawCIDR)
		if cidr == "" {
			continue
		}
		if !dynamic {
			st.staticRoutes[cidr] = struct{}{}
		} else if _, isStatic := st.staticRoutes[cidr]; isStatic {
			continue
		}
		if _, ok := seen[cidr]; ok {
			if dynamic {
				domSet := st.dynamicDomains[cidr]
				if domSet == nil {
					domSet = make(map[string]struct{})
					st.dynamicDomains[cidr] = domSet
				}
				domSet[domain] = struct{}{}
			}
			continue
		}
		if dynamic && st.dynamicRoutes >= maxDynamicHostRoutes {
			break
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		gw := gw4
		if ipNet.IP.To4() == nil {
			gw = gw6
		}
		if gw == nil {
			continue
		}
		if err := addRouteFn(st.PhysLUID, ipNet, gw, 1); err == nil {
			seen[cidr] = struct{}{}
			st.BypassRoutes = append(st.BypassRoutes, cidr)
			if dynamic {
				st.dynamicRoutes++
				domSet := st.dynamicDomains[cidr]
				if domSet == nil {
					domSet = make(map[string]struct{})
					st.dynamicDomains[cidr] = domSet
				}
				domSet[domain] = struct{}{}
			}
			added = true
		}
	}
	if added {
		saveTunStateFn(st)
	}
}

// RemoveDynamicBypassRoutesByDomain removes dynamic host bypass routes owned exclusively by
// domains matching matchDomain. Static routes (LAN/proxy server/exclude CIDRs) and routes shared
// with non-matching domains are preserved.
func RemoveDynamicBypassRoutesByDomain(st *persistedTunState, matchDomain func(string) bool) int {
	if st == nil || matchDomain == nil {
		return 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.PhysLUID == 0 || len(st.dynamicDomains) == 0 {
		return 0
	}
	gw4 := net.ParseIP(st.PhysGW4)
	gw6 := net.ParseIP(st.PhysGW6)
	toDelete := make(map[string]struct{})
	for cidr, domSet := range st.dynamicDomains {
		for dom := range domSet {
			if matchDomain(dom) {
				delete(domSet, dom)
			}
		}
		if len(domSet) > 0 {
			continue
		}
		delete(st.dynamicDomains, cidr)
		if _, isStatic := st.staticRoutes[cidr]; isStatic {
			continue
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		gw := gw4
		if ipNet.IP.To4() == nil {
			gw = gw6
		}
		_ = deleteRouteFn(st.PhysLUID, ipNet, gw)
		toDelete[cidr] = struct{}{}
		if st.dynamicRoutes > 0 {
			st.dynamicRoutes--
		}
	}
	if len(toDelete) == 0 {
		return 0
	}
	filtered := st.BypassRoutes[:0]
	for _, cidr := range st.BypassRoutes {
		if _, drop := toDelete[cidr]; !drop {
			filtered = append(filtered, cidr)
		}
	}
	st.BypassRoutes = filtered
	saveTunStateFn(st)
	return len(toDelete)
}

// EnsureSystemTCPFirewallRule ensures a strictly scoped Windows Firewall inbound rule exists
// for the Mixed/System native TCP NAT peer (198.18.0.3 -> 198.18.0.2) bound to exePath.
func EnsureSystemTCPFirewallRule(exePath string) {
	if strings.TrimSpace(exePath) == "" {
		return
	}
	const createNoWindow = 0x08000000
	netsh := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	if _, err := os.Stat(netsh); err != nil {
		netsh = "netsh.exe"
	}
	// Delete any stale rule first so exePath updates cleanly.
	del := exec.Command(netsh, "advfirewall", "firewall", "delete", "rule", "name="+fwRuleNameSystemTCP)
	del.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	_ = del.Run()

	add := exec.Command(
		netsh, "advfirewall", "firewall", "add", "rule",
		"name="+fwRuleNameSystemTCP,
		"dir=in",
		"action=allow",
		"protocol=TCP",
		"localip=198.18.0.2",
		"remoteip=198.18.0.3",
		"program="+exePath,
		"profile=any",
	)
	add.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	_ = add.Run()
}

// RemoveSystemTCPFirewallRule deletes the scoped Mixed/System TCP NAT firewall rule.
func RemoveSystemTCPFirewallRule() {
	const createNoWindow = 0x08000000
	netsh := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	if _, err := os.Stat(netsh); err != nil {
		netsh = "netsh.exe"
	}
	del := exec.Command(netsh, "advfirewall", "firewall", "delete", "rule", "name="+fwRuleNameSystemTCP)
	del.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	_ = del.Run()
}
