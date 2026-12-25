//go:build windows

package netbind

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF in <ws2ipdef.h>
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF in <ws2ipdef.h>

	ifTypeSoftwareLoopback = 24
	ifTypeTunnel           = 131
	gaaFlagIncludeGateways = 0x0080
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	pGetBestInterfaceEx     = iphlpapi.NewProc("GetBestInterfaceEx")
	pNotifyRouteChange2     = iphlpapi.NewProc("NotifyRouteChange2")
	pCancelMibChangeNotify2 = iphlpapi.NewProc("CancelMibChangeNotify2")
)

// WindowsDefaultInterface describes the active physical outbound network adapter on Windows.
type WindowsDefaultInterface struct {
	IfIndex    uint32
	IfIndexV6  uint32
	LUID       uint64
	Name       string
	Desc       string
	GatewayV4  net.IP
	GatewayV6  net.IP
	DNSServers []string
	HasV4      bool
	HasV6      bool
	MetricV4   uint32
	MetricV6   uint32
}

func init() {
	physicalFamiliesFn = func() (hasV4, hasV6 bool) {
		if iface, ok := GetWindowsDefaultInterface(); ok {
			return iface.HasV4, iface.HasV6
		}
		return defaultPhysicalInterfaceFamilies()
	}
}

var (
	winDefaultMu     sync.RWMutex
	winDefaultCached WindowsDefaultInterface
	winDefaultValid  bool
	winDefaultAt     time.Time

	winMonitorMu     sync.Mutex
	winMonitorHandle windows.Handle
	winMonitorActive bool
	winMonitorCbPtr  uintptr
	winRefreshTimer  *time.Timer
)

var windowsVirtualKeywords = []string{
	"wintun",
	"kestrel",
	"wireguard",
	"tailscale",
	"zerotier",
	"vethernet",
	"hyper-v",
	"wsl",
	"vmware",
	"virtualbox",
	"vbox",
	"tap-windows",
	"tap0",
	"openvpn",
	"wintap",
	"sing-box",
	"clash",
	"mihomo",
	"meta",
	"nekobox",
	"isatap",
	"teredo",
	"6to4",
	"loopback",
	"npcap",
	"bluetooth",
}

func isWindowsVirtualInterface(friendlyName, desc string, ifType uint32) bool {
	if ifType == ifTypeSoftwareLoopback || ifType == ifTypeTunnel {
		return true
	}
	combined := strings.ToLower(strings.TrimSpace(friendlyName + " " + desc))
	if combined == "" {
		return true
	}
	for _, kw := range windowsVirtualKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

// encodeIPUnicastIF encodes an interface index into network byte order (big-endian)
// inside the low 32 bits of a Go int, as required by Windows IP_UNICAST_IF.
func encodeIPUnicastIF(ifIndex uint32) int {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ifIndex)
	return int(*(*uint32)(unsafe.Pointer(&b[0])))
}

type sockaddrInRaw struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

func getBestInterfaceForIPv4(ip4 [4]byte) (uint32, bool) {
	if pGetBestInterfaceEx.Find() != nil {
		return 0, false
	}
	sa := sockaddrInRaw{
		Family: windows.AF_INET,
		Addr:   ip4,
	}
	var idx uint32
	r1, _, _ := pGetBestInterfaceEx.Call(
		uintptr(unsafe.Pointer(&sa)),
		uintptr(unsafe.Pointer(&idx)),
	)
	if r1 != 0 || idx == 0 {
		return 0, false
	}
	return idx, true
}

func sockaddrToIP(sa *syscall.RawSockaddrAny) net.IP {
	if sa == nil {
		return nil
	}
	switch sa.Addr.Family {
	case windows.AF_INET:
		sin := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa))
		ip := make(net.IP, 4)
		copy(ip, sin.Addr[:])
		return ip
	case windows.AF_INET6:
		sin6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(sa))
		ip := make(net.IP, 16)
		copy(ip, sin6.Addr[:])
		return ip
	default:
		return nil
	}
}

func listWindowsPhysicalAdapters() []WindowsDefaultInterface {
	size := uint32(32 * 1024)
	var buf []byte
	for attempt := 0; attempt < 3; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_PREFIX|gaaFlagIncludeGateways,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&size,
		)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
	}
	if len(buf) == 0 {
		return nil
	}

	var result []WindowsDefaultInterface
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp {
			continue
		}
		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		if isWindowsVirtualInterface(name, desc, aa.IfType) {
			continue
		}

		idx := aa.IfIndex
		idx6 := aa.Ipv6IfIndex
		if idx == 0 {
			idx = idx6
		}
		if idx6 == 0 {
			idx6 = idx
		}
		if idx == 0 {
			continue
		}

		var hasV4, hasV6 bool
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := sockaddrToIP(ua.Address.Sockaddr)
			if !isRoutableUnicastIP(ip) {
				continue
			}
			if ip.To4() != nil {
				hasV4 = true
			} else {
				hasV6 = true
			}
		}
		if !hasV4 && !hasV6 {
			continue
		}

		var gw4, gw6 net.IP
		for ga := aa.FirstGatewayAddress; ga != nil; ga = ga.Next {
			ip := sockaddrToIP(ga.Address.Sockaddr)
			if ip == nil || ip.IsUnspecified() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if gw4 == nil {
					gw4 = v4
				}
			} else if gw6 == nil {
				gw6 = ip
			}
		}

		var dnsList []string
		seenDNS := make(map[string]struct{})
		for da := aa.FirstDnsServerAddress; da != nil; da = da.Next {
			ip := sockaddrToIP(da.Address.Sockaddr)
			if ip == nil || ip.IsUnspecified() || IsFakeIP(ip) {
				continue
			}
			// Skip Windows FEC0:: site-local unconfigured DNS placeholders.
			if ip.To4() == nil && len(ip) == 16 && ip[0] == 0xfe && ip[1] == 0xc0 {
				continue
			}
			s := ip.String()
			if _, ok := seenDNS[s]; !ok {
				seenDNS[s] = struct{}{}
				dnsList = append(dnsList, s)
			}
		}

		result = append(result, WindowsDefaultInterface{
			IfIndex:    idx,
			IfIndexV6:  idx6,
			LUID:       aa.Luid,
			Name:       name,
			Desc:       desc,
			GatewayV4:  gw4,
			GatewayV6:  gw6,
			DNSServers: dnsList,
			HasV4:      hasV4,
			HasV6:      hasV6,
			MetricV4:   aa.Ipv4Metric,
			MetricV6:   aa.Ipv6Metric,
		})
	}
	return result
}

func probeWindowsDefaultInterface() (WindowsDefaultInterface, bool) {
	adapters := listWindowsPhysicalAdapters()
	if len(adapters) == 0 {
		return WindowsDefaultInterface{}, false
	}

	if pref := PreferredInterface(); pref != "" {
		for _, ad := range adapters {
			if strings.EqualFold(ad.Name, pref) || strings.EqualFold(ad.Desc, pref) {
				return ad, true
			}
		}
	}

	// Prefer the OS best-route interface if it maps to a real physical adapter with a gateway.
	if bestIdx, ok := getBestInterfaceForIPv4([4]byte{223, 5, 5, 5}); ok {
		for _, ad := range adapters {
			if ad.IfIndex == bestIdx && (ad.GatewayV4 != nil || ad.GatewayV6 != nil) {
				return ad, true
			}
		}
	}

	// Fallback: pick physical adapter with gateway and lowest IPv4/IPv6 metric.
	bestPos := -1
	bestScore := ^uint32(0)
	for i, ad := range adapters {
		if ad.GatewayV4 == nil && ad.GatewayV6 == nil {
			continue
		}
		score := ad.MetricV4
		if ad.GatewayV4 == nil {
			score = ad.MetricV6 + 10000
		}
		if bestPos < 0 || score < bestScore {
			bestPos = i
			bestScore = score
		}
	}
	if bestPos >= 0 {
		return adapters[bestPos], true
	}
	return adapters[0], true
}

func equalDNSLists(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func windowsDefaultInterfaceChanged(prevValid bool, prev WindowsDefaultInterface, nextValid bool, next WindowsDefaultInterface) bool {
	if prevValid != nextValid {
		return true
	}
	if !nextValid {
		return false
	}
	return prev.LUID != next.LUID ||
		prev.IfIndex != next.IfIndex ||
		prev.IfIndexV6 != next.IfIndexV6 ||
		prev.HasV4 != next.HasV4 ||
		prev.HasV6 != next.HasV6 ||
		!prev.GatewayV4.Equal(next.GatewayV4) ||
		!prev.GatewayV6.Equal(next.GatewayV6) ||
		!equalDNSLists(prev.DNSServers, next.DNSServers)
}

func refreshWindowsDefaultInterfaceDetectChange() (WindowsDefaultInterface, bool, bool) {
	iface, ok := probeWindowsDefaultInterface()
	winDefaultMu.Lock()
	prevValid := winDefaultValid
	prev := winDefaultCached
	winDefaultCached = iface
	winDefaultValid = ok
	winDefaultAt = time.Now()
	winDefaultMu.Unlock()
	if ok {
		SetPhysicalDNSFallback(iface.DNSServers)
	}
	return iface, ok, windowsDefaultInterfaceChanged(prevValid, prev, ok, iface)
}

// RefreshWindowsDefaultInterface immediately re-probes the physical default interface and updates caches.
func RefreshWindowsDefaultInterface() (WindowsDefaultInterface, bool) {
	iface, ok, _ := refreshWindowsDefaultInterfaceDetectChange()
	return iface, ok
}

// GetWindowsDefaultInterface returns the cached physical default interface (refreshing every 15s).
func GetWindowsDefaultInterface() (WindowsDefaultInterface, bool) {
	winDefaultMu.RLock()
	cached := winDefaultCached
	valid := winDefaultValid
	age := time.Since(winDefaultAt)
	winDefaultMu.RUnlock()
	if valid && age < 15*time.Second {
		return cached, true
	}
	return RefreshWindowsDefaultInterface()
}

// DetectPhysicalInterface returns the active physical interface name on Windows.
func DetectPhysicalInterface() string {
	iface, ok := GetWindowsDefaultInterface()
	if !ok {
		return ""
	}
	return iface.Name
}

var routeMonitorGeneration atomic.Uint64

func onWindowsRouteChanged(callerContext uintptr, row uintptr, notificationType uint32) uintptr {
	gen := routeMonitorGeneration.Add(1)
	winMonitorMu.Lock()
	if winMonitorActive {
		if winRefreshTimer != nil {
			winRefreshTimer.Stop()
		}
		winRefreshTimer = time.AfterFunc(300*time.Millisecond, func() {
			if routeMonitorGeneration.Load() != gen {
				return
			}
			_, _, changed := refreshWindowsDefaultInterfaceDetectChange()
			if !changed {
				return
			}
			ClearDirectDNSCache()
			notifyWindowsInterfaceChanged()
		})
	}
	winMonitorMu.Unlock()
	return 0
}

// StartWindowsRouteMonitor subscribes to Windows IP route changes to refresh outbound interface binding.
func StartWindowsRouteMonitor() {
	winMonitorMu.Lock()
	defer winMonitorMu.Unlock()
	if winMonitorActive {
		return
	}
	_, _ = RefreshWindowsDefaultInterface()
	if pNotifyRouteChange2.Find() != nil {
		return
	}
	if winMonitorCbPtr == 0 {
		winMonitorCbPtr = syscall.NewCallback(onWindowsRouteChanged)
	}
	var handle windows.Handle
	r1, _, _ := pNotifyRouteChange2.Call(
		windows.AF_UNSPEC,
		winMonitorCbPtr,
		0,
		0,
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 == 0 && handle != 0 {
		winMonitorHandle = handle
		winMonitorActive = true
	}
}

// StopWindowsRouteMonitor unsubscribes from Windows IP route change notifications.
func StopWindowsRouteMonitor() {
	winMonitorMu.Lock()
	h := winMonitorHandle
	winMonitorHandle = 0
	winMonitorActive = false
	if winRefreshTimer != nil {
		winRefreshTimer.Stop()
		winRefreshTimer = nil
	}
	winMonitorMu.Unlock()
	if h != 0 && pCancelMibChangeNotify2.Find() == nil {
		_, _, _ = pCancelMibChangeNotify2.Call(uintptr(h))
	}
}

// Control implements net.Dialer.Control and net.ListenConfig.Control on Windows.
// When WindowsBindActive() is true (Kestrel Max), non-loopback sockets are pinned to the
// physical default interface via IP_UNICAST_IF / IPV6_UNICAST_IF to prevent TUN routing loops,
// and Fake-IP destination dials are blocked immediately.
func Control(network, address string, c syscall.RawConn) error {
	if isLoopbackAddress(address) {
		return nil
	}
	hostIP := parseAddressIP(address)
	if IsFakeIP(hostIP) {
		return windows.WSAEADDRNOTAVAIL
	}
	if !WindowsBindActive() || !DirectBindEnabled() {
		return nil
	}
	iface, ok := GetWindowsDefaultInterface()
	if !ok || iface.IfIndex == 0 {
		return nil
	}

	beIdx := encodeIPUnicastIF(iface.IfIndex)
	v6Idx := iface.IfIndexV6
	if v6Idx == 0 {
		v6Idx = iface.IfIndex
	}
	leIdx := int(v6Idx)

	_ = c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		switch network {
		case "tcp4", "udp4":
			if iface.HasV4 {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, beIdx)
			}
		case "tcp6", "udp6":
			if iface.HasV6 {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, leIdx)
			}
		default:
			if hostIP != nil {
				if hostIP.To4() != nil {
					if iface.HasV4 {
						_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, beIdx)
					}
				} else if iface.HasV6 {
					_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, leIdx)
				}
				return
			}
			if iface.HasV4 {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, beIdx)
			}
			if iface.HasV6 {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, leIdx)
			}
		}
	})
	return nil
}
