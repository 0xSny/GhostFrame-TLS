//go:build darwin

package netbind

import (
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	ipBoundIF   = 25  // IP_BOUND_IF on Darwin <netinet/in.h>
	ipv6BoundIF = 125 // IPV6_BOUND_IF on Darwin <netinet6/in6.h>

	darwinIfaceCacheTTL = 2 * time.Second
)

type darwinIfaceSnapshot struct {
	index     int
	name      string
	hasV4     bool
	hasV6     bool
	valid     bool
	expiresAt time.Time
}

var (
	darwinIfaceMu    sync.RWMutex
	darwinIfaceCache darwinIfaceSnapshot
)

func init() {
	isPureIPv6PhysicalFn = isPureIPv6PhysicalDarwin
	physicalFamiliesFn = physicalInterfaceFamiliesDarwin
	ifaceCacheResetFn = resetDarwinIfaceCache
}

func resetDarwinIfaceCache() {
	darwinIfaceMu.Lock()
	darwinIfaceCache = darwinIfaceSnapshot{}
	darwinIfaceMu.Unlock()
}

func inspectInterfaceFamilies(iface *net.Interface) (hasV4, hasV6 bool) {
	if iface == nil {
		return false, false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false, false
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if !isRoutableUnicastIP(ip) || IsFakeIP(ip) {
			continue
		}
		if ip.To4() != nil {
			hasV4 = true
		} else {
			hasV6 = true
		}
		if hasV4 && hasV6 {
			return true, true
		}
	}
	return hasV4, hasV6
}

func resolveCachedDarwinInterface() darwinIfaceSnapshot {
	now := time.Now()
	darwinIfaceMu.RLock()
	cached := darwinIfaceCache
	darwinIfaceMu.RUnlock()
	if cached.valid && now.Before(cached.expiresAt) {
		return cached
	}

	iface, ok := resolveTargetInterface()
	snap := darwinIfaceSnapshot{expiresAt: now.Add(darwinIfaceCacheTTL)}
	if ok && iface != nil && iface.Index > 0 {
		hasV4, hasV6 := inspectInterfaceFamilies(iface)
		snap.index = iface.Index
		snap.name = iface.Name
		snap.hasV4 = hasV4
		snap.hasV6 = hasV6
		snap.valid = true
	} else {
		// Short negative cache (300ms) so transient handoffs retry quickly without hammering getifaddrs.
		snap.expiresAt = now.Add(300 * time.Millisecond)
	}
	darwinIfaceMu.Lock()
	darwinIfaceCache = snap
	darwinIfaceMu.Unlock()
	return snap
}

func physicalInterfaceFamiliesDarwin() (bool, bool) {
	snap := resolveCachedDarwinInterface()
	if !snap.valid || (!snap.hasV4 && !snap.hasV6) {
		return true, false
	}
	return snap.hasV4, snap.hasV6
}

func isPureIPv6PhysicalDarwin() bool {
	snap := resolveCachedDarwinInterface()
	if !snap.valid {
		return false
	}
	return !snap.hasV4 && snap.hasV6
}

// DetectPhysicalInterface enumerates live interfaces on Darwin/iOS and picks the primary
// non-tunnel physical interface (preferring preferred iface, then en0, then pdp_ip*).
func DetectPhysicalInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	candidates := make([]InterfaceCandidate, 0, len(ifaces))
	for _, iface := range ifaces {
		candidates = append(candidates, InterfaceCandidate{
			Name:       iface.Name,
			Up:         iface.Flags&net.FlagUp != 0,
			Loopback:   iface.Flags&net.FlagLoopback != 0,
			HasUnicast: interfaceHasValidUnicast(iface),
		})
	}
	return SelectBestInterface(candidates, PreferredInterface())
}

func resolveTargetInterface() (*net.Interface, bool) {
	if pref := PreferredInterface(); pref != "" && !IsExcludedInterfaceName(pref) {
		if iface, err := net.InterfaceByName(pref); err == nil &&
			iface.Index > 0 &&
			iface.Flags&net.FlagUp != 0 &&
			iface.Flags&net.FlagLoopback == 0 &&
			interfaceHasValidUnicast(*iface) {
			return iface, true
		}
	}
	ifName := DetectPhysicalInterface()
	if ifName == "" {
		return nil, false
	}
	iface, err := net.InterfaceByName(ifName)
	if err != nil || iface.Index <= 0 {
		return nil, false
	}
	return iface, true
}

// Control implements net.Dialer.Control and net.ListenConfig.Control on Darwin/iOS.
// When DirectBindEnabled() is true (including inside NEPacketTunnelProvider when pinning
// direct and proxy sockets around utun), it binds non-loopback sockets to the active
// physical interface via IP_BOUND_IF/IPV6_BOUND_IF and rejects Fake-IP targets to block loops.
func Control(network, address string, c syscall.RawConn) error {
	if isLoopbackAddress(address) {
		return nil
	}
	hostIP := parseAddressIP(address)
	if IsFakeIP(hostIP) {
		return syscall.EADDRNOTAVAIL
	}
	if !DirectBindEnabled() {
		return nil
	}
	snap := resolveCachedDarwinInterface()
	if !snap.valid || snap.index <= 0 {
		return nil
	}
	hasV4 := snap.hasV4
	hasV6 := snap.hasV6
	if !hasV4 && !hasV6 {
		return nil
	}

	_ = c.Control(func(fd uintptr) {
		switch network {
		case "tcp4", "udp4":
			if hasV4 {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, snap.index)
			}
		case "tcp6", "udp6":
			if hasV6 {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIF, snap.index)
			}
		default:
			if hostIP != nil {
				if hostIP.To4() != nil {
					if hasV4 {
						_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, snap.index)
					}
				} else if hasV6 {
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIF, snap.index)
				}
				return
			}
			if hasV4 {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, snap.index)
			}
			if hasV6 {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIF, snap.index)
			}
		}
	})
	return nil
}
