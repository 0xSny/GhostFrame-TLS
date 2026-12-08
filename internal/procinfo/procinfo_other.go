//go:build !windows

package procinfo

import "net"

// LookupTCP resolves the local process name owning the given TCP endpoint.
func LookupTCP(_ net.IP, _ uint16) string {
	return ""
}

// LookupUDP resolves the local process name owning the given UDP endpoint.
func LookupUDP(_ net.IP, _ uint16) string {
	return ""
}
