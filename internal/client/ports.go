package client

import (
	"net"
	"strconv"
	"strings"
)

const (
	// DefaultHTTPPort is the default high-range local HTTP proxy port (avoids common proxy fingerprints).
	DefaultHTTPPort = 23456
	// DefaultSocksPort is the default high-range local SOCKS5 proxy port.
	DefaultSocksPort = 23457
	// DefaultHTTPAddr is the default loopback HTTP proxy bind address.
	DefaultHTTPAddr = "127.0.0.1:23456"
	// DefaultSocksAddr is the default loopback SOCKS5 proxy bind address.
	DefaultSocksAddr = "127.0.0.1:23457"
)

// SensitiveProxyPorts lists well-known proxy ports flagged by host scanners (e.g. umber-finch).
var SensitiveProxyPorts = map[int]struct{}{
	7890:  {},
	7891:  {},
	7892:  {},
	7897:  {},
	9090:  {},
	1080:  {},
	10808: {},
	10809: {},
	2080:  {},
}

// IsSensitiveProxyPort reports whether port matches any commonly fingerprinted proxy port.
func IsSensitiveProxyPort(port int) bool {
	_, ok := SensitiveProxyPorts[port]
	return ok
}

// ParseAddrPort extracts the TCP port number from a host:port address, returning 0 on error.
func ParseAddrPort(addr string) int {
	s := strings.TrimSpace(addr)
	if s == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// LocalProxyStatus reports the local proxy listener configuration and live silence state.
type LocalProxyStatus struct {
	HTTPPort         int  `json:"http_port"`
	SocksPort        int  `json:"socks_port"`
	MixedPort        int  `json:"mixed_port"`
	ListenersActive  bool `json:"listeners_active"`
	SilenceSupported bool `json:"silence_supported"`
}
