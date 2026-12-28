package tunsvc

import (
	"net"
	"strconv"
	"strings"
)

const (
	ServiceName      = "KestrelMaxService"
	DisplayName      = "Kestrel Max TUN Service"
	ServiceDesc      = "Provides privileged Wintun L3/L4 virtual network adapter and DNS routing for Kestrel Max."
	PipeName         = `\\.\pipe\KestrelMaxTunSvc`
	CorePipePrefix   = `\\.\pipe\KestrelMaxCore_`
	PipeAddrPrefix   = "pipe://"
	AdapterName      = "KestrelMax"
	TunnelType       = "KestrelMaxTUN"
	ClientHdr        = "X-Kestrel-Max-Client"
	ClientHdrV       = "1"
	SvcVersion       = "1.3.0"
	LockdownModeNone = "none"
	LockdownModeTun  = "tun_only"
	LockdownModeAll  = "block_all"
)

// TunStats mirrors tunstack.Stats without importing gVisor into Kestrel-Max GUI.
type TunStats struct {
	Active      bool   `json:"active"`
	MTU         int    `json:"mtu"`
	TCPConns    uint64 `json:"tcp_conns"`
	UDPConns    uint64 `json:"udp_conns"`
	ActiveTCP   int32  `json:"active_tcp"`
	ActiveUDP   int32  `json:"active_udp"`
	DNSQueries  uint64 `json:"dns_queries"`
	PacketsIn   uint64 `json:"packets_in"`
	PacketsOut  uint64 `json:"packets_out"`
	FakeIPEntry int    `json:"fakeip_entries"`
}

// StartRequest starts or updates the privileged Wintun + gVisor/Mixed bridge inside KestrelMaxService.
type StartRequest struct {
	SocksAddr         string   `json:"socks_addr"`
	MTU               int      `json:"mtu"`
	EnableIPv6        bool     `json:"enable_ipv6"`
	BlockStunBypass   bool     `json:"block_stun_bypass"`
	StrictRoute       bool     `json:"strict_route"`
	StackMode         string   `json:"stack_mode,omitempty"`
	BypassIPs         []string `json:"bypass_ips,omitempty"`
	BypassDomains     []string `json:"bypass_domains,omitempty"`
	RouteExcludeCIDRs []string `json:"route_exclude_cidrs,omitempty"`
	CallerPID         uint32   `json:"caller_pid"`
}

// UpstreamRequest hot-swaps the loopback SOCKS5 upstream address or IPv6 mode.
type UpstreamRequest struct {
	SocksAddr  string `json:"socks_addr"`
	EnableIPv6 *bool  `json:"enable_ipv6,omitempty"`
}

// BypassRequest updates bypass server IPs / domains on the active TUN session.
type BypassRequest struct {
	BypassIPs       []string `json:"bypass_ips,omitempty"`
	BypassDomains   []string `json:"bypass_domains,omitempty"`
	BlockStunBypass bool     `json:"block_stun_bypass"`
}

// LockdownRequest enables WFP kernel-level outbound lockdown for the specified executable paths.
type LockdownRequest struct {
	AppPaths            []string `json:"app_paths"`
	CallerPID           uint32   `json:"caller_pid,omitempty"`
	Mode                string   `json:"mode,omitempty"`                   // "tun_only" (default) | "block_all"
	PersistOnCallerExit bool     `json:"persist_on_caller_exit,omitempty"` // default false
}

// NormalizeLockdownMode validates and normalizes a requested WFP lockdown mode.
func NormalizeLockdownMode(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", LockdownModeTun:
		return LockdownModeTun, true
	case LockdownModeAll:
		return LockdownModeAll, true
	default:
		return "", false
	}
}

// StatusResponse reports live service and TUN adapter telemetry.
type StatusResponse struct {
	OK                    bool      `json:"ok"`
	ServiceVersion        string    `json:"service_version"`
	TunActive             bool      `json:"tun_active"`
	AdapterName           string    `json:"adapter_name"`
	AdapterIP             string    `json:"adapter_ip"`
	MTU                   int       `json:"mtu"`
	StrictRoute           bool      `json:"strict_route"`
	EnableIPv6            bool      `json:"enable_ipv6"`
	BlockStunBypass       bool      `json:"block_stun_bypass"`
	PipeUpstreamSupported bool      `json:"pipe_upstream_supported,omitempty"`
	StackMode             string    `json:"stack_mode,omitempty"`
	EffectiveStack        string    `json:"effective_stack,omitempty"`
	PhysicalIface         string    `json:"physical_iface,omitempty"`
	PhysicalGateway       string    `json:"physical_gateway,omitempty"`
	SocksAddr             string    `json:"socks_addr,omitempty"`
	LastError             string    `json:"last_error,omitempty"`
	LockdownActive        bool      `json:"lockdown_active"`
	LockdownMode          string    `json:"lockdown_mode"`
	LockdownApps          []string  `json:"lockdown_apps,omitempty"`
	LockdownDNSBlackhole  bool      `json:"lockdown_dns_blackhole,omitempty"`
	Stats                 *TunStats `json:"stats,omitempty"`
}

// ServiceInstallState describes the Windows SCM installation/running status.
type ServiceInstallState string

const (
	StateNotInstalled ServiceInstallState = "not_installed"
	StateStopped      ServiceInstallState = "stopped"
	StateStartPending ServiceInstallState = "start_pending"
	StateRunning      ServiceInstallState = "running"
)

// IsPipeAddr reports whether addr uses the pipe:// local Named Pipe upstream scheme.
func IsPipeAddr(addr string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(addr)), PipeAddrPrefix)
}

// StripPipePrefix extracts the Windows Named Pipe path from a pipe:// address.
func StripPipePrefix(addr string) string {
	s := strings.TrimSpace(addr)
	if len(s) >= len(PipeAddrPrefix) && strings.EqualFold(s[:len(PipeAddrPrefix)], PipeAddrPrefix) {
		return s[len(PipeAddrPrefix):]
	}
	return s
}

// ValidateUpstreamAddr accepts either a loopback TCP address or an internal KestrelMaxCore Named Pipe.
func ValidateUpstreamAddr(addr string) bool {
	if IsPipeAddr(addr) {
		p := StripPipePrefix(addr)
		return strings.HasPrefix(strings.ToLower(p), strings.ToLower(CorePipePrefix)) && len(p) > len(CorePipePrefix)
	}
	return ValidateLoopbackAddr(addr)
}

// ValidateLoopbackAddr ensures the SOCKS5 upstream strictly points to localhost/127.0.0.1/::1.
func ValidateLoopbackAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
