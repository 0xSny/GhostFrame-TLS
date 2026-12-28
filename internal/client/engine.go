package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/gft"
	"ghostframe/internal/netbind"
)

// Version is the canonical release identifier (overridable via -ldflags -X).
var Version = "v4.2.44"

type ConnState string

const (
	StateDisconnected ConnState = "disconnected"
	StateConnecting   ConnState = "connecting"
	StateConnected    ConnState = "connected"
	StateError        ConnState = "error"
)

// ClientConfig holds saved client preferences, nodes, and routing mode.
type ClientConfig struct {
	Link              *gft.Link           `json:"link,omitempty"`
	Nodes             []*gft.Link         `json:"nodes,omitempty"`
	ActiveNode        int                 `json:"active_node,omitempty"`
	RouteMode         RouteMode           `json:"route_mode,omitempty"` // "rule" (default), "global", "direct"
	SocksAddr         string              `json:"socks_addr"`
	HTTPAddr          string              `json:"http_addr"`
	SysProxy          bool                `json:"sys_proxy"`
	AutoConnect       bool                `json:"auto_connect,omitempty"`
	AutoFailover      bool                `json:"auto_failover,omitempty"`
	EnableIPv6        bool                `json:"enable_ipv6,omitempty"`
	BlockStunBypass   *bool               `json:"block_stun_bypass,omitempty"` // nil = default on (STUN/TURN via proxy, anti WebRTC IP leak)
	AllowHTTP3        bool                `json:"allow_http3,omitempty"`       // false = default 0ms QUIC Version Negotiation fallback to TCP on UDP 443
	BlockAds          bool                `json:"block_ads,omitempty"`         // enable embedded KSLR v2 ad/tracker blocking
	CloseToTray       *bool               `json:"close_to_tray,omitempty"`
	CustomRules       []string            `json:"custom_rules,omitempty"`
	RuleBundleURL     string              `json:"rule_bundle_url,omitempty"`
	NodeGroups        []string            `json:"node_groups,omitempty"`
	ResidentialNodes  []ResidentialNode   `json:"residential_nodes,omitempty"`
	ActiveResidential string              `json:"active_residential,omitempty"`
	ChainProxy        *ChainProxyConfig   `json:"chain_proxy,omitempty"`
	PortBindings      []PortBindingConfig `json:"port_bindings,omitempty"`
	Gateway           json.RawMessage     `json:"gateway,omitempty"`

	// Desktop TUN settings (used by Kestrel Max; omitted when untouched).
	TunEnabled       bool     `json:"tun_enabled,omitempty"`
	TunMTU           int      `json:"tun_mtu,omitempty"`
	TunStrictRoute   *bool    `json:"tun_strict_route,omitempty"`
	TunStack         string   `json:"tun_stack,omitempty"`
	TunBypassDomains []string `json:"tun_bypass_domains,omitempty"`
	TunExcludeCIDRs  []string `json:"tun_exclude_cidrs,omitempty"`
}

// LogEntry is a single line in the client rolling log.
type LogEntry struct {
	Time    string `json:"time"`
	Message string `json:"message"`
}

// TrafficPoint holds bandwidth at a specific time.
type TrafficPoint struct {
	Time int64  `json:"t"`
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// PingSummary holds a manual probe result.
type PingSummary struct {
	RTTMs     int64
	Transport string
}

// ErrSwitchCancelled is returned by SelectNode when superseded by a newer switch, Connect, or Disconnect.
var ErrSwitchCancelled = errors.New("node switch cancelled")

// Engine coordinates GFT v3 ApexScheduler, CN/Domain Router, SOCKS5 (TCP+UDP),
// HTTP proxy, and crash-safe Windows system proxy.
type Engine struct {
	mu                   sync.RWMutex
	saveCfgMu            sync.Mutex
	portSwapMu           sync.Mutex
	cfgPath              string
	configLoadErr        string
	ruleDataDir          string
	proxyBackupPath      string
	config               ClientConfig
	state                ConnState
	lastErr              string
	sched                *gft.ApexScheduler
	activeSchedLink      *gft.Link
	connectingSched      *gft.ApexScheduler
	connectGen           uint64
	switchingNode        int
	switchingName        string
	paramStore           *gft.ParamStore
	router               *Router
	tunnelDNS            *TunnelDNSResolver
	smartCache           *smartRouteCache
	recentRoutes         *recentRouteRing
	trafficTracker       *targetTrafficTracker
	trafficStore         *trafficStore
	directCNResolveFn    DirectCNDNSFunc
	tunnelDNSResolveFn   TunnelDNSFunc
	fakeIPLookupMu       sync.RWMutex
	fakeIPLookupFn       func(net.IP) (string, bool)
	systemLookupIPFn     func(context.Context, string, string) ([]net.IP, error)
	socksSrv             *SOCKS5Server
	httpSrv              *HTTPProxyServer
	internalTunSrv       *SOCKS5Server
	internalTunAddr      string
	listenersSilenced    atomic.Bool
	onStateEventMu       sync.RWMutex
	onStateEventFn       func(eventType string, payload map[string]any)
	portBindingsMu       sync.Mutex
	portSlots            []*portBindingSlot
	sysProxyApplied      bool
	tunSuppressSysProxy  atomic.Bool
	proxyDrifted         atomic.Bool
	directDNSBypass      atomic.Bool
	sysDNSFailUntil      atomic.Int64
	enableIPv6           atomic.Bool
	blockStunBypass      atomic.Bool
	allowHTTP3           atomic.Bool
	blockAds             atomic.Bool
	lastAntiLoopTCPLogNs atomic.Int64
	lastAntiLoopUDPLogNs atomic.Int64
	antiLoopBlocked      atomic.Uint64
	chainUDPBlocked      atomic.Uint64
	lastChainUDPBlockLog atomic.Int64
	nodeHostsGen         atomic.Uint64

	activeStreamsMu   sync.Mutex
	activeStreams     map[uint64]*trackedDataStream
	nextStreamTrackID atomic.Uint64
	chainEpoch        atomic.Uint64

	chainDoHMu        sync.Mutex
	chainDoHEpoch     uint64
	chainDoHSched     *gft.ApexScheduler
	chainDoHClient    *http.Client
	chainDoHForwardFn func(ctx context.Context, query []byte, cfg ChainProxyConfig) ([]byte, error)

	failoverBadTicks  int
	lastFailoverAt    time.Time
	failoverBusy      atomic.Bool
	failoverCooldown  time.Duration
	failoverTickLimit int
	pingNodeFn        func(context.Context, int) NodePingResult
	sniRotating       atomic.Bool

	// Stats
	prevUp     uint64
	prevDown   uint64
	curUpBps   uint64
	curDownBps uint64
	pingMs     int64
	history    []TrafficPoint

	// Fixed-capacity 1000-entry rolling ring log
	logRing *LogRingBuffer

	autoConnMu      sync.Mutex
	autoConnStopCh  chan struct{}
	autoConnWakeCh  chan struct{}
	onAutoConnectFn func()

	drainingMu     sync.Mutex
	drainingScheds []*drainingScheduler
	drainSeq       atomic.Uint64

	exitMonitorMu    sync.RWMutex
	exitMonitor      ExitMonitorSnapshot
	exitProbeRunning atomic.Bool
	exitProbePending atomic.Bool
	exitProbeWake    chan struct{}

	stopStats chan struct{}
	stopOnce  sync.Once
	statsOnce sync.Once
}

type drainingScheduler struct {
	id        uint64
	sched     *gft.ApexScheduler
	nodeKey   string
	nodeName  string
	prevUp    uint64
	prevDown  uint64
	startedAt time.Time
}

// DrainingNodeInfo describes a previous node scheduler still draining active streams after a lossless switch.
type DrainingNodeInfo struct {
	ID            uint64 `json:"id"`
	NodeName      string `json:"node_name"`
	ActiveStreams int    `json:"active_streams"`
}

// ActiveStreamInfo describes a live client connection tracked by Engine for the Routes/Connections inspector.
type ActiveStreamInfo struct {
	ID        uint64 `json:"id"`
	Source    string `json:"source"`
	Target    string `json:"target"`
	Action    string `json:"action"`
	App       string `json:"app"`
	StartedAt int64  `json:"started_at"`
	DurationS int64  `json:"duration_s"`
	UpBytes   uint64 `json:"up_bytes"`
	DownBytes uint64 `json:"down_bytes"`
}

// directStreamConn adapts a direct net.Conn to gft.DataStream for Rule/Direct routing.
type directStreamConn struct {
	net.Conn
	target string
}

func (d *directStreamConn) CloseWrite() error {
	if cw, ok := d.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (d *directStreamConn) RemoteTarget() string { return d.target }

// NewEngine initializes the client engine and recovers any crash-orphaned system proxy.
func NewEngine(cfgPath string) (*Engine, error) {
	backupPath := ""
	ruleDir := ""
	trafficPath := ""
	if cfgPath != "" {
		ruleDir = filepath.Dir(cfgPath)
		backupPath = filepath.Join(ruleDir, "sysproxy_backup.json")
		trafficPath = filepath.Join(ruleDir, "traffic_stats.json")
	}

	e := &Engine{
		cfgPath:           cfgPath,
		ruleDataDir:       ruleDir,
		proxyBackupPath:   backupPath,
		state:             StateDisconnected,
		switchingNode:     -1,
		paramStore:        gft.NewParamStore(gft.DefaultParams()),
		router:            NewRouterWithDataDir(ruleDir),
		tunnelDNS:         NewTunnelDNSResolver(),
		smartCache:        newSmartRouteCache(smartRouteCacheCap),
		recentRoutes:      newRecentRouteRing(defaultRecentRouteCap),
		trafficTracker:    newTargetTrafficTracker(),
		trafficStore:      newTrafficStore(trafficPath),
		activeStreams:     make(map[uint64]*trackedDataStream),
		failoverCooldown:  60 * time.Second,
		failoverTickLimit: 3,
		history:           make([]TrafficPoint, 0, 60),
		logRing:           NewLogRingBuffer(defaultLogRingCap),
		exitProbeWake:     make(chan struct{}, 1),
		stopStats:         make(chan struct{}),
		config: ClientConfig{
			RouteMode: RouteRule,
			SocksAddr: DefaultSocksAddr,
			HTTPAddr:  DefaultHTTPAddr,
			SysProxy:  false,
		},
	}

	if cfgPath != "" {
		data, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			if !os.IsNotExist(rerr) {
				e.configLoadErr = fmt.Sprintf("read config %s: %v", cfgPath, rerr)
				e.Logf("[Config] %s", e.configLoadErr)
			}
		} else {
			data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
			if len(bytes.TrimSpace(data)) > 0 {
				if jerr := json.Unmarshal(data, &e.config); jerr != nil {
					e.configLoadErr = fmt.Sprintf("parse config %s: %v", cfgPath, jerr)
					e.Logf("[Config] %s", e.configLoadErr)
					corruptPath := cfgPath + ".corrupt"
					if _, serr := os.Stat(corruptPath); os.IsNotExist(serr) {
						_ = writeFileAtomic(corruptPath, data, 0o600)
					}
				}
			}
		}
	}

	if len(e.config.Nodes) == 0 && e.config.Link != nil {
		e.config.Nodes = []*gft.Link{e.config.Link}
		e.config.ActiveNode = 0
	}
	if e.config.ActiveNode < 0 || e.config.ActiveNode >= len(e.config.Nodes) {
		e.config.ActiveNode = 0
	}
	if len(e.config.Nodes) > 0 {
		e.config.Link = e.config.Nodes[e.config.ActiveNode]
	}
	if e.config.RouteMode == "" {
		e.config.RouteMode = RouteRule
	} else if e.config.RouteMode == RouteDirect {
		e.config.RouteMode = RouteCore
	}
	e.config.SysProxy = e.config.RouteMode != RouteCore
	e.enableIPv6.Store(e.config.EnableIPv6)
	e.router.SetEnableIPv6(e.config.EnableIPv6)
	blockStun := e.config.BlockStunBypass == nil || *e.config.BlockStunBypass
	e.blockStunBypass.Store(blockStun)
	e.router.SetBlockStunBypass(blockStun)
	e.allowHTTP3.Store(e.config.AllowHTTP3)
	e.blockAds.Store(e.config.BlockAds)
	e.router.SetBlockAds(e.config.BlockAds)
	if e.ruleDataDir != "" && e.smartCache != nil {
		e.smartCache.EnablePersistence(e.ruleDataDir)
	}
	e.mu.Lock()
	gen := e.syncRouterNodeHostsLocked()
	e.mu.Unlock()
	go e.refreshRouterNodeIPsAsync(gen)

	if active := e.activeLinkLocked(); active != nil && active.Params != nil {
		p := *active.Params
		p.SNI = ""
		p.SNIRTTMs = 0
		e.paramStore.Set(p)
	}

	if combinedRules, needFetch := e.compileCustomRulesWithFetch(e.config.CustomRules); len(combinedRules) > 0 {
		e.router.SetCustomRules(combinedRules)
		if len(needFetch) > 0 {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_, _, _ = e.RefreshRuleSets(ctx)
			}()
		}
	}

	// Defer pre-crash system-proxy recovery when an immediate auto-connect is about to run,
	// avoiding double WinINET InternetSetOptionW broadcasts (clear then immediately re-enable)
	// while preserving sysproxy_backup.json as the clean baseline.
	if !e.ShouldAutoConnect() {
		_, _ = e.RecoverSystemProxyIfDirty()
	}

	if len(e.config.TunBypassDomains) > 0 {
		kept, removed := FilterProtectedBypassDomains(e.config.TunBypassDomains)
		if len(removed) > 0 {
			e.config.TunBypassDomains = kept
			e.Logf("[Security] 已自动从 tun_bypass_domains 移除受保护风控/AI 域名: %s", strings.Join(removed, ", "))
		}
	}

	e.socksSrv = NewSOCKS5Server(e.config.SocksAddr, e)
	e.httpSrv = NewHTTPProxyServer(e.config.HTTPAddr, e)
	e.mu.Lock()
	e.sanitizeGroupsAndResidentialLocked()
	e.sanitizePortBindingsLocked()
	e.mu.Unlock()
	return e, nil
}

// RecoverSystemProxyIfDirty recovers pre-crash Windows system proxy settings if a
// leftover sysproxy_backup.json or dirty loopback proxy remains active.
func (e *Engine) RecoverSystemProxyIfDirty() (bool, error) {
	e.mu.RLock()
	backupPath := e.proxyBackupPath
	httpAddr := e.config.HTTPAddr
	e.mu.RUnlock()
	recovered, rerr := RecoverSystemProxyIfDirtyFor(backupPath, httpAddr)
	if werr := RestoreWinINETAfterTun(e.tunWinINETBackupPath()); werr != nil {
		e.Logf("WinINET/PAC recovery warning: %v", werr)
	}
	if recovered {
		if rerr == nil {
			e.Logf("Recovered pre-crash Windows system proxy settings cleanly")
		} else {
			e.Logf("System proxy recovery warning: %v", rerr)
		}
	}
	return recovered, rerr
}

func (e *Engine) activeLinkLocked() *gft.Link {
	if len(e.config.Nodes) > 0 && e.config.ActiveNode >= 0 && e.config.ActiveNode < len(e.config.Nodes) {
		return e.config.Nodes[e.config.ActiveNode]
	}
	return e.config.Link
}

// OverrideListenAddrs updates the local SOCKS5/HTTP listener addresses prior to StartServers.
func (e *Engine) OverrideListenAddrs(socksAddr, httpAddr string) {
	e.mu.Lock()
	if socksAddr != "" {
		e.config.SocksAddr = socksAddr
		e.socksSrv = NewSOCKS5Server(socksAddr, e)
	}
	if httpAddr != "" {
		e.config.HTTPAddr = httpAddr
		e.httpSrv = NewHTTPProxyServer(httpAddr, e)
	}
	e.mu.Unlock()
}

// StartServers binds and listens on local SOCKS5 and HTTP proxy ports.
func (e *Engine) StartServers() error {
	if err := e.socksSrv.Start(); err != nil {
		return fmt.Errorf("socks5 listen on %s: %w", e.config.SocksAddr, err)
	}
	e.Logf("SOCKS5 (TCP + UDP ASSOCIATE) listening on %s", e.config.SocksAddr)

	if err := e.httpSrv.Start(); err != nil {
		_ = e.socksSrv.Close()
		return fmt.Errorf("http proxy listen on %s: %w", e.config.HTTPAddr, err)
	}
	e.listenersSilenced.Store(false)
	e.Logf("HTTP proxy listening on %s", e.config.HTTPAddr)

	e.startPortBindings()
	e.statsOnce.Do(func() {
		go e.statsLoop()
		go e.exitMonitorLoop()
	})
	return nil
}

// StartServersAutoFallback starts local proxy listeners, automatically switching to an
// available idle port pair if the configured ports are already occupied by another process.
func (e *Engine) StartServersAutoFallback() error {
	firstErr := e.StartServers()
	if firstErr == nil {
		return nil
	}

	e.mu.RLock()
	origSocks := e.config.SocksAddr
	origHTTP := e.config.HTTPAddr
	e.mu.RUnlock()

	sHost := splitHostOrDefault(origSocks)
	hHost := splitHostOrDefault(origHTTP)
	candidates := [][2]int{{23457, 23456}, {25457, 25456}, {28457, 28456}, {33457, 33456}, {43457, 43456}}

	tryPair := func(sAddr, hAddr string) bool {
		if sAddr == origSocks && hAddr == origHTTP {
			return false
		}
		if IsSensitiveProxyPort(ParseAddrPort(sAddr)) || IsSensitiveProxyPort(ParseAddrPort(hAddr)) {
			return false
		}
		e.OverrideListenAddrs(sAddr, hAddr)
		if err := e.StartServers(); err == nil {
			e.Logf("端口 %s / %s 已被占用，已自动切换至空闲端口 %s / %s", origSocks, origHTTP, sAddr, hAddr)
			_ = e.SaveConfig()
			return true
		}
		return false
	}

	for _, pair := range candidates {
		sAddr := net.JoinHostPort(sHost, strconv.Itoa(pair[0]))
		hAddr := net.JoinHostPort(hHost, strconv.Itoa(pair[1]))
		if tryPair(sAddr, hAddr) {
			return nil
		}
	}

	// Ephemeral port fallback if all preset pairs are occupied
	l1, e1 := net.Listen("tcp", net.JoinHostPort(sHost, "0"))
	l2, e2 := net.Listen("tcp", net.JoinHostPort(hHost, "0"))
	if e1 == nil && e2 == nil {
		p1 := l1.Addr().(*net.TCPAddr).Port
		p2 := l2.Addr().(*net.TCPAddr).Port
		_ = l1.Close()
		_ = l2.Close()
		if p1 != p2 && tryPair(net.JoinHostPort(sHost, strconv.Itoa(p1)), net.JoinHostPort(hHost, strconv.Itoa(p2))) {
			return nil
		}
	} else {
		if l1 != nil {
			_ = l1.Close()
		}
		if l2 != nil {
			_ = l2.Close()
		}
	}

	e.OverrideListenAddrs(origSocks, origHTTP)
	return firstErr
}

func splitHostOrDefault(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return "127.0.0.1"
	}
	return host
}

// SetProxyPorts validates socksPort and httpPort, atomically pre-binds any changed
// listeners before closing old ones, persists client.json, and updates active
// Windows system proxy without overwriting sysproxy_backup.json.
func (e *Engine) SetProxyPorts(socksPort, httpPort int) error {
	if socksPort < 1024 || socksPort > 65535 {
		return fmt.Errorf("SOCKS5 端口必须在 1024-65535 之间 (%d)", socksPort)
	}
	if httpPort < 1024 || httpPort > 65535 {
		return fmt.Errorf("HTTP 端口必须在 1024-65535 之间 (%d)", httpPort)
	}
	if socksPort == httpPort {
		return fmt.Errorf("SOCKS5 与 HTTP 端口不能相同 (%d)", socksPort)
	}

	e.portSwapMu.Lock()
	defer e.portSwapMu.Unlock()

	e.mu.RLock()
	oldSocksAddr := e.config.SocksAddr
	oldHTTPAddr := e.config.HTTPAddr
	for _, b := range e.config.PortBindings {
		if b.Enabled && (b.Port == socksPort || b.Port == httpPort) {
			e.mu.RUnlock()
			return fmt.Errorf("端口 %d 已被独立节点映射占用，请先修改映射端口", b.Port)
		}
	}
	e.mu.RUnlock()

	socksHost := splitHostOrDefault(oldSocksAddr)
	httpHost := splitHostOrDefault(oldHTTPAddr)
	newSocksAddr := net.JoinHostPort(socksHost, strconv.Itoa(socksPort))
	newHTTPAddr := net.JoinHostPort(httpHost, strconv.Itoa(httpPort))

	var newSocksSrv *SOCKS5Server
	var newHTTPSrv *HTTPProxyServer
	silenced := e.listenersSilenced.Load()

	if !silenced {
		if newSocksAddr != oldSocksAddr || e.socksSrv == nil || e.socksSrv.Addr() == nil {
			newSocksSrv = NewSOCKS5Server(newSocksAddr, e)
			if err := newSocksSrv.Start(); err != nil {
				return fmt.Errorf("SOCKS5 端口 %d 已被占用或无法监听: %w", socksPort, err)
			}
		}
		if newHTTPAddr != oldHTTPAddr || e.httpSrv == nil || e.httpSrv.Addr() == nil {
			newHTTPSrv = NewHTTPProxyServer(newHTTPAddr, e)
			if err := newHTTPSrv.Start(); err != nil {
				if newSocksSrv != nil {
					_ = newSocksSrv.Close()
				}
				return fmt.Errorf("HTTP 端口 %d 已被占用或无法监听: %w", httpPort, err)
			}
		}
	}

	e.mu.Lock()
	var oldSocks *SOCKS5Server
	var oldHTTP *HTTPProxyServer
	if silenced {
		e.config.SocksAddr = newSocksAddr
		e.config.HTTPAddr = newHTTPAddr
	} else {
		if newSocksSrv != nil {
			oldSocks = e.socksSrv
			e.socksSrv = newSocksSrv
			e.config.SocksAddr = newSocksAddr
		}
		if newHTTPSrv != nil {
			oldHTTP = e.httpSrv
			e.httpSrv = newHTTPSrv
			e.config.HTTPAddr = newHTTPAddr
		}
	}
	connected := e.state == StateConnected
	routeMode := e.config.RouteMode
	e.mu.Unlock()

	if oldSocks != nil {
		_ = oldSocks.Close()
	}
	if oldHTTP != nil {
		_ = oldHTTP.Close()
	}

	if err := e.SaveConfig(); err != nil {
		e.Logf("SaveConfig warning after port swap: %v", err)
	}

	if !silenced && connected && routeMode != RouteCore && !e.tunSuppressSysProxy.Load() {
		if err := UpdateSystemProxyBackupApplied(e.proxyBackupPath, newHTTPAddr); err != nil {
			e.Logf("Failed to update proxy backup applied addr to %s: %v", newHTTPAddr, err)
		}
		if err := SetSystemProxy(newHTTPAddr, true); err != nil {
			_ = UpdateSystemProxyBackupApplied(e.proxyBackupPath, oldHTTPAddr)
			e.Logf("Failed to refresh system proxy to %s: %v", newHTTPAddr, err)
		} else {
			e.mu.Lock()
			e.sysProxyApplied = true
			e.mu.Unlock()
			e.Logf("System proxy smoothly switched to %s", newHTTPAddr)
		}
	}

	e.emitStateEvent("config_changed", map[string]any{
		"field":            "local_proxy",
		"http_port":        httpPort,
		"socks_port":       socksPort,
		"listeners_active": !silenced,
	})
	e.Logf("Proxy ports hot-swapped cleanly: SOCKS5 %s / HTTP %s (listeners_active=%v)", newSocksAddr, newHTTPAddr, !silenced)
	return nil
}

func cloneLink(l *gft.Link) *gft.Link {
	if l == nil {
		return nil
	}
	cp := *l
	if l.Params != nil {
		p := *l.Params
		cp.Params = &p
	}
	return &cp
}

func (e *Engine) cloneClientConfigLocked() ClientConfig {
	cp := e.config
	cp.Link = cloneLink(e.config.Link)
	if len(e.config.Nodes) > 0 {
		cp.Nodes = make([]*gft.Link, len(e.config.Nodes))
		for i, n := range e.config.Nodes {
			cp.Nodes[i] = cloneLink(n)
		}
	} else {
		cp.Nodes = nil
	}
	if len(e.config.CustomRules) > 0 {
		cp.CustomRules = append([]string(nil), e.config.CustomRules...)
	} else {
		cp.CustomRules = nil
	}
	if len(e.config.NodeGroups) > 0 {
		cp.NodeGroups = append([]string(nil), e.config.NodeGroups...)
	} else {
		cp.NodeGroups = nil
	}
	if len(e.config.ResidentialNodes) > 0 {
		cp.ResidentialNodes = make([]ResidentialNode, len(e.config.ResidentialNodes))
		for i, rn := range e.config.ResidentialNodes {
			if rn.BlockUDP != nil {
				v := *rn.BlockUDP
				rn.BlockUDP = &v
			}
			cp.ResidentialNodes[i] = rn
		}
	} else {
		cp.ResidentialNodes = nil
	}
	if e.config.ChainProxy != nil {
		c := *e.config.ChainProxy
		if e.config.ChainProxy.BlockUDP != nil {
			v := *e.config.ChainProxy.BlockUDP
			c.BlockUDP = &v
		}
		cp.ChainProxy = &c
	}
	if e.config.CloseToTray != nil {
		v := *e.config.CloseToTray
		cp.CloseToTray = &v
	}
	if e.config.BlockStunBypass != nil {
		v := *e.config.BlockStunBypass
		cp.BlockStunBypass = &v
	}
	if len(e.config.Gateway) > 0 {
		cp.Gateway = append(json.RawMessage(nil), e.config.Gateway...)
	}
	return cp
}

// ConfigLoadError returns any startup config read/parse error recorded by NewEngine.
func (e *Engine) ConfigLoadError() string {
	e.mu.RLock()
	msg := e.configLoadErr
	e.mu.RUnlock()
	return msg
}

// SaveConfig writes an immutable, deep-copied snapshot of client configuration atomically to disk.
func (e *Engine) SaveConfig() error {
	e.saveCfgMu.Lock()
	defer e.saveCfgMu.Unlock()

	e.mu.RLock()
	cfgPath := e.cfgPath
	if cfgPath == "" {
		e.mu.RUnlock()
		return nil
	}
	cfgCopy := e.cloneClientConfigLocked()
	e.mu.RUnlock()

	b, err := json.MarshalIndent(cfgCopy, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(cfgPath, b, 0o600)
}

// SetLink replaces or sets the active node.
func (e *Engine) SetLink(l *gft.Link) error {
	e.mu.Lock()
	if l != nil {
		if len(e.config.Nodes) == 0 {
			e.config.Nodes = []*gft.Link{l}
			e.config.ActiveNode = 0
		} else {
			e.config.Nodes[e.config.ActiveNode] = l
		}
		e.config.Link = l
		if l.Params != nil {
			p := *l.Params
			p.SNI = ""
			p.SNIRTTMs = 0
			e.paramStore.Set(p)
		}
		gen := e.syncRouterNodeHostsLocked()
		e.mu.Unlock()
		go e.refreshRouterNodeIPsAsync(gen)
		return e.SaveConfig()
	}
	e.mu.Unlock()
	return e.SaveConfig()
}

// ImportLink adds (or updates duplicate host:port:psk) a gft3/gft2 node link and selects it.
func (e *Engine) ImportLink(uri string, switchTo bool) (int, error) {
	return e.ImportLinkToGroup(uri, switchTo, "")
}

// ImportLinkToGroup adds (or updates duplicate host:port:psk) a node link and optionally assigns it to a group.
func (e *Engine) ImportLinkToGroup(uri string, switchTo bool, group string) (int, error) {
	link, err := gft.ParseLink(uri)
	if err != nil {
		return -1, err
	}
	if link.Remark == "" {
		link.Remark = fmt.Sprintf("%s:%d", link.Host, link.Port)
	}
	cleanGroup := strings.TrimSpace(group)
	if cleanGroup == "全部" || cleanGroup == "家宽" {
		cleanGroup = ""
	}
	if cleanGroup != "" {
		link.Group = cleanGroup
	}
	e.mu.Lock()
	if cleanGroup != "" {
		e.ensureNodeGroupLocked(cleanGroup)
	}
	idx := -1
	for i, existing := range e.config.Nodes {
		if existing != nil && existing.Host == link.Host && existing.Port == link.Port && existing.PSK == link.PSK {
			if cleanGroup == "" && existing.Group != "" {
				link.Group = existing.Group
			}
			if link.MonthlyQuotaGB == 0 && existing.MonthlyQuotaGB > 0 {
				link.MonthlyQuotaGB = existing.MonthlyQuotaGB
			}
			e.config.Nodes[i] = link
			idx = i
			break
		}
	}
	if idx < 0 {
		e.config.Nodes = append(e.config.Nodes, link)
		idx = len(e.config.Nodes) - 1
	}
	if switchTo || len(e.config.Nodes) == 1 {
		e.config.ActiveNode = idx
		e.config.Link = link
		if link.Params != nil {
			p := *link.Params
			p.SNI = ""
			p.SNIRTTMs = 0
			e.paramStore.Set(p)
		}
	}
	gen := e.syncRouterNodeHostsLocked()
	e.mu.Unlock()
	go e.refreshRouterNodeIPsAsync(gen)
	if err := e.SaveConfig(); err != nil {
		return idx, err
	}
	e.Logf("Imported node #%d: %s (%s:%d)", idx+1, link.Remark, link.Host, link.Port)
	return idx, nil
}

func sliceIndexLink(nodes []*gft.Link, target *gft.Link) int {
	for i, n := range nodes {
		if n == target {
			return i
		}
	}
	return -1
}

// SelectNode switches active node losslessly (make-before-break when already connected):
// the existing tunnel stays up until the new node's handshake succeeds, keeping system proxy
// untouched and rolling back cleanly to the working node if the new node fails to connect.
func (e *Engine) SelectNode(idx int) error {
	e.mu.Lock()
	e.failoverBadTicks = 0
	if idx < 0 || idx >= len(e.config.Nodes) || e.config.Nodes[idx] == nil {
		e.mu.Unlock()
		return errors.New("node index out of range")
	}
	targetLink := e.config.Nodes[idx]
	targetName := targetLink.Remark
	if targetName == "" {
		targetName = fmt.Sprintf("%s:%d", targetLink.Host, targetLink.Port)
	}
	wasConnected := e.state == StateConnected || e.state == StateConnecting
	activeSched := e.sched
	oldConnSched := e.connectingSched

	if !wasConnected {
		e.connectGen++
		e.connectingSched = nil
		e.switchingNode = -1
		e.switchingName = ""
		if e.state == StateError {
			e.state = StateDisconnected
		}
		e.lastErr = ""
		e.config.ActiveNode = idx
		e.config.Link = targetLink
		p := gft.DefaultParams()
		if targetLink.Params != nil && targetLink.Params.Validate() == nil {
			p = *targetLink.Params
		}
		p.SNI = ""
		p.SNIRTTMs = 0
		e.paramStore.Set(p)
		e.mu.Unlock()
		if oldConnSched != nil && oldConnSched != activeSched {
			go oldConnSched.Close()
		}
		e.Logf("Switched active node to #%d (%s)", idx+1, targetName)
		return e.SaveConfig()
	}

	// Only skip if already connected to the exact same link object AND no pending switch needs cancellation.
	if idx == e.config.ActiveNode && e.state == StateConnected && activeSched != nil && e.activeSchedLink == targetLink && oldConnSched == nil {
		e.mu.Unlock()
		return e.SaveConfig()
	}

	// Clicking the currently active node while another switch handshake is in flight cancels the pending switch.
	if idx == e.config.ActiveNode && e.state == StateConnected && activeSched != nil && e.activeSchedLink == targetLink && oldConnSched != nil {
		e.connectGen++
		e.connectingSched = nil
		e.switchingNode = -1
		e.switchingName = ""
		e.lastErr = ""
		e.mu.Unlock()
		if oldConnSched != activeSched {
			go oldConnSched.Close()
		}
		e.Logf("Cancelled pending node switch; kept #%d (%s) active", idx+1, targetName)
		return nil
	}

	targetParams := gft.DefaultParams()
	if targetLink.Params != nil && targetLink.Params.Validate() == nil {
		targetParams = *targetLink.Params
	} else {
		targetParams = e.paramStore.Get()
	}
	targetParams.SNI = ""
	targetParams.SNIRTTMs = 0
	nextStore := gft.NewParamStore(targetParams)
	newSched := gft.NewApexScheduler(targetLink, nextStore, gft.EffectivePoolSize(), e.Logf)

	e.connectGen++
	gen := e.connectGen
	e.connectingSched = newSched
	e.switchingNode = idx
	e.switchingName = targetName
	e.lastErr = ""
	e.mu.Unlock()

	if oldConnSched != nil && oldConnSched != activeSched {
		go oldConnSched.Close()
	}

	if activeSched != nil {
		e.Logf("Hot-switching to #%d (%s:%d) without dropping current tunnel...", idx+1, targetLink.Host, targetLink.Port)
	} else {
		e.Logf("Connecting to #%d (%s:%d)...", idx+1, targetLink.Host, targetLink.Port)
	}

	if err := newSched.Start(8 * time.Second); err != nil {
		newSched.Close()
		e.mu.Lock()
		if e.connectingSched == newSched {
			e.connectingSched = nil
		}
		superseded := e.connectGen != gen || e.state == StateDisconnected
		if e.connectGen == gen {
			e.switchingNode = -1
			e.switchingName = ""
		}
		keptActive := !superseded && e.sched != nil
		if !superseded && !keptActive {
			if curIdx := sliceIndexLink(e.config.Nodes, targetLink); curIdx >= 0 {
				e.config.ActiveNode = curIdx
				e.config.Link = targetLink
			}
			e.state = StateError
			e.lastErr = err.Error()
		}
		e.mu.Unlock()
		if superseded {
			return ErrSwitchCancelled
		}
		if keptActive {
			e.Logf("Node #%d (%s) handshake failed (%v); kept existing tunnel active", idx+1, targetName, err)
			return fmt.Errorf("目标节点 %s 连接失败，已保留原节点连接: %w", targetName, err)
		}
		return err
	}

	st := newSched.Stats()
	e.mu.Lock()
	if e.connectingSched == newSched {
		e.connectingSched = nil
	}
	newIdx := sliceIndexLink(e.config.Nodes, targetLink)
	if e.connectGen != gen || e.state == StateDisconnected || newIdx < 0 {
		if e.connectGen == gen {
			e.switchingNode = -1
			e.switchingName = ""
		}
		e.mu.Unlock()
		newSched.Close()
		return ErrSwitchCancelled
	}
	prevSched := e.sched
	prevLink := e.activeSchedLink
	var prevSchedUp, prevSchedDown uint64
	if prevSched != nil {
		_, _ = e.sampleActiveTrafficLocked()
		prevSchedUp = e.prevUp
		prevSchedDown = e.prevDown
	}
	e.sched = newSched
	e.activeSchedLink = targetLink
	e.state = StateConnected
	e.lastErr = ""
	e.pingMs = st.RTTMs
	if e.trafficStore != nil && (st.TotalUp > 0 || st.TotalDown > 0) {
		tk, tn := linkTrafficIdentity(targetLink)
		e.trafficStore.Add(tk, tn, st.TotalUp, st.TotalDown)
	}
	e.prevUp = st.TotalUp
	e.prevDown = st.TotalDown
	e.switchingNode = -1
	e.switchingName = ""
	e.config.ActiveNode = newIdx
	e.config.Link = targetLink
	e.config.AutoConnect = true
	e.paramStore = nextStore
	sniOld, sniNew, sniNode, sniChanged := e.syncLiveSNILocked()
	mode := e.config.RouteMode
	httpAddr := e.config.HTTPAddr
	e.config.SysProxy = mode != RouteCore
	needSysProxy := mode != RouteCore && !e.sysProxyApplied && !e.tunSuppressSysProxy.Load()
	e.mu.Unlock()

	if sniChanged {
		e.Logf("Synced rotated server SNI for %s: %s -> %s", sniNode, sniOld, sniNew)
	}
	if err := e.SaveConfig(); err != nil {
		e.Logf("SaveConfig warning after lossless node switch: %v", err)
	}
	e.clearExitMonitor()
	e.triggerExitMonitorProbe()
	e.emitStateEvent("node_changed", map[string]any{"active_node": idx})
	if needSysProxy {
		if serr := EnableSystemProxyWithBackup(httpAddr, e.proxyBackupPath); serr != nil {
			e.Logf("Failed to enable system proxy: %v", serr)
		} else {
			e.mu.Lock()
			e.sysProxyApplied = true
			e.mu.Unlock()
		}
	}

	if e.smartCache != nil {
		e.smartCache.BumpNetGen()
	}

	if prevSched != nil && prevSched != newSched {
		prevKey, prevName := linkTrafficIdentity(prevLink)
		if prevName == "" {
			prevName = "previous"
		}
		e.enqueueDrainingScheduler(prevSched, prevKey, prevName, prevSchedUp, prevSchedDown)
	}

	e.Logf("Losslessly switched to #%d (%s) via [%s] (RTT=%dms)", newIdx+1, targetName, st.Mode, st.RTTMs)
	return nil
}

func (e *Engine) enqueueDrainingScheduler(old *gft.ApexScheduler, nodeKey, nodeName string, prevUp, prevDown uint64) {
	if old == nil {
		return
	}
	if old.Stats().ActiveStreams <= 0 {
		go old.Close()
		return
	}
	ds := &drainingScheduler{
		id:        e.drainSeq.Add(1),
		sched:     old,
		nodeKey:   nodeKey,
		nodeName:  nodeName,
		prevUp:    prevUp,
		prevDown:  prevDown,
		startedAt: time.Now(),
	}
	e.drainingMu.Lock()
	e.drainingScheds = append(e.drainingScheds, ds)
	count := len(e.drainingScheds)
	e.drainingMu.Unlock()
	if count >= 8 {
		e.Logf("[Switch] %d previous nodes still draining active streams; disconnect idle legacy nodes if needed", count)
	}
	go e.monitorDrainingScheduler(ds)
}

func (e *Engine) monitorDrainingScheduler(ds *drainingScheduler) {
	t := time.NewTicker(150 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-e.stopStats:
			return
		case <-t.C:
			e.drainingMu.Lock()
			stillPresent := false
			for _, cur := range e.drainingScheds {
				if cur == ds {
					stillPresent = true
					break
				}
			}
			e.drainingMu.Unlock()
			if !stillPresent {
				return
			}
			if ds.sched.Stats().ActiveStreams <= 0 {
				e.drainingMu.Lock()
				e.sampleSingleDrainingLocked(ds)
				e.drainingMu.Unlock()
				e.removeDrainingScheduler(ds)
				ds.sched.Close()
				return
			}
		}
	}
}

func (e *Engine) removeDrainingScheduler(ds *drainingScheduler) {
	e.drainingMu.Lock()
	kept := e.drainingScheds[:0]
	for _, cur := range e.drainingScheds {
		if cur != ds {
			kept = append(kept, cur)
		}
	}
	e.drainingScheds = kept
	e.drainingMu.Unlock()
}

// DrainingNodes returns previous node schedulers still keeping pre-switch streams alive.
func (e *Engine) DrainingNodes() []DrainingNodeInfo {
	e.drainingMu.Lock()
	snap := append([]*drainingScheduler(nil), e.drainingScheds...)
	e.drainingMu.Unlock()
	if len(snap) == 0 {
		return nil
	}
	out := make([]DrainingNodeInfo, 0, len(snap))
	for _, ds := range snap {
		st := ds.sched.Stats()
		if st.ActiveStreams <= 0 {
			continue
		}
		out = append(out, DrainingNodeInfo{
			ID:            ds.id,
			NodeName:      ds.nodeName,
			ActiveStreams: st.ActiveStreams,
		})
	}
	return out
}

// DisconnectDrainingNode closes a specific draining scheduler (or all when id == 0).
func (e *Engine) DisconnectDrainingNode(id uint64) bool {
	e.drainingMu.Lock()
	var toClose []*drainingScheduler
	kept := e.drainingScheds[:0]
	for _, ds := range e.drainingScheds {
		if id == 0 || ds.id == id {
			e.sampleSingleDrainingLocked(ds)
			toClose = append(toClose, ds)
		} else {
			kept = append(kept, ds)
		}
	}
	e.drainingScheds = kept
	e.drainingMu.Unlock()
	for _, ds := range toClose {
		ds.sched.Close()
	}
	return len(toClose) > 0
}

// DeleteNode deletes a saved node by index without corrupting ActiveNode ordering.
func (e *Engine) DeleteNode(idx int) error {
	e.mu.Lock()
	if idx < 0 || idx >= len(e.config.Nodes) {
		e.mu.Unlock()
		return errors.New("node index out of range")
	}
	wasActive := idx == e.config.ActiveNode
	var cancelConnSched *gft.ApexScheduler
	e.config.Nodes = append(e.config.Nodes[:idx], e.config.Nodes[idx+1:]...)
	if len(e.config.Nodes) == 0 {
		e.config.ActiveNode = 0
		e.config.Link = nil
		e.config.AutoConnect = false
		e.switchingNode = -1
		e.switchingName = ""
	} else {
		if idx < e.config.ActiveNode {
			e.config.ActiveNode--
		}
		if e.config.ActiveNode >= len(e.config.Nodes) {
			e.config.ActiveNode = len(e.config.Nodes) - 1
		}
		e.config.Link = e.config.Nodes[e.config.ActiveNode]
		if e.switchingNode == idx {
			e.connectGen++
			e.switchingNode = -1
			e.switchingName = ""
			cancelConnSched = e.connectingSched
			e.connectingSched = nil
		} else if idx < e.switchingNode {
			e.switchingNode--
		}
	}
	for i := range e.config.ResidentialNodes {
		if e.config.ResidentialNodes[i].FrontNodeIdx == idx {
			e.config.ResidentialNodes[i].FrontNodeIdx = -1
		} else if e.config.ResidentialNodes[i].FrontNodeIdx > idx {
			e.config.ResidentialNodes[i].FrontNodeIdx--
		}
	}
	gen := e.syncRouterNodeHostsLocked()
	e.mu.Unlock()
	go e.refreshRouterNodeIPsAsync(gen)
	if cancelConnSched != nil {
		go cancelConnSched.Close()
	}
	if wasActive {
		e.Disconnect()
	}
	e.syncPortBindingsAfterNodeDelete(idx)
	return e.SaveConfig()
}

// RenameNode updates the display remark of a saved node by index and persists config.
func (e *Engine) RenameNode(idx int, remark string) error {
	clean := strings.TrimSpace(remark)
	if runes := []rune(clean); len(runes) > 64 {
		clean = string(runes[:64])
	}
	e.mu.Lock()
	if idx < 0 || idx >= len(e.config.Nodes) {
		e.mu.Unlock()
		return errors.New("node index out of range")
	}
	n := e.config.Nodes[idx]
	if clean == "" && n != nil {
		clean = fmt.Sprintf("%s:%d", n.Host, n.Port)
	}
	if n != nil {
		n.Remark = clean
	}
	if idx == e.config.ActiveNode && e.config.Link != nil {
		e.config.Link.Remark = clean
	}
	if idx == e.switchingNode {
		e.switchingName = clean
	}
	e.mu.Unlock()
	e.Logf("Renamed node #%d -> %s", idx+1, clean)
	return e.SaveConfig()
}

// SetRouteMode sets the unified routing/proxy mode ("rule", "global", "core"; legacy "direct" -> "core").
func (e *Engine) SetRouteMode(mode RouteMode) error {
	if mode == RouteDirect {
		mode = RouteCore
	}
	switch mode {
	case RouteRule, RouteGlobal, RouteCore:
	default:
		return fmt.Errorf("invalid route mode: %q", mode)
	}
	e.mu.Lock()
	e.config.RouteMode = mode
	wantSysProxy := mode != RouteCore
	e.config.SysProxy = wantSysProxy
	connected := e.state == StateConnected
	httpAddr := e.config.HTTPAddr
	wasApplied := e.sysProxyApplied
	e.mu.Unlock()

	if connected {
		if wantSysProxy && !e.tunSuppressSysProxy.Load() {
			if err := EnableSystemProxyWithBackup(httpAddr, e.proxyBackupPath); err != nil {
				e.Logf("Failed to enable system proxy: %v", err)
			} else {
				e.mu.Lock()
				e.sysProxyApplied = true
				e.mu.Unlock()
				e.Logf("System proxy enabled (%s)", httpAddr)
			}
		} else if wasApplied {
			_ = DisableAndRestoreSystemProxy(e.proxyBackupPath)
			e.mu.Lock()
			e.sysProxyApplied = false
			e.mu.Unlock()
			e.Logf("Core mode: system proxy restored cleanly (ports listening)")
		}
	}

	e.Logf("Route mode changed to: %s", mode)
	err := e.SaveConfig()
	e.emitStateEvent("route_changed", map[string]any{"route_mode": string(mode)})
	return err
}

// SetOnStateEvent registers a callback fired on route, node, TUN, exit, or config changes.
func (e *Engine) SetOnStateEvent(fn func(eventType string, payload map[string]any)) {
	e.onStateEventMu.Lock()
	e.onStateEventFn = fn
	e.onStateEventMu.Unlock()
}

func (e *Engine) emitStateEvent(eventType string, payload map[string]any) {
	e.onStateEventMu.RLock()
	fn := e.onStateEventFn
	e.onStateEventMu.RUnlock()
	if fn != nil {
		fn(eventType, payload)
	}
}

// SetInternalTunSocksListener mounts a SOCKS5 server on an internal non-TCP listener
// (e.g. a restricted Windows Named Pipe) so Zero-Listener TUN mode works without TCP ports.
func (e *Engine) SetInternalTunSocksListener(ln net.Listener, addr string) error {
	srv := newSOCKS5ServerWithBackend(addr, e)
	if err := srv.ServeListener(ln); err != nil {
		return err
	}
	e.mu.Lock()
	prev := e.internalTunSrv
	e.internalTunSrv = srv
	e.internalTunAddr = addr
	e.mu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}
	return nil
}

// TunUpstreamAddr returns the internal pipe upstream address when mounted, otherwise SocksListenAddr().
func (e *Engine) TunUpstreamAddr() string {
	e.mu.RLock()
	addr := e.internalTunAddr
	e.mu.RUnlock()
	if addr != "" {
		return addr
	}
	return e.SocksListenAddr()
}

// ListenersActive reports whether local TCP HTTP/SOCKS5 proxy listeners are currently bound.
func (e *Engine) ListenersActive() bool {
	if e.listenersSilenced.Load() {
		return false
	}
	e.mu.RLock()
	sSrv := e.socksSrv
	hSrv := e.httpSrv
	e.mu.RUnlock()
	return (sSrv != nil && sSrv.Addr() != nil) || (hSrv != nil && hSrv.Addr() != nil)
}

// LocalProxyStatus returns the local proxy port and listener state summary.
func (e *Engine) LocalProxyStatus() LocalProxyStatus {
	e.mu.RLock()
	sAddr := e.config.SocksAddr
	hAddr := e.config.HTTPAddr
	sSrv := e.socksSrv
	hSrv := e.httpSrv
	e.mu.RUnlock()
	active := !e.listenersSilenced.Load() && ((sSrv != nil && sSrv.Addr() != nil) || (hSrv != nil && hSrv.Addr() != nil))
	return LocalProxyStatus{
		HTTPPort:         ParseAddrPort(hAddr),
		SocksPort:        ParseAddrPort(sAddr),
		MixedPort:        0,
		ListenersActive:  active,
		SilenceSupported: true,
	}
}

// SetLocalProxyListenersEnabled closes (false) or restores (true) all local TCP proxy listeners
// (HTTP, SOCKS5, and per-node port bindings) without affecting the internal TUN pipe upstream.
func (e *Engine) SetLocalProxyListenersEnabled(enabled bool) error {
	e.portSwapMu.Lock()
	defer e.portSwapMu.Unlock()

	if !enabled {
		if e.listenersSilenced.Load() {
			return nil
		}
		e.mu.Lock()
		sSrv := e.socksSrv
		hSrv := e.httpSrv
		httpAddr := e.config.HTTPAddr
		wasApplied := e.sysProxyApplied
		e.sysProxyApplied = false
		e.mu.Unlock()

		if wasApplied {
			_ = DisableAndRestoreSystemProxyFor(e.proxyBackupPath, httpAddr)
		}
		if sSrv != nil {
			_ = sSrv.Close()
		}
		if hSrv != nil {
			_ = hSrv.Close()
		}
		e.closePortBindings()
		e.listenersSilenced.Store(true)
		e.Logf("[Security] 纯 TUN 静音模式已开启：本地 HTTP/SOCKS 监听端口已全部关闭")
		e.emitStateEvent("config_changed", map[string]any{
			"field":            "local_proxy",
			"listeners_active": false,
		})
		return nil
	}

	if !e.listenersSilenced.Load() && e.ListenersActive() {
		return nil
	}
	e.mu.RLock()
	socksAddr := e.config.SocksAddr
	httpAddr := e.config.HTTPAddr
	connected := e.state == StateConnected
	routeMode := e.config.RouteMode
	e.mu.RUnlock()

	newSocks := NewSOCKS5Server(socksAddr, e)
	if err := newSocks.Start(); err != nil {
		return fmt.Errorf("恢复 SOCKS5 监听 %s 失败: %w", socksAddr, err)
	}
	newHTTP := NewHTTPProxyServer(httpAddr, e)
	if err := newHTTP.Start(); err != nil {
		_ = newSocks.Close()
		return fmt.Errorf("恢复 HTTP 监听 %s 失败: %w", httpAddr, err)
	}
	e.mu.Lock()
	e.socksSrv = newSocks
	e.httpSrv = newHTTP
	e.mu.Unlock()
	e.listenersSilenced.Store(false)
	e.startPortBindings()

	if connected && routeMode != RouteCore && !e.tunSuppressSysProxy.Load() {
		if err := EnableSystemProxyWithBackup(httpAddr, e.proxyBackupPath); err == nil {
			e.mu.Lock()
			e.sysProxyApplied = true
			e.mu.Unlock()
		}
	}
	e.Logf("[Security] 本地代理监听已恢复: SOCKS5 %s / HTTP %s", socksAddr, httpAddr)
	e.emitStateEvent("config_changed", map[string]any{
		"field":            "local_proxy",
		"listeners_active": true,
	})
	return nil
}

// tunWinINETBackupPath returns the backup file path used when suspending WinINET/PAC for TUN.
func (e *Engine) tunWinINETBackupPath() string {
	if e.ruleDataDir == "" {
		return ""
	}
	return filepath.Join(e.ruleDataDir, "tun_wininet_backup.json")
}

// SocksListenAddr returns the live SOCKS5 listener address (falling back to config.SocksAddr).
func (e *Engine) SocksListenAddr() string {
	e.mu.RLock()
	srv := e.socksSrv
	cfgAddr := e.config.SocksAddr
	e.mu.RUnlock()
	if srv != nil {
		if a := srv.Addr(); a != nil {
			return a.String()
		}
	}
	return cfgAddr
}

// TunConfig returns the saved desktop TUN configuration (strict route defaults to true).
func (e *Engine) TunConfig() (enabled bool, mtu int, strictRoute bool, bypassDomains []string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	mtu = e.config.TunMTU
	if mtu < 576 || mtu > 9000 {
		mtu = 1500
	}
	strict := e.config.TunStrictRoute == nil || *e.config.TunStrictRoute
	domains := append([]string(nil), e.config.TunBypassDomains...)
	return e.config.TunEnabled, mtu, strict, domains
}

// SetTunConfig persists desktop TUN preferences to client config.
func (e *Engine) SetTunConfig(enabled bool, mtu int, strictRoute bool, bypassDomains []string) error {
	if mtu < 576 || mtu > 9000 {
		mtu = 1500
	}
	if err := ValidateBypassDomains(bypassDomains); err != nil {
		e.Logf("[Security] 拒绝非法的 tun_bypass_domains 配置: %v", err)
		return err
	}
	clean := make([]string, 0, len(bypassDomains))
	for _, d := range bypassDomains {
		d = strings.TrimSpace(strings.ToLower(d))
		if d != "" {
			clean = append(clean, d)
		}
	}
	sr := strictRoute
	e.mu.Lock()
	e.config.TunEnabled = enabled
	e.config.TunMTU = mtu
	e.config.TunStrictRoute = &sr
	e.config.TunBypassDomains = clean
	e.mu.Unlock()
	err := e.SaveConfig()
	e.emitStateEvent("config_changed", map[string]any{
		"field":            "tun_config",
		"tun_enabled":      enabled,
		"tun_strict_route": strictRoute,
	})
	return err
}

// TunStack returns the configured TUN protocol stack ("mixed", "gvisor", "system"), defaulting to "mixed".
func (e *Engine) TunStack() string {
	e.mu.RLock()
	s := strings.ToLower(strings.TrimSpace(e.config.TunStack))
	e.mu.RUnlock()
	switch s {
	case "gvisor", "system", "mixed":
		return s
	default:
		return "mixed"
	}
}

// TunExcludeCIDRs returns user-configured route-exclude CIDRs for desktop TUN mode.
func (e *Engine) TunExcludeCIDRs() []string {
	e.mu.RLock()
	out := append([]string(nil), e.config.TunExcludeCIDRs...)
	e.mu.RUnlock()
	return out
}

// SetTunAdvanced persists TUN stack mode ("mixed"/"gvisor"/"system") and route-exclude CIDRs.
func (e *Engine) SetTunAdvanced(stack string, excludeCIDRs []string) error {
	s := strings.ToLower(strings.TrimSpace(stack))
	switch s {
	case "gvisor", "system", "mixed":
	default:
		s = "mixed"
	}
	clean := make([]string, 0, len(excludeCIDRs))
	for _, c := range excludeCIDRs {
		c = strings.TrimSpace(c)
		if c != "" {
			clean = append(clean, c)
		}
	}
	e.mu.Lock()
	e.config.TunStack = s
	e.config.TunExcludeCIDRs = clean
	e.mu.Unlock()
	return e.SaveConfig()
}

// ExternalTunActive reports whether an external desktop TUN adapter is currently active.
func (e *Engine) ExternalTunActive() bool {
	return e.tunSuppressSysProxy.Load()
}

// SetExternalTunActive coordinates Engine's DNS bypass and WinINET system proxy state
// with an external desktop TUN adapter (KestrelMaxService).
func (e *Engine) SetExternalTunActive(active bool) {
	prev := e.tunSuppressSysProxy.Swap(active)
	e.SetDirectDNSBypass(active)

	e.mu.RLock()
	connected := e.state == StateConnected
	mode := e.config.RouteMode
	httpAddr := e.config.HTTPAddr
	wasApplied := e.sysProxyApplied
	e.mu.RUnlock()

	wininetBak := e.tunWinINETBackupPath()
	if active {
		if wasApplied {
			_ = DisableAndRestoreSystemProxyFor(e.proxyBackupPath, httpAddr)
			e.mu.Lock()
			e.sysProxyApplied = false
			e.mu.Unlock()
			e.Logf("[TUN] System proxy suspended while TUN is active")
		}
		if err := SuspendWinINETForTun(wininetBak); err != nil {
			e.Logf("[TUN] Suspend WinINET/PAC warning: %v", err)
		}
		if !prev {
			e.triggerExitMonitorProbe()
			e.emitStateEvent("tun_changed", map[string]any{"tun_active": true})
		}
		return
	}

	if prev && e.listenersSilenced.Load() {
		if err := e.SetLocalProxyListenersEnabled(true); err != nil {
			e.Logf("[TUN] Failed to restore silenced local proxy listeners: %v", err)
		}
	}

	if err := RestoreWinINETAfterTun(wininetBak); err != nil {
		e.Logf("[TUN] Restore WinINET/PAC warning: %v", err)
	}

	if connected && mode != RouteCore && !wasApplied && !e.listenersSilenced.Load() {
		if err := EnableSystemProxyWithBackup(httpAddr, e.proxyBackupPath); err != nil {
			e.Logf("Failed to restore system proxy after TUN stopped: %v", err)
		} else {
			e.mu.Lock()
			e.sysProxyApplied = true
			e.mu.Unlock()
			e.Logf("[TUN] System proxy restored (%s)", httpAddr)
		}
	}
	if prev {
		e.triggerExitMonitorProbe()
		e.emitStateEvent("tun_changed", map[string]any{"tun_active": false})
	}
}

// IsConnected returns whether the tunnel is active.
func (e *Engine) IsConnected() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state == StateConnected && e.sched != nil
}

// ShouldAutoConnect reports whether the previous desktop session ended with an active tunnel
// and an active node is configured to automatically resume on startup.
func (e *Engine) ShouldAutoConnect() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.AutoConnect && e.activeLinkLocked() != nil
}

// SetAutoConnect updates whether future startups should automatically reconnect the tunnel/proxy.
func (e *Engine) SetAutoConnect(on bool) error {
	e.mu.Lock()
	changed := e.config.AutoConnect != on
	e.config.AutoConnect = on
	e.mu.Unlock()
	if changed {
		return e.SaveConfig()
	}
	return nil
}

// CloseToTray reports whether clicking the window close button minimizes to the tray (default true)
// rather than exiting Kestrel Pro completely.
func (e *Engine) CloseToTray() bool {
	e.mu.RLock()
	v := e.config.CloseToTray
	e.mu.RUnlock()
	return v == nil || *v
}

// SetCloseToTray configures whether closing the main window minimizes to tray or exits the app.
func (e *Engine) SetCloseToTray(toTray bool) error {
	e.mu.Lock()
	val := toTray
	e.config.CloseToTray = &val
	e.mu.Unlock()
	if toTray {
		e.Logf("主窗口关闭行为已设为: 缩小到右下角托盘")
	} else {
		e.Logf("主窗口关闭行为已设为: 直接退出全部关闭")
	}
	return e.SaveConfig()
}

// RouteDecision decides whether hostport should bypass or traverse GhostFrame,
// running a 350ms CN DNS GeoIP probe only for unknown candidate domains in Rule mode.
func (e *Engine) RouteDecision(hostport string) RouteAction {
	act, _, _ := e.DecideSmartRoute(hostport, hostport)
	return act
}

// TunnelDNS returns the client's encrypted over-tunnel DNS LRU resolver.
func (e *Engine) TunnelDNS() *TunnelDNSResolver { return e.tunnelDNS }

// SetRuleDataDir sets the directory used to persist and load hot-updated rules_bundle.zlib.
func (e *Engine) SetRuleDataDir(dir string) {
	clean := strings.TrimSpace(dir)
	e.mu.Lock()
	e.ruleDataDir = clean
	e.mu.Unlock()
	if clean != "" {
		if b := LoadCompactRuleBundleFromDir(clean); b != nil && b.Source == "local" {
			e.router.SetCompactBundle(b)
			if e.smartCache != nil {
				e.smartCache.Clear()
			}
		}
		if e.smartCache != nil {
			e.smartCache.EnablePersistence(clean)
		}
		e.mu.RLock()
		customLines := append([]string(nil), e.config.CustomRules...)
		e.mu.RUnlock()
		if len(customLines) > 0 {
			if combined, _ := e.compileCustomRulesWithFetch(customLines); len(combined) > 0 {
				e.router.SetCustomRules(combined)
			}
		}
	}
}

// RuleDataDir returns the directory storing hot-updated rules_bundle.zlib.
func (e *Engine) RuleDataDir() string {
	e.mu.RLock()
	dir := e.ruleDataDir
	e.mu.RUnlock()
	return dir
}

// RuleStats returns current routing table capacities and hit counters.
func (e *Engine) RuleStats() RuleStats {
	return e.router.Stats()
}

// ShouldSniffSNI reports whether target is a raw non-private IP on a TLS port eligible
// for 30ms ClientHello SNI sniffing under Rule mode.
func (e *Engine) ShouldSniffSNI(target string) bool {
	if e.IsNodeHost(target) {
		return false
	}
	e.mu.RLock()
	mode := e.config.RouteMode
	e.mu.RUnlock()
	if mode != RouteRule {
		return false
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !gft.IsTLSSniffPort(port) {
		return false
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

// syncRouterNodeHostsLocked registers configured literal node hosts/IPs into e.router immediately.
func (e *Engine) syncRouterNodeHostsLocked() uint64 {
	gen := e.nodeHostsGen.Add(1)
	if e.router == nil {
		return gen
	}
	hosts := make([]string, 0, len(e.config.Nodes)+1)
	if e.config.Link != nil && e.config.Link.Host != "" {
		hosts = append(hosts, e.config.Link.Host)
	}
	for _, n := range e.config.Nodes {
		if n != nil && n.Host != "" {
			hosts = append(hosts, n.Host)
		}
	}
	e.router.SetNodeBypassHosts(hosts)
	return gen
}

func (e *Engine) refreshRouterNodeIPsAsync(gen uint64) {
	if e.router == nil {
		return
	}
	if e.nodeHostsGen.Load() != gen {
		return
	}
	e.mu.RLock()
	hosts := make([]string, 0, len(e.config.Nodes)+1)
	if e.config.Link != nil && e.config.Link.Host != "" {
		hosts = append(hosts, e.config.Link.Host)
	}
	for _, n := range e.config.Nodes {
		if n != nil && n.Host != "" {
			hosts = append(hosts, n.Host)
		}
	}
	e.mu.RUnlock()

	hosts = append(hosts, e.NodeHostIPs()...)
	hosts = append(hosts, e.NodeHostIPv6s()...)
	if e.nodeHostsGen.Load() == gen {
		e.router.SetNodeBypassHosts(hosts)
	}
}

// IsNodeHost reports whether target matches any configured proxy node IP or hostname.
func (e *Engine) IsNodeHost(target string) bool {
	return e.router != nil && e.router.IsNodeHost(target)
}

func (e *Engine) logAntiLoopThrottled(proto, target string) {
	e.antiLoopBlocked.Add(1)
	now := time.Now().UnixNano()
	slot := &e.lastAntiLoopTCPLogNs
	if proto == "UDP" {
		slot = &e.lastAntiLoopUDPLogNs
	}
	prev := slot.Load()
	if now-prev >= int64(5*time.Second) && slot.CompareAndSwap(prev, now) {
		e.Logf("[Anti-Loop] Rejected %s loopback proxy request targeting configured node %s", proto, target)
	}
}

// AntiLoopBlockedCount returns the number of rejected node-self-loop requests.
func (e *Engine) AntiLoopBlockedCount() uint64 {
	return e.antiLoopBlocked.Load()
}

// RecordTargetTraffic updates cumulative per-target upload/download statistics and emits
// a [TrafficAlert] kernel log whenever a single destination uploads > 20 MB within 10 seconds.
func (e *Engine) RecordTargetTraffic(target string, upBytes, downBytes uint64) {
	if e.trafficTracker == nil {
		return
	}
	if alert := e.trafficTracker.Record(target, upBytes, downBytes); alert != "" {
		e.Logf("%s", alert)
	}
}

// RecordAppTraffic attributes proxy upload/download bytes to a local process/app.
func (e *Engine) RecordAppTraffic(app string, upBytes, downBytes uint64) {
	if e.trafficStore == nil {
		return
	}
	e.trafficStore.AddApp(app, upBytes, downBytes)
}

func attachStreamApp(st gft.DataStream, app string) {
	if st == nil || app == "" {
		return
	}
	if setter, ok := st.(interface{ SetApp(string) }); ok {
		setter.SetApp(app)
	}
}

func recordBackendAppTraffic(b proxyBackend, app string, up, down uint64) {
	if b == nil {
		return
	}
	if rec, ok := b.(interface{ RecordAppTraffic(string, uint64, uint64) }); ok {
		rec.RecordAppTraffic(app, up, down)
	}
}

// TopUploadTargets returns the top-N destinations sorted by cumulative uploaded bytes descending.
func (e *Engine) TopUploadTargets(limit int) []TargetTrafficStat {
	if e.trafficTracker == nil {
		return nil
	}
	return e.trafficTracker.TopUpload(limit)
}

// OpenTargetStream opens either a direct TCP connection or a multiplexed GFT stream
// per Router policy (never leaking overseas DNS queries locally).
func (e *Engine) OpenTargetStream(target string, first []byte) (gft.DataStream, RouteAction, error) {
	return e.OpenTargetStreamWithRoute(target, target, first)
}

var (
	errRouteRejected      = errors.New("connection blocked by custom REJECT rule")
	errNodeLoopRejected   = errors.New("connection rejected: target matches configured proxy node (anti-loop)")
	errIPv6DisabledClient = errors.New("IPv6 is disabled by client switch")
	errChainProxyChanged  = errors.New("chain proxy disabled or changed during handshake")
)

// IPv6Enabled reports whether IPv6 dual-stack routing & resolution is enabled.
func (e *Engine) IPv6Enabled() bool {
	return e.enableIPv6.Load()
}

// SetEnableIPv6 toggles client IPv6 dual-stack routing/dialing, flushes DNS/smart-route caches, and persists config.
func (e *Engine) SetEnableIPv6(enabled bool) error {
	e.mu.Lock()
	e.config.EnableIPv6 = enabled
	e.enableIPv6.Store(enabled)
	if e.router != nil {
		e.router.SetEnableIPv6(enabled)
	}
	e.mu.Unlock()
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
	if e.tunnelDNS != nil {
		e.tunnelDNS.Clear()
	}
	stateWord := "关闭 (仅 IPv4 / 防泄露)"
	if enabled {
		stateWord = "开启 (IPv4 + IPv6 双栈)"
	}
	e.Logf("IPv6 双栈分流开关已%s", stateWord)
	err := e.SaveConfig()
	e.emitStateEvent("config_changed", map[string]any{"field": "enable_ipv6", "enable_ipv6": enabled})
	return err
}

// BlockStunBypass reports whether WebRTC/STUN/TURN physical bypass blocking is enabled.
func (e *Engine) BlockStunBypass() bool {
	return e.blockStunBypass.Load()
}

// SetBlockStunBypass toggles whether STUN/TURN domains are blocked from physical bypass and routed via proxy.
func (e *Engine) SetBlockStunBypass(enabled bool) error {
	e.mu.Lock()
	e.config.BlockStunBypass = &enabled
	e.blockStunBypass.Store(enabled)
	if e.router != nil {
		e.router.SetBlockStunBypass(enabled)
	}
	e.mu.Unlock()
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
	stateWord := "关闭 (允许 STUN/TURN 绕过直连)"
	if enabled {
		stateWord = "开启 (强制 STUN/TURN 走代理防泄露)"
	}
	e.Logf("STUN 防泄露开关已%s", stateWord)
	err := e.SaveConfig()
	e.emitStateEvent("config_changed", map[string]any{"field": "block_stun_bypass", "block_stun_bypass": enabled})
	return err
}

// AllowHTTP3 reports whether proxied UDP 443 HTTP/3 (QUIC) is forwarded instead of returning
// an immediate Version Negotiation fallback to TCP.
func (e *Engine) AllowHTTP3() bool {
	return e.allowHTTP3.Load()
}

// SetAllowHTTP3 toggles whether proxied UDP 443 HTTP/3 (QUIC) is allowed through directly.
func (e *Engine) SetAllowHTTP3(enabled bool) error {
	e.mu.Lock()
	e.config.AllowHTTP3 = enabled
	e.allowHTTP3.Store(enabled)
	e.mu.Unlock()
	stateWord := "关闭 (对代理 UDP 443 返回 QUIC VN 0ms 回退 TCP)"
	if enabled {
		stateWord = "开启 (允许代理 UDP 443 HTTP/3 透传)"
	}
	e.Logf("HTTP/3 (QUIC) 透传开关已%s", stateWord)
	return e.SaveConfig()
}

// BlockAds reports whether embedded KSLR v2 ad/tracker blocking is enabled.
func (e *Engine) BlockAds() bool {
	return e.blockAds.Load()
}

// SetBlockAds toggles embedded KSLR v2 ad/tracker blocking, clears smart cache, and persists config.
func (e *Engine) SetBlockAds(enabled bool) error {
	e.mu.Lock()
	e.config.BlockAds = enabled
	e.blockAds.Store(enabled)
	if e.router != nil {
		e.router.SetBlockAds(enabled)
	}
	e.mu.Unlock()
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
	stateWord := "关闭"
	if enabled {
		stateWord = "开启"
	}
	e.Logf("内置去广告/防追踪规则已%s", stateWord)
	return e.SaveConfig()
}

// SetDirectDNSBypass enables direct public CN DNS resolution (223.5.5.5 / 119.29.29.29)
// for ActionDirect connections so TUN Fake-IP system DNS (198.18.0.1) never causes self-resolution loops.
func (e *Engine) SetDirectDNSBypass(enabled bool) {
	e.directDNSBypass.Store(enabled)
}

// DirectDNSBypassEnabled reports whether direct physical DNS bypass is active on this Engine.
func (e *Engine) DirectDNSBypassEnabled() bool {
	return e.directDNSBypass.Load()
}

// SetFakeIPLookupFunc registers a reverse-lookup callback (e.g. from tunstack.FakeIPPool)
// so any direct outbound path receiving a Fake-IP can recover its original hostname before dialing.
func (e *Engine) SetFakeIPLookupFunc(fn func(net.IP) (string, bool)) {
	e.fakeIPLookupMu.Lock()
	e.fakeIPLookupFn = fn
	e.fakeIPLookupMu.Unlock()
}

// RecoverFakeIPTarget checks whether target uses a Fake-IP (198.18.0.0/15 or fd18:c612::/64).
// If so, it attempts to recover the mapped domain via fakeIPLookupFn and returns netbind.ErrFakeIPBlocked
// if the Fake-IP cannot be recovered. Non-Fake-IP targets are returned unchanged.
func (e *Engine) RecoverFakeIPTarget(target string) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return trimmed, nil
	}
	host := trimmed
	port := ""
	hasPort := false
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		host = h
		port = p
		hasPort = true
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if idx := strings.IndexByte(cleanHost, '%'); idx >= 0 {
		cleanHost = cleanHost[:idx]
	}
	ip := net.ParseIP(cleanHost)
	if ip == nil || !netbind.IsFakeIP(ip) {
		return target, nil
	}
	e.fakeIPLookupMu.RLock()
	fn := e.fakeIPLookupFn
	e.fakeIPLookupMu.RUnlock()
	if fn != nil {
		if realHost, ok := fn(ip); ok && realHost != "" {
			if hasPort {
				return net.JoinHostPort(realHost, port), nil
			}
			return realHost, nil
		}
	}
	return "", netbind.ErrFakeIPBlocked
}

// DirectDialer returns a net.Dialer bound to the physical interface and, when TUN Fake-IP DNS is active,
// configured with the physical-interface-bound pure-Go direct DNS resolver bypassing mDNSResponder.
func (e *Engine) DirectDialer(timeout time.Duration) net.Dialer {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	d := net.Dialer{Timeout: timeout, Control: netbind.Control}
	if e.directDNSBypass.Load() {
		d.Resolver = netbind.DirectResolver()
	}
	return d
}

func (e *Engine) lookupSystemIPs(ctx context.Context, network, host string) ([]net.IP, error) {
	e.fakeIPLookupMu.RLock()
	fn := e.systemLookupIPFn
	e.fakeIPLookupMu.RUnlock()
	if fn != nil {
		return fn(ctx, network, host)
	}
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

var (
	desktopSystemDNSTimeout          = 1200 * time.Millisecond
	desktopSystemDNSFallbackCooldown = 30 * time.Second
	directResolveMaxTimeout          = 3500 * time.Millisecond
)

func isDNSTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (e *Engine) resolveDirectTCPCandidates(ctx context.Context, addr string) ([]netbind.DirectEndpoint, error) {
	allowIPv6 := e.IPv6Enabled()
	if e.directDNSBypass.Load() {
		return netbind.ResolveDirectTCPAddrs(ctx, addr, allowIPv6)
	}

	h, pStr, splitErr := net.SplitHostPort(strings.TrimSpace(addr))
	if splitErr != nil {
		return netbind.ResolveDirectTCPAddrs(ctx, addr, allowIPv6)
	}
	portNum, perr := strconv.Atoi(pStr)
	if perr != nil || portNum <= 0 || portNum > 65535 {
		return netbind.ResolveDirectTCPAddrs(ctx, addr, allowIPv6)
	}
	rawHost := strings.TrimSpace(strings.Trim(h, "[]"))
	if idx := strings.IndexByte(rawHost, '%'); idx >= 0 {
		rawHost = rawHost[:idx]
	}
	if rawHost == "" || strings.EqualFold(rawHost, "localhost") || net.ParseIP(rawHost) != nil {
		return netbind.ResolveDirectTCPAddrs(ctx, addr, allowIPv6)
	}

	fam := "ip4"
	if allowIPv6 {
		fam = "ip"
	}
	trySystem := time.Now().UnixNano() >= e.sysDNSFailUntil.Load()
	sysTimeout := desktopSystemDNSTimeout
	if trySystem && ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem < 300*time.Millisecond {
				trySystem = false
			} else if rem/2 < sysTimeout {
				sysTimeout = rem / 2
			}
		}
	}

	if trySystem {
		sysCtx, sysCancel := context.WithTimeout(ctx, sysTimeout)
		sysIPs, sysErr := e.lookupSystemIPs(sysCtx, fam, rawHost)
		sysCancel()
		sawFake := false
		if sysErr == nil && len(sysIPs) > 0 {
			var v4List, v6List []net.IP
			seen := make(map[string]struct{}, len(sysIPs))
			for _, ip := range sysIPs {
				if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
					continue
				}
				if netbind.IsFakeIP(ip) {
					sawFake = true
					continue
				}
				k := ip.String()
				if _, ok := seen[k]; ok {
					continue
				}
				seen[k] = struct{}{}
				if ip4 := ip.To4(); ip4 != nil {
					v4List = append(v4List, ip4)
				} else if allowIPv6 {
					v6List = append(v6List, ip)
				}
			}
			if !sawFake && (len(v4List) > 0 || len(v6List) > 0) {
				e.sysDNSFailUntil.Store(0)
				eps := make([]netbind.DirectEndpoint, 0, len(v4List)+len(v6List))
				for _, ip4 := range v4List {
					eps = append(eps, netbind.DirectEndpoint{
						DialNet: "tcp4",
						Addr:    net.JoinHostPort(ip4.String(), pStr),
					})
				}
				for _, ip6 := range v6List {
					eps = append(eps, netbind.DirectEndpoint{
						DialNet: "tcp6",
						Addr:    net.JoinHostPort(ip6.String(), pStr),
					})
				}
				return eps, nil
			}
		}
		if (ctx == nil || ctx.Err() == nil) && (sawFake || isDNSTimeoutErr(sysErr)) {
			e.sysDNSFailUntil.Store(time.Now().Add(desktopSystemDNSFallbackCooldown).UnixNano())
		}
	}

	// Fallback to physical-interface direct DNS (223.5.5.5 / 119.29.29.29) when system DNS
	// fails, times out, is in cooldown, returns empty/polluted answers, or returns Fake-IPs.
	return netbind.ResolveDirectTCPAddrs(ctx, addr, allowIPv6)
}

// DirectDialContext dials addr directly over the physical interface, recovering Fake-IP targets
// via reverse lookup (or rejecting unmapped Fake-IPs with netbind.ErrFakeIPBlocked). On desktop
// platforms (!DirectDNSBypassEnabled), system DNS is preferred first with automatic fallback to
// DirectLookupHostIPs and multi-IP sequential dialing tolerance across returned CDN endpoints.
func (e *Engine) DirectDialContext(ctx context.Context, _ string, addr string) (net.Conn, error) {
	recovered, err := e.RecoverFakeIPTarget(addr)
	if err != nil {
		return nil, err
	}
	resolveCtx := ctx
	var cancel context.CancelFunc
	if resolveCtx == nil {
		resolveCtx, cancel = context.WithTimeout(context.Background(), directResolveMaxTimeout)
	} else if dl, hasDeadline := resolveCtx.Deadline(); !hasDeadline || time.Until(dl) > directResolveMaxTimeout {
		resolveCtx, cancel = context.WithTimeout(resolveCtx, directResolveMaxTimeout)
	}
	eps, rerr := e.resolveDirectTCPCandidates(resolveCtx, recovered)
	if cancel != nil {
		cancel()
	}
	if rerr != nil {
		if errors.Is(rerr, netbind.ErrIPv6Disabled) {
			return nil, errIPv6DisabledClient
		}
		return nil, rerr
	}
	if ctx == nil {
		var dcancel context.CancelFunc
		ctx, dcancel = context.WithTimeout(context.Background(), 8*time.Second)
		defer dcancel()
	}
	d := e.DirectDialer(8 * time.Second)
	var lastErr error
	for i, ep := range eps {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		attemptCtx := ctx
		var acancel context.CancelFunc
		if i < len(eps)-1 {
			perTry := 2500 * time.Millisecond
			if dl, ok := ctx.Deadline(); ok {
				rem := time.Until(dl)
				if rem <= 0 {
					if lastErr != nil {
						return nil, lastErr
					}
					return nil, context.DeadlineExceeded
				}
				share := rem / time.Duration(len(eps)-i)
				if share < 1200*time.Millisecond {
					share = minDuration(rem, 1200*time.Millisecond)
				}
				if share < perTry {
					perTry = share
				}
			}
			attemptCtx, acancel = context.WithTimeout(ctx, perTry)
		}
		conn, derr := d.DialContext(attemptCtx, ep.DialNet, ep.Addr)
		if acancel != nil {
			acancel()
		}
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// CanStaticDirect reports whether target is explicitly permitted for direct dialing under static
// RouteRule entries (LAN IPs, CN CIDRs, builtin CN domains, or custom DIRECT rules) without
// requiring an active remote tunnel session.
func (e *Engine) CanStaticDirect(target string) bool {
	e.mu.RLock()
	mode := e.config.RouteMode
	e.mu.RUnlock()
	if mode != RouteRule {
		return false
	}
	if recovered, err := e.RecoverFakeIPTarget(target); err == nil && recovered != "" {
		target = recovered
	}
	if e.IsNodeHost(target) {
		return false
	}
	act, _, unknown := e.router.evaluateStatic(mode, target)
	return !unknown && act == ActionDirect
}

func (e *Engine) dialDirectTrackedStream(resolvedDial, metricTarget string, first []byte) (gft.DataStream, RouteAction, error) {
	dctx, dcancel := context.WithTimeout(context.Background(), 8*time.Second)
	c, err := e.DirectDialContext(dctx, "tcp", resolvedDial)
	dcancel()
	if err != nil {
		if errors.Is(err, errIPv6DisabledClient) || errors.Is(err, netbind.ErrFakeIPBlocked) {
			return nil, ActionReject, err
		}
		return nil, ActionDirect, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if len(first) > 0 {
		if _, werr := c.Write(first); werr != nil {
			_ = c.Close()
			return nil, ActionDirect, werr
		}
		e.RecordTargetTraffic(metricTarget, uint64(len(first)), 0)
	}
	return e.registerTrackedStream(&trackedDataStream{
		DataStream: &directStreamConn{Conn: c, target: resolvedDial},
		eng:        e,
		source:     "main",
		target:     metricTarget,
		action:     "DIRECT",
	}, uint64(len(first))), ActionDirect, nil
}

// dialDirectWithPinnedFallback dials resolvedDial; when smart routing replaced a hostname dialTarget
// with a cached CN CDN IP (pinned for up to smartRouteDirectCacheTTL) and that IP is unreachable,
// it drops the stale smart-route entry and re-dials the hostname so fresh direct DNS picks a live edge.
func (e *Engine) dialDirectWithPinnedFallback(resolvedDial, dialTarget, routeTarget, metricTarget string, first []byte) (gft.DataStream, RouteAction, error) {
	st, act, err := e.dialDirectTrackedStream(resolvedDial, metricTarget, first)
	if err == nil || act != ActionDirect || resolvedDial == dialTarget {
		return st, act, err
	}
	dialHost, _ := splitHostPortSafe(dialTarget)
	if dialHost == "" || net.ParseIP(dialHost) != nil {
		return st, act, err
	}
	routeHost, _ := splitHostPortSafe(routeTarget)
	if routeHost == "" {
		routeHost = dialHost
	}
	if e.smartCache != nil {
		e.smartCache.Delete(strings.ToLower(strings.TrimSuffix(routeHost, ".")))
	}
	e.Logf("[Route] Direct pinned IP %s unreachable (%v); re-resolving %s", resolvedDial, err, dialTarget)
	return e.dialDirectTrackedStream(dialTarget, metricTarget, first)
}

// OpenTargetStreamWithRoute classifies routing using routeTarget (e.g. sniffed TLS SNI)
// while opening the connection to dialTarget without local DNS leakage on known overseas hosts.
func (e *Engine) OpenTargetStreamWithRoute(dialTarget, routeTarget string, first []byte) (gft.DataStream, RouteAction, error) {
	return e.OpenTargetStreamWithMeta(dialTarget, routeTarget, first, RouteMeta{})
}

// OpenTargetStreamWithMeta classifies routing with optional connection metadata (e.g. ProcessName)
// and supports per-rule OutboundPolicy (CHAIN / VPS) in addition to DIRECT / PROXY / REJECT.
func (e *Engine) OpenTargetStreamWithMeta(dialTarget, routeTarget string, first []byte, meta RouteMeta) (gft.DataStream, RouteAction, error) {
	if recovered, rerr := e.RecoverFakeIPTarget(dialTarget); rerr != nil {
		return nil, ActionReject, rerr
	} else if recovered != dialTarget {
		if routeTarget == "" || routeTarget == dialTarget {
			routeTarget = recovered
		}
		dialTarget = recovered
	}
	if routeTarget != "" {
		if recoveredRoute, rerr := e.RecoverFakeIPTarget(routeTarget); rerr == nil {
			routeTarget = recoveredRoute
		}
	}

	if e.IsNodeHost(dialTarget) || (routeTarget != "" && e.IsNodeHost(routeTarget)) {
		e.logAntiLoopThrottled("TCP", dialTarget)
		return nil, ActionReject, errNodeLoopRejected
	}

	metricTarget := strings.TrimSpace(routeTarget)
	if metricTarget == "" {
		metricTarget = dialTarget
	}

	e.mu.RLock()
	state := e.state
	sched := e.sched
	mode := e.config.RouteMode
	e.mu.RUnlock()

	if state != StateConnected || sched == nil {
		if mode == RouteRule {
			effTarget := routeTarget
			if effTarget == "" {
				effTarget = dialTarget
			}
			act, _, reason, unknown := e.router.evaluateStaticWithMeta(mode, effTarget, meta)
			if !unknown {
				act, reason = e.router.RecordDecision(act, reason)
				if e.recentRoutes != nil {
					e.recentRoutes.Push(dialTarget, effTarget, act, reason)
				}
				if act == ActionReject {
					return nil, ActionReject, errRouteRejected
				}
				if act == ActionDirect {
					return e.dialDirectTrackedStream(dialTarget, metricTarget, first)
				}
			}
		}
		return nil, ActionProxy, errNoActiveSession
	}
	act, outbound, resolvedDial, reason := e.DecideSmartRouteWithMeta(dialTarget, routeTarget, meta)
	if act == ActionReject {
		if reason == "anti-loop:node-host" {
			e.logAntiLoopThrottled("TCP", dialTarget)
			return nil, ActionReject, errNodeLoopRejected
		}
		return nil, ActionReject, errRouteRejected
	}
	if act == ActionDirect {
		return e.dialDirectWithPinnedFallback(resolvedDial, dialTarget, routeTarget, metricTarget, first)
	}
	proxyDial := selectProxyDialTarget(dialTarget, routeTarget)
	var st gft.DataStream
	var err error
	streamAction := "PROXY"

	var chainCfg ChainProxyConfig
	var chainEpoch uint64
	switch outbound {
	case OutboundVPS:
		// Explicitly routed via primary VPS tunnel, bypassing global ChainProxy.
	case OutboundChain:
		chainCfg, chainEpoch = e.configuredChainProxyWithEpoch()
	default:
		chainCfg, chainEpoch = e.activeChainProxyWithEpoch()
	}

	if chainCfg.Enabled {
		streamAction = "CHAIN"
		st, err = sched.OpenStream(chainCfg.Address(), nil)
		if err != nil {
			return nil, ActionProxy, err
		}
		wrapped, herr := wrapChainProxyStream(st, chainCfg, proxyDial)
		if herr != nil {
			_ = st.Close()
			return nil, ActionProxy, herr
		}
		st = wrapped
		tracked, rerr := e.registerTrackedChainStream(&trackedDataStream{
			DataStream: st,
			eng:        e,
			source:     "main",
			target:     metricTarget,
			action:     streamAction,
		}, 0, chainEpoch)
		if rerr != nil {
			return nil, ActionProxy, rerr
		}
		if len(first) > 0 {
			if _, werr := st.Write(first); werr != nil {
				_ = tracked.Close()
				return nil, ActionProxy, werr
			}
			tracked.upBytes.Add(uint64(len(first)))
			e.RecordTargetTraffic(metricTarget, uint64(len(first)), 0)
		}
		return tracked, ActionProxy, nil
	}
	st, err = sched.OpenStream(proxyDial, first)
	if err != nil {
		return nil, ActionProxy, err
	}
	if len(first) > 0 {
		e.RecordTargetTraffic(metricTarget, uint64(len(first)), 0)
	}
	return e.registerTrackedStream(&trackedDataStream{
		DataStream: st,
		eng:        e,
		source:     "main",
		target:     metricTarget,
		action:     streamAction,
	}, uint64(len(first))), ActionProxy, nil
}

// selectProxyDialTarget prefers a sniffed domain in routeTarget over a raw IP dialTarget
// when opening an ActionProxy tunnel stream, so stale or GFW-poisoned client IPs never fail remotely.
func selectProxyDialTarget(dialTarget, routeTarget string) string {
	dHost, _, dErr := net.SplitHostPort(dialTarget)
	rHost, _, rErr := net.SplitHostPort(routeTarget)
	if dErr == nil && rErr == nil && net.ParseIP(strings.Trim(dHost, "[]")) != nil {
		cleanR := strings.TrimSpace(rHost)
		if cleanR != "" && net.ParseIP(strings.Trim(cleanR, "[]")) == nil && !strings.ContainsAny(cleanR, " /\\") {
			return routeTarget
		}
	}
	return dialTarget
}

// OpenStreamWithOptionalSNISniff performs 30ms TLS SNI sniffing when target is a raw public IP
// under Rule mode, calling sendAck prior to reading the ClientHello when sniffing applies.
func (e *Engine) OpenStreamWithOptionalSNISniff(c net.Conn, target string, sendAck func() error) (st gft.DataStream, act RouteAction, rc net.Conn, ackSent bool, err error) {
	return e.OpenStreamWithOptionalSNISniffMeta(c, target, sendAck, RouteMeta{})
}

// OpenStreamWithOptionalSNISniffMeta extends OpenStreamWithOptionalSNISniff with optional RouteMeta
// (such as local process name) so PROCESS-NAME rules are evaluated before/with SNI routing.
func (e *Engine) OpenStreamWithOptionalSNISniffMeta(c net.Conn, target string, sendAck func() error, meta RouteMeta) (st gft.DataStream, act RouteAction, rc net.Conn, ackSent bool, err error) {
	rc = c
	if e.IsNodeHost(target) {
		e.logAntiLoopThrottled("TCP", target)
		return nil, ActionReject, rc, false, errNodeLoopRejected
	}
	if e.ShouldSniffSNI(target) {
		if err = sendAck(); err != nil {
			return nil, ActionProxy, rc, false, err
		}
		ackSent = true
		_ = rc.SetDeadline(time.Time{})
		var sni string
		sni, rc = gft.SniffTLSSNI(rc, 30*time.Millisecond)
		routeTarget := target
		if sni != "" {
			if _, portStr, splitErr := net.SplitHostPort(target); splitErr == nil {
				routeTarget = net.JoinHostPort(sni, portStr)
			}
		}
		st, act, err = e.OpenTargetStreamWithMeta(target, routeTarget, nil, meta)
		return st, act, rc, ackSent, err
	}
	st, act, err = e.OpenTargetStreamWithMeta(target, target, nil, meta)
	return st, act, rc, false, err
}

// IsUDPBlockedByChainProxy reports whether non-chain UDP/QUIC must be blocked to prevent dual-IP leaks.
func (e *Engine) IsUDPBlockedByChainProxy() bool {
	return e.activeChainProxy().ShouldBlockUDP()
}

// RecordChainUDPBlock increments the blocked-UDP counter and logs at most once per 30s.
func (e *Engine) RecordChainUDPBlock() {
	e.chainUDPBlocked.Add(1)
	nowNs := time.Now().UnixNano()
	prevNs := e.lastChainUDPBlockLog.Load()
	if nowNs-prevNs >= int64(30*time.Second) && e.lastChainUDPBlockLog.CompareAndSwap(prevNs, nowNs) {
		e.Logf("[ChainProxy] 已拦截非链式 UDP/QUIC 流量（防双 IP 泄漏，浏览器将自动回退 TCP 走住宅 IP）")
	}
}

func (e *Engine) openRawTunnelUDPAssociation() (gft.UDPAssociation, error) {
	e.mu.RLock()
	state := e.state
	sched := e.sched
	e.mu.RUnlock()
	if state != StateConnected || sched == nil {
		return nil, errNoActiveSession
	}
	return sched.OpenUDP()
}

// OpenUDPAssociation opens a GFT UDP association (QUIC Datagrams or TCP Mux fallback),
// blocking non-chain UDP/QUIC when residential chain proxy anti-leak protection is active.
func (e *Engine) OpenUDPAssociation() (gft.UDPAssociation, error) {
	if e.IsUDPBlockedByChainProxy() {
		e.RecordChainUDPBlock()
		return nil, ErrUDPBlockedByChainProxy
	}
	return e.openRawTunnelUDPAssociation()
}

// ChainProxy returns the configured residential/upstream chain proxy settings.
func (e *Engine) ChainProxy() ChainProxyConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.config.ChainProxy == nil {
		return ChainProxyConfig{Protocol: "socks5"}
	}
	cp := *e.config.ChainProxy
	if cp.Protocol == "" {
		cp.Protocol = "socks5"
	}
	return cp
}

func (e *Engine) activeChainProxy() ChainProxyConfig {
	cfg := e.ChainProxy()
	if !cfg.Enabled || cfg.Host == "" || cfg.Port <= 0 {
		return ChainProxyConfig{}
	}
	return cfg
}

func (e *Engine) currentChainProxyLocked() ChainProxyConfig {
	if e.config.ChainProxy == nil {
		return ChainProxyConfig{}
	}
	return *e.config.ChainProxy
}

func chainProxyEndpointChanged(prev, next ChainProxyConfig) bool {
	if !prev.Enabled {
		return false
	}
	if !next.Enabled {
		return true
	}
	return prev.Protocol != next.Protocol ||
		prev.Host != next.Host ||
		prev.Port != next.Port ||
		prev.Username != next.Username ||
		prev.Password != next.Password
}

func (e *Engine) finishChainProxyTransitionLocked(prev ChainProxyConfig) bool {
	next := e.currentChainProxyLocked()
	if !chainProxyEndpointChanged(prev, next) {
		return false
	}
	e.chainEpoch.Add(1)
	return true
}

func (e *Engine) activeChainProxyWithEpoch() (ChainProxyConfig, uint64) {
	e.mu.RLock()
	var cp ChainProxyConfig
	if e.config.ChainProxy != nil {
		cp = *e.config.ChainProxy
	}
	epoch := e.chainEpoch.Load()
	e.mu.RUnlock()
	if cp.Protocol == "" {
		cp.Protocol = "socks5"
	}
	if !cp.Enabled || cp.Host == "" || cp.Port <= 0 {
		return ChainProxyConfig{}, epoch
	}
	return cp, epoch
}

// configuredChainProxyWithEpoch returns a usable residential chain proxy configuration for rules
// explicitly targeting CHAIN, even when global chain-proxy routing is toggled off.
func (e *Engine) configuredChainProxyWithEpoch() (ChainProxyConfig, uint64) {
	e.mu.RLock()
	var cp ChainProxyConfig
	if e.config.ChainProxy != nil && e.config.ChainProxy.Host != "" && e.config.ChainProxy.Port > 0 {
		cp = *e.config.ChainProxy
		cp.Enabled = true
	} else if len(e.config.ResidentialNodes) > 0 {
		var chosen *ResidentialNode
		if e.config.ActiveResidential != "" {
			for i := range e.config.ResidentialNodes {
				if e.config.ResidentialNodes[i].ID == e.config.ActiveResidential {
					chosen = &e.config.ResidentialNodes[i]
					break
				}
			}
		}
		if chosen == nil {
			for i := range e.config.ResidentialNodes {
				if e.config.ResidentialNodes[i].Host != "" && e.config.ResidentialNodes[i].Port > 0 {
					chosen = &e.config.ResidentialNodes[i]
					break
				}
			}
		}
		if chosen != nil {
			cp = chosen.ToChainProxyConfig(true)
		}
	}
	epoch := e.chainEpoch.Load()
	e.mu.RUnlock()
	if cp.Protocol == "" {
		cp.Protocol = "socks5"
	}
	if !cp.Enabled || cp.Host == "" || cp.Port <= 0 {
		return ChainProxyConfig{}, epoch
	}
	return cp, epoch
}

// SetChainProxy validates, persists, and hot-applies residential/upstream proxy chaining.
func (e *Engine) SetChainProxy(cfg ChainProxyConfig) error {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return err
	}
	cp := cfg
	e.mu.Lock()
	prevChain := e.currentChainProxyLocked()
	e.config.ChainProxy = &cp
	if !cp.Enabled {
		e.config.ActiveResidential = ""
	}
	shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
	e.mu.Unlock()

	closedChain := 0
	if shouldCloseChain {
		e.closeChainDoHClient()
		closedChain = e.closeActiveChainStreams()
		if e.tunnelDNS != nil {
			e.tunnelDNS.Clear()
		}
		if e.smartCache != nil {
			e.smartCache.Clear()
		}
	}
	if err := e.SaveConfig(); err != nil {
		return err
	}
	e.clearExitMonitor()
	e.triggerExitMonitorProbe()
	if cp.Enabled {
		if closedChain > 0 {
			e.Logf("[ChainProxy] 已切换链式代理: %s://%s（已断开 %d 条旧家宽连接）", cp.Protocol, cp.Address(), closedChain)
		} else {
			e.Logf("[ChainProxy] 已启用链式代理: %s://%s", cp.Protocol, cp.Address())
		}
	} else {
		if closedChain > 0 {
			e.Logf("[ChainProxy] 已关闭链式代理（恢复 VPS 直出，已主动断开 %d 条活跃家宽连接）", closedChain)
		} else {
			e.Logf("[ChainProxy] 已关闭链式代理（恢复 VPS 直出）")
		}
	}
	return nil
}

func isReservedNodeGroup(name string) bool {
	return name == "全部" || name == "家宽"
}

func (e *Engine) ensureNodeGroupLocked(name string) {
	if name == "" || isReservedNodeGroup(name) {
		return
	}
	for _, g := range e.config.NodeGroups {
		if g == name {
			return
		}
	}
	e.config.NodeGroups = append(e.config.NodeGroups, name)
}

func (e *Engine) cloneResidentialNodesLocked() []ResidentialNode {
	if len(e.config.ResidentialNodes) == 0 {
		return nil
	}
	out := make([]ResidentialNode, len(e.config.ResidentialNodes))
	for i, rn := range e.config.ResidentialNodes {
		if rn.BlockUDP != nil {
			v := *rn.BlockUDP
			rn.BlockUDP = &v
		}
		out[i] = rn
	}
	return out
}

func (e *Engine) syncActiveChainProxyLocked() {
	if e.config.ActiveResidential == "" {
		if e.config.ChainProxy != nil {
			e.config.ChainProxy.Enabled = false
		}
		return
	}
	for _, rn := range e.config.ResidentialNodes {
		if rn.ID == e.config.ActiveResidential {
			cp := rn.ToChainProxyConfig(true)
			e.config.ChainProxy = &cp
			return
		}
	}
	e.config.ActiveResidential = ""
	if e.config.ChainProxy != nil {
		e.config.ChainProxy.Enabled = false
	}
}

func (e *Engine) sanitizeGroupsAndResidentialLocked() {
	seen := make(map[string]struct{}, len(e.config.NodeGroups))
	cleanGroups := make([]string, 0, len(e.config.NodeGroups))
	for _, g := range e.config.NodeGroups {
		g = strings.TrimSpace(g)
		if g == "" || isReservedNodeGroup(g) {
			continue
		}
		if _, ok := seen[g]; ok {
			continue
		}
		seen[g] = struct{}{}
		cleanGroups = append(cleanGroups, g)
	}
	e.config.NodeGroups = cleanGroups

	for _, n := range e.config.Nodes {
		if n == nil {
			continue
		}
		n.Group = strings.TrimSpace(n.Group)
		if isReservedNodeGroup(n.Group) {
			n.Group = ""
		} else if n.Group != "" {
			e.ensureNodeGroupLocked(n.Group)
		}
	}

	if len(e.config.ResidentialNodes) == 0 && e.config.ChainProxy != nil && e.config.ChainProxy.Host != "" && e.config.ChainProxy.Port > 0 {
		var blk *bool
		if e.config.ChainProxy.BlockUDP != nil {
			v := *e.config.ChainProxy.BlockUDP
			blk = &v
		} else {
			v := true
			blk = &v
		}
		rn := ResidentialNode{
			ID:           "res-migrated-1",
			Name:         e.config.ChainProxy.Remark,
			Protocol:     e.config.ChainProxy.Protocol,
			Host:         e.config.ChainProxy.Host,
			Port:         e.config.ChainProxy.Port,
			Username:     e.config.ChainProxy.Username,
			Password:     e.config.ChainProxy.Password,
			BlockUDP:     blk,
			FrontNodeIdx: -1,
		}
		if err := rn.NormalizeAndValidate(); err == nil {
			e.config.ResidentialNodes = append(e.config.ResidentialNodes, rn)
			if e.config.ChainProxy.Enabled {
				e.config.ActiveResidential = rn.ID
			}
		}
	}

	validRes := make([]ResidentialNode, 0, len(e.config.ResidentialNodes))
	for i := range e.config.ResidentialNodes {
		rn := e.config.ResidentialNodes[i]
		if rn.ID == "" {
			rn.ID = fmt.Sprintf("res-%d-%d", time.Now().UnixNano(), i)
		}
		if err := rn.NormalizeAndValidate(); err != nil {
			continue
		}
		if rn.FrontNodeIdx < 0 || rn.FrontNodeIdx >= len(e.config.Nodes) {
			rn.FrontNodeIdx = -1
		}
		validRes = append(validRes, rn)
	}
	e.config.ResidentialNodes = validRes
	e.syncActiveChainProxyLocked()
}

// NodeGroups returns a copy of user-created node group names.
func (e *Engine) NodeGroups() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]string(nil), e.config.NodeGroups...)
}

// AddNodeGroup creates a new custom node group and persists config.
func (e *Engine) AddNodeGroup(name string) error {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return errors.New("分组名称不能为空")
	}
	if runes := []rune(clean); len(runes) > 32 {
		return errors.New("分组名称不能超过 32 个字符")
	}
	if isReservedNodeGroup(clean) {
		return fmt.Errorf("%q 为系统保留分组名称", clean)
	}
	e.mu.Lock()
	for _, g := range e.config.NodeGroups {
		if g == clean {
			e.mu.Unlock()
			return fmt.Errorf("分组 %q 已存在", clean)
		}
	}
	e.config.NodeGroups = append(e.config.NodeGroups, clean)
	e.mu.Unlock()
	return e.SaveConfig()
}

// DeleteNodeGroup removes a custom group and unassigns any nodes belonging to it.
func (e *Engine) DeleteNodeGroup(name string) error {
	clean := strings.TrimSpace(name)
	if clean == "" || isReservedNodeGroup(clean) {
		return errors.New("系统内置分组不可删除")
	}
	e.mu.Lock()
	found := false
	kept := make([]string, 0, len(e.config.NodeGroups))
	for _, g := range e.config.NodeGroups {
		if g == clean {
			found = true
			continue
		}
		kept = append(kept, g)
	}
	if !found {
		e.mu.Unlock()
		return fmt.Errorf("分组 %q 不存在", clean)
	}
	e.config.NodeGroups = kept
	for _, n := range e.config.Nodes {
		if n != nil && n.Group == clean {
			n.Group = ""
		}
	}
	if e.config.Link != nil && e.config.Link.Group == clean {
		e.config.Link.Group = ""
	}
	e.mu.Unlock()
	return e.SaveConfig()
}

// SetNodeGroup assigns or clears the custom group of node idx.
func (e *Engine) SetNodeGroup(idx int, group string) error {
	clean := strings.TrimSpace(group)
	if isReservedNodeGroup(clean) {
		return errors.New("不能手动移动到系统保留分组")
	}
	e.mu.Lock()
	if idx < 0 || idx >= len(e.config.Nodes) || e.config.Nodes[idx] == nil {
		e.mu.Unlock()
		return errors.New("node index out of range")
	}
	if clean != "" {
		e.ensureNodeGroupLocked(clean)
	}
	e.config.Nodes[idx].Group = clean
	if idx == e.config.ActiveNode && e.config.Link != nil {
		e.config.Link.Group = clean
	}
	e.mu.Unlock()
	return e.SaveConfig()
}

// SetNodeMonthlyQuota sets or clears (<= 0) the monthly traffic quota in GB for node idx.
func (e *Engine) SetNodeMonthlyQuota(idx int, quotaGB float64) error {
	if math.IsNaN(quotaGB) || math.IsInf(quotaGB, 0) || quotaGB < 0 || quotaGB > 1000000 {
		return errors.New("月流量配额无效（需在 0 ~ 1000000 GB 之间）")
	}
	clean := math.Round(quotaGB*100) / 100
	if clean < 0.01 {
		clean = 0
	}
	e.mu.Lock()
	if idx < 0 || idx >= len(e.config.Nodes) || e.config.Nodes[idx] == nil {
		e.mu.Unlock()
		return errors.New("node index out of range")
	}
	e.config.Nodes[idx].MonthlyQuotaGB = clean
	if idx == e.config.ActiveNode && e.config.Link != nil {
		e.config.Link.MonthlyQuotaGB = clean
	}
	e.mu.Unlock()
	return e.SaveConfig()
}

// ResidentialNodes returns saved residential nodes and the active residential node ID.
func (e *Engine) ResidentialNodes() ([]ResidentialNode, string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cloneResidentialNodesLocked(), e.config.ActiveResidential
}

// ImportResidentialURI parses a proxy URI and inserts or updates a residential node.
func (e *Engine) ImportResidentialURI(rawURI string, frontIdx int) (ResidentialNode, error) {
	parsed, err := ParseChainProxyURI(rawURI)
	if err != nil {
		return ResidentialNode{}, err
	}
	defaultTrue := true
	rn := ResidentialNode{
		Name:         parsed.Remark,
		Protocol:     parsed.Protocol,
		Host:         parsed.Host,
		Port:         parsed.Port,
		Username:     parsed.Username,
		Password:     parsed.Password,
		BlockUDP:     &defaultTrue,
		FrontNodeIdx: frontIdx,
	}
	if err := rn.NormalizeAndValidate(); err != nil {
		return ResidentialNode{}, err
	}

	e.mu.Lock()
	prevChain := e.currentChainProxyLocked()
	if rn.FrontNodeIdx < 0 || rn.FrontNodeIdx >= len(e.config.Nodes) {
		rn.FrontNodeIdx = -1
	}
	updatedIdx := -1
	for i, existing := range e.config.ResidentialNodes {
		if existing.Protocol == rn.Protocol && existing.Host == rn.Host && existing.Port == rn.Port && existing.Username == rn.Username {
			rn.ID = existing.ID
			if frontIdx < 0 {
				rn.FrontNodeIdx = existing.FrontNodeIdx
			}
			if existing.BlockUDP != nil {
				v := *existing.BlockUDP
				rn.BlockUDP = &v
			}
			e.config.ResidentialNodes[i] = rn
			updatedIdx = i
			break
		}
	}
	if updatedIdx < 0 {
		rn.ID = fmt.Sprintf("res-%d", time.Now().UnixNano())
		e.config.ResidentialNodes = append(e.config.ResidentialNodes, rn)
	}
	e.syncActiveChainProxyLocked()
	shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
	e.mu.Unlock()

	closedChain := 0
	if shouldCloseChain {
		closedChain = e.closeActiveChainStreams()
	}
	if err := e.SaveConfig(); err != nil {
		return rn, err
	}
	if closedChain > 0 {
		e.Logf("[家宽] 已保存节点 %s (%s://%s:%d)（已断开 %d 条旧家宽连接）", rn.Name, rn.Protocol, rn.Host, rn.Port, closedChain)
	} else {
		e.Logf("[家宽] 已保存节点 %s (%s://%s:%d)", rn.Name, rn.Protocol, rn.Host, rn.Port)
	}
	return rn, nil
}

// UpdateResidentialNodeFromURI updates an existing residential node's URI and/or display name.
func (e *Engine) UpdateResidentialNodeFromURI(id, rawURI, name string) (ResidentialNode, error) {
	parsed, err := ParseChainProxyURI(rawURI)
	if err != nil {
		return ResidentialNode{}, err
	}
	e.mu.Lock()
	prevChain := e.currentChainProxyLocked()
	foundIdx := -1
	for i := range e.config.ResidentialNodes {
		if e.config.ResidentialNodes[i].ID == id {
			foundIdx = i
			break
		}
	}
	if foundIdx < 0 {
		e.mu.Unlock()
		return ResidentialNode{}, errors.New("家宽节点不存在")
	}
	cur := e.config.ResidentialNodes[foundIdx]
	nextName := strings.TrimSpace(name)
	if nextName == "" {
		nextName = strings.TrimSpace(parsed.Remark)
	}
	if nextName == "" {
		nextName = cur.Name
	}
	cur.Name = nextName
	cur.Protocol = parsed.Protocol
	cur.Host = parsed.Host
	cur.Port = parsed.Port
	cur.Username = parsed.Username
	cur.Password = parsed.Password
	if err := cur.NormalizeAndValidate(); err != nil {
		e.mu.Unlock()
		return ResidentialNode{}, err
	}
	e.config.ResidentialNodes[foundIdx] = cur
	e.syncActiveChainProxyLocked()
	shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
	e.mu.Unlock()

	closedChain := 0
	if shouldCloseChain {
		closedChain = e.closeActiveChainStreams()
	}
	if err := e.SaveConfig(); err != nil {
		return cur, err
	}
	if closedChain > 0 {
		e.Logf("[ChainProxy] 家宽节点配置已更新，已主动断开 %d 条旧家宽连接", closedChain)
	}
	return cur, nil
}

// DeleteResidentialNode removes a saved residential node by ID.
func (e *Engine) DeleteResidentialNode(id string) error {
	e.mu.Lock()
	prevChain := e.currentChainProxyLocked()
	found := false
	kept := make([]ResidentialNode, 0, len(e.config.ResidentialNodes))
	for _, rn := range e.config.ResidentialNodes {
		if rn.ID == id {
			found = true
			continue
		}
		kept = append(kept, rn)
	}
	if !found {
		e.mu.Unlock()
		return errors.New("家宽节点不存在")
	}
	e.config.ResidentialNodes = kept
	if e.config.ActiveResidential == id {
		e.config.ActiveResidential = ""
	}
	e.syncActiveChainProxyLocked()
	shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
	e.mu.Unlock()

	if shouldCloseChain {
		if closedChain := e.closeActiveChainStreams(); closedChain > 0 {
			e.Logf("[ChainProxy] 已删除正在使用的家宽节点，已主动断开 %d 条活跃家宽连接", closedChain)
		}
	}
	return e.SaveConfig()
}

// SetResidentialFrontNode sets the upstream Kestrel node index (-1 = follow current active) for a residential node.
// Returns switchTo >= 0 if this residential node is currently active and requires switching the Kestrel tunnel.
func (e *Engine) SetResidentialFrontNode(id string, frontIdx int) (int, error) {
	e.mu.Lock()
	if frontIdx < -1 || frontIdx >= len(e.config.Nodes) {
		e.mu.Unlock()
		return -1, errors.New("前置节点索引无效")
	}
	foundIdx := -1
	for i := range e.config.ResidentialNodes {
		if e.config.ResidentialNodes[i].ID == id {
			foundIdx = i
			break
		}
	}
	if foundIdx < 0 {
		e.mu.Unlock()
		return -1, errors.New("家宽节点不存在")
	}
	e.config.ResidentialNodes[foundIdx].FrontNodeIdx = frontIdx
	switchTo := -1
	if e.config.ActiveResidential == id && frontIdx >= 0 && frontIdx != e.config.ActiveNode {
		switchTo = frontIdx
	}
	e.mu.Unlock()

	if err := e.SaveConfig(); err != nil {
		return switchTo, err
	}
	return switchTo, nil
}

// ActivateResidentialNode enables a residential node by ID (or disables when id == "").
// Returns its configured front node index and whether the caller should hot-switch the Kestrel tunnel.
func (e *Engine) ActivateResidentialNode(id string) (frontIdx int, needSwitch bool, err error) {
	id = strings.TrimSpace(id)
	e.mu.Lock()
	prevChain := e.currentChainProxyLocked()
	if id == "" {
		e.config.ActiveResidential = ""
		e.syncActiveChainProxyLocked()
		shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
		e.mu.Unlock()

		closedChain := 0
		if shouldCloseChain {
			closedChain = e.closeActiveChainStreams()
		}
		_ = e.SaveConfig()
		if closedChain > 0 {
			e.Logf("[ChainProxy] 已停用家宽链式代理（恢复 VPS 直出，已主动断开 %d 条活跃家宽连接）", closedChain)
		} else {
			e.Logf("[ChainProxy] 已停用家宽链式代理（恢复 VPS 直出）")
		}
		return -1, false, nil
	}
	var target *ResidentialNode
	for i := range e.config.ResidentialNodes {
		if e.config.ResidentialNodes[i].ID == id {
			cp := e.config.ResidentialNodes[i]
			target = &cp
			break
		}
	}
	if target == nil {
		e.mu.Unlock()
		return -1, false, errors.New("家宽节点不存在")
	}
	e.config.ActiveResidential = id
	e.syncActiveChainProxyLocked()
	shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
	frontIdx = target.FrontNodeIdx
	needSwitch = frontIdx >= 0 && frontIdx < len(e.config.Nodes) && frontIdx != e.config.ActiveNode
	e.mu.Unlock()

	closedChain := 0
	if shouldCloseChain {
		closedChain = e.closeActiveChainStreams()
	}
	if err := e.SaveConfig(); err != nil {
		return frontIdx, needSwitch, err
	}
	e.clearExitMonitor()
	e.triggerExitMonitorProbe()
	if closedChain > 0 {
		e.Logf("[ChainProxy] 已切换家宽代理 %s (%s://%s:%d)（已断开 %d 条旧家宽连接）", target.Name, target.Protocol, target.Host, target.Port, closedChain)
	} else {
		e.Logf("[ChainProxy] 已启用家宽代理 %s (%s://%s:%d)", target.Name, target.Protocol, target.Host, target.Port)
	}
	return frontIdx, needSwitch, nil
}

// DeactivateResidentialIfPinnedFront disables an active residential node when the user manually
// switches to a different regular node while the active residential node had a pinned front hop.
func (e *Engine) DeactivateResidentialIfPinnedFront() bool {
	e.mu.Lock()
	if e.config.ActiveResidential == "" {
		e.mu.Unlock()
		return false
	}
	pinned := false
	for _, rn := range e.config.ResidentialNodes {
		if rn.ID == e.config.ActiveResidential && rn.FrontNodeIdx >= 0 {
			pinned = true
			break
		}
	}
	if !pinned {
		e.mu.Unlock()
		return false
	}
	prevChain := e.currentChainProxyLocked()
	e.config.ActiveResidential = ""
	e.syncActiveChainProxyLocked()
	shouldCloseChain := e.finishChainProxyTransitionLocked(prevChain)
	e.mu.Unlock()

	closedChain := 0
	if shouldCloseChain {
		closedChain = e.closeActiveChainStreams()
	}
	_ = e.SaveConfig()
	if closedChain > 0 {
		e.Logf("[ChainProxy] 手动切换常规节点，已自动停用带固定前置的家宽代理（已主动断开 %d 条活跃家宽连接）", closedChain)
	} else {
		e.Logf("[ChainProxy] 手动切换常规节点，已自动停用带固定前置的家宽代理")
	}
	return true
}

// PingResidentialNode probes a saved residential node through the active Kestrel tunnel.
func (e *Engine) PingResidentialNode(ctx context.Context, id string) ResidentialPingResult {
	res := ResidentialPingResult{ID: id, RTTMs: -1}
	e.mu.RLock()
	var target *ResidentialNode
	for i := range e.config.ResidentialNodes {
		if e.config.ResidentialNodes[i].ID == id {
			cp := e.config.ResidentialNodes[i]
			target = &cp
			break
		}
	}
	sched := e.sched
	e.mu.RUnlock()

	if target == nil {
		res.Error = "家宽节点不存在"
		return res
	}
	if sched == nil {
		res.Error = "请先连接安全隧道后再测速"
		return res
	}
	cfg := target.ToChainProxyConfig(true)
	type probeOut struct {
		rtt int64
		err error
	}
	ch := make(chan probeOut, 1)
	go func() {
		start := time.Now()
		st, err := sched.OpenStream(cfg.Address(), nil)
		if err != nil {
			ch <- probeOut{err: err}
			return
		}
		wrapped, herr := wrapChainProxyStream(st, cfg, "www.cloudflare.com:443")
		if herr != nil {
			_ = st.Close()
			ch <- probeOut{err: herr}
			return
		}
		_ = wrapped.Close()
		rtt := time.Since(start).Milliseconds()
		if rtt <= 0 {
			rtt = 1
		}
		ch <- probeOut{rtt: rtt}
	}()

	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	select {
	case out := <-ch:
		if out.err != nil {
			res.Error = out.err.Error()
			return res
		}
		res.OK = true
		res.RTTMs = out.rtt
		return res
	case <-pctx.Done():
		res.Error = "测速超时"
		return res
	}
}

// CheckResidentialNode probes the live HTTPS exit IP of a residential node through the active
// Kestrel tunnel, then checks ISP/Hosting/Proxy classification and Scamalytics fraud score.
func (e *Engine) CheckResidentialNode(ctx context.Context, id string) ResidentialCheckResult {
	res := ResidentialCheckResult{
		ID:                  id,
		RTTMs:               -1,
		FraudScore:          -1,
		CompositeScore:      -1,
		SharedDevicesIP:     -1,
		SharedDevicesSubnet: -1,
	}
	e.mu.RLock()
	var target *ResidentialNode
	for i := range e.config.ResidentialNodes {
		if e.config.ResidentialNodes[i].ID == id {
			cp := e.config.ResidentialNodes[i]
			target = &cp
			break
		}
	}
	sched := e.sched
	e.mu.RUnlock()

	if target == nil {
		res.Error = "家宽节点不存在"
		return res
	}
	if sched == nil {
		res.Error = "请先连接安全隧道后再体检"
		return res
	}

	cfg := target.ToChainProxyConfig(true)
	proxyClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				st, err := sched.OpenStream(cfg.Address(), nil)
				if err != nil {
					return nil, err
				}
				wrapped, herr := wrapChainProxyStream(st, cfg, addr)
				if herr != nil {
					_ = st.Close()
					return nil, herr
				}
				return dataStreamNetConn{DataStream: wrapped}, nil
			},
		},
	}

	var exitIP string
	var rtt int64
	var lastErr error
	for _, probeURL := range []string{"https://api.ipify.org", "https://icanhazip.com"} {
		start := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		resp, err := proxyClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		cand := strings.TrimSpace(string(body))
		if net.ParseIP(cand) == nil {
			lastErr = fmt.Errorf("invalid exit IP %q", cand)
			continue
		}
		exitIP = cand
		rtt = time.Since(start).Milliseconds()
		if rtt <= 0 {
			rtt = 1
		}
		break
	}
	if exitIP == "" {
		if lastErr == nil {
			lastErr = errors.New("unknown error")
		}
		res.Error = fmt.Sprintf("出口探测失败: %v", lastErr)
		return res
	}

	res.ExitIP = exitIP
	res.RTTMs = rtt

	tunnelClient := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				st, err := sched.OpenStream(addr, nil)
				if err != nil {
					return nil, err
				}
				return dataStreamNetConn{DataStream: st}, nil
			},
		},
	}

	sources := make([]IPSourceResult, 5)
	boolPtr := func(v bool) *bool { return &v }
	msSince := func(t time.Time) int64 {
		d := time.Since(t).Milliseconds()
		if d <= 0 {
			return 1
		}
		return d
	}

	var wg sync.WaitGroup
	var ipAPIResp struct {
		Status      string `json:"status"`
		CountryCode string `json:"countryCode"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
		Timezone    string `json:"timezone"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Reverse     string `json:"reverse"`
		Hosting     bool   `json:"hosting"`
		Proxy       bool   `json:"proxy"`
		Mobile      bool   `json:"mobile"`
	}
	var ipQueryResp struct {
		ISP struct {
			ASN string `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"isp"`
		Location struct {
			CountryCode string `json:"country_code"`
			State       string `json:"state"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
		} `json:"location"`
		Risk struct {
			IsMobile     bool `json:"is_mobile"`
			IsVPN        bool `json:"is_vpn"`
			IsTor        bool `json:"is_tor"`
			IsProxy      bool `json:"is_proxy"`
			IsDatacenter bool `json:"is_datacenter"`
			RiskScore    int  `json:"risk_score"`
		} `json:"risk"`
	}
	var proxyCheckData struct {
		ASN          string `json:"asn"`
		Range        string `json:"range"`
		Hostname     string `json:"hostname"`
		Provider     string `json:"provider"`
		Organisation string `json:"organisation"`
		ISOCode      string `json:"isocode"`
		Region       string `json:"region"`
		City         string `json:"city"`
		Timezone     string `json:"timezone"`
		Proxy        string `json:"proxy"`
		Type         string `json:"type"`
		Risk         int    `json:"risk"`
		Devices      *struct {
			Address int `json:"address"`
			Subnet  int `json:"subnet"`
		} `json:"devices"`
	}
	var proxyCheckOK bool
	var ipInfoResp struct {
		Hostname string `json:"hostname"`
		City     string `json:"city"`
		Region   string `json:"region"`
		Country  string `json:"country"`
		Org      string `json:"org"`
		Timezone string `json:"timezone"`
	}
	var ipInfoOK bool
	scamReport := scamalyticsReport{Score: -1}

	wg.Add(5)
	// [0] Scamalytics
	go func() {
		defer wg.Done()
		st := time.Now()
		sr := IPSourceResult{Source: "Scamalytics", RiskScore: -1}
		u := fmt.Sprintf("https://scamalytics.com/ip/%s", exitIP)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		resp, err := tunnelClient.Do(req)
		sr.LatencyMs = msSince(st)
		if err != nil {
			sr.Error = err.Error()
			sources[0] = sr
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sr.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			sources[0] = sr
			return
		}
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if rerr != nil {
			sr.Error = rerr.Error()
			sources[0] = sr
			return
		}
		scamReport = parseScamalyticsHTML(string(b))
		if scamReport.Score < 0 && scamReport.ISP == "" {
			sr.Error = "页面解析无有效字段"
			sources[0] = sr
			return
		}
		sr.OK = true
		sr.RiskScore = scamReport.Score
		sr.RiskLevel = scamReport.Risk
		sr.CountryCode = scamReport.CountryCode
		sr.City = scamReport.City
		sr.ISP = scamReport.ISP
		sr.IsHosting = boolPtr(scamReport.Datacenter || scamReport.Server)
		sr.IsProxy = boolPtr(scamReport.PublicProxy == "Yes")
		sr.IsVPN = boolPtr(scamReport.VPN)
		sr.IsTor = boolPtr(scamReport.Tor)
		sr.Summary = fmt.Sprintf("欺诈分 %d(%s) · 黑名单 %d/%d", scamReport.Score, scamReport.Risk, len(scamReport.BlacklistsHit), scamReport.BlacklistsChecked)
		sources[0] = sr
	}()

	// [1] ip-api.com
	go func() {
		defer wg.Done()
		st := time.Now()
		sr := IPSourceResult{Source: "ip-api", RiskScore: -1}
		u := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,reverse,mobile,proxy,hosting,query", exitIP)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := tunnelClient.Do(req)
		sr.LatencyMs = msSince(st)
		if err != nil {
			sr.Error = err.Error()
			sources[1] = sr
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sr.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			sources[1] = sr
			return
		}
		if derr := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&ipAPIResp); derr != nil || ipAPIResp.Status != "success" {
			sr.Error = "响应无效"
			sources[1] = sr
			return
		}
		sr.OK = true
		sr.CountryCode = ipAPIResp.CountryCode
		sr.City = ipAPIResp.City
		sr.ISP = ipAPIResp.ISP
		sr.IsHosting = boolPtr(ipAPIResp.Hosting)
		sr.IsProxy = boolPtr(ipAPIResp.Proxy)
		sr.IsMobile = boolPtr(ipAPIResp.Mobile)
		sr.Summary = fmt.Sprintf("%s · %s", classifyResidentialIP(ipAPIResp.Hosting, ipAPIResp.Proxy, ipAPIResp.Mobile), ipAPIResp.ISP)
		sources[1] = sr
	}()

	// [2] ipquery.io
	go func() {
		defer wg.Done()
		st := time.Now()
		sr := IPSourceResult{Source: "ipquery", RiskScore: -1}
		u := fmt.Sprintf("https://api.ipquery.io/%s", exitIP)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := tunnelClient.Do(req)
		sr.LatencyMs = msSince(st)
		if err != nil {
			sr.Error = err.Error()
			sources[2] = sr
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sr.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			sources[2] = sr
			return
		}
		if derr := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&ipQueryResp); derr != nil {
			sr.Error = derr.Error()
			sources[2] = sr
			return
		}
		sr.OK = true
		sr.RiskScore = ipQueryResp.Risk.RiskScore
		sr.CountryCode = ipQueryResp.Location.CountryCode
		sr.City = ipQueryResp.Location.City
		sr.ISP = ipQueryResp.ISP.ISP
		sr.IsHosting = boolPtr(ipQueryResp.Risk.IsDatacenter)
		sr.IsProxy = boolPtr(ipQueryResp.Risk.IsProxy)
		sr.IsVPN = boolPtr(ipQueryResp.Risk.IsVPN)
		sr.IsTor = boolPtr(ipQueryResp.Risk.IsTor)
		sr.IsMobile = boolPtr(ipQueryResp.Risk.IsMobile)
		sr.Summary = fmt.Sprintf("%s · 风险分 %d · %s", classifyResidentialIP(ipQueryResp.Risk.IsDatacenter, ipQueryResp.Risk.IsProxy || ipQueryResp.Risk.IsVPN, ipQueryResp.Risk.IsMobile), ipQueryResp.Risk.RiskScore, ipQueryResp.Location.CountryCode)
		sources[2] = sr
	}()

	// [3] proxycheck.io
	go func() {
		defer wg.Done()
		st := time.Now()
		sr := IPSourceResult{Source: "proxycheck", RiskScore: -1}
		u := fmt.Sprintf("https://proxycheck.io/v2/%s?vpn=1&asn=1&risk=1", exitIP)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := tunnelClient.Do(req)
		sr.LatencyMs = msSince(st)
		if err != nil {
			sr.Error = err.Error()
			sources[3] = sr
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sr.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			sources[3] = sr
			return
		}
		var raw map[string]json.RawMessage
		if derr := json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&raw); derr != nil {
			sr.Error = derr.Error()
			sources[3] = sr
			return
		}
		var stStr string
		_ = json.Unmarshal(raw["status"], &stStr)
		if stStr != "ok" {
			sr.Error = "status=" + stStr
			sources[3] = sr
			return
		}
		if err := json.Unmarshal(raw[exitIP], &proxyCheckData); err != nil {
			sr.Error = err.Error()
			sources[3] = sr
			return
		}
		proxyCheckOK = true
		isPx := strings.EqualFold(proxyCheckData.Proxy, "yes")
		isHost := strings.EqualFold(proxyCheckData.Type, "Hosting") || strings.EqualFold(proxyCheckData.Type, "DCH") || strings.EqualFold(proxyCheckData.Type, "Data Center")
		isVPN := strings.EqualFold(proxyCheckData.Type, "VPN")
		sr.OK = true
		sr.RiskScore = proxyCheckData.Risk
		sr.CountryCode = proxyCheckData.ISOCode
		sr.City = proxyCheckData.City
		sr.ISP = proxyCheckData.Provider
		sr.IsProxy = boolPtr(isPx)
		sr.IsHosting = boolPtr(isHost)
		sr.IsVPN = boolPtr(isVPN)
		devIP := -1
		if proxyCheckData.Devices != nil {
			devIP = proxyCheckData.Devices.Address
		}
		if devIP >= 0 {
			sr.Summary = fmt.Sprintf("类型 %s · 风险分 %d · 同IP设备 %d", proxyCheckData.Type, proxyCheckData.Risk, devIP)
		} else {
			sr.Summary = fmt.Sprintf("类型 %s · 风险分 %d", proxyCheckData.Type, proxyCheckData.Risk)
		}
		sources[3] = sr
	}()

	// [4] ipinfo.io
	go func() {
		defer wg.Done()
		st := time.Now()
		sr := IPSourceResult{Source: "ipinfo", RiskScore: -1}
		u := fmt.Sprintf("https://ipinfo.io/%s/json", exitIP)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := tunnelClient.Do(req)
		sr.LatencyMs = msSince(st)
		if err != nil {
			sr.Error = err.Error()
			sources[4] = sr
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sr.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			sources[4] = sr
			return
		}
		if derr := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&ipInfoResp); derr != nil || ipInfoResp.Country == "" {
			sr.Error = "响应无效"
			sources[4] = sr
			return
		}
		ipInfoOK = true
		sr.OK = true
		sr.CountryCode = ipInfoResp.Country
		sr.City = ipInfoResp.City
		sr.ISP = ipInfoResp.Org
		if ipInfoResp.Hostname != "" {
			sr.Summary = fmt.Sprintf("%s · %s", classifyRDNS(ipInfoResp.Hostname), ipInfoResp.Hostname)
		} else {
			sr.Summary = fmt.Sprintf("%s/%s · 无 rDNS", ipInfoResp.Country, ipInfoResp.City)
		}
		sources[4] = sr
	}()
	wg.Wait()

	// Merge fields with graceful multi-source fallback
	if ipAPIResp.Status == "success" {
		res.CountryCode = ipAPIResp.CountryCode
		res.Region = ipAPIResp.RegionName
		res.City = ipAPIResp.City
		res.Timezone = ipAPIResp.Timezone
		res.ISP = ipAPIResp.ISP
		res.Org = ipAPIResp.Org
		res.AS = ipAPIResp.AS
		res.Hostname = ipAPIResp.Reverse
	}
	if res.Hostname == "" && ipInfoOK && ipInfoResp.Hostname != "" {
		res.Hostname = ipInfoResp.Hostname
	}
	if res.Hostname == "" && proxyCheckOK && proxyCheckData.Hostname != "" {
		res.Hostname = proxyCheckData.Hostname
	}
	if res.Hostname == "" {
		res.Hostname = scamReport.Hostname
	}
	if res.CountryCode == "" {
		if scamReport.CountryCode != "" {
			res.CountryCode = scamReport.CountryCode
		} else if ipInfoOK && ipInfoResp.Country != "" {
			res.CountryCode = ipInfoResp.Country
		} else if proxyCheckOK && proxyCheckData.ISOCode != "" {
			res.CountryCode = proxyCheckData.ISOCode
		} else if ipQueryResp.Location.CountryCode != "" {
			res.CountryCode = ipQueryResp.Location.CountryCode
		}
	}
	if res.Region == "" {
		if scamReport.Region != "" {
			res.Region = scamReport.Region
		} else if ipInfoOK && ipInfoResp.Region != "" {
			res.Region = ipInfoResp.Region
		} else if proxyCheckOK && proxyCheckData.Region != "" {
			res.Region = proxyCheckData.Region
		} else if ipQueryResp.Location.State != "" {
			res.Region = ipQueryResp.Location.State
		}
	}
	if res.City == "" {
		if scamReport.City != "" {
			res.City = scamReport.City
		} else if ipInfoOK && ipInfoResp.City != "" {
			res.City = ipInfoResp.City
		} else if proxyCheckOK && proxyCheckData.City != "" {
			res.City = proxyCheckData.City
		} else if ipQueryResp.Location.City != "" {
			res.City = ipQueryResp.Location.City
		}
	}
	if res.Timezone == "" {
		if ipInfoOK && ipInfoResp.Timezone != "" {
			res.Timezone = ipInfoResp.Timezone
		} else if proxyCheckOK && proxyCheckData.Timezone != "" {
			res.Timezone = proxyCheckData.Timezone
		} else if ipQueryResp.Location.Timezone != "" {
			res.Timezone = ipQueryResp.Location.Timezone
		}
	}
	if res.ISP == "" {
		if scamReport.ISP != "" {
			res.ISP = scamReport.ISP
		} else if proxyCheckOK && proxyCheckData.Provider != "" {
			res.ISP = proxyCheckData.Provider
		} else if ipQueryResp.ISP.ISP != "" {
			res.ISP = ipQueryResp.ISP.ISP
		} else if ipInfoOK && ipInfoResp.Org != "" {
			res.ISP = ipInfoResp.Org
		}
	}
	if res.Org == "" {
		if scamReport.Org != "" {
			res.Org = scamReport.Org
		} else if proxyCheckOK && proxyCheckData.Organisation != "" {
			res.Org = proxyCheckData.Organisation
		} else if ipQueryResp.ISP.Org != "" {
			res.Org = ipQueryResp.ISP.Org
		}
	}
	if res.AS == "" {
		if scamReport.ASN != "" {
			res.AS = "AS" + strings.TrimPrefix(scamReport.ASN, "AS")
		} else if proxyCheckOK && proxyCheckData.ASN != "" {
			res.AS = proxyCheckData.ASN
		} else if ipQueryResp.ISP.ASN != "" {
			res.AS = ipQueryResp.ISP.ASN
		} else if ipInfoOK && ipInfoResp.Org != "" {
			res.AS = ipInfoResp.Org
		}
	}
	if proxyCheckOK {
		res.IPRange = proxyCheckData.Range
		if proxyCheckData.Devices != nil {
			res.SharedDevicesIP = proxyCheckData.Devices.Address
			res.SharedDevicesSubnet = proxyCheckData.Devices.Subnet
		}
	}

	res.BlacklistsHit = scamReport.BlacklistsHit
	res.BlacklistsChecked = scamReport.BlacklistsChecked
	res.FraudScore = scamReport.Score
	res.Risk = scamReport.Risk
	res.PublicProxy = scamReport.PublicProxy

	for _, s := range sources {
		if !s.OK {
			continue
		}
		if s.IsHosting != nil && *s.IsHosting {
			res.Hosting = true
		}
		if s.IsProxy != nil && *s.IsProxy {
			res.Proxy = true
		}
		if s.IsVPN != nil && *s.IsVPN {
			res.VPN = true
		}
		if s.IsTor != nil && *s.IsTor {
			res.Tor = true
		}
		if s.IsMobile != nil && *s.IsMobile {
			res.Mobile = true
		}
	}

	res.RDNSType = classifyRDNS(res.Hostname)
	res.Sources = sources
	computeCompositeCheck(&res)
	if res.TotalRiskSources > 0 || res.ISP != "" {
		res.IPType = classifyResidentialIP(res.Hosting, res.Proxy || res.VPN || res.Tor, res.Mobile)
	}
	res.OK = true
	res.CheckedAt = time.Now().Format("15:04:05")

	e.Logf("[家宽体检] %s -> %s (%s/%s, %s, %s, 综合分=%d, %s)", target.Name, res.ExitIP, res.CountryCode, res.City, res.ISP, res.IPType, res.CompositeScore, res.Verdict)
	return res
}

// TunnelStream opens a single encrypted proxy stream directly to target (used for health probes / gateway services).
func (e *Engine) TunnelStream(target string) (gft.DataStream, error) {
	e.mu.RLock()
	state := e.state
	sched := e.sched
	e.mu.RUnlock()
	if state != StateConnected || sched == nil {
		return nil, errNoActiveSession
	}
	return sched.OpenStream(target, nil)
}

func (e *Engine) closeChainDoHClient() {
	e.chainDoHMu.Lock()
	cli := e.chainDoHClient
	e.chainDoHClient = nil
	e.chainDoHSched = nil
	e.chainDoHEpoch = 0
	e.chainDoHMu.Unlock()
	if cli != nil {
		cli.CloseIdleConnections()
	}
}

func (e *Engine) getChainDoHClient(sched *gft.ApexScheduler, cfg ChainProxyConfig, epoch uint64) *http.Client {
	e.chainDoHMu.Lock()
	if e.chainDoHClient != nil && e.chainDoHSched == sched && e.chainDoHEpoch == epoch {
		cli := e.chainDoHClient
		e.chainDoHMu.Unlock()
		return cli
	}
	old := e.chainDoHClient
	tr := &http.Transport{
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     45 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(_ context.Context, _ string, addr string) (net.Conn, error) {
			st, err := sched.OpenStream(cfg.Address(), nil)
			if err != nil {
				return nil, err
			}
			wrapped, herr := wrapChainProxyStream(st, cfg, addr)
			if herr != nil {
				_ = st.Close()
				return nil, herr
			}
			return dataStreamNetConn{DataStream: wrapped}, nil
		},
	}
	cli := &http.Client{Transport: tr}
	e.chainDoHClient = cli
	e.chainDoHSched = sched
	e.chainDoHEpoch = epoch
	e.chainDoHMu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
	return cli
}

func (e *Engine) forwardRawDNSThroughChainDoH(ctx context.Context, query []byte, sched *gft.ApexScheduler, cfg ChainProxyConfig, epoch uint64) ([]byte, error) {
	cli := e.getChainDoHClient(sched, cfg, epoch)
	payload := make([]byte, len(query))
	copy(payload, query)
	payload[0], payload[1] = 0x00, 0x00

	endpoints := []string{
		"https://cloudflare-dns.com/dns-query",
		"https://dns.google/dns-query",
	}
	var lastErr error
	for _, ep := range endpoints {
		reqTimeout := 2500 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, context.DeadlineExceeded
			}
			if rem < reqTimeout {
				reqTimeout = rem
			}
		}
		rctx, cancel := context.WithTimeout(ctx, reqTimeout)
		req, err := http.NewRequestWithContext(rctx, http.MethodPost, ep, bytes.NewReader(payload))
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := cli.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		cancel()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode != http.StatusOK || len(body) < 12 {
			lastErr = fmt.Errorf("dns: chain doh %s status=%d len=%d", ep, resp.StatusCode, len(body))
			continue
		}
		body[0], body[1] = query[0], query[1]
		return body, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dns: no chain doh response")
	}
	return nil, lastErr
}

// ForwardRawDNSThroughTunnel sends a raw RFC 1035 DNS packet over the active GhostFrame tunnel.
// When a residential ChainProxy is active, DNS is resolved via DoH through the chain exit to avoid
// VPS-vs-residential DNS geo-leaks (falling back to VPS UDP only if ShouldBlockUDP() is false).
func (e *Engine) ForwardRawDNSThroughTunnel(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("dns: short query packet")
	}
	chainCfg, chainEpoch := e.activeChainProxyWithEpoch()
	if chainCfg.Enabled {
		e.chainDoHMu.Lock()
		hook := e.chainDoHForwardFn
		e.chainDoHMu.Unlock()
		var (
			resp []byte
			err  error
		)
		if hook != nil {
			resp, err = hook(ctx, query, chainCfg)
		} else {
			e.mu.RLock()
			state := e.state
			sched := e.sched
			e.mu.RUnlock()
			if state != StateConnected || sched == nil {
				return nil, errNoActiveSession
			}
			resp, err = e.forwardRawDNSThroughChainDoH(ctx, query, sched, chainCfg, chainEpoch)
		}
		if err == nil {
			return resp, nil
		}
		if chainCfg.ShouldBlockUDP() {
			return nil, err
		}
	}
	assoc, err := e.openRawTunnelUDPAssociation()
	if err != nil {
		return nil, err
	}
	defer assoc.Close()

	txID := [2]byte{query[0], query[1]}
	servers := []string{"1.1.1.1:53", "8.8.8.8:53"}
	var lastErr error
	for _, srv := range servers {
		if err := assoc.SendTo(srv, query); err != nil {
			lastErr = err
			continue
		}
		timer := time.NewTimer(2200 * time.Millisecond)
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
				lastErr = context.DeadlineExceeded
				goto nextDNS
			case pkt, ok := <-assoc.Recv():
				if !ok {
					timer.Stop()
					lastErr = errors.New("dns: assoc closed")
					goto nextDNS
				}
				if len(pkt.Data) >= 12 && pkt.Data[0] == txID[0] && pkt.Data[1] == txID[1] {
					timer.Stop()
					out := make([]byte, len(pkt.Data))
					copy(out, pkt.Data)
					return out, nil
				}
			}
		}
	nextDNS:
	}
	if lastErr == nil {
		lastErr = errors.New("dns: no tunnel response")
	}
	return nil, lastErr
}

// SetHopRange updates the active node's UDP port hopping range (e.g. "20000-45000") and reconnects if active.
func (e *Engine) SetHopRange(hopRange string) error {
	hr := strings.TrimSpace(hopRange)
	e.mu.Lock()
	l := e.activeLinkLocked()
	if l == nil {
		e.mu.Unlock()
		return errors.New("no active node configured")
	}
	l.HopRange = hr
	shouldReconnect := e.state == StateConnected || e.state == StateConnecting || e.state == StateError
	e.mu.Unlock()
	if err := e.SaveConfig(); err != nil {
		return err
	}
	e.Logf("Port hopping range updated: %q", hr)
	if shouldReconnect {
		e.Disconnect()
		go func() { _ = e.Connect() }()
	}
	return nil
}

// compileCustomRules merges <config dir>/rules.txt (evaluated first) with the configured custom rule
// lines. Used both at startup and on every runtime update so file-based rules are never dropped;
// a runtime update also picks up edits made to rules.txt since the last load.
func (e *Engine) compileCustomRules(configLines []string) []CustomRule {
	rules, _ := e.compileCustomRulesWithFetch(configLines)
	return rules
}

func (e *Engine) compileCustomRulesWithFetch(configLines []string) ([]CustomRule, []string) {
	var combined []CustomRule
	cfgDir := ""
	if e.cfgPath != "" {
		cfgDir = filepath.Dir(e.cfgPath)
		combined = append(combined, LoadCustomRulesFile(filepath.Join(cfgDir, "rules.txt"))...)
	}
	combined = append(combined, ParseCustomRules(configLines)...)
	needFetch := hydrateRuleSetsLocal(combined, e.RuleDataDir(), cfgDir)
	return combined, needFetch
}

// SetCustomRules updates, compiles, and persists user-defined custom routing rules.
func (e *Engine) SetCustomRules(lines []string) error {
	cp := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.TrimSpace(ln) != "" {
			cp = append(cp, ln)
		}
	}
	parsed, needFetch := e.compileCustomRulesWithFetch(cp)
	e.mu.Lock()
	e.config.CustomRules = cp
	e.router.SetCustomRules(parsed)
	e.mu.Unlock()
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
	e.Logf("Custom rules updated (%d active entries)", len(parsed))
	if len(needFetch) > 0 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, _, _ = e.RefreshRuleSets(ctx)
		}()
	}
	return e.SaveConfig()
}

// CustomRules returns a copy of configured custom routing lines.
func (e *Engine) CustomRules() []string {
	e.mu.RLock()
	out := make([]string, len(e.config.CustomRules))
	copy(out, e.config.CustomRules)
	e.mu.RUnlock()
	return out
}

// GatewayConfigRaw returns a copy of any raw gateway config stored in config.json.
func (e *Engine) GatewayConfigRaw() []byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if len(e.config.Gateway) == 0 {
		return nil
	}
	cp := make([]byte, len(e.config.Gateway))
	copy(cp, e.config.Gateway)
	return cp
}

// SetGatewayConfigRaw updates and persists the raw gateway configuration block inside config.json.
func (e *Engine) SetGatewayConfigRaw(raw json.RawMessage) error {
	e.mu.Lock()
	cp := make([]byte, len(raw))
	copy(cp, raw)
	e.config.Gateway = cp
	e.mu.Unlock()
	return e.SaveConfig()
}

// NodeHostIPs returns unique IPv4 literal addresses for all configured VPS nodes
// (resolving hostnames using DirectDialer so firewall bypass never hijacks node dials).
func (e *Engine) NodeHostIPs() []string {
	e.mu.RLock()
	hosts := make([]string, 0, len(e.config.Nodes)+1)
	if e.config.Link != nil && e.config.Link.Host != "" {
		hosts = append(hosts, e.config.Link.Host)
	}
	for _, n := range e.config.Nodes {
		if n != nil && n.Host != "" {
			hosts = append(hosts, n.Host)
		}
	}
	e.mu.RUnlock()

	seen := make(map[string]struct{})
	var ips []string
	for _, h := range hosts {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean == "" {
			continue
		}
		if ip := net.ParseIP(clean); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ips = append(ips, s)
				}
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		resolvedIPs, err := netbind.DirectLookupHostIPs(ctx, clean)
		cancel()
		if err != nil && !e.directDNSBypass.Load() {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
			addrs, lerr := net.DefaultResolver.LookupIPAddr(ctx2, clean)
			cancel2()
			if lerr == nil {
				for _, a := range addrs {
					resolvedIPs = append(resolvedIPs, a.IP)
				}
				err = nil
			}
		}
		if err == nil {
			for _, rip := range resolvedIPs {
				if netbind.IsFakeIP(rip) {
					continue
				}
				if ip4 := rip.To4(); ip4 != nil {
					s := ip4.String()
					if _, ok := seen[s]; !ok {
						seen[s] = struct{}{}
						ips = append(ips, s)
					}
				}
			}
		}
	}
	return ips
}

// NodeHostIPv6s returns unique IPv6 literal addresses for all configured VPS nodes
// (used for host/gateway firewall bypass when IPv6 dual-stack TPROXY is active).
func (e *Engine) NodeHostIPv6s() []string {
	e.mu.RLock()
	hosts := make([]string, 0, len(e.config.Nodes)+1)
	if e.config.Link != nil && e.config.Link.Host != "" {
		hosts = append(hosts, e.config.Link.Host)
	}
	for _, n := range e.config.Nodes {
		if n != nil && n.Host != "" {
			hosts = append(hosts, n.Host)
		}
	}
	e.mu.RUnlock()

	seen := make(map[string]struct{})
	var ips []string
	for _, h := range hosts {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean == "" {
			continue
		}
		if ip := net.ParseIP(clean); ip != nil {
			if ip.To4() == nil {
				s := ip.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ips = append(ips, s)
				}
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		resolvedIPs, err := netbind.DirectLookupHostIPs(ctx, clean)
		cancel()
		if err != nil && !e.directDNSBypass.Load() {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
			addrs, lerr := net.DefaultResolver.LookupIPAddr(ctx2, clean)
			cancel2()
			if lerr == nil {
				for _, a := range addrs {
					resolvedIPs = append(resolvedIPs, a.IP)
				}
				err = nil
			}
		}
		if err == nil {
			for _, rip := range resolvedIPs {
				if netbind.IsFakeIP(rip) {
					continue
				}
				if rip.To4() == nil && rip.To16() != nil {
					s := rip.String()
					if _, ok := seen[s]; !ok {
						seen[s] = struct{}{}
						ips = append(ips, s)
					}
				}
			}
		}
	}
	return ips
}

// SetOnAutoConnectSuccess registers a callback invoked asynchronously when StartAutoConnectLoop
// establishes a tunnel connection.
func (e *Engine) SetOnAutoConnectSuccess(fn func()) {
	e.autoConnMu.Lock()
	e.onAutoConnectFn = fn
	e.autoConnMu.Unlock()
}

// StartAutoConnectLoop runs a cancellable exponential-backoff auto-connect loop
// so cold-start offline boots recover automatically once network connectivity arrives.
func (e *Engine) StartAutoConnectLoop() {
	e.autoConnMu.Lock()
	if e.autoConnStopCh != nil {
		e.autoConnMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	wakeCh := make(chan struct{}, 1)
	e.autoConnStopCh = stopCh
	e.autoConnWakeCh = wakeCh
	e.autoConnMu.Unlock()

	go e.runAutoConnectLoop(stopCh, wakeCh)
}

func (e *Engine) stopAutoConnectLoop() {
	e.autoConnMu.Lock()
	stopCh := e.autoConnStopCh
	e.autoConnStopCh = nil
	e.autoConnWakeCh = nil
	e.autoConnMu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
}

func (e *Engine) runAutoConnectLoop(stopCh <-chan struct{}, wakeCh <-chan struct{}) {
	backoff := 2 * time.Second
	const maxBackoff = 15 * time.Second
	recoveredDirty := false

	for {
		select {
		case <-stopCh:
			return
		default:
		}
		if e.IsConnected() {
			e.autoConnMu.Lock()
			if e.autoConnStopCh == stopCh {
				e.autoConnStopCh = nil
				e.autoConnWakeCh = nil
			}
			e.autoConnMu.Unlock()
			return
		}
		if err := e.connectOnce(false); err == nil {
			e.autoConnMu.Lock()
			if e.autoConnStopCh == stopCh {
				e.autoConnStopCh = nil
				e.autoConnWakeCh = nil
			}
			cb := e.onAutoConnectFn
			e.autoConnMu.Unlock()
			if cb != nil {
				go cb()
			}
			return
		}
		if !recoveredDirty {
			recoveredDirty = true
			_, _ = e.RecoverSystemProxyIfDirty()
		}

		timer := time.NewTimer(backoff)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-wakeCh:
			timer.Stop()
			backoff = 2 * time.Second
		case <-timer.C:
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// Connect starts the ApexScheduler (QUIC Dual-Track + uTLS SessionPool).
func (e *Engine) Connect() error {
	return e.connectOnce(true)
}

func (e *Engine) connectOnce(stopAuto bool) error {
	if stopAuto {
		e.stopAutoConnectLoop()
	}
	e.mu.Lock()
	if e.state == StateConnected || e.state == StateConnecting {
		e.mu.Unlock()
		return nil
	}
	l := e.activeLinkLocked()
	if l == nil {
		e.state = StateError
		e.lastErr = "no node configured"
		e.mu.Unlock()
		return errors.New("no node configured")
	}
	e.state = StateConnecting
	e.lastErr = ""
	e.connectGen++
	gen := e.connectGen
	pInit := e.paramStore.Get()
	pInit.SNI = ""
	pInit.SNIRTTMs = 0
	e.paramStore.Set(pInit)
	sched := gft.NewApexScheduler(l, e.paramStore, gft.EffectivePoolSize(), e.Logf)
	e.connectingSched = sched
	e.mu.Unlock()

	e.Logf("Connecting to %s:%d (transport=%s, route=%s, Apex Dual-Track)...",
		l.Host, l.Port, l.EffectiveTransport(), e.config.RouteMode)
	e.mu.RLock()
	nodeGen := e.nodeHostsGen.Load()
	e.mu.RUnlock()
	go e.refreshRouterNodeIPsAsync(nodeGen)

	if err := sched.Start(8 * time.Second); err != nil {
		sched.Close()
		e.mu.Lock()
		if e.connectingSched == sched {
			e.connectingSched = nil
		}
		if e.connectGen != gen || e.state != StateConnecting {
			e.mu.Unlock()
			return nil
		}
		e.state = StateError
		e.lastErr = err.Error()
		e.mu.Unlock()
		e.Logf("Connection failed: %v", err)
		return err
	}

	st := sched.Stats()
	e.mu.Lock()
	if e.connectingSched == sched {
		e.connectingSched = nil
	}
	if e.connectGen != gen || e.state != StateConnecting {
		e.mu.Unlock()
		sched.Close()
		return nil
	}
	e.sched = sched
	e.activeSchedLink = l
	e.state = StateConnected
	e.lastErr = ""
	e.pingMs = st.RTTMs
	e.prevUp = 0
	e.prevDown = 0
	mode := e.config.RouteMode
	httpAddr := e.config.HTTPAddr
	socksAddr := e.config.SocksAddr
	e.config.SysProxy = mode != RouteCore
	needSaveAuto := !e.config.AutoConnect
	e.config.AutoConnect = true
	sniOld, sniNew, sniNode, sniChanged := e.syncLiveSNILocked()
	e.mu.Unlock()

	if sniChanged {
		e.Logf("Synced rotated server SNI for %s: %s -> %s", sniNode, sniOld, sniNew)
	}
	if needSaveAuto || sniChanged {
		_ = e.SaveConfig()
	}

	e.Logf("Connected via [%s] (RTT=%dms, conns=%d)", st.Mode, st.RTTMs, st.ActiveConns)
	e.clearExitMonitor()
	e.triggerExitMonitorProbe()

	if mode != RouteCore && !e.tunSuppressSysProxy.Load() {
		if err := EnableSystemProxyWithBackup(httpAddr, e.proxyBackupPath); err != nil {
			e.Logf("Failed to enable system proxy: %v", err)
		} else {
			e.mu.Lock()
			e.sysProxyApplied = true
			e.mu.Unlock()
			e.Logf("System proxy enabled with crash-safe backup (%s)", httpAddr)
		}
	} else {
		_, _ = e.RecoverSystemProxyIfDirty()
		e.Logf("Core mode active: local proxy ready (%s / %s), system proxy untouched", socksAddr, httpAddr)
	}
	go e.connectPortBindingsAsync()
	return nil
}

// Disconnect stops the ApexScheduler and restores system proxy cleanly.
func (e *Engine) Disconnect() {
	e.stopAutoConnectLoop()
	e.disconnectWithWait(0)
}

func (e *Engine) disconnectWithWait(maxSchedWait time.Duration) {
	e.stopAutoConnectLoop()
	e.mu.Lock()
	if e.state != StateConnected && e.state != StateConnecting {
		e.mu.Unlock()
		return
	}
	e.state = StateDisconnected
	e.connectGen++
	e.failoverBadTicks = 0
	e.clearExitMonitor()
	e.switchingNode = -1
	e.switchingName = ""
	_, _ = e.sampleActiveTrafficLocked()
	e.prevUp = 0
	e.prevDown = 0
	e.curUpBps = 0
	e.curDownBps = 0
	connSched := e.connectingSched
	e.connectingSched = nil
	sched := e.sched
	e.sched = nil
	e.activeSchedLink = nil
	wasApplied := e.sysProxyApplied
	httpAddr := e.config.HTTPAddr
	e.sysProxyApplied = false
	e.mu.Unlock()

	if wasApplied {
		_ = DisableAndRestoreSystemProxyFor(e.proxyBackupPath, httpAddr)
		e.Logf("System proxy restored cleanly")
	}
	e.sampleDrainingTraffic()
	e.closeChainDoHClient()
	closeScheds := func() {
		if connSched != nil {
			connSched.Close()
		}
		if sched != nil {
			sched.Close()
		}
		e.disconnectPortBindings()
		e.DisconnectDrainingNode(0)
	}
	if maxSchedWait > 0 && (connSched != nil || sched != nil) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			closeScheds()
		}()
		select {
		case <-done:
		case <-time.After(maxSchedWait):
		}
	} else {
		closeScheds()
	}
	e.Logf("Disconnected from node")
}

func (e *Engine) statsLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	tickCount := 0
	for {
		select {
		case <-e.stopStats:
			return
		case <-t.C:
			tickCount++
			if tickCount%15 == 0 {
				e.checkSysProxyDrift()
			}
			e.mu.Lock()
			upDelta, downDelta := e.sampleActiveTrafficLocked()
			e.curUpBps = upDelta
			e.curDownBps = downDelta

			pt := TrafficPoint{Time: time.Now().Unix(), Up: upDelta, Down: downDelta}
			if len(e.history) >= 60 {
				e.history = append(e.history[1:], pt)
			} else {
				e.history = append(e.history, pt)
			}
			e.mu.Unlock()
			e.syncLiveSNI(true)
			e.sampleDrainingTraffic()
			if e.trafficStore != nil {
				_ = e.trafficStore.MaybePeriodicFlush()
			}
			if tickCount%5 == 0 {
				e.evaluateAutoFailoverTick(time.Now())
			}
		}
	}
}

func (e *Engine) registerTrackedStream(ts *trackedDataStream, initUp uint64) *trackedDataStream {
	if ts == nil {
		return nil
	}
	ts.id = e.nextStreamTrackID.Add(1)
	if ts.startedAt.IsZero() {
		ts.startedAt = time.Now()
	}
	if initUp > 0 {
		ts.upBytes.Add(initUp)
	}
	if e.trafficTracker != nil && ts.target != "" {
		e.trafficTracker.RecordHit(ts.target)
	}
	e.activeStreamsMu.Lock()
	if e.activeStreams == nil {
		e.activeStreams = make(map[uint64]*trackedDataStream)
	}
	e.activeStreams[ts.id] = ts
	e.activeStreamsMu.Unlock()
	return ts
}

func (e *Engine) unregisterTrackedStream(id uint64) {
	e.activeStreamsMu.Lock()
	if e.activeStreams != nil {
		delete(e.activeStreams, id)
	}
	e.activeStreamsMu.Unlock()
}

func (e *Engine) registerTrackedChainStream(ts *trackedDataStream, initUp uint64, expectedEpoch uint64) (*trackedDataStream, error) {
	if ts == nil {
		return nil, nil
	}
	e.activeStreamsMu.Lock()
	if e.chainEpoch.Load() != expectedEpoch {
		e.activeStreamsMu.Unlock()
		if ts.DataStream != nil {
			_ = ts.DataStream.Close()
		}
		return nil, errChainProxyChanged
	}
	ts.id = e.nextStreamTrackID.Add(1)
	if ts.startedAt.IsZero() {
		ts.startedAt = time.Now()
	}
	if initUp > 0 {
		ts.upBytes.Add(initUp)
	}
	if e.activeStreams == nil {
		e.activeStreams = make(map[uint64]*trackedDataStream)
	}
	e.activeStreams[ts.id] = ts
	e.activeStreamsMu.Unlock()
	if e.trafficTracker != nil && ts.target != "" {
		e.trafficTracker.RecordHit(ts.target)
	}
	return ts, nil
}

func (e *Engine) closeActiveChainStreams() int {
	e.activeStreamsMu.Lock()
	var toClose []*trackedDataStream
	for id, ts := range e.activeStreams {
		if ts != nil && ts.action == "CHAIN" {
			toClose = append(toClose, ts)
			delete(e.activeStreams, id)
		}
	}
	e.activeStreamsMu.Unlock()
	for _, ts := range toClose {
		_ = ts.Close()
	}
	return len(toClose)
}

// ActiveStreams returns a newest-first snapshot of live tracked connections (capped at 120).
func (e *Engine) ActiveStreams() []ActiveStreamInfo {
	now := time.Now()
	e.activeStreamsMu.Lock()
	out := make([]ActiveStreamInfo, 0, len(e.activeStreams))
	for _, ts := range e.activeStreams {
		if ts == nil {
			continue
		}
		dur := int64(now.Sub(ts.startedAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		out = append(out, ActiveStreamInfo{
			ID:        ts.id,
			Source:    ts.source,
			Target:    ts.target,
			Action:    ts.action,
			App:       ts.App(),
			StartedAt: ts.startedAt.Unix(),
			DurationS: dur,
			UpBytes:   ts.upBytes.Load(),
			DownBytes: ts.downBytes.Load(),
		})
	}
	e.activeStreamsMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID > out[j].ID
	})
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// AutoFailover reports whether automatic node failover is enabled.
func (e *Engine) AutoFailover() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.AutoFailover
}

// SetAutoFailover enables or disables automatic node failover on sustained tunnel loss.
func (e *Engine) SetAutoFailover(enable bool) error {
	e.mu.Lock()
	e.config.AutoFailover = enable
	if !enable {
		e.failoverBadTicks = 0
	}
	e.mu.Unlock()
	if err := e.SaveConfig(); err != nil {
		return err
	}
	if enable {
		e.Logf("[Failover] 已开启节点自动故障转移（当前节点失联 15 秒自动切至最快备用节点）")
	} else {
		e.Logf("[Failover] 已关闭节点自动故障转移")
	}
	return nil
}

func (e *Engine) evaluateAutoFailoverTick(now time.Time) {
	if e.failoverBusy.Load() {
		return
	}
	e.mu.Lock()
	enabled := e.config.AutoFailover
	nodeCount := len(e.config.Nodes)
	activeIdx := e.config.ActiveNode
	state := e.state
	sched := e.sched
	hasActiveLink := e.activeSchedLink != nil
	switching := e.switchingNode >= 0
	cooldown := e.failoverCooldown
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	limit := e.failoverTickLimit
	if limit <= 0 {
		limit = 3
	}
	if !enabled || nodeCount <= 1 || switching || (!e.lastFailoverAt.IsZero() && now.Sub(e.lastFailoverAt) < cooldown) {
		if !enabled {
			e.failoverBadTicks = 0
		}
		e.mu.Unlock()
		return
	}

	dead := false
	if state == StateError && hasActiveLink {
		dead = true
	} else if state == StateConnected && sched != nil {
		st := sched.Stats()
		if st.ActiveConns == 0 && !st.RTCConnected {
			dead = true
		}
	} else if state == StateDisconnected {
		e.failoverBadTicks = 0
		e.mu.Unlock()
		return
	} else {
		e.mu.Unlock()
		return
	}

	if !dead {
		e.failoverBadTicks = 0
		e.mu.Unlock()
		return
	}
	e.failoverBadTicks++
	trigger := e.failoverBadTicks >= limit
	if trigger {
		e.failoverBadTicks = 0
		e.lastFailoverAt = now
		e.failoverBusy.Store(true)
	}
	e.mu.Unlock()

	if trigger {
		go e.runAutoFailover(activeIdx)
	}
}

func (e *Engine) runAutoFailover(failedIdx int) {
	defer e.failoverBusy.Store(false)

	e.mu.RLock()
	n := len(e.config.Nodes)
	pingFn := e.pingNodeFn
	e.mu.RUnlock()
	if n <= 1 {
		return
	}
	if pingFn == nil {
		pingFn = e.PingNode
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	results := make([]NodePingResult, 0, n-1)
	var rMu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		if i == failedIdx {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res := pingFn(ctx, idx)
			rMu.Lock()
			results = append(results, res)
			rMu.Unlock()
		}(i)
	}
	wg.Wait()

	bestIdx := -1
	var bestRTT int64
	for _, r := range results {
		if r.Error == "" && r.RTTMs > 0 {
			if bestIdx < 0 || r.RTTMs < bestRTT {
				bestIdx = r.Index
				bestRTT = r.RTTMs
			}
		}
	}
	if bestIdx < 0 {
		e.Logf("[Failover] 自动故障转移探测完成：暂无可用备用节点")
		return
	}

	e.mu.RLock()
	var name string
	if bestIdx >= 0 && bestIdx < len(e.config.Nodes) && e.config.Nodes[bestIdx] != nil {
		name = e.config.Nodes[bestIdx].Remark
		if name == "" {
			name = fmt.Sprintf("%s:%d", e.config.Nodes[bestIdx].Host, e.config.Nodes[bestIdx].Port)
		}
	}
	e.mu.RUnlock()

	e.Logf("[Failover] 当前节点失联，自动切换至备用节点 %s (%dms)", name, bestRTT)
	if err := e.SelectNode(bestIdx); err != nil {
		e.Logf("[Failover] 自动切换节点失败: %v", err)
	}
}

func (e *Engine) checkSysProxyDrift() {
	e.mu.RLock()
	connected := e.state == StateConnected
	wantProxy := e.config.SysProxy
	applied := e.sysProxyApplied
	httpAddr := e.config.HTTPAddr
	e.mu.RUnlock()

	if !connected || !wantProxy || !applied || IsMockSysProxy() {
		e.proxyDrifted.Store(false)
		return
	}
	cur, err := QueryFullSystemProxy()
	if err != nil {
		return
	}
	drifted := !cur.Enabled || !strings.EqualFold(strings.TrimSpace(cur.Server), strings.TrimSpace(httpAddr))
	prev := e.proxyDrifted.Swap(drifted)
	if drifted && !prev {
		e.Logf("[SysProxy] Proxy drift detected (system proxy changed outside GhostFrame)")
	}
}

// OnSystemWake resets stale RTT estimators and probes live tunnels after sleep/resume or network change.
func (e *Engine) OnSystemWake() {
	if e.smartCache != nil {
		e.smartCache.BumpNetGen()
	}
	e.autoConnMu.Lock()
	wakeCh := e.autoConnWakeCh
	e.autoConnMu.Unlock()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}

	e.mu.RLock()
	sched := e.sched
	connected := e.state == StateConnected
	e.mu.RUnlock()
	if connected && sched != nil {
		sched.OnSystemWake()
		e.triggerExitMonitorProbe()
		go e.wakePortBindings()
	}
	e.checkSysProxyDrift()
}

// RestoreSystemProxySync synchronously restores pre-session system proxy during WM_QUERYENDSESSION/shutdown.
// Safe to invoke repeatedly; never disables an unrelated third-party proxy without ownership proof.
func (e *Engine) RestoreSystemProxySync() {
	e.mu.Lock()
	applied := e.sysProxyApplied
	backupPath := e.proxyBackupPath
	httpAddr := e.config.HTTPAddr
	e.sysProxyApplied = false
	e.proxyDrifted.Store(false)
	e.mu.Unlock()

	if err := RestoreWinINETAfterTun(e.tunWinINETBackupPath()); err != nil {
		e.Logf("Restore WinINET/PAC warning: %v", err)
	}
	expected := ""
	if applied {
		expected = httpAddr
	}
	if !applied {
		if backupPath == "" {
			return
		}
		if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			return
		}
	}
	_ = DisableAndRestoreSystemProxyFor(backupPath, expected)
}

// RebindSystemProxy re-applies the local GhostFrame system proxy after external drift.
func (e *Engine) RebindSystemProxy() error {
	e.mu.RLock()
	httpAddr := e.config.HTTPAddr
	backupPath := e.proxyBackupPath
	e.mu.RUnlock()
	if err := EnableSystemProxyWithBackup(httpAddr, backupPath); err != nil {
		return err
	}
	e.mu.Lock()
	e.sysProxyApplied = true
	e.mu.Unlock()
	e.proxyDrifted.Store(false)
	e.Logf("[SysProxy] System proxy rebound cleanly (%s)", httpAddr)
	return nil
}

// SetSysProxyToggle toggles the Windows system proxy setting with backup/restore.
func (e *Engine) SetSysProxyToggle(enable bool) error {
	e.mu.Lock()
	e.config.SysProxy = enable
	connected := e.state == StateConnected
	httpAddr := e.config.HTTPAddr
	e.mu.Unlock()

	_ = e.SaveConfig()

	if connected {
		if enable {
			if err := EnableSystemProxyWithBackup(httpAddr, e.proxyBackupPath); err != nil {
				e.Logf("SetSystemProxy failed: %v", err)
				return err
			}
			e.proxyDrifted.Store(false)
			e.Logf("System proxy enabled (%s)", httpAddr)
		} else {
			_ = DisableAndRestoreSystemProxy(e.proxyBackupPath)
			e.proxyDrifted.Store(false)
			e.Logf("System proxy restored cleanly")
		}
	}
	return nil
}

// Logf records a log entry in the fixed 1000-entry ring buffer.
func (e *Engine) Logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	entry := LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Message: msg,
	}
	if e.logRing != nil {
		e.logRing.Push(entry)
	}
}

// PingNow performs an explicit user-triggered RTT probe (never background polling!).
func (e *Engine) PingNow() (PingSummary, error) {
	e.mu.RLock()
	sched := e.sched
	l := e.activeLinkLocked()
	e.mu.RUnlock()

	if sched != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ms, mode, perr := sched.ProbeNow(ctx)
		cancel()
		if perr == nil && ms > 0 {
			e.mu.Lock()
			e.pingMs = ms
			e.mu.Unlock()
			e.Logf("Live RTT [%s]: %dms", mode, ms)
			return PingSummary{RTTMs: ms, Transport: mode}, nil
		}
		st := sched.Stats()
		if st.RTTMs > 0 {
			e.mu.Lock()
			e.pingMs = st.RTTMs
			e.mu.Unlock()
			e.Logf("In-band RTT [%s]: %dms", st.Mode, st.RTTMs)
			return PingSummary{RTTMs: st.RTTMs, Transport: st.Mode}, nil
		}
	}
	if l == nil {
		return PingSummary{}, errors.New("no node configured")
	}
	pr, err := gft.Ping(context.Background(), l, 5*time.Second)
	if err != nil {
		e.Logf("Manual ping failed: %v", err)
		return PingSummary{}, err
	}
	ms := pr.KnockRTT.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	e.mu.Lock()
	e.pingMs = ms
	e.mu.Unlock()
	e.Logf("Manual ping OK: Handshake=%v RTT=%dms", pr.Handshake.Round(time.Millisecond), ms)
	return PingSummary{RTTMs: ms, Transport: "uTLS-" + l.EffectiveFP()}, nil
}

// NodePingResult reports the latency probe result for a specific saved node index.
type NodePingResult struct {
	Index     int    `json:"index"`
	RTTMs     int64  `json:"rtt_ms"`
	Transport string `json:"transport,omitempty"`
	Error     string `json:"error,omitempty"`
}

// PingNode probes the saved node at idx without switching the active node or dropping the current session.
func (e *Engine) PingNode(ctx context.Context, idx int) NodePingResult {
	res := NodePingResult{Index: idx, RTTMs: -1}
	e.mu.RLock()
	var l *gft.Link
	if idx >= 0 && idx < len(e.config.Nodes) && e.config.Nodes[idx] != nil {
		cp := *e.config.Nodes[idx]
		l = &cp
	}
	activeIdx := e.config.ActiveNode
	sched := e.sched
	e.mu.RUnlock()

	if l == nil {
		res.Error = "node index out of range"
		return res
	}
	if idx == activeIdx && sched != nil {
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ms, mode, perr := sched.ProbeNow(pctx)
		cancel()
		if perr == nil && ms > 0 {
			res.RTTMs = ms
			res.Transport = mode
			return res
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	pr, err := gft.Ping(pctx, l, 5*time.Second)
	cancel()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	ms := pr.KnockRTT.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	res.RTTMs = ms
	res.Transport = "uTLS-" + l.EffectiveFP()
	return res
}

// PingAllNodes probes all configured nodes concurrently (up to 6 parallel workers).
func (e *Engine) PingAllNodes(ctx context.Context) []NodePingResult {
	e.mu.RLock()
	n := len(e.config.Nodes)
	e.mu.RUnlock()
	if n == 0 {
		return nil
	}
	results := make([]NodePingResult, n)
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = NodePingResult{Index: idx, RTTMs: -1, Error: ctx.Err().Error()}
				return
			}
			results[idx] = e.PingNode(ctx, idx)
		}(i)
	}
	wg.Wait()
	return results
}

// SetTransport updates the active node's preferred transport ("rtc" for UDP-first, "tcp" for TCP-first).
// Legacy "", "auto", "quic", "udp", "udp_first" normalize to "rtc"; "tcp_first" normalizes to "tcp".
func (e *Engine) SetTransport(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "auto", "quic", "rtc", "udp", "udp_first":
		mode = "rtc"
	case "tcp", "tcp_first":
		mode = "tcp"
	default:
		return fmt.Errorf("invalid transport mode: %s", mode)
	}
	e.mu.Lock()
	if l := e.activeLinkLocked(); l != nil {
		l.Transport = mode
	}
	shouldReconnect := e.state == StateConnected || e.state == StateConnecting || e.state == StateError
	e.mu.Unlock()
	_ = e.SaveConfig()
	e.Logf("Transport preference updated to: %s", mode)
	if shouldReconnect {
		e.Disconnect()
		go func() { _ = e.Connect() }()
	}
	return nil
}

// SetBandwidthLimits configures Smart-Brutal upload/download target Mbps (0 = Auto-Probe)
// on the active node and applies live updates immediately if connected.
func (e *Engine) SetBandwidthLimits(upMbps, downMbps int) error {
	if upMbps < 0 || upMbps > 65535 || downMbps < 0 || downMbps > 65535 {
		return errors.New("带宽目标必须在 0-65535 Mbps 之间")
	}
	e.mu.Lock()
	l := e.activeLinkLocked()
	if l == nil {
		e.mu.Unlock()
		return errors.New("未选择节点")
	}
	l.UpMbps = upMbps
	l.DownMbps = downMbps
	sched := e.sched
	e.mu.Unlock()

	if sched != nil {
		sched.UpdateBandwidth(upMbps, downMbps)
	}
	e.Logf("Smart-Brutal 带宽设置已更新: 上行=%d Mbps 下行=%d Mbps (0=自动探测)", upMbps, downMbps)
	return e.SaveConfig()
}

// NodeSummary describes a configured server node for UI rendering.
type NodeSummary struct {
	Index          int     `json:"index"`
	Name           string  `json:"name"`
	Host           string  `json:"host"`
	Port           int     `json:"port"`
	SNI            string  `json:"sni,omitempty"`
	Verify         string  `json:"verify"`
	Transport      string  `json:"transport"`
	HopRange       string  `json:"hop_range,omitempty"`
	Group          string  `json:"group,omitempty"`
	MonthlyQuotaGB float64 `json:"monthly_quota_gb,omitempty"`
	MonthUsedBytes uint64  `json:"month_used_bytes,omitempty"`
}

// ClearLogs clears recorded client log entries.
func (e *Engine) ClearLogs() {
	if e.logRing != nil {
		e.logRing.Clear()
	}
}

// TrayStatus returns a lightweight status snapshot for periodic tray icon/tooltip updates
// without serializing Clash YAML, node lists, or recent route logs.
func (e *Engine) TrayStatus() map[string]any {
	e.mu.RLock()
	state := e.state
	lastErr := e.lastErr
	sched := e.sched
	pingMs := e.pingMs
	l := e.activeLinkLocked()
	e.mu.RUnlock()

	activeMode := ""
	if sched != nil {
		st := sched.Stats()
		activeMode = st.Mode
		if st.RTTMs > 0 {
			pingMs = st.RTTMs
		}
		if lastErr == "" && st.LastErr != "" && state != StateConnected {
			lastErr = st.LastErr
		}
	}

	var nodeName, tPref string
	if l != nil {
		nodeName = l.Remark
		if nodeName == "" {
			nodeName = fmt.Sprintf("%s:%d", l.Host, l.Port)
		}
		tPref = l.EffectiveTransport()
	}
	if tPref == "" {
		tPref = "rtc"
	}

	return map[string]any{
		"state":            string(state),
		"last_err":         lastErr,
		"active_transport": activeMode,
		"transport_pref":   tPref,
		"ping_ms":          pingMs,
		"node_name":        nodeName,
	}
}

// Status returns the full UI status snapshot (including 60s history, routes, rules, and exports).
func (e *Engine) Status() map[string]any {
	return e.statusSnapshot("", true, true)
}

// StatusForTab returns a tab-scoped UI status snapshot for the desktop console, omitting
// unused history slices and skipping RecentRoutes / CustomRules / ClashYAML / LinkURI
// serialization when not needed by the active tab.
func (e *Engine) StatusForTab(tab string) map[string]any {
	return e.statusSnapshot(tab, false, false)
}

func (e *Engine) statusSnapshot(tab string, includeHistory bool, fullCompat bool) map[string]any {
	var nodeMonthUsage map[string]uint64
	if e.trafficStore != nil {
		nodeMonthUsage = e.trafficStore.NodeMonthUsage()
	}
	e.mu.RLock()
	state := e.state
	lastErr := e.lastErr
	sched := e.sched
	upBps := e.curUpBps
	downBps := e.curDownBps
	pingMs := e.pingMs
	routeMode := e.config.RouteMode
	sysProxy := e.config.SysProxy
	socksAddr := e.config.SocksAddr
	httpAddr := e.config.HTTPAddr
	activeIdx := e.config.ActiveNode
	switchingNode := e.switchingNode
	switchingName := e.switchingName
	var histCopy []TrafficPoint
	if includeHistory {
		histCopy = make([]TrafficPoint, len(e.history))
		copy(histCopy, e.history)
	}

	nodes := make([]NodeSummary, 0, len(e.config.Nodes))
	for i, n := range e.config.Nodes {
		if n == nil {
			continue
		}
		name := n.Remark
		if name == "" {
			name = fmt.Sprintf("%s:%d", n.Host, n.Port)
		}
		nk, _ := linkTrafficIdentity(n)
		nodes = append(nodes, NodeSummary{
			Index:          i,
			Name:           name,
			Host:           n.Host,
			Port:           n.Port,
			SNI:            n.SNI,
			Verify:         n.EffectiveVerify(),
			Transport:      n.EffectiveTransport(),
			HopRange:       n.HopRange,
			Group:          n.Group,
			MonthlyQuotaGB: n.MonthlyQuotaGB,
			MonthUsedBytes: nodeMonthUsage[nk],
		})
	}
	nodeGroups := append([]string(nil), e.config.NodeGroups...)
	resNodes := e.cloneResidentialNodesLocked()
	activeRes := e.config.ActiveResidential
	l := e.activeLinkLocked()
	paramStore := e.paramStore
	e.mu.RUnlock()

	var totalUp, totalDown, fecRecovered, hopCount, rekeyCount uint64
	activeMode := ""
	hopState := ""
	var rtcPorts [2]int
	var srttMs, minRTTMs int64
	var rtcPort, activeConns, activeStreams int
	var lossPct, pacingMbps float64
	var qosDegraded bool
	if sched != nil {
		st := sched.Stats()
		totalUp = st.TotalUp
		totalDown = st.TotalDown
		activeMode = st.Mode
		rtcPort = st.RTCPort
		rtcPorts = st.RTCPorts
		hopCount = st.HopCount
		hopState = st.HopState
		rekeyCount = st.RekeyCount
		srttMs = st.SRTTMs
		minRTTMs = st.MinRTTMs
		fecRecovered = st.FECRecovered
		lossPct = st.LossRate * 100.0
		pacingMbps = st.PacingMbps
		activeConns = st.ActiveConns
		activeStreams = st.ActiveStreams
		qosDegraded = st.QoSDegraded
		if st.RTTMs > 0 {
			pingMs = st.RTTMs
		}
		if lastErr == "" && st.LastErr != "" && state != StateConnected {
			lastErr = st.LastErr
		}
	}

	var nodeName, nodeHost, nodeSNI, tPref, verifyMode, hopRange string
	var nodePort, upMbps, downMbps int
	var sniRTTMs int64
	if l != nil {
		nodeName = l.Remark
		if nodeName == "" {
			nodeName = fmt.Sprintf("%s:%d", l.Host, l.Port)
		}
		nodeHost = l.Host
		nodePort = l.Port
		nodeSNI = l.SNI
		tPref = l.EffectiveTransport()
		verifyMode = l.EffectiveVerify()
		hopRange = l.HopRange
		upMbps = l.UpMbps
		downMbps = l.DownMbps
	}
	if state == StateConnected && paramStore != nil {
		liveP := paramStore.Get()
		sniRTTMs = liveP.SNIRTTMs
		if liveSNI := strings.TrimSpace(liveP.SNI); gft.IsValidSNIHost(liveSNI) {
			nodeSNI = liveSNI
			for i := range nodes {
				if nodes[i].Index == activeIdx {
					nodes[i].SNI = liveSNI
					break
				}
			}
		}
	}
	if tPref == "" {
		tPref = "rtc"
	}

	tunEnabled, tunMTU, tunStrict, tunBypass := e.TunConfig()
	out := map[string]any{
		"version":                 Version,
		"tun_enabled":             tunEnabled,
		"tun_mtu":                 tunMTU,
		"tun_strict_route":        tunStrict,
		"tun_stack":               e.TunStack(),
		"tun_bypass_domains":      tunBypass,
		"tun_exclude_cidrs":       e.TunExcludeCIDRs(),
		"block_stun_bypass":       e.BlockStunBypass(),
		"state":                   string(state),
		"last_err":                lastErr,
		"switching_node":          switchingNode,
		"switching_name":          switchingName,
		"active_transport":        activeMode,
		"transport_pref":          tPref,
		"route_mode":              string(routeMode),
		"rule_stats":              e.router.Stats(),
		"verify_mode":             verifyMode,
		"hop_range":               hopRange,
		"rtc_port":                rtcPort,
		"rtc_ports":               rtcPorts,
		"hop_count":               hopCount,
		"hop_state":               hopState,
		"rekey_count":             rekeyCount,
		"srtt_ms":                 srttMs,
		"min_rtt_ms":              minRTTMs,
		"fec_recovered":           fecRecovered,
		"loss_pct":                lossPct,
		"pacing_mbps":             pacingMbps,
		"up_mbps":                 upMbps,
		"down_mbps":               downMbps,
		"active_conns":            activeConns,
		"active_streams":          activeStreams,
		"qos_degraded":            qosDegraded,
		"auto_failover":           e.AutoFailover(),
		"chain_proxy_udp_blocked": e.chainUDPBlocked.Load(),
		"ping_ms":                 pingMs,
		"up_bps":                  upBps,
		"down_bps":                downBps,
		"total_up":                totalUp,
		"total_down":              totalDown,
		"sys_proxy":               sysProxy,
		"enable_ipv6":             e.IPv6Enabled(),
		"close_to_tray":           e.CloseToTray(),
		"proxy_drifted":           e.proxyDrifted.Load(),
		"socks_addr":              socksAddr,
		"http_addr":               httpAddr,
		"node_name":               nodeName,
		"node_host":               nodeHost,
		"node_port":               nodePort,
		"sni":                     nodeSNI,
		"sni_rtt_ms":              sniRTTMs,
		"sni_rotating":            e.sniRotating.Load(),
		"active_node":             activeIdx,
		"nodes":                   nodes,
		"node_groups":             nodeGroups,
		"residential_nodes":       resNodes,
		"active_residential":      activeRes,
		"draining_nodes":          e.DrainingNodes(),
		"config_load_err":         e.ConfigLoadError(),
		"chain_proxy":             e.ChainProxy(),
		"port_bindings":           e.PortBindingsStatus(),
		"local_proxy":             e.LocalProxyStatus(),
	}
	if includeHistory {
		out["history"] = histCopy
	}
	if em := e.ExitMonitorStatus(); em.CheckedAt > 0 || em.IP != "" || em.Country != "" {
		out["exit_monitor"] = em
	}
	if fullCompat || tab == "routes" {
		out["recent_routes"] = e.RecentRoutes()
		out["live_streams"] = e.ActiveStreams()
	}
	if fullCompat || tab == "settings" || tab == "routes" {
		out["custom_rules"] = e.CustomRules()
	}
	if fullCompat || tab == "overview" || tab == "" {
		out["link_uri"] = e.LinkURI()
		out["clash_yaml"] = e.ClashYAML()
		if _, hasStreams := out["live_streams"]; !hasStreams {
			streams := e.ActiveStreams()
			if len(streams) > 5 {
				streams = streams[:5]
			}
			out["live_streams"] = streams
		}
	}
	return out
}

// Logs returns recent log lines.
func (e *Engine) Logs() []LogEntry {
	if e.logRing == nil {
		return nil
	}
	return e.logRing.Entries()
}

// LinkURI returns the active node's ksl4:// / gft3:// link.
func (e *Engine) LinkURI() string {
	e.mu.RLock()
	l := e.activeLinkLocked()
	e.mu.RUnlock()
	if l == nil {
		return ""
	}
	return l.Encode()
}

// LinkURIForNode returns the shareable URI for node idx (falling back to LinkURI if idx < 0).
func (e *Engine) LinkURIForNode(idx int) string {
	if idx < 0 {
		return e.LinkURI()
	}
	e.mu.RLock()
	var l *gft.Link
	if idx < len(e.config.Nodes) && e.config.Nodes[idx] != nil {
		cp := *e.config.Nodes[idx]
		l = &cp
	}
	e.mu.RUnlock()
	if l == nil {
		return ""
	}
	return l.Encode()
}

// ClashYAML outputs Clash Meta / Clash Verge compatible SOCKS5 (TCP+UDP) config.
func (e *Engine) ClashYAML() string {
	e.mu.RLock()
	l := e.activeLinkLocked()
	socks := e.config.SocksAddr
	e.mu.RUnlock()
	if l == nil {
		return "# No node configured"
	}
	host, portStr, err := net.SplitHostPort(socks)
	if err != nil {
		host, portStr = "127.0.0.1", strconv.Itoa(DefaultSocksPort)
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = DefaultSocksPort
	}
	name := l.Remark
	if name == "" {
		name = "Kestrel-Apex"
	}
	return fmt.Sprintf(`proxies:
  - name: "%s"
    type: socks5
    server: %s
    port: %d
    udp: true`, name, host, port)
}

// Close shuts down local proxy listeners, active tunnel, and restores system proxy if applied.
func (e *Engine) Close() {
	e.stopOnce.Do(func() { close(e.stopStats) })
	e.mu.Lock()
	socksSrv := e.socksSrv
	httpSrv := e.httpSrv
	intSrv := e.internalTunSrv
	e.socksSrv = nil
	e.httpSrv = nil
	e.internalTunSrv = nil
	e.internalTunAddr = ""
	e.mu.Unlock()
	if socksSrv != nil {
		_ = socksSrv.Close()
	}
	if httpSrv != nil {
		_ = httpSrv.Close()
	}
	if intSrv != nil {
		_ = intSrv.Close()
	}
	e.closeChainDoHClient()
	e.closePortBindings()
	e.disconnectWithWait(1200 * time.Millisecond)
	if e.smartCache != nil {
		e.smartCache.SaveNow()
	}
	_ = e.FlushTrafficStats()
	_, _ = e.RecoverSystemProxyIfDirty()
}

// RotateSNIResult captures the result of a remote live SNI rotation on the active node.
type RotateSNIResult struct {
	OldSNI   string `json:"old_sni"`
	SNI      string `json:"sni"`
	SNIRTTMs int64  `json:"sni_rtt_ms"`
}

// RotateActiveNodeSNI triggers a zero-downtime server-side SNI hot-rotation over the
// authenticated tunnel-only panel endpoint (gft.internal.panel:80/_ksl/rotate-sni)
// and immediately syncs the new SNI and RTT into ParamStore and client.json.
func (e *Engine) RotateActiveNodeSNI(ctx context.Context, targetSNI string) (RotateSNIResult, error) {
	if !e.sniRotating.CompareAndSwap(false, true) {
		return RotateSNIResult{}, errors.New("正在切换 SNI，请稍候")
	}
	defer e.sniRotating.Store(false)

	targetSNI = strings.TrimSpace(targetSNI)
	if targetSNI != "" && !gft.IsValidSNIHost(targetSNI) {
		return RotateSNIResult{}, errors.New("目标 SNI 域名格式无效")
	}

	e.mu.RLock()
	state := e.state
	sched := e.sched
	link := e.activeSchedLink
	ps := e.paramStore
	e.mu.RUnlock()

	if state != StateConnected || sched == nil || link == nil {
		return RotateSNIResult{}, errors.New("请先连接安全隧道后再换 SNI")
	}
	if link.EffectiveVerify() != "spki" {
		return RotateSNIResult{}, errors.New("当前节点使用 CA 域名证书，不支持一键换 SNI")
	}
	psk, err := link.PSKBytes()
	if err != nil {
		return RotateSNIResult{}, err
	}

	reqBody, err := json.Marshal(struct {
		SNI string `json:"sni,omitempty"`
	}{SNI: targetSNI})
	if err != nil {
		return RotateSNIResult{}, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	hc := &http.Client{
		Timeout: 18 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				st, serr := sched.OpenStream("gft.internal.panel:80", nil)
				if serr != nil {
					return nil, serr
				}
				return dataStreamNetConn{DataStream: st}, nil
			},
		},
	}
	defer hc.CloseIdleConnections()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://gft.internal.panel/_ksl/rotate-sni", bytes.NewReader(reqBody))
	if err != nil {
		return RotateSNIResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(gft.TunnelControlAuthHeader, gft.SignTunnelControlAuth(psk, "rotate-sni", targetSNI, time.Now()))

	resp, err := hc.Do(req)
	if err != nil {
		return RotateSNIResult{}, fmt.Errorf("请求服务端换 SNI 失败: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return RotateSNIResult{}, errors.New("当前服务端版本不支持远程换 SNI，请先更新服务端")
	}

	var parsed struct {
		OK       bool   `json:"ok"`
		Error    string `json:"error"`
		OldSNI   string `json:"old_sni"`
		SNI      string `json:"sni"`
		SNIRTTMs int64  `json:"sni_rtt_ms"`
	}
	if jerr := json.Unmarshal(body, &parsed); jerr != nil {
		return RotateSNIResult{}, errors.New("当前服务端版本不支持远程换 SNI，请先更新服务端")
	}
	if !parsed.OK || !gft.IsValidSNIHost(parsed.SNI) {
		if msg := strings.TrimSpace(parsed.Error); msg != "" {
			return RotateSNIResult{}, errors.New(msg)
		}
		return RotateSNIResult{}, fmt.Errorf("服务端换 SNI 失败 (HTTP %d)", resp.StatusCode)
	}

	e.mu.RLock()
	stillSame := e.paramStore == ps && e.state == StateConnected && e.activeSchedLink == link
	e.mu.RUnlock()
	if stillSame && ps != nil {
		p := ps.Get()
		p.SNI = strings.TrimSpace(parsed.SNI)
		p.SNIRTTMs = parsed.SNIRTTMs
		ps.Set(p)
		e.syncLiveSNI(true)
	}

	return RotateSNIResult{
		OldSNI:   parsed.OldSNI,
		SNI:      strings.TrimSpace(parsed.SNI),
		SNIRTTMs: parsed.SNIRTTMs,
	}, nil
}

func sameServerLink(a, b *gft.Link) bool {
	return a != nil && b != nil && a.Host == b.Host && a.Port == b.Port && a.Pin == b.Pin && a.PSK == b.PSK
}

func (e *Engine) syncLiveSNILocked() (oldSNI, newSNI, nodeName string, changed bool) {
	if e.state != StateConnected || e.activeSchedLink == nil || e.paramStore == nil {
		return "", "", "", false
	}
	liveSNI := strings.TrimSpace(e.paramStore.Get().SNI)
	if !gft.IsValidSNIHost(liveSNI) || e.activeSchedLink.EffectiveVerify() != "spki" {
		return "", "", "", false
	}
	if e.activeSchedLink.SNI == liveSNI {
		return "", "", "", false
	}
	oldSNI = e.activeSchedLink.SNI
	e.activeSchedLink.SNI = liveSNI
	if sameServerLink(e.config.Link, e.activeSchedLink) {
		e.config.Link.SNI = liveSNI
	}
	for _, n := range e.config.Nodes {
		if sameServerLink(n, e.activeSchedLink) {
			n.SNI = liveSNI
		}
	}
	nodeName = e.activeSchedLink.Remark
	if nodeName == "" {
		nodeName = fmt.Sprintf("%s:%d", e.activeSchedLink.Host, e.activeSchedLink.Port)
	}
	return oldSNI, liveSNI, nodeName, true
}

func (e *Engine) syncLiveSNI(save bool) {
	e.mu.Lock()
	oldSNI, newSNI, nodeName, changed := e.syncLiveSNILocked()
	e.mu.Unlock()
	if !changed {
		return
	}
	e.Logf("Synced rotated server SNI for %s: %s -> %s", nodeName, oldSNI, newSNI)
	if save {
		_ = e.SaveConfig()
	}
}

func linkTrafficIdentity(l *gft.Link) (key, name string) {
	if l == nil {
		return "", ""
	}
	host := strings.TrimSpace(l.Host)
	if host != "" || l.Port > 0 {
		key = fmt.Sprintf("%s:%d", host, l.Port)
	}
	name = strings.TrimSpace(l.Remark)
	if name == "" {
		name = key
	}
	return key, name
}

func monotonicDelta(cur uint64, prev *uint64) uint64 {
	if cur > *prev {
		delta := cur - *prev
		*prev = cur
		return delta
	}
	return 0
}

func (e *Engine) sampleActiveTrafficLocked() (upDelta, downDelta uint64) {
	if e.sched == nil {
		return 0, 0
	}
	st := e.sched.Stats()
	curUp := st.TotalUp
	curDown := st.TotalDown
	if st.RTTMs > 0 {
		e.pingMs = st.RTTMs
	}
	upDelta = monotonicDelta(curUp, &e.prevUp)
	downDelta = monotonicDelta(curDown, &e.prevDown)
	if e.trafficStore != nil && (upDelta > 0 || downDelta > 0) {
		nk, nn := linkTrafficIdentity(e.activeSchedLink)
		e.trafficStore.Add(nk, nn, upDelta, downDelta)
	}
	return upDelta, downDelta
}

func (e *Engine) sampleSingleDrainingLocked(ds *drainingScheduler) {
	if ds == nil || ds.sched == nil {
		return
	}
	st := ds.sched.Stats()
	upDelta := monotonicDelta(st.TotalUp, &ds.prevUp)
	downDelta := monotonicDelta(st.TotalDown, &ds.prevDown)
	if e.trafficStore != nil && (upDelta > 0 || downDelta > 0) {
		e.trafficStore.Add(ds.nodeKey, ds.nodeName, upDelta, downDelta)
	}
}

func (e *Engine) sampleDrainingTraffic() {
	e.drainingMu.Lock()
	for _, ds := range e.drainingScheds {
		e.sampleSingleDrainingLocked(ds)
	}
	e.drainingMu.Unlock()
}

// TrafficOverview returns compact today/week/month/all-time persistent traffic totals.
func (e *Engine) TrafficOverview() TrafficOverview {
	if e.trafficStore == nil {
		return TrafficOverview{}
	}
	return e.trafficStore.Overview()
}

// TrafficStatsSnapshot returns full daily/weekly/monthly/per-node persistent traffic stats.
func (e *Engine) TrafficStatsSnapshot() TrafficStatsSnapshot {
	if e.trafficStore == nil {
		return TrafficStatsSnapshot{}
	}
	e.mu.RLock()
	liveNames := make(map[string]string, len(e.config.Nodes))
	for _, n := range e.config.Nodes {
		nk, nn := linkTrafficIdentity(n)
		if nk != "" && nn != "" {
			liveNames[nk] = nn
		}
	}
	e.mu.RUnlock()
	return e.trafficStore.Snapshot(liveNames)
}

// FlushTrafficStats samples any pending in-flight deltas and persists dirty stats to disk.
func (e *Engine) FlushTrafficStats() error {
	e.mu.Lock()
	_, _ = e.sampleActiveTrafficLocked()
	e.mu.Unlock()
	e.sampleDrainingTraffic()
	if e.trafficStore == nil {
		return nil
	}
	return e.trafficStore.Flush()
}

// ResetTrafficStats clears all persistent and in-memory historical traffic statistics.
func (e *Engine) ResetTrafficStats() error {
	if e.trafficStore == nil {
		return nil
	}
	return e.trafficStore.Reset()
}
