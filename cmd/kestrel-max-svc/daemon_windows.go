//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"ghostframe/internal/netbind"
	"ghostframe/internal/tunstack"
	"ghostframe/internal/tunsvc"
	"ghostframe/internal/wintun"
)

type activeTunRuntime struct {
	adapter         *wintun.Adapter
	session         *wintun.Session
	bridge          *tunstack.Bridge
	stopPump        chan struct{}
	teardown        func()
	addByp          func([]string)
	cleanStunRoutes func() int
}

type serviceDaemon struct {
	opMu      sync.Mutex
	mu        sync.Mutex
	rt        *activeTunRuntime
	cfg       tunsvc.StartRequest
	physIf    string
	physGW    string
	fwRuleExe string
	lastErr   string
	closed    atomic.Bool

	pipeLn  *tunsvc.PipeListener
	httpSrv *http.Server
}

var flushDNSCacheFn = wintun.FlushDNSCache

func newServiceDaemon() *serviceDaemon {
	d := &serviceDaemon{
		cfg: tunsvc.StartRequest{
			BlockStunBypass: true,
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", d.wrapAuth(d.handleHealth))
	mux.HandleFunc("/status", d.wrapAuth(d.handleStatus))
	mux.HandleFunc("/start", d.wrapAuth(d.handleStart))
	mux.HandleFunc("/stop", d.wrapAuth(d.handleStop))
	mux.HandleFunc("/upstream", d.wrapAuth(d.handleUpstream))
	mux.HandleFunc("/routes/bypass", d.wrapAuth(d.handleBypass))
	d.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return d
}

func (d *serviceDaemon) wrapAuth(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(tunsvc.ClientHdr) != tunsvc.ClientHdrV {
			writeSvcErr(w, http.StatusForbidden, "forbidden: missing client header")
			return
		}
		fn(w, r)
	}
}

func writeSvcJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSvcErr(w http.ResponseWriter, code int, msg string) {
	writeSvcJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func (d *serviceDaemon) startServer() error {
	// Always clean up any orphaned NRPT/bypass state from a previous crash before serving.
	wintun.CleanupStaleNetworkState()
	netbind.SetWindowsBindActive(true)
	netbind.StartWindowsRouteMonitor()

	ln, err := tunsvc.ListenPipe(tunsvc.PipeName)
	if err != nil {
		return err
	}
	d.pipeLn = ln
	go func() {
		_ = d.httpSrv.Serve(ln)
	}()
	go d.watchdogLoop()
	return nil
}

func (d *serviceDaemon) shutdown() {
	if !d.closed.CompareAndSwap(false, true) {
		return
	}
	d.stopTUN()
	netbind.StopWindowsRouteMonitor()
	if d.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = d.httpSrv.Shutdown(ctx)
		cancel()
	}
	if d.pipeLn != nil {
		_ = d.pipeLn.Close()
	}
}

func (d *serviceDaemon) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeSvcJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": tunsvc.SvcVersion,
	})
}

func (d *serviceDaemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeSvcJSON(w, http.StatusOK, d.snapshotStatus())
}

func (d *serviceDaemon) snapshotStatus() tunsvc.StatusResponse {
	d.mu.Lock()
	rt := d.rt
	cfg := d.cfg
	physIf := d.physIf
	physGW := d.physGW
	lastErr := d.lastErr
	d.mu.Unlock()

	resp := tunsvc.StatusResponse{
		OK:              true,
		ServiceVersion:  tunsvc.SvcVersion,
		TunActive:       rt != nil,
		AdapterName:     tunsvc.AdapterName,
		AdapterIP:       "198.18.0.2/15",
		MTU:             cfg.MTU,
		StrictRoute:     cfg.StrictRoute,
		EnableIPv6:      cfg.EnableIPv6,
		BlockStunBypass: cfg.BlockStunBypass,
		StackMode:       cfg.StackMode,
		PhysicalIface:   physIf,
		PhysicalGateway: physGW,
		SocksAddr:       cfg.SocksAddr,
		LastError:       lastErr,
	}
	if resp.MTU <= 0 {
		resp.MTU = 1500
	}
	if resp.StackMode == "" {
		resp.StackMode = "mixed"
	}
	if rt != nil && rt.bridge != nil {
		resp.BlockStunBypass = rt.bridge.BlockStunBypass()
		resp.EffectiveStack = rt.bridge.EffectiveStack()
		st := rt.bridge.Stats()
		resp.Stats = &tunsvc.TunStats{
			Active:      st.Active,
			MTU:         st.MTU,
			TCPConns:    st.TCPConns,
			UDPConns:    st.UDPConns,
			ActiveTCP:   st.ActiveTCP,
			ActiveUDP:   st.ActiveUDP,
			DNSQueries:  st.DNSQueries,
			PacketsIn:   st.PacketsIn,
			PacketsOut:  st.PacketsOut,
			FakeIPEntry: st.FakeIPEntry,
		}
	}
	return resp
}

func (d *serviceDaemon) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSvcErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req tunsvc.StartRequest
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeSvcErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !tunsvc.ValidateLoopbackAddr(req.SocksAddr) {
		writeSvcErr(w, http.StatusBadRequest, "socks_addr must be loopback 127.0.0.1/::1")
		return
	}
	if req.MTU < 576 || req.MTU > 9000 {
		req.MTU = 1500
	}
	if err := d.startTUN(req); err != nil {
		writeSvcErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeSvcJSON(w, http.StatusOK, d.snapshotStatus())
}

func (d *serviceDaemon) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSvcErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	d.stopTUN()
	writeSvcJSON(w, http.StatusOK, d.snapshotStatus())
}

func (d *serviceDaemon) handleUpstream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSvcErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req tunsvc.UpstreamRequest
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 256<<10)).Decode(&req); err != nil {
		writeSvcErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.SocksAddr != "" && !tunsvc.ValidateLoopbackAddr(req.SocksAddr) {
		writeSvcErr(w, http.StatusBadRequest, "socks_addr must be loopback")
		return
	}
	d.mu.Lock()
	rt := d.rt
	if rt == nil {
		d.mu.Unlock()
		writeSvcErr(w, http.StatusConflict, "tun not active")
		return
	}
	if req.SocksAddr != "" {
		d.cfg.SocksAddr = req.SocksAddr
	}
	if req.EnableIPv6 != nil {
		d.cfg.EnableIPv6 = *req.EnableIPv6
	}
	d.mu.Unlock()
	if rt.bridge != nil {
		if req.SocksAddr != "" {
			rt.bridge.SetUpstream(req.SocksAddr)
		}
		if req.EnableIPv6 != nil {
			rt.bridge.SetIPv6(*req.EnableIPv6)
		}
	}
	writeSvcJSON(w, http.StatusOK, d.snapshotStatus())
}

func (d *serviceDaemon) handleBypass(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSvcErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req tunsvc.BypassRequest
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 512<<10)).Decode(&req); err != nil {
		writeSvcErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	d.opMu.Lock()
	d.mu.Lock()
	rt := d.rt
	prevBlockStun := d.cfg.BlockStunBypass
	d.cfg.BypassIPs = append([]string(nil), req.BypassIPs...)
	d.cfg.BypassDomains = append([]string(nil), req.BypassDomains...)
	d.cfg.BlockStunBypass = req.BlockStunBypass
	if rt == nil {
		d.mu.Unlock()
		d.opMu.Unlock()
		writeSvcErr(w, http.StatusConflict, "tun not active")
		return
	}
	d.mu.Unlock()
	if rt.addByp != nil && len(req.BypassIPs) > 0 {
		rt.addByp(req.BypassIPs)
	}
	var evicted []string
	if rt.bridge != nil {
		prevBlockStun = rt.bridge.BlockStunBypass()
		rt.bridge.SetBypassDomains(req.BypassDomains)
		evicted = rt.bridge.SetBlockStunBypass(req.BlockStunBypass)
	}
	removedRoutes := 0
	if req.BlockStunBypass && rt.cleanStunRoutes != nil {
		removedRoutes = rt.cleanStunRoutes()
	}
	if prevBlockStun != req.BlockStunBypass || len(evicted) > 0 || removedRoutes > 0 {
		flushDNSCacheFn()
	}
	d.opMu.Unlock()
	writeSvcJSON(w, http.StatusOK, d.snapshotStatus())
}

func (d *serviceDaemon) startTUN(req tunsvc.StartRequest) error {
	d.opMu.Lock()
	defer d.opMu.Unlock()
	return d.startTUNLocked(req)
}

func (d *serviceDaemon) startTUNLocked(req tunsvc.StartRequest) error {
	d.stopTUNLocked()

	if req.StackMode == "" {
		req.StackMode = "mixed"
	}

	var phys netbind.WindowsDefaultInterface
	var ok bool
	for attempt := 0; attempt < 3; attempt++ {
		phys, ok = netbind.RefreshWindowsDefaultInterface()
		if ok && phys.LUID != 0 {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	if !ok || phys.LUID == 0 {
		err := errors.New("物理出口网卡尚未就绪（无默认网关）")
		d.setLastErr(err.Error())
		return err
	}
	physName := phys.Name
	physGW := ""
	physDNS := phys.DNSServers
	if phys.GatewayV4 != nil {
		physGW = phys.GatewayV4.String()
	} else if phys.GatewayV6 != nil {
		physGW = phys.GatewayV6.String()
	}

	adapter, err := wintun.CreateAdapter(tunsvc.AdapterName, tunsvc.TunnelType)
	if err != nil {
		d.setLastErr(err.Error())
		return err
	}
	sess, err := adapter.StartSession()
	if err != nil {
		adapter.Close()
		d.setLastErr(err.Error())
		return err
	}

	combinedBypass := make([]string, 0, len(req.BypassIPs)+len(req.RouteExcludeCIDRs))
	combinedBypass = append(combinedBypass, req.BypassIPs...)
	combinedBypass = append(combinedBypass, req.RouteExcludeCIDRs...)

	// Configure adapter IP/routes BEFORE starting NewBridge so 198.18.0.2 is already bound
	// when Mixed/System native OS TCP listener binds to 198.18.0.2:0.
	netState, err := wintun.ConfigureAdapter(adapter.LUID(), wintun.NetConfigOptions{
		MTU:           req.MTU,
		EnableIPv6:    req.EnableIPv6,
		StrictRoute:   req.StrictRoute,
		PhysLUID:      phys.LUID,
		PhysGatewayV4: phys.GatewayV4,
		PhysGatewayV6: phys.GatewayV6,
		BypassCIDRs:   combinedBypass,
	})
	if err != nil {
		sess.Close()
		adapter.Close()
		wintun.CleanupStaleNetworkState()
		d.setLastErr(err.Error())
		return err
	}

	if req.StackMode != "gvisor" {
		if exe, eerr := os.Executable(); eerr == nil && exe != "" && d.fwRuleExe != exe {
			wintun.EnsureSystemTCPFirewallRule(exe)
			d.fwRuleExe = exe
		}
	}

	cachePath := filepath.Join(wintun.ProgramDataDir(), "fakeip_cache.json")
	bridge, err := tunstack.NewBridge(sess, tunstack.BridgeConfig{
		MTU:             req.MTU,
		UpstreamSOCKS:   req.SocksAddr,
		EnableIPv6:      req.EnableIPv6,
		BlockStunBypass: req.BlockStunBypass,
		DesktopProfile:  true,
		StackMode:       req.StackMode,
		TunIPv4:         "198.18.0.2",
		FakeCachePath:   cachePath,
		BypassDomains:   req.BypassDomains,
		PhysicalDNS:     physDNS,
		OnBypassDomainIPs: func(domain string, ips []string) {
			wintun.AddDynamicBypassRoutesForDomain(netState, domain, ips)
		},
	})
	if err != nil {
		wintun.TeardownAdapterConfig(netState)
		sess.Close()
		adapter.Close()
		d.setLastErr(err.Error())
		return err
	}

	stopPump := make(chan struct{})
	go func() {
		buf := make([]byte, 0, req.MTU+128)
		for {
			select {
			case <-stopPump:
				return
			default:
			}
			pkt, rerr := sess.ReadPacket(buf)
			if rerr != nil {
				return
			}
			buf = pkt
			bridge.PushPacket(pkt)
		}
	}()

	d.mu.Lock()
	d.rt = &activeTunRuntime{
		adapter:         adapter,
		session:         sess,
		bridge:          bridge,
		stopPump:        stopPump,
		teardown:        func() { wintun.TeardownAdapterConfig(netState) },
		addByp:          func(cidrs []string) { wintun.AddBypassRoutes(netState, cidrs) },
		cleanStunRoutes: func() int { return wintun.RemoveDynamicBypassRoutesByDomain(netState, tunstack.IsStunBypassDomain) },
	}
	d.cfg = req
	d.physIf = physName
	d.physGW = physGW
	d.lastErr = ""
	d.mu.Unlock()
	return nil
}

func (d *serviceDaemon) setLastErr(msg string) {
	d.mu.Lock()
	d.lastErr = msg
	d.mu.Unlock()
}

func (d *serviceDaemon) stopTUN() {
	d.opMu.Lock()
	defer d.opMu.Unlock()
	d.stopTUNLocked()
}

func (d *serviceDaemon) stopTUNLocked() {
	d.mu.Lock()
	rt := d.rt
	d.rt = nil
	d.mu.Unlock()
	if rt == nil {
		wintun.CleanupStaleNetworkState()
		return
	}
	close(rt.stopPump)
	rt.session.Close()
	rt.bridge.Close()
	rt.teardown()
	rt.adapter.Close()
}

func (d *serviceDaemon) watchdogLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	failStreak := 0
	var lastSocksProbe time.Time

	for !d.closed.Load() {
		<-ticker.C
		if d.closed.Load() {
			return
		}
		d.mu.Lock()
		rt := d.rt
		pid := d.cfg.CallerPID
		socks := d.cfg.SocksAddr
		d.mu.Unlock()
		if rt == nil {
			failStreak = 0
			lastSocksProbe = time.Time{}
			continue
		}

		// Refresh physical interface DNS in case physical network changed.
		if phys, ok := netbind.GetWindowsDefaultInterface(); ok && len(phys.DNSServers) > 0 {
			rt.bridge.SetPhysicalDNS(phys.DNSServers)
		}

		pidAlive := pid != 0 && isProcessAlive(pid)
		if pid != 0 && !pidAlive {
			d.setLastErr("Caller core process exited; TUN stopped automatically")
			d.stopTUN()
			failStreak = 0
			lastSocksProbe = time.Time{}
			continue
		}
		if socks != "" {
			// When caller PID is known alive, throttle raw SOCKS5 probe to 30s to avoid
			// generating unauthenticated handshake noise on the local SOCKS5 listener every 2s.
			probeInterval := 2 * time.Second
			if pidAlive {
				probeInterval = 30 * time.Second
			}
			if lastSocksProbe.IsZero() || time.Since(lastSocksProbe) >= probeInterval {
				lastSocksProbe = time.Now()
				c, err := net.DialTimeout("tcp", socks, 800*time.Millisecond)
				if err != nil {
					failStreak++
					if failStreak >= 3 {
						d.setLastErr("SOCKS5 upstream unreachable; TUN stopped automatically")
						d.stopTUN()
						failStreak = 0
					}
				} else {
					_ = c.Close()
					failStreak = 0
				}
			}
		}
	}
}

func isProcessAlive(pid uint32) bool {
	if pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// If ERROR_ACCESS_DENIED, process exists; if ERROR_INVALID_PARAMETER, it exited.
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	const stillActive = 259
	return code == stillActive
}

type windowsSvcHandler struct {
	daemon *serviceDaemon
}

func (h *windowsSvcHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	if err := h.daemon.startServer(); err != nil {
		return true, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			h.daemon.shutdown()
			return false, 0
		}
	}
	h.daemon.shutdown()
	return false, 0
}
