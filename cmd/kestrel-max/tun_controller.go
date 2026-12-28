//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/client"
	"ghostframe/internal/netbind"
	"ghostframe/internal/tunsvc"
)

type tunEngine interface {
	TunConfig() (enabled bool, mtu int, strictRoute bool, bypassDomains []string)
	SetTunConfig(enabled bool, mtu int, strictRoute bool, bypassDomains []string) error
	TunStack() string
	TunExcludeCIDRs() []string
	SetTunAdvanced(stackMode string, excludeCIDRs []string) error
	BlockStunBypass() bool
	StatusForTab(tab string) map[string]any
	IsConnected() bool
	ExternalTunActive() bool
	SetExternalTunActive(active bool)
	SetDirectDNSBypass(active bool)
	SocksListenAddr() string
	TunUpstreamAddr() string
	IPv6Enabled() bool
	NodeHostIPs() []string
	NodeHostIPv6s() []string
	Logf(format string, args ...any)
}

type tunSvcClient interface {
	Status(ctx context.Context) (tunsvc.StatusResponse, error)
	Start(ctx context.Context, req tunsvc.StartRequest) (tunsvc.StatusResponse, error)
	Stop(ctx context.Context) error
	UpdateUpstream(ctx context.Context, req tunsvc.UpstreamRequest) error
	UpdateBypass(ctx context.Context, req tunsvc.BypassRequest) error
	EnableLockdown(ctx context.Context, req tunsvc.LockdownRequest) (tunsvc.StatusResponse, error)
	DisableLockdown(ctx context.Context) (tunsvc.StatusResponse, error)
}

type maxTunController struct {
	syncMu      sync.Mutex
	stateMu     sync.Mutex
	syncing     atomic.Bool
	syncPending atomic.Bool

	eng              tunEngine
	cli              tunSvcClient
	querySvcState    func() tunsvc.ServiceInstallState
	refreshPhysIface func() (netbind.WindowsDefaultInterface, bool)
	startTimeout     time.Duration
	statusTimeout    time.Duration

	running           bool
	lastMTU           int
	lastSR            bool
	lastV6            bool
	lastS5            string
	lastStack         string
	lastExclude       string
	lastPhysLUID      uint64
	lastPhysGW        string
	lastErr           string
	idlePolicySynced  bool
	lastIdleBlockStun bool

	onEventMu sync.RWMutex
	onEventFn func(eventType string, payload map[string]any)

	stopWD    chan struct{}
	wdOnce    sync.Once
	closeOnce sync.Once
}

func newMaxTunController(eng *client.Engine) *maxTunController {
	return &maxTunController{
		eng:              eng,
		cli:              tunsvc.NewClient(tunsvc.PipeName),
		querySvcState:    tunsvc.QueryServiceState,
		refreshPhysIface: netbind.RefreshWindowsDefaultInterface,
		startTimeout:     25 * time.Second,
		statusTimeout:    900 * time.Millisecond,
		stopWD:           make(chan struct{}),
	}
}

func (c *maxTunController) getStatusTimeout() time.Duration {
	if c.statusTimeout > 0 {
		return c.statusTimeout
	}
	return 900 * time.Millisecond
}

func (c *maxTunController) getStartTimeout() time.Duration {
	if c.startTimeout > 0 {
		return c.startTimeout
	}
	return 25 * time.Second
}

func (c *maxTunController) svcState() tunsvc.ServiceInstallState {
	if c.querySvcState != nil {
		return c.querySvcState()
	}
	return tunsvc.QueryServiceState()
}

func (c *maxTunController) physIface() (netbind.WindowsDefaultInterface, bool) {
	if c.refreshPhysIface != nil {
		return c.refreshPhysIface()
	}
	return netbind.RefreshWindowsDefaultInterface()
}

func findServiceBinary() string {
	var cands []string
	if exe, err := os.Executable(); err == nil && exe != "" {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "kestrel-max-svc.exe"))
	}
	cands = append(cands, tunsvc.InstalledServiceExePath())
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (c *maxTunController) SetOnEvent(fn func(eventType string, payload map[string]any)) {
	c.onEventMu.Lock()
	c.onEventFn = fn
	c.onEventMu.Unlock()
}

func (c *maxTunController) emitEvent(eventType string, payload map[string]any) {
	c.onEventMu.RLock()
	fn := c.onEventFn
	c.onEventMu.RUnlock()
	if fn != nil {
		fn(eventType, payload)
	}
}

func (c *maxTunController) Status() map[string]any {
	svcState := c.svcState()
	enabled, mtu, strict, domains := c.eng.TunConfig()
	stackMode := c.eng.TunStack()
	excludeCIDRs := c.eng.TunExcludeCIDRs()

	out := map[string]any{
		"supported":         true,
		"service_state":     string(svcState),
		"service_name":      tunsvc.ServiceName,
		"tun_enabled":       enabled,
		"tun_active":        false,
		"mtu":               mtu,
		"strict_route":      strict,
		"stack_mode":        stackMode,
		"bypass_domains":    domains,
		"exclude_cidrs":     excludeCIDRs,
		"block_stun_bypass": c.eng.BlockStunBypass(),
	}

	c.stateMu.Lock()
	lastErr := c.lastErr
	c.stateMu.Unlock()

	if svcState == tunsvc.StateRunning {
		ctx, cancel := context.WithTimeout(context.Background(), c.getStatusTimeout())
		st, err := c.cli.Status(ctx)
		cancel()
		if err == nil {
			if !st.TunActive && !c.syncing.Load() {
				c.stateMu.Lock()
				c.running = false
				c.stateMu.Unlock()
			}
			out["tun_active"] = st.TunActive
			out["adapter_name"] = st.AdapterName
			out["adapter_ip"] = st.AdapterIP
			out["physical_iface"] = st.PhysicalIface
			out["physical_gateway"] = st.PhysicalGateway
			out["effective_stack"] = st.EffectiveStack
			out["lockdown_active"] = st.LockdownActive
			ldMode := st.LockdownMode
			if ldMode == "" {
				if st.LockdownActive {
					ldMode = tunsvc.LockdownModeTun
				} else {
					ldMode = tunsvc.LockdownModeNone
				}
			}
			out["lockdown_mode"] = ldMode
			out["lockdown_apps"] = st.LockdownApps
			out["lockdown_dns_blackhole"] = st.LockdownDNSBlackhole
			out["stats"] = st.Stats
			if st.TunActive {
				out["block_stun_bypass"] = st.BlockStunBypass
			}
			if st.LastError != "" && lastErr == "" {
				lastErr = st.LastError
			}
		} else if lastErr == "" {
			lastErr = err.Error()
		}
	}
	if lastErr != "" {
		out["last_error"] = lastErr
	}
	return out
}

func (c *maxTunController) InstallService() error {
	svcExe := findServiceBinary()
	if svcExe == "" {
		return errors.New("未找到 kestrel-max-svc.exe，请确保它与 Kestrel-Max.exe 位于同一目录")
	}
	if err := tunsvc.RequestElevatedInstall(svcExe); err != nil {
		c.setErr(err.Error())
		return err
	}
	c.setErr("")
	c.eng.Logf("[TUN] KestrelMaxService installed and running")
	return nil
}

func (c *maxTunController) UninstallService() error {
	c.stopLockedWrapper()
	svcExe := findServiceBinary()
	if svcExe == "" {
		svcExe = tunsvc.InstalledServiceExePath()
	}
	if err := tunsvc.RequestElevatedUninstall(svcExe); err != nil {
		return err
	}
	_, mtu, strict, domains := c.eng.TunConfig()
	_ = c.eng.SetTunConfig(false, mtu, strict, domains)
	c.eng.SetExternalTunActive(false)
	c.eng.Logf("[TUN] KestrelMaxService uninstalled")
	return nil
}

func (c *maxTunController) SetEnabled(enabled bool) error {
	_, mtu, strict, domains := c.eng.TunConfig()
	if enabled {
		if c.svcState() != tunsvc.StateRunning {
			return errors.New("TUN 服务尚未安装或未运行，请先点击「授权安装服务」")
		}
	}
	if err := c.eng.SetTunConfig(enabled, mtu, strict, domains); err != nil {
		return err
	}
	return c.syncInternal(false)
}

func (c *maxTunController) UpdateOptions(mtu int, strictRoute bool, stackMode string, bypassDomains, excludeCIDRs []string) error {
	enabled, _, _, _ := c.eng.TunConfig()
	if err := c.eng.SetTunConfig(enabled, mtu, strictRoute, bypassDomains); err != nil {
		c.setErr(err.Error())
		return err
	}
	if stackMode == "" {
		stackMode = c.eng.TunStack()
	}
	if err := c.eng.SetTunAdvanced(stackMode, excludeCIDRs); err != nil {
		c.setErr(err.Error())
		return err
	}
	return c.syncInternal(true)
}

func lockdownStatusMap(st tunsvc.StatusResponse) map[string]any {
	mode := st.LockdownMode
	if mode == "" {
		if st.LockdownActive {
			mode = tunsvc.LockdownModeTun
		} else {
			mode = tunsvc.LockdownModeNone
		}
	}
	return map[string]any{
		"tun_active":             st.TunActive,
		"lockdown_active":        st.LockdownActive,
		"lockdown_mode":          mode,
		"lockdown_apps":          st.LockdownApps,
		"lockdown_dns_blackhole": st.LockdownDNSBlackhole,
	}
}

func (c *maxTunController) EnableLockdown(appPaths []string, callerPID uint32, mode string, persistOnCallerExit bool) (map[string]any, error) {
	if c.svcState() != tunsvc.StateRunning {
		return nil, errors.New("KestrelMaxService 未运行，无法启用 WFP 内核硬锁")
	}
	normMode, ok := tunsvc.NormalizeLockdownMode(mode)
	if !ok {
		return nil, errors.New("不支持的 WFP 锁定模式，仅支持 tun_only 或 block_all")
	}
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := c.cli.EnableLockdown(ctx, tunsvc.LockdownRequest{
		AppPaths:            appPaths,
		CallerPID:           callerPID,
		Mode:                normMode,
		PersistOnCallerExit: persistOnCallerExit,
	})
	if err != nil {
		return nil, err
	}
	res := lockdownStatusMap(st)
	c.emitEvent("lockdown_changed", res)
	return res, nil
}

func (c *maxTunController) DisableLockdown() (map[string]any, error) {
	if c.svcState() != tunsvc.StateRunning {
		return nil, errors.New("KestrelMaxService 未运行")
	}
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := c.cli.DisableLockdown(ctx)
	if err != nil {
		return nil, err
	}
	res := lockdownStatusMap(st)
	c.emitEvent("lockdown_changed", res)
	return res, nil
}

func (c *maxTunController) SyncEngineState() {
	if !c.syncMu.TryLock() {
		c.syncPending.Store(true)
		return
	}
	defer c.syncMu.Unlock()
	_ = c.syncInternalLocked(false)
	for c.syncPending.Swap(false) {
		_ = c.syncInternalLocked(false)
	}
}

func (c *maxTunController) SyncEngineStateStrict() error {
	enabled, _, _, domains := c.eng.TunConfig()
	svcState := c.svcState()
	c.stateMu.Lock()
	wasRunning := c.running
	c.stateMu.Unlock()

	if !enabled || svcState != tunsvc.StateRunning {
		if !wasRunning && !c.eng.ExternalTunActive() {
			if svcState == tunsvc.StateRunning {
				c.syncIdleBypass(domains)
			}
			return nil
		}
		return c.syncInternal(false)
	}

	if !wasRunning && !c.eng.ExternalTunActive() {
		ctx, cancel := context.WithTimeout(context.Background(), c.getStatusTimeout())
		st, err := c.cli.Status(ctx)
		cancel()
		if err != nil || !st.TunActive {
			if err == nil {
				c.syncIdleBypass(domains)
			}
			return nil
		}
	}
	return c.syncInternal(false)
}

func (c *maxTunController) syncIdleBypass(domains []string) {
	if c.svcState() != tunsvc.StateRunning {
		return
	}
	blockStun := c.eng.BlockStunBypass()
	c.stateMu.Lock()
	alreadySynced := c.idlePolicySynced && c.lastIdleBlockStun == blockStun
	c.stateMu.Unlock()
	if alreadySynced {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.getStatusTimeout())
	_ = c.cli.UpdateBypass(ctx, tunsvc.BypassRequest{
		BypassDomains:   domains,
		BlockStunBypass: blockStun,
	})
	cancel()
	c.stateMu.Lock()
	c.idlePolicySynced = true
	c.lastIdleBlockStun = blockStun
	c.stateMu.Unlock()
}

func (c *maxTunController) StartWatchdog() {
	c.wdOnce.Do(func() {
		go c.watchdogLoop()
	})
}

type watchdogState struct {
	backoff          time.Duration
	nextRetryAt      time.Time
	statusFailStreak int
}

func (c *maxTunController) watchdogStep(now time.Time, ws *watchdogState) {
	const maxBackoff = 20 * time.Second
	if ws.backoff <= 0 {
		ws.backoff = 5 * time.Second
	}

	enabled, _, _, _ := c.eng.TunConfig()
	stOverview := c.eng.StatusForTab("overview")
	routeMode, _ := stOverview["route_mode"].(string)
	wantActive := enabled && c.eng.IsConnected() && routeMode != string(client.RouteCore) && routeMode != string(client.RouteDirect)
	if !wantActive {
		ws.backoff = 5 * time.Second
		ws.nextRetryAt = time.Time{}
		ws.statusFailStreak = 0
		return
	}

	if c.syncing.Load() {
		return
	}

	svcState := c.svcState()
	if svcState != tunsvc.StateRunning {
		c.stateMu.Lock()
		c.running = false
		c.stateMu.Unlock()
		if c.eng.ExternalTunActive() {
			c.eng.SetExternalTunActive(false)
		}
		ws.statusFailStreak = 0
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), c.getStatusTimeout())
	st, err := c.cli.Status(ctx)
	cancel()
	if err == nil && st.TunActive {
		ws.backoff = 5 * time.Second
		ws.nextRetryAt = time.Time{}
		ws.statusFailStreak = 0
		return
	}

	if err != nil {
		ws.statusFailStreak++
		if ws.statusFailStreak < 2 {
			return
		}
	} else {
		ws.statusFailStreak = 0
	}

	if !ws.nextRetryAt.IsZero() && now.Before(ws.nextRetryAt) {
		return
	}
	if serr := c.syncInternal(true); serr != nil {
		ws.nextRetryAt = now.Add(ws.backoff)
		ws.backoff *= 2
		if ws.backoff > maxBackoff {
			ws.backoff = maxBackoff
		}
	} else {
		ws.backoff = 5 * time.Second
		ws.nextRetryAt = time.Time{}
		ws.statusFailStreak = 0
	}
}

func (c *maxTunController) watchdogLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	ws := watchdogState{backoff: 5 * time.Second}

	for {
		select {
		case <-c.stopWD:
			return
		case <-ticker.C:
		}
		c.watchdogStep(time.Now(), &ws)
	}
}

func (c *maxTunController) Close() {
	c.closeOnce.Do(func() {
		close(c.stopWD)
	})
	c.stopLockedWrapper()
	c.eng.SetExternalTunActive(false)
}

func (c *maxTunController) setErr(msg string) {
	c.stateMu.Lock()
	c.lastErr = msg
	c.stateMu.Unlock()
}

func (c *maxTunController) stopLockedWrapper() {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	c.stateMu.Lock()
	wasRunning := c.running
	c.stateMu.Unlock()
	if wasRunning || c.svcState() == tunsvc.StateRunning {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = c.cli.Stop(ctx)
		cancel()
	}
	c.stateMu.Lock()
	c.running = false
	c.stateMu.Unlock()
}

func (c *maxTunController) syncInternal(forceRestart bool) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	err := c.syncInternalLocked(forceRestart)
	for c.syncPending.Swap(false) {
		_ = c.syncInternalLocked(false)
	}
	return err
}

func isTunNotActiveErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "tun not active")
}

func (c *maxTunController) syncInternalLocked(forceRestart bool) error {
	c.syncing.Store(true)
	defer c.syncing.Store(false)

	enabled, mtu, strict, domains := c.eng.TunConfig()
	stackMode := c.eng.TunStack()
	excludeCIDRs := c.eng.TunExcludeCIDRs()
	excludeKey := strings.Join(excludeCIDRs, ",")
	st := c.eng.StatusForTab("overview")
	routeMode, _ := st["route_mode"].(string)
	connected := c.eng.IsConnected()
	wantActive := enabled && connected && routeMode != string(client.RouteCore) && routeMode != string(client.RouteDirect)

	if !wantActive {
		c.stateMu.Lock()
		wasRunning := c.running
		c.stateMu.Unlock()
		if wasRunning {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = c.cli.Stop(ctx)
			cancel()
			c.stateMu.Lock()
			c.running = false
			c.stateMu.Unlock()
		}
		c.eng.SetExternalTunActive(false)
		c.syncIdleBypass(domains)
		return nil
	}

	if c.svcState() != tunsvc.StateRunning {
		c.eng.SetExternalTunActive(false)
		err := errors.New("KestrelMaxService 未运行")
		c.setErr(err.Error())
		return err
	}

	socksAddr := c.eng.SocksListenAddr()
	if pipeCand := c.eng.TunUpstreamAddr(); tunsvc.IsPipeAddr(pipeCand) {
		pctx, pcancel := context.WithTimeout(context.Background(), c.getStatusTimeout())
		pst, perr := c.cli.Status(pctx)
		pcancel()
		if perr == nil && pst.PipeUpstreamSupported {
			socksAddr = pipeCand
		}
	}
	if !tunsvc.ValidateUpstreamAddr(socksAddr) {
		c.eng.SetExternalTunActive(false)
		err := errors.New("本地 SOCKS5 监听地址未就绪: " + socksAddr)
		c.setErr(err.Error())
		return err
	}
	ipv6On := c.eng.IPv6Enabled()
	blockStun := c.eng.BlockStunBypass()

	bypassIPs := append([]string{}, c.eng.NodeHostIPs()...)
	bypassIPs = append(bypassIPs, c.eng.NodeHostIPv6s()...)

	var curPhysLUID uint64
	var curPhysGW string
	if phys, pok := c.physIface(); pok {
		curPhysLUID = phys.LUID
		if phys.GatewayV4 != nil {
			curPhysGW = phys.GatewayV4.String()
		} else if phys.GatewayV6 != nil {
			curPhysGW = phys.GatewayV6.String()
		}
	}

	c.stateMu.Lock()
	canHotUpdate := c.running && !forceRestart &&
		c.lastMTU == mtu && c.lastSR == strict && c.lastStack == stackMode && c.lastExclude == excludeKey &&
		c.lastPhysLUID == curPhysLUID && c.lastPhysGW == curPhysGW
	prevS5 := c.lastS5
	prevV6 := c.lastV6
	c.stateMu.Unlock()

	// Hot-update if already running and only upstream/IPv6/bypass changed (physical interface unchanged).
	if canHotUpdate {
		var hotErr error
		if prevS5 != socksAddr || prevV6 != ipv6On {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			uerr := c.cli.UpdateUpstream(ctx, tunsvc.UpstreamRequest{
				SocksAddr:  socksAddr,
				EnableIPv6: &ipv6On,
			})
			cancel()
			if uerr != nil {
				hotErr = uerr
			} else {
				c.stateMu.Lock()
				c.lastS5 = socksAddr
				c.lastV6 = ipv6On
				c.stateMu.Unlock()
			}
		}
		if hotErr == nil {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
			berr := c.cli.UpdateBypass(ctx2, tunsvc.BypassRequest{
				BypassIPs:       bypassIPs,
				BypassDomains:   domains,
				BlockStunBypass: blockStun,
			})
			cancel2()
			if berr == nil {
				c.eng.SetExternalTunActive(true)
				c.stateMu.Lock()
				c.lastErr = ""
				c.idlePolicySynced = true
				c.lastIdleBlockStun = blockStun
				c.stateMu.Unlock()
				return nil
			}
			hotErr = berr
		}

		// Only tear down and restart when the service confirms TUN is no longer active.
		shouldRestart := isTunNotActiveErr(hotErr)
		if !shouldRestart {
			rctx, rcancel := context.WithTimeout(context.Background(), c.getStatusTimeout())
			rst, rerr := c.cli.Status(rctx)
			rcancel()
			if rerr == nil && !rst.TunActive {
				shouldRestart = true
			}
		}
		if !shouldRestart {
			c.setErr(hotErr.Error())
			return hotErr
		}
		c.stateMu.Lock()
		c.running = false
		c.stateMu.Unlock()
	}

	// Enable direct DNS bypass BEFORE creating TUN routes so Engine never routes direct DNS through Wintun.
	c.eng.SetDirectDNSBypass(true)

	ctx, cancel := context.WithTimeout(context.Background(), c.getStartTimeout())
	resp, err := c.cli.Start(ctx, tunsvc.StartRequest{
		SocksAddr:         socksAddr,
		MTU:               mtu,
		EnableIPv6:        ipv6On,
		BlockStunBypass:   blockStun,
		StrictRoute:       strict,
		StackMode:         stackMode,
		BypassIPs:         bypassIPs,
		BypassDomains:     domains,
		RouteExcludeCIDRs: excludeCIDRs,
		CallerPID:         uint32(os.Getpid()),
	})
	cancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			rctx, rcancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			rst, rerr := c.cli.Status(rctx)
			rcancel()
			if rerr == nil && rst.TunActive {
				resp = rst
				err = nil
				c.eng.Logf("[TUN] Start timed out on IPC, reconciled active Wintun (%s)", rst.AdapterIP)
			}
		}
	}
	if err != nil {
		c.stateMu.Lock()
		c.running = false
		c.lastErr = err.Error()
		c.stateMu.Unlock()
		c.eng.SetExternalTunActive(false)
		c.eng.Logf("[TUN] Start failed: %v", err)
		return err
	}

	c.stateMu.Lock()
	c.running = resp.TunActive
	c.lastMTU = mtu
	c.lastSR = strict
	c.lastV6 = ipv6On
	c.lastS5 = socksAddr
	c.lastStack = stackMode
	c.lastExclude = excludeKey
	c.lastPhysLUID = curPhysLUID
	c.lastPhysGW = curPhysGW
	c.lastErr = strings.TrimSpace(resp.LastError)
	c.idlePolicySynced = true
	c.lastIdleBlockStun = blockStun
	running := c.running
	c.stateMu.Unlock()

	c.eng.SetExternalTunActive(running)
	if running {
		c.eng.Logf("[TUN] Wintun active (%s, stack=%s, MTU=%d, strict=%v, phys=%s)", resp.AdapterIP, resp.EffectiveStack, mtu, strict, resp.PhysicalIface)
	}
	return nil
}
