//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ghostframe/internal/client"
	"ghostframe/internal/netbind"
	"ghostframe/internal/tunsvc"
)

type maxTunController struct {
	mu           sync.Mutex
	eng          *client.Engine
	cli          *tunsvc.Client
	running      bool
	lastMTU      int
	lastSR       bool
	lastV6       bool
	lastS5       string
	lastStack    string
	lastExclude  string
	lastPhysLUID      uint64
	lastPhysGW        string
	lastErr           string
	idlePolicySynced  bool
	lastIdleBlockStun bool
	stopWD            chan struct{}
	wdOnce       sync.Once
	closeOnce    sync.Once
}

func newMaxTunController(eng *client.Engine) *maxTunController {
	return &maxTunController{
		eng:    eng,
		cli:    tunsvc.NewClient(tunsvc.PipeName),
		stopWD: make(chan struct{}),
	}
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

func (c *maxTunController) Status() map[string]any {
	svcState := tunsvc.QueryServiceState()
	enabled, mtu, strict, domains := c.eng.TunConfig()
	stackMode := c.eng.TunStack()
	excludeCIDRs := c.eng.TunExcludeCIDRs()

	out := map[string]any{
		"supported":      true,
		"service_state":  string(svcState),
		"service_name":   tunsvc.ServiceName,
		"tun_enabled":    enabled,
		"tun_active":     false,
		"mtu":            mtu,
		"strict_route":   strict,
		"stack_mode":     stackMode,
		"bypass_domains":    domains,
		"exclude_cidrs":     excludeCIDRs,
		"block_stun_bypass": c.eng.BlockStunBypass(),
	}

	c.mu.Lock()
	lastErr := c.lastErr
	c.mu.Unlock()

	if svcState == tunsvc.StateRunning {
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		st, err := c.cli.Status(ctx)
		cancel()
		if err == nil {
			if !st.TunActive {
				c.mu.Lock()
				c.running = false
				c.mu.Unlock()
			}
			out["tun_active"] = st.TunActive
			out["adapter_name"] = st.AdapterName
			out["adapter_ip"] = st.AdapterIP
			out["physical_iface"] = st.PhysicalIface
			out["physical_gateway"] = st.PhysicalGateway
			out["effective_stack"] = st.EffectiveStack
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
		if tunsvc.QueryServiceState() != tunsvc.StateRunning {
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
		return err
	}
	if stackMode == "" {
		stackMode = c.eng.TunStack()
	}
	if err := c.eng.SetTunAdvanced(stackMode, excludeCIDRs); err != nil {
		return err
	}
	return c.syncInternal(true)
}

func (c *maxTunController) SyncEngineState() {
	_ = c.syncInternal(false)
}

func (c *maxTunController) SyncEngineStateStrict() error {
	enabled, _, _, domains := c.eng.TunConfig()
	svcState := tunsvc.QueryServiceState()
	c.mu.Lock()
	wasRunning := c.running
	c.mu.Unlock()

	if !enabled || svcState != tunsvc.StateRunning {
		if !wasRunning && !c.eng.ExternalTunActive() {
			if svcState == tunsvc.StateRunning {
				c.mu.Lock()
				c.syncIdleBypassLocked(domains)
				c.mu.Unlock()
			}
			return nil
		}
		return c.syncInternal(false)
	}

	if !wasRunning && !c.eng.ExternalTunActive() {
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		st, err := c.cli.Status(ctx)
		cancel()
		if err != nil || !st.TunActive {
			if err == nil {
				c.mu.Lock()
				c.syncIdleBypassLocked(domains)
				c.mu.Unlock()
			}
			return nil
		}
	}
	return c.syncInternal(false)
}

func (c *maxTunController) syncIdleBypassLocked(domains []string) {
	if tunsvc.QueryServiceState() != tunsvc.StateRunning {
		return
	}
	blockStun := c.eng.BlockStunBypass()
	if c.idlePolicySynced && c.lastIdleBlockStun == blockStun {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	_ = c.cli.UpdateBypass(ctx, tunsvc.BypassRequest{
		BypassDomains:   domains,
		BlockStunBypass: blockStun,
	})
	cancel()
	c.idlePolicySynced = true
	c.lastIdleBlockStun = blockStun
}

func (c *maxTunController) StartWatchdog() {
	c.wdOnce.Do(func() {
		go c.watchdogLoop()
	})
}

func (c *maxTunController) watchdogLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var nextRetryAt time.Time
	backoff := 5 * time.Second
	const maxBackoff = 20 * time.Second

	for {
		select {
		case <-c.stopWD:
			return
		case <-ticker.C:
		}

		enabled, _, _, _ := c.eng.TunConfig()
		stOverview := c.eng.StatusForTab("overview")
		routeMode, _ := stOverview["route_mode"].(string)
		wantActive := enabled && c.eng.IsConnected() && routeMode != string(client.RouteCore) && routeMode != string(client.RouteDirect)
		if !wantActive {
			backoff = 5 * time.Second
			nextRetryAt = time.Time{}
			continue
		}

		svcState := tunsvc.QueryServiceState()
		if svcState != tunsvc.StateRunning {
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
			if c.eng.ExternalTunActive() {
				c.eng.SetExternalTunActive(false)
			}
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		st, err := c.cli.Status(ctx)
		cancel()
		if err == nil && st.TunActive {
			backoff = 5 * time.Second
			nextRetryAt = time.Time{}
			continue
		}

		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
		if c.eng.ExternalTunActive() {
			c.eng.SetExternalTunActive(false)
		}

		if !nextRetryAt.IsZero() && time.Now().Before(nextRetryAt) {
			continue
		}
		if serr := c.syncInternal(true); serr != nil {
			nextRetryAt = time.Now().Add(backoff)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		} else {
			backoff = 5 * time.Second
			nextRetryAt = time.Time{}
		}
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
	c.mu.Lock()
	c.lastErr = msg
	c.mu.Unlock()
}

func (c *maxTunController) stopLockedWrapper() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running || tunsvc.QueryServiceState() == tunsvc.StateRunning {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = c.cli.Stop(ctx)
		cancel()
	}
	c.running = false
}

func (c *maxTunController) syncInternal(forceRestart bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	enabled, mtu, strict, domains := c.eng.TunConfig()
	stackMode := c.eng.TunStack()
	excludeCIDRs := c.eng.TunExcludeCIDRs()
	excludeKey := strings.Join(excludeCIDRs, ",")
	st := c.eng.StatusForTab("overview")
	routeMode, _ := st["route_mode"].(string)
	connected := c.eng.IsConnected()
	wantActive := enabled && connected && routeMode != string(client.RouteCore) && routeMode != string(client.RouteDirect)

	if !wantActive {
		if c.running {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = c.cli.Stop(ctx)
			cancel()
			c.running = false
		}
		c.eng.SetExternalTunActive(false)
		c.syncIdleBypassLocked(domains)
		return nil
	}

	if tunsvc.QueryServiceState() != tunsvc.StateRunning {
		c.eng.SetExternalTunActive(false)
		err := errors.New("KestrelMaxService 未运行")
		c.lastErr = err.Error()
		return err
	}

	socksAddr := c.eng.SocksListenAddr()
	if !tunsvc.ValidateLoopbackAddr(socksAddr) {
		c.eng.SetExternalTunActive(false)
		err := errors.New("本地 SOCKS5 监听地址未就绪: " + socksAddr)
		c.lastErr = err.Error()
		return err
	}
	ipv6On := c.eng.IPv6Enabled()
	blockStun := c.eng.BlockStunBypass()

	bypassIPs := append([]string{}, c.eng.NodeHostIPs()...)
	bypassIPs = append(bypassIPs, c.eng.NodeHostIPv6s()...)

	var curPhysLUID uint64
	var curPhysGW string
	if phys, pok := netbind.RefreshWindowsDefaultInterface(); pok {
		curPhysLUID = phys.LUID
		if phys.GatewayV4 != nil {
			curPhysGW = phys.GatewayV4.String()
		} else if phys.GatewayV6 != nil {
			curPhysGW = phys.GatewayV6.String()
		}
	}

	// Hot-update if already running and only upstream/IPv6/bypass changed (physical interface unchanged).
	if c.running && !forceRestart &&
		c.lastMTU == mtu && c.lastSR == strict && c.lastStack == stackMode && c.lastExclude == excludeKey &&
		c.lastPhysLUID == curPhysLUID && c.lastPhysGW == curPhysGW {
		hotOK := true
		if c.lastS5 != socksAddr || c.lastV6 != ipv6On {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			uerr := c.cli.UpdateUpstream(ctx, tunsvc.UpstreamRequest{
				SocksAddr:  socksAddr,
				EnableIPv6: &ipv6On,
			})
			cancel()
			if uerr != nil {
				hotOK = false
			} else {
				c.lastS5 = socksAddr
				c.lastV6 = ipv6On
			}
		}
		if hotOK {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
			berr := c.cli.UpdateBypass(ctx2, tunsvc.BypassRequest{
				BypassIPs:       bypassIPs,
				BypassDomains:   domains,
				BlockStunBypass: blockStun,
			})
			cancel2()
			if berr == nil {
				c.eng.SetExternalTunActive(true)
				c.lastErr = ""
				c.idlePolicySynced = true
				c.lastIdleBlockStun = blockStun
				return nil
			}
		}
		c.running = false
	}

	// Enable direct DNS bypass BEFORE creating TUN routes so Engine never routes direct DNS through Wintun.
	c.eng.SetDirectDNSBypass(true)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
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
		c.running = false
		c.lastErr = err.Error()
		c.eng.SetExternalTunActive(false)
		c.eng.Logf("[TUN] Start failed: %v", err)
		return err
	}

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
	c.eng.SetExternalTunActive(c.running)
	if c.running {
		c.eng.Logf("[TUN] Wintun active (%s, stack=%s, MTU=%d, strict=%v, phys=%s)", resp.AdapterIP, resp.EffectiveStack, mtu, strict, resp.PhysicalIface)
	}
	return nil
}
