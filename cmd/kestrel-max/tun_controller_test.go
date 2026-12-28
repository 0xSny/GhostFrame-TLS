//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ghostframe/internal/netbind"
	"ghostframe/internal/tunsvc"
)

type fakeTunEngine struct {
	mu          sync.Mutex
	enabled     bool
	mtu         int
	strict      bool
	domains     []string
	stack       string
	excludes    []string
	blockStun   bool
	routeMode   string
	connected   bool
	extActive   bool
	directDNS   bool
	socksAddr   string
	ipv6        bool
	nodeIPs     []string
	nodeIPv6s   []string
	extSetCalls []bool
}

func newFakeTunEngine() *fakeTunEngine {
	return &fakeTunEngine{
		enabled:   true,
		mtu:       1500,
		strict:    true,
		stack:     "mixed",
		blockStun: true,
		routeMode: "rule",
		connected: true,
		socksAddr: "127.0.0.1:7890",
	}
}

func (f *fakeTunEngine) TunConfig() (bool, int, bool, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enabled, f.mtu, f.strict, append([]string(nil), f.domains...)
}
func (f *fakeTunEngine) SetTunConfig(enabled bool, mtu int, strictRoute bool, bypassDomains []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled, f.mtu, f.strict = enabled, mtu, strictRoute
	f.domains = append([]string(nil), bypassDomains...)
	return nil
}
func (f *fakeTunEngine) TunStack() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stack
}
func (f *fakeTunEngine) TunExcludeCIDRs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.excludes...)
}
func (f *fakeTunEngine) SetTunAdvanced(stackMode string, excludeCIDRs []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stack = stackMode
	f.excludes = append([]string(nil), excludeCIDRs...)
	return nil
}
func (f *fakeTunEngine) BlockStunBypass() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.blockStun
}
func (f *fakeTunEngine) StatusForTab(string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return map[string]any{"route_mode": f.routeMode}
}
func (f *fakeTunEngine) IsConnected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected
}
func (f *fakeTunEngine) ExternalTunActive() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.extActive
}
func (f *fakeTunEngine) SetExternalTunActive(active bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extActive = active
	f.extSetCalls = append(f.extSetCalls, active)
}
func (f *fakeTunEngine) SetDirectDNSBypass(active bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.directDNS = active
}
func (f *fakeTunEngine) SocksListenAddr() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.socksAddr
}
func (f *fakeTunEngine) TunUpstreamAddr() string {
	return f.SocksListenAddr()
}
func (f *fakeTunEngine) IPv6Enabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ipv6
}
func (f *fakeTunEngine) NodeHostIPs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.nodeIPs...)
}
func (f *fakeTunEngine) NodeHostIPv6s() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.nodeIPv6s...)
}
func (f *fakeTunEngine) Logf(string, ...any) {}

type fakeTunSvcClient struct {
	statusFn          func(ctx context.Context) (tunsvc.StatusResponse, error)
	startFn           func(ctx context.Context, req tunsvc.StartRequest) (tunsvc.StatusResponse, error)
	stopFn            func(ctx context.Context) error
	upstreamFn        func(ctx context.Context, req tunsvc.UpstreamRequest) error
	bypassFn          func(ctx context.Context, req tunsvc.BypassRequest) error
	enableLockdownFn  func(ctx context.Context, req tunsvc.LockdownRequest) (tunsvc.StatusResponse, error)
	disableLockdownFn func(ctx context.Context) (tunsvc.StatusResponse, error)

	startCalls  atomic.Int32
	statusCalls atomic.Int32
	bypassCalls atomic.Int32
}

func (c *fakeTunSvcClient) Status(ctx context.Context) (tunsvc.StatusResponse, error) {
	c.statusCalls.Add(1)
	if c.statusFn != nil {
		return c.statusFn(ctx)
	}
	return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15"}, nil
}
func (c *fakeTunSvcClient) Start(ctx context.Context, req tunsvc.StartRequest) (tunsvc.StatusResponse, error) {
	c.startCalls.Add(1)
	if c.startFn != nil {
		return c.startFn(ctx, req)
	}
	return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15", EffectiveStack: "mixed"}, nil
}
func (c *fakeTunSvcClient) Stop(ctx context.Context) error {
	if c.stopFn != nil {
		return c.stopFn(ctx)
	}
	return nil
}
func (c *fakeTunSvcClient) UpdateUpstream(ctx context.Context, req tunsvc.UpstreamRequest) error {
	if c.upstreamFn != nil {
		return c.upstreamFn(ctx, req)
	}
	return nil
}
func (c *fakeTunSvcClient) UpdateBypass(ctx context.Context, req tunsvc.BypassRequest) error {
	c.bypassCalls.Add(1)
	if c.bypassFn != nil {
		return c.bypassFn(ctx, req)
	}
	return nil
}
func (c *fakeTunSvcClient) EnableLockdown(ctx context.Context, req tunsvc.LockdownRequest) (tunsvc.StatusResponse, error) {
	if c.enableLockdownFn != nil {
		return c.enableLockdownFn(ctx, req)
	}
	return tunsvc.StatusResponse{OK: true, LockdownActive: true, LockdownApps: req.AppPaths}, nil
}
func (c *fakeTunSvcClient) DisableLockdown(ctx context.Context) (tunsvc.StatusResponse, error) {
	if c.disableLockdownFn != nil {
		return c.disableLockdownFn(ctx)
	}
	return tunsvc.StatusResponse{OK: true, LockdownActive: false}, nil
}

func newTestTunController(eng tunEngine, cli tunSvcClient) *maxTunController {
	return &maxTunController{
		eng:           eng,
		cli:           cli,
		querySvcState: func() tunsvc.ServiceInstallState { return tunsvc.StateRunning },
		refreshPhysIface: func() (netbind.WindowsDefaultInterface, bool) {
			return netbind.WindowsDefaultInterface{
				LUID:      42,
				Name:      "Ethernet",
				GatewayV4: net.ParseIP("192.168.5.1"),
				HasV4:     true,
			}, true
		},
		startTimeout:  2 * time.Second,
		statusTimeout: 500 * time.Millisecond,
		stopWD:        make(chan struct{}),
	}
}

func TestMaxTunControllerStatusNotBlockedDuringSlowStart(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cli := &fakeTunSvcClient{
		startFn: func(ctx context.Context, req tunsvc.StartRequest) (tunsvc.StatusResponse, error) {
			close(started)
			<-release
			return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15"}, nil
		},
		statusFn: func(ctx context.Context) (tunsvc.StatusResponse, error) {
			return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15"}, nil
		},
	}
	ctrl := newTestTunController(newFakeTunEngine(), cli)

	done := make(chan error, 1)
	go func() {
		done <- ctrl.syncInternal(false)
	}()

	<-started
	t0 := time.Now()
	st := ctrl.Status()
	elapsed := time.Since(t0)
	close(release)

	if elapsed > 150*time.Millisecond {
		t.Fatalf("expected Status() not to block on slow Start(), took %v", elapsed)
	}
	if active, _ := st["tun_active"].(bool); !active {
		t.Fatalf("expected tun_active=true from Status(), got %+v", st)
	}
	if err := <-done; err != nil {
		t.Fatalf("syncInternal failed: %v", err)
	}
}

func TestMaxTunControllerSyncEngineStateCoalescesConcurrentCalls(t *testing.T) {
	firstEntered := make(chan struct{})
	release := make(chan struct{})
	var firstOnce sync.Once
	cli := &fakeTunSvcClient{
		startFn: func(ctx context.Context, req tunsvc.StartRequest) (tunsvc.StatusResponse, error) {
			firstOnce.Do(func() {
				close(firstEntered)
				<-release
			})
			return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15"}, nil
		},
	}
	ctrl := newTestTunController(newFakeTunEngine(), cli)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ctrl.SyncEngineState()
	}()
	<-firstEntered

	for i := 0; i < 9; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctrl.SyncEngineState()
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := cli.startCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Start call after coalescing, got %d", got)
	}
	if got := cli.bypassCalls.Load(); got > 1 {
		t.Fatalf("expected coalesced follow-up UpdateBypass <= 1, got %d", got)
	}
}

func TestMaxTunControllerStartTimeoutReconcilesActiveStatus(t *testing.T) {
	eng := newFakeTunEngine()
	cli := &fakeTunSvcClient{
		startFn: func(ctx context.Context, req tunsvc.StartRequest) (tunsvc.StatusResponse, error) {
			<-ctx.Done()
			return tunsvc.StatusResponse{}, ctx.Err()
		},
		statusFn: func(ctx context.Context) (tunsvc.StatusResponse, error) {
			return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15", EffectiveStack: "mixed"}, nil
		},
	}
	ctrl := newTestTunController(eng, cli)
	ctrl.startTimeout = 80 * time.Millisecond

	if err := ctrl.syncInternal(false); err != nil {
		t.Fatalf("expected timeout reconcile to succeed, got %v", err)
	}
	if !eng.ExternalTunActive() {
		t.Fatal("expected ExternalTunActive=true after reconciling active TUN")
	}
	if got := cli.startCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Start call, got %d", got)
	}
}

func TestMaxTunControllerHotUpdateTransientErrorDoesNotRestartTun(t *testing.T) {
	eng := newFakeTunEngine()
	cli := &fakeTunSvcClient{
		bypassFn: func(ctx context.Context, req tunsvc.BypassRequest) error {
			return errors.New("temporary pipe hiccup")
		},
		statusFn: func(ctx context.Context) (tunsvc.StatusResponse, error) {
			return tunsvc.StatusResponse{OK: true, TunActive: true, AdapterIP: "198.18.0.2/15"}, nil
		},
	}
	ctrl := newTestTunController(eng, cli)
	ctrl.running = true
	ctrl.lastMTU = 1500
	ctrl.lastSR = true
	ctrl.lastV6 = false
	ctrl.lastS5 = "127.0.0.1:7890"
	ctrl.lastStack = "mixed"
	ctrl.lastPhysLUID = 42
	ctrl.lastPhysGW = "192.168.5.1"

	err := ctrl.syncInternal(false)
	if err == nil {
		t.Fatal("expected transient UpdateBypass error to be returned")
	}
	if got := cli.startCalls.Load(); got != 0 {
		t.Fatalf("expected no Start/restart on transient error when TUN is still active, got %d", got)
	}
	if !ctrl.running {
		t.Fatal("expected controller to remain running=true")
	}
}

func TestMaxTunControllerWatchdogIgnoresSingleTransientTimeout(t *testing.T) {
	eng := newFakeTunEngine()
	eng.extActive = true
	cli := &fakeTunSvcClient{
		statusFn: func(ctx context.Context) (tunsvc.StatusResponse, error) {
			return tunsvc.StatusResponse{}, context.DeadlineExceeded
		},
	}
	ctrl := newTestTunController(eng, cli)
	ws := watchdogState{backoff: 5 * time.Second}
	now := time.Now()

	ctrl.watchdogStep(now, &ws)
	if got := cli.startCalls.Load(); got != 0 {
		t.Fatalf("expected single transient Status timeout not to trigger restart, got %d", got)
	}
	if !eng.ExternalTunActive() {
		t.Fatal("expected ExternalTunActive to remain true on single transient timeout")
	}

	ctrl.watchdogStep(now.Add(5*time.Second), &ws)
	if got := cli.startCalls.Load(); got != 1 {
		t.Fatalf("expected second consecutive Status timeout to trigger restart, got %d", got)
	}
}
