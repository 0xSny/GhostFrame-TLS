package client

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"ghostframe/internal/gft"
)

// proxyBackend abstracts Engine vs per-port bound tunnel for HTTPProxyServer & SOCKS5Server.
type proxyBackend interface {
	IsConnected() bool
	CanStaticDirect(target string) bool
	OpenStreamWithOptionalSNISniff(c net.Conn, target string, sendAck func() error) (gft.DataStream, RouteAction, net.Conn, bool, error)
	OpenTargetStream(target string, first []byte) (gft.DataStream, RouteAction, error)
	OpenUDPAssociation() (gft.UDPAssociation, error)
	IsNodeHost(target string) bool
	logAntiLoopThrottled(proto, target string)
	DecideSmartRoute(dialTarget, routeTarget string) (RouteAction, string, string)
	RecoverFakeIPTarget(target string) (string, error)
	IPv6Enabled() bool
	RecordTargetTraffic(target string, up, down uint64)
	TrayStatus() map[string]any
	Logf(format string, args ...any)
}

// PortBindingConfig binds an additional local mixed (HTTP + SOCKS5) port to a specific saved node,
// routing all non-loopback traffic globally through that node.
type PortBindingConfig struct {
	Port      int    `json:"port"`
	NodeIndex int    `json:"node_index"`
	Enabled   bool   `json:"enabled"`
	Remark    string `json:"remark,omitempty"`
}

// PortBindingStatus describes runtime health for a configured extra port binding.
type PortBindingStatus struct {
	Port            int    `json:"port"`
	NodeIndex       int    `json:"node_index"`
	NodeName        string `json:"node_name"`
	Enabled         bool   `json:"enabled"`
	State           string `json:"state"`
	LastErr         string `json:"last_err,omitempty"`
	RTTMs           int64  `json:"rtt_ms"`
	ActiveTransport string `json:"active_transport,omitempty"`
	Remark          string `json:"remark,omitempty"`
}

// mixedProxyServer accepts both SOCKS5 (0x05) and HTTP/CONNECT connections on one TCP port.
type mixedProxyServer struct {
	addr     string
	socksSrv *SOCKS5Server
	httpSrv  *HTTPProxyServer
	listener net.Listener
	closed   chan struct{}
	mu       sync.Mutex
}

func newMixedProxyServer(addr string, backend proxyBackend) *mixedProxyServer {
	return &mixedProxyServer{
		addr:     addr,
		socksSrv: newSOCKS5ServerWithBackend(addr, backend),
		httpSrv:  newHTTPProxyServerWithBackend(addr, backend, nil),
		closed:   make(chan struct{}),
	}
}

func (m *mixedProxyServer) Start() error {
	ln, err := net.Listen("tcp", m.addr)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.listener = ln
	m.mu.Unlock()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-m.closed:
					return
				default:
					time.Sleep(50 * time.Millisecond)
					continue
				}
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			go m.dispatchConn(c)
		}
	}()
	return nil
}

func (m *mixedProxyServer) Addr() net.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listener != nil {
		return m.listener.Addr()
	}
	return nil
}

func (m *mixedProxyServer) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.closed:
		return nil
	default:
		close(m.closed)
	}
	if m.listener != nil {
		return m.listener.Close()
	}
	return nil
}

func (m *mixedProxyServer) dispatchConn(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var head [1]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		_ = c.Close()
		return
	}
	bc := &bufferedConn{Conn: c, pre: head[:1]}
	if head[0] == 0x05 {
		m.socksSrv.handleConn(bc)
		return
	}
	m.httpSrv.handleConn(bc)
}

type portBindingSlot struct {
	eng  *Engine
	cfg  PortBindingConfig
	srv  *mixedProxyServer
	addr string

	mu         sync.RWMutex
	state      ConnState
	lastErr    string
	pingMs     int64
	sched      *gft.ApexScheduler
	schedLink  *gft.Link
	connectGen uint64
}

func newPortBindingSlot(eng *Engine, cfg PortBindingConfig, host string) *portBindingSlot {
	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	s := &portBindingSlot{
		eng:   eng,
		cfg:   cfg,
		addr:  addr,
		state: StateDisconnected,
	}
	s.srv = newMixedProxyServer(addr, s)
	return s
}

func (s *portBindingSlot) IsConnected() bool {
	s.mu.RLock()
	ok := s.state == StateConnected && s.sched != nil
	s.mu.RUnlock()
	return ok
}

func (s *portBindingSlot) CanStaticDirect(target string) bool {
	act, _, _ := s.eng.router.evaluateStatic(RouteGlobal, target)
	return act == ActionDirect
}

func (s *portBindingSlot) IsNodeHost(target string) bool {
	return s.eng.IsNodeHost(target)
}

func (s *portBindingSlot) logAntiLoopThrottled(proto, target string) {
	s.eng.logAntiLoopThrottled(proto, target)
}

func (s *portBindingSlot) RecoverFakeIPTarget(target string) (string, error) {
	return s.eng.RecoverFakeIPTarget(target)
}

func (s *portBindingSlot) IPv6Enabled() bool {
	return s.eng.IPv6Enabled()
}

func (s *portBindingSlot) RecordTargetTraffic(target string, up, down uint64) {
	s.eng.RecordTargetTraffic(target, up, down)
}

func (s *portBindingSlot) Logf(format string, args ...any) {
	s.eng.Logf("[Port :%d] "+format, append([]any{s.cfg.Port}, args...)...)
}

func (s *portBindingSlot) TrayStatus() map[string]any {
	s.mu.RLock()
	st := s.state
	errStr := s.lastErr
	s.mu.RUnlock()
	return map[string]any{
		"state":    string(st),
		"last_err": errStr,
	}
}

func (s *portBindingSlot) DecideSmartRoute(dialTarget, routeTarget string) (RouteAction, string, string) {
	eff := routeTarget
	if eff == "" {
		eff = dialTarget
	}
	act, reason, _ := s.eng.router.evaluateStatic(RouteGlobal, eff)
	if act == ActionReject && reason == "anti-loop:node-host" {
		return ActionReject, dialTarget, reason
	}
	if act == ActionReject {
		return ActionReject, dialTarget, reason
	}
	if act == ActionDirect {
		return ActionDirect, dialTarget, reason
	}
	return ActionProxy, dialTarget, "port-binding:global"
}

func (s *portBindingSlot) OpenStreamWithOptionalSNISniff(c net.Conn, target string, _ func() error) (gft.DataStream, RouteAction, net.Conn, bool, error) {
	st, act, err := s.OpenTargetStream(target, nil)
	return st, act, c, false, err
}

func (s *portBindingSlot) OpenTargetStream(target string, first []byte) (gft.DataStream, RouteAction, error) {
	if recovered, rerr := s.eng.RecoverFakeIPTarget(target); rerr != nil {
		return nil, ActionReject, rerr
	} else {
		target = recovered
	}

	act, reason, _ := s.eng.router.evaluateStatic(RouteGlobal, target)
	if act == ActionReject {
		if reason == "anti-loop:node-host" {
			s.eng.logAntiLoopThrottled("TCP", target)
			return nil, ActionReject, errNodeLoopRejected
		}
		return nil, ActionReject, errRouteRejected
	}
	if act == ActionDirect {
		return s.eng.dialDirectTrackedStream(target, target, first)
	}

	s.mu.RLock()
	stState := s.state
	sched := s.sched
	s.mu.RUnlock()
	if stState != StateConnected || sched == nil {
		return nil, ActionProxy, errNoActiveSession
	}

	st, err := sched.OpenStream(target, first)
	if err != nil {
		return nil, ActionProxy, err
	}
	if len(first) > 0 {
		s.eng.RecordTargetTraffic(target, uint64(len(first)), 0)
	}
	return s.eng.registerTrackedStream(&trackedDataStream{
		DataStream: st,
		eng:        s.eng,
		source:     fmt.Sprintf(":%d", s.cfg.Port),
		target:     target,
		action:     "BIND",
	}, uint64(len(first))), ActionProxy, nil
}

func (s *portBindingSlot) OpenUDPAssociation() (gft.UDPAssociation, error) {
	s.mu.RLock()
	stState := s.state
	sched := s.sched
	s.mu.RUnlock()
	if stState != StateConnected || sched == nil {
		return nil, errNoActiveSession
	}
	return sched.OpenUDP()
}

func (s *portBindingSlot) connect(link *gft.Link) error {
	if link == nil {
		return errors.New("bound node does not exist")
	}
	s.mu.Lock()
	if s.state == StateConnected && s.sched != nil && s.schedLink == link {
		s.mu.Unlock()
		return nil
	}
	oldSched := s.sched
	s.sched = nil
	s.schedLink = nil
	s.connectGen++
	gen := s.connectGen
	s.state = StateConnecting
	s.lastErr = ""
	s.mu.Unlock()

	if oldSched != nil {
		oldSched.Close()
	}

	params := gft.DefaultParams()
	if link.Params != nil {
		params = *link.Params
	}
	params.SNI = ""
	params.SNIRTTMs = 0
	ps := gft.NewParamStore(params)
	sched := gft.NewApexScheduler(link, ps, gft.EffectivePoolSize(), s.Logf)

	if err := sched.Start(8 * time.Second); err != nil {
		sched.Close()
		s.mu.Lock()
		if s.connectGen == gen {
			s.state = StateError
			s.lastErr = err.Error()
		}
		s.mu.Unlock()
		s.Logf("连接绑定节点 %s (%s:%d) 失败: %v", link.Remark, link.Host, link.Port, err)
		return err
	}

	st := sched.Stats()
	s.mu.Lock()
	if s.connectGen != gen {
		s.mu.Unlock()
		sched.Close()
		return nil
	}
	s.sched = sched
	s.schedLink = link
	s.state = StateConnected
	s.lastErr = ""
	s.pingMs = st.RTTMs
	s.mu.Unlock()

	s.Logf("独立端口 %s 已连通 -> %s (%s:%d, %s, RTT=%dms, 全局模式)",
		s.addr, link.Remark, link.Host, link.Port, st.Mode, st.RTTMs)
	return nil
}

func (s *portBindingSlot) disconnect() {
	s.mu.Lock()
	s.connectGen++
	sched := s.sched
	s.sched = nil
	s.schedLink = nil
	s.state = StateDisconnected
	s.lastErr = ""
	s.pingMs = 0
	s.mu.Unlock()
	if sched != nil {
		sched.Close()
	}
}

func (s *portBindingSlot) onWake() {
	s.mu.RLock()
	ok := s.state == StateConnected && s.sched != nil
	sched := s.sched
	s.mu.RUnlock()
	if ok && sched != nil {
		sched.OnSystemWake()
	}
}

func (s *portBindingSlot) close() {
	s.disconnect()
	if s.srv != nil {
		_ = s.srv.Close()
	}
}

func (s *portBindingSlot) status(nodeName string) PortBindingStatus {
	s.mu.RLock()
	cfg := s.cfg
	st := s.state
	lastErr := s.lastErr
	rtt := s.pingMs
	sched := s.sched
	s.mu.RUnlock()

	var mode string
	if sched != nil {
		ss := sched.Stats()
		mode = ss.Mode
		if ss.RTTMs > 0 {
			rtt = ss.RTTMs
		}
	}
	return PortBindingStatus{
		Port:            cfg.Port,
		NodeIndex:       cfg.NodeIndex,
		NodeName:        nodeName,
		Enabled:         cfg.Enabled,
		State:           string(st),
		LastErr:         lastErr,
		RTTMs:           rtt,
		ActiveTransport: mode,
		Remark:          cfg.Remark,
	}
}

func (e *Engine) sanitizePortBindingsLocked() {
	if len(e.config.PortBindings) == 0 {
		return
	}
	seen := make(map[int]struct{}, len(e.config.PortBindings))
	clean := make([]PortBindingConfig, 0, len(e.config.PortBindings))
	for _, b := range e.config.PortBindings {
		if b.Port < 1024 || b.Port > 65535 {
			continue
		}
		if b.NodeIndex < 0 || b.NodeIndex >= len(e.config.Nodes) {
			continue
		}
		if _, dup := seen[b.Port]; dup {
			continue
		}
		seen[b.Port] = struct{}{}
		b.Remark = strings.TrimSpace(b.Remark)
		clean = append(clean, b)
	}
	e.config.PortBindings = clean
}

func (e *Engine) startPortBindings() {
	e.portBindingsMu.Lock()
	defer e.portBindingsMu.Unlock()

	e.mu.RLock()
	host := splitHostOrDefault(e.config.HTTPAddr)
	cfgs := append([]PortBindingConfig(nil), e.config.PortBindings...)
	e.mu.RUnlock()

	existing := make(map[int]*portBindingSlot, len(e.portSlots))
	for _, sl := range e.portSlots {
		existing[sl.cfg.Port] = sl
	}

	next := make([]*portBindingSlot, 0, len(cfgs))
	for _, b := range cfgs {
		if !b.Enabled {
			continue
		}
		if prev, ok := existing[b.Port]; ok && prev.srv != nil && prev.srv.Addr() != nil {
			prev.mu.Lock()
			prev.cfg = b
			prev.mu.Unlock()
			next = append(next, prev)
			delete(existing, b.Port)
			continue
		}
		sl := newPortBindingSlot(e, b, host)
		if err := sl.srv.Start(); err != nil {
			e.Logf("[Port :%d] 启动独立端口监听失败: %v", b.Port, err)
			continue
		}
		next = append(next, sl)
		e.Logf("独立全局端口 (HTTP + SOCKS5) 已监听于 %s -> 节点 #%d", sl.addr, b.NodeIndex+1)
	}
	for _, stale := range existing {
		stale.close()
	}
	e.portSlots = next
}

// SetPortBindings validates, atomically pre-binds, persists, and hot-applies extra port->node bindings.
func (e *Engine) SetPortBindings(bindings []PortBindingConfig) error {
	e.mu.RLock()
	socksHost, socksPortStr, _ := net.SplitHostPort(e.config.SocksAddr)
	httpHost, httpPortStr, _ := net.SplitHostPort(e.config.HTTPAddr)
	_ = socksHost
	_ = httpHost
	mainSocksPort, _ := strconv.Atoi(socksPortStr)
	mainHTTPPort, _ := strconv.Atoi(httpPortStr)
	host := splitHostOrDefault(e.config.HTTPAddr)
	nodeCount := len(e.config.Nodes)
	nodesCopy := append([]*gft.Link(nil), e.config.Nodes...)
	mainConnected := e.state == StateConnected || e.state == StateConnecting
	e.mu.RUnlock()

	seenPorts := make(map[int]struct{}, len(bindings))
	clean := make([]PortBindingConfig, 0, len(bindings))
	for _, raw := range bindings {
		b := PortBindingConfig{
			Port:      raw.Port,
			NodeIndex: raw.NodeIndex,
			Enabled:   raw.Enabled,
			Remark:    strings.TrimSpace(raw.Remark),
		}
		if b.Port < 1024 || b.Port > 65535 {
			return fmt.Errorf("映射端口必须在 1024-65535 之间 (%d)", b.Port)
		}
		if b.Port == mainSocksPort || b.Port == mainHTTPPort {
			return fmt.Errorf("映射端口 %d 不能与主代理端口 (%d/%d) 冲突", b.Port, mainSocksPort, mainHTTPPort)
		}
		if _, dup := seenPorts[b.Port]; dup {
			return fmt.Errorf("映射端口 %d 重复", b.Port)
		}
		if b.NodeIndex < 0 || b.NodeIndex >= nodeCount || nodesCopy[b.NodeIndex] == nil {
			return fmt.Errorf("端口 %d 绑定的节点无效 (#%d)", b.Port, b.NodeIndex+1)
		}
		seenPorts[b.Port] = struct{}{}
		clean = append(clean, b)
	}

	e.portBindingsMu.Lock()
	oldByPort := make(map[int]*portBindingSlot, len(e.portSlots))
	for _, sl := range e.portSlots {
		oldByPort[sl.cfg.Port] = sl
	}

	var newlyStarted []*portBindingSlot
	nextSlots := make([]*portBindingSlot, 0, len(clean))
	var toConnect []*portBindingSlot

	rollbackNew := func() {
		for _, sl := range newlyStarted {
			sl.close()
		}
	}

	for _, b := range clean {
		if !b.Enabled {
			continue
		}
		if prev, ok := oldByPort[b.Port]; ok && prev.srv != nil && prev.srv.Addr() != nil {
			prev.mu.Lock()
			prevNodeChanged := prev.cfg.NodeIndex != b.NodeIndex
			prev.cfg = b
			prevConnected := prev.state == StateConnected
			prev.mu.Unlock()
			nextSlots = append(nextSlots, prev)
			delete(oldByPort, b.Port)
			if mainConnected && (prevNodeChanged || !prevConnected) {
				toConnect = append(toConnect, prev)
			}
			continue
		}
		sl := newPortBindingSlot(e, b, host)
		if err := sl.srv.Start(); err != nil {
			rollbackNew()
			e.portBindingsMu.Unlock()
			return fmt.Errorf("端口 %d 已被占用或无法监听: %w", b.Port, err)
		}
		newlyStarted = append(newlyStarted, sl)
		nextSlots = append(nextSlots, sl)
		if mainConnected {
			toConnect = append(toConnect, sl)
		}
	}

	e.portSlots = nextSlots
	e.portBindingsMu.Unlock()

	for _, stale := range oldByPort {
		stale.close()
	}

	e.mu.Lock()
	e.config.PortBindings = clean
	e.mu.Unlock()

	if err := e.SaveConfig(); err != nil {
		return err
	}

	for _, sl := range toConnect {
		idx := sl.cfg.NodeIndex
		if idx >= 0 && idx < len(nodesCopy) && nodesCopy[idx] != nil {
			link := nodesCopy[idx]
			go func(slot *portBindingSlot, l *gft.Link) {
				_ = slot.connect(l)
			}(sl, link)
		}
	}
	e.Logf("[PortMap] 已更新多端口节点映射（共 %d 条，启用 %d 个独立端口）", len(clean), len(nextSlots))
	return nil
}

// PortBindingsStatus returns configured extra port bindings with live tunnel health.
func (e *Engine) PortBindingsStatus() []PortBindingStatus {
	e.mu.RLock()
	cfgs := append([]PortBindingConfig(nil), e.config.PortBindings...)
	nodes := append([]*gft.Link(nil), e.config.Nodes...)
	e.mu.RUnlock()

	e.portBindingsMu.Lock()
	slotByPort := make(map[int]*portBindingSlot, len(e.portSlots))
	for _, sl := range e.portSlots {
		slotByPort[sl.cfg.Port] = sl
	}
	e.portBindingsMu.Unlock()

	out := make([]PortBindingStatus, 0, len(cfgs))
	for _, b := range cfgs {
		nodeName := fmt.Sprintf("#%d", b.NodeIndex+1)
		if b.NodeIndex >= 0 && b.NodeIndex < len(nodes) && nodes[b.NodeIndex] != nil {
			n := nodes[b.NodeIndex]
			if n.Remark != "" {
				nodeName = n.Remark
			} else {
				nodeName = fmt.Sprintf("%s:%d", n.Host, n.Port)
			}
		}
		if sl, ok := slotByPort[b.Port]; ok {
			out = append(out, sl.status(nodeName))
		} else {
			out = append(out, PortBindingStatus{
				Port:      b.Port,
				NodeIndex: b.NodeIndex,
				NodeName:  nodeName,
				Enabled:   b.Enabled,
				State:     string(StateDisconnected),
				Remark:    b.Remark,
			})
		}
	}
	return out
}

func (e *Engine) connectPortBindingsAsync() {
	e.mu.RLock()
	if e.state != StateConnected && e.state != StateConnecting {
		e.mu.RUnlock()
		return
	}
	nodes := append([]*gft.Link(nil), e.config.Nodes...)
	e.mu.RUnlock()

	e.portBindingsMu.Lock()
	slots := append([]*portBindingSlot(nil), e.portSlots...)
	e.portBindingsMu.Unlock()

	for _, sl := range slots {
		sl.mu.RLock()
		idx := sl.cfg.NodeIndex
		en := sl.cfg.Enabled
		sl.mu.RUnlock()
		if !en || idx < 0 || idx >= len(nodes) || nodes[idx] == nil {
			continue
		}
		go func(slot *portBindingSlot, l *gft.Link) {
			_ = slot.connect(l)
		}(sl, nodes[idx])
	}
}

func (e *Engine) disconnectPortBindings() {
	e.portBindingsMu.Lock()
	slots := append([]*portBindingSlot(nil), e.portSlots...)
	e.portBindingsMu.Unlock()
	for _, sl := range slots {
		sl.disconnect()
	}
}

func (e *Engine) wakePortBindings() {
	e.portBindingsMu.Lock()
	slots := append([]*portBindingSlot(nil), e.portSlots...)
	e.portBindingsMu.Unlock()
	for _, sl := range slots {
		sl.onWake()
	}
}

func (e *Engine) closePortBindings() {
	e.portBindingsMu.Lock()
	slots := e.portSlots
	e.portSlots = nil
	e.portBindingsMu.Unlock()
	for _, sl := range slots {
		sl.close()
	}
}

func (e *Engine) syncPortBindingsAfterNodeDelete(deletedIdx int) {
	e.mu.Lock()
	orig := e.config.PortBindings
	if len(orig) == 0 {
		e.mu.Unlock()
		return
	}
	next := make([]PortBindingConfig, 0, len(orig))
	removedPorts := make(map[int]struct{})
	shifted := make(map[int]int)
	for _, b := range orig {
		if b.NodeIndex == deletedIdx {
			removedPorts[b.Port] = struct{}{}
			continue
		}
		if b.NodeIndex > deletedIdx {
			b.NodeIndex--
			shifted[b.Port] = b.NodeIndex
		}
		next = append(next, b)
	}
	e.config.PortBindings = next
	e.mu.Unlock()

	e.portBindingsMu.Lock()
	kept := make([]*portBindingSlot, 0, len(e.portSlots))
	var toClose []*portBindingSlot
	for _, sl := range e.portSlots {
		if _, drop := removedPorts[sl.cfg.Port]; drop {
			toClose = append(toClose, sl)
			continue
		}
		if newIdx, ok := shifted[sl.cfg.Port]; ok {
			sl.mu.Lock()
			sl.cfg.NodeIndex = newIdx
			sl.mu.Unlock()
		}
		kept = append(kept, sl)
	}
	e.portSlots = kept
	e.portBindingsMu.Unlock()

	for _, sl := range toClose {
		sl.close()
	}
}
