package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"ghostframe/internal/gft"
	"ghostframe/internal/netbind"
	"ghostframe/internal/procinfo"
)

// SOCKS5Server handles SOCKS5 CONNECT (0x01) and UDP ASSOCIATE (0x03) requests.
type SOCKS5Server struct {
	addr     string
	engine   proxyBackend
	listener net.Listener
	closed   chan struct{}
	mu       sync.Mutex
}

// NewSOCKS5Server creates a new SOCKS5 server instance.
func NewSOCKS5Server(addr string, eng *Engine) *SOCKS5Server {
	return newSOCKS5ServerWithBackend(addr, eng)
}

func newSOCKS5ServerWithBackend(addr string, backend proxyBackend) *SOCKS5Server {
	return &SOCKS5Server{
		addr:   addr,
		engine: backend,
		closed: make(chan struct{}),
	}
}

// Start begins listening and serving connections.
func (s *SOCKS5Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	return s.ServeListener(ln)
}

// ServeListener serves SOCKS5 connections on an existing net.Listener (including Named Pipes).
func (s *SOCKS5Server) ServeListener(ln net.Listener) error {
	if ln == nil {
		return errors.New("socks5: nil listener")
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-s.closed:
					return
				default:
					time.Sleep(50 * time.Millisecond)
					continue
				}
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			go s.handleConn(c)
		}
	}()
	return nil
}

// Addr returns the listener address.
func (s *SOCKS5Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr()
	}
	return nil
}

// Close stops the server.
func (s *SOCKS5Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
		return nil
	default:
		close(s.closed)
	}
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func readSOCKS5Target(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		domain := make([]byte, l[0])
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", err
		}
		host = string(domain)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", errors.New("unsupported atyp")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func (s *SOCKS5Server) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != 0x05 {
		return
	}
	nmethods := int(head[1])
	if nmethods == 0 {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	hasNoAuth := false
	hasKslAppAttr := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
		} else if m == 0x81 {
			hasKslAppAttr = true
		}
	}
	isLoopback := isLoopbackRemote(c.RemoteAddr())
	var appName string
	if isLoopback && hasKslAppAttr {
		if _, err := c.Write([]byte{0x05, 0x81}); err != nil {
			return
		}
		var uver [2]byte
		if _, err := io.ReadFull(c, uver[:]); err != nil || uver[0] != 0x01 {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		ubuf := make([]byte, uver[1])
		if _, err := io.ReadFull(c, ubuf); err != nil {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(c, plen[:]); err != nil {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if plen[0] > 0 {
			pbuf := make([]byte, plen[0])
			if _, err := io.ReadFull(c, pbuf); err != nil {
				_, _ = c.Write([]byte{0x01, 0x01})
				return
			}
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
		uname := string(ubuf)
		if strings.HasPrefix(uname, "ksl-app:") {
			appName = strings.TrimSpace(strings.TrimPrefix(uname, "ksl-app:"))
		}
	} else if hasNoAuth {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	} else {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return
	}

	if appName == "" && isLoopback {
		if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok && ra.Port > 0 {
			appName = procinfo.LookupTCP(ra.IP, uint16(ra.Port))
		}
	}

	var reqHead [4]byte
	if _, err := io.ReadFull(c, reqHead[:]); err != nil || reqHead[0] != 0x05 {
		return
	}

	target, err := readSOCKS5Target(c, reqHead[3])
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch reqHead[1] {
	case 0x01: // CONNECT
		if !s.engine.IsConnected() && !s.engine.CanStaticDirect(target) {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		sendOK := func() error {
			_, werr := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return werr
		}
		var (
			st      gft.DataStream
			act     RouteAction
			rc      net.Conn
			ackSent bool
		)
		if metaEng, ok := s.engine.(interface {
			OpenStreamWithOptionalSNISniffMeta(c net.Conn, target string, sendAck func() error, meta RouteMeta) (gft.DataStream, RouteAction, net.Conn, bool, error)
		}); ok {
			st, act, rc, ackSent, err = metaEng.OpenStreamWithOptionalSNISniffMeta(c, target, sendOK, RouteMeta{ProcessName: appName})
		} else {
			st, act, rc, ackSent, err = s.engine.OpenStreamWithOptionalSNISniff(c, target, sendOK)
		}
		c = rc
		if err != nil {
			if act == ActionProxy {
				s.engine.Logf("[SOCKS5] CONNECT %s failed: %v", target, err)
			}
			if !ackSent {
				_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}
			return
		}
		defer st.Close()
		attachStreamApp(st, appName)

		if !ackSent {
			if err := sendOK(); err != nil {
				return
			}
		}
		_ = c.SetDeadline(time.Time{})
		gft.Relay(st, c, relayIdleTimeout())

	case 0x03: // UDP ASSOCIATE (RFC 1928)
		s.handleUDPAssociate(c, appName)

	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (s *SOCKS5Server) handleUDPAssociate(ctrl net.Conn, appName string) {
	if !s.engine.IsConnected() {
		_, _ = ctrl.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if blocker, ok := s.engine.(interface {
		IsUDPBlockedByChainProxy() bool
		RecordChainUDPBlock()
	}); ok && blocker.IsUDPBlockedByChainProxy() {
		blocker.RecordChainUDPBlock()
		// RFC 1928 reply 0x02 (connection not allowed by ruleset) forces QUIC/UDP clients to fall back to TCP.
		_, _ = ctrl.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	bindIP := "127.0.0.1"
	if la, ok := ctrl.LocalAddr().(*net.TCPAddr); ok && la.IP != nil {
		if v4 := la.IP.To4(); v4 != nil {
			bindIP = v4.String()
		}
	}
	udpConn, err := net.ListenPacket("udp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	ua := udpConn.LocalAddr().(*net.UDPAddr)
	ip4 := ua.IP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(127, 0, 0, 1)
	}
	var rep [10]byte
	rep[0], rep[1], rep[2], rep[3] = 0x05, 0x00, 0x00, 0x01
	copy(rep[4:8], ip4)
	binary.BigEndian.PutUint16(rep[8:10], uint16(ua.Port))
	if _, err := ctrl.Write(rep[:]); err != nil {
		return
	}
	_ = ctrl.SetDeadline(time.Time{})

	var assoc gft.UDPAssociation
	var directPC4 net.PacketConn
	var directPC6 net.PacketConn
	var assocMu sync.Mutex
	done := make(chan struct{})
	defer func() {
		close(done)
		assocMu.Lock()
		if assoc != nil {
			_ = assoc.Close()
		}
		if directPC4 != nil {
			_ = directPC4.Close()
		}
		if directPC6 != nil {
			_ = directPC6.Close()
		}
		assocMu.Unlock()
	}()

	var clientAddrMu sync.RWMutex
	var clientAddr net.Addr

	// Watch TCP control connection: closing it terminates the UDP association per RFC 1928.
	go func() {
		var sink [32]byte
		for {
			if _, err := ctrl.Read(sink[:]); err != nil {
				_ = udpConn.Close()
				return
			}
		}
	}()

	sendBackToClient := func(srcTarget string, payload []byte, isProxy bool) {
		clientAddrMu.RLock()
		ca := clientAddr
		clientAddrMu.RUnlock()
		if ca == nil {
			return
		}
		ab, err := gft.EncodeAddr(srcTarget)
		if err != nil {
			return
		}
		pkt := make([]byte, 3+len(ab)+len(payload))
		// RSV(2)=0, FRAG(1)=0, ATYP|ADDR|PORT, DATA
		copy(pkt[3:], ab)
		copy(pkt[3+len(ab):], payload)
		if _, werr := udpConn.WriteTo(pkt, ca); werr == nil && len(payload) > 0 {
			s.engine.RecordTargetTraffic(srcTarget, 0, uint64(len(payload)))
			if isProxy {
				recordBackendAppTraffic(s.engine, appName, 0, uint64(len(payload)))
			}
		}
	}

	ensureProxyAssoc := func() (gft.UDPAssociation, error) {
		assocMu.Lock()
		defer assocMu.Unlock()
		if assoc != nil {
			select {
			case <-assoc.Done():
				assoc = nil
			default:
				return assoc, nil
			}
		}
		a, err := s.engine.OpenUDPAssociation()
		if err != nil {
			return nil, err
		}
		assoc = a
		go func(u gft.UDPAssociation) {
			for {
				select {
				case <-done:
					return
				case <-u.Done():
					assocMu.Lock()
					if assoc == u {
						assoc = nil
					}
					assocMu.Unlock()
					return
				case pkt, ok := <-u.Recv():
					if !ok {
						assocMu.Lock()
						if assoc == u {
							assoc = nil
						}
						assocMu.Unlock()
						return
					}
					sendBackToClient(pkt.Target, pkt.Data, true)
				}
			}
		}(a)
		return a, nil
	}

	ensureDirectUDP := func(isIPv6 bool) (net.PacketConn, error) {
		assocMu.Lock()
		defer assocMu.Unlock()
		if isIPv6 {
			if directPC6 != nil {
				return directPC6, nil
			}
			lc := net.ListenConfig{Control: netbind.Control}
			pc, err := lc.ListenPacket(context.Background(), "udp6", "[::]:0")
			if err != nil {
				return nil, err
			}
			directPC6 = pc
			go func() {
				dbuf := make([]byte, 64*1024)
				for {
					dn, da, derr := pc.ReadFrom(dbuf)
					if derr != nil {
						return
					}
					sendBackToClient(da.String(), dbuf[:dn], false)
				}
			}()
			return pc, nil
		}
		if directPC4 != nil {
			return directPC4, nil
		}
		lc := net.ListenConfig{Control: netbind.Control}
		pc, err := lc.ListenPacket(context.Background(), "udp4", ":0")
		if err != nil {
			return nil, err
		}
		directPC4 = pc
		go func() {
			dbuf := make([]byte, 64*1024)
			for {
				dn, da, derr := pc.ReadFrom(dbuf)
				if derr != nil {
					return
				}
				sendBackToClient(da.String(), dbuf[:dn], false)
			}
		}()
		return pc, nil
	}

	buf := make([]byte, 64*1024)
	udpRoutes := make(map[string]udpRouteEntry, 16) // per-association; only touched by this loop
	for {
		n, fromAddr, err := udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0x00 { // drop fragmented SOCKS5 UDP packets
			continue
		}
		clientAddrMu.Lock()
		clientAddr = fromAddr
		clientAddrMu.Unlock()

		target, payload, err := gft.DecodeAddr(buf[3:n])
		if err != nil {
			continue
		}
		if s.engine.IsNodeHost(target) {
			s.engine.logAntiLoopThrottled("UDP", target)
			continue
		}
		rt, cached := udpRoutes[target]
		if !cached || time.Since(rt.at) > udpRouteCacheTTL {
			var ok bool
			if rt, ok = s.decideUDPRoute(target, payload, appName); !ok {
				continue // transient failure: not cached, retried on the next datagram
			}
			if len(udpRoutes) >= udpRouteCacheMax {
				clear(udpRoutes)
			}
			udpRoutes[target] = rt
		}
		if rt.act == ActionReject {
			continue
		}
		if rt.act == ActionDirect {
			uaDst, isV6 := rt.dst, rt.dst.IP.To4() == nil
			pc, err := ensureDirectUDP(isV6)
			if err != nil {
				continue
			}
			if wn, werr := pc.WriteTo(payload, uaDst); werr == nil && wn > 0 {
				s.engine.RecordTargetTraffic(target, uint64(wn), 0)
			}
		} else {
			a, err := ensureProxyAssoc()
			if err != nil {
				continue
			}
			if serr := a.SendTo(target, payload); serr == nil && len(payload) > 0 {
				s.engine.RecordTargetTraffic(target, uint64(len(payload)), 0)
				recordBackendAppTraffic(s.engine, appName, uint64(len(payload)), 0)
			}
		}
	}
}

const (
	// udpRouteCacheTTL bounds how long a UDP association reuses a per-target routing decision
	// (and resolved direct address) before re-evaluating rules, instead of deciding per datagram.
	udpRouteCacheTTL = 30 * time.Second
	udpRouteCacheMax = 512
)

type udpRouteEntry struct {
	act RouteAction
	dst *net.UDPAddr // resolved physical destination when act == ActionDirect
	at  time.Time
}

// decideUDPRoute classifies a SOCKS5 UDP target once (sniffing QUIC Initial SNI when target is a raw IP)
// and, for direct targets, resolves the physical destination. ok is false for transient failures.
func (s *SOCKS5Server) decideUDPRoute(target string, payload []byte, appName string) (rt udpRouteEntry, ok bool) {
	routeTarget := target
	if host, portStr, err := net.SplitHostPort(target); err == nil {
		cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
		if ip := net.ParseIP(cleanHost); ip != nil && !isLANIP(ip) {
			if sni, okSNI := gft.ExtractQUICInitialSNI(payload); okSNI && sni != "" {
				routeTarget = net.JoinHostPort(sni, portStr)
			}
		}
	}
	var (
		act            RouteAction
		resolvedTarget string
		reason         string
	)
	if metaEng, hasMeta := s.engine.(interface {
		DecideSmartRouteWithMeta(dialTarget, routeTarget string, meta RouteMeta) (RouteAction, OutboundPolicy, string, string)
	}); hasMeta {
		act, _, resolvedTarget, reason = metaEng.DecideSmartRouteWithMeta(target, routeTarget, RouteMeta{ProcessName: appName})
	} else {
		act, resolvedTarget, reason = s.engine.DecideSmartRoute(target, routeTarget)
	}
	rt = udpRouteEntry{act: act, at: time.Now()}
	switch act {
	case ActionReject:
		if reason == "anti-loop:node-host" {
			s.engine.logAntiLoopThrottled("UDP", target)
		}
		return rt, true
	case ActionDirect:
		recovered, rerr := s.engine.RecoverFakeIPTarget(resolvedTarget)
		if rerr != nil {
			return rt, false
		}
		allowV6 := s.engine.IPv6Enabled() || netbind.IsPureIPv6Physical()
		dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, uaDst, err := netbind.ResolveDirectUDPAddr(dctx, recovered, allowV6)
		dcancel()
		if err != nil || uaDst == nil || uaDst.IP == nil || netbind.IsFakeIP(uaDst.IP) {
			return rt, false
		}
		if uaDst.IP.To4() == nil && !allowV6 {
			return rt, false
		}
		rt.dst = uaDst
		return rt, true
	default:
		return rt, true
	}
}

var errNoActiveSession = errors.New("no active GFT session")
