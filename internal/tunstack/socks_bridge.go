package tunstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/gft"
	"ghostframe/internal/netbind"
	"ghostframe/internal/procinfo"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// BridgeConfig configures a standalone gVisor / Mixed TUN stack that forwards TCP/UDP
// traffic to a local SOCKS5 upstream (used by Kestrel-Max privileged service).
type BridgeConfig struct {
	MTU                 int
	UpstreamSOCKS       string
	EnableIPv6          bool
	BlockStunBypass     bool
	DisableQUICFallback bool
	DesktopProfile      bool
	StackMode           string // "mixed" (default), "gvisor", "system"
	TunIPv4             string // local TUN IPv4 for native OS TCP NAT (default 198.18.0.2)
	FakeCachePath       string
	BypassDomains       []string
	PhysicalDNS         []string
	DialUpstream        func(ctx context.Context, addr string) (net.Conn, error)
	OnBypassIPs         func(ips []string)
	OnBypassDomainIPs   func(domain string, ips []string)
}

type socksDataStream struct {
	net.Conn
	target string
}

func (s *socksDataStream) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *socksDataStream) RemoteTarget() string { return s.target }

// Bridge wraps a gVisor userspace TCP/IP stack bridging TUN L3 packets into a
// local SOCKS5 upstream with Fake-IP DNS, SNI sniffing, and LAN bypass DNS.
type Bridge struct {
	writer            PacketWriter
	mtu               int
	stackMode         string
	effectiveStack    string
	maxActiveTCP      int32
	maxActiveUDP      int32
	udpIdle           time.Duration
	fakeIP            *FakeIPPool
	sysTCP            *systemTCPRedirector
	dialUpstreamFn    func(ctx context.Context, addr string) (net.Conn, error)
	onBypassIPs       func(ips []string)
	onBypassDomainIPs func(domain string, ips []string)

	upstream            atomic.Value // string
	physDNS             atomic.Value // []string
	ipv6On              atomic.Bool
	disableQUICFallback atomic.Bool

	ns     *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool

	activeTCP  atomic.Int32
	activeUDP  atomic.Int32
	tcpConns   atomic.Uint64
	udpConns   atomic.Uint64
	dnsQueries atomic.Uint64
	packetsIn  atomic.Uint64
	packetsOut atomic.Uint64
}

// NewBridge creates and starts a gVisor TUN-to-SOCKS5 bridge stack.
func NewBridge(writer PacketWriter, cfg BridgeConfig) (*Bridge, error) {
	if writer == nil {
		return nil, errors.New("tunstack: nil packet writer")
	}
	mtu := cfg.MTU
	if mtu < 576 || mtu > 9000 {
		mtu = 1500
	}

	queueSize := 1024
	fakeCap := 16384
	tcpWnd := 512 * 1024
	tcpMaxInFlight := 1024
	maxTCP := int32(2048)
	maxUDP := int32(1024)
	udpIdle := 45 * time.Second
	if cfg.DesktopProfile {
		queueSize = 2048
		fakeCap = 32768
		tcpWnd = 1 << 20
		tcpMaxInFlight = 2048
		maxTCP = 4096
		maxUDP = 2048
		udpIdle = 60 * time.Second
	}

	ep := channel.New(queueSize, uint32(mtu), "")
	ns := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	sackEnabled := tcpip.TCPSACKEnabled(true)
	_ = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabled)
	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4 << 10,
		Default: tcpWnd,
		Max:     tcpWnd * 4,
	}
	sndRange := tcpip.TCPSendBufferSizeRangeOption{
		Min:     4 << 10,
		Default: tcpWnd,
		Max:     tcpWnd * 4,
	}
	_ = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange)
	_ = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange)

	if err := ns.CreateNIC(tunNICID, ep); err != nil {
		ns.Close()
		return nil, fmt.Errorf("tunstack: create NIC: %s", err)
	}
	if err := ns.SetPromiscuousMode(tunNICID, true); err != nil {
		ns.Close()
		return nil, fmt.Errorf("tunstack: promiscuous mode: %s", err)
	}
	if err := ns.SetSpoofing(tunNICID, true); err != nil {
		ns.Close()
		return nil, fmt.Errorf("tunstack: spoofing mode: %s", err)
	}
	ns.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNICID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	fp := NewFakeIPPoolWithPersistence(fakeCap, cfg.FakeCachePath)
	fp.SetIPv6Enabled(cfg.EnableIPv6)
	fp.SetBlockStunBypass(cfg.BlockStunBypass)
	fp.SetBypassSuffixes(cfg.BypassDomains)

	stackMode := strings.ToLower(strings.TrimSpace(cfg.StackMode))
	switch stackMode {
	case "gvisor", "system", "mixed":
	default:
		stackMode = "mixed"
	}

	b := &Bridge{
		writer:            writer,
		mtu:               mtu,
		stackMode:         stackMode,
		effectiveStack:    stackMode,
		maxActiveTCP:      maxTCP,
		maxActiveUDP:      maxUDP,
		udpIdle:           udpIdle,
		fakeIP:            fp,
		dialUpstreamFn:    cfg.DialUpstream,
		onBypassIPs:       cfg.OnBypassIPs,
		onBypassDomainIPs: cfg.OnBypassDomainIPs,
		ns:                ns,
		ep:                ep,
		ctx:               ctx,
		cancel:            cancel,
	}
	b.upstream.Store(strings.TrimSpace(cfg.UpstreamSOCKS))
	b.physDNS.Store(append([]string(nil), cfg.PhysicalDNS...))
	b.ipv6On.Store(cfg.EnableIPv6)
	b.disableQUICFallback.Store(cfg.DisableQUICFallback)

	if stackMode == "mixed" || stackMode == "system" {
		if sysTCP, serr := newSystemTCPRedirector(b, writer, cfg.TunIPv4); serr == nil {
			b.sysTCP = sysTCP
		} else {
			b.effectiveStack = "gvisor (fallback)"
		}
	}

	tcpFwd := tcp.NewForwarder(ns, tcpWnd, tcpMaxInFlight, b.handleTCP)
	ns.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(ns, b.handleUDP)
	ns.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	go b.outboundPump()
	return b, nil
}

// SetUpstream hot-updates the local SOCKS5 upstream address (e.g. 127.0.0.1:10808).
func (b *Bridge) SetUpstream(addr string) {
	b.upstream.Store(strings.TrimSpace(addr))
}

// SetIPv6 toggles Fake-IPv6 AAAA allocation and IPv6 forwarding.
func (b *Bridge) SetIPv6(on bool) {
	b.ipv6On.Store(on)
	if b.fakeIP != nil {
		b.fakeIP.SetIPv6Enabled(on)
	}
}

// SetDisableQUICFallback toggles whether UDP 443 QUIC Initial packets bypass 0ms Version Negotiation fallback.
func (b *Bridge) SetDisableQUICFallback(disable bool) {
	b.disableQUICFallback.Store(disable)
}

// SetBypassDomains updates LAN/private domain suffixes that bypass Fake-IP.
func (b *Bridge) SetBypassDomains(domains []string) {
	if b.fakeIP != nil {
		b.fakeIP.SetBypassSuffixes(domains)
	}
}

// SetBlockStunBypass toggles whether WebRTC/STUN/TURN patterns are excluded from physical DNS bypass.
func (b *Bridge) SetBlockStunBypass(block bool) []string {
	if b.fakeIP == nil {
		return nil
	}
	return b.fakeIP.SetBlockStunBypass(block)
}

// BlockStunBypass reports whether STUN/TURN physical bypass is currently blocked.
func (b *Bridge) BlockStunBypass() bool {
	if b.fakeIP == nil {
		return false
	}
	return b.fakeIP.BlockStunBypass()
}

// SetPhysicalDNS updates physical DNS servers used for bypass domains.
func (b *Bridge) SetPhysicalDNS(servers []string) {
	b.physDNS.Store(append([]string(nil), servers...))
}

// EffectiveStack returns the active TUN stack mode ("mixed", "system", "gvisor", or "gvisor (fallback)").
func (b *Bridge) EffectiveStack() string {
	return b.effectiveStack
}

// PushPacket injects a raw IPv4 or IPv6 packet from the TUN adapter into ICMP Echo responder,
// native OS TCP NAT (in mixed/system modes), or gVisor netstack.
func (b *Bridge) PushPacket(pkt []byte) {
	if b.closed.Load() || len(pkt) < header.IPv4MinimumSize {
		return
	}
	if b.tryHandleICMPEcho(pkt) {
		return
	}
	if b.sysTCP != nil && b.sysTCP.InterceptPacket(pkt) {
		b.packetsIn.Add(1)
		return
	}
	ver := pkt[0] >> 4
	var proto tcpip.NetworkProtocolNumber
	switch ver {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		if len(pkt) < header.IPv6MinimumSize {
			return
		}
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	b.packetsIn.Add(1)
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(cp),
	})
	b.ep.InjectInbound(proto, pb)
	pb.DecRef()
}

// Stats returns live bridge counters.
func (b *Bridge) Stats() Stats {
	fakeCnt := 0
	if b.fakeIP != nil {
		fakeCnt = b.fakeIP.Size()
	}
	return Stats{
		Active:      !b.closed.Load(),
		MTU:         b.mtu,
		TCPConns:    b.tcpConns.Load(),
		UDPConns:    b.udpConns.Load(),
		ActiveTCP:   b.activeTCP.Load(),
		ActiveUDP:   b.activeUDP.Load(),
		DNSQueries:  b.dnsQueries.Load(),
		PacketsIn:   b.packetsIn.Load(),
		PacketsOut:  b.packetsOut.Load(),
		FakeIPEntry: fakeCnt,
	}
}

// Close shuts down the bridge stack and flushes Fake-IP persistence.
func (b *Bridge) Close() {
	if !b.closed.CompareAndSwap(false, true) {
		return
	}
	b.cancel()
	if b.sysTCP != nil {
		b.sysTCP.Close()
	}
	b.ep.Close()
	b.ns.Close()
	if b.fakeIP != nil {
		b.fakeIP.Close()
	}
}

func (b *Bridge) outboundPump() {
	outBuf := make([]byte, 0, b.mtu+64)
	for {
		pb := b.ep.ReadContext(b.ctx)
		if pb == nil {
			return
		}
		outBuf = outBuf[:0]
		for _, slice := range pb.AsSlices() {
			outBuf = append(outBuf, slice...)
		}
		pb.DecRef()
		if len(outBuf) == 0 {
			continue
		}
		b.packetsOut.Add(1)
		b.writer.WritePacket(outBuf, packetFamily(outBuf[0]))
	}
}

func (b *Bridge) resolveDestination(ip net.IP, dstPort uint16) (target string, isFake, hitFakeRange bool) {
	portStr := strconv.Itoa(int(dstPort))
	hitFakeRange = IsFakeIP(ip)
	if host, ok := b.fakeIP.Lookup(ip); ok && host != "" {
		return net.JoinHostPort(host, portStr), true, true
	}
	if !hitFakeRange {
		if host, ok := b.fakeIP.LookupRealIP(ip); ok && host != "" {
			return net.JoinHostPort(host, portStr), false, false
		}
	}
	return net.JoinHostPort(ip.String(), portStr), false, hitFakeRange
}

func (b *Bridge) dispatchBypassDomainIPs(domain string, ips []string) {
	if len(ips) == 0 {
		return
	}
	cp := append([]string(nil), ips...)
	if b.onBypassDomainIPs != nil {
		go b.onBypassDomainIPs(domain, cp)
		return
	}
	if b.onBypassIPs != nil {
		go b.onBypassIPs(cp)
	}
}

func (b *Bridge) currentUpstream() string {
	v, _ := b.upstream.Load().(string)
	return v
}

func (b *Bridge) forwardPhysicalDNS(query []byte) ([]byte, error) {
	phys, _ := b.physDNS.Load().([]string)
	servers := make([]string, 0, len(phys)+2)
	seen := make(map[string]struct{}, len(phys)+2)
	addSrv := func(srv string) {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			return
		}
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(strings.Trim(srv, "[]"), "53")
		}
		if _, ok := seen[srv]; !ok {
			seen[srv] = struct{}{}
			servers = append(servers, srv)
		}
	}
	for _, s := range phys {
		addSrv(s)
	}
	// Fallback to reliable public direct DNS servers if adapter DHCP DNS is absent or unreachable.
	addSrv("223.5.5.5:53")
	addSrv("119.29.29.29:53")

	for _, srv := range servers {
		host, _, _ := net.SplitHostPort(srv)
		dialNet := "udp4"
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
			dialNet = "udp6"
		}
		d := net.Dialer{Timeout: 1200 * time.Millisecond, Control: netbind.Control}
		c, err := d.DialContext(b.ctx, dialNet, srv)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(1200 * time.Millisecond))
		_, werr := c.Write(query)
		if werr != nil {
			_ = c.Close()
			continue
		}
		buf := make([]byte, 2048)
		n, rerr := c.Read(buf)
		_ = c.Close()
		if rerr == nil && n >= 12 {
			return buf[:n], nil
		}
	}
	return nil, errors.New("physical DNS forward failed")
}

func (b *Bridge) handleTCP(r *tcp.ForwarderRequest) {
	if b.closed.Load() {
		r.Complete(true)
		return
	}
	id := r.ID()
	// Always allow TCP DNS on port 53 (even over IPv6 when IPv6 proxy is disabled)
	// so dual-stack AAAA queries receive immediate NODATA instead of timing out.
	if id.LocalPort != 53 && !b.ipv6On.Load() && id.LocalAddress.Len() == 16 {
		r.Complete(true)
		return
	}
	if cur := b.activeTCP.Add(1); cur > b.maxActiveTCP {
		b.activeTCP.Add(-1)
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		b.activeTCP.Add(-1)
		r.Complete(true)
		return
	}
	r.Complete(false)

	ep.SocketOptions().SetKeepAlive(true)
	conn := gonet.NewTCPConn(&wq, ep)
	if id.LocalPort == 53 {
		go b.handleTCPDNS(conn)
		return
	}
	b.tcpConns.Add(1)
	appName := procinfo.LookupTCP(net.IP(id.RemoteAddress.AsSlice()), id.RemotePort)
	go b.relayTCP(conn, id.LocalAddress, id.LocalPort, appName)
}

func (b *Bridge) handleTCPDNS(conn *gonet.TCPConn) {
	defer b.activeTCP.Add(-1)
	defer conn.Close()

	for i := 0; i < 16; i++ {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if qLen < 12 || qLen > 4096 {
			return
		}
		query := make([]byte, qLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		b.dnsQueries.Add(1)
		resp, ok := b.fakeIP.HandleDNSQueryWithBypassDomainCallback(query, b.forwardPhysicalDNS, b.dispatchBypassDomainIPs)
		if !ok || len(resp) == 0 {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (b *Bridge) relayTCP(conn *gonet.TCPConn, dstAddr tcpip.Address, dstPort uint16, appName string) {
	defer b.activeTCP.Add(-1)
	b.relayTCPConn(conn, net.IP(dstAddr.AsSlice()), dstPort, appName)
}

func (b *Bridge) relayTCPConn(conn net.Conn, dstIP net.IP, dstPort uint16, appName string) {
	defer conn.Close()

	target, isFake, hitFakeRange := b.resolveDestination(dstIP, dstPort)
	var clientConn net.Conn = conn

	// Only sniff TLS SNI when:
	//  - it's an expired/unknown Fake-IP (need SNI to recover domain), OR
	//  - it's a direct raw IP on a known TLS port (skip 30ms stall on SSH/MySQL/SMTP server-first ports).
	if (hitFakeRange && !isFake) || (!isFake && gft.IsTLSSniffPort(int(dstPort))) {
		var sni string
		sni, clientConn = gft.SniffTLSSNI(conn, 30*time.Millisecond)
		if sni != "" {
			target = net.JoinHostPort(sni, strconv.Itoa(int(dstPort)))
		} else if hitFakeRange && !isFake {
			return
		}
	}

	upstream := b.currentUpstream()
	if upstream == "" {
		return
	}
	socksConn, err := dialSOCKS5TCPWith(b.ctx, b.dialUpstreamFn, upstream, target, appName)
	if err != nil {
		return
	}
	defer socksConn.Close()

	gft.Relay(&socksDataStream{Conn: socksConn, target: target}, clientConn, 15*time.Minute)
}

func isWindowsNoisePortOrMulticast(ip net.IP, port uint16) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] >= 224 || ip4[3] == 255 {
			return true
		}
	}
	switch port {
	case 137, 138, 1900, 5353, 5355:
		return true
	}
	return false
}

func (b *Bridge) handleUDP(r *udp.ForwarderRequest) bool {
	if b.closed.Load() {
		return false
	}
	id := r.ID()
	if id.LocalPort == 53 {
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		conn := gonet.NewUDPConn(&wq, ep)
		b.dnsQueries.Add(1)
		go b.handleUDPDNS(conn)
		return true
	}

	if !b.ipv6On.Load() && id.LocalAddress.Len() == 16 {
		return false
	}
	dstIP := net.IP(id.LocalAddress.AsSlice())
	if isWindowsNoisePortOrMulticast(dstIP, id.LocalPort) {
		return false
	}
	if cur := b.activeUDP.Add(1); cur > b.maxActiveUDP {
		b.activeUDP.Add(-1)
		return false
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		b.activeUDP.Add(-1)
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)
	b.udpConns.Add(1)
	appName := procinfo.LookupUDP(dstIP, id.RemotePort)
	go b.relayUDP(conn, id.LocalAddress, id.LocalPort, appName)
	return true
}

func (b *Bridge) handleUDPDNS(conn *gonet.UDPConn) {
	defer conn.Close()
	bufPtr := dnsBufPool.Get().(*[]byte)
	defer dnsBufPool.Put(bufPtr)
	buf := *bufPtr

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return
	}
	if resp, ok := b.fakeIP.HandleDNSQueryWithBypassDomainCallback(buf[:n], b.forwardPhysicalDNS, b.dispatchBypassDomainIPs); ok {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(resp)
	}
}

func (b *Bridge) relayUDP(conn *gonet.UDPConn, dstAddr tcpip.Address, dstPort uint16, appName string) {
	defer b.activeUDP.Add(-1)
	defer conn.Close()

	target, isFake, hitFakeRange := b.resolveDestination(net.IP(dstAddr.AsSlice()), dstPort)
	if hitFakeRange && !isFake {
		return
	}
	upstream := b.currentUpstream()
	if upstream == "" {
		return
	}

	bufPtr := udpBufPool.Get().(*[]byte)
	buf := *bufPtr
	var firstPkt []byte
	idle := b.udpIdle

	if dstPort == 443 && !b.disableQUICFallback.Load() {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		n, rerr := conn.Read(buf)
		if rerr != nil {
			udpBufPool.Put(bufPtr)
			return
		}
		if vn, isQUIC := gft.BuildQUICVersionNegotiation(buf[:n]); isQUIC {
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write(vn)
			deadline := time.Now().Add(2 * time.Second)
			for i := 0; i < 4; i++ {
				_ = conn.SetReadDeadline(deadline)
				rn, err := conn.Read(buf)
				if err != nil {
					udpBufPool.Put(bufPtr)
					return
				}
				if vn2, again := gft.BuildQUICVersionNegotiation(buf[:rn]); again {
					_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write(vn2)
					continue
				}
				firstPkt = append([]byte(nil), buf[:rn]...)
				break
			}
			if len(firstPkt) == 0 {
				udpBufPool.Put(bufPtr)
				return
			}
		} else {
			firstPkt = append([]byte(nil), buf[:n]...)
		}
	}

	ctrlConn, relayAddr, err := dialSOCKS5UDPAssociateWith(b.ctx, b.dialUpstreamFn, upstream, appName)
	if err != nil {
		udpBufPool.Put(bufPtr)
		return
	}
	defer ctrlConn.Close()

	udpRelayConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		udpBufPool.Put(bufPtr)
		return
	}
	defer udpRelayConn.Close()

	addrBytes, err := gft.EncodeAddr(target)
	if err != nil {
		udpBufPool.Put(bufPtr)
		return
	}

	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = conn.Close()
			_ = ctrlConn.Close()
			_ = udpRelayConn.Close()
		})
	}

	// Watch SOCKS5 TCP control channel; closing it terminates the UDP association.
	go func() {
		var sink [16]byte
		for {
			if _, rerr := ctrlConn.Read(sink[:]); rerr != nil {
				closeAll()
				return
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		rbuf := make([]byte, 64*1024)
		for {
			_ = udpRelayConn.SetReadDeadline(time.Now().Add(idle))
			rn, rerr := udpRelayConn.Read(rbuf)
			if rerr != nil || rn < 10 {
				if rerr != nil {
					closeAll()
					return
				}
				continue
			}
			if rbuf[2] != 0x00 { // drop fragmented SOCKS5 UDP packets
				continue
			}
			_, payload, derr := gft.DecodeAddr(rbuf[3:rn])
			if derr != nil || len(payload) == 0 {
				continue
			}
			_ = conn.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := conn.Write(payload); werr != nil {
				closeAll()
				return
			}
		}
	}()

	pktBuf := make([]byte, 3+len(addrBytes)+len(buf))
	pktBuf[0], pktBuf[1], pktBuf[2] = 0, 0, 0
	copy(pktBuf[3:], addrBytes)
	hdrLen := 3 + len(addrBytes)

	if len(firstPkt) > 0 && hdrLen+len(firstPkt) <= len(pktBuf) {
		copy(pktBuf[hdrLen:], firstPkt)
		_ = udpRelayConn.SetWriteDeadline(time.Now().Add(idle))
		if _, werr := udpRelayConn.Write(pktBuf[:hdrLen+len(firstPkt)]); werr != nil {
			udpBufPool.Put(bufPtr)
			closeAll()
			<-done
			return
		}
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		n, rerr := conn.Read(buf)
		if rerr != nil {
			break
		}
		if hdrLen+n > len(pktBuf) {
			continue
		}
		copy(pktBuf[hdrLen:], buf[:n])
		_ = udpRelayConn.SetWriteDeadline(time.Now().Add(idle))
		if _, werr := udpRelayConn.Write(pktBuf[:hdrLen+n]); werr != nil {
			break
		}
	}
	udpBufPool.Put(bufPtr)
	closeAll()
	<-done
}

func dialSOCKS5TCP(ctx context.Context, upstream, target, appName string) (net.Conn, error) {
	return dialSOCKS5TCPWith(ctx, nil, upstream, target, appName)
}

func dialSOCKS5TCPWith(ctx context.Context, dialFn func(context.Context, string) (net.Conn, error), upstream, target, appName string) (net.Conn, error) {
	var (
		c   net.Conn
		err error
	)
	if dialFn != nil {
		c, err = dialFn(ctx, upstream)
	} else {
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err = d.DialContext(ctx, "tcp", upstream)
	}
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := socks5Handshake(c, appName); err != nil {
		_ = c.Close()
		return nil, err
	}
	addrBytes, err := gft.EncodeAddr(target)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	req := make([]byte, 3+len(addrBytes))
	req[0], req[1], req[2] = 0x05, 0x01, 0x00
	copy(req[3:], addrBytes)
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	if err := readSOCKS5Reply(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func dialSOCKS5UDPAssociate(ctx context.Context, upstream, appName string) (net.Conn, *net.UDPAddr, error) {
	return dialSOCKS5UDPAssociateWith(ctx, nil, upstream, appName)
}

func dialSOCKS5UDPAssociateWith(ctx context.Context, dialFn func(context.Context, string) (net.Conn, error), upstream, appName string) (net.Conn, *net.UDPAddr, error) {
	var (
		c   net.Conn
		err error
	)
	if dialFn != nil {
		c, err = dialFn(ctx, upstream)
	} else {
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err = d.DialContext(ctx, "tcp", upstream)
	}
	if err != nil {
		return nil, nil, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := socks5Handshake(c, appName); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		_ = c.Close()
		return nil, nil, fmt.Errorf("socks5 udp associate failed: code %d", rep[1])
	}
	var host string
	switch rep[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(c, buf); err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		host = string(buf)
	default:
		_ = c.Close()
		return nil, nil, errors.New("socks5 udp associate unsupported atyp")
	}
	var pbuf [2]byte
	if _, err := io.ReadFull(c, pbuf[:]); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	port := int(binary.BigEndian.Uint16(pbuf[:]))
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		if uh, _, herr := net.SplitHostPort(upstream); herr == nil {
			if uip := net.ParseIP(uh); uip != nil {
				ip = uip
			}
		}
		if ip == nil {
			ip = net.IPv4(127, 0, 0, 1)
		}
	}
	_ = c.SetDeadline(time.Time{})
	return c, &net.UDPAddr{IP: ip, Port: port}, nil
}

func cleanAppAttr(appName string) string {
	appName = strings.TrimSpace(appName)
	if appName == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(appName))
	for i := 0; i < len(appName) && b.Len() < 120; i++ {
		ch := appName[i]
		if ch >= 0x20 && ch != 0x7F {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func socks5Handshake(c net.Conn, appName string) error {
	cleanApp := cleanAppAttr(appName)
	if cleanApp == "" {
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
		var resp [2]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			return err
		}
		if resp[0] != 0x05 || resp[1] != 0x00 {
			return fmt.Errorf("socks5 auth rejected: %v", resp)
		}
		return nil
	}

	if _, err := c.Write([]byte{0x05, 0x02, 0x81, 0x00}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5 auth invalid version: %v", resp)
	}
	if resp[1] == 0x00 {
		return nil
	}
	if resp[1] != 0x81 {
		return fmt.Errorf("socks5 auth rejected: %v", resp)
	}
	user := "ksl-app:" + cleanApp
	if len(user) > 255 {
		user = user[:255]
	}
	authReq := make([]byte, 3+len(user))
	authReq[0] = 0x01
	authReq[1] = byte(len(user))
	copy(authReq[2:], user)
	authReq[2+len(user)] = 0x00
	if _, err := c.Write(authReq); err != nil {
		return err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil {
		return err
	}
	if authResp[1] != 0x00 {
		return fmt.Errorf("socks5 user/pass auth rejected: %v", authResp)
	}
	return nil
}

func readSOCKS5Reply(c net.Conn) error {
	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: code %d", rep[1])
	}
	var skipLen int
	switch rep[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return err
		}
		skipLen = int(l[0]) + 2
	default:
		return errors.New("socks5 unsupported atyp")
	}
	skip := make([]byte, skipLen)
	_, err := io.ReadFull(c, skip)
	return err
}
