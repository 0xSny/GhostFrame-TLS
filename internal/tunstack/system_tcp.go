package tunstack

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/procinfo"
)

var (
	defaultTunIPv4    = [4]byte{198, 18, 0, 2}
	systemNATPeerIPv4 = [4]byte{198, 18, 0, 3}
	defaultTunDNSv4   = [4]byte{198, 18, 0, 1}
)

const (
	natPortMin = 10000
	natPortMax = 65000
)

type natKey struct {
	origSrcPort uint16
	origDstIP   [4]byte
	origDstPort uint16
}

type natEntry struct {
	key      natKey
	natPort  uint16
	lastSeen time.Time
	closing  bool
}

// systemTCPRedirector implements a pure-Go L3-to-OS-socket NAT redirector for IPv4 TCP
// traffic in "mixed" and "system" TUN stack modes. Outbound TCP packets from Wintun
// are NATed to an OS-native TCP listener bound on the TUN IP, allowing Windows/OS
// native TCP congestion control & zero-gVisor-TCP-overhead while still resolving
// Fake-IPs and 30ms SNI sniffing before dialing the loopback SOCKS5 upstream.
type systemTCPRedirector struct {
	bridge     *Bridge
	writer     PacketWriter
	tunIP      [4]byte
	peerIP     [4]byte
	ln         net.Listener
	listenPort uint16

	mu        sync.Mutex
	byKey     map[natKey]*natEntry
	byNatPort map[uint16]*natEntry
	nextPort  uint16

	closed atomic.Bool
	stopCh chan struct{}
}

func newSystemTCPRedirector(b *Bridge, writer PacketWriter, tunIPStr string) (*systemTCPRedirector, error) {
	tunIP := defaultTunIPv4
	if parsed := net.ParseIP(tunIPStr).To4(); parsed != nil {
		copy(tunIP[:], parsed)
	}
	bindAddr := net.JoinHostPort(net.IP(tunIP[:]).String(), "0")

	var ln net.Listener
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		ln, err = net.Listen("tcp4", bindAddr)
		if err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 || tcpAddr.Port > 65535 {
		_ = ln.Close()
		return nil, net.InvalidAddrError("unexpected listener address")
	}

	r := &systemTCPRedirector{
		bridge:     b,
		writer:     writer,
		tunIP:      tunIP,
		peerIP:     systemNATPeerIPv4,
		ln:         ln,
		listenPort: uint16(tcpAddr.Port),
		byKey:      make(map[natKey]*natEntry, 256),
		byNatPort:  make(map[uint16]*natEntry, 256),
		nextPort:   natPortMin,
		stopCh:     make(chan struct{}),
	}
	go r.acceptLoop()
	go r.gcLoop()
	return r, nil
}

func (r *systemTCPRedirector) Close() {
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	close(r.stopCh)
	if r.ln != nil {
		_ = r.ln.Close()
	}
}

func (r *systemTCPRedirector) gcLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case now := <-t.C:
			r.mu.Lock()
			for natPort, ent := range r.byNatPort {
				ttl := 5 * time.Minute
				if ent.closing {
					ttl = 65 * time.Second
				}
				if now.Sub(ent.lastSeen) > ttl {
					delete(r.byNatPort, natPort)
					if r.byKey[ent.key] == ent {
						delete(r.byKey, ent.key)
					}
				}
			}
			r.mu.Unlock()
		}
	}
}

func (r *systemTCPRedirector) acceptLoop() {
	for !r.closed.Load() {
		conn, err := r.ln.Accept()
		if err != nil {
			if r.closed.Load() {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
		}
		ra, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || ra.Port <= 0 || ra.Port > 65535 {
			_ = conn.Close()
			continue
		}
		natPort := uint16(ra.Port)
		r.mu.Lock()
		ent := r.byNatPort[natPort]
		var dstIP [4]byte
		var dstPort uint16
		var origSrcPort uint16
		if ent != nil {
			dstIP = ent.key.origDstIP
			dstPort = ent.key.origDstPort
			origSrcPort = ent.key.origSrcPort
			ent.lastSeen = time.Now()
		}
		r.mu.Unlock()

		if ent == nil {
			_ = conn.Close()
			continue
		}

		if r.bridge != nil {
			if cur := r.bridge.activeTCP.Add(1); cur > r.bridge.maxActiveTCP {
				r.bridge.activeTCP.Add(-1)
				_ = conn.Close()
				continue
			}
			r.bridge.tcpConns.Add(1)
			appName := procinfo.LookupTCP(net.IP(r.tunIP[:]), origSrcPort)
			go func(c net.Conn, dip [4]byte, dport uint16, app string) {
				defer r.bridge.activeTCP.Add(-1)
				r.bridge.relayTCPConn(c, net.IPv4(dip[0], dip[1], dip[2], dip[3]), dport, app)
			}(conn, dstIP, dstPort, appName)
		} else {
			_ = conn.Close()
		}
	}
}

func (r *systemTCPRedirector) lookupOrAllocLocked(k natKey, isSYN bool) (uint16, bool) {
	now := time.Now()
	if ent, ok := r.byKey[k]; ok {
		if isSYN && ent.closing {
			// Do not reuse a natPort still in kernel TIME_WAIT; detach from byKey
			// while keeping byNatPort[oldPort] alive for residual FIN/RST reverse packets.
			delete(r.byKey, k)
		} else {
			ent.lastSeen = now
			return ent.natPort, true
		}
	}
	if !isSYN {
		return 0, false
	}
	span := natPortMax - natPortMin + 1
	for i := 0; i < span; i++ {
		cand := r.nextPort
		r.nextPort++
		if r.nextPort > natPortMax {
			r.nextPort = natPortMin
		}
		if _, used := r.byNatPort[cand]; !used {
			ent := &natEntry{
				key:      k,
				natPort:  cand,
				lastSeen: now,
			}
			r.byKey[k] = ent
			r.byNatPort[cand] = ent
			return cand, true
		}
	}
	return 0, false
}

// InterceptPacket inspects a raw IP packet from Wintun. If it belongs to the native
// OS TCP NAT path (outbound IPv4 TCP or reverse packet from the native listener), it
// rewrites the 4-tuple + checksums, injects it back into Wintun, and returns true.
func (r *systemTCPRedirector) InterceptPacket(pkt []byte) bool {
	if r.closed.Load() || len(pkt) < 40 {
		return false
	}
	if pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return false
	}
	totLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totLen < ihl+20 || totLen > len(pkt) {
		return false
	}
	pkt = pkt[:totLen]
	// Skip fragmented packets.
	if binary.BigEndian.Uint16(pkt[6:8])&0x3FFF != 0 {
		return false
	}
	// Only TCP (protocol 6).
	if pkt[9] != 6 {
		return false
	}

	var srcIP, dstIP [4]byte
	copy(srcIP[:], pkt[12:16])
	copy(dstIP[:], pkt[16:20])
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	tcpFlags := pkt[ihl+13]
	isFINorRST := (tcpFlags & 0x05) != 0

	// Case A: Reverse packet sent by our native OS listener (tunIP:listenPort -> peerIP:natPort)
	if srcIP == r.tunIP && srcPort == r.listenPort && dstIP == r.peerIP {
		r.mu.Lock()
		ent := r.byNatPort[dstPort]
		var origSrcPort uint16
		var origDstIP [4]byte
		var origDstPort uint16
		if ent != nil {
			origSrcPort = ent.key.origSrcPort
			origDstIP = ent.key.origDstIP
			origDstPort = ent.key.origDstPort
			ent.lastSeen = time.Now()
			if isFINorRST {
				ent.closing = true
			}
		}
		r.mu.Unlock()
		if ent == nil {
			return true
		}

		copy(pkt[12:16], origDstIP[:])
		copy(pkt[16:20], r.tunIP[:])
		binary.BigEndian.PutUint16(pkt[ihl:ihl+2], origDstPort)
		binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], origSrcPort)
		recomputeIPv4TCPChecksums(pkt, ihl)
		if r.bridge != nil {
			r.bridge.packetsOut.Add(1)
		}
		r.writer.WritePacket(pkt, 4)
		return true
	}

	// Case B: Outbound packet from Windows app (tunIP:origSrcPort -> origDstIP:origDstPort)
	if srcIP == r.tunIP {
		// Let gVisor handle DNS (port 53 / 198.18.0.1) and local TUN/NAT addresses.
		if dstPort == 53 || dstIP == defaultTunDNSv4 || dstIP == r.tunIP || dstIP == r.peerIP {
			return false
		}
		if dstIP[0] >= 224 || dstIP[3] == 255 {
			return false
		}
		isSYN := (tcpFlags & 0x02) != 0
		k := natKey{
			origSrcPort: srcPort,
			origDstIP:   dstIP,
			origDstPort: dstPort,
		}
		r.mu.Lock()
		natPort, ok := r.lookupOrAllocLocked(k, isSYN)
		if ok && isFINorRST {
			if ent := r.byNatPort[natPort]; ent != nil {
				ent.closing = true
			}
		}
		r.mu.Unlock()
		if !ok {
			// Orphan non-SYN packet without active NAT entry; drop cleanly or let gVisor RST.
			return false
		}

		copy(pkt[12:16], r.peerIP[:])
		copy(pkt[16:20], r.tunIP[:])
		binary.BigEndian.PutUint16(pkt[ihl:ihl+2], natPort)
		binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], r.listenPort)
		recomputeIPv4TCPChecksums(pkt, ihl)
		if r.bridge != nil {
			r.bridge.packetsOut.Add(1)
		}
		r.writer.WritePacket(pkt, 4)
		return true
	}

	return false
}

// recomputeIPv4TCPChecksums recalculates the IPv4 header checksum and TCP checksum
// in-place for a raw IPv4/TCP packet with header length ihl.
func recomputeIPv4TCPChecksums(pkt []byte, ihl int) {
	// IPv4 header checksum (bytes 10..11)
	pkt[10], pkt[11] = 0, 0
	var ipSum uint32
	for i := 0; i < ihl; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for (ipSum >> 16) != 0 {
		ipSum = (ipSum & 0xFFFF) + (ipSum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(ipSum))

	// TCP checksum (bytes ihl+16 .. ihl+17) over IPv4 pseudo-header + TCP segment.
	pkt[ihl+16], pkt[ihl+17] = 0, 0
	tcpLen := len(pkt) - ihl
	var tcpSum uint32
	// Pseudo-header: srcIP(4) + dstIP(4) + zero(1) + proto(1=6) + tcpLen(2)
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[12:14]))
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[14:16]))
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[16:18]))
	tcpSum += uint32(binary.BigEndian.Uint16(pkt[18:20]))
	tcpSum += 6
	tcpSum += uint32(tcpLen)

	for i := ihl; i+1 < len(pkt); i += 2 {
		tcpSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	if tcpLen%2 == 1 {
		tcpSum += uint32(pkt[len(pkt)-1]) << 8
	}
	for (tcpSum >> 16) != 0 {
		tcpSum = (tcpSum & 0xFFFF) + (tcpSum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], ^uint16(tcpSum))
}
