//go:build linux

package gftrtc

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	udpBatchMaxPkts  = 8
	udpGSOMinPayload = 1000
	udpMmsgBatchSize = 32
	udpGROBufSize    = 65536
)

type txBatchItem struct {
	buf      [pktBufCap]byte
	n        int
	pktNum   uint64
	reliable []ReliableFrame
	hasUDP   bool
	allowGSO bool
	pt       uint8
	at       time.Time
}

// udpBatchWriter accelerates Linux UDP egress via sendmmsg and bounded UDP_GSO (<=8 segments).
// Only homogeneous full-size data packets opt into GSO; repairs, control frames, and short or
// length-jittered packets travel as individual datagrams in the same sendmmsg batch.
type udpBatchWriter struct {
	lastConn *net.UDPConn
	v4       *ipv4.PacketConn
	v6       *ipv6.PacketConn
	msgs     []ipv4.Message
	oob      []byte
	gsoBuf   [udpBatchMaxPkts * pktBufCap]byte
	noGSO    bool
}

func (w *udpBatchWriter) writeBatch(pc net.PacketConn, raddr net.Addr, items []txBatchItem) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	if len(items) == 1 {
		if _, err := pc.WriteTo(items[0].buf[:items[0].n], raddr); err != nil {
			return 0, err
		}
		return 1, nil
	}

	uc, ok := pc.(*net.UDPConn)
	ua, addrOK := raddr.(*net.UDPAddr)
	if !ok || !addrOK || uc == nil || ua == nil {
		return writeBatchFallback(pc, raddr, items)
	}

	if w.lastConn != uc {
		w.lastConn = uc
		w.v4 = nil
		w.v6 = nil
		la, _ := uc.LocalAddr().(*net.UDPAddr)
		if la != nil && la.IP != nil && la.IP.To4() != nil {
			w.v4 = ipv4.NewPacketConn(uc)
		} else {
			w.v6 = ipv6.NewPacketConn(uc)
		}
	}

	useGSO := !w.noGSO
	sent, usedGSO, err := w.sendOnce(ua, items, useGSO)
	if err != nil && usedGSO && isGSORefusedErr(err) {
		w.noGSO = true
		// Retry entire batch cleanly over plain sendmmsg without UDP_SEGMENT.
		sent, _, err = w.sendOnce(ua, items, false)
	}
	return sent, err
}

func (w *udpBatchWriter) sendOnce(ua *net.UDPAddr, items []txBatchItem, allowGSO bool) (sentPkts int, usedGSO bool, err error) {
	w.msgs = w.msgs[:0]
	w.oob = w.oob[:0]
	gsoOff := 0
	cmsgSpace := unix.CmsgSpace(2)
	// Map each message index back to the number of original packets it represents.
	var msgPktCounts [udpBatchMaxPkts]int
	msgIdx := 0

	for i := 0; i < len(items); {
		segLen := items[i].n
		if allowGSO && items[i].allowGSO && segLen >= udpGSOMinPayload {
			j := i + 1
			for j < len(items) && j-i < udpBatchMaxPkts && items[j].allowGSO {
				n := items[j].n
				if n == segLen {
					j++
					continue
				}
				// Linux UDP_SEGMENT allows only the final segment to be shorter than segLen.
				if n > 0 && n < segLen {
					j++
				}
				break
			}
			count := j - i
			if count >= 2 {
				start := gsoOff
				for k := i; k < j; k++ {
					copy(w.gsoBuf[gsoOff:], items[k].buf[:items[k].n])
					gsoOff += items[k].n
				}
				oobStart := len(w.oob)
				w.oob = append(w.oob, make([]byte, cmsgSpace)...)
				encodeUDPSegmentCmsg(w.oob[oobStart:oobStart+cmsgSpace], uint16(segLen))
				w.msgs = append(w.msgs, ipv4.Message{
					Buffers: [][]byte{w.gsoBuf[start:gsoOff]},
					OOB:     w.oob[oobStart : oobStart+cmsgSpace],
					Addr:    ua,
				})
				msgPktCounts[msgIdx] = count
				msgIdx++
				usedGSO = true
				i = j
				continue
			}
		}

		w.msgs = append(w.msgs, ipv4.Message{
			Buffers: [][]byte{items[i].buf[:items[i].n]},
			Addr:    ua,
		})
		msgPktCounts[msgIdx] = 1
		msgIdx++
		i++
	}

	var nMsgs int
	if w.v4 != nil {
		nMsgs, err = w.v4.WriteBatch(w.msgs, 0)
	} else {
		nMsgs, err = w.v6.WriteBatch(w.msgs, 0)
	}
	for k := 0; k < nMsgs && k < msgIdx; k++ {
		sentPkts += msgPktCounts[k]
	}
	return sentPkts, usedGSO, err
}

func encodeUDPSegmentCmsg(buf []byte, segSize uint16) {
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	dataOff := unix.CmsgLen(0)
	binary.NativeEndian.PutUint16(buf[dataOff:dataOff+2], segSize)
}

func isGSORefusedErr(err error) bool {
	return errors.Is(err, syscall.EIO) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOPROTOOPT) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EMSGSIZE)
}

func writeBatchFallback(pc net.PacketConn, raddr net.Addr, items []txBatchItem) (int, error) {
	for i := range items {
		if _, err := pc.WriteTo(items[i].buf[:items[i].n], raddr); err != nil {
			return i, err
		}
	}
	return len(items), nil
}

// ---- Linux Receive Acceleration (UDP_GRO -> recvmmsg -> ReadFrom) ----

type udpPacketReader interface {
	readPacket(dst []byte) (int, net.Addr, error)
}

type plainPacketReader struct {
	pc net.PacketConn
}

func (r *plainPacketReader) readPacket(dst []byte) (int, net.Addr, error) {
	return r.pc.ReadFrom(dst)
}

type groPacketReader struct {
	uc      *net.UDPConn
	buf     []byte
	oob     [64]byte
	rem     []byte
	segSize int
	addr    *net.UDPAddr
}

func (r *groPacketReader) readPacket(dst []byte) (int, net.Addr, error) {
	for len(r.rem) == 0 {
		n, oobn, _, ap, err := r.uc.ReadMsgUDPAddrPort(r.buf, r.oob[:])
		if err != nil {
			return 0, nil, err
		}
		if n <= 0 {
			continue
		}
		r.rem = r.buf[:n]
		r.segSize = parseUDPGROSegmentSize(r.oob[:oobn])
		if r.segSize <= 0 || r.segSize > n {
			r.segSize = n
		}
		r.addr = udpAddrFromAddrPort(ap)
	}
	chunkLen := r.segSize
	if chunkLen > len(r.rem) {
		chunkLen = len(r.rem)
	}
	chunk := r.rem[:chunkLen]
	r.rem = r.rem[chunkLen:]
	copied := copy(dst, chunk)
	return copied, r.addr, nil
}

func parseUDPGROSegmentSize(oob []byte) int {
	for len(oob) >= unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO && len(data) >= 2 {
			return int(binary.NativeEndian.Uint16(data[:2]))
		}
		oob = rest
	}
	return 0
}

func udpAddrFromAddrPort(ap netip.AddrPort) *net.UDPAddr {
	ip := ap.Addr()
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	return &net.UDPAddr{
		IP:   ip.AsSlice(),
		Port: int(ap.Port()),
		Zone: ip.Zone(),
	}
}

type mmsgPacketReader struct {
	uc     *net.UDPConn
	v4     *ipv4.PacketConn
	v6     *ipv6.PacketConn
	msgs   []ipv4.Message
	bufs   [][pktBufCap]byte
	idx    int
	filled int
	plain  bool
}

func newMMSGPacketReader(uc *net.UDPConn) *mmsgPacketReader {
	r := &mmsgPacketReader{
		uc:   uc,
		msgs: make([]ipv4.Message, udpMmsgBatchSize),
		bufs: make([][pktBufCap]byte, udpMmsgBatchSize),
	}
	for i := range r.msgs {
		r.msgs[i].Buffers = [][]byte{r.bufs[i][:]}
	}
	la, _ := uc.LocalAddr().(*net.UDPAddr)
	if la != nil && la.IP != nil && la.IP.To4() != nil {
		r.v4 = ipv4.NewPacketConn(uc)
	} else {
		r.v6 = ipv6.NewPacketConn(uc)
	}
	return r
}

func (r *mmsgPacketReader) readPacket(dst []byte) (int, net.Addr, error) {
	if r.plain {
		return r.uc.ReadFrom(dst)
	}
	for r.idx >= r.filled {
		var (
			n   int
			err error
		)
		if r.v4 != nil {
			n, err = r.v4.ReadBatch(r.msgs, 0)
		} else {
			n, err = r.v6.ReadBatch(r.msgs, 0)
		}
		if err != nil {
			if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) {
				r.plain = true
				return r.uc.ReadFrom(dst)
			}
			return 0, nil, err
		}
		if n <= 0 {
			continue
		}
		r.idx = 0
		r.filled = n
	}
	m := &r.msgs[r.idx]
	r.idx++
	copied := copy(dst, r.bufs[r.idx-1][:m.N])
	return copied, m.Addr, nil
}

func newUDPPacketReader(pc net.PacketConn) udpPacketReader {
	uc, ok := pc.(*net.UDPConn)
	if !ok || uc == nil {
		return &plainPacketReader{pc: pc}
	}
	if tryEnableUDPGRO(uc) {
		return &groPacketReader{
			uc:  uc,
			buf: make([]byte, udpGROBufSize),
		}
	}
	return newMMSGPacketReader(uc)
}

func tryEnableUDPGRO(uc *net.UDPConn) bool {
	rc, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	}); err != nil || sockErr != nil {
		return false
	}
	return true
}
