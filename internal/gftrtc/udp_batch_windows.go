//go:build windows

package gftrtc

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	udpBatchMaxPkts        = 8
	udpGSOMinPayload       = 1000
	udpUROBufSize          = 65536
	udpUROMaxCoalescedSize = 65535

	// Winsock IPPROTO_UDP socket options and control message types (ws2ipdef.h).
	udpSendMsgSizeOpt      = 2 // UDP_SEND_MSG_SIZE (DWORD)
	udpRecvMaxCoalescedOpt = 3 // UDP_RECV_MAX_COALESCED_SIZE (DWORD)
	udpCoalescedInfoCmsg   = 3 // UDP_COALESCED_INFO (DWORD)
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

// wsaCmsghdr matches Windows WSACMSGHDR (16 bytes on amd64, 12 bytes on 386).
type wsaCmsghdr struct {
	Len   uintptr
	Level int32
	Type  int32
}

func wsaCmsgAlign(n uintptr) uintptr {
	a := unsafe.Sizeof(uintptr(0))
	return (n + a - 1) &^ (a - 1)
}

func wsaCmsgHdrLen() uintptr {
	return wsaCmsgAlign(unsafe.Sizeof(wsaCmsghdr{}))
}

func wsaCmsgLen(dataLen uintptr) uintptr {
	return wsaCmsgHdrLen() + dataLen
}

func wsaCmsgSpace(dataLen uintptr) uintptr {
	return wsaCmsgHdrLen() + wsaCmsgAlign(dataLen)
}

func encodeWSACmsgUDPSendMsgSize(buf []byte, segSize uint32) {
	hdrLen := wsaCmsgHdrLen()
	space := wsaCmsgSpace(4)
	if uintptr(len(buf)) < space {
		return
	}
	clear(buf[:space])
	hdr := (*wsaCmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = wsaCmsgLen(4)
	hdr.Level = windows.IPPROTO_UDP
	hdr.Type = udpSendMsgSizeOpt
	binary.LittleEndian.PutUint32(buf[hdrLen:hdrLen+4], segSize)
}

func parseUDPUROSegmentSize(oob []byte) int {
	hdrLen := wsaCmsgHdrLen()
	off := uintptr(0)
	total := uintptr(len(oob))
	for off+hdrLen <= total {
		hdr := (*wsaCmsghdr)(unsafe.Pointer(&oob[off]))
		if hdr.Len < hdrLen || off+hdr.Len > total {
			return 0
		}
		dataOff := off + hdrLen
		dataEnd := off + hdr.Len
		if hdr.Level == windows.IPPROTO_UDP && hdr.Type == udpCoalescedInfoCmsg && dataEnd-dataOff >= 4 {
			return int(binary.LittleEndian.Uint32(oob[dataOff : dataOff+4]))
		}
		step := wsaCmsgAlign(hdr.Len)
		if step == 0 || off+step <= off {
			return 0
		}
		off += step
	}
	return 0
}

func udpAddrToAddrPortNormalized(ua *net.UDPAddr) netip.AddrPort {
	ap := ua.AddrPort()
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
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

func isUSORefusedErr(err error) bool {
	return errors.Is(err, windows.WSAEINVAL) ||
		errors.Is(err, windows.WSAENOPROTOOPT) ||
		errors.Is(err, windows.WSAEOPNOTSUPP) ||
		errors.Is(err, windows.WSAEMSGSIZE) ||
		errors.Is(err, windows.WSAEACCES) ||
		errors.Is(err, windows.WSAEFAULT) ||
		errors.Is(err, windows.ERROR_NOT_SUPPORTED)
}

// udpBatchWriter accelerates Windows UDP egress via Winsock USO (UDP_SEND_MSG_SIZE).
// Only homogeneous full-size data packets opt into USO (final segment may be shorter);
// repairs, control frames, and short packets travel as individual datagrams.
type udpBatchWriter struct {
	usoBuf [udpBatchMaxPkts * pktBufCap]byte
	oob    [64]byte
	noUSO  bool
}

func (w *udpBatchWriter) writeBatch(pc net.PacketConn, raddr net.Addr, items []txBatchItem) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	uc, ok := pc.(*net.UDPConn)
	ua, addrOK := raddr.(*net.UDPAddr)
	if !ok || !addrOK || uc == nil || ua == nil {
		return writeBatchFallback(pc, raddr, items)
	}
	ap := udpAddrToAddrPortNormalized(ua)
	if len(items) == 1 {
		if _, err := uc.WriteToUDPAddrPort(items[0].buf[:items[0].n], ap); err != nil {
			return 0, err
		}
		return 1, nil
	}

	cmsgSpace := wsaCmsgSpace(4)
	sent := 0
	for i := 0; i < len(items); {
		segLen := items[i].n
		if !w.noUSO && items[i].allowGSO && segLen >= udpGSOMinPayload {
			j := i + 1
			for j < len(items) && j-i < udpBatchMaxPkts && items[j].allowGSO {
				n := items[j].n
				if n == segLen {
					j++
					continue
				}
				// Winsock UDP_SEND_MSG_SIZE allows only the final segment to be shorter than segLen.
				if n > 0 && n < segLen {
					j++
				}
				break
			}
			count := j - i
			if count >= 2 {
				off := 0
				for k := i; k < j; k++ {
					copy(w.usoBuf[off:], items[k].buf[:items[k].n])
					off += items[k].n
				}
				encodeWSACmsgUDPSendMsgSize(w.oob[:cmsgSpace], uint32(segLen))
				if _, _, err := uc.WriteMsgUDPAddrPort(w.usoBuf[:off], w.oob[:cmsgSpace], ap); err == nil {
					sent += count
					i = j
					continue
				} else if isUSORefusedErr(err) {
					w.noUSO = true
					for k := i; k < j; k++ {
						if _, werr := uc.WriteToUDPAddrPort(items[k].buf[:items[k].n], ap); werr != nil {
							return sent, werr
						}
						sent++
					}
					i = j
					continue
				} else {
					return sent, err
				}
			}
		}

		if _, err := uc.WriteToUDPAddrPort(items[i].buf[:items[i].n], ap); err != nil {
			return sent, err
		}
		sent++
		i++
	}
	return sent, nil
}

func writeBatchFallback(pc net.PacketConn, raddr net.Addr, items []txBatchItem) (int, error) {
	for i := range items {
		if _, err := pc.WriteTo(items[i].buf[:items[i].n], raddr); err != nil {
			return i, err
		}
	}
	return len(items), nil
}

// ---- Windows Receive Acceleration (UDP_RECV_MAX_COALESCED_SIZE -> ReadFrom) ----

type udpPacketReader interface {
	readPacket(dst []byte) (int, net.Addr, error)
}

type plainPacketReader struct {
	pc net.PacketConn
}

func (r *plainPacketReader) readPacket(dst []byte) (int, net.Addr, error) {
	return r.pc.ReadFrom(dst)
}

type uroPacketReader struct {
	uc      *net.UDPConn
	buf     []byte
	oob     [64]byte
	rem     []byte
	segSize int
	addr    *net.UDPAddr
}

func (r *uroPacketReader) readPacket(dst []byte) (int, net.Addr, error) {
	for len(r.rem) == 0 {
		n, oobn, _, ap, err := r.uc.ReadMsgUDPAddrPort(r.buf, r.oob[:])
		if err != nil {
			return 0, nil, err
		}
		if n <= 0 {
			continue
		}
		r.rem = r.buf[:n]
		r.segSize = parseUDPUROSegmentSize(r.oob[:oobn])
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

func newUDPPacketReader(pc net.PacketConn) udpPacketReader {
	uc, ok := pc.(*net.UDPConn)
	if !ok || uc == nil {
		return &plainPacketReader{pc: pc}
	}
	if tryEnableUDPURO(uc) {
		return &uroPacketReader{
			uc:  uc,
			buf: make([]byte, udpUROBufSize),
		}
	}
	return &plainPacketReader{pc: pc}
}

func tryEnableUDPURO(uc *net.UDPConn) bool {
	rc, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, udpRecvMaxCoalescedOpt, udpUROMaxCoalescedSize)
	}); err != nil || sockErr != nil {
		return false
	}
	return true
}
