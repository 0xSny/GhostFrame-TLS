//go:build linux

package tproxy

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/unix"
)

func enableUDPPktInfo(uc *net.UDPConn) {
	if uc == nil {
		return
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	})
}

func extractReplyPktInfoOOB(oob []byte) []byte {
	if len(oob) == 0 {
		return nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= 12:
			var dst4 [4]byte
			copy(dst4[:], m.Data[8:12])
			if dst4 == ([4]byte{}) {
				copy(dst4[:], m.Data[4:8])
			}
			if dst4 == ([4]byte{}) {
				continue
			}
			return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: dst4})

		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= 20:
			ip := net.IP(m.Data[:16])
			if ip4 := ip.To4(); ip4 != nil {
				var dst4 [4]byte
				copy(dst4[:], ip4)
				if dst4 == ([4]byte{}) {
					continue
				}
				return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: dst4})
			}
			var info unix.Inet6Pktinfo
			copy(info.Addr[:], m.Data[:16])
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				info.Ifindex = binary.NativeEndian.Uint32(m.Data[16:20])
			}
			return unix.PktInfo6(&info)
		}
	}
	return nil
}
