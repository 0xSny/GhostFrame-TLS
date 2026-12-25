//go:build !linux && !windows

package gftrtc

import (
	"net"
	"time"
)

const udpBatchMaxPkts = 8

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

type udpBatchWriter struct{}

func (w *udpBatchWriter) writeBatch(pc net.PacketConn, raddr net.Addr, items []txBatchItem) (int, error) {
	for i := range items {
		if _, err := pc.WriteTo(items[i].buf[:items[i].n], raddr); err != nil {
			return i, err
		}
	}
	return len(items), nil
}

type udpPacketReader interface {
	readPacket(dst []byte) (int, net.Addr, error)
}

type plainPacketReader struct {
	pc net.PacketConn
}

func (r *plainPacketReader) readPacket(dst []byte) (int, net.Addr, error) {
	return r.pc.ReadFrom(dst)
}

func newUDPPacketReader(pc net.PacketConn) udpPacketReader {
	return &plainPacketReader{pc: pc}
}
