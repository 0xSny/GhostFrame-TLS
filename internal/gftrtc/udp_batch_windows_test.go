//go:build windows

package gftrtc

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestEncodeAndParseWindowsUSOUROCmsg(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if got := unsafe.Sizeof(wsaCmsghdr{}); got != 16 {
			t.Fatalf("expected WSACMSGHDR size 16 on amd64, got %d", got)
		}
		if got := wsaCmsgLen(4); got != 20 {
			t.Fatalf("expected wsaCmsgLen(4)==20 on amd64, got %d", got)
		}
		if got := wsaCmsgSpace(4); got != 24 {
			t.Fatalf("expected wsaCmsgSpace(4)==24 on amd64, got %d", got)
		}
	}

	buf := make([]byte, wsaCmsgSpace(4))
	encodeWSACmsgUDPSendMsgSize(buf, 1360)
	hdr := (*wsaCmsghdr)(unsafe.Pointer(&buf[0]))
	if hdr.Level != windows.IPPROTO_UDP || hdr.Type != udpSendMsgSizeOpt || hdr.Len != wsaCmsgLen(4) {
		t.Fatalf("unexpected USO cmsg hdr: %+v", *hdr)
	}
	hdrLen := wsaCmsgHdrLen()
	if got := binary.LittleEndian.Uint32(buf[hdrLen : hdrLen+4]); got != 1360 {
		t.Fatalf("expected USO segSize 1360, got %d", got)
	}

	uroBuf := make([]byte, wsaCmsgSpace(4))
	uh := (*wsaCmsghdr)(unsafe.Pointer(&uroBuf[0]))
	uh.Level = windows.IPPROTO_UDP
	uh.Type = udpCoalescedInfoCmsg
	uh.Len = wsaCmsgLen(4)
	binary.LittleEndian.PutUint32(uroBuf[hdrLen:hdrLen+4], 1200)
	if got := parseUDPUROSegmentSize(uroBuf); got != 1200 {
		t.Fatalf("expected URO segSize 1200, got %d", got)
	}
	// Truncated / malformed OOB must return 0 safely without panicking or looping.
	if got := parseUDPUROSegmentSize([]byte{1, 2, 3}); got != 0 {
		t.Fatalf("expected 0 for short oob, got %d", got)
	}
}

func TestWindowsUSOUROLoopbackBatch(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP rx: %v", err)
	}
	defer rx.Close()

	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP tx: %v", err)
	}
	defer tx.Close()

	uroEnabled := tryEnableUDPURO(rx)
	t.Logf("Windows URO enabled on loopback UDP socket: %v", uroEnabled)
	reader := newUDPPacketReader(rx)
	var writer udpBatchWriter

	sizes := []int{1200, 1200, 1200, 480}
	items := make([]txBatchItem, len(sizes))
	for i, sz := range sizes {
		items[i].n = sz
		items[i].allowGSO = true
		for j := 0; j < sz; j++ {
			items[i].buf[j] = byte((i+1)*31 + j)
		}
	}

	sent, err := writer.writeBatch(tx, rx.LocalAddr(), items)
	if err != nil {
		t.Fatalf("writeBatch failed: %v", err)
	}
	if sent != len(items) {
		t.Fatalf("expected sent=%d, got %d", len(items), sent)
	}
	t.Logf("Windows USO active on loopback batch: %v", !writer.noUSO)

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	var dst [pktBufCap]byte
	for i, sz := range sizes {
		n, addr, rerr := reader.readPacket(dst[:])
		if rerr != nil {
			t.Fatalf("readPacket[%d] failed: %v", i, rerr)
		}
		if addr == nil {
			t.Fatalf("readPacket[%d] returned nil addr", i)
		}
		if n != sz {
			t.Fatalf("readPacket[%d] size=%d want %d", i, n, sz)
		}
		if !bytes.Equal(dst[:n], items[i].buf[:sz]) {
			t.Fatalf("readPacket[%d] payload mismatch", i)
		}
	}
}
