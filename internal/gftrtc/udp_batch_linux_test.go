//go:build linux

package gftrtc

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestEncodeAndParseUDPSegmentAndGROCmsg(t *testing.T) {
	// Verify UDP_SEGMENT cmsg encoding round-trips through unix.ParseOneSocketControlMessage.
	buf := make([]byte, unix.CmsgSpace(2))
	encodeUDPSegmentCmsg(buf, 1360)
	hdr, data, _, err := unix.ParseOneSocketControlMessage(buf)
	if err != nil {
		t.Fatalf("ParseOneSocketControlMessage failed: %v", err)
	}
	if hdr.Level != unix.SOL_UDP || hdr.Type != unix.UDP_SEGMENT {
		t.Fatalf("unexpected cmsg header: level=%d type=%d", hdr.Level, hdr.Type)
	}
	if got := binary.NativeEndian.Uint16(data[:2]); got != 1360 {
		t.Fatalf("expected segment size 1360, got %d", got)
	}

	// Verify parseUDPGROSegmentSize extracts SOL_UDP / UDP_GRO uint16 cleanly.
	groBuf := make([]byte, unix.CmsgSpace(2))
	gh := (*unix.Cmsghdr)(unsafe.Pointer(&groBuf[0]))
	gh.Level = unix.SOL_UDP
	gh.Type = unix.UDP_GRO
	gh.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(groBuf[unix.CmsgLen(0):unix.CmsgLen(0)+2], 1280)
	if got := parseUDPGROSegmentSize(groBuf); got != 1280 {
		t.Fatalf("expected GRO size 1280, got %d", got)
	}
}
