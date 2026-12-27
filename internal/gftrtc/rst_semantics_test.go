package gftrtc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestStreamRSTPreservesReadyDataAndWindowConservation(t *testing.T) {
	origLowMem := IsLowMemMode()
	SetLowMemMode(true)
	t.Cleanup(func() { SetLowMemMode(origLowMem) })

	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), []byte("test-psk-0123456789abcdef012345"), [12]byte{4, 5, 6}, false)
	if err != nil {
		t.Fatal(err)
	}
	srv := newRTCSession(false, 0x33445566, [8]byte{}, "127.0.0.1", 443, keys, 0, nil, nil)
	defer srv.Close()
	srv.applyPeerHandshakeFlags(FlagFlowAcctV2 | FlagLowMemSession)

	st := newRTCStream(srv, 1, "example.com:443")
	srv.mu.Lock()
	srv.streams[1] = st
	srv.mu.Unlock()
	srv.streamCount.Add(1)

	msg := []byte("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 5\r\n\r\nerror")
	st.deliverChunk(0, msg)

	// Final wire includes msg plus an unreceived chunk (e.g. 200 extra bytes).
	finalWire := uint64(len(msg) + 200)
	srv.dispatchFrames(encodeFrameStreamRSTFinal(1, finalWire), time.Now())

	if got := srv.rxConsumedBytes.Load(); got != int64(finalWire) {
		t.Fatalf("expected rxConsumedBytes=%d immediately after RSTFinal, got %d", finalWire, got)
	}
	if got := srv.rxBufferedBytes.Load(); got != 0 {
		t.Fatalf("expected rxBufferedBytes=0 immediately after RSTFinal, got %d", got)
	}

	// Reader must still receive the preserved contiguous readyBuf before ErrStreamReset.
	buf := make([]byte, 256)
	n, rerr := st.Read(buf)
	if rerr != nil {
		t.Fatalf("expected preserved data with nil error, got n=%d err=%v", n, rerr)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("expected %q, got %q", msg, buf[:n])
	}

	// Subsequent read returns ErrStreamReset.
	_, rerr = st.Read(buf)
	if !errors.Is(rerr, ErrStreamReset) {
		t.Fatalf("expected ErrStreamReset after draining readyBuf, got %v", rerr)
	}

	// Window accounting must not double-count after reading preserved bytes.
	if got := srv.rxConsumedBytes.Load(); got != int64(finalWire) {
		t.Fatalf("expected rxConsumedBytes=%d after draining readyBuf, got %d", finalWire, got)
	}
	if got := srv.rxBufferedBytes.Load(); got != 0 {
		t.Fatalf("expected rxBufferedBytes=0 after draining readyBuf, got %d", got)
	}
}

func TestStreamCutFlushesPendingDataBeforeRST(t *testing.T) {
	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), []byte("test-psk-0123456789abcdef012345"), [12]byte{7, 8, 9}, false)
	if err != nil {
		t.Fatal(err)
	}
	cli := newRTCSession(true, 0x778899aa, [8]byte{}, "127.0.0.1", 443, keys, 0, nil, nil)
	defer cli.Close()
	cli.applyPeerHandshakeFlags(FlagFlowAcctV2)

	st := newRTCStream(cli, 1, "example.com:443")
	cli.mu.Lock()
	cli.streams[1] = st
	cli.mu.Unlock()
	cli.streamCount.Add(1)

	msg := []byte("short-error-body")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	if err := st.Cut(); err != nil {
		t.Fatal(err)
	}
	// Calling Close() right after Cut() (as Relay cleanup does) must NOT erase pending data or rstQueued.
	_ = st.Close()

	fr1, dlen, _, more, ok := st.popSendFrame(MaxFrameArea, true)
	if !ok || dlen != len(msg) || fr1[0] != FrameStreamData || !more {
		t.Fatalf("expected FrameStreamData first with more=true, got ok=%v dlen=%d type=%x more=%v", ok, dlen, fr1[0], more)
	}
	fr2, dlen2, _, more2, ok2 := st.popSendFrame(MaxFrameArea, true)
	if !ok2 || dlen2 != 0 || fr2[0] != FrameStreamRSTFinal || more2 {
		t.Fatalf("expected FrameStreamRSTFinal second with more=false, got ok=%v dlen=%d type=%x more=%v", ok2, dlen2, fr2[0], more2)
	}
	if got := binary.BigEndian.Uint64(fr2[5:13]); got != uint64(len(msg)) {
		t.Fatalf("expected finalWireBytes=%d in RSTFinal, got %d", len(msg), got)
	}
}
