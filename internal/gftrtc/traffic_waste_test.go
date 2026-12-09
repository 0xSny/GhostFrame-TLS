package gftrtc

import (
	"testing"
	"time"
)

func TestIsInteractiveUDPTarget(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8:53":           false,
		"[2001:4860::8888]:53": false,
		"pool.ntp.org:123":     false,
		"142.250.1.1:443":      false,
		"1.1.1.1:853":          false,
		"224.0.0.251:5353":     false,
		"example.com:80":       false,
		"203.0.113.9:27015":    true, // game server
		"[2001:db8::1]:3478":   true, // STUN/TURN voice
		"no-port":              true,
		"203.0.113.9:":         true,
	}
	for target, want := range cases {
		if got := isInteractiveUDPTarget(target); got != want {
			t.Errorf("isInteractiveUDPTarget(%q) = %v, want %v", target, got, want)
		}
	}
}

func TestNoteUDPActivityOnlyMarksInteractive(t *testing.T) {
	s := &RTCSession{}
	now := time.Now()
	s.noteUDPActivity("8.8.8.8:53", now)
	if s.LastUDPTime().IsZero() {
		t.Fatal("DNS datagram must still update LastUDPTime")
	}
	if s.interactiveUDPActive(now) {
		t.Fatal("DNS datagram must not mark the session interactive")
	}
	s.noteUDPActivity("203.0.113.9:27015", now)
	if !s.interactiveUDPActive(now) {
		t.Fatal("game datagram must mark the session interactive")
	}
	if s.interactiveUDPActive(now.Add(6 * time.Second)) {
		t.Fatal("interactive flag must expire after 5s")
	}
}

func TestFECFlushPolicySkipsSinglePacketParity(t *testing.T) {
	enc := NewFECEncoder()
	start := time.Now()
	var dst [FECHeaderLen + fecSlotDataCap]byte
	// 10% loss enables FEC on bulk traffic; one source packet lands in the group.
	src, pre, post := enc.WrapPlaintextAdaptive(dst[:], []byte("hello-bulk"), 0.10, false, start)
	if pre != nil || post != nil || len(src) == 0 {
		t.Fatalf("unexpected parity on first packet (pre=%v post=%v)", pre != nil, post != nil)
	}
	gid := enc.groupID

	if _, ok := enc.FlushIfDueWithPolicy(start.Add(time.Millisecond), fecFlushDelay, 2); ok {
		t.Fatal("flush before delay must not fire")
	}
	if p, ok := enc.FlushIfDueWithPolicy(start.Add(20*time.Millisecond), fecFlushDelay, 2); ok || p != nil {
		t.Fatal("single-packet group must close without parity when minGroup=2")
	}
	if enc.count != 0 || enc.groupID == gid {
		t.Fatalf("dropped group must reset state and advance group ID (count=%d gid=%d->%d)", enc.count, gid, enc.groupID)
	}

	// Interactive policy (minGroup=1) still protects a lone packet.
	_, _, _ = enc.WrapPlaintextAdaptive(dst[:], []byte("hello-game"), 0.10, true, start)
	if p, ok := enc.FlushIfDueWithPolicy(start.Add(20*time.Millisecond), fecGameFlushDelay, 1); !ok || p == nil {
		t.Fatal("interactive single-packet group must still emit parity")
	}

	// Two packets in a group still get parity under the bulk policy.
	_, _, _ = enc.WrapPlaintextAdaptive(dst[:], []byte("a"), 0.10, false, start)
	_, _, _ = enc.WrapPlaintextAdaptive(dst[:], []byte("b"), 0.10, false, start)
	if p, ok := enc.FlushIfDueWithPolicy(start.Add(20*time.Millisecond), fecFlushDelay, 2); !ok || p == nil {
		t.Fatal("two-packet group must emit parity under bulk policy")
	}
}

func TestFECDecoderUnaffectedByMissingParity(t *testing.T) {
	enc := NewFECEncoder()
	dec := NewFECDecoder()
	now := time.Now()
	var dst [FECHeaderLen + fecSlotDataCap]byte
	src, _, _ := enc.WrapPlaintextAdaptive(dst[:], []byte("lonely"), 0.10, false, now)
	_, _ = enc.FlushIfDueWithPolicy(now.Add(20*time.Millisecond), fecFlushDelay, 2)

	gid := uint32(src[0])<<24 | uint32(src[1])<<16 | uint32(src[2])<<8 | uint32(src[3])
	if _, ok := dec.Process(gid, src[4], src[5], src[FECHeaderLen:]); ok {
		t.Fatal("decoder must not invent a recovery without parity")
	}

	// The next group (new ID) still recovers a single loss normally.
	a, _, _ := enc.WrapPlaintextAdaptive(dst[:], []byte("first"), 0.10, false, now)
	aCopy := append([]byte(nil), a...)
	_, _, _ = enc.WrapPlaintextAdaptive(dst[:], []byte("second"), 0.10, false, now)
	parity, ok := enc.FlushIfDueWithPolicy(now.Add(20*time.Millisecond), fecFlushDelay, 2)
	if !ok {
		t.Fatal("expected parity for two-packet group")
	}
	gid2 := uint32(aCopy[0])<<24 | uint32(aCopy[1])<<16 | uint32(aCopy[2])<<8 | uint32(aCopy[3])
	if gid2 == gid {
		t.Fatal("dropped group ID must not be reused")
	}
	if _, ok := dec.Process(gid2, aCopy[4], aCopy[5], aCopy[FECHeaderLen:]); ok {
		t.Fatal("no recovery expected yet")
	}
	rec, ok := dec.Process(gid2, parity[4], parity[5], parity[FECHeaderLen:])
	if !ok || string(rec) != "second" {
		t.Fatalf("expected recovery of %q, got %q ok=%v", "second", rec, ok)
	}
}
