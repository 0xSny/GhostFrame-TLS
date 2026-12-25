package gftrtc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

func TestExtendedMTUNegotiationAndQUICSinglePacket(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	var cid [8]byte
	copy(cid[:], "extmtu!!")
	now := time.Now()

	req, cliPriv, txID, err := BuildClientBindingReq(psk, cid, 200, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed, ok := ParseClientBindingReq(req, psk, NewReplayGuard(), now)
	if !ok {
		t.Fatal("ParseClientBindingReq failed")
	}
	if parsed.ClientFlags&FlagExtendedMTU == 0 {
		t.Fatalf("expected FlagExtendedMTU set in client request, got 0x%x", parsed.ClientFlags)
	}

	resp, keys, err := BuildServerBindingResp(psk, parsed, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}, 99, 200, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	sResp, _, ok := ParseServerBindingResp(resp, psk, cliPriv, txID)
	if !ok {
		t.Fatal("ParseServerBindingResp failed")
	}
	if sResp.Flags&FlagExtendedMTU == 0 {
		t.Fatalf("expected server to echo FlagExtendedMTU, got 0x%x", sResp.Flags)
	}

	// Legacy peer without FlagExtendedMTU must NOT receive FlagExtendedMTU.
	legReq := *parsed
	legReq.ClientFlags &^= FlagExtendedMTU
	legResp, _, err := BuildServerBindingResp(psk, &legReq, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}, 100, 200, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsedLeg, _, ok := ParseServerBindingResp(legResp, psk, cliPriv, txID)
	if !ok {
		t.Fatal("ParseServerBindingResp failed for legacy req")
	}
	if parsedLeg.Flags&FlagExtendedMTU != 0 {
		t.Fatalf("legacy peer must not receive FlagExtendedMTU, got 0x%x", parsedLeg.Flags)
	}

	// New<->New session uses 1424B outer ceiling (1371B UDP frag body cap) -> 1350B QUIC IPv4/IPv6 fits in 1 packet.
	extSess := newRTCSession(true, 101, cid, "127.0.0.1", 443, keys, 0, nil, nil)
	defer extSess.Close()
	extSess.applyPeerHandshakeFlags(FlagExtendedMTU)
	if got := extSess.peerMaxWire(); got != MaxUDPPayload {
		t.Fatalf("extended peerMaxWire=%d, want %d", got, MaxUDPPayload)
	}
	if got := extSess.effectiveUDPFragBodyCap(); got != 1371 {
		t.Fatalf("extended effectiveUDPFragBodyCap=%d, want 1371", got)
	}
	for _, target := range []string{"142.250.1.1:443", "[2607:f8b0:4005:805::200e]:443"} {
		for _, sz := range []int{1250, 1350} {
			extSess.qMu.Lock()
			extSess.udpQ = nil
			extSess.qMu.Unlock()
			if err := extSess.sendUDPPacket(1, target, make([]byte, sz)); err != nil {
				t.Fatalf("sendUDPPacket(%s, %d) failed: %v", target, sz, err)
			}
			extSess.qMu.Lock()
			nFrags := len(extSess.udpQ)
			var fragTotal uint8
			if nFrags == 1 {
				fragTotal = extSess.udpQ[0][6]
			}
			extSess.qMu.Unlock()
			if nFrags != 1 || fragTotal != 1 {
				t.Fatalf("expected single UDP packet for %s %dB on extended MTU, got nFrags=%d fragTotal=%d", target, sz, nFrags, fragTotal)
			}
		}
	}

	// Legacy<->New session stays capped at 1360B (1307B UDP frag body cap) -> 1250B IPv4/IPv6 QUIC still fits in 1 packet.
	legSess := newRTCSession(true, 102, cid, "127.0.0.1", 443, keys, 0, nil, nil)
	defer legSess.Close()
	if got := legSess.peerMaxWire(); got != LegacyMaxUDPPayload {
		t.Fatalf("legacy peerMaxWire=%d, want %d", got, LegacyMaxUDPPayload)
	}
	if got := legSess.effectiveUDPFragBodyCap(); got != 1307 {
		t.Fatalf("legacy effectiveUDPFragBodyCap=%d, want 1307", got)
	}
	for _, target := range []string{"142.250.1.1:443", "[2607:f8b0:4005:805::200e]:443"} {
		legSess.qMu.Lock()
		legSess.udpQ = nil
		legSess.qMu.Unlock()
		if err := legSess.sendUDPPacket(1, target, make([]byte, 1250)); err != nil {
			t.Fatalf("legacy sendUDPPacket(%s, 1250) failed: %v", target, err)
		}
		legSess.qMu.Lock()
		nFrags := len(legSess.udpQ)
		var fragTotal uint8
		if nFrags == 1 {
			fragTotal = legSess.udpQ[0][6]
		}
		legSess.qMu.Unlock()
		if nFrags != 1 || fragTotal != 1 {
			t.Fatalf("expected single UDP packet for %s 1250B on legacy MTU, got nFrags=%d fragTotal=%d", target, nFrags, fragTotal)
		}
	}

	// PMTU shrink reduces effectiveUDPFragBodyCap and stale oversized udpQ entries do not stall smaller datagrams.
	extSess.sizeShaper.SetWindow(0, 0, 1200)
	if got := extSess.effectiveUDPFragBodyCap(); got != 1147 {
		t.Fatalf("PMTU=1200 effectiveUDPFragBodyCap=%d, want 1147", got)
	}
	extSess.qMu.Lock()
	extSess.udpQ = [][]byte{
		encodeFrameUDPDatagram(1, 1, 0, 1, make([]byte, 1300)),
		encodeFrameUDPDatagram(1, 2, 0, 1, make([]byte, 100)),
	}
	extSess.qMu.Unlock()
	frames, _, _, _, hasUDP, _ := extSess.popRetransmitOrPending(1100, extSess.effectiveMaxFrameArea(false), extSess.peerMaxWire()-RTPOverhead-FECHeaderLen, false)
	if !hasUDP || len(frames) != 1 || len(frames[0]) != 109 {
		t.Fatalf("expected stale oversized UDP frame skipped and small frame popped, got hasUDP=%v len=%d", hasUDP, len(frames))
	}
}

func TestDynamicStreamChunkBudgetAndFlowControl(t *testing.T) {
	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), []byte("test-psk-0123456789abcdef012345"), [12]byte{4, 5, 6}, false)
	if err != nil {
		t.Fatal(err)
	}
	sess := newRTCSession(true, 0x22223333, [8]byte{}, "127.0.0.1", 443, keys, 0, nil, nil)
	defer sess.Close()
	sess.applyPeerHandshakeFlags(FlagExtendedMTU)

	st := newRTCStream(sess, 1, "dyn.example:443")
	sess.mu.Lock()
	sess.streams[1] = st
	sess.mu.Unlock()

	// Bulk write slices dynamically up to full frame budget (>1100B).
	bulk := bytes.Repeat([]byte{'X'}, 4096)
	if _, err := st.Write(bulk); err != nil {
		t.Fatal(err)
	}
	budget := MaxFECFrameArea
	fr, dlen, needPad, more, ok := st.popSendFrame(budget, true)
	if !ok || !more || !needPad {
		t.Fatalf("expected first dynamic chunk ok/more/needPad, got ok=%v more=%v needPad=%v", ok, more, needPad)
	}
	if dlen <= 1100 || len(fr) > budget {
		t.Fatalf("expected dynamic chunk >1100B and <=%d, got dlen=%d frameLen=%d", budget, dlen, len(fr))
	}

	// Small leftover space below minStreamSplitChunk refuses bulk split; small write fits immediately.
	if _, _, _, more2, ok2 := st.popSendFrame(streamDataHdrLen+minStreamSplitChunk-1, true); ok2 || !more2 {
		t.Fatalf("expected tiny tail budget to defer bulk split, got ok=%v more=%v", ok2, more2)
	}

	// Exhaust peerMaxSeq -> popSendFrame removes stream from sendRR (more=false).
	st.mu.Lock()
	st.peerMaxSeq = st.nextSendSeq
	st.mu.Unlock()
	if _, _, _, more3, ok3 := st.popSendFrame(budget, true); ok3 || more3 {
		t.Fatalf("expected exhausted peerMaxSeq to return ok=false more=false, got ok=%v more=%v", ok3, more3)
	}

	// Window update re-registers stream in sendRR.
	st.updatePeerMaxSeq(st.nextSendSeq + 10)
	sess.qMu.Lock()
	inRR := sess.inSendRR[st.id]
	sess.qMu.Unlock()
	if !inRR {
		t.Fatal("expected updatePeerMaxSeq to re-register stream with pending sendBuf")
	}

	// Close aligns txQueuedBytes with txStreamBytes.
	sess.txStreamBytes.Add(int64(dlen))
	_ = st.Close()
	if sess.txQueuedBytes.Load() != sess.txStreamBytes.Load() {
		t.Fatalf("txQueuedBytes (%d) != txStreamBytes (%d) after Close", sess.txQueuedBytes.Load(), sess.txStreamBytes.Load())
	}

	// Verify small write flushes immediately even inside tiny budget.
	stSmall := newRTCStream(sess, 3, "small.example:443")
	if _, err := stSmall.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	frS, dlenS, _, _, okS := stSmall.popSendFrame(streamDataHdrLen+2, true)
	if !okS || dlenS != 2 || len(frS) != streamDataHdrLen+2 {
		t.Fatalf("expected immediate flush of 2B write, got ok=%v dlen=%d len=%d", okS, dlenS, len(frS))
	}
}

func TestAdaptiveSACKFrequency(t *testing.T) {
	var rw ReplayWindow
	base := time.Now()

	// Warmup (first 32 packets): threshold stays at 2.
	var imm int
	pn := uint64(0)
	for i := 0; i < 32; i++ {
		pn++
		if rw.Commit(pn, true, base.Add(time.Duration(i)*50*time.Microsecond)) {
			imm++
		}
	}
	if rw.ackThresholdLocked() != 2 {
		t.Fatalf("expected threshold=2 during warmup, got %d", rw.ackThresholdLocked())
	}
	if imm == 0 {
		t.Fatal("expected immediate SACK triggers during warmup")
	}

	// High-rate contiguous reception (~20,000 PPS: 1 pkt / 50us) raises threshold to 24.
	cur := base.Add(32 * 50 * time.Microsecond)
	for i := 0; i < 2500; i++ {
		pn++
		cur = cur.Add(50 * time.Microsecond)
		rw.Commit(pn, true, cur)
	}
	if thr := rw.ackThresholdLocked(); thr != 24 {
		t.Fatalf("expected threshold=24 at ~20k PPS contiguous, got %d (estPps=%.0f)", thr, rw.estPps)
	}

	// Gap / out-of-order mid-burst immediately resets threshold to 2 and triggers SACK when unackedCount >= 2.
	pn++
	cur = cur.Add(50 * time.Microsecond)
	rw.Commit(pn, true, cur)
	pn += 2 // skip 1 packet
	cur = cur.Add(50 * time.Microsecond)
	if !rw.Commit(pn, true, cur) {
		t.Fatal("expected immediate SACK on packet gap mid-burst")
	}
	if thr := rw.ackThresholdLocked(); thr != 2 {
		t.Fatalf("expected threshold reset to 2 on gap, got %d", thr)
	}

	// Idle >= 500ms resets estPps to 0.
	pn++
	cur = cur.Add(600 * time.Millisecond)
	rw.Commit(pn, true, cur)
	if rw.estPps != 0 {
		t.Fatalf("expected estPps reset to 0 after idle, got %.1f", rw.estPps)
	}
}

func TestSmartBrutalCCNoFQLockupAndTwoRTTProbe(t *testing.T) {
	now := time.Now()

	// (a) Transient decaying fq loss burst (0.20 -> 0.14 -> 0.12) must NOT activate policerActive.
	ccDec := NewSmartBrutalCCForRole(0, false)
	ts := now
	ccDec.OnFeedbackOWD(250_000, 0.20, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts.Add(100*time.Millisecond))
	ccDec.OnFeedbackOWD(250_000, 0.14, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts.Add(200*time.Millisecond))
	ccDec.OnFeedbackOWD(250_000, 0.12, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts.Add(300*time.Millisecond))
	if ccDec.PolicerActive() {
		t.Fatal("transient decaying fq loss burst must not activate policerActive")
	}

	// (b) 2-RTT ccProbeUp grace: 1st RTT still shows stale cruise goodput, 2nd RTT sees elevated goodput.
	ccProbe := NewSmartBrutalCCForRole(0, false)
	ccProbe.mu.Lock()
	ccProbe.state = ccProbeUp
	ccProbe.policerActive = true
	ccProbe.policerCeilingBps = 2_500_000
	ccProbe.policerBackoffExp = 2
	ccProbe.bEst = 2_500_000
	ccProbe.baseRate = 3_125_000
	ccProbe.probeBaseGoodput = 2_500_000
	ccProbe.probeBaseLoss = 0.01
	ccProbe.probeRounds = 0
	ccProbe.mu.Unlock()

	ts = now
	// Round 1: stale cruise goodput (2.5 MB/s), clean loss -> stays in ccProbeUp!
	ccProbe.OnFeedbackOWD(250_000, 0.01, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts.Add(100*time.Millisecond))
	if ccProbe.state != ccProbeUp {
		t.Fatalf("expected ccProbeUp to hold for 2nd RTT propagation grace, got state=%d", ccProbe.state)
	}
	// Round 2: elevated probed goodput (3.0 MB/s) -> promotes and clears policerActive!
	ccProbe.OnFeedbackOWD(300_000, 0.01, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts.Add(200*time.Millisecond))
	if ccProbe.PolicerActive() || ccProbe.state != ccCruise {
		t.Fatalf("expected 2nd RTT elevated goodput to clear policer and return to Cruise, active=%v state=%d", ccProbe.PolicerActive(), ccProbe.state)
	}

	// (c) 2 consecutive clean probes clear policerActive even when app-limited.
	ccApp := NewSmartBrutalCCForRole(0, false)
	ccApp.mu.Lock()
	ccApp.policerActive = true
	ccApp.policerCeilingBps = 2_500_000
	ccApp.policerBackoffExp = 2
	ccApp.bEst = 2_500_000
	ccApp.baseRate = 3_125_000
	ccApp.probeBaseGoodput = 2_500_000
	ccApp.probeBaseLoss = 0.01
	ccApp.mu.Unlock()
	for i := 0; i < 2; i++ {
		ccApp.mu.Lock()
		ccApp.state = ccProbeUp
		ccApp.probeRounds = 1
		ccApp.mu.Unlock()
		ts = ts.Add(100 * time.Millisecond)
		ccApp.OnFeedbackOWD(100_000, 0.01, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts)
	}
	if ccApp.PolicerActive() {
		t.Fatal("expected 2 consecutive clean probes to clear policerActive")
	}

	// (d) Partial writeBatch with ENOBUFS re-enqueues unsent reliable frames without slashing baseRate.
	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), []byte("test-psk-0123456789abcdef012345"), [12]byte{8, 9, 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	sess := newRTCSession(false, 0x44445555, [8]byte{}, "127.0.0.1", 443, keys, 50, nil, nil)
	defer sess.Close()
	baseBefore := sess.cc.PacingMbps()

	pc := &partialFailPacketConn{failAt: 2, err: errors.New("enobufs")}
	var bw udpBatchWriter
	items := make([]txBatchItem, 3)
	for i := range items {
		items[i].n = 64
		items[i].pktNum = uint64(i + 1)
		items[i].reliable = []ReliableFrame{{Bytes: encodeFramePingPong(FramePing, int64(i+1))}}
		items[i].pt = PTVideoData
		items[i].at = time.Now()
	}
	sess.flushTxBatch(&bw, pc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}, items)

	sess.qMu.Lock()
	requeued := len(sess.retransmitQ)
	sess.qMu.Unlock()
	if requeued != 2 {
		t.Fatalf("expected 2 unsent reliable frames re-enqueued after partial writeBatch, got %d", requeued)
	}
	if after := sess.cc.PacingMbps(); after < baseBefore*0.99 {
		t.Fatalf("expected local write backpressure not to slash baseRate: before=%.2f after=%.2f", baseBefore, after)
	}
	sess.cc.mu.Lock()
	tb := sess.cc.tokenBudget
	sess.cc.mu.Unlock()
	if tb != 0 {
		t.Fatalf("expected tokenBudget zeroed on local write backpressure, got %.0f", tb)
	}
}

type partialFailPacketConn struct {
	net.PacketConn
	calls  int
	failAt int
	err    error
}

func (p *partialFailPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.calls++
	if p.calls >= p.failAt {
		return 0, p.err
	}
	return len(b), nil
}

// Keep binary imported if needed in future assertions.
var _ = binary.BigEndian.Uint16
