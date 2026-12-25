package gftrtc

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestSizeAnomalyDetectorCleanAndRandomLossNoTrigger(t *testing.T) {
	var d sizeAnomalyDetector
	now := time.Now()
	sizes := []int{160, 280, 400, 520, 680, 920, 1180, 1360}

	// 1. Clean path: 0% loss across 100 rounds.
	for r := 0; r < 100; r++ {
		now = now.Add(20 * time.Millisecond)
		for _, sz := range sizes {
			d.ObserveAck(sz, now)
		}
		if d.CommitRound(now) {
			t.Fatalf("unexpected trigger on clean path at round %d", r)
		}
	}

	// 2. Uniform ~15% random loss across mixed packet sizes (2000 packets).
	rng := uint64(0x9e3779b97f4a7c15)
	nextRand := func() uint64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return rng
	}
	for r := 0; r < 250; r++ {
		now = now.Add(20 * time.Millisecond)
		for _, sz := range sizes {
			if nextRand()%100 < 15 {
				d.ObserveLost(sz)
			} else {
				d.ObserveAck(sz, now)
			}
		}
		if d.CommitRound(now) {
			t.Fatalf("unexpected trigger under uniform 15%% random loss at round %d", r)
		}
	}
}

func TestSizeAnomalyDetectorDropWindowAndPMTUTrigger(t *testing.T) {
	// 1. Interior drop window: 400B packets always dropped while other sizes pass.
	var d sizeAnomalyDetector
	now := time.Now()
	triggered := false
	for r := 0; r < 10 && !triggered; r++ {
		now = now.Add(20 * time.Millisecond)
		d.ObserveAck(160, now)
		d.ObserveAck(240, now)
		d.ObserveAck(800, now)
		d.ObserveAck(1200, now)
		d.ObserveLost(400)
		d.ObserveLost(404)
		triggered = d.CommitRound(now)
	}
	if !triggered {
		t.Fatal("expected interior drop window [400..404B] to trigger size anomaly detection")
	}

	// 2. PMTU ceiling truncation: >1280B always dropped while smaller sizes pass.
	d.Reset()
	triggered = false
	for r := 0; r < 10 && !triggered; r++ {
		now = now.Add(20 * time.Millisecond)
		d.ObserveAck(200, now)
		d.ObserveAck(600, now)
		d.ObserveAck(1200, now)
		d.ObserveLost(1360)
		d.ObserveLost(1400)
		triggered = d.CommitRound(now)
	}
	if !triggered {
		t.Fatal("expected PMTU tail truncation (>=1360B) to trigger size anomaly detection")
	}
}

type countingProbePacketConn struct {
	net.PacketConn
	onRead func(p []byte)
}

func (c *countingProbePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && c.onRead != nil {
		c.onRead(p[:n])
	}
	return n, addr, err
}

func TestSessionNoStartupSizeProbeSweep(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)

	rawSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawSrv.Close()

	ln, err := NewListener(rawSrv, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	var srvSess atomic.Pointer[RTCSession]
	go func() {
		s, aerr := ln.Accept(ctx)
		if aerr != nil {
			return
		}
		srvSess.Store(s)
		s.SetHandlers(func(st *RTCStream, _ string, _ []byte) {
			defer st.Close()
			buf := make([]byte, 1024)
			for {
				n, rerr := st.Read(buf)
				if rerr != nil {
					return
				}
				_, _ = st.Write(buf[:n])
			}
		}, nil, nil)
	}()

	rawCli, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var probeRespCount atomic.Int64
	cliPC := &countingProbePacketConn{
		PacketConn: rawCli,
		onRead: func(p []byte) {
			// FrameSizeProbeResp packets are never sent unless client sent FrameSizeProbeReq.
			if len(p) > 200 && p[1]&0x7f == PTAudioCtrl {
				probeRespCount.Add(1)
			}
		},
	}

	cli, _, err := DialWithPacketConn(ctx, cliPC, true, rawSrv.LocalAddr(), DialOptions{
		Host:    "127.0.0.1",
		Port:    rawSrv.LocalAddr().(*net.UDPAddr).Port,
		PSK:     psk,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialWithPacketConn failed: %v", err)
	}
	defer cli.Close()

	// Wait past the old 3s unconditional startup sweep window.
	time.Sleep(3500 * time.Millisecond)

	if srv := srvSess.Load(); srv != nil && srv.lastSizeProbeRespNs.Load() != 0 {
		t.Fatalf("server received unexpected startup FrameSizeProbeReq on clean link")
	}
	if got := probeRespCount.Load(); got != 0 {
		t.Fatalf("expected 0 probe responses on clean link, got %d", got)
	}
}

func TestDecayedBytesSchedulingPrioritizesShortStream(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	sess := newTestRTCSessionPair(t, psk)
	defer sess.Close()

	bulk := newRTCStream(sess, 1, "bulk.example:443")
	short := newRTCStream(sess, 3, "short.example:443")
	sess.mu.Lock()
	sess.streams[1] = bulk
	sess.streams[3] = short
	sess.streamCount.Store(2)
	sess.mu.Unlock()

	_, _ = bulk.Write(bytes.Repeat([]byte{'B'}, 16*1024))
	_, _ = short.Write(bytes.Repeat([]byte{'S'}, 1024))

	// Pretend bulk has already transmitted 512KB in the current RTT epoch.
	sess.qMu.Lock()
	sess.schedEpoch = 10
	sess.schedDecayAt = time.Now()
	bulk.schedEpoch = 10
	bulk.schedBytes = 512 * 1024
	short.schedEpoch = 10
	short.schedBytes = 0
	sess.qMu.Unlock()

	// Next pulled frame must come from the short stream (id=3).
	frames, _, _, hasStream, _, _ := sess.popRetransmitOrPending(MaxFECFrameArea, MaxFECFrameArea, MaxFECFrameArea, false)
	if !hasStream || len(frames) == 0 {
		t.Fatal("expected stream frame from popRetransmitOrPending")
	}
	if frames[0][0] != FrameStreamData {
		t.Fatalf("expected FrameStreamData, got 0x%02x", frames[0][0])
	}
	gotID := uint32(frames[0][1])<<24 | uint32(frames[0][2])<<16 | uint32(frames[0][3])<<8 | uint32(frames[0][4])
	if gotID != short.id {
		t.Fatalf("expected short stream %d to preempt bulk stream %d, got %d", short.id, bulk.id, gotID)
	}

	// After 64 RTT epochs without traffic, bulk's decayed byte count drops to 0.
	sess.qMu.Lock()
	decayed := bulk.decayedSchedBytesLocked(sess.schedEpoch + 64)
	sess.qMu.Unlock()
	if decayed != 0 {
		t.Fatalf("expected bulk decayed bytes to reach 0 after 64 epochs, got %d", decayed)
	}
}

func TestSessionWindowStarvationGuard(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	sess := newTestRTCSessionPair(t, psk)
	defer sess.Close()

	// Place session into tight-window zone (remaining 4MB <= 16MB) so multi-stream guard activates.
	sess.peerSessMax.Store(DefaultSessionMaxWindow)
	sess.txStreamBytes.Store(DefaultSessionMaxWindow - 4*1024*1024)

	slow := newRTCStream(sess, 1, "slow.example:443")
	fast := newRTCStream(sess, 3, "fast.example:443")
	sess.mu.Lock()
	sess.streams[1] = slow
	sess.streams[3] = fast
	sess.streamCount.Store(2)
	sess.mu.Unlock()

	// Give slow a huge peerMaxSeq, but simulate exhausted multi-stream sessWinLimit watermark.
	slow.mu.Lock()
	slow.peerMaxSeq = 10000
	slow.txWireBytes = 2 * 1024 * 1024
	slow.sessWinLimit = 2 * 1024 * 1024
	slow.sendBuf = append(slow.sendBuf, bytes.Repeat([]byte{'X'}, 2048)...)
	slow.mu.Unlock()
	sess.markStreamSendable(slow)

	_, _, _, more, ok := slow.popSendFrame(MaxFECFrameArea, true)
	if ok || more || !sess.sessStarvePaused.Load() {
		t.Fatalf("expected slow stream with exhausted sessWinLimit to pause in tight multi-stream mode, got ok=%v more=%v paused=%v", ok, more, sess.sessStarvePaused.Load())
	}

	// Healthy fast stream receiving FrameStreamWin advances its sessWinLimit watermark.
	fast.mu.Lock()
	fast.txWireBytes = 2 * 1024 * 1024
	fast.sessWinLimit = 2 * 1024 * 1024
	fast.sendBuf = append(fast.sendBuf, bytes.Repeat([]byte{'F'}, 2048)...)
	fast.mu.Unlock()
	fast.updatePeerMaxSeq(fast.peerMaxSeq + 100)
	if _, dlen, _, _, okF := fast.popSendFrame(MaxFECFrameArea, true); !okF || dlen == 0 {
		t.Fatalf("expected fast stream to resume after FrameStreamWin refresh, got ok=%v dlen=%d", okF, dlen)
	}

	// Closing slow stream reduces active streams to 1 and must lift single-stream starvation guard on fast.
	_ = slow.Close()
	sess.streamCount.Store(1)
	fast.mu.Lock()
	fast.txWireBytes = 4 * 1024 * 1024
	fast.sessWinLimit = 4 * 1024 * 1024
	fast.sendBuf = append(fast.sendBuf, bytes.Repeat([]byte{'Z'}, 1024)...)
	fast.mu.Unlock()
	if _, dlen, _, _, okSolo := fast.popSendFrame(MaxFECFrameArea, true); !okSolo || dlen == 0 {
		t.Fatalf("expected sole remaining stream not to be throttled by multi-stream budget, got ok=%v dlen=%d", okSolo, dlen)
	}
}

func newTestRTCSessionPair(t *testing.T, psk []byte) *RTCSession {
	t.Helper()
	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), psk, [12]byte{7, 8, 9}, false)
	if err != nil {
		t.Fatal(err)
	}
	return newRTCSession(true, 0x33445566, [8]byte{}, "127.0.0.1", 443, keys, 0, nil, nil)
}
