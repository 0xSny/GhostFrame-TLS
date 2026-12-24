package gft

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ghostframe/internal/gftrtc"
)

func TestComputeLineScoreAndPortTrackerDeadAvoidance(t *testing.T) {
	sClean := ComputeLineScore(30, 30, 0.0)
	sMed := ComputeLineScore(150, 150, 0.0)
	sLossy := ComputeLineScore(150, 150, 0.10)
	sQueued := ComputeLineScore(200, 120, 0.02)

	if sClean <= sMed || sMed <= sLossy || sClean < 95 {
		t.Fatalf("unexpected score ordering: clean=%d med=%d lossy=%d", sClean, sMed, sLossy)
	}
	if sQueued >= ComputeLineScore(120, 120, 0.02) {
		t.Fatalf("queueing inflation must penalize score: queued=%d", sQueued)
	}
	if ComputeLineScore(3000, 100, 0.5) != 0 {
		t.Fatalf("score must clamp at 0")
	}

	tr := newECMPPortTracker()
	now := time.Now()
	l := &Link{Port: 443, HopRange: "20001-20004"}

	// Quarantine 20001 and 20002; exclude active 20003 -> must deterministically pick 20004.
	tr.MarkDead(20001, now)
	tr.MarkDead(20002, now)
	if !tr.IsDead(20001, now) || !tr.IsDead(20002, now) || tr.DeadCount(now) != 2 {
		t.Fatalf("expected 2 dead ports, got %d", tr.DeadCount(now))
	}
	for i := 0; i < 20; i++ {
		got := tr.PickPort(l, map[int]bool{20003: true}, now)
		if got != 20004 {
			t.Fatalf("expected only healthy non-excluded port 20004, got %d", got)
		}
	}

	// Recording good quality on 20001 clears its dead quarantine immediately.
	tr.RecordQuality(20001, 40, 0.0, now)
	if tr.IsDead(20001, now) || tr.DeadCount(now) != 1 {
		t.Fatalf("RecordQuality must clear quarantine; dead=%d", tr.DeadCount(now))
	}

	// Mark all ports dead -> PickPort still returns a valid port (earliest quarantine expiry) instead of stalling.
	// Note: 20002 already had strike #1 (3m from now), so marking it again doubles its cooldown to 6m;
	// 20001 was cleared above so strike #1 gives 3m from now+1s (earliest expiry).
	tr.MarkDead(20001, now.Add(1*time.Second))
	tr.MarkDead(20002, now)
	tr.MarkDead(20003, now.Add(2*time.Second))
	tr.MarkDead(20004, now.Add(3*time.Second))
	gotAllDead := tr.PickPort(l, nil, now.Add(4*time.Second))
	if gotAllDead != 20001 {
		t.Fatalf("expected earliest-expiry quarantined port 20001 when all dead, got %d", gotAllDead)
	}

	// ResetOnWake clears all dead quarantines.
	tr.ResetOnWake()
	if tr.DeadCount(now.Add(5*time.Second)) != 0 {
		t.Fatalf("ResetOnWake must clear all dead ports")
	}
}

type delayedPacketConn struct {
	net.PacketConn
	delay time.Duration
}

func (d *delayedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	return d.PacketConn.WriteTo(p, addr)
}

func TestApexSchedulerECMPTrialAdoptsBetterPathAndDrainsCleanly(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)

	srvPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC.Close()

	ln, err := gftrtc.NewListener(srvPC, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Echo server for all accepted RTC sessions.
	go func() {
		for {
			s, aerr := ln.Accept(ctx)
			if aerr != nil {
				return
			}
			s.SetHandlers(func(st *gftrtc.RTCStream, _ string, first []byte) {
				defer st.Close()
				if len(first) > 0 {
					_, _ = st.Write(first)
				}
				_, _ = io.Copy(st, st)
			}, nil, nil)
		}
	}()

	srvAddr := srvPC.LocalAddr().(*net.UDPAddr)
	l := &Link{
		Host:      srvAddr.IP.String(),
		Port:      20001,
		HopRange:  "20001-20003",
		PSK:       base64.StdEncoding.EncodeToString(psk),
		Transport: "rtc",
	}

	sched := NewApexScheduler(l, nil, 1, nil)
	defer sched.Close()
	sched.SetDialJitterForTest(0, 0, 50)
	sched.SetElasticPolicyForTest(1, 1, 5*time.Minute)
	sched.SetECMPPolicyForTest(true, 120*time.Millisecond, 3, 25*time.Millisecond, 350*time.Millisecond)

	var deadPortTried atomic.Int32
	var initialDialed atomic.Bool
	var mu sync.Mutex
	var dialedPorts []int

	// Port 20001: impaired 190ms path (score ~87 -> vs clean 20003 score ~100, diff >= 12 pts)
	// Port 20002: dead blackhole port (dial fails -> must be quarantined)
	// Port 20003: clean fast path (0ms added delay)
	sched.SetRTCDialHookForTest(func(dctx context.Context, dl *Link, ps *ParamStore, port int, timeout time.Duration, cid [8]byte) (*gftrtc.RTCSession, time.Duration, error) {
		// Force first initial slot onto impaired port 20001 so trial explorer has an inferior path to improve.
		if !initialDialed.Swap(true) {
			port = 20001
		}
		mu.Lock()
		dialedPorts = append(dialedPorts, port)
		mu.Unlock()

		if port == 20002 {
			deadPortTried.Add(1)
			return nil, 0, context.DeadlineExceeded
		}
		rawPC, perr := net.ListenPacket("udp", "127.0.0.1:0")
		if perr != nil {
			return nil, 0, perr
		}
		var pc net.PacketConn = rawPC
		if port == 20001 {
			pc = &delayedPacketConn{PacketConn: rawPC, delay: 190 * time.Millisecond}
		}
		return DialRTCWithPacketConnAndID(dctx, pc, true, srvAddr, port, dl, ps, timeout, cid)
	})

	// Manually boot initial RTC slot (skipping TCP pool start for a focused unit test).
	slot, err := sched.dialOneRTCSlotWithIndex(3*time.Second, 1)
	if err != nil {
		t.Fatalf("initial dial on impaired port 20001 failed: %v", err)
	}
	sched.mu.Lock()
	sched.rtcSlots = []*rtcSlot{slot}
	sched.maintainTick = 120 * time.Millisecond
	sched.mu.Unlock()

	// Open an active stream on impaired port 20001 BEFORE ECMP trial adopts port 20003.
	st, err := sched.OpenStream("ecmp-drain.example:443", []byte("PING"))
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(st, hdr); err != nil || string(hdr) != "PING" {
		t.Fatalf("expected PING echo, got %q err=%v", hdr, err)
	}

	// Start maintain loop so ECMP trials run and adopt port 20003.
	sched.launchLoop(sched.rtcMaintainLoop)

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if sched.ECMPAdoptions() >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if sched.ECMPAdoptions() < 1 {
		mu.Lock()
		dp := append([]int(nil), dialedPorts...)
		mu.Unlock()
		t.Fatalf("expected ECMP trial to adopt clean port 20003, adoptions=0 dialed=%v stats=%+v", dp, sched.Stats())
	}

	// Verify active slot moved to clean port 20003.
	stats := sched.Stats()
	if stats.RTCPort != 20003 {
		t.Fatalf("expected active RTC port 20003 after ECMP adoption, got %d", stats.RTCPort)
	}
	if stats.LineScore < 90 {
		t.Fatalf("expected high LineScore (>=90) on adopted clean path, got %d", stats.LineScore)
	}

	// Verify pre-existing stream on replaced slot 20001 STILL works seamlessly while draining!
	payload := bytes.Repeat([]byte("DRAIN-OK-"), 256)
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("write on draining stream failed: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(st, echo); err != nil {
		t.Fatalf("read on draining stream failed: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("echo mismatch on draining stream")
	}
	_ = st.Close()

	// Wait for draining slot to be reaped cleanly once its last stream closes.
	reapDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(reapDeadline) {
		sched.mu.Lock()
		nDrain := len(sched.drainingSlots)
		sched.mu.Unlock()
		if nDrain == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	sched.mu.Lock()
	remDrain := len(sched.drainingSlots)
	sched.mu.Unlock()
	if remDrain != 0 {
		t.Fatalf("expected draining slots to be reaped cleanly after stream close, remaining=%d", remDrain)
	}

	// If dead port 20002 was hit during exploration, verify it is quarantined.
	if deadPortTried.Load() > 0 && sched.Stats().DeadPortCount == 0 {
		t.Fatalf("expected dead port 20002 to be quarantined after failure")
	}
}

func TestApexSchedulerQualityAwareSlotSteering(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)

	srvPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC.Close()

	ln, err := gftrtc.NewListener(srvPC, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvAddr := srvPC.LocalAddr().(*net.UDPAddr)
	l := &Link{
		Host:      srvAddr.IP.String(),
		Port:      srvAddr.Port,
		PSK:       base64.StdEncoding.EncodeToString(psk),
		Transport: "rtc",
	}
	sched := NewApexScheduler(l, nil, 1, nil)
	defer sched.Close()

	// Slot 1: slow 240ms path; Slot 2: fast clean path.
	rawSlow, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	slowSess, _, err := DialRTCWithPacketConnAndID(sched.ctx, &delayedPacketConn{PacketConn: rawSlow, delay: 240 * time.Millisecond}, true, srvAddr, 20001, l, nil, 3*time.Second, sched.clientID)
	if err != nil {
		t.Fatal(err)
	}
	defer slowSess.Close()
	_, _ = slowSess.ProbeRTT(2 * time.Second)

	rawFast, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fastSess, _, err := DialRTCWithPacketConnAndID(sched.ctx, rawFast, true, srvAddr, 20002, l, nil, 3*time.Second, sched.clientID)
	if err != nil {
		t.Fatal(err)
	}
	defer fastSess.Close()
	_, _ = fastSess.ProbeRTT(2 * time.Second)

	sched.mu.Lock()
	sched.rtcSlots = []*rtcSlot{
		{channelIdx: 1, sess: slowSess},
		{channelIdx: 2, sess: fastSess},
	}
	sched.mu.Unlock()

	// With both slots at 0 streams and a large RTT gap (~240ms vs ~1ms -> ~16 pt gap),
	// activeSlotForSend must consistently steer to fastSess.
	for i := 0; i < 6; i++ {
		got := sched.activeSlotForSend(nil)
		if got == nil || got.sess != fastSess {
			t.Fatalf("iter %d: expected quality-aware steering to fastSess (port 20002), got %v", i, got)
		}
	}
}
