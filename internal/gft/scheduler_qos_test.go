package gft

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	"ghostframe/internal/gftrtc"
)

func TestApexSchedulerUDPQoSAdaptiveDegradation(t *testing.T) {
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
		Transport: "rtc",
	}
	sched := NewApexScheduler(l, nil, 1, nil)
	defer sched.Close()

	cliPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sess, _, err := gftrtc.DialWithPacketConn(sched.ctx, cliPC, true, srvAddr, gftrtc.DialOptions{
		Host: srvAddr.IP.String(), Port: srvAddr.Port, PSK: psk, Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	slot := &rtcSlot{channelIdx: 1, sess: sess}
	sched.mu.Lock()
	sched.rtcSlots = []*rtcSlot{slot}
	sched.rtcQoSCooldown = 200 * time.Millisecond
	sched.rtcQoSConsecutiveReq = 3
	sched.mu.Unlock()

	if sched.activeSlotForSend(nil) == nil {
		t.Fatal("expected activeSlotForSend non-nil before QoS degradation")
	}

	// Single impaired tick must NOT degrade (prevents transient jitter false positive)
	sched.mu.Lock()
	slot.pingFails = 2
	sched.mu.Unlock()
	now := time.Now().Add(-10 * time.Second)
	sched.evaluateRTCQoS(now)
	if sched.Stats().QoSDegraded {
		t.Fatal("single tick must not trigger QoS degradation")
	}

	// Recover on tick 2 -> resets counter
	sched.mu.Lock()
	slot.pingFails = 0
	sched.mu.Unlock()
	sched.evaluateRTCQoS(now.Add(2 * time.Second))
	if sched.rtcQoSHighLossTicks != 0 {
		t.Fatalf("expected high-loss tick counter reset, got %d", sched.rtcQoSHighLossTicks)
	}

	// 3 consecutive impaired ticks -> triggers QoS degradation
	sched.mu.Lock()
	slot.pingFails = 2
	sched.mu.Unlock()
	sched.mu.Lock()
	sched.rtcQoSCooldown = 30 * time.Second
	sched.mu.Unlock()
	sched.evaluateRTCQoS(now.Add(4 * time.Second))
	sched.evaluateRTCQoS(now.Add(6 * time.Second))
	sched.evaluateRTCQoS(now.Add(8 * time.Second))

	st := sched.Stats()
	if !st.QoSDegraded || st.QoSFallbackCount != 1 {
		t.Fatalf("expected QoSDegraded=true and QoSFallbackCount=1, got degraded=%v count=%d", st.QoSDegraded, st.QoSFallbackCount)
	}
	if sched.activeSlotForSend(nil) != nil {
		t.Fatal("expected activeSlotForSend to return nil during QoS degradation")
	}

	// After cooldown elapses, evaluateRTCQoS recovers RTC cleanly
	sched.mu.Lock()
	slot.pingFails = 0
	sched.mu.Unlock()
	sched.evaluateRTCQoS(now.Add(40 * time.Second))
	if sched.Stats().QoSDegraded {
		t.Fatal("expected QoSDegraded=false after cooldown elapsed")
	}
	if sched.activeSlotForSend(nil) == nil {
		t.Fatal("expected activeSlotForSend to recover after cooldown")
	}

	// OnSystemWake clears active QoS degradation immediately
	sched.mu.Lock()
	sched.rtcQoSDegradedUntil = time.Now().Add(60 * time.Second)
	sched.rtcQoSWasDegraded = true
	sched.mu.Unlock()
	sched.OnSystemWake()
	if sched.Stats().QoSDegraded {
		t.Fatal("expected OnSystemWake to clear QoSDegraded")
	}
}
