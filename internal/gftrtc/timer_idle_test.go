package gftrtc

import (
	"testing"
	"time"
)

func TestTimerLoopIdleLowWakeups(t *testing.T) {
	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), []byte("test-psk-0123456789abcdef012345"), [12]byte{9, 8, 7}, false)
	if err != nil {
		t.Fatal(err)
	}
	sess := newRTCSession(false, 0x22334455, [8]byte{}, "127.0.0.1", 443, keys, 0, nil, nil)
	defer sess.Close()
	sess.startLoops()

	// Allow initial goroutine scheduling, then reset wakeup counter and observe idle period.
	time.Sleep(20 * time.Millisecond)
	sess.timerWakeups.Store(0)
	time.Sleep(300 * time.Millisecond)
	if got := sess.timerWakeups.Load(); got > 5 {
		t.Fatalf("expected <= 5 timerLoop wakeups while idle over 300ms, got %d", got)
	}

	// Triggering a delayed ACK must wake timerLoop promptly and signal ackKick.
	sess.replay.Commit(1, true, time.Now())
	sess.wakeTimer()

	deadline := time.Now().Add(80 * time.Millisecond)
	for time.Now().Before(deadline) {
		if sess.timerWakeups.Load() > 0 && !sess.replay.NeedsDelayedACK(time.Now().Add(ackDelayMax)) {
			return
		}
		select {
		case <-sess.ackKick:
			return
		default:
			time.Sleep(1 * time.Millisecond)
		}
	}
	t.Fatal("expected delayed ACK to wake timerLoop and signal ackKick within 80ms")
}
