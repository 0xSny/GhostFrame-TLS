package gftrtc

import (
	"net"
	"testing"
	"time"
)

func TestGlobalRateLimiterWireHeaderAndDynamicUpdate(t *testing.T) {
	lim := NewGlobalRateLimiter(0)
	now := time.Now()
	if ok, wait := lim.CanSend(now); !ok || wait != 0 {
		t.Fatalf("unlimited limiter must allow immediately: ok=%v wait=%v", ok, wait)
	}
	if lim.MaxRateMbps() != 0 {
		t.Fatalf("expected 0 Mbps, got %d", lim.MaxRateMbps())
	}

	// 10 Mbps = 1,250,000 B/s; burst = max(16KB, 15KB) = 16384 B.
	lim.SetMaxRateMbps(10)
	if lim.MaxRateMbps() != 10 {
		t.Fatalf("expected 10 Mbps, got %d", lim.MaxRateMbps())
	}

	v4Addr := &net.UDPAddr{IP: net.ParseIP("1.2.3.4"), Port: 443}
	v6Addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}
	if ov := wireIPUDPOverhead(v4Addr); ov != ipv4UDPOverhead {
		t.Fatalf("expected IPv4 overhead %d, got %d", ipv4UDPOverhead, ov)
	}
	if ov := wireIPUDPOverhead(v6Addr); ov != ipv6UDPOverhead {
		t.Fatalf("expected IPv6 overhead %d, got %d", ipv6UDPOverhead, ov)
	}

	// Drain initial 16384B burst using 1300B UDP payloads (+28B IPv4/UDP = 1328B each -> 13 packets = 17264B).
	for i := 0; i < 13; i++ {
		lim.Consume(1300, v4Addr, now)
	}
	ok, wait := lim.CanSend(now)
	if ok {
		t.Fatalf("expected limiter to pace after draining burst")
	}
	if wait < 500*time.Microsecond || wait > 25*time.Millisecond {
		t.Fatalf("unexpected wait duration: %v", wait)
	}

	// Advance clock by 20ms -> refills 25,000 B -> should allow again.
	if ok2, wait2 := lim.CanSend(now.Add(20 * time.Millisecond)); !ok2 || wait2 != 0 {
		t.Fatalf("expected refill to allow send: ok=%v wait=%v", ok2, wait2)
	}

	// Disable dynamically -> immediately unlimited again.
	lim.SetMaxRateMbps(0)
	if ok3, _ := lim.CanSend(now); !ok3 {
		t.Fatalf("expected disabled limiter to allow immediately")
	}
}

func TestGlobalRateLimiterSharedAcrossConcurrentSenders(t *testing.T) {
	// 8 Mbps = 1,000,000 B/s. Shared across two simulated sessions draining 1300B packets (+28B hdr).
	lim := NewGlobalRateLimiter(8)
	base := time.Now()
	addr := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 443}

	const dur = 400 * time.Millisecond
	cur := base
	end := base.Add(dur)
	var totalWireBytes int64
	for cur.Before(end) {
		ok, wait := lim.CanSend(cur)
		if !ok {
			cur = cur.Add(wait)
			continue
		}
		// Two sessions each sending one packet in the same tick
		lim.Consume(1300, addr, cur)
		lim.Consume(1300, addr, cur)
		totalWireBytes += 2 * (1300 + ipv4UDPOverhead)
	}

	// Expected wire bytes over 400ms at 1 MB/s + 16KB initial burst ≈ 416 KB (allow modest burst tolerance).
	wantMax := int64(float64(dur.Seconds())*1_000_000.0) + globalRateMinBurst + 8*1328
	wantMin := int64(float64(dur.Seconds())*1_000_000.0) * 85 / 100
	if totalWireBytes < wantMin || totalWireBytes > wantMax {
		t.Fatalf("shared limiter totalWireBytes=%d outside expected [%d, %d]", totalWireBytes, wantMin, wantMax)
	}
}
