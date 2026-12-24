package gftrtc

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipv4UDPOverhead = 28 // 20B IPv4 + 8B UDP header
	ipv6UDPOverhead = 48 // 40B IPv6 + 8B UDP header

	globalRateMinBurst  = 16 * 1024  // >= ~12 full UDP datagrams
	globalRateMaxBurst  = 256 * 1024 // cap micro-burst to avoid tripping host policers
	globalRateBurstSecs = 0.012      // 12ms burst window
)

// wireIPUDPOverhead returns the IP+UDP framing overhead for addr (28B IPv4, 48B IPv6).
func wireIPUDPOverhead(addr net.Addr) int {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil && ua.IP != nil {
		if ua.IP.To4() == nil {
			return ipv6UDPOverhead
		}
	}
	return ipv4UDPOverhead
}

// GlobalRateLimiter enforces an optional host-wide wire-rate ceiling (including IP+UDP headers)
// shared across all RTCSession instances on a listener. Setting maxMbps <= 0 disables limiting.
type GlobalRateLimiter struct {
	maxMbps atomic.Int64

	mu       sync.Mutex
	rateBps  float64
	burstCap float64
	tokens   float64
	lastAt   time.Time
}

// NewGlobalRateLimiter creates a shared wire-level token bucket limiter.
// maxMbps <= 0 creates an unlimited (zero-overhead fast-path) limiter.
func NewGlobalRateLimiter(maxMbps int) *GlobalRateLimiter {
	l := &GlobalRateLimiter{}
	l.SetMaxRateMbps(maxMbps)
	return l
}

// SetMaxRateMbps dynamically updates the shared wire-level ceiling in Mbps (0 = unlimited).
func (l *GlobalRateLimiter) SetMaxRateMbps(maxMbps int) {
	if l == nil {
		return
	}
	if maxMbps < 0 {
		maxMbps = 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maxMbps.Store(int64(maxMbps))
	if maxMbps == 0 {
		l.rateBps = 0
		l.burstCap = 0
		l.tokens = 0
		l.lastAt = time.Time{}
		return
	}
	rate := float64(maxMbps) * 1_000_000.0 / 8.0
	burst := rate * globalRateBurstSecs
	if burst < globalRateMinBurst {
		burst = globalRateMinBurst
	}
	if burst > globalRateMaxBurst {
		burst = globalRateMaxBurst
	}
	l.rateBps = rate
	l.burstCap = burst
	now := time.Now()
	if l.lastAt.IsZero() || l.tokens > burst {
		l.tokens = burst
	}
	l.lastAt = now
}

// MaxRateMbps returns the currently configured ceiling in Mbps (0 = unlimited).
func (l *GlobalRateLimiter) MaxRateMbps() int {
	if l == nil {
		return 0
	}
	return int(l.maxMbps.Load())
}

// CanSend reports whether the shared wire budget allows sending data right now,
// returning a bounded sleep duration when pacing is required.
func (l *GlobalRateLimiter) CanSend(now time.Time) (bool, time.Duration) {
	if l == nil || l.maxMbps.Load() <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rateBps <= 0 {
		return true, 0
	}
	l.refillLocked(now)
	if l.tokens >= 1.0 {
		return true, 0
	}
	need := 1.0 - l.tokens
	wait := time.Duration((need / l.rateBps) * float64(time.Second))
	if wait < 500*time.Microsecond {
		wait = 500 * time.Microsecond
	}
	if wait > 25*time.Millisecond {
		wait = 25 * time.Millisecond
	}
	return false, wait
}

// Consume charges udpPayloadLen plus IP+UDP header bytes against the shared wire budget.
func (l *GlobalRateLimiter) Consume(udpPayloadLen int, addr net.Addr, now time.Time) {
	if l == nil || l.maxMbps.Load() <= 0 || udpPayloadLen <= 0 {
		return
	}
	wireBytes := float64(udpPayloadLen + wireIPUDPOverhead(addr))
	l.mu.Lock()
	if l.rateBps > 0 {
		l.refillLocked(now)
		l.tokens -= wireBytes
		if l.tokens < -l.burstCap {
			l.tokens = -l.burstCap
		}
	}
	l.mu.Unlock()
}

func (l *GlobalRateLimiter) refillLocked(now time.Time) {
	if l.lastAt.IsZero() {
		l.lastAt = now
		l.tokens = l.burstCap
		return
	}
	if !now.After(l.lastAt) {
		return
	}
	elapsed := now.Sub(l.lastAt).Seconds()
	l.lastAt = now
	if elapsed > 0.5 {
		elapsed = 0.5
	}
	l.tokens += elapsed * l.rateBps
	if l.tokens > l.burstCap {
		l.tokens = l.burstCap
	}
}
