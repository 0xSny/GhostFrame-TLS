package gft

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/gftrtc"
)

const (
	DefaultRTCPoolSize   = 2
	rtcHopMinAge         = 60 * time.Second
	rtcHopMaxAge         = 120 * time.Second
	rtcHopBytesQuota     = 64 * 1024 * 1024
	rtcIdleRateThreshold = 64 * 1024
	rtcHopStagger        = 25 * time.Second
	rtcDrainUDPIdle      = 15 * time.Second
)

// DialLimiter implements a token bucket with jitter to prevent reconnect storms.
type DialLimiter struct {
	mu       sync.Mutex
	tokens   float64
	cap      float64
	rate     float64 // tokens per second
	last     time.Time
	minJitMs int
	maxJitMs int
}

// NewDialLimiter returns a token-bucket dial rate limiter (cap=2, rate=2/s, +50..200ms jitter).
func NewDialLimiter() *DialLimiter {
	return &DialLimiter{
		tokens:   2,
		cap:      2,
		rate:     2,
		last:     time.Now(),
		minJitMs: 50,
		maxJitMs: 200,
	}
}

// Wait blocks until a dial token is available and sleeps the anti-burst jitter.
func (d *DialLimiter) Wait(ctx context.Context) error {
	for {
		d.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(d.last).Seconds()
		d.last = now
		d.tokens += elapsed * d.rate
		if d.tokens > d.cap {
			d.tokens = d.cap
		}
		if d.tokens >= 1 {
			d.tokens -= 1
			d.mu.Unlock()
			break
		}
		waitDur := time.Duration(((1 - d.tokens) / d.rate) * float64(time.Second))
		d.mu.Unlock()
		if waitDur < 10*time.Millisecond {
			waitDur = 10 * time.Millisecond
		}
		select {
		case <-time.After(waitDur):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if d.maxJitMs > 0 && d.maxJitMs >= d.minJitMs {
		jit := time.Duration(randRange(d.minJitMs, d.maxJitMs)) * time.Millisecond
		select {
		case <-time.After(jit):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// ApexStats reports live status across both Kestrel-RTC striped sessions and TCP uTLS pool.
type ApexStats struct {
	Mode             string  `json:"mode"` // "RTC-Smart", "TCP-uTLS", "TCP-Fallback", "Starting"
	RTCConnected     bool    `json:"rtc_connected"`
	RTCPort          int     `json:"rtc_port"`
	RTCPorts         [2]int  `json:"rtc_ports"`
	RTCRTTMs         int64   `json:"rtc_rtt_ms"`
	SRTTMs           int64   `json:"srtt_ms"`
	MinRTTMs         int64   `json:"min_rtt_ms"`
	TCPRTTMs         int64   `json:"tcp_rtt_ms"`
	RTTMs            int64   `json:"rtt_ms"`
	FECRecovered     uint64  `json:"fec_recovered"`
	HopCount         uint64  `json:"hop_count"`
	HopState         string  `json:"hop_state"`
	RekeyCount       uint64  `json:"rekey_count"`
	LossRate         float64 `json:"loss_rate"`
	PacingMbps       float64 `json:"pacing_mbps"`
	ActiveConns      int     `json:"active_conns"`
	ActiveStreams    int     `json:"active_streams"`
	QoSDegraded      bool    `json:"qos_degraded,omitempty"`
	QoSFallbackCount uint64  `json:"qos_fallback_count,omitempty"`
	LineScore        int     `json:"line_score,omitempty"`
	DeadPortCount    int     `json:"dead_port_count,omitempty"`
	ECMPAdoptions    uint64  `json:"ecmp_adoptions,omitempty"`
	TotalUp          uint64  `json:"total_up"`
	TotalDown        uint64  `json:"total_down"`
	LastErr          string  `json:"last_err"`
}

type rtcSlot struct {
	channelIdx    int
	sess          *gftrtc.RTCSession
	createdAt     time.Time
	lastHopAt     time.Time
	lastHopBytes  uint64
	maxAge        time.Duration
	degradedAt    time.Time
	drainingSince time.Time
	pingFails     int
	streamFails   atomic.Int32
}

// ApexScheduler races and coordinates a Striped Kestrel-RTC Dual-Session pool (with 0ms WebRTC
// socket migration port hopping, XOR-FEC, and Smart-Brutal CC) alongside the TCP uTLS SessionPool.
type ApexScheduler struct {
	link       *Link
	ps         *ParamStore
	clientID   [8]byte
	limiter    *DialLimiter // alias of tcpLimiter
	tcpLimiter *DialLimiter
	rtcLimiter *DialLimiter
	pool       *SessionPool
	onLog      func(string, ...any)
	rtcDialFn  func(ctx context.Context, l *Link, ps *ParamStore, port int, timeout time.Duration) (*gftrtc.RTCSession, time.Duration, error)
	rtcHopFn   func(sess *gftrtc.RTCSession, nextPort int) error

	hopMinAge        time.Duration
	hopMaxAge        time.Duration
	hopStagger       time.Duration
	hopBytesQuota    uint64
	idleRateThresh   uint64
	idlePauseEnabled bool
	drainUDPIdle     time.Duration
	maintainTick     time.Duration
	tcpRetryBase     time.Duration
	tcpCoolMin       time.Duration
	tcpCoolMax       time.Duration
	rtcElastic       bool
	rtcMinSlots      int
	rtcIdleShrinkDur time.Duration
	rtcLastScaleAt   time.Time
	rtcIdleSince     time.Time

	upMbps   atomic.Int64
	downMbps atomic.Int64

	mu            sync.Mutex
	rtcSlots      []*rtcSlot
	drainingSlots []*rtcSlot
	retiredRUp    uint64
	retiredRDown  uint64
	retiredFEC    uint64
	retiredHops   uint64
	retiredRekey  uint64
	lastErr       string

	ecmp              *ecmpPortTracker
	ecmpEnabled       bool
	ecmpTrialBaseWait time.Duration
	ecmpTrialProbes   int
	ecmpProbeInterval time.Duration
	ecmpProbeTimeout  time.Duration
	ecmpTrialDraws    int
	ecmpNextTrialAt   time.Time
	ecmpLastTrialAt   time.Time
	ecmpTrialRunning  atomic.Bool
	ecmpAdoptions     atomic.Uint64

	rtcQoSDegradedUntil  time.Time
	rtcQoSHighLossTicks  int
	rtcQoSCooldown       time.Duration
	rtcQoSLossThreshold  float64
	rtcQoSConsecutiveReq int
	rtcQoSWasDegraded    bool
	rtcQoSFallbackCount  atomic.Uint64

	rtcRR       atomic.Uint64
	nextAssocID atomic.Uint32
	udpMu       sync.Mutex
	udpAssocs   map[uint16]*SchedulerUDPAssoc

	rtcRTTMs  atomic.Int64
	tcpWakeCh chan struct{}
	wakeHopCh chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	loopMu sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (a *ApexScheduler) launchLoop(fn func()) {
	a.loopMu.Lock()
	defer a.loopMu.Unlock()
	if a.closed || a.ctx.Err() != nil {
		return
	}
	a.wg.Add(1)
	go fn()
}

// NewApexScheduler creates an Apex dual-track scheduler (Kestrel-RTC + TCP-uTLS) for link.
func NewApexScheduler(l *Link, ps *ParamStore, tcpPoolSize int, logf func(string, ...any)) *ApexScheduler {
	var cid [8]byte
	if _, err := io.ReadFull(rand.Reader, cid[:]); err != nil {
		cid = DefaultClientID
	}
	ctx, cancel := context.WithCancel(context.Background())
	tcpLim := NewDialLimiter()
	rtcLim := &DialLimiter{
		tokens:   4,
		cap:      4,
		rate:     4,
		last:     time.Now(),
		minJitMs: 25,
		maxJitMs: 120,
	}
	var schedLink *Link
	if l != nil {
		cp := *l
		schedLink = &cp
	}
	a := &ApexScheduler{
		link:                 schedLink,
		ps:                   ps,
		clientID:             cid,
		limiter:              tcpLim,
		tcpLimiter:           tcpLim,
		rtcLimiter:           rtcLim,
		onLog:                logf,
		hopMinAge:            rtcHopMinAge,
		hopMaxAge:            rtcHopMaxAge,
		hopStagger:           rtcHopStagger,
		hopBytesQuota:        rtcHopBytesQuota,
		idleRateThresh:       rtcIdleRateThreshold,
		idlePauseEnabled:     true,
		drainUDPIdle:         rtcDrainUDPIdle,
		maintainTick:         2 * time.Second,
		tcpRetryBase:         4 * time.Second,
		tcpCoolMin:           5 * time.Minute,
		tcpCoolMax:           15 * time.Minute,
		rtcElastic:           true,
		rtcMinSlots:          1,
		rtcIdleShrinkDur:     defaultIdleShrinkDur,
		rtcQoSCooldown:       90 * time.Second,
		rtcQoSLossThreshold:  0.15,
		rtcQoSConsecutiveReq: 3,
		ecmp:                 newECMPPortTracker(),
		ecmpEnabled:          true,
		ecmpTrialBaseWait:    ecmpDefaultTrialBaseWait,
		ecmpTrialProbes:      ecmpDefaultTrialProbes,
		ecmpProbeInterval:    ecmpDefaultProbeInterval,
		ecmpProbeTimeout:     ecmpDefaultProbeTimeout,
		udpAssocs:            make(map[uint16]*SchedulerUDPAssoc),
		tcpWakeCh:            make(chan struct{}, 1),
		wakeHopCh:            make(chan struct{}, 1),
		ctx:                  ctx,
		cancel:               cancel,
	}
	if schedLink != nil {
		a.upMbps.Store(int64(schedLink.UpMbps))
		a.downMbps.Store(int64(schedLink.DownMbps))
	}
	if IsLowMemMode() && tcpPoolSize > 2 {
		tcpPoolSize = 2
	}
	pool := NewSessionPool(schedLink, ps, tcpPoolSize, logf)
	pool.SetElasticPolicy(MinPoolSize, defaultIdleShrinkDur)
	pool.SetCooldownGuard(a.hasHealthyRTC)
	pool.dialFn = func(dialCtx context.Context, dl *Link, dps *ParamStore, flags uint16, timeout time.Duration) (*Session, time.Duration, error) {
		if err := tcpLim.Wait(dialCtx); err != nil {
			return nil, 0, err
		}
		return DialSessionWithID(dialCtx, dl, dps, flags, timeout, a.clientID)
	}
	a.pool = pool
	a.rtcDialFn = func(dialCtx context.Context, dl *Link, dps *ParamStore, port int, timeout time.Duration) (*gftrtc.RTCSession, time.Duration, error) {
		return DialRTCSessionWithID(dialCtx, dl, dps, port, timeout, a.clientID)
	}
	a.rtcHopFn = func(sess *gftrtc.RTCSession, _ int) error {
		curPort := sess.RemotePort()
		_, err := sess.HopValidatedWithFeedback(
			func() int { return a.pickCandidatePort(curPort) },
			4,
			600*time.Millisecond,
			func(p int, ok bool) {
				now := time.Now()
				if !ok {
					a.ecmp.MarkDead(p, now)
				} else {
					rttMs := sess.RTT().Milliseconds()
					if rttMs <= 0 {
						rttMs = 1
					}
					a.ecmp.RecordQuality(p, rttMs, 0, now)
				}
			},
		)
		return err
	}
	return a
}

func (a *ApexScheduler) rtcPoolTarget() int {
	if IsLowMemMode() {
		return 1
	}
	return DefaultRTCPoolSize // 2 concurrent striped UDP 5-tuples
}

// ClientID returns the 8-byte session-group identifier used for server NAT preservation.
func (a *ApexScheduler) ClientID() [8]byte { return a.clientID }

// SetHopTimingsForTest overrides port-hop and maintain intervals for unit tests.
func (a *ApexScheduler) SetHopTimingsForTest(minAge, maxAge, drainUDPIdle, tick time.Duration) {
	a.mu.Lock()
	a.hopMinAge = minAge
	a.hopMaxAge = maxAge
	if maxAge < 5*time.Second {
		a.hopStagger = 0
		a.idlePauseEnabled = false
		a.rtcElastic = false
		a.ecmpEnabled = false
	}
	a.drainUDPIdle = drainUDPIdle
	a.maintainTick = tick
	a.mu.Unlock()
}

// SetElasticPolicyForTest configures on-demand pool/RTC elastic bounds and idle shrink timeouts in tests.
func (a *ApexScheduler) SetElasticPolicyForTest(tcpMin, rtcMin int, idleShrink time.Duration) {
	if a.pool != nil {
		a.pool.SetElasticPolicy(tcpMin, idleShrink)
	}
	a.mu.Lock()
	a.rtcElastic = true
	if rtcMin < 1 {
		rtcMin = 1
	}
	a.rtcMinSlots = rtcMin
	if idleShrink <= 0 {
		idleShrink = defaultIdleShrinkDur
	}
	a.rtcIdleShrinkDur = idleShrink
	a.mu.Unlock()
}

// SetLazyHopPolicyForTest configures traffic-aware lazy hop parameters for unit tests.
func (a *ApexScheduler) SetLazyHopPolicyForTest(enabled bool, idleBps uint64, hopBytes uint64, stagger time.Duration) {
	a.mu.Lock()
	a.idlePauseEnabled = enabled
	a.idleRateThresh = idleBps
	a.hopBytesQuota = hopBytes
	a.hopStagger = stagger
	a.mu.Unlock()
}

// SetDialJitterForTest overrides dial rate-limiter jitter and rate for tests.
func (a *ApexScheduler) SetDialJitterForTest(minMs, maxMs int, rate float64) {
	for _, lim := range []*DialLimiter{a.tcpLimiter, a.rtcLimiter} {
		lim.mu.Lock()
		lim.minJitMs = minMs
		lim.maxJitMs = maxMs
		if rate > 0 {
			lim.rate = rate
			if rate > lim.cap {
				lim.cap = rate
				lim.tokens = rate
			}
		}
		lim.mu.Unlock()
	}
}

// SetRTCDialHookForTest overrides the Kestrel-RTC dial function used by the scheduler.
func (a *ApexScheduler) SetRTCDialHookForTest(fn func(ctx context.Context, l *Link, ps *ParamStore, port int, timeout time.Duration, clientID [8]byte) (*gftrtc.RTCSession, time.Duration, error)) {
	a.mu.Lock()
	a.rtcDialFn = func(dialCtx context.Context, dl *Link, dps *ParamStore, port int, timeout time.Duration) (*gftrtc.RTCSession, time.Duration, error) {
		return fn(dialCtx, dl, dps, port, timeout, a.clientID)
	}
	a.mu.Unlock()
}

// SetRTCHopHookForTest overrides how 0ms port hopping replaces UDP sockets in tests.
func (a *ApexScheduler) SetRTCHopHookForTest(fn func(sess *gftrtc.RTCSession, nextPort int) error) {
	a.mu.Lock()
	a.rtcHopFn = fn
	a.mu.Unlock()
}

// SetTCPBackoffForTest overrides initial retry and circuit-breaker cooldown durations for tests.
func (a *ApexScheduler) SetTCPBackoffForTest(base, coolMin, coolMax time.Duration) {
	a.mu.Lock()
	a.tcpRetryBase = base
	a.tcpCoolMin = coolMin
	a.tcpCoolMax = coolMax
	a.mu.Unlock()
}

// UpdateBandwidth updates pacing targets on active Kestrel-RTC sessions live, dividing manual targets evenly.
func (a *ApexScheduler) UpdateBandwidth(upMbps, downMbps int) {
	a.upMbps.Store(int64(upMbps))
	a.downMbps.Store(int64(downMbps))
	a.mu.Lock()
	n := len(a.rtcSlots)
	if n < 1 {
		n = 1
	}
	perUp := SplitBandwidthMbps(upMbps, n)
	for _, sl := range a.rtcSlots {
		if sl != nil && sl.sess != nil {
			sl.sess.UpdateBandwidth(perUp)
		}
	}
	a.mu.Unlock()
}

func (a *ApexScheduler) hasHealthyRTC() bool {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, sl := range a.rtcSlots {
		if sl == nil || sl.sess == nil {
			continue
		}
		select {
		case <-sl.sess.Done():
			continue
		default:
		}
		if !sl.degradedAt.IsZero() && now.Sub(sl.degradedAt) < 15*time.Second {
			continue
		}
		return true
	}
	return false
}

func (a *ApexScheduler) wakeTCPTrack() {
	if a.tcpWakeCh != nil {
		select {
		case a.tcpWakeCh <- struct{}{}:
		default:
		}
	}
	if a.pool != nil {
		a.pool.WakeReconnect()
	}
}

// Start connects initial tracks concurrently and prefers either UDP ("rtc") or TCP ("tcp")
// based on Link.EffectiveTransport, maintaining the secondary track for 0ms failover.
func (a *ApexScheduler) Start(connectTimeout time.Duration) error {
	tr := a.link.EffectiveTransport()
	type res struct {
		kind string
		err  error
	}
	ch := make(chan res, 2)
	go func() {
		ch <- res{"tcp", a.pool.Start(connectTimeout)}
	}()
	go func() {
		ch <- res{"rtc", a.dialRTCNow(connectTimeout)}
	}()

	r1 := <-ch
	if r1.err == nil {
		// When TCP-first is selected and RTC finishes its 1-RTT handshake slightly ahead of TCP-uTLS,
		// give TCP a brief grace window so initial streams land on the preferred TCP track.
		var r2Pending *res
		if tr == "tcp" && r1.kind == "rtc" {
			grace := connectTimeout
			if grace > 1500*time.Millisecond {
				grace = 1500 * time.Millisecond
			}
			timer := time.NewTimer(grace)
			select {
			case r2 := <-ch:
				timer.Stop()
				r2Pending = &r2
			case <-timer.C:
			case <-a.ctx.Done():
				timer.Stop()
				return a.ctx.Err()
			}
		}

		handleSecond := func(r2 res) {
			if r2.err != nil {
				if r2.kind == "tcp" {
					if a.onLog != nil {
						a.onLog("[TCP] Track deferred (%v); running on Kestrel-RTC Smart-Brutal", r2.err)
					}
					a.launchLoop(func() { a.retryTCPStartLoop(connectTimeout) })
				} else if a.onLog != nil {
					a.onLog("[RTC] Track unavailable (%v); 0ms fallback active on [TCP] uTLS", r2.err)
				}
			}
		}

		if r2Pending != nil {
			handleSecond(*r2Pending)
		} else {
			a.launchLoop(func() {
				defer a.wg.Done()
				select {
				case <-a.ctx.Done():
					return
				case r2 := <-ch:
					handleSecond(r2)
				}
			})
		}
		a.launchLoop(a.rtcMaintainLoop)
		return nil
	}

	r2 := <-ch
	if r2.err != nil {
		rtcErr, tcpErr := r1.err, r2.err
		if r1.kind == "tcp" {
			tcpErr, rtcErr = r1.err, r2.err
		}
		if a.onLog != nil {
			a.onLog("[DualStack] Connect failed (rtc=%v | tcp=%v)", rtcErr, tcpErr)
		}
		return fmt.Errorf("rtc: %v; tcp: %v", rtcErr, tcpErr)
	}
	if r1.kind == "tcp" {
		if a.onLog != nil {
			a.onLog("[TCP] Track deferred (%v); running on Kestrel-RTC Smart-Brutal", r1.err)
		}
		a.launchLoop(func() { a.retryTCPStartLoop(connectTimeout) })
	} else if a.onLog != nil {
		a.onLog("[RTC] Track unavailable (%v); 0ms fallback active on [TCP] uTLS", r1.err)
	}
	a.launchLoop(a.rtcMaintainLoop)
	return nil
}

func (a *ApexScheduler) retryTCPStartLoop(timeout time.Duration) {
	defer a.wg.Done()
	a.mu.Lock()
	base := a.tcpRetryBase
	coolMin := a.tcpCoolMin
	coolMax := a.tcpCoolMax
	a.mu.Unlock()
	if base <= 0 {
		base = 4 * time.Second
	}
	if coolMin <= 0 {
		coolMin = 5 * time.Minute
	}
	if coolMax <= 0 {
		coolMax = 15 * time.Minute
	}

	backoff := base
	fails := 1 // Initial synchronous Start() attempt already failed.
	trippedLogged := false

	for {
		var waitDur time.Duration
		if fails >= 3 && a.hasHealthyRTC() {
			waitDur = coolMin
			if fails >= 4 {
				waitDur = coolMax
			}
			if !trippedLogged {
				trippedLogged = true
				if a.onLog != nil {
					a.onLog("[TCP] :%d track circuit-breaker open after %d failures while RTC is healthy; cooling %v", a.link.Port, fails, waitDur)
				}
			}
		} else {
			jit := time.Duration(randRange(50, 400)) * time.Millisecond
			if base < 200*time.Millisecond {
				jit = 0
			}
			waitDur = backoff + jit
		}

		timer := time.NewTimer(waitDur)
		select {
		case <-a.ctx.Done():
			timer.Stop()
			return
		case <-a.tcpWakeCh:
			timer.Stop()
			fails = 0
			backoff = base
			trippedLogged = false
		case <-timer.C:
		}
		if a.ctx.Err() != nil {
			return
		}
		if err := a.pool.Start(timeout); err == nil {
			return
		}
		fails++
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

func (a *ApexScheduler) randomHopAge() time.Duration {
	minMs := int(a.hopMinAge.Milliseconds())
	maxMs := int(a.hopMaxAge.Milliseconds())
	if minMs <= 0 {
		return 25 * time.Second
	}
	if maxMs <= minMs {
		return time.Duration(minMs) * time.Millisecond
	}
	return time.Duration(randRange(minMs, maxMs)) * time.Millisecond
}

func (a *ApexScheduler) dialOneRTCSlot(timeout time.Duration) (*rtcSlot, error) {
	return a.dialOneRTCSlotWithIndex(timeout, 1)
}

func (a *ApexScheduler) dialOneRTCSlotWithIndex(timeout time.Duration, channelIdx int) (*rtcSlot, error) {
	if channelIdx <= 0 {
		channelIdx = 1
	}
	if err := a.rtcLimiter.Wait(a.ctx); err != nil {
		return nil, err
	}
	port := a.pickCandidatePort()
	poolN := a.rtcPoolTarget()
	a.mu.Lock()
	if a.rtcElastic {
		eff := len(a.rtcSlots) + 1
		if a.rtcMinSlots > eff {
			eff = a.rtcMinSlots
		}
		if eff < poolN {
			poolN = eff
		}
	}
	a.mu.Unlock()
	if poolN < 1 {
		poolN = 1
	}
	scaledLink := *a.link
	scaledLink.UpMbps = SplitBandwidthMbps(int(a.upMbps.Load()), poolN)
	scaledLink.DownMbps = SplitBandwidthMbps(int(a.downMbps.Load()), poolN)

	dialCtx, cancel := context.WithTimeout(a.ctx, timeout)
	defer cancel()
	sess, hs, err := a.rtcDialFn(dialCtx, &scaledLink, a.ps, port, timeout)
	if err != nil {
		if a.ctx.Err() == nil {
			a.ecmp.MarkDead(port, time.Now())
		}
		a.mu.Lock()
		a.lastErr = err.Error()
		a.mu.Unlock()
		return nil, err
	}
	if a.ctx.Err() != nil {
		sess.Close()
		return nil, a.ctx.Err()
	}
	chTag := channelIdx
	sess.SetOnRekey(func(epoch uint32) {
		if a.onLog != nil {
			a.onLog("[RTC#%d] Key rotated cleanly (epoch=%d)", chTag, epoch)
		}
	})

	ms := hs.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	a.rtcRTTMs.Store(ms)
	a.ecmp.RecordQuality(port, ms, 0, time.Now())

	now := time.Now()
	maxAge := a.randomHopAge()
	if channelIdx == 2 && a.hopStagger > 0 {
		maxAge += a.hopStagger
	}
	slot := &rtcSlot{
		channelIdx: channelIdx,
		sess:       sess,
		createdAt:  now,
		lastHopAt:  now,
		maxAge:     maxAge,
	}
	if a.onLog != nil {
		a.onLog("[RTC#%d] Kestrel-RTC connected (UDP :%d, Cipher=%s, RTT=%dms)", channelIdx, port, sess.Stats().Cipher, ms)
	}
	return slot, nil
}

func (a *ApexScheduler) dialRTCNow(timeout time.Duration) error {
	target := a.rtcPoolTarget()
	a.mu.Lock()
	if a.rtcElastic && a.rtcMinSlots > 0 && a.rtcMinSlots < target {
		target = a.rtcMinSlots
	}
	a.mu.Unlock()
	if target <= 1 {
		target = 1
	}

	var wg sync.WaitGroup
	var resMu sync.Mutex
	var slots []*rtcSlot
	var lastErr error
	for i := 0; i < target; i++ {
		chIdx := i + 1
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sl, err := a.dialOneRTCSlotWithIndex(timeout, idx)
			resMu.Lock()
			if err == nil && sl != nil {
				slots = append(slots, sl)
			} else if err != nil {
				lastErr = err
			}
			resMu.Unlock()
		}(chIdx)
	}
	wg.Wait()

	if len(slots) == 0 {
		if lastErr == nil {
			lastErr = errors.New("gft: rtc pool dial failed")
		}
		return lastErr
	}

	a.mu.Lock()
	if a.closed || a.ctx.Err() != nil {
		a.mu.Unlock()
		for _, sl := range slots {
			sl.sess.Close()
		}
		return context.Canceled
	}
	a.rtcSlots = append(a.rtcSlots, slots...)
	a.mu.Unlock()
	return nil
}

// OnSystemWake resets stale RTT/CC state after OS sleep/wake or network changes and triggers wake probing.
func (a *ApexScheduler) OnSystemWake() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.rtcQoSDegradedUntil = time.Time{}
	a.rtcQoSHighLossTicks = 0
	a.rtcQoSWasDegraded = false
	a.ecmpTrialDraws = 0
	a.ecmpNextTrialAt = time.Time{}
	slots := make([]*rtcSlot, len(a.rtcSlots))
	copy(slots, a.rtcSlots)
	a.mu.Unlock()
	a.ecmp.ResetOnWake()

	for _, sl := range slots {
		if sl != nil && sl.sess != nil {
			sl.sess.ResetRTTOnWake()
		}
	}
	if a.onLog != nil {
		a.onLog("[SystemWake] Resetting RTT estimators & probing active tunnels")
	}
	if a.wakeHopCh != nil {
		select {
		case a.wakeHopCh <- struct{}{}:
		default:
		}
	}
	a.wakeTCPTrack()
}

func (a *ApexScheduler) isRTCIdle() bool {
	a.udpMu.Lock()
	udpN := len(a.udpAssocs)
	a.udpMu.Unlock()
	if udpN > 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.rtcElastic {
		return false
	}
	for _, sl := range a.rtcSlots {
		if sl == nil || sl.sess == nil {
			continue
		}
		if sl.sess.NumStreams() > 0 || sl.sess.Recent30sBytesPerSec() > 0 {
			return false
		}
	}
	return true
}

func (a *ApexScheduler) rtcMaintainLoop() {
	defer a.wg.Done()
	a.mu.Lock()
	tickDur := a.maintainTick
	a.mu.Unlock()
	if tickDur <= 0 {
		tickDur = 2 * time.Second
	}
	t := time.NewTicker(tickDur)
	pingTimer := time.NewTimer(10 * time.Second)
	defer t.Stop()
	defer pingTimer.Stop()

	resetPingTimer := func() {
		wait := 10 * time.Second
		if a.isRTCIdle() {
			wait = time.Duration(randRange(30000, 55000)) * time.Millisecond
		}
		if !pingTimer.Stop() {
			select {
			case <-pingTimer.C:
			default:
			}
		}
		pingTimer.Reset(wait)
	}

	backoff := 2 * time.Second
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.wakeHopCh:
			if a.handleEmergencyProbeAndHop(1500*time.Millisecond, true) {
				a.reapAndTopUpSlots(&backoff)
			}
			resetPingTimer()
		case <-pingTimer.C:
			if a.handleEmergencyProbeAndHop(3*time.Second, false) {
				a.reapAndTopUpSlots(&backoff)
			}
			resetPingTimer()
		case <-t.C:
			a.reapAndTopUpSlots(&backoff)
		}
	}
}

func (a *ApexScheduler) reapAndTopUpSlots(backoff *time.Duration) {
	now := time.Now()
	maxTarget := a.rtcPoolTarget()
	_, _, hasHop := a.link.ParseHopRange()

	a.udpMu.Lock()
	udpAssocCount := len(a.udpAssocs)
	a.udpMu.Unlock()

	a.mu.Lock()
	var keepSlots []*rtcSlot
	var dueHop []*rtcSlot
	hasCh := make(map[int]bool, maxTarget)
	idlePause := a.idlePauseEnabled
	idleThresh := a.idleRateThresh
	bytesQuota := a.hopBytesQuota
	activeStreams := 0
	var totalRecentBps uint64
	for _, sl := range a.rtcSlots {
		select {
		case <-sl.sess.Done():
			st := sl.sess.Stats()
			a.retiredRUp += st.UpBytes
			a.retiredRDown += st.DownBytes
			a.retiredFEC += st.FECRecovered
			a.retiredHops += st.HopCount
			a.retiredRekey += st.RekeyCount
			a.ecmpTrialDraws = 0
		default:
			st := sl.sess.Stats()
			recentBps := sl.sess.Recent30sBytesPerSec()
			activeStreams += sl.sess.NumStreams()
			totalRecentBps += recentBps
			if st.RemotePort > 0 && (st.SRTTMs > 0 || st.RTTMs > 0) {
				rtt := st.SRTTMs
				if rtt <= 0 {
					rtt = st.RTTMs
				}
				a.ecmp.RecordQuality(st.RemotePort, rtt, st.LossRate, now)
			}
			if hasHop {
				totalTraffic := st.UpBytes + st.DownBytes
				var bytesDelta uint64
				if totalTraffic > sl.lastHopBytes {
					bytesDelta = totalTraffic - sl.lastHopBytes
				}
				if bytesQuota > 0 && bytesDelta >= bytesQuota {
					dueHop = append(dueHop, sl)
				} else if now.Sub(sl.lastHopAt) >= sl.maxAge {
					if !idlePause || recentBps >= idleThresh {
						dueHop = append(dueHop, sl)
					}
				}
			}
			if sl.channelIdx > 0 {
				hasCh[sl.channelIdx] = true
			}
			keepSlots = append(keepSlots, sl)
		}
	}

	// Reap ECMP-replaced draining slots once their existing streams/UDP finish or max drain age expires.
	var keepDraining []*rtcSlot
	var closeDraining []*rtcSlot
	for _, dl := range a.drainingSlots {
		if dl == nil || dl.sess == nil {
			continue
		}
		select {
		case <-dl.sess.Done():
			st := dl.sess.Stats()
			a.retiredRUp += st.UpBytes
			a.retiredRDown += st.DownBytes
			a.retiredFEC += st.FECRecovered
			a.retiredHops += st.HopCount
			a.retiredRekey += st.RekeyCount
		default:
			if (dl.sess.NumStreams() == 0 && dl.sess.ActiveUDPCount() == 0) ||
				(!dl.drainingSince.IsZero() && now.Sub(dl.drainingSince) >= ecmpDrainMaxAge) {
				st := dl.sess.Stats()
				a.retiredRUp += st.UpBytes
				a.retiredRDown += st.DownBytes
				a.retiredFEC += st.FECRecovered
				a.retiredHops += st.HopCount
				a.retiredRekey += st.RekeyCount
				closeDraining = append(closeDraining, dl)
			} else {
				keepDraining = append(keepDraining, dl)
			}
		}
	}
	a.drainingSlots = keepDraining

	target := maxTarget
	var shrunkSlot *rtcSlot
	if a.rtcElastic {
		minSlots := a.rtcMinSlots
		if minSlots < 1 {
			minSlots = 1
		}
		if minSlots > maxTarget {
			minSlots = maxTarget
		}
		if len(keepSlots) < minSlots {
			target = minSlots
			a.rtcIdleSince = time.Time{}
		} else if len(keepSlots) < maxTarget {
			if (activeStreams >= len(keepSlots)*scaleStreamsPerConn || udpAssocCount >= 4 || totalRecentBps >= scaleRateBytesPerSec) &&
				now.Sub(a.rtcLastScaleAt) >= scaleUpCooldown {
				target = len(keepSlots) + 1
				a.rtcLastScaleAt = now
				a.rtcIdleSince = time.Time{}
			} else {
				target = len(keepSlots)
			}
		} else {
			// At or above maxTarget: shrink back to minSlots when completely idle.
			if len(keepSlots) > minSlots && activeStreams == 0 && udpAssocCount == 0 && totalRecentBps < shrinkRateBytesPerSec {
				if a.rtcIdleSince.IsZero() {
					a.rtcIdleSince = now
				} else if now.Sub(a.rtcIdleSince) >= a.rtcIdleShrinkDur {
					// Retire the highest-index extra slot cleanly.
					rmIdx := len(keepSlots) - 1
					for i := range keepSlots {
						if keepSlots[i].channelIdx > keepSlots[rmIdx].channelIdx {
							rmIdx = i
						}
					}
					shrunkSlot = keepSlots[rmIdx]
					keepSlots = append(keepSlots[:rmIdx], keepSlots[rmIdx+1:]...)
					delete(hasCh, shrunkSlot.channelIdx)
					st := shrunkSlot.sess.Stats()
					a.retiredRUp += st.UpBytes
					a.retiredRDown += st.DownBytes
					a.retiredFEC += st.FECRecovered
					a.retiredHops += st.HopCount
					a.retiredRekey += st.RekeyCount
					a.rtcIdleSince = time.Time{}
					if a.onLog != nil {
						a.onLog("[RTC#%d] Idle shrink: closing extra UDP channel (active=%d, floor=%d)", shrunkSlot.channelIdx, len(keepSlots), minSlots)
					}
				}
			} else {
				a.rtcIdleSince = time.Time{}
			}
			target = len(keepSlots)
		}
	}

	a.rtcSlots = keepSlots
	missing := target - len(keepSlots)
	hopFn := a.rtcHopFn
	allRTCDown := len(keepSlots) == 0
	a.mu.Unlock()

	if shrunkSlot != nil {
		shrunkSlot.sess.Close()
		if up := int(a.upMbps.Load()); up > 0 {
			a.UpdateBandwidth(up, int(a.downMbps.Load()))
		}
	}
	for _, dl := range closeDraining {
		dl.sess.Close()
	}

	if allRTCDown {
		a.wakeTCPTrack()
	}
	a.evaluateRTCQoS(now)

	// Execute Make-Before-Break 0ms socket port-hop migration quietly (updates header badge, no log spam).
	for _, sl := range dueHop {
		nextPort := a.pickCandidatePort(sl.sess.RemotePort())
		if err := hopFn(sl.sess, nextPort); err == nil {
			st := sl.sess.Stats()
			a.mu.Lock()
			sl.lastHopAt = time.Now()
			sl.lastHopBytes = st.UpBytes + st.DownBytes
			sl.maxAge = a.randomHopAge()
			a.mu.Unlock()
		} else {
			a.ecmp.MarkDead(nextPort, time.Now())
			a.mu.Lock()
			sl.lastHopAt = time.Now().Add(-sl.maxAge + 15*time.Second)
			a.mu.Unlock()
		}
	}

	// Non-disruptive ECMP trial exploration when slots are active.
	if len(dueHop) == 0 && missing == 0 {
		a.maybeLaunchECMPTrial(now)
	}

	// Top up any closed/missing RTC slots while preserving stable channel labels #1 / #2.
	if missing > 0 {
		var dialErr error
		var wg sync.WaitGroup
		var dMu sync.Mutex
		missingIdxs := make([]int, 0, missing)
		for idx := 1; idx <= target && len(missingIdxs) < missing; idx++ {
			if !hasCh[idx] {
				missingIdxs = append(missingIdxs, idx)
				hasCh[idx] = true
			}
		}
		for len(missingIdxs) < missing {
			missingIdxs = append(missingIdxs, len(missingIdxs)+1)
		}
		for _, chIdx := range missingIdxs {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sl, err := a.dialOneRTCSlotWithIndex(6*time.Second, idx)
				if err != nil {
					dMu.Lock()
					dialErr = err
					dMu.Unlock()
					return
				}
				a.mu.Lock()
				if !a.closed && a.ctx.Err() == nil {
					a.rtcSlots = append(a.rtcSlots, sl)
				} else {
					sl.sess.Close()
				}
				a.mu.Unlock()
			}(chIdx)
		}
		wg.Wait()
		if up := int(a.upMbps.Load()); up > 0 {
			a.mu.Lock()
			n := len(a.rtcSlots)
			if n > 0 {
				perUp := SplitBandwidthMbps(up, n)
				for _, sl := range a.rtcSlots {
					if sl != nil && sl.sess != nil {
						sl.sess.UpdateBandwidth(perUp)
					}
				}
			}
			a.mu.Unlock()
		}
		if dialErr != nil {
			a.mu.Lock()
			curLen := len(a.rtcSlots)
			a.mu.Unlock()
			if curLen == 0 {
				select {
				case <-a.ctx.Done():
					return
				case <-time.After(*backoff):
				}
				*backoff *= 2
				if *backoff > 20*time.Second {
					*backoff = 20 * time.Second
				}
			}
		} else {
			*backoff = 2 * time.Second
		}
	}
}

func (a *ApexScheduler) handleEmergencyProbeAndHop(probeTimeout time.Duration, forceOnFail bool) bool {
	_, _, hasHop := a.link.ParseHopRange()
	a.mu.Lock()
	slots := make([]*rtcSlot, len(a.rtcSlots))
	copy(slots, a.rtcSlots)
	hopFn := a.rtcHopFn
	a.mu.Unlock()

	var closedAny atomic.Bool
	var wg sync.WaitGroup
	for _, sl := range slots {
		if sl == nil || sl.sess == nil {
			continue
		}
		select {
		case <-sl.sess.Done():
			closedAny.Store(true)
			continue
		default:
		}
		wg.Add(1)
		go func(slot *rtcSlot) {
			defer wg.Done()
			if rtt, err := slot.sess.ProbeRTT(probeTimeout); err == nil {
				ms := rtt.Milliseconds()
				if ms <= 0 {
					ms = 1
				}
				a.rtcRTTMs.Store(ms)
				a.mu.Lock()
				slot.pingFails = 0
				slot.degradedAt = time.Time{}
				a.mu.Unlock()
				slot.streamFails.Store(0)
				return
			}
			a.mu.Lock()
			slot.pingFails++
			fails := slot.pingFails
			chIdx := slot.channelIdx
			a.mu.Unlock()
			if !forceOnFail && fails < 2 {
				if slot.sess.NumStreams() == 0 {
					return
				}
				// Active streams present: confirm fast after 1.5s instead of waiting a full 10s tick.
				waitTimer := time.NewTimer(1500 * time.Millisecond)
				select {
				case <-a.ctx.Done():
					waitTimer.Stop()
					return
				case <-slot.sess.Done():
					waitTimer.Stop()
					return
				case <-waitTimer.C:
				}
				if rtt, err := slot.sess.ProbeRTT(probeTimeout); err == nil {
					ms := rtt.Milliseconds()
					if ms <= 0 {
						ms = 1
					}
					a.rtcRTTMs.Store(ms)
					a.mu.Lock()
					slot.pingFails = 0
					slot.degradedAt = time.Time{}
					a.mu.Unlock()
					slot.streamFails.Store(0)
					return
				}
				a.mu.Lock()
				slot.pingFails++
				a.mu.Unlock()
			}
			oldPort := slot.sess.RemotePort()
			if oldPort > 0 && hasHop {
				a.ecmp.MarkDead(oldPort, time.Now())
			}
			if hopFn != nil {
				targetPort := a.link.Port
				if hasHop {
					targetPort = a.pickCandidatePort(oldPort)
				} else if targetPort <= 0 {
					targetPort = oldPort
				}
				if herr := hopFn(slot.sess, targetPort); herr == nil {
					st := slot.sess.Stats()
					a.mu.Lock()
					slot.lastHopAt = time.Now()
					slot.lastHopBytes = st.UpBytes + st.DownBytes
					slot.maxAge = a.randomHopAge()
					slot.pingFails = 0
					slot.degradedAt = time.Time{}
					a.mu.Unlock()
					slot.streamFails.Store(0)
					if a.onLog != nil {
						if hasHop {
							a.onLog("[RTC#%d] Emergency MBB hop recovered path (UDP :%d -> :%d)", chIdx, oldPort, slot.sess.RemotePort())
						} else {
							a.onLog("[RTC#%d] Emergency MBB fixed-port rebind recovered path (UDP :%d)", chIdx, slot.sess.RemotePort())
						}
					}
					return
				}
			}
			slot.sess.Close()
			closedAny.Store(true)
		}(sl)
	}
	wg.Wait()
	return closedAny.Load()
}

func (a *ApexScheduler) evaluateRTCQoS(now time.Time) {
	if a.link != nil && a.link.EffectiveTransport() == "tcp" {
		return
	}
	var wakeTCP bool
	var recoverLog, degradeLog string

	a.mu.Lock()
	if !a.rtcQoSDegradedUntil.IsZero() && now.Before(a.rtcQoSDegradedUntil) {
		a.mu.Unlock()
		return
	}
	if a.rtcQoSWasDegraded {
		a.rtcQoSWasDegraded = false
		a.rtcQoSDegradedUntil = time.Time{}
		a.rtcQoSHighLossTicks = 0
		recoverLog = "[QoS] UDP QoS 冷却期结束，重新恢复 Kestrel-RTC 主通道"
	}

	lossThresh := a.rtcQoSLossThreshold
	if lossThresh <= 0 {
		lossThresh = 0.15
	}
	needTicks := a.rtcQoSConsecutiveReq
	if needTicks <= 0 {
		needTicks = 3
	}
	cooldown := a.rtcQoSCooldown
	if cooldown <= 0 {
		cooldown = 90 * time.Second
	}

	aliveSlots := 0
	impairedSlots := 0
	var worstLoss float64
	for _, sl := range a.rtcSlots {
		if sl == nil || sl.sess == nil {
			continue
		}
		select {
		case <-sl.sess.Done():
			continue
		default:
		}
		aliveSlots++
		st := sl.sess.Stats()
		hasTraffic := st.UpBytes+st.DownBytes > 16*1024 || st.ActiveStream > 0
		highLoss := hasTraffic && st.LossRate >= lossThresh
		stalled := sl.pingFails >= 2 || sl.streamFails.Load() >= 2
		if highLoss || stalled {
			impairedSlots++
			if st.LossRate > worstLoss {
				worstLoss = st.LossRate
			}
		}
	}

	if aliveSlots > 0 && impairedSlots == aliveSlots {
		a.rtcQoSHighLossTicks++
		if a.rtcQoSHighLossTicks >= needTicks {
			a.rtcQoSDegradedUntil = now.Add(cooldown)
			a.rtcQoSWasDegraded = true
			a.rtcQoSHighLossTicks = 0
			a.rtcQoSFallbackCount.Add(1)
			wakeTCP = true
			degradeLog = fmt.Sprintf("[QoS] 检测到跨网 UDP 持续高丢包/QoS 限速 (loss=%.1f%%)，自动平滑降级至 TCP-uTLS（%ds 后自动恢复探测）", worstLoss*100, int(cooldown.Seconds()))
		}
	} else {
		a.rtcQoSHighLossTicks = 0
	}
	a.mu.Unlock()

	if recoverLog != "" && a.onLog != nil {
		a.onLog("%s", recoverLog)
	}
	if degradeLog != "" && a.onLog != nil {
		a.onLog("%s", degradeLog)
	}
	if wakeTCP {
		a.wakeTCPTrack()
	}
}

func (a *ApexScheduler) activeSlotForSend(exclude *gftrtc.RTCSession) *rtcSlot {
	now := time.Now()
	a.mu.Lock()
	if !a.rtcQoSDegradedUntil.IsZero() && now.Before(a.rtcQoSDegradedUntil) {
		a.mu.Unlock()
		return nil
	}
	var best *rtcSlot
	bestCost := int(^uint(0) >> 1)
	n := len(a.rtcSlots)
	start := 0
	if n > 1 {
		start = int(a.rtcRR.Add(1)-1) % n
	}
	for i := 0; i < n; i++ {
		sl := a.rtcSlots[(start+i)%n]
		if sl == nil || sl.sess == nil || sl.sess == exclude {
			continue
		}
		select {
		case <-sl.sess.Done():
			continue
		default:
		}
		if !sl.degradedAt.IsZero() && now.Sub(sl.degradedAt) < 15*time.Second {
			continue
		}
		st := sl.sess.Stats()
		sc := st.ActiveStream
		score := slotQualityScore(st)
		// Quality-aware composite cost:
		// - Comparable paths (within ~8 pts) distribute by least-loaded round-robin striping.
		// - Clearly superior ECMP paths attract new streams away from lossy/high-RTT slots.
		cost := sc*2 + (100-score)/4
		if st.LossRate >= 0.08 {
			cost += 8
		}
		if best == nil || cost < bestCost {
			best = sl
			bestCost = cost
		}
	}
	a.mu.Unlock()
	return best
}

func (a *ApexScheduler) activeRTCForSend() *gftrtc.RTCSession {
	sl := a.activeSlotForSend(nil)
	if sl == nil {
		return nil
	}
	return sl.sess
}

func (a *ApexScheduler) isRTCHealthy(r *gftrtc.RTCSession) bool {
	if r == nil {
		return false
	}
	select {
	case <-r.Done():
		return false
	default:
	}
	now := time.Now()
	a.mu.Lock()
	healthy := false
	for _, sl := range a.rtcSlots {
		if sl != nil && sl.sess == r {
			if sl.degradedAt.IsZero() || now.Sub(sl.degradedAt) >= 15*time.Second {
				healthy = true
			}
			break
		}
	}
	a.mu.Unlock()
	return healthy
}

func (a *ApexScheduler) stickyRTCForSend(pinned *gftrtc.RTCSession) *gftrtc.RTCSession {
	if pinned != nil && a.isRTCHealthy(pinned) {
		return pinned
	}
	return a.activeRTCForSend()
}

func (a *ApexScheduler) markRTCDegraded(r *gftrtc.RTCSession, err error) {
	now := time.Now()
	a.mu.Lock()
	for _, sl := range a.rtcSlots {
		if sl != nil && sl.sess == r {
			sl.degradedAt = now
			sl.streamFails.Add(1)
			if err != nil {
				a.lastErr = err.Error()
			}
			break
		}
	}
	a.mu.Unlock()
	if a.wakeHopCh != nil {
		select {
		case a.wakeHopCh <- struct{}{}:
		default:
		}
	}
	if !a.hasHealthyRTC() {
		a.wakeTCPTrack()
	}
}

func (a *ApexScheduler) openStreamViaRTC(target string, first []byte) (DataStream, error) {
	if sl := a.activeSlotForSend(nil); sl != nil {
		probeOK := true
		if IsLowMemMode() && sl.sess.TimeSinceLastRecv() > 15*time.Second {
			if _, perr := sl.sess.ProbeRTT(1200 * time.Millisecond); perr != nil {
				a.markRTCDegraded(sl.sess, perr)
				probeOK = false
			}
		}
		if probeOK {
			st, err := sl.sess.OpenStream(target, first)
			if err == nil {
				sl.streamFails.Store(0)
				return st, nil
			}
			a.markRTCDegraded(sl.sess, err)
		}
		if alt := a.activeSlotForSend(sl.sess); alt != nil {
			st2, err2 := alt.sess.OpenStream(target, first)
			if err2 == nil {
				alt.streamFails.Store(0)
				return st2, nil
			}
			a.markRTCDegraded(alt.sess, err2)
		}
	}
	return nil, errors.New("gft: rtc track unavailable")
}

// OpenStream routes a TCP tunnel stream over the preferred track ("rtc" UDP-first or "tcp" TCP-first),
// failing over in 0ms to the secondary track if the primary track is unavailable or fails.
func (a *ApexScheduler) OpenStream(target string, first []byte) (DataStream, error) {
	if a.link.EffectiveTransport() == "tcp" {
		st, tcpErr := a.pool.OpenDataStream(target, first)
		if tcpErr == nil {
			return st, nil
		}
		if st2, rtcErr := a.openStreamViaRTC(target, first); rtcErr == nil {
			return st2, nil
		}
		return nil, tcpErr
	}
	if st, err := a.openStreamViaRTC(target, first); err == nil {
		return st, nil
	}
	return a.pool.OpenDataStream(target, first)
}

// ProbeNow executes an immediate live RTT measurement on the active transport track
// (RTC ProbeRTT or least-congested TCP in-band CmdPing) rather than returning stale cached values.
func (a *ApexScheduler) ProbeNow(ctx context.Context) (int64, string, error) {
	if a.link.EffectiveTransport() == "tcp" {
		if a.pool.Stats().ActiveConns > 0 {
			ms, err := a.pool.PingNow(ctx)
			if err == nil {
				return ms, "TCP-uTLS", nil
			}
			if sl := a.activeSlotForSend(nil); sl != nil {
				rtt, rerr := sl.sess.ProbeRTT(2500 * time.Millisecond)
				if rerr == nil {
					ms2 := max(rtt.Milliseconds(), 1)
					a.rtcRTTMs.Store(ms2)
					return ms2, "RTC-Fallback", nil
				}
			}
			return ms, "TCP-uTLS", err
		}
		if sl := a.activeSlotForSend(nil); sl != nil {
			rtt, err := sl.sess.ProbeRTT(2500 * time.Millisecond)
			if err != nil {
				return 0, "RTC-Fallback", err
			}
			ms := max(rtt.Milliseconds(), 1)
			a.rtcRTTMs.Store(ms)
			return ms, "RTC-Fallback", nil
		}
		ms, err := a.pool.PingNow(ctx)
		return ms, "TCP-uTLS", err
	}
	if sl := a.activeSlotForSend(nil); sl != nil {
		rtt, err := sl.sess.ProbeRTT(2500 * time.Millisecond)
		if err != nil {
			return 0, "RTC-First", err
		}
		ms := max(rtt.Milliseconds(), 1)
		a.rtcRTTMs.Store(ms)
		return ms, "RTC-First", nil
	}
	ms, err := a.pool.PingNow(ctx)
	return ms, "TCP-Fallback", err
}

// SchedulerUDPAssoc is a persistent virtual UDP association across RTC port hops
// and RTC<->TCP 0ms failovers, preserving the exact server-side NAT socket via ClientID.
type SchedulerUDPAssoc struct {
	sched *ApexScheduler
	id    uint16

	mu        sync.Mutex
	closed    bool
	pinnedRTC *gftrtc.RTCSession
	bySess    map[any]UDPAssociation
	last      UDPAssociation

	recvCh    chan UDPPacket
	done      chan struct{}
	closeOnce sync.Once
}

// OpenUDP allocates a resilient SchedulerUDPAssoc surviving port hops & failovers.
func (a *ApexScheduler) OpenUDP() (UDPAssociation, error) {
	select {
	case <-a.ctx.Done():
		return nil, ErrSessionClosed
	default:
	}
	a.udpMu.Lock()
	var id uint16
	for tries := 0; tries < 65535; tries++ {
		cand := uint16((a.nextAssocID.Add(1)-1)%65534) + 1
		if _, exists := a.udpAssocs[cand]; !exists {
			id = cand
			break
		}
	}
	if id == 0 {
		a.udpMu.Unlock()
		return nil, errors.New("gft: no free scheduler udp assoc id")
	}
	su := &SchedulerUDPAssoc{
		sched:  a,
		id:     id,
		bySess: make(map[any]UDPAssociation),
		recvCh: make(chan UDPPacket, 256),
		done:   make(chan struct{}),
	}
	a.udpAssocs[id] = su
	a.udpMu.Unlock()
	return su, nil
}

func (u *SchedulerUDPAssoc) ID() uint16             { return u.id }
func (u *SchedulerUDPAssoc) Recv() <-chan UDPPacket { return u.recvCh }
func (u *SchedulerUDPAssoc) Done() <-chan struct{}  { return u.done }

func (u *SchedulerUDPAssoc) bindUnderlying(sessKey any, openFn func() (UDPAssociation, error)) (UDPAssociation, error) {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil, ErrStreamClosed
	}
	if existing, ok := u.bySess[sessKey]; ok {
		select {
		case <-existing.Done():
			delete(u.bySess, sessKey)
		default:
			u.last = existing
			u.mu.Unlock()
			return existing, nil
		}
	}
	u.mu.Unlock()

	sub, err := openFn()
	if err != nil {
		return nil, err
	}

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		_ = sub.Close()
		return nil, ErrStreamClosed
	}
	if existing, ok := u.bySess[sessKey]; ok {
		select {
		case <-existing.Done():
			delete(u.bySess, sessKey)
		default:
			u.last = existing
			u.mu.Unlock()
			_ = sub.Close()
			return existing, nil
		}
	}
	u.bySess[sessKey] = sub
	u.last = sub
	u.mu.Unlock()

	go u.pumpReplies(sessKey, sub)
	return sub, nil
}

func (u *SchedulerUDPAssoc) pumpReplies(sessKey any, sub UDPAssociation) {
	for {
		select {
		case <-u.done:
			return
		case <-sub.Done():
			u.mu.Lock()
			if u.bySess[sessKey] == sub {
				delete(u.bySess, sessKey)
			}
			u.mu.Unlock()
			return
		case pkt, ok := <-sub.Recv():
			if !ok {
				return
			}
			select {
			case u.recvCh <- pkt:
			case <-u.done:
				return
			default:
			}
		}
	}
}

func (u *SchedulerUDPAssoc) getPinnedRTC() *gftrtc.RTCSession {
	u.mu.Lock()
	r := u.pinnedRTC
	u.mu.Unlock()
	return r
}

func (u *SchedulerUDPAssoc) setPinnedRTC(r *gftrtc.RTCSession) {
	u.mu.Lock()
	if !u.closed {
		u.pinnedRTC = r
	}
	u.mu.Unlock()
}

func (u *SchedulerUDPAssoc) clearPinnedRTC(r *gftrtc.RTCSession) {
	u.mu.Lock()
	if u.pinnedRTC == r {
		u.pinnedRTC = nil
	}
	u.mu.Unlock()
}

func (u *SchedulerUDPAssoc) sendViaRTC(target string, data []byte) error {
	pinned := u.getPinnedRTC()
	if r := u.sched.stickyRTCForSend(pinned); r != nil {
		if r != pinned {
			u.setPinnedRTC(r)
		}
		sub, err := u.bindUnderlying(r, func() (UDPAssociation, error) {
			return r.OpenUDPWithID(u.id)
		})
		if err == nil {
			if serr := sub.SendTo(target, data); serr == nil {
				return nil
			} else {
				u.sched.markRTCDegraded(r, serr)
				u.clearPinnedRTC(r)
			}
		} else {
			u.sched.markRTCDegraded(r, err)
			u.clearPinnedRTC(r)
		}
		// Seamless failover once to another healthy RTC track before TCP fallback.
		if r2 := u.sched.activeRTCForSend(); r2 != nil && r2 != r {
			u.setPinnedRTC(r2)
			if sub2, err2 := u.bindUnderlying(r2, func() (UDPAssociation, error) {
				return r2.OpenUDPWithID(u.id)
			}); err2 == nil {
				if serr2 := sub2.SendTo(target, data); serr2 == nil {
					return nil
				} else {
					u.sched.markRTCDegraded(r2, serr2)
					u.clearPinnedRTC(r2)
				}
			} else {
				u.sched.markRTCDegraded(r2, err2)
				u.clearPinnedRTC(r2)
			}
		}
	}
	return errors.New("gft: rtc udp track unavailable")
}

func (u *SchedulerUDPAssoc) sendViaTCP(target string, data []byte) error {
	s, err := u.sched.pool.Acquire()
	if err != nil {
		return err
	}
	sub, err := u.bindUnderlying(s, func() (UDPAssociation, error) {
		return s.OpenUDPWithID(u.id)
	})
	if err != nil {
		return err
	}
	return sub.SendTo(target, data)
}

func (u *SchedulerUDPAssoc) SendTo(target string, data []byte) error {
	select {
	case <-u.done:
		return ErrStreamClosed
	default:
	}

	if u.sched.link.EffectiveTransport() == "tcp" {
		if err := u.sendViaTCP(target, data); err == nil {
			return nil
		} else if rtcErr := u.sendViaRTC(target, data); rtcErr == nil {
			return nil
		} else {
			return err
		}
	}

	if err := u.sendViaRTC(target, data); err == nil {
		return nil
	}
	return u.sendViaTCP(target, data)
}

func (u *SchedulerUDPAssoc) Close() error {
	u.closeOnce.Do(func() {
		u.mu.Lock()
		u.closed = true
		u.pinnedRTC = nil
		subs := make([]UDPAssociation, 0, len(u.bySess))
		for k, sub := range u.bySess {
			subs = append(subs, sub)
			delete(u.bySess, k)
		}
		last := u.last
		u.last = nil
		u.mu.Unlock()

		close(u.done)

		u.sched.udpMu.Lock()
		delete(u.sched.udpAssocs, u.id)
		u.sched.udpMu.Unlock()

		closedRemote := false
		if last != nil {
			_ = last.Close()
			closedRemote = true
		}
		for _, sub := range subs {
			if sub != last {
				if !closedRemote {
					_ = sub.Close()
					closedRemote = true
				} else if rs, ok := sub.(*gftrtc.RTCUDPAssoc); ok {
					rs.CloseLocal()
				} else if ts, ok := sub.(*UDPStream); ok {
					ts.closeLocal()
				}
			}
		}
	})
	return nil
}

// Stats returns a live metrics snapshot across Kestrel-RTC and TCP-uTLS tracks.
func (a *ApexScheduler) Stats() ApexStats {
	ps := a.pool.Stats()
	a.mu.Lock()
	rUp, rDown, rFEC := a.retiredRUp, a.retiredRDown, a.retiredFEC
	rHops, rRekey := a.retiredHops, a.retiredRekey
	var rPort, rStreams, rAliveCount int
	var rtcPorts [2]int
	var srttMs, minRTTMs int64
	var anyActiveRate bool
	var sumPacing, maxLoss float64
	bestLineScore := 0
	idlePause := a.idlePauseEnabled
	idleThresh := a.idleRateThresh

	for _, sl := range a.rtcSlots {
		if sl == nil || sl.sess == nil {
			continue
		}
		st := sl.sess.Stats()
		rUp += st.UpBytes
		rDown += st.DownBytes
		rFEC += st.FECRecovered
		rHops += st.HopCount
		rRekey += st.RekeyCount
		select {
		case <-sl.sess.Done():
		default:
			rAliveCount++
			if sc := slotQualityScore(st); sc > bestLineScore {
				bestLineScore = sc
			}
			if rPort == 0 {
				rPort = st.RemotePort
			}
			if sl.channelIdx == 1 && rtcPorts[0] == 0 {
				rtcPorts[0] = st.RemotePort
			} else if sl.channelIdx == 2 && rtcPorts[1] == 0 {
				rtcPorts[1] = st.RemotePort
			} else if rtcPorts[0] == 0 {
				rtcPorts[0] = st.RemotePort
			} else if rtcPorts[1] == 0 {
				rtcPorts[1] = st.RemotePort
			}
			if srttMs == 0 || (st.SRTTMs > 0 && st.SRTTMs < srttMs) {
				srttMs = st.SRTTMs
			}
			if minRTTMs == 0 || (st.MinRTTMs > 0 && st.MinRTTMs < minRTTMs) {
				minRTTMs = st.MinRTTMs
			}
			if st.Rate30sBps >= idleThresh {
				anyActiveRate = true
			}
			rStreams += st.ActiveStream
			sumPacing += st.PacingMbps
			if st.LossRate > maxLoss {
				maxLoss = st.LossRate
			}
		}
	}
	for _, dl := range a.drainingSlots {
		if dl == nil || dl.sess == nil {
			continue
		}
		st := dl.sess.Stats()
		rUp += st.UpBytes
		rDown += st.DownBytes
		rFEC += st.FECRecovered
		rHops += st.HopCount
		rRekey += st.RekeyCount
		rStreams += st.ActiveStream
	}
	lErr := a.lastErr
	qosDegraded := !a.rtcQoSDegradedUntil.IsZero() && time.Now().Before(a.rtcQoSDegradedUntil)
	a.mu.Unlock()
	deadPorts := a.ecmp.DeadCount(time.Now())

	_, _, hasHop := a.link.ParseHopRange()
	hopState := "Offline"
	if rAliveCount > 0 {
		if !hasHop {
			hopState = "Fixed"
		} else if idlePause && !anyActiveRate {
			hopState = "Paused(Idle)"
		} else {
			hopState = "Active"
		}
	}

	if lErr == "" {
		lErr = ps.LastErr
	}
	rRTT := a.rtcRTTMs.Load()
	tRTT := ps.RTTMs
	mode := "Starting"
	bestRTT := tRTT
	conns := ps.ActiveConns + ps.DrainingConns + rAliveCount
	rAlive := rAliveCount > 0
	if a.link.EffectiveTransport() == "tcp" {
		if ps.ActiveConns > 0 {
			mode = "TCP-uTLS"
		} else if rAlive {
			mode = "RTC-Fallback"
			if rRTT > 0 {
				bestRTT = rRTT
			}
		}
	} else {
		if rAlive && a.activeRTCForSend() != nil {
			mode = "RTC-First"
			if rRTT > 0 {
				bestRTT = rRTT
			}
		} else if ps.ActiveConns > 0 {
			if qosDegraded {
				mode = "TCP-QoS-Fallback"
			} else {
				mode = "TCP-Fallback"
			}
		}
	}

	return ApexStats{
		Mode:             mode,
		RTCConnected:     rAlive,
		RTCPort:          rPort,
		RTCPorts:         rtcPorts,
		RTCRTTMs:         rRTT,
		SRTTMs:           srttMs,
		MinRTTMs:         minRTTMs,
		TCPRTTMs:         tRTT,
		RTTMs:            bestRTT,
		FECRecovered:     rFEC,
		HopCount:         rHops,
		HopState:         hopState,
		RekeyCount:       rRekey,
		LossRate:         maxLoss,
		PacingMbps:       sumPacing,
		ActiveConns:      conns,
		ActiveStreams:    ps.ActiveStreams + rStreams,
		QoSDegraded:      qosDegraded,
		QoSFallbackCount: a.rtcQoSFallbackCount.Load(),
		LineScore:        bestLineScore,
		DeadPortCount:    deadPorts,
		ECMPAdoptions:    a.ecmpAdoptions.Load(),
		TotalUp:          ps.TotalUp + rUp,
		TotalDown:        ps.TotalDown + rDown,
		LastErr:          lErr,
	}
}

// Close shuts down Kestrel-RTC striped sessions, UDP associations, and TCP SessionPool cleanly.
func (a *ApexScheduler) Close() {
	a.loopMu.Lock()
	a.closed = true
	a.cancel()
	a.loopMu.Unlock()

	a.udpMu.Lock()
	assocs := make([]*SchedulerUDPAssoc, 0, len(a.udpAssocs))
	for _, u := range a.udpAssocs {
		assocs = append(assocs, u)
	}
	a.udpMu.Unlock()
	for _, u := range assocs {
		_ = u.Close()
	}

	a.mu.Lock()
	for _, sl := range a.rtcSlots {
		if sl != nil && sl.sess != nil {
			sl.sess.Close()
			st := sl.sess.Stats()
			a.retiredRUp += st.UpBytes
			a.retiredRDown += st.DownBytes
			a.retiredFEC += st.FECRecovered
			a.retiredHops += st.HopCount
			a.retiredRekey += st.RekeyCount
		}
	}
	a.rtcSlots = nil
	for _, dl := range a.drainingSlots {
		if dl != nil && dl.sess != nil {
			dl.sess.Close()
			st := dl.sess.Stats()
			a.retiredRUp += st.UpBytes
			a.retiredRDown += st.DownBytes
			a.retiredFEC += st.FECRecovered
			a.retiredHops += st.HopCount
			a.retiredRekey += st.RekeyCount
		}
	}
	a.drainingSlots = nil
	a.mu.Unlock()
	a.pool.Close()
	a.wg.Wait()
}
