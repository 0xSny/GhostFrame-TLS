package gft

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"

	"ghostframe/internal/gftrtc"
)

const (
	ecmpDeadBaseCooldown = 3 * time.Minute
	ecmpDeadMaxCooldown  = 15 * time.Minute
	ecmpScoreFreshTTL    = 10 * time.Minute
	ecmpMaxScoreEntries  = 256

	ecmpDefaultTrialBaseWait = 20 * time.Second
	ecmpDefaultTrialMaxWait  = 5 * time.Minute
	ecmpDefaultTrialProbes   = 4
	ecmpDefaultProbeInterval = 80 * time.Millisecond
	ecmpDefaultProbeTimeout  = 800 * time.Millisecond
	ecmpPromoteScoreMargin   = 8
	ecmpDrainMaxAge          = 30 * time.Second
)

// ComputeLineScore calculates a 0..100 path health score from RTT, queueing inflation, and loss rate.
// 15ms of RTT deducts 1 point, 10ms of queueing inflation (SRTT - MinRTT) deducts 1 point,
// and 1% packet loss deducts 1.5 points.
func ComputeLineScore(srttMs, minRTTMs int64, lossRate float64) int {
	if srttMs < 0 {
		srttMs = 0
	}
	if minRTTMs < 0 {
		minRTTMs = 0
	}
	if lossRate < 0 {
		lossRate = 0
	}
	if lossRate > 1 {
		lossRate = 1
	}

	penalty := float64(srttMs) / 15.0
	if minRTTMs > 0 && srttMs > minRTTMs {
		penalty += float64(srttMs-minRTTMs) / 10.0
	}
	penalty += lossRate * 150.0

	score := int(math.Round(100.0 - penalty))
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func slotQualityScore(st gftrtc.SessionStats) int {
	rtt := st.SRTTMs
	if rtt <= 0 {
		rtt = st.RTTMs
	}
	return ComputeLineScore(rtt, st.MinRTTMs, st.LossRate)
}

type deadPortRecord struct {
	until   time.Time
	strikes int
}

type portQualityRecord struct {
	ewmaRTTMs float64
	ewmaLoss  float64
	score     int
	samples   int
	updatedAt time.Time
}

// ecmpPortTracker maintains dead-port quarantine and per-port ECMP quality scores
// so port selection avoids blackholed/throttled ports and prefers cleaner paths.
type ecmpPortTracker struct {
	mu       sync.Mutex
	dead     map[int]deadPortRecord
	scores   map[int]portQualityRecord
	deadBase time.Duration
	deadMax  time.Duration
	scoreTTL time.Duration
}

func newECMPPortTracker() *ecmpPortTracker {
	return &ecmpPortTracker{
		dead:     make(map[int]deadPortRecord),
		scores:   make(map[int]portQualityRecord),
		deadBase: ecmpDeadBaseCooldown,
		deadMax:  ecmpDeadMaxCooldown,
		scoreTTL: ecmpScoreFreshTTL,
	}
}

// MarkDead quarantines port with exponential backoff (3m -> 6m -> 12m -> 15m).
func (t *ecmpPortTracker) MarkDead(port int, now time.Time) {
	if t == nil || port <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.dead[port]
	rec.strikes++
	shift := rec.strikes - 1
	if shift > 4 {
		shift = 4
	}
	dur := t.deadBase << shift
	if dur > t.deadMax {
		dur = t.deadMax
	}
	rec.until = now.Add(dur)
	t.dead[port] = rec
	if len(t.dead) > ecmpMaxScoreEntries {
		t.gcLocked(now)
	}
}

// IsDead reports whether port is currently quarantined.
func (t *ecmpPortTracker) IsDead(port int, now time.Time) bool {
	if t == nil || port <= 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rec, ok := t.dead[port]
	if !ok {
		return false
	}
	if !now.Before(rec.until) {
		delete(t.dead, port)
		return false
	}
	return true
}

// DeadCount returns the number of currently quarantined ports.
func (t *ecmpPortTracker) DeadCount(now time.Time) int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for p, rec := range t.dead {
		if now.Before(rec.until) {
			n++
		} else {
			delete(t.dead, p)
		}
	}
	return n
}

// RecordQuality clears any dead quarantine for port, updates its EWMA metrics, and returns its 0..100 score.
func (t *ecmpPortTracker) RecordQuality(port int, rttMs int64, lossRate float64, now time.Time) int {
	if t == nil || port <= 0 {
		return ComputeLineScore(rttMs, rttMs, lossRate)
	}
	if rttMs < 1 {
		rttMs = 1
	}
	if lossRate < 0 {
		lossRate = 0
	}
	if lossRate > 1 {
		lossRate = 1
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.dead, port)

	rec, exists := t.scores[port]
	if !exists || now.Sub(rec.updatedAt) > t.scoreTTL {
		rec.ewmaRTTMs = float64(rttMs)
		rec.ewmaLoss = lossRate
		rec.samples = 1
	} else {
		rec.ewmaRTTMs = rec.ewmaRTTMs*0.7 + float64(rttMs)*0.3
		rec.ewmaLoss = rec.ewmaLoss*0.7 + lossRate*0.3
		rec.samples++
	}
	rec.score = ComputeLineScore(int64(math.Round(rec.ewmaRTTMs)), int64(math.Round(rec.ewmaRTTMs)), rec.ewmaLoss)
	rec.updatedAt = now
	t.scores[port] = rec

	if len(t.scores) > ecmpMaxScoreEntries {
		t.gcLocked(now)
	}
	return rec.score
}

// ResetOnWake clears all dead-port quarantines (called after OS wake or network switch).
func (t *ecmpPortTracker) ResetOnWake() {
	if t == nil {
		return
	}
	t.mu.Lock()
	clear(t.dead)
	t.mu.Unlock()
}

func (t *ecmpPortTracker) gcLocked(now time.Time) {
	for p, rec := range t.dead {
		if !now.Before(rec.until) {
			delete(t.dead, p)
		}
	}
	for p, rec := range t.scores {
		if now.Sub(rec.updatedAt) > t.scoreTTL {
			delete(t.scores, p)
		}
	}
	// If still above cap, evict oldest entries.
	if len(t.scores) > ecmpMaxScoreEntries {
		type item struct {
			p  int
			at time.Time
		}
		all := make([]item, 0, len(t.scores))
		for p, rec := range t.scores {
			all = append(all, item{p: p, at: rec.updatedAt})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
		drop := len(all) - ecmpMaxScoreEntries/2
		for i := 0; i < drop; i++ {
			delete(t.scores, all[i].p)
		}
	}
}

// PickPort selects a candidate destination port within l.HopRange (or l.Port if fixed),
// avoiding quarantined dead ports and active exclude ports whenever possible.
func (t *ecmpPortTracker) PickPort(l *Link, exclude map[int]bool, now time.Time) int {
	if l == nil {
		return 0
	}
	lo, hi, ok := l.ParseHopRange()
	if !ok {
		return l.Port
	}
	span := hi - lo + 1
	if span <= 1 {
		return lo
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	isDead := func(p int) bool {
		rec, exists := t.dead[p]
		if !exists {
			return false
		}
		if !now.Before(rec.until) {
			delete(t.dead, p)
			return false
		}
		return true
	}

	// Small range (<= 128 ports): exact enumeration prevents collisions and guarantees dead-port avoidance.
	if span <= 128 {
		cands := make([]int, 0, span)
		var knownGood []int
		for p := lo; p <= hi; p++ {
			if isDead(p) || exclude[p] {
				continue
			}
			cands = append(cands, p)
			if rec, exists := t.scores[p]; exists && now.Sub(rec.updatedAt) <= t.scoreTTL && rec.score >= 82 {
				knownGood = append(knownGood, p)
			}
		}
		if len(knownGood) > 0 && randRange(0, 3) == 0 {
			return knownGood[randRange(0, len(knownGood)-1)]
		}
		if len(cands) > 0 {
			return cands[randRange(0, len(cands)-1)]
		}
		// All non-excluded ports are dead: try any non-dead port before breaking quarantine.
		for p := lo; p <= hi; p++ {
			if !isDead(p) {
				cands = append(cands, p)
			}
		}
		if len(cands) > 0 {
			return cands[randRange(0, len(cands)-1)]
		}
		// Every port in range is quarantined (e.g. transient total outage): pick oldest-quarantined port.
		bestPort := lo
		var earliest time.Time
		for p := lo; p <= hi; p++ {
			rec := t.dead[p]
			if earliest.IsZero() || rec.until.Before(earliest) {
				earliest = rec.until
				bestPort = p
			}
		}
		return bestPort
	}

	// Large range (> 128 ports): bounded random draws with occasional exploitation of proven high-score ports.
	if randRange(0, 3) == 0 {
		var knownGood []int
		for p, rec := range t.scores {
			if p < lo || p > hi || exclude[p] || isDead(p) {
				continue
			}
			if now.Sub(rec.updatedAt) <= t.scoreTTL && rec.score >= 82 {
				knownGood = append(knownGood, p)
			}
		}
		if len(knownGood) > 0 {
			return knownGood[randRange(0, len(knownGood)-1)]
		}
	}

	for i := 0; i < 24; i++ {
		p := randRange(lo, hi)
		if !isDead(p) && !exclude[p] {
			return p
		}
	}
	for i := 0; i < 8; i++ {
		p := randRange(lo, hi)
		if !isDead(p) {
			return p
		}
	}
	return randRange(lo, hi)
}

func (a *ApexScheduler) activePortsLocked() map[int]bool {
	out := make(map[int]bool, len(a.rtcSlots))
	for _, sl := range a.rtcSlots {
		if sl == nil || sl.sess == nil {
			continue
		}
		if p := sl.sess.RemotePort(); p > 0 {
			out[p] = true
		}
	}
	return out
}

func (a *ApexScheduler) pickCandidatePort(extraExclude ...int) int {
	now := time.Now()
	a.mu.Lock()
	excl := a.activePortsLocked()
	a.mu.Unlock()
	for _, p := range extraExclude {
		if p > 0 {
			excl[p] = true
		}
	}
	return a.ecmp.PickPort(a.link, excl, now)
}

// SetECMPPolicyForTest configures ECMP trial exploration intervals and probe parameters for unit tests.
func (a *ApexScheduler) SetECMPPolicyForTest(enabled bool, baseWait time.Duration, probes int, probeInterval, probeTimeout time.Duration) {
	a.mu.Lock()
	a.ecmpEnabled = enabled
	if baseWait > 0 {
		a.ecmpTrialBaseWait = baseWait
	}
	if probes > 0 {
		a.ecmpTrialProbes = probes
	}
	if probeInterval > 0 {
		a.ecmpProbeInterval = probeInterval
	}
	if probeTimeout > 0 {
		a.ecmpProbeTimeout = probeTimeout
	}
	a.ecmpNextTrialAt = time.Time{}
	a.ecmpTrialDraws = 0
	a.mu.Unlock()
}

// ECMPAdoptions returns the total count of ECMP trial flows adopted over inferior active paths.
func (a *ApexScheduler) ECMPAdoptions() uint64 {
	return a.ecmpAdoptions.Load()
}

func (a *ApexScheduler) ecmpTrialWaitLocked(draws int) time.Duration {
	base := a.ecmpTrialBaseWait
	if base <= 0 {
		base = ecmpDefaultTrialBaseWait
	}
	maxW := ecmpDefaultTrialMaxWait
	if base > maxW {
		maxW = base
	}
	w := time.Duration(draws+1) * base
	if w > maxW {
		w = maxW
	}
	return w
}

// maybeLaunchECMPTrial schedules a non-disruptive background ECMP trial flow when traffic is active
// and the adaptive trial interval has elapsed.
func (a *ApexScheduler) maybeLaunchECMPTrial(now time.Time) {
	if a.link == nil || a.link.EffectiveTransport() == "tcp" {
		return
	}
	if a.ecmpTrialRunning.Load() {
		return
	}

	_, _, hasHop := a.link.ParseHopRange()

	a.mu.Lock()
	if !a.ecmpEnabled || a.closed || len(a.rtcSlots) == 0 {
		a.mu.Unlock()
		return
	}
	if !a.rtcQoSDegradedUntil.IsZero() && now.Before(a.rtcQoSDegradedUntil) {
		a.mu.Unlock()
		return
	}

	worstScore := 101
	var worstLoss float64
	hasActiveTraffic := false
	for _, sl := range a.rtcSlots {
		if sl == nil || sl.sess == nil {
			continue
		}
		select {
		case <-sl.sess.Done():
			continue
		default:
		}
		st := sl.sess.Stats()
		if st.ActiveStream > 0 || st.Rate30sBps > 0 {
			hasActiveTraffic = true
		}
		sc := slotQualityScore(st)
		if sc < worstScore {
			worstScore = sc
		}
		if st.LossRate > worstLoss {
			worstLoss = st.LossRate
		}
	}
	if worstScore > 100 {
		a.mu.Unlock()
		return
	}

	// Never waste probe packets when completely idle unless a slot is severely impaired.
	if !hasActiveTraffic && worstLoss < 0.05 {
		a.mu.Unlock()
		return
	}
	// On a single-port server (no HopRange), only explore fresh source ports when current path is degraded.
	if !hasHop && worstLoss < 0.04 && worstScore >= 82 {
		a.mu.Unlock()
		return
	}
	// In low-memory mode, stay conservative unless current path shows real packet loss.
	if IsLowMemMode() && worstLoss < 0.05 {
		a.mu.Unlock()
		return
	}

	baseWait := a.ecmpTrialBaseWait
	if baseWait <= 0 {
		baseWait = ecmpDefaultTrialBaseWait
	}
	if a.ecmpNextTrialAt.IsZero() {
		a.ecmpNextTrialAt = now.Add(baseWait)
		a.mu.Unlock()
		return
	}
	// Accelerate exploration when the worst active slot is experiencing noticeable loss or high latency.
	effectiveDue := a.ecmpNextTrialAt
	if worstLoss >= 0.04 || worstScore <= 75 {
		accel := a.ecmpLastTrialAt.Add(baseWait)
		if !a.ecmpLastTrialAt.IsZero() && accel.Before(effectiveDue) {
			effectiveDue = accel
		}
	}
	if now.Before(effectiveDue) {
		a.mu.Unlock()
		return
	}

	if !a.ecmpTrialRunning.CompareAndSwap(false, true) {
		a.mu.Unlock()
		return
	}
	a.ecmpLastTrialAt = now
	a.mu.Unlock()

	a.launchLoop(func() {
		defer a.wg.Done()
		defer a.ecmpTrialRunning.Store(false)
		a.runECMPTrial()
	})
}

func (a *ApexScheduler) runECMPTrial() {
	now := time.Now()
	a.mu.Lock()
	probes := a.ecmpTrialProbes
	if probes <= 0 {
		probes = ecmpDefaultTrialProbes
	}
	probeInterval := a.ecmpProbeInterval
	if probeInterval <= 0 {
		probeInterval = ecmpDefaultProbeInterval
	}
	probeTimeout := a.ecmpProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = ecmpDefaultProbeTimeout
	}
	excl := a.activePortsLocked()
	dialFn := a.rtcDialFn
	poolN := len(a.rtcSlots)
	a.mu.Unlock()

	if dialFn == nil || poolN == 0 {
		return
	}

	candPort := a.ecmp.PickPort(a.link, excl, now)
	if candPort <= 0 {
		candPort = a.link.Port
	}

	scaledLink := *a.link
	scaledLink.UpMbps = SplitBandwidthMbps(int(a.upMbps.Load()), poolN)
	scaledLink.DownMbps = SplitBandwidthMbps(int(a.downMbps.Load()), poolN)

	dialTimeout := 2500 * time.Millisecond
	if probeTimeout*3 < dialTimeout && probeTimeout*3 >= 400*time.Millisecond {
		dialTimeout = probeTimeout * 3
	}
	dialCtx, cancel := context.WithTimeout(a.ctx, dialTimeout)
	sess, hsRTT, err := dialFn(dialCtx, &scaledLink, a.ps, candPort, dialTimeout)
	cancel()
	if err != nil {
		if a.ctx.Err() == nil {
			a.ecmp.MarkDead(candPort, time.Now())
			a.mu.Lock()
			a.ecmpTrialDraws++
			a.ecmpNextTrialAt = time.Now().Add(a.ecmpTrialWaitLocked(a.ecmpTrialDraws))
			a.mu.Unlock()
		}
		return
	}

	// Measure bidirectional RTT, jitter, and probe loss on this exact (srcPort, dstPort) ECMP 5-tuple.
	rtts := make([]int64, 0, probes)
	failed := 0
	for i := 0; i < probes; i++ {
		if i > 0 {
			timer := time.NewTimer(probeInterval)
			select {
			case <-a.ctx.Done():
				timer.Stop()
				sess.Close()
				return
			case <-sess.Done():
				timer.Stop()
				failed += probes - i
				goto evalTrial
			case <-timer.C:
			}
		}
		rtt, perr := sess.ProbeRTT(probeTimeout)
		if perr != nil {
			failed++
			continue
		}
		ms := rtt.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		rtts = append(rtts, ms)
	}

evalTrial:
	evalNow := time.Now()
	trialLoss := float64(failed) / float64(probes)
	if len(rtts) == 0 || trialLoss >= 0.50 {
		sess.Close()
		a.ecmp.MarkDead(candPort, evalNow)
		a.mu.Lock()
		a.ecmpTrialDraws++
		a.ecmpNextTrialAt = evalNow.Add(a.ecmpTrialWaitLocked(a.ecmpTrialDraws))
		a.mu.Unlock()
		return
	}

	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	minRTT := rtts[0]
	medRTT := rtts[len(rtts)/2]
	if hsMs := hsRTT.Milliseconds(); hsMs > 0 && hsMs < minRTT {
		minRTT = hsMs
	}
	// Blend probe loss with any observed transport loss on the trial session itself.
	if stLoss := sess.Stats().LossRate; stLoss > trialLoss {
		trialLoss = stLoss
	}
	trialScore := ComputeLineScore(medRTT, minRTT, trialLoss)
	a.ecmp.RecordQuality(candPort, medRTT, trialLoss, evalNow)

	// Compare trial against the worst active slot.
	var oldSlot *rtcSlot
	var oldPort, oldScore, adoptedCh int
	adopted := false

	a.mu.Lock()
	if !a.closed && a.ctx.Err() == nil && len(a.rtcSlots) > 0 {
		worstIdx := -1
		worstScore := 101
		var worstLoss float64
		for i, sl := range a.rtcSlots {
			if sl == nil || sl.sess == nil {
				continue
			}
			select {
			case <-sl.sess.Done():
				continue
			default:
			}
			st := sl.sess.Stats()
			sc := slotQualityScore(st)
			// Prefer replacing a degraded slot first.
			if !sl.degradedAt.IsZero() && evalNow.Sub(sl.degradedAt) < 15*time.Second {
				sc -= 25
				if sc < 0 {
					sc = 0
				}
			}
			if worstIdx < 0 || sc < worstScore {
				worstIdx = i
				worstScore = sc
				worstLoss = st.LossRate
			}
		}

		if worstIdx >= 0 {
			clearlyBetter := trialScore >= worstScore+ecmpPromoteScoreMargin ||
				(worstLoss >= 0.05 && trialLoss <= worstLoss-0.03 && trialScore > worstScore)
			if clearlyBetter {
				oldSlot = a.rtcSlots[worstIdx]
				oldPort = oldSlot.sess.RemotePort()
				oldScore = worstScore
				adoptedCh = oldSlot.channelIdx
				if adoptedCh <= 0 {
					adoptedCh = worstIdx + 1
				}

				chTag := adoptedCh
				sess.SetOnRekey(func(epoch uint32) {
					if a.onLog != nil {
						a.onLog("[RTC#%d] Key rotated cleanly (epoch=%d)", chTag, epoch)
					}
				})
				newSlot := &rtcSlot{
					channelIdx: adoptedCh,
					sess:       sess,
					createdAt:  evalNow,
					lastHopAt:  evalNow,
					maxAge:     a.randomHopAge(),
				}
				if adoptedCh == 2 && a.hopStagger > 0 {
					newSlot.maxAge += a.hopStagger
				}
				a.rtcSlots[worstIdx] = newSlot
				oldSlot.drainingSince = evalNow
				a.drainingSlots = append(a.drainingSlots, oldSlot)
				a.ecmpTrialDraws = 0
				a.ecmpNextTrialAt = evalNow.Add(a.ecmpTrialWaitLocked(0))
				adopted = true
			}
		}
	}
	if !adopted {
		a.ecmpTrialDraws++
		a.ecmpNextTrialAt = evalNow.Add(a.ecmpTrialWaitLocked(a.ecmpTrialDraws))
	}
	a.mu.Unlock()

	if !adopted {
		sess.Close()
		return
	}

	a.ecmpAdoptions.Add(1)
	a.rtcRTTMs.Store(medRTT)
	if up := int(a.upMbps.Load()); up > 0 {
		a.UpdateBandwidth(up, int(a.downMbps.Load()))
	}
	if a.onLog != nil {
		a.onLog("[RTC#%d] ECMP trial adopted better path (UDP :%d -> :%d, score %d -> %d, rtt=%dms, loss=%.1f%%)",
			adoptedCh, oldPort, candPort, oldScore, trialScore, medRTT, trialLoss*100)
	}
	// If the replaced slot has zero active streams and zero active UDP assocs, close it right away.
	if oldSlot != nil && oldSlot.sess != nil && oldSlot.sess.NumStreams() == 0 && oldSlot.sess.ActiveUDPCount() == 0 {
		oldSlot.sess.Close()
	}
}
