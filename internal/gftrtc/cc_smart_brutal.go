package gftrtc

import (
	mrand "math/rand/v2"
	"runtime"
	"sync"
	"time"
)

const (
	ccInitialAutoBps        = 12_000_000.0 / 8.0  // 12 Mbps initial client Auto-Probe floor
	ccServerInitialAutoBps  = 24_000_000.0 / 8.0  // 24 Mbps initial server downlink Auto-Probe floor (faster high-BDP warmup)
	ccMinRateBps            = 2_000_000.0 / 8.0   // 2 Mbps absolute floor (prevents ~160 KB/s interactive collapse)
	ccClientMaxAutoBps      = 60_000_000.0 / 8.0  // 60 Mbps client Auto-Probe uplink cap (prevents broadband policing amplification)
	ccMaxAutoBps            = 600_000_000.0 / 8.0 // 600 Mbps server downlink Auto-Probe sanity cap
	ccPolicingLossWall      = 0.10                // >10% loss under client Auto-Probe signals physical uplink policing ceiling
	ccMaxBurstPackets       = 24                  // server burst cap strictly below Linux fq default flow_limit (100p)
	ccClientMaxBurstPackets = 48                  // client burst cap avoids Windows/mobile timer-tick clipping
)

type ccState uint8

const (
	ccSlowStart ccState = iota
	ccCruise
	ccProbeUp
	ccDrain
)

// SmartBrutalCC implements latency-gradient dual-zone Smart-Brutal congestion control
// paired with a 60fps jittered video-frame micro-burst pacer.
type SmartBrutalCC struct {
	mu sync.Mutex

	isClient  bool
	targetBps float64 // >0 if user/node configured explicit Mbps target; 0 = Auto-Probe
	state     ccState
	baseRate  float64 // current uncompensated base bytes/sec
	bEst      float64 // estimated physical bottleneck bytes/sec

	lastRho       float64
	lastLossRate  float64
	lastRoundAt   time.Time
	lastBackoffAt time.Time
	rttRounds     int
	highRhoRounds int

	roundBytes   int64
	roundStart   time.Time
	peakDelivery float64

	// Unbuffered policer detection state (Auto-Probe mode)
	policerActive      bool
	policerCeilingBps  float64
	policerBackoffExp  int
	policerStrikeCount int
	probeRounds        int
	cleanCruiseRounds  int
	cleanProbeStreak   int
	prevRoundRate      float64
	prevRoundGoodput   float64
	prevRoundLoss      float64
	probeBaseGoodput   float64
	probeBaseLoss      float64

	// 60fps micro-burst pacer state
	sliceDur      time.Duration
	sliceNextAt   time.Time
	lastTokenAt   time.Time
	tokenBudget   float64
	maxBurstCap   float64
	frameOuterCap int
}

// NewSmartBrutalCC creates a Smart-Brutal controller. targetMbps == 0 enables Auto-Probe.
func NewSmartBrutalCC(targetMbps int) *SmartBrutalCC {
	return NewSmartBrutalCCForRole(targetMbps, false)
}

// NewSmartBrutalCCForRole creates a Smart-Brutal controller tailored for client uplink or server downlink.
func NewSmartBrutalCCForRole(targetMbps int, isClient bool) *SmartBrutalCC {
	now := time.Now()
	initBps := ccInitialAutoBps
	if !isClient {
		initBps = ccServerInitialAutoBps
	}
	c := &SmartBrutalCC{
		isClient:    isClient,
		state:       ccSlowStart,
		baseRate:    initBps,
		bEst:        initBps,
		lastRho:     1.0,
		lastRoundAt: now,
		roundStart:  now,
		sliceDur:    randomFrameSlice(),
		sliceNextAt: now,
		lastTokenAt: now,
	}
	c.SetTargetMbps(targetMbps)
	c.refillFrameSliceLocked(now)
	return c
}

// SetClientMode configures whether Auto-Probe enforces client uplink safety limits.
func (c *SmartBrutalCC) SetClientMode(isClient bool) {
	c.mu.Lock()
	c.isClient = isClient
	if c.targetBps == 0 {
		capBps := c.maxAutoBpsLocked()
		if c.baseRate > capBps {
			c.baseRate = capBps
		}
		if c.bEst > capBps {
			c.bEst = capBps
		}
	}
	c.mu.Unlock()
}

func (c *SmartBrutalCC) maxAutoBpsLocked() float64 {
	if c.isClient {
		return ccClientMaxAutoBps
	}
	return ccMaxAutoBps
}

func randomFrameSlice() time.Duration {
	return time.Duration(12+mrand.IntN(5)) * time.Millisecond // 12ms..16ms (~60-83fps)
}

// SetTargetMbps dynamically updates the target pacing bandwidth (0 = Auto-Probe).
func (c *SmartBrutalCC) SetTargetMbps(mbps int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if mbps <= 0 {
		c.targetBps = 0
		if c.baseRate < ccInitialAutoBps {
			c.baseRate = ccInitialAutoBps
		}
		return
	}
	c.targetBps = float64(mbps) * 1_000_000.0 / 8.0
	c.baseRate = c.targetBps
	c.bEst = c.targetBps
	c.state = ccCruise
	c.resetPolicerStateLocked()
}

func (c *SmartBrutalCC) resetPolicerStateLocked() {
	c.policerActive = false
	c.policerCeilingBps = 0
	c.policerBackoffExp = 0
	c.policerStrikeCount = 0
	c.probeRounds = 0
	c.cleanCruiseRounds = 0
	c.cleanProbeStreak = 0
	c.prevRoundRate = 0
	c.prevRoundGoodput = 0
	c.prevRoundLoss = 0
	c.probeBaseGoodput = 0
	c.probeBaseLoss = 0
}

// PolicerActive reports whether Auto-Probe currently holds a detected unbuffered policer ceiling.
func (c *SmartBrutalCC) PolicerActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policerActive
}

// TargetMbps returns the configured target Mbps (0 if Auto-Probe).
func (c *SmartBrutalCC) TargetMbps() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.targetBps <= 0 {
		return 0
	}
	return int((c.targetBps*8.0)/1_000_000.0 + 0.5)
}

// OnFeedback updates latency gradient rho = SRTT / minRTT, delivery rate, and Zone A/B decisions.
func (c *SmartBrutalCC) OnFeedback(ackedBytes int, lossRate float64, srtt, minRTT time.Duration, ptoCount int, now time.Time) {
	c.OnFeedbackOWD(ackedBytes, lossRate, srtt, minRTT, 0, false, ptoCount, now)
}

// OnFeedbackOWD updates delay gradient using forward one-way queueing delay when hasOWD is true
// (decoupling reverse-path RTT inflation), and distinguishes unbuffered policers from random loss.
func (c *SmartBrutalCC) OnFeedbackOWD(ackedBytes int, lossRate float64, srtt, minRTT, owdQueue time.Duration, hasOWD bool, ptoCount int, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.lastLossRate = lossRate
	if minRTT <= 0 {
		minRTT = srtt
	}
	if minRTT <= 0 {
		minRTT = 20 * time.Millisecond
	}
	var queueDelta time.Duration
	var rho float64
	if hasOWD {
		if owdQueue < 0 {
			owdQueue = 0
		}
		queueDelta = owdQueue
		rho = float64(minRTT+owdQueue) / float64(minRTT)
	} else {
		queueDelta = srtt - minRTT
		rho = float64(srtt) / float64(minRTT)
	}
	if rho < 1.0 {
		rho = 1.0
	}
	c.lastRho = rho

	if ackedBytes > 0 {
		c.roundBytes += int64(ackedBytes)
	}

	roundDur := srtt
	if roundDur < 25*time.Millisecond {
		roundDur = 25 * time.Millisecond
	}

	// Zone B: Real physical queue congestion (rho > 1.65 with >=25ms queuing delta, or >=3 consecutive PTOs) -> smooth 0.80 backoff
	if (rho > 1.65 && queueDelta >= 25*time.Millisecond) || ptoCount >= 3 {
		if now.Sub(c.lastBackoffAt) >= roundDur {
			c.state = ccDrain
			c.baseRate *= 0.80
			if c.baseRate < ccMinRateBps {
				c.baseRate = ccMinRateBps
			}
			if c.targetBps == 0 && c.bEst > c.baseRate*1.25 {
				c.bEst = c.baseRate * 1.15
			}
			c.lastBackoffAt = now
		}
		return
	}

	// Recover out of Drain once queue clears cleanly (rho < 1.25 or queueDelta < 12ms)
	if c.state == ccDrain {
		if rho < 1.25 || queueDelta < 12*time.Millisecond {
			c.state = ccCruise
			if c.targetBps > 0 {
				c.baseRate = c.targetBps * 0.90
			} else {
				c.baseRate = c.bEst * 0.95
			}
			c.lastRoundAt = now
			c.roundStart = now
			c.roundBytes = 0
		}
		return
	}

	// Explicit target mode: hold baseRate near targetBps when not physically congested
	if c.targetBps > 0 {
		if (rho <= 1.35 || queueDelta < 15*time.Millisecond) && c.baseRate < c.targetBps {
			c.baseRate = c.targetBps
		}
		return
	}

	// Auto-Probe mode (targetBps == 0): advance RTT pacing state once per round
	if now.Sub(c.lastRoundAt) < roundDur {
		return
	}
	sentRate := c.effectiveRateLocked()
	elapsedSec := now.Sub(c.roundStart).Seconds()
	var rawGoodput float64
	var deliveryBps float64
	if elapsedSec > 0 && c.roundBytes > 0 {
		rawGoodput = float64(c.roundBytes) / elapsedSec
		if (c.isClient && lossRate > ccPolicingLossWall) || (c.policerActive && c.state != ccProbeUp) {
			// Above 10% loss in client Auto-Probe or under an active policer ceiling, measure actual goodput only without 1/(1-loss) amplification.
			deliveryBps = rawGoodput
		} else {
			// Reconstruct pre-loss send capacity smoothly up to 45% loss (server tolerates cross-border random QoS drops).
			lossCap := lossRate
			if lossCap > 0.45 {
				lossCap = 0.45
			}
			deliveryBps = rawGoodput / (1.0 - lossCap)
		}
		if deliveryBps > c.peakDelivery {
			c.peakDelivery = deliveryBps
		}
	}
	c.lastRoundAt = now
	c.roundStart = now
	c.roundBytes = 0
	defer func() {
		c.prevRoundRate = sentRate
		c.prevRoundGoodput = rawGoodput
		c.prevRoundLoss = lossRate
	}()

	maxAuto := c.maxAutoBpsLocked()

	// Tail drops >10% during client Auto-Probe indicate physical home-broadband uplink policing -> exit SlowStart & back off 0.75x.
	if c.isClient && lossRate > ccPolicingLossWall {
		inSlowOrProbe := c.state == ccSlowStart || c.state == ccProbeUp
		severePolicing := lossRate > 0.25
		shouldBackoff := inSlowOrProbe || (severePolicing && now.Sub(c.lastBackoffAt) >= roundDur*4)
		c.state = ccCruise
		c.rttRounds = 0
		c.highRhoRounds = 0
		if shouldBackoff {
			c.bEst *= 0.75
			if c.bEst < ccMinRateBps {
				c.bEst = ccMinRateBps
			}
			c.baseRate = c.bEst
			c.lastBackoffAt = now
		} else {
			if deliveryBps > c.bEst {
				if deliveryBps > maxAuto {
					deliveryBps = maxAuto
				}
				c.bEst = deliveryBps
			}
			c.baseRate = 0.95 * c.bEst
			if c.baseRate < ccMinRateBps {
				c.baseRate = ccMinRateBps
			}
		}
		return
	}

	// Sustained unbuffered policer detection in SlowStart/Cruise: requires 3 consecutive rounds
	// with flat goodput and non-decaying elevated/rising loss so transient fq bursts don't lock the ceiling.
	if !c.policerActive && (c.state == ccSlowStart || c.state == ccCruise) {
		policerHit := rawGoodput > 0 && c.prevRoundGoodput > 0 &&
			c.baseRate >= rawGoodput*1.20 &&
			lossRate >= 0.12 &&
			rawGoodput <= c.prevRoundGoodput*1.05 &&
			((lossRate >= c.prevRoundLoss+0.06 && sentRate >= c.prevRoundRate*1.10) ||
				(lossRate >= 0.15 && c.prevRoundLoss >= 0.12 && lossRate >= c.prevRoundLoss-0.005))
		if policerHit {
			c.policerStrikeCount++
			if c.policerStrikeCount >= 3 {
				ceil := rawGoodput
				if c.prevRoundGoodput > ceil {
					ceil = c.prevRoundGoodput
				}
				if ceil < ccMinRateBps {
					ceil = ccMinRateBps
				}
				c.policerActive = true
				c.policerCeilingBps = ceil
				c.bEst = ceil
				c.baseRate = 0.95 * ceil
				if c.policerBackoffExp < 2 {
					c.policerBackoffExp++
				}
				c.policerStrikeCount = 0
				c.cleanCruiseRounds = 0
				c.cleanProbeStreak = 0
				c.state = ccCruise
				c.rttRounds = 0
				return
			}
		} else if rawGoodput > c.prevRoundGoodput*1.08 || lossRate < 0.08 {
			c.policerStrikeCount = 0
		}
	}

	switch c.state {
	case ccSlowStart:
		needSlowExit := rho > 1.30 && queueDelta >= 12*time.Millisecond
		if !c.isClient {
			// Server downlink requires 2 consecutive elevated-RTT rounds (or strong >1.45 rho) so transient jitter doesn't stall SlowStart.
			if rho > 1.35 && queueDelta >= 15*time.Millisecond {
				c.highRhoRounds++
			} else {
				c.highRhoRounds = 0
			}
			needSlowExit = (rho > 1.45 && queueDelta >= 22*time.Millisecond) || c.highRhoRounds >= 2
		}
		if needSlowExit {
			c.highRhoRounds = 0
			est := deliveryBps
			if est < c.baseRate*0.85 {
				est = c.baseRate * 0.85
			}
			if est > maxAuto {
				est = maxAuto
			}
			c.bEst = est
			c.baseRate = 0.95 * c.bEst
			c.state = ccCruise
			c.rttRounds = 0
		} else {
			// Only ramp when actual delivery approached at least 25% of baseRate (avoid idle runaway)
			initFloor := ccInitialAutoBps
			rampMul := 1.35
			if !c.isClient {
				initFloor = ccServerInitialAutoBps
				rampMul = 1.45
			}
			if deliveryBps >= c.baseRate*0.25 || (deliveryBps == 0 && c.baseRate <= initFloor*1.4) {
				c.baseRate *= rampMul
				if c.baseRate > maxAuto {
					c.baseRate = maxAuto
				}
				if c.baseRate > c.bEst {
					c.bEst = c.baseRate
				}
			}
		}

	case ccCruise:
		c.rttRounds++
		if rho > 1.35 && queueDelta >= 15*time.Millisecond {
			// Plateau zone: genuine queue buildup -> hold steady
			return
		}
		if deliveryBps > c.bEst {
			if deliveryBps > maxAuto {
				deliveryBps = maxAuto
			}
			c.bEst = deliveryBps
		}
		c.baseRate = 0.95 * c.bEst
		if c.policerActive {
			if lossRate < 0.03 && (rho <= 1.25 || queueDelta < 10*time.Millisecond) {
				c.cleanCruiseRounds++
				if c.cleanCruiseRounds >= 8 {
					c.policerBackoffExp = 0
				}
			} else if lossRate >= 0.08 {
				c.cleanCruiseRounds = 0
			}
		}
		probeInterval := 8
		probeGain := 1.15
		if !c.isClient {
			probeInterval = 4
			probeGain = 1.25
		}
		if c.policerActive {
			probeInterval <<= c.policerBackoffExp
			if probeInterval > 64 {
				probeInterval = 64
			}
		}
		if c.rttRounds >= probeInterval {
			c.rttRounds = 0
			c.probeRounds = 0
			c.state = ccProbeUp
			if rawGoodput > 0 {
				c.probeBaseGoodput = rawGoodput
			} else {
				c.probeBaseGoodput = c.bEst
			}
			c.probeBaseLoss = lossRate
			c.baseRate = probeGain * c.bEst
			if c.baseRate > maxAuto {
				c.baseRate = maxAuto
			}
		}

	case ccProbeUp:
		probePolicerHit := lossRate >= 0.10 &&
			(lossRate-c.probeBaseLoss) >= 0.06 &&
			rawGoodput > 0 &&
			rawGoodput <= c.probeBaseGoodput*1.06
		if probePolicerHit {
			ceil := rawGoodput
			if c.probeBaseGoodput > ceil {
				ceil = c.probeBaseGoodput
			}
			if ceil < ccMinRateBps {
				ceil = ccMinRateBps
			}
			c.policerActive = true
			c.policerCeilingBps = ceil
			c.bEst = ceil
			c.baseRate = 0.95 * ceil
			if c.policerBackoffExp < 2 {
				c.policerBackoffExp++
			}
			c.policerStrikeCount = 0
			c.cleanCruiseRounds = 0
			c.cleanProbeStreak = 0
			c.probeRounds = 0
			c.state = ccCruise
			return
		}
		if rawGoodput > c.probeBaseGoodput*1.08 && (rho <= 1.35 || queueDelta < 15*time.Millisecond) {
			c.policerActive = false
			c.policerCeilingBps = 0
			c.policerBackoffExp = 0
			c.policerStrikeCount = 0
			c.cleanCruiseRounds = 0
			c.cleanProbeStreak = 0
			c.probeRounds = 0
			if deliveryBps > c.bEst {
				if deliveryBps > maxAuto {
					deliveryBps = maxAuto
				}
				c.bEst = deliveryBps
			}
			c.baseRate = 0.95 * c.bEst
			c.state = ccCruise
			return
		}
		// 2-RTT propagation-delay grace: keep probing 1 extra RTT so newly sent probed packets
		// have completed a full round-trip and appear in roundBytes.
		if c.probeRounds == 0 && (rho <= 1.35 || queueDelta < 15*time.Millisecond) && lossRate < 0.10 {
			c.probeRounds++
			return
		}
		c.probeRounds = 0
		if c.policerActive && lossRate < 0.05 && (rho <= 1.35 || queueDelta < 15*time.Millisecond) {
			c.cleanProbeStreak++
			if c.policerBackoffExp > 0 {
				c.policerBackoffExp--
			}
			if c.baseRate > c.policerCeilingBps {
				c.policerCeilingBps = c.baseRate
			}
			if c.baseRate > c.bEst {
				c.bEst = c.baseRate
				if c.bEst > maxAuto {
					c.bEst = maxAuto
				}
			}
			if c.cleanProbeStreak >= 2 {
				c.policerActive = false
				c.policerCeilingBps = 0
				c.policerBackoffExp = 0
				c.policerStrikeCount = 0
				c.cleanCruiseRounds = 0
				c.cleanProbeStreak = 0
			}
		} else if (rho <= 1.35 || queueDelta < 15*time.Millisecond) && deliveryBps > c.bEst {
			if deliveryBps > maxAuto {
				deliveryBps = maxAuto
			}
			c.bEst = deliveryBps
		}
		c.baseRate = 0.95 * c.bEst
		c.state = ccCruise
	}
}

func (c *SmartBrutalCC) effectiveRateLocked() float64 {
	rate := c.baseRate
	if rate < ccMinRateBps {
		rate = ccMinRateBps
	}
	if c.policerActive && c.targetBps == 0 && c.state == ccProbeUp {
		return rate
	}
	// Never apply 1/(1-loss) upward acceleration when client Auto-Probe exceeds the 10% physical uplink policing threshold.
	if c.lastRho <= 1.35 && !(c.isClient && c.targetBps == 0 && c.lastLossRate > ccPolicingLossWall) {
		lossCap := c.lastLossRate
		if lossCap > 0.45 {
			lossCap = 0.45
		}
		if lossCap > 0 {
			rate = rate / (1.0 - lossCap)
			maxComp := c.baseRate * 1.8
			if rate > maxComp {
				rate = maxComp
			}
		}
	}
	if c.policerActive && c.targetBps == 0 && c.policerCeilingBps > 0 && rate > c.policerCeilingBps {
		rate = c.policerCeilingBps
		if rate < ccMinRateBps {
			rate = ccMinRateBps
		}
	}
	return rate
}

func (c *SmartBrutalCC) burstCapLocked(rate float64) float64 {
	winDur := 16 * time.Millisecond
	if !c.isClient && runtime.GOOS != "windows" {
		winDur = 8 * time.Millisecond
	}
	maxPkts := ccMaxBurstPackets
	if c.isClient {
		maxPkts = ccClientMaxBurstPackets
	}
	capBytes := rate * winDur.Seconds()
	minCap := float64(MaxUDPPayload * 4)
	maxCap := float64(MaxUDPPayload * maxPkts)
	if capBytes < minCap {
		capBytes = minCap
	}
	if capBytes > maxCap {
		capBytes = maxCap
	}
	return capBytes
}

// OnLocalWriteBackpressure pauses pacing immediately when the local kernel UDP socket returns
// backpressure (e.g. ENOBUFS/EAGAIN) without slashing baseRate or activating policer mode.
func (c *SmartBrutalCC) OnLocalWriteBackpressure(now time.Time) {
	c.mu.Lock()
	c.tokenBudget = 0
	c.lastTokenAt = now
	c.mu.Unlock()
}

func (c *SmartBrutalCC) refillFrameSliceLocked(now time.Time) {
	rate := c.effectiveRateLocked()
	slice := randomFrameSlice()
	c.sliceDur = slice
	c.sliceNextAt = now.Add(slice)
	c.lastTokenAt = now
	c.frameOuterCap = MinUDPPayloadJitter + mrand.IntN(MaxUDPPayload-MinUDPPayloadJitter+1)
	c.maxBurstCap = c.burstCapLocked(rate)
	if c.tokenBudget < c.maxBurstCap {
		c.tokenBudget = c.maxBurstCap
	}
}

func (c *SmartBrutalCC) refillTokensLocked(now time.Time) {
	if c.sliceNextAt.IsZero() || now.After(c.sliceNextAt) || now.Equal(c.sliceNextAt) {
		c.sliceDur = randomFrameSlice()
		c.sliceNextAt = now.Add(c.sliceDur)
		c.frameOuterCap = MinUDPPayloadJitter + mrand.IntN(MaxUDPPayload-MinUDPPayloadJitter+1)
	}
	if c.lastTokenAt.IsZero() {
		c.lastTokenAt = now
		c.maxBurstCap = c.burstCapLocked(c.effectiveRateLocked())
		if c.tokenBudget < c.maxBurstCap {
			c.tokenBudget = c.maxBurstCap
		}
		return
	}
	dt := now.Sub(c.lastTokenAt)
	if dt <= 0 {
		return
	}
	if dt > 20*time.Millisecond {
		dt = 20 * time.Millisecond
	}
	c.lastTokenAt = now
	rate := c.effectiveRateLocked()
	c.maxBurstCap = c.burstCapLocked(rate)
	c.tokenBudget += rate * dt.Seconds()
	if c.tokenBudget > c.maxBurstCap {
		c.tokenBudget = c.maxBurstCap
	}
}

// FrameBudget returns the randomized inner frame payload ceiling (derived from MinUDPPayloadJitter..MaxUDPPayload)
// for the current 60fps micro-burst slice to eliminate static packet-size histogram spikes.
func (c *SmartBrutalCC) FrameBudget(fecEnabled bool) int {
	return c.FrameBudgetForMax(fecEnabled, MaxUDPPayload)
}

// FrameBudgetForMax returns the randomized inner frame payload ceiling bounded by maxOuterCap.
// When maxOuterCap is below MaxUDPPayload (legacy peer or PMTU clamp), the slice cap folds uniformly
// into [MinUDPPayloadJitter, maxOuterCap] so packet sizes remain diverse without pinning at maxOuterCap.
func (c *SmartBrutalCC) FrameBudgetForMax(fecEnabled bool, maxOuterCap int) int {
	if maxOuterCap <= 0 || maxOuterCap > MaxUDPPayload {
		maxOuterCap = MaxUDPPayload
	}
	c.mu.Lock()
	outerCap := c.frameOuterCap
	c.mu.Unlock()
	if outerCap < MinUDPPayloadJitter || outerCap > MaxUDPPayload {
		outerCap = maxOuterCap
	}
	if outerCap > maxOuterCap {
		if maxOuterCap <= MinUDPPayloadJitter {
			outerCap = maxOuterCap
		} else {
			outerCap = MinUDPPayloadJitter + (outerCap-MinUDPPayloadJitter)%(maxOuterCap-MinUDPPayloadJitter+1)
		}
	}
	budget := outerCap - RTPOverhead - FECHeaderLen
	if fecEnabled {
		budget -= 2
	}
	if budget < 200 {
		budget = 200
	}
	return budget
}

// ResetOnWake clears stale congestion & delay-gradient state after system sleep/standby or link handoff.
func (c *SmartBrutalCC) ResetOnWake(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastRho = 1.0
	c.lastLossRate = 0
	c.rttRounds = 0
	c.highRhoRounds = 0
	c.roundBytes = 0
	c.roundStart = now
	c.lastRoundAt = now
	c.lastBackoffAt = time.Time{}
	c.peakDelivery = 0
	c.resetPolicerStateLocked()
	if c.targetBps > 0 {
		c.state = ccCruise
		c.baseRate = c.targetBps
	} else {
		c.state = ccSlowStart
		if c.baseRate < ccInitialAutoBps {
			c.baseRate = ccInitialAutoBps
		}
		if c.bEst < ccInitialAutoBps {
			c.bEst = ccInitialAutoBps
		}
	}
	c.tokenBudget = 0
	c.refillFrameSliceLocked(now)
}

// PacingMbps returns the current loss-compensated pacing rate in Mbps.
func (c *SmartBrutalCC) PacingMbps() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return (c.effectiveRateLocked() * 8.0) / 1_000_000.0
}

// DelayInflation returns the latest SRTT / minRTT ratio rho.
func (c *SmartBrutalCC) DelayInflation() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastRho
}

// MaxInFlightBytes computes the BDP-safe unacknowledged byte ceiling.
func (c *SmartBrutalCC) MaxInFlightBytes(srtt time.Duration) int {
	c.mu.Lock()
	rate := c.effectiveRateLocked()
	c.mu.Unlock()
	if srtt < 150*time.Millisecond {
		srtt = 150 * time.Millisecond
	}
	lim := int(rate * srtt.Seconds() * 2.5)
	if lim < 512*1024 {
		lim = 512 * 1024
	}
	return lim
}

// CanSend checks 60fps slice budget & BDP in-flight ceiling without deducting bytes yet.
func (c *SmartBrutalCC) CanSend(inFlightBytes int, srtt time.Duration, now time.Time) (allowed bool, waitDur time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.refillTokensLocked(now)
	rate := c.effectiveRateLocked()
	minRTTWin := srtt
	if minRTTWin < 150*time.Millisecond {
		minRTTWin = 150 * time.Millisecond
	}
	maxInFlight := int(rate * minRTTWin.Seconds() * 2.5)
	if maxInFlight < 512*1024 {
		maxInFlight = 512 * 1024
	}
	if inFlightBytes > maxInFlight {
		return false, 4 * time.Millisecond
	}
	if c.tokenBudget >= float64(MaxUDPPayload) || c.tokenBudget > 0 {
		return true, 0
	}
	need := float64(MaxUDPPayload) - c.tokenBudget
	w := time.Duration((need / rate) * float64(time.Second))
	if w < 250*time.Microsecond {
		w = 250 * time.Microsecond
	} else if w > 12*time.Millisecond {
		w = 12 * time.Millisecond
	}
	return false, w
}

// ConsumeBytes deducts actual sealed packet bytes and returns whether the current frame slice ended (RTP M=1).
func (c *SmartBrutalCC) ConsumeBytes(pktBytes int) (sliceEndMarker bool) {
	c.mu.Lock()
	c.tokenBudget -= float64(pktBytes)
	sliceEndMarker = c.tokenBudget < float64(MaxUDPPayload)
	c.mu.Unlock()
	return sliceEndMarker
}

// AcquireSendSlot checks 60fps micro-burst budget and in-flight cap for a packet of size pktBytes.
// When allowed is true, sliceEndMarker indicates whether this packet finishes the current frame slice (RTP M=1).
func (c *SmartBrutalCC) AcquireSendSlot(inFlightBytes, pktBytes int, srtt time.Duration, now time.Time) (allowed bool, sliceEndMarker bool, waitDur time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.refillTokensLocked(now)

	rate := c.effectiveRateLocked()
	minRTTWin := srtt
	if minRTTWin < 150*time.Millisecond {
		minRTTWin = 150 * time.Millisecond
	}
	maxInFlight := int(rate * minRTTWin.Seconds() * 2.5)
	if maxInFlight < 512*1024 {
		maxInFlight = 512 * 1024
	}
	if inFlightBytes > maxInFlight {
		return false, false, 4 * time.Millisecond
	}

	need := float64(pktBytes)
	if c.tokenBudget >= need {
		c.tokenBudget -= need
		return true, c.tokenBudget < float64(MaxUDPPayload), 0
	}

	deficit := need - c.tokenBudget
	w := time.Duration((deficit / rate) * float64(time.Second))
	if w < 250*time.Microsecond {
		w = 250 * time.Microsecond
	} else if w > 12*time.Millisecond {
		w = 12 * time.Millisecond
	}
	return false, false, w
}
