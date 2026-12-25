package gftrtc

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sizeProbeCanaryWire          uint16 = 128
	sizeProbeMinWire             uint16 = 96
	sizeProbeMaxCooldown                = 5 * time.Minute
	sizeProbeEdgePrec                   = 4
	sizeBucketStep                      = 32
	sizeBucketCount                     = 64 // covers 0..2047B
	sizeAnomalyMinBucket                = 3  // ignore <96B tiny control packets
	sizeAnomalyMinRounds                = 3
	sizeAnomalyMinLost                  = 6
	sizeAnomalyMinOtherAck              = 6
	sizeAnomalyLogThresh                = -16.11809565 // ln(1e-7)
	sizeProbeTriggerCooldown            = 90 * time.Second
	sizeProbeActiveRecheckMin           = 10 * time.Minute
	sizeProbeActiveRecheckJitter        = 5 * time.Minute
)

type sizeBucketState struct {
	consecLost uint16
	lostRounds uint16
	otherAcked uint32
	otherLost  uint32
}

type sizeTailState struct {
	consecLost uint16
	lostRounds uint16
	shortAcked uint32
	shortLost  uint32
}

// sizeAnomalyDetector passively tracks 32B packet-length buckets from SACK/loss feedback
// and fires when a specific size bucket or PMTU tail experiences statistically significant loss.
type sizeAnomalyDetector struct {
	buckets [sizeBucketCount]sizeBucketState
	tail    [sizeBucketCount]sizeTailState

	roundAck  [sizeBucketCount]uint16
	roundLost [sizeBucketCount]uint16
	ackMask   uint64
	lostMask  uint64
	lastAckAt time.Time
}

func sizeBucketIndex(wireBytes int) int {
	if wireBytes <= 0 {
		return 0
	}
	b := wireBytes / sizeBucketStep
	if b >= sizeBucketCount {
		return sizeBucketCount - 1
	}
	return b
}

func (d *sizeAnomalyDetector) ObserveAck(wireBytes int, now time.Time) {
	b := sizeBucketIndex(wireBytes)
	if d.roundAck[b] < 65535 {
		d.roundAck[b]++
	}
	d.ackMask |= uint64(1) << b
	d.lastAckAt = now
}

func (d *sizeAnomalyDetector) ObserveLost(wireBytes int) {
	b := sizeBucketIndex(wireBytes)
	if d.roundLost[b] < 65535 {
		d.roundLost[b]++
	}
	d.lostMask |= uint64(1) << b
}

func (d *sizeAnomalyDetector) CommitRound(now time.Time) bool {
	if d.ackMask == 0 && d.lostMask == 0 {
		return false
	}

	totalAck := 0
	for m := d.ackMask; m != 0; m &= m - 1 {
		b := bits.TrailingZeros64(m)
		totalAck += int(d.roundAck[b])
		d.buckets[b] = sizeBucketState{}
		// A packet of bucket b arrived, so no bucket <= b is a PMTU ceiling.
		for j := 0; j <= b; j++ {
			d.tail[j] = sizeTailState{}
		}
	}

	totalLost := 0
	for m := d.lostMask; m != 0; m &= m - 1 {
		b := bits.TrailingZeros64(m)
		totalLost += int(d.roundLost[b])
	}

	triggered := false
	recentAck := totalAck > 0 || (!d.lastAckAt.IsZero() && now.Sub(d.lastAckAt) <= 2*time.Second)
	if d.lostMask != 0 && recentAck {
		// 1. Per-bucket interior drop-window anomaly check.
		for m := d.lostMask; m != 0; m &= m - 1 {
			b := bits.TrailingZeros64(m)
			if b < sizeAnomalyMinBucket || d.roundAck[b] > 0 {
				continue
			}
			lostB := int(d.roundLost[b])
			oAck := totalAck
			oLost := totalLost - lostB
			if oLost < 0 {
				oLost = 0
			}
			st := &d.buckets[b]
			if uint32(st.consecLost)+uint32(lostB) > 65535 {
				st.consecLost = 65535
			} else {
				st.consecLost += uint16(lostB)
			}
			if st.lostRounds < 65535 {
				st.lostRounds++
			}
			st.otherAcked += uint32(oAck)
			st.otherLost += uint32(oLost)

			if st.lostRounds >= sizeAnomalyMinRounds && st.consecLost >= sizeAnomalyMinLost && st.otherAcked >= sizeAnomalyMinOtherAck {
				pBase := float64(st.otherLost+1) / float64(st.otherAcked+st.otherLost+2)
				if pBase < 1e-4 {
					pBase = 1e-4
				} else if pBase > 0.85 {
					pBase = 0.85
				}
				if float64(st.consecLost)*math.Log(pBase) < sizeAnomalyLogThresh {
					triggered = true
					*st = sizeBucketState{}
				}
			}
		}

		// 2. PMTU tail truncation check: all packets >= k*32 lost while shorter packets arrive.
		hiLost := 0
		hiAck := 0
		for k := sizeBucketCount - 1; k >= sizeAnomalyMinBucket; k-- {
			hiAck += int(d.roundAck[k])
			if hiAck > 0 {
				break
			}
			hiLost += int(d.roundLost[k])
			if hiLost > 0 && totalAck > 0 {
				shortLost := totalLost - hiLost
				if shortLost < 0 {
					shortLost = 0
				}
				ts := &d.tail[k]
				if uint32(ts.consecLost)+uint32(hiLost) > 65535 {
					ts.consecLost = 65535
				} else {
					ts.consecLost += uint16(hiLost)
				}
				if ts.lostRounds < 65535 {
					ts.lostRounds++
				}
				ts.shortAcked += uint32(totalAck)
				ts.shortLost += uint32(shortLost)

				if ts.lostRounds >= sizeAnomalyMinRounds && ts.consecLost >= sizeAnomalyMinLost && ts.shortAcked >= sizeAnomalyMinOtherAck {
					pShort := float64(ts.shortLost+1) / float64(ts.shortAcked+ts.shortLost+2)
					if pShort < 1e-4 {
						pShort = 1e-4
					} else if pShort > 0.85 {
						pShort = 0.85
					}
					if float64(ts.consecLost)*math.Log(pShort) < sizeAnomalyLogThresh {
						triggered = true
						clear(d.tail[:])
						break
					}
				}
			}
		}
	}

	// Clear only touched slots for O(popcount) zero-allocation cleanup.
	for m := d.ackMask; m != 0; m &= m - 1 {
		d.roundAck[bits.TrailingZeros64(m)] = 0
	}
	for m := d.lostMask; m != 0; m &= m - 1 {
		d.roundLost[bits.TrailingZeros64(m)] = 0
	}
	d.ackMask = 0
	d.lostMask = 0
	return triggered
}

func (d *sizeAnomalyDetector) Reset() {
	*d = sizeAnomalyDetector{}
}

// sizeShaper stores the active UDP payload drop-window [dropLo, dropHi] and PMTU cap (maxWire)
// in a single atomic uint64 for zero-lock hot-path checks in sendLoop.
type sizeShaper struct {
	packed atomic.Uint64 // lo: bits 0..15, hi: bits 16..31, maxWire: bits 32..47
}

func (sh *sizeShaper) Window() (dropLo, dropHi, maxWire uint16) {
	v := sh.packed.Load()
	return uint16(v), uint16(v >> 16), uint16(v >> 32)
}

func (sh *sizeShaper) SetWindow(dropLo, dropHi, maxWire uint16) {
	if dropLo > 0 {
		if dropLo < sizeProbeMinWire {
			dropLo = sizeProbeMinWire
		}
		if dropHi < dropLo {
			dropHi = dropLo
		}
		if dropHi > MaxUDPPayload {
			dropHi = MaxUDPPayload
		}
	} else {
		dropHi = 0
	}
	if maxWire > 0 {
		if maxWire < 256 {
			maxWire = 256
		}
		if maxWire > MaxUDPPayload {
			maxWire = MaxUDPPayload
		}
	}
	v := uint64(dropLo) | (uint64(dropHi) << 16) | (uint64(maxWire) << 32)
	sh.packed.Store(v)
}

func (sh *sizeShaper) effectiveMaxWire() int {
	_, _, mw := sh.Window()
	if mw > 0 && int(mw) < MaxUDPPayload {
		return int(mw)
	}
	return MaxUDPPayload
}

// AdjustFrameBudget caps the frame-area budget for discovered PMTU or split-below drop windows.
func (sh *sizeShaper) AdjustFrameBudget(budget int, fecEnabled bool) int {
	dropLo, dropHi, maxWire := sh.Window()
	if dropLo == 0 && maxWire == 0 {
		return budget
	}
	extra := 0
	if fecEnabled {
		extra = 2
	}
	effMax := MaxUDPPayload
	if maxWire > 0 && int(maxWire) < effMax {
		effMax = int(maxWire)
	}
	maxBudget := effMax - RTPOverhead - FECHeaderLen - extra
	if maxBudget < 200 {
		maxBudget = 200
	}
	if budget > maxBudget {
		budget = maxBudget
	}
	// If dropHi is too close to effMax to pad up past it, split below dropLo instead.
	if dropLo > 0 && dropHi >= dropLo && int(dropHi)+12 > effMax {
		belowBudget := int(dropLo) - 1 - RTPOverhead - FECHeaderLen - extra
		if belowBudget >= 128 && budget > belowBudget {
			budget = belowBudget
		}
	}
	return budget
}

// PadUpNeeded returns the FramePadding payload length to append inside the AEAD frame area so
// the resulting UDP payload length lands cleanly above dropHi (0 if no pad-up is needed or possible).
func (sh *sizeShaper) PadUpNeeded(areaLen int, fecEnabled bool) int {
	dropLo, dropHi, _ := sh.Window()
	if dropLo == 0 || dropHi < dropLo {
		return 0
	}
	wireLen := RTPOverhead + FECHeaderLen + areaLen
	if wireLen < int(dropLo) || wireLen > int(dropHi) {
		return 0
	}
	effMax := sh.effectiveMaxWire()
	maxArea := effMax - RTPOverhead - FECHeaderLen
	if fecEnabled {
		maxArea -= 2
	}
	// FramePadding takes 3B header + padPayloadLen.
	targetWire := int(dropHi) + 1
	needTotal := targetWire - wireLen
	padPayload := needTotal - 3
	if padPayload < 0 {
		padPayload = 0
	}
	// Add 1..7B small jitter past dropHi when room permits to avoid fixed-edge length spikes.
	room := maxArea - areaLen - 3 - padPayload
	if room < 0 {
		return 0 // Cannot pad up within MTU; AdjustFrameBudget handles split-below.
	}
	if room > 0 {
		jitCap := room
		if jitCap > 7 {
			jitCap = 7
		}
		padPayload += mrand.IntN(jitCap + 1)
	}
	return padPayload
}

// ---- Size Probe Frame Encoders ----

func encodeFrameSizeProbeReq(round, targetWire, canaryWire uint16) []byte {
	b := make([]byte, 7)
	b[0] = FrameSizeProbeReq
	binary.BigEndian.PutUint16(b[1:3], round)
	binary.BigEndian.PutUint16(b[3:5], targetWire)
	binary.BigEndian.PutUint16(b[5:7], canaryWire)
	return b
}

func encodeFrameSizeProbeResp(round, declaredWire uint16) []byte {
	minWire := RTPOverhead + FECHeaderLen + 5
	w := int(declaredWire)
	if w < minWire {
		w = minWire
	}
	if w > MaxUDPPayload {
		w = MaxUDPPayload
	}
	areaLen := w - RTPOverhead - FECHeaderLen
	b := make([]byte, areaLen)
	b[0] = FrameSizeProbeResp
	binary.BigEndian.PutUint16(b[1:3], round)
	binary.BigEndian.PutUint16(b[3:5], uint16(w))
	if areaLen > 5 {
		fillFastRandom(b[5:])
	}
	return b
}

func encodeFrameSizeWindow(dropLo, dropHi, maxWire uint16) []byte {
	b := make([]byte, 7)
	b[0] = FrameSizeWindow
	binary.BigEndian.PutUint16(b[1:3], dropLo)
	binary.BigEndian.PutUint16(b[3:5], dropHi)
	binary.BigEndian.PutUint16(b[5:7], maxWire)
	return b
}

// ---- Canary-Protected Calibrator ----

type sizeProbeRound struct {
	ch chan uint16
}

type sizeCalibrator struct {
	mu      sync.Mutex
	nextRnd uint16
	waiters map[uint16]*sizeProbeRound
	running atomic.Bool
}

func newSizeCalibrator() *sizeCalibrator {
	return &sizeCalibrator{
		waiters: make(map[uint16]*sizeProbeRound),
	}
}

func (c *sizeCalibrator) allocRound() (uint16, *sizeProbeRound) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextRnd++
	if c.nextRnd == 0 {
		c.nextRnd = 1
	}
	rnd := c.nextRnd
	w := &sizeProbeRound{ch: make(chan uint16, 4)}
	c.waiters[rnd] = w
	return rnd, w
}

func (c *sizeCalibrator) freeRound(rnd uint16) {
	c.mu.Lock()
	delete(c.waiters, rnd)
	c.mu.Unlock()
}

func (c *sizeCalibrator) onResp(rnd, declaredWire uint16) {
	c.mu.Lock()
	w := c.waiters[rnd]
	c.mu.Unlock()
	if w != nil {
		select {
		case w.ch <- declaredWire:
		default:
		}
	}
}

type sizeProbeOutcome uint8

const (
	probePass sizeProbeOutcome = iota
	probeDropped
	probeInconclusive
)

func (s *RTCSession) probeOneWireSize(ctx context.Context, targetWire, canaryWire uint16, timeout time.Duration) sizeProbeOutcome {
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	// Try up to 2 attempts if both target and canary are lost (random loss).
	// If canary arrives without target, confirm once more before declaring size-dropped.
	droppedConfirm := 0
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return probeInconclusive
		}
		rnd, w := s.sizeCalib.allocRound()
		req := encodeFrameSizeProbeReq(rnd, targetWire, canaryWire)
		var plain [FECHeaderLen + 7]byte
		copy(plain[FECHeaderLen:], req)
		_, _, err := s.sealAndWrite(plain[:], PTAudioCtrl, true)
		if err != nil {
			s.sizeCalib.freeRound(rnd)
			return probeInconclusive
		}

		gotTarget := false
		gotCanary := false
		timer := time.NewTimer(timeout)
		for !(gotTarget && gotCanary) {
			select {
			case sz := <-w.ch:
				if sz == targetWire {
					gotTarget = true
				} else if sz == canaryWire {
					gotCanary = true
				}
			case <-timer.C:
				goto doneWait
			case <-s.done:
				timer.Stop()
				s.sizeCalib.freeRound(rnd)
				return probeInconclusive
			case <-ctx.Done():
				timer.Stop()
				s.sizeCalib.freeRound(rnd)
				return probeInconclusive
			}
		}
	doneWait:
		timer.Stop()
		s.sizeCalib.freeRound(rnd)

		if gotTarget {
			return probePass
		}
		if gotCanary {
			droppedConfirm++
			if droppedConfirm >= 2 {
				return probeDropped
			}
		}
	}
	return probeInconclusive
}

// CalibrateSizeWindow runs a canary-protected coarse sweep + binary edge search to detect
// any UDP payload length drop window [dropLo, dropHi] and usable PMTU ceiling (maxWire),
// applying the result locally and notifying the peer via FrameSizeWindow.
func (s *RTCSession) CalibrateSizeWindow(ctx context.Context) (dropLo, dropHi, maxWire uint16, err error) {
	if !s.isClient || !s.sizeProbeEnabled.Load() {
		return 0, 0, 0, errors.New("gftrtc: size probe not negotiated")
	}
	if !s.sizeCalib.running.CompareAndSwap(false, true) {
		lo, hi, mw := s.sizeShaper.Window()
		return lo, hi, mw, nil
	}
	defer s.sizeCalib.running.Store(false)

	srtt, _, hasAck := s.loss.RTTMetrics(time.Now())
	if !hasAck {
		if r := time.Duration(s.rttNs.Load()); r > 0 {
			srtt = r
		}
	}
	probeTimeout := srtt*2 + 120*time.Millisecond
	if probeTimeout < 180*time.Millisecond {
		probeTimeout = 180 * time.Millisecond
	}
	if probeTimeout > 1200*time.Millisecond {
		probeTimeout = 1200 * time.Millisecond
	}

	// Coarse grid with per-run small jitter and shuffled probe order to avoid static staircase patterns.
	ceil := uint16(s.peerMaxWire())
	baseGrid := []uint16{220, 320, 420, 520, 640, 800, 1024, 1200, LegacyMaxUDPPayload}
	if ceil > LegacyMaxUDPPayload {
		baseGrid = append(baseGrid, ceil)
	} else if ceil < LegacyMaxUDPPayload {
		baseGrid[len(baseGrid)-1] = ceil
	}
	grid := make([]uint16, len(baseGrid))
	order := make([]int, len(baseGrid))
	for i, sz := range baseGrid {
		jit := uint16(0)
		if sz < ceil-8 {
			jit = uint16(mrand.IntN(8))
		}
		grid[i] = sz + jit
		order[i] = i
	}
	for i := len(order) - 1; i > 0; i-- {
		j := mrand.IntN(i + 1)
		order[i], order[j] = order[j], order[i]
	}

	results := make([]sizeProbeOutcome, len(grid))
	for _, idx := range order {
		if ctx.Err() != nil {
			return 0, 0, 0, ctx.Err()
		}
		results[idx] = s.probeOneWireSize(ctx, grid[idx], sizeProbeCanaryWire, probeTimeout)
	}

	// Check if all probes were inconclusive (no server reply at all -> do not alter state).
	anyKnown := false
	for _, r := range results {
		if r != probeInconclusive {
			anyKnown = true
			break
		}
	}
	if !anyKnown {
		return 0, 0, 0, errors.New("gftrtc: size calibration inconclusive")
	}

	// 1. Check for PMTU ceiling: highest passing size followed strictly by dropped sizes up to MaxUDPPayload.
	lastPassIdx := -1
	for i := len(grid) - 1; i >= 0; i-- {
		if results[i] == probePass {
			lastPassIdx = i
			break
		}
	}
	if lastPassIdx >= 0 && lastPassIdx < len(grid)-1 {
		tailAllDropped := true
		for i := lastPassIdx + 1; i < len(grid); i++ {
			if results[i] != probeDropped {
				tailAllDropped = false
				break
			}
		}
		if tailAllDropped {
			lo := grid[lastPassIdx]
			hi := grid[lastPassIdx+1]
			for hi-lo > sizeProbeEdgePrec {
				mid := lo + (hi-lo)/2
				if s.probeOneWireSize(ctx, mid, sizeProbeCanaryWire, probeTimeout) == probePass {
					lo = mid
				} else {
					hi = mid
				}
			}
			maxWire = lo
		}
	}

	// 2. Check for interior drop window: dropped size(s) bounded below by passing (or canary) and above by passing.
	firstDrop := -1
	lastDrop := -1
	upperBound := lastPassIdx
	if upperBound < 0 {
		upperBound = len(grid) - 1
	}
	for i := 0; i < upperBound; i++ {
		if results[i] == probeDropped {
			if firstDrop < 0 {
				firstDrop = i
			}
			lastDrop = i
		}
	}
	if firstDrop >= 0 && lastDrop < lastPassIdx {
		// Binary search left edge in [passBelow, grid[firstDrop]].
		passBelow := sizeProbeCanaryWire
		for i := firstDrop - 1; i >= 0; i-- {
			if results[i] == probePass {
				passBelow = grid[i]
				break
			}
		}
		lo, hi := passBelow, grid[firstDrop]
		for hi-lo > sizeProbeEdgePrec {
			mid := lo + (hi-lo)/2
			if s.probeOneWireSize(ctx, mid, sizeProbeCanaryWire, probeTimeout) == probeDropped {
				hi = mid
			} else {
				lo = mid
			}
		}
		dropLo = hi

		// Binary search right edge in [grid[lastDrop], passAbove].
		passAbove := grid[lastPassIdx]
		for i := lastDrop + 1; i <= lastPassIdx; i++ {
			if results[i] == probePass {
				passAbove = grid[i]
				break
			}
		}
		lo2, hi2 := grid[lastDrop], passAbove
		for hi2-lo2 > sizeProbeEdgePrec {
			mid := lo2 + (hi2-lo2)/2
			if s.probeOneWireSize(ctx, mid, sizeProbeCanaryWire, probeTimeout) == probeDropped {
				lo2 = mid
			} else {
				hi2 = mid
			}
		}
		dropHi = lo2
	}

	s.sizeShaper.SetWindow(dropLo, dropHi, maxWire)
	if dropLo > 0 || maxWire > 0 {
		s.enqueueReliableFrame(encodeFrameSizeWindow(dropLo, dropHi, maxWire))
	}
	return dropLo, dropHi, maxWire, nil
}

func (s *RTCSession) handleInboundSizeProbeReq(round, targetWire, canaryWire uint16, fromAddr net.Addr) {
	if !s.sizeProbeEnabled.Load() {
		return
	}
	// Rate-limit probe responses to prevent CPU/bandwidth abuse (max ~60 probe pairs/sec).
	nowNs := time.Now().UnixNano()
	prev := s.lastSizeProbeRespNs.Load()
	if nowNs-prev < int64(15*time.Millisecond) {
		return
	}
	s.lastSizeProbeRespNs.Store(nowNs)

	s.connMu.RLock()
	pc := s.curConn
	raddr := s.curRemote
	s.connMu.RUnlock()
	if fromAddr != nil && !s.isClient {
		raddr = fromAddr
	}
	if pc == nil || raddr == nil {
		return
	}

	sendResp := func(sz uint16) {
		if sz == 0 {
			return
		}
		if maxW := uint16(s.peerMaxWire()); sz > maxW {
			sz = maxW
		}
		fr := encodeFrameSizeProbeResp(round, sz)
		plain := make([]byte, FECHeaderLen+len(fr))
		copy(plain[FECHeaderLen:], fr)
		_, _, _ = s.sealAndWriteTo(pc, raddr, plain, PTAudioCtrl, true)
	}
	sendResp(targetWire)
	if canaryWire > 0 && canaryWire != targetWire {
		sendResp(canaryWire)
	}
}

func (s *RTCSession) sizeCalibrationLoop() {
	var recheckTimer *time.Timer
	var recheckCh <-chan time.Time
	resetRecheck := func() {
		dropLo, _, maxWire := s.sizeShaper.Window()
		if dropLo == 0 && maxWire == 0 {
			if recheckTimer != nil {
				if !recheckTimer.Stop() {
					select {
					case <-recheckTimer.C:
					default:
					}
				}
			}
			recheckCh = nil
			return
		}
		wait := sizeProbeActiveRecheckMin + time.Duration(mrand.Int64N(int64(sizeProbeActiveRecheckJitter)))
		if recheckTimer == nil {
			recheckTimer = time.NewTimer(wait)
		} else {
			if !recheckTimer.Stop() {
				select {
				case <-recheckTimer.C:
				default:
				}
			}
			recheckTimer.Reset(wait)
		}
		recheckCh = recheckTimer.C
	}
	defer func() {
		if recheckTimer != nil {
			recheckTimer.Stop()
		}
	}()

	resetRecheck()
	for {
		select {
		case <-s.done:
			return
		case <-s.sizeTriggerCh:
			nowNs := time.Now().UnixNano()
			lastNs := s.lastSizeCalibAt.Load()
			if lastNs > 0 && time.Duration(nowNs-lastNs) < sizeProbeTriggerCooldown {
				continue
			}
			s.lastSizeCalibAt.Store(nowNs)
		case <-recheckCh:
			s.lastSizeCalibAt.Store(time.Now().UnixNano())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		_, _, _, _ = s.CalibrateSizeWindow(ctx)
		cancel()
		s.loss.ResetSizeAnomaly()
		resetRecheck()
	}
}
