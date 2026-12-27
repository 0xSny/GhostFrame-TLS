package gftrtc

import (
	"sync"
	"time"
)

const (
	replayWindowBits  = 8192
	replayWindowWords = replayWindowBits / 64 // 128
	MaxSACKBlocks     = 32
	ackDelayMax       = 6 * time.Millisecond
	ackMinThresh      = 2
	ackWarmupPkts     = 32
	ackRateWindowDur  = 50 * time.Millisecond
	ackRateIdleReset  = 500 * time.Millisecond
	lossWinBuckets    = 20
	lossBucketDur     = 100 * time.Millisecond // 20 * 100ms = 2s sliding loss window
	minRTTWindowDur   = 10 * time.Second       // 3 buckets = 30s sliding minRTT window
)

// SACKBlock represents a contiguous run of acknowledged packets relative to the previous cursor.
type SACKBlock struct {
	Gap uint16
	Len uint16
}

// ReplayWindow provides 8192-packet anti-replay validation and 32-interval SACK synthesis.
type ReplayWindow struct {
	mu             sync.Mutex
	init           bool
	largest        uint64
	largestTime    time.Time
	words          [replayWindowWords]uint64
	unackedCount   int
	oldestUnacked  time.Time
	ackPending     bool
	totalCommitted uint64
	inOrderRun     int
	rateWinStart   time.Time
	rateWinPkts    int
	estPps         float64
}

func (w *ReplayWindow) ackThresholdLocked() int {
	if w.totalCommitted < ackWarmupPkts || w.inOrderRun < 4 {
		return ackMinThresh
	}
	switch {
	case w.estPps >= 16000:
		return 24
	case w.estPps >= 8000:
		return 16
	case w.estPps >= 4000:
		return 12
	case w.estPps >= 1500:
		return 8
	case w.estPps >= 500:
		return 4
	default:
		return ackMinThresh
	}
}

// rtcpReplayWindow provides a lightweight 64-packet sliding anti-replay window for RTCPMimic packets.
type rtcpReplayWindow struct {
	mu      sync.Mutex
	init    bool
	largest uint64
	bits    uint64
}

func (w *rtcpReplayWindow) Allow(seq uint64) bool {
	if seq == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.init {
		return true
	}
	if seq > w.largest {
		return true
	}
	delta := w.largest - seq
	if delta >= 64 {
		return false
	}
	return (w.bits & (uint64(1) << delta)) == 0
}

func (w *rtcpReplayWindow) Commit(seq uint64) {
	if seq == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.init {
		w.init = true
		w.largest = seq
		w.bits = 1
		return
	}
	if seq > w.largest {
		shift := seq - w.largest
		if shift >= 64 {
			w.bits = 1
		} else {
			w.bits = (w.bits << shift) | 1
		}
		w.largest = seq
		return
	}
	delta := w.largest - seq
	if delta < 64 {
		w.bits |= uint64(1) << delta
	}
}

// Allow verifies pktNum against the 8192-packet sliding anti-replay window WITHOUT mutating state.
// State is only updated by Commit after AEAD verification succeeds.
func (w *ReplayWindow) Allow(pktNum uint64) bool {
	if pktNum == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.init {
		return true
	}
	if pktNum > w.largest {
		return true
	}
	delta := w.largest - pktNum
	if delta >= replayWindowBits {
		return false
	}
	return (w.words[delta>>6] & (uint64(1) << (delta & 63))) == 0
}

// Commit marks pktNum as authenticated & received and returns whether an immediate SACK should be sent.
func (w *ReplayWindow) Commit(pktNum uint64, ackEliciting bool, now time.Time) (immediateSACK bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.init {
		w.init = true
		w.largest = pktNum
		w.largestTime = now
		w.words[0] = 1
		w.inOrderRun = 1
	} else if pktNum > w.largest {
		if pktNum != w.largest+1 {
			w.inOrderRun = 0
		} else {
			w.inOrderRun++
		}
		shift := pktNum - w.largest
		w.shiftLeftLocked(shift)
		w.largest = pktNum
		w.largestTime = now
		w.words[0] |= 1
	} else {
		w.inOrderRun = 0
		delta := w.largest - pktNum
		if delta < replayWindowBits {
			w.words[delta>>6] |= uint64(1) << (delta & 63)
		}
	}

	w.totalCommitted++
	if w.rateWinStart.IsZero() {
		w.rateWinStart = now
		w.rateWinPkts = 1
	} else {
		elapsed := now.Sub(w.rateWinStart)
		if elapsed >= ackRateIdleReset {
			w.estPps = 0
			w.rateWinStart = now
			w.rateWinPkts = 1
		} else {
			w.rateWinPkts++
			if elapsed >= ackRateWindowDur {
				sample := float64(w.rateWinPkts) / elapsed.Seconds()
				if w.estPps == 0 {
					w.estPps = sample
				} else {
					w.estPps = 0.7*w.estPps + 0.3*sample
				}
				w.rateWinStart = now
				w.rateWinPkts = 0
			}
		}
	}

	if ackEliciting {
		if !w.ackPending {
			w.oldestUnacked = now
		}
		w.ackPending = true
		w.unackedCount++
		if w.unackedCount >= w.ackThresholdLocked() {
			return true
		}
	}
	return false
}

func (w *ReplayWindow) shiftLeftLocked(shift uint64) {
	if shift >= replayWindowBits {
		clear(w.words[:])
		return
	}
	wordShift := int(shift >> 6)
	bitShift := uint(shift & 63)
	for i := replayWindowWords - 1; i >= 0; i-- {
		src := i - wordShift
		var val uint64
		if src >= 0 {
			val = w.words[src] << bitShift
			if bitShift > 0 && src-1 >= 0 {
				val |= w.words[src-1] >> (64 - bitShift)
			}
		}
		w.words[i] = val
	}
}

// NeedsDelayedACK reports whether the adaptive SACK packet threshold or >= 6ms delay was reached.
func (w *ReplayWindow) NeedsDelayedACK(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.ackPending || !w.init {
		return false
	}
	return w.unackedCount >= w.ackThresholdLocked() || now.Sub(w.oldestUnacked) >= ackDelayMax
}

// HasPendingACK reports whether a delayed ACK is currently waiting to be sent.
func (w *ReplayWindow) HasPendingACK() bool {
	w.mu.Lock()
	ok := w.ackPending && w.init
	w.mu.Unlock()
	return ok
}

// NextDelayedACKAt returns the earliest timestamp when a pending delayed ACK becomes due.
func (w *ReplayWindow) NextDelayedACKAt() (time.Time, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.ackPending || !w.init {
		return time.Time{}, false
	}
	if w.unackedCount >= w.ackThresholdLocked() {
		return w.oldestUnacked, true
	}
	return w.oldestUnacked.Add(ackDelayMax), true
}

// BuildSACK builds up to 32 (Gap, Len) blocks describing received packets in the window.
func (w *ReplayWindow) BuildSACK(now time.Time) (largest uint64, ackDelayUs uint32, blocks []SACKBlock, ok bool) {
	largest, ackDelayUs, _, blocks, ok = w.BuildSACKWithTS(now, time.Time{})
	return largest, ackDelayUs, blocks, ok
}

// BuildSACKWithTS builds up to 32 (Gap, Len) blocks and also reports the receiver's
// monotonic arrival timestamp (microseconds since sessionStart) for largest.
func (w *ReplayWindow) BuildSACKWithTS(now, sessionStart time.Time) (largest uint64, ackDelayUs uint32, recvTsUs int64, blocks []SACKBlock, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.init {
		return 0, 0, 0, nil, false
	}
	w.ackPending = false
	w.unackedCount = 0
	largest = w.largest
	if !w.largestTime.IsZero() && now.After(w.largestTime) {
		us := now.Sub(w.largestTime).Microseconds()
		if us > 0 && us < 0x7FFFFFFF {
			ackDelayUs = uint32(us)
		}
	}
	if !w.largestTime.IsZero() && !sessionStart.IsZero() {
		recvTsUs = w.largestTime.Sub(sessionStart).Microseconds()
	}

	blocks = make([]SACKBlock, 0, 8)
	limit := replayWindowBits
	if largest < uint64(limit) {
		limit = int(largest)
	}

	gap := 0
	inBlock := false
	blockLen := 0
	// Walk from delta=0 (largest) downward, skipping zero and all-ones 64-bit words.
	for d := 0; d < limit; d++ {
		if (d&63) == 0 && d+64 <= limit {
			w64 := w.words[d>>6]
			if w64 == 0 && !inBlock {
				gap += 64
				d += 63
				continue
			}
			if w64 == ^uint64(0) {
				if !inBlock {
					inBlock = true
					blockLen = 64
				} else {
					blockLen += 64
				}
				d += 63
				continue
			}
		}
		set := (w.words[d>>6] & (uint64(1) << (d & 63))) != 0
		if set {
			if !inBlock {
				inBlock = true
				blockLen = 1
			} else {
				blockLen++
			}
		} else {
			if inBlock {
				if gap > 65535 {
					break
				}
				blocks = append(blocks, SACKBlock{Gap: uint16(gap), Len: uint16(blockLen)})
				if len(blocks) >= MaxSACKBlocks {
					inBlock = false
					break
				}
				inBlock = false
				gap = 1
				blockLen = 0
			} else {
				gap++
			}
		}
	}
	if inBlock && len(blocks) < MaxSACKBlocks && gap <= 65535 {
		blocks = append(blocks, SACKBlock{Gap: uint16(gap), Len: uint16(blockLen)})
	}
	return largest, ackDelayUs, recvTsUs, blocks, true
}

// ReliableFrame holds serialized reliable payload bytes tied to an in-flight packet for RACK retransmission.
type ReliableFrame struct {
	Bytes    []byte
	OriginPN uint64
}

type inFlightPkt struct {
	pktNum      uint64
	sentAt      time.Time
	retiredAt   time.Time
	wireBytes   int
	frames      []ReliableFrame
	retired     bool
	pendingOrig int
}

type lossBucket struct {
	secIdx int64
	acked  uint32
	lost   uint32
}

type minRTTBucket struct {
	period int64
	minVal time.Duration
}

type minOWDBucket struct {
	period int64
	minUs  int64
	has    bool
}

// LossTracker tracks sent packets, smoothed/min RTT, RACK + packet-threshold loss detection,
// PTO timeouts, and 2s sliding packet loss statistics.
type LossTracker struct {
	mu             sync.Mutex
	sent           map[uint64]*inFlightPkt
	retired        map[uint64]*inFlightPkt
	inFlightBytes  int
	oldestPN       uint64
	largestSent    uint64
	largestAcked   uint64
	largestAckSent time.Time
	hasAck         bool

	epochStart    time.Time
	srtt          time.Duration
	rttVar        time.Duration
	minRTTBuckets [3]minRTTBucket
	minOWDBuckets [3]minOWDBucket
	hasOWD        bool
	sowdQueue     time.Duration
	ptoBackoff    int
	lastPTOAt     time.Time

	lossWin        [lossWinBuckets]lossBucket
	cachedLossRate float64
	totalAckedPkts uint64
	totalLostPkts  uint64

	sizeAnomaly   *sizeAnomalyDetector
	onSizeAnomaly func()
}

// SetSizeAnomalyCallback enables passive packet-length anomaly detection on SACK/loss feedback.
func (lt *LossTracker) SetSizeAnomalyCallback(fn func()) {
	lt.mu.Lock()
	if fn != nil && lt.sizeAnomaly == nil {
		lt.sizeAnomaly = &sizeAnomalyDetector{}
	}
	lt.onSizeAnomaly = fn
	lt.mu.Unlock()
}

// ResetSizeAnomaly clears accumulated passive packet-length anomaly buckets.
func (lt *LossTracker) ResetSizeAnomaly() {
	lt.mu.Lock()
	if lt.sizeAnomaly != nil {
		lt.sizeAnomaly.Reset()
	}
	lt.mu.Unlock()
}

// NewLossTracker creates a sender-side packet/RTT/loss tracker.
// Uses RFC 9002 kInitialRtt (333ms) before the first RTT sample arrives so high-latency WAN
// links never suffer spurious RTO cascades prior to receiving the first SACK.
func NewLossTracker() *LossTracker {
	return &LossTracker{
		sent:    make(map[uint64]*inFlightPkt, 256),
		retired: make(map[uint64]*inFlightPkt, 32),
		srtt:    333 * time.Millisecond,
		rttVar:  166 * time.Millisecond,
	}
}

func (lt *LossTracker) recordOutcomeLocked(now time.Time, ackedAdd, lostAdd uint32) {
	bIdx := now.UnixNano() / int64(lossBucketDur)
	slot := &lt.lossWin[bIdx%lossWinBuckets]
	if slot.secIdx != bIdx {
		slot.secIdx = bIdx
		slot.acked = 0
		slot.lost = 0
	}
	slot.acked += ackedAdd
	slot.lost += lostAdd
	lt.totalAckedPkts += uint64(ackedAdd)
	lt.totalLostPkts += uint64(lostAdd)

	cutoff := bIdx - lossWinBuckets + 1
	var sumAck, sumLost uint64
	for i := range lt.lossWin {
		if lt.lossWin[i].secIdx >= cutoff {
			sumAck += uint64(lt.lossWin[i].acked)
			sumLost += uint64(lt.lossWin[i].lost)
		}
	}
	tot := sumAck + sumLost
	if tot >= 4 {
		lt.cachedLossRate = float64(sumLost) / float64(tot)
	}
}

func (lt *LossTracker) updateMinRTTLocked(sample time.Duration, now time.Time) time.Duration {
	if sample <= 0 {
		sample = time.Millisecond
	}
	p := now.UnixNano() / int64(minRTTWindowDur)
	slot := &lt.minRTTBuckets[p%3]
	if slot.period != p || slot.minVal == 0 || sample < slot.minVal {
		slot.period = p
		slot.minVal = sample
	}
	minR := time.Duration(0)
	cutoff := p - 2
	for i := range lt.minRTTBuckets {
		if lt.minRTTBuckets[i].period >= cutoff && lt.minRTTBuckets[i].minVal > 0 {
			if minR == 0 || lt.minRTTBuckets[i].minVal < minR {
				minR = lt.minRTTBuckets[i].minVal
			}
		}
	}
	return minR
}

func (lt *LossTracker) updateRTTLocked(sample time.Duration, now time.Time) {
	if sample <= 0 {
		sample = time.Millisecond
	}
	_ = lt.updateMinRTTLocked(sample, now)
	if !lt.hasAck {
		lt.hasAck = true
		lt.srtt = sample
		lt.rttVar = sample / 2
		return
	}
	diff := lt.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	lt.rttVar = (3*lt.rttVar + diff) / 4
	lt.srtt = (7*lt.srtt + sample) / 8
	if lt.srtt < time.Millisecond {
		lt.srtt = time.Millisecond
	}
}

// SetEpoch configures the local monotonic origin used when computing forward one-way delay deltas.
func (lt *LossTracker) SetEpoch(start time.Time) {
	lt.mu.Lock()
	lt.epochStart = start
	lt.mu.Unlock()
}

// OWDQueue returns the smoothed forward one-way queueing delay and whether a sample has been observed.
func (lt *LossTracker) OWDQueue() (time.Duration, bool) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	return lt.sowdQueue, lt.hasOWD
}

func (lt *LossTracker) updateOWDLocked(rawOWDUs int64, now time.Time) {
	p := now.UnixNano() / int64(minRTTWindowDur)
	slot := &lt.minOWDBuckets[p%3]
	if slot.period != p || !slot.has || rawOWDUs < slot.minUs {
		slot.period = p
		slot.minUs = rawOWDUs
		slot.has = true
	}
	var minOWDUs int64
	haveMin := false
	cutoff := p - 2
	for i := range lt.minOWDBuckets {
		if lt.minOWDBuckets[i].period >= cutoff && lt.minOWDBuckets[i].has {
			if !haveMin || lt.minOWDBuckets[i].minUs < minOWDUs {
				minOWDUs = lt.minOWDBuckets[i].minUs
				haveMin = true
			}
		}
	}
	if !haveMin {
		return
	}
	q := time.Duration(rawOWDUs-minOWDUs) * time.Microsecond
	if q < 0 {
		q = 0
	}
	if !lt.hasOWD {
		lt.hasOWD = true
		lt.sowdQueue = q
		return
	}
	lt.sowdQueue = (3*lt.sowdQueue + q) / 4
}

// OnPacketSent registers an outgoing packet containing zero or more reliable frames.
func (lt *LossTracker) OnPacketSent(pktNum uint64, wireBytes int, frames []ReliableFrame, now time.Time) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if lt.epochStart.IsZero() {
		lt.epochStart = now
	}
	if pktNum > lt.largestSent {
		lt.largestSent = pktNum
	}
	if len(lt.sent) == 0 || pktNum < lt.oldestPN {
		lt.oldestPN = pktNum
	}
	lt.sent[pktNum] = &inFlightPkt{
		pktNum:    pktNum,
		sentAt:    now,
		wireBytes: wireBytes,
		frames:    frames,
	}
	lt.inFlightBytes += wireBytes
}

func (lt *LossTracker) advanceOldestPNLocked() {
	if len(lt.sent) == 0 {
		lt.oldestPN = 0
		return
	}
	if lt.oldestPN == 0 {
		var minPN uint64
		for pn := range lt.sent {
			if minPN == 0 || pn < minPN {
				minPN = pn
			}
		}
		lt.oldestPN = minPN
		return
	}
	steps := 0
	for lt.oldestPN <= lt.largestSent {
		if _, ok := lt.sent[lt.oldestPN]; ok {
			return
		}
		lt.oldestPN++
		steps++
		if steps > 1024 && steps > len(lt.sent) {
			var minPN uint64
			for pn := range lt.sent {
				if minPN == 0 || pn < minPN {
					minPN = pn
				}
			}
			lt.oldestPN = minPN
			return
		}
	}
	lt.oldestPN = 0
}

// InFlightBytes returns current unacknowledged bytes on the wire.
func (lt *LossTracker) InFlightBytes() int {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	return lt.inFlightBytes
}

// Clear releases all tracked in-flight packet references when a session shuts down.
func (lt *LossTracker) Clear() {
	lt.mu.Lock()
	clear(lt.sent)
	clear(lt.retired)
	lt.inFlightBytes = 0
	lt.oldestPN = 0
	lt.mu.Unlock()
}

// SentLen returns the number of currently tracked unretired packets (including retired-pending origins).
func (lt *LossTracker) SentLen() int {
	lt.mu.Lock()
	n := len(lt.sent) + len(lt.retired)
	lt.mu.Unlock()
	return n
}

// ResetRTT clears historical SRTT, MinRTT buckets, loss rate, and PTO backoff after sleep/wake or link switch.
func (lt *LossTracker) ResetRTT() {
	lt.mu.Lock()
	lt.hasAck = false
	lt.srtt = 333 * time.Millisecond
	lt.rttVar = 166 * time.Millisecond
	lt.minRTTBuckets = [3]minRTTBucket{}
	lt.minOWDBuckets = [3]minOWDBucket{}
	lt.hasOWD = false
	lt.sowdQueue = 0
	lt.ptoBackoff = 0
	lt.lastPTOAt = time.Time{}
	lt.cachedLossRate = 0
	lt.lossWin = [lossWinBuckets]lossBucket{}
	if lt.sizeAnomaly != nil {
		lt.sizeAnomaly.Reset()
	}
	lt.mu.Unlock()
}

// LossRate returns the smoothed 2-second packet loss rate in [0, 1].
func (lt *LossTracker) LossRate() float64 {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	return lt.cachedLossRate
}

// RTTMetrics returns (srtt, minRTT, hasAck).
func (lt *LossTracker) RTTMetrics(now time.Time) (srtt, minRTT time.Duration, has bool) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if !lt.hasAck {
		return lt.srtt, lt.srtt, false
	}
	p := now.UnixNano() / int64(minRTTWindowDur)
	cutoff := p - 2
	for i := range lt.minRTTBuckets {
		if lt.minRTTBuckets[i].period >= cutoff && lt.minRTTBuckets[i].minVal > 0 {
			if minRTT == 0 || lt.minRTTBuckets[i].minVal < minRTT {
				minRTT = lt.minRTTBuckets[i].minVal
			}
		}
	}
	if minRTT == 0 {
		minRTT = lt.srtt
	}
	return lt.srtt, minRTT, true
}

// Stats returns cumulative acked and lost packet counts along with live loss rate.
func (lt *LossTracker) Stats() (acked, lost uint64, lossRate float64) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	return lt.totalAckedPkts, lt.totalLostPkts, lt.cachedLossRate
}

// SACKResult summarizes acknowledgements, RTT updates, and newly declared lost frames.
type SACKResult struct {
	AckedBytes int
	AckedPkts  int
	HasRTT     bool
	RTTSample  time.Duration
	SRTT       time.Duration
	MinRTT     time.Duration
	HasOWD     bool
	OWDQueue   time.Duration
	LossRate   float64
	LostFrames []ReliableFrame
}

func appendLostFrames(dst []ReliableFrame, pn uint64, frames []ReliableFrame) []ReliableFrame {
	for _, f := range frames {
		if f.OriginPN == 0 {
			f.OriginPN = pn
		}
		dst = append(dst, f)
	}
	return dst
}

func pnInRanges(pn uint64, ranges [][2]uint64) bool {
	if len(ranges) == 0 || pn > ranges[0][1] || pn < ranges[len(ranges)-1][0] {
		return false
	}
	for i := range ranges {
		if pn >= ranges[i][0] && pn <= ranges[i][1] {
			return true
		}
	}
	return false
}

// OnSACK processes a received SACK frame, updating RTT, freeing acked packets, and detecting RACK/reordering losses.
func (lt *LossTracker) OnSACK(largestAcked uint64, ackDelayUs uint32, blocks []SACKBlock, now time.Time) SACKResult {
	return lt.OnSACKWithOWD(largestAcked, ackDelayUs, 0, false, blocks, now)
}

// OnSACKWithOWD processes a received SACK or SACKOWD frame. When hasRecvTS is true,
// recvTsUs is the peer's monotonic arrival timestamp (microseconds) for largestAcked.
func (lt *LossTracker) OnSACKWithOWD(largestAcked uint64, ackDelayUs uint32, recvTsUs int64, hasRecvTS bool, blocks []SACKBlock, now time.Time) SACKResult {
	var anomalyCB func()
	var triggered bool
	res := func() SACKResult {
		lt.mu.Lock()
		defer lt.mu.Unlock()

		var res SACKResult
		lt.ptoBackoff = 0

		if largestAcked > lt.largestAcked {
			lt.largestAcked = largestAcked
			if p, ok := lt.sent[largestAcked]; ok {
				raw := now.Sub(p.sentAt)
				delay := time.Duration(ackDelayUs) * time.Microsecond
				if delay > 0 && delay < raw && delay < 50*time.Millisecond {
					raw -= delay
				}
				if raw < time.Millisecond {
					raw = time.Millisecond
				}
				lt.updateRTTLocked(raw, now)
				if hasRecvTS && !lt.epochStart.IsZero() {
					sentTsUs := p.sentAt.Sub(lt.epochStart).Microseconds()
					lt.updateOWDLocked(recvTsUs-sentTsUs, now)
				}
				lt.largestAckSent = p.sentAt
				res.HasRTT = true
				res.RTTSample = raw
			}
		}

		ackOne := func(pn uint64) {
			if p, ok := lt.sent[pn]; ok {
				delete(lt.sent, pn)
				for _, f := range p.frames {
					if f.OriginPN != 0 && f.OriginPN != pn {
						if orig, exists := lt.retired[f.OriginPN]; exists {
							orig.pendingOrig--
							if orig.pendingOrig <= 0 {
								delete(lt.retired, f.OriginPN)
							}
						}
					}
				}
				lt.inFlightBytes -= p.wireBytes
				if lt.inFlightBytes < 0 {
					lt.inFlightBytes = 0
				}
				res.AckedBytes += p.wireBytes
				res.AckedPkts++
				if lt.sizeAnomaly != nil {
					lt.sizeAnomaly.ObserveAck(p.wireBytes, now)
				}
				return
			}
			if p, ok := lt.retired[pn]; ok {
				delete(lt.retired, pn)
				res.AckedBytes += p.wireBytes
				res.AckedPkts++
				if lt.sizeAnomaly != nil {
					lt.sizeAnomaly.ObserveAck(p.wireBytes, now)
				}
			}
		}

		if len(blocks) == 0 {
			ackOne(largestAcked)
		} else {
			var rawRanges [MaxSACKBlocks][2]uint64
			nRaw := 0
			var activeRanges [MaxSACKBlocks][2]uint64
			nActive := 0
			var activeSpan uint64
			oldest := lt.oldestPN
			hasActive := len(lt.sent) > 0 && oldest > 0
			hasRetired := len(lt.retired) > 0

			cursor := int64(largestAcked) + 1
			limitBlocks := len(blocks)
			if limitBlocks > MaxSACKBlocks {
				limitBlocks = MaxSACKBlocks
			}
			for i := 0; i < limitBlocks; i++ {
				blk := blocks[i]
				end := cursor - 1 - int64(blk.Gap)
				if end < 1 {
					break
				}
				start := end - int64(blk.Len) + 1
				if start < 1 {
					start = 1
				}
				if end >= start {
					sU, eU := uint64(start), uint64(end)
					rawRanges[nRaw] = [2]uint64{sU, eU}
					nRaw++
					if hasActive && eU >= oldest {
						cs := sU
						if cs < oldest {
							cs = oldest
						}
						activeRanges[nActive] = [2]uint64{cs, eU}
						nActive++
						activeSpan += eU - cs + 1
					} else if !hasRetired && hasActive && eU < oldest {
						break
					}
				}
				cursor = start
			}

			if nActive > 0 {
				if activeSpan <= uint64(len(lt.sent))*2 {
					for i := 0; i < nActive; i++ {
						cs, ce := activeRanges[i][0], activeRanges[i][1]
						for pn := ce; pn >= cs; pn-- {
							ackOne(pn)
							if pn == 1 {
								break
							}
						}
					}
				} else {
					aSlice := activeRanges[:nActive]
					for pn := range lt.sent {
						if pnInRanges(pn, aSlice) {
							ackOne(pn)
						}
					}
				}
			}

			if hasRetired && nRaw > 0 {
				rSlice := rawRanges[:nRaw]
				for pn := range lt.retired {
					if pnInRanges(pn, rSlice) {
						ackOne(pn)
					}
				}
			}
		}
		lt.advanceOldestPNLocked()

		// Detect RACK time threshold & >=8 packet threshold losses among remaining active packets.
		minRTT := lt.srtt
		pPeriod := now.UnixNano() / int64(minRTTWindowDur)
		cutoff := pPeriod - 2
		for i := range lt.minRTTBuckets {
			if lt.minRTTBuckets[i].period >= cutoff && lt.minRTTBuckets[i].minVal > 0 {
				if lt.minRTTBuckets[i].minVal < minRTT {
					minRTT = lt.minRTTBuckets[i].minVal
				}
			}
		}
		rackThresh := (lt.srtt * 5) / 4
		if minAlt := minRTT + 15*time.Millisecond; minAlt > rackThresh {
			rackThresh = minAlt
		}

		originAgeLimit := lt.srtt
		if originAgeLimit < 500*time.Millisecond {
			originAgeLimit = 500 * time.Millisecond
		}
		originAgeLimit *= 2

		if len(lt.retired) > 0 {
			for pn, p := range lt.retired {
				if now.Sub(p.retiredAt) >= originAgeLimit {
					delete(lt.retired, pn)
				}
			}
		}

		var lostCount uint32
		if lt.oldestPN > 0 && lt.oldestPN < lt.largestAcked {
			handleMaybeLost := func(pn uint64, p *inFlightPkt) {
				if pn+8 <= lt.largestAcked || now.Sub(p.sentAt) >= rackThresh {
					delete(lt.sent, pn)
					lt.inFlightBytes -= p.wireBytes
					if lt.inFlightBytes < 0 {
						lt.inFlightBytes = 0
					}
					lostCount++
					if lt.sizeAnomaly != nil {
						lt.sizeAnomaly.ObserveLost(p.wireBytes)
					}
					res.LostFrames = appendLostFrames(res.LostFrames, pn, p.frames)
				}
			}
			if lt.largestAcked-lt.oldestPN <= uint64(len(lt.sent))*2 {
				for pn := lt.oldestPN; pn < lt.largestAcked; pn++ {
					if p, ok := lt.sent[pn]; ok {
						handleMaybeLost(pn, p)
					}
				}
			} else {
				for pn, p := range lt.sent {
					if pn < lt.largestAcked {
						handleMaybeLost(pn, p)
					}
				}
			}
			lt.advanceOldestPNLocked()
		}

		lt.recordOutcomeLocked(now, uint32(res.AckedPkts), lostCount)
		if lt.sizeAnomaly != nil && lt.sizeAnomaly.CommitRound(now) {
			triggered = true
			anomalyCB = lt.onSizeAnomaly
		}
		res.SRTT = lt.srtt
		res.MinRTT = minRTT
		res.HasOWD = lt.hasOWD
		res.OWDQueue = lt.sowdQueue
		res.LossRate = lt.cachedLossRate
		return res
	}()
	if triggered && anomalyCB != nil {
		anomalyCB()
	}
	return res
}

func (lt *LossTracker) timeoutThresholdsLocked(now time.Time) (minRTT, rackThresh, rto, originAgeLimit time.Duration) {
	minRTT = lt.srtt
	pPeriod := now.UnixNano() / int64(minRTTWindowDur)
	cutoff := pPeriod - 2
	for i := range lt.minRTTBuckets {
		if lt.minRTTBuckets[i].period >= cutoff && lt.minRTTBuckets[i].minVal > 0 {
			if lt.minRTTBuckets[i].minVal < minRTT {
				minRTT = lt.minRTTBuckets[i].minVal
			}
		}
	}

	rackThresh = (lt.srtt * 5) / 4
	if minAlt := minRTT + 15*time.Millisecond; minAlt > rackThresh {
		rackThresh = minAlt
	}

	varVar := 4 * lt.rttVar
	if varVar < 20*time.Millisecond {
		varVar = 20 * time.Millisecond
	}
	baseRTO := lt.srtt + varVar
	if !lt.hasAck {
		if baseRTO < 500*time.Millisecond {
			baseRTO = 500 * time.Millisecond
		}
	} else if baseRTO < 180*time.Millisecond {
		baseRTO = 180 * time.Millisecond
	}
	if baseRTO > 2*time.Second {
		baseRTO = 2 * time.Second
	}
	shift := lt.ptoBackoff
	if shift > 3 {
		shift = 3
	}
	rto = baseRTO << shift
	if rto > 4*time.Second {
		rto = 4 * time.Second
	}

	originAgeLimit = lt.srtt
	if originAgeLimit < 500*time.Millisecond {
		originAgeLimit = 500 * time.Millisecond
	}
	originAgeLimit *= 2
	return minRTT, rackThresh, rto, originAgeLimit
}

// PollTimeouts inspects in-flight packets for RACK/RTO expiration and returns reliable frames
// requiring immediate retransmission under fresh PacketNumbers.
func (lt *LossTracker) PollTimeouts(now time.Time) (lostFrames []ReliableFrame, ptoCount int, lossRate float64, srtt, minRTT time.Duration) {
	lostFrames, ptoCount, lossRate, srtt, minRTT, _ = lt.PollTimeoutsWithNext(now)
	return lostFrames, ptoCount, lossRate, srtt, minRTT
}

// PollTimeoutsWithNext inspects in-flight and retired packets once under lt.mu, returning both
// expired frames and the earliest upcoming timeout deadline for remaining packets.
func (lt *LossTracker) PollTimeoutsWithNext(now time.Time) (lostFrames []ReliableFrame, ptoCount int, lossRate float64, srtt, minRTT time.Duration, nextDue time.Time) {
	var anomalyCB func()
	var triggered bool
	lostFrames, ptoCount, lossRate, srtt, minRTT, nextDue = func() ([]ReliableFrame, int, float64, time.Duration, time.Duration, time.Time) {
		lt.mu.Lock()
		defer lt.mu.Unlock()

		var lf []ReliableFrame
		mr, rackThresh, rto, originAgeLimit := lt.timeoutThresholdsLocked(now)
		var earliest time.Time
		considerDue := func(t time.Time) {
			if earliest.IsZero() || t.Before(earliest) {
				earliest = t
			}
		}

		var lostCount uint32
		var hitPTO bool
		if len(lt.retired) > 0 {
			for pn, p := range lt.retired {
				due := p.retiredAt.Add(originAgeLimit)
				if !now.Before(due) {
					delete(lt.retired, pn)
					lostCount++
					if lt.hasAck && lt.sizeAnomaly != nil {
						lt.sizeAnomaly.ObserveLost(p.wireBytes)
					}
				} else {
					considerDue(due)
				}
			}
		}
		for pn, p := range lt.sent {
			elapsed := now.Sub(p.sentAt)
			rackExpired := pn < lt.largestAcked && elapsed >= rackThresh
			rtoExpired := elapsed >= rto
			if rackExpired {
				delete(lt.sent, pn)
				lt.inFlightBytes -= p.wireBytes
				if lt.inFlightBytes < 0 {
					lt.inFlightBytes = 0
				}
				lostCount++
				if lt.hasAck && lt.sizeAnomaly != nil {
					lt.sizeAnomaly.ObserveLost(p.wireBytes)
				}
				lf = appendLostFrames(lf, pn, p.frames)
			} else if rtoExpired {
				delete(lt.sent, pn)
				lt.inFlightBytes -= p.wireBytes
				if lt.inFlightBytes < 0 {
					lt.inFlightBytes = 0
				}
				if len(p.frames) > 0 {
					// Retire in-flight credit and move pn to retired map briefly for late SACK RTT
					// calibration or until retransmitted packet SACKs resolve OriginPN / age exceeds 2*max(SRTT,500ms).
					p.retired = true
					p.retiredAt = now
					hitPTO = true
					pending := 0
					for _, f := range p.frames {
						if f.OriginPN == 0 {
							f.OriginPN = pn
							pending++
						}
						lf = append(lf, f)
					}
					p.pendingOrig = pending
					p.frames = nil
					lt.retired[pn] = p
					considerDue(now.Add(originAgeLimit))
				} else {
					// Pure unreliable UDP packet expired: reclaim credit and record loss without inflating PTO backoff.
					lostCount++
					if lt.hasAck && lt.sizeAnomaly != nil {
						lt.sizeAnomaly.ObserveLost(p.wireBytes)
					}
				}
			} else {
				due := p.sentAt.Add(rto)
				if pn < lt.largestAcked {
					if rackDue := p.sentAt.Add(rackThresh); rackDue.Before(due) {
						due = rackDue
					}
				}
				considerDue(due)
			}
		}
		lt.advanceOldestPNLocked()

		if hitPTO && now.Sub(lt.lastPTOAt) >= rto/2 {
			lt.ptoBackoff++
			lt.lastPTOAt = now
		}
		if lostCount > 0 && (lt.hasAck || lt.ptoBackoff >= 2) {
			lt.recordOutcomeLocked(now, 0, lostCount)
		}
		if lt.hasAck && lt.sizeAnomaly != nil && lt.sizeAnomaly.CommitRound(now) {
			triggered = true
			anomalyCB = lt.onSizeAnomaly
		}
		return lf, lt.ptoBackoff, lt.cachedLossRate, lt.srtt, mr, earliest
	}()
	if triggered && anomalyCB != nil {
		anomalyCB()
	}
	return lostFrames, ptoCount, lossRate, srtt, minRTT, nextDue
}
