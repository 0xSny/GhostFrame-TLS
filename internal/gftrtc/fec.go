package gftrtc

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fecMaxK           = 12
	fecSlotDataCap    = MaxFrameArea // 1318 = [uint16(len) || frameBytes(<=1316)]
	fecDefaultRings   = 64
	fecLowMemRings    = 16
	fecFlushDelay     = 8 * time.Millisecond
	fecGameFlushDelay = 5 * time.Millisecond
)

func xorBytes64(dst, src []byte) {
	n := len(src)
	i := 0
	for ; i+8 <= n; i += 8 {
		v := binary.LittleEndian.Uint64(dst[i:]) ^ binary.LittleEndian.Uint64(src[i:])
		binary.LittleEndian.PutUint64(dst[i:], v)
	}
	for ; i < n; i++ {
		dst[i] ^= src[i]
	}
}

// SelectFECCount picks adaptive XOR group size K from live packet loss rate.
func SelectFECCount(lossRate float64) uint8 {
	switch {
	case lossRate >= 0.06:
		return 6
	case lossRate >= 0.015:
		return 10
	default:
		return 0
	}
}

// SelectFECCountForTraffic picks adaptive XOR group size K, lowering the activation threshold
// to 0.2% (K=8) during interactive UDP gaming flows so mild loss triggers immediate XOR-FEC recovery.
func SelectFECCountForTraffic(lossRate float64, interactiveUDP bool) uint8 {
	if !interactiveUDP {
		return SelectFECCount(lossRate)
	}
	switch {
	case lossRate >= 0.06:
		return 6
	case lossRate >= 0.002:
		return 8
	default:
		return 0
	}
}

// FECEncoder performs fast uint64 word-aligned XOR parity encoding for outgoing source packets,
// and optional GF(256) multi-repair Cauchy-MDS encoding when enabled via SetRLCEnabled.
type FECEncoder struct {
	mu           sync.Mutex
	rlcEnabled   bool
	harqEnabled  bool
	groupID      uint32
	k            uint8
	r            uint8
	count        uint8
	maxLen       int
	firstAt      time.Time
	totalSources uint64
	harqSent     atomic.Uint64
	harqRing     []harqTxGroup
	harqMask     uint32
	xorBuf       [fecSlotDataCap]byte
	scratch      [fecSlotDataCap]byte
	srcBufs      [fecMaxK][fecSlotDataCap]byte
	srcLens      [fecMaxK]int
	repairWork   [fecSlotDataCap]byte
	parity       [FECHeaderLen + fecSlotDataCap]byte
}

// NewFECEncoder creates an adaptive XOR-FEC encoder starting at group 1.
func NewFECEncoder() *FECEncoder {
	return &FECEncoder{groupID: 1}
}

// SetRLCEnabled enables or disables GF(256) multi-repair Cauchy-MDS parity emission.
func (e *FECEncoder) SetRLCEnabled(on bool) {
	e.mu.Lock()
	e.rlcEnabled = on
	e.mu.Unlock()
}

// WrapPlaintext builds the complete plaintext `[6B FEC hdr | frameArea]` into out[:],
// and returns an optional parity plaintext (already prefixed with `[6B FEC hdr]`)
// whenever a group of K source packets completes.
// If flushParity is returned non-nil prior to encoding this packet (e.g., adaptive K switched to 0),
// both parities are returned cleanly.
func (e *FECEncoder) WrapPlaintext(dst []byte, frameArea []byte, lossRate float64, now time.Time) (srcPlain []byte, preFlushParity []byte, completedParity []byte) {
	return e.WrapPlaintextAdaptive(dst, frameArea, lossRate, false, now)
}

// WrapPlaintextAdaptive works like WrapPlaintext while allowing interactive UDP flows to use
// tighter loss thresholds for zero-stall FEC activation.
func (e *FECEncoder) WrapPlaintextAdaptive(dst []byte, frameArea []byte, lossRate float64, interactiveUDP bool, now time.Time) (srcPlain []byte, preFlushParity []byte, completedParity []byte) {
	srcPlain, pre, post := e.WrapPlaintextMulti(dst, frameArea, lossRate, interactiveUDP, now)
	if len(pre) > 0 {
		preFlushParity = pre[0]
	}
	if len(post) > 0 {
		completedParity = post[0]
	}
	return srcPlain, preFlushParity, completedParity
}

// WrapPlaintextMulti encodes one source packet and returns zero or more pre-flush and completed
// parity plaintexts (1 for legacy XOR mode, 1..fecMaxR for GF(256) multi-repair RLC mode).
func (e *FECEncoder) WrapPlaintextMulti(dst []byte, frameArea []byte, lossRate float64, interactiveUDP bool, now time.Time) (srcPlain []byte, preParities [][]byte, postParities [][]byte) {
	e.mu.Lock()
	defer e.mu.Unlock()

	var targetK, targetR uint8
	if e.rlcEnabled {
		targetK, targetR = SelectRLCFECParams(lossRate, interactiveUDP)
	} else {
		targetK = SelectFECCountForTraffic(lossRate, interactiveUDP)
		if targetK > 0 {
			targetR = 1
		}
	}
	if len(frameArea) > MaxFECFrameArea {
		targetK = 0
		targetR = 0
	}

	// If currently mid-group with an old K and FEC just disabled (or K shrunk past current count),
	// flush the pending group cleanly first so indices stay consistent.
	if e.count > 0 && (targetK == 0 || targetK <= e.count) {
		preParities = e.emitParitiesLocked()
	}

	if targetK == 0 {
		out := dst[:FECHeaderLen+len(frameArea)]
		binary.BigEndian.PutUint32(out[0:4], 0)
		out[4] = 0
		out[5] = 0
		copy(out[FECHeaderLen:], frameArea)
		return out, preParities, nil
	}

	if e.count == 0 {
		e.k = targetK
		e.r = targetR
		if e.r == 0 {
			e.r = 1
		}
		e.maxLen = 0
		e.firstAt = now
		clear(e.xorBuf[:])
	}

	idx := e.count
	recLen := 2 + len(frameArea)
	if recLen > e.maxLen {
		e.maxLen = recLen
	}
	if e.rlcEnabled {
		binary.BigEndian.PutUint16(e.srcBufs[idx][0:2], uint16(len(frameArea)))
		copy(e.srcBufs[idx][2:recLen], frameArea)
		e.srcLens[idx] = recLen
		xorBytes64(e.xorBuf[:recLen], e.srcBufs[idx][:recLen])
	} else {
		binary.BigEndian.PutUint16(e.scratch[0:2], uint16(len(frameArea)))
		copy(e.scratch[2:recLen], frameArea)
		xorBytes64(e.xorBuf[:recLen], e.scratch[:recLen])
	}

	gid := e.groupID
	k := e.k
	e.count++
	e.totalSources++

	out := dst[:FECHeaderLen+len(frameArea)]
	binary.BigEndian.PutUint32(out[0:4], gid)
	out[4] = idx
	out[5] = k
	copy(out[FECHeaderLen:], frameArea)

	if e.count == e.k {
		postParities = e.emitParitiesLocked()
	}
	return out, preParities, postParities
}

// HasPending reports whether the encoder holds an un-flushed partial FEC group.
func (e *FECEncoder) HasPending() bool {
	e.mu.Lock()
	ok := e.count > 0
	e.mu.Unlock()
	return ok
}

// NextFlushAt returns the timestamp when the pending un-flushed FEC group becomes due.
func (e *FECEncoder) NextFlushAt(delay time.Duration) (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.count == 0 {
		return time.Time{}, false
	}
	if delay <= 0 {
		delay = fecFlushDelay
	}
	return e.firstAt.Add(delay), true
}

// FlushIfDue seals and returns a shortened parity packet if the oldest un-flushed source packet
// is at least 8ms old, avoiding tail-packet delay on interactive/sparse traffic.
func (e *FECEncoder) FlushIfDue(now time.Time) ([]byte, bool) {
	return e.FlushIfDueWithDelay(now, fecFlushDelay)
}

// FlushIfDueWithDelay seals and returns a shortened parity packet after the specified delay.
func (e *FECEncoder) FlushIfDueWithDelay(now time.Time, delay time.Duration) ([]byte, bool) {
	return e.FlushIfDueWithPolicy(now, delay, 1)
}

// FlushIfDueWithPolicy works like FlushIfDueWithDelay, but a due group holding fewer than
// minGroup source packets is closed without emitting parity. A one-packet group's parity is a
// full duplicate of that packet (100% overhead); outside interactive UDP, ARQ recovers that
// loss instead. The decoder never waits for parity, so skipping it is always safe.
func (e *FECEncoder) FlushIfDueWithPolicy(now time.Time, delay time.Duration, minGroup int) ([]byte, bool) {
	parities, ok := e.FlushIfDueMulti(now, delay, minGroup)
	if !ok || len(parities) == 0 {
		return nil, false
	}
	return parities[0], true
}

// FlushIfDueMulti seals and returns one or more parity packets when the oldest un-flushed source
// packet has waited at least delay and the group has at least minGroup source packets.
func (e *FECEncoder) FlushIfDueMulti(now time.Time, delay time.Duration, minGroup int) ([][]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if delay <= 0 {
		delay = fecFlushDelay
	}
	if e.count == 0 || now.Sub(e.firstAt) < delay {
		return nil, false
	}
	if int(e.count) < minGroup {
		e.dropGroupLocked()
		return nil, false
	}
	parities := e.emitParitiesLocked()
	return parities, len(parities) > 0
}

// dropGroupLocked abandons the pending group without parity and advances to a fresh group ID.
func (e *FECEncoder) dropGroupLocked() {
	e.groupID++
	if e.groupID == 0 {
		e.groupID = 1
	}
	e.count = 0
	e.maxLen = 0
}

func (e *FECEncoder) emitParitiesLocked() [][]byte {
	actualCount := e.count
	if actualCount == 0 {
		return nil
	}
	mlen := e.maxLen
	if mlen < 2 {
		mlen = 2
	}

	var out [][]byte
	if !e.rlcEnabled {
		binary.BigEndian.PutUint32(e.parity[0:4], e.groupID)
		e.parity[4] = actualCount // FECIdx == FECCount signals legacy parity & carries exact group count
		e.parity[5] = actualCount
		copy(e.parity[FECHeaderLen:FECHeaderLen+mlen], e.xorBuf[:mlen])

		res := make([]byte, FECHeaderLen+mlen)
		copy(res, e.parity[:FECHeaderLen+mlen])
		out = [][]byte{res}
	} else {
		actualR := int(e.r)
		if actualR < 1 {
			actualR = 1
		}
		if e.k > 0 && int(actualCount) < int(e.k) {
			actualR = (actualR*int(actualCount) + int(e.k) - 1) / int(e.k)
		}
		if actualR < 1 {
			actualR = 1
		}
		if actualR > fecMaxR {
			actualR = fecMaxR
		}
		if actualR > int(actualCount) {
			actualR = int(actualCount)
		}

		out = make([][]byte, actualR)
		// Repair 0: row 0 of cauchyCoeff is all 1s, so reuse e.xorBuf directly (zero GF multiplies).
		r0 := make([]byte, FECHeaderLen+mlen)
		binary.BigEndian.PutUint32(r0[0:4], e.groupID)
		r0[4] = fecRLCParityFlag | 0
		r0[5] = actualCount
		copy(r0[FECHeaderLen:FECHeaderLen+mlen], e.xorBuf[:mlen])
		out[0] = r0

		for rIdx := 1; rIdx < actualR; rIdx++ {
			clear(e.repairWork[:mlen])
			coeffs := &cauchyCoeff[rIdx]
			for j := 0; j < int(actualCount); j++ {
				slen := e.srcLens[j]
				if slen > mlen {
					slen = mlen
				}
				gfMulAdd(e.repairWork[:slen], e.srcBufs[j][:slen], coeffs[j])
			}
			rp := make([]byte, FECHeaderLen+mlen)
			binary.BigEndian.PutUint32(rp[0:4], e.groupID)
			rp[4] = fecRLCParityFlag | uint8(rIdx)
			rp[5] = actualCount
			copy(rp[FECHeaderLen:FECHeaderLen+mlen], e.repairWork[:mlen])
			out[rIdx] = rp
		}
		if e.harqEnabled {
			e.saveHARQGroupLocked(e.groupID, actualCount, mlen, uint8(actualR), time.Now())
		}
	}

	e.groupID++
	if e.groupID == 0 {
		e.groupID = 1
	}
	e.count = 0
	e.maxLen = 0
	return out
}

type fecGroupSlot struct {
	groupID           uint32
	expectedK         uint8
	hasAuthoritativeK bool
	recvMask          uint16
	recvCount         uint8
	repairMask        uint16
	repairCount       uint8
	repairRowID       [fecMaxR]uint8
	repairLen         int
	recovered         bool
	maxLen            int
	firstSeenAt       time.Time
	lastHARQAt        time.Time
	harqTries         uint8
	src               [fecMaxK][fecSlotDataCap]byte
	srcLen            [fecMaxK]int
	repairs           [fecMaxR][fecSlotDataCap]byte
}

// FECDecoder maintains a fixed-size ring pool of XOR / GF(256) Cauchy-MDS FEC groups
// for 0ms single- and multi-packet loss recovery, plus optional HARQ deficit tracking.
type FECDecoder struct {
	mu             sync.Mutex
	harqEnabled    bool
	highestGroupID uint32
	slots          []fecGroupSlot
	mask           uint32
	recovered      atomic.Uint64
	harqRecovered  atomic.Uint64
	work           [fecSlotDataCap]byte
	rhs            [fecMaxR][fecSlotDataCap]byte
}

// NewFECDecoder constructs an adaptive ring-buffer XOR/RLC FEC decoder.
func NewFECDecoder() *FECDecoder {
	n := fecDefaultRings
	if IsLowMemMode() {
		n = fecLowMemRings
	}
	return &FECDecoder{
		slots: make([]fecGroupSlot, n),
		mask:  uint32(n - 1),
	}
}

// RecoveredCount returns the total number of packets reconstructed at 0ms by FEC.
func (d *FECDecoder) RecoveredCount() uint64 { return d.recovered.Load() }

// Process feeds one decrypted source or parity packet into the FEC ring pool.
// If a missing source packet from this group is immediately reconstructed, it returns
// the recovered frameArea slice (copied safely for caller processing) and ok=true.
func (d *FECDecoder) Process(groupID uint32, fecIdx, fecCount uint8, body []byte) (recoveredFrameArea []byte, ok bool) {
	recs := d.ProcessMulti(groupID, fecIdx, fecCount, body)
	if len(recs) == 0 {
		return nil, false
	}
	return recs[0], true
}

// ProcessMulti feeds one decrypted source, legacy XOR parity, or GF(256) RLC repair packet
// into the FEC ring pool and returns zero or more reconstructed source frameArea slices.
func (d *FECDecoder) ProcessMulti(groupID uint32, fecIdx, fecCount uint8, body []byte) [][]byte {
	if fecCount == 0 || fecCount > fecMaxK || groupID == 0 {
		return nil
	}

	isRepair := false
	repairIdx := uint8(0)
	if fecIdx&fecRLCParityFlag != 0 {
		repairIdx = fecIdx & 0x7F
		isRepair = true
	} else if fecIdx == fecCount {
		repairIdx = 0
		isRepair = true
	} else if fecIdx > fecCount {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if isRepair {
		maxRows := uint8(fecMaxR)
		if d.harqEnabled {
			maxRows = uint8(fecMaxTotalR)
		}
		if repairIdx >= maxRows {
			return nil
		}
	}

	if groupID > d.highestGroupID {
		d.highestGroupID = groupID
	}

	slot := &d.slots[groupID&d.mask]
	if slot.groupID != groupID {
		slot.groupID = groupID
		slot.expectedK = fecCount
		slot.hasAuthoritativeK = false
		slot.recvMask = 0
		slot.recvCount = 0
		slot.repairMask = 0
		slot.repairCount = 0
		slot.repairLen = 0
		slot.recovered = false
		slot.maxLen = 0
		slot.firstSeenAt = time.Now()
		slot.lastHARQAt = time.Time{}
		slot.harqTries = 0
	}

	if isRepair {
		if len(body) < 2 || len(body) > fecSlotDataCap {
			return nil
		}
		if slot.repairCount > 0 && len(body) != slot.repairLen {
			return nil
		}
		slot.expectedK = fecCount
		slot.hasAuthoritativeK = true
		rBit := uint16(1) << repairIdx
		if slot.repairMask&rBit == 0 && int(slot.repairCount) < fecMaxR {
			pos := slot.repairCount
			copy(slot.repairs[pos][:len(body)], body)
			slot.repairRowID[pos] = repairIdx
			slot.repairLen = len(body)
			slot.repairMask |= rBit
			slot.repairCount++
			if len(body) > slot.maxLen {
				slot.maxLen = len(body)
			}
		}
	} else {
		if len(body) > MaxFECFrameArea {
			return nil
		}
		bit := uint16(1) << fecIdx
		if slot.recvMask&bit == 0 {
			recLen := 2 + len(body)
			binary.BigEndian.PutUint16(slot.src[fecIdx][0:2], uint16(len(body)))
			copy(slot.src[fecIdx][2:recLen], body)
			slot.srcLen[fecIdx] = recLen
			slot.recvMask |= bit
			slot.recvCount++
			if recLen > slot.maxLen {
				slot.maxLen = recLen
			}
		}
		if !slot.hasAuthoritativeK && fecCount > slot.expectedK {
			slot.expectedK = fecCount
		}
	}

	if !slot.hasAuthoritativeK || slot.recovered || slot.expectedK == 0 || slot.repairCount == 0 {
		return nil
	}

	k := int(slot.expectedK)
	var missing [fecMaxK]int
	m := 0
	for i := 0; i < k; i++ {
		if slot.recvMask&(uint16(1)<<i) == 0 {
			missing[m] = i
			m++
		}
	}
	if m == 0 {
		slot.recovered = true
		return nil
	}
	if int(slot.repairCount) < m || m > fecMaxR {
		return nil
	}

	mlen := slot.repairLen
	if mlen < 2 || mlen > fecSlotDataCap {
		return nil
	}

	// Fast path: single missing packet with repair row 0 (pure XOR, zero GF multiplies).
	if m == 1 && (slot.repairMask&1) != 0 {
		row0Pos := -1
		for pos := 0; pos < int(slot.repairCount); pos++ {
			if slot.repairRowID[pos] == 0 {
				row0Pos = pos
				break
			}
		}
		if row0Pos >= 0 {
			missingIdx := missing[0]
			copy(d.work[:mlen], slot.repairs[row0Pos][:mlen])
			for i := 0; i < k; i++ {
				if i == missingIdx {
					continue
				}
				slen := slot.srcLen[i]
				if slen > mlen {
					slen = mlen
				}
				xorBytes64(d.work[:slen], slot.src[i][:slen])
			}
			origLen := int(binary.BigEndian.Uint16(d.work[0:2]))
			if origLen > MaxFECFrameArea || 2+origLen > mlen {
				return nil
			}
			slot.recovered = true
			d.recovered.Add(1)
			out := make([]byte, origLen)
			copy(out, d.work[2:2+origLen])
			return [][]byte{out}
		}
	}

	// General GF(256) Cauchy-MDS Gauss-Jordan elimination over m missing symbols.
	if int(slot.repairCount) < m {
		return nil
	}

	var mat [fecMaxR][fecMaxR]byte
	usedHARQRow := slot.harqTries > 0
	for a := 0; a < m; a++ {
		rIdx := int(slot.repairRowID[a])
		if rIdx >= fecMaxR {
			usedHARQRow = true
		}
		coeffs := &cauchyCoeff[rIdx]
		for b := 0; b < m; b++ {
			mat[a][b] = coeffs[missing[b]]
		}
		copy(d.rhs[a][:mlen], slot.repairs[a][:mlen])
		for j := 0; j < k; j++ {
			if slot.recvMask&(uint16(1)<<j) == 0 {
				continue
			}
			slen := slot.srcLen[j]
			if slen > mlen {
				slen = mlen
			}
			gfMulAdd(d.rhs[a][:slen], slot.src[j][:slen], coeffs[j])
		}
	}

	for col := 0; col < m; col++ {
		pivotRow := -1
		for row := col; row < m; row++ {
			if mat[row][col] != 0 {
				pivotRow = row
				break
			}
		}
		if pivotRow < 0 {
			return nil
		}
		if pivotRow != col {
			for j := col; j < m; j++ {
				mat[col][j], mat[pivotRow][j] = mat[pivotRow][j], mat[col][j]
			}
			for j := 0; j < mlen; j++ {
				d.rhs[col][j], d.rhs[pivotRow][j] = d.rhs[pivotRow][j], d.rhs[col][j]
			}
		}
		inv := gfInvTable[mat[col][col]]
		if inv != 1 {
			for j := col; j < m; j++ {
				mat[col][j] = gfMulTable[mat[col][j]][inv]
			}
			gfScale(d.rhs[col][:mlen], inv)
		}
		for row := 0; row < m; row++ {
			if row == col {
				continue
			}
			factor := mat[row][col]
			if factor == 0 {
				continue
			}
			mat[row][col] = 0
			for j := col + 1; j < m; j++ {
				mat[row][j] ^= gfMulTable[factor][mat[col][j]]
			}
			gfMulAdd(d.rhs[row][:mlen], d.rhs[col][:mlen], factor)
		}
	}

	// Atomically validate all recovered lengths before marking the slot recovered.
	var lens [fecMaxR]int
	for b := 0; b < m; b++ {
		origLen := int(binary.BigEndian.Uint16(d.rhs[b][0:2]))
		if origLen > MaxFECFrameArea || 2+origLen > mlen {
			return nil
		}
		lens[b] = origLen
	}

	slot.recovered = true
	d.recovered.Add(uint64(m))
	if usedHARQRow {
		d.harqRecovered.Add(uint64(m))
	}
	out := make([][]byte, m)
	for b := 0; b < m; b++ {
		origLen := lens[b]
		buf := make([]byte, origLen)
		copy(buf, d.rhs[b][2:2+origLen])
		out[b] = buf
	}
	return out
}
