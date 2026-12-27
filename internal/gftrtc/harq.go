package gftrtc

import (
	"encoding/binary"
	"time"
)

const (
	harqTxRingDefault   = 32
	harqTxRingLowMem    = 8
	harqTxTTL           = 800 * time.Millisecond
	harqRxMaxAge        = 450 * time.Millisecond
	harqRxMinDelay      = 15 * time.Millisecond
	harqRxMaxTries      = 3
	harqMaxReqEntries   = 8
	harqMaxRepairsPerRq = 3
)

// harqNeed describes an incomplete FEC group that still lacks extra repair symbols.
type harqNeed struct {
	GroupID uint32
	Need    uint8
}

type harqTxGroup struct {
	groupID       uint32
	k             uint8
	maxLen        int
	nextRepairIdx uint8
	createdAt     time.Time
	srcBufs       [fecMaxK][fecSlotDataCap]byte
	srcLens       [fecMaxK]int
}

// encodeFrameHARQReq encodes [FrameHARQReq | 1B count | count*(4B groupID | 1B need)].
func encodeFrameHARQReq(needs []harqNeed) []byte {
	n := len(needs)
	if n > harqMaxReqEntries {
		n = harqMaxReqEntries
	}
	b := make([]byte, 2+n*5)
	b[0] = FrameHARQReq
	b[1] = uint8(n)
	off := 2
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(b[off:off+4], needs[i].GroupID)
		b[off+4] = needs[i].Need
		off += 5
	}
	return b
}

// SetHARQEnabled enables bounded source-group caching on the FEC encoder so on-demand
// FrameHARQReq messages can be answered with fresh linearly-independent Cauchy repair rows.
func (e *FECEncoder) SetHARQEnabled(on bool) {
	e.mu.Lock()
	e.harqEnabled = on
	if on && len(e.harqRing) == 0 {
		sz := harqTxRingDefault
		if IsLowMemMode() {
			sz = harqTxRingLowMem
		}
		e.harqRing = make([]harqTxGroup, sz)
		e.harqMask = uint32(sz - 1)
	}
	e.mu.Unlock()
}

// HARQSentCount returns total extra on-demand HARQ repair packets generated.
func (e *FECEncoder) HARQSentCount() uint64 {
	return e.harqSent.Load()
}

func (e *FECEncoder) saveHARQGroupLocked(gid uint32, k uint8, mlen int, nextRow uint8, now time.Time) {
	if !e.harqEnabled || len(e.harqRing) == 0 || k == 0 || k > fecMaxK || nextRow >= fecMaxTotalR {
		return
	}
	slot := &e.harqRing[gid&e.harqMask]
	slot.groupID = gid
	slot.k = k
	slot.maxLen = mlen
	slot.nextRepairIdx = nextRow
	slot.createdAt = now
	for j := 0; j < int(k); j++ {
		slen := e.srcLens[j]
		if slen > mlen {
			slen = mlen
		}
		copy(slot.srcBufs[j][:slen], e.srcBufs[j][:slen])
		slot.srcLens[j] = slen
	}
}

// GenerateHARQRepairs produces up to wantCount fresh Cauchy-MDS repair plaintexts
// for groupID from the bounded sender-side cache (rate-capped at 50% of total source packets).
func (e *FECEncoder) GenerateHARQRepairs(groupID uint32, wantCount int, now time.Time) [][]byte {
	if groupID == 0 || wantCount <= 0 {
		return nil
	}
	if wantCount > harqMaxRepairsPerRq {
		wantCount = harqMaxRepairsPerRq
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.harqEnabled || len(e.harqRing) == 0 {
		return nil
	}
	// Anti-amplification / bandwidth guard: HARQ replies never exceed half of source packets emitted.
	if e.totalSources > 0 && e.harqSent.Load() >= e.totalSources/2+4 {
		return nil
	}
	slot := &e.harqRing[groupID&e.harqMask]
	if slot.groupID != groupID || slot.k == 0 || now.Sub(slot.createdAt) > harqTxTTL {
		return nil
	}
	avail := int(fecMaxTotalR) - int(slot.nextRepairIdx)
	if avail <= 0 {
		return nil
	}
	if wantCount > avail {
		wantCount = avail
	}
	mlen := slot.maxLen
	if mlen < 2 || mlen > fecSlotDataCap {
		return nil
	}

	out := make([][]byte, 0, wantCount)
	for i := 0; i < wantCount; i++ {
		rIdx := int(slot.nextRepairIdx)
		slot.nextRepairIdx++

		clear(e.repairWork[:mlen])
		coeffs := &cauchyCoeff[rIdx]
		for j := 0; j < int(slot.k); j++ {
			slen := slot.srcLens[j]
			if slen > mlen {
				slen = mlen
			}
			gfMulAdd(e.repairWork[:slen], slot.srcBufs[j][:slen], coeffs[j])
		}
		rp := make([]byte, FECHeaderLen+mlen)
		binary.BigEndian.PutUint32(rp[0:4], groupID)
		rp[4] = fecRLCParityFlag | uint8(rIdx)
		rp[5] = slot.k
		copy(rp[FECHeaderLen:FECHeaderLen+mlen], e.repairWork[:mlen])
		out = append(out, rp)
	}
	if len(out) > 0 {
		e.harqSent.Add(uint64(len(out)))
	}
	return out
}

// SetHARQEnabled enables accepting extended HARQ Cauchy repair rows (6..11) and tracking
// incomplete groups for PollHARQNeeds on the decoder.
func (d *FECDecoder) SetHARQEnabled(on bool) {
	d.mu.Lock()
	d.harqEnabled = on
	d.mu.Unlock()
}

// HARQRecoveredCount returns the count of source packets recovered using at least one HARQ repair row.
func (d *FECDecoder) HARQRecoveredCount() uint64 {
	return d.harqRecovered.Load()
}

// NextHARQAt returns the earliest timestamp when an incomplete FEC group can request HARQ repairs.
func (d *FECDecoder) NextHARQAt(now time.Time, srtt time.Duration) (time.Time, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.harqEnabled {
		return time.Time{}, false
	}
	retryGap := srtt
	if retryGap < 40*time.Millisecond {
		retryGap = 40 * time.Millisecond
	}
	if retryGap > 200*time.Millisecond {
		retryGap = 200 * time.Millisecond
	}
	var earliest time.Time
	for i := range d.slots {
		slot := &d.slots[i]
		if slot.groupID == 0 || slot.recovered || !slot.hasAuthoritativeK || slot.expectedK == 0 {
			continue
		}
		if slot.recvCount >= slot.expectedK {
			continue
		}
		missing := int(slot.expectedK) - int(slot.recvCount)
		if missing > fecMaxR || missing-int(slot.repairCount) <= 0 {
			continue
		}
		if slot.harqTries >= harqRxMaxTries || now.Sub(slot.firstSeenAt) > harqRxMaxAge {
			continue
		}
		var due time.Time
		if !slot.lastHARQAt.IsZero() {
			due = slot.lastHARQAt.Add(retryGap)
		} else if d.highestGroupID > slot.groupID {
			due = now
		} else {
			due = slot.firstSeenAt.Add(harqRxMinDelay)
		}
		if due.Sub(slot.firstSeenAt) > harqRxMaxAge {
			continue
		}
		if earliest.IsZero() || due.Before(earliest) {
			earliest = due
		}
	}
	return earliest, !earliest.IsZero()
}

// PollHARQNeeds scans active incomplete groups and returns groups needing extra Cauchy repair symbols.
func (d *FECDecoder) PollHARQNeeds(now time.Time, srtt time.Duration) []harqNeed {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.harqEnabled {
		return nil
	}
	retryGap := srtt
	if retryGap < 40*time.Millisecond {
		retryGap = 40 * time.Millisecond
	}
	if retryGap > 200*time.Millisecond {
		retryGap = 200 * time.Millisecond
	}

	var needs []harqNeed
	for i := range d.slots {
		slot := &d.slots[i]
		if slot.groupID == 0 || slot.recovered || !slot.hasAuthoritativeK || slot.expectedK == 0 {
			continue
		}
		if slot.recvCount >= slot.expectedK {
			slot.recovered = true
			continue
		}
		missing := int(slot.expectedK) - int(slot.recvCount)
		if missing > fecMaxR {
			// Exceeds max solvable unknowns per group.
			continue
		}
		deficit := missing - int(slot.repairCount)
		if deficit <= 0 {
			continue
		}
		if slot.harqTries >= harqRxMaxTries {
			continue
		}
		age := now.Sub(slot.firstSeenAt)
		if age > harqRxMaxAge {
			continue
		}
		// Trigger once either minDelay elapsed OR a newer group has already been seen (indicating group closed on wire).
		newerSeen := d.highestGroupID > slot.groupID
		if !newerSeen && age < harqRxMinDelay {
			continue
		}
		if !slot.lastHARQAt.IsZero() && now.Sub(slot.lastHARQAt) < retryGap {
			continue
		}
		if deficit > harqMaxRepairsPerRq {
			deficit = harqMaxRepairsPerRq
		}
		slot.harqTries++
		slot.lastHARQAt = now
		needs = append(needs, harqNeed{
			GroupID: slot.groupID,
			Need:    uint8(deficit),
		})
		if len(needs) >= harqMaxReqEntries {
			break
		}
	}
	return needs
}
