package gftrtc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestHandshakeFlagSACKOWDAndRLCFECNegotiation(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	var cid [8]byte
	copy(cid[:], "neg-123!")
	now := time.Now()

	req, cliPriv, txID, err := BuildClientBindingReq(psk, cid, 200, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed, ok := ParseClientBindingReq(req, psk, NewReplayGuard(), now)
	if !ok {
		t.Fatal("ParseClientBindingReq failed")
	}
	if parsed.ClientFlags&(FlagSACKOWD|FlagRLCFEC) != (FlagSACKOWD | FlagRLCFEC) {
		t.Fatalf("expected FlagSACKOWD|FlagRLCFEC in client req, got 0x%x", parsed.ClientFlags)
	}

	resp, _, err := BuildServerBindingResp(psk, parsed, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}, 42, 200, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	sResp, _, ok := ParseServerBindingResp(resp, psk, cliPriv, txID)
	if !ok {
		t.Fatal("ParseServerBindingResp failed")
	}
	if sResp.Flags&(FlagSACKOWD|FlagRLCFEC) != (FlagSACKOWD | FlagRLCFEC) {
		t.Fatalf("expected FlagSACKOWD|FlagRLCFEC echoed in server resp, got 0x%x", sResp.Flags)
	}

	// Legacy peer without FlagSACKOWD|FlagRLCFEC must not get them enabled.
	legacyReq := *parsed
	legacyReq.ClientFlags &^= (FlagSACKOWD | FlagRLCFEC)
	legacyResp, _, err := BuildServerBindingResp(psk, &legacyReq, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}, 43, 200, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsedLeg, _, ok := ParseServerBindingResp(legacyResp, psk, cliPriv, txID)
	if !ok {
		t.Fatal("ParseServerBindingResp failed for legacy req")
	}
	if parsedLeg.Flags&(FlagSACKOWD|FlagRLCFEC) != 0 {
		t.Fatalf("legacy peer must not receive FlagSACKOWD|FlagRLCFEC, got 0x%x", parsedLeg.Flags)
	}
}

func TestFrameSACKOWDRoundTripAndBounds(t *testing.T) {
	blocks := []SACKBlock{{Gap: 0, Len: 3}, {Gap: 2, Len: 1}}
	recvTs := int64(-123456) // signed monotonic delta can be negative relative to sender clock
	frame := encodeFrameSACKOWD(99, 4200, recvTs, blocks)
	if frame[0] != FrameSACKOWD {
		t.Fatalf("expected FrameSACKOWD type byte, got 0x%x", frame[0])
	}
	if len(frame) != 22+len(blocks)*4 {
		t.Fatalf("unexpected frame len %d", len(frame))
	}

	keys, _, err := deriveSessionKeys([]byte("shared-secret-32bytes-0123456789"), []byte("test-psk-0123456789abcdef012345"), [12]byte{1, 2, 3}, false)
	if err != nil {
		t.Fatal(err)
	}
	var cid [8]byte
	sess := newRTCSession(true, 1001, cid, "", 0, keys, 0, nil, nil)
	now := time.Now()
	sess.loss.SetEpoch(now)
	sess.loss.OnPacketSent(99, 1200, nil, now)

	_ = sess.dispatchFrames(frame, now.Add(40*time.Millisecond))
	q, has := sess.loss.OWDQueue()
	if !has {
		t.Fatal("expected OWD sample recorded from FrameSACKOWD")
	}
	if q != 0 {
		t.Fatalf("expected first OWD queue delta = 0, got %v", q)
	}

	// Truncated frames must return safely without panic or state corruption.
	for cut := 1; cut < len(frame); cut++ {
		_ = sess.dispatchFrames(frame[:cut], now.Add(50*time.Millisecond))
	}
}

func TestLossTrackerOWDSignedClockAndWindow(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	lt := NewLossTracker()
	lt.SetEpoch(base)

	// Clock offset = -500ms (receiver clock behind sender clock by 500ms).
	const clockOffsetUs int64 = -500_000
	baseOWDUs := int64(20_000) // 20ms propagation

	// Packet 1: clean baseline
	lt.OnPacketSent(1, 1000, nil, base)
	sr := lt.OnSACKWithOWD(1, 0, baseOWDUs+clockOffsetUs, true, nil, base.Add(40*time.Millisecond))
	if !sr.HasOWD || sr.OWDQueue != 0 {
		t.Fatalf("baseline OWD mismatch: has=%v q=%v", sr.HasOWD, sr.OWDQueue)
	}

	// Packet 2: +60ms forward queueing spike
	t2 := base.Add(100 * time.Millisecond)
	lt.OnPacketSent(2, 1000, nil, t2)
	recv2Us := t2.Sub(base).Microseconds() + baseOWDUs + 60_000 + clockOffsetUs
	sr = lt.OnSACKWithOWD(2, 0, recv2Us, true, nil, t2.Add(100*time.Millisecond))
	// Smoothed (3*0 + 60ms) / 4 = 15ms
	if sr.OWDQueue != 15*time.Millisecond {
		t.Fatalf("expected smoothed OWD queue 15ms, got %v", sr.OWDQueue)
	}

	// Advance past 30s minOWD window: baseline expires and new higher offset becomes min.
	t3 := base.Add(35 * time.Second)
	lt.OnPacketSent(3, 1000, nil, t3)
	recv3Us := t3.Sub(base).Microseconds() + baseOWDUs + 100_000 + clockOffsetUs
	sr = lt.OnSACKWithOWD(3, 0, recv3Us, true, nil, t3.Add(140*time.Millisecond))
	if !sr.HasOWD {
		t.Fatal("expected HasOWD after window roll")
	}

	// ResetRTT must clear OWD state cleanly.
	lt.ResetRTT()
	if q, has := lt.OWDQueue(); has || q != 0 {
		t.Fatalf("expected OWD cleared after ResetRTT, got has=%v q=%v", has, q)
	}
}

func TestSmartBrutalCCOWDDecoupling(t *testing.T) {
	now := time.Now()

	// Reverse-path RTT bloat: SRTT jumps from 40ms to 160ms, but forward OWD queue stays at 2ms.
	ccRev := NewSmartBrutalCCForRole(50, false)
	before := ccRev.PacingMbps()
	ccRev.OnFeedbackOWD(200_000, 0.0, 160*time.Millisecond, 40*time.Millisecond, 2*time.Millisecond, true, 0, now.Add(200*time.Millisecond))
	after := ccRev.PacingMbps()
	if ccRev.state == ccDrain || after < before*0.99 {
		t.Fatalf("reverse-path RTT bloat must not trigger Zone B backoff: state=%d before=%.2f after=%.2f", ccRev.state, before, after)
	}

	// Forward-path queueing: SRTT=120ms, minRTT=40ms, forward OWD queue=80ms -> must enter Drain and back off 0.80x.
	ccFwd := NewSmartBrutalCCForRole(50, false)
	beforeFwd := ccFwd.PacingMbps()
	ccFwd.OnFeedbackOWD(200_000, 0.0, 120*time.Millisecond, 40*time.Millisecond, 80*time.Millisecond, true, 0, now.Add(200*time.Millisecond))
	afterFwd := ccFwd.PacingMbps()
	if ccFwd.state != ccDrain || afterFwd >= beforeFwd*0.85 {
		t.Fatalf("forward-path queueing must trigger Zone B Drain: state=%d before=%.2f after=%.2f", ccFwd.state, beforeFwd, afterFwd)
	}
}

func TestSmartBrutalCCPolicerVsRandomLoss(t *testing.T) {
	now := time.Now()

	// 1. Random loss where goodput scales with send rate must NOT trigger policer mode.
	ccRand := NewSmartBrutalCCForRole(0, false)
	for round := 1; round <= 6; round++ {
		ts := now.Add(time.Duration(round) * 100 * time.Millisecond)
		// Delivered bytes scale up proportionally each round under constant 15% random loss.
		acked := 300_000 * round
		ccRand.OnFeedbackOWD(acked, 0.15, 60*time.Millisecond, 60*time.Millisecond, 1*time.Millisecond, true, 0, ts)
	}
	if ccRand.PolicerActive() {
		t.Fatal("random loss with scaling goodput must not activate policer ceiling")
	}

	// 2. Unbuffered 20 Mbps (2.5 MB/s) policer on server Auto-Probe: flat RTT, flat goodput, rising loss.
	ccPol := NewSmartBrutalCCForRole(0, false)
	const capBytesPer100ms = 250_000 // 20 Mbps
	ts := now
	losses := []float64{0.02, 0.16, 0.24, 0.30, 0.35}
	for _, loss := range losses {
		ts = ts.Add(100 * time.Millisecond)
		ccPol.OnFeedbackOWD(capBytesPer100ms, loss, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts)
	}
	if !ccPol.PolicerActive() {
		t.Fatal("expected unbuffered policer wall to be detected")
	}
	paced := ccPol.PacingMbps()
	if paced > 22.0 {
		t.Fatalf("expected pacing anchored near 20 Mbps policer ceiling, got %.2f Mbps", paced)
	}

	// 3. ProbeUp hitting policer stays anchored and increases backoff exponent.
	prevExp := ccPol.policerBackoffExp
	ccPol.mu.Lock()
	ccPol.state = ccProbeUp
	ccPol.probeBaseGoodput = 2_500_000
	ccPol.probeBaseLoss = 0.05
	ccPol.baseRate = 3_000_000
	ccPol.mu.Unlock()
	ts = ts.Add(100 * time.Millisecond)
	ccPol.OnFeedbackOWD(capBytesPer100ms, 0.18, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts)
	if !ccPol.PolicerActive() || ccPol.state != ccCruise || ccPol.policerBackoffExp <= prevExp {
		t.Fatalf("expected ProbeUp policer hit to return to Cruise with higher backoff (active=%v state=%d exp=%d->%d)",
			ccPol.PolicerActive(), ccPol.state, prevExp, ccPol.policerBackoffExp)
	}

	// 4. ProbeUp succeeding with >8% higher goodput clears policer state.
	ccPol.mu.Lock()
	ccPol.state = ccProbeUp
	ccPol.probeBaseGoodput = 2_500_000
	ccPol.probeBaseLoss = 0.05
	ccPol.baseRate = 4_000_000
	ccPol.mu.Unlock()
	ts = ts.Add(100 * time.Millisecond)
	ccPol.OnFeedbackOWD(400_000, 0.02, 50*time.Millisecond, 50*time.Millisecond, 0, true, 0, ts)
	if ccPol.PolicerActive() {
		t.Fatal("expected policer state to clear when ProbeUp achieves significantly higher goodput")
	}
}

func TestGF256AndCauchyMDSInvertibility(t *testing.T) {
	// Field identities
	for a := 1; a < 256; a++ {
		inv := gfInvTable[a]
		if gfMulTable[a][inv] != 1 {
			t.Fatalf("gfInv failed for %d: %d * %d = %d", a, a, inv, gfMulTable[a][inv])
		}
		if gfMulTable[a][0] != 0 || gfMulTable[a][1] != byte(a) {
			t.Fatalf("gfMul identity failed for %d", a)
		}
	}
	// Row 0 must be all 1s for pure XOR fast path.
	for j := 0; j < fecMaxK; j++ {
		if cauchyCoeff[0][j] != 1 {
			t.Fatalf("cauchyCoeff[0][%d] = %d, want 1", j, cauchyCoeff[0][j])
		}
	}
	// Verify every square submatrix selected from representative (m, rows, cols) is full rank.
	invertible := func(rows, cols []int) bool {
		m := len(rows)
		var mat [fecMaxR][fecMaxR]byte
		for a := 0; a < m; a++ {
			for b := 0; b < m; b++ {
				mat[a][b] = cauchyCoeff[rows[a]][cols[b]]
			}
		}
		for col := 0; col < m; col++ {
			piv := -1
			for row := col; row < m; row++ {
				if mat[row][col] != 0 {
					piv = row
					break
				}
			}
			if piv < 0 {
				return false
			}
			if piv != col {
				mat[col], mat[piv] = mat[piv], mat[col]
			}
			inv := gfInvTable[mat[col][col]]
			for j := col; j < m; j++ {
				mat[col][j] = gfMulTable[mat[col][j]][inv]
			}
			for row := 0; row < m; row++ {
				if row == col || mat[row][col] == 0 {
					continue
				}
				f := mat[row][col]
				for j := col; j < m; j++ {
					mat[row][j] ^= gfMulTable[f][mat[col][j]]
				}
			}
		}
		return true
	}

	// Exhaustively check all 2x2 submatrices across 6x12.
	for r1 := 0; r1 < fecMaxR; r1++ {
		for r2 := r1 + 1; r2 < fecMaxR; r2++ {
			for c1 := 0; c1 < fecMaxK; c1++ {
				for c2 := c1 + 1; c2 < fecMaxK; c2++ {
					if !invertible([]int{r1, r2}, []int{c1, c2}) {
						t.Fatalf("singular 2x2 Cauchy submatrix rows=[%d,%d] cols=[%d,%d]", r1, r2, c1, c2)
					}
				}
			}
		}
	}
	// Check full 6x6 submatrices across column shifts.
	allRows := []int{0, 1, 2, 3, 4, 5}
	for start := 0; start <= fecMaxK-fecMaxR; start++ {
		cols := []int{start, start + 1, start + 2, start + 3, start + 4, start + 5}
		if !invertible(allRows, cols) {
			t.Fatalf("singular 6x6 Cauchy submatrix at cols=%v", cols)
		}
	}
}

func TestSelectRLCFECParams(t *testing.T) {
	if k, r := SelectRLCFECParams(0.0, false); k != 0 || r != 0 {
		t.Fatalf("expected clean bulk (0,0), got (%d,%d)", k, r)
	}
	if k, r := SelectRLCFECParams(0.005, false); k != 0 || r != 0 {
		t.Fatalf("expected sub-threshold bulk (0,0), got (%d,%d)", k, r)
	}
	if k, r := SelectRLCFECParams(0.005, true); k == 0 || r == 0 {
		t.Fatalf("expected interactive UDP at 0.5%% loss to enable FEC, got (%d,%d)", k, r)
	}
	prevR := uint8(0)
	for _, loss := range []float64{0.01, 0.03, 0.08, 0.15, 0.25, 0.35} {
		k, r := SelectRLCFECParams(loss, false)
		if k == 0 || k > fecMaxK || r == 0 || r > fecMaxR {
			t.Fatalf("invalid params at loss=%.2f: (%d,%d)", loss, k, r)
		}
		if r < prevR {
			t.Fatalf("expected non-decreasing repair count: loss=%.2f got r=%d < prev=%d", loss, r, prevR)
		}
		prevR = r
	}
}

func TestRLCMultiPacketBurstRecovery(t *testing.T) {
	enc := NewFECEncoder()
	enc.SetRLCEnabled(true)
	dec := NewFECDecoder()
	now := time.Now()

	// At 35% loss, SelectRLCFECParams picks k=8, r=fecMaxR (6).
	k, r := SelectRLCFECParams(0.35, false)
	if r < 6 {
		t.Fatalf("expected r=6 at 35%% loss, got k=%d r=%d", k, r)
	}

	var dst [FECHeaderLen + fecSlotDataCap]byte
	sources := make([][]byte, k)
	srcPkts := make([][]byte, k)
	var parities [][]byte

	for i := 0; i < int(k); i++ {
		msg := []byte(fmt.Sprintf("rlc-burst-packet-%d-payload-%s", i, bytes.Repeat([]byte{'A' + byte(i)}, 10+i*17)))
		sources[i] = msg
		sp, _, post := enc.WrapPlaintextMulti(dst[:], msg, 0.35, false, now)
		cp := make([]byte, len(sp))
		copy(cp, sp)
		srcPkts[i] = cp
		if len(post) > 0 {
			parities = post
		}
	}
	if len(parities) != int(r) {
		t.Fatalf("expected %d parities, got %d", r, len(parities))
	}

	// Test dropping 2, 3, 4, 5, and 6 packets (including consecutive bursts and non-contiguous repairs).
	for dropCount := 2; dropCount <= 6; dropCount++ {
		d := NewFECDecoder()
		dropped := make(map[int]bool, dropCount)
		for i := 0; i < dropCount; i++ {
			dropped[i+1] = true // consecutive burst starting at index 1
		}
		var recovered [][]byte
		for i, sp := range srcPkts {
			if dropped[i] {
				continue
			}
			gid := binary.BigEndian.Uint32(sp[0:4])
			recovered = append(recovered, d.ProcessMulti(gid, sp[4], sp[5], sp[FECHeaderLen:])...)
		}
		// Use repairs from the back (non-contiguous, skipping repair 0 XOR fast path).
		for ri := len(parities) - 1; ri >= len(parities)-dropCount; ri-- {
			p := parities[ri]
			gid := binary.BigEndian.Uint32(p[0:4])
			recovered = append(recovered, d.ProcessMulti(gid, p[4], p[5], p[FECHeaderLen:])...)
		}
		if len(recovered) != dropCount {
			t.Fatalf("dropCount=%d: recovered %d packets, want %d", dropCount, len(recovered), dropCount)
		}
		for i := 0; i < dropCount; i++ {
			if !bytes.Equal(recovered[i], sources[i+1]) {
				t.Fatalf("dropCount=%d: recovered[%d] mismatch", dropCount, i)
			}
		}
	}

	// Malformed repair index >= fecMaxR or mismatched length must be rejected cleanly.
	gid := binary.BigEndian.Uint32(parities[0][0:4])
	if out := dec.ProcessMulti(gid, fecRLCParityFlag|fecMaxR, k, parities[0][FECHeaderLen:]); out != nil {
		t.Fatal("out-of-range repair index must be rejected")
	}
	_ = dec.ProcessMulti(gid, parities[0][4], parities[0][5], parities[0][FECHeaderLen:])
	if out := dec.ProcessMulti(gid, parities[1][4], parities[1][5], parities[1][FECHeaderLen:len(parities[1])-1]); out != nil {
		t.Fatal("mismatched repair length must be rejected")
	}
}

func TestRLCEarlyFlushAndLegacyInterop(t *testing.T) {
	enc := NewFECEncoder()
	enc.SetRLCEnabled(true)
	dec := NewFECDecoder()
	now := time.Now()
	var dst [FECHeaderLen + fecSlotDataCap]byte

	var srcs [][]byte
	for i := 0; i < 4; i++ {
		msg := []byte(fmt.Sprintf("early-%d-%s", i, bytes.Repeat([]byte{'x'}, i*12)))
		srcs = append(srcs, msg)
		_, _, _ = enc.WrapPlaintextMulti(dst[:], msg, 0.30, false, now)
	}
	parities, ok := enc.FlushIfDueMulti(now.Add(20*time.Millisecond), fecFlushDelay, 2)
	if !ok || len(parities) < 2 {
		t.Fatalf("expected >=2 flushed parities for 4-packet group at 30%% loss, got ok=%v n=%d", ok, len(parities))
	}
	// Recover missing packet 0 and 2 from only packets 1, 3 + two repairs.
	gid := binary.BigEndian.Uint32(parities[0][0:4])
	_ = dec.ProcessMulti(gid, 1, 4, srcs[1])
	_ = dec.ProcessMulti(gid, 3, 4, srcs[3])
	_ = dec.ProcessMulti(gid, parities[0][4], parities[0][5], parities[0][FECHeaderLen:])
	recs := dec.ProcessMulti(gid, parities[1][4], parities[1][5], parities[1][FECHeaderLen:])
	if len(recs) != 2 || !bytes.Equal(recs[0], srcs[0]) || !bytes.Equal(recs[1], srcs[2]) {
		t.Fatalf("early flush recovery mismatch: len=%d", len(recs))
	}

	// Legacy XOR parity (fecIdx == fecCount, no 0x80 flag) must still decode in ProcessMulti.
	legEnc := NewFECEncoder()
	legDec := NewFECDecoder()
	s0, _, _ := legEnc.WrapPlaintextAdaptive(dst[:], []byte("legacy-0"), 0.10, false, now)
	s0c := append([]byte(nil), s0...)
	_, _, _ = legEnc.WrapPlaintextAdaptive(dst[:], []byte("legacy-1"), 0.10, false, now)
	p, ok := legEnc.FlushIfDueWithPolicy(now.Add(20*time.Millisecond), fecFlushDelay, 2)
	if !ok {
		t.Fatal("expected legacy parity")
	}
	lgid := binary.BigEndian.Uint32(s0c[0:4])
	_ = legDec.ProcessMulti(lgid, s0c[4], s0c[5], s0c[FECHeaderLen:])
	rec, ok := legDec.Process(lgid, p[4], p[5], p[FECHeaderLen:])
	if !ok || string(rec) != "legacy-1" {
		t.Fatalf("legacy XOR interop failed: ok=%v got=%q", ok, rec)
	}
}
