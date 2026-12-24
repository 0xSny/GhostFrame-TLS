package gftrtc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHARQ12RowCauchyMDSAndOnDemandRecovery(t *testing.T) {
	// Verify every 6x6 submatrix involving HARQ rows 6..11 is invertible over GF(256).
	harqRows := [fecMaxR]int{6, 7, 8, 9, 10, 11}
	for startCol := 0; startCol <= fecMaxK-fecMaxR; startCol++ {
		var mat [fecMaxR][fecMaxR]byte
		for a := 0; a < fecMaxR; a++ {
			for b := 0; b < fecMaxR; b++ {
				mat[a][b] = cauchyCoeff[harqRows[a]][startCol+b]
			}
		}
		for col := 0; col < fecMaxR; col++ {
			piv := -1
			for r := col; r < fecMaxR; r++ {
				if mat[r][col] != 0 {
					piv = r
					break
				}
			}
			if piv < 0 {
				t.Fatalf("singular HARQ 6x6 Cauchy submatrix at startCol=%d col=%d", startCol, col)
			}
			if piv != col {
				mat[col], mat[piv] = mat[piv], mat[col]
			}
			inv := gfInvTable[mat[col][col]]
			for j := col; j < fecMaxR; j++ {
				mat[col][j] = gfMulTable[mat[col][j]][inv]
			}
			for r := 0; r < fecMaxR; r++ {
				if r == col || mat[r][col] == 0 {
					continue
				}
				f := mat[r][col]
				for j := col; j < fecMaxR; j++ {
					mat[r][j] ^= gfMulTable[f][mat[col][j]]
				}
			}
		}
	}

	// End-to-end HARQ group recovery:
	// First-shot RLC emits r=2 repairs (rows 0,1) for k=10 sources, but 4 sources are lost (deficit=2).
	// Decoder detects deficit via PollHARQNeeds, encoder generates fresh rows 2,3 via GenerateHARQRepairs,
	// and decoder reconstructs all 4 missing source packets byte-for-byte.
	enc := NewFECEncoder()
	enc.SetRLCEnabled(true)
	enc.SetHARQEnabled(true)

	dec := NewFECDecoder()
	dec.SetHARQEnabled(true)

	now := time.Now()
	const lossForR2 = 0.04 // k=10, r=2
	k, r := SelectRLCFECParams(lossForR2, false)
	if k != 10 || r < 2 {
		t.Fatalf("expected k=10 r>=2 at 4%% loss, got k=%d r=%d", k, r)
	}

	orig := make([][]byte, k)
	var srcPlains [][]byte
	var firstParities [][]byte
	for i := 0; i < int(k); i++ {
		p := make([]byte, 300+i*17)
		_, _ = rand.Read(p)
		orig[i] = p
		buf := make([]byte, FECHeaderLen+fecSlotDataCap)
		sp, _, post := enc.WrapPlaintextMulti(buf, p, lossForR2, false, now)
		cp := append([]byte(nil), sp...)
		srcPlains = append(srcPlains, cp)
		if len(post) > 0 {
			firstParities = post
		}
	}
	if len(firstParities) < 2 {
		t.Fatalf("expected >=2 first-shot repairs, got %d", len(firstParities))
	}
	gid := binary.BigEndian.Uint32(srcPlains[0][0:4])

	// Drop 4 sources (indices 1, 3, 6, 8) and keep only first 2 repairs -> 2 short of solvable!
	dropped := map[int]bool{1: true, 3: true, 6: true, 8: true}
	for i, sp := range srcPlains {
		if dropped[i] {
			continue
		}
		if recs := dec.ProcessMulti(gid, sp[4], sp[5], sp[FECHeaderLen:]); len(recs) != 0 {
			t.Fatalf("unexpected premature recovery at source %d", i)
		}
	}
	for _, rp := range firstParities[:2] {
		if recs := dec.ProcessMulti(gid, rp[4], rp[5], rp[FECHeaderLen:]); len(recs) != 0 {
			t.Fatalf("unexpected recovery with insufficient repairs")
		}
	}

	// Poll HARQ needs after minDelay -> must report gid needing 2 more repairs.
	needs := dec.PollHARQNeeds(now.Add(harqRxMinDelay+5*time.Millisecond), 50*time.Millisecond)
	if len(needs) != 1 || needs[0].GroupID != gid || needs[0].Need != 2 {
		t.Fatalf("unexpected HARQ needs: %+v (want gid=%d need=2)", needs, gid)
	}

	// Verify frame encoding round-trip.
	frame := encodeFrameHARQReq(needs)
	if len(frame) != 7 || frame[0] != FrameHARQReq || frame[1] != 1 {
		t.Fatalf("bad HARQ frame: %x", frame)
	}

	// Encoder generates 2 fresh linearly-independent Cauchy repair rows on demand.
	extra := enc.GenerateHARQRepairs(gid, int(needs[0].Need), now.Add(30*time.Millisecond))
	if len(extra) != 2 {
		t.Fatalf("expected 2 HARQ extra repairs, got %d", len(extra))
	}
	if enc.HARQSentCount() != 2 {
		t.Fatalf("expected HARQSentCount=2, got %d", enc.HARQSentCount())
	}

	// Feed extra repairs into decoder -> second extra repair completes rank=4 and recovers all 4 lost sources!
	if recs := dec.ProcessMulti(gid, extra[0][4], extra[0][5], extra[0][FECHeaderLen:]); len(recs) != 0 {
		t.Fatalf("unexpected recovery after only 3 of 4 needed repairs")
	}
	recs := dec.ProcessMulti(gid, extra[1][4], extra[1][5], extra[1][FECHeaderLen:])
	if len(recs) != 4 {
		t.Fatalf("expected 4 recovered packets after HARQ top-up, got %d", len(recs))
	}
	wantIdxs := []int{1, 3, 6, 8}
	for i, idx := range wantIdxs {
		if !bytes.Equal(recs[i], orig[idx]) {
			t.Fatalf("HARQ recovered packet %d (src idx %d) content mismatch", i, idx)
		}
	}
	if dec.HARQRecoveredCount() != 4 {
		t.Fatalf("expected HARQRecoveredCount=4, got %d", dec.HARQRecoveredCount())
	}
}

type dropWindowPacketConn struct {
	net.PacketConn
	dropLo  int
	dropHi  int
	dropped atomic.Uint64
	mu      sync.Mutex
	sizes   []int
}

func (d *dropWindowPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := len(p)
	d.mu.Lock()
	d.sizes = append(d.sizes, n)
	d.mu.Unlock()
	if n >= d.dropLo && n <= d.dropHi {
		d.dropped.Add(1)
		return n, nil // silently drop packets inside length filter window
	}
	return d.PacketConn.WriteTo(p, addr)
}

func TestDropWindowCanaryCalibrationAndPadUpAvoidance(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)

	rawSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvPC := &dropWindowPacketConn{PacketConn: rawSrv, dropLo: 340, dropHi: 540}
	defer rawSrv.Close()

	ln, err := NewListener(srvPC, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go func() {
		for {
			s, aerr := ln.Accept(ctx)
			if aerr != nil {
				return
			}
			s.SetHandlers(func(st *RTCStream, _ string, first []byte) {
				defer st.Close()
				if len(first) > 0 {
					_, _ = st.Write(first)
				}
				_, _ = io.Copy(st, st)
			}, nil, nil)
		}
	}()

	rawCli, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cliPC := &dropWindowPacketConn{PacketConn: rawCli, dropLo: 340, dropHi: 540}

	cli, _, err := DialWithPacketConn(ctx, cliPC, true, rawSrv.LocalAddr(), DialOptions{
		Host:    "127.0.0.1",
		Port:    rawSrv.LocalAddr().(*net.UDPAddr).Port,
		PSK:     psk,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialWithPacketConn failed: %v", err)
	}
	defer cli.Close()

	lo, hi, mw, err := cli.CalibrateSizeWindow(ctx)
	if err != nil {
		t.Fatalf("CalibrateSizeWindow failed: %v", err)
	}
	if lo < 328 || lo > 356 || hi < 524 || hi > 556 {
		t.Fatalf("discovered drop window [%d, %d] far from true [340, 540] (pmtu=%d)", lo, hi, mw)
	}
	t.Logf("Calibrated drop window [%d, %d] (true [340, 540], pmtu=%d)", lo, hi, mw)

	// Verify PadUpNeeded lifts an in-window packet past dropHi.
	// areaLen=400 -> wireLen = 36 + 6 + 400 = 442 (inside [340, 540]).
	pad := cli.sizeShaper.PadUpNeeded(400, false)
	if pad <= 0 || 36+6+400+3+pad <= int(hi) {
		t.Fatalf("PadUpNeeded(400)=%d failed to lift wireLen past hi=%d", pad, hi)
	}

	// Send medium-sized payloads (400B each, which would hit [340, 540] without pad-up) and verify clean echo!
	st, err := cli.OpenStream("dropwin.example:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for i := 0; i < 8; i++ {
		msg := bytes.Repeat([]byte{byte('A' + i)}, 400)
		if _, err := st.Write(msg); err != nil {
			t.Fatalf("write %d failed: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil {
			t.Fatalf("read %d failed: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo %d mismatch", i)
		}
	}
}

func TestMLKEM768HybridPostQuantumUpgradeEndToEnd(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)

	srvPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC.Close()

	ln, err := NewListener(srvPC, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srvSessCh := make(chan *RTCSession, 1)
	go func() {
		s, aerr := ln.Accept(ctx)
		if aerr != nil {
			return
		}
		srvSessCh <- s
		s.SetHandlers(func(st *RTCStream, _ string, first []byte) {
			defer st.Close()
			if len(first) > 0 {
				_, _ = st.Write(first)
			}
			_, _ = io.Copy(st, st)
		}, nil, nil)
	}()

	cliPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cli, _, err := DialWithPacketConn(ctx, cliPC, true, srvPC.LocalAddr(), DialOptions{
		Host:    "127.0.0.1",
		Port:    srvPC.LocalAddr().(*net.UDPAddr).Port,
		PSK:     psk,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialWithPacketConn failed: %v", err)
	}
	defer cli.Close()

	var srvSess *RTCSession
	select {
	case srvSess = <-srvSessCh:
	case <-ctx.Done():
		t.Fatal("timeout waiting for server accept")
	}

	// Wait for automatic in-band ML-KEM-768 upgrade to finish on both ends.
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		if cli.Stats().PQUpgraded && srvSess.Stats().PQUpgraded && cli.KeyEpoch() >= 1 && srvSess.KeyEpoch() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.Stats().PQUpgraded || !srvSess.Stats().PQUpgraded {
		t.Fatalf("expected both peers PQUpgraded=true, got cli=%v(epoch=%d) srv=%v(epoch=%d)",
			cli.Stats().PQUpgraded, cli.KeyEpoch(), srvSess.Stats().PQUpgraded, srvSess.KeyEpoch())
	}

	// Verify 512KB stream integrity under ML-KEM-768 hybrid keys, plus a subsequent X25519 rekey (epoch 1 -> 2).
	st, err := cli.OpenStream("pq.example:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)
	wantSum := sha256.Sum256(payload)

	go func() {
		_, _ = st.Write(payload[:256*1024])
		_ = cli.TriggerRekey()
		_, _ = st.Write(payload[256*1024:])
		_ = st.CloseWrite()
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("read across PQ + X25519 rekey failed: %v", err)
	}
	if sha256.Sum256(got) != wantSum {
		t.Fatalf("SHA-256 mismatch across ML-KEM-768 + rekey")
	}
	if cli.KeyEpoch() < 2 {
		t.Fatalf("expected subsequent X25519 rekey to reach epoch>=2, got %d", cli.KeyEpoch())
	}
	t.Logf("ML-KEM-768 hybrid upgrade + subsequent rekey PASSED (cliEpoch=%d srvEpoch=%d)", cli.KeyEpoch(), srvSess.KeyEpoch())
}
