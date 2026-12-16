package gft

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

func TestMultiTCPBondGroupStriping8MBAndOutOfOrderEOF(t *testing.T) {
	const numConns = 4
	ps := NewParamStore(DefaultParams())

	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		if len(first) > 0 {
			if _, err := st.Write(first); err != nil {
				return
			}
		}
		_ = CopyBuf(st, st, nil)
	})
	cliGrp := NewBondGroup(nil)

	var srvSessions []*Session
	var cliSessions []*Session
	for i := 0; i < numConns; i++ {
		cConn, sConn := net.Pipe()
		srv := NewSession(sConn, false, ps, nil)
		cli := NewSession(cConn, true, ps, nil)
		srvGrp.AddSession(srv)
		cliGrp.AddSession(cli)
		srvSessions = append(srvSessions, srv)
		cliSessions = append(cliSessions, cli)
		go func() { _ = srv.Run() }()
		go func() { _ = cli.Run() }()
		_ = srv.SendBondCap()
	}
	defer func() {
		cliGrp.CloseAll(ErrSessionClosed)
		srvGrp.CloseAll(ErrSessionClosed)
		for _, s := range cliSessions {
			s.Close()
		}
		for _, s := range srvSessions {
			s.Close()
		}
	}()

	// Wait briefly until CmdBondCap propagates on all 4 client sessions
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		allReady := true
		for _, c := range cliSessions {
			if !c.SupportsBond() {
				allReady = false
				break
			}
		}
		if allReady {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	for i, c := range cliSessions {
		if !c.SupportsBond() {
			t.Fatalf("client session %d did not receive CmdBondCap", i)
		}
	}

	const payloadSize = 8 * 1024 * 1024
	payload := make([]byte, payloadSize)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	st, err := cliGrp.OpenStream(1001, "bonded.example:443", payload[:512])
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload[512:])
		_ = st.CloseWrite()
		errCh <- werr
	}()

	got := make([]byte, payloadSize)
	if _, rerr := io.ReadFull(st, got); rerr != nil {
		t.Fatalf("ReadFull bonded echo failed: %v", rerr)
	}
	var tail [1]byte
	if n, rerr := st.Read(tail[:]); n != 0 || rerr != io.EOF {
		t.Fatalf("expected clean EOF after exact payload, got n=%d err=%v", n, rerr)
	}
	_ = st.Close()
	if werr := <-errCh; werr != nil {
		t.Fatalf("writer failed: %v", werr)
	}

	gotHash := sha256.Sum256(got)
	if gotHash != wantHash {
		t.Fatalf("bonded echo SHA-256 mismatch!")
	}

	// Verify traffic actually striped across multiple underlying TCP connections (>1 socket carried >512KB)
	activeCarriers := 0
	for i, s := range srvSessions {
		if s.DownBytes.Load() > 512*1024 && s.UpBytes.Load() > 512*1024 {
			activeCarriers++
		}
		t.Logf("carrier #%d up=%d down=%d", i, s.UpBytes.Load(), s.DownBytes.Load())
	}
	if activeCarriers < 2 {
		t.Fatalf("expected chunks striped across >=2 carriers, got %d", activeCarriers)
	}
}

type blockingWriteConn struct {
	net.Conn
	blockWrites atomic.Bool
	unblockCh   chan struct{}
	once        sync.Once
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	if b.blockWrites.Load() {
		<-b.unblockCh
	}
	return b.Conn.Write(p)
}

func (b *blockingWriteConn) Unblock() {
	b.blockWrites.Store(false)
	b.once.Do(func() { close(b.unblockCh) })
}

func TestSessionPoolPingPrefersNonBlockedSocketAndRealTimeEcho(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	l := &Link{V: 3, Host: "127.0.0.1", Port: 443}
	pool := NewSessionPool(l, ps, 2, nil)
	defer pool.Close()

	// Session 0: simulates a saturated bulk upload/download whose Write is blocked
	c0, s0 := net.Pipe()
	bwc := &blockingWriteConn{Conn: c0, unblockCh: make(chan struct{})}
	defer bwc.Unblock()
	srv0 := NewSession(s0, false, ps, nil)
	cli0 := NewSession(bwc, true, ps, nil)
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	defer srv0.Close()
	defer cli0.Close()

	// Session 1: clean idle socket
	c1, s1 := net.Pipe()
	srv1 := NewSession(s1, false, ps, nil)
	cli1 := NewSession(c1, true, ps, nil)
	go func() { _ = srv1.Run() }()
	go func() { _ = cli1.Run() }()
	defer srv1.Close()
	defer cli1.Close()

	pool.mu.Lock()
	pool.entries = []*poolEntry{
		{id: 1, sess: cli0, createdAt: time.Now(), maxAge: time.Hour},
		{id: 2, sess: cli1, createdAt: time.Now(), maxAge: time.Hour},
	}
	pool.mu.Unlock()

	// Saturate cli0 so its pendingWriteBytes > 0 and Write blocks
	bwc.blockWrites.Store(true)
	go func() {
		_ = cli0.writeFrame(CmdData, 0, 1, bytes.Repeat([]byte{'A'}, 4096), 10)
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if cli0.PendingWriteBytes() > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if cli0.PendingWriteBytes() <= 0 {
		t.Fatal("expected cli0 pendingWriteBytes > 0 while Write blocked")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ms, err := pool.PingNow(ctx)
	if err != nil {
		t.Fatalf("PingNow failed when fast idle session cli1 was available: %v", err)
	}
	if ms <= 0 || ms > 500 {
		t.Fatalf("expected fast live RTT on idle socket, got %dms", ms)
	}
}

func TestBondGroupEarlyDataBeforeBondOpenAcrossSockets(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	gotCh := make(chan string, 1)
	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		buf := make([]byte, 64)
		n, _ := io.ReadFull(st, buf[:len("HELLO-EARLY")])
		gotCh <- target + ":" + string(first) + string(buf[:n])
	})
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	srv1 := NewSession(s1, false, ps, nil)
	srv2 := NewSession(s2, false, ps, nil)
	defer srv1.Close()
	defer srv2.Close()
	defer c1.Close()
	defer c2.Close()
	srvGrp.AddSession(srv1)
	srvGrp.AddSession(srv2)

	// Simulate CmdBondData(seq=0) arriving on srv2 BEFORE CmdBondOpen arrives on srv1.
	var dataPl [12 + len("HELLO-EARLY")]byte
	binary.BigEndian.PutUint64(dataPl[:8], 777)
	binary.BigEndian.PutUint32(dataPl[8:12], 0)
	copy(dataPl[12:], "HELLO-EARLY")
	if err := srvGrp.HandleFrame(srv2, CmdBondData, 0, dataPl[:]); err != nil {
		t.Fatalf("early HandleFrame CmdBondData failed: %v", err)
	}

	addr, err := EncodeAddr("example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	openPl := make([]byte, 8+len(addr))
	binary.BigEndian.PutUint64(openPl[:8], 777)
	copy(openPl[8:], addr)
	if err := srvGrp.HandleFrame(srv1, CmdBondOpen, 0, openPl); err != nil {
		t.Fatalf("HandleFrame CmdBondOpen failed: %v", err)
	}

	select {
	case got := <-gotCh:
		if got != "example.org:443:HELLO-EARLY" {
			t.Fatalf("unexpected early bonded payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for early-buffered bonded stream")
	}
}

type dropBondDataConn struct {
	net.Conn
	dropAfter atomic.Int32
	writes    atomic.Int32
}

func (d *dropBondDataConn) Write(p []byte) (int, error) {
	if limit := d.dropAfter.Load(); limit > 0 {
		if d.writes.Add(1) > limit {
			// Silently swallow CmdBondData payload frames on this stalled carrier without dropping
			// coalesced control frames (such as CmdBondClose FIN) in the same writeLoop batch.
			var kept []byte
			off := 0
			sawBondData := false
			for off+HeaderLen <= len(p) {
				plen := int(binary.BigEndian.Uint16(p[off+4 : off+6]))
				pad := int(binary.BigEndian.Uint16(p[off+6 : off+8]))
				flen := HeaderLen + plen + pad
				if off+flen > len(p) {
					break
				}
				if p[off] == CmdBondData {
					sawBondData = true
				} else {
					kept = append(kept, p[off:off+flen]...)
				}
				off += flen
			}
			if off == len(p) && sawBondData {
				if len(kept) > 0 {
					if _, err := d.Conn.Write(kept); err != nil {
						return 0, err
					}
				}
				return len(p), nil
			}
			if len(p) >= HeaderLen && p[0] == CmdBondData {
				return len(p), nil
			}
		}
	}
	return d.Conn.Write(p)
}

func TestBondNackCrossSocketStallRecoveryAndPenalty(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		_ = CopyBuf(st, st, nil)
	})
	cliGrp := NewBondGroup(nil)

	var dropConn *dropBondDataConn
	var srvSess0 *Session
	var all []*Session
	for i := 0; i < 4; i++ {
		cConn, sConn := net.Pipe()
		var srvC net.Conn = sConn
		if i == 0 {
			dropConn = &dropBondDataConn{Conn: sConn}
			srvC = dropConn
		}
		srv := NewSession(srvC, false, ps, nil)
		cli := NewSession(cConn, true, ps, nil)
		if i == 0 {
			srvSess0 = srv
		}
		srvGrp.AddSession(srv)
		cliGrp.AddSession(cli)
		all = append(all, srv, cli)
		go func() { _ = srv.Run() }()
		go func() { _ = cli.Run() }()
		_ = srv.SendBondCap()
	}
	defer func() {
		cliGrp.CloseAll(ErrSessionClosed)
		srvGrp.CloseAll(ErrSessionClosed)
		for _, s := range all {
			s.Close()
		}
	}()

	// Arm silent packet swallow on carrier 0 after initial capability handshake.
	time.Sleep(50 * time.Millisecond)
	dropConn.dropAfter.Store(1)

	st, err := cliGrp.OpenStream(2002, "nack.example:443", nil)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	go func() {
		_, _ = st.Write(payload)
		_ = st.CloseWrite()
	}()

	got := make([]byte, len(payload))
	done := make(chan error, 1)
	go func() {
		_, rerr := io.ReadFull(st, got)
		done <- rerr
	}()

	select {
	case rerr := <-done:
		if rerr != nil {
			t.Fatalf("ReadFull failed under silent carrier drop: %v", rerr)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for CmdBondNack cross-socket recovery: %s", st.DebugState())
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatal("SHA-256 mismatch after CmdBondNack recovery")
	}
	if !srvSess0.BondPenaltyActive(time.Now().UnixNano()) {
		t.Fatal("expected stalled carrier srvSess0 to carry bondPenaltyUntil after CmdBondNack")
	}
}

func TestSessionPoolEvictsBlackholedSocketViaProbeAllHealth(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	l := &Link{V: 3, Host: "127.0.0.1", Port: 443}
	pool := NewSessionPool(l, ps, 2, nil)
	defer pool.Close()

	// Slot 0: dead/silent responder (reads everything, never replies with PingResp)
	c0, s0 := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, s0)
	}()
	cli0 := NewSession(c0, true, ps, nil)
	go func() { _ = cli0.Run() }()
	defer c0.Close()
	defer s0.Close()

	// Slot 1: healthy responder
	c1, s1 := net.Pipe()
	srv1 := NewSession(s1, false, ps, nil)
	cli1 := NewSession(c1, true, ps, nil)
	go func() { _ = srv1.Run() }()
	go func() { _ = cli1.Run() }()
	defer srv1.Close()
	defer cli1.Close()

	pool.mu.Lock()
	pool.entries = []*poolEntry{
		{id: 1, sess: cli0, createdAt: time.Now(), maxAge: time.Hour},
		{id: 2, sess: cli1, createdAt: time.Now(), maxAge: time.Hour},
	}
	pool.mu.Unlock()

	pool.probeAllHealth()
	select {
	case <-cli0.Done():
		t.Fatal("cli0 should tolerate 1 ping timeout before eviction")
	default:
	}

	pool.probeAllHealth()
	select {
	case <-cli0.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected cli0 to be evicted after 2 consecutive ping timeouts")
	}
	select {
	case <-cli1.Done():
		t.Fatal("healthy cli1 must remain open")
	default:
	}
}

func TestBondOpenStreamLargeFirstOverflow(t *testing.T) {
	const numConns = 4
	ps := NewParamStore(DefaultParams())

	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		if len(first) > 0 {
			if _, err := st.Write(first); err != nil {
				return
			}
		}
		_ = CopyBuf(st, st, nil)
	})
	cliGrp := NewBondGroup(nil)

	var srvSessions, cliSessions []*Session
	for i := 0; i < numConns; i++ {
		cConn, sConn := net.Pipe()
		srv := NewSession(sConn, false, ps, nil)
		cli := NewSession(cConn, true, ps, nil)
		srvGrp.AddSession(srv)
		cliGrp.AddSession(cli)
		srvSessions = append(srvSessions, srv)
		cliSessions = append(cliSessions, cli)
		go func() { _ = srv.Run() }()
		go func() { _ = cli.Run() }()
		_ = srv.SendBondCap()
	}
	defer func() {
		cliGrp.CloseAll(ErrSessionClosed)
		srvGrp.CloseAll(ErrSessionClosed)
		for _, s := range cliSessions {
			s.Close()
		}
		for _, s := range srvSessions {
			s.Close()
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ready := true
		for _, c := range cliSessions {
			if !c.SupportsBond() {
				ready = false
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	first := make([]byte, 96*1024)
	_, _ = rand.Read(first)
	tail := make([]byte, 512*1024)
	_, _ = rand.Read(tail)

	st, err := cliGrp.OpenStream(2002, "bonded-large-first.example:443", first)
	if err != nil {
		t.Fatalf("BondGroup.OpenStream with 96KB first failed: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(tail)
		_ = st.CloseWrite()
		errCh <- werr
	}()

	got := make([]byte, len(first)+len(tail))
	if _, rerr := io.ReadFull(st, got); rerr != nil {
		t.Fatalf("ReadFull failed: %v", rerr)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write tail failed: %v", werr)
	}
	if !bytes.Equal(got[:len(first)], first) || !bytes.Equal(got[len(first):], tail) {
		t.Fatal("bonded large-first echo mismatch")
	}
}

func TestBondCarrierDeathRetransmitsInFlightTailChunk(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	received := make(chan []byte, 4)
	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		buf := make([]byte, 4096)
		n, err := st.Read(buf)
		if err == nil && n > 0 {
			cp := append([]byte(nil), buf[:n]...)
			received <- cp
		}
	})
	cliGrp := NewBondGroup(nil)

	// Carrier 0 swallows outbound writes on the client side after handshake; carrier 1 is healthy.
	c0, s0 := net.Pipe()
	dropC0 := &dropAllAfterConn{Conn: c0}
	srv0 := NewSession(s0, false, ps, nil)
	cli0 := NewSession(dropC0, true, ps, nil)

	c1, s1 := net.Pipe()
	srv1 := NewSession(s1, false, ps, nil)
	cli1 := NewSession(c1, true, ps, nil)

	srvGrp.AddSession(srv0)
	srvGrp.AddSession(srv1)
	cliGrp.AddSession(cli0)
	cliGrp.AddSession(cli1)
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	go func() { _ = srv1.Run() }()
	go func() { _ = cli1.Run() }()
	_ = srv0.SendBondCap()
	_ = srv1.SendBondCap()
	defer func() {
		cliGrp.CloseAll(ErrSessionClosed)
		srvGrp.CloseAll(ErrSessionClosed)
		cli0.Close()
		srv0.Close()
		cli1.Close()
		srv1.Close()
	}()

	time.Sleep(40 * time.Millisecond)

	// Ensure cli0 is picked first by temporarily draining cli1 during OpenStream/Write.
	cli1.draining.Store(true)
	st, err := cliGrp.OpenStream(3001, "tail-death.example:443", nil)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	// Arm silent drop on carrier 0 after CmdBondOpen is sent, then send a single tail chunk (seq=0).
	dropC0.drop.Store(true)
	want := []byte("single-tail-turn-payload")
	if _, err := st.Write(want); err != nil {
		t.Fatalf("Write tail chunk failed: %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	select {
	case got := <-received:
		t.Fatalf("expected tail chunk to be dropped on cli0 before RemoveSession, got %q", got)
	default:
	}

	// Restore cli1 and evict dead cli0: RemoveSession must retransmit seq=0 over cli1 immediately.
	cli1.draining.Store(false)
	rem := cliGrp.RemoveSession(cli0, false)
	if rem != 1 {
		t.Fatalf("expected 1 remaining carrier, got %d", rem)
	}

	select {
	case got := <-received:
		if !bytes.Equal(got, want) {
			t.Fatalf("tail chunk mismatch: got %q, want %q", got, want)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for retransmitted tail chunk after RemoveSession")
	}
}

type dropAllAfterConn struct {
	net.Conn
	drop atomic.Bool
}

func (d *dropAllAfterConn) Write(p []byte) (int, error) {
	if d.drop.Load() {
		return len(p), nil
	}
	return d.Conn.Write(p)
}

func TestBondCarrierDeathRetransmitsCloseFIN(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	eofCh := make(chan error, 1)
	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		_, err := io.ReadAll(st)
		eofCh <- err
	})
	cliGrp := NewBondGroup(nil)

	c0, s0 := net.Pipe()
	dropC0 := &dropAllAfterConn{Conn: c0}
	srv0 := NewSession(s0, false, ps, nil)
	cli0 := NewSession(dropC0, true, ps, nil)

	c1, s1 := net.Pipe()
	srv1 := NewSession(s1, false, ps, nil)
	cli1 := NewSession(c1, true, ps, nil)

	srvGrp.AddSession(srv0)
	srvGrp.AddSession(srv1)
	cliGrp.AddSession(cli0)
	cliGrp.AddSession(cli1)
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	go func() { _ = srv1.Run() }()
	go func() { _ = cli1.Run() }()
	_ = srv0.SendBondCap()
	_ = srv1.SendBondCap()
	defer func() {
		cliGrp.CloseAll(ErrSessionClosed)
		srvGrp.CloseAll(ErrSessionClosed)
		cli0.Close()
		srv0.Close()
		cli1.Close()
		srv1.Close()
	}()

	time.Sleep(40 * time.Millisecond)

	cli1.draining.Store(true)
	st, err := cliGrp.OpenStream(3002, "tail-fin.example:443", []byte("hello"))
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	// Blackhole carrier 0 right before CloseWrite sends CmdBondClose(CloseFIN).
	dropC0.drop.Store(true)
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	select {
	case err := <-eofCh:
		t.Fatalf("expected CloseFIN to be dropped on cli0 before RemoveSession, got %v", err)
	default:
	}

	cli1.draining.Store(false)
	cliGrp.RemoveSession(cli0, false)

	select {
	case err := <-eofCh:
		if err != nil {
			t.Fatalf("expected clean EOF after CloseFIN retransmit, got %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for retransmitted CloseFIN after RemoveSession")
	}
}

func TestBondDelayedAckAndTailLossRecovery(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	recvCh := make(chan string, 4)
	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		buf := make([]byte, 4096)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				recvCh <- string(buf[:n])
			}
			if err != nil {
				return
			}
		}
	})
	cliGrp := NewBondGroup(nil)

	c0, s0 := net.Pipe()
	dropC0 := &dropAllAfterConn{Conn: c0}
	srv0 := NewSession(s0, false, ps, nil)
	cli0 := NewSession(dropC0, true, ps, nil)

	c1, s1 := net.Pipe()
	srv1 := NewSession(s1, false, ps, nil)
	cli1 := NewSession(c1, true, ps, nil)

	srvGrp.AddSession(srv0)
	srvGrp.AddSession(srv1)
	cliGrp.AddSession(cli0)
	cliGrp.AddSession(cli1)
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	go func() { _ = srv1.Run() }()
	go func() { _ = cli1.Run() }()
	_ = srv0.SendBondCap()
	_ = srv1.SendBondCap()
	defer func() {
		cliGrp.CloseAll(ErrSessionClosed)
		srvGrp.CloseAll(ErrSessionClosed)
		cli0.Close()
		srv0.Close()
		cli1.Close()
		srv1.Close()
	}()

	time.Sleep(40 * time.Millisecond)

	// Turn 1 over healthy cli1: verify delayed ACK clears sentChunks and sets peerSmallAck.
	cli0.draining.Store(true)
	st, err := cliGrp.OpenStream(3003, "delayed-ack.example:443", nil)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	if _, err := st.Write([]byte("turn-1")); err != nil {
		t.Fatalf("Write turn-1 failed: %v", err)
	}
	select {
	case got := <-recvCh:
		if got != "turn-1" {
			t.Fatalf("expected turn-1, got %q", got)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for turn-1")
	}

	// Wait for delayed ACK (~150ms) to arrive on client.
	deadline := time.Now().Add(1500 * time.Millisecond)
	acked := false
	for time.Now().Before(deadline) {
		st.mu.Lock()
		acked = st.peerSmallAck && len(st.sentChunks) == 0
		st.mu.Unlock()
		if acked {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !acked {
		t.Fatal("expected delayed small-turn ACK to clear sentChunks and set peerSmallAck")
	}

	// Turn 2: force onto cli0, blackhole cli0, then penalize cli0 -> onTailTimer recovers via cli1.
	cli0.draining.Store(false)
	cli1.draining.Store(true)
	dropC0.drop.Store(true)
	if _, err := st.Write([]byte("turn-2-tail")); err != nil {
		t.Fatalf("Write turn-2-tail failed: %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	select {
	case got := <-recvCh:
		t.Fatalf("expected turn-2-tail to be dropped on cli0 before onTailTimer, got %q", got)
	default:
	}
	cli1.draining.Store(false)
	cli0.NoteBondNackPenalty(5 * time.Second)

	select {
	case got := <-recvCh:
		if got != "turn-2-tail" {
			t.Fatalf("expected turn-2-tail, got %q", got)
		}
	case <-time.After(3500 * time.Millisecond):
		t.Fatal("timed out waiting for tail timer recovery of turn-2-tail")
	}
}

type bondWireFrame struct {
	cmd  byte
	plen int
	pad  int
	seq  uint32
}

type recordWireConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (r *recordWireConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf = append(r.buf, p...)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recordWireConn) parseFrames() []bondWireFrame {
	r.mu.Lock()
	raw := append([]byte(nil), r.buf...)
	r.mu.Unlock()
	var out []bondWireFrame
	off := 0
	for off+HeaderLen <= len(raw) {
		cmd := raw[off]
		plen := int(binary.BigEndian.Uint16(raw[off+4 : off+6]))
		pad := int(binary.BigEndian.Uint16(raw[off+6 : off+8]))
		if off+HeaderLen+plen+pad > len(raw) {
			break
		}
		var seq uint32
		if cmd == CmdBondData && plen >= 12 {
			seq = binary.BigEndian.Uint32(raw[off+HeaderLen+8 : off+HeaderLen+12])
		}
		out = append(out, bondWireFrame{cmd: cmd, plen: plen, pad: pad, seq: seq})
		off += HeaderLen + plen + pad
	}
	return out
}

func TestBondVisionAdaptivePaddingPhases(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	a, b := net.Pipe()
	rec := &recordWireConn{Conn: a}

	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		defer st.Close()
		_ = CopyBuf(st, st, nil)
	})
	cliGrp := NewBondGroup(nil)

	srv := NewSession(b, false, ps, nil)
	srv.SetBondHandler(srvGrp.HandleFrame)
	cli := NewSession(rec, true, ps, nil)
	cli.SetBondHandler(cliGrp.HandleFrame)
	defer srv.Close()
	defer cli.Close()
	go func() { _ = srv.Run() }()
	go func() { _ = cli.Run() }()
	cliGrp.AddSession(cli)
	srvGrp.AddSession(srv)

	// 1. Direct computePadding assertions for CmdBondOpen and CmdBondData.
	p := DefaultParams()
	bigBond := make([]byte, 12+1024)
	if pad := cli.computePadding(CmdBondOpen, make([]byte, 24), 0, p); pad < 64 || pad > 512 {
		t.Fatalf("CmdBondOpen idx 0 pad=%d out of [64,512]", pad)
	}
	for idx := int64(1); idx < 8; idx++ {
		if pad := cli.computePadding(CmdBondData, bigBond, idx, p); pad < 64 || pad > 512 {
			t.Fatalf("CmdBondData idx %d pad=%d out of [64,512]", idx, pad)
		}
	}
	if pad := cli.computePadding(CmdBondData, bigBond, 8, p); pad != 0 {
		t.Fatalf("CmdBondData idx 8 >=1024B must have pad=0, got %d", pad)
	}
	tlsBond := append(make([]byte, 12), 0x17, 0x03, 0x03, 0x00, 0x20)
	if pad := cli.computePadding(CmdBondData, tlsBond, 8, p); pad != 0 {
		t.Fatalf("CmdBondData idx 8 inner TLS 0x17 must have pad=0, got %d", pad)
	}
	smallBond := make([]byte, 12+64)
	pForced := Params{PadMin: 16, PadMax: 64, PadProb: 100}
	if pad := cli.computePadding(CmdBondData, smallBond, 8, pForced); pad < 16 || pad > 64 {
		t.Fatalf("CmdBondData idx 8 small payload with PadProb=100 pad=%d out of [16,64]", pad)
	}

	// 2. End-to-end wire capture test: CmdBondOpen + 9 CmdBondData chunks (1500B each).
	st, err := cliGrp.OpenStream(4242, "tls.example:443", nil)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	chunk := bytes.Repeat([]byte{0x5A}, 1500)
	var expected bytes.Buffer
	for i := 0; i < 9; i++ {
		if _, err := st.Write(chunk); err != nil {
			t.Fatalf("Write chunk %d failed: %v", i, err)
		}
		expected.Write(chunk)
	}
	_ = st.CloseWrite()

	echoed, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(echoed, expected.Bytes()) {
		t.Fatalf("echo mismatch: got %d want %d", len(echoed), expected.Len())
	}

	frames := rec.parseFrames()
	sawOpen := false
	seenSeq := make(map[uint32]int)
	for _, f := range frames {
		if f.cmd == CmdBondOpen {
			sawOpen = true
			if f.pad < 64 || f.pad > 512 {
				t.Fatalf("wire CmdBondOpen pad=%d out of [64,512]", f.pad)
			}
		} else if f.cmd == CmdBondData {
			seenSeq[f.seq] = f.pad
		}
	}
	if !sawOpen {
		t.Fatal("missing CmdBondOpen frame on wire")
	}
	for seq := uint32(0); seq < 9; seq++ {
		pad, ok := seenSeq[seq]
		if !ok {
			t.Fatalf("missing CmdBondData seq=%d on wire", seq)
		}
		if seq < 7 {
			if pad < 64 || pad > 512 {
				t.Fatalf("wire CmdBondData seq=%d pad=%d out of [64,512]", seq, pad)
			}
		} else if pad != 0 {
			t.Fatalf("wire CmdBondData seq=%d (1500B) expected pad=0, got %d", seq, pad)
		}
	}
}

func TestBondLateDataDuringLingerDoesNotLeakPhantomNackTimer(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	srvGrp := NewBondGroup(func(st DataStream, target string, first []byte) {
		_ = st.Close()
	})
	c0, s0 := net.Pipe()
	srv0 := NewSession(s0, false, ps, nil)
	cli0 := NewSession(c0, true, ps, nil)
	srvGrp.AddSession(srv0)
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	defer func() {
		srvGrp.CloseAll(ErrSessionClosed)
		cli0.Close()
		srv0.Close()
	}()

	const bondID = uint64(9001)
	bs := newBondedStream(srvGrp, bondID, "linger-test.example:443")
	bs.opened = true
	bs.wClosed = true
	bs.rEOF = true
	bs.sendSeq = 1
	bs.ackedSeq = 0
	bs.sentChunks[0] = sentBondChunk{b: []byte("unacked"), sess: srv0, sentAtNs: time.Now().UnixNano()}

	srvGrp.mu.Lock()
	srvGrp.streams[bondID] = bs
	srvGrp.mu.Unlock()

	// Move stream into linger (waiting for final ACK of seq 0).
	srvGrp.retireOrLingerStream(bs)

	// Late out-of-order CmdBondData(seq=1) arrives while bs is lingering:
	// MUST NOT create a phantom stream or arm onNackTimer.
	var pl [16]byte
	binary.BigEndian.PutUint64(pl[:8], bondID)
	binary.BigEndian.PutUint32(pl[8:12], 1)
	copy(pl[12:], []byte("late"))
	if err := srvGrp.HandleFrame(srv0, CmdBondData, 0, pl[:]); err != nil {
		t.Fatalf("HandleFrame failed: %v", err)
	}

	srvGrp.mu.Lock()
	_, inStreams := srvGrp.streams[bondID]
	srvGrp.mu.Unlock()
	if inStreams {
		t.Fatal("late CmdBondData during linger recreated phantom stream in BondGroup.streams")
	}

	// Finish linger and verify stream is recorded in recentlyClosed and remains absent.
	srvGrp.finishLinger(bondID, bs)
	if err := srvGrp.HandleFrame(srv0, CmdBondData, 0, pl[:]); err != nil {
		t.Fatalf("HandleFrame after finishLinger failed: %v", err)
	}
	srvGrp.mu.Lock()
	_, inStreamsAfter := srvGrp.streams[bondID]
	_, inClosed := srvGrp.recentlyClosed[bondID]
	srvGrp.mu.Unlock()
	if inStreamsAfter {
		t.Fatal("late CmdBondData after finishLinger recreated phantom stream")
	}
	if !inClosed {
		t.Fatal("expected bondID to be recorded in recentlyClosed")
	}
}

func TestBondNackStopsOnClosedGroupAndGapTTL(t *testing.T) {
	// 1. Closed BondGroup stops onNackTimer immediately instead of looping forever.
	grp := NewBondGroup(nil)
	bs := newBondedStream(grp, 9002, "nack-fuse.example:443")
	bs.reorder[1] = bondBufEntry{b: []byte("oob")}
	bs.gapSinceNs = time.Now().UnixNano()
	grp.CloseAll(ErrSessionClosed)

	bs.onNackTimer()
	bs.mu.Lock()
	aborted := bs.aborted
	timerNil := bs.nackTimer == nil
	bs.mu.Unlock()
	if aborted == nil || !timerNil {
		t.Fatalf("expected onNackTimer on closed BondGroup to abort stream and stop timer, aborted=%v timerNil=%v", aborted, timerNil)
	}

	// 2. Gap older than bondNackMaxGapAge aborts and removes stream.
	grp2 := NewBondGroup(nil)
	bs2 := newBondedStream(grp2, 9003, "nack-ttl.example:443")
	grp2.mu.Lock()
	grp2.streams[9003] = bs2
	grp2.mu.Unlock()
	bs2.reorder[1] = bondBufEntry{b: []byte("oob")}
	bs2.gapSinceNs = time.Now().Add(-(bondNackMaxGapAge + time.Second)).UnixNano()

	bs2.onNackTimer()
	bs2.mu.Lock()
	aborted2 := bs2.aborted
	timerNil2 := bs2.nackTimer == nil
	bs2.mu.Unlock()
	if aborted2 != ErrStreamReset || !timerNil2 {
		t.Fatalf("expected expired gap to abort with ErrStreamReset and clear timer, got err=%v timerNil=%v", aborted2, timerNil2)
	}
	if grp2.getStream(9003) != nil {
		t.Fatal("expected expired stream to be removed from BondGroup")
	}
}

func TestBondUnknownNackRepliesRST(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	c0, s0 := net.Pipe()
	srv0 := NewSession(s0, false, ps, nil)
	cli0 := NewSession(c0, true, ps, nil)
	srvGrp := NewBondGroup(nil)
	srvGrp.AddSession(srv0)

	rstCh := make(chan uint64, 1)
	cli0.SetBondHandler(func(_ *Session, cmd, flags byte, pl []byte) error {
		if cmd == CmdBondClose && flags == CloseRST && len(pl) >= 8 {
			rstCh <- binary.BigEndian.Uint64(pl[:8])
		}
		return nil
	})

	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	defer func() {
		srvGrp.CloseAll(ErrSessionClosed)
		cli0.Close()
		srv0.Close()
	}()

	var nackPl [16]byte
	binary.BigEndian.PutUint64(nackPl[:8], 999999)
	binary.BigEndian.PutUint32(nackPl[8:12], 0)
	binary.BigEndian.PutUint32(nackPl[12:16], 1)
	if err := cli0.writeFrame(CmdBondNack, 0, 0, nackPl[:], 0); err != nil {
		t.Fatalf("writeFrame CmdBondNack failed: %v", err)
	}

	select {
	case gotID := <-rstCh:
		if gotID != 999999 {
			t.Fatalf("expected CloseRST for bondID 999999, got %d", gotID)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for CmdBondClose(CloseRST) reply to unknown CmdBondNack")
	}
}

func TestBondNackAdaptiveRTTAvoidsPrematureRetransmit(t *testing.T) {
	grp := NewBondGroup(nil)
	defer grp.CloseAll(ErrSessionClosed)

	grp.SetRTTMs(170)
	gapInit, gapBackoff, cliCool, srvCool := grp.nackTimings()
	if gapInit <= 170*time.Millisecond {
		t.Fatalf("expected gapInit > 170ms RTT, got %v", gapInit)
	}
	if gapBackoff <= 170*time.Millisecond || cliCool <= 170*time.Millisecond || srvCool <= 170*time.Millisecond {
		t.Fatalf("expected all NACK timings > 170ms RTT, got gapBackoff=%v cliCool=%v srvCool=%v", gapBackoff, cliCool, srvCool)
	}

	var nackCount atomic.Int32
	c0, s0 := net.Pipe()
	defer c0.Close()
	defer s0.Close()
	ps := NewParamStore(DefaultParams())
	cli0 := NewSession(c0, true, ps, nil)
	srv0 := NewSession(s0, false, ps, nil)
	defer cli0.Close()
	defer srv0.Close()
	srv0.SetBondHandler(func(_ *Session, cmd, _ byte, _ []byte) error {
		if cmd == CmdBondNack {
			nackCount.Add(1)
		}
		return nil
	})
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	grp.AddSession(cli0)

	bs := newBondedStream(grp, 9101, "adaptive-rtt.example:443")
	grp.mu.Lock()
	grp.streams[9101] = bs
	grp.mu.Unlock()

	// Out-of-order chunk seq=1 arrives while seq=0 is delayed by 80ms (< gapInit=210ms): must NOT trigger NACK.
	if err := bs.pushChunk(1, []byte("chunk-1")); err != nil {
		t.Fatalf("pushChunk(1) failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if nackCount.Load() != 0 {
		t.Fatalf("expected 0 NACKs before adaptive gapInit=%v, got %d", gapInit, nackCount.Load())
	}
	if err := bs.pushChunk(0, []byte("chunk-0")); err != nil {
		t.Fatalf("pushChunk(0) failed: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if nackCount.Load() != 0 {
		t.Fatalf("expected 0 NACKs after seq=0 arrived within gapInit, got %d", nackCount.Load())
	}
}

func TestBondNackDoesNotBlockSessionRunWhenDataQFull(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	srvGrp := NewBondGroup(nil)
	defer srvGrp.CloseAll(ErrSessionClosed)

	// Carrier 0: healthy pipe receiving CmdBondNack + CmdPing.
	c0, s0 := net.Pipe()
	cli0 := NewSession(c0, true, ps, nil)
	srv0 := NewSession(s0, false, ps, nil)
	defer cli0.Close()
	defer srv0.Close()

	// Carrier 1: blocked writer whose dataQ is completely saturated.
	c1, s1 := net.Pipe()
	bwc1 := &blockingWriteConn{Conn: s1, unblockCh: make(chan struct{})}
	defer bwc1.Unblock()
	defer c1.Close()
	cli1 := NewSession(c1, true, ps, nil)
	srv1 := NewSession(bwc1, false, ps, nil)
	defer cli1.Close()
	defer srv1.Close()

	srvGrp.AddSession(srv0)
	srvGrp.AddSession(srv1)
	go func() { _ = cli0.Run() }()
	go func() { _ = srv0.Run() }()
	go func() { _ = cli1.Run() }()
	go func() { _ = srv1.Run() }()

	// Block srv1 writes and saturate its dataQ.
	bwc1.blockWrites.Store(true)
	dataQCap := cap(srv1.dataQ)
	for i := 0; i < dataQCap+2; i++ {
		_ = srv1.writeFrame(CmdBondData, 0, 0, make([]byte, 12+4096), int64(i+1))
	}

	// Prepare a bonded stream with unacked chunks attributed to srv0, so handleNack tries alt=srv1.
	bs := newBondedStream(srvGrp, 9102, "nonblock-nack.example:443")
	bs.opened = true
	for seq := uint32(0); seq < 8; seq++ {
		bs.sentChunks[seq] = sentBondChunk{
			b:        make([]byte, 4096),
			sess:     srv0,
			sentAtNs: time.Now().UnixNano(),
		}
	}
	srvGrp.mu.Lock()
	srvGrp.streams[9102] = bs
	srvGrp.mu.Unlock()

	var nackPl [16]byte
	binary.BigEndian.PutUint64(nackPl[:8], 9102)
	binary.BigEndian.PutUint32(nackPl[8:12], 0)
	binary.BigEndian.PutUint32(nackPl[12:16], 8)
	if err := cli0.writeFrame(CmdBondNack, 0, 0, nackPl[:], 0); err != nil {
		t.Fatalf("writeFrame CmdBondNack failed: %v", err)
	}

	// Session.Run() on srv0 must still respond to PingReq immediately even while srv1 is blocked.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := cli0.SendPingReqAndWait(ctx); err != nil {
		t.Fatalf("srv0 Session.Run() blocked on CmdBondNack: %v", err)
	}
}

func TestBondPenaltyGuardPreservesHalfHealthyCarriers(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	grp := NewBondGroup(nil)
	defer grp.CloseAll(ErrSessionClosed)

	sessions := make([]*Session, 4)
	for i := 0; i < 4; i++ {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		sessions[i] = NewSession(s, false, ps, nil)
		defer sessions[i].Close()
		grp.AddSession(sessions[i])
	}

	nowNs := time.Now().UnixNano()
	// With 4 healthy sessions: penalizing session 0 leaves 3 healthy (>= half).
	if !grp.canPenalizeSession(sessions[0], nowNs) {
		t.Fatal("expected first penalty to be allowed")
	}
	sessions[0].NoteBondNackPenalty(5 * time.Second)

	// Penalizing session 1 leaves 2 healthy (>= half of 4).
	if !grp.canPenalizeSession(sessions[1], nowNs) {
		t.Fatal("expected second penalty to be allowed (2/4 healthy remain)")
	}
	sessions[1].NoteBondNackPenalty(5 * time.Second)

	// Penalizing session 2 would leave only 1 healthy (< half of 4): must be denied.
	if grp.canPenalizeSession(sessions[2], nowNs) {
		t.Fatal("expected third penalty to be denied to preserve at least half healthy carriers")
	}
}

func TestSessionPoolOpenDataStreamFallsBackUnderBulkConcurrency(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	l := &Link{V: 3, Host: "127.0.0.1", Port: 443}
	pool := NewSessionPool(l, ps, 2, nil)
	defer pool.Close()

	c0, s0 := net.Pipe()
	c1, s1 := net.Pipe()
	defer c0.Close()
	defer s0.Close()
	defer c1.Close()
	defer s1.Close()
	cli0 := NewSession(c0, true, ps, nil)
	srv0 := NewSession(s0, false, ps, nil)
	cli1 := NewSession(c1, true, ps, nil)
	srv1 := NewSession(s1, false, ps, nil)
	defer cli0.Close()
	defer srv0.Close()
	defer cli1.Close()
	defer srv1.Close()
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()
	go func() { _ = srv1.Run() }()
	go func() { _ = cli1.Run() }()

	pool.mu.Lock()
	pool.entries = []*poolEntry{
		{id: 1, sess: cli0, createdAt: time.Now(), maxAge: time.Hour},
		{id: 2, sess: cli1, createdAt: time.Now(), maxAge: time.Hour},
	}
	pool.mu.Unlock()
	pool.bond.AddSession(cli0)
	pool.bond.AddSession(cli1)
	pool.bondReady.Store(true)

	// Add 50 small/idle bonded streams (<256KB): must NOT disable BondedStream.
	pool.bond.mu.Lock()
	for i := uint64(1); i <= 50; i++ {
		bs := newBondedStream(pool.bond, i, "idle.example:443")
		bs.Down.Store(1024)
		pool.bond.streams[i] = bs
	}
	pool.bond.mu.Unlock()

	ds1, err := pool.OpenDataStream("low-conc.example:443", nil)
	if err != nil {
		t.Fatalf("OpenDataStream with 50 idle streams failed: %v", err)
	}
	if _, isBonded := ds1.(*BondedStream); !isBonded {
		t.Fatalf("expected *BondedStream when only idle streams exist, got %T", ds1)
	}
	_ = ds1.Close()

	// Add 4 active bulk bonded streams (>=256KB and recently active): new stream must fall back to *Stream.
	nowNs := time.Now().UnixNano()
	pool.bond.mu.Lock()
	for i := uint64(100); i < 104; i++ {
		bs := newBondedStream(pool.bond, i, "bulk.example:443")
		bs.Down.Store(bondBulkStreamMinBytes)
		bs.lastActiveNs.Store(nowNs)
		pool.bond.streams[i] = bs
	}
	pool.bond.mu.Unlock()

	ds2, err := pool.OpenDataStream("high-conc.example:443", nil)
	if err != nil {
		t.Fatalf("OpenDataStream under 4 bulk streams failed: %v", err)
	}
	if _, isPlain := ds2.(*Stream); !isPlain {
		t.Fatalf("expected *Stream fallback under >=4 active bulk streams, got %T", ds2)
	}
	_ = ds2.Close()
}

func TestBondedStreamChunkWindowBlocksInsteadOfEvicting(t *testing.T) {
	c0, s0 := net.Pipe()
	defer c0.Close()
	defer s0.Close()
	ps := NewParamStore(DefaultParams())
	cli0 := NewSession(c0, true, ps, nil)
	srv0 := NewSession(s0, false, ps, nil)
	defer cli0.Close()
	defer srv0.Close()
	go func() { _ = srv0.Run() }()
	go func() { _ = cli0.Run() }()

	grp := NewBondGroup(nil)
	defer grp.CloseAll(ErrSessionClosed)
	grp.AddSession(cli0)

	bs := newBondedStream(grp, 9201, "chunk-cap.example:443")
	bs.opened = true
	grp.mu.Lock()
	grp.streams[9201] = bs
	grp.mu.Unlock()

	// Write 512 small 64-byte chunks (total 32KB << 8MB byte window).
	small := make([]byte, 64)
	for i := 0; i < bondRetransmitMaxCap; i++ {
		if _, err := bs.Write(small); err != nil {
			t.Fatalf("Write #%d failed: %v", i, err)
		}
	}

	// The 513th Write must block on chunk window (not evict seq=0) until ackSeq advances.
	doneCh := make(chan error, 1)
	go func() {
		_, err := bs.Write(small)
		doneCh <- err
	}()

	select {
	case err := <-doneCh:
		t.Fatalf("513th Write returned prematurely without ackSeq advancing: %v", err)
	case <-time.After(60 * time.Millisecond):
	}

	bs.mu.Lock()
	_, hasZero := bs.sentChunks[0]
	bs.mu.Unlock()
	if !hasZero {
		t.Fatalf("unacked chunk seq=0 was evicted before ackSeq advanced")
	}

	// Send ack-only window update (add=0, ackSeq=32) -> must wake blocked Write.
	bs.onRemoteWindow(0, true, 32)
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("513th Write failed after ackSeq advance: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("513th Write stayed blocked after sendAckOnly advanced ackedSeq")
	}
}

func TestSmallCmdBondDataDoesNotOvertakeDataQ(t *testing.T) {
	c0, s0 := net.Pipe()
	defer c0.Close()
	defer s0.Close()
	ps := NewParamStore(DefaultParams())
	sess := NewSession(c0, true, ps, nil)
	defer sess.Close()

	// Put one 32KB bulk frame into dataQ so len(dataQ) > 0.
	if err := sess.writeFrame(CmdBondData, 0, 0, make([]byte, 12+4096), 1); err != nil {
		t.Fatalf("writeFrame bulk failed: %v", err)
	}
	if len(sess.dataQ) != 1 || len(sess.ctrlQ) != 0 {
		t.Fatalf("unexpected initial queues dataQ=%d ctrlQ=%d", len(sess.dataQ), len(sess.ctrlQ))
	}

	// A small trailing chunk (seq=1 => streamFrameIdx=2) while dataQ is non-empty must stay in dataQ.
	if err := sess.writeFrame(CmdBondData, 0, 0, make([]byte, 12+256), 2); err != nil {
		t.Fatalf("writeFrame small trailing failed: %v", err)
	}
	if len(sess.dataQ) != 2 || len(sess.ctrlQ) != 0 {
		t.Fatalf("small CmdBondData overtook dataQ: dataQ=%d ctrlQ=%d", len(sess.dataQ), len(sess.ctrlQ))
	}

	// A handshake seq=0 chunk (streamFrameIdx=1) may still use ctrlQ.
	if err := sess.writeFrame(CmdBondData, 0, 0, make([]byte, 12+256), 1); err != nil {
		t.Fatalf("writeFrame seq=0 failed: %v", err)
	}
	if len(sess.ctrlQ) != 1 {
		t.Fatalf("expected seq=0 small CmdBondData in ctrlQ, got ctrlQ=%d", len(sess.ctrlQ))
	}
}
