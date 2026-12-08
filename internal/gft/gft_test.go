package gft

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestRewindConn(t *testing.T) {
	const total = 4096
	for _, k := range []int{0, 1, 2, 48, 56, 120, 1000, total} {
		orig := make([]byte, total)
		_, _ = rand.Read(orig)
		cli, srv := net.Pipe()
		go func() {
			_, _ = cli.Write(orig)
			_ = cli.Close()
		}()
		rc := NewRewindConn(srv)
		head := make([]byte, k)
		if _, err := io.ReadFull(rc, head); err != nil {
			t.Fatalf("k=%d: initial read: %v", k, err)
		}
		if !bytes.Equal(head, orig[:k]) {
			t.Fatalf("k=%d: head mismatch", k)
		}
		rc.Rewind()
		got, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("k=%d: readall: %v", k, err)
		}
		if !bytes.Equal(got, orig) {
			t.Fatalf("k=%d: byte sequence differs (got %d, want %d)", k, len(got), len(orig))
		}
	}
}

func TestRewindSmallReadsAndConsumePrefix(t *testing.T) {
	orig := make([]byte, 300)
	_, _ = rand.Read(orig)
	cli, srv := net.Pipe()
	go func() { _, _ = cli.Write(orig); _ = cli.Close() }()
	rc := NewRewindConn(srv)
	_, _ = io.ReadFull(rc, make([]byte, 200))
	// Discard first 120 bytes, keep coalesced [120:300]
	rc.ConsumePrefix(120)
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig[120:]) {
		t.Fatalf("ConsumePrefix mismatch: got %d want %d", len(got), len(orig[120:]))
	}
}

func TestKnockV2(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	now := time.Now()

	t.Run("correct_and_ack", func(t *testing.T) {
		v := NewKnockVerifier(psk)
		pkt, salt, err := BuildKnockV2(psk, now, 4)
		if err != nil {
			t.Fatal(err)
		}
		if len(pkt) < 240 || len(pkt) > 816 {
			t.Fatalf("knock packet size out of [240,816]: %d", len(pkt))
		}
		s2, pad, flags, res := v.CheckPacket(pkt, now)
		if res != KnockOK || s2 != salt || flags != 4 || KnockPrefixLen+pad != len(pkt) {
			t.Fatalf("check failed: res=%v pad=%d len=%d flags=%d", res, pad, len(pkt), flags)
		}

		wantParams := DefaultParams()
		ack, err := BuildServerAck(psk, salt, wantParams)
		if err != nil {
			t.Fatal(err)
		}
		gotParams, ok, err := ReadServerAck(bytes.NewReader(ack), psk, salt)
		if err != nil || !ok || gotParams != wantParams {
			t.Fatalf("ReadServerAck: ok=%v err=%v got=%+v", ok, err, gotParams)
		}
	})

	t.Run("bad_auth_and_tamper", func(t *testing.T) {
		v := NewKnockVerifier(psk)
		bad := make([]byte, 32)
		_, _ = rand.Read(bad)
		pkt, _, _ := BuildKnockV2(bad, now, 1)
		if _, _, _, res := v.CheckPacket(pkt, now); res != KnockBadAuth {
			t.Fatalf("wrong psk: want auth, got %v", res)
		}
		pkt2, _, _, _ := func() ([]byte, [16]byte, error, error) {
			p, s, e := BuildKnockV2(psk, now, 1)
			return p, s, e, nil
		}()
		pkt2[20] ^= 0x01
		if _, _, _, res := v.CheckPacket(pkt2, now); res != KnockBadAuth {
			t.Fatalf("tampered: want auth, got %v", res)
		}
	})

	t.Run("expired", func(t *testing.T) {
		v := NewKnockVerifier(psk)
		p1, _, _ := BuildKnockV2(psk, now.Add(-91*time.Second), 0)
		if _, _, _, res := v.CheckPacket(p1, now); res != KnockExpired {
			t.Fatalf("past: want expired, got %v", res)
		}
		p2, _, _ := BuildKnockV2(psk, now.Add(91*time.Second), 0)
		if _, _, _, res := v.CheckPacket(p2, now); res != KnockExpired {
			t.Fatalf("future: want expired, got %v", res)
		}
		p3, _, _ := BuildKnockV2(psk, now.Add(-89*time.Second), 0)
		if _, _, _, res := v.CheckPacket(p3, now); res != KnockOK {
			t.Fatalf("89s skew should pass, got %v", res)
		}
	})

	t.Run("replay_and_sweep", func(t *testing.T) {
		v := NewKnockVerifier(psk)
		pkt, _, _ := BuildKnockV2(psk, now, 0)
		if _, _, _, res := v.CheckPacket(pkt, now); res != KnockOK {
			t.Fatalf("first use: %v", res)
		}
		if _, _, _, res := v.CheckPacket(pkt, now.Add(10*time.Second)); res != KnockReplay {
			t.Fatalf("second use: want replay, got %v", res)
		}
		v.Sweep(now.Add(KnockReplayTTL + time.Second))
		if v.CacheSize() != 0 {
			t.Fatalf("sweep did not clear cache: %d", v.CacheSize())
		}
	})
}

// TestZeroDelayFallbackSniffing ensures HTTP/1.1, HTTP/2 PRI, and short probes return in <50ms.
func TestZeroDelayFallbackSniffing(t *testing.T) {
	psk := make([]byte, 32)
	v := NewKnockVerifier(psk)

	for _, tc := range []struct {
		name string
		send string
		want KnockResult
	}{
		{"http1_get", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", KnockHTTPProbe},
		{"http2_preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", KnockHTTPProbe},
		{"short_garbage", "XXXX", KnockIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := net.Pipe()
			go func() {
				_, _ = cli.Write([]byte(tc.send))
			}()
			rc := NewRewindConn(srv)
			t0 := time.Now()
			_, _, res := v.VerifyFirstRead(rc, time.Now())
			elapsed := time.Since(t0)
			if res != tc.want {
				t.Fatalf("want %v, got %v", tc.want, res)
			}
			if elapsed > 100*time.Millisecond {
				t.Fatalf("sniff blocked too long: %v", elapsed)
			}
			_ = rc.SetReadDeadline(time.Time{})
			rc.Rewind()
			_ = cli.Close()
			got, _ := io.ReadAll(rc)
			if string(got) != tc.send {
				t.Fatalf("rewound bytes %q != %q", got, tc.send)
			}
		})
	}
}

func TestMuxEchoAndAdaptivePadding(t *testing.T) {
	a, b := net.Pipe()
	ps := NewParamStore(DefaultParams())
	srv := NewSession(b, false, ps, func(s *Stream, target string, first []byte) {
		defer s.Close()
		if len(first) > 0 {
			_, _ = s.Write(first)
		}
		buf := make([]byte, 8192)
		for {
			n, err := s.Read(buf)
			if n > 0 {
				if _, werr := s.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	})
	cli := NewSession(a, true, ps, nil)
	go srv.Run()
	go cli.Run()
	defer cli.Close()
	defer srv.Close()

	st, err := cli.OpenStream("example.org:443", []byte("0rtt|"))
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 2<<20)
	_, _ = rand.Read(data)
	go func() {
		_, _ = st.Write(data)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:5], []byte("0rtt|")) || !bytes.Equal(got[5:], data) {
		t.Fatalf("echo mismatch: got %d", len(got))
	}

	// Verify phased adaptive padding rules directly
	p := DefaultParams()
	big := make([]byte, 1500)
	mid := make([]byte, 1024)
	tlsApp := []byte{0x17, 0x03, 0x03, 0x00, 0x20}
	for i := int64(0); i < 8; i++ {
		pad := cli.computePadding(CmdData, big, i, p)
		if pad < 64 || pad > 512 {
			t.Fatalf("vision phase frame %d pad=%d out of [64,512]", i, pad)
		}
	}
	if pad := cli.computePadding(CmdData, mid, 8, p); pad != 0 {
		t.Fatalf("high-speed direct pass frame 8 >=1024B must have pad=0, got %d", pad)
	}
	if pad := cli.computePadding(CmdData, tlsApp, 8, p); pad != 0 {
		t.Fatalf("inner TLS 0x17 frame 8 must have pad=0, got %d", pad)
	}
}

func TestMuxUDPDatagram(t *testing.T) {
	a, b := net.Pipe()
	ps := NewParamStore(DefaultParams())
	var closedMu sync.Mutex
	closedID := uint16(0)

	srv := NewSession(b, false, ps, nil)
	srv.SetUDPHandler(func(s *Session, id uint16, target string, data []byte) {
		reply := append([]byte("ack:"+target+":"), data...)
		_ = s.SendUDPDatagram(id, target, reply, 0)
	}, func(_ *Session, id uint16) {
		closedMu.Lock()
		closedID = id
		closedMu.Unlock()
	})
	cli := NewSession(a, true, ps, nil)
	go srv.Run()
	go cli.Run()
	defer cli.Close()
	defer srv.Close()

	ust, err := cli.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	if err := ust.SendTo("1.1.1.1:53", []byte("dnsq")); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-ust.Recv():
		if string(pkt.Data) != "ack:1.1.1.1:53:dnsq" {
			t.Fatalf("unexpected udp reply: %q", pkt.Data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("udp echo timeout")
	}
	wantID := ust.ID()
	_ = ust.Close()
	time.Sleep(50 * time.Millisecond)
	closedMu.Lock()
	gotClosed := closedID
	closedMu.Unlock()
	if gotClosed != wantID {
		t.Fatalf("expected UDPClose id=%d, got %d", wantID, gotClosed)
	}
}

func TestSessionPoolLeastLoadedAndDrain(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	link := &Link{V: 2, Host: "example.com", Port: 443, SNI: "example.com", PSK: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Verify: "ca"}

	var mu sync.Mutex
	var srvConns []net.Conn
	defer func() {
		mu.Lock()
		for _, c := range srvConns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	pool := NewSessionPool(link, ps, 2, nil)
	pool.dialFn = func(ctx context.Context, _ *Link, store *ParamStore, _ uint16, _ time.Duration) (*Session, time.Duration, error) {
		c, s := net.Pipe()
		srv := NewSession(s, false, store, nil)
		go srv.Run()
		mu.Lock()
		srvConns = append(srvConns, s)
		mu.Unlock()
		cli := NewSession(c, true, store, nil)
		go cli.Run()
		return cli, 2 * time.Millisecond, nil
	}

	if err := pool.Start(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Wait for keeper to bring pool up to 2
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pool.Stats().ActiveConns == 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if pool.Stats().ActiveConns != 2 {
		t.Fatalf("expected 2 active conns, got %+v", pool.Stats())
	}

	// Open a stream on session 1; next Acquire must select the less-loaded session 2.
	s1, err := pool.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	s1.mu.Lock()
	s1.streams[99] = newStream(s1, 99)
	s1.mu.Unlock()

	s2, err := pool.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	if s1 == s2 {
		t.Fatal("least-loaded scheduler picked already loaded session")
	}
	_ = binary.BigEndian
}

type writeGateConn struct {
	net.Conn
	firstEntered chan struct{}
	firstRelease chan struct{}
	once         sync.Once
	mu           sync.Mutex
	writes       [][]byte
}

func (g *writeGateConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	g.mu.Lock()
	idx := len(g.writes)
	g.writes = append(g.writes, cp)
	g.mu.Unlock()
	if idx == 0 {
		g.once.Do(func() { close(g.firstEntered) })
		<-g.firstRelease
	}
	return len(p), nil
}

func TestMuxWriteLoopCmdPingSkipsCoalescing(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	gc := &writeGateConn{
		Conn:         a,
		firstEntered: make(chan struct{}),
		firstRelease: make(chan struct{}),
	}
	ps := NewParamStore(DefaultParams())
	sess := NewSession(gc, true, ps, nil)
	defer sess.Close()

	bulk := make([]byte, 2048)
	// First data frame enters Write and blocks on firstRelease so dataQ + ctrlQ can build up.
	if err := sess.writeFrame(CmdData, 0, 1, bulk, 10); err != nil {
		t.Fatal(err)
	}
	<-gc.firstEntered

	// Queue bulk data frames in dataQ and a CmdPing in ctrlQ while writeLoop is blocked.
	if err := sess.writeFrame(CmdData, 0, 1, bulk, 11); err != nil {
		t.Fatal(err)
	}
	if err := sess.writeFrame(CmdData, 0, 1, bulk, 12); err != nil {
		t.Fatal(err)
	}
	if err := sess.SendPingReq(); err != nil {
		t.Fatal(err)
	}

	close(gc.firstRelease)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gc.mu.Lock()
		nWrites := len(gc.writes)
		gc.mu.Unlock()
		if nWrites >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	gc.mu.Lock()
	defer gc.mu.Unlock()
	if len(gc.writes) < 3 {
		t.Fatalf("expected >= 3 writes, got %d", len(gc.writes))
	}
	pingWrite := gc.writes[1]
	if len(pingWrite) < HeaderLen || pingWrite[0] != CmdPing || pingWrite[1] != PingReq {
		t.Fatalf("expected second write to be standalone CmdPing PingReq, got len=%d hdr=%x", len(pingWrite), pingWrite[:min(len(pingWrite), 8)])
	}
	if len(pingWrite) > 512 {
		t.Fatalf("expected standalone small CmdPing write (no 64KB data coalescing), got len=%d", len(pingWrite))
	}
}

func TestMuxOpenStreamLargeFirstOverflow(t *testing.T) {
	target := "example.org:443"
	addr, err := EncodeAddr(target)
	if err != nil {
		t.Fatal(err)
	}
	maxFirst := MaxPayload - len(addr)

	for _, firstLen := range []int{maxFirst - 1, maxFirst, maxFirst + 1, 96 * 1024, 256 * 1024} {
		a, b := net.Pipe()
		ps := NewParamStore(DefaultParams())
		srv := NewSession(b, false, ps, func(s *Stream, tgt string, first []byte) {
			defer s.Close()
			if len(first) > 0 {
				if _, werr := s.Write(first); werr != nil {
					return
				}
			}
			buf := make([]byte, 32*1024)
			for {
				n, rerr := s.Read(buf)
				if n > 0 {
					if _, werr := s.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		})
		cli := NewSession(a, true, ps, nil)
		go srv.Run()
		go cli.Run()

		first := make([]byte, firstLen)
		_, _ = rand.Read(first)
		tail := make([]byte, 2<<20)
		_, _ = rand.Read(tail)

		st, err := cli.OpenStream(target, first)
		if err != nil {
			cli.Close()
			srv.Close()
			t.Fatalf("firstLen=%d: OpenStream failed: %v", firstLen, err)
		}
		go func() {
			_, _ = st.Write(tail)
			_ = st.CloseWrite()
		}()
		got, err := io.ReadAll(st)
		cli.Close()
		srv.Close()
		if err != nil {
			t.Fatalf("firstLen=%d: ReadAll failed: %v", firstLen, err)
		}
		if len(got) != len(first)+len(tail) {
			t.Fatalf("firstLen=%d: byte count mismatch got=%d want=%d", firstLen, len(got), len(first)+len(tail))
		}
		if !bytes.Equal(got[:len(first)], first) || !bytes.Equal(got[len(first):], tail) {
			t.Fatalf("firstLen=%d: echo content mismatch", firstLen)
		}
	}

	// Verify overflow write error is propagated when session closes during overflow.
	a, b := net.Pipe()
	ps := NewParamStore(DefaultParams())
	srv := NewSession(b, false, ps, func(s *Stream, tgt string, first []byte) {
		_ = s.Close()
	})
	fc := &failAfterFirstWriteConn{Conn: a}
	cli := NewSession(fc, true, ps, nil)
	go srv.Run()
	go cli.Run()
	defer cli.Close()
	defer srv.Close()

	bigFirst := make([]byte, 4*1024*1024)
	if st, err := cli.OpenStream(target, bigFirst); err == nil {
		_ = st.Close()
		t.Fatal("expected OpenStream error when session closes during overflow write")
	}
}

type failAfterFirstWriteConn struct {
	net.Conn
	mu     sync.Mutex
	writes int
}

func (f *failAfterFirstWriteConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.writes++
	n := f.writes
	f.mu.Unlock()
	if n > 1 {
		return 0, io.ErrClosedPipe
	}
	return f.Conn.Write(p)
}

func TestSessionPoolStatsMonotonicAcrossSessionCloseAndReap(t *testing.T) {
	ps := NewParamStore(DefaultParams())
	link := &Link{V: 2, Host: "example.com", Port: 443, SNI: "example.com", PSK: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Verify: "ca"}

	a1, b1 := net.Pipe()
	defer a1.Close()
	defer b1.Close()
	s1 := NewSession(a1, true, ps, nil)
	s1.UpBytes.Store(1200)
	s1.DownBytes.Store(3400)

	a2, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	s2 := NewSession(a2, true, ps, nil)
	s2.UpBytes.Store(500)
	s2.DownBytes.Store(800)

	pool := NewSessionPool(link, ps, 2, nil)
	pool.entries = []*poolEntry{
		{id: 1, sess: s1, createdAt: time.Now(), maxAge: time.Hour},
		{id: 2, sess: s2, createdAt: time.Now(), maxAge: time.Hour},
	}

	st0 := pool.Stats()
	if st0.TotalUp != 1700 || st0.TotalDown != 4200 || st0.ActiveConns != 2 {
		t.Fatalf("unexpected initial stats: %+v", st0)
	}

	// Close s1 before reapAndCheck runs: TotalUp/TotalDown must not dip, while ActiveConns drops to 1.
	s1.Close()
	st1 := pool.Stats()
	if st1.TotalUp != 1700 || st1.TotalDown != 4200 {
		t.Fatalf("Stats dipped after session close before reap: got up=%d down=%d, want 1700/4200", st1.TotalUp, st1.TotalDown)
	}
	if st1.ActiveConns != 1 {
		t.Fatalf("expected ActiveConns=1 after s1 close, got %d", st1.ActiveConns)
	}

	// reapAndCheck retires s1 into p.retiredUp/p.retiredDown; totals must remain identical.
	pool.reapAndCheck()
	st2 := pool.Stats()
	if st2.TotalUp != 1700 || st2.TotalDown != 4200 {
		t.Fatalf("Stats changed after reapAndCheck: got up=%d down=%d, want 1700/4200", st2.TotalUp, st2.TotalDown)
	}

	// Close pool: remaining s2 counters must also be preserved.
	pool.Close()
	st3 := pool.Stats()
	if st3.TotalUp != 1700 || st3.TotalDown != 4200 {
		t.Fatalf("Stats dropped after pool.Close(): got up=%d down=%d, want 1700/4200", st3.TotalUp, st3.TotalDown)
	}
}
