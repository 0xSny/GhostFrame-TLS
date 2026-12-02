package gftrtc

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

func TestStealthSTUNV2AttributesAndZeroAlloc(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	var cid [8]byte
	copy(cid[:], "cli-v2!!")

	req1, priv1, tx1, err := BuildClientBindingReq(psk, cid, 200, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(req1) < MinClientSTUNReqLen {
		t.Fatalf("req1 length %d < %d", len(req1), MinClientSTUNReqLen)
	}
	_, attrs, ok := verifySTUNBaseAndFingerprint(req1, stunTypeBindingReq)
	if !ok {
		t.Fatal("invalid STUN base/fingerprint")
	}
	uVal, okU := findSTUNAttr(attrs, attrUsername)
	if !okU || len(uVal) > 32 || !bytes.Contains(uVal, []byte(":")) {
		t.Fatalf("expected browser-like USERNAME (<=32B with ':'), got %q (len=%d)", uVal, len(uVal))
	}
	if _, okN := findSTUNAttr(attrs, attrNonce); !okN {
		t.Fatal("expected attrNonce (0x0015) in Stealth v2 STUN")
	}
	macVal, okM := findSTUNAttr(attrs, attrMsgIntegrity)
	if !okM || len(macVal) != MsgIntegrityLen {
		t.Fatalf("expected 20-byte MESSAGE-INTEGRITY (0x0008), got ok=%v len=%d", okM, len(macVal))
	}
	prio1, okP1 := findSTUNAttr(attrs, attrPriority)
	if !okP1 || len(prio1) != 4 {
		t.Fatal("missing PRIORITY")
	}

	// Verify randomized PRIORITY across requests
	differ := false
	for i := 0; i < 8; i++ {
		req2, _, _, err := BuildClientBindingReq(psk, cid, 200, 0, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		_, attrs2, _ := verifySTUNBaseAndFingerprint(req2, stunTypeBindingReq)
		prio2, _ := findSTUNAttr(attrs2, attrPriority)
		if !bytes.Equal(prio1, prio2) {
			differ = true
			break
		}
	}
	if !differ {
		t.Fatal("expected randomized PRIORITY across Stealth STUN requests")
	}

	// Zero-allocation check on PreScreenClientBindingReq for Stealth v2
	allocs := testing.AllocsPerRun(200, func() {
		if !PreScreenClientBindingReq(req1, psk) {
			t.Fatal("PreScreenClientBindingReq failed")
		}
	})
	if allocs > 0 {
		t.Fatalf("expected 0 allocs in PreScreenClientBindingReq, got %.1f", allocs)
	}

	// Verify server parses Stealth v2 and echoes FlagCleanKeyPhase | FlagDTLSMimic
	guard := NewReplayGuard()
	parsed, ok := ParseClientBindingReq(req1, psk, guard, time.Now())
	if !ok {
		t.Fatal("ParseClientBindingReq failed on Stealth v2")
	}
	if parsed.ClientFlags&(FlagCleanKeyPhase|FlagDTLSMimic) != (FlagCleanKeyPhase | FlagDTLSMimic) {
		t.Fatalf("expected FlagCleanKeyPhase|FlagDTLSMimic, got 0x%x", parsed.ClientFlags)
	}
	resp, _, err := BuildServerBindingResp(psk, parsed, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}, 0x11223344, 200, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	sResp, _, ok := ParseServerBindingResp(resp, psk, priv1, tx1)
	if !ok {
		t.Fatal("ParseServerBindingResp failed")
	}
	if sResp.Flags&(FlagCleanKeyPhase|FlagDTLSMimic) != (FlagCleanKeyPhase | FlagDTLSMimic) {
		t.Fatalf("expected server to echo FlagCleanKeyPhase|FlagDTLSMimic, got 0x%x", sResp.Flags)
	}

	// Also verify Stealth v1 fallback still parses cleanly
	v1Req, _, _, err := BuildClientBindingReqStealthV1(psk, cid, 200, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !PreScreenClientBindingReq(v1Req, psk) {
		t.Fatal("PreScreenClientBindingReq failed on Stealth v1")
	}
	if _, ok := ParseClientBindingReq(v1Req, psk, guard, time.Now()); !ok {
		t.Fatal("ParseClientBindingReq failed on Stealth v1")
	}
}

type capturePacketConn struct {
	net.PacketConn
	mu      sync.Mutex
	written [][]byte
}

func (c *capturePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	c.mu.Lock()
	c.written = append(c.written, cp)
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

func (c *capturePacketConn) snapshot() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.written))
	copy(out, c.written)
	return out
}

func TestWebRTCHandshakeDTLSSequenceAndHopSTUNPreface(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	sw := NewLossyUDPSwitch("127.0.0.1:443", 0, 0, 0, 2*time.Millisecond)
	defer sw.CloseAll()

	ln, err := NewListener(sw.srvConn, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go func() {
		for {
			ss, aerr := ln.Accept(ctx)
			if aerr != nil {
				return
			}
			ss.SetHandlers(func(st *RTCStream, _ string, first []byte) {
				defer st.Close()
				if len(first) > 0 {
					_, _ = st.Write(first)
				}
				_, _ = io.Copy(st, st)
			}, nil, nil)
		}
	}()

	capPC := &capturePacketConn{PacketConn: sw.NewClientEnd()}
	cli, _, err := DialWithPacketConn(ctx, capPC, true, sw.srvAddr, DialOptions{
		Host: "127.0.0.1", Port: 443, PSK: psk, Timeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Send a stream packet so SRTP (0x80) is emitted after handshake
	st, err := cli.OpenStream("dtls-seq.example:443", []byte("hello-dtls"))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(st, buf[:10]); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	pkts := capPC.snapshot()
	if len(pkts) < 4 {
		t.Fatalf("expected at least 4 client packets (STUN, DTLS CH, DTLS CCS, SRTP), got %d", len(pkts))
	}
	// Verify strict state-machine ordering across all captured packets (allowing STUN/DTLS retries under loss/CPU load):
	// Phase 0: >=1 STUN Binding Request (0x0001)
	// Phase 1: >=1 DTLS 1.2 ClientHello (0x16)
	// Phase 2: >=1 DTLS 1.2 ChangeCipherSpec (0x14)
	// Phase 3: >=1 clean SRTP (0x80) or RTCP mimic (0x81); zero SRTP allowed before DTLS!
	idx := 0
	for idx < len(pkts) && len(pkts[idx]) >= 2 && binary.BigEndian.Uint16(pkts[idx][0:2]) == stunTypeBindingReq {
		idx++
	}
	if idx == 0 {
		t.Fatalf("packet 0 expected STUN BindingReq (0x0001), got %x", pkts[0][:min(4, len(pkts[0]))])
	}
	chCount := 0
	for idx < len(pkts) && IsDTLSRecord(pkts[idx]) && pkts[idx][0] == 0x16 {
		chCount++
		idx++
	}
	if chCount == 0 {
		t.Fatalf("expected DTLS 1.2 Handshake (0x16) after STUN, got first bytes %x at pkt %d", pkts[idx][:min(4, len(pkts[idx]))], idx)
	}
	if idx >= len(pkts) || !IsDTLSRecord(pkts[idx]) || pkts[idx][0] != 0x14 {
		var got []byte
		if idx < len(pkts) {
			got = pkts[idx][:min(4, len(pkts[idx]))]
		}
		t.Fatalf("expected DTLS 1.2 ChangeCipherSpec (0x14) after ClientHello at pkt %d, got %x", idx, got)
	}
	idx++
	if idx >= len(pkts) || pkts[idx][0] != 0x80 {
		var got byte
		if idx < len(pkts) {
			got = pkts[idx][0]
		}
		t.Fatalf("expected clean SRTP (0x80) after DTLS CCS at pkt %d, got 0x%02x", idx, got)
	}

	// Verify HopWithProbePC sends STUN Binding Indication (0x0011) as the very first packet on new 5-tuple!
	hopCap := &capturePacketConn{PacketConn: sw.NewClientEnd()}
	if err := cli.HopWithProbePC(hopCap, true, sw.srvAddr, 443, 2*time.Second); err != nil {
		t.Fatalf("HopWithProbePC failed: %v", err)
	}
	hopPkts := hopCap.snapshot()
	if len(hopPkts) < 2 {
		t.Fatalf("expected >=2 packets on hop socket, got %d", len(hopPkts))
	}
	if !IsValidSTUNIndication(hopPkts[0]) {
		t.Fatalf("expected first packet on hopped 5-tuple to be valid STUN Indication (0x0011), got %x", hopPkts[0][:min(8, len(hopPkts[0]))])
	}
}

func TestCleanKeyPhaseNeverSetsRFC3550ExtensionBitOnRekey(t *testing.T) {
	t.Setenv("GFT_REKEY_MB", "1")
	psk := []byte("0123456789abcdef0123456789abcdef")
	sw := NewLossyUDPSwitch("127.0.0.1:443", 3, 2, 0, 2*time.Millisecond)
	defer sw.CloseAll()

	ln, err := NewListener(sw.srvConn, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	go func() {
		for {
			ss, aerr := ln.Accept(ctx)
			if aerr != nil {
				return
			}
			ss.SetHandlers(func(st *RTCStream, _ string, first []byte) {
				defer st.Close()
				if len(first) > 0 {
					_, _ = st.Write(first)
				}
				_, _ = io.Copy(st, st)
			}, nil, nil)
		}
	}()

	capPC := &capturePacketConn{PacketConn: sw.NewClientEnd()}
	cli, _, err := DialWithPacketConn(ctx, capPC, true, sw.srvAddr, DialOptions{
		Host: "127.0.0.1", Port: 443, PSK: psk, Timeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if !cli.cleanKeyPhase.Load() {
		t.Fatal("expected cleanKeyPhase to be enabled on upgraded client+server")
	}

	st, err := cli.OpenStream("cleanphase.example:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	payload := make([]byte, 1400*1024)
	_, _ = rand.Read(payload)
	var recv bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		_, rerr := io.Copy(&recv, st)
		errCh <- rerr
	}()

	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	dl := time.Now().Add(4 * time.Second)
	for time.Now().Before(dl) && cli.RekeyCount() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if cli.RekeyCount() < 1 {
		t.Fatalf("expected RekeyCount >= 1, got %d", cli.RekeyCount())
	}
	// Trigger another manual rekey (Epoch 1 -> 2) and send more data on Epoch 1/2
	if err := cli.TriggerRekey(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	tail := []byte("post-rekey-clean-header")
	if _, err := st.Write(tail); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if recv.Len() != len(payload)+len(tail) {
		t.Fatalf("echo len mismatch: got %d want %d", recv.Len(), len(payload)+len(tail))
	}

	// Inspect every RTP and RTCP packet sent across all epochs: 0x10 bit MUST NEVER be set!
	for i, p := range capPC.snapshot() {
		if IsRTCPMimic(p) && p[0] != 0x81 {
			t.Fatalf("pkt %d RTCP byte0 = 0x%02x (expected strictly 0x81)", i, p[0])
		}
		if IsRTPPacket(p) && p[0] != 0x80 {
			t.Fatalf("pkt %d RTP byte0 = 0x%02x (expected strictly 0x80, X=0)", i, p[0])
		}
	}
}

func TestDTLSPendingHandlesReorderedSTUNRetries(t *testing.T) {
	ln := &RTCListener{}
	now := time.Now()
	addr := "127.0.0.1:45678"

	var tx1, tx0, txOther [12]byte
	var key1, key0, keyOther [32]byte
	_, _ = rand.Read(tx1[:])
	_, _ = rand.Read(tx0[:])
	_, _ = rand.Read(txOther[:])
	_, _ = rand.Read(key1[:])
	_, _ = rand.Read(key0[:])
	_, _ = rand.Read(keyOther[:])

	// Attempt 1 arrives first, then reordered attempt 0 arrives second from the same addr.
	ln.registerDTLSPending(addr, tx1, key1, now)
	ln.registerDTLSPending(addr, tx0, key0, now.Add(5*time.Millisecond))

	ch1 := BuildDTLSClientHelloMimic(tx1, key1, now)
	ent, ok := ln.matchDTLSPendingClientHello(addr, ch1, now.Add(10*time.Millisecond))
	if !ok {
		t.Fatal("expected matchDTLSPendingClientHello to still match earlier tx1 after reordered tx0")
	}
	if ent.txID != tx1 {
		t.Fatalf("matched wrong txID: got %x want %x", ent.txID, tx1)
	}

	chOther := BuildDTLSClientHelloMimic(txOther, keyOther, now)
	if _, ok := ln.matchDTLSPendingClientHello(addr, chOther, now.Add(10*time.Millisecond)); ok {
		t.Fatal("expected mismatched txOther/keyOther ClientHello to be rejected")
	}
}
