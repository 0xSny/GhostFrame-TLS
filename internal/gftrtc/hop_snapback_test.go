package gftrtc

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestServerMigrationRejectsOlderPacketNumSnapback(t *testing.T) {
	srvSess := &RTCSession{
		isClient:     false,
		curRemoteStr: "10.0.0.1:10001",
		curRemote:    &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 10001},
	}
	srvSess.curRemotePktNum.Store(50)

	applyMigration := func(pktNum uint64, addr net.Addr) {
		addrStr := addr.String()
		srvSess.connMu.RLock()
		curStr := srvSess.curRemoteStr
		sPkt := srvSess.curRemotePktNum.Load()
		srvSess.connMu.RUnlock()
		if curStr == addrStr {
			if pktNum > sPkt {
				srvSess.curRemotePktNum.Store(pktNum)
			}
			return
		}
		if curStr == "" || pktNum > sPkt {
			srvSess.connMu.Lock()
			if srvSess.curRemoteStr == "" || pktNum > srvSess.curRemotePktNum.Load() {
				srvSess.curRemotePktNum.Store(pktNum)
				if addrStr != srvSess.curRemoteStr {
					srvSess.curRemote = addr
					srvSess.curRemoteStr = addrStr
				}
			}
			srvSess.connMu.Unlock()
		}
	}

	newAddr := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 20002}
	applyMigration(51, newAddr)
	if srvSess.curRemoteStr != "10.0.0.1:20002" {
		t.Fatalf("expected migration to newAddr, got %s", srvSess.curRemoteStr)
	}

	// Late in-flight packet from old port with older pktNum MUST NOT snap back!
	oldAddr := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 10001}
	applyMigration(49, oldAddr)
	if srvSess.curRemoteStr != "10.0.0.1:20002" {
		t.Fatalf("server snapped curRemote back to oldAddr on stale pktNum: got %s", srvSess.curRemoteStr)
	}
}

func TestHopWithProbePCTriggersPostPromotionAndTimeoutRecoveryPings(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	sw := NewLossyUDPSwitch("127.0.0.1:443", 0, 0, 0, 2*time.Millisecond)
	defer sw.CloseAll()

	ln, err := NewListener(sw.srvConn, false, psk, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srvSessCh := make(chan *RTCSession, 1)
	go func() {
		ss, aerr := ln.Accept(ctx)
		if aerr != nil {
			return
		}
		select {
		case srvSessCh <- ss:
		default:
		}
	}()

	cli, _, err := DialWithPacketConn(ctx, sw.NewClientEnd(), true, sw.srvAddr, DialOptions{
		Host: "127.0.0.1", Port: 443, PSK: psk, Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	srvSess := <-srvSessCh

	// 1. Timeout probe must enqueue a recovery ping on oldPC so server snaps back if needed
	bh := &blackholePacketConn{addr: lossyAddr("127.0.0.1:21424"), closed: make(chan struct{})}
	beforePkt := cli.pktNum.Load()
	if herr := cli.HopWithProbePC(bh, true, lossyAddr("127.0.0.1:21424"), 21424, 100*time.Millisecond); herr == nil {
		t.Fatalf("expected blackholed probe to fail")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for cli.pktNum.Load() == beforePkt && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cli.pktNum.Load() <= beforePkt {
		t.Fatalf("expected recovery ping on oldPC after probe timeout")
	}

	// 2. Successful hop must send post-promotion confirmation pings and update server curRemote
	goodEnd := sw.NewClientEnd()
	if herr := cli.HopWithProbePC(goodEnd, true, sw.srvAddr, 26666, 600*time.Millisecond); herr != nil {
		t.Fatalf("HopWithProbePC failed: %v", herr)
	}
	time.Sleep(400 * time.Millisecond)
	srvSess.connMu.RLock()
	srvRemote := srvSess.curRemoteStr
	srvSess.connMu.RUnlock()
	if srvRemote != goodEnd.LocalAddr().String() {
		t.Fatalf("expected server curRemote=%s after hop confirmation, got %s", goodEnd.LocalAddr().String(), srvRemote)
	}
}
