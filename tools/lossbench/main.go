package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ghostframe/internal/gftrtc"
)

const ipv4UDPHdrBytes = 28

// countingPacketConn wraps a net.PacketConn and counts exact on-wire bytes (including 28B IP+UDP header).
type countingPacketConn struct {
	net.PacketConn
	txWireBytes atomic.Uint64
	rxWireBytes atomic.Uint64
	txPkts      atomic.Uint64
	rxPkts      atomic.Uint64
}

func (c *countingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n > 0 {
		c.txWireBytes.Add(uint64(n + ipv4UDPHdrBytes))
		c.txPkts.Add(1)
	}
	return n, err
}

func (c *countingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if n > 0 {
		c.rxWireBytes.Add(uint64(n + ipv4UDPHdrBytes))
		c.rxPkts.Add(1)
	}
	return n, addr, err
}

func derivePSK(secret string) []byte {
	sum := sha256.Sum256([]byte("kestrel-lossbench:" + secret))
	return sum[:]
}

func runServer(ctx context.Context, listenAddr string, psk []byte, maxRateMbps, txMbps int, readyCh chan<- string) error {
	rawPC, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return err
	}
	gftrtc.TuneUDPSocketBuffers(rawPC)
	cpc := &countingPacketConn{PacketConn: rawPC}

	ln, err := gftrtc.NewListener(cpc, true, psk, txMbps, nil)
	if err != nil {
		_ = rawPC.Close()
		return err
	}
	defer ln.Close()
	if maxRateMbps > 0 {
		ln.SetGlobalMaxRateMbps(maxRateMbps)
	}

	if readyCh != nil {
		readyCh <- ln.LocalAddr().String()
	} else {
		fmt.Fprintf(os.Stderr, "lossbench-server listening=%s fec=%s max_rate=%dMbps tx=%dMbps\n",
			ln.LocalAddr().String(), gftrtc.FECKernelName(), maxRateMbps, txMbps)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte(i*31 + 7)
	}

	for {
		sess, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		sess.SetHandlers(
			func(st *gftrtc.RTCStream, target string, first []byte) {
				defer st.Close()
				switch target {
				case "stats.lossbench:443":
					var b [32]byte
					binary.BigEndian.PutUint64(b[0:8], cpc.txWireBytes.Load())
					binary.BigEndian.PutUint64(b[8:16], cpc.rxWireBytes.Load())
					binary.BigEndian.PutUint64(b[16:24], cpc.txPkts.Load())
					binary.BigEndian.PutUint64(b[24:32], cpc.rxPkts.Load())
					_, _ = st.Write(b[:])
					_ = st.CloseWrite()
				case "bulk.lossbench:443":
					var nBytes int64
					if len(first) >= 8 {
						nBytes = int64(binary.BigEndian.Uint64(first[:8]))
					}
					if nBytes <= 0 {
						for {
							if _, werr := st.Write(chunk); werr != nil {
								return
							}
						}
					}
					rem := nBytes
					for rem > 0 {
						w := chunk
						if int64(len(w)) > rem {
							w = chunk[:rem]
						}
						n, werr := st.Write(w)
						if werr != nil {
							return
						}
						rem -= int64(n)
					}
					_ = st.CloseWrite()
				default:
					if len(first) > 0 {
						_, _ = st.Write(first)
					}
					_, _ = io.Copy(st, st)
				}
			},
			func(sink gftrtc.UDPReplySink, id uint16, target string, data []byte) {
				_ = sink.SendUDPReply(id, target, data)
			},
			nil,
		)
	}
}

type serverWireSnapshot struct {
	txWire uint64
	rxWire uint64
	txPkts uint64
	rxPkts uint64
}

func fetchServerStats(sess *gftrtc.RTCSession) (serverWireSnapshot, error) {
	st, err := sess.OpenStream("stats.lossbench:443", nil)
	if err != nil {
		return serverWireSnapshot{}, err
	}
	defer st.Close()
	var b [32]byte
	if _, err := io.ReadFull(st, b[:]); err != nil {
		return serverWireSnapshot{}, err
	}
	return serverWireSnapshot{
		txWire: binary.BigEndian.Uint64(b[0:8]),
		rxWire: binary.BigEndian.Uint64(b[8:16]),
		txPkts: binary.BigEndian.Uint64(b[16:24]),
		rxPkts: binary.BigEndian.Uint64(b[24:32]),
	}, nil
}

type benchResult struct {
	Label       string
	FECKernel   string
	HandshakeMs int64
	BulkMbps    float64
	WireAmp     float64
	ShortMedMs  int64
	ShortP95Ms  int64
	UDPLossPct  float64
	FECRecov    uint64
	LossRatePct float64
}

func runClient(ctx context.Context, serverAddr string, psk []byte, upMbps, downMbps int, dur time.Duration, streams, shortReqs, udpPkts, udpPPS int, label string, markdown bool) error {
	host, portStr, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return fmt.Errorf("invalid -server %q: %w", serverAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("invalid server port %q: %w", portStr, err)
	}

	sess, hsRTT, err := gftrtc.Dial(ctx, gftrtc.DialOptions{
		Host:     host,
		Port:     port,
		PSK:      psk,
		UpMbps:   upMbps,
		DownMbps: downMbps,
		Timeout:  8 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("dial %s failed: %w", serverAddr, err)
	}
	defer sess.Close()

	// 1. Bulk download benchmark
	srvBefore, _ := fetchServerStats(sess)
	fecBefore := sess.Stats().FECRecovered

	var appBytes atomic.Uint64
	bulkStart := time.Now()
	bulkEnd := bulkStart.Add(dur)
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var req [8]byte
			st, oerr := sess.OpenStream("bulk.lossbench:443", req[:])
			if oerr != nil {
				return
			}
			defer st.Close()
			doneCh := make(chan struct{})
			go func() {
				timer := time.NewTimer(time.Until(bulkEnd))
				defer timer.Stop()
				select {
				case <-timer.C:
					_ = st.Close()
				case <-ctx.Done():
					_ = st.Close()
				case <-doneCh:
				}
			}()
			buf := make([]byte, 32*1024)
			for {
				n, rerr := st.Read(buf)
				if n > 0 {
					appBytes.Add(uint64(n))
				}
				if rerr != nil {
					break
				}
			}
			close(doneCh)
		}()
	}
	wg.Wait()
	bulkElapsed := time.Since(bulkStart)
	srvAfter, _ := fetchServerStats(sess)

	delivered := appBytes.Load()
	bulkMbps := 0.0
	if bulkElapsed > 0 {
		bulkMbps = (float64(delivered) * 8.0) / bulkElapsed.Seconds() / 1_000_000.0
	}
	wireAmp := 0.0
	if delivered > 0 && srvAfter.txWire > srvBefore.txWire {
		wireAmp = float64(srvAfter.txWire-srvBefore.txWire) / float64(delivered)
	}

	// 2. 64 KB short-response latency benchmark
	shortLat := make([]int64, 0, shortReqs)
	shortBuf := make([]byte, 64*1024)
	for i := 0; i < shortReqs; i++ {
		if ctx.Err() != nil {
			break
		}
		t0 := time.Now()
		var req64 [8]byte
		binary.BigEndian.PutUint64(req64[:], 65536)
		st, oerr := sess.OpenStream("bulk.lossbench:443", req64[:])
		if oerr != nil {
			continue
		}
		_, rerr := io.ReadFull(st, shortBuf)
		_ = st.Close()
		if rerr == nil {
			ms := time.Since(t0).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			shortLat = append(shortLat, ms)
		}
	}
	sort.Slice(shortLat, func(i, j int) bool { return shortLat[i] < shortLat[j] })
	var shortMed, shortP95 int64
	if len(shortLat) > 0 {
		shortMed = shortLat[len(shortLat)/2]
		p95Idx := (len(shortLat)*95 + 99) / 100
		if p95Idx >= len(shortLat) {
			p95Idx = len(shortLat) - 1
		}
		shortP95 = shortLat[p95Idx]
	}

	// 3. Interactive UDP echo residual loss benchmark
	udpLossPct := 0.0
	if udpPkts > 0 && udpPPS > 0 {
		u, uerr := sess.OpenUDP()
		if uerr == nil {
			received := make([]bool, udpPkts)
			var rxMu sync.Mutex
			rxDone := make(chan struct{})
			go func() {
				defer close(rxDone)
				for {
					select {
					case pkt, ok := <-u.Recv():
						if !ok {
							return
						}
						if len(pkt.Data) >= 4 {
							seq := int(binary.BigEndian.Uint32(pkt.Data[:4]))
							if seq >= 0 && seq < udpPkts {
								rxMu.Lock()
								received[seq] = true
								rxMu.Unlock()
							}
						}
					case <-u.Done():
						return
					}
				}
			}()

			interval := time.Second / time.Duration(udpPPS)
			if interval < time.Millisecond {
				interval = time.Millisecond
			}
			ticker := time.NewTicker(interval)
			payload := make([]byte, 160)
			for i := 0; i < udpPkts; i++ {
				if i > 0 {
					select {
					case <-ticker.C:
					case <-ctx.Done():
						break
					}
				}
				binary.BigEndian.PutUint32(payload[:4], uint32(i))
				_ = u.SendTo("198.51.100.1:27015", payload)
			}
			ticker.Stop()
			// Grace wait for final echoes + FEC recovery
			grace := 400 * time.Millisecond
			if hsRTT*3 > grace {
				grace = hsRTT * 3
			}
			if grace > 1500*time.Millisecond {
				grace = 1500 * time.Millisecond
			}
			time.Sleep(grace)
			_ = u.Close()
			<-rxDone

			rxCount := 0
			rxMu.Lock()
			for _, ok := range received {
				if ok {
					rxCount++
				}
			}
			rxMu.Unlock()
			udpLossPct = float64(udpPkts-rxCount) * 100.0 / float64(udpPkts)
		}
	}

	stAfter := sess.Stats()
	res := benchResult{
		Label:       label,
		FECKernel:   gftrtc.FECKernelName(),
		HandshakeMs: max(hsRTT.Milliseconds(), 1),
		BulkMbps:    bulkMbps,
		WireAmp:     wireAmp,
		ShortMedMs:  shortMed,
		ShortP95Ms:  shortP95,
		UDPLossPct:  udpLossPct,
		FECRecov:    stAfter.FECRecovered - fecBefore,
		LossRatePct: stAfter.LossRate * 100.0,
	}

	if markdown {
		fmt.Printf("| %s | %.1f Mbit/s | ×%.2f | %d / %d ms | %.2f%% | %d | %s |\n",
			res.Label, res.BulkMbps, res.WireAmp, res.ShortMedMs, res.ShortP95Ms, res.UDPLossPct, res.FECRecov, res.FECKernel)
	} else {
		fmt.Printf("lossbench [%s] kernel=%s hs=%dms bulk=%.1fMbps wire=×%.2f 64KB=%d/%dms udp_residual_loss=%.2f%% fec_recovered=%d est_loss=%.1f%%\n",
			res.Label, res.FECKernel, res.HandshakeMs, res.BulkMbps, res.WireAmp, res.ShortMedMs, res.ShortP95Ms, res.UDPLossPct, res.FECRecov, res.LossRatePct)
	}
	return nil
}

func main() {
	mode := flag.String("mode", "local", "run mode: server, client, or local (in-process loopback smoke test)")
	listen := flag.String("listen", "0.0.0.0:15300", "server UDP listen address")
	serverAddr := flag.String("server", "127.0.0.1:15300", "client target server host:port")
	secret := flag.String("secret", "kestrel-lossbench-default-key", "shared test PSK seed")
	maxRate := flag.Int("max-rate", 0, "server host-wide shared wire max-rate ceiling in Mbps (0 = unlimited)")
	txMbps := flag.Int("tx-mbps", 0, "server per-session Smart-Brutal TX Mbps (0 = Auto-Probe)")
	upMbps := flag.Int("up-mbps", 0, "client Smart-Brutal uplink Mbps (0 = Auto-Probe)")
	downMbps := flag.Int("down-mbps", 0, "client Smart-Brutal downlink Mbps (0 = Auto-Probe)")
	dur := flag.Duration("duration", 10*time.Second, "bulk download benchmark duration")
	streams := flag.Int("streams", 1, "concurrent bulk download streams")
	shortReqs := flag.Int("short-reqs", 8, "number of 64KB short-response latency probes")
	udpPkts := flag.Int("udp-pkts", 200, "number of interactive UDP echo packets")
	udpPPS := flag.Int("udp-pps", 100, "UDP echo packet rate (packets/sec)")
	label := flag.String("label", "local", "row label for Markdown output")
	markdown := flag.Bool("markdown", false, "output a single Markdown table row")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	psk := derivePSK(*secret)

	switch *mode {
	case "server":
		if err := runServer(ctx, *listen, psk, *maxRate, *txMbps, nil); err != nil {
			fmt.Fprintf(os.Stderr, "server error: %v\n", err)
			os.Exit(1)
		}
	case "client":
		if err := runClient(ctx, *serverAddr, psk, *upMbps, *downMbps, *dur, *streams, *shortReqs, *udpPkts, *udpPPS, *label, *markdown); err != nil {
			fmt.Fprintf(os.Stderr, "client error: %v\n", err)
			os.Exit(1)
		}
	case "local":
		srvCtx, srvCancel := context.WithCancel(ctx)
		readyCh := make(chan string, 1)
		srvErrCh := make(chan error, 1)
		go func() {
			srvErrCh <- runServer(srvCtx, "127.0.0.1:0", psk, *maxRate, *txMbps, readyCh)
		}()
		var addr string
		select {
		case addr = <-readyCh:
		case err := <-srvErrCh:
			fmt.Fprintf(os.Stderr, "local server error: %v\n", err)
			os.Exit(1)
		}
		err := runClient(ctx, addr, psk, *upMbps, *downMbps, *dur, *streams, *shortReqs, *udpPkts, *udpPPS, *label, *markdown)
		srvCancel()
		<-srvErrCh
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "local client error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown -mode %q (use server, client, or local)\n", *mode)
		os.Exit(2)
	}
}
