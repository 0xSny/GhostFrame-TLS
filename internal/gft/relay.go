package gft

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// CopyBuf copies src to dst using a pooled buffer (no per-call allocation).
func CopyBuf(dst io.Writer, src io.Reader, onN func(int)) error {
	bp := GetBuf()
	defer PutBuf(bp)
	chunk := maxChunk
	if IsLowMemMode() {
		chunk = 16 * 1024
	}
	buf := (*bp)[:chunk]
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if onN != nil {
				onN(n)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

type deadliner struct {
	c    net.Conn
	idle time.Duration
}

func (d deadliner) Read(p []byte) (int, error) {
	if d.idle > 0 {
		_ = d.c.SetReadDeadline(time.Now().Add(d.idle))
	}
	return d.c.Read(p)
}

type writeDeadliner struct {
	c    net.Conn
	idle time.Duration
}

func (w writeDeadliner) Write(p []byte) (int, error) {
	if w.idle > 0 {
		_ = w.c.SetWriteDeadline(time.Now().Add(w.idle))
	}
	return w.c.Write(p)
}

const halfCloseReadGrace = 15 * time.Second

// Relay pipes a DataStream and a TCP-like connection in both directions until both finish.
// idle is the per-I/O idle timeout applied on the TCP connection (defaults to 120s if <= 0).
func Relay(st DataStream, c net.Conn, idle time.Duration) {
	relayWithGrace(st, c, idle, halfCloseReadGrace)
}

func waitHalfClose(peerDone <-chan struct{}, lastPeerReadNs *atomic.Int64, halfCloseGrace time.Duration, onExpire func()) {
	tickDur := halfCloseGrace / 4
	if tickDur < 25*time.Millisecond {
		tickDur = 25 * time.Millisecond
	}
	if tickDur > 2*time.Second {
		tickDur = 2 * time.Second
	}
	t := time.NewTicker(tickDur)
	defer t.Stop()
	for {
		select {
		case <-peerDone:
			return
		case <-t.C:
			last := time.Unix(0, lastPeerReadNs.Load())
			if time.Since(last) >= halfCloseGrace {
				onExpire()
				return
			}
		}
	}
}

func relayWithGrace(st DataStream, c net.Conn, idle, halfCloseGrace time.Duration) {
	if idle <= 0 {
		idle = 120 * time.Second
	}
	if halfCloseGrace <= 0 || halfCloseGrace > idle {
		halfCloseGrace = idle
	}
	nowNs := time.Now().UnixNano()
	var lastStreamReadNs atomic.Int64
	lastStreamReadNs.Store(nowNs)
	var lastConnReadNs atomic.Int64
	lastConnReadNs.Store(nowNs)
	streamDone := make(chan struct{})
	connDone := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // stream -> conn
		defer wg.Done()
		defer close(streamDone)
		err := CopyBuf(writeDeadliner{c, idle}, st, func(_ int) {
			lastStreamReadNs.Store(time.Now().UnixNano())
		})
		if cw, ok := c.(interface{ CloseWrite() error }); ok && err == nil {
			_ = cw.CloseWrite()
			waitHalfClose(connDone, &lastConnReadNs, halfCloseGrace, func() {
				_ = c.Close()
				_ = st.Close()
			})
		} else {
			_ = c.Close()
			if err != nil {
				_ = st.Close()
			}
		}
	}()
	go func() { // conn -> stream
		defer wg.Done()
		defer close(connDone)
		err := CopyBuf(st, deadliner{c, idle}, func(_ int) {
			lastConnReadNs.Store(time.Now().UnixNano())
		})
		if err == nil {
			_ = st.CloseWrite()
			waitHalfClose(streamDone, &lastStreamReadNs, halfCloseGrace, func() {
				_ = st.Close()
				_ = c.Close()
			})
		} else {
			_ = st.Close()
			_ = c.Close()
		}
	}()
	wg.Wait()
	_ = c.Close()
	_ = st.Close()
}
