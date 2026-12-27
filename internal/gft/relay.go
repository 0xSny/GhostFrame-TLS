package gft

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type readWaiter interface {
	WaitRead() bool
}

func canWaitReadable(src any) bool {
	if _, ok := src.(readWaiter); ok {
		return true
	}
	if _, ok := src.(syscall.Conn); ok {
		return waitSocketSupported()
	}
	return false
}

func waitReadable(src any) bool {
	if w, ok := src.(readWaiter); ok {
		return w.WaitRead()
	}
	if sc, ok := src.(syscall.Conn); ok {
		return waitSocketReadable(sc)
	}
	return false
}

// CopyBuf copies src to dst using a pooled buffer (no per-call allocation).
// When src supports bufferless readability waiting (WaitRead or Unix netpoller),
// no pooled buffer is held while the connection is idle.
func CopyBuf(dst io.Writer, src io.Reader, onN func(int)) error {
	chunk := maxChunk
	if IsLowMemMode() {
		chunk = 16 * 1024
	}
	if !canWaitReadable(src) {
		bp := GetBuf()
		defer PutBuf(bp)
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

	var bp *[]byte
	defer func() {
		if bp != nil {
			PutBuf(bp)
		}
	}()
	drained := true
	for {
		if drained {
			if bp != nil {
				PutBuf(bp)
				bp = nil
			}
			waitReadable(src)
		}
		if bp == nil {
			bp = GetBuf()
		}
		buf := (*bp)[:chunk]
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
		drained = n < len(buf)
	}
}

type deadliner struct {
	c    net.Conn
	idle time.Duration
}

func (d deadliner) WaitRead() bool {
	if d.idle > 0 {
		_ = d.c.SetReadDeadline(time.Now().Add(d.idle))
	}
	return waitReadable(d.c)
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

func cutTCPConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	} else if u, ok := c.(interface{ NetConn() net.Conn }); ok {
		if tc, ok := u.NetConn().(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	}
	_ = c.Close()
}

func cutStream(st DataStream) {
	if cs, ok := st.(interface{ Cut() error }); ok {
		_ = cs.Cut()
		return
	}
	_ = st.Close()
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
	var connBroken atomic.Bool
	var streamBroken atomic.Bool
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
		} else if err != nil {
			streamBroken.Store(true)
			if !connBroken.Load() {
				cutTCPConn(c)
			} else {
				_ = c.Close()
			}
			_ = st.Close()
		} else {
			_ = c.Close()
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
			connBroken.Store(true)
			if !streamBroken.Load() {
				cutStream(st)
				waitHalfClose(streamDone, &lastStreamReadNs, halfCloseGrace, func() {
					_ = st.Close()
					_ = c.Close()
				})
			} else {
				_ = st.Close()
			}
			_ = c.Close()
		}
	}()
	wg.Wait()
	_ = c.Close()
	_ = st.Close()
}
