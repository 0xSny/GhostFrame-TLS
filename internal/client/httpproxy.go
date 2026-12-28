package client

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/gft"
	"ghostframe/internal/procinfo"
)

func relayIdleTimeout() time.Duration {
	if gft.IsLowMemMode() {
		return 3 * time.Minute
	}
	return 15 * time.Minute
}

// LocalMgmtHandler handles loopback-only management API calls under /_ksl/* routes.
type LocalMgmtHandler func(method, path string, headers http.Header, body []byte) (statusCode int, contentType string, respBody []byte)

var (
	localMgmtMu      sync.RWMutex
	localMgmtHandler LocalMgmtHandler
)

// SetLocalMgmtHandler registers an in-process management handler for loopback /_ksl/* requests.
func SetLocalMgmtHandler(fn LocalMgmtHandler) {
	localMgmtMu.Lock()
	localMgmtHandler = fn
	localMgmtMu.Unlock()
}

// HTTPProxyServer handles incoming HTTP and HTTPS (CONNECT) proxy requests.
type HTTPProxyServer struct {
	addr         string
	engine       proxyBackend
	mgmt         *Engine
	listener     net.Listener
	closed       chan struct{}
	mu           sync.Mutex
	lastDisLogNs atomic.Int64
}

func (s *HTTPProxyServer) logDisconnectedThrottled() {
	now := time.Now().UnixNano()
	prev := s.lastDisLogNs.Load()
	if now-prev >= int64(5*time.Second) && s.lastDisLogNs.CompareAndSwap(prev, now) {
		st := s.engine.TrayStatus()
		stateStr, _ := st["state"].(string)
		errStr, _ := st["last_err"].(string)
		if len(errStr) > 120 {
			errStr = errStr[:120] + "..."
		}
		if errStr != "" {
			s.engine.Logf("[HTTP Proxy] Request rejected (state=%s, err=%s)", stateStr, errStr)
		} else {
			s.engine.Logf("[HTTP Proxy] Waiting for connection (state=%s): local requests paused until connected", stateStr)
		}
	}
}

// NewHTTPProxyServer creates a new HTTP proxy server instance.
func NewHTTPProxyServer(addr string, eng *Engine) *HTTPProxyServer {
	return newHTTPProxyServerWithBackend(addr, eng, eng)
}

func newHTTPProxyServerWithBackend(addr string, backend proxyBackend, mgmt *Engine) *HTTPProxyServer {
	return &HTTPProxyServer{
		addr:   addr,
		engine: backend,
		mgmt:   mgmt,
		closed: make(chan struct{}),
	}
}

// Start begins listening and serving connections.
func (s *HTTPProxyServer) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-s.closed:
					return
				default:
					time.Sleep(50 * time.Millisecond)
					continue
				}
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(30 * time.Second)
			}
			go s.handleConn(c)
		}
	}()
	return nil
}

// Addr returns the listener address.
func (s *HTTPProxyServer) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr()
	}
	return nil
}

// Close stops the HTTP proxy server.
func (s *HTTPProxyServer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
		return nil
	default:
		close(s.closed)
	}
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *HTTPProxyServer) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if s.mgmt != nil && req.Method != http.MethodConnect && req.URL.Scheme == "" && req.URL.Host == "" &&
		(strings.HasPrefix(req.URL.Path, "/_ksl/") || strings.HasPrefix(req.URL.Path, "/_gft/")) {
		localMgmtMu.RLock()
		fn := localMgmtHandler
		localMgmtMu.RUnlock()
		if fn != nil && isLoopbackRemote(c.RemoteAddr()) {
			s.serveLocalMgmt(c, req, fn)
			return
		}
	}

	target := req.Host
	if req.Method == http.MethodConnect {
		if !strings.Contains(target, ":") {
			target += ":443"
		}
	} else if !strings.Contains(target, ":") {
		target += ":80"
	}

	if !s.engine.IsConnected() && !s.engine.CanStaticDirect(target) {
		s.logDisconnectedThrottled()
		resp := "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nKestrel not connected to server\r\n"
		_, _ = c.Write([]byte(resp))
		return
	}

	var appName string
	if isLoopbackRemote(c.RemoteAddr()) {
		if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok && ra.Port > 0 {
			appName = procinfo.LookupTCP(ra.IP, uint16(ra.Port))
		}
	}

	if req.Method == http.MethodConnect {
		var sniffConn net.Conn = c
		if br.Buffered() > 0 {
			buffered := make([]byte, br.Buffered())
			n, _ := br.Read(buffered)
			sniffConn = &bufferedConn{Conn: c, pre: buffered[:n]}
		}
		sendOK := func() error {
			_, werr := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			return werr
		}
		tStart := time.Now()
		var (
			st      gft.DataStream
			act     RouteAction
			rc      net.Conn
			ackSent bool
		)
		if metaEng, ok := s.engine.(interface {
			OpenStreamWithOptionalSNISniffMeta(c net.Conn, target string, sendAck func() error, meta RouteMeta) (gft.DataStream, RouteAction, net.Conn, bool, error)
		}); ok {
			st, act, rc, ackSent, err = metaEng.OpenStreamWithOptionalSNISniffMeta(sniffConn, target, sendOK, RouteMeta{ProcessName: appName})
		} else {
			st, act, rc, ackSent, err = s.engine.OpenStreamWithOptionalSNISniff(sniffConn, target, sendOK)
		}
		openDur := time.Since(tStart)
		if err != nil {
			if act == ActionProxy {
				s.engine.Logf("[HTTP Proxy] CONNECT %s failed (%dms): %v", target, openDur.Milliseconds(), err)
			}
			if !ackSent {
				if act == ActionReject {
					_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
				} else {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
				}
			}
			return
		}
		defer st.Close()
		attachStreamApp(st, appName)

		if !ackSent {
			if err := sendOK(); err != nil {
				return
			}
		}
		_ = c.SetDeadline(time.Time{})
		obs := &observedConn{Conn: rc, estAt: time.Now()}
		gft.Relay(st, obs, relayIdleTimeout())
		totalDur := time.Since(tStart)
		ttfbMs := obs.ttfbMs()
		if openDur >= time.Second || ttfbMs >= 3000 {
			s.engine.Logf("[HTTP Proxy] CONNECT %s slow: open=%dms ttfb=%dms total=%dms up=%dB down=%dB",
				target, openDur.Milliseconds(), ttfbMs, totalDur.Milliseconds(), obs.up.Load(), obs.down.Load())
		}
		return
	}

	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}

	pr, pw := io.Pipe()
	writeDone := make(chan error, 1)
	go func() {
		werr := req.Write(pw)
		_ = pw.CloseWithError(werr)
		writeDone <- werr
	}()

	firstBuf := make([]byte, 32*1024)
	n, rerr := pr.Read(firstBuf)
	if n == 0 && rerr != nil {
		_ = pr.Close()
		_ = c.Close()
		<-writeDone
		return
	}

	var (
		st  gft.DataStream
		act RouteAction
	)
	if metaEng, ok := s.engine.(interface {
		OpenTargetStreamWithMeta(dialTarget, routeTarget string, first []byte, meta RouteMeta) (gft.DataStream, RouteAction, error)
	}); ok {
		st, act, err = metaEng.OpenTargetStreamWithMeta(target, target, firstBuf[:n], RouteMeta{ProcessName: appName})
	} else {
		st, act, err = s.engine.OpenTargetStream(target, firstBuf[:n])
	}
	if err != nil {
		_ = pr.CloseWithError(err)
		if act == ActionProxy {
			s.engine.Logf("[HTTP Proxy] %s %s failed: %v", req.Method, target, err)
		}
		if act == ActionReject {
			_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		} else {
			_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		}
		_ = c.Close()
		<-writeDone
		return
	}
	defer st.Close()
	attachStreamApp(st, appName)

	_ = c.SetDeadline(time.Time{})
	sc := &streamHTTPConn{
		Conn: c,
		r:    io.MultiReader(pr, br),
		pr:   pr,
	}
	gft.Relay(st, sc, relayIdleTimeout())
	_ = pr.Close()
	_ = c.Close()
	<-writeDone
}

func isLoopbackRemote(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if addr.Network() == "pipe" {
		return true
	}
	host := addr.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *HTTPProxyServer) serveLocalMgmt(c net.Conn, req *http.Request, fn LocalMgmtHandler) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(req.Body, 64*1024))
		_ = req.Body.Close()
	}
	status, contentType, respBody := fn(req.Method, req.URL.Path, req.Header, body)
	if status <= 0 {
		status = http.StatusOK
	}
	if strings.TrimSpace(contentType) == "" {
		contentType = "application/json; charset=utf-8"
	}
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "OK"
	}
	var hdr strings.Builder
	hdr.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", status, statusText))
	hdr.WriteString("Content-Type: " + contentType + "\r\n")
	hdr.WriteString("Content-Length: " + strconv.Itoa(len(respBody)) + "\r\n")
	hdr.WriteString("Cache-Control: no-store\r\n")
	hdr.WriteString("Connection: close\r\n\r\n")
	_, _ = c.Write([]byte(hdr.String()))
	if len(respBody) > 0 {
		_, _ = c.Write(respBody)
	}
}

type streamHTTPConn struct {
	net.Conn
	r  io.Reader
	pr *io.PipeReader
}

func (s *streamHTTPConn) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

func (s *streamHTTPConn) Close() error {
	if s.pr != nil {
		_ = s.pr.Close()
	}
	return s.Conn.Close()
}

func (s *streamHTTPConn) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	pre []byte
	off int
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if b.off < len(b.pre) {
		n := copy(p, b.pre[b.off:])
		b.off += n
		if b.off >= len(b.pre) {
			b.pre = nil
			b.off = 0
		}
		return n, nil
	}
	return b.Conn.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type observedConn struct {
	net.Conn
	estAt     time.Time
	firstDown atomic.Int64
	up        atomic.Uint64
	down      atomic.Uint64
}

func (o *observedConn) Read(p []byte) (int, error) {
	n, err := o.Conn.Read(p)
	if n > 0 {
		o.up.Add(uint64(n))
	}
	return n, err
}

func (o *observedConn) Write(p []byte) (int, error) {
	n, err := o.Conn.Write(p)
	if n > 0 {
		if o.firstDown.Load() == 0 {
			o.firstDown.CompareAndSwap(0, time.Now().UnixNano())
		}
		o.down.Add(uint64(n))
	}
	return n, err
}

func (o *observedConn) CloseWrite() error {
	if cw, ok := o.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (o *observedConn) ttfbMs() int64 {
	ns := o.firstDown.Load()
	if ns == 0 {
		return -1
	}
	ms := (ns - o.estAt.UnixNano()) / int64(time.Millisecond)
	if ms < 0 {
		return 0
	}
	return ms
}
