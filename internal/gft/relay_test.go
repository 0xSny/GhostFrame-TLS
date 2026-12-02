package gft

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type mockDataStream struct {
	mu          sync.Mutex
	readChunks  [][]byte
	readNotify  chan struct{}
	writeBuf    bytes.Buffer
	writeClosed bool
	eof         bool
	closed      bool
}

func newMockDataStream(chunks ...[]byte) *mockDataStream {
	return &mockDataStream{
		readChunks: chunks,
		readNotify: make(chan struct{}, 16),
	}
}

func (m *mockDataStream) Read(p []byte) (int, error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return 0, errors.New("stream closed")
		}
		if len(m.readChunks) > 0 {
			chunk := m.readChunks[0]
			n := copy(p, chunk)
			if n < len(chunk) {
				m.readChunks[0] = chunk[n:]
			} else {
				m.readChunks = m.readChunks[1:]
			}
			m.mu.Unlock()
			return n, nil
		}
		if m.eof {
			m.mu.Unlock()
			return 0, io.EOF
		}
		m.mu.Unlock()
		<-m.readNotify
	}
}

func (m *mockDataStream) closeReadEOF() {
	m.mu.Lock()
	m.eof = true
	if !m.closed {
		select {
		case m.readNotify <- struct{}{}:
		default:
		}
	}
	m.mu.Unlock()
}

func (m *mockDataStream) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("stream closed")
	}
	return m.writeBuf.Write(p)
}

func (m *mockDataStream) CloseWrite() error {
	m.mu.Lock()
	m.writeClosed = true
	m.mu.Unlock()
	return nil
}

func (m *mockDataStream) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.readNotify)
	}
	m.mu.Unlock()
	return nil
}

func (m *mockDataStream) RemoteTarget() string { return "example.com:443" }

func TestRelayHalfCloseStalledStreamTerminatesWithinGrace(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	st := newMockDataStream()
	done := make(chan struct{})
	go func() {
		relayWithGrace(st, srv, 10*time.Second, 150*time.Millisecond)
		close(done)
	}()

	// Client sends request then half-closes (EOF) while server stream stays silent forever.
	_, _ = cli.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = cli.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Relay hung on half-closed silent stream instead of terminating within grace")
	}
}

func TestRelayHalfCloseActiveStreamDeliversAllBytes(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	st := newMockDataStream([]byte("hello "), []byte("world"))
	done := make(chan struct{})
	go func() {
		relayWithGrace(st, srv, 10*time.Second, 200*time.Millisecond)
		close(done)
	}()

	// Close client write side if supported, or read all bytes while stream finishes and closes.
	if cw, ok := cli.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}

	// Simulate stream finishing cleanly after delivering its chunks.
	time.AfterFunc(80*time.Millisecond, func() {
		_ = st.Close()
	})

	buf := make([]byte, 64)
	var got bytes.Buffer
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := cli.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	if got.String() != "hello world" {
		t.Fatalf("expected 'hello world', got %q", got.String())
	}
	<-done
}

func newLoopbackTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()

	type acceptRes struct {
		c   net.Conn
		err error
	}
	ch := make(chan acceptRes, 1)
	go func() {
		c, aerr := ln.Accept()
		ch <- acceptRes{c, aerr}
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	res := <-ch
	if res.err != nil {
		_ = cli.Close()
		t.Fatalf("accept loopback: %v", res.err)
	}
	return cli, res.c
}

func TestRelayHalfCloseStalledConnAfterStreamEOFTerminatesWithinGrace(t *testing.T) {
	cli, srv := newLoopbackTCPPair(t)
	defer cli.Close()
	defer srv.Close()

	st := newMockDataStream([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	done := make(chan struct{})
	go func() {
		relayWithGrace(st, srv, 10*time.Second, 150*time.Millisecond)
		close(done)
	}()

	// Remote stream finishes cleanly (EOF) while local client TCP stays open and silent.
	st.closeReadEOF()

	buf := make([]byte, 64)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	var got bytes.Buffer
	for {
		n, err := cli.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	if got.String() != "HTTP/1.1 200 OK\r\n\r\n" {
		t.Fatalf("expected HTTP response, got %q", got.String())
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Relay hung in FIN_WAIT_2/CLOSE_WAIT after stream EOF instead of terminating within grace")
	}
}

func TestRelayHalfCloseActiveConnAfterStreamEOFDeliversAllBytes(t *testing.T) {
	cli, srv := newLoopbackTCPPair(t)
	defer cli.Close()
	defer srv.Close()

	st := newMockDataStream()
	done := make(chan struct{})
	go func() {
		relayWithGrace(st, srv, 10*time.Second, 250*time.Millisecond)
		close(done)
	}()

	// Stream sends EOF first, then local client writes upload bytes and closes.
	st.closeReadEOF()
	time.Sleep(40 * time.Millisecond)
	_, _ = cli.Write([]byte("upload-after-eof"))
	_ = cli.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Relay hung after client upload")
	}

	st.mu.Lock()
	got := st.writeBuf.String()
	st.mu.Unlock()
	if got != "upload-after-eof" {
		t.Fatalf("expected 'upload-after-eof', got %q", got)
	}
}
