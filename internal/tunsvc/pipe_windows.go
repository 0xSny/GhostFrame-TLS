//go:build windows

package tunsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeAccessDuplex       = 0x00000003
	fileFlagOverlapped     = 0x40000000
	pipeTypeByte           = 0x00000000
	pipeReadModeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeRejectRemoteClient = 0x00000008
	pipeUnlimitedInstances = 255
	pipeBufSize            = 64 * 1024
)

var (
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	wtsapi32                = windows.NewLazySystemDLL("wtsapi32.dll")
	pCreateNamedPipeW       = kernel32.NewProc("CreateNamedPipeW")
	pConnectNamedPipe       = kernel32.NewProc("ConnectNamedPipe")
	pDisconnectNamedPipe    = kernel32.NewProc("DisconnectNamedPipe")
	pWaitNamedPipeW         = kernel32.NewProc("WaitNamedPipeW")
	pWaitForMultipleObjects = kernel32.NewProc("WaitForMultipleObjects")
	pWTSGetActiveConsole    = wtsapi32.NewProc("WTSGetActiveConsoleSessionId")
	pWTSQueryUserToken      = wtsapi32.NewProc("WTSQueryUserToken")
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeConn struct {
	h       windows.Handle
	name    string
	closeEv windows.Handle
	closed  atomic.Bool
	rmu     sync.Mutex
	wmu     sync.Mutex
}

func newPipeConn(h windows.Handle, name string) (*pipeConn, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	return &pipeConn{
		h:       h,
		name:    name,
		closeEv: ev,
	}, nil
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.closed.Load() {
		return 0, io.EOF
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	ov := windows.Overlapped{HEvent: ev}
	var n uint32
	rerr := windows.ReadFile(c.h, b, &n, &ov)
	if rerr == windows.ERROR_IO_PENDING {
		handles := [2]windows.Handle{c.closeEv, ev}
		r, _, _ := pWaitForMultipleObjects.Call(2, uintptr(unsafe.Pointer(&handles[0])), 0, windows.INFINITE)
		if r == 0 || c.closed.Load() {
			_ = windows.CancelIoEx(c.h, &ov)
			var dummy uint32
			_ = windows.GetOverlappedResult(c.h, &ov, &dummy, true)
			return 0, io.EOF
		}
		rerr = windows.GetOverlappedResult(c.h, &ov, &n, true)
	}
	if rerr != nil {
		if errors.Is(rerr, windows.ERROR_BROKEN_PIPE) || errors.Is(rerr, windows.ERROR_PIPE_NOT_CONNECTED) {
			return int(n), io.EOF
		}
		return int(n), rerr
	}
	return int(n), nil
}

func (c *pipeConn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	ov := windows.Overlapped{HEvent: ev}
	var n uint32
	werr := windows.WriteFile(c.h, b, &n, &ov)
	if werr == windows.ERROR_IO_PENDING {
		handles := [2]windows.Handle{c.closeEv, ev}
		r, _, _ := pWaitForMultipleObjects.Call(2, uintptr(unsafe.Pointer(&handles[0])), 0, windows.INFINITE)
		if r == 0 || c.closed.Load() {
			_ = windows.CancelIoEx(c.h, &ov)
			var dummy uint32
			_ = windows.GetOverlappedResult(c.h, &ov, &dummy, true)
			return int(n), net.ErrClosed
		}
		werr = windows.GetOverlappedResult(c.h, &ov, &n, true)
	}
	if werr != nil {
		return int(n), werr
	}
	return int(n), nil
}

func (c *pipeConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.closeEv != 0 {
		_ = windows.SetEvent(c.closeEv)
	}
	_ = windows.CancelIoEx(c.h, nil)
	c.rmu.Lock()
	c.wmu.Lock()
	_, _, _ = pDisconnectNamedPipe.Call(uintptr(c.h))
	err := windows.CloseHandle(c.h)
	if c.closeEv != 0 {
		_ = windows.CloseHandle(c.closeEv)
		c.closeEv = 0
	}
	c.wmu.Unlock()
	c.rmu.Unlock()
	return err
}

func (c *pipeConn) LocalAddr() net.Addr              { return pipeAddr(c.name) }
func (c *pipeConn) RemoteAddr() net.Addr             { return pipeAddr(c.name) }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

// PipeListener implements net.Listener over a local-only Windows Named Pipe with strict ACLs.
type PipeListener struct {
	name   string
	sd     *windows.SECURITY_DESCRIPTOR
	stopEv windows.Handle
	closed atomic.Bool
	nextMu sync.Mutex
	nextH  windows.Handle
}

func resolveActiveConsoleUserSID() string {
	if pWTSGetActiveConsole.Find() != nil || pWTSQueryUserToken.Find() != nil {
		return ""
	}
	sessID, _, _ := pWTSGetActiveConsole.Call()
	if uint32(sessID) == 0xFFFFFFFF {
		return ""
	}
	var tok windows.Token
	r1, _, _ := pWTSQueryUserToken.Call(sessID, uintptr(unsafe.Pointer(&tok)))
	if r1 == 0 || tok == 0 {
		return ""
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	return tu.User.Sid.String()
}

func resolveCurrentProcessUserSID() string {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	return tu.User.Sid.String()
}

// buildStrictPipeSD builds an explicit DACL allowing only SYSTEM, Builtin Administrators,
// and the current logged-in user, while explicitly denying AppContainer and enforcing
// Medium Mandatory Integrity Level (blocking Low-IL sandbox processes).
func buildStrictPipeSD(currentUserOnly bool) (*windows.SECURITY_DESCRIPTOR, error) {
	userSID := ""
	if currentUserOnly {
		userSID = resolveCurrentProcessUserSID()
	} else {
		// When running as LocalSystem service, prefer the active console interactive user SID.
		procSID := resolveCurrentProcessUserSID()
		if procSID == "S-1-5-18" {
			userSID = resolveActiveConsoleUserSID()
		} else {
			userSID = procSID
		}
	}
	clientACE := "(A;;GRGW;;;IU)"
	if userSID != "" {
		clientACE = "(A;;GRGW;;;" + userSID + ")"
	}
	// Explicit deny for AppContainer (AC), allow SYSTEM (SY) + BA + active user, and Medium-IL label.
	sddl := "D:P(D;;GA;;;AC)(A;;GA;;;SY)(A;;GA;;;BA)" + clientACE + "S:(ML;;NW;;;ME)"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err == nil {
		return sd, nil
	}
	// Fallback without SACL if the caller token lacks label privileges.
	sddlNoSACL := "D:P(D;;GA;;;AC)(A;;GA;;;SY)(A;;GA;;;BA)" + clientACE
	return windows.SecurityDescriptorFromString(sddlNoSACL)
}

// ListenPipe creates a new local-only Named Pipe listener at pipeName with strict ACLs.
func ListenPipe(pipeName string) (*PipeListener, error) {
	return listenPipeWithMode(pipeName, false)
}

// ListenPipeCurrentUser creates a Named Pipe listener restricted strictly to the current user,
// SYSTEM, and Builtin Administrators (denying AppContainer / Low-IL sandboxes).
func ListenPipeCurrentUser(pipeName string) (*PipeListener, error) {
	return listenPipeWithMode(pipeName, true)
}

func listenPipeWithMode(pipeName string, currentUserOnly bool) (*PipeListener, error) {
	if pipeName == "" {
		pipeName = PipeName
	}
	sd, err := buildStrictPipeSD(currentUserOnly)
	if err != nil {
		return nil, fmt.Errorf("pipe security descriptor: %w", err)
	}
	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("pipe stop event: %w", err)
	}
	l := &PipeListener{
		name:   pipeName,
		sd:     sd,
		stopEv: stopEv,
	}
	if h, err := l.createInstance(true); err == nil {
		l.nextH = h
	}
	return l, nil
}

func (l *PipeListener) createInstance(first bool) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: l.sd,
	}
	openMode := uintptr(pipeAccessDuplex | fileFlagOverlapped)
	if first {
		const fileFlagFirstPipeInstance = 0x00080000
		openMode |= fileFlagFirstPipeInstance
	}
	pipeMode := uintptr(pipeTypeByte | pipeReadModeByte | pipeWait | pipeRejectRemoteClient)
	h, _, callErr := pCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		openMode,
		pipeMode,
		pipeUnlimitedInstances,
		pipeBufSize,
		pipeBufSize,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	if windows.Handle(h) == windows.InvalidHandle {
		return 0, fmt.Errorf("CreateNamedPipeW(%s): %w", l.name, callErr)
	}
	return windows.Handle(h), nil
}

// Accept waits for a client connection on the Named Pipe.
func (l *PipeListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		l.nextMu.Lock()
		h := l.nextH
		l.nextH = 0
		l.nextMu.Unlock()
		if h == 0 {
			var err error
			h, err = l.createInstance(false)
			if err != nil {
				if l.closed.Load() {
					return nil, net.ErrClosed
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}

		connEv, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
		ov := windows.Overlapped{HEvent: connEv}
		ok, _, callErr := pConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
		connected := ok != 0 || errors.Is(callErr, windows.ERROR_PIPE_CONNECTED)
		if !connected && errors.Is(callErr, windows.ERROR_IO_PENDING) {
			handles := [2]windows.Handle{l.stopEv, connEv}
			r, _, _ := pWaitForMultipleObjects.Call(2, uintptr(unsafe.Pointer(&handles[0])), 0, windows.INFINITE)
			if r == 0 || l.closed.Load() {
				_ = windows.CancelIoEx(h, &ov)
				_ = windows.CloseHandle(connEv)
				_ = windows.CloseHandle(h)
				return nil, net.ErrClosed
			}
			var dummy uint32
			if gerr := windows.GetOverlappedResult(h, &ov, &dummy, true); gerr == nil {
				connected = true
			}
		}
		_ = windows.CloseHandle(connEv)
		if !connected {
			_ = windows.CloseHandle(h)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			continue
		}
		// Pre-create next pipe instance before handing off current connection so clients never see ENOENT.
		if next, nerr := l.createInstance(false); nerr == nil {
			l.nextMu.Lock()
			if l.closed.Load() {
				_ = windows.CloseHandle(next)
			} else {
				l.nextH = next
			}
			l.nextMu.Unlock()
		}
		pc, perr := newPipeConn(h, l.name)
		if perr != nil {
			_ = windows.CloseHandle(h)
			return nil, perr
		}
		return pc, nil
	}
}

// Close closes the PipeListener and unblocks any pending Accept call.
func (l *PipeListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.nextMu.Lock()
	if l.nextH != 0 {
		_ = windows.CloseHandle(l.nextH)
		l.nextH = 0
	}
	l.nextMu.Unlock()
	if l.stopEv != 0 {
		_ = windows.SetEvent(l.stopEv)
		_ = windows.CloseHandle(l.stopEv)
		l.stopEv = 0
	}
	return nil
}

// Addr returns the pipe address.
func (l *PipeListener) Addr() net.Addr { return pipeAddr(l.name) }

// DialPipe opens a client connection to the Windows Named Pipe.
func DialPipe(pipeName string, timeout time.Duration) (net.Conn, error) {
	if pipeName == "" {
		pipeName = PipeName
	}
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			fileFlagOverlapped,
			0,
		)
		if err == nil {
			pc, perr := newPipeConn(h, pipeName)
			if perr != nil {
				_ = windows.CloseHandle(h)
				return nil, perr
			}
			return pc, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) {
			ms := uint32(200)
			if rem := time.Until(deadline); rem > 0 && rem < 200*time.Millisecond {
				ms = uint32(rem.Milliseconds()) + 1
			}
			_, _, _ = pWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(ms))
			continue
		}
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Client talks to KestrelMaxService over the local Named Pipe using HTTP-over-Pipe.
type Client struct {
	pipeName string
	httpCli  *http.Client
}

// NewClient constructs a Named Pipe IPC client for KestrelMaxService.
func NewClient(pipeName string) *Client {
	if pipeName == "" {
		pipeName = PipeName
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			to := 2 * time.Second
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem > 0 && rem < to {
					to = rem
				}
			}
			return DialPipe(pipeName, to)
		},
		DisableKeepAlives: true,
	}
	return &Client{
		pipeName: pipeName,
		httpCli: &http.Client{
			Transport: tr,
			Timeout:   0,
		},
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, in any, out any) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://kestrel-svc"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set(ClientHdr, ClientHdrV)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errEnv struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errEnv) == nil && errEnv.Error != "" {
			return errors.New(errEnv.Error)
		}
		return fmt.Errorf("tunsvc HTTP %d: %s", resp.StatusCode, string(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Health checks if KestrelMaxService IPC is responsive.
func (c *Client) Health(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodGet, "/health", nil, nil)
}

// Status queries live TUN status and metrics from KestrelMaxService.
func (c *Client) Status(ctx context.Context) (StatusResponse, error) {
	var out StatusResponse
	err := c.doJSON(ctx, http.MethodGet, "/status", nil, &out)
	return out, err
}

// Start activates Wintun + gVisor TUN forwarding inside KestrelMaxService.
func (c *Client) Start(ctx context.Context, req StartRequest) (StatusResponse, error) {
	if req.CallerPID == 0 {
		req.CallerPID = uint32(os.Getpid())
	}
	var out StatusResponse
	err := c.doJSON(ctx, http.MethodPost, "/start", req, &out)
	return out, err
}

// Stop tears down the active Wintun interface inside KestrelMaxService.
func (c *Client) Stop(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/stop", struct{}{}, nil)
}

// UpdateUpstream hot-swaps the SOCKS5 upstream address and/or IPv6 flag.
func (c *Client) UpdateUpstream(ctx context.Context, req UpstreamRequest) error {
	return c.doJSON(ctx, http.MethodPost, "/upstream", req, nil)
}

// UpdateBypass updates bypass server IPs and domains.
func (c *Client) UpdateBypass(ctx context.Context, req BypassRequest) error {
	return c.doJSON(ctx, http.MethodPost, "/routes/bypass", req, nil)
}

// EnableLockdown enables WFP kernel-level outbound lockdown for req.AppPaths.
func (c *Client) EnableLockdown(ctx context.Context, req LockdownRequest) (StatusResponse, error) {
	if req.CallerPID == 0 {
		req.CallerPID = uint32(os.Getpid())
	}
	var out StatusResponse
	err := c.doJSON(ctx, http.MethodPost, "/lockdown/enable", req, &out)
	return out, err
}

// DisableLockdown removes WFP kernel-level outbound lockdown and releases any retained DNS blackhole.
func (c *Client) DisableLockdown(ctx context.Context) (StatusResponse, error) {
	var out StatusResponse
	err := c.doJSON(ctx, http.MethodPost, "/lockdown/disable", struct{}{}, &out)
	return out, err
}
