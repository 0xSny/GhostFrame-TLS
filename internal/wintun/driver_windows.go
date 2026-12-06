//go:build windows

package wintun

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ExpectedWintunAMD64SHA256 is the SHA-256 digest of official wintun-0.14.1 amd64 wintun.dll.
const ExpectedWintunAMD64SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

const (
	maxPacketSize = 0xFFFF
	ringCapacity  = 0x400000 // 4 MiB ring buffer for desktop throughput
)

var (
	dllMu                   sync.Mutex
	wintunDLL               *windows.DLL
	pCreateAdapter          *windows.Proc
	pOpenAdapter            *windows.Proc
	pCloseAdapter           *windows.Proc
	pGetAdapterLUID         *windows.Proc
	pStartSession           *windows.Proc
	pEndSession             *windows.Proc
	pGetReadWaitEvent       *windows.Proc
	pReceivePacket          *windows.Proc
	pReleaseReceivePacket   *windows.Proc
	pAllocateSendPacket     *windows.Proc
	pSendPacket             *windows.Proc
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	pWaitForMultipleObjects = kernel32.NewProc("WaitForMultipleObjects")
)

// ProgramDataDir returns %ProgramData%\KestrelMax.
func ProgramDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "KestrelMax")
}

// SecureBinDir returns %ProgramData%\KestrelMax\bin.
func SecureBinDir() string {
	return filepath.Join(ProgramDataDir(), "bin")
}

func ensureSecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// Restrict write access to SYSTEM and Builtin Administrators; Authenticated Users read/execute only.
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;AU)")
	if err == nil {
		dacl, _, derr := sd.DACL()
		if derr == nil && dacl != nil {
			_ = windows.SetNamedSecurityInfo(
				dir,
				windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				nil,
				nil,
				dacl,
				nil,
			)
		}
	}
	return nil
}

func loadWintunDLL() error {
	dllMu.Lock()
	defer dllMu.Unlock()
	if wintunDLL != nil {
		return nil
	}
	dllPath, err := EnsureDLL()
	if err != nil {
		return err
	}
	dll, err := windows.LoadDLL(dllPath)
	if err != nil {
		return fmt.Errorf("wintun: LoadDLL(%s): %w", dllPath, err)
	}
	find := func(name string) (*windows.Proc, error) {
		p, ferr := dll.FindProc(name)
		if ferr != nil {
			return nil, fmt.Errorf("wintun: missing proc %s: %w", name, ferr)
		}
		return p, nil
	}
	var ferr error
	if pCreateAdapter, ferr = find("WintunCreateAdapter"); ferr != nil {
		return ferr
	}
	if pOpenAdapter, ferr = find("WintunOpenAdapter"); ferr != nil {
		return ferr
	}
	if pCloseAdapter, ferr = find("WintunCloseAdapter"); ferr != nil {
		return ferr
	}
	if pGetAdapterLUID, ferr = find("WintunGetAdapterLUID"); ferr != nil {
		return ferr
	}
	if pStartSession, ferr = find("WintunStartSession"); ferr != nil {
		return ferr
	}
	if pEndSession, ferr = find("WintunEndSession"); ferr != nil {
		return ferr
	}
	if pGetReadWaitEvent, ferr = find("WintunGetReadWaitEvent"); ferr != nil {
		return ferr
	}
	if pReceivePacket, ferr = find("WintunReceivePacket"); ferr != nil {
		return ferr
	}
	if pReleaseReceivePacket, ferr = find("WintunReleaseReceivePacket"); ferr != nil {
		return ferr
	}
	if pAllocateSendPacket, ferr = find("WintunAllocateSendPacket"); ferr != nil {
		return ferr
	}
	if pSendPacket, ferr = find("WintunSendPacket"); ferr != nil {
		return ferr
	}
	wintunDLL = dll
	return nil
}

// Adapter represents an open Wintun virtual network interface.
type Adapter struct {
	handle uintptr
	luid   uint64
	name   string
	closed atomic.Bool
}

// Session represents an active Wintun packet ring session.
type Session struct {
	adapter   *Adapter
	handle    uintptr
	readEvent windows.Handle
	stopEvent windows.Handle
	closed    atomic.Bool
	readMu    sync.Mutex
	writeMu   sync.Mutex
}

var adapterGUID = windows.GUID{
	Data1: 0x6B5A7E91,
	Data2: 0x3C42,
	Data3: 0x4E8D,
	Data4: [8]byte{0xA4, 0x1B, 0x7E, 0x9C, 0x52, 0x3D, 0x8F, 0x10},
}

// CreateAdapter creates (or replaces) a Wintun adapter with the given name and tunnel type.
func CreateAdapter(name, tunnelType string) (*Adapter, error) {
	if err := loadWintunDLL(); err != nil {
		return nil, err
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	typePtr, err := syscall.UTF16PtrFromString(tunnelType)
	if err != nil {
		return nil, err
	}
	h, _, callErr := pCreateAdapter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(typePtr)),
		uintptr(unsafe.Pointer(&adapterGUID)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(typePtr)
	if h == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter(%s): %v", name, callErr)
	}
	var luid uint64
	_, _, _ = pGetAdapterLUID.Call(h, uintptr(unsafe.Pointer(&luid)))
	return &Adapter{
		handle: h,
		luid:   luid,
		name:   name,
	}, nil
}

// LUID returns the Windows NET_LUID of this adapter.
func (a *Adapter) LUID() uint64 { return a.luid }

// Name returns the adapter friendly name.
func (a *Adapter) Name() string { return a.name }

// Close destroys the Wintun adapter.
func (a *Adapter) Close() {
	if a == nil || !a.closed.CompareAndSwap(false, true) {
		return
	}
	if a.handle != 0 && pCloseAdapter != nil {
		_, _, _ = pCloseAdapter.Call(a.handle)
		a.handle = 0
	}
}

// StartSession begins packet I/O on the adapter.
func (a *Adapter) StartSession() (*Session, error) {
	if a == nil || a.handle == 0 || a.closed.Load() {
		return nil, errors.New("wintun: adapter closed")
	}
	h, _, callErr := pStartSession.Call(a.handle, ringCapacity)
	if h == 0 {
		return nil, fmt.Errorf("WintunStartSession: %v", callErr)
	}
	readEv, _, _ := pGetReadWaitEvent.Call(h)
	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = pEndSession.Call(h)
		return nil, fmt.Errorf("CreateEvent: %w", err)
	}
	return &Session{
		adapter:   a,
		handle:    h,
		readEvent: windows.Handle(readEv),
		stopEvent: stopEv,
	}, nil
}

// Close signals the read loop to wake immediately and tears down the Wintun session.
func (s *Session) Close() {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.stopEvent != 0 {
		_ = windows.SetEvent(s.stopEvent)
	}
	s.readMu.Lock()
	s.writeMu.Lock()
	if s.handle != 0 && pEndSession != nil {
		_, _, _ = pEndSession.Call(s.handle)
		s.handle = 0
	}
	if s.stopEvent != 0 {
		_ = windows.CloseHandle(s.stopEvent)
		s.stopEvent = 0
	}
	s.writeMu.Unlock()
	s.readMu.Unlock()
}

func osPtr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}

var ErrSessionClosed = errors.New("wintun: session closed")

// ReadPacket reads one raw IP packet into dst (or returns a newly copied slice if dst is too small).
func (s *Session) ReadPacket(dst []byte) ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for {
		if s.closed.Load() || s.handle == 0 {
			return nil, ErrSessionClosed
		}
		var size uint32
		pktPtr, _, callErr := pReceivePacket.Call(s.handle, uintptr(unsafe.Pointer(&size)))
		if pktPtr != 0 {
			if size > maxPacketSize {
				_, _, _ = pReleaseReceivePacket.Call(s.handle, pktPtr)
				continue
			}
			n := int(size)
			if cap(dst) < n {
				dst = make([]byte, n)
			} else {
				dst = dst[:n]
			}
			src := unsafe.Slice((*byte)(osPtr(pktPtr)), n)
			copy(dst, src)
			_, _, _ = pReleaseReceivePacket.Call(s.handle, pktPtr)
			return dst, nil
		}
		if callErr != windows.ERROR_NO_MORE_ITEMS {
			if s.closed.Load() {
				return nil, ErrSessionClosed
			}
			return nil, fmt.Errorf("WintunReceivePacket: %v", callErr)
		}
		handles := [2]windows.Handle{s.stopEvent, s.readEvent}
		r, _, _ := pWaitForMultipleObjects.Call(
			2,
			uintptr(unsafe.Pointer(&handles[0])),
			0,
			windows.INFINITE,
		)
		if r == 0 || s.closed.Load() { // stopEvent signaled
			return nil, ErrSessionClosed
		}
	}
}

// WritePacket implements tunstack.PacketWriter to inject outbound IP packets into Wintun.
func (s *Session) WritePacket(pkt []byte, _ int) {
	if s.closed.Load() || len(pkt) == 0 || len(pkt) > maxPacketSize {
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() || s.handle == 0 {
		return
	}
	bufPtr, _, _ := pAllocateSendPacket.Call(s.handle, uintptr(len(pkt)))
	if bufPtr == 0 {
		return
	}
	dst := unsafe.Slice((*byte)(osPtr(bufPtr)), len(pkt))
	copy(dst, pkt)
	_, _, _ = pSendPacket.Call(s.handle, bufPtr)
}
