//go:build windows

package wintun

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	rpcCAuthnDefault       = 0xffffffff
	fwpmSessionFlagDynamic = 0x00000001

	fwpActionBlock  = 0x00001001 // FWP_ACTION_BLOCK | FWP_ACTION_FLAG_TERMINATING
	fwpActionPermit = 0x00001002 // FWP_ACTION_PERMIT | FWP_ACTION_FLAG_TERMINATING

	fwpDataTypeUint8      = 1
	fwpDataTypeUint32     = 3
	fwpDataTypeUint64     = 4
	fwpDataTypeByteBlob   = 12
	fwpDataTypeV6AddrMask = 0x101 // FWP_V6_ADDR_MASK

	fwpMatchEqual       = 0
	fwpMatchFlagsAllSet = 6

	fwpConditionFlagIsLoopback = 0x00000001

	maxLockdownApps = 64

	LockdownModeNone     = "none"
	LockdownModeTunOnly  = "tun_only"
	LockdownModeBlockAll = "block_all"
)

var (
	fwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	pFwpmEngineOpen0          = fwpuclnt.NewProc("FwpmEngineOpen0")
	pFwpmEngineClose0         = fwpuclnt.NewProc("FwpmEngineClose0")
	pFwpmTransactionBegin0    = fwpuclnt.NewProc("FwpmTransactionBegin0")
	pFwpmTransactionCommit0   = fwpuclnt.NewProc("FwpmTransactionCommit0")
	pFwpmTransactionAbort0    = fwpuclnt.NewProc("FwpmTransactionAbort0")
	pFwpmSubLayerAdd0         = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	pFwpmFilterAdd0           = fwpuclnt.NewProc("FwpmFilterAdd0")
	pFwpmFilterDeleteById0    = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	pFwpmGetAppIdFromFileName = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	pFwpmFreeMemory0          = fwpuclnt.NewProc("FwpmFreeMemory0")

	fwpmLayerAleAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	fwpmLayerAleAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	fwpmConditionAleAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	fwpmConditionIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	fwpmConditionFlags = windows.GUID{
		Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
	fwpmConditionIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	kestrelLockdownSublayerGUID = windows.GUID{
		Data1: 0x8e4c7a21, Data2: 0x5b19, Data3: 0x4d3a,
		Data4: [8]byte{0x9f, 0x12, 0x7a, 0x64, 0xe8, 0x30, 0x1c, 0x55},
	}
	kestrelIPv6BlackholeSublayerGUID = windows.GUID{
		Data1: 0x9f5d8b32, Data2: 0x6c2a, Data3: 0x4e4b,
		Data4: [8]byte{0x8e, 0x23, 0x8b, 0x75, 0xf9, 0x41, 0x2d, 0x66},
	}
)

type fwpV6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

type fwpValue0 struct {
	Type uint32
	_    uint32
	Val  uintptr
}

type fwpConditionValue0 struct {
	Type uint32
	_    uint32
	Val  uintptr
}

type fwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          fwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  uintptr
	Username             *uint16
	KernelMode           int32
}

type fwpmSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData fwpByteBlob
	Weight       uint16
}

type fwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue fwpConditionValue0
}

type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        fwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	RawContext          [2]uint64
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     fwpValue0
}

// normalizeLockdownPaths cleans, validates, deduplicates (case-insensitive on Windows),
// and caps app executable paths for WFP lockdown rules.
func normalizeLockdownPaths(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, p := range raw {
		clean := strings.TrimSpace(strings.Trim(p, `"`))
		if clean == "" {
			continue
		}
		abs, err := filepath.Abs(clean)
		if err != nil {
			continue
		}
		st, err := os.Stat(abs)
		if err != nil || st.IsDir() {
			continue
		}
		key := strings.ToLower(abs)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, abs)
		if len(out) >= maxLockdownApps {
			break
		}
	}
	return out
}

// LockdownManager manages a dynamic WFP session that restricts selected executables
// to loopback and (when tunLUID != 0) the active KestrelMax Wintun interface.
// Because the session is opened with FWPM_SESSION_FLAG_DYNAMIC, Windows automatically
// removes all filters and the sublayer if KestrelMaxService exits or crashes.
type LockdownManager struct {
	mu          sync.Mutex
	engine      uintptr
	active      bool
	mode        string
	apps        []string
	tunLUID     uint64
	allowIPv6   bool
	filterIDs   []uint64
	sublayerKey windows.GUID
}

// NewLockdownManager creates a new inactive WFP LockdownManager.
func NewLockdownManager() *LockdownManager {
	return &LockdownManager{
		mode:        LockdownModeNone,
		sublayerKey: kestrelLockdownSublayerGUID,
	}
}

// Enable enables (or atomically replaces) WFP tun_only lockdown rules for appPaths.
func (m *LockdownManager) Enable(appPaths []string, tunLUID uint64, allowIPv6 bool) ([]string, error) {
	return m.EnableWithMode(appPaths, LockdownModeTunOnly, tunLUID, allowIPv6)
}

// EnableWithMode atomically enables or switches WFP lockdown between "tun_only" and "block_all"
// inside a single WFP transaction with zero unprotected gap window.
func (m *LockdownManager) EnableWithMode(appPaths []string, mode string, tunLUID uint64, allowIPv6 bool) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", LockdownModeTunOnly:
		mode = LockdownModeTunOnly
	case LockdownModeBlockAll:
		mode = LockdownModeBlockAll
	default:
		return nil, fmt.Errorf("wfp lockdown: unsupported mode %q", mode)
	}
	cleaned := normalizeLockdownPaths(appPaths)
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("wfp lockdown: no valid executable paths provided")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureEngineLocked(); err != nil {
		return nil, err
	}

	newIDs, err := m.replaceFiltersLocked(cleaned, mode, tunLUID, allowIPv6)
	if err != nil {
		if !m.active {
			m.closeEngineLocked()
		}
		return nil, err
	}

	m.filterIDs = newIDs
	m.apps = cleaned
	m.mode = mode
	m.tunLUID = tunLUID
	m.allowIPv6 = allowIPv6
	m.active = true
	return append([]string(nil), cleaned...), nil
}

// UpdateTunLUID atomically updates the allowed Wintun interface LUID (0 = full network blackhole).
func (m *LockdownManager) UpdateTunLUID(tunLUID uint64, allowIPv6 bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active || m.engine == 0 {
		return nil
	}
	if m.mode == LockdownModeBlockAll {
		// Record latest TUN info for future switch back to tun_only, but keep block_all unchanged.
		m.tunLUID = tunLUID
		m.allowIPv6 = allowIPv6
		return nil
	}
	if m.tunLUID == tunLUID && m.allowIPv6 == allowIPv6 {
		return nil
	}
	newIDs, err := m.replaceFiltersLocked(m.apps, m.mode, tunLUID, allowIPv6)
	if err != nil {
		return err
	}
	m.filterIDs = newIDs
	m.tunLUID = tunLUID
	m.allowIPv6 = allowIPv6
	return nil
}

// Disable closes the dynamic WFP session, causing Windows to remove all lockdown filters immediately.
func (m *LockdownManager) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeEngineLocked()
	m.active = false
	m.mode = LockdownModeNone
	m.apps = nil
	m.tunLUID = 0
	m.allowIPv6 = false
	m.filterIDs = nil
}

// Mode returns the active lockdown mode ("none", "block_all", or "tun_only").
func (m *LockdownManager) Mode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return LockdownModeNone
	}
	if m.mode == "" {
		return LockdownModeTunOnly
	}
	return m.mode
}

// Status returns the current lockdown state, locked executable paths, and allowed TUN LUID.
func (m *LockdownManager) Status() (active bool, apps []string, tunLUID uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active, append([]string(nil), m.apps...), m.tunLUID
}

func (m *LockdownManager) ensureEngineLocked() error {
	if m.engine != 0 {
		return nil
	}
	if err := pFwpmEngineOpen0.Find(); err != nil {
		return fmt.Errorf("wfp lockdown: load fwpuclnt.dll: %w", err)
	}
	namePtr, _ := windows.UTF16PtrFromString("KestrelMax Lockdown Session")
	descPtr, _ := windows.UTF16PtrFromString("Dynamic kill-switch session for Kestrel Max TUN")
	sess := fwpmSession0{
		DisplayData: fwpmDisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Flags: fwpmSessionFlagDynamic,
	}
	var eng uintptr
	r1, _, _ := pFwpmEngineOpen0.Call(
		0,
		uintptr(rpcCAuthnDefault),
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&eng)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	if r1 != 0 || eng == 0 {
		return fmt.Errorf("wfp lockdown: FwpmEngineOpen0 failed: 0x%x", r1)
	}

	slName, _ := windows.UTF16PtrFromString("KestrelMax Lockdown Sublayer")
	slDesc, _ := windows.UTF16PtrFromString("Restricts protected apps strictly to KestrelMax TUN and loopback")
	sl := fwpmSubLayer0{
		SubLayerKey: m.sublayerKey,
		DisplayData: fwpmDisplayData0{
			Name:        slName,
			Description: slDesc,
		},
		Weight: 0xFFFF,
	}
	r2, _, _ := pFwpmSubLayerAdd0.Call(eng, uintptr(unsafe.Pointer(&sl)), 0)
	runtime.KeepAlive(slName)
	runtime.KeepAlive(slDesc)
	const fwpEAlreadyExists = 0x80320009
	if r2 != 0 && r2 != fwpEAlreadyExists {
		_, _, _ = pFwpmEngineClose0.Call(eng)
		return fmt.Errorf("wfp lockdown: FwpmSubLayerAdd0 failed: 0x%x", r2)
	}
	m.engine = eng
	return nil
}

func (m *LockdownManager) closeEngineLocked() {
	if m.engine != 0 {
		_, _, _ = pFwpmEngineClose0.Call(m.engine)
		m.engine = 0
	}
}

func (m *LockdownManager) replaceFiltersLocked(apps []string, mode string, tunLUID uint64, allowIPv6 bool) ([]uint64, error) {
	if r1, _, _ := pFwpmTransactionBegin0.Call(m.engine, 0); r1 != 0 {
		return nil, fmt.Errorf("wfp lockdown: FwpmTransactionBegin0 failed: 0x%x", r1)
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = pFwpmTransactionAbort0.Call(m.engine)
		}
	}()

	for _, id := range m.filterIDs {
		_, _, _ = pFwpmFilterDeleteById0.Call(m.engine, uintptr(id))
	}

	var newIDs []uint64
	for _, appPath := range apps {
		pathPtr, err := windows.UTF16PtrFromString(appPath)
		if err != nil {
			return nil, fmt.Errorf("wfp lockdown: invalid path %q: %w", appPath, err)
		}
		var appBlob *fwpByteBlob
		r1, _, _ := pFwpmGetAppIdFromFileName.Call(
			uintptr(unsafe.Pointer(pathPtr)),
			uintptr(unsafe.Pointer(&appBlob)),
		)
		runtime.KeepAlive(pathPtr)
		if r1 != 0 || appBlob == nil {
			return nil, fmt.Errorf("wfp lockdown: FwpmGetAppIdFromFileName0(%s) failed: 0x%x", appPath, r1)
		}

		ids, ferr := m.addAppFiltersLocked(appPath, appBlob, mode, tunLUID, allowIPv6)
		_, _, _ = pFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appBlob)))
		if ferr != nil {
			return nil, ferr
		}
		newIDs = append(newIDs, ids...)
	}

	if r1, _, _ := pFwpmTransactionCommit0.Call(m.engine); r1 != 0 {
		return nil, fmt.Errorf("wfp lockdown: FwpmTransactionCommit0 failed: 0x%x", r1)
	}
	committed = true
	return newIDs, nil
}

func (m *LockdownManager) addAppFiltersLocked(appPath string, appBlob *fwpByteBlob, mode string, tunLUID uint64, allowIPv6 bool) ([]uint64, error) {
	baseName := filepath.Base(appPath)
	var ids []uint64

	addFilter := func(label string, layer windows.GUID, actionType uint32, weight uint8, conds []fwpmFilterCondition0) error {
		namePtr, _ := windows.UTF16PtrFromString("KestrelMax Lockdown " + label + " (" + baseName + ")")
		descPtr, _ := windows.UTF16PtrFromString("Locks " + appPath + " (" + mode + ")")
		f := fwpmFilter0{
			DisplayData: fwpmDisplayData0{
				Name:        namePtr,
				Description: descPtr,
			},
			LayerKey:    layer,
			SubLayerKey: m.sublayerKey,
			Weight: fwpValue0{
				Type: fwpDataTypeUint8,
				Val:  uintptr(weight),
			},
			NumFilterConditions: uint32(len(conds)),
			FilterCondition:     &conds[0],
			Action: fwpmAction0{
				Type: actionType,
			},
		}
		var fid uint64
		r1, _, _ := pFwpmFilterAdd0.Call(
			m.engine,
			uintptr(unsafe.Pointer(&f)),
			0,
			uintptr(unsafe.Pointer(&fid)),
		)
		runtime.KeepAlive(namePtr)
		runtime.KeepAlive(descPtr)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(appBlob)
		if r1 != 0 {
			return fmt.Errorf("wfp lockdown: FwpmFilterAdd0(%s, %s) failed: 0x%x", label, baseName, r1)
		}
		ids = append(ids, fid)
		return nil
	}

	appCond := fwpmFilterCondition0{
		FieldKey:  fwpmConditionAleAppID,
		MatchType: fwpMatchEqual,
		ConditionValue: fwpConditionValue0{
			Type: fwpDataTypeByteBlob,
			Val:  uintptr(unsafe.Pointer(appBlob)),
		},
	}

	// Standby block_all mode: 0ms drop ALL outbound traffic (TCP/UDP/QUIC/DNS, IPv4/IPv6, including loopback).
	if mode == LockdownModeBlockAll {
		if err := addFilter("BlockAllV4", fwpmLayerAleAuthConnectV4, fwpActionBlock, 15, []fwpmFilterCondition0{appCond}); err != nil {
			return nil, err
		}
		if err := addFilter("BlockAllV6", fwpmLayerAleAuthConnectV6, fwpActionBlock, 15, []fwpmFilterCondition0{appCond}); err != nil {
			return nil, err
		}
		return ids, nil
	}

	loopbackCond := fwpmFilterCondition0{
		FieldKey:  fwpmConditionFlags,
		MatchType: fwpMatchFlagsAllSet,
		ConditionValue: fwpConditionValue0{
			Type: fwpDataTypeUint32,
			Val:  fwpConditionFlagIsLoopback,
		},
	}

	// Highest priority: permit local loopback so IPC/local services keep working.
	if err := addFilter("PermitLoopbackV4", fwpmLayerAleAuthConnectV4, fwpActionPermit, 15, []fwpmFilterCondition0{appCond, loopbackCond}); err != nil {
		return nil, err
	}
	if err := addFilter("PermitLoopbackV6", fwpmLayerAleAuthConnectV6, fwpActionPermit, 15, []fwpmFilterCondition0{appCond, loopbackCond}); err != nil {
		return nil, err
	}

	// Permit outbound exclusively over the active KestrelMax Wintun interface.
	if tunLUID != 0 {
		luidVal := tunLUID
		tunCond := fwpmFilterCondition0{
			FieldKey:  fwpmConditionIPLocalInterface,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpConditionValue0{
				Type: fwpDataTypeUint64,
				Val:  uintptr(unsafe.Pointer(&luidVal)),
			},
		}
		if err := addFilter("PermitTunV4", fwpmLayerAleAuthConnectV4, fwpActionPermit, 14, []fwpmFilterCondition0{appCond, tunCond}); err != nil {
			runtime.KeepAlive(luidVal)
			return nil, err
		}
		if allowIPv6 {
			if err := addFilter("PermitTunV6", fwpmLayerAleAuthConnectV6, fwpActionPermit, 14, []fwpmFilterCondition0{appCond, tunCond}); err != nil {
				runtime.KeepAlive(luidVal)
				return nil, err
			}
		}
		runtime.KeepAlive(luidVal)
	}

	// Catch-all block for all non-TUN / non-loopback IPv4 and IPv6 outbound connections (covers TCP & UDP incl. QUIC 443).
	if err := addFilter("BlockOtherV4", fwpmLayerAleAuthConnectV4, fwpActionBlock, 1, []fwpmFilterCondition0{appCond}); err != nil {
		return nil, err
	}
	if err := addFilter("BlockOtherV6", fwpmLayerAleAuthConnectV6, fwpActionBlock, 1, []fwpmFilterCondition0{appCond}); err != nil {
		return nil, err
	}
	return ids, nil
}

// IPv6BlackholeManager enforces a dynamic WFP drop rule on global unicast IPv6 (2000::/3)
// while enable_ipv6=false and TUN is active, preventing ISP RA prefix updates from leaking.
type IPv6BlackholeManager struct {
	mu     sync.Mutex
	engine uintptr
	active bool
}

// NewIPv6BlackholeManager creates a new inactive global IPv6 blackhole manager.
func NewIPv6BlackholeManager() *IPv6BlackholeManager {
	return &IPv6BlackholeManager{}
}

// Enable installs dynamic WFP rules blocking global IPv6 (2000::/3) while permitting loopback
// and any explicit IPv6 proxy node bypass addresses.
func (b *IPv6BlackholeManager) Enable(bypassNodeIPv6s []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active && b.engine != 0 {
		return nil
	}
	if err := pFwpmEngineOpen0.Find(); err != nil {
		return fmt.Errorf("wfp ipv6 blackhole: load fwpuclnt.dll: %w", err)
	}
	namePtr, _ := windows.UTF16PtrFromString("KestrelMax IPv6 Blackhole Session")
	descPtr, _ := windows.UTF16PtrFromString("Dynamic 2000::/3 drop while IPv6 is disabled in TUN mode")
	sess := fwpmSession0{
		DisplayData: fwpmDisplayData0{Name: namePtr, Description: descPtr},
		Flags:       fwpmSessionFlagDynamic,
	}
	var eng uintptr
	r1, _, _ := pFwpmEngineOpen0.Call(0, uintptr(rpcCAuthnDefault), 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&eng)))
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	if r1 != 0 || eng == 0 {
		return fmt.Errorf("wfp ipv6 blackhole: FwpmEngineOpen0 failed: 0x%x", r1)
	}

	slName, _ := windows.UTF16PtrFromString("KestrelMax IPv6 Blackhole Sublayer")
	slDesc, _ := windows.UTF16PtrFromString("Drops global unicast IPv6 2000::/3 while IPv6 is disabled")
	sl := fwpmSubLayer0{
		SubLayerKey: kestrelIPv6BlackholeSublayerGUID,
		DisplayData: fwpmDisplayData0{Name: slName, Description: slDesc},
		Weight:      0xFFFE,
	}
	const fwpEAlreadyExists = 0x80320009
	if r2, _, _ := pFwpmSubLayerAdd0.Call(eng, uintptr(unsafe.Pointer(&sl)), 0); r2 != 0 && r2 != fwpEAlreadyExists {
		_, _, _ = pFwpmEngineClose0.Call(eng)
		return fmt.Errorf("wfp ipv6 blackhole: FwpmSubLayerAdd0 failed: 0x%x", r2)
	}
	runtime.KeepAlive(slName)
	runtime.KeepAlive(slDesc)

	if r3, _, _ := pFwpmTransactionBegin0.Call(eng, 0); r3 != 0 {
		_, _, _ = pFwpmEngineClose0.Call(eng)
		return fmt.Errorf("wfp ipv6 blackhole: FwpmTransactionBegin0 failed: 0x%x", r3)
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = pFwpmTransactionAbort0.Call(eng)
			_, _, _ = pFwpmEngineClose0.Call(eng)
		}
	}()

	addV6Filter := func(label string, action uint32, weight uint8, conds []fwpmFilterCondition0) error {
		fn, _ := windows.UTF16PtrFromString("KestrelMax IPv6 Blackhole " + label)
		f := fwpmFilter0{
			DisplayData:         fwpmDisplayData0{Name: fn},
			LayerKey:            fwpmLayerAleAuthConnectV6,
			SubLayerKey:         kestrelIPv6BlackholeSublayerGUID,
			Weight:              fwpValue0{Type: fwpDataTypeUint8, Val: uintptr(weight)},
			NumFilterConditions: uint32(len(conds)),
			FilterCondition:     &conds[0],
			Action:              fwpmAction0{Type: action},
		}
		var fid uint64
		rc, _, _ := pFwpmFilterAdd0.Call(eng, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&fid)))
		runtime.KeepAlive(fn)
		runtime.KeepAlive(conds)
		if rc != 0 {
			return fmt.Errorf("wfp ipv6 blackhole: FwpmFilterAdd0(%s) failed: 0x%x", label, rc)
		}
		return nil
	}

	// Permit ::1 loopback.
	loopCond := fwpmFilterCondition0{
		FieldKey:       fwpmConditionFlags,
		MatchType:      fwpMatchFlagsAllSet,
		ConditionValue: fwpConditionValue0{Type: fwpDataTypeUint32, Val: fwpConditionFlagIsLoopback},
	}
	if err := addV6Filter("PermitLoopback", fwpActionPermit, 15, []fwpmFilterCondition0{loopCond}); err != nil {
		return err
	}

	// Permit any configured proxy node IPv6 endpoints so pure-IPv6 upstream nodes do not self-block.
	for _, raw := range bypassNodeIPv6s {
		ip := net.ParseIP(strings.TrimSpace(strings.Trim(raw, "[]")))
		if ip == nil || ip.To4() != nil {
			continue
		}
		ip16 := ip.To16()
		if ip16 == nil {
			continue
		}
		var mask fwpV6AddrAndMask
		copy(mask.Addr[:], ip16)
		mask.PrefixLength = 128
		c := fwpmFilterCondition0{
			FieldKey:       fwpmConditionIPRemoteAddress,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpConditionValue0{Type: fwpDataTypeV6AddrMask, Val: uintptr(unsafe.Pointer(&mask))},
		}
		if err := addV6Filter("PermitNodeV6", fwpActionPermit, 14, []fwpmFilterCondition0{c}); err != nil {
			runtime.KeepAlive(mask)
			return err
		}
		runtime.KeepAlive(mask)
	}

	// Block global unicast IPv6 2000::/3 (covers TCP/UDP/QUIC).
	var globalMask fwpV6AddrAndMask
	globalMask.Addr[0] = 0x20
	globalMask.PrefixLength = 3
	blockCond := fwpmFilterCondition0{
		FieldKey:       fwpmConditionIPRemoteAddress,
		MatchType:      fwpMatchEqual,
		ConditionValue: fwpConditionValue0{Type: fwpDataTypeV6AddrMask, Val: uintptr(unsafe.Pointer(&globalMask))},
	}
	if err := addV6Filter("DropGlobal2000_3", fwpActionBlock, 10, []fwpmFilterCondition0{blockCond}); err != nil {
		runtime.KeepAlive(globalMask)
		return err
	}
	runtime.KeepAlive(globalMask)

	if r4, _, _ := pFwpmTransactionCommit0.Call(eng); r4 != 0 {
		return fmt.Errorf("wfp ipv6 blackhole: FwpmTransactionCommit0 failed: 0x%x", r4)
	}
	committed = true
	b.engine = eng
	b.active = true
	return nil
}

// Disable closes the dynamic WFP session, removing all IPv6 blackhole filters immediately.
func (b *IPv6BlackholeManager) Disable() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.engine != 0 {
		_, _, _ = pFwpmEngineClose0.Call(b.engine)
		b.engine = 0
	}
	b.active = false
}
