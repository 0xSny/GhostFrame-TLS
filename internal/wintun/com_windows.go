//go:build windows

package wintun

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	coinitMultithreaded     = 0x0
	clsctxInprocServer      = 0x1
	rpcEChangedMode         = int32(-2147417850) // 0x80010106
	rpcCAuthnWinNT          = 10
	rpcCAuthzNone           = 0
	rpcCAuthnLevelCall      = 3
	rpcCImpLevelImpersonate = 3
	eoacNone                = 0

	vtEmpty   = 0
	vtNull    = 1
	vtI4      = 3
	vtBstr    = 8
	vtBool    = 11
	vtUnknown = 13
	vtUI4     = 19
	vtArray   = 0x2000

	variantTrue = uint16(0xFFFF)
)

var (
	ole32                  = windows.NewLazySystemDLL("ole32.dll")
	oleaut32               = windows.NewLazySystemDLL("oleaut32.dll")
	pCoInitializeEx        = ole32.NewProc("CoInitializeEx")
	pCoUninitialize        = ole32.NewProc("CoUninitialize")
	pCoCreateInstance      = ole32.NewProc("CoCreateInstance")
	pCoSetProxyBlanket     = ole32.NewProc("CoSetProxyBlanket")
	pSysAllocString        = oleaut32.NewProc("SysAllocString")
	pSysFreeString         = oleaut32.NewProc("SysFreeString")
	pVariantClear          = oleaut32.NewProc("VariantClear")
	pSafeArrayCreateVector = oleaut32.NewProc("SafeArrayCreateVector")
	pSafeArrayPutElement   = oleaut32.NewProc("SafeArrayPutElement")
	pSafeArrayGetLBound    = oleaut32.NewProc("SafeArrayGetLBound")
	pSafeArrayGetUBound    = oleaut32.NewProc("SafeArrayGetUBound")
	pSafeArrayGetElement   = oleaut32.NewProc("SafeArrayGetElement")
)

// comVariant matches Win32 VARIANT layout on amd64 (24 bytes).
type comVariant struct {
	vt        uint16
	reserved1 uint16
	reserved2 uint16
	reserved3 uint16
	val       uint64
	val2      uint64
}

func withCOM(fn func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		r1, _, _ := pCoInitializeEx.Call(0, coinitMultithreaded)
		hr := int32(r1)
		if hr == 0 || hr == 1 { // S_OK or S_FALSE
			defer pCoUninitialize.Call()
		} else if hr != rpcEChangedMode {
			ch <- fmt.Errorf("CoInitializeEx: HRESULT 0x%08x", uint32(hr))
			return
		}
		ch <- fn()
	}()
	return <-ch
}

func comVtbl(obj uintptr, slot uintptr) uintptr {
	vtbl := *(*uintptr)(osPtr(obj))
	return *(*uintptr)(osPtr(vtbl + slot*unsafe.Sizeof(uintptr(0))))
}

func comRelease(obj uintptr) {
	if obj == 0 {
		return
	}
	_, _, _ = syscall.SyscallN(comVtbl(obj, 2), obj)
}

func comQueryInterface(obj uintptr, iid *windows.GUID) (uintptr, error) {
	if obj == 0 {
		return 0, fmt.Errorf("QueryInterface: nil object")
	}
	var out uintptr
	r1, _, _ := syscall.SyscallN(
		comVtbl(obj, 0),
		obj,
		uintptr(unsafe.Pointer(iid)),
		uintptr(unsafe.Pointer(&out)),
	)
	if hr := int32(r1); hr < 0 {
		return 0, fmt.Errorf("QueryInterface: HRESULT 0x%08x", uint32(hr))
	}
	return out, nil
}

func sysAllocString(s string) (uintptr, error) {
	u16, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return 0, err
	}
	b, _, _ := pSysAllocString.Call(uintptr(unsafe.Pointer(u16)))
	runtime.KeepAlive(u16)
	if b == 0 {
		return 0, fmt.Errorf("SysAllocString failed")
	}
	return b, nil
}

func sysFreeString(b uintptr) {
	if b != 0 {
		_, _, _ = pSysFreeString.Call(b)
	}
}

func bstrToString(b uintptr) string {
	if b == 0 {
		return ""
	}
	return windows.UTF16PtrToString((*uint16)(osPtr(b)))
}

func variantClear(v *comVariant) {
	if v == nil || v.vt == vtEmpty {
		return
	}
	_, _, _ = pVariantClear.Call(uintptr(unsafe.Pointer(v)))
}

func makeVariantBSTR(s string) (comVariant, error) {
	b, err := sysAllocString(s)
	if err != nil {
		return comVariant{}, err
	}
	return comVariant{
		vt:  vtBstr,
		val: uint64(b),
	}, nil
}

func makeVariantBool(b bool) comVariant {
	var v uint16
	if b {
		v = variantTrue
	}
	return comVariant{
		vt:  vtBool,
		val: uint64(v),
	}
}

func makeVariantStringArray(items []string) (comVariant, error) {
	psa, _, _ := pSafeArrayCreateVector.Call(vtBstr, 0, uintptr(len(items)))
	if psa == 0 {
		return comVariant{}, fmt.Errorf("SafeArrayCreateVector(VT_BSTR, %d) failed", len(items))
	}
	v := comVariant{
		vt:  vtArray | vtBstr,
		val: uint64(psa),
	}
	for i, s := range items {
		b, err := sysAllocString(s)
		if err != nil {
			variantClear(&v)
			return comVariant{}, err
		}
		idx := int32(i)
		r1, _, _ := pSafeArrayPutElement.Call(psa, uintptr(unsafe.Pointer(&idx)), b)
		sysFreeString(b)
		if hr := int32(r1); hr < 0 {
			variantClear(&v)
			return comVariant{}, fmt.Errorf("SafeArrayPutElement(%d): HRESULT 0x%08x", i, uint32(hr))
		}
	}
	return v, nil
}

func variantReadString(v *comVariant) string {
	if v == nil || v.vt != vtBstr {
		return ""
	}
	return bstrToString(uintptr(v.val))
}

func variantReadStringSlice(v *comVariant) []string {
	if v == nil || v.vt != (vtArray|vtBstr) || v.val == 0 {
		return nil
	}
	psa := uintptr(v.val)
	var lb, ub int32
	if r1, _, _ := pSafeArrayGetLBound.Call(psa, 1, uintptr(unsafe.Pointer(&lb))); int32(r1) < 0 {
		return nil
	}
	if r1, _, _ := pSafeArrayGetUBound.Call(psa, 1, uintptr(unsafe.Pointer(&ub))); int32(r1) < 0 || ub < lb {
		return nil
	}
	out := make([]string, 0, int(ub-lb+1))
	for i := lb; i <= ub; i++ {
		var b uintptr
		idx := i
		if r1, _, _ := pSafeArrayGetElement.Call(psa, uintptr(unsafe.Pointer(&idx)), uintptr(unsafe.Pointer(&b))); int32(r1) >= 0 && b != 0 {
			out = append(out, bstrToString(b))
			sysFreeString(b)
		}
	}
	return out
}

func variantReadUint32(v *comVariant) (uint32, bool) {
	if v == nil {
		return 0, false
	}
	switch v.vt {
	case vtI4, vtUI4:
		return uint32(v.val), true
	default:
		return 0, false
	}
}

func variantReadWbemObjects(v *comVariant, iidObj *windows.GUID) ([]uintptr, error) {
	if v == nil || v.vt == vtEmpty || v.vt == vtNull {
		return nil, nil
	}
	if v.vt == vtUnknown {
		if v.val == 0 {
			return nil, nil
		}
		obj, err := comQueryInterface(uintptr(v.val), iidObj)
		if err != nil {
			return nil, err
		}
		return []uintptr{obj}, nil
	}
	if v.vt != (vtArray | vtUnknown) {
		return nil, nil
	}
	if v.val == 0 {
		return nil, nil
	}
	psa := uintptr(v.val)
	var lb, ub int32
	if r1, _, _ := pSafeArrayGetLBound.Call(psa, 1, uintptr(unsafe.Pointer(&lb))); int32(r1) < 0 {
		return nil, fmt.Errorf("SafeArrayGetLBound: HRESULT 0x%08x", uint32(r1))
	}
	if r1, _, _ := pSafeArrayGetUBound.Call(psa, 1, uintptr(unsafe.Pointer(&ub))); int32(r1) < 0 {
		return nil, fmt.Errorf("SafeArrayGetUBound: HRESULT 0x%08x", uint32(r1))
	}
	if ub < lb {
		return nil, nil
	}
	objs := make([]uintptr, 0, int(ub-lb+1))
	for i := lb; i <= ub; i++ {
		var unk uintptr
		idx := i
		if r1, _, _ := pSafeArrayGetElement.Call(psa, uintptr(unsafe.Pointer(&idx)), uintptr(unsafe.Pointer(&unk))); int32(r1) < 0 {
			continue
		}
		if unk == 0 {
			continue
		}
		obj, err := comQueryInterface(unk, iidObj)
		comRelease(unk)
		if err != nil {
			continue
		}
		objs = append(objs, obj)
	}
	return objs, nil
}
