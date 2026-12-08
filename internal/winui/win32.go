//go:build windows

package winui

import (
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	pGlobalAlloc   = kernel32.NewProc("GlobalAlloc")
	pGlobalLock    = kernel32.NewProc("GlobalLock")
	pGlobalSize    = kernel32.NewProc("GlobalSize")
	pGlobalUnlock  = kernel32.NewProc("GlobalUnlock")

	pOpenClipboard    = user32.NewProc("OpenClipboard")
	pCloseClipboard   = user32.NewProc("CloseClipboard")
	pEmptyClipboard   = user32.NewProc("EmptyClipboard")
	pGetClipboardData = user32.NewProc("GetClipboardData")
	pSetClipboardData = user32.NewProc("SetClipboardData")
)

func osPtr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}

// SetClipboardText writes UTF-16 text to the native Windows clipboard.
func SetClipboardText(hwnd uintptr, s string) bool {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	byteLen := uintptr(len(u) * 2)

	hMem, _, _ := pGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := pGlobalLock.Call(hMem)
	if ptr == 0 {
		return false
	}
	dst := unsafe.Slice((*uint16)(osPtr(ptr)), len(u))
	copy(dst, u)
	_, _, _ = pGlobalUnlock.Call(hMem)

	ok, _, _ := pOpenClipboard.Call(hwnd)
	if ok == 0 {
		return false
	}
	defer func() { _, _, _ = pCloseClipboard.Call() }()
	_, _, _ = pEmptyClipboard.Call()
	r, _, _ := pSetClipboardData.Call(cfUnicodeText, hMem)
	return r != 0
}

// GetClipboardText reads UTF-16 text from the native Windows clipboard with strict GlobalSize bounds.
func GetClipboardText(hwnd uintptr) string {
	ok, _, _ := pOpenClipboard.Call(hwnd)
	if ok == 0 {
		return ""
	}
	defer func() { _, _, _ = pCloseClipboard.Call() }()
	hData, _, _ := pGetClipboardData.Call(cfUnicodeText)
	if hData == 0 {
		return ""
	}
	byteSize, _, _ := pGlobalSize.Call(hData)
	maxUnits := int(byteSize / 2)
	if maxUnits <= 0 {
		return ""
	}
	if maxUnits > 128*1024 {
		maxUnits = 128 * 1024
	}
	ptr, _, _ := pGlobalLock.Call(hData)
	if ptr == 0 {
		return ""
	}
	defer func() { _, _, _ = pGlobalUnlock.Call(hData) }()

	src := unsafe.Slice((*uint16)(osPtr(ptr)), maxUnits)
	n := 0
	for n < len(src) && src[n] != 0 {
		n++
	}
	return string(utf16.Decode(src[:n]))
}
