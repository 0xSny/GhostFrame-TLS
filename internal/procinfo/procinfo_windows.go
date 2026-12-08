//go:build windows

package procinfo

import (
	"bytes"
	"encoding/binary"
	"net"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afINET  = 2
	afINET6 = 23

	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1

	errInsufficientBuffer = 122

	pidCacheTTL     = 30 * time.Second
	pidCacheMaxSize = 512
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")

	tableBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}

	pidCacheMu sync.Mutex
	pidCache   = make(map[uint32]pidCacheEntry, 128)
)

type pidCacheEntry struct {
	name string
	at   time.Time
}

// LookupTCP resolves the local process executable name owning the given source TCP endpoint.
func LookupTCP(srcIP net.IP, srcPort uint16) string {
	if srcPort == 0 {
		return ""
	}
	if ip4 := srcIP.To4(); ip4 != nil {
		if pid := lookupTCPv4(ip4, srcPort); pid != 0 {
			return processNameForPID(pid)
		}
		return ""
	}
	if ip6 := srcIP.To16(); ip6 != nil {
		if pid := lookupTCPv6(ip6, srcPort); pid != 0 {
			return processNameForPID(pid)
		}
	}
	return ""
}

// LookupUDP resolves the local process executable name owning the given source UDP endpoint.
func LookupUDP(srcIP net.IP, srcPort uint16) string {
	if srcPort == 0 {
		return ""
	}
	if ip4 := srcIP.To4(); ip4 != nil {
		if pid := lookupUDPv4(ip4, srcPort); pid != 0 {
			return processNameForPID(pid)
		}
		return ""
	}
	if ip6 := srcIP.To16(); ip6 != nil {
		if pid := lookupUDPv6(ip6, srcPort); pid != 0 {
			return processNameForPID(pid)
		}
	}
	return ""
}

func fetchTable(proc *windows.LazyProc, ulAf uint32, tableClass uint32) ([]byte, func()) {
	if err := proc.Find(); err != nil {
		return nil, func() {}
	}
	bp := tableBufPool.Get().(*[]byte)
	buf := *bp
	for attempt := 0; attempt < 3; attempt++ {
		sz := uint32(len(buf))
		r0, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&sz)),
			0, // bOrder = FALSE
			uintptr(ulAf),
			uintptr(tableClass),
			0,
		)
		if r0 == 0 {
			return buf, func() {
				*bp = buf
				tableBufPool.Put(bp)
			}
		}
		if r0 != errInsufficientBuffer || sz == 0 || sz > 32*1024*1024 {
			break
		}
		buf = make([]byte, sz+4096)
	}
	*bp = buf
	tableBufPool.Put(bp)
	return nil, func() {}
}

func lookupTCPv4(ip4 net.IP, port uint16) uint32 {
	buf, release := fetchTable(procGetExtendedTcpTable, afINET, tcpTableOwnerPIDAll)
	defer release()
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	const rowSize = 24
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	var fallbackPID uint32
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		lPort := binary.BigEndian.Uint16(row[8:10])
		if lPort != port {
			continue
		}
		if bytes.Equal(row[4:8], ip4) {
			return binary.LittleEndian.Uint32(row[20:24])
		}
		if fallbackPID == 0 && row[4] == 0 && row[5] == 0 && row[6] == 0 && row[7] == 0 {
			fallbackPID = binary.LittleEndian.Uint32(row[20:24])
		}
	}
	return fallbackPID
}

func lookupTCPv6(ip6 net.IP, port uint16) uint32 {
	buf, release := fetchTable(procGetExtendedTcpTable, afINET6, tcpTableOwnerPIDAll)
	defer release()
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	const rowSize = 56
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	var fallbackPID uint32
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		lPort := binary.BigEndian.Uint16(row[20:22])
		if lPort != port {
			continue
		}
		if bytes.Equal(row[0:16], ip6) {
			return binary.LittleEndian.Uint32(row[52:56])
		}
		if fallbackPID == 0 && isAllZero(row[0:16]) {
			fallbackPID = binary.LittleEndian.Uint32(row[52:56])
		}
	}
	return fallbackPID
}

func lookupUDPv4(ip4 net.IP, port uint16) uint32 {
	buf, release := fetchTable(procGetExtendedUdpTable, afINET, udpTableOwnerPID)
	defer release()
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	const rowSize = 12
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	var fallbackPID uint32
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		lPort := binary.BigEndian.Uint16(row[4:6])
		if lPort != port {
			continue
		}
		if bytes.Equal(row[0:4], ip4) {
			return binary.LittleEndian.Uint32(row[8:12])
		}
		if fallbackPID == 0 && row[0] == 0 && row[1] == 0 && row[2] == 0 && row[3] == 0 {
			fallbackPID = binary.LittleEndian.Uint32(row[8:12])
		}
	}
	return fallbackPID
}

func lookupUDPv6(ip6 net.IP, port uint16) uint32 {
	buf, release := fetchTable(procGetExtendedUdpTable, afINET6, udpTableOwnerPID)
	defer release()
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	const rowSize = 28
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	var fallbackPID uint32
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		lPort := binary.BigEndian.Uint16(row[20:22])
		if lPort != port {
			continue
		}
		if bytes.Equal(row[0:16], ip6) {
			return binary.LittleEndian.Uint32(row[24:28])
		}
		if fallbackPID == 0 && isAllZero(row[0:16]) {
			fallbackPID = binary.LittleEndian.Uint32(row[24:28])
		}
	}
	return fallbackPID
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func processNameForPID(pid uint32) string {
	if pid == 0 {
		return ""
	}
	if pid == 4 {
		return "System"
	}
	now := time.Now()
	pidCacheMu.Lock()
	if ent, ok := pidCache[pid]; ok && now.Sub(ent.at) < pidCacheTTL {
		pidCacheMu.Unlock()
		return ent.name
	}
	pidCacheMu.Unlock()

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	var buf [windows.MAX_PATH * 2]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return ""
	}
	fullPath := windows.UTF16ToString(buf[:size])
	name := filepath.Base(fullPath)
	if name == "." || name == "\\" || name == "/" {
		return ""
	}

	pidCacheMu.Lock()
	if len(pidCache) >= pidCacheMaxSize {
		clear(pidCache)
	}
	pidCache[pid] = pidCacheEntry{name: name, at: now}
	pidCacheMu.Unlock()
	return name
}
