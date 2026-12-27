package server

import (
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	defaultFallbackMaxMemoryMB = 512
	minAutoMemoryLimitBytes    = 64 << 20
)

func readTrimmedFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// detectMemoryLimitBytesFromRoot returns 75% of the tightest memory bound visible
// under root (/proc/meminfo MemTotal, cgroup v2 memory.{max,high}, and cgroup v1
// memory.limit_in_bytes). Returns 0 if no valid limit can be determined.
func detectMemoryLimitBytesFromRoot(root string) int64 {
	limit := int64(math.MaxInt64)
	var memTotal int64
	var kb int64
	if _, err := fmt.Sscanf(readTrimmedFile(filepath.Join(root, "proc", "meminfo")), "MemTotal: %d kB", &kb); err == nil && kb > 0 {
		memTotal = kb << 10
		if memTotal < limit {
			limit = memTotal
		}
	}

	cgroupText := readTrimmedFile(filepath.Join(root, "proc", "self", "cgroup"))
	for _, line := range strings.Split(cgroupText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if sub, ok := strings.CutPrefix(line, "0::"); ok {
			// cgroup v2 unified hierarchy
			if sub == "" {
				sub = "/"
			}
			for {
				for _, file := range []string{"memory.max", "memory.high"} {
					rel := path.Join("sys/fs/cgroup", sub, file)
					raw := readTrimmedFile(filepath.Join(root, filepath.FromSlash(rel)))
					if raw == "" || raw == "max" {
						continue
					}
					if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 && n < limit {
						limit = n
					}
				}
				if sub == "/" || sub == "." {
					break
				}
				sub = path.Dir(sub)
			}
			continue
		}

		// cgroup v1 memory controller: hierarchy:controllers:path
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		hasMem := false
		for _, ctrl := range strings.Split(parts[1], ",") {
			if ctrl == "memory" {
				hasMem = true
				break
			}
		}
		if !hasMem {
			continue
		}
		sub := parts[2]
		if sub == "" {
			sub = "/"
		}
		for {
			rel := path.Join("sys/fs/cgroup/memory", sub, "memory.limit_in_bytes")
			raw := readTrimmedFile(filepath.Join(root, filepath.FromSlash(rel)))
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
				// Ignore kernel default sentinel values (>= host MemTotal when known, or >= 1 PiB).
				if (memTotal == 0 || n < memTotal) && n < (1<<50) && n < limit {
					limit = n
				}
			}
			if sub == "/" || sub == "." {
				break
			}
			sub = path.Dir(sub)
		}
	}

	if limit == math.MaxInt64 || limit <= 0 {
		return 0
	}
	target := (limit / 4) * 3
	if target < minAutoMemoryLimitBytes && limit >= minAutoMemoryLimitBytes {
		target = minAutoMemoryLimitBytes
	}
	if target <= 0 {
		return 0
	}
	return target
}

func detectSystemMemoryLimitMB() int {
	if runtime.GOOS != "linux" {
		return 0
	}
	b := detectMemoryLimitBytesFromRoot("/")
	if b <= 0 {
		return 0
	}
	return int(b >> 20)
}
