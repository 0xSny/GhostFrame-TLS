package server

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectMemoryLimitBytesFromRoot(t *testing.T) {
	t.Run("missing files returns 0", func(t *testing.T) {
		root := t.TempDir()
		if got := detectMemoryLimitBytesFromRoot(root); got != 0 {
			t.Fatalf("expected 0, got %d", got)
		}
	})

	t.Run("meminfo only uses 75 percent", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, filepath.Join(root, "proc/meminfo"), "MemTotal: 2097152 kB\n")
		got := detectMemoryLimitBytesFromRoot(root)
		want := int64(1536) << 20
		if got != want {
			t.Fatalf("expected %d, got %d", want, got)
		}
	})

	t.Run("cgroup v2 nested memory.max and memory.high", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, filepath.Join(root, "proc/meminfo"), "MemTotal: 4194304 kB\n")
		writeTestFile(t, filepath.Join(root, "proc/self/cgroup"), "0::/system.slice/kestrel.service\n")
		writeTestFile(t, filepath.Join(root, "sys/fs/cgroup/system.slice/memory.max"), "1073741824\n")
		writeTestFile(t, filepath.Join(root, "sys/fs/cgroup/system.slice/kestrel.service/memory.max"), "max\n")
		writeTestFile(t, filepath.Join(root, "sys/fs/cgroup/system.slice/kestrel.service/memory.high"), "536870912\n")
		got := detectMemoryLimitBytesFromRoot(root)
		want := int64(384) << 20
		if got != want {
			t.Fatalf("expected %d, got %d", want, got)
		}
	})

	t.Run("cgroup v1 ignores sentinel and picks tighter limit", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, filepath.Join(root, "proc/meminfo"), "MemTotal: 2097152 kB\n")
		writeTestFile(t, filepath.Join(root, "proc/self/cgroup"), "4:memory:/docker/abc123\n")
		writeTestFile(t, filepath.Join(root, "sys/fs/cgroup/memory/docker/abc123/memory.limit_in_bytes"), "9223372036854771712\n")
		writeTestFile(t, filepath.Join(root, "sys/fs/cgroup/memory/docker/memory.limit_in_bytes"), "536870912\n")
		got := detectMemoryLimitBytesFromRoot(root)
		want := int64(384) << 20
		if got != want {
			t.Fatalf("expected %d, got %d", want, got)
		}
	})

	t.Run("explicit config overrides auto detection", func(t *testing.T) {
		c := &Config{MaxMemoryMB: 256}
		if got := c.EffectiveMaxMemoryMB(); got != 256 {
			t.Fatalf("expected 256, got %d", got)
		}
	})
}
