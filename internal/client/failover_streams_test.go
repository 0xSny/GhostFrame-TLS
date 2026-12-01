package client

import (
	"context"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"ghostframe/internal/gft"
)

type stubDataStream struct {
	net.Conn
	target string
}

func (s *stubDataStream) CloseWrite() error    { return nil }
func (s *stubDataStream) RemoteTarget() string { return s.target }

func TestActiveStreamsInspectorAndCleanup(t *testing.T) {
	t.Setenv("KSL_NO_SYSPROXY", "1")
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Disconnect()

	c1, c2 := net.Pipe()
	defer c2.Close()

	ts := eng.registerTrackedStream(&trackedDataStream{
		DataStream: &stubDataStream{Conn: c1, target: "api.github.com:443"},
		eng:        eng,
		source:     "main",
		target:     "api.github.com:443",
		action:     "PROXY",
	}, 128)

	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		buf := make([]byte, 64)
		_, _ = c2.Read(buf)
		_, _ = c2.Write([]byte("pong"))
	}()
	if _, err := ts.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 16)
	if _, err := ts.Read(rbuf); err != nil {
		t.Fatal(err)
	}
	<-doneRead

	list := eng.ActiveStreams()
	if len(list) != 1 {
		t.Fatalf("expected 1 active stream, got %d", len(list))
	}
	if list[0].Target != "api.github.com:443" || list[0].Action != "PROXY" || list[0].UpBytes != 132 || list[0].DownBytes != 4 {
		t.Fatalf("unexpected ActiveStreamInfo: %+v", list[0])
	}

	_ = ts.Close()
	if got := eng.ActiveStreams(); len(got) != 0 {
		t.Fatalf("expected 0 active streams after Close, got %d", len(got))
	}
}

func TestAutoFailoverSelectsFastestBackupAndRespectsCooldown(t *testing.T) {
	t.Setenv("KSL_NO_SYSPROXY", "1")
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Disconnect()

	n0 := &gft.Link{Host: "198.51.100.1", Port: 443, Remark: "Node-A"}
	n1 := &gft.Link{Host: "198.51.100.2", Port: 443, Remark: "Node-B"}
	n2 := &gft.Link{Host: "198.51.100.3", Port: 443, Remark: "Node-C"}
	eng.mu.Lock()
	eng.config.Nodes = []*gft.Link{n0, n1, n2}
	eng.config.ActiveNode = 0
	eng.config.Link = n0
	eng.activeSchedLink = n0
	eng.state = StateError
	eng.failoverCooldown = 30 * time.Second
	eng.failoverTickLimit = 2
	eng.mu.Unlock()

	if err := eng.SetAutoFailover(true); err != nil {
		t.Fatal(err)
	}

	var probes atomic.Int32
	eng.pingNodeFn = func(ctx context.Context, idx int) NodePingResult {
		probes.Add(1)
		switch idx {
		case 1:
			return NodePingResult{Index: 1, RTTMs: 180}
		case 2:
			return NodePingResult{Index: 2, RTTMs: 45}
		default:
			return NodePingResult{Index: idx, RTTMs: -1, Error: "down"}
		}
	}

	now := time.Now()
	eng.evaluateAutoFailoverTick(now)
	if probes.Load() != 0 {
		t.Fatal("single bad tick must not trigger failover")
	}

	eng.evaluateAutoFailoverTick(now.Add(5 * time.Second))
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		eng.mu.RLock()
		cur := eng.config.ActiveNode
		busy := eng.failoverBusy.Load()
		eng.mu.RUnlock()
		if cur == 2 && !busy {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	eng.mu.RLock()
	cur := eng.config.ActiveNode
	eng.mu.RUnlock()
	if cur != 2 {
		t.Fatalf("expected auto-failover to select fastest node #2 (45ms), got #%d", cur)
	}

	// Cooldown must suppress immediate re-trigger
	before := probes.Load()
	eng.mu.Lock()
	eng.state = StateError
	eng.activeSchedLink = n2
	eng.mu.Unlock()
	eng.evaluateAutoFailoverTick(now.Add(10 * time.Second))
	eng.evaluateAutoFailoverTick(now.Add(12 * time.Second))
	time.Sleep(30 * time.Millisecond)
	if probes.Load() != before {
		t.Fatal("expected cooldown to prevent immediate re-failover")
	}
}
