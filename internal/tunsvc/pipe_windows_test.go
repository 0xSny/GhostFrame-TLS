//go:build windows

package tunsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestValidateLoopbackAddr(t *testing.T) {
	valid := []string{"127.0.0.1:10808", "localhost:10808", "[::1]:10808"}
	for _, v := range valid {
		if !ValidateLoopbackAddr(v) {
			t.Fatalf("expected %q to be valid loopback addr", v)
		}
	}
	invalid := []string{"0.0.0.0:10808", "192.168.1.2:10808", "example.com:10808", "127.0.0.1:0", "127.0.0.1"}
	for _, v := range invalid {
		if ValidateLoopbackAddr(v) {
			t.Fatalf("expected %q to be rejected", v)
		}
	}
}

func TestNamedPipeHTTPServerAndClient(t *testing.T) {
	pipe := fmt.Sprintf(`\\.\pipe\KestrelMaxTest_%d_%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenPipe(pipe)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(ClientHdr) != ClientHdrV {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(StatusResponse{
			OK:             true,
			ServiceVersion: SvcVersion,
			TunActive:      true,
			AdapterName:    AdapterName,
			MTU:            1500,
		})
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli := NewClient(pipe)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := cli.Health(ctx); err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	st, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if !st.OK || !st.TunActive || st.MTU != 1500 {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestQueryServiceStateUnprivilegedWhenInstalled(t *testing.T) {
	st := QueryServiceState()
	t.Logf("Current KestrelMaxService state: %s", st)
	if st == StateRunning {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		if err := NewClient(PipeName).Health(ctx); err != nil {
			t.Fatalf("KestrelMaxService is running but Named Pipe Health failed: %v", err)
		}
	}
}
