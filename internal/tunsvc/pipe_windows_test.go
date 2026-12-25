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

func TestNamedPipeClientRespectsContextTimeoutOverDefault(t *testing.T) {
	pipe := fmt.Sprintf(`\\.\pipe\KestrelMaxTestTO_%d_%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenPipe(pipe)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(StatusResponse{
			OK:             true,
			ServiceVersion: SvcVersion,
			TunActive:      true,
		})
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli := NewClient(pipe)
	if cli.httpCli.Timeout != 0 {
		t.Fatalf("expected httpCli.Timeout == 0 (ctx-controlled), got %v", cli.httpCli.Timeout)
	}

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer shortCancel()
	if _, err := cli.Status(shortCtx); err == nil {
		t.Fatal("expected short context deadline to expire before 150ms handler")
	}

	longCtx, longCancel := context.WithTimeout(context.Background(), time.Second)
	defer longCancel()
	st, err := cli.Status(longCtx)
	if err != nil {
		t.Fatalf("expected long context to succeed: %v", err)
	}
	if !st.OK || !st.TunActive {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestNamedPipeLockdownEndpoints(t *testing.T) {
	pipe := fmt.Sprintf(`\\.\pipe\KestrelMaxTestLD_%d_%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenPipe(pipe)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	defer ln.Close()

	active := false
	var apps []string
	mux := http.NewServeMux()
	mux.HandleFunc("/lockdown/enable", func(w http.ResponseWriter, r *http.Request) {
		var req LockdownRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		active = true
		apps = req.AppPaths
		_ = json.NewEncoder(w).Encode(StatusResponse{
			OK:                   true,
			ServiceVersion:       SvcVersion,
			LockdownActive:       active,
			LockdownApps:         apps,
			LockdownDNSBlackhole: true,
		})
	})
	mux.HandleFunc("/lockdown/disable", func(w http.ResponseWriter, r *http.Request) {
		active = false
		apps = nil
		_ = json.NewEncoder(w).Encode(StatusResponse{
			OK:                   true,
			ServiceVersion:       SvcVersion,
			LockdownActive:       false,
			LockdownDNSBlackhole: false,
		})
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli := NewClient(pipe)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	st, err := cli.EnableLockdown(ctx, LockdownRequest{AppPaths: []string{`C:\Test\app.exe`}})
	if err != nil {
		t.Fatalf("EnableLockdown failed: %v", err)
	}
	if !st.LockdownActive || !st.LockdownDNSBlackhole || len(st.LockdownApps) != 1 {
		t.Fatalf("unexpected enable status: %+v", st)
	}

	st, err = cli.DisableLockdown(ctx)
	if err != nil {
		t.Fatalf("DisableLockdown failed: %v", err)
	}
	if st.LockdownActive || st.LockdownDNSBlackhole {
		t.Fatalf("unexpected disable status: %+v", st)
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
