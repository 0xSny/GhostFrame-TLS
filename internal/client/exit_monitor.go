package client

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	exitMonitorTraceURL = "https://1.1.1.1/cdn-cgi/trace"
	exitMonitorInterval = 60 * time.Second
	exitMonitorTimeout  = 8 * time.Second
)

// ExitMonitorSnapshot records the latest zero-noise Cloudflare Trace exit check performed
// through the active Kestrel tunnel (never touches Anthropic domains).
type ExitMonitorSnapshot struct {
	IP        string `json:"ip,omitempty"`
	Country   string `json:"country,omitempty"`
	Colo      string `json:"colo,omitempty"`
	CheckedAt int64  `json:"checked_at,omitempty"`
	Error     string `json:"error,omitempty"`
}

func parseCloudflareTraceBody(body string) (ip, country, colo string, ok bool) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if v, has := strings.CutPrefix(line, "ip="); has {
			ip = strings.TrimSpace(v)
		} else if v, has := strings.CutPrefix(line, "loc="); has {
			country = strings.ToUpper(strings.TrimSpace(v))
		} else if v, has := strings.CutPrefix(line, "colo="); has {
			colo = strings.TrimSpace(v)
		}
	}
	return ip, country, colo, ip != "" && country != ""
}

// ExitMonitorStatus returns the latest cached tunnel exit country snapshot.
func (e *Engine) ExitMonitorStatus() ExitMonitorSnapshot {
	e.exitMonitorMu.RLock()
	defer e.exitMonitorMu.RUnlock()
	return e.exitMonitor
}

func (e *Engine) setExitMonitorSnapshot(snap ExitMonitorSnapshot) {
	e.exitMonitorMu.Lock()
	prev := e.exitMonitor
	e.exitMonitor = snap
	e.exitMonitorMu.Unlock()
	if (snap.IP != "" || snap.Country != "") && (prev.IP != snap.IP || prev.Country != snap.Country) {
		e.emitStateEvent("exit_changed", map[string]any{
			"ip":         snap.IP,
			"country":    snap.Country,
			"colo":       snap.Colo,
			"checked_at": snap.CheckedAt,
			"error":      snap.Error,
		})
	}
}

func (e *Engine) clearExitMonitor() {
	e.exitMonitorMu.Lock()
	e.exitMonitor = ExitMonitorSnapshot{}
	e.exitMonitorMu.Unlock()
}

// TriggerExitMonitorProbe wakes the background exit monitor to run an immediate probe.
func (e *Engine) TriggerExitMonitorProbe() {
	e.triggerExitMonitorProbe()
}

func (e *Engine) triggerExitMonitorProbe() {
	e.exitProbePending.Store(true)
	if e.exitProbeWake == nil {
		return
	}
	select {
	case e.exitProbeWake <- struct{}{}:
	default:
	}
}

func (e *Engine) probeExitViaTunnel(ctx context.Context) ExitMonitorSnapshot {
	now := time.Now().Unix()
	e.mu.RLock()
	connected := e.state == StateConnected && e.sched != nil
	sched := e.sched
	e.mu.RUnlock()
	if !connected || sched == nil {
		return ExitMonitorSnapshot{CheckedAt: now, Error: "disconnected"}
	}

	chainCfg := e.ChainProxy()
	useChain := chainCfg.Enabled && chainCfg.Host != "" && chainCfg.Port > 0
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			if useChain {
				st, err := sched.OpenStream(chainCfg.Address(), nil)
				if err != nil {
					return nil, err
				}
				wrapped, herr := wrapChainProxyStream(st, chainCfg, addr)
				if herr != nil {
					_ = st.Close()
					return nil, herr
				}
				return dataStreamNetConn{DataStream: wrapped}, nil
			}
			st, err := e.TunnelStream(addr)
			if err != nil {
				return nil, err
			}
			return dataStreamNetConn{DataStream: st}, nil
		},
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{Transport: tr, Timeout: exitMonitorTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, exitMonitorTraceURL, nil)
	if err != nil {
		return ExitMonitorSnapshot{CheckedAt: now, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "Kestrel-ExitMonitor/1.0")
	resp, err := hc.Do(req)
	if err != nil {
		return ExitMonitorSnapshot{CheckedAt: now, Error: err.Error()}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ExitMonitorSnapshot{CheckedAt: now, Error: err.Error()}
	}
	ip, country, colo, ok := parseCloudflareTraceBody(string(raw))
	if !ok {
		return ExitMonitorSnapshot{CheckedAt: now, Error: "invalid cloudflare trace response"}
	}
	return ExitMonitorSnapshot{
		IP:        ip,
		Country:   country,
		Colo:      colo,
		CheckedAt: time.Now().Unix(),
	}
}

func (e *Engine) runExitMonitorProbeOnce() {
	if !e.IsConnected() {
		return
	}
	if !e.exitProbeRunning.CompareAndSwap(false, true) {
		e.exitProbePending.Store(true)
		return
	}
	defer e.exitProbeRunning.Store(false)

	for {
		e.exitProbePending.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), exitMonitorTimeout)
		snap := e.probeExitViaTunnel(ctx)
		cancel()

		// Ignore stale results if tunnel disconnected mid-probe.
		if !e.IsConnected() {
			return
		}
		e.setExitMonitorSnapshot(snap)
		if !e.exitProbePending.Load() {
			return
		}
	}
}

func (e *Engine) exitMonitorLoop() {
	if testing.Testing() {
		return
	}
	t := time.NewTicker(exitMonitorInterval)
	defer t.Stop()
	// Kick an initial check shortly after startup if already connected.
	e.runExitMonitorProbeOnce()
	for {
		select {
		case <-e.stopStats:
			return
		case <-e.exitProbeWake:
			e.runExitMonitorProbeOnce()
		case <-t.C:
			e.runExitMonitorProbeOnce()
		}
	}
}
