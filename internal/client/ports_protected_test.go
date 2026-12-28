package client

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultPortsAreHighAndNonSensitive(t *testing.T) {
	if IsSensitiveProxyPort(DefaultHTTPPort) || IsSensitiveProxyPort(DefaultSocksPort) {
		t.Fatalf("default ports (%d, %d) must not be sensitive proxy ports", DefaultHTTPPort, DefaultSocksPort)
	}
	for _, p := range []int{7890, 7891, 7892, 7897, 9090, 1080, 10808, 10809, 2080} {
		if !IsSensitiveProxyPort(p) {
			t.Fatalf("expected %d to be classified as sensitive proxy port", p)
		}
	}

	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	lp := eng.LocalProxyStatus()
	if lp.HTTPPort != DefaultHTTPPort || lp.SocksPort != DefaultSocksPort {
		t.Fatalf("expected default ports %d/%d, got %d/%d", DefaultHTTPPort, DefaultSocksPort, lp.HTTPPort, lp.SocksPort)
	}
	if !lp.SilenceSupported {
		t.Fatal("expected SilenceSupported=true")
	}
}

func TestLocalProxyListenersSilenceAndRestore(t *testing.T) {
	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	eng.OverrideListenAddrs("127.0.0.1:0", "127.0.0.1:0")
	if err := eng.StartServers(); err != nil {
		t.Fatalf("StartServers: %v", err)
	}
	sAddr := eng.socksSrv.Addr().String()
	hAddr := eng.httpSrv.Addr().String()
	// Save resolved concrete ports so restore binds the exact same ports.
	eng.mu.Lock()
	eng.config.SocksAddr = sAddr
	eng.config.HTTPAddr = hAddr
	eng.mu.Unlock()

	if !eng.ListenersActive() {
		t.Fatal("expected ListenersActive=true after StartServers")
	}
	if c, derr := net.DialTimeout("tcp", sAddr, 200*time.Millisecond); derr != nil {
		t.Fatalf("expected SOCKS5 listening at %s: %v", sAddr, derr)
	} else {
		_ = c.Close()
	}

	if err := eng.SetLocalProxyListenersEnabled(false); err != nil {
		t.Fatalf("silence listeners: %v", err)
	}
	if eng.ListenersActive() {
		t.Fatal("expected ListenersActive=false when silenced")
	}
	if c, derr := net.DialTimeout("tcp", sAddr, 150*time.Millisecond); derr == nil {
		_ = c.Close()
		t.Fatalf("expected SOCKS5 %s closed while silenced", sAddr)
	}
	if c, derr := net.DialTimeout("tcp", hAddr, 150*time.Millisecond); derr == nil {
		_ = c.Close()
		t.Fatalf("expected HTTP %s closed while silenced", hAddr)
	}

	if err := eng.SetLocalProxyListenersEnabled(true); err != nil {
		t.Fatalf("restore listeners: %v", err)
	}
	if !eng.ListenersActive() {
		t.Fatal("expected ListenersActive=true after restore")
	}
	if c, derr := net.DialTimeout("tcp", sAddr, 200*time.Millisecond); derr != nil {
		t.Fatalf("expected SOCKS5 %s restored: %v", sAddr, derr)
	} else {
		_ = c.Close()
	}
}

func TestProtectedProxyDomainsAlwaysProxyAndForbiddenInBypass(t *testing.T) {
	if len(ProtectedProxyDomains) != 14 {
		t.Fatalf("expected 14 protected domains, got %d", len(ProtectedProxyDomains))
	}
	r := NewRouter()
	// Even if a user adds explicit DIRECT custom rules for every protected domain, Rule mode MUST still proxy.
	var custom []CustomRule
	for _, dom := range ProtectedProxyDomains {
		custom = append(custom, CustomRule{
			Type:   "DOMAIN-SUFFIX",
			Value:  dom,
			Action: ActionDirect,
			Tag:    "custom:direct",
		})
	}
	r.SetCustomRules(custom)

	for _, dom := range ProtectedProxyDomains {
		for _, host := range []string{dom, "sub." + dom} {
			act, _ := r.DecideWithReason(RouteRule, host+":443")
			if act != ActionProxy {
				t.Fatalf("expected protected domain %s to force ActionProxy, got %v", host, act)
			}
		}
		if err := ValidateBypassDomains([]string{dom}); err == nil {
			t.Fatalf("expected ValidateBypassDomains to reject %q", dom)
		}
		if err := ValidateBypassDomains([]string{"*." + dom}); err == nil {
			t.Fatalf("expected ValidateBypassDomains to reject wildcard %q", "*."+dom)
		}
	}

	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	if err := eng.SetTunConfig(true, 1500, true, []string{"claude.ai"}); err == nil {
		t.Fatal("expected SetTunConfig to reject protected bypass domain")
	}
	if err := eng.SetTunConfig(true, 1500, true, []string{"nas.local"}); err != nil {
		t.Fatalf("expected SetTunConfig to accept non-protected domain, got %v", err)
	}
}

func TestSuspendAndRestoreWinINETWithPAC(t *testing.T) {
	SetNoSysProxy(true)
	bak := filepath.Join(t.TempDir(), "tun_wininet_backup.json")
	orig := ProxySnapshot{
		Enabled:          true,
		Server:           "127.0.0.1:23456",
		Override:         "<local>",
		AutoConfigURL:    "http://127.0.0.1:9999/proxy.pac",
		HasAutoConfigURL: true,
	}
	applyMockSystemProxySnapshot(orig)

	if err := SuspendWinINETForTun(bak); err != nil {
		t.Fatalf("SuspendWinINETForTun: %v", err)
	}
	suspended := queryMockSystemProxy()
	if suspended.Enabled || suspended.AutoConfigURL != "" || suspended.HasAutoConfigURL {
		t.Fatalf("expected WinINET & PAC cleared while suspended, got %+v", suspended)
	}

	if err := RestoreWinINETAfterTun(bak); err != nil {
		t.Fatalf("RestoreWinINETAfterTun: %v", err)
	}
	restored := queryMockSystemProxy()
	if restored.Enabled != orig.Enabled || restored.Server != orig.Server ||
		restored.AutoConfigURL != orig.AutoConfigURL || restored.HasAutoConfigURL != orig.HasAutoConfigURL {
		t.Fatalf("expected exact WinINET & PAC restore %+v, got %+v", orig, restored)
	}
}

func TestExitMonitorTriggeredOnEvents(t *testing.T) {
	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// Drain any existing wake token.
	select {
	case <-eng.exitProbeWake:
	default:
	}

	eng.SetExternalTunActive(true)
	select {
	case <-eng.exitProbeWake:
	default:
		t.Fatal("expected SetExternalTunActive(true) to trigger exit monitor probe")
	}

	eng.SetExternalTunActive(false)
	select {
	case <-eng.exitProbeWake:
	default:
		t.Fatal("expected SetExternalTunActive(false) to trigger exit monitor probe")
	}

	eng.TriggerExitMonitorProbe()
	select {
	case <-eng.exitProbeWake:
	default:
		t.Fatal("expected TriggerExitMonitorProbe to wake probe loop")
	}
}
