package client

import (
	"path/filepath"
	"testing"
)

// STUN/TURN leak protection defaults to on for fresh and pre-existing configs, while an explicit
// user choice to turn it off survives a restart.
func TestBlockStunBypassDefaultsOnAndPersistsOptOut(t *testing.T) {
	SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")

	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if !eng.BlockStunBypass() || !eng.router.BlockStunBypass() {
		t.Fatal("expected STUN leak protection on by default")
	}
	if err := eng.SetBlockStunBypass(false); err != nil {
		t.Fatalf("SetBlockStunBypass(false) failed: %v", err)
	}
	eng.Close()

	eng2, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatalf("reload NewEngine failed: %v", err)
	}
	defer eng2.Close()
	if eng2.BlockStunBypass() || eng2.router.BlockStunBypass() {
		t.Fatal("expected explicit opt-out to persist across restart")
	}
}

func TestBuiltinClaudeAndTelemetryProxyRules(t *testing.T) {
	r := NewRouter()
	for _, host := range []string{
		"claude.com",
		"api.claude.com",
		"statsigapi.net",
		"events.statsigapi.net",
		"featuregates.org",
		"api.featuregates.org",
	} {
		act, tag := r.DecideWithReason(RouteRule, host+":443")
		if act != ActionProxy || tag != "proxy:ai" {
			t.Fatalf("expected %s to route ActionProxy(proxy:ai), got action=%v tag=%q", host, act, tag)
		}
	}
}
