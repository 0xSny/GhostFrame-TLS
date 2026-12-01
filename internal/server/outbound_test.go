package server

import (
	"context"
	"testing"
)

func TestFastOutboundCachesResolvedDNS(t *testing.T) {
	AllowPrivateTargets = true
	defer func() { AllowPrivateTargets = false }()

	fo := NewFastOutbound()
	v4, v6, err := fo.ResolveHost(context.Background(), "localhost")
	if err != nil {
		t.Fatalf("ResolveHost(localhost) failed: %v", err)
	}
	if len(v4) == 0 && len(v6) == 0 {
		t.Fatalf("expected at least one IP for localhost")
	}

	fo.mu.RLock()
	ent, cached := fo.cache["localhost"]
	fo.mu.RUnlock()
	if !cached || ent == nil {
		t.Fatalf("expected localhost to be stored in FastOutbound DNS cache (shadowing bug check)")
	}
}
