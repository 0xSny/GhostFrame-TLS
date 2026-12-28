package tunstack

import "testing"

func TestFakeIPPoolNeverBypassesProtectedDomains(t *testing.T) {
	p := NewFakeIPPool(256)
	p.SetBypassSuffixes([]string{
		"anthropic.com",
		"*.claude.ai",
		"sentry.io",
		"datadoghq.com",
		"statsig.com",
		"challenges.cloudflare.com",
		"stripe.com",
		"siftscience.com",
		"nas.local",
	})

	for _, dom := range protectedProxyDomains {
		if p.ShouldBypass(dom) {
			t.Fatalf("expected protected domain %s to never bypass FakeIP", dom)
		}
		if p.ShouldBypass("api." + dom) {
			t.Fatalf("expected protected subdomain api.%s to never bypass FakeIP", dom)
		}
	}
	if !p.ShouldBypass("nas.local") {
		t.Fatal("expected non-protected custom bypass domain nas.local to bypass FakeIP")
	}
}
