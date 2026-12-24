package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKSLSNativeBinaryRuleSetAndRemoteCaching(t *testing.T) {
	SetNoSysProxy(true)
	dir := t.TempDir()

	kslsPayload, err := EncodeKSLSRuleSet(KSLSRuleSetInput{
		ExactDomains:  []string{"exact.ai.test"},
		SuffixDomains: []string{"chain-ai.test"},
		IPv4CIDRs:     []string{"198.51.100.0/24"},
		IPv6CIDRs:     []string{"2001:db8:feed::/48"},
	})
	if err != nil {
		t.Fatalf("EncodeKSLSRuleSet failed: %v", err)
	}
	if !IsKSLSBinary(kslsPayload) {
		t.Fatal("expected IsKSLSBinary=true for encoded KSLS package")
	}

	plainPayload := []byte(`
# Pure Kestrel plain text rule-set
ad-block-demo.test
full:exact-ad.test
DOMAIN-KEYWORD,trackpixel
IP-CIDR,203.0.113.0/24
`)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ai.kslr":
			_, _ = w.Write(kslsPayload)
		case "/ads.txt":
			_, _ = w.Write(plainPayload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	eng, err := NewEngine(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.SetRuleDataDir(dir)

	rules := []string{
		"RULE-SET," + ts.URL + "/ai.kslr,CHAIN",
		"RULE-SET," + ts.URL + "/ads.txt,REJECT",
		"PROCESS-NAME,WeChat.exe,DIRECT",
		"PROCESS-NAME,steam*.exe,DIRECT",
		"DST-PORT,9000-9010,DIRECT",
		"DOMAIN-SUFFIX,bulk-download.test,VPS",
	}
	if err := eng.SetCustomRules(rules); err != nil {
		t.Fatalf("SetCustomRules failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	refreshed, entries, rerr := eng.RefreshRuleSets(ctx)
	if rerr != nil || refreshed != 2 || entries < 6 {
		t.Fatalf("RefreshRuleSets = (%d, %d, %v), want (2, >=6, nil)", refreshed, entries, rerr)
	}

	// 1. Native KSLS binary RULE-SET routes to CHAIN outbound policy (exact, suffix, IPv4, IPv6)
	eng.router.SetEnableIPv6(true)
	for _, target := range []string{
		"exact.ai.test:443",
		"api.chain-ai.test:443",
		"198.51.100.77:443",
		"[2001:db8:feed::1]:443",
	} {
		act, out, reason := eng.router.DecideWithMeta(RouteRule, target, RouteMeta{})
		if act != ActionProxy || out != OutboundChain || reason != "ruleset:ai.kslr" {
			t.Fatalf("ksls CHAIN target %q = (%v, %v, %q), want (proxy, chain, ruleset:ai.kslr)", target, act, out, reason)
		}
	}
	if _, out, _ := eng.router.DecideWithMeta(RouteRule, "sub.exact.ai.test:443", RouteMeta{}); out == OutboundChain {
		t.Fatal("exact domain in KSLS must not match subdomain")
	}

	// 2. Native plain text RULE-SET
	for _, target := range []string{
		"sub.ad-block-demo.test:443",
		"exact-ad.test:443",
		"cdn.trackpixel.example.com:443",
		"203.0.113.55:443",
	} {
		if a, rsn := eng.router.DecideWithReason(RouteRule, target); a != ActionReject || rsn != "ruleset:ads.txt" {
			t.Fatalf("ads.txt target %q = (%v, %q), want (reject, ruleset:ads.txt)", target, a, rsn)
		}
	}
	if a, _ := eng.router.DecideWithReason(RouteRule, "sub.exact-ad.test:443"); a == ActionReject {
		t.Fatal("full:exact-ad.test must not reject subdomains")
	}

	// 3. PROCESS-NAME, DST-PORT & VPS rules
	if a, _, rsn := eng.router.DecideWithMeta(RouteRule, "openai.com:443", RouteMeta{ProcessName: "wechat.exe"}); a != ActionDirect || rsn != "custom:process" {
		t.Fatalf("PROCESS-NAME wechat.exe = (%v, %q), want (direct, custom:process)", a, rsn)
	}
	if a, _, rsn := eng.router.DecideWithMeta(RouteRule, "openai.com:443", RouteMeta{ProcessName: "SteamWebHelper.exe"}); a != ActionDirect || rsn != "custom:process" {
		t.Fatalf("PROCESS-NAME wildcard steam*.exe = (%v, %q), want (direct, custom:process)", a, rsn)
	}
	if a, _, rsn := eng.router.DecideWithMeta(RouteRule, "openai.com:9005", RouteMeta{}); a != ActionDirect || rsn != "custom:dst-port" {
		t.Fatalf("DST-PORT 9005 = (%v, %q), want (direct, custom:dst-port)", a, rsn)
	}
	if a, out, _ := eng.router.DecideWithMeta(RouteRule, "dl.bulk-download.test:443", RouteMeta{}); a != ActionProxy || out != OutboundVPS {
		t.Fatalf("VPS rule = (%v, %v), want (proxy, vps)", a, out)
	}

	// 4. Verify disk cache reload works offline on a fresh Engine instance.
	ts.Close()
	eng2, err := NewEngine(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()
	if a, out, _ := eng2.router.DecideWithMeta(RouteRule, "api.chain-ai.test:443", RouteMeta{}); a != ActionProxy || out != OutboundChain {
		t.Fatalf("cold restart cached .kslr rule failed: got (%v, %v)", a, out)
	}
}

func TestKSLRv3EmbeddedCategoriesRejectAndHotReloadCIDR(t *testing.T) {
	SetNoSysProxy(true)
	dir := t.TempDir()
	eng, err := NewEngine(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.SetRuleDataDir(dir)

	v4Raw := []byte{198, 51, 100, 0, 24}
	v6IP := net.ParseIP("2001:db8:cafe::").To16()
	v6Raw := append(append([]byte(nil), v6IP...), 48)

	blob, _, err := EncodeCompactRuleBundleV2(CompactRuleBundleV2Input{
		ProxySuffix:     []string{"proxy-v3.test", "ai-custom-cat.test", "stream-cat.test"},
		DirectSuffix:    []string{"direct-v3.test"},
		ProxyExact:      []string{"only-exact-proxy.test"},
		DirectExact:     []string{"only-exact-direct.test"},
		RejectSuffix:    []string{"ads-v3.test"},
		RejectExact:     []string{"pixel.only-exact-ad.test"},
		AISuffix:        []string{"ai-custom-cat.test"},
		StreamingSuffix: []string{"stream-cat.test"},
		CNIPv4Raw:       v4Raw,
		CNIPv6Raw:       v6Raw,
	})
	if err != nil {
		t.Fatalf("EncodeCompactRuleBundleV2(v3) failed: %v", err)
	}

	st, err := eng.ApplyRuleBundleBytes(blob)
	if err != nil {
		t.Fatalf("ApplyRuleBundleBytes(v3) failed: %v", err)
	}
	if st.RejectDomains != 2 {
		t.Fatalf("expected 2 reject domains in stats, got %+v", st)
	}

	// One-line embedded CATEGORY policies (zero external URLs required!)
	if err := eng.SetCustomRules([]string{
		"CATEGORY,AI,CHAIN",
		"CATEGORY,STREAMING,VPS",
		"CATEGORY,ADS,REJECT",
		"CATEGORY,TELEGRAM,CHAIN",
	}); err != nil {
		t.Fatal(err)
	}

	if a, out, rsn := eng.router.DecideWithMeta(RouteRule, "api.ai-custom-cat.test:443", RouteMeta{}); a != ActionProxy || out != OutboundChain || rsn != "category:ai" {
		t.Fatalf("CATEGORY,AI,CHAIN = (%v, %v, %q), want (proxy, chain, category:ai)", a, out, rsn)
	}
	if a, out, rsn := eng.router.DecideWithMeta(RouteRule, "chatgpt.com:443", RouteMeta{}); a != ActionProxy || out != OutboundChain || rsn != "category:ai" {
		t.Fatalf("CATEGORY,AI curated = (%v, %v, %q), want (proxy, chain, category:ai)", a, out, rsn)
	}
	if a, out, rsn := eng.router.DecideWithMeta(RouteRule, "cdn.stream-cat.test:443", RouteMeta{}); a != ActionProxy || out != OutboundVPS || rsn != "category:streaming" {
		t.Fatalf("CATEGORY,STREAMING,VPS = (%v, %v, %q), want (proxy, vps, category:streaming)", a, out, rsn)
	}
	if a, _, rsn := eng.router.DecideWithMeta(RouteRule, "sub.ads-v3.test:443", RouteMeta{}); a != ActionReject || rsn != "category:ads" {
		t.Fatalf("CATEGORY,ADS,REJECT = (%v, %q), want (reject, category:ads)", a, rsn)
	}
	if a, out, rsn := eng.router.DecideWithMeta(RouteRule, "149.154.167.51:443", RouteMeta{}); a != ActionProxy || out != OutboundChain || rsn != "category:telegram" {
		t.Fatalf("CATEGORY,TELEGRAM,CHAIN = (%v, %v, %q), want (proxy, chain, category:telegram)", a, out, rsn)
	}

	// Clear custom rules and test BlockAds toggle + exact vs suffix + hot-reloaded CN CIDRs
	_ = eng.SetCustomRules(nil)
	if a, rsn, unk := eng.router.evaluateStatic(RouteRule, "only-exact-direct.test:443"); unk || a != ActionDirect {
		t.Fatalf("exact direct = (%v, %q, unk=%v), want direct", a, rsn, unk)
	}
	if _, _, unk := eng.router.evaluateStatic(RouteRule, "sub.only-exact-direct.test:443"); !unk {
		t.Fatal("subdomain of exact-only entry must remain unknown")
	}

	if a, _, _ := eng.router.evaluateStatic(RouteRule, "sub.ads-v3.test:443"); a == ActionReject {
		t.Fatal("expected BlockAds=false by default to not reject ads-v3.test")
	}
	if err := eng.SetBlockAds(true); err != nil {
		t.Fatal(err)
	}
	if a, rsn, _ := eng.router.evaluateStatic(RouteRule, "sub.ads-v3.test:443"); a != ActionReject || rsn != "reject:ads" {
		t.Fatalf("BlockAds=true suffix = (%v, %q), want (reject, reject:ads)", a, rsn)
	}

	if a, rsn := eng.router.DecideWithReason(RouteRule, "198.51.100.88:443"); a != ActionDirect || rsn != "geoip:cn" {
		t.Fatalf("hot-reloaded CN IPv4 = (%v, %q), want (direct, geoip:cn)", a, rsn)
	}
	eng.router.SetEnableIPv6(true)
	if a, rsn := eng.router.DecideWithReason(RouteRule, "[2001:db8:cafe::1]:443"); a != ActionDirect || rsn != "geoip:cn" {
		t.Fatalf("hot-reloaded CN IPv6 = (%v, %q), want (direct, geoip:cn)", a, rsn)
	}
	if a, rsn := eng.router.DecideWithReason(RouteRule, "149.154.167.51:443"); a != ActionProxy || rsn != "proxy:telegram" {
		t.Fatalf("Telegram DC IPv4 = (%v, %q), want (proxy, proxy:telegram)", a, rsn)
	}
}

func TestSmartRouteCachePersistence(t *testing.T) {
	dir := t.TempDir()
	c1 := newSmartRouteCache(64)
	c1.EnablePersistence(dir)
	c1.Put(smartRouteEntry{
		host:     "cold-cn-site.example",
		act:      ActionDirect,
		reason:   "direct:cn-dns",
		directIP: "110.242.68.66",
	})
	c1.Put(smartRouteEntry{
		host:   "transient-timeout.example",
		act:    ActionProxy,
		reason: "proxy:tunnel-dns-timeout",
	})
	c1.SaveNow()

	c2 := newSmartRouteCache(64)
	c2.EnablePersistence(dir)
	got, ok := c2.Get("cold-cn-site.example")
	if !ok || got.act != ActionDirect || got.directIP != "110.242.68.66" {
		t.Fatalf("expected persisted direct entry to reload, got (%+v, %v)", got, ok)
	}
	if _, ok := c2.Get("transient-timeout.example"); ok {
		t.Fatal("transient timeout entry must not be persisted")
	}

	c2.Clear()
	if _, err := os.Stat(filepath.Join(dir, smartCachePersistFile)); !os.IsNotExist(err) {
		t.Fatalf("expected Clear() to remove persisted cache file, stat err=%v", err)
	}
}

func TestConfiguredChainProxyForChainRuleWhenGlobalOff(t *testing.T) {
	SetNoSysProxy(true)
	dir := t.TempDir()
	eng, err := NewEngine(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	eng.mu.Lock()
	eng.config.ResidentialNodes = []ResidentialNode{{
		ID:       "us-home-1",
		Name:     "US Home",
		Protocol: "socks5",
		Host:     "203.0.113.10",
		Port:     1080,
	}}
	eng.config.ActiveResidential = "us-home-1"
	eng.mu.Unlock()

	if active, _ := eng.activeChainProxyWithEpoch(); active.Enabled {
		t.Fatal("expected global ChainProxy to remain disabled")
	}
	cfg, _ := eng.configuredChainProxyWithEpoch()
	if !cfg.Enabled || cfg.Host != "203.0.113.10" || cfg.Port != 1080 {
		t.Fatalf("expected configuredChainProxyWithEpoch to resolve residential node, got %+v", cfg)
	}
}
