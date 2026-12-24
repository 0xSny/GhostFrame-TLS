package client

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"
)

// buildTestSRSBinary encodes a valid sing-box v2 .srs binary rule-set (LOUDS succinct domain trie +
// IPSet + keyword + port + process_name) for deterministic offline testing.
func buildTestSRSBinary(t *testing.T, exactDomains, suffixDomains, keywords []string, v4CIDRs []string, ports []uint16, procs []string) []byte {
	t.Helper()

	var body bytes.Buffer
	var ubuf [binary.MaxVarintLen64]byte
	writeUV := func(v uint64) {
		n := binary.PutUvarint(ubuf[:], v)
		body.Write(ubuf[:n])
	}
	writeStrings := func(itemType uint8, list []string) {
		body.WriteByte(itemType)
		writeUV(uint64(len(list)))
		for _, s := range list {
			writeUV(uint64(len(s)))
			body.WriteString(s)
		}
	}

	// 1 default rule
	writeUV(1)
	body.WriteByte(0) // DefaultRule

	if len(exactDomains) > 0 || len(suffixDomains) > 0 {
		body.WriteByte(srsItemDomain)
		keys := make([]string, 0, len(exactDomains)+len(suffixDomains))
		for _, d := range exactDomains {
			keys = append(keys, srsReverseDomain(d))
		}
		for _, d := range suffixDomains {
			keys = append(keys, srsReverseDomain(string(srsRootLabel)+d))
		}
		sort.Strings(keys)
		keys = slices.Compact(keys)
		leaves, bm, labels := buildTestSuccinctSet(keys)

		body.WriteByte(0) // succinct version byte
		writeUV(uint64(len(leaves)))
		_ = binary.Write(&body, binary.BigEndian, leaves)
		writeUV(uint64(len(bm)))
		_ = binary.Write(&body, binary.BigEndian, bm)
		writeUV(uint64(len(labels)))
		body.Write(labels)
	}

	if len(keywords) > 0 {
		writeStrings(srsItemDomainKeyword, keywords)
	}

	if len(v4CIDRs) > 0 {
		body.WriteByte(srsItemIPCIDR)
		body.WriteByte(1) // ipset version
		_ = binary.Write(&body, binary.BigEndian, uint64(len(v4CIDRs)))
		for _, c := range v4CIDRs {
			_, ipNet, err := net.ParseCIDR(c)
			if err != nil {
				t.Fatalf("bad cidr %q: %v", c, err)
			}
			ip4 := ipNet.IP.To4()
			lo := binary.BigEndian.Uint32(ip4)
			mask := binary.BigEndian.Uint32(ipNet.Mask)
			hi := lo | ^mask
			var loB, hiB [4]byte
			binary.BigEndian.PutUint32(loB[:], lo)
			binary.BigEndian.PutUint32(hiB[:], hi)
			writeUV(4)
			body.Write(loB[:])
			writeUV(4)
			body.Write(hiB[:])
		}
	}

	if len(ports) > 0 {
		body.WriteByte(srsItemPort)
		writeUV(uint64(len(ports)))
		_ = binary.Write(&body, binary.BigEndian, ports)
	}

	if len(procs) > 0 {
		writeStrings(srsItemProcessName, procs)
	}

	body.WriteByte(srsItemFinal)
	body.WriteByte(0) // invert=false

	var out bytes.Buffer
	out.Write([]byte{'S', 'R', 'S', 2})
	zw, _ := zlib.NewWriterLevel(&out, zlib.BestCompression)
	_, _ = zw.Write(body.Bytes())
	_ = zw.Close()
	return out.Bytes()
}

func buildTestSuccinctSet(keys []string) (leaves, labelBitmap []uint64, labels []byte) {
	setBit := func(bm *[]uint64, i int) {
		for i>>6 >= len(*bm) {
			*bm = append(*bm, 0)
		}
		(*bm)[i>>6] |= 1 << uint(i&63)
	}
	lIdx := 0
	type qElt struct{ s, e, col int }
	queue := []qElt{{0, len(keys), 0}}
	for i := 0; i < len(queue); i++ {
		elt := queue[i]
		if elt.s < elt.e && elt.col == len(keys[elt.s]) {
			elt.s++
			setBit(&leaves, i)
		}
		for j := elt.s; j < elt.e; {
			frm := j
			for ; j < elt.e && keys[j][elt.col] == keys[frm][elt.col]; j++ {
			}
			queue = append(queue, qElt{frm, j, elt.col + 1})
			labels = append(labels, keys[frm][elt.col])
			lIdx++
		}
		setBit(&labelBitmap, lIdx)
		lIdx++
	}
	return leaves, labelBitmap, labels
}

func TestSRSBinaryRuleSetDecodingAndMatching(t *testing.T) {
	srsDomainBytes := buildTestSRSBinary(t,
		[]string{"exact.ai.test"},
		[]string{"openai-lab.test"},
		[]string{"special-kw"},
		nil, nil, nil,
	)
	cs, err := CompileRuleSetBytes("test-ai.srs", srsDomainBytes, time.Now().Unix())
	if err != nil {
		t.Fatalf("CompileRuleSetBytes(.srs) failed: %v", err)
	}
	if cs.Format != "srs" || cs.EntryCount < 3 {
		t.Fatalf("unexpected srs compiled metadata: format=%s entries=%d", cs.Format, cs.EntryCount)
	}
	if !cs.Match("exact.ai.test", nil, 443, "") {
		t.Fatal("expected exact.ai.test to match")
	}
	if cs.Match("sub.exact.ai.test", nil, 443, "") {
		t.Fatal("exact domain must not match subdomain")
	}
	if !cs.Match("openai-lab.test", nil, 443, "") || !cs.Match("api.openai-lab.test", nil, 443, "") {
		t.Fatal("expected suffix openai-lab.test to match root and subdomain")
	}
	if !cs.Match("foo-special-kw-bar.org", nil, 443, "") {
		t.Fatal("expected keyword special-kw to match")
	}
	if cs.Match("unrelated.example.org", nil, 443, "") {
		t.Fatal("unexpected match for unrelated domain")
	}

	// Test IP-CIDR + Port + ProcessName .srs rule
	srsIPBytes := buildTestSRSBinary(t, nil, nil, nil, []string{"198.51.100.0/24"}, []uint16{8443}, []string{"cursor.exe"})
	csIP, err := CompileRuleSetBytes("test-ip.srs", srsIPBytes, time.Now().Unix())
	if err != nil {
		t.Fatalf("CompileRuleSetBytes(ip .srs) failed: %v", err)
	}
	if !csIP.Match("", net.ParseIP("198.51.100.77"), 8443, "cursor.exe") {
		t.Fatal("expected combined IP+Port+ProcessName .srs rule to match")
	}
	if csIP.Match("", net.ParseIP("198.51.100.77"), 443, "cursor.exe") {
		t.Fatal("expected port mismatch to reject combined .srs rule")
	}
}

func TestTextRuleSetMultiFormatAndRemoteCaching(t *testing.T) {
	SetNoSysProxy(true)
	dir := t.TempDir()

	// Serve both Clash/Surge .list and sing-box .srs over local HTTP server.
	srsPayload := buildTestSRSBinary(t, nil, []string{"chain-ai.test"}, nil, nil, nil, nil)
	listPayload := []byte(`
# Mixed community rule-set (Clash YAML + Surge CSV + AdGuard + hosts + CIDR)
payload:
  - '+.ad-block-demo.test'
  - 'full:exact-ad.test'
DOMAIN-KEYWORD,trackpixel
||abp-tracker.test^
0.0.0.0 hosts-ad.test
IP-CIDR,203.0.113.0/24
`)

	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/ai.srs":
			_, _ = w.Write(srsPayload)
		case "/ads.list":
			_, _ = w.Write(listPayload)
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
		"RULE-SET," + ts.URL + "/ai.srs,CHAIN",
		"RULE-SET," + ts.URL + "/ads.list,REJECT",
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
	if rerr != nil || refreshed != 2 || entries < 5 {
		t.Fatalf("RefreshRuleSets = (%d, %d, %v), want (2, >=5, nil)", refreshed, entries, rerr)
	}

	// 1. Remote .srs RULE-SET routes to CHAIN outbound policy
	act, out, reason := eng.router.DecideWithMeta(RouteRule, "api.chain-ai.test:443", RouteMeta{})
	if act != ActionProxy || out != OutboundChain || reason != "ruleset:ai.srs" {
		t.Fatalf("srs CHAIN rule = (%v, %v, %q), want (proxy, chain, ruleset:ai.srs)", act, out, reason)
	}

	// 2. Remote .list RULE-SET matches Clash suffix, full exact, keyword, AdGuard, hosts, IP-CIDR
	for _, target := range []string{
		"sub.ad-block-demo.test:443",
		"exact-ad.test:443",
		"cdn.trackpixel.example.com:443",
		"x.abp-tracker.test:443",
		"hosts-ad.test:443",
		"203.0.113.55:443",
	} {
		if a, rsn := eng.router.DecideWithReason(RouteRule, target); a != ActionReject || rsn != "ruleset:ads.list" {
			t.Fatalf("ads.list target %q = (%v, %q), want (reject, ruleset:ads.list)", target, a, rsn)
		}
	}
	if a, _ := eng.router.DecideWithReason(RouteRule, "sub.exact-ad.test:443"); a == ActionReject {
		t.Fatal("full:exact-ad.test must not reject subdomains")
	}

	// 3. PROCESS-NAME & DST-PORT & VPS rules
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
		t.Fatalf("cold restart cached .srs rule failed: got (%v, %v)", a, out)
	}
}

func TestKSLRv2ExactRejectAndHotReloadCIDR(t *testing.T) {
	SetNoSysProxy(true)
	dir := t.TempDir()
	eng, err := NewEngine(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.SetRuleDataDir(dir)

	// Pack a synthetic CN IPv4 CIDR (198.51.100.0/24) and CN IPv6 CIDR (2001:db8:cafe::/48)
	v4Raw := []byte{198, 51, 100, 0, 24}
	v6IP := net.ParseIP("2001:db8:cafe::").To16()
	v6Raw := append(append([]byte(nil), v6IP...), 48)

	blob, _, err := EncodeCompactRuleBundleV2(CompactRuleBundleV2Input{
		ProxySuffix:  []string{"proxy-v2.test"},
		DirectSuffix: []string{"direct-v2.test"},
		ProxyExact:   []string{"only-exact-proxy.test"},
		DirectExact:  []string{"only-exact-direct.test"},
		RejectSuffix: []string{"ads-v2.test"},
		RejectExact:  []string{"pixel.only-exact-ad.test"},
		CNIPv4Raw:    v4Raw,
		CNIPv6Raw:    v6Raw,
	})
	if err != nil {
		t.Fatalf("EncodeCompactRuleBundleV2 failed: %v", err)
	}

	st, err := eng.ApplyRuleBundleBytes(blob)
	if err != nil {
		t.Fatalf("ApplyRuleBundleBytes(v2) failed: %v", err)
	}
	if st.RejectDomains != 2 {
		t.Fatalf("expected 2 reject domains in stats, got %+v", st)
	}

	// Exact vs suffix check
	if a, rsn, unk := eng.router.evaluateStatic(RouteRule, "only-exact-direct.test:443"); unk || a != ActionDirect {
		t.Fatalf("exact direct = (%v, %q, unk=%v), want direct", a, rsn, unk)
	}
	if _, _, unk := eng.router.evaluateStatic(RouteRule, "sub.only-exact-direct.test:443"); !unk {
		t.Fatal("subdomain of exact-only entry must remain unknown")
	}

	// Ad blocking toggle: off by default, on blocks Reject tables
	if a, _, _ := eng.router.evaluateStatic(RouteRule, "sub.ads-v2.test:443"); a == ActionReject {
		t.Fatal("expected BlockAds=false by default to not reject ads-v2.test")
	}
	if err := eng.SetBlockAds(true); err != nil {
		t.Fatal(err)
	}
	if a, rsn, _ := eng.router.evaluateStatic(RouteRule, "sub.ads-v2.test:443"); a != ActionReject || rsn != "reject:ads" {
		t.Fatalf("BlockAds=true suffix = (%v, %q), want (reject, reject:ads)", a, rsn)
	}
	if a, rsn, _ := eng.router.evaluateStatic(RouteRule, "pixel.only-exact-ad.test:443"); a != ActionReject || rsn != "reject:ads" {
		t.Fatalf("BlockAds=true exact = (%v, %q), want (reject, reject:ads)", a, rsn)
	}

	// Hot-reloaded CN IPv4 & IPv6 CIDRs from KSLR v2 bundle
	if a, rsn := eng.router.DecideWithReason(RouteRule, "198.51.100.88:443"); a != ActionDirect || rsn != "geoip:cn" {
		t.Fatalf("hot-reloaded CN IPv4 = (%v, %q), want (direct, geoip:cn)", a, rsn)
	}
	eng.router.SetEnableIPv6(true)
	if a, rsn := eng.router.DecideWithReason(RouteRule, "[2001:db8:cafe::1]:443"); a != ActionDirect || rsn != "geoip:cn" {
		t.Fatalf("hot-reloaded CN IPv6 = (%v, %q), want (direct, geoip:cn)", a, rsn)
	}

	// Builtin Telegram DC IP classification
	if a, rsn := eng.router.DecideWithReason(RouteRule, "149.154.167.51:443"); a != ActionProxy || rsn != "proxy:telegram" {
		t.Fatalf("Telegram DC IPv4 = (%v, %q), want (proxy, proxy:telegram)", a, rsn)
	}
	if a, rsn := eng.router.DecideWithReason(RouteRule, "[2001:b28:f23d:f001::a]:443"); a != ActionProxy || rsn != "proxy:telegram" {
		t.Fatalf("Telegram DC IPv6 = (%v, %q), want (proxy, proxy:telegram)", a, rsn)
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

	// Configure a residential node while keeping global ChainProxy disabled.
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

func TestRealSRSFilesWhenProvided(t *testing.T) {
	dir := os.Getenv("KSL_VERIFY_SRS_DIR")
	if dir == "" {
		t.Skip("set KSL_VERIFY_SRS_DIR to verify real-world .srs files")
	}
	openaiRaw, err := os.ReadFile(filepath.Join(dir, "openai.srs"))
	if err != nil {
		t.Fatal(err)
	}
	csOpenAI, err := CompileRuleSetBytes("openai.srs", openaiRaw, 0)
	if err != nil {
		t.Fatalf("decode real openai.srs failed: %v", err)
	}
	if !csOpenAI.Match("api.openai.com", nil, 443, "") || !csOpenAI.Match("chatgpt.com", nil, 443, "") {
		t.Fatalf("real openai.srs did not match api.openai.com / chatgpt.com (entries=%d)", csOpenAI.EntryCount)
	}
	if csOpenAI.Match("www.baidu.com", nil, 443, "") {
		t.Fatal("real openai.srs falsely matched www.baidu.com")
	}

	tgRaw, err := os.ReadFile(filepath.Join(dir, "telegram.srs"))
	if err != nil {
		t.Fatal(err)
	}
	csTG, err := CompileRuleSetBytes("telegram.srs", tgRaw, 0)
	if err != nil {
		t.Fatalf("decode real telegram.srs failed: %v", err)
	}
	if !csTG.Match("", net.ParseIP("149.154.167.51"), 443, "") {
		t.Fatalf("real telegram.srs did not match 149.154.167.51 (entries=%d)", csTG.EntryCount)
	}
	if csTG.Match("", net.ParseIP("223.5.5.5"), 443, "") {
		t.Fatal("real telegram.srs falsely matched 223.5.5.5")
	}
	t.Logf("Verified real MetaCubeX .srs: openai=%d entries, telegram=%d entries", csOpenAI.EntryCount, csTG.EntryCount)
}
