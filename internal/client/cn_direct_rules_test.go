package client

import (
	"encoding/binary"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// A narrower Direct entry in the compact bundle must win over a broader Proxy parent
// (e.g. cn.bing.com Direct under bing.com Proxy), while siblings keep the parent's action.
func TestCompactBundleMostSpecificSuffixWins(t *testing.T) {
	r := NewRouter()
	if r.compact.Load() == nil {
		t.Skip("no embedded compact bundle")
	}
	cases := []struct {
		host string
		want RouteAction
	}{
		{"cn.bing.com", ActionDirect},
		{"www.cn.bing.com", ActionDirect},
		{"bing.com", ActionProxy},
		{"www.bing.com", ActionProxy},
		{"download.microsoft.com", ActionDirect},
		{"login.microsoft.com", ActionProxy},
	}
	for _, c := range cases {
		act, reason, unknown := r.evaluateStatic(RouteRule, net.JoinHostPort(c.host, "443"))
		if unknown || act != c.want {
			t.Errorf("%s: got %v (%s, unknown=%v), want %v", c.host, act, reason, unknown, c.want)
		}
	}
}

func TestCuratedMapsMostSpecificSuffixWins(t *testing.T) {
	proxyM := map[string]string{"example.com": "proxy:test", "a.cn-site.com": "proxy:sub"}
	directM := map[string]string{"cdn.example.com": "direct:sub", "cn-site.com": "direct:test"}
	cases := []struct {
		host    string
		wantAct RouteAction
		wantTag string
	}{
		{"x.cdn.example.com", ActionDirect, "direct:sub"},
		{"www.example.com", ActionProxy, "proxy:test"},
		{"b.a.cn-site.com", ActionProxy, "proxy:sub"},
		{"www.cn-site.com", ActionDirect, "direct:test"},
	}
	for _, c := range cases {
		act, tag, ok := lookupSuffixMapsMostSpecific(c.host, proxyM, directM)
		if !ok || act != c.wantAct || tag != c.wantTag {
			t.Errorf("%s: got %v/%s ok=%v, want %v/%s", c.host, act, tag, ok, c.wantAct, c.wantTag)
		}
	}
	if _, _, ok := lookupSuffixMapsMostSpecific("other.org", proxyM, directM); ok {
		t.Error("unexpected match for other.org")
	}
}

func linearContainsIPv6(ranges []ipv6Range, ip16 net.IP) bool {
	for _, n := range ranges {
		if n.contains(ip16) {
			return true
		}
	}
	return false
}

// The binary-searched span table must agree exactly with the original linear prefix scan.
func TestCNIPv6SpansMatchLinearScan(t *testing.T) {
	ranges := appendBuiltinCNIPv6Ranges(nil)
	if len(ranges) == 0 {
		t.Skip("no embedded CN IPv6 table")
	}
	spans := buildIPv6Spans(append([]ipv6Range(nil), ranges...))
	probe := func(ip net.IP) {
		ip16 := ip.To16()
		if got, want := containsIPv6(spans, ip16), linearContainsIPv6(ranges, ip16); got != want {
			t.Fatalf("%s: spans=%v linear=%v", ip, got, want)
		}
	}
	for _, s := range []string{"2400:3200::1", "2402:4e00::", "240e::1", "2408:8000::1", "2001:4860:4860::8888", "2606:4700::1111", "::1"} {
		probe(net.ParseIP(s))
	}
	rng := rand.New(rand.NewSource(1))
	for _, r := range ranges { // range edges and just outside them
		lo := make(net.IP, 16)
		binary.BigEndian.PutUint64(lo[0:8], r.netHi)
		binary.BigEndian.PutUint64(lo[8:16], r.netLo)
		hi := make(net.IP, 16)
		binary.BigEndian.PutUint64(hi[0:8], r.netHi|^r.maskHi)
		binary.BigEndian.PutUint64(hi[8:16], r.netLo|^r.maskLo)
		probe(lo)
		probe(hi)
		after := append(net.IP(nil), hi...)
		for i := 15; i >= 0; i-- {
			after[i]++
			if after[i] != 0 {
				break
			}
		}
		probe(after)
	}
	for i := 0; i < 20000; i++ {
		ip := make(net.IP, 16)
		binary.BigEndian.PutUint64(ip[0:8], 0x2400000000000000|rng.Uint64()>>8)
		binary.BigEndian.PutUint64(ip[8:16], rng.Uint64())
		probe(ip)
	}
}

func BenchmarkCNIPv6Lookup(b *testing.B) {
	ranges := appendBuiltinCNIPv6Ranges(nil)
	spans := buildIPv6Spans(append([]ipv6Range(nil), ranges...))
	ip := net.ParseIP("2606:4700::1111").To16() // overseas: worst case for the linear scan
	b.Run("linear", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			linearContainsIPv6(ranges, ip)
		}
	})
	b.Run("spans", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			containsIPv6(spans, ip)
		}
	})
}

// Runtime custom-rule updates must keep (and re-read) rules from rules.txt next to the config.
func TestSetCustomRulesKeepsRulesTxt(t *testing.T) {
	SetNoSysProxy(true)
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,file-rule.test,DIRECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	check := func(host string, want RouteAction, wantTag string) {
		t.Helper()
		act, reason, _ := eng.router.evaluateStatic(RouteRule, net.JoinHostPort(host, "443"))
		if act != want || reason != wantTag {
			t.Fatalf("%s: got %v/%s, want %v/%s", host, act, reason, want, wantTag)
		}
	}
	check("www.file-rule.test", ActionDirect, "custom:domain-suffix")

	if err := eng.SetCustomRules([]string{"DOMAIN,ui-rule.test,REJECT"}); err != nil {
		t.Fatal(err)
	}
	check("www.file-rule.test", ActionDirect, "custom:domain-suffix")
	check("ui-rule.test", ActionReject, "custom:domain")

	// Edits to rules.txt are picked up on the next runtime update.
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,file-rule.test,PROXY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := eng.AppendCustomRule("DOMAIN,another.test,DIRECT"); err != nil {
		t.Fatal(err)
	}
	check("www.file-rule.test", ActionProxy, "custom:domain-suffix")
	check("another.test", ActionDirect, "custom:domain")
}
