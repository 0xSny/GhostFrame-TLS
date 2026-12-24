package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func TestParseRuleLine(t *testing.T) {
	cases := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"  - 'kuaishou.com'", "kuaishou.com", true},
		{"  - '+.yximgs.com'", "yximgs.com", true},
		{"+.alibaba.com", "alibaba.com", true},
		{"domain-suffix:gifshow.com", "gifshow.com", true},
		{"full:api.kuaishou.com", "api.kuaishou.com", true},
		{"DOMAIN-SUFFIX,kwimgs.com,DIRECT", "kwimgs.com", true},
		{"server=/v3.kwaicdn.com/114.114.114.114", "v3.kwaicdn.com", true},
		{"address=/sub.example.cn/127.0.0.1", "sub.example.cn", true},
		{"# comment", "", false},
		{"payload:", "", false},
		{"+.alibaba", "", false}, // single-label TLD rejected
		{"regexp:^.*\\.cn$", "", false},
		{"keyword:google", "", false},
		{"IP-CIDR,1.2.3.0/24,DIRECT", "", false},
		{"server=/localhost/114.114.114.114", "", false},
	}

	for _, tc := range cases {
		got, ok := parseRuleLine(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Fatalf("parseRuleLine(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestParseRuleLineExDistinguishesExactAndSuffix(t *testing.T) {
	cases := []struct {
		raw       string
		want      string
		wantExact bool
		wantOK    bool
	}{
		{"+.microsoft.com", "microsoft.com", false, true},
		{"domain-suffix:gifshow.com", "gifshow.com", false, true},
		{"DOMAIN-SUFFIX,kwimgs.com,DIRECT", "kwimgs.com", false, true},
		{"server=/v3.kwaicdn.com/114.114.114.114", "v3.kwaicdn.com", false, true},
		{"full:download.microsoft.com", "download.microsoft.com", true, true},
		{"DOMAIN,api.example.com,DIRECT", "api.example.com", true, true},
		{"download.microsoft.com", "download.microsoft.com", true, true},
		{"IP-CIDR,1.2.3.0/24,DIRECT", "", false, false},
	}
	for _, tc := range cases {
		got, exact, ok := parseRuleLineEx(tc.raw)
		if ok != tc.wantOK || got != tc.want || exact != tc.wantExact {
			t.Fatalf("parseRuleLineEx(%q) = (%q, exact=%v, ok=%v), want (%q, exact=%v, ok=%v)",
				tc.raw, got, exact, ok, tc.want, tc.wantExact, tc.wantOK)
		}
	}
}

func TestPruneRedundantSubdomainsPreservesConflicts(t *testing.T) {
	set := map[string]struct{}{
		"example.com":         {},
		"a.example.com":       {}, // redundant under example.com
		"b.sub.example.com":   {}, // protected because sub.example.com is in opposite
		"c.b.sub.example.com": {}, // redundant under b.sub.example.com
	}
	opposite := map[string]struct{}{
		"sub.example.com": {},
	}

	removed := pruneRedundantSubdomains(set, opposite)
	if removed != 2 {
		t.Fatalf("expected 2 pruned subdomains, got %d (remaining: %v)", removed, set)
	}
	if _, ok := set["a.example.com"]; ok {
		t.Fatal("expected a.example.com to be pruned")
	}
	if _, ok := set["c.b.sub.example.com"]; ok {
		t.Fatal("expected c.b.sub.example.com to be pruned")
	}
	if _, ok := set["b.sub.example.com"]; !ok {
		t.Fatal("expected b.sub.example.com to be preserved across opposite intermediate parent")
	}
	if _, ok := set["example.com"]; !ok {
		t.Fatal("expected example.com to be preserved")
	}
}

func TestEncodeCNIPv4ZlibMergesAndStripsPrivate(t *testing.T) {
	lines := []string{
		"# comment",
		"1.0.1.0/24",
		"1.0.2.0/24",
		"1.0.3.0/24", // merges with 1.0.2.0/24 -> 1.0.2.0/23
		"192.168.0.0/16",
		"10.0.0.0/8",
		"127.0.0.0/8",
		"2408:8207::/32", // ignored in v4
	}
	blob, count, ranges, err := encodeCNIPv4Zlib(lines)
	if err != nil {
		t.Fatalf("encodeCNIPv4Zlib failed: %v", err)
	}
	if count == 0 || len(ranges) == 0 {
		t.Fatal("expected non-empty IPv4 output")
	}

	zr, err := zlib.NewReader(bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("zlib open failed: %v", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("zlib read failed: %v", err)
	}
	if len(raw) != count*5 {
		t.Fatalf("expected %d bytes (%d*5), got %d", count*5, count, len(raw))
	}

	var decoded []string
	for i := 0; i < count; i++ {
		off := i * 5
		ip := net.IPv4(raw[off], raw[off+1], raw[off+2], raw[off+3]).String()
		pref := raw[off+4]
		decoded = append(decoded, ip+"/"+string(rune('0'+pref/10))+string(rune('0'+pref%10)))
		if raw[off] == 192 && raw[off+1] == 168 {
			t.Fatal("private 192.168.0.0/16 should have been stripped")
		}
		if raw[off] == 10 {
			t.Fatal("private 10.0.0.0/8 should have been stripped")
		}
	}

	// Verify 1.0.2.0/24 + 1.0.3.0/24 merged into 1.0.2.0/23
	foundMerged23 := false
	for i := 0; i < count; i++ {
		off := i * 5
		u := binary.BigEndian.Uint32(raw[off : off+4])
		if u == 0x01000200 && raw[off+4] == 23 {
			foundMerged23 = true
			break
		}
	}
	if !foundMerged23 {
		t.Fatalf("expected 1.0.2.0/23 in canonicalized output, got %v", decoded)
	}
}

func TestEncodeCNIPv6ZlibDedupsAndStripsReserved(t *testing.T) {
	lines := []string{
		"2408:8207::/32",
		"2408:8207:1::/48", // covered by 2408:8207::/32
		"::1/128",
		"fe80::/10",
		"fc00::/7",
		"1.0.1.0/24", // ignored in v6
	}
	blob, count, entries, err := encodeCNIPv6Zlib(lines)
	if err != nil {
		t.Fatalf("encodeCNIPv6Zlib failed: %v", err)
	}
	if count != 1 || len(entries) != 1 {
		t.Fatalf("expected exactly 1 kept IPv6 CIDR (2408:8207::/32), got count=%d", count)
	}

	zr, err := zlib.NewReader(bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("zlib open failed: %v", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("zlib read failed: %v", err)
	}
	if len(raw) != 17 {
		t.Fatalf("expected 17 bytes, got %d", len(raw))
	}
	if raw[16] != 32 {
		t.Fatalf("expected /32 prefix, got /%d", raw[16])
	}
}
