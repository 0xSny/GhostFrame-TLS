package sni

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestPoolHasNoMajorVendorDefaultsAndCoversFourRegions(t *testing.T) {
	pool := LoadPool("")
	for _, reg := range OrderedRegions {
		if len(pool[reg]) < 5 {
			t.Fatalf("region %s expected >= 5 candidates, got %d", reg, len(pool[reg]))
		}
	}
	for _, c := range FlattenPool(pool) {
		if c.Domain == "www.microsoft.com" || c.Domain == "www.apple.com" || c.Domain == "www.cloudflare.com" {
			t.Fatalf("prohibited centralized CDN/vendor default found in pool: %s", c.Domain)
		}
	}
}

func TestProbeFiltersCDNAndSelfIPAndSelectsTopK(t *testing.T) {
	selfIP := "198.51.100.10"
	obsMap := map[string]ProbeObservation{
		"self.example": {
			IPs:         []net.IP{net.ParseIP(selfIP)},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "Let's Encrypt",
			HandshakeRT: 3 * time.Millisecond,
		},
		"cdn-cf.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.34")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "Google Trust Services",
			Headers:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"88abc-NRT"}},
			HandshakeRT: 4 * time.Millisecond,
		},
		"cdn-fastly.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.35")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "GlobalSign",
			Headers:     http.Header{"X-Served-By": []string{"cache-nrt-fastly"}},
			HandshakeRT: 5 * time.Millisecond,
		},
		"tls12-only.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.36")},
			TLSVersion:  tls.VersionTLS12,
			ALPN:        "http/1.1",
			HandshakeRT: 5 * time.Millisecond,
		},
		"ftp.jaist.ac.jp": {
			IPs:         []net.IP{net.ParseIP("150.65.7.130")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "National Institute of Informatics",
			Headers:     http.Header{"Server": []string{"Apache"}},
			HandshakeRT: 6 * time.Millisecond,
		},
		"ftp.riken.jp": {
			IPs:         []net.IP{net.ParseIP("134.160.38.1")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "Let's Encrypt",
			Headers:     http.Header{"Server": []string{"nginx"}},
			HandshakeRT: 11 * time.Millisecond,
		},
		"slow-univ.example": {
			IPs:         []net.IP{net.ParseIP("130.1.1.1")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "DigiCert",
			Headers:     http.Header{"Server": []string{"nginx"}},
			HandshakeRT: 75 * time.Millisecond,
		},
	}

	cands := []Candidate{
		{Region: "JP", Domain: "self.example"},
		{Region: "JP", Domain: "cdn-cf.example"},
		{Region: "JP", Domain: "cdn-fastly.example"},
		{Region: "JP", Domain: "tls12-only.example"},
		{Region: "APAC-JP-KR", Domain: "ftp.jaist.ac.jp"},
		{Region: "APAC-JP-KR", Domain: "ftp.riken.jp"},
		{Region: "EU", Domain: "slow-univ.example"},
	}

	results := ProbeAll(context.Background(), cands, ProbeOptions{
		SelfPublicIP: selfIP,
		ObserveFn: func(_ context.Context, d string) ProbeObservation {
			return obsMap[d]
		},
	})

	sorted := QualifiedSorted(results)
	if len(sorted) != 3 {
		t.Fatalf("expected exactly 3 qualified non-CDN origins, got %d: %+v", len(sorted), sorted)
	}
	if sorted[0].Domain != "ftp.jaist.ac.jp" || sorted[2].Domain != "slow-univ.example" || !sorted[2].LatencyWarn {
		t.Fatalf("unexpected sorted order or latency warning: %+v", sorted)
	}

	// Ensure SelectTopKRandom picks within Top-2 when k=2
	for i := 0; i < 10; i++ {
		pick, err := SelectTopKRandom(results, 2)
		if err != nil {
			t.Fatal(err)
		}
		if pick.Domain != "ftp.jaist.ac.jp" && pick.Domain != "ftp.riken.jp" {
			t.Fatalf("expected top-2 pick, got %s", pick.Domain)
		}
	}
}

func TestSelectNearestLowestLatencyPrefersNearbyCluster(t *testing.T) {
	results := []ProbeResult{
		{Region: "EU", Domain: "ftp.fau.de", Qualified: true, HandshakeRTT: 145 * time.Millisecond},
		{Region: "APAC-JP-KR", Domain: "ftp.jaist.ac.jp", Qualified: true, HandshakeRTT: 118 * time.Millisecond},
		{Region: "NA", Domain: "mirrors.ocf.berkeley.edu", Qualified: true, HandshakeRTT: 9 * time.Millisecond},
		{Region: "NA", Domain: "mirror.arizona.edu", Qualified: true, HandshakeRTT: 16 * time.Millisecond},
		{Region: "NA", Domain: "mirrors.mit.edu", Qualified: true, HandshakeRTT: 62 * time.Millisecond},
	}

	for i := 0; i < 30; i++ {
		pick, err := SelectNearestLowestLatency(results)
		if err != nil {
			t.Fatal(err)
		}
		if pick.Domain != "mirrors.ocf.berkeley.edu" && pick.Domain != "mirror.arizona.edu" {
			t.Fatalf("expected nearby low-latency NA cluster (<=21ms), got %s (%v)", pick.Domain, pick.HandshakeRTT)
		}
	}

	// Verify FlattenPool has verified non-CDN entries, zero duplicates, and interleaves all regions round-robin.
	pool := LoadPool("")
	flat := FlattenPool(pool)
	if len(flat) < 275 {
		t.Fatalf("expected cleaned pool to have >=275 candidates, got %d", len(flat))
	}
	if len(pool["NA-WEST"]) < 90 {
		t.Fatalf("expected NA-WEST pool to have >=90 verified US-West/CA-West candidates, got %d", len(pool["NA-WEST"]))
	}
	if len(pool["APAC-JP-KR"]) < 60 {
		t.Fatalf("expected APAC-JP-KR pool to have >=60 verified JP/KR candidates, got %d", len(pool["APAC-JP-KR"]))
	}
	if len(pool["APAC-SG-HK"]) < 40 {
		t.Fatalf("expected APAC-SG-HK pool to have >=40 verified pure East Asia HK/TW candidates, got %d", len(pool["APAC-SG-HK"]))
	}
	if len(pool["EU"]) < 70 {
		t.Fatalf("expected EU pool to have >=70 verified EU candidates, got %d", len(pool["EU"]))
	}
	for _, d := range pool["APAC-SG-HK"] {
		if len(d) >= 3 && d[len(d)-3:] == ".sg" {
			t.Fatalf("unexpected SEA/Singapore domain %q in pure East Asia HK/TW pool", d)
		}
	}
	seenDomains := make(map[string]string, len(flat))
	for _, c := range flat {
		if prev, dup := seenDomains[c.Domain]; dup {
			t.Fatalf("duplicate domain %s found in regions %s and %s", c.Domain, prev, c.Region)
		}
		seenDomains[c.Domain] = c.Region
	}
	seenFirstWave := make(map[string]bool)
	for i := 0; i < len(OrderedRegions); i++ {
		seenFirstWave[flat[i].Region] = true
	}
	if len(seenFirstWave) != len(OrderedRegions) {
		t.Fatalf("expected first %d candidates to cover all regions round-robin, got %+v", len(OrderedRegions), flat[:len(OrderedRegions)])
	}
	sampled := SamplePerRegion(pool, 16)
	if len(sampled) != len(OrderedRegions)*16 {
		t.Fatalf("expected SamplePerRegion(16) to yield %d candidates, got %d", len(OrderedRegions)*16, len(sampled))
	}
}

func TestSelectSNIExcluding(t *testing.T) {
	results := []ProbeResult{
		{Region: "NA-WEST", Domain: "www.marinwater.org", Qualified: true, HandshakeRTT: 10 * time.Millisecond},
		{Region: "NA-WEST", Domain: "mirror.arizona.edu", Qualified: true, HandshakeRTT: 18 * time.Millisecond},
	}
	pick, err := selectSNIExcluding(results, "www.marinwater.org")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pick.Domain != "mirror.arizona.edu" {
		t.Fatalf("expected mirror.arizona.edu when excluding current SNI, got %q", pick.Domain)
	}

	onlyOne := []ProbeResult{
		{Region: "NA-WEST", Domain: "www.marinwater.org", Qualified: true, HandshakeRTT: 10 * time.Millisecond},
	}
	fallbackPick, err := selectSNIExcluding(onlyOne, "www.marinwater.org")
	if err != nil {
		t.Fatalf("expected fallback when only excluded domain qualifies: %v", err)
	}
	if fallbackPick.Domain != "www.marinwater.org" {
		t.Fatalf("expected fallback www.marinwater.org, got %q", fallbackPick.Domain)
	}
}

func TestDetectCDNExpandedHeadersAndPreservesSelfHostedVarnish(t *testing.T) {
	obsMap := map[string]ProbeObservation{
		"cf.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.1")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Headers:     http.Header{"X-Amz-Cf-Id": []string{"abc123"}},
			HandshakeRT: 10 * time.Millisecond,
		},
		"azurefd.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.2")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Headers:     http.Header{"X-Azure-Ref": []string{"ref123"}},
			HandshakeRT: 10 * time.Millisecond,
		},
		"bunny.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.3")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Headers:     http.Header{"Server": []string{"BunnyCDN-DE1-756"}},
			HandshakeRT: 10 * time.Millisecond,
		},
		"vercel.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.4")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Headers:     http.Header{"X-Vercel-Id": []string{"sfo1::xyz"}},
			HandshakeRT: 10 * time.Millisecond,
		},
		"imperva.example": {
			IPs:         []net.IP{net.ParseIP("93.184.216.5")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Headers:     http.Header{"X-Iinfo": []string{"12-3456"}},
			HandshakeRT: 10 * time.Millisecond,
		},
		"varnish-origin.example": {
			IPs:         []net.IP{net.ParseIP("130.1.2.3")},
			TLSVersion:  tls.VersionTLS13,
			ALPN:        "h2",
			Issuer:      "Let's Encrypt",
			Headers:     http.Header{"Server": []string{"Apache"}, "Via": []string{"1.1 varnish"}},
			HandshakeRT: 12 * time.Millisecond,
		},
	}

	cands := []Candidate{
		{Region: "NA-WEST", Domain: "cf.example"},
		{Region: "NA-WEST", Domain: "azurefd.example"},
		{Region: "EU", Domain: "bunny.example"},
		{Region: "NA-WEST", Domain: "vercel.example"},
		{Region: "NA-WEST", Domain: "imperva.example"},
		{Region: "EU", Domain: "varnish-origin.example"},
	}

	results := ProbeAll(context.Background(), cands, ProbeOptions{
		ObserveFn: func(_ context.Context, d string) ProbeObservation {
			return obsMap[d]
		},
	})
	for _, r := range results {
		if r.Domain == "varnish-origin.example" {
			if !r.Qualified || r.CDNDetected {
				t.Fatalf("expected self-hosted varnish origin to qualify without CDN false positive, got %+v", r)
			}
			continue
		}
		if r.Qualified || !r.CDNDetected {
			t.Fatalf("expected %s to be rejected as CDN, got %+v", r.Domain, r)
		}
	}
}
