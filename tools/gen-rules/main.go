// Command gen-rules aggregates multi-source domain rules (Loyalsoldier/clash-rules,
// MetaCubeX/meta-rules-dat, felixonmars/dnsmasq-china-list) and domestic IPv4/IPv6
// CIDRs (MetaCubeX geoip/cn + gaoyifan/china-operator-ip), merges Kestrel curated
// direct/proxy/leak-check/DoH guard sets, prunes redundant subdomains within RAM
// budget, and writes compressed rules_bundle.zlib, cn_ipv4.zlib, and cn_ipv6.zlib.
package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"ghostframe/internal/client"
)

const (
	defaultDirectURLs = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-cn.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google-cn.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/microsoft@cn.list," +
		"https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf"

	defaultProxyURLs = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/proxy.txt," +
		"https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/gfw.txt," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.list"

	defaultRejectURLs = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.list"

	defaultAIURLs = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/anthropic.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.list"

	defaultStreamingURLs = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/netflix.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/disney.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/youtube.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/tiktok.list," +
		"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/spotify.list"

	defaultCIDRURLs = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list," +
		"https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt," +
		"https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"

	maxPrunedBundleEntries = 205000
	minPrunedBundleEntries = 105000
	targetPrunedMaxEntries = 200000
	maxRejectEntries       = 60000
)

// extraCNIPv4CIDRs intentionally avoids overly broad /10 or /11 cloud allocations (such as
// 8.128.0.0/10, 43.128.0.0/10, 47.96.0.0/11) because those contain overseas HK/SG/JP/US cloud
// nodes. Regional accuracy is delegated to MetaCubeX geoip/cn + gaoyifan/china-operator-ip.
var extraCNIPv4CIDRs = []string{}

var excludedIPv4CIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

var excludedIPv6CIDRs = []string{
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

func fetchLines(cli *http.Client, url string) ([]string, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(1<<uint(attempt)) * time.Second)
		} else {
			time.Sleep(250 * time.Millisecond)
		}
		lines, retryable, err := fetchLinesOnce(cli, url)
		if err == nil {
			return lines, nil
		}
		lastErr = err
		if !retryable {
			break
		}
	}
	return nil, lastErr
}

func fetchLinesOnce(cli *http.Client, url string) ([]string, bool, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "Kestrel-GenRules/2.0")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, retryable, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	var out []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 64<<20))
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, true, err
	}
	return out, false, nil
}

func parseRuleLine(raw string) (string, bool) {
	d, _, ok := parseRuleLineEx(raw)
	return d, ok
}

// parseRuleLineEx extracts a normalized domain and distinguishes exact matches (full:, DOMAIN,
// or bare non-prefixed Clash/geosite entries) from suffix matches (+., ., domain-suffix:, dnsmasq).
func parseRuleLineEx(raw string) (domain string, isExact bool, ok bool) {
	ln := strings.TrimSpace(raw)
	if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "payload:") {
		return "", false, false
	}
	if strings.HasPrefix(ln, "server=/") || strings.HasPrefix(ln, "address=/") {
		parts := strings.Split(ln, "/")
		if len(parts) < 3 {
			return "", false, false
		}
		ln = parts[1]
	} else {
		ln = strings.TrimPrefix(ln, "- ")
		ln = strings.TrimSpace(ln)
		ln = strings.Trim(ln, "'\"")
		if strings.HasPrefix(ln, "regexp:") || strings.HasPrefix(ln, "keyword:") || strings.HasPrefix(ln, "ip-cidr") {
			return "", false, false
		}
		if idx := strings.Index(ln, ":"); idx >= 0 {
			prefix := strings.ToLower(strings.TrimSpace(ln[:idx]))
			if prefix == "full" {
				isExact = true
				ln = ln[idx+1:]
			} else if prefix == "domain" || prefix == "domain-suffix" {
				ln = ln[idx+1:]
			}
		} else if strings.Contains(ln, ",") {
			parts := strings.Split(ln, ",")
			if len(parts) >= 2 {
				typ := strings.ToUpper(strings.TrimSpace(parts[0]))
				if typ == "DOMAIN" || typ == "DOMAIN-FULL" {
					isExact = true
				} else if typ != "DOMAIN-SUFFIX" {
					return "", false, false
				}
				ln = parts[1]
			}
		} else if !strings.HasPrefix(ln, "+.") && !strings.HasPrefix(ln, ".") {
			isExact = true
		}
	}
	ln = strings.TrimSpace(strings.ToLower(ln))
	ln = strings.TrimPrefix(ln, "+.")
	ln = strings.TrimPrefix(ln, ".")
	ln = strings.TrimSuffix(ln, ".")
	if ln == "" || !strings.Contains(ln, ".") || strings.ContainsAny(ln, " */") {
		return "", false, false
	}
	return ln, isExact, true
}

// pruneRedundantSubdomains removes domains from set when a strict parent suffix is already
// in set and no intermediate suffix between the domain and that parent exists in opposite.
func pruneRedundantSubdomains(set, opposite map[string]struct{}) int {
	removed := 0
	for d := range set {
		redundant := false
		for i := 0; i < len(d); i++ {
			if d[i] != '.' || i+1 >= len(d) {
				continue
			}
			par := d[i+1:]
			if _, blocked := opposite[par]; blocked {
				break
			}
			if _, exists := set[par]; exists {
				redundant = true
				break
			}
		}
		if redundant {
			delete(set, d)
			removed++
		}
	}
	return removed
}

func pruneCNBudget(directSet, proxySet, curatedDirect map[string]struct{}) int {
	total := len(directSet) + len(proxySet)
	if total <= maxPrunedBundleEntries {
		return 0
	}
	cnDomains := make([]string, 0, len(directSet)/4)
	for d := range directSet {
		if strings.HasSuffix(d, ".cn") {
			if _, keep := curatedDirect[d]; !keep {
				cnDomains = append(cnDomains, d)
			}
		}
	}
	sort.Strings(cnDomains)
	needDrop := total - targetPrunedMaxEntries
	maxDrop := total - minPrunedBundleEntries
	if maxDrop < 0 {
		maxDrop = 0
	}
	if needDrop > maxDrop {
		needDrop = maxDrop
	}
	if needDrop > len(cnDomains) {
		needDrop = len(cnDomains)
	}
	for i := 0; i < needDrop; i++ {
		delete(directSet, cnDomains[i])
	}
	return needDrop
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

type ipRange struct {
	lo uint32
	hi uint32
}

func parseIPv4CIDRRange(raw string) (ipRange, bool) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(raw))
	if err != nil {
		return ipRange{}, false
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return ipRange{}, false
	}
	lo := binary.BigEndian.Uint32(ip4)
	mask := binary.BigEndian.Uint32(ipNet.Mask)
	hi := lo | ^mask
	return ipRange{lo: lo, hi: hi}, true
}

func mergeIPv4Ranges(ranges []ipRange) []ipRange {
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].lo == ranges[j].lo {
			return ranges[i].hi < ranges[j].hi
		}
		return ranges[i].lo < ranges[j].lo
	})
	merged := make([]ipRange, 0, len(ranges))
	for _, r := range ranges {
		n := len(merged)
		if n > 0 && uint64(merged[n-1].hi)+1 >= uint64(r.lo) {
			if r.hi > merged[n-1].hi {
				merged[n-1].hi = r.hi
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

func subtractIPv4Ranges(ranges, excludes []ipRange) []ipRange {
	cur := mergeIPv4Ranges(ranges)
	ex := mergeIPv4Ranges(excludes)
	if len(cur) == 0 || len(ex) == 0 {
		return cur
	}
	out := make([]ipRange, 0, len(cur))
	j := 0
	for _, r := range cur {
		lo, hi := r.lo, r.hi
		for j < len(ex) && ex[j].hi < lo {
			j++
		}
		k := j
		for k < len(ex) && ex[k].lo <= hi {
			if ex[k].lo > lo {
				out = append(out, ipRange{lo: lo, hi: ex[k].lo - 1})
			}
			if ex[k].hi >= hi {
				lo = hi
				hi = 0
				break
			}
			lo = ex[k].hi + 1
			k++
		}
		if lo <= hi && !(lo == 0 && hi == 0 && r.hi != 0) {
			out = append(out, ipRange{lo: lo, hi: hi})
		}
	}
	return out
}

func rangeToCanonicalCIDRs(r ipRange, out *[]ipRangeEntry) {
	cur := uint64(r.lo)
	end := uint64(r.hi)
	for cur <= end {
		var tz int
		if cur == 0 {
			tz = 32
		} else {
			tz = bits.TrailingZeros64(cur)
		}
		rem := end - cur + 1
		maxPow := bits.Len64(rem) - 1
		shift := tz
		if maxPow < shift {
			shift = maxPow
		}
		pref := 32 - shift
		*out = append(*out, ipRangeEntry{ip: uint32(cur), prefix: uint8(pref)})
		cur += uint64(1) << shift
	}
}

type ipRangeEntry struct {
	ip     uint32
	prefix uint8
}

func encodeCNIPv4Zlib(cidrLines []string) ([]byte, int, []ipRange, error) {
	var rawRanges []ipRange
	for _, ln := range cidrLines {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "#") || strings.Contains(s, ":") {
			continue
		}
		if r, ok := parseIPv4CIDRRange(s); ok {
			rawRanges = append(rawRanges, r)
		}
	}
	for _, s := range extraCNIPv4CIDRs {
		if r, ok := parseIPv4CIDRRange(s); ok {
			rawRanges = append(rawRanges, r)
		}
	}
	var excludes []ipRange
	for _, s := range excludedIPv4CIDRs {
		if r, ok := parseIPv4CIDRRange(s); ok {
			excludes = append(excludes, r)
		}
	}

	merged := subtractIPv4Ranges(rawRanges, excludes)
	entries := make([]ipRangeEntry, 0, len(merged))
	for _, r := range merged {
		rangeToCanonicalCIDRs(r, &entries)
	}
	if len(entries) == 0 {
		return nil, 0, nil, errors.New("no valid IPv4 CIDRs")
	}

	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, 0, nil, err
	}
	var rec [5]byte
	for _, e := range entries {
		binary.BigEndian.PutUint32(rec[0:4], e.ip)
		rec[4] = e.prefix
		if _, err := zw.Write(rec[:]); err != nil {
			_ = zw.Close()
			return nil, 0, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, 0, nil, err
	}
	return buf.Bytes(), len(entries), merged, nil
}

type ipv6Entry struct {
	ip     [16]byte
	prefix uint8
}

func parseIPv6CIDR(raw string) (ipv6Entry, bool) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(raw))
	if err != nil {
		return ipv6Entry{}, false
	}
	if ipNet.IP.To4() != nil {
		return ipv6Entry{}, false
	}
	ip16 := ipNet.IP.Mask(ipNet.Mask).To16()
	if ip16 == nil {
		return ipv6Entry{}, false
	}
	ones, totalBits := ipNet.Mask.Size()
	if totalBits != 128 || ones < 0 || ones > 128 {
		return ipv6Entry{}, false
	}
	var e ipv6Entry
	copy(e.ip[:], ip16)
	e.prefix = uint8(ones)
	return e, true
}

func ipv6Contains(parent, child ipv6Entry) bool {
	if parent.prefix > child.prefix {
		return false
	}
	fullBytes := int(parent.prefix) / 8
	if !bytes.Equal(parent.ip[:fullBytes], child.ip[:fullBytes]) {
		return false
	}
	remBits := int(parent.prefix) % 8
	if remBits == 0 {
		return true
	}
	mask := byte(0xFF << (8 - remBits))
	return (parent.ip[fullBytes] & mask) == (child.ip[fullBytes] & mask)
}

func encodeCNIPv6Zlib(cidrLines []string) ([]byte, int, []ipv6Entry, error) {
	var excludes []ipv6Entry
	for _, s := range excludedIPv6CIDRs {
		if e, ok := parseIPv6CIDR(s); ok {
			excludes = append(excludes, e)
		}
	}

	seen := make(map[ipv6Entry]struct{}, len(cidrLines))
	entries := make([]ipv6Entry, 0, len(cidrLines))
	for _, ln := range cidrLines {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "#") || !strings.Contains(s, ":") {
			continue
		}
		e, ok := parseIPv6CIDR(s)
		if !ok {
			continue
		}
		excluded := false
		for _, ex := range excludes {
			if ipv6Contains(ex, e) || ipv6Contains(e, ex) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		entries = append(entries, e)
	}

	sort.Slice(entries, func(i, j int) bool {
		if c := bytes.Compare(entries[i].ip[:], entries[j].ip[:]); c != 0 {
			return c < 0
		}
		return entries[i].prefix < entries[j].prefix
	})

	// Drop child prefixes already covered by a shorter parent prefix.
	kept := make([]ipv6Entry, 0, len(entries))
	for _, e := range entries {
		covered := false
		for k := len(kept) - 1; k >= 0; k-- {
			if ipv6Contains(kept[k], e) {
				covered = true
				break
			}
			if kept[k].ip[0] != e.ip[0] {
				break
			}
		}
		if !covered {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		return nil, 0, nil, errors.New("no valid IPv6 CIDRs")
	}

	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, 0, nil, err
	}
	var rec [17]byte
	for _, e := range kept {
		copy(rec[0:16], e.ip[:])
		rec[16] = e.prefix
		if _, err := zw.Write(rec[:]); err != nil {
			_ = zw.Close()
			return nil, 0, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, 0, nil, err
	}
	return buf.Bytes(), len(kept), kept, nil
}

func validateCanaryIPs(v4Ranges []ipRange, v6Entries []ipv6Entry) error {
	// Include Cloudflare/Google DNS, Telegram DC, and overseas Tencent Cloud (SG/HK 43.132.x.x) IPs.
	for _, ipStr := range []string{"1.1.1.1", "8.8.8.8", "149.154.167.51", "43.132.1.1"} {
		ip4 := net.ParseIP(ipStr).To4()
		v := binary.BigEndian.Uint32(ip4)
		for _, r := range v4Ranges {
			if r.lo <= v && v <= r.hi {
				return fmt.Errorf("overseas canary IPv4 %s matched CN range", ipStr)
			}
		}
	}
	ip6 := net.ParseIP("2606:4700:4700::1111").To16()
	var probe ipv6Entry
	copy(probe.ip[:], ip6)
	probe.prefix = 128
	for _, e := range v6Entries {
		if ipv6Contains(e, probe) {
			return fmt.Errorf("overseas canary IPv6 2606:4700:4700::1111 matched CN range")
		}
	}
	return nil
}

func inflateZlibRaw(zdata []byte) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(zdata))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func mapKeysSorted(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capStringSet(m map[string]struct{}, limit int) int {
	if limit <= 0 || len(m) <= limit {
		return 0
	}
	keys := mapKeysSorted(m)
	drop := len(keys) - limit
	for i := len(keys) - drop; i < len(keys); i++ {
		delete(m, keys[i])
	}
	return drop
}

func main() {
	outPath := flag.String("out", "internal/client/rules_bundle.zlib", "output path for compressed KSLR rule bundle")
	formatVer := flag.String("format", "v3", "KSLR bundle format version: v3 (exact/suffix/reject/categories+CIDRs) or v1 (legacy)")
	directURLs := flag.String("direct-urls", defaultDirectURLs, "comma-separated direct domain list URLs")
	proxyURLs := flag.String("proxy-urls", defaultProxyURLs, "comma-separated proxy domain list URLs")
	rejectURLs := flag.String("reject-urls", defaultRejectURLs, "comma-separated ad/tracker reject domain list URLs")
	aiURLs := flag.String("ai-urls", defaultAIURLs, "comma-separated AI category domain list URLs")
	streamingURLs := flag.String("streaming-urls", defaultStreamingURLs, "comma-separated streaming category domain list URLs")
	updateCIDR := flag.Bool("update-cidr", false, "also fetch and regenerate cn_ipv4.zlib and cn_ipv6.zlib")
	cidrURLs := flag.String("cidr-urls", defaultCIDRURLs, "comma-separated CN IPv4/IPv6 CIDR list URLs")
	cnIPv4Out := flag.String("cn-ipv4-out", "internal/client/cn_ipv4.zlib", "output path for compressed CN IPv4 CIDRs")
	cnIPv6Out := flag.String("cn-ipv6-out", "internal/client/cn_ipv6.zlib", "output path for compressed CN IPv6 CIDRs")
	flag.Parse()

	tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
	cli := &http.Client{Transport: tr, Timeout: 90 * time.Second}

	proxySet := make(map[string]struct{}, 64000)
	directSet := make(map[string]struct{}, 180000)
	proxyExactSet := make(map[string]struct{}, 4096)
	directExactSet := make(map[string]struct{}, 4096)
	rejectSet := make(map[string]struct{}, 48000)
	rejectExactSet := make(map[string]struct{}, 4096)
	aiSet := make(map[string]struct{}, 1024)
	aiExactSet := make(map[string]struct{}, 512)
	streamingSet := make(map[string]struct{}, 1024)
	streamingExactSet := make(map[string]struct{}, 512)

	isV2 := !strings.EqualFold(strings.TrimSpace(*formatVer), "v1")

	addDomains := func(suffixDst, exactDst map[string]struct{}, url string) int {
		lines, err := fetchLines(cli, url)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetch %s failed: %v\n", url, err)
			os.Exit(1)
		}
		n := 0
		for _, ln := range lines {
			d, isExact, ok := parseRuleLineEx(ln)
			if !ok {
				continue
			}
			dst := suffixDst
			if isV2 && isExact && exactDst != nil {
				dst = exactDst
			}
			if _, exists := dst[d]; !exists {
				dst[d] = struct{}{}
				n++
			}
		}
		fmt.Printf("  fetched %-65s -> +%d domains\n", url, n)
		return n
	}

	rawProxyTotal := 0
	for _, u := range splitCSV(*proxyURLs) {
		rawProxyTotal += addDomains(proxySet, proxyExactSet, u)
	}
	rawDirectTotal := 0
	for _, u := range splitCSV(*directURLs) {
		rawDirectTotal += addDomains(directSet, directExactSet, u)
	}
	rawRejectTotal := 0
	if isV2 {
		for _, u := range splitCSV(*rejectURLs) {
			rawRejectTotal += addDomains(rejectSet, rejectExactSet, u)
		}
		for _, u := range splitCSV(*aiURLs) {
			addDomains(aiSet, aiExactSet, u)
		}
		for _, u := range splitCSV(*streamingURLs) {
			addDomains(streamingSet, streamingExactSet, u)
		}
	}

	// Merge curated Kestrel sets, categories, and mini-game SDKs.
	for _, d := range client.BuiltinProxyDomainsByTag("proxy:ai") {
		aiSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	for _, d := range client.BuiltinProxyDomainsByTag("proxy:streaming") {
		streamingSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	for d := range aiSet {
		proxySet[d] = struct{}{}
	}
	for d := range aiExactSet {
		proxyExactSet[d] = struct{}{}
	}
	for d := range streamingSet {
		proxySet[d] = struct{}{}
	}
	for d := range streamingExactSet {
		proxyExactSet[d] = struct{}{}
	}
	for _, d := range client.BuiltinProxyDomains() {
		proxySet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	for _, d := range client.LeakAndDoHGuardDomains() {
		proxySet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	extraCN := []string{
		"cocos.com", "egret.com", "layaair.com", "tapdb.net", "thinkingdata.cn",
		"umeng.com", "umengcloud.com", "getui.com", "jpush.cn", "leancloud.cn",
		"bmob.cn", "qbox.me", "clouddn.com", "qnssl.com", "aixifan.com", "acfun.cn",
	}
	for _, d := range client.BuiltinDirectDomains() {
		directSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	for _, d := range extraCN {
		directSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}

	// 1. Curated BuiltinDirectDomains win over community proxy lists.
	curatedDirect := make(map[string]struct{})
	for _, d := range client.BuiltinDirectDomains() {
		d = strings.ToLower(strings.TrimSpace(d))
		curatedDirect[d] = struct{}{}
		delete(proxySet, d)
		delete(proxyExactSet, d)
	}

	// 2. Leak-check & DoH guard domains and BuiltinProxyDomains strictly win over Direct & Reject.
	for _, d := range client.LeakAndDoHGuardDomains() {
		d = strings.ToLower(strings.TrimSpace(d))
		delete(directSet, d)
		delete(directExactSet, d)
		delete(rejectSet, d)
		delete(rejectExactSet, d)
		proxySet[d] = struct{}{}
	}
	for _, d := range client.BuiltinProxyDomains() {
		d = strings.ToLower(strings.TrimSpace(d))
		delete(directSet, d)
		delete(directExactSet, d)
		delete(rejectSet, d)
		delete(rejectExactSet, d)
		proxySet[d] = struct{}{}
	}

	// 3. Remaining proxySet entries win over non-curated Direct entries.
	for d := range proxySet {
		if _, keepCurated := curatedDirect[d]; !keepCurated {
			delete(directSet, d)
		}
		delete(proxyExactSet, d)
	}
	for d := range directSet {
		delete(directExactSet, d)
	}
	for d := range proxyExactSet {
		if _, keepCurated := curatedDirect[d]; !keepCurated {
			delete(directExactSet, d)
		}
	}
	for d := range rejectSet {
		delete(rejectExactSet, d)
	}

	prunedDirect := pruneRedundantSubdomains(directSet, proxySet)
	prunedProxy := pruneRedundantSubdomains(proxySet, directSet)
	prunedCN := pruneCNBudget(directSet, proxySet, curatedDirect)
	if isV2 {
		pruneRedundantSubdomains(rejectSet, nil)
		capStringSet(rejectSet, maxRejectEntries)
		capStringSet(rejectExactSet, maxRejectEntries/4)
	}

	var cnV4Raw, cnV6Raw []byte
	if *updateCIDR {
		var cidrLines []string
		for _, u := range splitCSV(*cidrURLs) {
			lines, err := fetchLines(cli, u)
			if err != nil {
				fmt.Fprintf(os.Stderr, "fetch cidr %s failed: %v\n", u, err)
				os.Exit(1)
			}
			fmt.Printf("  fetched CIDR %-60s -> %d lines\n", u, len(lines))
			cidrLines = append(cidrLines, lines...)
		}
		v4Blob, v4Count, v4Ranges, err := encodeCNIPv4Zlib(cidrLines)
		if err != nil {
			fmt.Fprintf(os.Stderr, "encode cn_ipv4 failed: %v\n", err)
			os.Exit(1)
		}
		v6Blob, v6Count, v6Entries, err := encodeCNIPv6Zlib(cidrLines)
		if err != nil {
			fmt.Fprintf(os.Stderr, "encode cn_ipv6 failed: %v\n", err)
			os.Exit(1)
		}
		if v4Count < 4000 {
			fmt.Fprintf(os.Stderr, "sanity check failed: IPv4 CIDR count %d < 4000\n", v4Count)
			os.Exit(1)
		}
		if v6Count < 1000 {
			fmt.Fprintf(os.Stderr, "sanity check failed: IPv6 CIDR count %d < 1000\n", v6Count)
			os.Exit(1)
		}
		if err := validateCanaryIPs(v4Ranges, v6Entries); err != nil {
			fmt.Fprintf(os.Stderr, "sanity check failed: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*cnIPv4Out, v4Blob, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *cnIPv4Out, err)
			os.Exit(1)
		}
		if err := os.WriteFile(*cnIPv6Out, v6Blob, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *cnIPv6Out, err)
			os.Exit(1)
		}
		fmt.Printf("Generated %s (%d CIDRs, %d bytes) and %s (%d CIDRs, %d bytes)\n",
			*cnIPv4Out, v4Count, len(v4Blob), *cnIPv6Out, v6Count, len(v6Blob))

		if isV2 {
			cnV4Raw, _ = inflateZlibRaw(v4Blob)
			cnV6Raw, _ = inflateZlibRaw(v6Blob)
		}
	}

	if isV2 {
		for d := range aiSet {
			delete(aiExactSet, d)
		}
		for d := range streamingSet {
			delete(streamingExactSet, d)
		}
		pruneRedundantSubdomains(aiSet, nil)
		pruneRedundantSubdomains(streamingSet, nil)

		blob, salt, err := client.EncodeCompactRuleBundleV2(client.CompactRuleBundleV2Input{
			ProxySuffix:     mapKeysSorted(proxySet),
			DirectSuffix:    mapKeysSorted(directSet),
			ProxyExact:      mapKeysSorted(proxyExactSet),
			DirectExact:     mapKeysSorted(directExactSet),
			RejectSuffix:    mapKeysSorted(rejectSet),
			RejectExact:     mapKeysSorted(rejectExactSet),
			AISuffix:        mapKeysSorted(aiSet),
			AIExact:         mapKeysSorted(aiExactSet),
			StreamingSuffix: mapKeysSorted(streamingSet),
			StreamingExact:  mapKeysSorted(streamingExactSet),
			CNIPv4Raw:       cnV4Raw,
			CNIPv6Raw:       cnV6Raw,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "encode v3 bundle failed: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outPath, blob, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outPath, err)
			os.Exit(1)
		}
		totalDom := len(proxySet) + len(directSet) + len(proxyExactSet) + len(directExactSet) + len(rejectSet) + len(rejectExactSet)
		catDom := len(aiSet) + len(aiExactSet) + len(streamingSet) + len(streamingExactSet)
		fmt.Printf("Generated KSLR v3 %s: raw(proxy=%d direct=%d reject=%d) pruned(subDirect=%d subProxy=%d cnBudget=%d) -> packed(proxy=%d+%d direct=%d+%d reject=%d+%d ai=%d+%d streaming=%d+%d total=%d cidrs=%d/%d) salt=%d size=%d bytes (~%.2f MiB RAM index)\n",
			*outPath, rawProxyTotal, rawDirectTotal, rawRejectTotal, prunedDirect, prunedProxy, prunedCN,
			len(proxySet), len(proxyExactSet), len(directSet), len(directExactSet), len(rejectSet), len(rejectExactSet),
			len(aiSet), len(aiExactSet), len(streamingSet), len(streamingExactSet),
			totalDom, len(cnV4Raw)/5, len(cnV6Raw)/17, salt, len(blob), float64((totalDom+catDom)*8)/(1024*1024))
		return
	}

	blob, salt, pn, dn, err := client.EncodeCompactRuleBundle(mapKeysSorted(proxySet), mapKeysSorted(directSet))
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode bundle failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Generated KSLR v1 %s: raw(proxy=%d direct=%d) pruned(subDirect=%d subProxy=%d cnBudget=%d) -> packed(proxy=%d direct=%d total=%d) salt=%d size=%d bytes (~%.2f MiB RAM index)\n",
		*outPath, rawProxyTotal, rawDirectTotal, prunedDirect, prunedProxy, prunedCN, pn, dn, pn+dn, salt, len(blob), float64((pn+dn)*8)/(1024*1024))
}
