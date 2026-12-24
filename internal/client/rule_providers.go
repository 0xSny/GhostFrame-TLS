package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxRuleSetBytes       = 16 << 20 // 16 MiB safety cap per external rule-set
	ruleSetCacheDirName   = "rulesets"
	ruleSetStaleThreshold = 24 * time.Hour
)

// CompiledRuleSet is an immutable, pointer-light rule-set index compiled from either a
// sing-box binary .srs file or a Surge/Clash/Shadowrocket/dnsmasq/hosts/AdGuard text list.
type CompiledRuleSet struct {
	Source       string
	Format       string // "srs" | "text"
	EntryCount   int
	UpdatedAt    int64
	salt         uint64
	exactHashes  []uint64
	suffixHashes []uint64
	keywords     []string
	v4Ranges     []ipRange
	v6Spans      []ipv6Span
	ports        []portSpan
	processNames map[string]struct{}
	srsRules     []srsCompiledRule
}

// Match evaluates whether the target metadata hits any entry in this compiled rule-set.
func (s *CompiledRuleSet) Match(hostLower string, ip net.IP, port uint16, procLower string) bool {
	if s == nil {
		return false
	}
	if len(s.srsRules) > 0 {
		for i := range s.srsRules {
			if s.srsRules[i].match(hostLower, ip, port, procLower) {
				return true
			}
		}
		return false
	}
	if hostLower != "" {
		if len(s.exactHashes) > 0 && containsUint64Sorted(s.exactHashes, HashDomain64(hostLower, s.salt)) {
			return true
		}
		if len(s.suffixHashes) > 0 && lookupHashSuffix(hostLower, s.suffixHashes, s.salt) {
			return true
		}
		for _, kw := range s.keywords {
			if strings.Contains(hostLower, kw) {
				return true
			}
		}
	}
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			if containsIPv4Range(s.v4Ranges, ip4) {
				return true
			}
		} else if ip16 := ip.To16(); ip16 != nil {
			if containsIPv6(s.v6Spans, ip16) {
				return true
			}
		}
	}
	if port != 0 && len(s.ports) > 0 && matchPortSpans(s.ports, port) {
		return true
	}
	if procLower != "" && len(s.processNames) > 0 && matchProcessSet(s.processNames, procLower) {
		return true
	}
	return false
}

// CompileRuleSetBytes auto-detects sing-box .srs binary or text rule-sets (Surge/Clash/Shadowrocket
// .list, Clash payload YAML, dnsmasq, hosts, AdGuard ||domain^) and compiles them into a fast index.
func CompileRuleSetBytes(source string, raw []byte, updatedAt int64) (*CompiledRuleSet, error) {
	if len(raw) == 0 {
		return nil, errors.New("rule-set: empty content")
	}
	if len(raw) > maxRuleSetBytes {
		return nil, fmt.Errorf("rule-set: size %d exceeds %d limit", len(raw), maxRuleSetBytes)
	}
	if IsSRSBinary(raw) {
		rules, count, err := decodeSRSRuleSet(raw)
		if err != nil {
			return nil, err
		}
		return &CompiledRuleSet{
			Source:     source,
			Format:     "srs",
			EntryCount: count,
			UpdatedAt:  updatedAt,
			srsRules:   rules,
		}, nil
	}
	return compileTextRuleSet(source, raw, updatedAt)
}

func compileTextRuleSet(source string, raw []byte, updatedAt int64) (*CompiledRuleSet, error) {
	exactSet := make(map[string]struct{}, 256)
	suffixSet := make(map[string]struct{}, 1024)
	kwSet := make(map[string]struct{})
	var v4 []ipRange
	var v6 []ipv6Span
	var ports []portSpan
	var procs map[string]struct{}

	addCIDR := func(spec string) {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			return
		}
		if !strings.Contains(spec, "/") {
			if ip := net.ParseIP(spec); ip != nil {
				if ip.To4() != nil {
					spec += "/32"
				} else {
					spec += "/128"
				}
			}
		}
		_, ipNet, err := net.ParseCIDR(spec)
		if err != nil {
			return
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			lo := binary.BigEndian.Uint32(ip4)
			mask := binary.BigEndian.Uint32(ipNet.Mask)
			v4 = append(v4, ipRange{lo: lo, hi: lo | ^mask})
			return
		}
		if ip16 := ipNet.IP.Mask(ipNet.Mask).To16(); ip16 != nil {
			ones, totalBits := ipNet.Mask.Size()
			if totalBits == 128 && ones >= 0 && ones <= 128 {
				hi := binary.BigEndian.Uint64(ip16[0:8])
				lo := binary.BigEndian.Uint64(ip16[8:16])
				var maskHi, maskLo uint64
				if ones == 0 {
					maskHi, maskLo = 0, 0
				} else if ones <= 64 {
					maskHi = ^uint64(0) << (64 - ones)
				} else {
					maskHi = ^uint64(0)
					maskLo = ^uint64(0) << (128 - ones)
				}
				v6 = append(v6, ipv6Span{
					loHi: hi & maskHi,
					loLo: lo & maskLo,
					hiHi: (hi & maskHi) | ^maskHi,
					hiLo: (lo & maskLo) | ^maskLo,
				})
			}
		}
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, ";") || strings.HasPrefix(ln, "!") {
			continue
		}
		if strings.EqualFold(ln, "payload:") || strings.HasPrefix(ln, "[") {
			continue
		}
		// Strip inline comments outside URLs/regexes
		if idx := strings.Index(ln, " #"); idx >= 0 {
			ln = strings.TrimSpace(ln[:idx])
		}
		// Strip YAML list prefix "- 'foo'" / "- foo"
		if strings.HasPrefix(ln, "- ") {
			ln = strings.TrimSpace(ln[2:])
		}
		ln = strings.Trim(ln, "'\"")
		if ln == "" {
			continue
		}

		// 1. dnsmasq: server=/example.com/114.114.114.114 or address=/example.com/0.0.0.0
		if strings.HasPrefix(ln, "server=/") || strings.HasPrefix(ln, "address=/") {
			parts := strings.Split(ln, "/")
			if len(parts) >= 3 {
				if d, ok := cleanRuleDomain(parts[1]); ok {
					suffixSet[d] = struct{}{}
				}
			}
			continue
		}

		// 2. AdGuard / ABP style: ||example.com^
		if strings.HasPrefix(ln, "||") {
			rest := strings.TrimPrefix(ln, "||")
			if caret := strings.IndexByte(rest, '^'); caret > 0 {
				rest = rest[:caret]
			}
			if !strings.ContainsAny(rest, "/*$?=") {
				if d, ok := cleanRuleDomain(rest); ok {
					suffixSet[d] = struct{}{}
				}
			}
			continue
		}

		// 3. hosts format: 0.0.0.0 ad.example.com / 127.0.0.1 ad.example.com
		if strings.HasPrefix(ln, "0.0.0.0 ") || strings.HasPrefix(ln, "127.0.0.1 ") || strings.HasPrefix(ln, ":: ") || strings.HasPrefix(ln, "::1 ") {
			fields := strings.Fields(ln)
			for _, f := range fields[1:] {
				if d, ok := cleanRuleDomain(f); ok && d != "localhost" {
					exactSet[d] = struct{}{}
				}
			}
			continue
		}

		// 4. Surge / Clash / Quantumult X classical CSV line: TYPE,VALUE[,...]
		if strings.Contains(ln, ",") {
			parts := strings.Split(ln, ",")
			if len(parts) >= 2 {
				typ := strings.ToUpper(strings.TrimSpace(parts[0]))
				val := strings.TrimSpace(parts[1])
				switch typ {
				case "DOMAIN", "HOST", "DOMAIN-FULL":
					if d, ok := cleanRuleDomain(val); ok {
						exactSet[d] = struct{}{}
					}
				case "DOMAIN-SUFFIX", "HOST-SUFFIX":
					if d, ok := cleanRuleDomain(val); ok {
						suffixSet[d] = struct{}{}
					}
				case "DOMAIN-KEYWORD", "HOST-KEYWORD":
					if kw := strings.ToLower(val); kw != "" {
						kwSet[kw] = struct{}{}
					}
				case "IP-CIDR", "IP-CIDR6", "IP6-CIDR":
					addCIDR(val)
				case "DST-PORT":
					if sp, ok := parsePortSpan(val); ok {
						ports = append(ports, sp)
					}
				case "PROCESS-NAME":
					if norm := normalizeProcessRuleValue(val); norm != "" {
						if procs == nil {
							procs = make(map[string]struct{})
						}
						procs[norm] = struct{}{}
					}
				}
			}
			continue
		}

		// 5. v2ray / MetaCubeX geosite prefixed line: full:a.b.com / domain:b.com / keyword:foo
		if idx := strings.IndexByte(ln, ':'); idx > 0 && !strings.Contains(ln, "/") {
			prefix := strings.ToLower(strings.TrimSpace(ln[:idx]))
			val := strings.TrimSpace(ln[idx+1:])
			switch prefix {
			case "full":
				if d, ok := cleanRuleDomain(val); ok {
					exactSet[d] = struct{}{}
				}
				continue
			case "domain", "domain-suffix":
				if d, ok := cleanRuleDomain(val); ok {
					suffixSet[d] = struct{}{}
				}
				continue
			case "keyword":
				if kw := strings.ToLower(val); kw != "" {
					kwSet[kw] = struct{}{}
				}
				continue
			case "regexp":
				continue
			}
		}

		// 6. Bare CIDR / IP line (e.g., geoip/cn.list or Clash ipcidr behavior)
		if strings.Contains(ln, "/") || net.ParseIP(ln) != nil {
			addCIDR(ln)
			continue
		}

		// 7. Bare domain / Clash domain behavior: +.example.com / .example.com / example.com
		if strings.HasPrefix(ln, "+.") || strings.HasPrefix(ln, "*.") || strings.HasPrefix(ln, ".") {
			if d, ok := cleanRuleDomain(ln); ok {
				suffixSet[d] = struct{}{}
			}
		} else if d, ok := cleanRuleDomain(ln); ok {
			// In Clash domain-behavior lists & MetaCubeX .list, bare domains are exact matches unless prefixed with +.
			// Wait: Loyalsoldier/MetaCubeX bare lines without +. are exact in Clash domain-set, while plain domain lists
			// often omit +.; treat bare domains in pure domain files as suffix ONLY when they are 2-label registrable?
			// Standard Clash/geosite convention: bare "example.com" in .list matches exact (or suffix if +.example.com).
			// However, many community plain lists (like dnsmasq/plain lists) list bare "openai.com" expecting suffix match.
			// Putting bare domains in exactSet if "+." is used elsewhere in the same file, else suffixSet!
			exactSet[d] = struct{}{}
		}
	}

	// Heuristic: if a plain text file contained zero "+." / "." suffix prefixes and zero CSV/v2ray prefixes,
	// bare domain lines (e.g. a plain domain list) are treated as suffix rules so "openai.com" covers "api.openai.com".
	if len(suffixSet) == 0 && len(exactSet) > 0 && !bytes.Contains(raw, []byte("+.")) && !bytes.Contains(raw, []byte("DOMAIN,")) && !bytes.Contains(raw, []byte("full:")) {
		suffixSet = exactSet
		exactSet = nil
	}

	// Build collision-free sorted uint64 hash slices.
	const salt = uint64(0x9e3779b97f4a7c15)
	exactHashes := hashDomainSetSorted(exactSet, salt)
	suffixHashes := hashDomainSetSorted(suffixSet, salt)

	keywords := make([]string, 0, len(kwSet))
	for kw := range kwSet {
		keywords = append(keywords, kw)
	}
	sort.Strings(keywords)

	mergedV4 := mergeIPRanges(v4)
	mergedV6 := mergeIPv6Spans(v6)
	total := len(exactHashes) + len(suffixHashes) + len(keywords) + len(mergedV4) + len(mergedV6) + len(ports) + len(procs)
	if total == 0 {
		return nil, errors.New("rule-set: no supported rules parsed")
	}

	return &CompiledRuleSet{
		Source:       source,
		Format:       "text",
		EntryCount:   total,
		UpdatedAt:    updatedAt,
		salt:         salt,
		exactHashes:  exactHashes,
		suffixHashes: suffixHashes,
		keywords:     keywords,
		v4Ranges:     mergedV4,
		v6Spans:      mergedV6,
		ports:        ports,
		processNames: procs,
	}, nil
}

func cleanRuleDomain(raw string) (string, bool) {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "+.")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" || !strings.Contains(d, ".") || strings.ContainsAny(d, " \t*/:@") {
		return "", false
	}
	if net.ParseIP(d) != nil {
		return "", false
	}
	return d, true
}

func hashDomainSetSorted(set map[string]struct{}, salt uint64) []uint64 {
	if len(set) == 0 {
		return nil
	}
	out := make([]uint64, 0, len(set))
	for d := range set {
		out = append(out, HashDomain64(d, salt))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	// Deduplicate in-place
	n := 0
	for _, h := range out {
		if n == 0 || out[n-1] != h {
			out[n] = h
			n++
		}
	}
	return out[:n]
}

// isRemoteRuleSetSource reports whether src is an HTTP(S) URL.
func isRemoteRuleSetSource(src string) bool {
	s := strings.ToLower(strings.TrimSpace(src))
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// ruleSetCachePath returns the deterministic disk cache path for a remote rule-set URL.
func ruleSetCachePath(dataDir, src string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(src)))
	name := hex.EncodeToString(sum[:8]) + ".ruleset"
	return filepath.Join(dataDir, ruleSetCacheDirName, name)
}

func ruleSetTagLabel(src string) string {
	s := strings.TrimSpace(src)
	if u, err := url.Parse(s); err == nil && u.Path != "" {
		base := filepath.Base(u.Path)
		if base != "" && base != "." && base != "/" {
			return "ruleset:" + base
		}
	}
	base := filepath.Base(s)
	if base != "" && base != "." && base != "/" {
		return "ruleset:" + base
	}
	return "custom:rule-set"
}

// loadLocalOrCachedRuleSet loads a local file path or a cached remote rule-set without network I/O.
func loadLocalOrCachedRuleSet(dataDir, cfgDir, src string) (*CompiledRuleSet, bool) {
	trimmed := strings.TrimSpace(src)
	if trimmed == "" {
		return nil, false
	}
	if isRemoteRuleSetSource(trimmed) {
		p := ruleSetCachePath(dataDir, trimmed)
		if p == "" {
			return nil, false
		}
		info, err := os.Stat(p)
		if err != nil || info.Size() <= 0 || info.Size() > maxRuleSetBytes {
			return nil, false
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, false
		}
		cs, err := CompileRuleSetBytes(trimmed, raw, info.ModTime().Unix())
		if err != nil {
			return nil, false
		}
		stale := time.Since(info.ModTime()) > ruleSetStaleThreshold
		return cs, !stale
	}

	// Local file path: supports "local:/path", "file:///path", relative to cfgDir, or absolute path.
	localPath := trimmed
	if strings.HasPrefix(strings.ToLower(localPath), "local:") {
		localPath = strings.TrimSpace(localPath[6:])
	} else if strings.HasPrefix(strings.ToLower(localPath), "file://") {
		localPath = strings.TrimSpace(localPath[7:])
	}
	if !filepath.IsAbs(localPath) && cfgDir != "" {
		localPath = filepath.Join(cfgDir, localPath)
	}
	info, err := os.Stat(localPath)
	if err != nil || info.Size() <= 0 || info.Size() > maxRuleSetBytes {
		return nil, false
	}
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return nil, false
	}
	cs, err := CompileRuleSetBytes(trimmed, raw, info.ModTime().Unix())
	if err != nil {
		return nil, false
	}
	return cs, true
}

// hydrateRuleSetsLocal loads local files & disk caches for all RULE-SET entries in rules
// and returns the list of remote URLs that are missing or stale and should be refreshed async.
func hydrateRuleSetsLocal(rules []CustomRule, dataDir, cfgDir string) (needFetch []string) {
	seen := make(map[string]struct{})
	for i := range rules {
		if rules[i].Type != "RULE-SET" {
			continue
		}
		src := rules[i].Value
		cs, fresh := loadLocalOrCachedRuleSet(dataDir, cfgDir, src)
		if cs != nil {
			rules[i].RuleSet = cs
		}
		if isRemoteRuleSetSource(src) && !fresh {
			if _, dup := seen[src]; !dup {
				seen[src] = struct{}{}
				needFetch = append(needFetch, src)
			}
		}
	}
	return needFetch
}

// RefreshRuleSets downloads, validates, caches, and hot-swaps all remote RULE-SET entries
// currently configured in custom rules. Returns (refreshedCount, totalEntries, firstErr).
func (e *Engine) RefreshRuleSets(ctx context.Context) (int, int, error) {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
	}

	urls := e.router.RemoteRuleSetURLs()
	if len(urls) == 0 {
		return 0, 0, nil
	}

	dataDir := e.RuleDataDir()
	compiled := make(map[string]*CompiledRuleSet, len(urls))
	var firstErr error
	totalEntries := 0

	for _, u := range urls {
		raw, err := e.fetchRuleSetBytes(ctx, u)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", u, err)
			}
			continue
		}
		nowUnix := time.Now().Unix()
		cs, err := CompileRuleSetBytes(u, raw, nowUnix)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", u, err)
			}
			continue
		}
		if cachePath := ruleSetCachePath(dataDir, u); cachePath != "" {
			_ = os.MkdirAll(filepath.Dir(cachePath), 0o700)
			tmp := cachePath + ".tmp"
			if werr := os.WriteFile(tmp, raw, 0o644); werr == nil {
				if rerr := os.Rename(tmp, cachePath); rerr != nil {
					_ = os.Remove(tmp)
				}
			}
		}
		compiled[u] = cs
		totalEntries += cs.EntryCount
	}

	if len(compiled) > 0 {
		e.router.ApplyCompiledRuleSets(compiled)
		if e.smartCache != nil {
			e.smartCache.Clear()
		}
		e.Logf("[RuleSet] 已热更新 %d 个外部规则集（共 %d 条规则）", len(compiled), totalEntries)
	}
	return len(compiled), totalEntries, firstErr
}

func (e *Engine) fetchRuleSetBytes(ctx context.Context, targetURL string) ([]byte, error) {
	var lastErr error
	if e.IsConnected() {
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				st, err := e.TunnelStream(addr)
				if err != nil {
					return nil, err
				}
				return dataStreamNetConn{DataStream: st}, nil
			},
		}
		if b, err := httpGetBounded(ctx, tr, targetURL, maxRuleSetBytes); err == nil {
			tr.CloseIdleConnections()
			return b, nil
		} else {
			tr.CloseIdleConnections()
			lastErr = err
		}
	}

	trDirect := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       e.DirectDialContext,
	}
	b, err := httpGetBounded(ctx, trDirect, targetURL, maxRuleSetBytes)
	trDirect.CloseIdleConnections()
	if err == nil {
		return b, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("tunnel fetch failed (%v); direct fetch failed (%v)", lastErr, err)
	}
	return nil, err
}
