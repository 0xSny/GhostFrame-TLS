package client

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxRuleSetBytes       = 16 << 20 // 16 MiB safety cap per external rule-set
	ruleSetCacheDirName   = "rulesets"
	ruleSetStaleThreshold = 24 * time.Hour

	kslsMagic      = "KSLS"
	kslsVersion    = uint32(1)
	kslsHeaderSize = 36
	kslsMaxEntries = 500000
	kslsMaxCIDRs   = 100000
)

// CompiledRuleSet is Kestrel's native zero-pointer rule-set index compiled from either a
// Kestrel binary .kslr (KSLS) package or a plain Kestrel domain/CIDR/rule text file.
type CompiledRuleSet struct {
	Source       string
	Format       string // "ksls" | "text"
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
}

// IsKSLSBinary reports whether raw starts with Kestrel's native single-set magic "KSLS" (zlib-wrapped).
func IsKSLSBinary(raw []byte) bool {
	if len(raw) < 6 {
		return false
	}
	// Check raw header or zlib magic header (0x78)
	if string(raw[:4]) == kslsMagic {
		return true
	}
	if raw[0] == 0x78 {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return false
		}
		defer zr.Close()
		var magic [4]byte
		_, err = io.ReadFull(zr, magic[:])
		return err == nil && string(magic[:]) == kslsMagic
	}
	return false
}

// Match evaluates whether the target metadata hits any entry in this compiled rule-set.
func (s *CompiledRuleSet) Match(hostLower string, ip net.IP, port uint16, procLower string) bool {
	if s == nil {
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

// KSLSRuleSetInput describes normalized entries to pack into a native Kestrel KSLS binary (.kslr).
type KSLSRuleSetInput struct {
	ExactDomains  []string
	SuffixDomains []string
	IPv4CIDRs     []string
	IPv6CIDRs     []string
}

// EncodeKSLSRuleSet encodes domains and CIDRs into Kestrel's native zlib-compressed KSLS binary format.
func EncodeKSLSRuleSet(in KSLSRuleSetInput) ([]byte, error) {
	exClean := normalizeDomainSlice(in.ExactDomains)
	sufClean := normalizeDomainSlice(in.SuffixDomains)

	allSet := make(map[string]struct{}, len(exClean)+len(sufClean))
	for _, d := range exClean {
		allSet[d] = struct{}{}
	}
	for _, d := range sufClean {
		allSet[d] = struct{}{}
	}
	allList := make([]string, 0, len(allSet))
	for d := range allSet {
		allList = append(allList, d)
	}

	var salt uint64
	foundSalt := false
	allHashes := make([]uint64, len(allList))
	for attempt := 0; attempt < 64; attempt++ {
		s := uint64(attempt)
		for i, d := range allList {
			allHashes[i] = HashDomain64(d, s)
		}
		sort.Slice(allHashes, func(i, j int) bool { return allHashes[i] < allHashes[j] })
		if !hasDuplicateUint64(allHashes) {
			salt = s
			foundSalt = true
			break
		}
	}
	if !foundSalt {
		return nil, errors.New("ksls: failed to find collision-free 64-bit salt")
	}

	exHashes := hashSliceSorted(exClean, salt)
	sufHashes := hashSliceSorted(sufClean, salt)

	v4Ranges := buildStaticIPv4Ranges(in.IPv4CIDRs)
	v6Spans := buildStaticIPv6Spans(in.IPv6CIDRs)

	var out bytes.Buffer
	zw, err := zlib.NewWriterLevel(&out, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	var hdr [kslsHeaderSize]byte
	copy(hdr[0:4], kslsMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], kslsVersion)
	binary.LittleEndian.PutUint64(hdr[8:16], salt)
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(exHashes)))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(sufHashes)))
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(v4Ranges)))
	binary.LittleEndian.PutUint32(hdr[28:32], uint32(len(v6Spans)))

	if _, err := zw.Write(hdr[:]); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := writeUint64SliceLE(zw, exHashes); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := writeUint64SliceLE(zw, sufHashes); err != nil {
		_ = zw.Close()
		return nil, err
	}
	var r4 [8]byte
	for _, r := range v4Ranges {
		binary.LittleEndian.PutUint32(r4[0:4], r.lo)
		binary.LittleEndian.PutUint32(r4[4:8], r.hi)
		if _, err := zw.Write(r4[:]); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	var r6 [32]byte
	for _, sp := range v6Spans {
		binary.LittleEndian.PutUint64(r6[0:8], sp.loHi)
		binary.LittleEndian.PutUint64(r6[8:16], sp.loLo)
		binary.LittleEndian.PutUint64(r6[16:24], sp.hiHi)
		binary.LittleEndian.PutUint64(r6[24:32], sp.hiLo)
		if _, err := zw.Write(r6[:]); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecodeKSLSRuleSet decodes a zlib-compressed Kestrel KSLS binary rule-set.
func DecodeKSLSRuleSet(source string, raw []byte, updatedAt int64) (*CompiledRuleSet, error) {
	if len(raw) == 0 || len(raw) > maxRuleSetBytes {
		return nil, errors.New("ksls: invalid size")
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("ksls: zlib open failed: %w", err)
	}
	defer zr.Close()

	var hdr [kslsHeaderSize]byte
	if _, err := io.ReadFull(zr, hdr[:]); err != nil {
		return nil, fmt.Errorf("ksls: header read failed: %w", err)
	}
	if string(hdr[0:4]) != kslsMagic {
		return nil, errors.New("ksls: invalid magic")
	}
	ver := binary.LittleEndian.Uint32(hdr[4:8])
	if ver != kslsVersion {
		return nil, fmt.Errorf("ksls: unsupported version %d", ver)
	}
	salt := binary.LittleEndian.Uint64(hdr[8:16])
	exN := int(binary.LittleEndian.Uint32(hdr[16:20]))
	sufN := int(binary.LittleEndian.Uint32(hdr[20:24]))
	v4N := int(binary.LittleEndian.Uint32(hdr[24:28]))
	v6N := int(binary.LittleEndian.Uint32(hdr[28:32]))
	if exN < 0 || sufN < 0 || exN+sufN > kslsMaxEntries || v4N < 0 || v6N < 0 || v4N+v6N > kslsMaxCIDRs {
		return nil, errors.New("ksls: entry count out of bounds")
	}

	var exH, sufH []uint64
	if exN > 0 {
		if exH, err = readUint64SliceLE(zr, exN); err != nil {
			return nil, err
		}
		if !sort.SliceIsSorted(exH, func(i, j int) bool { return exH[i] < exH[j] }) {
			return nil, errors.New("ksls: unsorted exact hash table")
		}
	}
	if sufN > 0 {
		if sufH, err = readUint64SliceLE(zr, sufN); err != nil {
			return nil, err
		}
		if !sort.SliceIsSorted(sufH, func(i, j int) bool { return sufH[i] < sufH[j] }) {
			return nil, errors.New("ksls: unsorted suffix hash table")
		}
	}

	var v4 []ipRange
	if v4N > 0 {
		v4 = make([]ipRange, v4N)
		var r4 [8]byte
		for i := 0; i < v4N; i++ {
			if _, err := io.ReadFull(zr, r4[:]); err != nil {
				return nil, err
			}
			v4[i] = ipRange{
				lo: binary.LittleEndian.Uint32(r4[0:4]),
				hi: binary.LittleEndian.Uint32(r4[4:8]),
			}
		}
		v4 = mergeIPRanges(v4)
	}

	var v6 []ipv6Span
	if v6N > 0 {
		v6 = make([]ipv6Span, v6N)
		var r6 [32]byte
		for i := 0; i < v6N; i++ {
			if _, err := io.ReadFull(zr, r6[:]); err != nil {
				return nil, err
			}
			v6[i] = ipv6Span{
				loHi: binary.LittleEndian.Uint64(r6[0:8]),
				loLo: binary.LittleEndian.Uint64(r6[8:16]),
				hiHi: binary.LittleEndian.Uint64(r6[16:24]),
				hiLo: binary.LittleEndian.Uint64(r6[24:32]),
			}
		}
		v6 = mergeIPv6Spans(v6)
	}

	total := len(exH) + len(sufH) + len(v4) + len(v6)
	if total == 0 {
		return nil, errors.New("ksls: empty rule-set")
	}
	return &CompiledRuleSet{
		Source:       source,
		Format:       "ksls",
		EntryCount:   total,
		UpdatedAt:    updatedAt,
		salt:         salt,
		exactHashes:  exH,
		suffixHashes: sufH,
		v4Ranges:     v4,
		v6Spans:      v6,
	}, nil
}

// CompileRuleSetBytes compiles either a native Kestrel KSLS binary (.kslr) package or a plain
// Kestrel text list (domains, CIDRs, or DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/DST-PORT/PROCESS-NAME lines).
func CompileRuleSetBytes(source string, raw []byte, updatedAt int64) (*CompiledRuleSet, error) {
	if len(raw) == 0 {
		return nil, errors.New("rule-set: empty content")
	}
	if len(raw) > maxRuleSetBytes {
		return nil, fmt.Errorf("rule-set: size %d exceeds %d limit", len(raw), maxRuleSetBytes)
	}
	if IsKSLSBinary(raw) {
		return DecodeKSLSRuleSet(source, raw, updatedAt)
	}
	return compileNativeTextRuleSet(source, raw, updatedAt)
}

func compileNativeTextRuleSet(source string, raw []byte, updatedAt int64) (*CompiledRuleSet, error) {
	exactSet := make(map[string]struct{}, 128)
	suffixSet := make(map[string]struct{}, 512)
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
		ln := stripRuleLineComment(sc.Text())
		if ln == "" {
			continue
		}

		// Native Kestrel CSV rule line: TYPE,VALUE[,...]
		if strings.Contains(ln, ",") {
			parts := strings.Split(ln, ",")
			if len(parts) >= 2 {
				typ := strings.ToUpper(strings.TrimSpace(parts[0]))
				val := strings.TrimSpace(parts[1])
				switch typ {
				case "DOMAIN", "DOMAIN-FULL":
					if d, ok := cleanRuleDomain(val); ok {
						exactSet[d] = struct{}{}
					}
				case "DOMAIN-SUFFIX":
					if d, ok := cleanRuleDomain(val); ok {
						suffixSet[d] = struct{}{}
					}
				case "DOMAIN-KEYWORD":
					if kw := strings.ToLower(val); kw != "" {
						kwSet[kw] = struct{}{}
					}
				case "IP-CIDR", "IP-CIDR6":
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

		// Bare CIDR / IP line
		if strings.Contains(ln, "/") || net.ParseIP(ln) != nil {
			addCIDR(ln)
			continue
		}

		// Bare domain line (".example.com" / "+.example.com" / "example.com" -> suffix; "full:a.b.com" -> exact)
		if strings.HasPrefix(strings.ToLower(ln), "full:") {
			if d, ok := cleanRuleDomain(ln[5:]); ok {
				exactSet[d] = struct{}{}
			}
			continue
		}
		if d, ok := cleanRuleDomain(ln); ok {
			suffixSet[d] = struct{}{}
		}
	}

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

func hashSliceSorted(list []string, salt uint64) []uint64 {
	if len(list) == 0 {
		return nil
	}
	out := make([]uint64, len(list))
	for i, d := range list {
		out[i] = HashDomain64(d, salt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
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

// ---- Shared Range / Port / Process Helpers ----

type portSpan struct {
	lo uint16
	hi uint16
}

func parsePortSpan(spec string) (portSpan, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return portSpan{}, false
	}
	sep := "-"
	if strings.Contains(s, ":") && !strings.Contains(s, "-") {
		sep = ":"
	}
	if strings.Contains(s, sep) {
		parts := strings.SplitN(s, sep, 2)
		lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || lo <= 0 || hi <= 0 || lo > 65535 || hi > 65535 || lo > hi {
			return portSpan{}, false
		}
		return portSpan{lo: uint16(lo), hi: uint16(hi)}, true
	}
	p, err := strconv.Atoi(s)
	if err != nil || p <= 0 || p > 65535 {
		return portSpan{}, false
	}
	return portSpan{lo: uint16(p), hi: uint16(p)}, true
}

func matchPortSpans(spans []portSpan, port uint16) bool {
	for _, sp := range spans {
		if port >= sp.lo && port <= sp.hi {
			return true
		}
	}
	return false
}

func normalizeProcessRuleValue(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	if idx := strings.LastIndexAny(v, `/\`); idx >= 0 {
		v = v[idx+1:]
	}
	return strings.TrimSpace(v)
}

func matchProcessPattern(pattern, procLower string) bool {
	if pattern == "" || procLower == "" {
		return false
	}
	if strings.Contains(pattern, "*") {
		if wildcardMatchHost(pattern, procLower) {
			return true
		}
		if trimmed := strings.TrimSuffix(procLower, ".exe"); trimmed != procLower && wildcardMatchHost(pattern, trimmed) {
			return true
		}
		return false
	}
	if procLower == pattern {
		return true
	}
	return strings.TrimSuffix(procLower, ".exe") == strings.TrimSuffix(pattern, ".exe")
}

func matchProcessSet(set map[string]struct{}, procLower string) bool {
	if procLower == "" || len(set) == 0 {
		return false
	}
	if _, ok := set[procLower]; ok {
		return true
	}
	trimmed := strings.TrimSuffix(procLower, ".exe")
	if trimmed != procLower {
		if _, ok := set[trimmed]; ok {
			return true
		}
	} else {
		if _, ok := set[procLower+".exe"]; ok {
			return true
		}
	}
	return false
}

func containsIPv4Range(ranges []ipRange, ip4 net.IP) bool {
	if len(ranges) == 0 || len(ip4) < 4 {
		return false
	}
	v := binary.BigEndian.Uint32(ip4)
	idx := sort.Search(len(ranges), func(i int) bool {
		return ranges[i].hi >= v
	})
	return idx < len(ranges) && ranges[idx].lo <= v
}

func mergeIPRanges(raw []ipRange) []ipRange {
	if len(raw) == 0 {
		return nil
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].lo == raw[j].lo {
			return raw[i].hi < raw[j].hi
		}
		return raw[i].lo < raw[j].lo
	})
	merged := make([]ipRange, 0, len(raw))
	for _, r := range raw {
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

func mergeIPv6Spans(raw []ipv6Span) []ipv6Span {
	if len(raw) == 0 {
		return nil
	}
	sort.Slice(raw, func(i, j int) bool {
		return less128(raw[i].loHi, raw[i].loLo, raw[j].loHi, raw[j].loLo)
	})
	merged := make([]ipv6Span, 0, len(raw))
	for _, s := range raw {
		if n := len(merged); n > 0 && !less128(merged[n-1].hiHi, merged[n-1].hiLo, s.loHi, s.loLo) {
			if less128(merged[n-1].hiHi, merged[n-1].hiLo, s.hiHi, s.hiLo) {
				merged[n-1].hiHi, merged[n-1].hiLo = s.hiHi, s.hiLo
			}
			continue
		}
		merged = append(merged, s)
	}
	return merged
}
