package client

import (
	"bytes"
	"compress/zlib"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"ghostframe/internal/gft"
)

const (
	// DefaultRuleBundleURL points to the public pure-binary distribution release artifact.
	DefaultRuleBundleURL = "https://github.com/0xSny/Ghost/releases/latest/download/rules_bundle.zlib"

	ruleBundleMagic        = "KSLR"
	ruleBundleVersion      = uint32(1)
	ruleBundleVersionV2    = uint32(2)
	ruleBundleVersionV3    = uint32(3)
	ruleBundleHeaderSize   = 32
	ruleBundleHeaderSizeV2 = 48
	ruleBundleHeaderSizeV3 = 64
	maxRuleBundleBytes     = 10 << 20 // 10 MiB compressed safety cap
	maxRuleBundleEntries   = 600000
	maxRuleBundleCIDRs     = 100000
	ruleBundleFileName     = "rules_bundle.zlib"
)

//go:embed rules_bundle.zlib
var embeddedRulesBundleZlib []byte

var (
	embeddedBundleOnce sync.Once
	embeddedBundlePtr  *CompactRuleBundle
)

// CompactRuleBundle stores sorted ascending 64-bit domain hashes (and optional KSLR v2/v3
// exact/reject/category tables plus hot-updatable CN IPv4/IPv6 ranges) with zero heap pointers.
type CompactRuleBundle struct {
	Version               uint32
	Salt                  uint64
	ProxyHashes           []uint64
	DirectHashes          []uint64
	ProxyExactHashes      []uint64
	DirectExactHashes     []uint64
	RejectHashes          []uint64
	RejectExactHashes     []uint64
	AISuffixHashes        []uint64
	AIExactHashes         []uint64
	StreamingSuffixHashes []uint64
	StreamingExactHashes  []uint64
	CNIPv4                []ipRange
	CNIPv6                []ipv6Span
	Source                string // "embedded" or "local"
	UpdatedAt             int64
}

// TotalCount returns the total number of compact domain entries (Proxy + Direct + Reject).
func (b *CompactRuleBundle) TotalCount() int {
	if b == nil {
		return 0
	}
	return len(b.ProxyHashes) + len(b.DirectHashes) +
		len(b.ProxyExactHashes) + len(b.DirectExactHashes) +
		len(b.RejectHashes) + len(b.RejectExactHashes)
}

// RejectCount returns the total number of embedded ad/tracker reject domain entries.
func (b *CompactRuleBundle) RejectCount() int {
	if b == nil {
		return 0
	}
	return len(b.RejectHashes) + len(b.RejectExactHashes)
}

// MatchCategory checks whether hostLower belongs to a built-in embedded category ("AI", "STREAMING", "ADS").
func (b *CompactRuleBundle) MatchCategory(cat, hostLower string) bool {
	if b == nil || hostLower == "" {
		return false
	}
	var exact, suffix []uint64
	switch cat {
	case "AI":
		exact, suffix = b.AIExactHashes, b.AISuffixHashes
	case "STREAMING":
		exact, suffix = b.StreamingExactHashes, b.StreamingSuffixHashes
	case "ADS":
		exact, suffix = b.RejectExactHashes, b.RejectHashes
	default:
		return false
	}
	if len(exact) > 0 && containsUint64Sorted(exact, HashDomain64(hostLower, b.Salt)) {
		return true
	}
	if len(suffix) > 0 && lookupHashSuffix(hostLower, suffix, b.Salt) {
		return true
	}
	return false
}

// HashDomain64 hashes host (ASCII-lowercased, stripped of trailing dots) using FNV-1a 64-bit
// followed by a SplitMix64 avalanche finalizer with zero heap allocations.
func HashDomain64(s string, salt uint64) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	n := len(s)
	for n > 0 && s[n-1] == '.' {
		n--
	}
	h := uint64(offset64) ^ salt
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint64(c)
		h *= prime64
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

func containsUint64Sorted(sorted []uint64, target uint64) bool {
	lo, hi := 0, len(sorted)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if sorted[mid] < target {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(sorted) && sorted[lo] == target
}

func lookupHashSuffix(hostLower string, sorted []uint64, salt uint64) bool {
	if hostLower == "" || len(sorted) == 0 {
		return false
	}
	if containsUint64Sorted(sorted, HashDomain64(hostLower, salt)) {
		return true
	}
	for i := 0; i < len(hostLower); i++ {
		if hostLower[i] == '.' && i+1 < len(hostLower) {
			if containsUint64Sorted(sorted, HashDomain64(hostLower[i+1:], salt)) {
				return true
			}
		}
	}
	return false
}

// ContainsProxySuffix checks exact domain and all parent domain suffixes in ProxyHashes.
func (b *CompactRuleBundle) ContainsProxySuffix(hostLower string) bool {
	if b == nil {
		return false
	}
	return lookupHashSuffix(hostLower, b.ProxyHashes, b.Salt)
}

// ContainsDirectSuffix checks exact domain and all parent domain suffixes in DirectHashes.
func (b *CompactRuleBundle) ContainsDirectSuffix(hostLower string) bool {
	if b == nil {
		return false
	}
	return lookupHashSuffix(hostLower, b.DirectHashes, b.Salt)
}

// MatchMostSpecific walks hostLower from the full name up through its parent suffixes and returns
// the action of the first (most specific) level present in either table, so a Direct entry such as
// "cn.bing.com" is not shadowed by a broader Proxy entry like "bing.com". At the same level Proxy
// wins (the encoder already guarantees the two tables are disjoint). Each level is hashed once.
func (b *CompactRuleBundle) MatchMostSpecific(hostLower string) (act RouteAction, found bool) {
	return b.MatchMostSpecificWithAds(hostLower, false)
}

// MatchMostSpecificWithAds evaluates exact domain tables first, then walks suffix tables from
// most specific to broadest. When blockAds is true, Reject tables are also checked (highest priority
// at the same specificity level).
func (b *CompactRuleBundle) MatchMostSpecificWithAds(hostLower string, blockAds bool) (act RouteAction, found bool) {
	if b == nil || hostLower == "" {
		return ActionProxy, false
	}
	fullHash := HashDomain64(hostLower, b.Salt)
	if blockAds && len(b.RejectExactHashes) > 0 && containsUint64Sorted(b.RejectExactHashes, fullHash) {
		return ActionReject, true
	}
	if len(b.ProxyExactHashes) > 0 && containsUint64Sorted(b.ProxyExactHashes, fullHash) {
		return ActionProxy, true
	}
	if len(b.DirectExactHashes) > 0 && containsUint64Sorted(b.DirectExactHashes, fullHash) {
		return ActionDirect, true
	}

	if len(b.ProxyHashes) == 0 && len(b.DirectHashes) == 0 && (!blockAds || len(b.RejectHashes) == 0) {
		return ActionProxy, false
	}
	checkHash := func(h uint64) (RouteAction, bool) {
		if blockAds && len(b.RejectHashes) > 0 && containsUint64Sorted(b.RejectHashes, h) {
			return ActionReject, true
		}
		if len(b.ProxyHashes) > 0 && containsUint64Sorted(b.ProxyHashes, h) {
			return ActionProxy, true
		}
		if len(b.DirectHashes) > 0 && containsUint64Sorted(b.DirectHashes, h) {
			return ActionDirect, true
		}
		return ActionProxy, false
	}
	if a, ok := checkHash(fullHash); ok {
		return a, true
	}
	for i := 0; i < len(hostLower); i++ {
		if hostLower[i] == '.' && i+1 < len(hostLower) {
			if a, ok := checkHash(HashDomain64(hostLower[i+1:], b.Salt)); ok {
				return a, true
			}
		}
	}
	return ActionProxy, false
}

// CompactRuleBundleV2Input holds normalized domain sets, embedded category sets (AI/Streaming),
// and optional raw CN CIDR payloads for encoding a KSLR v2/v3 bundle.
type CompactRuleBundleV2Input struct {
	ProxySuffix     []string
	DirectSuffix    []string
	ProxyExact      []string
	DirectExact     []string
	RejectSuffix    []string
	RejectExact     []string
	AISuffix        []string
	AIExact         []string
	StreamingSuffix []string
	StreamingExact  []string
	// CNIPv4Raw holds packed 5-byte records (4B big-endian IPv4 + 1B prefixLen).
	CNIPv4Raw []byte
	// CNIPv6Raw holds packed 17-byte records (16B IPv6 + 1B prefixLen).
	CNIPv6Raw []byte
}

// EncodeCompactRuleBundleV2 encodes suffix, exact, reject, category (AI/Streaming) hash tables and
// optional CN IPv4/IPv6 CIDR tables into a zlib-compressed KSLR v2/v3 bundle with a collision-free 64-bit salt.
func EncodeCompactRuleBundleV2(in CompactRuleBundleV2Input) ([]byte, uint64, error) {
	if len(in.CNIPv4Raw)%5 != 0 {
		return nil, 0, errors.New("rules: CNIPv4Raw must be a multiple of 5 bytes")
	}
	if len(in.CNIPv6Raw)%17 != 0 {
		return nil, 0, errors.New("rules: CNIPv6Raw must be a multiple of 17 bytes")
	}

	pSuf := normalizeDomainSlice(in.ProxySuffix)
	dSuf := subtractDomainSlice(normalizeDomainSlice(in.DirectSuffix), pSuf)
	pEx := normalizeDomainSlice(in.ProxyExact)
	dEx := subtractDomainSlice(normalizeDomainSlice(in.DirectExact), pEx)
	rSuf := normalizeDomainSlice(in.RejectSuffix)
	rEx := normalizeDomainSlice(in.RejectExact)
	aiSuf := normalizeDomainSlice(in.AISuffix)
	aiEx := normalizeDomainSlice(in.AIExact)
	stSuf := normalizeDomainSlice(in.StreamingSuffix)
	stEx := normalizeDomainSlice(in.StreamingExact)

	// Collect all distinct strings across every table so a single collision-free salt covers all of them.
	allSet := make(map[string]struct{}, len(pSuf)+len(dSuf)+len(pEx)+len(dEx)+len(rSuf)+len(rEx)+len(aiSuf)+len(aiEx)+len(stSuf)+len(stEx))
	for _, list := range [][]string{pSuf, dSuf, pEx, dEx, rSuf, rEx, aiSuf, aiEx, stSuf, stEx} {
		for _, d := range list {
			allSet[d] = struct{}{}
		}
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
		return nil, 0, errors.New("rules: failed to find collision-free 64-bit salt for v2/v3 bundle")
	}

	hashList := func(list []string) []uint64 {
		out := make([]uint64, len(list))
		for i, d := range list {
			out[i] = HashDomain64(d, salt)
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}

	pSufH := hashList(pSuf)
	dSufH := hashList(dSuf)
	pExH := hashList(pEx)
	dExH := hashList(dEx)
	rSufH := hashList(rSuf)
	rExH := hashList(rEx)
	aiSufH := hashList(aiSuf)
	aiExH := hashList(aiEx)
	stSufH := hashList(stSuf)
	stExH := hashList(stEx)

	v4Count := len(in.CNIPv4Raw) / 5
	v6Count := len(in.CNIPv6Raw) / 17
	hasV3Categories := len(aiSufH) > 0 || len(aiExH) > 0 || len(stSufH) > 0 || len(stExH) > 0

	var out bytes.Buffer
	zw, err := zlib.NewWriterLevel(&out, zlib.BestCompression)
	if err != nil {
		return nil, 0, err
	}
	var hdr [ruleBundleHeaderSizeV3]byte
	copy(hdr[0:4], ruleBundleMagic)
	hdrLen := ruleBundleHeaderSizeV2
	if hasV3Categories {
		binary.LittleEndian.PutUint32(hdr[4:8], ruleBundleVersionV3)
		hdrLen = ruleBundleHeaderSizeV3
	} else {
		binary.LittleEndian.PutUint32(hdr[4:8], ruleBundleVersionV2)
	}
	binary.LittleEndian.PutUint64(hdr[8:16], salt)
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(pSufH)))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(dSufH)))
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(pExH)))
	binary.LittleEndian.PutUint32(hdr[28:32], uint32(len(dExH)))
	binary.LittleEndian.PutUint32(hdr[32:36], uint32(len(rSufH)))
	binary.LittleEndian.PutUint32(hdr[36:40], uint32(len(rExH)))
	binary.LittleEndian.PutUint32(hdr[40:44], uint32(v4Count))
	binary.LittleEndian.PutUint32(hdr[44:48], uint32(v6Count))
	binary.LittleEndian.PutUint32(hdr[48:52], uint32(len(aiSufH)))
	binary.LittleEndian.PutUint32(hdr[52:56], uint32(len(aiExH)))
	binary.LittleEndian.PutUint32(hdr[56:60], uint32(len(stSufH)))
	binary.LittleEndian.PutUint32(hdr[60:64], uint32(len(stExH)))

	if _, err := zw.Write(hdr[:hdrLen]); err != nil {
		_ = zw.Close()
		return nil, 0, err
	}
	slicesToWrite := [][]uint64{pSufH, dSufH, pExH, dExH, rSufH, rExH}
	if hasV3Categories {
		slicesToWrite = append(slicesToWrite, aiSufH, aiExH, stSufH, stExH)
	}
	for _, sl := range slicesToWrite {
		if err := writeUint64SliceLE(zw, sl); err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
	}
	if len(in.CNIPv4Raw) > 0 {
		if _, err := zw.Write(in.CNIPv4Raw); err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
	}
	if len(in.CNIPv6Raw) > 0 {
		if _, err := zw.Write(in.CNIPv6Raw); err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	return out.Bytes(), salt, nil
}

func subtractDomainSlice(base, exclude []string) []string {
	if len(base) == 0 || len(exclude) == 0 {
		return base
	}
	ex := make(map[string]struct{}, len(exclude))
	for _, d := range exclude {
		ex[d] = struct{}{}
	}
	out := make([]string, 0, len(base))
	for _, d := range base {
		if _, drop := ex[d]; !drop {
			out = append(out, d)
		}
	}
	return out
}

// EncodeCompactRuleBundle computes collision-free sorted 64-bit hash slices for proxy & direct
// domain suffix sets and returns a zlib-compressed KSLR binary bundle.
func EncodeCompactRuleBundle(proxyDomains, directDomains []string) ([]byte, uint64, int, int, error) {
	proxyClean := normalizeDomainSlice(proxyDomains)
	directClean := normalizeDomainSlice(directDomains)

	// Disjointness invariant: Proxy strictly wins over Direct.
	proxySet := make(map[string]struct{}, len(proxyClean))
	for _, d := range proxyClean {
		proxySet[d] = struct{}{}
	}
	filteredDirect := directClean[:0]
	for _, d := range directClean {
		if _, dup := proxySet[d]; !dup {
			filteredDirect = append(filteredDirect, d)
		}
	}
	directClean = filteredDirect

	var salt uint64
	var pHashes, dHashes []uint64
	for attempt := 0; attempt < 64; attempt++ {
		s := uint64(attempt)
		pHashes = make([]uint64, len(proxyClean))
		dHashes = make([]uint64, len(directClean))
		for i, d := range proxyClean {
			pHashes[i] = HashDomain64(d, s)
		}
		for i, d := range directClean {
			dHashes[i] = HashDomain64(d, s)
		}
		sort.Slice(pHashes, func(i, j int) bool { return pHashes[i] < pHashes[j] })
		sort.Slice(dHashes, func(i, j int) bool { return dHashes[i] < dHashes[j] })

		if !hasDuplicateUint64(pHashes) && !hasDuplicateUint64(dHashes) && !hasCrossCollision(pHashes, dHashes) {
			salt = s
			goto encode
		}
	}
	return nil, 0, 0, 0, errors.New("rules: failed to find collision-free 64-bit salt")

encode:
	var out bytes.Buffer
	zw, err := zlib.NewWriterLevel(&out, zlib.BestCompression)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	var hdr [ruleBundleHeaderSize]byte
	copy(hdr[0:4], ruleBundleMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], ruleBundleVersion)
	binary.LittleEndian.PutUint64(hdr[8:16], salt)
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(pHashes)))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(dHashes)))
	if _, err := zw.Write(hdr[:]); err != nil {
		_ = zw.Close()
		return nil, 0, 0, 0, err
	}
	if err := writeUint64SliceLE(zw, pHashes); err != nil {
		_ = zw.Close()
		return nil, 0, 0, 0, err
	}
	if err := writeUint64SliceLE(zw, dHashes); err != nil {
		_ = zw.Close()
		return nil, 0, 0, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, 0, 0, err
	}
	return out.Bytes(), salt, len(pHashes), len(dHashes), nil
}

func normalizeDomainSlice(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := strings.TrimSpace(strings.ToLower(raw))
		d = strings.TrimPrefix(d, "+.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || !strings.Contains(d, ".") {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func hasDuplicateUint64(sorted []uint64) bool {
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return true
		}
	}
	return false
}

func hasCrossCollision(a, b []uint64) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			return true
		}
		if a[i] < b[j] {
			i++
		} else {
			j++
		}
	}
	return false
}

func writeUint64SliceLE(w io.Writer, vals []uint64) error {
	var buf [4096 * 8]byte
	for off := 0; off < len(vals); {
		chunk := len(vals) - off
		if chunk > 4096 {
			chunk = 4096
		}
		for k := 0; k < chunk; k++ {
			binary.LittleEndian.PutUint64(buf[k*8:k*8+8], vals[off+k])
		}
		if _, err := w.Write(buf[:chunk*8]); err != nil {
			return err
		}
		off += chunk
	}
	return nil
}

func readUint64SliceLE(r io.Reader, count int) ([]uint64, error) {
	out := make([]uint64, count)
	var buf [4096 * 8]byte
	for off := 0; off < count; {
		chunk := count - off
		if chunk > 4096 {
			chunk = 4096
		}
		nBytes := chunk * 8
		if _, err := io.ReadFull(r, buf[:nBytes]); err != nil {
			return nil, err
		}
		for k := 0; k < chunk; k++ {
			out[off+k] = binary.LittleEndian.Uint64(buf[k*8 : k*8+8])
		}
		off += chunk
	}
	return out, nil
}

// DecodeCompactRuleBundle streams and validates a zlib-compressed KSLR v1 or v2 bundle directly into
// pointer-free sorted uint64 slices (and optional hot-updatable CN IPv4/IPv6 CIDR spans) without
// keeping uncompressed raw bytes on the heap.
func DecodeCompactRuleBundle(zlibData []byte, source string, updatedAt int64) (*CompactRuleBundle, error) {
	if len(zlibData) == 0 || len(zlibData) > maxRuleBundleBytes {
		return nil, errors.New("rules: invalid compressed bundle size")
	}
	zr, err := zlib.NewReader(bytes.NewReader(zlibData))
	if err != nil {
		return nil, fmt.Errorf("rules: zlib open failed: %w", err)
	}
	defer zr.Close()

	var hdr [ruleBundleHeaderSize]byte
	if _, err := io.ReadFull(zr, hdr[:]); err != nil {
		return nil, fmt.Errorf("rules: header read failed: %w", err)
	}
	if string(hdr[0:4]) != ruleBundleMagic {
		return nil, errors.New("rules: invalid KSLR magic")
	}
	ver := binary.LittleEndian.Uint32(hdr[4:8])
	salt := binary.LittleEndian.Uint64(hdr[8:16])
	proxyN := int(binary.LittleEndian.Uint32(hdr[16:20]))
	directN := int(binary.LittleEndian.Uint32(hdr[20:24]))

	var proxyExactN, directExactN, rejectN, rejectExactN, cnV4N, cnV6N int
	var aiSufN, aiExN, stSufN, stExN int
	switch ver {
	case ruleBundleVersion:
		if proxyN < 0 || directN < 0 || proxyN+directN > maxRuleBundleEntries {
			return nil, errors.New("rules: entry count out of bounds")
		}
	case ruleBundleVersionV2, ruleBundleVersionV3:
		var ext [ruleBundleHeaderSizeV2 - ruleBundleHeaderSize]byte
		if _, err := io.ReadFull(zr, ext[:]); err != nil {
			return nil, fmt.Errorf("rules: v2 extended header read failed: %w", err)
		}
		proxyExactN = int(binary.LittleEndian.Uint32(hdr[24:28]))
		directExactN = int(binary.LittleEndian.Uint32(hdr[28:32]))
		rejectN = int(binary.LittleEndian.Uint32(ext[0:4]))
		rejectExactN = int(binary.LittleEndian.Uint32(ext[4:8]))
		cnV4N = int(binary.LittleEndian.Uint32(ext[8:12]))
		cnV6N = int(binary.LittleEndian.Uint32(ext[12:16]))
		if ver == ruleBundleVersionV3 {
			var ext3 [ruleBundleHeaderSizeV3 - ruleBundleHeaderSizeV2]byte
			if _, err := io.ReadFull(zr, ext3[:]); err != nil {
				return nil, fmt.Errorf("rules: v3 extended header read failed: %w", err)
			}
			aiSufN = int(binary.LittleEndian.Uint32(ext3[0:4]))
			aiExN = int(binary.LittleEndian.Uint32(ext3[4:8]))
			stSufN = int(binary.LittleEndian.Uint32(ext3[8:12]))
			stExN = int(binary.LittleEndian.Uint32(ext3[12:16]))
		}
		totalDom := proxyN + directN + proxyExactN + directExactN + rejectN + rejectExactN + aiSufN + aiExN + stSufN + stExN
		if proxyN < 0 || directN < 0 || proxyExactN < 0 || directExactN < 0 || rejectN < 0 || rejectExactN < 0 ||
			aiSufN < 0 || aiExN < 0 || stSufN < 0 || stExN < 0 ||
			totalDom > maxRuleBundleEntries || cnV4N < 0 || cnV6N < 0 || cnV4N+cnV6N > maxRuleBundleCIDRs {
			return nil, errors.New("rules: v2/v3 entry count out of bounds")
		}
	default:
		return nil, fmt.Errorf("rules: unsupported bundle version %d", ver)
	}

	readSorted := func(n int, name string) ([]uint64, error) {
		if n == 0 {
			return nil, nil
		}
		sl, rerr := readUint64SliceLE(zr, n)
		if rerr != nil {
			return nil, fmt.Errorf("rules: read %s failed: %w", name, rerr)
		}
		if !sort.SliceIsSorted(sl, func(i, j int) bool { return sl[i] < sl[j] }) {
			return nil, fmt.Errorf("rules: unsorted %s hash table", name)
		}
		return sl, nil
	}

	pHashes, err := readSorted(proxyN, "proxy")
	if err != nil {
		return nil, err
	}
	dHashes, err := readSorted(directN, "direct")
	if err != nil {
		return nil, err
	}
	pExact, err := readSorted(proxyExactN, "proxy_exact")
	if err != nil {
		return nil, err
	}
	dExact, err := readSorted(directExactN, "direct_exact")
	if err != nil {
		return nil, err
	}
	rHashes, err := readSorted(rejectN, "reject")
	if err != nil {
		return nil, err
	}
	rExact, err := readSorted(rejectExactN, "reject_exact")
	if err != nil {
		return nil, err
	}
	aiSuf, err := readSorted(aiSufN, "ai_suffix")
	if err != nil {
		return nil, err
	}
	aiEx, err := readSorted(aiExN, "ai_exact")
	if err != nil {
		return nil, err
	}
	stSuf, err := readSorted(stSufN, "streaming_suffix")
	if err != nil {
		return nil, err
	}
	stEx, err := readSorted(stExN, "streaming_exact")
	if err != nil {
		return nil, err
	}

	var cnV4 []ipRange
	if cnV4N > 0 {
		rawV4 := make([]byte, cnV4N*5)
		if _, err := io.ReadFull(zr, rawV4); err != nil {
			return nil, fmt.Errorf("rules: read cn_ipv4 failed: %w", err)
		}
		cnV4 = decodePackedIPv4Ranges(rawV4)
	}
	var cnV6 []ipv6Span
	if cnV6N > 0 {
		rawV6 := make([]byte, cnV6N*17)
		if _, err := io.ReadFull(zr, rawV6); err != nil {
			return nil, fmt.Errorf("rules: read cn_ipv6 failed: %w", err)
		}
		cnV6 = decodePackedIPv6Spans(rawV6)
	}

	var tail [1]byte
	if n, rerr := zr.Read(tail[:]); n > 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
		return nil, errors.New("rules: trailing bytes after bundle payload")
	}

	return &CompactRuleBundle{
		Version:               ver,
		Salt:                  salt,
		ProxyHashes:           pHashes,
		DirectHashes:          dHashes,
		ProxyExactHashes:      pExact,
		DirectExactHashes:     dExact,
		RejectHashes:          rHashes,
		RejectExactHashes:     rExact,
		AISuffixHashes:        aiSuf,
		AIExactHashes:         aiEx,
		StreamingSuffixHashes: stSuf,
		StreamingExactHashes:  stEx,
		CNIPv4:                cnV4,
		CNIPv6:                cnV6,
		Source:                source,
		UpdatedAt:             updatedAt,
	}, nil
}

func decodePackedIPv4Ranges(raw []byte) []ipRange {
	n := len(raw) / 5
	out := make([]ipRange, 0, n)
	for i := 0; i < n; i++ {
		off := i * 5
		ipU32 := binary.BigEndian.Uint32(raw[off : off+4])
		pref := raw[off+4]
		if pref > 32 {
			continue
		}
		var mask uint32
		if pref > 0 {
			mask = ^uint32(0) << (32 - pref)
		}
		lo := ipU32 & mask
		out = append(out, ipRange{lo: lo, hi: lo | ^mask})
	}
	return out
}

func decodePackedIPv6Spans(raw []byte) []ipv6Span {
	n := len(raw) / 17
	ranges := make([]ipv6Range, 0, n)
	for i := 0; i < n; i++ {
		off := i * 17
		pref := int(raw[off+16])
		if pref > 128 {
			continue
		}
		hi := binary.BigEndian.Uint64(raw[off : off+8])
		lo := binary.BigEndian.Uint64(raw[off+8 : off+16])
		var maskHi, maskLo uint64
		if pref == 0 {
			maskHi, maskLo = 0, 0
		} else if pref <= 64 {
			maskHi = ^uint64(0) << (64 - pref)
		} else {
			maskHi = ^uint64(0)
			maskLo = ^uint64(0) << (128 - pref)
		}
		ranges = append(ranges, ipv6Range{
			netHi:  hi & maskHi,
			netLo:  lo & maskLo,
			maskHi: maskHi,
			maskLo: maskLo,
		})
	}
	return buildIPv6Spans(ranges)
}

func loadEmbeddedCompactRuleBundle() *CompactRuleBundle {
	embeddedBundleOnce.Do(func() {
		if len(embeddedRulesBundleZlib) == 0 {
			return
		}
		b, err := DecodeCompactRuleBundle(embeddedRulesBundleZlib, "embedded", 0)
		if err == nil {
			embeddedBundlePtr = b
		}
	})
	return embeddedBundlePtr
}

// LoadCompactRuleBundleFromDir loads <dataDir>/rules_bundle.zlib when present and valid,
// otherwise falling back cleanly to the embedded KSLR bundle.
func LoadCompactRuleBundleFromDir(dataDir string) *CompactRuleBundle {
	if dir := strings.TrimSpace(dataDir); dir != "" {
		p := filepath.Join(dir, ruleBundleFileName)
		if info, err := os.Stat(p); err == nil && info.Size() > 0 && info.Size() <= maxRuleBundleBytes {
			if raw, rerr := os.ReadFile(p); rerr == nil {
				if b, derr := DecodeCompactRuleBundle(raw, "local", info.ModTime().Unix()); derr == nil && b.TotalCount() > 0 {
					return b
				}
			}
		}
	}
	return loadEmbeddedCompactRuleBundle()
}

type dataStreamNetConn struct {
	gft.DataStream
}

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }

func (c dataStreamNetConn) LocalAddr() net.Addr                { return dummyAddr("127.0.0.1:0") }
func (c dataStreamNetConn) RemoteAddr() net.Addr               { return dummyAddr(c.RemoteTarget()) }
func (c dataStreamNetConn) SetDeadline(t time.Time) error      { return nil }
func (c dataStreamNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c dataStreamNetConn) SetWriteDeadline(t time.Time) error { return nil }

func (e *Engine) fetchRuleBundleBytes(ctx context.Context, targetURL string) ([]byte, error) {
	var lastErr error
	// Try over encrypted tunnel first when connected (GitHub is often blocked directly in CN).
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
		if b, err := httpGetBounded(ctx, tr, targetURL, maxRuleBundleBytes); err == nil {
			tr.CloseIdleConnections()
			return b, nil
		} else {
			tr.CloseIdleConnections()
			lastErr = err
		}
	}

	// Fallback: direct physical interface dialer (e.g., when user configured a reachable mirror URL).
	trDirect := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       e.DirectDialContext,
	}
	b, err := httpGetBounded(ctx, trDirect, targetURL, maxRuleBundleBytes)
	trDirect.CloseIdleConnections()
	if err == nil {
		return b, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("tunnel fetch failed (%v); direct fetch failed (%v)", lastErr, err)
	}
	return nil, err
}

func httpGetBounded(ctx context.Context, tr *http.Transport, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Kestrel-RuleProvider/"+Version)
	cli := &http.Client{Transport: tr, Timeout: 25 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %d from %s", resp.StatusCode, rawURL)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("rule bundle exceeds max size (%d bytes)", maxBytes)
	}
	return b, nil
}

// UpdateRuleBundle downloads, verifies, persists, and hot-reloads rules_bundle.zlib with zero restart.
func (e *Engine) UpdateRuleBundle(ctx context.Context, rawURL string) (RuleStats, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		e.mu.RLock()
		u = strings.TrimSpace(e.config.RuleBundleURL)
		e.mu.RUnlock()
	}
	if u == "" {
		u = DefaultRuleBundleURL
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
	}

	raw, err := e.fetchRuleBundleBytes(ctx, u)
	if err != nil {
		return e.router.Stats(), err
	}
	st, err := e.ApplyRuleBundleBytes(raw)
	if err != nil {
		return st, err
	}
	if _, _, rsErr := e.RefreshRuleSets(ctx); rsErr != nil {
		e.Logf("[RuleSet] 部分外部规则集刷新失败: %v", rsErr)
	}
	return e.router.Stats(), nil
}

// ApplyRuleBundleBytes validates raw rules_bundle.zlib bytes, writes them to disk if a data dir
// is configured, swaps the router's active zero-pointer hash bundle (and CN CIDRs if KSLR v2),
// and clears smart DNS cache.
func (e *Engine) ApplyRuleBundleBytes(raw []byte) (RuleStats, error) {
	nowUnix := time.Now().Unix()
	bundle, err := DecodeCompactRuleBundle(raw, "local", nowUnix)
	if err != nil {
		return e.router.Stats(), err
	}
	if bundle.TotalCount() == 0 {
		return e.router.Stats(), errors.New("rules: empty bundle")
	}

	if dir := e.RuleDataDir(); dir != "" {
		_ = os.MkdirAll(dir, 0o700)
		dst := filepath.Join(dir, ruleBundleFileName)
		tmp := dst + ".tmp"
		if werr := os.WriteFile(tmp, raw, 0o644); werr != nil {
			return e.router.Stats(), werr
		}
		if rerr := os.Rename(tmp, dst); rerr != nil {
			_ = os.Remove(tmp)
			return e.router.Stats(), rerr
		}
	}

	e.router.SetCompactBundle(bundle)
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
	runtime.GC()
	st := e.router.Stats()
	e.Logf("[RuleSet] Hot-reloaded compact bundle v%d: %d domains (proxy=%d, direct=%d, reject=%d), %d CN CIDRs",
		bundle.Version, st.BuiltinDomains, st.ProxyDomains, st.DirectDomains, st.RejectDomains, st.BuiltinCIDRs)
	return st, nil
}
