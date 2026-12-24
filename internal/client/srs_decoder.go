package client

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	srsItemQueryType               uint8 = 0
	srsItemNetwork                 uint8 = 1
	srsItemDomain                  uint8 = 2
	srsItemDomainKeyword           uint8 = 3
	srsItemDomainRegex             uint8 = 4
	srsItemSourceIPCIDR            uint8 = 5
	srsItemIPCIDR                  uint8 = 6
	srsItemSourcePort              uint8 = 7
	srsItemSourcePortRange         uint8 = 8
	srsItemPort                    uint8 = 9
	srsItemPortRange               uint8 = 10
	srsItemProcessName             uint8 = 11
	srsItemProcessPath             uint8 = 12
	srsItemPackageName             uint8 = 13
	srsItemWIFISSID                uint8 = 14
	srsItemWIFIBSSID               uint8 = 15
	srsItemAdGuardDomain           uint8 = 16
	srsItemProcessPathRegex        uint8 = 17
	srsItemNetworkType             uint8 = 18
	srsItemNetworkIsExpensive      uint8 = 19
	srsItemNetworkIsConstrained    uint8 = 20
	srsItemNetworkInterfaceAddress uint8 = 21
	srsItemDefaultInterfaceAddress uint8 = 22
	srsItemPackageNameRegex        uint8 = 23
	srsItemFinal                   uint8 = 0xFF

	srsMaxVersion      = 5
	srsMaxRules        = 4096
	srsMaxSliceLen     = 2_000_000
	srsMaxBytesLen     = 32 << 20
	srsMaxLogicalDepth = 32
)

const (
	srsPrefixLabel = '\r'
	srsRootLabel   = '\n'
)

// IsSRSBinary reports whether raw starts with the sing-box binary rule-set magic "SRS".
func IsSRSBinary(raw []byte) bool {
	return len(raw) >= 4 && raw[0] == 'S' && raw[1] == 'R' && raw[2] == 'S'
}

type srsCompiledRule struct {
	invert         bool
	isLogical      bool
	logicalAnd     bool
	subRules       []srsCompiledRule
	domainMatcher  *srsDomainMatcher
	adGuardMatcher *srsAdGuardMatcher
	keywords       []string
	regexps        []*regexp.Regexp
	v4Ranges       []ipRange
	v6Spans        []ipv6Span
	ports          []portSpan
	processNames   map[string]struct{}
	hasUnsupported bool
}

func (r *srsCompiledRule) match(hostLower string, ip net.IP, port uint16, procLower string) bool {
	var ok bool
	if r.isLogical {
		if len(r.subRules) == 0 {
			ok = false
		} else if r.logicalAnd {
			ok = true
			for i := range r.subRules {
				if !r.subRules[i].match(hostLower, ip, port, procLower) {
					ok = false
					break
				}
			}
		} else {
			ok = false
			for i := range r.subRules {
				if r.subRules[i].match(hostLower, ip, port, procLower) {
					ok = true
					break
				}
			}
		}
	} else {
		ok = r.matchDefault(hostLower, ip, port, procLower)
	}
	if r.invert {
		return !ok
	}
	return ok
}

// matchDefault follows sing-box DefaultHeadlessRule semantics:
// every populated predicate category must match (AND across categories, OR within each category).
func (r *srsCompiledRule) matchDefault(hostLower string, ip net.IP, port uint16, procLower string) bool {
	hasAny := false

	// Domain group: domain/suffix matcher, adguard matcher, keyword, regex (OR within domain predicates).
	hasDomainPred := r.domainMatcher != nil || r.adGuardMatcher != nil || len(r.keywords) > 0 || len(r.regexps) > 0
	if hasDomainPred {
		hasAny = true
		if hostLower == "" {
			return false
		}
		matched := false
		if r.domainMatcher != nil && r.domainMatcher.Match(hostLower) {
			matched = true
		}
		if !matched && r.adGuardMatcher != nil && r.adGuardMatcher.Match(hostLower) {
			matched = true
		}
		if !matched {
			for _, kw := range r.keywords {
				if strings.Contains(hostLower, kw) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, re := range r.regexps {
				if re.MatchString(hostLower) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}

	if len(r.v4Ranges) > 0 || len(r.v6Spans) > 0 {
		hasAny = true
		if ip == nil {
			return false
		}
		if ip4 := ip.To4(); ip4 != nil {
			if !containsIPv4Range(r.v4Ranges, ip4) {
				return false
			}
		} else if ip16 := ip.To16(); ip16 != nil {
			if !containsIPv6(r.v6Spans, ip16) {
				return false
			}
		} else {
			return false
		}
	}

	if len(r.ports) > 0 {
		hasAny = true
		if port == 0 || !matchPortSpans(r.ports, port) {
			return false
		}
	}

	if len(r.processNames) > 0 {
		hasAny = true
		if procLower == "" || !matchProcessSet(r.processNames, procLower) {
			return false
		}
	}

	return hasAny && !r.hasUnsupported
}

func (r *srsCompiledRule) entryCount() int {
	if r.isLogical {
		n := 0
		for i := range r.subRules {
			n += r.subRules[i].entryCount()
		}
		return n
	}
	n := len(r.keywords) + len(r.regexps) + len(r.v4Ranges) + len(r.v6Spans) + len(r.ports) + len(r.processNames)
	if r.domainMatcher != nil {
		n += r.domainMatcher.approxCount()
	}
	if r.adGuardMatcher != nil {
		n += r.adGuardMatcher.approxCount()
	}
	return n
}

func decodeSRSRuleSet(raw []byte) ([]srsCompiledRule, int, error) {
	if !IsSRSBinary(raw) {
		return nil, 0, errors.New("srs: invalid magic")
	}
	ver := raw[3]
	if ver == 0 || ver > srsMaxVersion {
		return nil, 0, fmt.Errorf("srs: unsupported version %d", ver)
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw[4:]))
	if err != nil {
		return nil, 0, fmt.Errorf("srs: zlib open failed: %w", err)
	}
	defer zr.Close()

	br := bufio.NewReader(io.LimitReader(zr, srsMaxBytesLen))
	count, err := binary.ReadUvarint(br)
	if err != nil {
		return nil, 0, fmt.Errorf("srs: read rule count: %w", err)
	}
	if count > srsMaxRules {
		return nil, 0, fmt.Errorf("srs: rule count %d exceeds limit", count)
	}

	rules := make([]srsCompiledRule, 0, count)
	totalEntries := 0
	for i := uint64(0); i < count; i++ {
		rule, rerr := readSRSRule(br, 0)
		if rerr != nil {
			return nil, 0, fmt.Errorf("srs: rule[%d]: %w", i, rerr)
		}
		totalEntries += rule.entryCount()
		rules = append(rules, rule)
	}
	return rules, totalEntries, nil
}

func readSRSRule(r *bufio.Reader, depth int) (srsCompiledRule, error) {
	if depth > srsMaxLogicalDepth {
		return srsCompiledRule{}, errors.New("logical rule nested too deep")
	}
	rt, err := r.ReadByte()
	if err != nil {
		return srsCompiledRule{}, err
	}
	switch rt {
	case 0:
		return readSRSDefaultRule(r)
	case 1:
		return readSRSLogicalRule(r, depth)
	default:
		return srsCompiledRule{}, fmt.Errorf("unknown rule type %d", rt)
	}
}

func readSRSLogicalRule(r *bufio.Reader, depth int) (srsCompiledRule, error) {
	mode, err := r.ReadByte()
	if err != nil {
		return srsCompiledRule{}, err
	}
	if mode != 0 && mode != 1 {
		return srsCompiledRule{}, fmt.Errorf("unknown logical mode %d", mode)
	}
	length, err := binary.ReadUvarint(r)
	if err != nil {
		return srsCompiledRule{}, err
	}
	if length > srsMaxRules {
		return srsCompiledRule{}, fmt.Errorf("logical sub-rule count %d exceeds limit", length)
	}
	subs := make([]srsCompiledRule, 0, length)
	for i := uint64(0); i < length; i++ {
		sub, serr := readSRSRule(r, depth+1)
		if serr != nil {
			return srsCompiledRule{}, serr
		}
		subs = append(subs, sub)
	}
	invByte, err := r.ReadByte()
	if err != nil {
		return srsCompiledRule{}, err
	}
	return srsCompiledRule{
		isLogical:  true,
		logicalAnd: mode == 0,
		subRules:   subs,
		invert:     invByte != 0,
	}, nil
}

func readSRSDefaultRule(r *bufio.Reader) (srsCompiledRule, error) {
	var rule srsCompiledRule
	for {
		itemType, err := r.ReadByte()
		if err != nil {
			return srsCompiledRule{}, err
		}
		switch itemType {
		case srsItemFinal:
			invByte, err := r.ReadByte()
			if err != nil {
				return srsCompiledRule{}, err
			}
			rule.invert = invByte != 0
			return rule, nil

		case srsItemQueryType:
			if _, err := readSRSUint16Slice(r); err != nil {
				return srsCompiledRule{}, err
			}
		case srsItemNetwork:
			if _, err := readSRSStringSlice(r); err != nil {
				return srsCompiledRule{}, err
			}
		case srsItemDomain:
			m, err := readSRSDomainMatcher(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			rule.domainMatcher = m
		case srsItemAdGuardDomain:
			m, err := readSRSAdGuardMatcher(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			rule.adGuardMatcher = m
		case srsItemDomainKeyword:
			kws, err := readSRSStringSlice(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			for _, kw := range kws {
				kw = strings.ToLower(strings.TrimSpace(kw))
				if kw != "" {
					rule.keywords = append(rule.keywords, kw)
				}
			}
		case srsItemDomainRegex:
			res, err := readSRSStringSlice(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			for _, pat := range res {
				if compiled, cerr := regexp.Compile(pat); cerr == nil {
					rule.regexps = append(rule.regexps, compiled)
				}
			}
		case srsItemSourceIPCIDR:
			if _, _, err := readSRSIPSet(r); err != nil {
				return srsCompiledRule{}, err
			}
			rule.hasUnsupported = true
		case srsItemIPCIDR:
			v4, v6, err := readSRSIPSet(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			rule.v4Ranges = mergeIPRanges(append(rule.v4Ranges, v4...))
			rule.v6Spans = mergeIPv6Spans(append(rule.v6Spans, v6...))
		case srsItemSourcePort:
			if _, err := readSRSUint16Slice(r); err != nil {
				return srsCompiledRule{}, err
			}
			rule.hasUnsupported = true
		case srsItemSourcePortRange:
			if _, err := readSRSStringSlice(r); err != nil {
				return srsCompiledRule{}, err
			}
			rule.hasUnsupported = true
		case srsItemPort:
			ps, err := readSRSUint16Slice(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			for _, p := range ps {
				rule.ports = append(rule.ports, portSpan{lo: p, hi: p})
			}
		case srsItemPortRange:
			prs, err := readSRSStringSlice(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			for _, pr := range prs {
				if sp, ok := parsePortSpan(pr); ok {
					rule.ports = append(rule.ports, sp)
				}
			}
		case srsItemProcessName:
			pns, err := readSRSStringSlice(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			if rule.processNames == nil {
				rule.processNames = make(map[string]struct{}, len(pns))
			}
			for _, pn := range pns {
				if norm := normalizeProcessRuleValue(pn); norm != "" {
					rule.processNames[norm] = struct{}{}
				}
			}
		case srsItemProcessPath, srsItemProcessPathRegex, srsItemPackageName, srsItemPackageNameRegex,
			srsItemWIFISSID, srsItemWIFIBSSID:
			if _, err := readSRSStringSlice(r); err != nil {
				return srsCompiledRule{}, err
			}
			rule.hasUnsupported = true
		case srsItemNetworkType:
			if _, err := readSRSByteSlice(r); err != nil {
				return srsCompiledRule{}, err
			}
			rule.hasUnsupported = true
		case srsItemNetworkIsExpensive, srsItemNetworkIsConstrained:
			rule.hasUnsupported = true
		case srsItemNetworkInterfaceAddress:
			size, err := binary.ReadUvarint(r)
			if err != nil {
				return srsCompiledRule{}, err
			}
			for i := uint64(0); i < size; i++ {
				if _, err := r.ReadByte(); err != nil {
					return srsCompiledRule{}, err
				}
				if err := skipSRSPrefixSlice(r); err != nil {
					return srsCompiledRule{}, err
				}
			}
			rule.hasUnsupported = true
		case srsItemDefaultInterfaceAddress:
			if err := skipSRSPrefixSlice(r); err != nil {
				return srsCompiledRule{}, err
			}
			rule.hasUnsupported = true
		default:
			return srsCompiledRule{}, fmt.Errorf("unknown item type %d", itemType)
		}
	}
}

func skipSRSPrefixSlice(r *bufio.Reader) error {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	for i := uint64(0); i < cnt; i++ {
		addrLen, err := binary.ReadUvarint(r)
		if err != nil {
			return err
		}
		if addrLen != 4 && addrLen != 16 {
			return errors.New("srs: invalid prefix address length")
		}
		var discard [17]byte
		if _, err := io.ReadFull(r, discard[:addrLen+1]); err != nil {
			return err
		}
	}
	return nil
}

func readSRSByteSlice(r *bufio.Reader) ([]byte, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > srsMaxBytesLen {
		return nil, fmt.Errorf("srs: byte slice len %d exceeds limit", n)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func readSRSUint16Slice(r *bufio.Reader) ([]uint16, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > srsMaxSliceLen {
		return nil, fmt.Errorf("srs: uint16 slice len %d exceeds limit", n)
	}
	out := make([]uint16, n)
	if n > 0 {
		if err := binary.Read(r, binary.BigEndian, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readSRSUint64Slice(r *bufio.Reader) ([]uint64, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > srsMaxSliceLen {
		return nil, fmt.Errorf("srs: uint64 slice len %d exceeds limit", n)
	}
	out := make([]uint64, n)
	if n > 0 {
		if err := binary.Read(r, binary.BigEndian, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readSRSStringSlice(r *bufio.Reader) ([]string, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > srsMaxSliceLen {
		return nil, fmt.Errorf("srs: string slice len %d exceeds limit", n)
	}
	out := make([]string, 0, n)
	for i := uint64(0); i < n; i++ {
		b, err := readSRSByteSlice(r)
		if err != nil {
			return nil, err
		}
		out = append(out, string(b))
	}
	return out, nil
}

func readSRSIPSet(r *bufio.Reader) ([]ipRange, []ipv6Span, error) {
	ver, err := r.ReadByte()
	if err != nil {
		return nil, nil, err
	}
	if ver != 1 {
		return nil, nil, fmt.Errorf("srs: unsupported ipset version %d", ver)
	}
	var length uint64
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, nil, err
	}
	if length > srsMaxSliceLen {
		return nil, nil, fmt.Errorf("srs: ipset length %d exceeds limit", length)
	}
	var v4 []ipRange
	var v6 []ipv6Span
	for i := uint64(0); i < length; i++ {
		var fromBuf, toBuf [16]byte
		fl, err := readSRSIPAddr(r, &fromBuf)
		if err != nil {
			return nil, nil, err
		}
		tl, err := readSRSIPAddr(r, &toBuf)
		if err != nil {
			return nil, nil, err
		}
		if fl != tl {
			return nil, nil, errors.New("srs: mismatched ipset address lengths")
		}
		if fl == 4 {
			v4 = append(v4, ipRange{
				lo: binary.BigEndian.Uint32(fromBuf[:4]),
				hi: binary.BigEndian.Uint32(toBuf[:4]),
			})
		} else {
			v6 = append(v6, ipv6Span{
				loHi: binary.BigEndian.Uint64(fromBuf[0:8]),
				loLo: binary.BigEndian.Uint64(fromBuf[8:16]),
				hiHi: binary.BigEndian.Uint64(toBuf[0:8]),
				hiLo: binary.BigEndian.Uint64(toBuf[8:16]),
			})
		}
	}
	return mergeIPRanges(v4), mergeIPv6Spans(v6), nil
}

func readSRSIPAddr(r *bufio.Reader, dst *[16]byte) (int, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return 0, err
	}
	if n != 4 && n != 16 {
		return 0, fmt.Errorf("srs: invalid ip addr len %d", n)
	}
	if _, err := io.ReadFull(r, dst[:n]); err != nil {
		return 0, err
	}
	return int(n), nil
}

// ---- Succinct LOUDS Domain Matcher (wire-compatible with sagernet/sing/common/domain) ----

type srsSuccinctSet struct {
	leaves      []uint64
	labelBitmap []uint64
	labels      []byte
	ranks       []int32
	selects     []int32
	leafCount   int
}

type srsDomainMatcher struct {
	set *srsSuccinctSet
}

type srsAdGuardMatcher struct {
	set *srsSuccinctSet
}

func readSRSSuccinctSet(r *bufio.Reader) (*srsSuccinctSet, error) {
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	leaves, err := readSRSUint64Slice(r)
	if err != nil {
		return nil, err
	}
	labelBitmap, err := readSRSUint64Slice(r)
	if err != nil {
		return nil, err
	}
	labels, err := readSRSByteSlice(r)
	if err != nil {
		return nil, err
	}
	onesCount := 0
	lastOneIndex := -1
	for wordIndex, word := range labelBitmap {
		onesCount += bits.OnesCount64(word)
		if word != 0 {
			lastOneIndex = wordIndex<<6 | (63 - bits.LeadingZeros64(word))
		}
	}
	zerosCount := lastOneIndex + 1 - onesCount
	if onesCount == 0 || onesCount != zerosCount+1 || len(labels) != zerosCount {
		return nil, errors.New("srs: malformed succinct domain set")
	}
	leavesWordCount := (onesCount + 63) >> 6
	if len(leaves) < leavesWordCount {
		leaves = append(leaves, make([]uint64, leavesWordCount-len(leaves))...)
	}
	leafCount := 0
	for _, w := range leaves {
		leafCount += bits.OnesCount64(w)
	}
	ss := &srsSuccinctSet{
		leaves:      leaves,
		labelBitmap: labelBitmap,
		labels:      labels,
		leafCount:   leafCount,
	}
	ss.selects, ss.ranks = srsIndexSelect32R64(ss.labelBitmap)
	return ss, nil
}

func readSRSDomainMatcher(r *bufio.Reader) (*srsDomainMatcher, error) {
	ss, err := readSRSSuccinctSet(r)
	if err != nil {
		return nil, err
	}
	return &srsDomainMatcher{set: ss}, nil
}

func readSRSAdGuardMatcher(r *bufio.Reader) (*srsAdGuardMatcher, error) {
	ss, err := readSRSSuccinctSet(r)
	if err != nil {
		return nil, err
	}
	return &srsAdGuardMatcher{set: ss}, nil
}

func (m *srsDomainMatcher) approxCount() int {
	if m == nil || m.set == nil {
		return 0
	}
	return m.set.leafCount
}

func (m *srsAdGuardMatcher) approxCount() int {
	if m == nil || m.set == nil {
		return 0
	}
	return m.set.leafCount
}

func (m *srsDomainMatcher) Match(domain string) bool {
	if m == nil || m.set == nil || domain == "" {
		return false
	}
	key := srsReverseDomain(domain)
	ss := m.set
	var nodeID, bmIdx int
	for i := 0; i < len(key); i++ {
		currentChar := key[i]
		for ; ; bmIdx++ {
			if srsGetBit(ss.labelBitmap, bmIdx) != 0 {
				return false
			}
			labelIdx := bmIdx - nodeID
			if labelIdx < 0 || labelIdx >= len(ss.labels) {
				return false
			}
			nextLabel := ss.labels[labelIdx]
			if nextLabel == srsPrefixLabel {
				return true
			}
			if nextLabel == srsRootLabel {
				nextNodeID := srsCountZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
				if currentChar == '.' && srsGetBit(ss.leaves, nextNodeID) != 0 {
					return true
				}
			}
			if nextLabel == currentChar {
				break
			}
		}
		nodeID = srsCountZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
		bmIdx = srsSelectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeID-1) + 1
	}
	if srsGetBit(ss.leaves, nodeID) != 0 {
		return true
	}
	for ; ; bmIdx++ {
		if srsGetBit(ss.labelBitmap, bmIdx) != 0 {
			return false
		}
		labelIdx := bmIdx - nodeID
		if labelIdx < 0 || labelIdx >= len(ss.labels) {
			return false
		}
		nextLabel := ss.labels[labelIdx]
		if nextLabel == srsPrefixLabel || nextLabel == srsRootLabel {
			return true
		}
	}
}

func (m *srsAdGuardMatcher) Match(domain string) bool {
	// AdGuard succinct matcher uses the same LOUDS reversed-domain representation for standard rules.
	if m == nil || m.set == nil {
		return false
	}
	return (&srsDomainMatcher{set: m.set}).Match(domain)
}

func srsReverseDomain(domain string) string {
	l := len(domain)
	b := make([]byte, l)
	for i := 0; i < l; {
		r, n := utf8.DecodeRuneInString(domain[i:])
		i += n
		utf8.EncodeRune(b[l-i:], r)
	}
	return string(b)
}

var (
	srsMask       [65]uint64
	srsRMaskUpto  [64]uint64
	srsSelect8LUT [256 * 8]uint8
)

func init() {
	for i := 0; i < 65; i++ {
		srsMask[i] = (uint64(1) << uint(i)) - 1
	}
	for i := 0; i < 64; i++ {
		srsRMaskUpto[i] = ^((uint64(1) << uint(i+1)) - 1)
	}
	for i := 0; i < 256; i++ {
		w := uint8(i)
		for j := 0; j < 8; j++ {
			x := bits.TrailingZeros8(w)
			w &= w - 1
			srsSelect8LUT[i*8+j] = uint8(x)
		}
	}
}

func srsGetBit(bm []uint64, i int) uint64 {
	wordIdx := i >> 6
	if wordIdx < 0 || wordIdx >= len(bm) {
		return 1
	}
	return bm[wordIdx] & (1 << uint(i&63))
}

func srsCountZeros(bm []uint64, ranks []int32, i int) int {
	wordI := i >> 6
	if wordI < 0 || wordI >= len(bm) {
		return i
	}
	c1 := ranks[wordI] + int32(bits.OnesCount64(bm[wordI]&srsMask[i&63]))
	return i - int(c1)
}

func srsSelectIthOne(words []uint64, rankIndex, selectIndex []int32, i int) int {
	if i < 0 || (i>>5) >= len(selectIndex) {
		return len(words) << 6
	}
	ii := int32(i)
	wordI := selectIndex[ii>>5] >> 6
	for wordI+1 < int32(len(rankIndex)) && rankIndex[wordI+1] <= ii {
		wordI++
	}
	if wordI >= int32(len(words)) {
		return len(words) << 6
	}
	w := words[wordI]
	ww := w
	base := wordI << 6
	findIth := int(ii - rankIndex[wordI])
	offset := int32(0)
	ones := bits.OnesCount32(uint32(ww))
	if ones <= findIth {
		findIth -= ones
		offset |= 32
		ww >>= 32
	}
	ones = bits.OnesCount16(uint16(ww))
	if ones <= findIth {
		findIth -= ones
		offset |= 16
		ww >>= 16
	}
	ones = bits.OnesCount8(uint8(ww))
	var a int32
	if ones <= findIth {
		a = int32(srsSelect8LUT[(ww>>5)&0x7f8|uint64(findIth-ones)]) + offset + 8
	} else {
		a = int32(srsSelect8LUT[(ww&0xff)<<3|uint64(findIth)]) + offset
	}
	return int(a + base)
}

func srsIndexSelect32R64(words []uint64) ([]int32, []int32) {
	l := len(words) << 6
	sidx := make([]int32, 0, len(words))
	ith := -1
	for i := 0; i < l; i++ {
		if words[i>>6]&(1<<uint(i&63)) != 0 {
			ith++
			if ith&31 == 0 {
				sidx = append(sidx, int32(i))
			}
		}
	}
	ranks := make([]int32, len(words)+1)
	n := int32(0)
	for i := range words {
		ranks[i] = n
		n += int32(bits.OnesCount64(words[i]))
	}
	ranks[len(words)] = n
	return sidx, ranks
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
	if strings.TrimSuffix(procLower, ".exe") == strings.TrimSuffix(pattern, ".exe") {
		return true
	}
	return false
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
