package client

import (
	"encoding/binary"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// RouteMode controls client split-tunneling behavior.
type RouteMode string

const (
	RouteRule   RouteMode = "rule"   // RuleSet + GeoIP-CN direct + auto system proxy
	RouteGlobal RouteMode = "global" // All traffic (except loopback) via GhostFrame + auto system proxy
	RouteCore   RouteMode = "core"   // Port-only mode (10808/10809 via tunnel, never touches system proxy)
	RouteDirect RouteMode = "direct" // Legacy config alias automatically mapped to RouteCore
)

// RouteAction is the per-request forwarding decision.
type RouteAction int

const (
	ActionProxy RouteAction = iota
	ActionDirect
	ActionReject
)

func (a RouteAction) String() string {
	switch a {
	case ActionDirect:
		return "direct"
	case ActionReject:
		return "reject"
	default:
		return "proxy"
	}
}

type ipRange struct {
	lo uint32
	hi uint32
}

// RouteMeta carries optional connection metadata (such as client process name) for rule matching.
type RouteMeta struct {
	ProcessName string
}

// Router classifies destinations without triggering local DNS lookups for domains.
type Router struct {
	cnRanges        atomic.Pointer[[]ipRange]
	cnIPv6          atomic.Pointer[[]ipv6Span]
	telegramV4      []ipRange
	telegramV6      []ipv6Span
	lanSuffixMap    map[string]string
	proxySuffixMap  map[string]string
	directSuffixMap map[string]string
	compact         atomic.Pointer[CompactRuleBundle]

	customMu    sync.RWMutex
	customRules []CustomRule

	directHits      atomic.Uint64
	proxyHits       atomic.Uint64
	rejectHits      atomic.Uint64
	enableIPv6      atomic.Bool
	blockStunBypass atomic.Bool
	blockAds        atomic.Bool
	nodeBypassHosts atomic.Pointer[map[string]struct{}]
}

var stunRulePatterns = []string{
	"stun.*",
	"stun.*.*",
	"*.stun.*.*",
	"*.stun.*.*.*",
	"*.turn.*",
}

func wildcardMatchHost(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func isStunBypassHost(hostLower string) bool {
	if hostLower == "" {
		return false
	}
	for _, pat := range stunRulePatterns {
		if wildcardMatchHost(pat, hostLower) {
			return true
		}
	}
	return false
}

var privateIPv4CIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

func buildMergedPrivateAndCNRanges(cn []ipRange) []ipRange {
	raw := make([]ipRange, 0, len(privateIPv4CIDRs)+len(cn))
	for _, s := range privateIPv4CIDRs {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		lo := binary.BigEndian.Uint32(ip4)
		mask := binary.BigEndian.Uint32(ipNet.Mask)
		raw = append(raw, ipRange{lo: lo, hi: lo | ^mask})
	}
	raw = append(raw, cn...)
	return mergeIPRanges(raw)
}

func buildStaticIPv4Ranges(cidrs []string) []ipRange {
	raw := make([]ipRange, 0, len(cidrs))
	for _, s := range cidrs {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		lo := binary.BigEndian.Uint32(ip4)
		mask := binary.BigEndian.Uint32(ipNet.Mask)
		raw = append(raw, ipRange{lo: lo, hi: lo | ^mask})
	}
	return mergeIPRanges(raw)
}

func buildStaticIPv6Spans(cidrs []string) []ipv6Span {
	ranges := make([]ipv6Range, 0, len(cidrs))
	for _, s := range cidrs {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil || ipNet.IP.To4() != nil {
			continue
		}
		ip16 := ipNet.IP.Mask(ipNet.Mask).To16()
		if ip16 == nil {
			continue
		}
		ones, totalBits := ipNet.Mask.Size()
		if totalBits != 128 || ones < 0 || ones > 128 {
			continue
		}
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
		ranges = append(ranges, ipv6Range{
			netHi:  hi & maskHi,
			netLo:  lo & maskLo,
			maskHi: maskHi,
			maskLo: maskLo,
		})
	}
	return buildIPv6Spans(ranges)
}

// NewRouter constructs a Router preloaded with APNIC CN CIDRs, curated rules, and the embedded compact KSLR index.
func NewRouter() *Router {
	return NewRouterWithDataDir("")
}

// NewRouterWithDataDir constructs a Router preferring <dataDir>/rules_bundle.zlib when valid on disk.
func NewRouterWithDataDir(dataDir string) *Router {
	merged := buildMergedPrivateAndCNRanges(appendBuiltinCNRanges(nil))
	v6Spans := buildIPv6Spans(appendBuiltinCNIPv6Ranges(nil))

	lanMap := make(map[string]string, len(builtinLanSuffixes))
	for _, sfx := range builtinLanSuffixes {
		lanMap[strings.ToLower(sfx)] = "lan"
	}
	proxyMap := make(map[string]string, len(builtinProxyRules))
	for _, seed := range builtinProxyRules {
		proxyMap[strings.ToLower(seed.domain)] = seed.tag
	}
	directMap := make(map[string]string, len(builtinDirectRules))
	for _, seed := range builtinDirectRules {
		directMap[strings.ToLower(seed.domain)] = seed.tag
	}

	r := &Router{
		telegramV4:      buildStaticIPv4Ranges(builtinTelegramIPv4CIDRs),
		telegramV6:      buildStaticIPv6Spans(builtinTelegramIPv6CIDRs),
		lanSuffixMap:    lanMap,
		proxySuffixMap:  proxyMap,
		directSuffixMap: directMap,
	}
	r.cnRanges.Store(&merged)
	r.cnIPv6.Store(&v6Spans)
	r.enableIPv6.Store(true)
	if b := LoadCompactRuleBundleFromDir(dataDir); b != nil {
		r.SetCompactBundle(b)
	}
	return r
}

// SetNodeBypassHosts atomically registers configured proxy node hosts/IPs for anti-loop rejection.
func (r *Router) SetNodeBypassHosts(hosts []string) {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		clean := normalizeNodeHostKey(h)
		if clean != "" {
			m[clean] = struct{}{}
		}
	}
	r.nodeBypassHosts.Store(&m)
}

// IsNodeHost reports whether hostOrTarget matches any registered proxy node IP or hostname.
func (r *Router) IsNodeHost(hostOrTarget string) bool {
	mp := r.nodeBypassHosts.Load()
	if mp == nil || len(*mp) == 0 {
		return false
	}
	clean := normalizeNodeHostKey(hostOrTarget)
	if clean == "" {
		return false
	}
	_, ok := (*mp)[clean]
	return ok
}

func normalizeNodeHostKey(hostOrTarget string) string {
	s := strings.TrimSpace(hostOrTarget)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.TrimSpace(strings.Trim(s, "[]")), ".")
	if s == "" {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	return strings.ToLower(s)
}

// SetEnableIPv6 toggles whether non-loopback IPv6 destinations are permitted or rejected.
func (r *Router) SetEnableIPv6(on bool) {
	r.enableIPv6.Store(on)
}

// IPv6Enabled reports whether IPv6 routing is currently enabled.
func (r *Router) IPv6Enabled() bool {
	return r.enableIPv6.Load()
}

// SetBlockStunBypass toggles whether WebRTC/STUN/TURN domains are forced through the proxy in Rule mode.
func (r *Router) SetBlockStunBypass(on bool) {
	r.blockStunBypass.Store(on)
}

// BlockStunBypass reports whether STUN/TURN domains are forced through the proxy in Rule mode.
func (r *Router) BlockStunBypass() bool {
	return r.blockStunBypass.Load()
}

// SetBlockAds toggles whether embedded KSLR v2 Reject (ad/tracker) domains are blocked in Rule mode.
func (r *Router) SetBlockAds(on bool) {
	r.blockAds.Store(on)
}

// BlockAds reports whether embedded KSLR v2 ad/tracker blocking is enabled.
func (r *Router) BlockAds() bool {
	return r.blockAds.Load()
}

// SetCompactBundle atomically swaps the zero-pointer 64-bit hash rule index at runtime
// and, if the KSLR v2 bundle carries updated CN IPv4/IPv6 CIDR tables, hot-reloads them too.
func (r *Router) SetCompactBundle(b *CompactRuleBundle) {
	if b == nil {
		return
	}
	r.compact.Store(b)
	if len(b.CNIPv4) > 0 {
		merged := buildMergedPrivateAndCNRanges(b.CNIPv4)
		r.cnRanges.Store(&merged)
	}
	if len(b.CNIPv6) > 0 {
		v6 := append([]ipv6Span(nil), b.CNIPv6...)
		r.cnIPv6.Store(&v6)
	}
}

// SetCustomRules atomically replaces user-supplied custom routing rules.
func (r *Router) SetCustomRules(rules []CustomRule) {
	cp := make([]CustomRule, len(rules))
	copy(cp, rules)
	r.customMu.Lock()
	r.customRules = cp
	r.customMu.Unlock()
}

// RemoteRuleSetURLs returns the distinct HTTP(S) RULE-SET URLs currently configured on this router.
func (r *Router) RemoteRuleSetURLs() []string {
	r.customMu.RLock()
	rules := r.customRules
	r.customMu.RUnlock()

	seen := make(map[string]struct{})
	var out []string
	for _, rule := range rules {
		if rule.Type == "RULE-SET" && isRemoteRuleSetSource(rule.Value) {
			if _, ok := seen[rule.Value]; !ok {
				seen[rule.Value] = struct{}{}
				out = append(out, rule.Value)
			}
		}
	}
	return out
}

// ApplyCompiledRuleSets atomically attaches freshly downloaded/compiled rule-sets to matching RULE-SET rules.
func (r *Router) ApplyCompiledRuleSets(compiled map[string]*CompiledRuleSet) {
	if len(compiled) == 0 {
		return
	}
	r.customMu.Lock()
	defer r.customMu.Unlock()
	if len(r.customRules) == 0 {
		return
	}
	updated := make([]CustomRule, len(r.customRules))
	copy(updated, r.customRules)
	for i := range updated {
		if updated[i].Type == "RULE-SET" {
			if cs, ok := compiled[updated[i].Value]; ok && cs != nil {
				updated[i].RuleSet = cs
			}
		}
	}
	r.customRules = updated
}

// Stats returns embedded rule capacities and cumulative decision hit counters.
func (r *Router) Stats() RuleStats {
	r.customMu.RLock()
	rules := r.customRules
	r.customMu.RUnlock()
	customN := len(rules)
	rsCount := 0
	rsEntries := 0
	for _, rule := range rules {
		if rule.Type == "RULE-SET" && rule.RuleSet != nil {
			rsCount++
			rsEntries += rule.RuleSet.EntryCount
		}
	}

	b := r.compact.Load()
	proxyN := len(r.proxySuffixMap)
	directN := len(r.directSuffixMap)
	rejectN := 0
	src := "embedded"
	var upd int64
	if b != nil {
		proxyN += len(b.ProxyHashes) + len(b.ProxyExactHashes)
		directN += len(b.DirectHashes) + len(b.DirectExactHashes)
		rejectN += len(b.RejectHashes) + len(b.RejectExactHashes)
		if b.Source != "" {
			src = b.Source
		}
		upd = b.UpdatedAt
	}
	v4Len := 0
	if p := r.cnRanges.Load(); p != nil {
		v4Len = len(*p)
	}
	v6Len := 0
	if p := r.cnIPv6.Load(); p != nil {
		v6Len = len(*p)
	}
	return RuleStats{
		Version:        BuiltinRuleSetVersion,
		BuiltinDomains: proxyN + directN + rejectN,
		BuiltinCIDRs:   v4Len + v6Len,
		CustomRules:    customN,
		DirectHits:     r.directHits.Load(),
		ProxyHits:      r.proxyHits.Load(),
		RejectHits:     r.rejectHits.Load(),
		ProxyDomains:   proxyN,
		DirectDomains:  directN,
		RejectDomains:  rejectN,
		RuleSets:       rsCount,
		RuleSetEntries: rsEntries,
		BlockAds:       r.blockAds.Load(),
		RulesSource:    src,
		RulesUpdatedAt: upd,
	}
}

func (r *Router) isDirectIPv4(ip4 net.IP) bool {
	p := r.cnRanges.Load()
	if p == nil || len(*p) == 0 {
		return false
	}
	ranges := *p
	v := binary.BigEndian.Uint32(ip4)
	idx := sort.Search(len(ranges), func(i int) bool {
		return ranges[i].hi >= v
	})
	return idx < len(ranges) && ranges[idx].lo <= v
}

// IsDirectIPv4 reports whether ip4 belongs to LAN or Mainland China IPv4 ranges.
func (r *Router) IsDirectIPv4(ip4 net.IP) bool {
	ip4 = ip4.To4()
	if ip4 == nil {
		return false
	}
	return r.isDirectIPv4(ip4)
}

func (r *Router) isDirectIPv6(ip net.IP) bool {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return false
	}
	p := r.cnIPv6.Load()
	if p == nil || len(*p) == 0 {
		return false
	}
	return containsIPv6(*p, ip16)
}

func (r *Router) isTelegramIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return containsIPv4Range(r.telegramV4, ip4)
	}
	if ip16 := ip.To16(); ip16 != nil {
		return containsIPv6(r.telegramV6, ip16)
	}
	return false
}

// lookupSuffixMapsMostSpecific walks hostLower from the full name up through its parent suffixes
// and returns the first level found in either map (Proxy wins only on an exact-level tie).
func lookupSuffixMapsMostSpecific(hostLower string, proxyM, directM map[string]string) (RouteAction, string, bool) {
	if hostLower == "" {
		return ActionProxy, "", false
	}
	check := func(suffix string) (RouteAction, string, bool) {
		if tag, ok := proxyM[suffix]; ok {
			return ActionProxy, tag, true
		}
		if tag, ok := directM[suffix]; ok {
			return ActionDirect, tag, true
		}
		return ActionProxy, "", false
	}
	if act, tag, ok := check(hostLower); ok {
		return act, tag, true
	}
	for i := 0; i < len(hostLower); i++ {
		if hostLower[i] == '.' && i+1 < len(hostLower) {
			if act, tag, ok := check(hostLower[i+1:]); ok {
				return act, tag, true
			}
		}
	}
	return ActionProxy, "", false
}

func lookupSuffixMap(hostLower string, m map[string]string) (string, bool) {
	if hostLower == "" {
		return "", false
	}
	if tag, ok := m[hostLower]; ok {
		return tag, true
	}
	for i := 0; i < len(hostLower); i++ {
		if hostLower[i] == '.' && i+1 < len(hostLower) {
			if tag, ok := m[hostLower[i+1:]]; ok {
				return tag, true
			}
		}
	}
	return "", false
}

func isLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 0.0.0.0/8 and RFC 6598 CGNAT 100.64.0.0/10
		if ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return true
		}
	}
	return false
}

func (r *Router) matchCustomRule(hostLower string, ip net.IP, port uint16, procLower string) (CustomRule, bool) {
	r.customMu.RLock()
	rules := r.customRules
	r.customMu.RUnlock()

	for _, rule := range rules {
		switch rule.Type {
		case "DOMAIN":
			if hostLower == rule.Value {
				return rule, true
			}
		case "DOMAIN-SUFFIX":
			v := rule.Value
			if hostLower == v || (len(hostLower) > len(v) && strings.HasSuffix(hostLower, v) && hostLower[len(hostLower)-len(v)-1] == '.') {
				return rule, true
			}
		case "DOMAIN-KEYWORD":
			if hostLower != "" && strings.Contains(hostLower, rule.Value) {
				return rule, true
			}
		case "IP-CIDR":
			if ip != nil && rule.CIDR != nil && rule.CIDR.Contains(ip) {
				return rule, true
			}
		case "PROCESS-NAME":
			if procLower != "" && matchProcessPattern(rule.Value, procLower) {
				return rule, true
			}
		case "DST-PORT":
			if port != 0 && port >= rule.PortSpan.lo && port <= rule.PortSpan.hi {
				return rule, true
			}
		case "RULE-SET":
			if rule.RuleSet != nil && rule.RuleSet.Match(hostLower, ip, port, procLower) {
				return rule, true
			}
		case "CATEGORY":
			if r.matchEmbeddedCategory(rule.Value, hostLower, ip) {
				return rule, true
			}
		}
	}
	return CustomRule{}, false
}

func (r *Router) matchEmbeddedCategory(cat, hostLower string, ip net.IP) bool {
	b := r.compact.Load()
	switch cat {
	case "AI":
		if tag, ok := lookupSuffixMap(hostLower, r.proxySuffixMap); ok && tag == "proxy:ai" {
			return true
		}
		return b != nil && b.MatchCategory("AI", hostLower)
	case "STREAMING":
		if tag, ok := lookupSuffixMap(hostLower, r.proxySuffixMap); ok && tag == "proxy:streaming" {
			return true
		}
		return b != nil && b.MatchCategory("STREAMING", hostLower)
	case "ADS":
		return b != nil && b.MatchCategory("ADS", hostLower)
	case "TELEGRAM":
		if ip != nil && r.isTelegramIP(ip) {
			return true
		}
		for _, sfx := range []string{"telegram.org", "t.me", "telegra.ph", "tdesktop.com", "telegram.me", "telesco.pe"} {
			if hostLower == sfx || strings.HasSuffix(hostLower, "."+sfx) {
				return true
			}
		}
		return false
	case "LAN":
		if ip != nil && isLANIP(ip) {
			return true
		}
		_, ok := lookupSuffixMap(hostLower, r.lanSuffixMap)
		return ok
	case "CN":
		if ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				return !isLANIP(ip4) && r.isDirectIPv4(ip4)
			}
			return !isLANIP(ip) && r.isDirectIPv6(ip)
		}
		if hostLower != "" {
			if _, ok := lookupSuffixMap(hostLower, r.directSuffixMap); ok {
				return true
			}
			if b != nil {
				if act, ok := b.MatchMostSpecific(hostLower); ok && act == ActionDirect {
					return true
				}
			}
			return strings.HasSuffix(hostLower, ".cn")
		}
	}
	return false
}

// RecordDecision increments rule hit counters and returns (act, reason).
func (r *Router) RecordDecision(act RouteAction, reason string) (RouteAction, string) {
	switch act {
	case ActionDirect:
		r.directHits.Add(1)
	case ActionReject:
		r.rejectHits.Add(1)
	default:
		r.proxyHits.Add(1)
	}
	return act, reason
}

// Decide evaluates destination hostport under mode WITHOUT calling DNS lookup on domains.
func (r *Router) Decide(mode RouteMode, hostport string) RouteAction {
	act, _ := r.DecideWithReason(mode, hostport)
	return act
}

// DecideWithReason evaluates destination hostport under mode and returns (action, ruleTag)
// with zero heap allocations on suffix lookups and zero local DNS leaks.
func (r *Router) DecideWithReason(mode RouteMode, hostport string) (RouteAction, string) {
	act, _, reason, _ := r.evaluateStaticWithMeta(mode, hostport, RouteMeta{})
	return r.RecordDecision(act, reason)
}

// DecideWithMeta evaluates destination hostport with optional process metadata and returns (action, outbound, ruleTag).
func (r *Router) DecideWithMeta(mode RouteMode, hostport string, meta RouteMeta) (RouteAction, OutboundPolicy, string) {
	act, outbound, reason, _ := r.evaluateStaticWithMeta(mode, hostport, meta)
	act, reason = r.RecordDecision(act, reason)
	return act, outbound, reason
}

// evaluateStatic checks all built-in and custom rules without mutating hit counters.
// unknownDomain is true only when RouteRule receives a non-IP hostname that matches no built-in or custom rule.
func (r *Router) evaluateStatic(mode RouteMode, hostport string) (act RouteAction, reason string, unknownDomain bool) {
	act, _, reason, unknownDomain = r.evaluateStaticWithMeta(mode, hostport, RouteMeta{})
	return act, reason, unknownDomain
}

func (r *Router) evaluateStaticWithMeta(mode RouteMode, hostport string, meta RouteMeta) (act RouteAction, outbound OutboundPolicy, reason string, unknownDomain bool) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		portStr = ""
	}
	var dstPort uint16
	if portStr != "" {
		if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 && p <= 65535 {
			dstPort = uint16(p)
		}
	}
	host = strings.TrimSuffix(strings.TrimSpace(strings.Trim(host, "[]")), ".")
	hostLower := strings.ToLower(host)
	procLower := normalizeProcessRuleValue(meta.ProcessName)

	// Internal management domain ALWAYS goes through the GhostFrame tunnel.
	if hostLower == "gft.internal.panel" {
		return ActionProxy, OutboundDefault, "internal:panel", false
	}

	// Strict IPv6 anti-leak gate: when IPv6 is disabled, reject any non-loopback literal IPv6.
	if !r.IPv6Enabled() {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && !ip.IsLoopback() {
			return ActionReject, OutboundDefault, "ipv6:disabled", false
		}
	}

	// Anti-loop shield: strictly reject proxied traffic targeting configured node hosts/IPs
	// (prevents third-party WFP drivers like AdGuard from looping node packets back into sched.OpenStream).
	if r.IsNodeHost(hostLower) {
		return ActionReject, OutboundDefault, "anti-loop:node-host", false
	}

	switch mode {
	case RouteCore, RouteDirect, RouteGlobal:
		// Keep loopback direct so local GUI/apps never loop into VPS; everything else uses tunnel.
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return ActionDirect, OutboundDefault, "lan", false
		}
		if hostLower == "localhost" {
			return ActionDirect, OutboundDefault, "lan", false
		}
		return ActionProxy, OutboundDefault, "mode:global", false

	default: // RouteRule
		if IsProtectedProxyDomain(hostLower) {
			return ActionProxy, OutboundDefault, "proxy:ai", false
		}
		ip := net.ParseIP(host)
		if rule, ok := r.matchCustomRule(hostLower, ip, dstPort, procLower); ok {
			return rule.Action, rule.Outbound, rule.Tag, false
		}

		if ip != nil {
			if isLANIP(ip) {
				return ActionDirect, OutboundDefault, "lan", false
			}
			if r.isTelegramIP(ip) {
				return ActionProxy, OutboundDefault, "proxy:telegram", false
			}
			if ip4 := ip.To4(); ip4 != nil {
				if r.isDirectIPv4(ip4) {
					return ActionDirect, OutboundDefault, "geoip:cn", false
				}
				return ActionProxy, OutboundDefault, "geoip:overseas", false
			}
			if r.isDirectIPv6(ip) {
				return ActionDirect, OutboundDefault, "geoip:cn", false
			}
			return ActionProxy, OutboundDefault, "geoip:overseas", false
		}

		if tag, ok := lookupSuffixMap(hostLower, r.lanSuffixMap); ok {
			return ActionDirect, OutboundDefault, tag, false
		}
		if r.BlockStunBypass() && isStunBypassHost(hostLower) {
			return ActionProxy, OutboundDefault, "proxy:block-stun", false
		}
		// Curated Proxy & Direct overrides are evaluated before the 100K compact hash tables. Within
		// each tier the most specific matching suffix wins, so a narrower Direct entry is never
		// shadowed by a broader Proxy parent (and vice versa).
		if act, tag, ok := lookupSuffixMapsMostSpecific(hostLower, r.proxySuffixMap, r.directSuffixMap); ok {
			return act, OutboundDefault, tag, false
		}
		if b := r.compact.Load(); b != nil {
			if act, ok := b.MatchMostSpecificWithAds(hostLower, r.BlockAds()); ok {
				if act == ActionReject {
					return ActionReject, OutboundDefault, "reject:ads", false
				}
				if act == ActionProxy {
					return ActionProxy, OutboundDefault, "proxy:ruleset", false
				}
				if strings.HasSuffix(hostLower, ".cn") {
					return ActionDirect, OutboundDefault, "direct:cn", false
				}
				return ActionDirect, OutboundDefault, "direct:cn-ruleset", false
			}
		}
		if strings.HasSuffix(hostLower, ".cn") {
			return ActionDirect, OutboundDefault, "direct:cn", false
		}
		// Unknown hostname: caller runs Tunnel-First GeoIP pre-probe or falls back directly to proxy.
		return ActionProxy, OutboundDefault, "final:proxy", true
	}
}
