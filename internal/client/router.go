package client

import (
	"encoding/binary"
	"net"
	"sort"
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

// Router classifies destinations without triggering local DNS lookups for domains.
type Router struct {
	cnRanges        []ipRange
	cnIPv6          []ipv6Span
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

// NewRouter constructs a Router preloaded with APNIC CN CIDRs, curated rules, and the embedded compact KSLR index.
func NewRouter() *Router {
	return NewRouterWithDataDir("")
}

// NewRouterWithDataDir constructs a Router preferring <dataDir>/rules_bundle.zlib when valid on disk.
func NewRouterWithDataDir(dataDir string) *Router {
	raw := make([]ipRange, 0, len(privateIPv4CIDRs)+6000)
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
		hi := lo | ^mask
		raw = append(raw, ipRange{lo: lo, hi: hi})
	}
	raw = appendBuiltinCNRanges(raw)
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
		cnRanges:        merged,
		cnIPv6:          buildIPv6Spans(appendBuiltinCNIPv6Ranges(nil)),
		lanSuffixMap:    lanMap,
		proxySuffixMap:  proxyMap,
		directSuffixMap: directMap,
	}
	r.enableIPv6.Store(true)
	if b := LoadCompactRuleBundleFromDir(dataDir); b != nil {
		r.compact.Store(b)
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

// SetCompactBundle atomically swaps the zero-pointer 64-bit hash rule index at runtime.
func (r *Router) SetCompactBundle(b *CompactRuleBundle) {
	if b != nil {
		r.compact.Store(b)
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

// Stats returns embedded rule capacities and cumulative decision hit counters.
func (r *Router) Stats() RuleStats {
	r.customMu.RLock()
	customN := len(r.customRules)
	r.customMu.RUnlock()
	b := r.compact.Load()
	proxyN := len(r.proxySuffixMap)
	directN := len(r.directSuffixMap)
	src := "embedded"
	var upd int64
	if b != nil {
		proxyN += len(b.ProxyHashes)
		directN += len(b.DirectHashes)
		if b.Source != "" {
			src = b.Source
		}
		upd = b.UpdatedAt
	}
	return RuleStats{
		Version:        BuiltinRuleSetVersion,
		BuiltinDomains: proxyN + directN,
		BuiltinCIDRs:   len(r.cnRanges) + len(r.cnIPv6),
		CustomRules:    customN,
		DirectHits:     r.directHits.Load(),
		ProxyHits:      r.proxyHits.Load(),
		RejectHits:     r.rejectHits.Load(),
		ProxyDomains:   proxyN,
		DirectDomains:  directN,
		RulesSource:    src,
		RulesUpdatedAt: upd,
	}
}

func (r *Router) isDirectIPv4(ip4 net.IP) bool {
	v := binary.BigEndian.Uint32(ip4)
	idx := sort.Search(len(r.cnRanges), func(i int) bool {
		return r.cnRanges[i].hi >= v
	})
	return idx < len(r.cnRanges) && r.cnRanges[idx].lo <= v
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
	return containsIPv6(r.cnIPv6, ip16)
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

func (r *Router) matchCustomRule(hostLower string, ip net.IP) (CustomRule, bool) {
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
		}
	}
	return CustomRule{}, false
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
	act, reason, _ := r.evaluateStatic(mode, hostport)
	return r.RecordDecision(act, reason)
}

// evaluateStatic checks all built-in and custom rules without mutating hit counters.
// unknownDomain is true only when RouteRule receives a non-IP hostname that matches no built-in or custom rule.
func (r *Router) evaluateStatic(mode RouteMode, hostport string) (act RouteAction, reason string, unknownDomain bool) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	host = strings.TrimSuffix(strings.TrimSpace(strings.Trim(host, "[]")), ".")
	hostLower := strings.ToLower(host)

	// Internal management domain ALWAYS goes through the GhostFrame tunnel.
	if hostLower == "gft.internal.panel" {
		return ActionProxy, "internal:panel", false
	}

	// Strict IPv6 anti-leak gate: when IPv6 is disabled, reject any non-loopback literal IPv6.
	if !r.IPv6Enabled() {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && !ip.IsLoopback() {
			return ActionReject, "ipv6:disabled", false
		}
	}

	// Anti-loop shield: strictly reject proxied traffic targeting configured node hosts/IPs
	// (prevents third-party WFP drivers like AdGuard from looping node packets back into sched.OpenStream).
	if r.IsNodeHost(hostLower) {
		return ActionReject, "anti-loop:node-host", false
	}

	switch mode {
	case RouteCore, RouteDirect, RouteGlobal:
		// Keep loopback direct so local GUI/apps never loop into VPS; everything else uses tunnel.
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return ActionDirect, "lan", false
		}
		if hostLower == "localhost" {
			return ActionDirect, "lan", false
		}
		return ActionProxy, "mode:global", false

	default: // RouteRule
		ip := net.ParseIP(host)
		if rule, ok := r.matchCustomRule(hostLower, ip); ok {
			return rule.Action, rule.Tag, false
		}

		if ip != nil {
			if isLANIP(ip) {
				return ActionDirect, "lan", false
			}
			if ip4 := ip.To4(); ip4 != nil {
				if r.isDirectIPv4(ip4) {
					return ActionDirect, "geoip:cn", false
				}
				return ActionProxy, "geoip:overseas", false
			}
			if r.isDirectIPv6(ip) {
				return ActionDirect, "geoip:cn", false
			}
			return ActionProxy, "geoip:overseas", false
		}

		if tag, ok := lookupSuffixMap(hostLower, r.lanSuffixMap); ok {
			return ActionDirect, tag, false
		}
		if r.BlockStunBypass() && isStunBypassHost(hostLower) {
			return ActionProxy, "proxy:block-stun", false
		}
		// Curated Proxy & Direct overrides are evaluated before the 100K compact hash tables. Within
		// each tier the most specific matching suffix wins, so a narrower Direct entry is never
		// shadowed by a broader Proxy parent (and vice versa).
		if act, tag, ok := lookupSuffixMapsMostSpecific(hostLower, r.proxySuffixMap, r.directSuffixMap); ok {
			return act, tag, false
		}
		if b := r.compact.Load(); b != nil {
			if act, ok := b.MatchMostSpecific(hostLower); ok {
				if act == ActionProxy {
					return ActionProxy, "proxy:ruleset", false
				}
				if strings.HasSuffix(hostLower, ".cn") {
					return ActionDirect, "direct:cn", false
				}
				return ActionDirect, "direct:cn-ruleset", false
			}
		}
		if strings.HasSuffix(hostLower, ".cn") {
			return ActionDirect, "direct:cn", false
		}
		// Unknown hostname: caller runs Tunnel-First GeoIP pre-probe or falls back directly to proxy.
		return ActionProxy, "final:proxy", true
	}
}
