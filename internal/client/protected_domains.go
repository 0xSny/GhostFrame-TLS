package client

import (
	"fmt"
	"strings"
)

// ProtectedProxyDomains lists AI, telemetry, risk-control, verification, and payment domains
// that MUST always route through the proxy in Rule mode and are forbidden in tun_bypass_domains.
var ProtectedProxyDomains = []string{
	"anthropic.com",
	"claude.ai",
	"claude.com",
	"claudeusercontent.com",
	"sentry.io",
	"datadoghq.com",
	"datadoghq.eu",
	"statsig.com",
	"statsigapi.net",
	"featuregates.org",
	"hcaptcha.com",
	"challenges.cloudflare.com",
	"stripe.com",
	"siftscience.com",
}

func normalizeDomainForProtection(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	return s
}

func domainMatchesExactOrSub(host, base string) bool {
	return host == base || strings.HasSuffix(host, "."+base)
}

// IsProtectedProxyDomain reports whether host belongs to ProtectedProxyDomains (exact or subdomain).
func IsProtectedProxyDomain(host string) bool {
	h := normalizeDomainForProtection(host)
	if h == "" {
		return false
	}
	for _, base := range ProtectedProxyDomains {
		if domainMatchesExactOrSub(h, base) {
			return true
		}
	}
	return false
}

// matchBypassPatternToDomain reports whether a user bypass pattern could match a protected domain
// (or any subdomain of it).
func matchBypassPatternToDomain(pattern, domain string) bool {
	pat := normalizeDomainForProtection(pattern)
	dom := normalizeDomainForProtection(domain)
	if pat == "" || dom == "" {
		return false
	}
	if pat == "*" || pat == "." || pat == "*.*" {
		return true
	}
	if strings.ContainsRune(pat, '*') {
		// Wildcard covers the domain directly (e.g. "*claude*", "*.com", "*.anthropic.com", "api.*.com").
		if wildcardMatchHost(pat, dom) || wildcardMatchHost(pat, "sub."+dom) {
			return true
		}
		// If the pattern ends with a parent suffix of dom (e.g. "*.com" or "*.cloudflare.com"), it matches.
		trimmed := strings.TrimLeft(pat, "*.")
		if trimmed != "" && !strings.ContainsRune(trimmed, '*') && domainMatchesExactOrSub(dom, trimmed) {
			return true
		}
		return false
	}
	if strings.HasPrefix(pat, ".") {
		trimmed := strings.TrimPrefix(pat, ".")
		return trimmed != "" && (domainMatchesExactOrSub(dom, trimmed) || domainMatchesExactOrSub(trimmed, dom))
	}
	// Either pattern is a parent of dom (e.g. "com" or "cloudflare.com") or a subdomain of dom (e.g. "api.anthropic.com").
	return domainMatchesExactOrSub(dom, pat) || domainMatchesExactOrSub(pat, dom)
}

// MatchProtectedBypassPattern returns the matched protected domain if pattern is forbidden in tun_bypass_domains.
func MatchProtectedBypassPattern(pattern string) (string, bool) {
	pat := normalizeDomainForProtection(pattern)
	if pat == "" {
		return "", false
	}
	for _, dom := range ProtectedProxyDomains {
		if matchBypassPatternToDomain(pat, dom) {
			return dom, true
		}
	}
	return "", false
}

// ValidateBypassDomains returns an error if any domain pattern conflicts with ProtectedProxyDomains.
func ValidateBypassDomains(domains []string) error {
	for _, d := range domains {
		if matched, forbidden := MatchProtectedBypassPattern(d); forbidden {
			return fmt.Errorf("禁止将受保护风控/AI 域名 %q (匹配 %s) 加入 TUN 绕过列表", strings.TrimSpace(d), matched)
		}
	}
	return nil
}

// FilterProtectedBypassDomains removes any entries matching ProtectedProxyDomains and returns both slices.
func FilterProtectedBypassDomains(domains []string) (kept []string, removed []string) {
	kept = make([]string, 0, len(domains))
	for _, d := range domains {
		clean := normalizeDomainForProtection(d)
		if clean == "" {
			continue
		}
		if _, forbidden := MatchProtectedBypassPattern(clean); forbidden {
			removed = append(removed, clean)
			continue
		}
		kept = append(kept, clean)
	}
	return kept, removed
}
