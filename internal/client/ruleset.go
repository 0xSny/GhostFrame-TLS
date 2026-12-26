package client

import (
	"net"
	"os"
	"strings"
)

// BuiltinRuleSetVersion identifies the embedded multi-category domain & CIDR rule engine.
const BuiltinRuleSetVersion = "v5.0-KSLR3"

// RuleStats captures embedded rule capacities and cumulative per-action decision hits.
type RuleStats struct {
	Version        string `json:"ruleset_version"`
	BuiltinDomains int    `json:"builtin_domains"`
	BuiltinCIDRs   int    `json:"builtin_cidrs"`
	CustomRules    int    `json:"custom_rules"`
	DirectHits     uint64 `json:"direct_hits"`
	ProxyHits      uint64 `json:"proxy_hits"`
	RejectHits     uint64 `json:"reject_hits"`
	ProxyDomains   int    `json:"proxy_domains,omitempty"`
	DirectDomains  int    `json:"direct_domains,omitempty"`
	RejectDomains  int    `json:"reject_domains,omitempty"`
	RuleSets       int    `json:"rule_sets,omitempty"`
	RuleSetEntries int    `json:"rule_set_entries,omitempty"`
	BlockAds       bool   `json:"block_ads,omitempty"`
	RulesSource    string `json:"rules_source,omitempty"`
	RulesUpdatedAt int64  `json:"rules_updated_at,omitempty"`
}

// OutboundPolicy refines ActionProxy routing for multi-policy split-tunneling
// (e.g., routing AI/streaming through residential ChainProxy while keeping bulk traffic on VPS).
type OutboundPolicy int

const (
	OutboundDefault OutboundPolicy = iota // Follow global ChainProxy setting when ActionProxy
	OutboundVPS                           // Explicitly route via primary VPS tunnel (skip ChainProxy)
	OutboundChain                         // Explicitly route via configured residential ChainProxy
)

func (p OutboundPolicy) String() string {
	switch p {
	case OutboundVPS:
		return "vps"
	case OutboundChain:
		return "chain"
	default:
		return "default"
	}
}

// BuiltinProxyDomains returns curated proxy/leak-check/DoH domains preserved in every rule bundle.
func BuiltinProxyDomains() []string {
	out := make([]string, len(builtinProxyRules))
	for i, seed := range builtinProxyRules {
		out[i] = seed.domain
	}
	return out
}

// BuiltinProxyDomainsByTag returns curated proxy domains matching tag (e.g. "proxy:ai", "proxy:streaming").
func BuiltinProxyDomainsByTag(tag string) []string {
	var out []string
	for _, seed := range builtinProxyRules {
		if seed.tag == tag {
			out = append(out, seed.domain)
		}
	}
	return out
}

// BuiltinDirectDomains returns curated domestic/CDN/SDK direct domains preserved in every rule bundle.
func BuiltinDirectDomains() []string {
	out := make([]string, len(builtinDirectRules))
	for i, seed := range builtinDirectRules {
		out[i] = seed.domain
	}
	return out
}

// LeakAndDoHGuardDomains returns domains (public DoH endpoints & leak-check sites) that MUST NEVER
// be promoted into the Direct set by upstream community lists.
func LeakAndDoHGuardDomains() []string {
	return []string{
		"alidns.com", "dns.alidns.com",
		"doh.pub", "sm2.doh.pub", "dot.pub", "dns.pub",
		"doh.360.cn", "dot.360.cn", "dns.rubyfish.cn",
		"dns.google", "cloudflare-dns.com", "one.one.one.one",
		"dns.quad9.net", "adguard-dns.com", "dns.nextdns.io",
		"doh.opendns.com", "dns.opendns.com", "doh.dns.sb", "dns.sb",
		"doh.mullvad.net", "dns.mullvad.net", "doh.dns.apple.com",
		"ping0.cc", "ipleak.net", "dnsleaktest.com", "browserleaks.com", "browserleaks.org", "browserleaks.net",
		"bash.ws", "whoer.net", "whoer.com", "whrq.net",
		"surfsharkdns.com", "dnsleak.com", "doileak.com", "dnscheck.tools",
		"perfect-privacy.com", "skk.moe", "ipcheck.ing", "ipx.ac",
		"akahelp.net", "whoami.akamai.net", "test-ipv6.com",
		"ip-api.com", "ipinfo.io", "ip.sb",
		"ipify.org", "ident.me", "scamalytics.com", "ipdata.co",
		"ipgeolocation.io", "astrill.com", "expressvpn.com",
		"surfshark.com", "mullvad.net", "cloudflareclient.com",
	}
}

// CustomRule defines a user-supplied override rule loaded from rules.txt or ClientConfig.CustomRules.
type CustomRule struct {
	Type     string
	Value    string
	Action   RouteAction
	Outbound OutboundPolicy
	CIDR     *net.IPNet
	PortSpan portSpan
	RuleSet  *CompiledRuleSet
	Tag      string
}

type ruleSeed struct {
	domain string
	tag    string
}

func stripRuleLineComment(raw string) string {
	ln := strings.TrimSpace(raw)
	if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, ";") {
		return ""
	}
	if idx := strings.Index(ln, "#"); idx >= 0 {
		ln = ln[:idx]
	}
	if idx := strings.Index(ln, ";"); idx >= 0 {
		ln = ln[:idx]
	}
	// Only strip "//" comment when it is NOT part of a URL scheme like "https://" or "file://".
	for off := 0; off < len(ln); {
		idx := strings.Index(ln[off:], "//")
		if idx < 0 {
			break
		}
		abs := off + idx
		if abs > 0 && ln[abs-1] == ':' {
			off = abs + 2
			continue
		}
		ln = ln[:abs]
		break
	}
	return strings.TrimSpace(ln)
}

// ParseCustomRules parses Surge/Clash/Shadowrocket/Kestrel style lines:
//
//	DOMAIN,example.com,DIRECT|PROXY|REJECT|CHAIN|VPS
//	DOMAIN-SUFFIX,example.org,PROXY
//	DOMAIN-KEYWORD,ads,REJECT
//	IP-CIDR,1.2.3.0/24,DIRECT[,no-resolve]
//	PROCESS-NAME,WeChat.exe,DIRECT
//	DST-PORT,8000-8100,DIRECT
//	RULE-SET,https://.../openai.srs,CHAIN
func ParseCustomRules(lines []string) []CustomRule {
	var out []CustomRule
	for _, raw := range lines {
		ln := stripRuleLineComment(raw)
		if ln == "" {
			continue
		}
		parts := strings.Split(ln, ",")
		if len(parts) < 3 {
			continue
		}
		typ := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		actStr := strings.ToUpper(strings.TrimSpace(parts[2]))
		if typ == "" || val == "" {
			continue
		}

		var act RouteAction
		var outbound OutboundPolicy
		switch actStr {
		case "DIRECT":
			act = ActionDirect
		case "PROXY", "KSL", "KESTREL":
			act = ActionProxy
		case "CHAIN", "RESIDENTIAL":
			act = ActionProxy
			outbound = OutboundChain
		case "VPS", "DIRECT-PROXY", "MAIN":
			act = ActionProxy
			outbound = OutboundVPS
		case "REJECT", "BLOCK", "DROP":
			act = ActionReject
		default:
			continue
		}

		tag := "custom:" + strings.ToLower(typ)
		switch typ {
		case "DOMAIN", "DOMAIN-FULL":
			v := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(val), "."), ".")
			if v == "" {
				continue
			}
			out = append(out, CustomRule{Type: "DOMAIN", Value: v, Action: act, Outbound: outbound, Tag: "custom:domain"})
		case "DOMAIN-SUFFIX":
			v := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(val), "."), ".")
			if v == "" {
				continue
			}
			out = append(out, CustomRule{Type: typ, Value: v, Action: act, Outbound: outbound, Tag: tag})
		case "DOMAIN-KEYWORD":
			v := strings.ToLower(val)
			out = append(out, CustomRule{Type: typ, Value: v, Action: act, Outbound: outbound, Tag: tag})
		case "IP-CIDR", "IP-CIDR6":
			spec := val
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
				continue
			}
			out = append(out, CustomRule{Type: "IP-CIDR", Value: spec, Action: act, Outbound: outbound, CIDR: ipNet, Tag: "custom:ip-cidr"})
		case "PROCESS-NAME":
			v := normalizeProcessRuleValue(val)
			if v == "" {
				continue
			}
			out = append(out, CustomRule{Type: "PROCESS-NAME", Value: v, Action: act, Outbound: outbound, Tag: "custom:process"})
		case "DST-PORT":
			sp, ok := parsePortSpan(val)
			if !ok {
				continue
			}
			out = append(out, CustomRule{Type: "DST-PORT", Value: val, Action: act, Outbound: outbound, PortSpan: sp, Tag: "custom:dst-port"})
		case "RULE-SET":
			out = append(out, CustomRule{
				Type:     "RULE-SET",
				Value:    val,
				Action:   act,
				Outbound: outbound,
				Tag:      ruleSetTagLabel(val),
			})
		case "CATEGORY":
			cat := strings.ToUpper(strings.TrimSpace(val))
			switch cat {
			case "AI", "STREAMING", "ADS", "TELEGRAM", "CN", "LAN":
				out = append(out, CustomRule{
					Type:     "CATEGORY",
					Value:    cat,
					Action:   act,
					Outbound: outbound,
					Tag:      "category:" + strings.ToLower(cat),
				})
			}
		}
	}
	return out
}

// builtinTelegramIPv4CIDRs and builtinTelegramIPv6CIDRs cover official Telegram DC ranges
// so raw-IP MTProto connections are classified directly as proxy:telegram without GeoIP ambiguity.
var builtinTelegramIPv4CIDRs = []string{
	"91.108.4.0/22",
	"91.108.8.0/22",
	"91.108.12.0/22",
	"91.108.16.0/22",
	"91.108.20.0/22",
	"91.108.56.0/22",
	"91.105.192.0/23",
	"149.154.160.0/20",
	"185.76.151.0/24",
}

var builtinTelegramIPv6CIDRs = []string{
	"2001:67c:4e8::/48",
	"2001:b28:f23c::/48",
	"2001:b28:f23d::/48",
	"2001:b28:f23f::/48",
	"200a:a70:280::/48",
	"2a0a:f280::/32",
}

// LoadCustomRulesFile reads and parses rules from disk (returns nil if missing/unreadable).
func LoadCustomRulesFile(path string) []CustomRule {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return ParseCustomRules(strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"))
}

var builtinLanSuffixes = []string{
	"localhost",
	"local",
	"lan",
	"home.arpa",
	"internal",
	"localdomain",
}

var builtinProxyRules = []ruleSeed{
	// AI & LLM Platforms
	{"openai.com", "proxy:ai"},
	{"chatgpt.com", "proxy:ai"},
	{"oaistatic.com", "proxy:ai"},
	{"oaiusercontent.com", "proxy:ai"},
	{"auth0.com", "proxy:ai"},
	{"anthropic.com", "proxy:ai"},
	{"claude.ai", "proxy:ai"},
	{"claude.com", "proxy:ai"},
	{"claudeusercontent.com", "proxy:ai"},
	{"statsigapi.net", "proxy:ai"},
	{"featuregates.org", "proxy:ai"},
	{"gemini.google.com", "proxy:ai"},
	{"clients6.google.com", "proxy:ai"},
	{"gemini.gstatic.com", "proxy:ai"},
	{"aistudio.google.com", "proxy:ai"},
	{"generativelanguage.googleapis.com", "proxy:ai"},
	{"ai.google.dev", "proxy:ai"},
	{"deepmind.google", "proxy:ai"},
	{"notebooklm.google.com", "proxy:ai"},
	{"perplexity.ai", "proxy:ai"},
	{"x.ai", "proxy:ai"},
	{"grok.com", "proxy:ai"},
	{"cursor.sh", "proxy:ai"},
	{"cursor.com", "proxy:ai"},
	{"cursor-cdn.com", "proxy:ai"},
	{"codeium.com", "proxy:ai"},
	{"windsurf.com", "proxy:ai"},
	{"huggingface.co", "proxy:ai"},
	{"hf.co", "proxy:ai"},
	{"poe.com", "proxy:ai"},
	{"midjourney.com", "proxy:ai"},
	{"civitai.com", "proxy:ai"},
	{"replicate.com", "proxy:ai"},
	{"groq.com", "proxy:ai"},
	{"mistral.ai", "proxy:ai"},
	{"cohere.com", "proxy:ai"},

	// Google Ecosystem & YouTube
	{"google.com", "proxy:google"},
	{"google.com.hk", "proxy:google"},
	{"google.co.jp", "proxy:google"},
	{"googleapis.com", "proxy:google"},
	{"gstatic.com", "proxy:google"},
	{"googleusercontent.com", "proxy:google"},
	{"googlevideo.com", "proxy:google"},
	{"ggpht.com", "proxy:google"},
	{"gvt1.com", "proxy:google"},
	{"gvt2.com", "proxy:google"},
	{"gvt3.com", "proxy:google"},
	{"android.com", "proxy:google"},
	{"chromium.org", "proxy:google"},
	{"chrome.com", "proxy:google"},
	{"golang.org", "proxy:google"},
	{"go.dev", "proxy:google"},
	{"firebase.com", "proxy:google"},
	{"firebaseio.com", "proxy:google"},
	{"youtube.com", "proxy:google"},
	{"ytimg.com", "proxy:google"},
	{"youtu.be", "proxy:google"},
	{"gmail.com", "proxy:google"},
	{"withgoogle.com", "proxy:google"},
	{"recaptcha.net", "proxy:google"},
	{"blogger.com", "proxy:google"},
	{"blogspot.com", "proxy:google"},
	{"googlesource.com", "proxy:google"},

	// Developer, Cloud & Infrastructure
	{"github.com", "proxy:dev"},
	{"githubusercontent.com", "proxy:dev"},
	{"githubassets.com", "proxy:dev"},
	{"github.io", "proxy:dev"},
	{"ghcr.io", "proxy:dev"},
	{"gitlab.com", "proxy:dev"},
	{"bitbucket.org", "proxy:dev"},
	{"stackoverflow.com", "proxy:dev"},
	{"stackexchange.com", "proxy:dev"},
	{"sstatic.net", "proxy:dev"},
	{"docker.com", "proxy:dev"},
	{"docker.io", "proxy:dev"},
	{"npmjs.org", "proxy:dev"},
	{"npmjs.com", "proxy:dev"},
	{"pypi.org", "proxy:dev"},
	{"pythonhosted.org", "proxy:dev"},
	{"crates.io", "proxy:dev"},
	{"rust-lang.org", "proxy:dev"},
	{"pkg.go.dev", "proxy:dev"},
	{"homebrew.sh", "proxy:dev"},
	{"brew.sh", "proxy:dev"},
	{"cloudflare.com", "proxy:dev"},
	{"cloudflare-dns.com", "proxy:dev"},
	{"workers.dev", "proxy:dev"},
	{"pages.dev", "proxy:dev"},
	{"r2.dev", "proxy:dev"},
	{"vercel.com", "proxy:dev"},
	{"vercel.app", "proxy:dev"},
	{"netlify.com", "proxy:dev"},
	{"netlify.app", "proxy:dev"},
	{"amazonaws.com", "proxy:dev"},
	{"awsstatic.com", "proxy:dev"},
	{"azureedge.net", "proxy:dev"},
	{"fastly.net", "proxy:dev"},
	{"fastlylb.net", "proxy:dev"},
	{"jsdelivr.net", "proxy:dev"},
	{"unpkg.com", "proxy:dev"},
	{"archive.org", "proxy:dev"},
	{"adguard.org", "proxy:dev"},

	// Social, Messaging & Community
	{"x.com", "proxy:social"},
	{"twitter.com", "proxy:social"},
	{"twimg.com", "proxy:social"},
	{"t.co", "proxy:social"},
	{"telegram.org", "proxy:social"},
	{"t.me", "proxy:social"},
	{"telegra.ph", "proxy:social"},
	{"tdesktop.com", "proxy:social"},
	{"discord.com", "proxy:social"},
	{"discordapp.com", "proxy:social"},
	{"discordapp.net", "proxy:social"},
	{"discord.gg", "proxy:social"},
	{"reddit.com", "proxy:social"},
	{"redd.it", "proxy:social"},
	{"redditstatic.com", "proxy:social"},
	{"redditmedia.com", "proxy:social"},
	{"facebook.com", "proxy:social"},
	{"fbcdn.net", "proxy:social"},
	{"instagram.com", "proxy:social"},
	{"cdninstagram.com", "proxy:social"},
	{"threads.net", "proxy:social"},
	{"whatsapp.com", "proxy:social"},
	{"whatsapp.net", "proxy:social"},
	{"tiktok.com", "proxy:social"},
	{"tiktokv.com", "proxy:social"},
	{"tiktokcdn.com", "proxy:social"},
	{"line.me", "proxy:social"},
	{"line-scdn.net", "proxy:social"},
	{"linkedin.com", "proxy:social"},
	{"licdn.com", "proxy:social"},
	{"v2ex.com", "proxy:social"},
	{"nodeseek.com", "proxy:social"},
	{"linux.do", "proxy:social"},
	{"medium.com", "proxy:social"},
	{"substack.com", "proxy:social"},
	{"quora.com", "proxy:social"},
	{"pinterest.com", "proxy:social"},
	{"pinimg.com", "proxy:social"},

	// Knowledge, Streaming, Media & Gaming Storefronts
	{"wikipedia.org", "proxy:global"},
	{"wikimedia.org", "proxy:global"},
	{"wiktionary.org", "proxy:global"},
	{"netflix.com", "proxy:streaming"},
	{"nflxvideo.net", "proxy:streaming"},
	{"nflximg.net", "proxy:streaming"},
	{"nflxext.com", "proxy:streaming"},
	{"disneyplus.com", "proxy:streaming"},
	{"bamgrid.com", "proxy:streaming"},
	{"spotify.com", "proxy:streaming"},
	{"scdn.co", "proxy:streaming"},
	{"twitch.tv", "proxy:streaming"},
	{"ttvnw.net", "proxy:streaming"},
	{"soundcloud.com", "proxy:streaming"},
	{"vimeo.com", "proxy:streaming"},
	{"dailymotion.com", "proxy:streaming"},
	{"pixiv.net", "proxy:streaming"},
	{"pximg.net", "proxy:streaming"},
	{"steampowered.com", "proxy:global"},
	{"steamcommunity.com", "proxy:global"},
	{"steamstatic.com", "proxy:global"},
	{"playstation.com", "proxy:global"},
	{"playstation.net", "proxy:global"},
	{"nintendo.com", "proxy:global"},
	{"nintendo.net", "proxy:global"},
	{"nytimes.com", "proxy:global"},
	{"bbc.com", "proxy:global"},
	{"bbci.co.uk", "proxy:global"},
	{"reuters.com", "proxy:global"},
	{"bloomberg.com", "proxy:global"},
	{"wsj.com", "proxy:global"},
	{"economist.com", "proxy:global"},
	{"tradingview.com", "proxy:global"},
	{"binance.com", "proxy:global"},
	{"okx.com", "proxy:global"},
	{"coinbase.com", "proxy:global"},
	{"dropbox.com", "proxy:global"},
	{"notion.so", "proxy:global"},
	{"figma.com", "proxy:global"},
	{"canva.com", "proxy:global"},
	{"mega.nz", "proxy:global"},
	{"mask.icloud.com", "proxy:global"},
	{"mask-h2.icloud.com", "proxy:global"},
	{"apple-relay.apple.com", "proxy:global"},
	{"apple-relay.cloudflare.com", "proxy:global"},
	{"apple-relay.fastly-edge.com", "proxy:global"},
	{"guzzoni.apple.com", "proxy:global"},

	// IP / DNS Leak Test & VPN Diagnostic Sites (must NEVER leak direct DNS)
	{"ping0.cc", "proxy:leak-check"},
	{"ipleak.net", "proxy:leak-check"},
	{"dnsleaktest.com", "proxy:leak-check"},
	{"browserleaks.com", "proxy:leak-check"},
	{"browserleaks.org", "proxy:leak-check"},
	{"browserleaks.net", "proxy:leak-check"},
	{"bash.ws", "proxy:leak-check"},
	{"whoer.net", "proxy:leak-check"},
	{"whoer.com", "proxy:leak-check"},
	{"whrq.net", "proxy:leak-check"},
	{"surfsharkdns.com", "proxy:leak-check"},
	{"dnsleak.com", "proxy:leak-check"},
	{"doileak.com", "proxy:leak-check"},
	{"dnscheck.tools", "proxy:leak-check"},
	{"perfect-privacy.com", "proxy:leak-check"},
	{"skk.moe", "proxy:leak-check"},
	{"ipcheck.ing", "proxy:leak-check"},
	{"ipx.ac", "proxy:leak-check"},
	{"akahelp.net", "proxy:leak-check"},
	{"whoami.akamai.net", "proxy:leak-check"},
	{"test-ipv6.com", "proxy:leak-check"},
	{"ip-api.com", "proxy:leak-check"},
	{"ipinfo.io", "proxy:leak-check"},
	{"ip.sb", "proxy:leak-check"},
	{"ipify.org", "proxy:leak-check"},
	{"ident.me", "proxy:leak-check"},
	{"scamalytics.com", "proxy:leak-check"},
	{"ipdata.co", "proxy:leak-check"},
	{"ipgeolocation.io", "proxy:leak-check"},
	{"astrill.com", "proxy:leak-check"},
	{"expressvpn.com", "proxy:leak-check"},
	{"surfshark.com", "proxy:leak-check"},
	{"mullvad.net", "proxy:leak-check"},
	{"cloudflareclient.com", "proxy:leak-check"},

	// Public DoH / DoT Endpoints (prevent browser/OS DoH from bypassing tunnel rules)
	{"dns.google", "proxy:doh-guard"},
	{"one.one.one.one", "proxy:doh-guard"},
	{"dns.quad9.net", "proxy:doh-guard"},
	{"adguard-dns.com", "proxy:doh-guard"},
	{"dns.nextdns.io", "proxy:doh-guard"},
	{"doh.opendns.com", "proxy:doh-guard"},
	{"dns.opendns.com", "proxy:doh-guard"},
	{"doh.dns.sb", "proxy:doh-guard"},
	{"dns.sb", "proxy:doh-guard"},
	{"doh.mullvad.net", "proxy:doh-guard"},
	{"dns.mullvad.net", "proxy:doh-guard"},
	{"doh.dns.apple.com", "proxy:doh-guard"},
	{"alidns.com", "proxy:doh-guard"},
	{"dns.alidns.com", "proxy:doh-guard"},
	{"doh.pub", "proxy:doh-guard"},
	{"sm2.doh.pub", "proxy:doh-guard"},
	{"dot.pub", "proxy:doh-guard"},
	{"dns.pub", "proxy:doh-guard"},
	{"doh.360.cn", "proxy:doh-guard"},
	{"dot.360.cn", "proxy:doh-guard"},
	{"dns.rubyfish.cn", "proxy:doh-guard"},
}

var builtinDirectRules = []ruleSeed{
	// Tencent / WeChat / QQ / ACE Anti-Cheat / WeGame / LoL CN
	{"qq.com", "direct:cn"},
	{"gtimg.cn", "direct:cn"},
	{"gtimg.com", "direct:cn"},
	{"qpic.cn", "direct:cn"},
	{"qlogo.cn", "direct:cn"},
	{"weixin.com", "direct:cn"},
	{"wechat.com", "direct:cn"},
	{"wx.qq.com", "direct:cn"},
	{"servicewechat.com", "direct:cn"},
	{"weixinbridge.com", "direct:cn"},
	{"wx.qlogo.cn", "direct:cn"},
	{"tenpay.com", "direct:cn"},
	{"myqcloud.com", "direct:cn-cloud"},
	{"qcloud.com", "direct:cn-cloud"},
	{"qcloudcdn.com", "direct:cn-cloud"},
	{"cdntips.com", "direct:cn-cloud"},
	{"ugdtimg.com", "direct:cn"},
	{"gdtimg.com", "direct:cn"},
	{"tencentcos.cn", "direct:cn-cloud"},
	{"dnspod.cn", "direct:cn-cloud"},
	{"smtcdns.net", "direct:cn-cloud"},
	{"wechatpay.cn", "direct:cn"},
	{"myapp.com", "direct:cn"},
	{"tcdnvod.com", "direct:cn-cloud"},
	{"tdnsv5.com", "direct:cn-cloud"},
	{"weread.qq.com", "direct:cn"},
	{"tencent.com", "direct:cn"},
	{"tencent-cloud.com", "direct:cn-cloud"},
	{"anticheatexpert.com", "direct:cn-game"},
	{"gameley.com", "direct:cn-game"},
	{"wegame.com", "direct:cn-game"},
	{"wegame.com.cn", "direct:cn-game"},
	{"wegamedeveloper.com", "direct:cn-game"},
	{"iegcom.com", "direct:cn-game"},
	{"gcloudsdk.com", "direct:cn-game"},
	{"qcloudtiw.com", "direct:cn-game"},
	{"riotgames.com.cn", "direct:cn-game"},
	{"lpl.com.cn", "direct:cn-game"},

	// Alibaba / Taobao / Alipay / Aliyun / Alipan / Amap / DingTalk
	{"taobao.com", "direct:cn"},
	{"tmall.com", "direct:cn"},
	{"alicdn.com", "direct:cn-cloud"},
	{"aliyun.com", "direct:cn-cloud"},
	{"aliyuncs.com", "direct:cn-cloud"},
	{"alipay.com", "direct:cn"},
	{"alipayobjects.com", "direct:cn"},
	{"alipan.com", "direct:cn"},
	{"aliyundrive.com", "direct:cn"},
	{"mmstat.com", "direct:cn"},
	{"1688.com", "direct:cn"},
	{"amap.com", "direct:cn"},
	{"autonavi.com", "direct:cn"},
	{"dingtalk.com", "direct:cn"},
	{"cainiao.com", "direct:cn"},
	{"ele.me", "direct:cn"},
	{"elemecdn.com", "direct:cn"},
	{"fliggy.com", "direct:cn"},
	{"youku.com", "direct:cn"},
	{"ykimg.com", "direct:cn"},
	{"tudou.com", "direct:cn"},
	{"yuque.com", "direct:cn"},
	{"tbcdn.cn", "direct:cn-cloud"},
	{"taobaocdn.com", "direct:cn-cloud"},
	{"mmcdn.cn", "direct:cn-cloud"},
	{"aliyundrive.net", "direct:cn"},
	{"quark.cn", "direct:cn"},
	{"uc.cn", "direct:cn"},

	// ByteDance / Douyin / Feishu / Toutiao / Doubao
	{"douyin.com", "direct:cn"},
	{"douyincdn.com", "direct:cn"},
	{"douyinpic.com", "direct:cn"},
	{"douyinvod.com", "direct:cn"},
	{"douyinstatic.com", "direct:cn"},
	{"iesdouyin.com", "direct:cn"},
	{"amemv.com", "direct:cn"},
	{"toutiao.com", "direct:cn"},
	{"toutiaocdn.com", "direct:cn"},
	{"toutiaopage.com", "direct:cn"},
	{"toutiaovod.com", "direct:cn"},
	{"pstatp.com", "direct:cn"},
	{"bytedance.com", "direct:cn"},
	{"byteimg.com", "direct:cn"},
	{"bytetos.com", "direct:cn"},
	{"bytecdntp.com", "direct:cn-cloud"},
	{"bytecdn.cn", "direct:cn-cloud"},
	{"bytednsdoc.com", "direct:cn-cloud"},
	{"zijieapi.com", "direct:cn"},
	{"alikunlun.com", "direct:cn-cloud"},
	{"kunlunca.com", "direct:cn-cloud"},
	{"kunlunar.com", "direct:cn-cloud"},
	{"snssdk.com", "direct:cn"},
	{"ixigua.com", "direct:cn"},
	{"fanqienovel.com", "direct:cn"},
	{"feishu.cn", "direct:cn"},
	{"feishu.net", "direct:cn"},
	{"feishucdn.com", "direct:cn"},
	{"volcengine.com", "direct:cn-cloud"},
	{"volces.com", "direct:cn-cloud"},
	{"volccdn.com", "direct:cn-cloud"},
	{"doubao.com", "direct:cn-ai"},

	// Baidu / JD / Pinduoduo / Meituan / Xiaohongshu / Bilibili / Kuaishou
	{"baidu.com", "direct:cn"},
	{"bdstatic.com", "direct:cn"},
	{"baidustatic.com", "direct:cn"},
	{"bdimg.com", "direct:cn"},
	{"baidupcs.com", "direct:cn"},
	{"bcebos.com", "direct:cn-cloud"},
	{"jd.com", "direct:cn"},
	{"360buy.com", "direct:cn"},
	{"360buyimg.com", "direct:cn"},
	{"jdcloud.com", "direct:cn-cloud"},
	{"jcloudstatic.com", "direct:cn-cloud"},
	{"jdpay.com", "direct:cn"},
	{"jdl.com", "direct:cn"},
	{"pinduoduo.com", "direct:cn"},
	{"yangkeduo.com", "direct:cn"},
	{"pddpic.com", "direct:cn"},
	{"pddugc.com", "direct:cn"},
	{"meituan.com", "direct:cn"},
	{"meituan.net", "direct:cn"},
	{"sankuai.com", "direct:cn"},
	{"maoyan.com", "direct:cn"},
	{"dianping.com", "direct:cn"},
	{"xiaohongshu.com", "direct:cn"},
	{"xhscdn.com", "direct:cn"},
	{"xhscdn.net", "direct:cn"},
	{"bilibili.com", "direct:cn"},
	{"bilibili.cn", "direct:cn"},
	{"hdslb.com", "direct:cn"},
	{"bilivideo.com", "direct:cn"},
	{"bilivideo.cn", "direct:cn"},
	{"bilivideo.net", "direct:cn"},
	{"biliapi.net", "direct:cn"},
	{"biliapi.com", "direct:cn"},
	{"biliimg.com", "direct:cn"},
	{"bilicomics.com", "direct:cn"},
	{"bilibilicomics.com", "direct:cn"},
	{"bilibiligame.net", "direct:cn-game"},
	{"bilibiligame.cn", "direct:cn-game"},
	{"biligame.com", "direct:cn-game"},
	{"acgvideo.com", "direct:cn"},
	{"acg.tv", "direct:cn"},
	{"b23.tv", "direct:cn"},
	{"szbdyd.com", "direct:cn"},
	{"xycdn.com", "direct:cn"},
	{"onethingpcs.com", "direct:cn"},
	{"kuiniuca.com", "direct:cn"},
	{"maoercdn.com", "direct:cn"},
	{"im9.com", "direct:cn"},
	{"kuaishou.com", "direct:cn"},
	{"kuaishou.cn", "direct:cn"},
	{"gifshow.com", "direct:cn"},
	{"yximgs.com", "direct:cn"},
	{"kwimgs.com", "direct:cn"},
	{"ksapisrv.com", "direct:cn"},
	{"kspkg.com", "direct:cn"},
	{"kuaishouzt.com", "direct:cn"},
	{"kuaishoupay.com", "direct:cn"},
	{"kwaicdn.com", "direct:cn"},
	{"kwai.com", "direct:cn"},
	{"etoote.com", "direct:cn"},
	{"inkuai.com", "direct:cn"},
	{"chenzhongtech.com", "direct:cn"},
	{"eckwai.com", "direct:cn"},

	// NetEase / Zhihu / Douban / Weibo / Video / Music / News
	{"163.com", "direct:cn"},
	{"126.com", "direct:cn"},
	{"126.net", "direct:cn"},
	{"netease.com", "direct:cn"},
	{"zhihu.com", "direct:cn"},
	{"zhimg.com", "direct:cn"},
	{"douban.com", "direct:cn"},
	{"doubanio.com", "direct:cn"},
	{"weibo.com", "direct:cn"},
	{"weibo.cn", "direct:cn"},
	{"sinaimg.cn", "direct:cn"},
	{"sina.com.cn", "direct:cn"},
	{"iqiyi.com", "direct:cn"},
	{"qiyipic.com", "direct:cn"},
	{"mgtv.com", "direct:cn"},
	{"cctv.com", "direct:cn"},
	{"le.com", "direct:cn"},
	{"pptv.com", "direct:cn"},
	{"acfun.cn", "direct:cn"},
	{"huya.com", "direct:cn"},
	{"douyu.com", "direct:cn"},
	{"ximalaya.com", "direct:cn"},
	{"kugou.com", "direct:cn"},
	{"kuwo.cn", "direct:cn"},
	{"qidian.com", "direct:cn"},

	// Domestic AI Models & Tech / Mirrors / Office
	{"deepseek.com", "direct:cn-ai"},
	{"kimi.ai", "direct:cn-ai"},
	{"moonshot.cn", "direct:cn-ai"},
	{"qwen.ai", "direct:cn-ai"},
	{"bigmodel.cn", "direct:cn-ai"},
	{"zhipuai.cn", "direct:cn-ai"},
	{"minimaxi.com", "direct:cn-ai"},
	{"wps.cn", "direct:cn"},
	{"wpscdn.cn", "direct:cn"},
	{"kdocs.cn", "direct:cn"},
	{"shimo.im", "direct:cn"},
	{"123pan.com", "direct:cn"},
	{"123pan.cn", "direct:cn"},
	{"115.com", "direct:cn"},
	{"115cdn.net", "direct:cn"},
	{"lanzoui.com", "direct:cn"},
	{"lanzoux.com", "direct:cn"},
	{"todesk.com", "direct:cn"},
	{"sunlogin.net", "direct:cn"},
	{"oray.com", "direct:cn"},
	{"chaoxing.com", "direct:cn"},
	{"icourse163.org", "direct:cn"},
	{"zhihuishu.com", "direct:cn"},
	{"chsi.com.cn", "direct:cn"},
	{"cnki.net", "direct:cn"},
	{"wanfangdata.com.cn", "direct:cn"},
	{"csdn.net", "direct:cn"},
	{"cnblogs.com", "direct:cn"},
	{"jianshu.com", "direct:cn"},
	{"gitee.com", "direct:cn"},
	{"juejin.cn", "direct:cn"},
	{"ithome.com", "direct:cn"},
	{"36kr.com", "direct:cn"},
	{"sspai.com", "direct:cn"},
	{"chiphell.com", "direct:cn"},
	{"oschina.net", "direct:cn"},
	{"npmmirror.com", "direct:cn-cloud"},

	// Domestic Hardware / EV / Travel / Logistics / Finance / Telecom / Games
	{"mi.com", "direct:cn"},
	{"miui.com", "direct:cn"},
	{"xiaomi.com", "direct:cn"},
	{"xiaomi.net", "direct:cn"},
	{"huawei.com", "direct:cn"},
	{"hicloud.com", "direct:cn"},
	{"dbankcloud.cn", "direct:cn"},
	{"harmonyos.com", "direct:cn"},
	{"honor.com", "direct:cn"},
	{"hihonor.com", "direct:cn"},
	{"huaweicloud.com", "direct:cn-cloud"},
	{"myhuaweicloud.com", "direct:cn-cloud"},
	{"cdnhwc1.com", "direct:cn-cloud"},
	{"cdnhwc2.com", "direct:cn-cloud"},
	{"oppo.com", "direct:cn"},
	{"oppomobile.com", "direct:cn"},
	{"coloros.com", "direct:cn"},
	{"heytap.com", "direct:cn"},
	{"realme.com", "direct:cn"},
	{"oneplus.com", "direct:cn"},
	{"meizu.com", "direct:cn"},
	{"vivo.com", "direct:cn"},
	{"vivo.com.cn", "direct:cn"},
	{"lenovo.com", "direct:cn"},
	{"dji.com", "direct:cn"},
	{"byd.com", "direct:cn"},
	{"nio.com", "direct:cn"},
	{"xiaopeng.com", "direct:cn"},
	{"lixiang.com", "direct:cn"},
	{"ctrip.com", "direct:cn"},
	{"qunar.com", "direct:cn"},
	{"mafengwo.cn", "direct:cn"},
	{"variflight.com", "direct:cn"},
	{"umetrip.com", "direct:cn"},
	{"12306.cn", "direct:cn"},
	{"didiglobal.com", "direct:cn"},
	{"xiaojukeji.com", "direct:cn"},
	{"sf-express.com", "direct:cn"},
	{"zto.com", "direct:cn"},
	{"yto.net.cn", "direct:cn"},
	{"sto.cn", "direct:cn"},
	{"yundaex.com", "direct:cn"},
	{"189.cn", "direct:cn"},
	{"10086.cn", "direct:cn"},
	{"10010.com", "direct:cn"},
	{"icbc.com.cn", "direct:cn"},
	{"ccb.com", "direct:cn"},
	{"boc.cn", "direct:cn"},
	{"abchina.com", "direct:cn"},
	{"cmbchina.com", "direct:cn"},
	{"pingan.com", "direct:cn"},
	{"unionpay.com", "direct:cn"},
	{"95516.com", "direct:cn"},
	{"eastmoney.com", "direct:cn"},
	{"xueqiu.com", "direct:cn"},
	{"mihoyo.com", "direct:cn"},
	{"hypergryph.com", "direct:cn"},
	{"taptap.cn", "direct:cn"},
	{"taptap.com", "direct:cn"},
	{"tapimg.com", "direct:cn"},
	{"4399.com", "direct:cn"},
	{"7k7k.com", "direct:cn"},
	{"hortorgames.com", "direct:cn"},
	{"tuyoo.com", "direct:cn"},
	{"jj.cn", "direct:cn"},
	{"sanguosha.com", "direct:cn"},
	{"leiting.com", "direct:cn"},
	{"lilithgames.com", "direct:cn"},
	{"nga.cn", "direct:cn"},
	{"ngacn.cc", "direct:cn"},

	// Domestic CDN / Cloud & High-Frequency App Assets
	{"qiniucdn.com", "direct:cn-cloud"},
	{"qiniudns.com", "direct:cn-cloud"},
	{"qiniucs.com", "direct:cn-cloud"},
	{"qiniup.com", "direct:cn-cloud"},
	{"qiniudn.com", "direct:cn-cloud"},
	{"qbox.me", "direct:cn-cloud"},
	{"clouddn.com", "direct:cn-cloud"},
	{"qnssl.com", "direct:cn-cloud"},
	{"upaiyun.com", "direct:cn-cloud"},
	{"upyun.com", "direct:cn-cloud"},
	{"aicdn.com", "direct:cn-cloud"},
	{"ksyun.com", "direct:cn-cloud"},
	{"ksyuncdn.com", "direct:cn-cloud"},
	{"ks-cdn.com", "direct:cn-cloud"},
	{"ctyun.cn", "direct:cn-cloud"},
	{"ucloud.cn", "direct:cn-cloud"},
	{"wangsu.com", "direct:cn-cloud"},
	{"chinanetcenter.com", "direct:cn-cloud"},
	{"lxdns.com", "direct:cn-cloud"},
	{"wsdvs.com", "direct:cn-cloud"},
	{"wscdns.com", "direct:cn-cloud"},
	{"wswebcdn.com", "direct:cn-cloud"},
	{"wscloudcdn.com", "direct:cn-cloud"},
	{"ourdvs.com", "direct:cn-cloud"},
	{"ourwebpic.com", "direct:cn-cloud"},
	{"cdngslb.com", "direct:cn-cloud"},
	{"kunluncan.com", "direct:cn-cloud"},
	{"kunlunsa.com", "direct:cn-cloud"},
	{"kunlunta.com", "direct:cn-cloud"},
	{"kunlunso.com", "direct:cn-cloud"},
	{"kunlunsl.com", "direct:cn-cloud"},
	{"kunlunpi.com", "direct:cn-cloud"},
	{"kunlunno.com", "direct:cn-cloud"},
	{"kunlunle.com", "direct:cn-cloud"},
	{"kunlungr.com", "direct:cn-cloud"},
	{"kunlunea.com", "direct:cn-cloud"},
	{"kunlunaq.com", "direct:cn-cloud"},
	{"qingcdn.com", "direct:cn-cloud"},
	{"bdydns.com", "direct:cn-cloud"},
	{"bdydns.net", "direct:cn-cloud"},
	{"baidubce.com", "direct:cn-cloud"},
	{"jomodns.com", "direct:cn-cloud"},
	{"bytedns1.com", "direct:cn-cloud"},
	{"bytegoofy.com", "direct:cn-cloud"},
	{"byteeffecttos.com", "direct:cn-cloud"},
	{"bytescm.com", "direct:cn-cloud"},
	{"bytegecko.com", "direct:cn-cloud"},
	{"bytefcdn.com", "direct:cn-cloud"},
	{"ibytedtos.com", "direct:cn-cloud"},
	{"ibyteimg.com", "direct:cn-cloud"},
	{"zjcdn.com", "direct:cn-cloud"},
	{"volceapplog.com", "direct:cn-cloud"},
	{"volcvideo.com", "direct:cn-cloud"},
	{"queniudns.com", "direct:cn-cloud"},
	{"baishancloud.com", "direct:cn-cloud"},
	{"baishancdnx.com", "direct:cn-cloud"},
	{"trpcdn.net", "direct:cn-cloud"},
	{"fengkongcloud.com", "direct:cn-cloud"},
	{"tencent-cloud.net", "direct:cn-cloud"},
	{"tencentyun.com", "direct:cn-cloud"},
	{"qcloudimg.com", "direct:cn-cloud"},
	{"cdntips.net", "direct:cn-cloud"},
	{"dnsv1.com", "direct:cn-cloud"},
	{"tdnsv6.com", "direct:cn-cloud"},
	{"tdnsv8.com", "direct:cn-cloud"},
	{"tcdnlive.com", "direct:cn-cloud"},
	{"spcdntip.com", "direct:cn-cloud"},
	{"spcdntipbak.com", "direct:cn-cloud"},
	{"cdnhwc3.com", "direct:cn-cloud"},
	{"cdnhwc4.com", "direct:cn-cloud"},
	{"cdnhwc5.com", "direct:cn-cloud"},
	{"cdnhwc6.com", "direct:cn-cloud"},
	{"cdnhwc7.com", "direct:cn-cloud"},
	{"cdnhwc8.com", "direct:cn-cloud"},
	{"cdnhwc9.com", "direct:cn-cloud"},
	{"cdnhwc10.com", "direct:cn-cloud"},
	{"hwcdn.net", "direct:cn-cloud"},
	{"tbcache.com", "direct:cn-cloud"},
	{"aliimg.com", "direct:cn-cloud"},
	{"alilog.com", "direct:cn-cloud"},
	{"alipaydns.com", "direct:cn-cloud"},
	{"antgroup.com", "direct:cn"},
	{"antfin.com", "direct:cn"},
	{"xianyu.com", "direct:cn"},
	{"goofish.com", "direct:cn"},
	{"freshhema.com", "direct:cn"},
	{"jcloudcs.com", "direct:cn-cloud"},
	{"jcloudcdn.com", "direct:cn-cloud"},
	{"jcloudimg.com", "direct:cn-cloud"},
	{"dpfile.com", "direct:cn"},
	{"c-ctrip.com", "direct:cn"},
	{"udache.com", "direct:cn"},
	{"didistatic.com", "direct:cn"},
	{"didialift.com", "direct:cn"},
	{"127.net", "direct:cn"},
	{"ydstatic.com", "direct:cn"},
	{"youdao.com", "direct:cn"},
	{"sina.com", "direct:cn"},
	{"sina.cn", "direct:cn"},
	{"sinajs.cn", "direct:cn"},
	{"weibocdn.com", "direct:cn"},
	{"71.am", "direct:cn"},
	{"71edge.com", "direct:cn"},
	{"qy.net", "direct:cn"},
	{"iqiyipic.com", "direct:cn"},
	{"hitv.com", "direct:cn"},
	{"hunantv.com", "direct:cn"},
	{"gtvimg.com", "direct:cn"},
	{"kugou.net", "direct:cn"},
	{"kgimg.com", "direct:cn"},
	{"koowo.com", "direct:cn"},
	{"toutiaoimg.com", "direct:cn"},
	{"toutiaostatic.com", "direct:cn"},
	{"douyinliving.com", "direct:cn"},
	{"feishudoc.com", "direct:cn"},
	{"smzdm.com", "direct:cn"},
	{"zdmimg.com", "direct:cn"},
	{"hupu.com", "direct:cn"},
	{"hupucdn.com", "direct:cn"},
	{"dongchedi.com", "direct:cn"},
	{"dcdapp.com", "direct:cn"},
	{"yiche.com", "direct:cn"},
	{"58.com", "direct:cn"},
	{"anjuke.com", "direct:cn"},
	{"ke.com", "direct:cn"},
	{"lianjia.com", "direct:cn"},
	{"ljcdn.com", "direct:cn"},
	{"bosszhipin.com", "direct:cn"},
	{"zhipin.com", "direct:cn"},
	{"keep.com", "direct:cn"},
	{"gotokeep.com", "direct:cn"},
	{"kuaidi100.com", "direct:cn"},
	{"dxycdn.com", "direct:cn"},
	{"geetest.com", "direct:cn"},
	{"umeng.com", "direct:cn"},
	{"umengcloud.com", "direct:cn"},
	{"getui.com", "direct:cn"},
	{"igexin.com", "direct:cn"},
	{"jiguang.cn", "direct:cn"},
	{"mob.com", "direct:cn"},
	{"bing.cn", "direct:cn"},
	{"msn.cn", "direct:cn"},
	{"office365.cn", "direct:cn"},

	// Apple CN Services, APNs Push, iCloud, Location, Time & Download CDNs
	// (mask.icloud.com, mask-h2.icloud.com, apple-relay.*, guzzoni.apple.com remain Proxy via most-specific match)
	{"apple-cloudkit.cn", "direct:apple-cn"},
	{"apple-cloudkit.com", "direct:apple-cn"},
	{"icloud.com.cn", "direct:apple-cn"},
	{"icloud-content.com.cn", "direct:apple-cn"},
	{"icloud.com", "direct:apple-cn"},
	{"icloud-content.com", "direct:apple-cn"},
	{"push.apple.com", "direct:apple-cn"},
	{"push-apple.com.akadns.net", "direct:apple-cn"},
	{"ls.apple.com", "direct:apple-cn"},
	{"ls-apple.com.akadns.net", "direct:apple-cn"},
	{"gs-loc.apple.com", "direct:apple-cn"},
	{"cdn.apple-mapkit.com", "direct:apple-cn"},
	{"time.apple.com", "direct:apple-cn"},
	{"time-ios.apple.com", "direct:apple-cn"},
	{"time-macos.apple.com", "direct:apple-cn"},
	{"apple-dns.net", "direct:apple-cn"},
	{"captive.apple.com", "direct:apple-cn"},
	{"ocsp.apple.com", "direct:apple-cn"},
	{"ocsp2.apple.com", "direct:apple-cn"},
	{"mesu.apple.com", "direct:apple-cn"},
	{"swcdn.apple.com", "direct:apple-cn"},
	{"configuration.apple.com", "direct:apple-cn"},
	{"xp.apple.com", "direct:apple-cn"},
	{"itunes.apple.com", "direct:apple-cn"},
	{"apps.apple.com", "direct:apple-cn"},
	{"iphone-ld.apple.com", "direct:apple-cn"},
	{"pancake.apple.com", "direct:apple-cn"},
	{"cdn-apple.com", "direct:apple-cn"},
	{"mzstatic.com", "direct:apple-cn"},
	{"aaplimg.com", "direct:apple-cn"},
	{"appstore.com", "direct:apple-cn"},

	// Microsoft CN / Windows Update / VSCode CN
	{"msftconnecttest.com", "direct:ms-cn"},
	{"msftncsi.com", "direct:ms-cn"},
	{"windowsupdate.com", "direct:ms-cn"},
	{"update.microsoft.com", "direct:ms-cn"},
	{"dl.delivery.mp.microsoft.com", "direct:ms-cn"},
	{"vscode.cdn.azure.cn", "direct:ms-cn"},
	{"azure.cn", "direct:ms-cn"},

	// Steam CN Download CDN (Storefront stays Proxy via steampowered.com)
	{"steamcontent.com", "direct:steam-cn"},
	{"steamserver.net", "direct:steam-cn"},
	{"st.dl.eccdnx.com", "direct:steam-cn"},
	{"st.dl.pinyuncloud.com", "direct:steam-cn"},
}
