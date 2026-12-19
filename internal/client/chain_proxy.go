package client

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ghostframe/internal/gft"
)

const chainProxyHandshakeTimeout = 10 * time.Second

// ChainProxyConfig configures an optional second-hop upstream proxy (e.g. residential SOCKS5/HTTP/HTTPS IP)
// dialed through the encrypted GhostFrame VPS tunnel: Client -> Kestrel VPS -> ChainProxy -> Target.
type ChainProxyConfig struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol"` // "socks5", "http", or "https"
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Remark   string `json:"remark,omitempty"`
	BlockUDP *bool  `json:"block_udp,omitempty"` // default true when enabled: blocks raw VPS UDP/QUIC to prevent dual-IP leaks
}

// ResidentialNode represents a saved residential upstream proxy entry in the fixed "家宽" group.
type ResidentialNode struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Protocol     string `json:"protocol"` // "socks5", "http", or "https"
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	BlockUDP     *bool  `json:"block_udp,omitempty"`
	FrontNodeIdx int    `json:"front_node_idx"` // -1 = follow current active Kestrel node
}

// ResidentialPingResult holds latency probe output for a residential node through the active tunnel.
type ResidentialPingResult struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	RTTMs int64  `json:"rtt_ms"`
	Error string `json:"error,omitempty"`
}

// IPSourceResult represents one upstream IP intelligence API's response in a multi-source check.
type IPSourceResult struct {
	Source      string `json:"source"`
	OK          bool   `json:"ok"`
	LatencyMs   int64  `json:"latency_ms"`
	RiskScore   int    `json:"risk_score"` // -1 if unavailable
	RiskLevel   string `json:"risk_level,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	IsHosting   *bool  `json:"is_hosting,omitempty"`
	IsProxy     *bool  `json:"is_proxy,omitempty"`
	IsVPN       *bool  `json:"is_vpn,omitempty"`
	IsTor       *bool  `json:"is_tor,omitempty"`
	IsMobile    *bool  `json:"is_mobile,omitempty"`
	Summary     string `json:"summary,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ResidentialCheckResult holds full residential IP cleanliness, ISP classification, and fraud risk check output.
type ResidentialCheckResult struct {
	ID                  string           `json:"id"`
	OK                  bool             `json:"ok"`
	RTTMs               int64            `json:"rtt_ms"`
	ExitIP              string           `json:"exit_ip,omitempty"`
	CountryCode         string           `json:"country_code,omitempty"`
	Region              string           `json:"region,omitempty"`
	City                string           `json:"city,omitempty"`
	Timezone            string           `json:"timezone,omitempty"`
	ISP                 string           `json:"isp,omitempty"`
	Org                 string           `json:"org,omitempty"`
	AS                  string           `json:"as,omitempty"`
	IPRange             string           `json:"ip_range,omitempty"`
	Hostname            string           `json:"hostname,omitempty"`
	RDNSType            string           `json:"rdns_type,omitempty"`
	Hosting             bool             `json:"hosting"`
	Proxy               bool             `json:"proxy"`
	VPN                 bool             `json:"vpn"`
	Tor                 bool             `json:"tor"`
	Mobile              bool             `json:"mobile"`
	GeoConsistent       bool             `json:"geo_consistent"`
	GeoCountries        []string         `json:"geo_countries,omitempty"`
	SharedDevicesIP     int              `json:"shared_devices_ip"`
	SharedDevicesSubnet int              `json:"shared_devices_subnet"`
	BlacklistsHit       []string         `json:"blacklists_hit,omitempty"`
	BlacklistsChecked   int              `json:"blacklists_checked"`
	CleanSourceCount    int              `json:"clean_source_count"`
	TotalRiskSources    int              `json:"total_risk_sources"`
	CompositeScore      int              `json:"composite_score"`
	Verdict             string           `json:"verdict,omitempty"`
	IPType              string           `json:"ip_type,omitempty"`      // "纯净ISP" / "移动家宽" / "代理池" / "机房"
	FraudScore          int              `json:"fraud_score"`            // -1 if unavailable
	Risk                string           `json:"risk,omitempty"`         // "low" / "medium" / "high" / "very high"
	PublicProxy         string           `json:"public_proxy,omitempty"` // "Yes" / "No"
	Sources             []IPSourceResult `json:"sources,omitempty"`
	CheckedAt           string           `json:"checked_at,omitempty"`
	Error               string           `json:"error,omitempty"`
}

type scamalyticsReport struct {
	Score             int
	Risk              string
	Hostname          string
	ASN               string
	ISP               string
	Org               string
	CountryCode       string
	Region            string
	City              string
	Datacenter        bool
	Server            bool
	PublicProxy       string
	VPN               bool
	Tor               bool
	BlacklistsHit     []string
	BlacklistsChecked int
}

var (
	scamScoreRe = regexp.MustCompile(`Fraud Score:\s*(\d+)`)
	scamRiskRe  = regexp.MustCompile(`"risk"\s*:\s*"([^"]+)"`)
	scamRowRe   = regexp.MustCompile(`(?s)<th>([^<]+)</th>\s*<td[^>]*>(.*?)</td>`)
	htmlTagRe   = regexp.MustCompile(`<[^>]+>`)
)

func classifyResidentialIP(hosting, proxy, mobile bool) string {
	switch {
	case hosting:
		return "机房"
	case proxy:
		return "代理池"
	case mobile:
		return "移动家宽"
	default:
		return "纯净ISP"
	}
}

func isValidScamText(v string) bool {
	if v == "" {
		return false
	}
	low := strings.ToLower(v)
	return low != "n/a" && low != "unknown" && low != "-"
}

func parseScamalyticsHTML(html string) scamalyticsReport {
	rep := scamalyticsReport{Score: -1}
	if m := scamScoreRe.FindStringSubmatch(html); len(m) == 2 {
		if v, err := strconv.Atoi(m[1]); err == nil {
			rep.Score = v
		}
	}
	if m := scamRiskRe.FindStringSubmatch(html); len(m) == 2 {
		rep.Risk = strings.TrimSpace(m[1])
	}
	for _, m := range scamRowRe.FindAllStringSubmatch(html, -1) {
		if len(m) != 3 {
			continue
		}
		key := strings.TrimSpace(m[1])
		val := strings.TrimSpace(htmlTagRe.ReplaceAllString(m[2], ""))
		low := strings.ToLower(val)
		switch key {
		case "Hostname":
			if rep.Hostname == "" && isValidScamText(val) {
				rep.Hostname = val
			}
		case "ASN":
			if rep.ASN == "" && isValidScamText(val) {
				rep.ASN = val
			}
		case "ISP Name":
			if rep.ISP == "" && isValidScamText(val) {
				rep.ISP = val
			}
		case "Organization Name":
			if rep.Org == "" && isValidScamText(val) {
				rep.Org = val
			}
		case "Country Code":
			if rep.CountryCode == "" && isValidScamText(val) {
				rep.CountryCode = val
			}
		case "State / Province":
			if rep.Region == "" && isValidScamText(val) {
				rep.Region = val
			}
		case "City":
			if rep.City == "" && isValidScamText(val) {
				rep.City = val
			}
		case "Datacenter":
			if low == "yes" {
				rep.Datacenter = true
			}
		case "Server":
			if low == "yes" {
				rep.Server = true
			}
		case "Anonymizing VPN":
			if low == "yes" {
				rep.VPN = true
			}
		case "Tor Exit Node":
			if low == "yes" {
				rep.Tor = true
			}
		case "Public Proxy":
			if low == "yes" {
				rep.PublicProxy = "Yes"
			} else if rep.PublicProxy == "" && low == "no" {
				rep.PublicProxy = "No"
			}
		case "Firehol", "IP2ProxyLite", "IPsum", "Spamhaus", "X4Bnet Spambot":
			if low == "yes" || low == "no" {
				rep.BlacklistsChecked++
				if low == "yes" {
					rep.BlacklistsHit = append(rep.BlacklistsHit, key)
				}
			}
		}
	}
	return rep
}

func classifyRDNS(hostname string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	if h == "" {
		return "无 rDNS"
	}
	for _, kw := range []string{".res.", ".dynamic.", ".dhcp.", ".dsl.", ".cable.", ".home.", ".fiber.", ".fios.", ".broadband.", ".cpe.", ".pool.", ".client."} {
		if strings.Contains(h, kw) {
			return "住宅 rDNS"
		}
	}
	for _, kw := range []string{".static.", ".vps.", ".cloud.", ".host", ".server.", ".compute.", ".amazonaws.", ".linode.", ".vultr.", ".digitalocean.", ".hetzner."} {
		if strings.Contains(h, kw) {
			return "静态/机房 rDNS"
		}
	}
	return "普通 rDNS"
}

func computeCompositeCheck(res *ResidentialCheckResult) {
	if res == nil {
		return
	}
	countrySet := make(map[string]struct{})
	var countries []string
	var weightedSum, weightTotal float64
	hostingHits := 0
	proxyHits := 0
	res.TotalRiskSources = 0
	res.CleanSourceCount = 0

	for _, src := range res.Sources {
		if !src.OK {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(src.CountryCode))
		if cc != "" {
			if _, ok := countrySet[cc]; !ok {
				countrySet[cc] = struct{}{}
				countries = append(countries, cc)
			}
		}
		hasRiskInfo := src.RiskScore >= 0 || src.IsHosting != nil || src.IsProxy != nil || src.IsVPN != nil || src.IsTor != nil
		if !hasRiskInfo {
			continue
		}
		res.TotalRiskSources++
		srcHosting := src.IsHosting != nil && *src.IsHosting
		srcProxy := (src.IsProxy != nil && *src.IsProxy) || (src.IsVPN != nil && *src.IsVPN) || (src.IsTor != nil && *src.IsTor)
		if srcHosting {
			hostingHits++
		}
		if srcProxy {
			proxyHits++
		}
		if !srcHosting && !srcProxy && (src.RiskScore < 0 || src.RiskScore <= 25) {
			res.CleanSourceCount++
		}
		if src.RiskScore >= 0 {
			w := 0.2
			switch src.Source {
			case "Scamalytics":
				w = 0.55
			case "proxycheck":
				w = 0.25
			case "ipquery":
				w = 0.20
			}
			weightedSum += float64(src.RiskScore) * w
			weightTotal += w
		}
	}

	res.GeoCountries = countries
	res.GeoConsistent = len(countries) <= 1

	if res.TotalRiskSources == 0 {
		res.CompositeScore = -1
		res.Verdict = "信息不足"
		return
	}

	score := 0.0
	if weightTotal > 0 {
		score = weightedSum / weightTotal
	}
	if hostingHits >= 1 {
		score += 22
		if hostingHits >= 2 {
			score += 10
		}
	}
	if proxyHits >= 1 {
		score += 22
		if proxyHits >= 2 {
			score += 10
		}
	}
	if res.SharedDevicesIP >= 5 {
		score += 15
	} else if res.SharedDevicesIP >= 1 {
		score += 5
	}
	if len(res.BlacklistsHit) > 0 {
		score += float64(15 * len(res.BlacklistsHit))
	}
	if !res.GeoConsistent && len(res.GeoCountries) > 1 {
		score += 8
	}

	finalScore := int(score + 0.5)
	if finalScore < 0 {
		finalScore = 0
	} else if finalScore > 100 {
		finalScore = 100
	}
	res.CompositeScore = finalScore

	switch {
	case finalScore <= 15 && !res.Hosting && !res.Proxy && !res.VPN && !res.Tor:
		res.Verdict = "纯净家宽 · 优秀"
	case finalScore <= 35 && !res.Hosting:
		res.Verdict = "低风险家宽 · 良好"
	case finalScore <= 60:
		res.Verdict = "中等风险 · 谨慎"
	default:
		res.Verdict = "高风险 · 机房/代理"
	}
}

// ToChainProxyConfig converts a ResidentialNode into a ChainProxyConfig.
func (r ResidentialNode) ToChainProxyConfig(enabled bool) ChainProxyConfig {
	var blk *bool
	if r.BlockUDP != nil {
		v := *r.BlockUDP
		blk = &v
	}
	return ChainProxyConfig{
		Enabled:  enabled,
		Protocol: r.Protocol,
		Host:     r.Host,
		Port:     r.Port,
		Username: r.Username,
		Password: r.Password,
		Remark:   r.Name,
		BlockUDP: blk,
	}
}

// FormatURI renders the residential node as a standard proxy URI with its display name as fragment.
func (r ResidentialNode) FormatURI() string {
	return r.ToChainProxyConfig(true).FormatURI()
}

// NormalizeAndValidate canonicalizes fields and validates host/port/protocol for a residential node.
func (r *ResidentialNode) NormalizeAndValidate() error {
	if r == nil {
		return errors.New("nil residential node")
	}
	cfg := r.ToChainProxyConfig(true)
	if err := cfg.NormalizeAndValidate(); err != nil {
		return err
	}
	r.Protocol = cfg.Protocol
	r.Host = cfg.Host
	r.Port = cfg.Port
	r.Username = cfg.Username
	r.Password = cfg.Password
	name := strings.TrimSpace(r.Name)
	if name == "" {
		name = strings.TrimSpace(cfg.Remark)
	}
	if name == "" {
		name = fmt.Sprintf("%s:%d", r.Host, r.Port)
	}
	if runes := []rune(name); len(runes) > 64 {
		name = string(runes[:64])
	}
	r.Name = name
	if r.FrontNodeIdx < -1 {
		r.FrontNodeIdx = -1
	}
	return nil
}

// ErrUDPBlockedByChainProxy is returned when non-chain UDP/QUIC is blocked to prevent dual-IP leaks.
var ErrUDPBlockedByChainProxy = errors.New("udp blocked while residential chain proxy is active to prevent dual-ip leak")

// ShouldBlockUDP reports whether non-chain UDP/QUIC traffic should be blocked (default true when enabled).
func (c ChainProxyConfig) ShouldBlockUDP() bool {
	if !c.Enabled || c.Host == "" || c.Port <= 0 {
		return false
	}
	return c.BlockUDP == nil || *c.BlockUDP
}

// NormalizeAndValidate canonicalizes fields and validates required host/port/protocol when enabled.
func (c *ChainProxyConfig) NormalizeAndValidate() error {
	if c == nil {
		return errors.New("nil chain proxy config")
	}
	c.Protocol = strings.ToLower(strings.TrimSpace(c.Protocol))
	if c.Protocol == "" || c.Protocol == "socks" || c.Protocol == "socks5h" {
		c.Protocol = "socks5"
	}
	c.Host = strings.TrimSpace(strings.Trim(c.Host, "[]"))
	c.Username = strings.TrimSpace(c.Username)
	c.Remark = strings.TrimSpace(c.Remark)

	if c.Protocol != "socks5" && c.Protocol != "http" && c.Protocol != "https" {
		return fmt.Errorf("chain proxy: unsupported protocol %q (expected socks5, http, or https)", c.Protocol)
	}
	if !c.Enabled {
		return nil
	}
	if c.Host == "" {
		return errors.New("chain proxy: host is required when enabled")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("chain proxy: invalid port %d", c.Port)
	}
	return nil
}

// Address returns host:port formatted for net.Dial / OpenStream.
func (c ChainProxyConfig) Address() string {
	return net.JoinHostPort(strings.Trim(c.Host, "[]"), strconv.Itoa(c.Port))
}

// FormatURI renders the config as a standard proxy URI without exposing anything unexpected.
func (c ChainProxyConfig) FormatURI() string {
	if c.Host == "" || c.Port <= 0 {
		return ""
	}
	proto := strings.ToLower(strings.TrimSpace(c.Protocol))
	if proto == "" {
		proto = "socks5"
	}
	u := url.URL{
		Scheme: proto,
		Host:   c.Address(),
	}
	if c.Username != "" || c.Password != "" {
		u.User = url.UserPassword(c.Username, c.Password)
	}
	if c.Remark != "" {
		u.Fragment = c.Remark
	}
	return u.String()
}

// ParseChainProxyURI parses common residential proxy formats:
//   - socks5://[user:pass@]host:port[#remark]
//   - http://[user:pass@]host:port[#remark]
//   - host:port:user:pass (defaults to socks5)
//   - host:port (defaults to socks5)
func ParseChainProxyURI(raw string) (ChainProxyConfig, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ChainProxyConfig{}, errors.New("chain proxy URI is empty")
	}
	if !strings.Contains(s, "://") {
		// Support residential panel colon-separated format: host:port[:user:pass]
		parts := strings.Split(s, ":")
		if len(parts) == 2 || len(parts) == 4 {
			port, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || port < 1 || port > 65535 {
				return ChainProxyConfig{}, fmt.Errorf("chain proxy: invalid port %q", parts[1])
			}
			cfg := ChainProxyConfig{
				Enabled:  true,
				Protocol: "socks5",
				Host:     strings.TrimSpace(parts[0]),
				Port:     port,
			}
			if len(parts) == 4 {
				cfg.Username = strings.TrimSpace(parts[2])
				cfg.Password = parts[3]
			}
			if err := cfg.NormalizeAndValidate(); err != nil {
				return ChainProxyConfig{}, err
			}
			return cfg, nil
		}
		s = "socks5://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return ChainProxyConfig{}, fmt.Errorf("chain proxy: invalid URI: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())
	if host == "" || portStr == "" {
		return ChainProxyConfig{}, errors.New("chain proxy: URI must include host and port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ChainProxyConfig{}, fmt.Errorf("chain proxy: invalid port %q", portStr)
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	cfg := ChainProxyConfig{
		Enabled:  true,
		Protocol: u.Scheme,
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		Remark:   strings.TrimSpace(u.Fragment),
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return ChainProxyConfig{}, err
	}
	return cfg, nil
}

// chainProxyHandshake performs a SOCKS5 (RFC 1928/1929) or HTTP CONNECT handshake over
// an already-established tunnel stream to the configured residential/upstream proxy.
func chainProxyHandshake(conn io.ReadWriteCloser, cfg ChainProxyConfig, target string) error {
	type deadliner interface {
		SetDeadline(time.Time) error
	}
	if d, ok := conn.(deadliner); ok {
		_ = d.SetDeadline(time.Now().Add(chainProxyHandshakeTimeout))
		defer func() { _ = d.SetDeadline(time.Time{}) }()
	}

	switch cfg.Protocol {
	case "http", "https":
		return chainHTTPConnectHandshake(conn, cfg, target)
	default:
		return chainSOCKS5Handshake(conn, cfg, target)
	}
}

type tlsDataStream struct {
	*tls.Conn
	target string
}

func (t *tlsDataStream) CloseWrite() error { return t.Conn.CloseWrite() }
func (t *tlsDataStream) RemoteTarget() string {
	return t.target
}

// wrapChainProxyStream performs the chain proxy handshake over st, wrapping st with TLS
// when cfg.Protocol == "https" before sending HTTP CONNECT.
func wrapChainProxyStream(st gft.DataStream, cfg ChainProxyConfig, target string) (gft.DataStream, error) {
	return wrapChainProxyStreamWithTLS(st, cfg, target, nil)
}

func wrapChainProxyStreamWithTLS(st gft.DataStream, cfg ChainProxyConfig, target string, customTLS *tls.Config) (gft.DataStream, error) {
	if cfg.Protocol != "https" {
		if err := chainProxyHandshake(st, cfg, target); err != nil {
			return nil, err
		}
		return st, nil
	}

	tlsCfg := customTLS
	if tlsCfg == nil {
		tlsCfg = &tls.Config{
			ServerName:       cfg.Host,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
		}
	} else {
		tlsCfg = tlsCfg.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = cfg.Host
		}
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		if len(tlsCfg.CurvePreferences) == 0 {
			tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
		}
	}

	tlsConn := tls.Client(dataStreamNetConn{DataStream: st}, tlsCfg)
	ctx, cancel := context.WithTimeout(context.Background(), chainProxyHandshakeTimeout)
	err := tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("chain https tls handshake: %w", err)
	}

	_ = tlsConn.SetDeadline(time.Now().Add(chainProxyHandshakeTimeout))
	err = chainHTTPConnectHandshake(tlsConn, cfg, target)
	_ = tlsConn.SetDeadline(time.Time{})
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return &tlsDataStream{Conn: tlsConn, target: target}, nil
}

func chainSOCKS5Handshake(rw io.ReadWriter, cfg ChainProxyConfig, target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("chain socks5: invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("chain socks5: invalid target port %q", portStr)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")

	hasAuth := cfg.Username != "" || cfg.Password != ""
	var greet []byte
	if hasAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := rw.Write(greet); err != nil {
		return fmt.Errorf("chain socks5: write greeting: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(rw, methodResp[:]); err != nil {
		return fmt.Errorf("chain socks5: read method: %w", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("chain socks5: bad version %d", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// No authentication required
	case 0x02:
		if !hasAuth {
			return errors.New("chain socks5: proxy requires username/password")
		}
		if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
			return errors.New("chain socks5: credentials too long")
		}
		authReq := make([]byte, 0, 3+len(cfg.Username)+len(cfg.Password))
		authReq = append(authReq, 0x01, byte(len(cfg.Username)))
		authReq = append(authReq, cfg.Username...)
		authReq = append(authReq, byte(len(cfg.Password)))
		authReq = append(authReq, cfg.Password...)
		if _, err := rw.Write(authReq); err != nil {
			return fmt.Errorf("chain socks5: write auth: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(rw, authResp[:]); err != nil {
			return fmt.Errorf("chain socks5: read auth: %w", err)
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("chain socks5: authentication rejected (status=%d)", authResp[1])
		}
	default:
		return fmt.Errorf("chain socks5: no acceptable auth method (0x%02x)", methodResp[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("chain socks5: invalid domain %q", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := rw.Write(req); err != nil {
		return fmt.Errorf("chain socks5: write connect: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return fmt.Errorf("chain socks5: read connect reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("chain socks5: invalid reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("chain socks5: connect failed (rep=0x%02x)", hdr[1])
	}
	var drainLen int
	switch hdr[3] {
	case 0x01:
		drainLen = 4 + 2
	case 0x04:
		drainLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(rw, l[:]); err != nil {
			return fmt.Errorf("chain socks5: read bind domain len: %w", err)
		}
		drainLen = int(l[0]) + 2
	default:
		return fmt.Errorf("chain socks5: unknown bind atyp 0x%02x", hdr[3])
	}
	if drainLen > 0 {
		var discard [260]byte
		if _, err := io.ReadFull(rw, discard[:drainLen]); err != nil {
			return fmt.Errorf("chain socks5: drain bind addr: %w", err)
		}
	}
	return nil
}

func chainHTTPConnectHandshake(rw io.ReadWriter, cfg ChainProxyConfig, target string) error {
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(target)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(target)
	sb.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if cfg.Username != "" || cfg.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(rw, sb.String()); err != nil {
		return fmt.Errorf("chain http: write CONNECT: %w", err)
	}

	// Read header byte-by-byte until \r\n\r\n so we never over-read application payload.
	var hdrBuf [8192]byte
	n := 0
	var b [1]byte
	for n < len(hdrBuf) {
		nr, err := rw.Read(b[:])
		if nr > 0 {
			hdrBuf[n] = b[0]
			n++
			if n >= 4 && hdrBuf[n-4] == '\r' && hdrBuf[n-3] == '\n' && hdrBuf[n-2] == '\r' && hdrBuf[n-1] == '\n' {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("chain http: read CONNECT response: %w", err)
		}
	}
	if n < 4 || hdrBuf[n-4] != '\r' {
		return errors.New("chain http: CONNECT response header too large")
	}
	respText := string(hdrBuf[:n])
	firstLineEnd := strings.Index(respText, "\r\n")
	if firstLineEnd < 0 {
		return errors.New("chain http: malformed CONNECT status line")
	}
	statusLine := respText[:firstLineEnd]
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return fmt.Errorf("chain http: unexpected status line %q", statusLine)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 200 || code >= 300 {
		return fmt.Errorf("chain http: proxy rejected CONNECT (%s)", statusLine)
	}
	return nil
}
