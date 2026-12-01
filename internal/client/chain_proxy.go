package client

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const chainProxyHandshakeTimeout = 10 * time.Second

// ChainProxyConfig configures an optional second-hop upstream proxy (e.g. residential SOCKS5/HTTP IP)
// dialed through the encrypted GhostFrame VPS tunnel: Client -> Kestrel VPS -> ChainProxy -> Target.
type ChainProxyConfig struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol"` // "socks5" or "http"
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Remark   string `json:"remark,omitempty"`
	BlockUDP *bool  `json:"block_udp,omitempty"` // default true when enabled: blocks raw VPS UDP/QUIC to prevent dual-IP leaks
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
	} else if c.Protocol == "https" {
		c.Protocol = "http"
	}
	c.Host = strings.TrimSpace(strings.Trim(c.Host, "[]"))
	c.Username = strings.TrimSpace(c.Username)
	c.Remark = strings.TrimSpace(c.Remark)

	if c.Protocol != "socks5" && c.Protocol != "http" {
		return fmt.Errorf("chain proxy: unsupported protocol %q (expected socks5 or http)", c.Protocol)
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
	case "http":
		return chainHTTPConnectHandshake(conn, cfg, target)
	default:
		return chainSOCKS5Handshake(conn, cfg, target)
	}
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
