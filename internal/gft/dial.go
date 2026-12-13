package gft

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"ghostframe/internal/netbind"
	utls "github.com/refraction-networking/utls"
)

func clientHelloIDFor(fp string) utls.ClientHelloID {
	switch fp {
	case "edge":
		return utls.HelloEdge_Auto
	case "firefox":
		return utls.HelloFirefox_Auto
	case "ios":
		return utls.HelloIOS_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

// UTLSConfigFor builds a uTLS client config honoring Link.Verify ("ca" or "spki").
func UTLSConfigFor(l *Link) (*utls.Config, error) {
	sni := l.SNI
	if sni == "" && net.ParseIP(l.Host) == nil {
		sni = l.Host
	}
	cfg := &utls.Config{
		ServerName: sni,
		MinVersion: utls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}

	switch l.EffectiveVerify() {
	case "ca":
		cfg.InsecureSkipVerify = false
	case "spki":
		want, err := hex.DecodeString(l.Pin)
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("invalid spki pin")
		}
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs utls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("certificate spki pin mismatch")
			}
			return nil
		}
	default:
		return nil, fmt.Errorf("unsupported verify mode %q", l.Verify)
	}
	return cfg, nil
}

// DialV3Stealth performs TCP (NoDelay + optional RecordSplitConn) + uTLS ClientHello
// with Pre-TLS SessionID steganography (bound to ClientRandom) + post-TLS ClientAuthFrame.
func DialV3Stealth(ctx context.Context, l *Link, timeout time.Duration) (net.Conn, []byte, time.Duration, error) {
	return DialV3StealthWithID(ctx, l, timeout, DefaultClientID)
}

// DialV3StealthWithID connects with an explicit 8-byte ClientID for server NAT port preservation.
func DialV3StealthWithID(ctx context.Context, l *Link, timeout time.Duration, clientID [8]byte) (net.Conn, []byte, time.Duration, error) {
	psk, err := l.PSKBytes()
	if err != nil {
		return nil, nil, 0, err
	}
	ucfg, err := UTLSConfigFor(l)
	if err != nil {
		return nil, nil, 0, err
	}
	d := net.Dialer{Timeout: timeout, Control: netbind.Control}
	dialNet, resolvedAddr, rerr := netbind.ResolveDirectTCPAddr(ctx, net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), true)
	if rerr != nil {
		return nil, nil, 0, rerr
	}
	raw, err := d.DialContext(ctx, dialNet, resolvedAddr)
	if err != nil {
		return nil, nil, 0, err
	}
	netbind.TuneTCPConn(raw)
	var transport net.Conn = raw
	if l.SplitSNI {
		transport = NewRecordSplitConn(raw)
	}
	uc := newUClientWithHardware(transport, ucfg, clientHelloIDFor(l.EffectiveFP()))
	if err := InjectStegoSessionID(uc, psk, time.Now()); err != nil {
		_ = raw.Close()
		return nil, nil, 0, err
	}
	t0 := time.Now()
	_ = uc.SetDeadline(time.Now().Add(timeout))
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, nil, 0, err
	}
	hs := time.Since(t0)

	authFrame, salt, err := BuildClientAuthFrameWithID(psk, time.Now(), clientID)
	if err != nil {
		_ = raw.Close()
		return nil, nil, 0, err
	}
	if _, err := uc.Write(authFrame); err != nil {
		_ = raw.Close()
		return nil, nil, 0, err
	}
	_ = uc.SetDeadline(time.Time{})
	return uc, salt, hs, nil
}

// DialKnock performs TCP (NoDelay) + uTLS browser fingerprint handshake and
// atomically writes the single-syscall Knock v2 packet.
func DialKnock(ctx context.Context, l *Link, poolFlags uint16, timeout time.Duration) (net.Conn, [16]byte, time.Duration, error) {
	var salt [16]byte
	psk, err := l.PSKBytes()
	if err != nil {
		return nil, salt, 0, err
	}
	ucfg, err := UTLSConfigFor(l)
	if err != nil {
		return nil, salt, 0, err
	}

	d := net.Dialer{Timeout: timeout, Control: netbind.Control}
	dialNet, resolvedAddr, rerr := netbind.ResolveDirectTCPAddr(ctx, net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), true)
	if rerr != nil {
		return nil, salt, 0, rerr
	}
	raw, err := d.DialContext(ctx, dialNet, resolvedAddr)
	if err != nil {
		return nil, salt, 0, err
	}
	netbind.TuneTCPConn(raw)

	uc := newUClientWithHardware(raw, ucfg, clientHelloIDFor(l.EffectiveFP()))
	t0 := time.Now()
	_ = uc.SetDeadline(time.Now().Add(timeout))
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, salt, 0, err
	}
	hs := time.Since(t0)

	pkt, salt, err := BuildKnockV2(psk, time.Now(), poolFlags)
	if err != nil {
		_ = raw.Close()
		return nil, salt, 0, err
	}
	// Single atomic Write() call so Knock v2 lands in one TLS record.
	if _, err := uc.Write(pkt); err != nil {
		_ = raw.Close()
		return nil, salt, 0, err
	}
	_ = uc.SetDeadline(time.Time{})
	return uc, salt, hs, nil
}

// DialSession connects using v3 Pre-TLS stealth (default for V>=3 or SplitSNI)
// or Knock v2 fallback and starts a Ghost Frame Session.
func DialSession(ctx context.Context, l *Link, ps *ParamStore, poolFlags uint16, timeout time.Duration) (*Session, time.Duration, error) {
	return DialSessionWithID(ctx, l, ps, poolFlags, timeout, DefaultClientID)
}

// extractSPKIPeerSNI reads the verified server leaf certificate's DNSName/CN when
// SPKI pinning authenticated the peer, allowing clients to detect rotated SNIs even
// when connected to older servers that omit SNI from Params.
func extractSPKIPeerSNI(l *Link, conn net.Conn) string {
	if l == nil || l.EffectiveVerify() != "spki" || conn == nil {
		return ""
	}
	csProvider, ok := conn.(interface{ ConnectionState() utls.ConnectionState })
	if !ok {
		return ""
	}
	cs := csProvider.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return ""
	}
	leaf := cs.PeerCertificates[0]
	for _, d := range leaf.DNSNames {
		if cand := strings.TrimSpace(d); IsValidSNIHost(cand) {
			return cand
		}
	}
	if cn := strings.TrimSpace(leaf.Subject.CommonName); IsValidSNIHost(cn) {
		return cn
	}
	return ""
}

// DialSessionWithID connects using an explicit 8-byte ClientID for server NAT port preservation.
func DialSessionWithID(ctx context.Context, l *Link, ps *ParamStore, poolFlags uint16, timeout time.Duration, clientID [8]byte) (*Session, time.Duration, error) {
	psk, err := l.PSKBytes()
	if err != nil {
		return nil, 0, err
	}
	dialLink := l
	if l != nil && l.EffectiveVerify() == "spki" && ps != nil {
		if liveSNI := strings.TrimSpace(ps.Get().SNI); IsValidSNIHost(liveSNI) && liveSNI != l.SNI {
			cp := *l
			cp.SNI = liveSNI
			dialLink = &cp
		}
	}
	applyPeerSNI := func(peerSNI string, p Params) {
		if ps == nil {
			return
		}
		if p.SNI == "" {
			if peerSNI != "" {
				p.SNI = peerSNI
			} else if cur := ps.Get(); cur.SNI != "" {
				p.SNI = cur.SNI
			}
		}
		ps.Set(p)
	}
	if dialLink.V >= 3 || dialLink.SplitSNI {
		conn, salt, hs, err := DialV3StealthWithID(ctx, dialLink, timeout, clientID)
		if err != nil {
			return nil, 0, err
		}
		peerSNI := extractSPKIPeerSNI(dialLink, conn)
		if ps != nil && peerSNI != "" {
			cur := ps.Get()
			if cur.SNI != peerSNI {
				cur.SNI = peerSNI
				ps.Set(cur)
			}
		}
		s := NewSession(conn, true, ps, nil)
		s.SetExpectedV3Ack(psk, salt)
		s.SetOnParam(func(p Params) { applyPeerSNI(peerSNI, p) })
		go func() { _ = s.Run() }()
		return s, hs, nil
	}
	uc, salt, hs, err := DialKnock(ctx, dialLink, poolFlags, timeout)
	if err != nil {
		return nil, 0, err
	}
	peerSNI := extractSPKIPeerSNI(dialLink, uc)
	if ps != nil && peerSNI != "" {
		cur := ps.Get()
		if cur.SNI != peerSNI {
			cur.SNI = peerSNI
			ps.Set(cur)
		}
	}
	s := NewSession(uc, true, ps, nil)
	s.SetExpectedAck(psk, salt)
	s.SetOnParam(func(p Params) { applyPeerSNI(peerSNI, p) })
	go func() { _ = s.Run() }()
	return s, hs, nil
}

// PingResult holds handshake and in-session echo latencies.
type PingResult struct {
	Handshake time.Duration
	KnockRTT  time.Duration
	Total     time.Duration
}

// Ping measures a full handshake + auth + in-band CmdPing echo RTT (for CLI/tests).
func Ping(ctx context.Context, l *Link, timeout time.Duration) (PingResult, error) {
	t0 := time.Now()
	ps := NewParamStore(DefaultParams())
	if l.Params != nil {
		ps.Set(*l.Params)
	}
	s, hs, err := DialSession(ctx, l, ps, 0, timeout)
	if err != nil {
		return PingResult{}, err
	}
	defer s.Close()

	got := make(chan time.Duration, 1)
	s.SetOnPing(func(d time.Duration) {
		select {
		case got <- d:
		default:
		}
	})

	if err := s.SendPingReq(); err != nil {
		return PingResult{}, err
	}
	select {
	case d := <-got:
		return PingResult{Handshake: hs, KnockRTT: d, Total: time.Since(t0)}, nil
	case <-time.After(timeout):
		return PingResult{}, errors.New("knock echo timeout")
	case <-ctx.Done():
		return PingResult{}, ctx.Err()
	}
}
