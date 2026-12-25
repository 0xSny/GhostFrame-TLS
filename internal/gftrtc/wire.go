package gftrtc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	mrand "math/rand/v2"
	"net"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sys/cpu"
)

const (
	// LegacyMaxUDPPayload is the outer UDP payload ceiling for peers without FlagExtendedMTU.
	LegacyMaxUDPPayload = 1360
	// MaxUDPPayload is the negotiated outer UDP payload ceiling (IPv4 1452B / IPv6 1472B, safe for PPPoE 1492 MTU).
	MaxUDPPayload = 1424
	// MinUDPPayloadJitter is the minimum outer MTU ceiling used for frame-level length jitter.
	MinUDPPayloadJitter = 1220
	// RTPOverhead = 12B RTP header + 8B masked PktNum + 16B AEAD tag.
	RTPOverhead = 36
	// MaxInnerPlaintext is the maximum plaintext size inside one SRTP packet.
	MaxInnerPlaintext = MaxUDPPayload - RTPOverhead // 1388
	// FECHeaderLen = 4B groupID + 1B idx + 1B count.
	FECHeaderLen = 6
	// MaxFrameArea = MaxInnerPlaintext - FECHeaderLen (when FEC disabled).
	MaxFrameArea = MaxInnerPlaintext - FECHeaderLen // 1382
	// MaxFECFrameArea leaves 2B for the original payload length prefix inside XOR parity.
	MaxFECFrameArea = MaxFrameArea - 2 // 1380

	PTVideoData      uint8 = 96
	PTAudioCtrl      uint8 = 111
	PTReceiverReport uint8 = 201 // RFC 5761 / RFC 3550 RTCP-Mux RR packet

	// rtpKeyPhaseBit reuses RTP header extension bit (0x10) as 1-bit in-band key rotation generation.
	rtpKeyPhaseBit uint8 = 0x10

	// Anti-DoS & anti-amplification constants for STUN Binding Request.
	MinClientSTUNReqLen = 176
	FastMACLen          = 16
	fastMACLabel        = "gftrtc-pre"

	stunHeaderLen          = 20
	stunMagicCookie        = uint32(0x2112A442)
	stunTypeBindingReq     = uint16(0x0001)
	stunTypeBindingResp    = uint16(0x0101)
	stunTypeBindingInd     = uint16(0x0011)
	stunFingerprintXOR     = uint32(0x5354554E)
	attrUsername           = uint16(0x0006)
	attrMsgIntegrity       = uint16(0x0008)
	attrNonce              = uint16(0x0015)
	attrMsgIntegritySHA256 = uint16(0x001C)
	attrXorMappedAddr      = uint16(0x0020)
	attrPriority           = uint16(0x0024)
	attrFingerprint        = uint16(0x8028)
	attrIceControlling     = uint16(0x802A)
	attrKSLTicket          = uint16(0xC057) // Legacy v3.4-v4.2.1 fallback only
	MsgIntegrityLen        = 20
	stunTicketMagic        = "GRTC"
	stunSkewSec            = int64(90)
	stunReplayWindowSec    = int64(180)
	DefaultInitWin         = 4 * 1024 * 1024
	DefaultMaxWin          = 16 * 1024 * 1024
	LowMemInitWin          = 1024 * 1024
	LowMemMaxWin           = 4 * 1024 * 1024
	DefaultSocketBufSize   = 8 * 1024 * 1024
	WindowsSocketBufSize   = 2 * 1024 * 1024
	LowMemSocketBufSize    = 512 * 1024

	FlagPreferChaCha20 uint16 = 0x0001
	FlagLowMemSession  uint16 = 0x0002
	FlagFlowAcctV2     uint16 = 0x0004
	FlagCleanKeyPhase  uint16 = 0x0008
	FlagDTLSMimic      uint16 = 0x0010
	FlagSACKOWD        uint16 = 0x0020 // Peer supports FrameSACKOWD (0x0F) carrying receiver monotonic arrival timestamp
	FlagRLCFEC         uint16 = 0x0040 // Peer supports GF(256) multi-repair Cauchy-MDS FEC packets
	FlagHARQ           uint16 = 0x0080 // Peer supports FrameHARQReq (0x10) on-demand Cauchy-MDS repair top-up
	FlagSizeProbe      uint16 = 0x0100 // Peer supports FrameSizeProbeReq/Resp/Window (0x11..0x13) drop-window discovery
	FlagMLKEM768       uint16 = 0x0200 // Peer supports FramePQKeyExchange (0x14) in-band ML-KEM-768 hybrid ratchet
	FlagExtendedMTU    uint16 = 0x0400 // Peer supports 1424B outer UDP payload (1380B FEC frame area)

	pktBufCap = 1600
)

const (
	AtypIPv4   = 1
	AtypDomain = 3
	AtypIPv6   = 4
)

var (
	lowMemMode atomic.Bool

	pktBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, pktBufCap)
			return &b
		},
	}
	lowMemPktPool = make(chan *[]byte, 64)
)

// SetLowMemMode configures memory footprint targets for constrained devices.
func SetLowMemMode(on bool) { lowMemMode.Store(on) }

// IsLowMemMode reports whether low-memory mode is enabled.
func IsLowMemMode() bool { return lowMemMode.Load() }

// EffectiveInitStreamWindow returns 4MB by default or 1MB in LowMemMode.
func EffectiveInitStreamWindow() int {
	if lowMemMode.Load() {
		return LowMemInitWin
	}
	return DefaultInitWin
}

// EffectiveMaxStreamWindow returns 16MB by default or 4MB in LowMemMode.
func EffectiveMaxStreamWindow() int {
	if lowMemMode.Load() {
		return LowMemMaxWin
	}
	return DefaultMaxWin
}

// EffectiveUDPSocketBuffer returns 8MB on non-Windows, 2MB on Windows (to reduce
// WFP filter-driver and non-paged pool pressure), or 512KB in LowMemMode.
func EffectiveUDPSocketBuffer() int {
	if lowMemMode.Load() {
		return LowMemSocketBufSize
	}
	if runtime.GOOS == "windows" {
		return WindowsSocketBufSize
	}
	return DefaultSocketBufSize
}

// TuneUDPSocketBuffers sets SO_RCVBUF and SO_SNDBUF on a UDP PacketConn.
func TuneUDPSocketBuffers(pc net.PacketConn) {
	if pc == nil {
		return
	}
	sz := EffectiveUDPSocketBuffer()
	if rb, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
		_ = rb.SetReadBuffer(sz)
	}
	if wb, ok := pc.(interface{ SetWriteBuffer(int) error }); ok {
		_ = wb.SetWriteBuffer(sz)
	}
}

// PrioritizeChaCha20 returns true on ARM64 SoCs lacking hardware AES instructions.
func PrioritizeChaCha20() bool {
	return runtime.GOARCH == "arm64" && !cpu.ARM64.HasAES
}

// GetPktBuf obtains a reusable 1600B buffer from pool.
func GetPktBuf() *[]byte {
	if lowMemMode.Load() {
		select {
		case p := <-lowMemPktPool:
			*p = (*p)[:cap(*p)]
			return p
		default:
			b := make([]byte, pktBufCap)
			return &b
		}
	}
	p := pktBufPool.Get().(*[]byte)
	*p = (*p)[:cap(*p)]
	return p
}

// PutPktBuf returns a buffer obtained via GetPktBuf.
func PutPktBuf(p *[]byte) {
	if p == nil || cap(*p) < pktBufCap {
		return
	}
	if lowMemMode.Load() {
		select {
		case lowMemPktPool <- p:
		default:
		}
		return
	}
	pktBufPool.Put(p)
}

// EncodeAddr encodes "host:port" into [atyp | addr | portBE].
func EncodeAddr(hostport string) ([]byte, error) {
	h, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("bad port")
	}
	out := make([]byte, 0, 32)
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, AtypIPv4)
			out = append(out, v4...)
		} else {
			out = append(out, AtypIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(h) == 0 || len(h) > 255 {
			return nil, errors.New("bad host")
		}
		out = append(out, AtypDomain, byte(len(h)))
		out = append(out, h...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(port))
	return out, nil
}

// DecodeAddr parses an encoded address and returns trailing bytes.
func DecodeAddr(b []byte) (hostport string, rest []byte, err error) {
	if len(b) < 1 {
		return "", nil, errors.New("short addr")
	}
	var host string
	var off int
	switch b[0] {
	case AtypIPv4:
		if len(b) < 7 {
			return "", nil, errors.New("short addr")
		}
		host = net.IP(b[1:5]).String()
		off = 5
	case AtypIPv6:
		if len(b) < 19 {
			return "", nil, errors.New("short addr")
		}
		host = net.IP(b[1:17]).String()
		off = 17
	case AtypDomain:
		if len(b) < 2 || b[1] == 0 || len(b) < 2+int(b[1])+2 {
			return "", nil, errors.New("short addr")
		}
		host = string(b[2 : 2+int(b[1])])
		off = 2 + int(b[1])
	default:
		return "", nil, errors.New("bad atyp")
	}
	port := binary.BigEndian.Uint16(b[off:])
	if port == 0 {
		return "", nil, errors.New("bad port")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), b[off+2:], nil
}

func fillFastRandom(b []byte) {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		v := mrand.Uint64()
		binary.LittleEndian.PutUint64(b[i:], v)
	}
	if i < len(b) {
		v := mrand.Uint64()
		for ; i < len(b); i++ {
			b[i] = byte(v)
			v >>= 8
		}
	}
}

func appendSTUNAttr(buf []byte, typ uint16, val []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, typ)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(val)))
	buf = append(buf, val...)
	if rem := len(val) & 3; rem != 0 {
		pad := 4 - rem
		for i := 0; i < pad; i++ {
			buf = append(buf, 0)
		}
	}
	return buf
}

func finalizeSTUNWithFingerprint(buf []byte) []byte {
	// Append empty FINGERPRINT header first, update header MessageLength including FINGERPRINT (8B),
	// then compute CRC32-IEEE over all preceding bytes ^ 0x5354554E.
	fpOff := len(buf)
	buf = binary.BigEndian.AppendUint16(buf, attrFingerprint)
	buf = binary.BigEndian.AppendUint16(buf, 4)
	msgLen := len(buf) + 4 - stunHeaderLen
	binary.BigEndian.PutUint16(buf[2:4], uint16(msgLen))
	crc := crc32.ChecksumIEEE(buf[:fpOff]) ^ stunFingerprintXOR
	buf = binary.BigEndian.AppendUint32(buf, crc)
	return buf
}

func verifySTUNBaseAndFingerprint(pkt []byte, expectType uint16) (txID [12]byte, attrs []byte, ok bool) {
	if len(pkt) < stunHeaderLen+8 {
		return txID, nil, false
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != expectType {
		return txID, nil, false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen%4 != 0 || stunHeaderLen+msgLen != len(pkt) {
		return txID, nil, false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return txID, nil, false
	}
	copy(txID[:], pkt[8:20])

	fpOff := len(pkt) - 8
	if binary.BigEndian.Uint16(pkt[fpOff:fpOff+2]) != attrFingerprint ||
		binary.BigEndian.Uint16(pkt[fpOff+2:fpOff+4]) != 4 {
		return txID, nil, false
	}
	wantCRC := crc32.ChecksumIEEE(pkt[:fpOff]) ^ stunFingerprintXOR
	gotCRC := binary.BigEndian.Uint32(pkt[fpOff+4:])
	if gotCRC != wantCRC {
		return txID, nil, false
	}
	return txID, pkt[stunHeaderLen:fpOff], true
}

func findSTUNAttr(attrs []byte, wantType uint16) ([]byte, bool) {
	off := 0
	for off+4 <= len(attrs) {
		t := binary.BigEndian.Uint16(attrs[off : off+2])
		l := int(binary.BigEndian.Uint16(attrs[off+2 : off+4]))
		off += 4
		if off+l > len(attrs) {
			return nil, false
		}
		if t == wantType {
			return attrs[off : off+l], true
		}
		padded := (l + 3) &^ 3
		if off+padded > len(attrs) {
			return nil, false
		}
		off += padded
	}
	return nil, false
}

const maxFastMACBody = 400

// computeFastMACZeroAlloc computes HMAC-SHA256(psk, "gftrtc-pre" || stunHdr[:20] || ticketBody)[:16]
// strictly on the stack with 0 heap allocations to defend against UDP Flood CPU exhaustion.
func computeFastMACZeroAlloc(psk, stunHdr, ticketBody []byte) ([FastMACLen]byte, bool) {
	var out [FastMACLen]byte
	if len(stunHdr) != stunHeaderLen || len(ticketBody) > maxFastMACBody {
		return out, false
	}
	var key [64]byte
	if len(psk) > sha256.BlockSize {
		sum := sha256.Sum256(psk)
		copy(key[:], sum[:])
	} else {
		copy(key[:], psk)
	}

	var iBuf [sha256.BlockSize + len(fastMACLabel) + stunHeaderLen + maxFastMACBody]byte
	for i := 0; i < sha256.BlockSize; i++ {
		iBuf[i] = key[i] ^ 0x36
	}
	off := sha256.BlockSize
	off += copy(iBuf[off:], fastMACLabel)
	off += copy(iBuf[off:], stunHdr)
	off += copy(iBuf[off:], ticketBody)
	inner := sha256.Sum256(iBuf[:off])

	var oBuf [sha256.BlockSize + sha256.Size]byte
	for i := 0; i < sha256.BlockSize; i++ {
		oBuf[i] = key[i] ^ 0x5c
	}
	copy(oBuf[sha256.BlockSize:], inner[:])
	outer := sha256.Sum256(oBuf[:])
	copy(out[:], outer[:FastMACLen])
	return out, true
}

func computeFastMAC20ZeroAlloc(psk, stunHdr, ticketBody []byte) ([MsgIntegrityLen]byte, bool) {
	var out [MsgIntegrityLen]byte
	if len(stunHdr) != stunHeaderLen || len(ticketBody) > maxFastMACBody {
		return out, false
	}
	var key [64]byte
	if len(psk) > sha256.BlockSize {
		sum := sha256.Sum256(psk)
		copy(key[:], sum[:])
	} else {
		copy(key[:], psk)
	}

	var iBuf [sha256.BlockSize + len(fastMACLabel) + stunHeaderLen + maxFastMACBody]byte
	for i := 0; i < sha256.BlockSize; i++ {
		iBuf[i] = key[i] ^ 0x36
	}
	off := sha256.BlockSize
	off += copy(iBuf[off:], fastMACLabel)
	off += copy(iBuf[off:], stunHdr)
	off += copy(iBuf[off:], ticketBody)
	inner := sha256.Sum256(iBuf[:off])

	var oBuf [sha256.BlockSize + sha256.Size]byte
	for i := 0; i < sha256.BlockSize; i++ {
		oBuf[i] = key[i] ^ 0x5c
	}
	copy(oBuf[sha256.BlockSize:], inner[:])
	outer := sha256.Sum256(oBuf[:])
	copy(out[:], outer[:MsgIntegrityLen])
	return out, true
}

// PreScreenClientBindingReq validates STUN header, CRC32 FINGERPRINT, and FastMAC
// in constant time with zero heap allocations before any X25519 or AEAD allocation occurs.
// Supports Stealth STUN v2 (NONCE + 20B MESSAGE-INTEGRITY), Stealth STUN v1 (USERNAME + 16B 0x001C),
// and legacy v4.0-v4.2.1 0xC057 packets for rolling upgrades.
func PreScreenClientBindingReq(pkt, psk []byte) bool {
	if len(psk) < 16 || len(pkt) < MinClientSTUNReqLen || len(pkt) > MaxUDPPayload {
		return false
	}
	_, attrs, ok := verifySTUNBaseAndFingerprint(pkt, stunTypeBindingReq)
	if !ok {
		return false
	}
	// Primary path (Stealth v2): RFC 5389 standard NONCE (0x0015) + 20B MESSAGE-INTEGRITY (0x0008).
	if nVal, okN := findSTUNAttr(attrs, attrNonce); okN && len(nVal) >= 96 && len(nVal) <= maxFastMACBody {
		if macVal, okM := findSTUNAttr(attrs, attrMsgIntegrity); okM && len(macVal) == MsgIntegrityLen {
			wantMAC, ok := computeFastMAC20ZeroAlloc(psk, pkt[:stunHeaderLen], nVal)
			return ok && subtle.ConstantTimeCompare(wantMAC[:], macVal) == 1
		}
	}
	// Fallback path (Stealth v1): RFC 5389/8489 USERNAME (0x0006) + 16B MESSAGE-INTEGRITY-SHA256 (0x001C).
	if uVal, okU := findSTUNAttr(attrs, attrUsername); okU && len(uVal) >= 97 && len(uVal) <= maxFastMACBody {
		if macVal, okM := findSTUNAttr(attrs, attrMsgIntegritySHA256); okM && len(macVal) == FastMACLen {
			wantMAC, ok := computeFastMACZeroAlloc(psk, pkt[:stunHeaderLen], uVal)
			if ok && subtle.ConstantTimeCompare(wantMAC[:], macVal) == 1 {
				return true
			}
			return false
		}
	}
	// Legacy compatibility path: v4.0-v4.2.1 0xC057 ticket with trailing FastMAC.
	ticket, ok := findSTUNAttr(attrs, attrKSLTicket)
	if !ok || len(ticket) < 32+24+chacha20poly1305.Overhead+FastMACLen {
		return false
	}
	split := len(ticket) - FastMACLen
	ticketBody := ticket[:split]
	gotMAC := ticket[split:]
	wantMAC, ok := computeFastMACZeroAlloc(psk, pkt[:stunHeaderLen], ticketBody)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(wantMAC[:], gotMAC) == 1
}

func hkdfAEADChaCha(secret, salt []byte, info string) (cipher.AEAD, error) {
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	var k [32]byte
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(k[:])
}

// ReplayGuard rejects replayed STUN client binding requests within a 180-second window.
type ReplayGuard struct {
	mu     sync.Mutex
	seen   map[[20]byte]int64
	lastGC int64
	nowFn  func() time.Time
}

// NewReplayGuard constructs a handshake anti-replay cache.
func NewReplayGuard() *ReplayGuard {
	return &ReplayGuard{
		seen:  make(map[[20]byte]int64),
		nowFn: time.Now,
	}
}

func (g *ReplayGuard) checkAndRecord(txID [12]byte, cliPubPrefix []byte, nowUnix int64) bool {
	if g == nil {
		return true
	}
	var key [20]byte
	copy(key[:12], txID[:])
	copy(key[12:20], cliPubPrefix[:8])

	g.mu.Lock()
	defer g.mu.Unlock()
	if nowUnix-g.lastGC >= 30 {
		g.lastGC = nowUnix
		for k, exp := range g.seen {
			if exp <= nowUnix {
				delete(g.seen, k)
			}
		}
	}
	if exp, exists := g.seen[key]; exists && exp > nowUnix {
		return false
	}
	g.seen[key] = nowUnix + stunReplayWindowSec
	return true
}

// Sweep deletes all expired handshake entries (older than 180s) and returns remaining count.
func (g *ReplayGuard) Sweep(nowUnix int64) int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	g.lastGC = nowUnix
	for k, exp := range g.seen {
		if exp <= nowUnix {
			delete(g.seen, k)
		}
	}
	rem := len(g.seen)
	g.mu.Unlock()
	return rem
}

// Len returns current tracked anti-replay handshake entries.
func (g *ReplayGuard) Len() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	n := len(g.seen)
	g.mu.Unlock()
	return n
}

// SessionKeys holds forward-secret bi-directional AEAD keys, packet-number masks, IV prefixes, and ratchet ChainKey.
type SessionKeys struct {
	C2SAEAD    cipher.AEAD
	S2CAEAD    cipher.AEAD
	C2SMask    uint64
	S2CMask    uint64
	C2SIV      [4]byte
	S2CIV      [4]byte
	ChainKey   [32]byte
	Epoch      uint32
	UseChaCha  bool
	CipherName string
}

func deriveKeysFromPRK(prk []byte, useChaCha bool, epoch uint32) (*SessionKeys, cipher.AEAD, error) {
	expand := func(info string, out []byte) error {
		r := hkdf.Expand(sha256.New, prk, []byte(info))
		_, err := io.ReadFull(r, out)
		return err
	}

	keyLen := 16
	cipherName := "AES-128-GCM"
	if useChaCha {
		keyLen = 32
		cipherName = "ChaCha20-Poly1305"
	}

	c2sKey := make([]byte, keyLen)
	s2cKey := make([]byte, keyLen)
	var ackKey [32]byte
	var maskBuf [16]byte
	var ivBuf [8]byte
	var nextChain [32]byte

	if err := expand("gftrtc-v1-key-c2s", c2sKey); err != nil {
		return nil, nil, err
	}
	if err := expand("gftrtc-v1-key-s2c", s2cKey); err != nil {
		return nil, nil, err
	}
	if err := expand("gftrtc-v1-s2c-ack", ackKey[:]); err != nil {
		return nil, nil, err
	}
	if err := expand("gftrtc-v1-masks", maskBuf[:]); err != nil {
		return nil, nil, err
	}
	if err := expand("gftrtc-v1-ivs", ivBuf[:]); err != nil {
		return nil, nil, err
	}
	if err := expand("gftrtc-v1-chain-key", nextChain[:]); err != nil {
		return nil, nil, err
	}

	var c2sAEAD, s2cAEAD cipher.AEAD
	var err error
	if useChaCha {
		c2sAEAD, err = chacha20poly1305.New(c2sKey)
		if err != nil {
			return nil, nil, err
		}
		s2cAEAD, err = chacha20poly1305.New(s2cKey)
		if err != nil {
			return nil, nil, err
		}
	} else {
		var bc, bs cipher.Block
		bc, err = aes.NewCipher(c2sKey)
		if err != nil {
			return nil, nil, err
		}
		bs, err = aes.NewCipher(s2cKey)
		if err != nil {
			return nil, nil, err
		}
		c2sAEAD, err = cipher.NewGCM(bc)
		if err != nil {
			return nil, nil, err
		}
		s2cAEAD, err = cipher.NewGCM(bs)
		if err != nil {
			return nil, nil, err
		}
	}

	ackAEAD, err := chacha20poly1305.New(ackKey[:])
	if err != nil {
		return nil, nil, err
	}

	sk := &SessionKeys{
		C2SAEAD:    c2sAEAD,
		S2CAEAD:    s2cAEAD,
		C2SMask:    binary.BigEndian.Uint64(maskBuf[0:8]),
		S2CMask:    binary.BigEndian.Uint64(maskBuf[8:16]),
		ChainKey:   nextChain,
		Epoch:      epoch,
		UseChaCha:  useChaCha,
		CipherName: cipherName,
	}
	copy(sk.C2SIV[:], ivBuf[0:4])
	copy(sk.S2CIV[:], ivBuf[4:8])
	return sk, ackAEAD, nil
}

func deriveSessionKeys(sharedSecret, psk []byte, txID [12]byte, useChaCha bool) (*SessionKeys, cipher.AEAD, error) {
	ikm := make([]byte, len(sharedSecret)+len(psk))
	copy(ikm, sharedSecret)
	copy(ikm[len(sharedSecret):], psk)
	prk := hkdf.Extract(sha256.New, ikm, txID[:])
	return deriveKeysFromPRK(prk, useChaCha, 0)
}

// RatchetKeys advances forward-secret session keys using the chain key and an optional fresh ECDH secret.
func (k *SessionKeys) RatchetKeys(ephemeralShared []byte) (*SessionKeys, error) {
	return k.ratchetWithSalt(ephemeralShared, "gftrtc-ratchet")
}

// RatchetPQKeys mixes a FIPS 203 ML-KEM-768 shared secret into the existing X25519+PSK chain key,
// upgrading the session to hybrid post-quantum forward secrecy without interrupting active traffic.
func (k *SessionKeys) RatchetPQKeys(mlkemShared []byte) (*SessionKeys, error) {
	if len(mlkemShared) == 0 {
		return nil, errors.New("gftrtc: empty ml-kem shared secret")
	}
	return k.ratchetWithSalt(mlkemShared, "gftrtc-mlkem768")
}

func (k *SessionKeys) ratchetWithSalt(ephemeralShared []byte, salt string) (*SessionKeys, error) {
	if k == nil {
		return nil, errors.New("gftrtc: nil session keys")
	}
	ikm := make([]byte, len(k.ChainKey)+len(ephemeralShared))
	copy(ikm, k.ChainKey[:])
	if len(ephemeralShared) > 0 {
		copy(ikm[len(k.ChainKey):], ephemeralShared)
	}
	prk := hkdf.Extract(sha256.New, ikm, []byte(salt))
	next, _, err := deriveKeysFromPRK(prk, k.UseChaCha, k.Epoch+1)
	if err != nil {
		return nil, err
	}
	return next, nil
}

func randomICEUser() string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
	var b [9]byte
	for i := 0; i < 4; i++ {
		b[i] = alpha[mrand.IntN(len(alpha))]
	}
	b[4] = ':'
	for i := 5; i < 9; i++ {
		b[i] = alpha[mrand.IntN(len(alpha))]
	}
	return string(b[:])
}

func encodeStealthICEUsername(ticketBody []byte) []byte {
	b64Len := base64.RawStdEncoding.EncodedLen(len(ticketBody))
	tmp := make([]byte, b64Len)
	base64.RawStdEncoding.Encode(tmp, ticketBody)
	// Insert ':' at an ICE ufrag boundary (4..16 chars) so USERNAME is 100% RFC 8445 compliant.
	split := 4 + mrand.IntN(13)
	if split >= b64Len-4 {
		split = b64Len / 2
	}
	out := make([]byte, b64Len+1)
	copy(out[:split], tmp[:split])
	out[split] = ':'
	copy(out[split+1:], tmp[split:])
	return out
}

func decodeStealthICEUsername(val []byte, dst []byte) ([]byte, bool) {
	if len(val) < 9 || len(val) > maxFastMACBody {
		return nil, false
	}
	var b64Buf [maxFastMACBody]byte
	colonSeen := false
	n := 0
	for i := 0; i < len(val); i++ {
		if val[i] == ':' {
			if colonSeen {
				return nil, false
			}
			colonSeen = true
			continue
		}
		b64Buf[n] = val[i]
		n++
	}
	if !colonSeen || n == 0 {
		return nil, false
	}
	decLen := base64.RawStdEncoding.DecodedLen(n)
	if decLen > len(dst) {
		return nil, false
	}
	written, err := base64.RawStdEncoding.Decode(dst, b64Buf[:n])
	if err != nil {
		return nil, false
	}
	return dst[:written], true
}

func randomICEPriority() uint32 {
	typePrefs := [3]uint32{126, 110, 100}
	tp := typePrefs[mrand.IntN(len(typePrefs))]
	localPref := uint32(1 + mrand.IntN(65534))
	return (tp << 24) | (localPref << 8) | 255
}

func randomBrowserICEUser() []byte {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
	u1 := 4 + mrand.IntN(5)  // 4..8 chars
	u2 := 12 + mrand.IntN(9) // 12..20 chars -> total ~17..29 chars like Chrome/Safari
	out := make([]byte, u1+1+u2)
	for i := 0; i < u1; i++ {
		out[i] = alpha[mrand.IntN(len(alpha))]
	}
	out[u1] = ':'
	for i := u1 + 1; i < len(out); i++ {
		out[i] = alpha[mrand.IntN(len(alpha))]
	}
	return out
}

// BuildClientBindingReq builds a 100% RFC 5389 / RFC 8489 standard ICE-STUN Binding Request
// with browser-like USERNAME (17..29 chars), NONCE-carried encrypted ticket, randomized PRIORITY,
// and standard 20-byte MESSAGE-INTEGRITY (0x0008).
func BuildClientBindingReq(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	return buildClientBindingReqStealthV2(psk, clientID, maxRxMbps, flags, now)
}

// BuildClientBindingReqStealthV1 builds the v4.2.2-v4.2.11 Stealth STUN Binding Request
// (ticket in USERNAME + 16B 0x001C) for seamless fallback against un-upgraded v4.2.x servers.
func BuildClientBindingReqStealthV1(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	return buildClientBindingReqStealth(psk, clientID, maxRxMbps, flags, now)
}

// BuildClientBindingReqLegacyV4 builds the legacy v4.0-v4.2.1 STUN Binding Request carrying
// attribute 0xC057 with trailing 16-byte FastMAC for seamless connection to un-upgraded v4.x servers.
func BuildClientBindingReqLegacyV4(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	return buildClientBindingReqInternal(psk, clientID, maxRxMbps, flags, now, true)
}

// BuildClientBindingReqLegacyV3 builds the v3.4 ICE-STUN Binding Request (without trailing
// 16-byte FastMAC in attribute 0xC057) for backward compatibility with un-upgraded v3.4 servers.
func BuildClientBindingReqLegacyV3(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	return buildClientBindingReqInternal(psk, clientID, maxRxMbps, flags, now, false)
}

func buildClientBindingReqStealthV2(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	var txID [12]byte
	if len(psk) < 16 {
		return nil, nil, txID, errors.New("gftrtc: invalid psk length")
	}
	if _, err := io.ReadFull(rand.Reader, txID[:]); err != nil {
		return nil, nil, txID, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, txID, err
	}
	pub := priv.PublicKey().Bytes()

	aead, err := hkdfAEADChaCha(psk, txID[:], "gftrtc-v1-c2s")
	if err != nil {
		return nil, nil, txID, err
	}

	flags |= FlagFlowAcctV2 | FlagCleanKeyPhase | FlagDTLSMimic | FlagSACKOWD | FlagRLCFEC | FlagHARQ | FlagSizeProbe | FlagMLKEM768 | FlagExtendedMTU
	if IsLowMemMode() {
		flags |= FlagLowMemSession
	}
	if PrioritizeChaCha20() {
		flags |= FlagPreferChaCha20
	}
	padLen := 4 + mrand.IntN(17)
	pt := make([]byte, 24+padLen)
	copy(pt[0:4], stunTicketMagic)
	binary.BigEndian.PutUint64(pt[4:12], uint64(now.Unix()))
	copy(pt[12:20], clientID[:])
	binary.BigEndian.PutUint16(pt[20:22], maxRxMbps)
	binary.BigEndian.PutUint16(pt[22:24], flags)
	fillFastRandom(pt[24:])

	ticketBody := make([]byte, 32+len(pt)+aead.Overhead())
	copy(ticketBody, pub)
	aead.Seal(ticketBody[:32], txID[:], pt, pub)

	nonceVal := make([]byte, base64.RawStdEncoding.EncodedLen(len(ticketBody)))
	base64.RawStdEncoding.Encode(nonceVal, ticketBody)

	buf := make([]byte, 0, 256)
	buf = binary.BigEndian.AppendUint16(buf, stunTypeBindingReq)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint32(buf, stunMagicCookie)
	buf = append(buf, txID[:]...)

	buf = appendSTUNAttr(buf, attrUsername, randomBrowserICEUser())
	buf = appendSTUNAttr(buf, attrNonce, nonceVal)
	var iceCtrl [8]byte
	fillFastRandom(iceCtrl[:])
	buf = appendSTUNAttr(buf, attrIceControlling, iceCtrl[:])
	var prio [4]byte
	binary.BigEndian.PutUint32(prio[:], randomICEPriority())
	buf = appendSTUNAttr(buf, attrPriority, prio[:])

	macValOff := len(buf) + 4
	var zeroMAC [MsgIntegrityLen]byte
	buf = appendSTUNAttr(buf, attrMsgIntegrity, zeroMAC[:])

	finalMsgLen := len(buf) + 8 - stunHeaderLen
	binary.BigEndian.PutUint16(buf[2:4], uint16(finalMsgLen))
	mac, ok := computeFastMAC20ZeroAlloc(psk, buf[:stunHeaderLen], nonceVal)
	if !ok {
		return nil, nil, txID, errors.New("gftrtc: compute fastmac20 failed")
	}
	copy(buf[macValOff:macValOff+MsgIntegrityLen], mac[:])

	buf = finalizeSTUNWithFingerprint(buf)
	return buf, priv, txID, nil
}

func buildClientBindingReqStealth(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	var txID [12]byte
	if len(psk) < 16 {
		return nil, nil, txID, errors.New("gftrtc: invalid psk length")
	}
	if _, err := io.ReadFull(rand.Reader, txID[:]); err != nil {
		return nil, nil, txID, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, txID, err
	}
	pub := priv.PublicKey().Bytes()

	aead, err := hkdfAEADChaCha(psk, txID[:], "gftrtc-v1-c2s")
	if err != nil {
		return nil, nil, txID, err
	}

	flags |= FlagFlowAcctV2 | FlagCleanKeyPhase | FlagDTLSMimic | FlagSACKOWD | FlagRLCFEC | FlagHARQ | FlagSizeProbe | FlagMLKEM768 | FlagExtendedMTU
	if IsLowMemMode() {
		flags |= FlagLowMemSession
	}
	if PrioritizeChaCha20() {
		flags |= FlagPreferChaCha20
	}
	// Compact 4..20B random padding keeps total wire length in [176..196]B (meets MinClientSTUNReqLen anti-amplification).
	padLen := 4 + mrand.IntN(17)
	pt := make([]byte, 24+padLen)
	copy(pt[0:4], stunTicketMagic)
	binary.BigEndian.PutUint64(pt[4:12], uint64(now.Unix()))
	copy(pt[12:20], clientID[:])
	binary.BigEndian.PutUint16(pt[20:22], maxRxMbps)
	binary.BigEndian.PutUint16(pt[22:24], flags)
	fillFastRandom(pt[24:])

	ticketBody := make([]byte, 32+len(pt)+aead.Overhead())
	copy(ticketBody, pub)
	aead.Seal(ticketBody[:32], txID[:], pt, pub)

	userVal := encodeStealthICEUsername(ticketBody)

	buf := make([]byte, 0, 224)
	buf = binary.BigEndian.AppendUint16(buf, stunTypeBindingReq)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint32(buf, stunMagicCookie)
	buf = append(buf, txID[:]...)

	buf = appendSTUNAttr(buf, attrUsername, userVal)
	var iceCtrl [8]byte
	fillFastRandom(iceCtrl[:])
	buf = appendSTUNAttr(buf, attrIceControlling, iceCtrl[:])
	var prio [4]byte
	binary.BigEndian.PutUint32(prio[:], randomICEPriority())
	buf = appendSTUNAttr(buf, attrPriority, prio[:])

	// Reserve MESSAGE-INTEGRITY-SHA256 (0x001C, 16B) and compute FastMAC over final header + USERNAME.
	macValOff := len(buf) + 4
	var zeroMAC [FastMACLen]byte
	buf = appendSTUNAttr(buf, attrMsgIntegritySHA256, zeroMAC[:])

	finalMsgLen := len(buf) + 8 - stunHeaderLen
	binary.BigEndian.PutUint16(buf[2:4], uint16(finalMsgLen))
	mac, ok := computeFastMACZeroAlloc(psk, buf[:stunHeaderLen], userVal)
	if !ok {
		return nil, nil, txID, errors.New("gftrtc: compute fastmac failed")
	}
	copy(buf[macValOff:macValOff+FastMACLen], mac[:])

	buf = finalizeSTUNWithFingerprint(buf)
	return buf, priv, txID, nil
}

func buildClientBindingReqInternal(psk []byte, clientID [8]byte, maxRxMbps, flags uint16, now time.Time, includeFastMAC bool) ([]byte, *ecdh.PrivateKey, [12]byte, error) {
	var txID [12]byte
	if len(psk) < 16 {
		return nil, nil, txID, errors.New("gftrtc: invalid psk length")
	}
	if _, err := io.ReadFull(rand.Reader, txID[:]); err != nil {
		return nil, nil, txID, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, txID, err
	}
	pub := priv.PublicKey().Bytes()

	aead, err := hkdfAEADChaCha(psk, txID[:], "gftrtc-v1-c2s")
	if err != nil {
		return nil, nil, txID, err
	}

	flags |= FlagFlowAcctV2 | FlagCleanKeyPhase | FlagDTLSMimic | FlagSACKOWD | FlagRLCFEC | FlagHARQ | FlagSizeProbe | FlagMLKEM768 | FlagExtendedMTU
	if IsLowMemMode() {
		flags |= FlagLowMemSession
	}
	if PrioritizeChaCha20() {
		flags |= FlagPreferChaCha20
	}
	padLen := 16 + mrand.IntN(33)
	if includeFastMAC {
		// Minimum 40..72B padding ensures the complete v4.0 STUN Binding Request wire length >= 176B.
		padLen = 40 + mrand.IntN(33)
	}
	pt := make([]byte, 24+padLen)
	copy(pt[0:4], stunTicketMagic)
	binary.BigEndian.PutUint64(pt[4:12], uint64(now.Unix()))
	copy(pt[12:20], clientID[:])
	binary.BigEndian.PutUint16(pt[20:22], maxRxMbps)
	binary.BigEndian.PutUint16(pt[22:24], flags)
	fillFastRandom(pt[24:])

	ticketBodyLen := 32 + len(pt) + aead.Overhead()
	ticketLen := ticketBodyLen
	if includeFastMAC {
		ticketLen += FastMACLen
	}
	ticket := make([]byte, ticketLen)
	copy(ticket, pub)
	aead.Seal(ticket[:32], txID[:], pt, pub)

	buf := make([]byte, 0, 288)
	buf = binary.BigEndian.AppendUint16(buf, stunTypeBindingReq)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint32(buf, stunMagicCookie)
	buf = append(buf, txID[:]...)

	buf = appendSTUNAttr(buf, attrUsername, []byte(randomICEUser()))
	var iceCtrl [8]byte
	fillFastRandom(iceCtrl[:])
	buf = appendSTUNAttr(buf, attrIceControlling, iceCtrl[:])
	var prio [4]byte
	binary.BigEndian.PutUint32(prio[:], randomICEPriority())
	buf = appendSTUNAttr(buf, attrPriority, prio[:])

	ticketValOff := len(buf) + 4
	buf = appendSTUNAttr(buf, attrKSLTicket, ticket)

	if includeFastMAC {
		finalMsgLen := len(buf) + 8 - stunHeaderLen
		binary.BigEndian.PutUint16(buf[2:4], uint16(finalMsgLen))
		mac, ok := computeFastMACZeroAlloc(psk, buf[:stunHeaderLen], buf[ticketValOff:ticketValOff+ticketBodyLen])
		if !ok {
			return nil, nil, txID, errors.New("gftrtc: compute fastmac failed")
		}
		copy(buf[ticketValOff+ticketBodyLen:], mac[:])
	}

	buf = finalizeSTUNWithFingerprint(buf)
	return buf, priv, txID, nil
}

// ParsedClientReq carries verified client authentication metadata from Stage 1 handshake.
type ParsedClientReq struct {
	TxID         [12]byte
	ClientPub    *ecdh.PublicKey
	ClientID     [8]byte
	ClientRxMbps uint16
	ClientFlags  uint16
	WireLen      int
	StealthSTUN  bool // true when client used standard RFC 5389/8489 attributes (no 0xC057)
}

// ParseClientBindingReq validates FastMAC, CRC32 fingerprint, ChaCha20 auth ticket, time skew (±90s), and replay cache.
func ParseClientBindingReq(pkt, psk []byte, guard *ReplayGuard, now time.Time) (*ParsedClientReq, bool) {
	if !PreScreenClientBindingReq(pkt, psk) {
		return nil, false
	}
	txID, attrs, ok := verifySTUNBaseAndFingerprint(pkt, stunTypeBindingReq)
	if !ok {
		return nil, false
	}
	var ticketBody []byte
	var rawBuf [maxFastMACBody]byte
	stealth := false

	if nVal, okN := findSTUNAttr(attrs, attrNonce); okN && len(nVal) >= 96 && len(nVal) <= maxFastMACBody {
		if macVal, okM := findSTUNAttr(attrs, attrMsgIntegrity); okM && len(macVal) == MsgIntegrityLen {
			decLen := base64.RawStdEncoding.DecodedLen(len(nVal))
			if decLen > len(rawBuf) {
				return nil, false
			}
			n, decErr := base64.RawStdEncoding.Decode(rawBuf[:], nVal)
			if decErr != nil || n < 32+24+chacha20poly1305.Overhead {
				return nil, false
			}
			ticketBody = rawBuf[:n]
			stealth = true
		}
	}
	if !stealth {
		if uVal, okU := findSTUNAttr(attrs, attrUsername); okU {
			if macVal, okM := findSTUNAttr(attrs, attrMsgIntegritySHA256); okM && len(macVal) == FastMACLen {
				decoded, okDec := decodeStealthICEUsername(uVal, rawBuf[:])
				if !okDec || len(decoded) < 32+24+chacha20poly1305.Overhead {
					return nil, false
				}
				ticketBody = decoded
				stealth = true
			}
		}
	}
	if !stealth {
		ticket, okT := findSTUNAttr(attrs, attrKSLTicket)
		if !okT || len(ticket) < 32+24+chacha20poly1305.Overhead+FastMACLen {
			return nil, false
		}
		ticketBody = ticket[:len(ticket)-FastMACLen]
	}
	pubBytes := ticketBody[:32]
	aead, err := hkdfAEADChaCha(psk, txID[:], "gftrtc-v1-c2s")
	if err != nil {
		return nil, false
	}
	var ptBuf [256]byte
	pt, err := aead.Open(ptBuf[:0], txID[:], ticketBody[32:], pubBytes)
	if err != nil || len(pt) < 24 {
		return nil, false
	}
	if string(pt[0:4]) != stunTicketMagic {
		return nil, false
	}
	ts := int64(binary.BigEndian.Uint64(pt[4:12]))
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > stunSkewSec {
		return nil, false
	}
	if !guard.checkAndRecord(txID, pubBytes[:8], now.Unix()) {
		return nil, false
	}
	cliPub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, false
	}
	res := &ParsedClientReq{
		TxID:         txID,
		ClientPub:    cliPub,
		ClientRxMbps: binary.BigEndian.Uint16(pt[20:22]),
		ClientFlags:  binary.BigEndian.Uint16(pt[22:24]),
		WireLen:      len(pkt),
		StealthSTUN:  stealth,
	}
	copy(res.ClientID[:], pt[12:20])
	return res, true
}

func encodeXorMappedAddr(addr net.Addr, txID [12]byte) []byte {
	var ip net.IP
	var port int
	switch v := addr.(type) {
	case *net.UDPAddr:
		ip = v.IP
		port = v.Port
	default:
		if addr != nil {
			h, ps, err := net.SplitHostPort(addr.String())
			if err == nil {
				ip = net.ParseIP(h)
				port, _ = strconv.Atoi(ps)
			}
		}
	}
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	if v4 := ip.To4(); v4 != nil {
		var val [8]byte
		val[1] = 0x01
		binary.BigEndian.PutUint16(val[2:4], uint16(port)^uint16(stunMagicCookie>>16))
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
		for i := 0; i < 4; i++ {
			val[4+i] = v4[i] ^ cookie[i]
		}
		return val[:]
	}
	v6 := ip.To16()
	var val [20]byte
	val[1] = 0x02
	binary.BigEndian.PutUint16(val[2:4], uint16(port)^uint16(stunMagicCookie>>16))
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
	copy(mask[4:16], txID[:])
	for i := 0; i < 16; i++ {
		val[4+i] = v6[i] ^ mask[i]
	}
	return val[:]
}

// BuildServerBindingResp completes ECDH, derives forward-secret session keys, and builds STUN Binding Success Response.
func BuildServerBindingResp(psk []byte, req *ParsedClientReq, clientAddr net.Addr, ssrc uint32, negotiatedTxMbps, serverFlags uint16, paramsJSON []byte) ([]byte, *SessionKeys, error) {
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err := srvPriv.ECDH(req.ClientPub)
	if err != nil {
		return nil, nil, err
	}
	useChaCha := (req.ClientFlags&FlagPreferChaCha20 != 0) || (serverFlags&FlagPreferChaCha20 != 0) || PrioritizeChaCha20()
	outFlags := uint16(0)
	if useChaCha {
		outFlags |= FlagPreferChaCha20
	}
	if req.ClientFlags&FlagFlowAcctV2 != 0 {
		outFlags |= FlagFlowAcctV2
	}
	if req.ClientFlags&FlagCleanKeyPhase != 0 {
		outFlags |= FlagCleanKeyPhase
	}
	if req.ClientFlags&FlagDTLSMimic != 0 {
		outFlags |= FlagDTLSMimic
	}
	if req.ClientFlags&FlagSACKOWD != 0 {
		outFlags |= FlagSACKOWD
	}
	if req.ClientFlags&FlagRLCFEC != 0 {
		outFlags |= FlagRLCFEC
	}
	if req.ClientFlags&FlagHARQ != 0 {
		outFlags |= FlagHARQ
	}
	if req.ClientFlags&FlagSizeProbe != 0 {
		outFlags |= FlagSizeProbe
	}
	if req.ClientFlags&FlagMLKEM768 != 0 {
		outFlags |= FlagMLKEM768
	}
	if req.ClientFlags&FlagExtendedMTU != 0 {
		outFlags |= FlagExtendedMTU
	}
	if IsLowMemMode() || (serverFlags&FlagLowMemSession != 0) {
		outFlags |= FlagLowMemSession
	}

	keys, ackAEAD, err := deriveSessionKeys(shared, psk, req.TxID, useChaCha)
	if err != nil {
		return nil, nil, err
	}

	buf := make([]byte, 0, 256)
	buf = binary.BigEndian.AppendUint16(buf, stunTypeBindingResp)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint32(buf, stunMagicCookie)
	buf = append(buf, req.TxID[:]...)
	buf = appendSTUNAttr(buf, attrXorMappedAddr, encodeXorMappedAddr(clientAddr, req.TxID))

	padLen := 16 + mrand.IntN(33)
	if req.StealthSTUN {
		padLen = 8 + mrand.IntN(21)
	}
	if req.WireLen > 0 {
		maxTotal := 2 * req.WireLen
		if req.StealthSTUN {
			// Compute max raw padding such that base64-encoded NONCE (0x0015) + 4B padding stays <= 2*WireLen.
			rawBase := 32 + 10 + len(paramsJSON) + ackAEAD.Overhead()
			fixedOverhead := len(buf) + 4 + 8 // attr header + FINGERPRINT
			for padLen > 0 {
				encLen := base64.RawStdEncoding.EncodedLen(rawBase + padLen)
				paddedEnc := (encLen + 3) &^ 3
				if fixedOverhead+paddedEnc <= maxTotal {
					break
				}
				padLen--
			}
		} else {
			baseWithoutPad := len(buf) + 4 + 32 + 10 + len(paramsJSON) + ackAEAD.Overhead() + 8
			// Account for up to 3B STUN 4-byte padding on attrKSLTicket.
			if baseWithoutPad+padLen+3 > maxTotal {
				avail := maxTotal - baseWithoutPad - 3
				if avail < 0 {
					avail = 0
				}
				padLen = avail
			}
		}
	}
	pt := make([]byte, 10+len(paramsJSON)+padLen)
	binary.BigEndian.PutUint32(pt[0:4], ssrc)
	binary.BigEndian.PutUint16(pt[4:6], negotiatedTxMbps)
	binary.BigEndian.PutUint16(pt[6:8], outFlags)
	binary.BigEndian.PutUint16(pt[8:10], uint16(len(paramsJSON)))
	copy(pt[10:10+len(paramsJSON)], paramsJSON)
	fillFastRandom(pt[10+len(paramsJSON):])

	srvPub := srvPriv.PublicKey().Bytes()
	ticket := make([]byte, 32, 32+len(pt)+ackAEAD.Overhead())
	copy(ticket, srvPub)
	ticket = ackAEAD.Seal(ticket, req.TxID[:], pt, srvPub)

	if req.StealthSTUN {
		nonceVal := make([]byte, base64.RawStdEncoding.EncodedLen(len(ticket)))
		base64.RawStdEncoding.Encode(nonceVal, ticket)
		buf = appendSTUNAttr(buf, attrNonce, nonceVal)
	} else {
		buf = appendSTUNAttr(buf, attrKSLTicket, ticket)
	}
	buf = finalizeSTUNWithFingerprint(buf)
	if req.WireLen > 0 && len(buf) > 2*req.WireLen {
		return nil, nil, fmt.Errorf("gftrtc: server binding resp %dB exceeds 2x amplification ceiling %dB", len(buf), 2*req.WireLen)
	}
	return buf, keys, nil
}

// ParsedServerResp carries decrypted Stage 1 handshake response metadata.
type ParsedServerResp struct {
	SessionSSRC      uint32
	NegotiatedTxMbps uint16
	Flags            uint16
	ParamsJSON       []byte
}

// ParseServerBindingResp verifies a server STUN Binding Response and derives SessionKeys.
func ParseServerBindingResp(pkt, psk []byte, cliPriv *ecdh.PrivateKey, expectedTxID [12]byte) (*ParsedServerResp, *SessionKeys, bool) {
	if cliPriv == nil || len(psk) < 16 {
		return nil, nil, false
	}
	txID, attrs, ok := verifySTUNBaseAndFingerprint(pkt, stunTypeBindingResp)
	if !ok || txID != expectedTxID {
		return nil, nil, false
	}
	var ticket []byte
	if nonceVal, okN := findSTUNAttr(attrs, attrNonce); okN && len(nonceVal) > 0 {
		dec := make([]byte, base64.RawStdEncoding.DecodedLen(len(nonceVal)))
		n, err := base64.RawStdEncoding.Decode(dec, nonceVal)
		if err != nil {
			return nil, nil, false
		}
		ticket = dec[:n]
	} else if legTicket, okL := findSTUNAttr(attrs, attrKSLTicket); okL {
		ticket = legTicket
	} else {
		return nil, nil, false
	}
	if len(ticket) < 32+10+chacha20poly1305.Overhead {
		return nil, nil, false
	}
	srvPubBytes := ticket[:32]
	srvPub, err := ecdh.X25519().NewPublicKey(srvPubBytes)
	if err != nil {
		return nil, nil, false
	}
	shared, err := cliPriv.ECDH(srvPub)
	if err != nil {
		return nil, nil, false
	}
	// Derive ackAEAD from shared||psk without knowing useChaCha yet; cipher suite is carried inside ack plaintext.
	ikm := make([]byte, len(shared)+len(psk))
	copy(ikm, shared)
	copy(ikm[len(shared):], psk)
	prk := hkdf.Extract(sha256.New, ikm, txID[:])
	var ackKey [32]byte
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("gftrtc-v1-s2c-ack")), ackKey[:]); err != nil {
		return nil, nil, false
	}
	ackAEAD, err := chacha20poly1305.New(ackKey[:])
	if err != nil {
		return nil, nil, false
	}
	pt, err := ackAEAD.Open(nil, txID[:], ticket[32:], srvPubBytes)
	if err != nil || len(pt) < 10 {
		return nil, nil, false
	}
	ssrc := binary.BigEndian.Uint32(pt[0:4])
	txMbps := binary.BigEndian.Uint16(pt[4:6])
	flags := binary.BigEndian.Uint16(pt[6:8])
	pLen := int(binary.BigEndian.Uint16(pt[8:10]))
	if 10+pLen > len(pt) {
		return nil, nil, false
	}
	pj := make([]byte, pLen)
	copy(pj, pt[10:10+pLen])

	useChaCha := flags&FlagPreferChaCha20 != 0
	keys, _, err := deriveSessionKeys(shared, psk, txID, useChaCha)
	if err != nil {
		return nil, nil, false
	}
	return &ParsedServerResp{
		SessionSSRC:      ssrc,
		NegotiatedTxMbps: txMbps,
		Flags:            flags,
		ParamsJSON:       pj,
	}, keys, true
}

// BuildSTUNIndication creates an RFC 5389 Binding Indication (0x0011) keepalive packet with Fingerprint.
func BuildSTUNIndication() []byte {
	var txID [12]byte
	fillFastRandom(txID[:])
	buf := make([]byte, 0, 32)
	buf = binary.BigEndian.AppendUint16(buf, stunTypeBindingInd)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint32(buf, stunMagicCookie)
	buf = append(buf, txID[:]...)
	return finalizeSTUNWithFingerprint(buf)
}

// IsValidSTUNIndication validates an RFC 5389 Binding Indication keepalive packet.
func IsValidSTUNIndication(pkt []byte) bool {
	_, _, ok := verifySTUNBaseAndFingerprint(pkt, stunTypeBindingInd)
	return ok
}

// IsRTPPacket checks whether pkt has an RTP v2 header (first two bits == 10b, non-RTCP PT, len >= 36).
func IsRTPPacket(pkt []byte) bool {
	return len(pkt) >= RTPOverhead && (pkt[0]&0xC0) == 0x80 && pkt[1] != PTReceiverReport
}

// IsRTCPMimic checks whether pkt matches an RFC 5761 multiplexed RTCP Receiver Report (PT=201, 64..112B).
func IsRTCPMimic(pkt []byte) bool {
	if len(pkt) < 64 || len(pkt) > 112 || len(pkt)%4 != 0 {
		return false
	}
	if (pkt[0]&0xC0) != 0x80 || pkt[1] != PTReceiverReport {
		return false
	}
	wordsMinus1 := int(binary.BigEndian.Uint16(pkt[2:4]))
	return (wordsMinus1+1)*4 == len(pkt)
}

// ExtractKeyPhase reads the 1-bit in-band key rotation phase (0 or 1) from an RTP/RTCP header byte.
func ExtractKeyPhase(pkt []byte) uint8 {
	if len(pkt) < 1 || (pkt[0]&rtpKeyPhaseBit) == 0 {
		return 0
	}
	return 1
}

// ParseRTPHeaderFields extracts SSRC and masked PktNum without decrypting.
func ParseRTPHeaderFields(pkt []byte) (ssrc uint32, maskedPktNum uint64, ok bool) {
	if !IsRTPPacket(pkt) {
		return 0, 0, false
	}
	ssrc = binary.BigEndian.Uint32(pkt[8:12])
	maskedPktNum = binary.BigEndian.Uint64(pkt[12:20])
	return ssrc, maskedPktNum, true
}

// SealRTP wraps plaintext into an SRTP v2 packet using KeyPhase 0.
func SealRTP(buf []byte, aead cipher.AEAD, iv [4]byte, mask uint64, ssrc uint32, seq uint16, ts90k uint32, pt uint8, marker bool, pktNum uint64, plaintext []byte) ([]byte, error) {
	return SealRTPPhase(buf, aead, iv, mask, 0, ssrc, seq, ts90k, pt, marker, pktNum, plaintext)
}

// SealRTPPhase wraps plaintext into an SRTP v2 packet carrying 1-bit KeyPhase inside RTP header byte 0.
func SealRTPPhase(buf []byte, aead cipher.AEAD, iv [4]byte, mask uint64, phase uint8, ssrc uint32, seq uint16, ts90k uint32, pt uint8, marker bool, pktNum uint64, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxInnerPlaintext {
		return nil, fmt.Errorf("gftrtc: plaintext %d exceeds %d", len(plaintext), MaxInnerPlaintext)
	}
	need := 20 + len(plaintext) + aead.Overhead()
	if cap(buf) < need {
		buf = make([]byte, need)
	} else {
		buf = buf[:20]
	}
	vpx := uint8(0x80)
	if (phase & 1) != 0 {
		vpx |= rtpKeyPhaseBit
	}
	buf[0] = vpx
	b1 := pt & 0x7F
	if marker {
		b1 |= 0x80
	}
	buf[1] = b1
	binary.BigEndian.PutUint16(buf[2:4], seq)
	binary.BigEndian.PutUint32(buf[4:8], ts90k)
	binary.BigEndian.PutUint32(buf[8:12], ssrc)
	binary.BigEndian.PutUint64(buf[12:20], pktNum^mask)

	var nonce [12]byte
	copy(nonce[0:4], iv[:])
	binary.BigEndian.PutUint64(nonce[4:12], pktNum)

	out := aead.Seal(buf[:20], nonce[:], plaintext, buf[:12])
	return out, nil
}

// OpenRTP decrypts an SRTP v2 packet into dst[:0], validating the 12-byte RTP AAD.
func OpenRTP(dst, pkt []byte, aead cipher.AEAD, iv [4]byte, mask uint64) (pktNum uint64, pt []byte, payloadType uint8, marker bool, err error) {
	pktNum, pt, payloadType, marker, _, err = OpenRTPPhase(dst, pkt, aead, iv, mask)
	return pktNum, pt, payloadType, marker, err
}

// OpenRTPPhase decrypts an SRTP v2 packet into dst[:0] and also returns its 1-bit KeyPhase.
func OpenRTPPhase(dst, pkt []byte, aead cipher.AEAD, iv [4]byte, mask uint64) (pktNum uint64, pt []byte, payloadType uint8, marker bool, phase uint8, err error) {
	if !IsRTPPacket(pkt) {
		return 0, nil, 0, false, 0, errors.New("not rtp")
	}
	masked := binary.BigEndian.Uint64(pkt[12:20])
	pktNum = masked ^ mask

	var nonce [12]byte
	copy(nonce[0:4], iv[:])
	binary.BigEndian.PutUint64(nonce[4:12], pktNum)

	pt, err = aead.Open(dst[:0], nonce[:], pkt[20:], pkt[:12])
	if err != nil {
		return 0, nil, 0, false, 0, err
	}
	marker = (pkt[1] & 0x80) != 0
	payloadType = pkt[1] & 0x7F
	phase = ExtractKeyPhase(pkt)
	return pktNum, pt, payloadType, marker, phase, nil
}

// SealRTCPMimic builds an encrypted RFC 5761 / RFC 3550 Receiver Report (PT=201) packet (64..112B).
func SealRTCPMimic(buf []byte, aead cipher.AEAD, iv [4]byte, mask uint64, phase uint8, ssrc uint32, rtcpSeq uint64, payload []byte) ([]byte, error) {
	var bodyStack [80]byte
	bodyLen := len(payload)
	if bodyLen == 0 {
		bodyLen = 32 + mrand.IntN(13)*4 // 32..80B -> total 64..112B
		fillFastRandom(bodyStack[:bodyLen])
	} else {
		if bodyLen < 32 {
			bodyLen = 32
		} else if bodyLen > 80 {
			bodyLen = 80
		}
		bodyLen = (bodyLen + 3) &^ 3
		fillFastRandom(bodyStack[:bodyLen])
		copy(bodyStack[:], payload[:min(len(payload), bodyLen)])
	}
	totalLen := 16 + bodyLen + aead.Overhead()
	if cap(buf) < totalLen {
		buf = make([]byte, totalLen)
	} else {
		buf = buf[:16]
	}
	vprc := uint8(0x81) // V=2, RC=1
	if (phase & 1) != 0 {
		vprc |= rtpKeyPhaseBit
	}
	buf[0] = vprc
	buf[1] = PTReceiverReport
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen/4-1))
	binary.BigEndian.PutUint32(buf[4:8], ssrc)

	rawTail := rtcpSeq | (uint64(1) << 63)
	binary.BigEndian.PutUint64(buf[8:16], rawTail^mask)

	var nonce [12]byte
	copy(nonce[0:4], iv[:])
	binary.BigEndian.PutUint64(nonce[4:12], rawTail)

	return aead.Seal(buf[:16], nonce[:], bodyStack[:bodyLen], buf[:8]), nil
}

// OpenRTCPMimic verifies and decrypts an RFC 5761 RTCP-Mux Receiver Report packet.
func OpenRTCPMimic(dst, pkt []byte, aead cipher.AEAD, iv [4]byte, mask uint64) (ssrc uint32, rtcpSeq uint64, err error) {
	if !IsRTCPMimic(pkt) {
		return 0, 0, errors.New("not rtcp mimic")
	}
	rawTail := binary.BigEndian.Uint64(pkt[8:16]) ^ mask
	if (rawTail & (uint64(1) << 63)) == 0 {
		return 0, 0, errors.New("invalid rtcp nonce domain")
	}
	var nonce [12]byte
	copy(nonce[0:4], iv[:])
	binary.BigEndian.PutUint64(nonce[4:12], rawTail)

	if _, err := aead.Open(dst[:0], nonce[:], pkt[16:], pkt[:8]); err != nil {
		return 0, 0, err
	}
	rtcpSeq = rawTail &^ (uint64(1) << 63)
	return binary.BigEndian.Uint32(pkt[4:8]), rtcpSeq, nil
}

// ---- RFC 6347 DTLS 1.2 Handshake Mimicry (0x16 / 0x14) ----

// IsDTLSRecord reports whether pkt is a structurally valid DTLS 1.2/1.0 Handshake (0x16) or ChangeCipherSpec (0x14) record.
func IsDTLSRecord(pkt []byte) bool {
	if len(pkt) < 14 {
		return false
	}
	if pkt[0] != 0x16 && pkt[0] != 0x14 {
		return false
	}
	if pkt[1] != 0xFE || (pkt[2] != 0xFD && pkt[2] != 0xFF) {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(pkt[11:13]))
	return 13+recLen == len(pkt)
}

func computeDTLSAuthTag(chainKey [32]byte, txID [12]byte, label string) [8]byte {
	mac := hmac.New(sha256.New, chainKey[:])
	_, _ = mac.Write([]byte(label))
	_, _ = mac.Write(txID[:])
	var full [32]byte
	sum := mac.Sum(full[:0])
	var tag [8]byte
	copy(tag[:], sum[:8])
	return tag
}

// BuildDTLSClientHelloMimic constructs a valid RFC 6347 DTLS 1.2 ClientHello (0x16)
// authenticated with an 8-byte HMAC tag in ClientRandom[4:12] bound to txID & ChainKey.
func BuildDTLSClientHelloMimic(txID [12]byte, chainKey [32]byte, now time.Time) []byte {
	// Extensions: extended_master_secret (0x0017), use_srtp (0x000E), supported_groups (0x000A), ec_point_formats (0x000B), signature_algorithms (0x000D)
	exts := []byte{
		0x00, 0x17, 0x00, 0x00, // extended_master_secret
		0x00, 0x0E, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, // use_srtp: SRTP_AES128_CM_HMAC_SHA1_80
		0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18, // x25519, secp256r1, secp384r1
		0x00, 0x0B, 0x00, 0x02, 0x01, 0x00, // ec_point_formats: uncompressed
		0x00, 0x0D, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, // signature_algorithms
	}
	cipherSuites := []byte{
		0xC0, 0x2B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xC0, 0x2F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0xCC, 0xA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
		0xCC, 0xA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
		0xC0, 0x2C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
		0xC0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	}
	// Body: version(2) + random(32) + sid_len(1) + cookie_len(1) + cs_len(2) + cs + comp_len(1) + comp(1) + ext_len(2) + exts
	bodyLen := 2 + 32 + 1 + 1 + 2 + len(cipherSuites) + 1 + 1 + 2 + len(exts)
	hsLen := 12 + bodyLen
	pkt := make([]byte, 13+hsLen)
	// DTLS 1.2 Record Header (13B)
	pkt[0] = 0x16
	pkt[1] = 0xFE
	pkt[2] = 0xFD
	// epoch=0 (bytes 3..4), seq=0 (bytes 5..10)
	binary.BigEndian.PutUint16(pkt[11:13], uint16(hsLen))
	// DTLS Handshake Header (12B)
	hs := pkt[13:]
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	// message_seq=0 (4..5), frag_offset=0 (6..8), frag_len=bodyLen (9..11)
	hs[9] = byte(bodyLen >> 16)
	hs[10] = byte(bodyLen >> 8)
	hs[11] = byte(bodyLen)

	b := hs[12:]
	b[0] = 0xFE
	b[1] = 0xFD
	binary.BigEndian.PutUint32(b[2:6], uint32(now.Unix()))
	tag := computeDTLSAuthTag(chainKey, txID, "gftrtc-dtls-ch")
	copy(b[6:14], tag[:])
	fillFastRandom(b[14:34])
	off := 34
	b[off] = 0 // session_id_len = 0
	off++
	b[off] = 0 // cookie_len = 0
	off++
	binary.BigEndian.PutUint16(b[off:off+2], uint16(len(cipherSuites)))
	off += 2
	off += copy(b[off:], cipherSuites)
	b[off] = 1 // compression_methods len
	off++
	b[off] = 0 // null
	off++
	binary.BigEndian.PutUint16(b[off:off+2], uint16(len(exts)))
	off += 2
	copy(b[off:], exts)
	return pkt
}

// VerifyDTLSClientHelloMimic verifies a DTLS 1.2 ClientHello mimic packet against txID and ChainKey.
func VerifyDTLSClientHelloMimic(pkt []byte, txID [12]byte, chainKey [32]byte) bool {
	if !IsDTLSRecord(pkt) || pkt[0] != 0x16 || len(pkt) < 13+12+34 {
		return false
	}
	hs := pkt[13:]
	if hs[0] != 0x01 {
		return false
	}
	want := computeDTLSAuthTag(chainKey, txID, "gftrtc-dtls-ch")
	return subtle.ConstantTimeCompare(hs[18:26], want[:]) == 1
}

// BuildDTLSServerHelloMimic constructs a valid RFC 6347 DTLS 1.2 ServerHello (0x16)
// authenticated with an 8-byte HMAC tag in ServerRandom[4:12].
func BuildDTLSServerHelloMimic(txID [12]byte, chainKey [32]byte, now time.Time) []byte {
	exts := []byte{
		0x00, 0x17, 0x00, 0x00, // extended_master_secret
		0x00, 0x0E, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, // use_srtp
	}
	// Body: version(2) + random(32) + sid_len(1) + cipher_suite(2) + comp(1) + ext_len(2) + exts
	bodyLen := 2 + 32 + 1 + 2 + 1 + 2 + len(exts)
	hsLen := 12 + bodyLen
	pkt := make([]byte, 13+hsLen)
	pkt[0] = 0x16
	pkt[1] = 0xFE
	pkt[2] = 0xFD
	binary.BigEndian.PutUint16(pkt[11:13], uint16(hsLen))

	hs := pkt[13:]
	hs[0] = 0x02 // ServerHello
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	hs[9] = byte(bodyLen >> 16)
	hs[10] = byte(bodyLen >> 8)
	hs[11] = byte(bodyLen)

	b := hs[12:]
	b[0] = 0xFE
	b[1] = 0xFD
	binary.BigEndian.PutUint32(b[2:6], uint32(now.Unix()))
	tag := computeDTLSAuthTag(chainKey, txID, "gftrtc-dtls-sh")
	copy(b[6:14], tag[:])
	fillFastRandom(b[14:34])
	off := 34
	b[off] = 0 // session_id_len = 0
	off++
	b[off] = 0xC0
	b[off+1] = 0x2B
	off += 2
	b[off] = 0 // compression null
	off++
	binary.BigEndian.PutUint16(b[off:off+2], uint16(len(exts)))
	off += 2
	copy(b[off:], exts)
	return pkt
}

// VerifyDTLSServerHelloMimic verifies a DTLS 1.2 ServerHello mimic packet against txID and ChainKey.
func VerifyDTLSServerHelloMimic(pkt []byte, txID [12]byte, chainKey [32]byte) bool {
	if !IsDTLSRecord(pkt) || pkt[0] != 0x16 || len(pkt) < 13+12+34 {
		return false
	}
	hs := pkt[13:]
	if hs[0] != 0x02 {
		return false
	}
	want := computeDTLSAuthTag(chainKey, txID, "gftrtc-dtls-sh")
	return subtle.ConstantTimeCompare(hs[18:26], want[:]) == 1
}

// BuildDTLSChangeCipherSpecMimic returns a valid 14-byte RFC 6347 DTLS 1.2 ChangeCipherSpec record (0x14).
func BuildDTLSChangeCipherSpecMimic() []byte {
	return []byte{0x14, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01}
}
