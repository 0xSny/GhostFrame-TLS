package gft

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	mrand "math/rand/v2"

	"golang.org/x/crypto/hkdf"
)

const (
	quicVersion1 = uint32(0x00000001)
	quicVersion2 = uint32(0x6b3343cf)
)

var (
	quicV1InitialSalt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	quicV2InitialSalt = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
	}
)

// ExtractQUICInitialSNI decrypts a QUIC v1 (RFC 9001) or QUIC v2 (RFC 9369) client Initial
// packet and extracts the TLS ClientHello SNI hostname from its CRYPTO frames.
// It is read-only and never mutates pkt.
func ExtractQUICInitialSNI(pkt []byte) (string, bool) {
	// Minimum QUIC Long Header Initial packet has at least ~24 bytes and Fixed Bit set.
	if len(pkt) < 24 || (pkt[0]&0xc0) != 0xc0 {
		return "", false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	pktType := (pkt[0] & 0x30) >> 4

	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch ver {
	case quicVersion1:
		if pktType != 0x00 {
			return "", false
		}
		salt = quicV1InitialSalt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		if pktType != 0x01 {
			return "", false
		}
		salt = quicV2InitialSalt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return "", false
	}

	off := 5
	if off >= len(pkt) {
		return "", false
	}
	dcidLen := int(pkt[off])
	off++
	if dcidLen > 20 || off+dcidLen >= len(pkt) {
		return "", false
	}
	dcid := pkt[off : off+dcidLen]
	off += dcidLen

	scidLen := int(pkt[off])
	off++
	if scidLen > 20 || off+scidLen >= len(pkt) {
		return "", false
	}
	off += scidLen

	tokenLen, n := readQUICVarInt(pkt[off:])
	if n == 0 || tokenLen > uint64(len(pkt)-off-n) {
		return "", false
	}
	off += n + int(tokenLen)

	pktLen, n := readQUICVarInt(pkt[off:])
	if n == 0 || pktLen < 20 || pktLen > uint64(len(pkt)-off-n) {
		return "", false
	}
	off += n
	pnOffset := off
	pktEnd := pnOffset + int(pktLen)

	// Header protection sample starts at pnOffset + 4 and is 16 bytes long.
	if pnOffset+4+16 > pktEnd {
		return "", false
	}

	initialSecret := hkdf.Extract(sha256.New, dcid, salt)
	clientSecret, ok := quicHKDFExpandLabel(initialSecret, "client in", 32)
	if !ok {
		return "", false
	}
	key, ok := quicHKDFExpandLabel(clientSecret, keyLabel, 16)
	if !ok {
		return "", false
	}
	iv, ok := quicHKDFExpandLabel(clientSecret, ivLabel, 12)
	if !ok {
		return "", false
	}
	hpKey, ok := quicHKDFExpandLabel(clientSecret, hpLabel, 16)
	if !ok {
		return "", false
	}

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return "", false
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	firstByte := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(firstByte&0x03) + 1
	if pnOffset+pnLen+16 > pktEnd {
		return "", false
	}

	// Build unprotected header copy for AAD.
	hdr := make([]byte, pnOffset+pnLen)
	copy(hdr, pkt[:pnOffset+pnLen])
	hdr[0] = firstByte
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		hdr[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}

	var nonce [12]byte
	copy(nonce[:], iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (uint(i) * 8))
	}

	aeadBlock, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(aeadBlock)
	if err != nil {
		return "", false
	}
	plaintext, err := gcm.Open(nil, nonce[:], pkt[pnOffset+pnLen:pktEnd], hdr)
	if err != nil {
		return "", false
	}

	cryptoBuf, ok := extractQUICCryptoStream(plaintext)
	if !ok {
		return "", false
	}
	return extractTLSHandshakeSNI(cryptoBuf)
}

func extractQUICCryptoStream(payload []byte) ([]byte, bool) {
	const maxCryptoBuf = 4096
	var cryptoBuf [maxCryptoBuf]byte
	maxEnd := 0
	hasZeroOff := false

	i := 0
	for i < len(payload) {
		ft := payload[i]
		i++
		switch ft {
		case 0x00: // PADDING
			continue
		case 0x01: // PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN
			// LargestAcked, ACKDelay, ACKRangeCount, FirstACKRange
			for k := 0; k < 4; k++ {
				_, n := readQUICVarInt(payload[i:])
				if n == 0 {
					return nil, false
				}
				i += n
			}
			// We don't need exact ACK range count unless another CRYPTO follows,
			// so re-read range count properly.
			return sliceIfCrypto(cryptoBuf[:], maxEnd, hasZeroOff)
		case 0x06: // CRYPTO
			offVal, n1 := readQUICVarInt(payload[i:])
			if n1 == 0 {
				return nil, false
			}
			i += n1
			lenVal, n2 := readQUICVarInt(payload[i:])
			if n2 == 0 || lenVal > uint64(len(payload)-i-n2) {
				return nil, false
			}
			i += n2
			seg := payload[i : i+int(lenVal)]
			i += int(lenVal)

			if offVal == 0 {
				hasZeroOff = true
			}
			if offVal < maxCryptoBuf {
				end := int(offVal) + len(seg)
				if end > maxCryptoBuf {
					end = maxCryptoBuf
				}
				copy(cryptoBuf[int(offVal):end], seg[:end-int(offVal)])
				if end > maxEnd {
					maxEnd = end
				}
			}
		default:
			// Other frames shouldn't appear before ClientHello in a client Initial; stop scanning.
			return sliceIfCrypto(cryptoBuf[:], maxEnd, hasZeroOff)
		}
	}
	return sliceIfCrypto(cryptoBuf[:], maxEnd, hasZeroOff)
}

func sliceIfCrypto(buf []byte, maxEnd int, hasZeroOff bool) ([]byte, bool) {
	if !hasZeroOff || maxEnd < 4 {
		return nil, false
	}
	return buf[:maxEnd], true
}

// BuildQUICVersionNegotiation checks whether pkt is a valid client QUIC Initial datagram
// (RFC 9000 Section 14.1: >= 1200B, Long Header, Fixed Bit set, non-zero version) and builds
// an RFC 9000 Section 17.2.1 Version Negotiation packet offering only a reserved GREASE version
// so browsers immediately fall back to TCP without waiting for a 300ms timeout.
func BuildQUICVersionNegotiation(pkt []byte) ([]byte, bool) {
	if len(pkt) < 1200 || (pkt[0]&0xc0) != 0xc0 {
		return nil, false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver == 0 {
		return nil, false
	}
	pktType := (pkt[0] & 0x30) >> 4
	switch {
	case ver == quicVersion1 || (ver&0xffffff00) == 0xff000000:
		if pktType != 0x00 {
			return nil, false
		}
	case ver == quicVersion2:
		if pktType != 0x01 {
			return nil, false
		}
	}

	off := 5
	if off >= len(pkt) {
		return nil, false
	}
	dcidLen := int(pkt[off])
	off++
	if dcidLen > 20 || off+dcidLen >= len(pkt) {
		return nil, false
	}
	dcid := pkt[off : off+dcidLen]
	off += dcidLen

	scidLen := int(pkt[off])
	off++
	if scidLen > 20 || off+scidLen > len(pkt) {
		return nil, false
	}
	scid := pkt[off : off+scidLen]

	greaseVer := uint32(0x0a0a0a0a)
	if ver == greaseVer {
		greaseVer = 0x1a2a3a4a
	}

	resp := make([]byte, 1+4+1+scidLen+1+dcidLen+4)
	resp[0] = 0x80 | byte(mrand.IntN(128))
	// Bytes 1..4 remain 0x00000000 (Version Negotiation).
	pos := 5
	resp[pos] = byte(scidLen)
	pos++
	pos += copy(resp[pos:], scid)
	resp[pos] = byte(dcidLen)
	pos++
	pos += copy(resp[pos:], dcid)
	binary.BigEndian.PutUint32(resp[pos:pos+4], greaseVer)
	return resp, true
}

func readQUICVarInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0
	}
	val := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, length
}

func quicHKDFExpandLabel(secret []byte, label string, length int) ([]byte, bool) {
	const tls13Prefix = "tls13 "
	fullLen := len(tls13Prefix) + len(label)
	info := make([]byte, 2+1+fullLen+1)
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(fullLen)
	copy(info[3:], tls13Prefix)
	copy(info[3+len(tls13Prefix):], label)
	info[3+fullLen] = 0 // empty context

	out := make([]byte, length)
	r := hkdf.Expand(sha256.New, secret, info)
	n, err := r.Read(out)
	if err != nil || n != length {
		return nil, false
	}
	return out, true
}
