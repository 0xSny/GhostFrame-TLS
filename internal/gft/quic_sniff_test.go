package gft

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/hkdf"
)

func buildTestTLSClientHelloHandshake(sni string) []byte {
	var extSNI []byte
	hostBytes := []byte(sni)
	listLen := 1 + 2 + len(hostBytes)
	extSNI = append(extSNI, 0x00, 0x00) // server_name
	extSNI = append(extSNI, byte((listLen+2)>>8), byte(listLen+2))
	extSNI = append(extSNI, byte(listLen>>8), byte(listLen))
	extSNI = append(extSNI, 0x00) // host_name
	extSNI = append(extSNI, byte(len(hostBytes)>>8), byte(len(hostBytes)))
	extSNI = append(extSNI, hostBytes...)

	var body []byte
	body = append(body, 0x03, 0x03)             // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression methods
	body = append(body, byte(len(extSNI)>>8), byte(len(extSNI)))
	body = append(body, extSNI...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x01 // ClientHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func buildTestQUICInitial(t *testing.T, ver uint32, dcid []byte, sni string) []byte {
	t.Helper()

	var salt []byte
	var firstByte byte
	var keyLabel, ivLabel, hpLabel string
	switch ver {
	case quicVersion1:
		salt = quicV1InitialSalt
		firstByte = 0xc1 // Long header, Fixed=1, Type=00 (Initial), PNLen=2 bytes (0x01)
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		salt = quicV2InitialSalt
		firstByte = 0xd1 // Long header, Fixed=1, Type=01 (Initial in v2), PNLen=2 bytes (0x01)
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		t.Fatalf("unsupported version 0x%x", ver)
	}

	ch := buildTestTLSClientHelloHandshake(sni)
	// Split ClientHello across two CRYPTO frames with PADDING to exercise frame reassembly.
	mid := len(ch) / 2
	var frames []byte
	frames = append(frames, 0x00, 0x00) // PADDING
	frames = append(frames, 0x06, 0x00, byte(mid))
	frames = append(frames, ch[:mid]...)
	frames = append(frames, 0x06, byte(mid), byte(len(ch)-mid))
	frames = append(frames, ch[mid:]...)
	for len(frames) < 64 {
		frames = append(frames, 0x00)
	}

	pn := uint16(0x0001)
	pnBytes := []byte{byte(pn >> 8), byte(pn)}
	payloadLen := len(pnBytes) + len(frames) + 16 // pn + plaintext + GCM tag

	var hdr []byte
	hdr = append(hdr, firstByte)
	hdr = binary.BigEndian.AppendUint32(hdr, ver)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // scid len = 0
	hdr = append(hdr, 0x00) // token len = 0
	// 2-byte varint length
	hdr = append(hdr, 0x40|byte(payloadLen>>8), byte(payloadLen))
	pnOffset := len(hdr)
	hdr = append(hdr, pnBytes...)

	initialSecret := hkdf.Extract(sha256.New, dcid, salt)
	clientSecret, ok := quicHKDFExpandLabel(initialSecret, "client in", 32)
	if !ok {
		t.Fatal("clientSecret failed")
	}
	key, _ := quicHKDFExpandLabel(clientSecret, keyLabel, 16)
	iv, _ := quicHKDFExpandLabel(clientSecret, ivLabel, 12)
	hpKey, _ := quicHKDFExpandLabel(clientSecret, hpLabel, 16)

	var nonce [12]byte
	copy(nonce[:], iv)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)

	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	ciphertext := gcm.Seal(nil, nonce[:], frames, hdr)

	pkt := append(append([]byte(nil), hdr...), ciphertext...)

	hpBlock, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	pkt[pnOffset+1] ^= mask[2]
	return pkt
}

func TestExtractQUICInitialSNI(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

	for _, tc := range []struct {
		name string
		ver  uint32
		sni  string
	}{
		{"QUICv1", quicVersion1, "www.youtube.com"},
		{"QUICv2", quicVersion2, "api.openai.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := buildTestQUICInitial(t, tc.ver, dcid, tc.sni)
			orig := append([]byte(nil), pkt...)
			got, ok := ExtractQUICInitialSNI(pkt)
			if !ok || got != tc.sni {
				t.Fatalf("ExtractQUICInitialSNI = (%q, %v), want (%q, true)", got, ok, tc.sni)
			}
			// Must not mutate input packet.
			for i := range orig {
				if pkt[i] != orig[i] {
					t.Fatalf("input packet mutated at byte %d", i)
				}
			}
		})
	}

	if sni, ok := ExtractQUICInitialSNI([]byte("not a quic packet at all")); ok || sni != "" {
		t.Fatalf("expected non-QUIC payload to fail, got (%q, %v)", sni, ok)
	}
}

func TestBuildQUICVersionNegotiation(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	scid := []byte{0x11, 0x22, 0x33, 0x44}

	makeInitial := func(ver uint32, first byte, length int) []byte {
		pkt := make([]byte, length)
		pkt[0] = first
		binary.BigEndian.PutUint32(pkt[1:5], ver)
		pkt[5] = byte(len(dcid))
		copy(pkt[6:], dcid)
		pkt[6+len(dcid)] = byte(len(scid))
		copy(pkt[7+len(dcid):], scid)
		return pkt
	}

	// QUIC v1 Initial (>= 1200B)
	vn1, ok := BuildQUICVersionNegotiation(makeInitial(quicVersion1, 0xc0, 1200))
	if !ok {
		t.Fatal("expected QUIC v1 Initial to produce Version Negotiation")
	}
	if vn1[0]&0x80 == 0 || binary.BigEndian.Uint32(vn1[1:5]) != 0 {
		t.Fatalf("invalid VN header: first=0x%02x ver=0x%08x", vn1[0], binary.BigEndian.Uint32(vn1[1:5]))
	}
	if int(vn1[5]) != len(scid) || string(vn1[6:6+len(scid)]) != string(scid) {
		t.Fatal("VN DCID must mirror client SCID")
	}
	dOff := 6 + len(scid)
	if int(vn1[dOff]) != len(dcid) || string(vn1[dOff+1:dOff+1+len(dcid)]) != string(dcid) {
		t.Fatal("VN SCID must mirror client DCID")
	}
	supVer := binary.BigEndian.Uint32(vn1[dOff+1+len(dcid):])
	if supVer != 0x0a0a0a0a {
		t.Fatalf("expected GREASE version 0x0a0a0a0a, got 0x%08x", supVer)
	}

	// QUIC v2 Initial (packet type 0x01 -> 0xd0)
	if _, ok := BuildQUICVersionNegotiation(makeInitial(quicVersion2, 0xd0, 1250)); !ok {
		t.Fatal("expected QUIC v2 Initial to produce Version Negotiation")
	}

	// Reject <1200B, short header, wrong packet type, and version 0.
	if _, ok := BuildQUICVersionNegotiation(makeInitial(quicVersion1, 0xc0, 1199)); ok {
		t.Fatal("expected short <1200B datagram to be rejected")
	}
	if _, ok := BuildQUICVersionNegotiation(makeInitial(quicVersion1, 0x40, 1200)); ok {
		t.Fatal("expected QUIC short header to be rejected")
	}
	if _, ok := BuildQUICVersionNegotiation(makeInitial(quicVersion1, 0xd0, 1200)); ok {
		t.Fatal("expected QUIC v1 non-Initial packet type to be rejected")
	}
	if _, ok := BuildQUICVersionNegotiation(makeInitial(0, 0xc0, 1200)); ok {
		t.Fatal("expected Version 0 packet to be rejected")
	}
}
