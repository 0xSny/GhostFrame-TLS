package tunstack

import (
	"encoding/binary"
	"net"
)

func (b *Bridge) tryHandleICMPEcho(pkt []byte) bool {
	if len(pkt) < 28 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		reply, ok := buildICMPv4EchoReply(pkt)
		if !ok {
			return false
		}
		b.packetsIn.Add(1)
		b.packetsOut.Add(1)
		b.writer.WritePacket(reply, 4)
		return true
	case 6:
		if !b.ipv6On.Load() {
			return false
		}
		reply, ok := buildICMPv6EchoReply(pkt)
		if !ok {
			return false
		}
		b.packetsIn.Add(1)
		b.packetsOut.Add(1)
		b.writer.WritePacket(reply, 6)
		return true
	default:
		return false
	}
}

func buildICMPv4EchoReply(pkt []byte) ([]byte, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return nil, false
	}
	totLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totLen < ihl+8 || totLen > len(pkt) {
		return nil, false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x3FFF != 0 {
		return nil, false
	}
	if pkt[9] != 1 { // ICMPv4
		return nil, false
	}
	if pkt[ihl] != 8 || pkt[ihl+1] != 0 { // Echo Request
		return nil, false
	}
	// Match 198.18.0.0/15 (covers 198.18.0.1 DNS, 198.18.0.2 TUN, and Fake-IP pool).
	if pkt[16] != 198 || (pkt[17] != 18 && pkt[17] != 19) {
		return nil, false
	}

	reply := make([]byte, totLen)
	copy(reply, pkt[:totLen])
	// Swap src and dst IPv4
	copy(reply[12:16], pkt[16:20])
	copy(reply[16:20], pkt[12:16])
	reply[8] = 64 // TTL

	// Recompute IPv4 header checksum
	reply[10], reply[11] = 0, 0
	var ipSum uint32
	for i := 0; i < ihl; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(reply[i : i+2]))
	}
	for (ipSum >> 16) != 0 {
		ipSum = (ipSum & 0xFFFF) + (ipSum >> 16)
	}
	binary.BigEndian.PutUint16(reply[10:12], ^uint16(ipSum))

	// Set ICMPv4 Echo Reply (Type=0, Code=0) and recompute ICMP checksum
	reply[ihl] = 0
	reply[ihl+1] = 0
	reply[ihl+2], reply[ihl+3] = 0, 0
	binary.BigEndian.PutUint16(reply[ihl+2:ihl+4], internetChecksum(reply[ihl:totLen]))
	return reply, true
}

func buildICMPv6EchoReply(pkt []byte) ([]byte, bool) {
	if len(pkt) < 48 || pkt[0]>>4 != 6 {
		return nil, false
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if payloadLen < 8 || 40+payloadLen > len(pkt) {
		return nil, false
	}
	if pkt[6] != 58 { // ICMPv6
		return nil, false
	}
	if pkt[40] != 128 || pkt[41] != 0 { // Echo Request
		return nil, false
	}
	if !IsFakeIP(net.IP(pkt[24:40])) {
		return nil, false
	}

	totLen := 40 + payloadLen
	reply := make([]byte, totLen)
	copy(reply, pkt[:totLen])
	// Swap src and dst IPv6
	copy(reply[8:24], pkt[24:40])
	copy(reply[24:40], pkt[8:24])
	reply[7] = 64 // Hop Limit

	// Set ICMPv6 Echo Reply (Type=129, Code=0) and recompute checksum with IPv6 pseudo-header
	reply[40] = 129
	reply[41] = 0
	reply[42], reply[43] = 0, 0

	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(reply[i : i+2]))
	}
	sum += uint32(payloadLen) >> 16
	sum += uint32(payloadLen) & 0xFFFF
	sum += 58 // Next Header = ICMPv6
	for i := 40; i+1 < totLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(reply[i : i+2]))
	}
	if payloadLen%2 == 1 {
		sum += uint32(reply[totLen-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(reply[42:44], ^uint16(sum))
	return reply, true
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
