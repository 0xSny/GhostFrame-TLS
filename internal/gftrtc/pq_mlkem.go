package gftrtc

import (
	"crypto/mlkem"
	"encoding/binary"
	"time"
)

const (
	pqRoleEK      byte  = 1
	pqRoleCT      byte  = 2
	pqFragMaxBody int   = 600
	pqMaxFrags    uint8 = 4
)

// encodeFramePQKeyExchange encodes one ML-KEM-768 key exchange fragment:
// [FramePQKeyExchange | 1B role | 4B epoch | 1B fragIdx | 1B fragTotal | 2B len | body]
func encodeFramePQKeyExchange(role byte, epoch uint32, fragIdx, fragTotal uint8, body []byte) []byte {
	b := make([]byte, 10+len(body))
	b[0] = FramePQKeyExchange
	b[1] = role
	binary.BigEndian.PutUint32(b[2:6], epoch)
	b[6] = fragIdx
	b[7] = fragTotal
	binary.BigEndian.PutUint16(b[8:10], uint16(len(body)))
	copy(b[10:], body)
	return b
}

func splitPQFrames(role byte, epoch uint32, payload []byte) [][]byte {
	total := (len(payload) + pqFragMaxBody - 1) / pqFragMaxBody
	if total <= 0 {
		return nil
	}
	frames := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * pqFragMaxBody
		end := start + pqFragMaxBody
		if end > len(payload) {
			end = len(payload)
		}
		frames = append(frames, encodeFramePQKeyExchange(role, epoch, uint8(i), uint8(total), payload[start:end]))
	}
	return frames
}

type pqFragBuf struct {
	role     byte
	epoch    uint32
	total    uint8
	received uint8
	parts    [pqMaxFrags][]byte
}

func (b *pqFragBuf) reset(role byte, epoch uint32, total uint8) {
	b.role = role
	b.epoch = epoch
	b.total = total
	b.received = 0
	for i := range b.parts {
		b.parts[i] = nil
	}
}

func (b *pqFragBuf) add(role byte, epoch uint32, idx, total uint8, body []byte) ([]byte, bool) {
	if total == 0 || total > pqMaxFrags || idx >= total || len(body) == 0 || len(body) > pqFragMaxBody {
		return nil, false
	}
	if b.role != role || b.epoch != epoch || b.total != total {
		b.reset(role, epoch, total)
	}
	if b.parts[idx] == nil {
		cp := make([]byte, len(body))
		copy(cp, body)
		b.parts[idx] = cp
		b.received++
	}
	if b.received < b.total {
		return nil, false
	}
	totLen := 0
	for i := uint8(0); i < b.total; i++ {
		totLen += len(b.parts[i])
	}
	full := make([]byte, 0, totLen)
	for i := uint8(0); i < b.total; i++ {
		full = append(full, b.parts[i]...)
	}
	b.reset(0, 0, 0)
	return full, true
}

// startPQUpgrade initiates the in-band FIPS 203 ML-KEM-768 hybrid post-quantum key ratchet
// immediately after the 1-RTT X25519+PSK STUN handshake on client sessions.
func (s *RTCSession) startPQUpgrade() {
	if !s.isClient || !s.pqEnabled.Load() {
		return
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return
	}
	ekBytes := dk.EncapsulationKey().Bytes()

	s.keyMu.Lock()
	if s.pqUpgraded.Load() || s.rekeyInFlight || s.curKeys == nil || s.curKeys.Epoch != 0 {
		s.keyMu.Unlock()
		return
	}
	targetEpoch := s.curKeys.Epoch + 1
	s.rekeyInFlight = true
	s.rekeyAwaitPeer = false
	s.rekeyStartedAt = time.Now()
	s.rekeyPendingEpoch = targetEpoch
	s.pqDK = dk
	s.keyMu.Unlock()

	for _, fr := range splitPQFrames(pqRoleEK, targetEpoch, ekBytes) {
		s.enqueueReliableFrame(fr)
	}
}

func (s *RTCSession) handleInboundPQKeyExchange(role byte, epoch uint32, fragIdx, fragTotal uint8, body []byte, now time.Time) {
	if !s.pqEnabled.Load() {
		return
	}
	if role != pqRoleEK && role != pqRoleCT {
		return
	}

	s.keyMu.Lock()
	full, complete := s.pqRxBuf.add(role, epoch, fragIdx, fragTotal, body)
	if !complete {
		s.keyMu.Unlock()
		return
	}

	// Server path: receive client ML-KEM-768 encapsulation key, encapsulate, stage next PQ epoch, reply with ciphertext.
	if role == pqRoleEK {
		if s.isClient || s.pqUpgraded.Load() || s.curKeys == nil {
			s.keyMu.Unlock()
			return
		}
		expectedEpoch := s.curKeys.Epoch + 1
		if epoch != expectedEpoch || (s.rekeyAwaitPeer && s.rekeyPendingEpoch == epoch) {
			s.keyMu.Unlock()
			return
		}
		if len(full) != mlkem.EncapsulationKeySize768 {
			s.keyMu.Unlock()
			return
		}
		ek, err := mlkem.NewEncapsulationKey768(full)
		if err != nil {
			s.keyMu.Unlock()
			return
		}
		pqShared, ct := ek.Encapsulate()
		nextKeys, err := s.curKeys.RatchetPQKeys(pqShared)
		if err != nil {
			s.keyMu.Unlock()
			return
		}
		nextTX, nextRX := newDirKeyStates(s.isClient, nextKeys)
		s.rxSlots[nextRX.phase] = nextRX
		s.pendingTXState = nextTX
		s.pendingKeys = nextKeys
		s.rekeyInFlight = true
		s.rekeyAwaitPeer = true
		s.rekeyStartedAt = now
		s.rekeyPendingEpoch = epoch
		s.pqUpgraded.Store(true)
		s.keyMu.Unlock()

		for _, fr := range splitPQFrames(pqRoleCT, epoch, ct) {
			s.enqueueReliableFrame(fr)
		}
		return
	}

	// Client path: receive server ML-KEM-768 ciphertext, decapsulate, promote TX+RX keys with 30s grace window.
	if !s.isClient || !s.rekeyInFlight || s.rekeyAwaitPeer || s.rekeyPendingEpoch != epoch || s.pqDK == nil {
		s.keyMu.Unlock()
		return
	}
	if len(full) != mlkem.CiphertextSize768 {
		s.keyMu.Unlock()
		return
	}
	pqShared, err := s.pqDK.Decapsulate(full)
	if err != nil {
		s.keyMu.Unlock()
		return
	}
	nextKeys, err := s.curKeys.RatchetPQKeys(pqShared)
	if err != nil {
		s.keyMu.Unlock()
		return
	}
	nextTX, nextRX := newDirKeyStates(s.isClient, nextKeys)
	oldPhase := s.txState.phase
	if s.rxSlots[oldPhase] != nil {
		s.rxSlots[oldPhase].graceUntil = now.Add(rekeyGraceDuration)
	}
	s.rxSlots[nextRX.phase] = nextRX
	s.txState = nextTX
	s.curKeys = nextKeys
	s.rekeyInFlight = false
	s.pqDK = nil
	s.lastRekeyAt = now
	s.lastRekeyTotal = s.UpBytes.Load() + s.DownBytes.Load()
	newEpoch := nextKeys.Epoch
	s.rekeyCount.Add(1)
	s.keyEpoch.Store(newEpoch)
	s.pqUpgraded.Store(true)
	fn := s.onRekey.Load()
	s.keyMu.Unlock()

	// Send an immediate Ping under the new PQ epoch so the server promotes pendingTXState at 0ms.
	s.enqueueCtrlFrame(encodeFramePingPong(FramePing, now.UnixNano()))
	if fn != nil && *fn != nil {
		(*fn)(newEpoch)
	}
}
