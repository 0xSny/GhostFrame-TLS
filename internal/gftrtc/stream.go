package gftrtc

import (
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Inner frame type identifiers carried inside decrypted SRTP plaintext after the 6-byte FEC header.
const (
	FramePadding        byte = 0x00
	FrameStreamOpen     byte = 0x01
	FrameStreamData     byte = 0x02
	FrameStreamFIN      byte = 0x03
	FrameStreamRST      byte = 0x04
	FrameStreamWin      byte = 0x05
	FrameSACK           byte = 0x06
	FrameUDPDatagram    byte = 0x07
	FrameUDPClose       byte = 0x08
	FramePing           byte = 0x09
	FramePong           byte = 0x0A
	FrameRekey          byte = 0x0B
	FrameSessionWin     byte = 0x0C
	FrameStreamRSTFinal byte = 0x0D
	FrameDataBlocked    byte = 0x0E
	FrameSACKOWD        byte = 0x0F
	FrameHARQReq        byte = 0x10
	FrameSizeProbeReq   byte = 0x11
	FrameSizeProbeResp  byte = 0x12
	FrameSizeWindow     byte = 0x13
	FramePQKeyExchange  byte = 0x14
)

const (
	streamDataHdrLen       = 11
	streamWinChunkEstimate = 1200 // conservative estimate for seq-based window accounting
	minStreamSplitChunk    = 96   // min payload when splitting bulk data into leftover tail space
	streamWriteBatchBytes  = 64 * 1024
	streamWindowStepMin    = 256 * 1024
	streamWinCheckDur      = 1500 * time.Millisecond

	// Session-level aggregate flow-control window ceilings (Tier 2/3 backpressure).
	DefaultSessionMaxWindow int64 = 32 * 1024 * 1024
	LowMemSessionMaxWindow  int64 = 8 * 1024 * 1024
	ClientMaxSendBacklog    int64 = 8 * 1024 * 1024 // Tight send-side unsent queue cap for client uplink
	sessionWinStepBytes     int64 = 1024 * 1024

	udpFragBodyCap     = 1300 // conservative legacy-safe fallback; sendUDPPacket computes effectiveUDPFragBodyCap()
	maxUDPFrags        = 16
	maxUDPStreamBody   = 65507
	maxUDPFragPoolSlot = 256
	udpReassemblyTTL   = 2 * time.Second
	udpFallbackTarget  = "__gft_udp_stream__:1"
)

// EffectiveSessionMaxWindow returns the session aggregate memory flow-control ceiling (32MB / 8MB low-mem).
func EffectiveSessionMaxWindow() int64 {
	if IsLowMemMode() {
		return LowMemSessionMaxWindow
	}
	return DefaultSessionMaxWindow
}

var (
	ErrSessionClosed = errors.New("gftrtc: session closed")
	ErrStreamClosed  = errors.New("gftrtc: stream closed")
	ErrStreamReset   = errors.New("gftrtc: stream reset")
	ErrProtocol      = errors.New("gftrtc: protocol error")
)

// UDPPacket represents a decoded UDP payload received over Kestrel-RTC.
type UDPPacket struct {
	Target string
	Data   []byte
}

// UDPReplySink lets server outbound forward UDP replies back over Kestrel-RTC.
type UDPReplySink interface {
	SendUDPReply(id uint16, target string, data []byte) error
	SessionDone() <-chan struct{}
}

// Frame encoders (all produce compact binary payloads ready to append into packet frame area).

func encodeFramePadding(padLen int) []byte {
	b := make([]byte, 3+padLen)
	b[0] = FramePadding
	binary.BigEndian.PutUint16(b[1:3], uint16(padLen))
	fillFastRandom(b[3:])
	return b
}

func encodeFrameStreamOpen(streamID uint32, encodedAddr, first []byte) []byte {
	b := make([]byte, 8+len(encodedAddr)+len(first))
	b[0] = FrameStreamOpen
	binary.BigEndian.PutUint32(b[1:5], streamID)
	b[5] = byte(len(encodedAddr))
	copy(b[6:6+len(encodedAddr)], encodedAddr)
	off := 6 + len(encodedAddr)
	binary.BigEndian.PutUint16(b[off:off+2], uint16(len(first)))
	copy(b[off+2:], first)
	return b
}

func encodeFrameStreamData(streamID, chunkSeq uint32, data []byte) []byte {
	b := make([]byte, 11+len(data))
	b[0] = FrameStreamData
	binary.BigEndian.PutUint32(b[1:5], streamID)
	binary.BigEndian.PutUint32(b[5:9], chunkSeq)
	binary.BigEndian.PutUint16(b[9:11], uint16(len(data)))
	copy(b[11:], data)
	return b
}

func encodeFrameStreamFIN(streamID, finalSeq uint32) []byte {
	b := make([]byte, 9)
	b[0] = FrameStreamFIN
	binary.BigEndian.PutUint32(b[1:5], streamID)
	binary.BigEndian.PutUint32(b[5:9], finalSeq)
	return b
}

func encodeFrameStreamRST(streamID uint32) []byte {
	b := make([]byte, 5)
	b[0] = FrameStreamRST
	binary.BigEndian.PutUint32(b[1:5], streamID)
	return b
}

func encodeFrameStreamWin(streamID, maxAllowedSeq uint32) []byte {
	b := make([]byte, 9)
	b[0] = FrameStreamWin
	binary.BigEndian.PutUint32(b[1:5], streamID)
	binary.BigEndian.PutUint32(b[5:9], maxAllowedSeq)
	return b
}

func encodeFrameSACK(largest uint64, delayUs uint32, blocks []SACKBlock) []byte {
	if len(blocks) > MaxSACKBlocks {
		blocks = blocks[:MaxSACKBlocks]
	}
	b := make([]byte, 14+len(blocks)*4)
	b[0] = FrameSACK
	binary.BigEndian.PutUint64(b[1:9], largest)
	binary.BigEndian.PutUint32(b[9:13], delayUs)
	b[13] = byte(len(blocks))
	off := 14
	for _, blk := range blocks {
		binary.BigEndian.PutUint16(b[off:off+2], blk.Gap)
		binary.BigEndian.PutUint16(b[off+2:off+4], blk.Len)
		off += 4
	}
	return b
}

func encodeFrameSACKOWD(largest uint64, delayUs uint32, recvTsUs int64, blocks []SACKBlock) []byte {
	if len(blocks) > MaxSACKBlocks {
		blocks = blocks[:MaxSACKBlocks]
	}
	b := make([]byte, 22+len(blocks)*4)
	b[0] = FrameSACKOWD
	binary.BigEndian.PutUint64(b[1:9], largest)
	binary.BigEndian.PutUint32(b[9:13], delayUs)
	binary.BigEndian.PutUint64(b[13:21], uint64(recvTsUs))
	b[21] = byte(len(blocks))
	off := 22
	for _, blk := range blocks {
		binary.BigEndian.PutUint16(b[off:off+2], blk.Gap)
		binary.BigEndian.PutUint16(b[off+2:off+4], blk.Len)
		off += 4
	}
	return b
}

func encodeFrameUDPDatagram(assocID, msgID uint16, fragIdx, fragTotal uint8, body []byte) []byte {
	b := make([]byte, 9+len(body))
	b[0] = FrameUDPDatagram
	binary.BigEndian.PutUint16(b[1:3], assocID)
	binary.BigEndian.PutUint16(b[3:5], msgID)
	b[5] = fragIdx
	b[6] = fragTotal
	binary.BigEndian.PutUint16(b[7:9], uint16(len(body)))
	copy(b[9:], body)
	return b
}

func encodeFrameUDPClose(assocID uint16) []byte {
	var b [3]byte
	b[0] = FrameUDPClose
	binary.BigEndian.PutUint16(b[1:3], assocID)
	return b[:]
}

func encodeFramePingPong(typ byte, tsNano int64) []byte {
	var b [9]byte
	b[0] = typ
	binary.BigEndian.PutUint64(b[1:9], uint64(tsNano))
	return b[:]
}

func encodeFrameRekey(role byte, epoch uint32, pub [32]byte) []byte {
	b := make([]byte, 38)
	b[0] = FrameRekey
	b[1] = role
	binary.BigEndian.PutUint32(b[2:6], epoch)
	copy(b[6:38], pub[:])
	return b
}

func encodeFrameSessionWin(maxBytes uint64) []byte {
	b := make([]byte, 9)
	b[0] = FrameSessionWin
	binary.BigEndian.PutUint64(b[1:9], maxBytes)
	return b
}

func encodeFrameStreamRSTFinal(streamID uint32, finalWireBytes uint64) []byte {
	b := make([]byte, 13)
	b[0] = FrameStreamRSTFinal
	binary.BigEndian.PutUint32(b[1:5], streamID)
	binary.BigEndian.PutUint64(b[5:13], finalWireBytes)
	return b
}

func encodeFrameDataBlocked(blockedAtBytes uint64) []byte {
	b := make([]byte, 9)
	b[0] = FrameDataBlocked
	binary.BigEndian.PutUint64(b[1:9], blockedAtBytes)
	return b
}

// RTCStream implements a Zero-HOL-Blocking bidirectional reliable stream (`gft.DataStream`)
// over Kestrel-RTC with independent per-stream out-of-order reassembly and BDP sliding flow control.
type RTCStream struct {
	sess   *RTCSession
	id     uint32
	target string

	Up   atomic.Uint64
	Down atomic.Uint64

	mu    sync.Mutex
	rcond *sync.Cond
	wcond *sync.Cond

	// Receive / reassembly state (completely independent from other streams)
	createdAt        time.Time
	nextReadSeq      uint32
	reorderBuf       map[uint32][]byte
	reorderBytes     int
	readyBuf         []byte
	readyOff         int
	hasFIN           bool
	finSeq           uint32
	rEOF             bool
	finalReconciled  bool
	readyReconciled  bool
	curWinBytes      int
	consumedBytes    int
	winConsumed      int
	rxAccountedBytes int64
	lastWinCheck     int64
	lastSentMaxSeq   uint32

	// Transmit / flow control state
	nextSendSeq  uint32
	txWireBytes  uint64
	peerMaxSeq   uint32
	sessWinLimit uint64
	sendBuf      []byte
	sendBufOff   int
	finQueued    bool
	rstQueued    bool
	wClosed      bool
	resetSent    bool
	aborted      error
	writeDone    atomic.Bool
	closeOnce    sync.Once
	closed       atomic.Bool

	// Scheduling state (guarded exclusively by sess.qMu)
	schedBytes uint64
	schedEpoch uint64
}

func minStreamSessBudget() int64 {
	if IsLowMemMode() {
		return 1024 * 1024 // 4x LowMem peer FrameStreamWin step (256KB)
	}
	return 2 * 1024 * 1024 // 4x max peer FrameStreamWin step (512KB)
}

func computeStreamSessBudget(remSessWin int64, activeStreams int) int64 {
	minB := minStreamSessBudget()
	if remSessWin < 0 {
		remSessWin = 0
	}
	var b int64
	if activeStreams <= 1 {
		b = remSessWin
	} else {
		b = remSessWin / 4
	}
	if b < minB {
		return minB
	}
	return b
}

func (s *RTCStream) decayedSchedBytesLocked(curEpoch uint64) uint64 {
	if curEpoch > s.schedEpoch {
		diff := curEpoch - s.schedEpoch
		if diff >= 60 {
			s.schedBytes = 0
		} else {
			s.schedBytes >>= diff
		}
		s.schedEpoch = curEpoch
	}
	return s.schedBytes
}

func (s *RTCStream) refreshSessBudget(remSessWin int64, activeStreams int) {
	add := uint64(computeStreamSessBudget(remSessWin, activeStreams))
	var hasPending bool
	s.mu.Lock()
	if newLimit := s.txWireBytes + add; newLimit > s.sessWinLimit {
		s.sessWinLimit = newLimit
	}
	hasPending = s.aborted == nil && (s.sendBufLenLocked() > 0 || s.finQueued || s.rstQueued)
	s.wcond.Broadcast()
	s.mu.Unlock()
	if hasPending && s.sess != nil {
		s.sess.markStreamSendable(s)
	}
}

func (s *RTCStream) sendBufLenLocked() int {
	return len(s.sendBuf) - s.sendBufOff
}

func (s *RTCStream) maxSendBufBytesLocked() int {
	if s.nextSendSeq >= s.peerMaxSeq {
		return 0
	}
	avail := int64(s.peerMaxSeq-s.nextSendSeq) * streamWinChunkEstimate
	maxWin := int64(EffectiveMaxStreamWindow())
	if avail > maxWin {
		avail = maxWin
	}
	if s.sess != nil && s.sess.isSessWinTight() {
		var capB int64
		if s.sessWinLimit > s.txWireBytes {
			capB = int64(s.sessWinLimit - s.txWireBytes)
		}
		if minB := minStreamSessBudget(); capB < minB {
			capB = minB
		}
		if avail > capB {
			avail = capB
		}
	}
	return int(avail)
}

func newRTCStream(sess *RTCSession, id uint32, target string) *RTCStream {
	initWin := EffectiveInitStreamWindow()
	initChunks := uint32((initWin + streamWinChunkEstimate - 1) / streamWinChunkEstimate)
	if initChunks < 512 {
		initChunks = 512
	}
	initSessBudget := int64(EffectiveMaxStreamWindow())
	if sess != nil {
		rem := sess.peerSessMax.Load() - sess.txStreamBytes.Load()
		initSessBudget = computeStreamSessBudget(rem, sess.NumStreams()+1)
	}
	st := &RTCStream{
		sess:           sess,
		id:             id,
		target:         target,
		createdAt:      time.Now(),
		reorderBuf:     make(map[uint32][]byte, 16),
		curWinBytes:    initWin,
		lastWinCheck:   time.Now().UnixNano(),
		lastSentMaxSeq: initChunks,
		peerMaxSeq:     initChunks,
		sessWinLimit:   uint64(initSessBudget),
	}
	st.rcond = sync.NewCond(&st.mu)
	st.wcond = sync.NewCond(&st.mu)
	return st
}

// RemoteTarget returns the target address string requested when opening the stream.
func (s *RTCStream) RemoteTarget() string { return s.target }

func (s *RTCStream) computeMaxAllowedSeqLocked() uint32 {
	freeBytes := s.curWinBytes - (s.reorderBytes + len(s.readyBuf) - s.readyOff)
	if freeBytes < 0 {
		freeBytes = 0
	}
	freeChunks := uint32((freeBytes + streamWinChunkEstimate - 1) / streamWinChunkEstimate)
	if freeBytes > 0 && freeChunks < 512 {
		freeChunks = 512
	}
	return s.nextReadSeq + freeChunks
}

func (s *RTCStream) deliverChunk(seq uint32, data []byte) {
	var winFrame []byte

	s.mu.Lock()
	if seq < s.nextReadSeq {
		s.mu.Unlock()
		return
	}
	if s.aborted != nil || s.rEOF || (s.hasFIN && seq >= s.finSeq) {
		_, dup := s.reorderBuf[seq]
		reconciled := s.finalReconciled
		if !reconciled && !dup && len(data) > 0 && !s.sess.closedIDs.isFinalReconciled(s.id) && s.sess.closedIDs.markChunkAccounted(s.id, seq, len(data)) {
			s.rxAccountedBytes += int64(len(data))
			s.mu.Unlock()
			s.sess.onStreamBytesConsumed(len(data))
			return
		}
		s.mu.Unlock()
		return
	}
	if len(data) > 0 {
		added := 0
		if seq == s.nextReadSeq {
			if s.readyOff > 0 && s.readyOff == len(s.readyBuf) {
				s.readyBuf = s.readyBuf[:0]
				s.readyOff = 0
			}
			s.readyBuf = append(s.readyBuf, data...)
			added = len(data)
			s.nextReadSeq++
			for {
				nxt, ok := s.reorderBuf[s.nextReadSeq]
				if !ok {
					break
				}
				delete(s.reorderBuf, s.nextReadSeq)
				s.reorderBytes -= len(nxt)
				if s.reorderBytes < 0 {
					s.reorderBytes = 0
				}
				s.readyBuf = append(s.readyBuf, nxt...)
				s.nextReadSeq++
			}
		} else {
			if _, dup := s.reorderBuf[seq]; !dup {
				cp := make([]byte, len(data))
				copy(cp, data)
				s.reorderBuf[seq] = cp
				s.reorderBytes += len(cp)
				added = len(cp)
			}
		}
		if added > 0 {
			s.sess.rxBufferedBytes.Add(int64(added))
			s.Down.Add(uint64(added))
			s.sess.DownBytes.Add(uint64(added))
			s.sess.recordTraffic(added, time.Now())
			s.sess.emitBytes(0, added)
		}
	} else if seq == s.nextReadSeq {
		s.nextReadSeq++
	}

	if s.hasFIN && s.nextReadSeq >= s.finSeq {
		s.rEOF = true
	}

	maxSeq := s.computeMaxAllowedSeqLocked()
	if maxSeq > s.lastSentMaxSeq && maxSeq-s.lastSentMaxSeq >= 256 {
		s.lastSentMaxSeq = maxSeq
		winFrame = encodeFrameStreamWin(s.id, maxSeq)
	}
	s.rcond.Broadcast()
	s.mu.Unlock()

	if winFrame != nil {
		s.sess.enqueueReliableFrame(winFrame)
	}
}

func (s *RTCStream) collectAccountedSeqsLocked() (uint32, []uint32) {
	base := s.nextReadSeq
	if len(s.reorderBuf) == 0 {
		return base, nil
	}
	extra := make([]uint32, 0, len(s.reorderBuf))
	for seq := range s.reorderBuf {
		extra = append(extra, seq)
	}
	return base, extra
}

func (s *RTCStream) deliverFIN(finalSeq uint32) {
	var baseSeq uint32
	var extraSeqs []uint32
	var rxAcc int64
	s.mu.Lock()
	if !s.hasFIN {
		s.hasFIN = true
		s.finSeq = finalSeq
	}
	if s.nextReadSeq >= s.finSeq {
		s.rEOF = true
	}
	bothDone := s.rEOF && s.wClosed && s.sendBufLenLocked() == 0 && !s.finQueued
	if bothDone {
		baseSeq, extraSeqs = s.collectAccountedSeqsLocked()
		rxAcc = s.rxAccountedBytes
		s.sess.closedIDs.addWithAcct(s.id, baseSeq, extraSeqs, rxAcc, false)
	}
	s.rcond.Broadcast()
	s.mu.Unlock()
	if bothDone {
		s.sess.removeStreamFromMaps(s.id)
	}
}

func (s *RTCStream) deliverRST() {
	s.abortWithOptions(ErrStreamReset, false, true)
}

func (s *RTCStream) deliverRSTFinal(finalWireBytes uint64) {
	s.writeDone.Store(true)
	s.mu.Lock()
	if s.finalReconciled {
		s.mu.Unlock()
		return
	}
	s.finalReconciled = true
	if s.aborted == nil {
		s.aborted = ErrStreamReset
	}
	s.rEOF = true
	wasWClosed := s.wClosed
	s.wClosed = true
	discardQueued := s.sendBufLenLocked()
	s.sendBuf = nil
	s.sendBufOff = 0
	s.finQueued = false
	s.rstQueued = false
	ownFinalWire := s.txWireBytes
	needPrune := !s.resetSent && (ownFinalWire > 0 || !wasWClosed)
	if needPrune {
		s.resetSent = true
	}
	baseSeq, extraSeqs := s.collectAccountedSeqsLocked()
	unread := s.reorderBytes
	if !s.readyReconciled {
		unread += len(s.readyBuf) - s.readyOff
		s.readyReconciled = true
	}
	s.reorderBuf = nil
	s.reorderBytes = 0

	delta := int64(finalWireBytes) - s.rxAccountedBytes
	if delta < 0 {
		delta = 0
	}
	s.rxAccountedBytes += delta
	rxAcc := s.rxAccountedBytes
	s.sess.closedIDs.addWithAcct(s.id, baseSeq, extraSeqs, rxAcc, true)
	s.rcond.Broadcast()
	s.wcond.Broadcast()
	s.mu.Unlock()

	if discardQueued > 0 {
		s.sess.releaseQueuedTxBytes(discardQueued)
	}
	if unread > 0 || delta > 0 {
		s.sess.accountStreamWindow(unread, int(delta))
	}
	s.sess.winCond.Broadcast()
	if needPrune {
		s.sess.pruneStreamRetransmits(s.id)
		if s.sess.flowAcctV2.Load() {
			s.sess.enqueueReliableFrame(encodeFrameStreamRSTFinal(s.id, ownFinalWire))
		}
	}
	if s.closed.CompareAndSwap(false, true) {
		s.sess.decStreams()
	}
	s.sess.removeStreamFromMaps(s.id)
}

func (s *RTCStream) updatePeerMaxSeq(maxAllowed uint32) {
	var hasPending bool
	var bumped bool
	var add uint64
	if s.sess != nil {
		rem := s.sess.peerSessMax.Load() - s.sess.txStreamBytes.Load()
		add = uint64(computeStreamSessBudget(rem, s.sess.NumStreams()))
	} else {
		add = uint64(minStreamSessBudget())
	}
	s.mu.Lock()
	if maxAllowed > s.peerMaxSeq {
		s.peerMaxSeq = maxAllowed
		bumped = true
		if newLimit := s.txWireBytes + add; newLimit > s.sessWinLimit {
			s.sessWinLimit = newLimit
		}
	}
	if bumped {
		hasPending = s.aborted == nil && (s.sendBufLenLocked() > 0 || s.finQueued || s.rstQueued)
		s.wcond.Broadcast()
	}
	s.mu.Unlock()
	if bumped {
		if hasPending {
			s.sess.markStreamSendable(s)
		} else {
			s.sess.kickSend()
		}
	}
}

func (s *RTCStream) abort(err error, sendRST bool) {
	s.abortWithOptions(err, sendRST, false)
}

func (s *RTCStream) abortWithOptions(err error, sendRST, preserveReady bool) {
	if err == nil {
		err = ErrStreamClosed
	}
	s.writeDone.Store(true)
	s.mu.Lock()
	if s.aborted == nil {
		s.aborted = err
	}
	discardQueued := s.sendBufLenLocked()
	s.sendBuf = nil
	s.sendBufOff = 0
	s.finQueued = false
	s.rstQueued = false
	emitRST := sendRST && !s.resetSent
	if emitRST {
		s.resetSent = true
	}
	finalWire := s.txWireBytes
	baseSeq, extraSeqs := s.collectAccountedSeqsLocked()
	unread := s.reorderBytes
	if !s.readyReconciled {
		unread += len(s.readyBuf) - s.readyOff
		if preserveReady {
			s.readyReconciled = true
		}
	}
	if !preserveReady {
		s.readyBuf = nil
		s.readyOff = 0
	}
	s.reorderBuf = nil
	s.reorderBytes = 0
	if unread > 0 {
		s.rxAccountedBytes += int64(unread)
	}
	rxAcc := s.rxAccountedBytes
	reconciled := s.finalReconciled
	s.sess.closedIDs.addWithAcct(s.id, baseSeq, extraSeqs, rxAcc, reconciled)
	s.rcond.Broadcast()
	s.wcond.Broadcast()
	s.mu.Unlock()

	if discardQueued > 0 {
		s.sess.releaseQueuedTxBytes(discardQueued)
	}
	if unread > 0 {
		s.sess.onStreamBytesConsumed(unread)
	}
	s.sess.winCond.Broadcast()
	if emitRST {
		s.sess.pruneStreamRetransmits(s.id)
		if s.sess.flowAcctV2.Load() {
			s.sess.enqueueReliableFrame(encodeFrameStreamRSTFinal(s.id, finalWire))
		} else {
			s.sess.enqueueReliableFrame(encodeFrameStreamRST(s.id))
		}
	}
	if s.closed.CompareAndSwap(false, true) {
		s.sess.decStreams()
	}
	s.sess.removeStreamFromMaps(s.id)
}

// WaitRead blocks without holding a copy buffer until Read can make progress.
func (s *RTCStream) WaitRead() bool {
	s.mu.Lock()
	for s.readyOff >= len(s.readyBuf) && s.aborted == nil && !s.rEOF {
		s.rcond.Wait()
	}
	s.mu.Unlock()
	return true
}

// Read reads contiguous in-order stream bytes.
func (s *RTCStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	for s.readyOff >= len(s.readyBuf) {
		if s.aborted != nil {
			err := s.aborted
			s.mu.Unlock()
			return 0, err
		}
		if s.rEOF {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.rcond.Wait()
	}

	n := copy(p, s.readyBuf[s.readyOff:])
	s.readyOff += n
	if s.readyOff >= len(s.readyBuf) {
		if cap(s.readyBuf) > 128*1024 && IsLowMemMode() {
			s.readyBuf = nil
		} else {
			s.readyBuf = s.readyBuf[:0]
		}
		s.readyOff = 0
	}

	if s.readyReconciled {
		s.mu.Unlock()
		return n, nil
	}

	s.consumedBytes += n
	s.winConsumed += n
	if n > 0 {
		s.rxAccountedBytes += int64(n)
	}

	var winFrame []byte
	step := s.curWinBytes / 4
	if step < streamWindowStepMin {
		step = streamWindowStepMin
	}
	if step > 512*1024 {
		step = 512 * 1024
	}
	if s.consumedBytes >= step {
		s.consumedBytes = 0
		maxWin := EffectiveMaxStreamWindow()
		now := time.Now().UnixNano()
		if s.curWinBytes < maxWin && s.winConsumed >= s.curWinBytes/2 {
			if now-s.lastWinCheck <= int64(streamWinCheckDur) {
				s.curWinBytes *= 2
				if s.curWinBytes > maxWin {
					s.curWinBytes = maxWin
				}
			}
			s.winConsumed = 0
			s.lastWinCheck = now
		} else if now-s.lastWinCheck > int64(streamWinCheckDur) {
			s.winConsumed = 0
			s.lastWinCheck = now
		}
		maxSeq := s.computeMaxAllowedSeqLocked()
		if maxSeq > s.lastSentMaxSeq {
			s.lastSentMaxSeq = maxSeq
			winFrame = encodeFrameStreamWin(s.id, maxSeq)
		}
	}
	s.mu.Unlock()

	if n > 0 {
		s.sess.onStreamBytesConsumed(n)
	}
	if winFrame != nil {
		s.sess.enqueueReliableFrame(winFrame)
	}
	return n, nil
}

// Write buffers raw stream bytes subject to per-stream and session-level flow control;
// sendLoop dynamically slices FrameStreamData chunks to match each packet's FrameBudget.
func (s *RTCStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for len(p) > 0 {
		if err := s.sess.waitSessionSendBudget(&s.writeDone); err != nil {
			return total, err
		}
		s.mu.Lock()
		for s.aborted == nil && !s.wClosed {
			maxBuf := s.maxSendBufBytesLocked()
			if maxBuf > 0 && s.sendBufLenLocked() < maxBuf {
				break
			}
			s.wcond.Wait()
		}
		if s.aborted != nil {
			err := s.aborted
			s.mu.Unlock()
			return total, err
		}
		if s.wClosed {
			s.mu.Unlock()
			return total, ErrStreamClosed
		}

		room := s.maxSendBufBytesLocked() - s.sendBufLenLocked()
		if room > streamWriteBatchBytes {
			room = streamWriteBatchBytes
		}
		n := len(p)
		if n > room {
			n = room
		}
		if s.sendBufOff > 0 && s.sendBufOff == len(s.sendBuf) {
			s.sendBuf = s.sendBuf[:0]
			s.sendBufOff = 0
		}
		s.sendBuf = append(s.sendBuf, p[:n]...)
		p = p[n:]
		s.mu.Unlock()

		total += n
		if n > 0 {
			s.sess.txQueuedBytes.Add(int64(n))
			s.sess.recordTraffic(n, time.Now())
		}
		s.Up.Add(uint64(n))
		s.sess.UpBytes.Add(uint64(n))
		s.sess.emitBytes(n, 0)
		s.sess.markStreamSendable(s)
	}
	return total, nil
}

// popSendFrame slices at most one outgoing reliable frame dynamically matching budget <= maxLen.
// When allowData is false, buffered bytes are withheld for session flow-control while FIN stays unblocked.
func (s *RTCStream) popSendFrame(maxLen int, allowData bool) (frame []byte, dataLen int, needPad bool, more bool, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aborted != nil {
		return nil, 0, false, false, false
	}
	queued := s.sendBufLenLocked()
	if queued > 0 {
		if !allowData {
			return nil, 0, false, true, false
		}
		if s.nextSendSeq >= s.peerMaxSeq {
			return nil, 0, false, false, false
		}
		guardActive := s.sess != nil && s.sess.isSessWinTight()
		if guardActive && s.txWireBytes >= s.sessWinLimit {
			s.sess.sessStarvePaused.Store(true)
			return nil, 0, false, false, false
		}
		avail := maxLen - streamDataHdrLen
		if avail <= 0 || (queued > avail && avail < minStreamSplitChunk) {
			return nil, 0, false, true, false
		}
		n := queued
		if n > avail {
			n = avail
		}
		if s.nextSendSeq < 6 && queued > avail-48 && avail > 256 {
			n = avail - 48
		}
		seq := s.nextSendSeq
		s.nextSendSeq++
		fr := encodeFrameStreamData(s.id, seq, s.sendBuf[s.sendBufOff:s.sendBufOff+n])
		s.sendBufOff += n
		s.txWireBytes += uint64(n)
		rem := len(s.sendBuf) - s.sendBufOff
		if rem == 0 {
			if cap(s.sendBuf) > 128*1024 {
				s.sendBuf = nil
			} else {
				s.sendBuf = s.sendBuf[:0]
			}
			s.sendBufOff = 0
		} else if s.sendBufOff >= 64*1024 && s.sendBufOff*2 >= len(s.sendBuf) {
			copy(s.sendBuf, s.sendBuf[s.sendBufOff:])
			s.sendBuf = s.sendBuf[:rem]
			s.sendBufOff = 0
		}
		if rem == 0 || rem < s.maxSendBufBytesLocked() {
			s.wcond.Broadcast()
		}
		hasBudget := !guardActive || s.txWireBytes < s.sessWinLimit
		if !hasBudget && rem > 0 {
			s.sess.sessStarvePaused.Store(true)
		}
		more = (rem > 0 && s.nextSendSeq < s.peerMaxSeq && hasBudget) || (rem == 0 && (s.finQueued || s.rstQueued))
		return fr, n, seq < 6, more, true
	}
	if s.finQueued {
		fin := encodeFrameStreamFIN(s.id, s.nextSendSeq)
		if len(fin) > maxLen {
			return nil, 0, false, true, false
		}
		s.finQueued = false
		if s.closed.Load() && s.rEOF {
			go s.sess.removeStreamFromMaps(s.id)
		}
		return fin, 0, false, false, true
	}
	if s.rstQueued {
		var rst []byte
		if s.sess.flowAcctV2.Load() {
			rst = encodeFrameStreamRSTFinal(s.id, s.txWireBytes)
		} else {
			rst = encodeFrameStreamRST(s.id)
		}
		if len(rst) > maxLen {
			return nil, 0, false, true, false
		}
		s.rstQueued = false
		s.resetSent = true
		if s.closed.Load() && s.rEOF {
			go s.sess.removeStreamFromMaps(s.id)
		}
		return rst, 0, false, false, true
	}
	return nil, 0, false, false, false
}

// Cut schedules an RST (or RSTFinal) strictly after any previously buffered outgoing bytes.
func (s *RTCStream) Cut() error {
	s.writeDone.Store(true)
	s.sess.winCond.Broadcast()
	s.mu.Lock()
	if s.aborted != nil || s.wClosed || s.resetSent {
		s.mu.Unlock()
		return nil
	}
	s.wClosed = true
	s.rstQueued = true
	s.wcond.Broadcast()
	s.mu.Unlock()
	s.sess.markStreamSendable(s)
	return nil
}

// CloseWrite half-closes outgoing writes and schedules FrameStreamFIN after all pending chunks.
func (s *RTCStream) CloseWrite() error {
	s.writeDone.Store(true)
	s.sess.winCond.Broadcast()
	s.mu.Lock()
	if s.wClosed {
		s.mu.Unlock()
		return nil
	}
	s.wClosed = true
	s.finQueued = true
	s.wcond.Broadcast()
	s.mu.Unlock()
	s.sess.markStreamSendable(s)
	return nil
}

// Close cleanly shuts down the stream; sends RST only if neither EOF nor graceful CloseWrite occurred.
func (s *RTCStream) Close() error {
	var sendRST bool
	s.closeOnce.Do(func() {
		s.writeDone.Store(true)
		var unread int
		var baseSeq uint32
		var extraSeqs []uint32
		var finalWire uint64
		var rxAcc int64
		var reconciled bool
		var keepForWin bool
		s.mu.Lock()
		hadEOF := s.rEOF
		wasWClosed := s.wClosed
		alreadyAborted := s.aborted != nil
		cutQueued := s.rstQueued
		discardQueued := 0
		if !s.wClosed {
			s.wClosed = true
			s.finQueued = true
		}
		if !alreadyAborted {
			baseSeq, extraSeqs = s.collectAccountedSeqsLocked()
			unread = s.reorderBytes
			if !s.readyReconciled {
				unread += len(s.readyBuf) - s.readyOff
			}
			s.readyBuf = nil
			s.readyOff = 0
			s.reorderBuf = nil
			s.reorderBytes = 0
			if unread > 0 {
				s.rxAccountedBytes += int64(unread)
			}
			if !hadEOF {
				s.rEOF = true
				if !wasWClosed && !s.resetSent && !cutQueued {
					sendRST = true
					s.resetSent = true
					discardQueued = s.sendBufLenLocked()
					s.sendBuf = nil
					s.sendBufOff = 0
					s.finQueued = false
				}
			} else if s.hasFIN && s.nextReadSeq >= s.finSeq {
				s.finalReconciled = true
			}
		} else {
			baseSeq = s.nextReadSeq
			s.readyBuf = nil
			s.readyOff = 0
		}
		finalWire = s.txWireBytes
		rxAcc = s.rxAccountedBytes
		reconciled = s.finalReconciled
		keepForWin = !sendRST && !alreadyAborted && (s.sendBufLenLocked() > 0 || s.finQueued || s.rstQueued)
		s.sess.closedIDs.addWithAcct(s.id, baseSeq, extraSeqs, rxAcc, reconciled)
		s.rcond.Broadcast()
		s.wcond.Broadcast()
		s.mu.Unlock()

		if discardQueued > 0 {
			s.sess.releaseQueuedTxBytes(discardQueued)
		}
		if unread > 0 {
			s.sess.onStreamBytesConsumed(unread)
		}
		s.sess.winCond.Broadcast()
		if sendRST {
			s.sess.pruneStreamRetransmits(s.id)
			if s.sess.flowAcctV2.Load() {
				s.sess.enqueueReliableFrame(encodeFrameStreamRSTFinal(s.id, finalWire))
			} else {
				s.sess.enqueueReliableFrame(encodeFrameStreamRST(s.id))
			}
		} else {
			s.sess.markStreamSendable(s)
		}
		if s.closed.CompareAndSwap(false, true) {
			s.sess.decStreams()
		}
		if !keepForWin {
			s.sess.removeStreamFromMaps(s.id)
		}
	})
	return nil
}

type udpReassemblyEntry struct {
	total     int
	received  int
	parts     [][]byte
	createdAt time.Time
}

// RTCUDPAssoc implements `gft.UDPAssociation` over Kestrel-RTC datagrams with <=16-frag
// reassembly and automatic dedicated reliable stream fallback for >16KB datagrams.
type RTCUDPAssoc struct {
	sess      *RTCSession
	id        uint16
	recvCh    chan UDPPacket
	done      chan struct{}
	closeOnce sync.Once
}

func (u *RTCUDPAssoc) ID() uint16             { return u.id }
func (u *RTCUDPAssoc) Recv() <-chan UDPPacket { return u.recvCh }
func (u *RTCUDPAssoc) Done() <-chan struct{}  { return u.done }

func (u *RTCUDPAssoc) push(pkt UDPPacket) {
	select {
	case <-u.done:
		return
	default:
	}
	select {
	case u.recvCh <- pkt:
	default:
	}
}

// SendTo transmits a UDP datagram (single frame, up to 16-fragment frame, or stream fallback if >16KB).
func (u *RTCUDPAssoc) SendTo(target string, data []byte) error {
	select {
	case <-u.done:
		return ErrStreamClosed
	default:
	}
	return u.sess.sendUDPPacket(u.id, target, data)
}

// CloseLocal closes local notification channels without sending FrameUDPClose to remote peer.
func (u *RTCUDPAssoc) CloseLocal() {
	u.closeOnce.Do(func() {
		close(u.done)
	})
}

// Close closes the UDP association and notifies the peer via FrameUDPClose.
func (u *RTCUDPAssoc) Close() error {
	u.closeOnce.Do(func() {
		close(u.done)
		u.sess.mu.Lock()
		delete(u.sess.udps, u.id)
		u.sess.mu.Unlock()
		u.sess.enqueueCtrlFrame(encodeFrameUDPClose(u.id))
	})
	return nil
}

// Ensure compile-time match with standard UDP packet handling
var _ = mrand.IntN
