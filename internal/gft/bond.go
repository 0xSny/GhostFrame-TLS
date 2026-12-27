package gft

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bondChunkSize          = 32 * 1024        // 32 KB striping chunk across pooled TCP sessions
	bondInitWindow         = 8 * 1024 * 1024  // 8 MB initial bonded stream window
	bondMaxWindow          = 16 * 1024 * 1024 // 16 MB max dynamic bonded window
	bondMaxNackCount       = 8                // max contiguous missing chunks requested per CmdBondNack
	bondRetransmitMaxCap   = 512              // hard per-stream unacked chunk cache cap (16 MB max)
	bondGapTimerInit       = 120 * time.Millisecond
	bondGapTimerBackoff    = 180 * time.Millisecond
	bondNackMinCooldownNs  = int64(180 * time.Millisecond)
	bondPenaltyDur         = 600 * time.Millisecond
	bondDelayedAckDur      = 150 * time.Millisecond
	bondTailCheckInterval  = 1500 * time.Millisecond
	bondTailMaxRetries     = 3
	bondTailWatchMaxAge    = 20 * time.Second
	bondNackMaxGapAge      = 12 * time.Second
	bondNackMaxShift       = 4
	bondFastNackReorderMin = 16
	bondNackQueueCap       = 64
	bondBulkStreamMinBytes = 256 * 1024
	bondBulkActiveWindow   = 3 * time.Second
)

var bondChunkPool = sync.Pool{
	New: func() any {
		b := make([]byte, bondChunkSize)
		return &b
	},
}

func getBondChunk(n int) (*[]byte, []byte) {
	if n <= bondChunkSize {
		bp := bondChunkPool.Get().(*[]byte)
		return bp, (*bp)[:n]
	}
	b := make([]byte, n)
	return nil, b
}

func putBondChunk(bp *[]byte) {
	if bp != nil {
		bondChunkPool.Put(bp)
	}
}

type bondBufEntry struct {
	bp *[]byte
	b  []byte
}

type sentBondChunk struct {
	bp         *[]byte
	b          []byte
	sess       *Session
	lastNackNs int64
	sentAtNs   int64
	retries    uint8
}

func effectiveBondInitWindow() int {
	if IsLowMemMode() {
		return 2 * 1024 * 1024
	}
	return bondInitWindow
}

func effectiveBondMaxWindow() int {
	if IsLowMemMode() {
		return 4 * 1024 * 1024
	}
	return bondMaxWindow
}

// BondOpenHandler is invoked when a remote client opens a Multi-TCP BondedStream.
type BondOpenHandler func(s DataStream, target string, first []byte)

type bondNackReq struct {
	bs       *BondedStream
	seqStart uint32
	count    uint32
}

// BondGroup coordinates multi-TCP stream striping across all active gft.Session
// sockets belonging to a single ClientID / SessionPool. Each stream stripes ordered
// 32KB chunks across non-stalled TCP sockets to bypass single-flow CWND limits.
type BondGroup struct {
	mu             sync.Mutex
	closed         bool
	sessions       []*Session
	streams        map[uint64]*BondedStream
	linger         map[uint64]*BondedStream
	recentlyClosed map[uint64]struct{}
	closedRing     []uint64
	onOpen         BondOpenHandler
	rr             atomic.Uint64

	cachedRTTMs   atomic.Int64
	observedRTTMs atomic.Int64

	nackCh        chan bondNackReq
	nackDone      chan struct{}
	nackStartOnce sync.Once
	nackCloseOnce sync.Once
}

// NewBondGroup creates a BondGroup (server passes onOpen handler; client passes nil).
func NewBondGroup(onOpen BondOpenHandler) *BondGroup {
	return &BondGroup{
		streams:        make(map[uint64]*BondedStream),
		linger:         make(map[uint64]*BondedStream),
		recentlyClosed: make(map[uint64]struct{}),
		onOpen:         onOpen,
		nackCh:         make(chan bondNackReq, bondNackQueueCap),
		nackDone:       make(chan struct{}),
	}
}

// SetRTTMs records the latest pool-measured RTT (ms) lock-free for NACK timing adaptation.
func (g *BondGroup) SetRTTMs(ms int64) {
	if g == nil || ms <= 0 {
		return
	}
	if ms > 2000 {
		ms = 2000
	}
	g.cachedRTTMs.Store(ms)
}

func (g *BondGroup) recordObservedRTTMs(sampleMs int64) {
	if g == nil || sampleMs <= 0 {
		return
	}
	if sampleMs < 5 {
		sampleMs = 5
	} else if sampleMs > 1000 {
		sampleMs = 1000
	}
	for {
		prev := g.observedRTTMs.Load()
		var next int64
		if prev == 0 {
			next = sampleMs
		} else if sampleMs < prev {
			next = (prev*3 + sampleMs) / 4
		} else {
			next = (prev*15 + sampleMs) / 16
		}
		if g.observedRTTMs.CompareAndSwap(prev, next) {
			return
		}
	}
}

func (g *BondGroup) effectiveRTTMs() int64 {
	if g == nil {
		return 0
	}
	if r := g.cachedRTTMs.Load(); r > 0 {
		return r
	}
	return g.observedRTTMs.Load()
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

func (g *BondGroup) nackTimings() (gapInit, gapBackoff, clientCooldown, serverCooldown time.Duration) {
	rtt := g.effectiveRTTMs()
	if rtt <= 0 {
		return bondGapTimerInit, bondGapTimerBackoff, time.Duration(bondNackMinCooldownNs), 220 * time.Millisecond
	}
	rttDur := time.Duration(rtt) * time.Millisecond
	gapInit = clampDuration(rttDur+40*time.Millisecond, 120*time.Millisecond, 450*time.Millisecond)
	gapBackoff = clampDuration(rttDur+80*time.Millisecond, 180*time.Millisecond, 600*time.Millisecond)
	clientCooldown = clampDuration(rttDur+60*time.Millisecond, 180*time.Millisecond, 600*time.Millisecond)
	serverCooldown = clampDuration(rttDur+80*time.Millisecond, 220*time.Millisecond, 800*time.Millisecond)
	return gapInit, gapBackoff, clientCooldown, serverCooldown
}

func (g *BondGroup) enqueueNack(bs *BondedStream, seqStart, count uint32) {
	if g == nil || bs == nil || g.isClosed() {
		return
	}
	g.nackStartOnce.Do(func() {
		go g.nackWorker()
	})
	select {
	case <-g.nackDone:
		return
	case g.nackCh <- bondNackReq{bs: bs, seqStart: seqStart, count: count}:
	default:
		// Drop excess NACK bursts instead of blocking Session.Run().
	}
}

func (g *BondGroup) nackWorker() {
	for {
		select {
		case <-g.nackDone:
			return
		case req := <-g.nackCh:
			if req.bs != nil {
				req.bs.handleNack(req.seqStart, req.count)
			}
		}
	}
}

func (g *BondGroup) canPenalizeSession(target *Session, nowNs int64) bool {
	if g == nil || target == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	total := 0
	otherHealthy := 0
	for _, s := range g.sessions {
		if s == nil || s.draining.Load() {
			continue
		}
		select {
		case <-s.Done():
			continue
		default:
		}
		total++
		if s != target && !s.BondPenaltyActive(nowNs) {
			otherHealthy++
		}
	}
	return otherHealthy >= 1 && otherHealthy*2 >= total
}

// ActiveBulkStreams returns the count of active bonded streams that have transferred
// at least 256 KB and seen activity within the last 3 seconds.
func (g *BondGroup) ActiveBulkStreams() int {
	if g == nil {
		return 0
	}
	nowNs := time.Now().UnixNano()
	cutoff := nowNs - int64(bondBulkActiveWindow)
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, bs := range g.streams {
		if bs == nil {
			continue
		}
		if bs.Up.Load()+bs.Down.Load() >= bondBulkStreamMinBytes && bs.lastActiveNs.Load() >= cutoff {
			n++
		}
	}
	return n
}

// AddSession registers s as an available carrier socket for this BondGroup.
func (g *BondGroup) AddSession(s *Session) {
	if g == nil || s == nil {
		return
	}
	s.SetBondHandler(g.HandleFrame)
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	for _, cur := range g.sessions {
		if cur == s {
			g.mu.Unlock()
			return
		}
	}
	g.sessions = append(g.sessions, s)
	g.mu.Unlock()
}

// NumSessions returns the number of active carrier sessions in this BondGroup.
func (g *BondGroup) NumSessions() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	n := len(g.sessions)
	g.mu.Unlock()
	return n
}

// IsClosed reports whether CloseAll has been called on this BondGroup.
func (g *BondGroup) IsClosed() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	c := g.closed
	g.mu.Unlock()
	return c
}

func (g *BondGroup) isClosed() bool {
	return g.IsClosed()
}

// RemoveSession removes s from active carriers and returns the remaining count.
// When closeOnEmpty is true and no carriers remain, all open bonded streams abort cleanly.
func (g *BondGroup) RemoveSession(s *Session, closeOnEmpty bool) int {
	if g == nil || s == nil {
		return 0
	}
	g.mu.Lock()
	kept := g.sessions[:0]
	for _, cur := range g.sessions {
		if cur != s {
			kept = append(kept, cur)
		}
	}
	g.sessions = kept
	rem := len(kept)
	var toAbort []*BondedStream
	var affected []*BondedStream
	if rem == 0 && closeOnEmpty && len(g.streams) > 0 {
		toAbort = make([]*BondedStream, 0, len(g.streams))
		for id, bs := range g.streams {
			delete(g.streams, id)
			toAbort = append(toAbort, bs)
		}
	} else if rem > 0 && (len(g.streams) > 0 || len(g.linger) > 0) {
		affected = make([]*BondedStream, 0, len(g.streams)+len(g.linger))
		for _, bs := range g.streams {
			affected = append(affected, bs)
		}
		for _, bs := range g.linger {
			affected = append(affected, bs)
		}
	}
	g.mu.Unlock()
	for _, bs := range toAbort {
		bs.abort(ErrSessionClosed)
	}
	if len(affected) > 0 {
		go g.retransmitForRemovedSession(s, affected)
	}
	return rem
}

func (g *BondGroup) retransmitForRemovedSession(dead *Session, streams []*BondedStream) {
	if g == nil || dead == nil || len(streams) == 0 {
		return
	}
	fb := GetBuf()
	defer PutBuf(fb)
	frameBuf := *fb

	type resendItem struct {
		seq uint32
		bp  *[]byte
		b   []byte
	}

	for _, bs := range streams {
		if bs == nil {
			continue
		}
		var openPl []byte
		var items []resendItem
		var resendFin bool
		var finalSeq uint32

		bs.mu.Lock()
		if bs.aborted != nil {
			bs.mu.Unlock()
			continue
		}
		if bs.openSess == dead && len(bs.openPayload) > 0 {
			openPl = append([]byte(nil), bs.openPayload...)
		}
		if len(bs.sentChunks) > 0 {
			seqs := make([]uint32, 0, len(bs.sentChunks))
			for seq, sc := range bs.sentChunks {
				if sc.sess == dead {
					seqs = append(seqs, seq)
				}
			}
			if len(seqs) > 0 {
				sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
				items = make([]resendItem, 0, len(seqs))
				for _, seq := range seqs {
					sc := bs.sentChunks[seq]
					cbp, cp := getBondChunk(len(sc.b))
					copy(cp, sc.b)
					items = append(items, resendItem{seq: seq, bp: cbp, b: cp})
				}
			}
		}
		if bs.wClosed && bs.finSess == dead {
			resendFin = true
			finalSeq = bs.sendSeq
		}
		bs.mu.Unlock()

		if len(openPl) > 0 {
			if alt := g.pickSendSession(dead); alt != nil {
				if err := alt.writeFrame(CmdBondOpen, 0, 0, openPl, 0); err == nil {
					bs.mu.Lock()
					if bs.aborted == nil && bs.openSess == dead {
						bs.openSess = alt
					}
					bs.mu.Unlock()
				}
			}
		}

		for _, it := range items {
			alt := g.pickSendSession(dead)
			if alt != nil {
				binary.BigEndian.PutUint64(frameBuf[:8], bs.id)
				binary.BigEndian.PutUint32(frameBuf[8:12], it.seq)
				copy(frameBuf[12:], it.b)
				pl := frameBuf[:12+len(it.b)]
				usedSess := alt
				if err := alt.writeFrame(CmdBondData, 0, 0, pl, int64(it.seq)+1); err != nil {
					usedSess = nil
					if alt2 := g.pickSendSession(alt); alt2 != nil && alt2 != dead {
						if alt2.writeFrame(CmdBondData, 0, 0, pl, int64(it.seq)+1) == nil {
							usedSess = alt2
						}
					}
				}
				if usedSess != nil {
					nowNs := time.Now().UnixNano()
					bs.mu.Lock()
					if bs.aborted == nil {
						if sc, ok := bs.sentChunks[it.seq]; ok && sc.sess == dead {
							sc.sess = usedSess
							sc.sentAtNs = nowNs
							bs.sentChunks[it.seq] = sc
						}
					}
					bs.mu.Unlock()
				}
			}
			putBondChunk(it.bp)
		}

		if resendFin {
			if usedSess, err := g.sendControlWithSess(nil, CmdBondClose, CloseFIN, bs.id, finalSeq); err == nil && usedSess != nil {
				bs.mu.Lock()
				if bs.finSess == dead {
					bs.finSess = usedSess
				}
				bs.mu.Unlock()
			}
		}
	}
}

// CloseAll aborts all open bonded streams in this group.
func (g *BondGroup) CloseAll(err error) {
	if g == nil {
		return
	}
	if err == nil {
		err = ErrSessionClosed
	}
	g.nackCloseOnce.Do(func() {
		if g.nackDone != nil {
			close(g.nackDone)
		}
	})
	g.mu.Lock()
	g.closed = true
	toAbort := make([]*BondedStream, 0, len(g.streams)+len(g.linger))
	for id, bs := range g.streams {
		delete(g.streams, id)
		if bs.orphanTimer != nil {
			bs.orphanTimer.Stop()
			bs.orphanTimer = nil
		}
		toAbort = append(toAbort, bs)
	}
	for id, bs := range g.linger {
		delete(g.linger, id)
		toAbort = append(toAbort, bs)
	}
	g.sessions = nil
	g.mu.Unlock()
	for _, bs := range toAbort {
		bs.abort(err)
	}
}

// NumStreams returns the number of active bonded streams.
func (g *BondGroup) NumStreams() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	n := len(g.streams)
	g.mu.Unlock()
	return n
}

// pickSendSession picks a live, non-draining carrier session scored by:
// - active write stall duration & queued PendingWriteBytes (detects TCP_NOTSENT_LOWAT backpressure)
// - recent CmdBondNack blame penalty (avoids slow/blackholed TCP streams)
// - live per-session RTT
// Healthy, unblocked fast sessions share traffic round-robin.
func (g *BondGroup) pickSendSession(exclude *Session) *Session {
	g.mu.Lock()
	n := len(g.sessions)
	if n == 0 {
		g.mu.Unlock()
		return nil
	}
	snap := make([]*Session, n)
	copy(snap, g.sessions)
	g.mu.Unlock()

	nowNs := time.Now().UnixNano()
	start := int(g.rr.Add(1)-1) % len(snap)

	var minHealthyRTT int64
	for _, s := range snap {
		if s == nil || s == exclude || s.draining.Load() || s.BondPenaltyActive(nowNs) {
			continue
		}
		select {
		case <-s.Done():
			continue
		default:
		}
		if r := s.LastRTTMs(); r > 0 && (minHealthyRTT == 0 || r < minHealthyRTT) {
			minHealthyRTT = r
		}
	}
	if minHealthyRTT > 0 {
		g.SetRTTMs(minHealthyRTT)
	}

	var best *Session
	var bestScore int64 = 1<<62 - 1

	for i := 0; i < len(snap); i++ {
		s := snap[(start+i)%len(snap)]
		if s == nil || s == exclude || s.draining.Load() {
			continue
		}
		select {
		case <-s.Done():
			continue
		default:
		}

		pend := s.PendingWriteBytes()
		stallMs := s.WriteStallMs()
		rtt := s.LastRTTMs()
		penalized := s.BondPenaltyActive(nowNs)

		// Fast path: healthy, zero-backlog, unpenalized session whose RTT is near pool best.
		if pend == 0 && stallMs == 0 && !penalized {
			if minHealthyRTT == 0 || rtt == 0 || rtt <= minHealthyRTT*2+40 {
				return s
			}
		}

		score := (pend / 1024) + stallMs*16
		if rtt > 0 {
			score += rtt
		}
		if penalized {
			score += 50_000
		}
		if score < bestScore {
			bestScore = score
			best = s
		}
	}
	return best
}

func (g *BondGroup) getStream(bondID uint64) *BondedStream {
	g.mu.Lock()
	bs := g.streams[bondID]
	if bs == nil {
		bs = g.linger[bondID]
	}
	g.mu.Unlock()
	return bs
}

func (g *BondGroup) retireOrLingerStream(bs *BondedStream) {
	if bs == nil {
		return
	}
	bs.mu.Lock()
	keep := bs.aborted == nil && len(bs.sentChunks) > 0 && bs.ackedSeq < bs.sendSeq
	if keep {
		bs.lingering = true
		if bs.lingerTimer == nil {
			bs.lingerTimer = time.AfterFunc(4*time.Second, func() {
				g.finishLinger(bs.id, bs)
			})
		}
	}
	bs.mu.Unlock()

	if !keep {
		bs.mu.Lock()
		bs.freeSentLocked()
		bs.mu.Unlock()
		g.removeStream(bs.id)
		return
	}

	g.mu.Lock()
	if cur := g.streams[bs.id]; cur == bs {
		delete(g.streams, bs.id)
		if cur.orphanTimer != nil {
			cur.orphanTimer.Stop()
			cur.orphanTimer = nil
		}
		g.linger[bs.id] = bs
	}
	g.mu.Unlock()
}

func (g *BondGroup) finishLinger(bondID uint64, expect *BondedStream) {
	g.mu.Lock()
	cur := g.linger[bondID]
	if cur != expect {
		g.mu.Unlock()
		return
	}
	delete(g.linger, bondID)
	g.mu.Unlock()

	expect.mu.Lock()
	if expect.lingerTimer != nil {
		expect.lingerTimer.Stop()
		expect.lingerTimer = nil
	}
	expect.stopAckTimerLocked()
	expect.stopTailTimerLocked()
	expect.freeSentLocked()
	expect.mu.Unlock()
	g.removeStreamIf(bondID, expect)
}

func (g *BondGroup) recordClosedLocked(bondID uint64) {
	if _, exists := g.recentlyClosed[bondID]; !exists {
		if len(g.closedRing) >= 4096 {
			evict := g.closedRing[0]
			g.closedRing = g.closedRing[1:]
			delete(g.recentlyClosed, evict)
		}
		g.closedRing = append(g.closedRing, bondID)
		g.recentlyClosed[bondID] = struct{}{}
	}
}

func (g *BondGroup) removeStream(bondID uint64) {
	g.removeStreamIf(bondID, nil)
}

func (g *BondGroup) removeStreamIf(bondID uint64, expect *BondedStream) {
	var abortOrphan *BondedStream
	g.mu.Lock()
	cur := g.streams[bondID]
	if cur != nil && (expect == nil || cur == expect) {
		delete(g.streams, bondID)
		if cur.orphanTimer != nil {
			cur.orphanTimer.Stop()
			cur.orphanTimer = nil
		}
		if !cur.opened {
			abortOrphan = cur
		}
	}
	if lbs, ok := g.linger[bondID]; ok && (expect == nil || lbs == expect) {
		delete(g.linger, bondID)
	}
	g.recordClosedLocked(bondID)
	g.mu.Unlock()
	if abortOrphan != nil {
		abortOrphan.abort(ErrSessionClosed)
	}
}

// getOrPrecreateForEarlyFrame returns an existing stream or pre-allocates an unopened
// placeholder stream on the server when CmdBondData/Close/Window beats CmdBondOpen
// across distinct pooled TCP connections.
func (g *BondGroup) getOrPrecreateForEarlyFrame(bondID uint64) *BondedStream {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	bs := g.streams[bondID]
	if bs != nil || g.onOpen == nil {
		g.mu.Unlock()
		return bs
	}
	if _, lingering := g.linger[bondID]; lingering {
		g.mu.Unlock()
		return nil
	}
	if _, closed := g.recentlyClosed[bondID]; closed || len(g.streams) >= 4096 {
		g.mu.Unlock()
		return nil
	}
	bs = newBondedStream(g, bondID, "")
	bs.opened = false
	bs.orphanTimer = time.AfterFunc(15*time.Second, func() {
		g.mu.Lock()
		cur := g.streams[bondID]
		unopened := cur == bs && !bs.opened
		if unopened {
			delete(g.streams, bondID)
		}
		g.mu.Unlock()
		if unopened {
			bs.abort(ErrSessionClosed)
		}
	})
	g.streams[bondID] = bs
	g.mu.Unlock()
	return bs
}

// OpenStream opens a client-side bonded stream and announces it via CmdBondOpen.
func (g *BondGroup) OpenStream(bondID uint64, target string, first []byte) (*BondedStream, error) {
	addr, err := EncodeAddr(target)
	if err != nil {
		return nil, err
	}
	maxFirst := MaxPayload - 8 - len(addr)
	if maxFirst < 0 {
		return nil, ErrProtocol
	}
	inOpen := first
	var overflow []byte
	if len(inOpen) > maxFirst {
		inOpen = first[:maxFirst]
		overflow = first[maxFirst:]
	}

	s := g.pickSendSession(nil)
	if s == nil {
		return nil, ErrSessionClosed
	}

	bs := newBondedStream(g, bondID, target)
	bs.opened = true
	bs.openSess = s
	g.mu.Lock()
	g.streams[bondID] = bs
	g.mu.Unlock()

	pl := make([]byte, 8+len(addr)+len(inOpen))
	binary.BigEndian.PutUint64(pl[:8], bondID)
	copy(pl[8:], addr)
	copy(pl[8+len(addr):], inOpen)
	bs.openPayload = append([]byte(nil), pl...)

	if err := s.writeFrame(CmdBondOpen, 0, 0, pl, 0); err != nil {
		alt := g.pickSendSession(s)
		if alt == nil || alt.writeFrame(CmdBondOpen, 0, 0, pl, 0) != nil {
			g.removeStream(bondID)
			return nil, err
		}
		s = alt
		bs.openSess = alt
	}
	bs.Up.Add(uint64(len(inOpen)))
	s.UpBytes.Add(uint64(len(inOpen)))
	if s.OnBytes != nil && len(inOpen) > 0 {
		s.OnBytes(len(inOpen), 0)
	}
	if len(overflow) > 0 {
		if _, werr := bs.Write(overflow); werr != nil {
			_ = bs.Close()
			return nil, werr
		}
	}
	return bs, nil
}

// HandleFrame dispatches incoming CmdBondOpen / CmdBondData / CmdBondClose / CmdBondWindow frames.
func (g *BondGroup) HandleFrame(s *Session, cmd, flags byte, pl []byte) error {
	switch cmd {
	case CmdBondOpen:
		if len(pl) < 8 || g.onOpen == nil {
			return nil
		}
		bondID := binary.BigEndian.Uint64(pl[:8])
		target, rest, err := DecodeAddr(pl[8:])
		if err != nil {
			g.sendControl(nil, CmdBondClose, CloseRST, bondID, 0)
			return nil
		}
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return nil
		}
		if _, lingering := g.linger[bondID]; lingering {
			g.mu.Unlock()
			return nil
		}
		if _, closed := g.recentlyClosed[bondID]; closed {
			g.mu.Unlock()
			return nil
		}
		bs := g.streams[bondID]
		if bs != nil && bs.opened {
			g.mu.Unlock()
			return nil
		}
		if bs == nil {
			bs = newBondedStream(g, bondID, target)
			g.streams[bondID] = bs
		} else {
			bs.Target = target
			if bs.orphanTimer != nil {
				bs.orphanTimer.Stop()
				bs.orphanTimer = nil
			}
		}
		bs.opened = true
		g.mu.Unlock()

		var first []byte
		if len(rest) > 0 {
			first = append([]byte(nil), rest...)
		}
		s.DownBytes.Add(uint64(len(rest)))
		if s.OnBytes != nil && len(rest) > 0 {
			s.OnBytes(0, len(rest))
		}
		go g.onOpen(bs, target, first)

	case CmdBondData:
		if len(pl) < 12 {
			return nil
		}
		bondID := binary.BigEndian.Uint64(pl[:8])
		seq := binary.BigEndian.Uint32(pl[8:12])
		data := pl[12:]
		s.DownBytes.Add(uint64(len(data)))
		if s.OnBytes != nil && len(data) > 0 {
			s.OnBytes(0, len(data))
		}
		if bs := g.getOrPrecreateForEarlyFrame(bondID); bs != nil {
			if err := bs.pushChunk(seq, data); err != nil {
				bs.abort(err)
				g.removeStream(bondID)
			}
		}

	case CmdBondWindow:
		if len(pl) < 12 {
			return nil
		}
		bondID := binary.BigEndian.Uint64(pl[:8])
		add := binary.BigEndian.Uint32(pl[8:12])
		hasAck := len(pl) >= 16
		var ackSeq uint32
		if hasAck {
			ackSeq = binary.BigEndian.Uint32(pl[12:16])
		}
		if bs := g.getOrPrecreateForEarlyFrame(bondID); bs != nil {
			bs.onRemoteWindow(int64(add), hasAck, ackSeq)
		}

	case CmdBondNack:
		if len(pl) < 16 {
			return nil
		}
		bondID := binary.BigEndian.Uint64(pl[:8])
		seqStart := binary.BigEndian.Uint32(pl[8:12])
		count := binary.BigEndian.Uint32(pl[12:16])
		if bs := g.getStream(bondID); bs != nil {
			g.enqueueNack(bs, seqStart, count)
		} else if !g.isClosed() && s != nil {
			_ = g.sendControl(s, CmdBondClose, CloseRST, bondID, 0)
		}

	case CmdBondClose:
		if len(pl) < 12 {
			return nil
		}
		bondID := binary.BigEndian.Uint64(pl[:8])
		finalSeq := binary.BigEndian.Uint32(pl[8:12])
		if flags == CloseRST {
			if bs := g.getStream(bondID); bs != nil {
				bs.abort(ErrStreamReset)
				g.removeStream(bondID)
			}
			return nil
		}
		if bs := g.getOrPrecreateForEarlyFrame(bondID); bs != nil {
			bs.remoteClose(finalSeq)
		}
	}
	return nil
}

func (g *BondGroup) sendControl(prefer *Session, cmd, flags byte, bondID uint64, val uint32) error {
	_, err := g.sendControlWithSess(prefer, cmd, flags, bondID, val)
	return err
}

func (g *BondGroup) sendControlWithSess(prefer *Session, cmd, flags byte, bondID uint64, val uint32) (*Session, error) {
	var pl [12]byte
	binary.BigEndian.PutUint64(pl[:8], bondID)
	binary.BigEndian.PutUint32(pl[8:12], val)
	return g.sendControlPayloadWithSess(prefer, cmd, flags, pl[:])
}

func (g *BondGroup) sendBondWindow(bondID uint64, add uint32, ackSeq uint32) error {
	var pl [16]byte
	binary.BigEndian.PutUint64(pl[:8], bondID)
	binary.BigEndian.PutUint32(pl[8:12], add)
	binary.BigEndian.PutUint32(pl[12:16], ackSeq)
	return g.sendControlPayload(nil, CmdBondWindow, 0, pl[:])
}

func (g *BondGroup) sendBondNack(bondID uint64, seqStart, count uint32) error {
	var pl [16]byte
	binary.BigEndian.PutUint64(pl[:8], bondID)
	binary.BigEndian.PutUint32(pl[8:12], seqStart)
	binary.BigEndian.PutUint32(pl[12:16], count)
	return g.sendControlPayload(nil, CmdBondNack, 0, pl[:])
}

func (g *BondGroup) sendControlPayload(prefer *Session, cmd, flags byte, pl []byte) error {
	_, err := g.sendControlPayloadWithSess(prefer, cmd, flags, pl)
	return err
}

func (g *BondGroup) sendControlPayloadWithSess(prefer *Session, cmd, flags byte, pl []byte) (*Session, error) {
	s := prefer
	if s == nil {
		s = g.pickSendSession(nil)
	}
	if s == nil {
		return nil, ErrSessionClosed
	}
	if err := s.writeFrame(cmd, flags, 0, pl, 0); err != nil {
		alt := g.pickSendSession(s)
		if alt == nil {
			return nil, err
		}
		if aerr := alt.writeFrame(cmd, flags, 0, pl, 0); aerr != nil {
			return nil, aerr
		}
		return alt, nil
	}
	return s, nil
}

// BondedStream implements DataStream striped across multiple TCP sessions in a BondGroup.
type BondedStream struct {
	g           *BondGroup
	id          uint64
	Target      string
	openSess    *Session
	openPayload []byte
	opened       bool
	orphanTimer  *time.Timer
	Up           atomic.Uint64
	Down         atomic.Uint64
	lastActiveNs atomic.Int64

	mu             sync.Mutex
	rcond          *sync.Cond
	wcond          *sync.Cond
	reorder        map[uint32]bondBufEntry
	head           []byte
	headBP         *[]byte
	headOff        int
	buffered       int
	recvNextSeq    uint32
	lastAckSent    uint32
	ackTimer       *time.Timer
	gapSinceNs     int64
	lastNackSeq    uint32
	nackAttempts   uint8
	lastNackSentNs int64
	nackTimer      *time.Timer
	finKnown       bool
	finSeq         uint32
	consumed       int
	curWindow      int
	winConsumed    int
	lastWinCheck   int64
	rEOF           bool
	sendSeq        uint32
	sendWin        int64
	sentChunks      map[uint32]sentBondChunk
	ackedSeq        uint32
	peerSmallAck    bool
	peerLegacyNoAck bool
	tailTimer      *time.Timer
	lingering      bool
	lingerTimer    *time.Timer
	finSess        *Session
	wClosed        bool
	aborted        error
}

func newBondedStream(g *BondGroup, id uint64, target string) *BondedStream {
	initWin := effectiveBondInitWindow()
	bs := &BondedStream{
		g:            g,
		id:           id,
		Target:       target,
		reorder:      make(map[uint32]bondBufEntry),
		sentChunks:   make(map[uint32]sentBondChunk),
		curWindow:    initWin,
		sendWin:      int64(initWin),
		lastWinCheck: time.Now().UnixNano(),
	}
	bs.rcond = sync.NewCond(&bs.mu)
	bs.wcond = sync.NewCond(&bs.mu)
	bs.lastActiveNs.Store(time.Now().UnixNano())
	return bs
}

func (bs *BondedStream) RemoteTarget() string { return bs.Target }

// DebugState returns a concise diagnostic snapshot for tests/troubleshooting.
func (bs *BondedStream) DebugState() string {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	seqs := make([]int, 0, len(bs.reorder))
	for k := range bs.reorder {
		seqs = append(seqs, int(k))
	}
	sort.Ints(seqs)
	if len(seqs) > 10 {
		seqs = seqs[:10]
	}
	return fmt.Sprintf("recvNext=%d reorderLen=%d firstKeys=%v finKnown=%v finSeq=%d rEOF=%v sendSeq=%d sendWin=%d sentCache=%d wClosed=%v aborted=%v srvStreams=%d",
		bs.recvNextSeq, len(bs.reorder), seqs, bs.finKnown, bs.finSeq, bs.rEOF, bs.sendSeq, bs.sendWin, len(bs.sentChunks), bs.wClosed, bs.aborted, bs.g.NumStreams())
}

func (bs *BondedStream) freeReorderLocked() {
	for k, ent := range bs.reorder {
		putBondChunk(ent.bp)
		delete(bs.reorder, k)
	}
	if bs.headBP != nil {
		putBondChunk(bs.headBP)
		bs.headBP = nil
	}
	bs.head = nil
	bs.headOff = 0
	bs.buffered = 0
}

func (bs *BondedStream) freeSentLocked() {
	for k, sc := range bs.sentChunks {
		putBondChunk(sc.bp)
		delete(bs.sentChunks, k)
	}
}

func (bs *BondedStream) stopNackTimerLocked() {
	if bs.nackTimer != nil {
		bs.nackTimer.Stop()
		bs.nackTimer = nil
	}
}

func (bs *BondedStream) armNackTimerLocked(d time.Duration) {
	if bs.nackTimer != nil {
		bs.nackTimer.Reset(d)
		return
	}
	bs.nackTimer = time.AfterFunc(d, bs.onNackTimer)
}

func (bs *BondedStream) stopAckTimerLocked() {
	if bs.ackTimer != nil {
		bs.ackTimer.Stop()
		bs.ackTimer = nil
	}
}

func (bs *BondedStream) armAckTimerLocked(d time.Duration) {
	if bs.ackTimer != nil {
		bs.ackTimer.Reset(d)
		return
	}
	bs.ackTimer = time.AfterFunc(d, bs.onAckTimer)
}

func (bs *BondedStream) stopTailTimerLocked() {
	if bs.tailTimer != nil {
		bs.tailTimer.Stop()
		bs.tailTimer = nil
	}
}

func (bs *BondedStream) armTailTimerLocked(d time.Duration) {
	if bs.tailTimer != nil {
		bs.tailTimer.Reset(d)
		return
	}
	bs.tailTimer = time.AfterFunc(d, bs.onTailTimer)
}

func (bs *BondedStream) onAckTimer() {
	bs.mu.Lock()
	if bs.aborted != nil || bs.recvNextSeq <= bs.lastAckSent {
		bs.stopAckTimerLocked()
		bs.mu.Unlock()
		return
	}
	ackSeq := bs.recvNextSeq
	bs.lastAckSent = ackSeq
	bs.stopAckTimerLocked()
	bs.mu.Unlock()

	_ = bs.g.sendBondWindow(bs.id, 0, ackSeq)
}

func (bs *BondedStream) onTailTimer() {
	type tailItem struct {
		seq  uint32
		bp   *[]byte
		b    []byte
		orig *Session
	}

	nowNs := time.Now().UnixNano()
	var items []tailItem

	bs.mu.Lock()
	if bs.aborted != nil || len(bs.sentChunks) == 0 {
		bs.stopTailTimerLocked()
		bs.mu.Unlock()
		return
	}

	seqs := make([]uint32, 0, len(bs.sentChunks))
	for seq := range bs.sentChunks {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	keepWatching := false
	for _, seq := range seqs {
		sc := bs.sentChunks[seq]
		carrierUnhealthy := false
		if sc.sess == nil || sc.sess.draining.Load() || sc.sess.BondPenaltyActive(nowNs) || sc.sess.WriteStallMs() >= 1500 {
			carrierUnhealthy = true
		} else {
			select {
			case <-sc.sess.Done():
				carrierUnhealthy = true
			default:
			}
		}

		ageNs := nowNs - sc.sentAtNs
		if sc.retries < bondTailMaxRetries && (bs.peerSmallAck || ageNs < int64(bondTailWatchMaxAge) || carrierUnhealthy) {
			keepWatching = true
		}

		if len(items) >= bondMaxNackCount || sc.retries >= bondTailMaxRetries {
			continue
		}

		shouldResend := false
		if carrierUnhealthy && ageNs >= int64(bondTailCheckInterval) {
			shouldResend = true
		} else if bs.peerSmallAck && ageNs >= int64(2*time.Second)<<sc.retries {
			shouldResend = true
		}

		if shouldResend {
			sc.retries++
			sc.sentAtNs = nowNs
			bs.sentChunks[seq] = sc
			cbp, cp := getBondChunk(len(sc.b))
			copy(cp, sc.b)
			items = append(items, tailItem{seq: seq, bp: cbp, b: cp, orig: sc.sess})
		}
	}

	if keepWatching {
		bs.armTailTimerLocked(bondTailCheckInterval)
	} else {
		bs.stopTailTimerLocked()
	}
	bs.mu.Unlock()

	if len(items) == 0 {
		return
	}

	fb := GetBuf()
	frameBuf := *fb
	for _, it := range items {
		origAlive := false
		if it.orig != nil && !it.orig.draining.Load() {
			select {
			case <-it.orig.Done():
			default:
				origAlive = true
			}
		}
		alt := bs.g.pickSendSession(it.orig)
		if alt == nil && origAlive {
			alt = it.orig
		}
		if alt != nil && !(alt == it.orig && origAlive) {
			binary.BigEndian.PutUint64(frameBuf[:8], bs.id)
			binary.BigEndian.PutUint32(frameBuf[8:12], it.seq)
			copy(frameBuf[12:], it.b)
			pl := frameBuf[:12+len(it.b)]
			usedSess := alt
			if err := alt.writeFrame(CmdBondData, 0, 0, pl, int64(it.seq)+1); err != nil {
				usedSess = nil
				if alt2 := bs.g.pickSendSession(alt); alt2 != nil {
					if alt2.writeFrame(CmdBondData, 0, 0, pl, int64(it.seq)+1) == nil {
						usedSess = alt2
					}
				}
			}
			if usedSess != nil {
				bs.mu.Lock()
				if bs.aborted == nil {
					if sc, ok := bs.sentChunks[it.seq]; ok {
						sc.sess = usedSess
						sc.sentAtNs = time.Now().UnixNano()
						bs.sentChunks[it.seq] = sc
					}
				}
				bs.mu.Unlock()
			}
		}
		putBondChunk(it.bp)
	}
	PutBuf(fb)
}

func (bs *BondedStream) missingRunLocked() uint32 {
	var count uint32 = 1
	maxProbe := uint32(bondMaxNackCount)
	for off := uint32(1); off < maxProbe; off++ {
		next := bs.recvNextSeq + off
		if bs.finKnown && next >= bs.finSeq {
			break
		}
		if _, ok := bs.reorder[next]; ok {
			break
		}
		count++
	}
	return count
}

func (bs *BondedStream) onNackTimer() {
	_, gapBackoff, clientCooldown, _ := bs.g.nackTimings()

	bs.mu.Lock()
	bs.openPayload = nil
	if bs.aborted != nil || bs.rEOF {
		bs.stopNackTimerLocked()
		bs.mu.Unlock()
		return
	}
	hasGap := len(bs.reorder) > 0 || (bs.finKnown && bs.recvNextSeq < bs.finSeq)
	if !hasGap {
		bs.gapSinceNs = 0
		bs.nackAttempts = 0
		bs.stopNackTimerLocked()
		bs.mu.Unlock()
		return
	}
	nowNs := time.Now().UnixNano()
	if bs.gapSinceNs > 0 && nowNs-bs.gapSinceNs >= int64(bondNackMaxGapAge) {
		bs.stopNackTimerLocked()
		bs.mu.Unlock()
		bs.abort(ErrStreamReset)
		bs.g.removeStreamIf(bs.id, bs)
		return
	}
	if bs.lastNackSeq == bs.recvNextSeq && nowNs-bs.lastNackSentNs < int64(clientCooldown) {
		bs.armNackTimerLocked(gapBackoff)
		bs.mu.Unlock()
		return
	}
	if bs.lastNackSeq != bs.recvNextSeq {
		bs.nackAttempts = 0
	}
	shift := bs.nackAttempts
	if shift > bondNackMaxShift {
		shift = bondNackMaxShift
	}
	nextDelay := gapBackoff << shift
	if bs.nackAttempts < 255 {
		bs.nackAttempts++
	}
	seqStart := bs.recvNextSeq
	count := bs.missingRunLocked()
	bs.lastNackSeq = seqStart
	bs.lastNackSentNs = nowNs
	bs.mu.Unlock()

	err := bs.g.sendBondNack(bs.id, seqStart, count)
	if err == ErrSessionClosed {
		if bs.g.isClosed() {
			bs.abort(ErrSessionClosed)
			return
		}
		nextDelay = 500 * time.Millisecond
	}

	bs.mu.Lock()
	if bs.aborted == nil && !bs.rEOF && (len(bs.reorder) > 0 || (bs.finKnown && bs.recvNextSeq < bs.finSeq)) {
		bs.armNackTimerLocked(nextDelay)
	} else {
		bs.stopNackTimerLocked()
	}
	bs.mu.Unlock()
}

func (bs *BondedStream) pushChunk(seq uint32, data []byte) error {
	var nackSeq, nackCount uint32
	var sendNack bool
	gapInit, gapBackoff, clientCooldown, _ := bs.g.nackTimings()

	bs.mu.Lock()
	bs.openPayload = nil
	if bs.aborted != nil || bs.rEOF {
		bs.mu.Unlock()
		return nil
	}
	if seq < bs.recvNextSeq {
		bs.mu.Unlock()
		return nil
	}
	if bs.finKnown && seq >= bs.finSeq {
		bs.mu.Unlock()
		return nil
	}
	if _, dup := bs.reorder[seq]; dup {
		bs.mu.Unlock()
		return nil
	}
	maxWin := effectiveBondMaxWindow()
	limit := 2*bs.curWindow + 2*1024*1024
	if limit > 2*maxWin+2*1024*1024 {
		limit = 2*maxWin + 2*1024*1024
	}
	if bs.buffered+len(data) > limit {
		bs.mu.Unlock()
		return ErrProtocol
	}
	bp, cp := getBondChunk(len(data))
	copy(cp, data)
	bs.reorder[seq] = bondBufEntry{bp: bp, b: cp}
	bs.buffered += len(cp)
	bs.Down.Add(uint64(len(cp)))
	nowNs := time.Now().UnixNano()
	bs.lastActiveNs.Store(nowNs)

	if _, headReady := bs.reorder[bs.recvNextSeq]; !headReady && len(bs.reorder) > 0 {
		if bs.gapSinceNs == 0 {
			bs.gapSinceNs = nowNs
			bs.armNackTimerLocked(gapInit)
		} else if len(bs.reorder) >= bondFastNackReorderMin && nowNs-bs.gapSinceNs >= int64(gapInit) {
			if bs.lastNackSeq != bs.recvNextSeq || nowNs-bs.lastNackSentNs >= int64(clientCooldown) {
				nackSeq = bs.recvNextSeq
				nackCount = bs.missingRunLocked()
				bs.lastNackSeq = nackSeq
				bs.lastNackSentNs = nowNs
				sendNack = true
				bs.armNackTimerLocked(gapBackoff)
			}
		}
	} else if headReady && len(bs.reorder) == 1 {
		bs.gapSinceNs = 0
		bs.nackAttempts = 0
		bs.stopNackTimerLocked()
	}

	bs.rcond.Broadcast()
	bs.mu.Unlock()

	if sendNack {
		_ = bs.g.sendBondNack(bs.id, nackSeq, nackCount)
	}
	return nil
}

func (bs *BondedStream) remoteClose(finalSeq uint32) {
	gapInit, _, _, _ := bs.g.nackTimings()
	bs.mu.Lock()
	bs.openPayload = nil
	bs.finKnown = true
	bs.finSeq = finalSeq
	var done bool
	if bs.headOff >= len(bs.head) && bs.recvNextSeq >= bs.finSeq {
		bs.rEOF = true
		bs.gapSinceNs = 0
		bs.stopNackTimerLocked()
		done = bs.wClosed
	} else if bs.recvNextSeq < bs.finSeq {
		if bs.gapSinceNs == 0 {
			bs.gapSinceNs = time.Now().UnixNano()
		}
		bs.armNackTimerLocked(gapInit)
	}
	bs.rcond.Broadcast()
	bs.mu.Unlock()
	if done {
		bs.g.retireOrLingerStream(bs)
	}
}

func (bs *BondedStream) onRemoteWindow(add int64, hasAck bool, ackSeq uint32) {
	var doneLinger bool
	var rttSampleMs int64
	bs.mu.Lock()
	bs.openPayload = nil
	if !hasAck && add > 0 {
		bs.peerLegacyNoAck = true
	}
	if add > 0 {
		bs.sendWin += add
		bs.wcond.Broadcast()
	}
	if hasAck && ackSeq > bs.ackedSeq {
		if add > 0 && ackSeq > 0 {
			if sc, ok := bs.sentChunks[ackSeq-1]; ok && sc.sentAtNs > 0 {
				if sample := (time.Now().UnixNano() - sc.sentAtNs) / int64(time.Millisecond); sample > 0 {
					rttSampleMs = sample
				}
			}
		}
		if add == 0 && ackSeq-bs.ackedSeq < 32 {
			bs.peerSmallAck = true
		}
		for seq := bs.ackedSeq; seq < ackSeq; seq++ {
			if sc, ok := bs.sentChunks[seq]; ok {
				putBondChunk(sc.bp)
				delete(bs.sentChunks, seq)
			}
		}
		bs.ackedSeq = ackSeq
		bs.wcond.Broadcast()
		if len(bs.sentChunks) == 0 {
			bs.stopTailTimerLocked()
		}
		if bs.lingering && bs.ackedSeq >= bs.sendSeq {
			doneLinger = true
		}
	}
	bs.mu.Unlock()
	if rttSampleMs > 0 {
		bs.g.recordObservedRTTMs(rttSampleMs)
	}
	if doneLinger {
		bs.g.finishLinger(bs.id, bs)
	}
}

func (bs *BondedStream) handleNack(seqStart, count uint32) {
	if count == 0 {
		return
	}
	if count > bondMaxNackCount {
		count = bondMaxNackCount
	}
	type retransmitItem struct {
		seq  uint32
		bp   *[]byte
		b    []byte
		orig *Session
	}
	var items []retransmitItem
	nowNs := time.Now().UnixNano()
	_, _, _, serverCooldown := bs.g.nackTimings()

	bs.mu.Lock()
	if bs.aborted != nil {
		bs.mu.Unlock()
		return
	}
	for i := uint32(0); i < count; i++ {
		seq := seqStart + i
		sc, ok := bs.sentChunks[seq]
		if !ok {
			continue
		}
		if sc.lastNackNs != 0 && nowNs-sc.lastNackNs < int64(serverCooldown) {
			continue
		}
		sc.lastNackNs = nowNs
		// Copy into an independent pooled chunk so ackThrough cannot race with frameBuf copy.
		bp, cp := getBondChunk(len(sc.b))
		copy(cp, sc.b)
		orig := sc.sess
		bs.sentChunks[seq] = sc
		items = append(items, retransmitItem{seq: seq, bp: bp, b: cp, orig: orig})
	}
	bs.mu.Unlock()

	if len(items) == 0 {
		return
	}
	// Penalize the carrier session(s) blamed for missing chunks while preserving at least half healthy carriers.
	penalized := make(map[*Session]struct{}, 2)
	for _, it := range items {
		if it.orig != nil {
			if _, seen := penalized[it.orig]; !seen {
				penalized[it.orig] = struct{}{}
				if bs.g.canPenalizeSession(it.orig, nowNs) {
					it.orig.NoteBondNackPenalty(bondPenaltyDur)
				}
			}
		}
	}

	fb := GetBuf()
	frameBuf := *fb
	for _, it := range items {
		alt := bs.g.pickSendSession(it.orig)
		if alt == nil {
			alt = bs.g.pickSendSession(nil)
		}
		var usedSess *Session
		if alt != nil {
			binary.BigEndian.PutUint64(frameBuf[:8], bs.id)
			binary.BigEndian.PutUint32(frameBuf[8:12], it.seq)
			copy(frameBuf[12:], it.b)
			pl := frameBuf[:12+len(it.b)]
			if err := alt.writeFrame(CmdBondData, 0, 0, pl, int64(it.seq)+1); err == nil {
				usedSess = alt
			} else if alt2 := bs.g.pickSendSession(alt); alt2 != nil {
				if alt2.writeFrame(CmdBondData, 0, 0, pl, int64(it.seq)+1) == nil {
					usedSess = alt2
				}
			}
		}
		if usedSess != nil {
			reNs := time.Now().UnixNano()
			bs.mu.Lock()
			if bs.aborted == nil {
				if sc, ok := bs.sentChunks[it.seq]; ok {
					sc.sess = usedSess
					sc.sentAtNs = reNs
					bs.sentChunks[it.seq] = sc
				}
			}
			bs.mu.Unlock()
		}
		putBondChunk(it.bp)
	}
	PutBuf(fb)
}

func (bs *BondedStream) abort(err error) {
	bs.mu.Lock()
	if bs.aborted == nil {
		bs.aborted = err
	}
	bs.stopNackTimerLocked()
	bs.stopAckTimerLocked()
	bs.stopTailTimerLocked()
	bs.openPayload = nil
	if bs.lingerTimer != nil {
		bs.lingerTimer.Stop()
		bs.lingerTimer = nil
	}
	bs.freeReorderLocked()
	bs.freeSentLocked()
	bs.rcond.Broadcast()
	bs.wcond.Broadcast()
	bs.mu.Unlock()
}

// WaitRead blocks without holding a copy buffer until Read can make progress.
func (bs *BondedStream) WaitRead() bool {
	bs.mu.Lock()
	for bs.headOff >= len(bs.head) && bs.aborted == nil && !bs.rEOF && !(bs.finKnown && bs.recvNextSeq >= bs.finSeq) {
		if _, ok := bs.reorder[bs.recvNextSeq]; ok {
			break
		}
		bs.rcond.Wait()
	}
	bs.mu.Unlock()
	return true
}

func (bs *BondedStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	bs.mu.Lock()
	for bs.headOff >= len(bs.head) {
		if bs.headBP != nil {
			putBondChunk(bs.headBP)
			bs.headBP = nil
			bs.head = nil
			bs.headOff = 0
		}
		if ent, ok := bs.reorder[bs.recvNextSeq]; ok {
			delete(bs.reorder, bs.recvNextSeq)
			bs.recvNextSeq++
			bs.headBP = ent.bp
			bs.head = ent.b
			bs.headOff = 0
			bs.buffered -= len(ent.b)
			if len(bs.reorder) == 0 && !(bs.finKnown && bs.recvNextSeq < bs.finSeq) {
				bs.gapSinceNs = 0
				bs.nackAttempts = 0
				bs.stopNackTimerLocked()
			} else if _, nextOK := bs.reorder[bs.recvNextSeq]; !nextOK {
				gapInit, _, _, _ := bs.g.nackTimings()
				bs.gapSinceNs = time.Now().UnixNano()
				bs.nackAttempts = 0
				bs.armNackTimerLocked(gapInit)
			}
			break
		}
		if bs.aborted != nil {
			err := bs.aborted
			bs.mu.Unlock()
			return 0, err
		}
		if bs.rEOF || (bs.finKnown && bs.recvNextSeq >= bs.finSeq) {
			bs.rEOF = true
			bs.gapSinceNs = 0
			bs.stopNackTimerLocked()
			bs.stopAckTimerLocked()
			done := bs.wClosed
			bs.mu.Unlock()
			if done {
				bs.g.retireOrLingerStream(bs)
			}
			return 0, io.EOF
		}
		bs.rcond.Wait()
	}

	n := copy(p, bs.head[bs.headOff:])
	bs.headOff += n
	if bs.headOff >= len(bs.head) {
		if bs.headBP != nil {
			putBondChunk(bs.headBP)
			bs.headBP = nil
		}
		bs.head = nil
		bs.headOff = 0
	}
	bs.consumed += n
	bs.winConsumed += n

	var upd int
	step := bs.curWindow / 4
	if step < windowUpdateN {
		step = windowUpdateN
	}
	if bs.consumed >= step {
		upd, bs.consumed = bs.consumed, 0
		maxWin := effectiveBondMaxWindow()
		now := time.Now().UnixNano()
		if bs.curWindow < maxWin && bs.winConsumed >= bs.curWindow/2 {
			if now-bs.lastWinCheck <= int64(1500*time.Millisecond) {
				old := bs.curWindow
				bs.curWindow *= 2
				if bs.curWindow > maxWin {
					bs.curWindow = maxWin
				}
				upd += bs.curWindow - old
			}
			bs.winConsumed = 0
			bs.lastWinCheck = now
		} else if now-bs.lastWinCheck > int64(1500*time.Millisecond) {
			bs.winConsumed = 0
			bs.lastWinCheck = now
		}
	}
	ackSeq := bs.recvNextSeq
	sendAckOnly := upd == 0 && ackSeq-bs.lastAckSent >= 32
	if upd > 0 || sendAckOnly {
		bs.lastAckSent = ackSeq
		bs.stopAckTimerLocked()
	} else if ackSeq > bs.lastAckSent && !bs.rEOF && bs.ackTimer == nil {
		bs.armAckTimerLocked(bondDelayedAckDur)
	}
	bs.mu.Unlock()

	if upd > 0 || sendAckOnly {
		_ = bs.g.sendBondWindow(bs.id, uint32(upd), ackSeq)
	}
	return n, nil
}

func (bs *BondedStream) Write(p []byte) (int, error) {
	total := 0
	bp := GetBuf()
	defer PutBuf(bp)
	frameBuf := *bp

	for len(p) > 0 {
		bs.mu.Lock()
		for (bs.sendWin <= 0 || (!bs.peerLegacyNoAck && int64(bs.sendSeq)-int64(bs.ackedSeq) >= bondRetransmitMaxCap)) && bs.aborted == nil && !bs.wClosed {
			bs.wcond.Wait()
		}
		if bs.aborted != nil {
			err := bs.aborted
			bs.mu.Unlock()
			return total, err
		}
		if bs.wClosed {
			bs.mu.Unlock()
			return total, ErrStreamClosed
		}
		n := len(p)
		if n > bondChunkSize {
			n = bondChunkSize
		}
		if int64(n) > bs.sendWin {
			n = int(bs.sendWin)
		}
		seq := bs.sendSeq
		bs.sendSeq++
		bs.sendWin -= int64(n)
		bs.mu.Unlock()

		var s *Session
		if seq == 0 && bs.openSess != nil && !bs.openSess.draining.Load() && !bs.openSess.BondPenaltyActive(time.Now().UnixNano()) {
			select {
			case <-bs.openSess.Done():
			default:
				s = bs.openSess
			}
		}
		if s == nil {
			s = bs.g.pickSendSession(nil)
		}
		if s == nil {
			bs.abort(ErrSessionClosed)
			bs.g.removeStream(bs.id)
			return total, ErrSessionClosed
		}

		// Store chunk in bounded retransmit cache before transmitting so early CmdBondNack never misses.
		cbp, cdata := getBondChunk(n)
		copy(cdata, p[:n])
		bs.mu.Lock()
		if bs.aborted != nil {
			bs.mu.Unlock()
			putBondChunk(cbp)
			return total, bs.aborted
		}
		if bs.peerLegacyNoAck && len(bs.sentChunks) >= bondRetransmitMaxCap && seq >= bondRetransmitMaxCap {
			evict := seq - bondRetransmitMaxCap
			if old, ok := bs.sentChunks[evict]; ok {
				putBondChunk(old.bp)
				delete(bs.sentChunks, evict)
			}
		}
		bs.sentChunks[seq] = sentBondChunk{bp: cbp, b: cdata, sess: s, sentAtNs: time.Now().UnixNano()}
		if bs.tailTimer == nil {
			bs.armTailTimerLocked(bondTailCheckInterval)
		}
		bs.mu.Unlock()

		binary.BigEndian.PutUint64(frameBuf[:8], bs.id)
		binary.BigEndian.PutUint32(frameBuf[8:12], seq)
		copy(frameBuf[12:], p[:n])
		pl := frameBuf[:12+n]

		if err := s.writeFrame(CmdBondData, 0, 0, pl, int64(seq)+1); err != nil {
			alt := bs.g.pickSendSession(s)
			if alt == nil {
				bs.abort(err)
				bs.g.removeStream(bs.id)
				return total, err
			}
			bs.mu.Lock()
			if sc, ok := bs.sentChunks[seq]; ok {
				sc.sess = alt
				bs.sentChunks[seq] = sc
			}
			bs.mu.Unlock()
			if aerr := alt.writeFrame(CmdBondData, 0, 0, pl, int64(seq)+1); aerr != nil {
				bs.abort(aerr)
				bs.g.removeStream(bs.id)
				return total, aerr
			}
			s = alt
		}
		bs.Up.Add(uint64(n))
		bs.lastActiveNs.Store(time.Now().UnixNano())
		s.UpBytes.Add(uint64(n))
		if s.OnBytes != nil {
			s.OnBytes(n, 0)
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (bs *BondedStream) CloseWrite() error {
	bs.mu.Lock()
	if bs.wClosed {
		bs.mu.Unlock()
		return nil
	}
	bs.wClosed = true
	finalSeq := bs.sendSeq
	bs.wcond.Broadcast()
	done := bs.rEOF
	bs.mu.Unlock()

	usedSess, err := bs.g.sendControlWithSess(nil, CmdBondClose, CloseFIN, bs.id, finalSeq)
	if err == nil && usedSess != nil {
		bs.mu.Lock()
		bs.finSess = usedSess
		bs.mu.Unlock()
	}
	if done {
		bs.g.retireOrLingerStream(bs)
	}
	return err
}

func (bs *BondedStream) Close() error {
	_ = bs.CloseWrite()
	bs.mu.Lock()
	bs.rEOF = true
	bs.stopNackTimerLocked()
	bs.stopAckTimerLocked()
	bs.stopTailTimerLocked()
	bs.openPayload = nil
	bs.freeReorderLocked()
	bs.rcond.Broadcast()
	bs.wcond.Broadcast()
	bs.mu.Unlock()
	bs.g.retireOrLingerStream(bs)
	return nil
}
