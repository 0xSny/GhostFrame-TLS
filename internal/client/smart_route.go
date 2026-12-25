package client

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/netbind"
)

const (
	smartRouteCacheCap       = 4096
	smartRouteProxyCacheTTL  = 15 * time.Minute
	smartRouteGeoIPProxyTTL  = 3 * time.Minute
	smartRouteDirectCacheTTL = 30 * time.Minute
	smartRouteTimeoutBackoff = 5 * time.Second
	smartTunnelDNSTimeout    = 800 * time.Millisecond
	smartDNSProbeTimeout     = 250 * time.Millisecond
	defaultRecentRouteCap    = 80
)

// RecentRouteEntry records a recent routing decision for the Connection Inspector UI.
type RecentRouteEntry struct {
	Time   string `json:"time"`
	Target string `json:"target"`
	Host   string `json:"host"`
	Action string `json:"action"` // DIRECT | PROXY | REJECT
	Reason string `json:"reason"`
}

type recentRouteRing struct {
	mu      sync.Mutex
	cap     int
	entries []RecentRouteEntry
	lastAt  time.Time
}

func newRecentRouteRing(capacity int) *recentRouteRing {
	if capacity <= 0 {
		capacity = defaultRecentRouteCap
	}
	return &recentRouteRing{
		cap:     capacity,
		entries: make([]RecentRouteEntry, 0, capacity),
	}
}

func (r *recentRouteRing) Push(target, host string, act RouteAction, reason string) {
	actStr := strings.ToUpper(act.String())
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.entries); n > 0 {
		last := r.entries[n-1]
		if last.Host == host && last.Action == actStr && last.Reason == reason && now.Sub(r.lastAt) < 1500*time.Millisecond {
			return
		}
	}
	entry := RecentRouteEntry{
		Time:   now.Format("15:04:05"),
		Target: target,
		Host:   host,
		Action: actStr,
		Reason: reason,
	}
	if len(r.entries) >= r.cap {
		copy(r.entries, r.entries[1:])
		r.entries[len(r.entries)-1] = entry
	} else {
		r.entries = append(r.entries, entry)
	}
	r.lastAt = now
}

func (r *recentRouteRing) EntriesNewestFirst() []RecentRouteEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RecentRouteEntry, len(r.entries))
	for i := range r.entries {
		out[i] = r.entries[len(r.entries)-1-i]
	}
	return out
}

type smartRouteEntry struct {
	host     string
	act      RouteAction
	reason   string
	directIP string
	wireResp []byte
	wireAt   time.Time
	netGen   uint64
	expires  time.Time
}

type smartInFlightCall struct {
	done chan struct{}
	res  smartRouteEntry
}

const (
	smartCachePersistFile     = "smart_route_cache.json"
	smartCachePersistMax      = 1024
	smartCacheSaveMinInterval = 15 * time.Second
)

type persistedSmartEntry struct {
	Host     string `json:"h"`
	Action   string `json:"a"`
	Reason   string `json:"r"`
	DirectIP string `json:"ip,omitempty"`
	Expires  int64  `json:"e"`
}

type smartRouteCache struct {
	mu          sync.Mutex
	cap         int
	lru         *list.List
	entries     map[string]*list.Element
	inflight    map[string]*smartInFlightCall
	nowFn       func() time.Time
	netGen      atomic.Uint64
	persistPath string
	lastSavedAt time.Time
	savePending bool
}

func newSmartRouteCache(capacity int) *smartRouteCache {
	if capacity <= 0 {
		capacity = smartRouteCacheCap
	}
	c := &smartRouteCache{
		cap:      capacity,
		lru:      list.New(),
		entries:  make(map[string]*list.Element, 256),
		inflight: make(map[string]*smartInFlightCall),
		nowFn:    time.Now,
	}
	c.netGen.Store(1)
	return c
}

// EnablePersistence configures disk persistence for confirmed smart-route decisions and loads
// any unexpired entries from disk so restarts skip cold 800ms+250ms DNS pre-probes.
func (c *smartRouteCache) EnablePersistence(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	path := filepath.Join(dir, smartCachePersistFile)
	c.mu.Lock()
	c.persistPath = path
	c.mu.Unlock()
	c.loadFromDisk(path)
}

func (c *smartRouteCache) loadFromDisk(path string) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 2<<20 {
		return
	}
	var items []persistedSmartEntry
	if err := json.Unmarshal(raw, &items); err != nil {
		return
	}
	now := c.nowFn()
	curGen := c.netGen.Load()
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		exp := time.Unix(it.Expires, 0)
		if it.Host == "" || !exp.After(now) {
			continue
		}
		var act RouteAction
		switch it.Action {
		case "direct":
			act = ActionDirect
		case "proxy":
			act = ActionProxy
		default:
			continue
		}
		if _, exists := c.entries[it.Host]; exists {
			continue
		}
		if c.lru.Len() >= c.cap {
			break
		}
		val := smartRouteEntry{
			host:     it.Host,
			act:      act,
			reason:   it.Reason,
			directIP: it.DirectIP,
			netGen:   curGen,
			expires:  exp,
		}
		el := c.lru.PushFront(&val)
		c.entries[it.Host] = el
	}
}

func (c *smartRouteCache) schedulePersistLocked() {
	if c.persistPath == "" || c.savePending {
		return
	}
	wait := time.Until(c.lastSavedAt.Add(smartCacheSaveMinInterval))
	if wait < 2*time.Second {
		wait = 2 * time.Second
	}
	c.savePending = true
	time.AfterFunc(wait, func() {
		c.SaveNow()
	})
}

// SaveNow flushes confirmed unexpired smart-route entries atomically to disk when persistence is enabled.
func (c *smartRouteCache) SaveNow() {
	now := c.nowFn()
	c.mu.Lock()
	path := c.persistPath
	c.savePending = false
	if path == "" {
		c.mu.Unlock()
		return
	}
	items := make([]persistedSmartEntry, 0, min(c.lru.Len(), smartCachePersistMax))
	for el := c.lru.Front(); el != nil && len(items) < smartCachePersistMax; el = el.Next() {
		ent := el.Value.(*smartRouteEntry)
		if !ent.expires.After(now) {
			continue
		}
		// Only persist confirmed decisions (skip transient timeouts/offline backoff).
		if ent.reason == "proxy:tunnel-dns-timeout" || ent.reason == "proxy:tunnel-offline" {
			continue
		}
		items = append(items, persistedSmartEntry{
			Host:     ent.host,
			Action:   ent.act.String(),
			Reason:   ent.reason,
			DirectIP: ent.directIP,
			Expires:  ent.expires.Unix(),
		})
	}
	c.lastSavedAt = now
	c.mu.Unlock()

	raw, err := json.Marshal(items)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

func (c *smartRouteCache) NetGen() uint64 {
	return c.netGen.Load()
}

func (c *smartRouteCache) BumpNetGen() uint64 {
	next := c.netGen.Add(1)
	c.mu.Lock()
	c.lru.Init()
	clear(c.entries)
	c.mu.Unlock()
	return next
}

func (c *smartRouteCache) Get(host string) (smartRouteEntry, bool) {
	now := c.nowFn()
	curGen := c.netGen.Load()
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[host]
	if !ok {
		return smartRouteEntry{}, false
	}
	ent := el.Value.(*smartRouteEntry)
	if now.After(ent.expires) || (ent.netGen != 0 && ent.netGen != curGen) {
		c.lru.Remove(el)
		delete(c.entries, host)
		return smartRouteEntry{}, false
	}
	c.lru.MoveToFront(el)
	cp := *ent
	if len(ent.wireResp) > 0 {
		cp.wireResp = append([]byte(nil), ent.wireResp...)
	}
	return cp, true
}

func (c *smartRouteCache) Put(ent smartRouteEntry) {
	if ent.host == "" {
		return
	}
	curGen := c.netGen.Load()
	if ent.netGen == 0 {
		ent.netGen = curGen
	} else if ent.netGen != curGen {
		// Reject stale async probe results from an earlier network/node generation.
		return
	}
	ttl := smartRouteProxyCacheTTL
	if ent.reason == "proxy:tunnel-dns-timeout" || ent.reason == "proxy:tunnel-offline" {
		ttl = smartRouteTimeoutBackoff
	} else if ent.reason == "proxy:geoip-overseas" {
		ttl = smartRouteGeoIPProxyTTL
	} else if ent.act == ActionDirect {
		ttl = smartRouteDirectCacheTTL
	}
	ent.expires = c.nowFn().Add(ttl)
	if len(ent.wireResp) > 0 {
		ent.wireResp = append([]byte(nil), ent.wireResp...)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[ent.host]; ok {
		dst := el.Value.(*smartRouteEntry)
		*dst = ent
		c.lru.MoveToFront(el)
		c.schedulePersistLocked()
		return
	}
	for c.lru.Len() >= c.cap {
		back := c.lru.Back()
		if back == nil {
			break
		}
		old := back.Value.(*smartRouteEntry)
		delete(c.entries, old.host)
		c.lru.Remove(back)
	}
	val := ent
	el := c.lru.PushFront(&val)
	c.entries[ent.host] = el
	c.schedulePersistLocked()
}

func (c *smartRouteCache) Clear() {
	c.mu.Lock()
	c.lru.Init()
	c.entries = make(map[string]*list.Element, 256)
	path := c.persistPath
	c.mu.Unlock()
	if path != "" {
		_ = os.Remove(path)
	}
}

// Delete drops the cached decision for host so the next lookup re-probes it.
func (c *smartRouteCache) Delete(host string) {
	c.mu.Lock()
	if el, ok := c.entries[host]; ok {
		c.lru.Remove(el)
		delete(c.entries, host)
	}
	c.mu.Unlock()
}

var poisonedIPv4CIDRs = func() []*net.IPNet {
	// Known GFW / Fake-IP / non-public ranges never valid as direct CN answers.
	cidrs := []string{
		"198.18.0.0/15",  // Benchmark / TUN Fake-IP space
		"31.13.64.0/18",  // Facebook poisoning block
		"69.63.176.0/20", // Facebook poisoning block
		"157.240.0.0/16", // Meta poisoning block
		"199.16.156.0/22",
		"199.59.148.0/22",
		"104.244.40.0/21",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, s := range cidrs {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

var poisonedIPv4Singles = map[[4]byte]struct{}{
	{8, 7, 198, 45}:      {},
	{37, 61, 54, 158}:    {},
	{46, 82, 174, 68}:    {},
	{59, 24, 3, 173}:     {},
	{78, 16, 49, 15}:     {},
	{93, 46, 8, 89}:      {},
	{128, 121, 146, 100}: {},
	{159, 24, 3, 173}:    {},
	{159, 106, 121, 75}:  {},
	{203, 98, 7, 65}:     {},
	{243, 185, 187, 39}:  {},
}

func isValidPublicNonPoisonedIPv4(ip net.IP) (net.IP, bool) {
	ip4 := ip.To4()
	if ip4 == nil || isLANIP(ip4) {
		return nil, false
	}
	var key [4]byte
	copy(key[:], ip4)
	if _, bad := poisonedIPv4Singles[key]; bad {
		return nil, false
	}
	for _, n := range poisonedIPv4CIDRs {
		if n.Contains(ip4) {
			return nil, false
		}
	}
	return ip4, true
}

// DirectCNDNSFunc resolves host via direct CN DNS and returns raw wire response + parsed A IPs.
type DirectCNDNSFunc func(ctx context.Context, host string) (ips []net.IP, wireResp []byte, err error)

// TunnelDNSFunc resolves host via encrypted tunnel DNS for Tunnel-First GeoIP classification.
type TunnelDNSFunc func(ctx context.Context, host string) (ips []net.IP, err error)

// SetDirectCNResolverForTest injects a deterministic CN DNS resolver for unit testing.
func (e *Engine) SetDirectCNResolverForTest(fn DirectCNDNSFunc) {
	e.mu.Lock()
	e.directCNResolveFn = fn
	e.mu.Unlock()
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
}

// SetTunnelDNSResolverForTest injects a deterministic encrypted tunnel DNS resolver for unit testing.
func (e *Engine) SetTunnelDNSResolverForTest(fn TunnelDNSFunc) {
	e.mu.Lock()
	e.tunnelDNSResolveFn = fn
	e.mu.Unlock()
	if e.smartCache != nil {
		e.smartCache.Clear()
	}
}

var (
	cnProbeTargetMu   sync.Mutex
	cnProbeTargetHook func(network, addr string)
)

func setCNProbeTargetHook(fn func(network, addr string)) {
	cnProbeTargetMu.Lock()
	cnProbeTargetHook = fn
	cnProbeTargetMu.Unlock()
}

func defaultDirectCNProbe(ctx context.Context, host string) ([]net.IP, []byte, error) {
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	qid := binary.BigEndian.Uint16(idBuf[:])
	query, err := BuildDNSQuery(qid, host, 1)
	if err != nil {
		return nil, nil, err
	}

	baseHosts := []string{"223.5.5.5", "119.29.29.29"}
	servers := make([]string, 0, 6)
	seenSrv := make(map[string]struct{}, 6)
	addSrv := func(s string) {
		if s == "" {
			return
		}
		if _, dup := seenSrv[s]; dup {
			return
		}
		seenSrv[s] = struct{}{}
		servers = append(servers, s)
	}
	for _, h := range baseHosts {
		if ua, rerr := netbind.ResolveUDPAddr(ctx, h, 53); rerr == nil && ua != nil {
			addSrv(ua.String())
		} else {
			addSrv(net.JoinHostPort(h, "53"))
		}
	}
	if netbind.IsPureIPv6Physical() {
		addSrv("[2400:3200::1]:53")
		addSrv("[2402:4e00::]:53")
	}
	for _, fb := range netbind.PhysicalDNSFallback() {
		addSrv(fb)
	}
	type probeRes struct {
		ips  []net.IP
		wire []byte
		err  error
	}
	ch := make(chan probeRes, len(servers))

	cnProbeTargetMu.Lock()
	hook := cnProbeTargetHook
	cnProbeTargetMu.Unlock()
	for _, srv := range servers {
		if hook != nil {
			hook("udp", srv)
		}
		go func(target string) {
			d := net.Dialer{Timeout: smartDNSProbeTimeout, Control: netbind.Control}
			c, dialErr := d.DialContext(ctx, "udp", target)
			if dialErr != nil {
				ch <- probeRes{err: dialErr}
				return
			}
			defer c.Close()
			if dl, ok := ctx.Deadline(); ok {
				_ = c.SetDeadline(dl)
			} else {
				_ = c.SetDeadline(time.Now().Add(smartDNSProbeTimeout))
			}
			if _, werr := c.Write(query); werr != nil {
				ch <- probeRes{err: werr}
				return
			}
			var buf [1500]byte
			n, rerr := c.Read(buf[:])
			if rerr != nil || n < 12 || buf[0] != idBuf[0] || buf[1] != idBuf[1] {
				ch <- probeRes{err: errors.New("cn dns probe failed")}
				return
			}
			v4, _, _, okParse := ParseDNSResponse(buf[:n])
			filtered := v4[:0]
			for _, ip := range v4 {
				if ip != nil && !netbind.IsFakeIP(ip) {
					filtered = append(filtered, ip)
				}
			}
			if !okParse || len(filtered) == 0 {
				ch <- probeRes{err: errors.New("cn dns empty A answer")}
				return
			}
			out := make([]byte, n)
			copy(out, buf[:n])
			ch <- probeRes{ips: filtered, wire: out}
		}(srv)
	}

	var lastErr error
	for range servers {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case r := <-ch:
			if r.err == nil && len(r.ips) > 0 {
				return r.ips, r.wire, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("cn dns unresolved")
	}
	return nil, nil, lastErr
}

func (e *Engine) probeUnknownDomainSmart(hostLower string) smartRouteEntry {
	if cached, ok := e.smartCache.Get(hostLower); ok {
		return cached
	}

	// Singleflight dedup per domain so parallel flows share a single 350ms DNS probe.
	e.smartCache.mu.Lock()
	if call, busy := e.smartCache.inflight[hostLower]; busy {
		e.smartCache.mu.Unlock()
		<-call.done
		return call.res
	}
	call := &smartInFlightCall{done: make(chan struct{})}
	e.smartCache.inflight[hostLower] = call
	e.smartCache.mu.Unlock()

	defer func() {
		e.smartCache.mu.Lock()
		delete(e.smartCache.inflight, hostLower)
		e.smartCache.mu.Unlock()
		close(call.done)
	}()

	startGen := e.smartCache.NetGen()
	e.mu.RLock()
	state := e.state
	sched := e.sched
	tunnelFn := e.tunnelDNSResolveFn
	cnFn := e.directCNResolveFn
	e.mu.RUnlock()

	if tunnelFn == nil {
		if e.activeChainProxy().Enabled {
			tunnelDNS := e.tunnelDNS
			tunnelFn = func(ctx context.Context, host string) ([]net.IP, error) {
				if ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]")); ip != nil {
					if v4 := ip.To4(); v4 != nil {
						return []net.IP{v4}, nil
					}
					return nil, nil
				}
				if tunnelDNS != nil {
					if v4, _, ok := tunnelDNS.LookupCached(host); ok {
						return v4, nil
					}
				}
				var idBuf [2]byte
				_, _ = rand.Read(idBuf[:])
				queryA, qerr := BuildDNSQuery(binary.BigEndian.Uint16(idBuf[:]), host, 1)
				if qerr != nil {
					return nil, qerr
				}
				resp, rerr := e.ForwardRawDNSThroughTunnel(ctx, queryA)
				if rerr != nil {
					return nil, rerr
				}
				v4, v6, minTTL, okParse := ParseDNSResponse(resp)
				if !okParse || (len(v4) == 0 && len(v6) == 0) {
					return nil, errors.New("dns: empty chain doh answer")
				}
				if tunnelDNS != nil {
					tunnelDNS.storeCached(host, v4, v6, minTTL)
				}
				return v4, nil
			}
		} else {
			if state != StateConnected || sched == nil || e.tunnelDNS == nil {
				ent := smartRouteEntry{
					host:   hostLower,
					act:    ActionProxy,
					reason: "proxy:tunnel-offline",
					netGen: startGen,
				}
				call.res = ent
				return ent
			}
			tunnelDNS := e.tunnelDNS
			tunnelFn = func(ctx context.Context, host string) ([]net.IP, error) {
				v4, _, err := tunnelDNS.ResolveThroughTunnel(ctx, sched, host)
				return v4, err
			}
		}
	}

	// Step 1: Zero-leak encrypted tunnel DNS resolution (800ms timeout, no local ECS/DNS).
	tctx, tcancel := context.WithTimeout(context.Background(), smartTunnelDNSTimeout)
	ips, err := tunnelFn(tctx, hostLower)
	tcancel()

	ent := smartRouteEntry{
		host:   hostLower,
		act:    ActionProxy,
		reason: "proxy:tunnel-dns-timeout",
		netGen: startGen,
	}
	var confirmedCNIP net.IP
	if err == nil && len(ips) > 0 {
		foundPublic := false
		for _, ip := range ips {
			if ip == nil {
				continue
			}
			if ip.To4() != nil {
				ip4, valid := isValidPublicNonPoisonedIPv4(ip)
				if !valid {
					continue
				}
				foundPublic = true
				if e.router.IsDirectIPv4(ip4) {
					confirmedCNIP = ip4
					break
				}
			} else if !isLANIP(ip) && !isFakeOrVirtualIP(ip) {
				foundPublic = true
				if e.router.isDirectIPv6(ip) {
					confirmedCNIP = ip
					break
				}
			}
		}
		if confirmedCNIP == nil {
			if foundPublic {
				ent.reason = "proxy:geoip-overseas"
			} else {
				ent.reason = "proxy:dns-filtered"
			}
		}
	}

	// Step 2: Unknown dual-region CN CDN GeoDNS guard -> only for unmistakable CN TLDs/CDN edges.
	// Runs on overseas GeoDNS results, tunnel DNS timeouts, or non-public answers so CN MCDN edges
	// never get poisoned into ActionProxy. Arbitrary overseas domains NEVER trigger local CN DNS queries.
	if confirmedCNIP == nil && isLikelyCNCDNDomain(hostLower) {
		probeFn := cnFn
		if probeFn == nil {
			probeFn = defaultDirectCNProbe
		}
		gctx, gcancel := context.WithTimeout(context.Background(), smartDNSProbeTimeout)
		cnIPs, wireResp, cnErr := probeFn(gctx, hostLower)
		gcancel()
		if cnErr == nil && len(cnIPs) > 0 {
			for _, ip := range cnIPs {
				if cip4, valid := isValidPublicNonPoisonedIPv4(ip); valid && e.router.IsDirectIPv4(cip4) {
					ent.act = ActionDirect
					ent.reason = "direct:cn-geodns-guard"
					ent.directIP = cip4.String()
					if len(wireResp) >= 12 {
						ent.wireResp = wireResp
						ent.wireAt = time.Now()
					}
					e.smartCache.Put(ent)
					call.res = ent
					return ent
				}
			}
		}
	}

	// Step 2b: Overseas / unresolved / filtered domains go directly through proxy (0 local DNS contact).
	if confirmedCNIP == nil {
		e.smartCache.Put(ent)
		call.res = ent
		return ent
	}

	// Step 3: Proven Mainland China domain -> cache ActionDirect (30m) and optionally refresh local ISP CDN IP (250ms).
	ent.act = ActionDirect
	ent.reason = "direct:cn-dns"
	ent.directIP = confirmedCNIP.String()

	if cnFn == nil {
		cnFn = defaultDirectCNProbe
	}
	cctx, ccancel := context.WithTimeout(context.Background(), smartDNSProbeTimeout)
	cnIPs, wireResp, cnErr := cnFn(cctx, hostLower)
	ccancel()
	if cnErr == nil && len(cnIPs) > 0 {
		for _, ip := range cnIPs {
			if cip4, valid := isValidPublicNonPoisonedIPv4(ip); valid && e.router.IsDirectIPv4(cip4) {
				ent.directIP = cip4.String()
				if len(wireResp) >= 12 {
					ent.wireResp = wireResp
					ent.wireAt = time.Now()
				}
				break
			}
		}
	}

	e.smartCache.Put(ent)
	call.res = ent
	return ent
}

var cnCDNGuardSuffixes = []string{
	"alicdn.com", "aliyuncs.com", "kunluncan.com", "kunlunar.com", "kunlunsa.com", "kunlunsl.com", "kunlunta.com", "kunlunso.com", "tbcache.com",
	"myqcloud.com", "qcloudcdn.com", "cdngslb.com", "tencent-cloud.net", "cdntips.net", "dnsv1.com", "tdnsv6.com", "tdnsv8.com", "tcdnlive.com",
	"bdstatic.com", "baidubce.com", "bdydns.com", "bdydns.net", "jomodns.com", "bytecdn.cn", "bytedns1.com", "bytefcdn.com", "zjcdn.com",
	"volceapplog.com", "volcvideo.com", "snssdk.com", "douyincdn.com", "pstatp.com",
	"bilivideo.com", "bilivideo.cn", "bilivideo.net", "hdslb.com", "biliimg.com",
	"acgvideo.com", "acg.tv", "b23.tv", "szbdyd.com", "xycdn.com", "onethingpcs.com", "kuiniuca.com",
	"ksyuncdn.com", "ks-cdn.com", "wsdvs.com", "wscdns.com", "wswebcdn.com", "wscloudcdn.com", "ourdvs.com", "lxdns.com", "ourwebpic.com",
	"huaweicloud.com", "cdnhwc1.com", "cdnhwc2.com", "cdnhwc3.com", "cdnhwc4.com", "cdnhwc5.com", "hwcdn.net",
	"qingcdn.com", "qiniudns.com", "qiniucs.com", "qiniup.com", "upyun.com", "baishancdnx.com", "trpcdn.net",
	"mgtv.com", "iqiyi.com", "xhscdn.com", "jdcloud-oss.com", "jcloudcdn.com",
}

func isLikelyCNCDNDomain(hostLower string) bool {
	if hostLower == "" {
		return false
	}
	if strings.HasSuffix(hostLower, ".cn") {
		return true
	}
	for _, sfx := range cnCDNGuardSuffixes {
		if hostLower == sfx || strings.HasSuffix(hostLower, "."+sfx) {
			return true
		}
	}
	return false
}

func splitHostPortSafe(target string) (host, port string) {
	if h, p, err := net.SplitHostPort(target); err == nil {
		return strings.Trim(strings.TrimSpace(h), "[]"), p
	}
	return strings.Trim(strings.TrimSpace(target), "[]"), ""
}

// DecideSmartRoute classifies routeTarget under active RouteMode using Tunnel-First GeoIP
// for unknown candidate domains under RouteRule (zero local/CN DNS queries on overseas hosts).
// Known proxy rules strictly skip all DNS pre-probes.
func (e *Engine) DecideSmartRoute(dialTarget, routeTarget string) (act RouteAction, resolvedDialTarget, reason string) {
	act, _, resolvedDialTarget, reason = e.DecideSmartRouteWithMeta(dialTarget, routeTarget, RouteMeta{})
	return act, resolvedDialTarget, reason
}

// DecideSmartRouteWithMeta classifies routeTarget with optional connection metadata (e.g. process name)
// and returns (action, outboundPolicy, resolvedDialTarget, reason).
func (e *Engine) DecideSmartRouteWithMeta(dialTarget, routeTarget string, meta RouteMeta) (act RouteAction, outbound OutboundPolicy, resolvedDialTarget, reason string) {
	e.mu.RLock()
	mode := e.config.RouteMode
	e.mu.RUnlock()

	resolvedDialTarget = dialTarget
	act, outbound, reason, unknownDomain := e.router.evaluateStaticWithMeta(mode, routeTarget, meta)

	hostRaw, _ := splitHostPortSafe(routeTarget)
	hostLower := strings.ToLower(strings.TrimSuffix(hostRaw, "."))

	if unknownDomain && hostLower != "" {
		// If the caller already resolved a genuine Mainland China destination IP (e.g. mobile app HTTPDNS)
		// and the sniffed SNI did not match any proxy/leak-check/custom rule, fast-path directly to CN
		// instead of stalling on overseas tunnel DNS or misrouting via overseas GeoDNS.
		if isDialTargetConfirmedCNIP(e.router, dialTarget) {
			act = ActionDirect
			reason = "direct:cn-ip-sni"
		} else {
			ent := e.probeUnknownDomainSmart(hostLower)
			act = ent.act
			reason = ent.reason
			if act == ActionDirect && ent.directIP != "" {
				dialHost, dialPort := splitHostPortSafe(dialTarget)
				if dialPort != "" && net.ParseIP(dialHost) == nil {
					resolvedDialTarget = net.JoinHostPort(ent.directIP, dialPort)
				} else if dialPort != "" {
					if ip := net.ParseIP(dialHost); ip != nil && isFakeOrVirtualIP(ip) {
						resolvedDialTarget = net.JoinHostPort(ent.directIP, dialPort)
					}
				}
			}
		}
	}

	act, reason = e.router.RecordDecision(act, reason)
	if e.recentRoutes != nil && hostLower != "" {
		e.recentRoutes.Push(routeTarget, hostLower, act, reason)
	}
	return act, outbound, resolvedDialTarget, reason
}

// ResolveSmartDNS evaluates a LAN/router DNS query without leaking known or unknown overseas domains.
// Under Rule mode, unknown domains first resolve through the encrypted tunnel (800ms); only confirmed
// Mainland China IPs qualify for ActionDirect and a 250ms local CN CDN wire-response refresh.
func (e *Engine) ResolveSmartDNS(mode RouteMode, qname string, txID []byte) (act RouteAction, wireResp []byte, reason string) {
	hostLower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	hostport := net.JoinHostPort(hostLower, "443")

	act, reason, unknownDomain := e.router.evaluateStatic(mode, hostport)
	if unknownDomain && hostLower != "" {
		ent := e.probeUnknownDomainSmart(hostLower)
		act = ent.act
		reason = ent.reason
		if act == ActionDirect && len(ent.wireResp) >= 12 && time.Since(ent.wireAt) <= 30*time.Second {
			wireResp = append([]byte(nil), ent.wireResp...)
			if len(txID) >= 2 {
				wireResp[0], wireResp[1] = txID[0], txID[1]
			}
		}
	}

	act, reason = e.router.RecordDecision(act, reason)
	if e.recentRoutes != nil && hostLower != "" {
		e.recentRoutes.Push(hostLower+":53", hostLower, act, reason)
	}
	return act, wireResp, reason
}

func isDialTargetConfirmedCNIP(r *Router, dialTarget string) bool {
	if r == nil {
		return false
	}
	dialHost, _ := splitHostPortSafe(dialTarget)
	ip := net.ParseIP(dialHost)
	if ip == nil || isFakeOrVirtualIP(ip) || isLANIP(ip) {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		clean4, valid := isValidPublicNonPoisonedIPv4(ip4)
		return valid && r.IsDirectIPv4(clean4)
	}
	return r.IPv6Enabled() && r.isDirectIPv6(ip)
}

func isFakeOrVirtualIP(ip net.IP) bool {
	return netbind.IsFakeIP(ip)
}

// RecentRoutes returns up to 80 recent routing decisions newest-first.
func (e *Engine) RecentRoutes() []RecentRouteEntry {
	if e.recentRoutes == nil {
		return nil
	}
	return e.recentRoutes.EntriesNewestFirst()
}

// AppendCustomRule inserts ruleLine (e.g. "DOMAIN-SUFFIX,xxx.com,DIRECT") ahead of all other
// configured custom rules (replacing any existing rule for the same target) and clears smart cache.
// Rules in rules.txt are still evaluated before configured rules.
func (e *Engine) AppendCustomRule(ruleLine string) error {
	ln := strings.TrimSpace(ruleLine)
	if ln == "" {
		return errors.New("empty rule")
	}
	if len(ParseCustomRules([]string{ln})) == 0 {
		return errors.New("invalid rule syntax (expected TYPE,VALUE,DIRECT|PROXY|REJECT)")
	}
	newParts := strings.Split(ln, ",")
	newType := strings.ToUpper(strings.TrimSpace(newParts[0]))
	newVal := strings.ToLower(strings.TrimSpace(newParts[1]))

	e.mu.RLock()
	existing := make([]string, len(e.config.CustomRules))
	copy(existing, e.config.CustomRules)
	e.mu.RUnlock()

	updated := make([]string, 0, len(existing)+1)
	updated = append(updated, ln)
	for _, old := range existing {
		parts := strings.Split(strings.TrimSpace(old), ",")
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), newType) && strings.EqualFold(strings.TrimSpace(parts[1]), newVal) {
			continue
		}
		updated = append(updated, old)
	}
	return e.SetCustomRules(updated)
}
