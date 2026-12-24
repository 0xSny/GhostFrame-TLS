package netbind

import (
	"bufio"
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	directDNSDialTimeout     = 2500 * time.Millisecond
	directDNSRaceWaveTimeout = 1200 * time.Millisecond
	directDNSCacheTTL        = 120 * time.Second
	directDNSCacheMax        = 2048
)

var (
	directDNSv4Servers = []string{"223.5.5.5:53", "119.29.29.29:53"}
	directDNSv6Servers = []string{"[2400:3200::1]:53", "[2402:4e00::]:53"}

	directDNSCacheMu sync.Mutex
	directDNSCache   = make(map[string]directDNSCacheEntry)

	directDNSInflightMu sync.Mutex
	directDNSInflight   = make(map[string]*directDNSInFlightCall)

	// Overridable in unit tests to point physical direct DNS lookups at a local mock DNS server.
	directDNSServersOverride []string
	physicalDNSFallback      []string
)

// SetPhysicalDNSFallback registers DHCP/physical interface DNS servers as fallback
// after public direct DNS servers (used on corporate/campus/hotel networks where 223.5.5.5 may be blocked).
func SetPhysicalDNSFallback(servers []string) {
	clean := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		host := s
		if h, _, err := net.SplitHostPort(s); err == nil {
			host = h
		} else {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || IsFakeIP(ip) {
				continue
			}
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		clean = append(clean, s)
	}
	directDNSCacheMu.Lock()
	physicalDNSFallback = clean
	directDNSCacheMu.Unlock()
}

// PhysicalDNSFallback returns a copy of currently registered physical DHCP DNS fallback servers.
func PhysicalDNSFallback() []string {
	directDNSCacheMu.Lock()
	out := append([]string(nil), physicalDNSFallback...)
	directDNSCacheMu.Unlock()
	return out
}

// RefreshPhysicalDNSFallbackFromResolvConf reads non-loopback, non-Fake-IP nameservers from
// /etc/resolv.conf (e.g. inside iOS NEPacketTunnelProvider before TUN DNS overrides resolv.conf)
// and updates physicalDNSFallback only when at least one valid physical DNS server is discovered.
func RefreshPhysicalDNSFallbackFromResolvConf() {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return
	}
	defer f.Close()

	var found []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			ipStr := strings.Trim(fields[1], "[]")
			if z := strings.IndexByte(ipStr, '%'); z >= 0 {
				ipStr = ipStr[:z]
			}
			if ip := net.ParseIP(ipStr); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !IsFakeIP(ip) {
				found = append(found, net.JoinHostPort(ip.String(), "53"))
			}
		}
	}
	if len(found) > 0 {
		SetPhysicalDNSFallback(found)
	}
}

type directDNSCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

type directDNSInFlightCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

// ClearDirectDNSCache purges all cached direct DNS answers. Called automatically when
// network interfaces change or ResetNAT64Cache runs.
func ClearDirectDNSCache() {
	directDNSCacheMu.Lock()
	clear(directDNSCache)
	directDNSCacheMu.Unlock()
}

func cloneIPSlice(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

func filterNonFakeIPs(ips []net.IP) (clean []net.IP, sawFake bool) {
	if len(ips) == 0 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if IsFakeIP(ip) {
			sawFake = true
			continue
		}
		key := ip.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		clean = append(clean, append(net.IP(nil), ip...))
	}
	return clean, sawFake
}

func directDNSServersForPhysical() []string {
	directDNSCacheMu.Lock()
	override := append([]string(nil), directDNSServersOverride...)
	fallback := append([]string(nil), physicalDNSFallback...)
	directDNSCacheMu.Unlock()
	if len(override) > 0 {
		return override
	}

	hasV4, hasV6 := PhysicalInterfaceFamilies()
	if IsPureIPv6Physical() || (!hasV4 && hasV6) {
		servers := append([]string(nil), directDNSv6Servers...)
		return append(servers, fallback...)
	}
	servers := make([]string, 0, len(directDNSv4Servers)+len(directDNSv6Servers)+len(fallback))
	if hasV4 || !hasV6 {
		servers = append(servers, directDNSv4Servers...)
	}
	if hasV6 {
		servers = append(servers, directDNSv6Servers...)
	}
	return append(servers, fallback...)
}

func selectDNSUpstreamDial(network, serverAddr string) (dialNet, target string) {
	target = strings.TrimSpace(serverAddr)
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "53")
		host, _, _ = net.SplitHostPort(target)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	isTCP := strings.HasPrefix(network, "tcp")
	base := "udp"
	if isTCP {
		base = "tcp"
	}
	if ip != nil {
		if ip.To4() != nil {
			return base + "4", target
		}
		return base + "6", target
	}
	return base, target
}

func newDirectResolver(serverAddr string) *net.Resolver {
	srv := strings.TrimSpace(serverAddr)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			chosen := srv
			if chosen == "" {
				servers := directDNSServersForPhysical()
				if len(servers) > 0 {
					chosen = servers[0]
				} else {
					chosen = directDNSv4Servers[0]
				}
			}
			dialNet, target := selectDNSUpstreamDial(network, chosen)
			d := net.Dialer{
				Timeout: directDNSDialTimeout,
				Control: Control,
			}
			return d.DialContext(ctx, dialNet, target)
		},
	}
}

// DirectResolver returns a pure-Go *net.Resolver bound to the physical interface via Control,
// bypassing iOS mDNSResponder and NEDNSSettings Fake-IP (198.18.0.1).
func DirectResolver() *net.Resolver {
	return newDirectResolver("")
}

func getCachedDirectDNS(key string) ([]net.IP, bool) {
	now := time.Now()
	directDNSCacheMu.Lock()
	defer directDNSCacheMu.Unlock()
	ent, ok := directDNSCache[key]
	if !ok {
		return nil, false
	}
	if now.After(ent.expiresAt) {
		delete(directDNSCache, key)
		return nil, false
	}
	return cloneIPSlice(ent.ips), true
}

func putCachedDirectDNS(key string, ips []net.IP) {
	if key == "" || len(ips) == 0 {
		return
	}
	now := time.Now()
	directDNSCacheMu.Lock()
	defer directDNSCacheMu.Unlock()
	if len(directDNSCache) >= directDNSCacheMax {
		for k, ent := range directDNSCache {
			if now.After(ent.expiresAt) {
				delete(directDNSCache, k)
			}
		}
		for len(directDNSCache) >= directDNSCacheMax {
			for k := range directDNSCache {
				delete(directDNSCache, k)
				break
			}
		}
	}
	directDNSCache[key] = directDNSCacheEntry{
		ips:       cloneIPSlice(ips),
		expiresAt: now.Add(directDNSCacheTTL),
	}
}

// DirectLookupHostIPs resolves host via the physical-interface-bound pure-Go resolver against
// public direct DNS servers (223.5.5.5 / 119.29.29.29 on IPv4; 2400:3200::1 / 2402:4e00:: on IPv6),
// filtering any Fake-IP answers and caching up to 512 entries for 60s.
func DirectLookupHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	return DirectLookupHostIPsFamily(ctx, host, "ip")
}

// DirectLookupHostIPsFamily resolves host using the requested address family ("ip4" or "ip")
// with in-flight singleflight coalescing and 60s positive caching.
func DirectLookupHostIPsFamily(ctx context.Context, host, network string) ([]net.IP, error) {
	h := strings.TrimSpace(host)
	h = strings.Trim(h, "[]")
	if h == "" {
		return nil, &net.DNSError{Err: "empty host", Name: host}
	}
	fam := strings.TrimSpace(strings.ToLower(network))
	if fam != "ip4" && fam != "ip6" {
		fam = "ip"
	}
	if strings.EqualFold(h, "localhost") {
		if fam == "ip4" {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		if IsPureIPv6Physical() {
			return []net.IP{net.IPv6loopback, net.IPv4(127, 0, 0, 1)}, nil
		}
		return []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, nil
	}
	if ip := parseAddressIP(h); ip != nil {
		if IsFakeIP(ip) {
			return nil, ErrFakeIPBlocked
		}
		return []net.IP{append(net.IP(nil), ip...)}, nil
	}

	cacheKey := fam + "|" + strings.ToLower(strings.TrimSuffix(h, "."))
	if cached, ok := getCachedDirectDNS(cacheKey); ok {
		return cached, nil
	}

	// Singleflight dedup: coalesce concurrent lookups for the same domain+family.
	directDNSInflightMu.Lock()
	if call, ok := directDNSInflight[cacheKey]; ok {
		directDNSInflightMu.Unlock()
		if ctx == nil {
			<-call.done
		} else {
			select {
			case <-call.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return cloneIPSlice(call.ips), call.err
	}
	call := &directDNSInFlightCall{done: make(chan struct{})}
	directDNSInflight[cacheKey] = call
	directDNSInflightMu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
	}

	servers := directDNSServersForPhysical()
	clean, sawFake, lastErr := lookupDirectWaveRace(ctx, servers, fam, h)
	if len(clean) > 0 {
		putCachedDirectDNS(cacheKey, clean)
		call.ips = clean
		directDNSInflightMu.Lock()
		delete(directDNSInflight, cacheKey)
		directDNSInflightMu.Unlock()
		close(call.done)
		return cloneIPSlice(clean), nil
	}

	var resErr error
	if sawFake {
		resErr = ErrFakeIPBlocked
	} else if lastErr != nil {
		resErr = lastErr
	} else {
		resErr = &net.DNSError{Err: "no non-fake direct DNS addresses found", Name: h, IsNotFound: true}
	}
	call.err = resErr
	directDNSInflightMu.Lock()
	delete(directDNSInflight, cacheKey)
	directDNSInflightMu.Unlock()
	close(call.done)
	return nil, resErr
}

// lookupDirectWaveRace races up to 2 DNS servers in parallel per wave so a single packet loss
// or throttled public DNS (e.g. 223.5.5.5 on cellular) never stalls direct connections for 2.5s.
func lookupDirectWaveRace(ctx context.Context, servers []string, fam, host string) (clean []net.IP, sawFake bool, lastErr error) {
	if len(servers) == 0 {
		return nil, false, nil
	}
	type raceRes struct {
		ips     []net.IP
		hadFake bool
		err     error
	}

	for off := 0; off < len(servers); {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		end := off + 2
		if end > len(servers) {
			end = len(servers)
		}
		wave := servers[off:end]
		off = end
		hasMore := off < len(servers)

		if len(wave) == 1 {
			waveCtx := ctx
			var cancelWave context.CancelFunc
			if hasMore {
				waveCtx, cancelWave = context.WithTimeout(ctx, directDNSRaceWaveTimeout)
			} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				waveCtx, cancelWave = context.WithTimeout(ctx, directDNSDialTimeout)
			}
			ips, err := newDirectResolver(wave[0]).LookupIP(waveCtx, fam, host)
			if cancelWave != nil {
				cancelWave()
			}
			if err != nil {
				lastErr = err
				continue
			}
			c, hadFake := filterNonFakeIPs(ips)
			if hadFake {
				sawFake = true
			}
			if len(c) > 0 {
				return c, sawFake, nil
			}
			continue
		}

		waveTimeout := directDNSDialTimeout
		if hasMore {
			waveTimeout = directDNSRaceWaveTimeout
		}
		waveCtx, cancelWave := context.WithTimeout(ctx, waveTimeout)
		ch := make(chan raceRes, len(wave))
		for _, srv := range wave {
			go func(targetSrv string) {
				ips, err := newDirectResolver(targetSrv).LookupIP(waveCtx, fam, host)
				if err != nil {
					ch <- raceRes{err: err}
					return
				}
				c, hadFake := filterNonFakeIPs(ips)
				ch <- raceRes{ips: c, hadFake: hadFake}
			}(srv)
		}

		for range wave {
			select {
			case <-ctx.Done():
				cancelWave()
				if lastErr == nil {
					lastErr = ctx.Err()
				}
				return nil, sawFake, lastErr
			case r := <-ch:
				if r.hadFake {
					sawFake = true
				}
				if r.err != nil {
					lastErr = r.err
					continue
				}
				if len(r.ips) > 0 {
					cancelWave()
					return r.ips, sawFake, nil
				}
			}
		}
		cancelWave()
	}
	return nil, sawFake, lastErr
}
