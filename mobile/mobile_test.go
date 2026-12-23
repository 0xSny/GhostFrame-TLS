package mobile

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"ghostframe/internal/client"
	"ghostframe/internal/gft"
	"ghostframe/internal/netbind"
)

func TestInitCoreGuardrails(t *testing.T) {
	tmp := t.TempDir()

	InitCore(tmp, true)
	if !gft.IsLowMemMode() {
		t.Fatal("expected LowMemMode=true for PacketTunnel extension")
	}
	if !netbind.DirectBindEnabled() {
		t.Fatal("expected DirectBindEnabled=true inside PacketTunnel extension for physical socket pinning")
	}
	if got := gft.EffectiveUDPSocketBuffer(); got != 512*1024 {
		t.Fatalf("expected 512KB UDP socket buffer in tunnel ext mode, got %d", got)
	}

	InitCore(tmp, false)
	t.Cleanup(func() { netbind.SetDirectBindEnabled(true) })
	if gft.IsLowMemMode() {
		t.Fatal("expected LowMemMode=false for Companion single-process mode")
	}
	if !netbind.DirectBindEnabled() {
		t.Fatal("expected DirectBindEnabled=true in Companion single-process mode")
	}
	if got := gft.EffectiveUDPSocketBuffer(); got != 8*1024*1024 {
		t.Fatalf("expected 8MB UDP socket buffer in companion mode, got %d", got)
	}
}

func TestParseLinkJSONAndEnvelope(t *testing.T) {
	link := &gft.Link{
		V:         3,
		Host:      "198.51.100.10",
		Port:      443,
		SNI:       "cdn.example.net",
		PSK:       strings.Repeat("ab", 32),
		Verify:    "ca",
		FP:        "ios",
		Transport: "auto",
		HopRange:  "20000-20099",
		UpMbps:    50,
		DownMbps:  200,
		Remark:    "Edge-Test",
	}
	uri := link.Encode()

	raw, err := ParseLinkJSON(uri)
	if err != nil {
		t.Fatalf("ParseLinkJSON failed: %v", err)
	}
	var parsed parsedLinkInfo
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal parsed link failed: %v", err)
	}
	if parsed.Host != "198.51.100.10" || parsed.Port != 443 || parsed.HopRange != "20000-20099" || parsed.Remark != "Edge-Test" {
		t.Fatalf("unexpected parsed link fields: %+v", parsed)
	}

	envRaw := ParseLinkEnvelopeJSON("not-a-valid-uri")
	var env jsonEnvelope
	if err := json.Unmarshal([]byte(envRaw), &env); err != nil {
		t.Fatalf("unmarshal error envelope failed: %v", err)
	}
	if env.OK || env.Error == "" {
		t.Fatalf("expected error envelope, got %+v", env)
	}
}

func TestBuildShadowrocketAddURL(t *testing.T) {
	got := BuildShadowrocketAddURL(10808, "HK Edge 01")
	if !strings.HasPrefix(got, "shadowrocket://add/socks://") {
		t.Fatalf("unexpected scheme prefix: %s", got)
	}
	rest := strings.TrimPrefix(got, "shadowrocket://add/socks://")
	u, err := url.Parse("http://dummy/" + rest)
	if err != nil {
		t.Fatalf("parse URL tail failed: %v", err)
	}
	b64Part := strings.TrimPrefix(u.Path, "/")
	decoded, err := base64.StdEncoding.DecodeString(b64Part)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	if string(decoded) != ":@127.0.0.1:10808" {
		t.Fatalf("unexpected decoded SOCKS payload: %q", string(decoded))
	}
	if u.Query().Get("udp") != "1" {
		t.Fatalf("expected udp=1 query param, got %q", u.RawQuery)
	}
	if u.Query().Get("remarks") != "HK Edge 01" {
		t.Fatalf("expected remark 'HK Edge 01', got %q", u.Query().Get("remarks"))
	}
}

func TestBuildBypassRule(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"198.51.100.10", "IP-CIDR,198.51.100.10/32,DIRECT"},
		{"198.51.100.10:443", "IP-CIDR,198.51.100.10/32,DIRECT"},
		{"2001:db8::1", "IP-CIDR6,2001:db8::1/128,DIRECT"},
		{"edge.example.com:443", "DOMAIN,edge.example.com,DIRECT"},
		{"  ", ""},
	}
	for _, tc := range cases {
		if got := BuildBypassRule(tc.in); got != tc.want {
			t.Fatalf("BuildBypassRule(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIdleLifecycleAndStatusJSON(t *testing.T) {
	InitCore(t.TempDir(), false)
	OnNetworkChanged("pdp_ip0")
	t.Cleanup(func() { netbind.SetPreferredInterface("") })

	statusRaw := GetStatusJSON()
	var m map[string]any
	if err := json.Unmarshal([]byte(statusRaw), &m); err != nil {
		t.Fatalf("GetStatusJSON invalid JSON: %v", err)
	}
	if m["state"] != "disconnected" {
		t.Fatalf("expected disconnected state, got %v", m["state"])
	}
	if diag := GetDiagnosticSnapshot(); !strings.Contains(diag, "Kestrel Mobile Diagnostic") {
		t.Fatalf("unexpected idle diagnostic snapshot: %s", diag)
	}

	if err := StartEngine(`{}`); err == nil {
		t.Fatal("expected StartEngine with empty link_uri to fail")
	}
	if env := StartEngineJSON(`bad-json`); !strings.Contains(env, `"ok":false`) {
		t.Fatalf("expected ok:false JSON envelope, got %s", env)
	}
	if err := StopEngine(); err != nil {
		t.Fatalf("StopEngine while idle failed: %v", err)
	}

	link := &gft.Link{
		V:         3,
		Host:      "127.0.0.1",
		Port:      1,
		SNI:       "cdn.example.net",
		PSK:       strings.Repeat("cd", 32),
		Verify:    "ca",
		FP:        "ios",
		Transport: "tcp",
		Remark:    "AsyncStartTest",
	}
	asyncCfg, err := json.Marshal(mobileStartConfig{
		LinkURI:      link.Encode(),
		SocksPort:    29081,
		HTTPPort:     29082,
		RouteMode:    "rule",
		AsyncConnect: true,
	})
	if err != nil {
		t.Fatalf("marshal async config failed: %v", err)
	}
	if err := StartEngine(string(asyncCfg)); err != nil {
		t.Fatalf("expected async StartEngine to bind local servers without blocking on tunnel dial, got: %v", err)
	}
	t.Cleanup(func() { _ = StopEngine() })

	hc := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	tok := GetMgmtToken()
	if len(tok) < 32 {
		t.Fatalf("expected non-empty auto-generated mgmt token, got %q", tok)
	}

	// Unauthenticated /_ksl/* must fail closed with 401.
	unauthResp, err := hc.Get("http://127.0.0.1:29082/_ksl/ping")
	if err != nil {
		t.Fatalf("GET unauth /_ksl/ping failed: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /_ksl/ping, got %d", unauthResp.StatusCode)
	}

	reqPing, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:29082/_ksl/ping", nil)
	reqPing.Header.Set("X-Kestrel-Token", tok)
	pingResp, err := hc.Do(reqPing)
	if err != nil {
		t.Fatalf("GET /_ksl/ping failed: %v", err)
	}
	pingBody, _ := io.ReadAll(pingResp.Body)
	pingResp.Body.Close()
	if pingResp.StatusCode != http.StatusOK || !strings.Contains(string(pingBody), `"pong":true`) {
		t.Fatalf("unexpected /_ksl/ping response (%d): %s", pingResp.StatusCode, string(pingBody))
	}

	reqStatus, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:29082/_ksl/status", nil)
	reqStatus.Header.Set("X-Kestrel-Token", tok)
	statusResp, err := hc.Do(reqStatus)
	if err != nil {
		t.Fatalf("GET /_ksl/status failed: %v", err)
	}
	statusBody, _ := io.ReadAll(statusResp.Body)
	statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected /_ksl/status status code %d: %s", statusResp.StatusCode, string(statusBody))
	}
	var snap map[string]any
	if err := json.Unmarshal(statusBody, &snap); err != nil {
		t.Fatalf("invalid JSON from /_ksl/status: %v (%s)", err, string(statusBody))
	}
	if _, ok := snap["netbind_enabled"]; !ok {
		t.Fatalf("expected netbind_enabled in /_ksl/status payload, got: %v", snap)
	}
	for _, forbidden := range []string{"link_uri", "clash_yaml", "psk", "pin"} {
		if _, exists := snap[forbidden]; exists {
			t.Fatalf("forbidden credential field %q leaked in /_ksl/status", forbidden)
		}
	}
	if strings.Contains(string(statusBody), "ksl4://") || strings.Contains(string(statusBody), "gft3://") || strings.Contains(string(statusBody), link.PSK) {
		t.Fatalf("raw share link or PSK leaked in /_ksl/status: %s", string(statusBody))
	}

	if err := StopEngine(); err != nil {
		t.Fatalf("StopEngine after async StartEngine failed: %v", err)
	}
}

type noopTunWriter struct{}

func (noopTunWriter) WritePacket([]byte, int)                   {}
func (noopTunWriter) WritePacketBatch([]byte, []byte, int, int) {}

func TestHTTPReloadPreservesTUNAndDirectDNSBypass(t *testing.T) {
	tmp := t.TempDir()
	InitCore(tmp, true)
	t.Cleanup(func() {
		_ = StopEngine()
		InitCore(tmp, false)
		netbind.SetDirectBindEnabled(true)
	})

	link := &gft.Link{
		V:         3,
		Host:      "127.0.0.1",
		Port:      1,
		SNI:       "cdn.example.net",
		PSK:       strings.Repeat("ef", 32),
		Verify:    "ca",
		FP:        "ios",
		Transport: "tcp",
		Remark:    "ReloadTUNTest",
	}
	cfgBytes, err := json.Marshal(mobileStartConfig{
		LinkURI:      link.Encode(),
		SocksPort:    29181,
		HTTPPort:     29182,
		RouteMode:    "rule",
		AsyncConnect: true,
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := StartEngine(string(cfgBytes)); err != nil {
		t.Fatalf("StartEngine failed: %v", err)
	}

	// Verify DirectDNSBypass is already enabled in tunnelExt Rule mode before StartTUN runs.
	mu.Lock()
	engBefore := engineInst
	mu.Unlock()
	if engBefore == nil {
		t.Fatal("expected non-nil engine after StartEngine")
	}
	if !engBefore.DirectDNSBypassEnabled() {
		t.Fatalf("expected DirectDNSBypassEnabled=true immediately in tunnel Rule mode before StartTUN")
	}

	if err := StartTUN(noopTunWriter{}, 1400); err != nil {
		t.Fatalf("StartTUN failed: %v", err)
	}

	// Simulate HTTP fallback /_ksl/reload adding a custom rule.
	reloadBytes, err := json.Marshal(mobileStartConfig{
		LinkURI:      link.Encode(),
		SocksPort:    29181,
		HTTPPort:     29182,
		RouteMode:    "rule",
		CustomRules:  []string{"DOMAIN-SUFFIX,baidu.com,DIRECT"},
		AsyncConnect: true,
	})
	if err != nil {
		t.Fatalf("marshal reload config: %v", err)
	}
	hdr := http.Header{"X-Kestrel-Token": []string{GetMgmtToken()}}
	code, _, respBody := handleLocalMgmt("POST", "/_ksl/reload", hdr, reloadBytes)
	if code != http.StatusOK || !strings.Contains(string(respBody), `"ok":true`) {
		t.Fatalf("POST /_ksl/reload failed: code=%d body=%s", code, string(respBody))
	}

	// Verify Origin header is rejected (403) and GET on mutating endpoint is rejected (405).
	badOriginHdr := http.Header{
		"X-Kestrel-Token": []string{GetMgmtToken()},
		"Origin":          []string{"https://evil.example"},
	}
	if c, _, _ := handleLocalMgmt("GET", "/_ksl/status", badOriginHdr, nil); c != http.StatusForbidden {
		t.Fatalf("expected 403 when Origin header present, got %d", c)
	}
	if c, _, _ := handleLocalMgmt("GET", "/_ksl/clear-logs", hdr, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /_ksl/clear-logs, got %d", c)
	}
	badTokHdr := http.Header{"X-Kestrel-Token": []string{"wrong-token"}}
	if c, _, _ := handleLocalMgmt("GET", "/_ksl/status", badTokHdr, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", c)
	}

	if stats := currentTUNStats(); stats == nil || !stats.Active {
		t.Fatalf("expected TUN stack to remain active after /_ksl/reload, got %+v", stats)
	}
	mu.Lock()
	engAfter := engineInst
	mu.Unlock()
	if engAfter == nil || engAfter == engBefore {
		t.Fatalf("expected fresh Engine instance after /_ksl/reload")
	}
	if !engAfter.DirectDNSBypassEnabled() {
		t.Fatalf("expected DirectDNSBypassEnabled=true preserved after /_ksl/reload")
	}

	_ = StopEngine()
	if w, mtu := peekLastTUN(); w != nil || mtu != 0 {
		t.Fatalf("expected StopEngine to clear saved TUN writer, got w=%v mtu=%d", w, mtu)
	}

	// Verify TUN restore failure on reload is propagated (not silently swallowed).
	if err := StartEngine(string(cfgBytes)); err != nil {
		t.Fatalf("StartEngine failed: %v", err)
	}
	tunMu.Lock()
	lastTunWriter = noopTunWriter{}
	lastTunMTU = 1400
	tunMu.Unlock()
	origStartTUN := startTUNFn
	startTUNFn = func(TunPacketWriter, int) error {
		return http.ErrServerClosed
	}
	t.Cleanup(func() { startTUNFn = origStartTUN })
	if err := startEngineWithOptions(string(reloadBytes), true); err == nil {
		t.Fatal("expected startEngineWithOptions to propagate TUN restore failure")
	}
	startTUNFn = origStartTUN

	// Verify port-conflict failure during ReloadEngineJSON restores previous working engine & TUN.
	if err := StartEngine(string(cfgBytes)); err != nil {
		t.Fatalf("StartEngine failed: %v", err)
	}
	if err := StartTUN(noopTunWriter{}, 1400); err != nil {
		t.Fatalf("StartTUN failed: %v", err)
	}
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	busyPort := busyLn.Addr().(*net.TCPAddr).Port
	conflictCfg, _ := json.Marshal(mobileStartConfig{
		LinkURI:      link.Encode(),
		SocksPort:    29183,
		HTTPPort:     busyPort,
		RouteMode:    "rule",
		AsyncConnect: true,
	})
	relEnv := ReloadEngineJSON(string(conflictCfg))
	if !strings.Contains(relEnv, `"ok":false`) || !strings.Contains(relEnv, "previous tunnel restored") {
		t.Fatalf("expected rollback success envelope on port conflict, got: %s", relEnv)
	}
	if stats := currentTUNStats(); stats == nil || !stats.Active {
		t.Fatalf("expected previous TUN restored after failed reload, got %+v", stats)
	}
	st := GetStatusJSON()
	if !strings.Contains(st, `"http_addr":"127.0.0.1:29182"`) {
		t.Fatalf("expected previous HTTP port 29182 restored in status, got: %s", st)
	}
}

func TestMobilePortBindingsConfigAndStatus(t *testing.T) {
	tmp := t.TempDir()
	InitCore(tmp, false)
	t.Cleanup(func() { _ = StopEngine() })

	lMain := &gft.Link{
		V:         4,
		Host:      "198.51.100.10",
		Port:      443,
		SNI:       "cdn0.example.net",
		PSK:       strings.Repeat("11", 16),
		Transport: "tcp",
		Remark:    "MainNode",
	}
	lExtra := &gft.Link{
		V:         4,
		Host:      "198.51.100.20",
		Port:      443,
		SNI:       "cdn1.example.net",
		PSK:       strings.Repeat("22", 16),
		Transport: "tcp",
		Remark:    "ExtraNode",
	}

	extraLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	extraPort := extraLn.Addr().(*net.TCPAddr).Port
	_ = extraLn.Close()

	cfgBytes, err := json.Marshal(mobileStartConfig{
		LinkURI:      lMain.Encode(),
		SocksPort:    29191,
		HTTPPort:     29192,
		RouteMode:    "rule",
		AsyncConnect: true,
		PortBindings: []mobilePortBinding{
			{Port: extraPort, LinkURI: lExtra.Encode(), Enabled: true, Remark: "DuoExtra"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := StartEngine(string(cfgBytes)); err != nil {
		t.Fatalf("StartEngine with port_bindings failed: %v", err)
	}
	st := GetStatusJSON()
	if !strings.Contains(st, `"port_bindings"`) || !strings.Contains(st, `"ExtraNode"`) {
		t.Fatalf("expected port_bindings with ExtraNode in GetStatusJSON, got: %s", st)
	}

	// Reload without port_bindings clears persisted extra bindings.
	clearBytes, _ := json.Marshal(mobileStartConfig{
		LinkURI:      lMain.Encode(),
		SocksPort:    29191,
		HTTPPort:     29192,
		RouteMode:    "rule",
		AsyncConnect: true,
	})
	if err := StartEngine(string(clearBytes)); err != nil {
		t.Fatalf("StartEngine reload clear failed: %v", err)
	}
	mu.Lock()
	eng := engineInst
	mu.Unlock()
	if got := eng.PortBindingsStatus(); len(got) != 0 {
		t.Fatalf("expected 0 port bindings after clearing reload, got %+v", got)
	}
}

func TestInvokeActionAndMultiNodeRuntimeSnapshot(t *testing.T) {
	tmp := t.TempDir()
	InitCore(tmp, true)
	t.Cleanup(func() {
		_ = StopEngine()
		InitCore(tmp, false)
	})

	l1 := &gft.Link{
		V:         4,
		Host:      "198.51.100.11",
		Port:      443,
		SNI:       "old.example.net",
		PSK:       strings.Repeat("33", 16),
		Verify:    "spki",
		Pin:       strings.Repeat("aa", 32),
		Transport: "rtc",
		Remark:    "NodeOne",
	}
	l2 := &gft.Link{
		V:         4,
		Host:      "198.51.100.12",
		Port:      443,
		SNI:       "two.example.net",
		PSK:       strings.Repeat("44", 16),
		Verify:    "ca",
		Transport: "tcp",
		Remark:    "NodeTwo",
	}

	// 1. Offline update_link re-encodes ksl4:// URI with rotated SNI & new remark.
	updRaw := InvokeAction("update_link", `{"uri":`+mustQuoteJSON(l1.Encode())+`,"sni":"new.example.net","remark":"NodeOne-New","hop_range":"21000-22000"}`)
	if !strings.Contains(updRaw, `"ok":true`) || !strings.Contains(updRaw, `"sni":"new.example.net"`) || !strings.Contains(updRaw, `"hop_range":"21000-22000"`) {
		t.Fatalf("update_link failed: %s", updRaw)
	}

	// 2. Offline parse_chain_uri supports colon format host:port:user:pass.
	cpRaw := InvokeAction("parse_chain_uri", `{"uri":"203.0.113.5:1080:alice:secretpass"}`)
	if !strings.Contains(cpRaw, `"ok":true`) || !strings.Contains(cpRaw, `"host":"203.0.113.5"`) || !strings.Contains(cpRaw, `"username":"alice"`) {
		t.Fatalf("parse_chain_uri failed: %s", cpRaw)
	}

	// 3. StartEngine with full nodes, node_groups, residential_nodes, block_stun_bypass, auto_failover.
	blockStun := true
	autoFO := true
	cfgBytes, err := json.Marshal(mobileStartConfig{
		LinkURI: l1.Encode(),
		Nodes: []mobileNodeEntry{
			{URI: l1.Encode(), Group: "HK", MonthlyQuotaGB: 100},
			{URI: l2.Encode(), Group: "US", MonthlyQuotaGB: 200},
		},
		NodeGroups: []string{"HK", "US"},
		ResidentialNodes: []client.ResidentialNode{
			{
				ID:           "res-1",
				Name:         "HomeUS",
				Protocol:     "socks5",
				Host:         "203.0.113.9",
				Port:         1080,
				Username:     "bob",
				Password:     "supersecretpw",
				FrontNodeIdx: 0,
			},
		},
		ActiveResidential: "res-1",
		SocksPort:         29291,
		HTTPPort:          29292,
		RouteMode:         "rule",
		AsyncConnect:      true,
		BlockStunBypass:   &blockStun,
		AutoFailover:      &autoFO,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := StartEngine(string(cfgBytes)); err != nil {
		t.Fatalf("StartEngine multi-node failed: %v", err)
	}

	// Verify status contains MAX parity metadata and NEVER leaks secrets/passwords.
	st := GetStatusJSON()
	for _, want := range []string{`"traffic_overview"`, `"node_groups"`, `"active_residential":"res-1"`, `"chain_active":true`, `"auto_failover":true`, `"block_stun_bypass":true`} {
		if !strings.Contains(st, want) {
			t.Fatalf("expected %s in status JSON, got: %s", want, st)
		}
	}
	for _, forbidden := range []string{"supersecretpw", l1.PSK, l2.PSK, "ksl4://", "gft3://"} {
		if strings.Contains(st, forbidden) {
			t.Fatalf("forbidden secret %q leaked in status JSON: %s", forbidden, st)
		}
	}

	// Verify /_ksl/action HTTP endpoint handles in-place hot mutations without dropping engine.
	hdr := http.Header{"X-Kestrel-Token": []string{GetMgmtToken()}}
	code, _, body := handleLocalMgmt("POST", "/_ksl/action", hdr, []byte(`{"action":"set_block_stun","payload":{"enabled":false}}`))
	if code != http.StatusOK || !strings.Contains(string(body), `"block_stun_bypass":false`) {
		t.Fatalf("POST /_ksl/action set_block_stun failed: code=%d body=%s", code, string(body))
	}
	code, _, body = handleLocalMgmt("POST", "/_ksl/action", hdr, []byte(`{"action":"set_auto_failover","payload":{"enabled":false}}`))
	if code != http.StatusOK || !strings.Contains(string(body), `"auto_failover":false`) {
		t.Fatalf("POST /_ksl/action set_auto_failover failed: code=%d body=%s", code, string(body))
	}
	code, _, body = handleLocalMgmt("POST", "/_ksl/action", hdr, []byte(`{"action":"set_custom_rules","payload":{"lines":["DOMAIN-SUFFIX,example.cn,DIRECT"]}}`))
	if code != http.StatusOK || !strings.Contains(string(body), `"DOMAIN-SUFFIX,example.cn,DIRECT"`) {
		t.Fatalf("POST /_ksl/action set_custom_rules failed: code=%d body=%s", code, string(body))
	}

	// Verify residential_sync preserves client UUID ID mapping on live activation & ping.
	syncPayload := `{
		"action": "residential_sync",
		"payload": {
			"nodes": [
				{
					"id": "res-uuid-alpha",
					"name": "AlphaISP",
					"protocol": "socks5",
					"host": "203.0.113.10",
					"port": 1080,
					"username": "u1",
					"password": "alpha-secret-password",
					"front_node_idx": 0
				},
				{
					"id": "res-uuid-beta",
					"name": "LiveISP",
					"protocol": "socks5",
					"host": "203.0.113.11",
					"port": 1080,
					"username": "u2",
					"password": "beta-secret-password",
					"front_node_idx": 1
				}
			],
			"active": "res-uuid-beta"
		}
	}`
	code, _, body = handleLocalMgmt("POST", "/_ksl/action", hdr, []byte(syncPayload))
	if code != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("POST /_ksl/action residential_sync activate failed: code=%d body=%s", code, string(body))
	}
	stAfterSync := GetStatusJSON()
	if !strings.Contains(stAfterSync, `"chain_active":true`) || !strings.Contains(stAfterSync, `203.0.113.11:1080`) {
		t.Fatalf("expected active chain 203.0.113.11:1080 after residential_sync, got: %s", stAfterSync)
	}
	for _, secret := range []string{"alpha-secret-password", "beta-secret-password"} {
		if strings.Contains(stAfterSync, secret) {
			t.Fatalf("residential password %q leaked in status JSON: %s", secret, stAfterSync)
		}
	}
	rpRaw := InvokeAction("residential_ping", `{"id":"res-uuid-beta"}`)
	if !strings.Contains(rpRaw, `"id":"res-uuid-beta"`) || strings.Contains(rpRaw, "家宽节点不存在") {
		t.Fatalf("residential_ping failed to resolve UUID ID res-uuid-beta: %s", rpRaw)
	}
	code, _, body = handleLocalMgmt("POST", "/_ksl/action", hdr, []byte(`{"action":"residential_sync","payload":{"nodes":[],"active":""}}`))
	if code != http.StatusOK {
		t.Fatalf("POST /_ksl/action residential_sync deactivate failed: code=%d body=%s", code, string(body))
	}
	if stOff := GetStatusJSON(); !strings.Contains(stOff, `"chain_active":false`) {
		t.Fatalf("expected chain_active=false after residential_sync deactivate, got: %s", stOff)
	}

	// Verify traffic_stats & traffic_reset work both online and offline.
	if ts := InvokeAction("traffic_stats", "{}"); !strings.Contains(ts, `"ok":true`) || !strings.Contains(ts, `"daily"`) {
		t.Fatalf("online traffic_stats failed: %s", ts)
	}
	_ = StopEngine()
	if tsOff := InvokeAction("traffic_stats", "{}"); !strings.Contains(tsOff, `"ok":true`) || !strings.Contains(tsOff, `"daily"`) {
		t.Fatalf("offline traffic_stats failed: %s", tsOff)
	}
	if tr := InvokeAction("traffic_reset", "{}"); !strings.Contains(tr, `"ok":true`) {
		t.Fatalf("offline traffic_reset failed: %s", tr)
	}
}

func mustQuoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
