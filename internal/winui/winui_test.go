//go:build windows

package winui

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ghostframe/internal/client"
	"ghostframe/internal/gft"
)

func TestUIServerAuthAndEndpoints(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	uri := (&gft.Link{
		V:      3,
		Host:   "example.com",
		Port:   443,
		SNI:    "example.com",
		PSK:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Verify: "ca",
		Remark: "HK-Edge",
	}).Encode()
	if _, err := eng.ImportLink(uri, true); err != nil {
		t.Fatal(err)
	}
	eng.RecordTargetTraffic("upload-heavy.example.com:443", 25*1024*1024, 1024)

	srv, err := startUIServer(eng, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	base := "http://" + srv.addr

	// 1. API without X-Kestrel-Token must return 403.
	rAPINoTok, err := http.Get(base + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = rAPINoTok.Body.Close()
	if rAPINoTok.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Kestrel-Token, got %d", rAPINoTok.StatusCode)
	}

	// 4. GET /api/status?tab=routes returns status + top_uploads without history field.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/status?tab=routes", nil)
	req.Header.Set("X-Kestrel-Token", srv.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status endpoint returned %d", resp.StatusCode)
	}
	if _, hasHist := st["history"]; hasHist {
		t.Fatal("status endpoint must omit 60s history points")
	}
	ups, _ := st["top_uploads"].([]any)
	if len(ups) == 0 {
		t.Fatal("expected top_uploads populated on routes tab")
	}

	// 5. GET /api/nodes/qr?index=0 renders SVG QR via qr.RenderSVG.
	qrReq, _ := http.NewRequest(http.MethodGet, base+"/api/nodes/qr?index=0", nil)
	qrReq.Header.Set("X-Kestrel-Token", srv.Token())
	qrResp, err := http.DefaultClient.Do(qrReq)
	if err != nil {
		t.Fatal(err)
	}
	var qrBody map[string]any
	_ = json.NewDecoder(qrResp.Body).Decode(&qrBody)
	_ = qrResp.Body.Close()
	if svg, _ := qrBody["svg"].(string); !strings.Contains(svg, "<svg") {
		t.Fatalf("expected valid SVG QR output, got %q", svg)
	}

	// 6. Async mode switch / rule append / diagnostic snapshot all work without blocking.
	appendReq, _ := http.NewRequest(http.MethodPost, base+"/api/rules/append", strings.NewReader(`{"rule":"DOMAIN-SUFFIX,corp.example.cn,DIRECT"}`))
	appendReq.Header.Set("X-Kestrel-Token", srv.Token())
	aResp, err := http.DefaultClient.Do(appendReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = aResp.Body.Close()
	if aResp.StatusCode != http.StatusOK {
		t.Fatalf("append rule failed: %d", aResp.StatusCode)
	}
	if !eng.CanStaticDirect("app.corp.example.cn:443") {
		t.Fatal("expected CanStaticDirect true after appending custom DIRECT rule")
	}

	routeReq, _ := http.NewRequest(http.MethodPost, base+"/api/mode/route", strings.NewReader(`{"mode":"global"}`))
	routeReq.Header.Set("X-Kestrel-Token", srv.Token())
	start := time.Now()
	rmResp, err := http.DefaultClient.Do(routeReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = rmResp.Body.Close()
	if rmResp.StatusCode != http.StatusAccepted || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected fast async 202 for /api/mode/route, got %d in %v", rmResp.StatusCode, time.Since(start))
	}

	diagReq, _ := http.NewRequest(http.MethodPost, base+"/api/diagnostic", nil)
	diagReq.Header.Set("X-Kestrel-Token", srv.Token())
	dResp, err := http.DefaultClient.Do(diagReq)
	if err != nil {
		t.Fatal(err)
	}
	var diagBody map[string]any
	_ = json.NewDecoder(dResp.Body).Decode(&diagBody)
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK || !strings.Contains(strVal(diagBody["text"]), "Kestrel Pro Diagnostic Snapshot") {
		t.Fatalf("diagnostic export failed: status=%d body=%v", dResp.StatusCode, diagBody)
	}

	// 7. Close behavior toggle persists in Engine and /api/status.
	if !eng.CloseToTray() {
		t.Fatal("expected CloseToTray default true")
	}
	cbReq, _ := http.NewRequest(http.MethodPost, base+"/api/settings/close-behavior", strings.NewReader(`{"close_to_tray":false}`))
	cbReq.Header.Set("X-Kestrel-Token", srv.Token())
	cbResp, err := http.DefaultClient.Do(cbReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK || eng.CloseToTray() {
		t.Fatalf("expected CloseToTray false after toggle, status=%d CloseToTray=%v", cbResp.StatusCode, eng.CloseToTray())
	}
}

func TestTabScopedStatusAndAppInfo(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	uri := (&gft.Link{
		V: 4, Host: "example.com", Port: 443, SNI: "example.com",
		PSK: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Verify: "ca", Remark: "TabTest",
	}).Encode()
	if _, err := eng.ImportLink(uri, true); err != nil {
		t.Fatal(err)
	}

	srv, err := startUIServer(eng, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	getTab := func(tab string) map[string]any {
		req, _ := http.NewRequest(http.MethodGet, "http://"+srv.addr+"/api/status?tab="+tab, nil)
		req.Header.Set("X-Kestrel-Token", srv.Token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	ov := getTab("overview")
	if _, ok := ov["history"]; ok {
		t.Fatal("overview tab must omit history")
	}
	if _, ok := ov["recent_routes"]; ok {
		t.Fatal("overview tab must omit recent_routes")
	}
	if strVal(ov["clash_yaml"]) == "" || strVal(ov["link_uri"]) == "" {
		t.Fatal("overview tab must include clash_yaml and link_uri")
	}

	nd := getTab("nodes")
	for _, k := range []string{"history", "recent_routes", "clash_yaml", "link_uri", "custom_rules"} {
		if _, ok := nd[k]; ok {
			t.Fatalf("nodes tab must omit %q", k)
		}
	}

	rt := getTab("routes")
	if _, ok := rt["recent_routes"]; !ok {
		t.Fatal("routes tab must include recent_routes")
	}
	for _, k := range []string{"history", "clash_yaml", "link_uri"} {
		if _, ok := rt[k]; ok {
			t.Fatalf("routes tab must omit %q", k)
		}
	}

	stTab := getTab("settings")
	if _, ok := stTab["app_install"]; !ok {
		t.Fatal("settings tab must include app_install metadata")
	}
	if _, ok := stTab["update_state"]; !ok {
		t.Fatal("settings tab must include update_state metadata")
	}
	infoReq, _ := http.NewRequest(http.MethodGet, "http://"+srv.addr+"/api/app/info", nil)
	infoReq.Header.Set("X-Kestrel-Token", srv.Token())
	infoResp, err := http.DefaultClient.Do(infoReq)
	if err != nil {
		t.Fatal(err)
	}
	defer infoResp.Body.Close()
	if infoResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/app/info returned %d", infoResp.StatusCode)
	}
}

func TestUIServerNodeGroupsAndResidentialEndpoints(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	uri := (&gft.Link{
		V: 4, Host: "edge.example.com", Port: 443, SNI: "edge.example.com",
		PSK: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Verify: "ca", Remark: "US-Front",
	}).Encode()
	if _, err := eng.ImportLink(uri, true); err != nil {
		t.Fatal(err)
	}

	srv, err := startUIServer(eng, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	base := "http://" + srv.addr

	post := func(path string, body any) map[string]any {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(raw))
		req.Header.Set("X-Kestrel-Token", srv.Token())
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s returned status %d", path, resp.StatusCode)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	post("/api/nodes/groups/add", map[string]any{"name": "美国"})
	post("/api/nodes/group", map[string]any{"index": 0, "group": "美国"})

	imp := post("/api/residential/import", map[string]any{
		"text":           "https://res.example.com:7161#Brea-Home",
		"front_node_idx": 0,
	})
	nodeMap, _ := imp["node"].(map[string]any)
	resID, _ := nodeMap["id"].(string)
	if resID == "" {
		t.Fatalf("expected residential id, got %+v", imp)
	}

	post("/api/residential/front", map[string]any{"id": resID, "front_node_idx": 0})
	post("/api/residential/activate", map[string]any{"id": resID})

	req, _ := http.NewRequest(http.MethodGet, base+"/api/status?tab=nodes", nil)
	req.Header.Set("X-Kestrel-Token", srv.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if st["active_residential"] != resID {
		t.Fatalf("expected active_residential=%q, got %v", resID, st["active_residential"])
	}

	post("/api/residential/delete", map[string]any{"id": resID})
	post("/api/nodes/groups/delete", map[string]any{"name": "美国"})
}

type fakeTunCtrl struct {
	eng          *client.Engine
	tunActive    bool
	liveStun     bool
	syncStrictFn func() error
}

func (f *fakeTunCtrl) Status() map[string]any {
	bs := f.eng.BlockStunBypass()
	if f.tunActive {
		bs = f.liveStun
	}
	return map[string]any{
		"supported":         true,
		"service_state":     "running",
		"tun_enabled":       false,
		"tun_active":        f.tunActive,
		"block_stun_bypass": bs,
	}
}
func (f *fakeTunCtrl) InstallService() error   { return nil }
func (f *fakeTunCtrl) UninstallService() error { return nil }
func (f *fakeTunCtrl) SetEnabled(bool) error   { return nil }
func (f *fakeTunCtrl) UpdateOptions(mtu int, strictRoute bool, stackMode string, bypassDomains, excludeCIDRs []string) error {
	enabled, _, _, _ := f.eng.TunConfig()
	if err := f.eng.SetTunConfig(enabled, mtu, strictRoute, bypassDomains); err != nil {
		return err
	}
	return f.eng.SetTunAdvanced(stackMode, excludeCIDRs)
}
func (f *fakeTunCtrl) SyncEngineState() {}
func (f *fakeTunCtrl) SyncEngineStateStrict() error {
	if f.syncStrictFn != nil {
		return f.syncStrictFn()
	}
	return nil
}
func (f *fakeTunCtrl) EnableLockdown(appPaths []string, _ uint32, mode string, _ bool) (map[string]any, error) {
	if mode == "" {
		mode = "tun_only"
	}
	return map[string]any{"lockdown_active": true, "lockdown_mode": mode, "lockdown_apps": appPaths}, nil
}
func (f *fakeTunCtrl) DisableLockdown() (map[string]any, error) {
	return map[string]any{"lockdown_active": false, "lockdown_mode": "none"}, nil
}
func (f *fakeTunCtrl) SetOnEvent(func(string, map[string]any)) {}
func (f *fakeTunCtrl) Close()                                  {}

func TestBlockStunSyncConsistencyAndInactiveToggle(t *testing.T) {
	client.SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctrl := &fakeTunCtrl{
		eng:       eng,
		tunActive: false,
		syncStrictFn: func() error {
			return errors.New("tun inactive pipe err")
		},
	}
	srv, err := startUIServer(eng, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.tunCtrl = ctrl
	defer srv.Close()
	base := "http://" + srv.addr

	doReq := func(method, path, body string) (int, map[string]any) {
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		} else {
			rdr = strings.NewReader("")
		}
		req, _ := http.NewRequest(method, base+path, rdr)
		req.Header.Set("X-Kestrel-Token", srv.Token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Inactive TUN: toggling off must succeed (200), persist, and show updated toast.
	code, resp := doReq(http.MethodPost, "/api/mode/block-stun", `{"enabled":false}`)
	if code != http.StatusOK || resp["block_stun_bypass"] != false {
		t.Fatalf("expected 200 with block_stun_bypass=false, got code=%d resp=%v", code, resp)
	}

	_, ov := doReq(http.MethodGet, "/api/status?tab=overview", "")
	_, ts := doReq(http.MethodGet, "/api/tun/status", "")
	tunObj, _ := ov["tun"].(map[string]any)
	toastObj, _ := ov["toast"].(map[string]any)
	if ov["block_stun_bypass"] != false || tunObj["block_stun_bypass"] != false || ts["block_stun_bypass"] != false {
		t.Fatalf("inconsistent block_stun_bypass: ov=%v tun=%v ts=%v", ov["block_stun_bypass"], tunObj["block_stun_bypass"], ts["block_stun_bypass"])
	}
	if toastObj["text"] != "已关闭 STUN 防泄露 (允许 STUN/TURN 绕过直连)" {
		t.Fatalf("unexpected disable toast text: %v", toastObj["text"])
	}

	// Calling /api/tun/settings must NOT reset block_stun_bypass.
	code, _ = doReq(http.MethodPost, "/api/tun/settings", `{"mtu":1450,"strict_route":true,"stack":"mixed","bypass_domains":[],"exclude_cidrs":[]}`)
	if code != http.StatusOK {
		t.Fatalf("/api/tun/settings failed with %d", code)
	}
	if eng.BlockStunBypass() {
		t.Fatal("expected /api/tun/settings to preserve block_stun_bypass=false")
	}

	// Active TUN with sync failure must return 502.
	ctrl.tunActive = true
	ctrl.liveStun = false
	code, _ = doReq(http.MethodPost, "/api/mode/block-stun", `{"enabled":true}`)
	if code != http.StatusBadGateway {
		t.Fatalf("expected 502 when active TUN sync fails, got %d", code)
	}

	// Active TUN with liveStun=true must align top-level status and tun.block_stun_bypass.
	ctrl.liveStun = true
	_, ov2 := doReq(http.MethodGet, "/api/status?tab=overview", "")
	tunObj2, _ := ov2["tun"].(map[string]any)
	if ov2["block_stun_bypass"] != true || tunObj2["block_stun_bypass"] != true {
		t.Fatalf("expected live active TUN block_stun_bypass=true across status, got ov=%v tun=%v", ov2["block_stun_bypass"], tunObj2["block_stun_bypass"])
	}
}

func TestSetNodeQuotaEndpoint(t *testing.T) {
	client.SetNoSysProxy(true)
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	uri := (&gft.Link{
		V:      3,
		Host:   "example.com",
		Port:   443,
		SNI:    "example.com",
		PSK:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Verify: "ca",
		Remark: "N1",
	}).Encode()
	if _, err := eng.ImportLink(uri, false); err != nil {
		t.Fatal(err)
	}

	srv, err := startUIServer(eng, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	base := "http://" + srv.addr

	postQuota := func(body string) int {
		req, _ := http.NewRequest(http.MethodPost, base+"/api/nodes/quota", strings.NewReader(body))
		req.Header.Set("X-Kestrel-Token", srv.Token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := postQuota(`{"index":0,"monthly_quota_gb":800}`); code != http.StatusOK {
		t.Fatalf("expected 200 setting quota, got %d", code)
	}
	statusReq, _ := http.NewRequest(http.MethodGet, base+"/api/status?tab=nodes", nil)
	statusReq.Header.Set("X-Kestrel-Token", srv.Token())
	resp, err := http.DefaultClient.Do(statusReq)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/status, got %d", resp.StatusCode)
	}
	var st struct {
		Nodes []client.NodeSummary `json:"nodes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if len(st.Nodes) != 1 || st.Nodes[0].MonthlyQuotaGB != 800 {
		t.Fatalf("expected MonthlyQuotaGB=800 in status, got %+v", st.Nodes)
	}

	if code := postQuota(`{"index":0,"monthly_quota_gb":0}`); code != http.StatusOK {
		t.Fatalf("expected 200 clearing quota, got %d", code)
	}
	if code := postQuota(`{"index":0,"monthly_quota_gb":-5}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative quota, got %d", code)
	}
}
