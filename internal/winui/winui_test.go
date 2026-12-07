//go:build windows

package winui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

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

	// 1. Root page without valid token must return 403 Forbidden.
	rNoTok, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = rNoTok.Body.Close()
	if rNoTok.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing root token, got %d", rNoTok.StatusCode)
	}

	// 2. Root page with valid token serves Porcelain Light UI without waveform charts.
	rOK, err := http.Get(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	var htmlBuf bytes.Buffer
	_, _ = htmlBuf.ReadFrom(rOK.Body)
	_ = rOK.Body.Close()
	if rOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", rOK.StatusCode)
	}
	html := htmlBuf.String()
	if !strings.Contains(html, srv.Token()) || !strings.Contains(html, "#F4F6F9") {
		t.Fatal("rendered HTML missing injected session token or Porcelain palette")
	}
	if strings.Contains(html, "TrafficWaveform") {
		t.Fatal("desktop UI must not contain TrafficWaveform chart")
	}
	if strings.Contains(html, "setInterval(pollStatus, 450)") {
		t.Fatal("desktop UI must not use hardcoded 450ms background polling")
	}
	if !strings.Contains(html, "visibilitychange") || !strings.Contains(html, "document.hidden") || !strings.Contains(html, "setInterval(pollStatus, 1000)") {
		t.Fatal("desktop UI must use visibilitychange-aware 1000ms polling")
	}

	// 3. API without X-Kestrel-Token must return 403.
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

func TestWebView2HostInitializationSmoke(t *testing.T) {
	if _, err := findEmbeddedWebViewDLL(); err != nil {
		t.Skipf("Edge WebView2 runtime unavailable in test environment: %v", err)
	}
	// Isolate WebView2 userDataFolder so the smoke test does not collide with a live Kestrel Pro instance (0x800700AA).
	t.Setenv("LOCALAPPDATA", t.TempDir())

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	_, _, _ = pCoInitializeEx.Call(0, coinitApartmentThreaded)
	defer pCoUninitialize.Call()

	hInst, _, _ := pGetModuleHandleW.Call(0)
	cls := utf16Ptr("KestrelWV2TestWndClass")
	wcx := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   pDefWindowProcW.Addr(),
		HInstance:     hInst,
		LpszClassName: cls,
	}
	_, _, _ = pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))
	runtime.KeepAlive(&wcx)
	runtime.KeepAlive(cls)

	hwnd, _, err := pCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(utf16Ptr("WV2Test"))),
		wsOverlappedWindow,
		0, 0, 640, 480,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		t.Fatalf("CreateWindowExW failed: %v", err)
	}
	defer func() {
		_, _, _ = user32.NewProc("DestroyWindow").Call(hwnd)
	}()

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	srv, err := startUIServer(eng, hwnd, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	wv, err := newWebView2Host(hwnd, srv.URL(), func(reason string) {
		t.Logf("WebView2 async failure callback: %s", reason)
	}, nil)
	if err != nil {
		t.Fatalf("newWebView2Host failed: %v", err)
	}
	defer wv.Close()

	pPeek := user32.NewProc("PeekMessageW")
	deadline := time.Now().Add(8 * time.Second)
	var msg msgW
	for time.Now().Before(deadline) {
		wv.mu.Lock()
		ready := wv.ready
		failed := wv.failed
		failErr := wv.failErr
		wv.mu.Unlock()
		if failed {
			t.Fatalf("WebView2 initialization reported error: %s", failErr)
		}
		if ready {
			break
		}
		for {
			r, _, _ := pPeek.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1) // PM_REMOVE=1
			if r == 0 {
				break
			}
			_, _, _ = pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			_, _, _ = pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
		time.Sleep(15 * time.Millisecond)
	}

	wv.mu.Lock()
	ready := wv.ready
	ctrl := wv.ctrl
	wvPtr := wv.webview
	wv.mu.Unlock()
	if !ready || ctrl == 0 || wvPtr == 0 {
		t.Fatalf("WebView2 controller did not become ready in time (ready=%v ctrl=0x%x webview=0x%x)", ready, ctrl, wvPtr)
	}
	wv.Resize()
	wv.mu.Lock()
	pfTok := wv.procFailedToken
	wv.mu.Unlock()
	if pfTok.Value == 0 {
		t.Fatalf("expected non-zero EventRegistrationToken from ICoreWebView2::add_ProcessFailed (slot 25)")
	}
}

func TestEnsureWebView2BrowserArgsAndTabScopedStatus(t *testing.T) {
	origVal, hadOrig := os.LookupEnv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
	defer func() {
		if hadOrig {
			_ = os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", origVal)
		} else {
			_ = os.Unsetenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
		}
	}()

	_ = os.Unsetenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
	ensureWebView2BrowserArgs()
	if got := os.Getenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"); got != defaultWebView2BrowserArgs {
		t.Fatalf("expected default software rendering args %q, got %q", defaultWebView2BrowserArgs, got)
	}

	// Explicit caller value must be preserved.
	_ = os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--custom-flag")
	ensureWebView2BrowserArgs()
	if got := os.Getenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"); got != "--custom-flag" {
		t.Fatalf("expected explicit browser args preserved, got %q", got)
	}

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
