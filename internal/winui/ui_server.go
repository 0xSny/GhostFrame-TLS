//go:build windows

package winui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ghostframe/internal/client"
	"ghostframe/internal/qr"
	"ghostframe/internal/tunsvc"
	"ghostframe/internal/wininstall"
)

type toastState struct {
	Text    string `json:"text"`
	Err     bool   `json:"err"`
	Success bool   `json:"success"`
	Seq     uint64 `json:"seq"`
}

type updateUIState struct {
	Status     string                    `json:"status"` // "idle", "checking", "up_to_date", "available", "downloading", "applying", "error"
	Latest     *client.ClientReleaseInfo `json:"latest,omitempty"`
	Downloaded int64                     `json:"downloaded"`
	Total      int64                     `json:"total"`
	Pct        int                       `json:"pct"`
	Error      string                    `json:"error,omitempty"`
	CheckedAt  string                    `json:"checked_at,omitempty"`
}

// uiServer serves the strictly authenticated 127.0.0.1 loopback JSON API
// and dispatches all mutating Engine calls off the UI thread.
type uiServer struct {
	eng           *client.Engine
	tunCtrl       TunController
	autostartName string
	autostartExe  string
	hwnd          uintptr
	token         string
	listener      net.Listener
	srv           *http.Server
	addr          string
	onTraySync    func()
	onQuitMu      sync.Mutex
	onQuitFn      func()
	switchSeq     atomic.Uint64
	rulesUpdate   atomic.Bool

	updAvail atomic.Bool
	updTag   atomic.Value
	updMu    sync.Mutex
	updState updateUIState

	toastMu    sync.Mutex
	toast      toastState
	toastUntil time.Time
	toastSeq   atomic.Uint64

	events       *eventBroker
	guardSession *guardSessionManager
	stopOnce     sync.Once
	stopCh       chan struct{}
}

func generateSessionToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func startUIServer(eng *client.Engine, hwnd uintptr, onTraySync func()) (*uiServer, error) {
	return startUIServerWithName(eng, hwnd, onTraySync, "")
}

func startUIServerWithName(eng *client.Engine, hwnd uintptr, onTraySync func(), autostartName string) (*uiServer, error) {
	tok, err := generateSessionToken()
	if err != nil {
		return nil, fmt.Errorf("generate UI session token: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen UI loopback: %w", err)
	}
	s := &uiServer{
		eng:           eng,
		hwnd:          hwnd,
		token:         tok,
		listener:      ln,
		addr:          ln.Addr().String(),
		onTraySync:    onTraySync,
		autostartName: autostartName,
		updState:      updateUIState{Status: "idle"},
		events:        newEventBroker(),
		stopCh:        make(chan struct{}),
	}
	s.guardSession = newGuardSessionManager(eng, nil, func(gs GuardSessionStatus) {
		s.events.Publish("guard_session_changed", map[string]any{
			"active":        gs.Active,
			"caller_pid":    gs.CallerPID,
			"ui_locked":     gs.UILocked,
			"ui_lock_label": gs.UILockLabel,
			"expires_at":    gs.ExpiresAt,
			"warning":       gs.Warning,
		})
	}, s.setToast)
	s.guardSession.StartWatchdog()
	eng.SetOnStateEvent(func(eventType string, payload map[string]any) {
		s.events.Publish(eventType, payload)
	})
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	if !client.IsMockSysProxy() {
		go func() {
			time.Sleep(8 * time.Second)
			s.runUpdateCheck(true)
		}()
	}
	return s, nil
}

func (s *uiServer) SetQuitFn(fn func()) {
	s.onQuitMu.Lock()
	s.onQuitFn = fn
	s.onQuitMu.Unlock()
}

func (s *uiServer) triggerQuit() {
	s.onQuitMu.Lock()
	fn := s.onQuitFn
	s.onQuitMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *uiServer) Token() string {
	return s.token
}

func (s *uiServer) SetHWND(hwnd uintptr) {
	s.hwnd = hwnd
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// StartHeadlessAPIServer starts the loopback authenticated JSON API server without
// launching WebView2 or any Win32 window (used by Kestrel-Max native Rust GUI).
func StartHeadlessAPIServer(eng *client.Engine, tunCtrl TunController, onQuit func()) (addr, token string, closeFn func(), err error) {
	s, err := startUIServerWithName(eng, 0, nil, wininstall.MaxRunValueName)
	if err != nil {
		return "", "", nil, err
	}
	if exe, eerr := os.Executable(); eerr == nil && exe != "" {
		cand := filepath.Join(filepath.Dir(exe), "Kestrel-Max.exe")
		if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
			s.autostartExe = cand
		} else {
			s.autostartExe = exe
		}
	}
	s.SetTunCtrl(tunCtrl)
	s.SetQuitFn(onQuit)
	return s.addr, s.token, s.Close, nil
}

func (s *uiServer) SetTunCtrl(ctrl TunController) {
	s.tunCtrl = ctrl
	if s.guardSession != nil {
		s.guardSession.SetTunCtrl(ctrl)
	}
	if ctrl != nil {
		ctrl.SetOnEvent(func(eventType string, payload map[string]any) {
			s.events.Publish(eventType, payload)
		})
	}
}

func (s *uiServer) syncTun() {
	if s.tunCtrl != nil {
		s.tunCtrl.SyncEngineState()
	}
}

func (s *uiServer) Close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
	if s.guardSession != nil {
		s.guardSession.Close()
	}
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
		_ = s.srv.Shutdown(ctx)
		cancel()
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

func (s *uiServer) setToast(msg string, isErr bool) {
	seq := s.toastSeq.Add(1)
	s.toastMu.Lock()
	s.toast = toastState{
		Text:    msg,
		Err:     isErr,
		Success: !isErr && strings.Contains(msg, "已"),
		Seq:     seq,
	}
	s.toastUntil = time.Now().Add(3 * time.Second)
	s.toastMu.Unlock()
}

func (s *uiServer) setToastSuccess(msg string) {
	seq := s.toastSeq.Add(1)
	s.toastMu.Lock()
	s.toast = toastState{
		Text:    msg,
		Err:     false,
		Success: true,
		Seq:     seq,
	}
	s.toastUntil = time.Now().Add(3 * time.Second)
	s.toastMu.Unlock()
}

func (s *uiServer) currentToast() *toastState {
	now := time.Now()
	s.toastMu.Lock()
	defer s.toastMu.Unlock()
	if s.toast.Text == "" || now.After(s.toastUntil) {
		return nil
	}
	cp := s.toast
	return &cp
}

func (s *uiServer) notifyTray() {
	if s.onTraySync != nil {
		s.onTraySync()
	}
}

func (s *uiServer) tokenValid(candidate string) bool {
	if len(candidate) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.token)) == 1
}

func (s *uiServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")

	if !s.tokenValid(r.Header.Get("X-Kestrel-Token")) {
		writeJSONError(w, http.StatusForbidden, "forbidden: invalid session token")
		return
	}

	switch r.URL.Path {
	case "/api/status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleStatus(w, r)
	case "/api/connect":
		s.requirePost(w, r, s.handleConnect)
	case "/api/disconnect":
		s.requirePost(w, r, s.handleDisconnect)
	case "/api/ping":
		s.requirePost(w, r, s.handlePing)
	case "/api/sni/rotate":
		s.requirePost(w, r, s.handleRotateSNI)
	case "/api/nodes/ping":
		s.requirePost(w, r, s.handleNodePing)
	case "/api/nodes/ping-all":
		s.requirePost(w, r, s.handleNodesPingAll)
	case "/api/nodes/select":
		s.requirePost(w, r, s.handleNodeSelect)
	case "/api/nodes/rename":
		s.requirePost(w, r, s.handleNodeRename)
	case "/api/nodes/delete":
		s.requirePost(w, r, s.handleNodeDelete)
	case "/api/nodes/import":
		s.requirePost(w, r, s.handleNodesImport)
	case "/api/nodes/groups/add":
		s.requirePost(w, r, s.handleAddNodeGroup)
	case "/api/nodes/groups/delete":
		s.requirePost(w, r, s.handleDeleteNodeGroup)
	case "/api/nodes/group":
		s.requirePost(w, r, s.handleSetNodeGroup)
	case "/api/nodes/quota":
		s.requirePost(w, r, s.handleSetNodeQuota)
	case "/api/residential/import":
		s.requirePost(w, r, s.handleResidentialImport)
	case "/api/residential/update":
		s.requirePost(w, r, s.handleResidentialUpdate)
	case "/api/residential/delete":
		s.requirePost(w, r, s.handleResidentialDelete)
	case "/api/residential/front":
		s.requirePost(w, r, s.handleResidentialFront)
	case "/api/residential/activate":
		s.requirePost(w, r, s.handleResidentialActivate)
	case "/api/residential/ping":
		s.requirePost(w, r, s.handleResidentialPing)
	case "/api/residential/check":
		s.requirePost(w, r, s.handleResidentialCheck)
	case "/api/nodes/disconnect-draining":
		s.requirePost(w, r, s.handleDisconnectDraining)
	case "/api/nodes/qr":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleNodeQR(w, r)
	case "/api/mode/route":
		s.requirePost(w, r, s.handleSetRouteMode)
	case "/api/mode/transport":
		s.requirePost(w, r, s.handleSetTransport)
	case "/api/mode/ipv6":
		s.requirePost(w, r, s.handleSetIPv6)
	case "/api/mode/block-stun":
		s.requirePost(w, r, s.handleSetBlockStun)
	case "/api/proxy/rebind":
		s.requirePost(w, r, s.handleRebindProxy)
	case "/api/proxy/toggle":
		s.requirePost(w, r, s.handleToggleSysProxy)
	case "/api/proxy/listeners":
		s.requirePost(w, r, s.handleSetProxyListeners)
	case "/api/guard/session/enter":
		s.requirePost(w, r, s.handleGuardSessionEnter)
	case "/api/guard/session/heartbeat":
		s.requirePost(w, r, s.handleGuardSessionHeartbeat)
	case "/api/guard/session/exit":
		s.requirePost(w, r, s.handleGuardSessionExit)
	case "/api/events":
		s.handleEvents(w, r)
	case "/api/settings/ports":
		s.requirePost(w, r, s.handleSetPorts)
	case "/api/settings/params":
		s.requirePost(w, r, s.handleSetParams)
	case "/api/settings/chain-proxy":
		s.requirePost(w, r, s.handleSetChainProxy)
	case "/api/settings/port-bindings":
		s.requirePost(w, r, s.handleSetPortBindings)
	case "/api/settings/close-behavior":
		s.requirePost(w, r, s.handleSetCloseBehavior)
	case "/api/settings/failover":
		s.requirePost(w, r, s.handleSetAutoFailover)
	case "/api/rules/append":
		s.requirePost(w, r, s.handleAppendRule)
	case "/api/rules/set":
		s.requirePost(w, r, s.handleSetRules)
	case "/api/rules/update":
		s.requirePost(w, r, s.handleUpdateRules)
	case "/api/rules/ads":
		s.requirePost(w, r, s.handleSetBlockAds)
	case "/api/logs/clear":
		s.requirePost(w, r, s.handleClearLogs)
	case "/api/diagnostic":
		s.requirePost(w, r, s.handleDiagnostic)
	case "/api/clipboard":
		s.handleClipboard(w, r)
	case "/api/app/info":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleAppInfo(w, r)
	case "/api/app/install-system":
		s.requirePost(w, r, s.handleInstallSystem)
	case "/api/app/quit":
		s.requirePost(w, r, s.handleAppQuit)
	case "/api/power/wake":
		s.requirePost(w, r, s.handlePowerWake)
	case "/api/settings/autostart":
		s.requirePost(w, r, s.handleSetAutostart)
	case "/api/update/check":
		s.requirePost(w, r, s.handleUpdateCheck)
	case "/api/update/apply":
		s.requirePost(w, r, s.handleUpdateApply)
	case "/api/tun/status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleTunStatus(w, r)
	case "/api/tun/toggle":
		s.requirePost(w, r, s.handleTunToggle)
	case "/api/tun/service/install":
		s.requirePost(w, r, s.handleTunServiceInstall)
	case "/api/tun/service/uninstall":
		s.requirePost(w, r, s.handleTunServiceUninstall)
	case "/api/tun/settings":
		s.requirePost(w, r, s.handleTunSettings)
	case "/api/tun/lockdown/enable":
		s.requirePost(w, r, s.handleTunLockdownEnable)
	case "/api/tun/lockdown/disable":
		s.requirePost(w, r, s.handleTunLockdownDisable)
	case "/api/traffic/stats":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleTrafficStats(w, r)
	case "/api/traffic/flush":
		s.requirePost(w, r, s.handleTrafficFlush)
	case "/api/traffic/reset":
		s.requirePost(w, r, s.handleTrafficReset)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *uiServer) requirePost(w http.ResponseWriter, r *http.Request, fn http.HandlerFunc) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fn(w, r)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}

func (s *uiServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	tab := r.URL.Query().Get("tab")
	st := s.eng.StatusForTab(tab)
	st["traffic_overview"] = s.eng.TrafficOverview()
	if tab == "routes" {
		st["top_uploads"] = s.eng.TopUploadTargets(20)
		st["traffic_stats"] = s.eng.TrafficStatsSnapshot()
		st["logs"] = s.eng.Logs()
	}
	st["rules_updating"] = s.rulesUpdate.Load()
	st["block_ads"] = s.eng.BlockAds()
	st["update_available"] = s.updAvail.Load()
	if tag, _ := s.updTag.Load().(string); tag != "" {
		st["latest_version"] = tag
	}
	if tab == "settings" {
		var stApp wininstall.StatusSnapshot
		if s.autostartName == wininstall.MaxRunValueName {
			stApp = wininstall.QueryMaxStatus(s.autostartExe)
		} else {
			stApp = wininstall.QueryStatus(s.autostartExe)
			if s.autostartName != "" {
				stApp.AutoStart = wininstall.IsAutoStartEnabledNamed(s.autostartName)
			}
		}
		st["app_install"] = stApp
		st["update_state"] = s.snapshotUpdateState()
	}
	if t := s.currentToast(); t != nil {
		st["toast"] = t
	}
	if s.guardSession != nil {
		st["guard_session"] = s.guardSession.Status()
	}
	if s.tunCtrl != nil {
		tunSt := s.tunCtrl.Status()
		if tunSt == nil {
			tunSt = map[string]any{}
		}
		if _, ok := tunSt["block_stun_bypass"]; !ok {
			tunSt["block_stun_bypass"] = s.eng.BlockStunBypass()
		}
		if active, _ := tunSt["tun_active"].(bool); active {
			if liveBS, ok := tunSt["block_stun_bypass"].(bool); ok {
				st["block_stun_bypass"] = liveBS
			}
		}
		st["tun"] = tunSt
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *uiServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	seq := s.switchSeq.Add(1)
	go func() {
		if err := s.eng.Connect(); err != nil {
			if s.switchSeq.Load() != seq {
				return
			}
			s.setToast("连接失败: "+err.Error(), true)
		} else {
			if s.switchSeq.Load() != seq {
				return
			}
			s.syncTun()
			s.setToastSuccess("安全隧道已建立")
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	s.switchSeq.Add(1)
	go func() {
		_ = s.eng.SetAutoConnect(false)
		s.eng.Disconnect()
		s.syncTun()
		s.setToast("已断开安全隧道", false)
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handlePing(w http.ResponseWriter, r *http.Request) {
	pr, err := s.eng.PingNow()
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.setToastSuccess(fmt.Sprintf("测速成功: %dms (%s)", pr.RTTMs, pr.Transport))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"rtt_ms":    pr.RTTMs,
		"transport": pr.Transport,
	})
}

func (s *uiServer) handleRotateSNI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SNI string `json:"sni"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := s.eng.RotateActiveNodeSNI(ctx, req.SNI)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if res.SNIRTTMs > 0 {
		s.setToastSuccess(fmt.Sprintf("已更换 SNI: %s -> %s (%dms)", res.OldSNI, res.SNI, res.SNIRTTMs))
	} else {
		s.setToastSuccess(fmt.Sprintf("已更换 SNI: %s -> %s", res.OldSNI, res.SNI))
	}
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"old_sni":    res.OldSNI,
		"sni":        res.SNI,
		"sni_rtt_ms": res.SNIRTTMs,
	})
}

func (s *uiServer) handleNodePing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int `json:"index"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	res := s.eng.PingNode(r.Context(), req.Index)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *uiServer) handleNodesPingAll(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	results := s.eng.PingAllNodes(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
	})
}

func (s *uiServer) switchNodeAsync(idx int, importedCount int) {
	seq := s.switchSeq.Add(1)
	go func() {
		st := s.eng.Status()
		curState := client.ConnState(strVal(st["state"]))
		wasLive := curState == client.StateConnected || curState == client.StateConnecting
		if wasLive && importedCount == 0 {
			s.setToast("正在无损切换节点...", false)
		}
		if err := s.eng.SelectNode(idx); err != nil {
			if errors.Is(err, client.ErrSwitchCancelled) || s.switchSeq.Load() != seq {
				return
			}
			s.setToast("切换节点失败: "+err.Error(), true)
		} else {
			if s.switchSeq.Load() != seq {
				return
			}
			if importedCount > 0 {
				s.syncTun()
				s.setToastSuccess(fmt.Sprintf("已导入 %d 个节点并热切换生效", importedCount))
			} else if wasLive && s.eng.IsConnected() {
				s.syncTun()
				s.setToastSuccess("已无损切换节点（连接不断开）")
			} else {
				s.setToastSuccess("已切换并保存节点")
			}
		}
		s.notifyTray()
	}()
}

func (s *uiServer) handleNodeSelect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int `json:"index"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	s.eng.DeactivateResidentialIfPinnedFront()
	s.switchNodeAsync(req.Index, 0)
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleNodeRename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index  int    `json:"index"`
		Remark string `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.RenameNode(req.Index, strings.TrimSpace(req.Remark)); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToastSuccess("节点备注已更新")
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int `json:"index"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	go func() {
		if err := s.eng.DeleteNode(req.Index); err != nil {
			s.setToast("删除节点失败: "+err.Error(), true)
		} else {
			s.setToast("已删除节点", false)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleNodesImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text  string `json:"text"`
		Group string `json:"group"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	raw := strings.TrimSpace(req.Text)
	if raw == "" {
		writeJSONError(w, http.StatusBadRequest, "请输入 ksl4:// 或 gft3:// 节点链接")
		return
	}
	lines := strings.Split(raw, "\n")
	imported := 0
	firstIdx := -1
	var lastErr error
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || (!strings.HasPrefix(ln, "ksl4://") && !strings.HasPrefix(ln, "gft3://") && !strings.HasPrefix(ln, "gft2://") && !strings.HasPrefix(ln, "gft://")) {
			continue
		}
		idx, err := s.eng.ImportLinkToGroup(ln, false, req.Group)
		if err != nil {
			lastErr = err
			continue
		}
		if imported == 0 {
			firstIdx = idx
		}
		imported++
	}
	if imported == 0 {
		idx, err := s.eng.ImportLinkToGroup(raw, false, req.Group)
		if err != nil {
			if lastErr != nil {
				err = lastErr
			}
			writeJSONError(w, http.StatusBadRequest, "导入失败: "+err.Error())
			return
		}
		firstIdx = idx
		imported = 1
	}

	s.setToastSuccess(fmt.Sprintf("已添加 %d 个节点到列表（未切换当前节点）", imported))
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"imported":    imported,
		"first_index": firstIdx,
	})
}

func (s *uiServer) handleNodeQR(w http.ResponseWriter, r *http.Request) {
	idx := -1
	if q := r.URL.Query().Get("index"); q != "" {
		if parsed, err := strconv.Atoi(q); err == nil {
			idx = parsed
		}
	}
	uri := s.eng.LinkURIForNode(idx)
	if uri == "" {
		writeJSONError(w, http.StatusNotFound, "当前没有可生成二维码的节点")
		return
	}
	svg, err := qr.RenderSVG(uri)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "生成二维码失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"uri": uri,
		"svg": svg,
	})
}

func (s *uiServer) handleSetRouteMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var targetMode client.RouteMode
	var label string
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case string(client.RouteRule):
		targetMode = client.RouteRule
		label = "Rule (智能分流)"
	case string(client.RouteGlobal):
		targetMode = client.RouteGlobal
		label = "Global (全局代理)"
	case string(client.RouteCore):
		targetMode = client.RouteCore
		label = "Core (仅开放本地端口)"
	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported route mode")
		return
	}
	go func() {
		if err := s.eng.SetRouteMode(targetMode); err != nil {
			s.setToast("切换运行模式失败: "+err.Error(), true)
		} else {
			s.syncTun()
			s.setToastSuccess("运行模式已切换: " + label)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleSetTransport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Transport string `json:"transport"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	t := strings.ToLower(strings.TrimSpace(req.Transport))
	var label string
	switch t {
	case "", "auto", "quic", "rtc", "udp", "udp_first":
		t = "rtc"
		label = "UDP 优先"
	case "tcp", "tcp_first":
		t = "tcp"
		label = "TCP 优先"
	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported transport mode")
		return
	}
	go func() {
		if err := s.eng.SetTransport(t); err != nil {
			s.setToast("切换传输内核失败: "+err.Error(), true)
		} else {
			s.setToastSuccess("传输内核已切换: " + label)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleSetIPv6(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	go func() {
		if err := s.eng.SetEnableIPv6(req.Enabled); err != nil {
			s.setToast("切换 IPv6 失败: "+err.Error(), true)
		} else if req.Enabled {
			s.syncTun()
			s.setToastSuccess("已开启 IPv6 双栈分流")
		} else {
			s.syncTun()
			s.setToast("已关闭 IPv6 (防泄露纯 IPv4 模式)", false)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleSetBlockStun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetBlockStunBypass(req.Enabled); err != nil {
		s.setToast("切换 STUN 防泄露失败: "+err.Error(), true)
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.tunCtrl != nil {
		if err := s.tunCtrl.SyncEngineStateStrict(); err != nil {
			tunActive := s.eng.ExternalTunActive()
			if !tunActive {
				if st := s.tunCtrl.Status(); st != nil {
					tunActive, _ = st["tun_active"].(bool)
				}
			}
			if tunActive {
				s.setToast("下发 STUN 防泄露策略失败: "+err.Error(), true)
				writeJSONError(w, http.StatusBadGateway, err.Error())
				return
			}
		}
	}
	if req.Enabled {
		s.setToastSuccess("已开启 STUN 防泄露 (强制走代理)")
	} else {
		s.setToast("已关闭 STUN 防泄露 (允许 STUN/TURN 绕过直连)", false)
	}
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"block_stun_bypass": req.Enabled,
	})
}

func (s *uiServer) handleRebindProxy(w http.ResponseWriter, r *http.Request) {
	if s.eng.ExternalTunActive() {
		writeJSONError(w, http.StatusConflict, "TUN 全局模式运行中，已自动暂停 WinINET 系统代理以防双重转发")
		return
	}
	go func() {
		if err := s.eng.RebindSystemProxy(); err != nil {
			s.setToast("重绑系统代理失败: "+err.Error(), true)
		} else {
			s.setToastSuccess("已重新接管 Windows 系统代理")
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleToggleSysProxy(w http.ResponseWriter, r *http.Request) {
	if s.eng.ExternalTunActive() {
		writeJSONError(w, http.StatusConflict, "TUN 全局模式运行中，已自动暂停 WinINET 系统代理以防双重转发")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	go func() {
		if err := s.eng.SetSysProxyToggle(req.Enabled); err != nil {
			s.setToast("系统代理切换失败: "+err.Error(), true)
		} else if req.Enabled {
			s.setToastSuccess("已启用 Windows 系统代理接管")
		} else {
			s.setToast("已恢复系统代理直连状态", false)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleSetPorts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SocksPort int `json:"socks_port"`
		HTTPPort  int `json:"http_port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.SocksPort < 1024 || req.SocksPort > 65535 {
		writeJSONError(w, http.StatusBadRequest, "SOCKS5 端口需在 1024-65535 之间")
		return
	}
	if req.HTTPPort < 1024 || req.HTTPPort > 65535 {
		writeJSONError(w, http.StatusBadRequest, "HTTP 端口需在 1024-65535 之间")
		return
	}
	if req.SocksPort == req.HTTPPort {
		writeJSONError(w, http.StatusBadRequest, "SOCKS5 与 HTTP 端口不能相同")
		return
	}
	go func() {
		if err := s.eng.SetProxyPorts(req.SocksPort, req.HTTPPort); err != nil {
			s.setToast("端口切换失败: "+err.Error(), true)
		} else {
			s.syncTun()
			s.setToastSuccess(fmt.Sprintf("本地端口已热切换: SOCKS5 :%d / HTTP :%d", req.SocksPort, req.HTTPPort))
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleSetChainProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URI      string `json:"uri"`
		Enabled  bool   `json:"enabled"`
		Protocol string `json:"protocol"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
		Remark   string `json:"remark"`
		BlockUDP *bool  `json:"block_udp"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var cfg client.ChainProxyConfig
	if rawURI := strings.TrimSpace(req.URI); rawURI != "" && strings.TrimSpace(req.Host) == "" {
		parsed, err := client.ParseChainProxyURI(rawURI)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		parsed.Enabled = req.Enabled
		parsed.BlockUDP = req.BlockUDP
		cfg = parsed
	} else {
		cfg = client.ChainProxyConfig{
			Enabled:  req.Enabled,
			Protocol: req.Protocol,
			Host:     req.Host,
			Port:     req.Port,
			Username: req.Username,
			Password: req.Password,
			Remark:   req.Remark,
			BlockUDP: req.BlockUDP,
		}
	}
	if err := s.eng.SetChainProxy(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved := s.eng.ChainProxy()
	if saved.Enabled {
		s.setToastSuccess(fmt.Sprintf("链式代理已生效: %s://%s", saved.Protocol, saved.Address()))
	} else {
		s.setToastSuccess("已关闭链式代理（恢复 VPS 直出）")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"chain_proxy": saved,
	})
}

func (s *uiServer) handleAddNodeGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.AddNodeGroup(req.Name); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToastSuccess("已新建分组: " + strings.TrimSpace(req.Name))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"node_groups": s.eng.NodeGroups(),
	})
}

func (s *uiServer) handleDeleteNodeGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.DeleteNodeGroup(req.Name); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToast("已删除分组: "+strings.TrimSpace(req.Name), false)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"node_groups": s.eng.NodeGroups(),
	})
}

func (s *uiServer) handleSetNodeGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int    `json:"index"`
		Group string `json:"group"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetNodeGroup(req.Index, req.Group); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToastSuccess("节点分组已更新")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleSetNodeQuota(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index          int     `json:"index"`
		MonthlyQuotaGB float64 `json:"monthly_quota_gb"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetNodeMonthlyQuota(req.Index, req.MonthlyQuotaGB); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	clean := math.Round(req.MonthlyQuotaGB*100) / 100
	if clean < 0.01 {
		s.setToastSuccess("已取消该节点月流量限额")
	} else {
		s.setToastSuccess(fmt.Sprintf("已设置月流量限额: %g GB", clean))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleResidentialImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text         string `json:"text"`
		FrontNodeIdx *int   `json:"front_node_idx"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	raw := strings.TrimSpace(req.Text)
	if raw == "" {
		writeJSONError(w, http.StatusBadRequest, "请输入代理 URI (socks5:// / http:// / https://)")
		return
	}
	frontIdx := -1
	if req.FrontNodeIdx != nil {
		frontIdx = *req.FrontNodeIdx
	}
	lines := strings.Split(raw, "\n")
	var lastNode client.ResidentialNode
	var lastErr error
	imported := 0
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		rn, err := s.eng.ImportResidentialURI(ln, frontIdx)
		if err != nil {
			lastErr = err
			continue
		}
		lastNode = rn
		imported++
	}
	if imported == 0 {
		msg := "导入家宽节点失败"
		if lastErr != nil {
			msg = lastErr.Error()
		}
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	s.setToastSuccess(fmt.Sprintf("已导入 %d 个家宽节点", imported))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"imported": imported,
		"node":     lastNode,
	})
}

func (s *uiServer) handleResidentialUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		URI  string `json:"uri"`
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	rn, err := s.eng.UpdateResidentialNodeFromURI(req.ID, req.URI, req.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToastSuccess("家宽节点已更新")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"node": rn,
	})
}

func (s *uiServer) handleResidentialDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.DeleteResidentialNode(req.ID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToast("已删除家宽节点", false)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleResidentialFront(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID           string `json:"id"`
		FrontNodeIdx int    `json:"front_node_idx"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	switchTo, err := s.eng.SetResidentialFrontNode(req.ID, req.FrontNodeIdx)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if switchTo >= 0 {
		s.switchNodeAsync(switchTo, 0)
		s.setToastSuccess("前置节点已更新并正在切换")
	} else {
		s.setToastSuccess("前置节点已保存")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"switch_to": switchTo,
	})
}

func (s *uiServer) handleResidentialActivate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	frontIdx, needSwitch, err := s.eng.ActivateResidentialNode(req.ID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		s.setToast("已停用家宽链式代理（恢复 VPS 直出）", false)
	} else if needSwitch {
		s.switchNodeAsync(frontIdx, 0)
		s.setToastSuccess("已启用家宽并正在切换前置节点")
	} else {
		s.setToastSuccess("已启用家宽链式代理")
	}
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"need_switch": needSwitch,
		"front_idx":   frontIdx,
	})
}

func (s *uiServer) handleResidentialPing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	res := s.eng.PingResidentialNode(ctx, req.ID)
	writeJSON(w, http.StatusOK, res)
}

func (s *uiServer) handleResidentialCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res := s.eng.CheckResidentialNode(ctx, req.ID)
	writeJSON(w, http.StatusOK, res)
}

func (s *uiServer) handleSetPortBindings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bindings []client.PortBindingConfig `json:"bindings"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetPortBindings(req.Bindings); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	bindings := s.eng.PortBindingsStatus()
	s.setToastSuccess(fmt.Sprintf("已保存并应用多端口映射（%d 条）", len(bindings)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"port_bindings": bindings,
	})
}

func (s *uiServer) handleSetParams(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UpMbps   int    `json:"up_mbps"`
		DownMbps int    `json:"down_mbps"`
		HopRange string `json:"hop_range"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.UpMbps < 0 || req.UpMbps > 65535 || req.DownMbps < 0 || req.DownMbps > 65535 {
		writeJSONError(w, http.StatusBadRequest, "带宽限速范围需在 0-65535 Mbps (0=自动)")
		return
	}
	if err := s.eng.SetBandwidthLimits(req.UpMbps, req.DownMbps); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	curHop := strVal(s.eng.Status()["hop_range"])
	nextHop := strings.TrimSpace(req.HopRange)
	if nextHop != curHop {
		go func() {
			if err := s.eng.SetHopRange(nextHop); err != nil {
				s.setToast("端口跃迁范围更新失败: "+err.Error(), true)
			} else {
				s.setToastSuccess("已更新 Smart-Brutal 与端口跃迁参数")
			}
			s.notifyTray()
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
		return
	}
	s.setToastSuccess("传输限速参数已保存并应用")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleSetCloseBehavior(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CloseToTray bool `json:"close_to_tray"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetCloseToTray(req.CloseToTray); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.CloseToTray {
		s.setToastSuccess("关闭行为已设为：缩小到右下角托盘")
	} else {
		s.setToastSuccess("关闭行为已设为：直接全部退出关闭")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"close_to_tray": req.CloseToTray,
	})
}

func (s *uiServer) handleSetAutoFailover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enable bool `json:"enable"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetAutoFailover(req.Enable); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Enable {
		s.setToastSuccess("已开启节点自动故障转移")
	} else {
		s.setToastSuccess("已关闭节点自动故障转移")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"auto_failover": req.Enable,
	})
}

func (s *uiServer) handleAppendRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rule string `json:"rule"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.AppendCustomRule(req.Rule); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToastSuccess("已添加并置顶自定义规则: " + strings.TrimSpace(req.Rule))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"custom_rules": s.eng.CustomRules(),
	})
}

func (s *uiServer) handleSetRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lines []string `json:"lines"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetCustomRules(req.Lines); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved := s.eng.CustomRules()
	s.setToastSuccess(fmt.Sprintf("已保存并生效 %d 条自定义规则", len(saved)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"custom_rules": saved,
	})
}

func (s *uiServer) handleUpdateRules(w http.ResponseWriter, r *http.Request) {
	if !s.rulesUpdate.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true, "already_running": true})
		return
	}
	s.setToast("正在拉取最新 10万+ KSLR 规则库...", false)
	go func() {
		defer s.rulesUpdate.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		st, err := s.eng.UpdateRuleBundle(ctx, "")
		cancel()
		if err != nil {
			s.setToast("规则库更新失败: "+err.Error(), true)
		} else {
			s.setToastSuccess(fmt.Sprintf("KSLR 规则库已更新: %d 条域名, %d 个外部规则集", st.BuiltinDomains, st.RuleSets))
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleSetBlockAds(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enable bool `json:"enable"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetBlockAds(req.Enable); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Enable {
		s.setToastSuccess("已开启内置广告/追踪拦截")
	} else {
		s.setToast("已关闭内置广告/追踪拦截", false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"block_ads": req.Enable,
	})
}

func (s *uiServer) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	s.eng.ClearLogs()
	s.setToast("运行日志已清空", false)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleDisconnectDraining(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID uint64 `json:"id"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	closed := s.eng.DisconnectDrainingNode(req.ID)
	if closed {
		s.setToast("已断开旧节点保留连接", false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"closed":         closed,
		"draining_nodes": s.eng.DrainingNodes(),
	})
}

func (s *uiServer) handleDiagnostic(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IncludeRawTargets bool `json:"include_raw_targets"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	type diagRes struct {
		path   string
		copied bool
		text   string
		err    error
	}
	ch := make(chan diagRes, 1)
	go func(includeRaw bool) {
		outPath, copied, text, err := s.eng.ExportDiagnosticSnapshotWithOptions(s.hwnd, client.DiagnosticOptions{
			IncludeRawTargets: includeRaw,
		})
		ch <- diagRes{path: outPath, copied: copied, text: text, err: err}
	}(req.IncludeRawTargets)
	res := <-ch
	if res.err != nil && res.text == "" {
		writeJSONError(w, http.StatusInternalServerError, res.err.Error())
		return
	}
	msg := "已生成脱敏诊断快照"
	if res.copied {
		msg += "并复制到剪贴板"
	}
	s.setToastSuccess(msg)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"path":   res.path,
		"copied": res.copied,
		"text":   res.text,
	})
}

func (s *uiServer) handleClipboard(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		txt := GetClipboardText(s.hwnd)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":   true,
			"text": txt,
		})
	case http.MethodPost:
		var req struct {
			Text string `json:"text"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if !SetClipboardText(s.hwnd, req.Text) {
			writeJSONError(w, http.StatusInternalServerError, "写入系统剪贴板失败")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *uiServer) snapshotUpdateState() updateUIState {
	s.updMu.Lock()
	cp := s.updState
	s.updMu.Unlock()
	return cp
}

func (s *uiServer) runUpdateCheck(silent bool) (*client.ClientReleaseInfo, error) {
	s.updMu.Lock()
	if s.updState.Status == "downloading" || s.updState.Status == "applying" {
		cur := s.updState.Latest
		s.updMu.Unlock()
		return cur, nil
	}
	s.updState.Status = "checking"
	s.updState.Error = ""
	s.updMu.Unlock()

	var updOpts client.UpdateCheckOptions
	if s.autostartName == wininstall.MaxRunValueName {
		updOpts.AssetName = client.ClientMaxSetupAssetName
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	info, err := s.eng.CheckClientUpdate(ctx, updOpts)
	cancel()

	s.updMu.Lock()
	defer s.updMu.Unlock()
	s.updState.CheckedAt = time.Now().Format("15:04:05")
	if err != nil {
		if silent {
			s.updState.Status = "idle"
		} else {
			s.updState.Status = "error"
			s.updState.Error = err.Error()
		}
		return nil, err
	}
	s.updState.Latest = info
	if info.HasUpdate {
		s.updState.Status = "available"
		s.updAvail.Store(true)
		s.updTag.Store(info.TagName)
	} else {
		s.updState.Status = "up_to_date"
		s.updAvail.Store(false)
		s.updTag.Store(info.TagName)
	}
	return info, nil
}

func (s *uiServer) handleAppInfo(w http.ResponseWriter, r *http.Request) {
	var stApp wininstall.StatusSnapshot
	if s.autostartName == wininstall.MaxRunValueName {
		stApp = wininstall.QueryMaxStatus(s.autostartExe)
	} else {
		stApp = wininstall.QueryStatus(s.autostartExe)
		if s.autostartName != "" {
			stApp.AutoStart = wininstall.IsAutoStartEnabledNamed(s.autostartName)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"version":      client.Version,
		"app_install":  stApp,
		"update_state": s.snapshotUpdateState(),
	})
}

func (s *uiServer) handleSetAutostart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	exe := s.autostartExe
	if exe == "" {
		exe, _ = os.Executable()
		if wininstall.IsInstalledBinary(exe) {
			exe = wininstall.InstalledExePath()
		}
	}
	valName := s.autostartName
	if err := wininstall.SetAutoStartNamed(valName, exe, req.Enabled); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Enabled {
		s.setToastSuccess("已开启 Windows 开机自动启动（后台托盘运行）")
	} else {
		s.setToast("已关闭开机自动启动", false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"auto_start": wininstall.IsAutoStartEnabledNamed(valName),
	})
}

func (s *uiServer) handleInstallSystem(w http.ResponseWriter, r *http.Request) {
	curExe, err := os.Executable()
	if err != nil || curExe == "" {
		writeJSONError(w, http.StatusInternalServerError, "无法获取当前程序路径")
		return
	}
	targetExe := wininstall.InstalledExePath()
	if strings.EqualFold(filepath.Dir(curExe), filepath.Dir(targetExe)) {
		if err := wininstall.RegisterWindowsApp(curExe, client.Version, true, wininstall.IsAutoStartEnabled()); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.setToastSuccess("已刷新系统快捷方式与开始菜单检索注册")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relaunching": false, "app_install": wininstall.QueryStatus(curExe)})
		return
	}

	f, err := os.Open(curExe)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读取当前程序失败: "+err.Error())
		return
	}
	err = wininstall.InstallFromReader(f, targetExe, client.Version, wininstall.InstallOptions{
		CreateDesktop:   true,
		AutoStart:       wininstall.IsAutoStartEnabled(),
		LegacyConfigDir: filepath.Dir(curExe),
	})
	_ = f.Close()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "安装到系统失败: "+err.Error())
		return
	}

	s.setToastSuccess("已安装至系统并注册开始菜单，正在切换启动...")
	_ = wininstall.LaunchAfterExit(targetExe, os.Getpid())
	go func() {
		time.Sleep(350 * time.Millisecond)
		s.triggerQuit()
	}()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"relaunching": true,
		"target_exe":  targetExe,
	})
}

func (s *uiServer) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	info, err := s.runUpdateCheck(false)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if info.HasUpdate {
		s.setToastSuccess("发现新版本 " + info.TagName)
	} else {
		s.setToast("当前已是最新版本 ("+client.Version+")", false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"update_state": s.snapshotUpdateState(),
	})
}

func (s *uiServer) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	s.updMu.Lock()
	if s.updState.Status == "downloading" || s.updState.Status == "applying" {
		s.updMu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true, "already_running": true})
		return
	}
	info := s.updState.Latest
	s.updMu.Unlock()

	if info == nil || !info.HasUpdate {
		var err error
		info, err = s.runUpdateCheck(false)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		if !info.HasUpdate {
			s.setToast("当前已是最新版本 ("+client.Version+")", false)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "up_to_date": true})
			return
		}
	}

	curExe, err := os.Executable()
	if err != nil || curExe == "" {
		writeJSONError(w, http.StatusInternalServerError, "无法定位当前程序路径")
		return
	}

	s.updMu.Lock()
	s.updState.Status = "downloading"
	s.updState.Downloaded = 0
	s.updState.Total = info.AssetSize
	s.updState.Pct = 0
	s.updState.Error = ""
	s.updMu.Unlock()

	isMax := s.autostartName == wininstall.MaxRunValueName
	s.setToast("正在从 GitHub 拉取 "+info.TagName+"...", false)
	go func(rel *client.ClientReleaseInfo, exePath string) {
		staged := exePath + ".new"
		var updOpts client.UpdateCheckOptions
		if isMax {
			staged = filepath.Join(os.TempDir(), "Kestrel-Max-Setup-update.exe")
			updOpts.AssetName = client.ClientMaxSetupAssetName
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		err := s.eng.DownloadAndVerifyClientUpdate(ctx, rel, staged, updOpts, func(dl, tot int64) {
			pct := 0
			if tot > 0 {
				pct = int((dl * 100) / tot)
				if pct > 100 {
					pct = 100
				}
			}
			s.updMu.Lock()
			s.updState.Downloaded = dl
			s.updState.Total = tot
			s.updState.Pct = pct
			s.updMu.Unlock()
		})
		cancel()

		if err != nil {
			s.updMu.Lock()
			s.updState.Status = "error"
			s.updState.Error = err.Error()
			s.updMu.Unlock()
			s.setToast("更新下载失败: "+err.Error(), true)
			return
		}

		s.updMu.Lock()
		s.updState.Status = "applying"
		s.updState.Pct = 100
		s.updMu.Unlock()

		if isMax {
			installDir := filepath.Dir(exePath)
			if strings.TrimSpace(s.autostartExe) != "" {
				installDir = filepath.Dir(s.autostartExe)
			}
			if err := wininstall.LaunchMaxSetupUpgrade(staged, installDir); err != nil {
				s.updMu.Lock()
				s.updState.Status = "error"
				s.updState.Error = "启动安装更新程序失败: " + err.Error()
				s.updMu.Unlock()
				s.setToast("启动安装更新失败: "+err.Error(), true)
				return
			}
			s.setToastSuccess("已校验 " + rel.TagName + "，正在由安装程序自动升级...")
			return
		}

		if err := wininstall.ScheduleSelfReplaceAndRestart(staged, exePath, rel.TagName, os.Getpid(), nil); err != nil {
			s.updMu.Lock()
			s.updState.Status = "error"
			s.updState.Error = "启动升级脚本失败: " + err.Error()
			s.updMu.Unlock()
			s.setToast("应用更新失败: "+err.Error(), true)
			return
		}

		s.setToastSuccess("已校验 " + rel.TagName + "，正在自动重启更新...")
		time.Sleep(400 * time.Millisecond)
		s.triggerQuit()
	}(info, curExe)

	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleTunStatus(w http.ResponseWriter, _ *http.Request) {
	if s.tunCtrl == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"supported":         false,
			"block_stun_bypass": s.eng.BlockStunBypass(),
		})
		return
	}
	st := s.tunCtrl.Status()
	if st == nil {
		st = map[string]any{}
	}
	if _, ok := st["block_stun_bypass"]; !ok {
		st["block_stun_bypass"] = s.eng.BlockStunBypass()
	}
	st["ok"] = true
	st["supported"] = true
	writeJSON(w, http.StatusOK, st)
}

func (s *uiServer) handleTunToggle(w http.ResponseWriter, r *http.Request) {
	if s.tunCtrl == nil {
		writeJSONError(w, http.StatusNotImplemented, "当前版本未启用 TUN 服务控制器")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	go func() {
		if err := s.tunCtrl.SetEnabled(req.Enabled); err != nil {
			s.setToast("TUN 切换失败: "+err.Error(), true)
		} else if req.Enabled {
			s.setToastSuccess("TUN 全局虚拟网卡模式已开启")
		} else {
			s.setToast("已关闭 TUN 模式", false)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleTunServiceInstall(w http.ResponseWriter, r *http.Request) {
	if s.tunCtrl == nil {
		writeJSONError(w, http.StatusNotImplemented, "当前版本未启用 TUN 服务控制器")
		return
	}
	var req struct {
		AutoEnable bool `json:"auto_enable"`
	}
	_ = decodeJSON(r, &req)
	go func() {
		if err := s.tunCtrl.InstallService(); err != nil {
			s.setToast("服务安装失败: "+err.Error(), true)
		} else {
			if req.AutoEnable {
				if err := s.tunCtrl.SetEnabled(true); err != nil {
					s.setToast("服务已安装，但启动 TUN 失败: "+err.Error(), true)
					s.notifyTray()
					return
				}
				s.setToastSuccess("TUN 守护服务已安装并开启虚拟网卡")
			} else {
				s.setToastSuccess("TUN 守护服务已安装就绪，后续可无感切换")
			}
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleTunServiceUninstall(w http.ResponseWriter, _ *http.Request) {
	if s.tunCtrl == nil {
		writeJSONError(w, http.StatusNotImplemented, "当前版本未启用 TUN 服务控制器")
		return
	}
	go func() {
		if err := s.tunCtrl.UninstallService(); err != nil {
			s.setToast("卸载 TUN 服务失败: "+err.Error(), true)
		} else {
			s.setToast("已卸载 TUN 守护服务", false)
		}
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "async": true})
}

func (s *uiServer) handleTunSettings(w http.ResponseWriter, r *http.Request) {
	if s.tunCtrl == nil {
		writeJSONError(w, http.StatusNotImplemented, "当前版本未启用 TUN 服务控制器")
		return
	}
	var req struct {
		MTU           int      `json:"mtu"`
		StrictRoute   bool     `json:"strict_route"`
		Stack         string   `json:"stack"`
		BypassDomains []string `json:"bypass_domains"`
		ExcludeCIDRs  []string `json:"exclude_cidrs"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.MTU < 576 || req.MTU > 9000 {
		writeJSONError(w, http.StatusBadRequest, "MTU 范围需在 576-9000 之间")
		return
	}
	stack := strings.ToLower(strings.TrimSpace(req.Stack))
	switch stack {
	case "", "mixed", "gvisor", "system":
	default:
		writeJSONError(w, http.StatusBadRequest, "TUN 协议栈仅支持 mixed / gvisor / system")
		return
	}
	if err := s.tunCtrl.UpdateOptions(req.MTU, req.StrictRoute, stack, req.BypassDomains, req.ExcludeCIDRs); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setToastSuccess("TUN 网络参数已保存并应用")
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleTunLockdownEnable(w http.ResponseWriter, r *http.Request) {
	if s.tunCtrl == nil {
		writeJSONError(w, http.StatusNotImplemented, "当前版本未启用 TUN 服务控制器")
		return
	}
	var req struct {
		AppPaths            []string `json:"app_paths"`
		CallerPID           uint32   `json:"caller_pid"`
		Mode                string   `json:"mode"`
		PersistOnCallerExit bool     `json:"persist_on_caller_exit"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.AppPaths) == 0 {
		writeJSONError(w, http.StatusBadRequest, "app_paths is required")
		return
	}
	mode, ok := tunsvc.NormalizeLockdownMode(req.Mode)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "unsupported lockdown mode (use tun_only or block_all)")
		return
	}
	st, err := s.tunCtrl.EnableLockdown(req.AppPaths, req.CallerPID, mode, req.PersistOnCallerExit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st == nil {
		st = map[string]any{}
	}
	st["ok"] = true
	writeJSON(w, http.StatusOK, st)
}

func (s *uiServer) handleSetProxyListeners(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Enabled == nil {
		writeJSONError(w, http.StatusBadRequest, "enabled is required")
		return
	}
	enabled := *req.Enabled
	if err := s.eng.SetLocalProxyListenersEnabled(enabled); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	lp := s.eng.LocalProxyStatus()
	if enabled {
		s.setToastSuccess(fmt.Sprintf("已恢复本地代理监听 (:%d / :%d)", lp.HTTPPort, lp.SocksPort))
	} else {
		s.setToastSuccess("已开启纯 TUN 静音模式（本地代理端口已关闭）")
	}
	s.notifyTray()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"local_proxy": lp,
	})
}

func (s *uiServer) handleGuardSessionEnter(w http.ResponseWriter, r *http.Request) {
	var req guardSessionEnterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	gs, err := s.guardSession.Enter(req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	st := s.eng.StatusForTab("overview")
	st["local_proxy"] = s.eng.LocalProxyStatus()
	st["guard_session"] = gs
	if s.tunCtrl != nil {
		st["tun"] = s.tunCtrl.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"guard_session": gs,
		"status":        st,
	})
}

func (s *uiServer) handleGuardSessionHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req guardSessionHeartbeatRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	gs, err := s.guardSession.Heartbeat(req)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"guard_session": gs,
	})
}

func (s *uiServer) handleGuardSessionExit(w http.ResponseWriter, r *http.Request) {
	var req guardSessionExitRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	gs, err := s.guardSession.Exit(req)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"guard_session": gs,
	})
}

func (s *uiServer) handleTunLockdownDisable(w http.ResponseWriter, _ *http.Request) {
	if s.tunCtrl == nil {
		writeJSONError(w, http.StatusNotImplemented, "当前版本未启用 TUN 服务控制器")
		return
	}
	st, err := s.tunCtrl.DisableLockdown()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st == nil {
		st = map[string]any{}
	}
	st["ok"] = true
	writeJSON(w, http.StatusOK, st)
}

func (s *uiServer) handlePowerWake(w http.ResponseWriter, _ *http.Request) {
	go func() {
		s.eng.OnSystemWake()
		s.syncTun()
		s.notifyTray()
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func (s *uiServer) handleTrafficStats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.TrafficStatsSnapshot())
}

func (s *uiServer) handleTrafficFlush(w http.ResponseWriter, _ *http.Request) {
	if err := s.eng.FlushTrafficStats(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写入流量统计失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleTrafficReset(w http.ResponseWriter, _ *http.Request) {
	if err := s.eng.ResetTrafficStats(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "清空流量统计失败: "+err.Error())
		return
	}
	s.setToastSuccess("历史流量统计已清空")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *uiServer) handleAppQuit(w http.ResponseWriter, _ *http.Request) {
	_ = s.eng.FlushTrafficStats()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(40 * time.Millisecond)
		s.triggerQuit()
	}()
}
