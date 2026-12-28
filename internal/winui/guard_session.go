//go:build windows

package winui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ghostframe/internal/client"
	"ghostframe/internal/tunsvc"
)

const (
	defaultGuardLeaseTTLSec = 15
	minGuardLeaseTTLSec     = 3
	maxGuardLeaseTTLSec     = 300
)

// GuardSessionStatus is the public status object exposed on GET /api/status and SSE events.
type GuardSessionStatus struct {
	Active      bool   `json:"active"`
	Supported   bool   `json:"supported"`
	CallerPID   uint32 `json:"caller_pid,omitempty"`
	UILocked    bool   `json:"ui_locked"`
	UILockLabel string `json:"ui_lock_label,omitempty"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
	Warning     string `json:"warning,omitempty"`
}

type guardSessionBaseline struct {
	Active          bool     `json:"active"`
	CallerPID       uint32   `json:"caller_pid"`
	LeaseTTLSec     int      `json:"lease_ttl_sec"`
	ExpiresAt       int64    `json:"expires_at"`
	UILocked        bool     `json:"ui_locked"`
	UILockLabel     string   `json:"ui_lock_label,omitempty"`
	LockdownMode    string   `json:"lockdown_mode,omitempty"`
	LockdownApps    []string `json:"lockdown_apps,omitempty"`
	OrigNodeIndex   int      `json:"orig_node_index"`
	OrigRouteMode   string   `json:"orig_route_mode"`
	OrigEnableIPv6  bool     `json:"orig_enable_ipv6"`
	OrigBlockStun   bool     `json:"orig_block_stun"`
	OrigTunEnabled  bool     `json:"orig_tun_enabled"`
	OrigListenersOn bool     `json:"orig_listeners_on"`
	OrigConnected   bool     `json:"orig_connected"`
	ChangedNode     bool     `json:"changed_node,omitempty"`
	ChangedRoute    bool     `json:"changed_route,omitempty"`
	ChangedIPv6     bool     `json:"changed_ipv6,omitempty"`
	ChangedStun     bool     `json:"changed_stun,omitempty"`
	ChangedTun      bool     `json:"changed_tun,omitempty"`
	ChangedSilence  bool     `json:"changed_silence,omitempty"`
	ChangedLockdown bool     `json:"changed_lockdown,omitempty"`
	Warning         string   `json:"warning,omitempty"`
}

type guardSessionEnterRequest struct {
	CallerPID              uint32   `json:"caller_pid"`
	LeaseTTLSec            int      `json:"lease_ttl_sec"`
	NodeIndex              *int     `json:"node_index"`
	RouteMode              *string  `json:"route_mode"`
	EnableIPv6             *bool    `json:"enable_ipv6"`
	BlockStunBypass        *bool    `json:"block_stun_bypass"`
	TunEnabled             *bool    `json:"tun_enabled"`
	SilenceLocalProxyPorts *bool    `json:"silence_local_proxy_ports"`
	LockdownMode           *string  `json:"lockdown_mode"`
	LockdownApps           []string `json:"lockdown_apps"`
	UILock                 *bool    `json:"ui_lock"`
	UILockLabel            string   `json:"ui_lock_label"`
}

type guardSessionHeartbeatRequest struct {
	CallerPID   uint32 `json:"caller_pid"`
	LeaseTTLSec int    `json:"lease_ttl_sec"`
}

type guardSessionExitRequest struct {
	CallerPID        uint32   `json:"caller_pid"`
	PostLockdownMode string   `json:"post_lockdown_mode"`
	PostLockdownApps []string `json:"post_lockdown_apps"`
}

type guardSessionManager struct {
	opMu    sync.Mutex
	stateMu sync.RWMutex

	eng          *client.Engine
	tunCtrl      TunController
	baselinePath string
	onChange     func(st GuardSessionStatus)
	onToast      func(msg string, isErr bool)

	nowFn             func() time.Time
	isPIDAliveFn      func(pid uint32) bool
	isAnyAppRunningFn func(apps []string) bool

	cur      *guardSessionBaseline
	stopOnce sync.Once
	stopCh   chan struct{}
}

func newGuardSessionManager(eng *client.Engine, tunCtrl TunController, onChange func(GuardSessionStatus), onToast func(string, bool)) *guardSessionManager {
	dir := ""
	if eng != nil {
		dir = eng.RuleDataDir()
	}
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dir = filepath.Join(home, ".kestrel")
		}
	}
	bp := ""
	if dir != "" {
		bp = filepath.Join(dir, "guard_session_baseline.json")
	}
	m := &guardSessionManager{
		eng:               eng,
		tunCtrl:           tunCtrl,
		baselinePath:      bp,
		onChange:          onChange,
		onToast:           onToast,
		nowFn:             time.Now,
		isPIDAliveFn:      isWinPIDAlive,
		isAnyAppRunningFn: isAnyWinExeRunning,
		stopCh:            make(chan struct{}),
	}
	m.loadBaselineFromDisk()
	return m
}

func (m *guardSessionManager) SetTunCtrl(ctrl TunController) {
	m.opMu.Lock()
	m.tunCtrl = ctrl
	m.opMu.Unlock()
}

func (m *guardSessionManager) StartWatchdog() {
	go func() {
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-t.C:
				m.checkLeaseOnce()
			}
		}
	}()
}

func (m *guardSessionManager) Close() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
}

func (m *guardSessionManager) Status() GuardSessionStatus {
	m.stateMu.RLock()
	cur := m.cur
	if cur == nil || !cur.Active {
		m.stateMu.RUnlock()
		return GuardSessionStatus{
			Active:    false,
			Supported: true,
		}
	}
	st := GuardSessionStatus{
		Active:      true,
		Supported:   true,
		CallerPID:   cur.CallerPID,
		UILocked:    cur.UILocked,
		UILockLabel: cur.UILockLabel,
		ExpiresAt:   cur.ExpiresAt,
		Warning:     cur.Warning,
	}
	m.stateMu.RUnlock()
	return st
}

func normalizeLeaseTTL(sec int) int {
	if sec <= 0 {
		return defaultGuardLeaseTTLSec
	}
	if sec < minGuardLeaseTTLSec {
		return minGuardLeaseTTLSec
	}
	if sec > maxGuardLeaseTTLSec {
		return maxGuardLeaseTTLSec
	}
	return sec
}

func restrictBaselineFileACL(path string) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + tu.User.Sid.String() + ")")
	if err != nil {
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return
	}
	_ = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func (m *guardSessionManager) persistBaselineLocked(b *guardSessionBaseline) error {
	if m.baselinePath == "" || b == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.baselinePath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.baselinePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	restrictBaselineFileACL(tmp)
	if err := os.Rename(tmp, m.baselinePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	restrictBaselineFileACL(m.baselinePath)
	return nil
}

func (m *guardSessionManager) removeBaselineLocked() {
	if m.baselinePath == "" {
		return
	}
	_ = os.Remove(m.baselinePath)
}

func (m *guardSessionManager) loadBaselineFromDisk() {
	if m.baselinePath == "" {
		return
	}
	raw, err := os.ReadFile(m.baselinePath)
	if err != nil {
		return
	}
	var b guardSessionBaseline
	if json.Unmarshal(raw, &b) != nil || !b.Active {
		_ = os.Remove(m.baselinePath)
		return
	}
	m.stateMu.Lock()
	m.cur = &b
	m.stateMu.Unlock()
}

func (m *guardSessionManager) emitChange(st GuardSessionStatus) {
	if m.onChange != nil {
		m.onChange(st)
	}
}

func (m *guardSessionManager) Enter(req guardSessionEnterRequest) (GuardSessionStatus, error) {
	if req.CallerPID == 0 {
		return m.Status(), errors.New("caller_pid is required")
	}
	ttl := normalizeLeaseTTL(req.LeaseTTLSec)

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.stateMu.RLock()
	existing := m.cur
	var b guardSessionBaseline
	isFirstEnter := existing == nil || !existing.Active
	if !isFirstEnter {
		b = *existing
		b.LockdownApps = append([]string(nil), existing.LockdownApps...)
	}
	m.stateMu.RUnlock()

	if isFirstEnter {
		stMap := m.eng.StatusForTab("overview")
		origNode := -1
		if v, ok := stMap["active_node"].(int); ok {
			origNode = v
		}
		origRoute, _ := stMap["route_mode"].(string)
		origTun, _, _, _ := m.eng.TunConfig()
		b = guardSessionBaseline{
			Active:          true,
			OrigNodeIndex:   origNode,
			OrigRouteMode:   origRoute,
			OrigEnableIPv6:  m.eng.IPv6Enabled(),
			OrigBlockStun:   m.eng.BlockStunBypass(),
			OrigTunEnabled:  origTun,
			OrigListenersOn: m.eng.ListenersActive(),
			OrigConnected:   m.eng.IsConnected(),
		}
	}

	b.CallerPID = req.CallerPID
	b.LeaseTTLSec = ttl
	b.ExpiresAt = m.nowFn().Add(time.Duration(ttl) * time.Second).Unix()
	if req.UILock != nil {
		b.UILocked = *req.UILock
	}
	if strings.TrimSpace(req.UILockLabel) != "" {
		b.UILockLabel = strings.TrimSpace(req.UILockLabel)
	} else if b.UILocked && b.UILockLabel == "" {
		b.UILockLabel = "Claude Guard 守护中"
	}
	b.Warning = ""

	// Persist baseline BEFORE mutating anything so a crash never loses the rollback snapshot.
	if err := m.persistBaselineLocked(&b); err != nil {
		return m.Status(), fmt.Errorf("persist guard baseline: %w", err)
	}

	rollbackOnFail := func(origErr error) (GuardSessionStatus, error) {
		if isFirstEnter {
			_ = m.restoreBaselineLocked(&b, tunsvc.LockdownModeNone, nil)
			m.stateMu.Lock()
			m.cur = nil
			m.stateMu.Unlock()
			m.removeBaselineLocked()
			m.emitChange(m.Status())
		}
		return m.Status(), origErr
	}

	if req.NodeIndex != nil {
		curNode := -1
		if v, ok := m.eng.StatusForTab("overview")["active_node"].(int); ok {
			curNode = v
		}
		if *req.NodeIndex != curNode {
			if err := m.eng.SelectNode(*req.NodeIndex); err != nil {
				return rollbackOnFail(fmt.Errorf("select node %d: %w", *req.NodeIndex, err))
			}
			b.ChangedNode = true
		}
	}

	if req.RouteMode != nil {
		rm := strings.ToLower(strings.TrimSpace(*req.RouteMode))
		var target client.RouteMode
		switch rm {
		case string(client.RouteRule):
			target = client.RouteRule
		case string(client.RouteGlobal):
			target = client.RouteGlobal
		case string(client.RouteCore):
			target = client.RouteCore
		default:
			return rollbackOnFail(fmt.Errorf("unsupported route_mode: %s", *req.RouteMode))
		}
		if err := m.eng.SetRouteMode(target); err != nil {
			return rollbackOnFail(fmt.Errorf("set route mode: %w", err))
		}
		b.ChangedRoute = true
	}

	if req.EnableIPv6 != nil {
		if err := m.eng.SetEnableIPv6(*req.EnableIPv6); err != nil {
			return rollbackOnFail(fmt.Errorf("set enable_ipv6: %w", err))
		}
		b.ChangedIPv6 = true
	}

	if req.BlockStunBypass != nil {
		if err := m.eng.SetBlockStunBypass(*req.BlockStunBypass); err != nil {
			return rollbackOnFail(fmt.Errorf("set block_stun_bypass: %w", err))
		}
		b.ChangedStun = true
	}

	if req.TunEnabled != nil {
		if m.tunCtrl == nil {
			return rollbackOnFail(errors.New("TUN controller unavailable"))
		}
		if err := m.tunCtrl.SetEnabled(*req.TunEnabled); err != nil {
			return rollbackOnFail(fmt.Errorf("set tun_enabled: %w", err))
		}
		b.ChangedTun = true
	} else if m.tunCtrl != nil && (b.ChangedNode || b.ChangedRoute || b.ChangedIPv6 || b.ChangedStun) {
		m.tunCtrl.SyncEngineState()
	}

	if req.SilenceLocalProxyPorts != nil {
		if err := m.eng.SetLocalProxyListenersEnabled(!*req.SilenceLocalProxyPorts); err != nil {
			return rollbackOnFail(fmt.Errorf("set local proxy listeners: %w", err))
		}
		b.ChangedSilence = true
	}

	if req.LockdownMode != nil {
		lm := strings.ToLower(strings.TrimSpace(*req.LockdownMode))
		if lm == tunsvc.LockdownModeNone {
			if m.tunCtrl != nil {
				_, _ = m.tunCtrl.DisableLockdown()
			}
			b.LockdownMode = tunsvc.LockdownModeNone
			b.LockdownApps = nil
			b.ChangedLockdown = false
		} else {
			normMode, ok := tunsvc.NormalizeLockdownMode(lm)
			if !ok {
				return rollbackOnFail(fmt.Errorf("unsupported lockdown_mode: %s", *req.LockdownMode))
			}
			if m.tunCtrl == nil {
				return rollbackOnFail(errors.New("TUN controller unavailable for lockdown"))
			}
			apps := req.LockdownApps
			if len(apps) == 0 {
				apps = b.LockdownApps
			}
			if len(apps) == 0 {
				return rollbackOnFail(errors.New("lockdown_apps is required when lockdown_mode != none"))
			}
			if _, err := m.tunCtrl.EnableLockdown(apps, req.CallerPID, normMode, false); err != nil {
				return rollbackOnFail(fmt.Errorf("enable lockdown (%s): %w", normMode, err))
			}
			b.LockdownMode = normMode
			b.LockdownApps = append([]string(nil), apps...)
			b.ChangedLockdown = true
		}
	}

	if err := m.persistBaselineLocked(&b); err != nil {
		m.eng.Logf("[GuardSession] persist baseline warning: %v", err)
	}
	m.stateMu.Lock()
	cp := b
	m.cur = &cp
	m.stateMu.Unlock()

	m.eng.TriggerExitMonitorProbe()
	st := m.Status()
	m.emitChange(st)
	m.eng.Logf("[GuardSession] entered (caller_pid=%d, ttl=%ds, ui_locked=%v, lockdown=%s)",
		b.CallerPID, b.LeaseTTLSec, b.UILocked, b.LockdownMode)
	return st, nil
}

func (m *guardSessionManager) Heartbeat(req guardSessionHeartbeatRequest) (GuardSessionStatus, error) {
	if req.CallerPID == 0 {
		return m.Status(), errors.New("caller_pid is required")
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.stateMu.Lock()
	if m.cur == nil || !m.cur.Active {
		m.stateMu.Unlock()
		return m.Status(), errors.New("no active guard session")
	}
	if m.cur.CallerPID != 0 && m.cur.CallerPID != req.CallerPID {
		m.stateMu.Unlock()
		return m.Status(), fmt.Errorf("caller_pid mismatch (expected %d)", m.cur.CallerPID)
	}
	ttl := req.LeaseTTLSec
	if ttl <= 0 {
		ttl = m.cur.LeaseTTLSec
	}
	ttl = normalizeLeaseTTL(ttl)
	m.cur.LeaseTTLSec = ttl
	m.cur.ExpiresAt = m.nowFn().Add(time.Duration(ttl) * time.Second).Unix()
	m.cur.Warning = ""
	cp := *m.cur
	m.stateMu.Unlock()

	_ = m.persistBaselineLocked(&cp)
	return m.Status(), nil
}

func (m *guardSessionManager) Exit(req guardSessionExitRequest) (GuardSessionStatus, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.stateMu.RLock()
	cur := m.cur
	var b guardSessionBaseline
	if cur != nil && cur.Active {
		b = *cur
		b.LockdownApps = append([]string(nil), cur.LockdownApps...)
	}
	m.stateMu.RUnlock()

	if cur == nil || !cur.Active {
		// Still honor post_lockdown_mode even if no session is active.
		if m.tunCtrl != nil && strings.EqualFold(strings.TrimSpace(req.PostLockdownMode), tunsvc.LockdownModeAll) && len(req.PostLockdownApps) > 0 {
			_, err := m.tunCtrl.EnableLockdown(req.PostLockdownApps, req.CallerPID, tunsvc.LockdownModeAll, false)
			return m.Status(), err
		}
		if m.tunCtrl != nil && strings.EqualFold(strings.TrimSpace(req.PostLockdownMode), tunsvc.LockdownModeNone) {
			_, _ = m.tunCtrl.DisableLockdown()
		}
		return m.Status(), nil
	}

	if req.CallerPID != 0 && b.CallerPID != 0 && req.CallerPID != b.CallerPID {
		return m.Status(), fmt.Errorf("caller_pid mismatch (expected %d)", b.CallerPID)
	}

	postMode := strings.ToLower(strings.TrimSpace(req.PostLockdownMode))
	if postMode == "" {
		postMode = tunsvc.LockdownModeNone
	}
	postApps := req.PostLockdownApps
	if len(postApps) == 0 {
		postApps = b.LockdownApps
	}

	restoreErr := m.restoreBaselineLocked(&b, postMode, postApps)

	m.stateMu.Lock()
	m.cur = nil
	m.stateMu.Unlock()
	m.removeBaselineLocked()

	st := m.Status()
	m.emitChange(st)
	m.eng.Logf("[GuardSession] exited (caller_pid=%d, post_lockdown=%s)", b.CallerPID, postMode)
	return st, restoreErr
}

func (m *guardSessionManager) restoreBaselineLocked(b *guardSessionBaseline, postLockdownMode string, postLockdownApps []string) error {
	var errs []string

	// 1. Update or release WFP lockdown first (atomic switch to block_all if requested).
	if m.tunCtrl != nil {
		if postLockdownMode == tunsvc.LockdownModeAll && len(postLockdownApps) > 0 {
			if _, err := m.tunCtrl.EnableLockdown(postLockdownApps, b.CallerPID, tunsvc.LockdownModeAll, false); err != nil {
				errs = append(errs, "switch post block_all: "+err.Error())
			}
		} else if b.ChangedLockdown || postLockdownMode == tunsvc.LockdownModeNone {
			if _, err := m.tunCtrl.DisableLockdown(); err != nil {
				errs = append(errs, "disable lockdown: "+err.Error())
			}
		}
	}

	// 2. Restore local proxy listeners BEFORE disabling TUN so normal proxy traffic continues seamlessly.
	if b.ChangedSilence && b.OrigListenersOn {
		if err := m.eng.SetLocalProxyListenersEnabled(true); err != nil {
			errs = append(errs, "restore listeners: "+err.Error())
		}
	}

	// 3. Restore IPv6 / STUN / route mode / node.
	if b.ChangedIPv6 {
		if err := m.eng.SetEnableIPv6(b.OrigEnableIPv6); err != nil {
			errs = append(errs, "restore enable_ipv6: "+err.Error())
		}
	}
	if b.ChangedStun {
		if err := m.eng.SetBlockStunBypass(b.OrigBlockStun); err != nil {
			errs = append(errs, "restore block_stun_bypass: "+err.Error())
		}
	}
	if b.ChangedRoute && b.OrigRouteMode != "" {
		if err := m.eng.SetRouteMode(client.RouteMode(b.OrigRouteMode)); err != nil {
			errs = append(errs, "restore route_mode: "+err.Error())
		}
	}
	if b.ChangedNode && b.OrigNodeIndex >= 0 {
		if err := m.eng.SelectNode(b.OrigNodeIndex); err != nil {
			errs = append(errs, "restore node: "+err.Error())
		}
	}

	// 4. Restore TUN enabled state.
	if b.ChangedTun && m.tunCtrl != nil {
		if err := m.tunCtrl.SetEnabled(b.OrigTunEnabled); err != nil {
			errs = append(errs, "restore tun_enabled: "+err.Error())
		}
	} else if m.tunCtrl != nil && (b.ChangedNode || b.ChangedRoute || b.ChangedIPv6 || b.ChangedStun) {
		m.tunCtrl.SyncEngineState()
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *guardSessionManager) checkLeaseOnce() {
	m.stateMu.RLock()
	cur := m.cur
	if cur == nil || !cur.Active {
		m.stateMu.RUnlock()
		return
	}
	expiresAt := cur.ExpiresAt
	callerPID := cur.CallerPID
	apps := append([]string(nil), cur.LockdownApps...)
	prevWarn := cur.Warning
	m.stateMu.RUnlock()

	if m.nowFn().Unix() < expiresAt {
		return
	}
	if callerPID != 0 && m.isPIDAliveFn(callerPID) {
		return
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	// Re-check under opMu.
	m.stateMu.RLock()
	if m.cur == nil || !m.cur.Active || m.nowFn().Unix() < m.cur.ExpiresAt {
		m.stateMu.RUnlock()
		return
	}
	b := *m.cur
	b.LockdownApps = append([]string(nil), m.cur.LockdownApps...)
	m.stateMu.RUnlock()

	// CRITICAL SAFETY: never drop protection while any protected executable is still alive.
	if len(apps) > 0 && m.isAnyAppRunningFn(apps) {
		warnMsg := "Claude Guard 已异常退出，但检测到受保护进程仍存活，已保持 TUN/WFP 锁定防止泄露！"
		if prevWarn != warnMsg {
			m.stateMu.Lock()
			if m.cur != nil && m.cur.Active {
				m.cur.Warning = warnMsg
			}
			m.stateMu.Unlock()
			m.eng.Logf("[GuardSession] %s", warnMsg)
			if m.onToast != nil {
				m.onToast(warnMsg, true)
			}
			m.emitChange(m.Status())
		}
		return
	}

	m.eng.Logf("[GuardSession] lease expired and caller PID %d exited with 0 protected apps; rolling back baseline", b.CallerPID)
	_ = m.restoreBaselineLocked(&b, tunsvc.LockdownModeNone, nil)

	m.stateMu.Lock()
	m.cur = nil
	m.stateMu.Unlock()
	m.removeBaselineLocked()

	if m.onToast != nil {
		m.onToast("Claude Guard 已退出，Kestrel Max 已自动按基线还原配置", false)
	}
	m.emitChange(m.Status())
}

func isWinPIDAlive(pid uint32) bool {
	if pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	const stillActive = 259
	return code == stillActive
}

func isAnyWinExeRunning(appPaths []string) bool {
	if len(appPaths) == 0 {
		return false
	}
	targets := make(map[string]struct{}, len(appPaths))
	for _, p := range appPaths {
		clean := strings.ToLower(strings.TrimSpace(p))
		if clean != "" {
			targets[clean] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return false
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return false
	}
	var pathBuf [1024]uint16
	for {
		if entry.ProcessID != 0 {
			h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
			if oerr == nil {
				size := uint32(len(pathBuf))
				qerr := windows.QueryFullProcessImageName(h, 0, &pathBuf[0], &size)
				_ = windows.CloseHandle(h)
				if qerr == nil && size > 0 {
					img := strings.ToLower(windows.UTF16ToString(pathBuf[:size]))
					if _, match := targets[img]; match {
						return true
					}
				}
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return false
}
