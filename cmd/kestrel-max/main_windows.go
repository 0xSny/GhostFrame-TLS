//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"ghostframe/internal/client"
	"ghostframe/internal/gft"
	"ghostframe/internal/netbind"
	"ghostframe/internal/tunsvc"
	"ghostframe/internal/wininstall"
	"ghostframe/internal/winui"
)

func initCrashLog() *os.File {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	dir := filepath.Join(home, ".kestrel")
	_ = os.MkdirAll(dir, 0o755)
	f, err := os.OpenFile(filepath.Join(dir, "max_core_crash.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil
	}
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	return f
}

type maxRuntimeInfo struct {
	PID       int    `json:"pid"`
	ParentPID int    `json:"parent_pid"`
	Addr      string `json:"addr"`
	Token     string `json:"token"`
	Version   string `json:"version"`
	StartedAt string `json:"started_at"`
}

// restrictFileToCurrentUser applies a protected DACL granting full control only to the current process user.
func restrictFileToCurrentUser(path string) error {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return err
	}
	sddl := "D:P(A;;FA;;;" + tu.User.Sid.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func writeRuntimeDiscoveryFile(addr, token string, parentPID int) (func(), error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve user home dir: %w", err)
	}
	if home == "" {
		return nil, errors.New("resolve user home dir: empty path")
	}
	dir := filepath.Join(home, ".kestrel")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create .kestrel dir: %w", err)
	}

	pid := os.Getpid()
	info := maxRuntimeInfo{
		PID:       pid,
		ParentPID: parentPID,
		Addr:      addr,
		Token:     token,
		Version:   client.Version,
		StartedAt: time.Now().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal runtime info: %w", err)
	}
	data = append(data, '\n')

	targetPath := filepath.Join(dir, "max_runtime.json")
	tmpPath := filepath.Join(dir, fmt.Sprintf("max_runtime.json.tmp.%d", pid))
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return nil, fmt.Errorf("write temp runtime file: %w", err)
	}
	_ = restrictFileToCurrentUser(tmpPath)

	var renameErr error
	for attempt := 0; attempt < 3; attempt++ {
		if renameErr = os.Rename(tmpPath, targetPath); renameErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if renameErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("rename runtime file: %w", renameErr)
	}
	_ = restrictFileToCurrentUser(targetPath)

	cleanup := func() {
		cleanupRuntimeDiscoveryFile(targetPath, pid)
	}
	return cleanup, nil
}

func cleanupRuntimeDiscoveryFile(targetPath string, myPID int) {
	raw, err := os.ReadFile(targetPath)
	if err != nil {
		return
	}
	var cur struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal(raw, &cur); err != nil {
		return
	}
	if cur.PID != myPID {
		return
	}
	_ = os.Remove(targetPath)
}

func isParentAlive(pid uint32) bool {
	if pid == 0 {
		return true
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

func main() {
	if crashFile := initCrashLog(); crashFile != nil {
		defer crashFile.Close()
	}

	cfgFlag := flag.String("config", "", "path to client config.json")
	parentPID := flag.Uint("parent-pid", 0, "optional parent GUI PID to watch for auto-exit")
	autoConnect := flag.Bool("connect", false, "automatically connect tunnel on startup")
	noSysProxy := flag.Bool("no-sysproxy", false, "disable real Windows Registry system proxy writes")
	lowMem := flag.Bool("low-mem", false, "enable low-memory mode (4MB stream windows)")
	flag.Parse()

	netbind.BoostProcessPriority()
	wininstall.CleanupStaleUpdateArtifacts()

	if *noSysProxy {
		client.SetNoSysProxy(true)
	}
	if *lowMem {
		gft.SetLowMemMode(true)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		if *lowMem {
			debug.SetMemoryLimit(64 << 20)
		} else {
			debug.SetMemoryLimit(384 << 20)
		}
	}

	// Enable Windows physical interface socket pinning (IP_UNICAST_IF) to prevent TUN routing loops.
	netbind.SetWindowsBindActive(true)
	netbind.StartWindowsRouteMonitor()
	defer netbind.StopWindowsRouteMonitor()

	cfgPath := resolveConfigPath(*cfgFlag)
	eng, err := client.NewEngine(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stdout, `{"ok":false,"error":%q}`+"\n", err.Error())
		os.Exit(1)
	}
	defer eng.Close()

	tunCtrl := newMaxTunController(eng)
	defer tunCtrl.Close()

	eng.SetOnAutoConnectSuccess(func() {
		tunCtrl.SyncEngineState()
	})
	tunCtrl.StartWatchdog()

	netbind.SetWindowsInterfaceChangeCallback(func() {
		go func() {
			eng.OnSystemWake()
			tunOn, _, _, _ := eng.TunConfig()
			if tunOn || eng.ExternalTunActive() {
				tunCtrl.SyncEngineState()
			}
		}()
	})

	// Mount internal restricted Named Pipe SOCKS5 listener so Zero-Listener TUN mode
	// can forward traffic without exposing any local TCP proxy ports.
	corePipeName := fmt.Sprintf("%s%d", tunsvc.CorePipePrefix, os.Getpid())
	if pipeLn, perr := tunsvc.ListenPipeCurrentUser(corePipeName); perr == nil {
		if serr := eng.SetInternalTunSocksListener(pipeLn, tunsvc.PipeAddrPrefix+corePipeName); serr != nil {
			_ = pipeLn.Close()
			eng.Logf("[TUN] 挂载内部命名管道上游失败: %v", serr)
		}
	} else {
		eng.Logf("[TUN] 创建内部命名管道上游失败: %v", perr)
	}

	if err := eng.StartServersAutoFallback(); err != nil {
		eng.Logf("本地代理端口监听失败（请在界面修改本地端口后点击保存）: %v", err)
	}
	eng.Logf("Kestrel Max Core %s (Headless + Wintun Service Bridge) initialized", client.Version)

	quitCh := make(chan struct{})
	var quitOnce sync.Once
	triggerQuit := func() {
		quitOnce.Do(func() { close(quitCh) })
	}

	addr, token, closeAPI, err := winui.StartHeadlessAPIServer(eng, tunCtrl, triggerQuit)
	if err != nil {
		fmt.Fprintf(os.Stdout, `{"ok":false,"error":%q}`+"\n", err.Error())
		os.Exit(1)
	}
	defer closeAPI()

	if cleanupRuntime, rerr := writeRuntimeDiscoveryFile(addr, token, int(*parentPID)); rerr != nil {
		eng.Logf("写入运行态发现文件失败: %v", rerr)
	} else if cleanupRuntime != nil {
		defer cleanupRuntime()
	}

	if *autoConnect {
		go func() {
			if cerr := eng.Connect(); cerr == nil {
				tunCtrl.SyncEngineState()
			} else {
				eng.StartAutoConnectLoop()
			}
		}()
	} else if eng.ShouldAutoConnect() {
		eng.StartAutoConnectLoop()
	}

	handshake, _ := json.Marshal(map[string]any{
		"ok":      true,
		"addr":    addr,
		"token":   token,
		"version": client.Version,
	})
	fmt.Println(string(handshake))

	// Watch OS signals, stdin EOF, Windows console/logoff/shutdown events, and optional parent GUI process exit.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	exitedCh := make(chan struct{})
	defer close(exitedCh)
	registerConsoleShutdownHandler(triggerQuit, exitedCh)

	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		triggerQuit()
	}()

	if *parentPID > 0 {
		pid := uint32(*parentPID)
		go func() {
			t := time.NewTicker(1 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-quitCh:
					return
				case <-t.C:
					if !isParentAlive(pid) {
						triggerQuit()
						return
					}
				}
			}
		}()
	}

	select {
	case <-sigCh:
	case <-quitCh:
	}

	tunCtrl.Close()
	eng.RestoreSystemProxySync()
}

func registerConsoleShutdownHandler(triggerQuit func(), exitedCh <-chan struct{}) {
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	proc := k32.NewProc("SetConsoleCtrlHandler")
	if err := proc.Find(); err != nil {
		return
	}
	cb := syscall.NewCallback(func(ctrlType uint32) uintptr {
		switch ctrlType {
		case 0, 1, 2, 5, 6: // CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN
			triggerQuit()
			select {
			case <-exitedCh:
			case <-time.After(1500 * time.Millisecond):
			}
			return 1
		}
		return 0
	})
	_, _, _ = proc.Call(cb, 1)
}
