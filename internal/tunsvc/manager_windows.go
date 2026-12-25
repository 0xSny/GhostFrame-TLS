//go:build windows

package tunsvc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ghostframe/internal/wintun"
)

var (
	shell32          = windows.NewLazySystemDLL("shell32.dll")
	pShellExecuteExW = shell32.NewProc("ShellExecuteExW")
)

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       windows.Handle
}

// SecureServiceDir returns %ProgramData%\KestrelMax\bin.
func SecureServiceDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "KestrelMax", "bin")
}

// InstalledServiceExePath returns the canonical privileged service executable path.
func InstalledServiceExePath() string {
	return filepath.Join(SecureServiceDir(), "kestrel-max-svc.exe")
}

// QueryServiceState inspects Windows SCM with minimal read-only rights (works unprivileged)
// and falls back to probing the Named Pipe health endpoint.
func QueryServiceState() ServiceInstallState {
	if scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err == nil {
		defer windows.CloseServiceHandle(scm)
		if namePtr, perr := windows.UTF16PtrFromString(ServiceName); perr == nil {
			if svcH, oerr := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS); oerr == nil {
				defer windows.CloseServiceHandle(svcH)
				var st windows.SERVICE_STATUS
				if qerr := windows.QueryServiceStatus(svcH, &st); qerr == nil {
					switch st.CurrentState {
					case windows.SERVICE_RUNNING:
						return StateRunning
					case windows.SERVICE_START_PENDING:
						return StateStartPending
					default:
						return StateStopped
					}
				}
				return StateStopped
			} else if !errors.Is(oerr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				// Access denied or transient SCM error: fall through to Named Pipe health probe.
			} else {
				return StateNotInstalled
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if NewClient(PipeName).Health(ctx) == nil {
		return StateRunning
	}
	return StateNotInstalled
}

func ensureSecureSvcDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;AU)")
	if err == nil {
		dacl, _, derr := sd.DACL()
		if derr == nil && dacl != nil {
			_ = windows.SetNamedSecurityInfo(
				dir,
				windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				nil,
				nil,
				dacl,
				nil,
			)
		}
	}
	return nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// InstallAndStart copies svcExePath into %ProgramData%\KestrelMax\bin, registers
// KestrelMaxService as an automatic LocalSystem service, and starts it. Must run elevated.
func InstallAndStart(svcExePath string) error {
	if strings.TrimSpace(svcExePath) == "" {
		var err error
		svcExePath, err = os.Executable()
		if err != nil {
			return err
		}
	}
	srcAbs, err := filepath.Abs(svcExePath)
	if err != nil {
		return err
	}
	targetDir := SecureServiceDir()
	if err := ensureSecureSvcDir(targetDir); err != nil {
		return fmt.Errorf("prepare service dir: %w", err)
	}
	dstExe := InstalledServiceExePath()

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (admin required): %w", err)
	}
	defer m.Disconnect()

	if existing, oerr := m.OpenService(ServiceName); oerr == nil {
		st, qerr := existing.Query()
		if qerr == nil && st.State == svc.Running {
			_, _ = existing.Control(svc.Stop)
			waitSvcState(existing, svc.Stopped, 6*time.Second)
		}
		_ = existing.Close()
	}

	if !strings.EqualFold(srcAbs, dstExe) {
		if err := copyFileAtomic(srcAbs, dstExe); err != nil {
			return fmt.Errorf("install service binary: %w", err)
		}
	}

	srcDLL := filepath.Join(filepath.Dir(srcAbs), "wintun.dll")
	dstDLL := filepath.Join(targetDir, "wintun.dll")
	if !strings.EqualFold(srcDLL, dstDLL) {
		if raw, derr := os.ReadFile(srcDLL); derr == nil {
			sum := sha256.Sum256(raw)
			if !strings.EqualFold(hex.EncodeToString(sum[:]), wintun.ExpectedWintunAMD64SHA256) {
				return fmt.Errorf("install wintun.dll: sha256 mismatch")
			}
			if err := copyFileAtomic(srcDLL, dstDLL); err != nil {
				return fmt.Errorf("install wintun.dll: %w", err)
			}
		} else if _, statErr := os.Stat(dstDLL); statErr != nil {
			return fmt.Errorf("wintun.dll missing next to kestrel-max-svc.exe")
		}
	}

	s, err := m.OpenService(ServiceName)
	if err != nil {
		s, err = m.CreateService(ServiceName, dstExe, mgr.Config{
			DisplayName:      DisplayName,
			Description:      ServiceDesc,
			StartType:        mgr.StartAutomatic,
			ErrorControl:     mgr.ErrorNormal,
			Dependencies:     []string{"Tcpip", "nsi", "Dnscache"},
			ServiceStartName: "LocalSystem",
		})
		if err != nil {
			return fmt.Errorf("CreateService: %w", err)
		}
	} else {
		cfg, cerr := s.Config()
		if cerr == nil {
			cfg.BinaryPathName = dstExe
			cfg.DisplayName = DisplayName
			cfg.Description = ServiceDesc
			cfg.StartType = mgr.StartAutomatic
			cfg.ErrorControl = mgr.ErrorNormal
			cfg.Dependencies = []string{"Tcpip", "nsi", "Dnscache"}
			_ = s.UpdateConfig(cfg)
		}
	}
	defer s.Close()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)

	if st, qerr := s.Query(); qerr != nil || st.State != svc.Running {
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("StartService: %w", err)
		}
		if !waitSvcState(s, svc.Running, 10*time.Second) {
			return errors.New("service did not reach Running state in time")
		}
	}
	return nil
}

// Uninstall stops and removes KestrelMaxService from Windows SCM. Must run elevated.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (admin required): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil // already removed
	}
	defer s.Close()

	st, qerr := s.Query()
	if qerr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		waitSvcState(s, svc.Stopped, 8*time.Second)
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("DeleteService: %w", err)
	}
	return nil
}

func waitSvcState(s *mgr.Service, want svc.State, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err == nil && st.State == want {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

// RequestElevatedInstall triggers a single UAC prompt to run kestrel-max-svc.exe -install
// and waits until KestrelMaxService becomes Running.
func RequestElevatedInstall(svcExePath string) error {
	if err := runElevatedSvcAction(svcExePath, "-install"); err != nil {
		return err
	}
	deadline := time.Now().Add(18 * time.Second)
	for time.Now().Before(deadline) {
		if QueryServiceState() == StateRunning {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("服务安装超时或未成功启动，请检查 UAC 授权是否被取消")
}

// RequestElevatedUninstall triggers a UAC prompt to stop and remove KestrelMaxService.
func RequestElevatedUninstall(svcExePath string) error {
	if err := runElevatedSvcAction(svcExePath, "-uninstall"); err != nil {
		return err
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if QueryServiceState() == StateNotInstalled {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

func runElevatedSvcAction(svcExePath, arg string) error {
	if strings.TrimSpace(svcExePath) == "" {
		return errors.New("未找到 kestrel-max-svc.exe")
	}
	const seeMaskNoCloseProcess = 0x00000040
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	exePtr, _ := syscall.UTF16PtrFromString(svcExePath)
	argPtr, _ := syscall.UTF16PtrFromString(arg)
	dirPtr, _ := syscall.UTF16PtrFromString(filepath.Dir(svcExePath))

	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verbPtr,
		lpFile:       exePtr,
		lpParameters: argPtr,
		lpDirectory:  dirPtr,
		nShow:        0, // SW_HIDE
	}
	r, _, callErr := pShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	runtime.KeepAlive(verbPtr)
	runtime.KeepAlive(exePtr)
	runtime.KeepAlive(argPtr)
	runtime.KeepAlive(dirPtr)
	if r == 0 {
		return fmt.Errorf("UAC 授权失败或被用户取消 (%v)", callErr)
	}
	if sei.hProcess != 0 {
		defer windows.CloseHandle(sei.hProcess)
		ev, _ := windows.WaitForSingleObject(sei.hProcess, 30000)
		if ev == uint32(windows.WAIT_TIMEOUT) {
			return errors.New("服务安装进程执行超时")
		}
		var exitCode uint32
		if windows.GetExitCodeProcess(sei.hProcess, &exitCode) == nil && exitCode != 0 {
			return fmt.Errorf("服务安装进程返回错误码 %d", exitCode)
		}
	}
	return nil
}
