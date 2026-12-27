//go:build windows

package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"golang.org/x/sys/windows/svc"

	"ghostframe/internal/netbind"
	"ghostframe/internal/tunsvc"
	"ghostframe/internal/wintun"
)

func initSvcCrashLog() *os.File {
	dir := wintun.ProgramDataDir()
	_ = os.MkdirAll(dir, 0o755)
	f, err := os.OpenFile(filepath.Join(dir, "max_svc_crash.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil
	}
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	return f
}

func main() {
	if crashFile := initSvcCrashLog(); crashFile != nil {
		defer crashFile.Close()
	}
	installFlag := flag.Bool("install", false, "install and start KestrelMaxService (admin required)")
	uninstallFlag := flag.Bool("uninstall", false, "stop and remove KestrelMaxService (admin required)")
	consoleFlag := flag.Bool("console", false, "run service daemon in foreground console for debugging")
	versionFlag := flag.Bool("version", false, "print service version")
	flag.Parse()

	if *versionFlag {
		fmt.Println(tunsvc.SvcVersion)
		return
	}
	if *installFlag {
		exe, _ := os.Executable()
		if err := tunsvc.InstallAndStart(exe); err != nil {
			fmt.Fprintf(os.Stderr, "install failed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *uninstallFlag {
		wintun.RemoveSystemTCPFirewallRule()
		wintun.CleanupStaleNetworkState()
		if err := tunsvc.Uninstall(); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc && !*consoleFlag {
		netbind.BoostProcessPriority()
		d := newServiceDaemon()
		if runErr := svc.Run(tunsvc.ServiceName, &windowsSvcHandler{daemon: d}); runErr != nil {
			os.Exit(1)
		}
		return
	}

	netbind.BoostProcessPriority()
	d := newServiceDaemon()
	if err := d.startServer(); err != nil {
		fmt.Fprintf(os.Stderr, "start pipe server: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("kestrel-max-svc %s listening on %s\n", tunsvc.SvcVersion, tunsvc.PipeName)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	d.shutdown()
}
