package client

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ghostframe/internal/gft"
)

func TestSystemProxyBackupWriteFailureLeavesOSUnchanged(t *testing.T) {
	SetNoSysProxy(true)
	t.Cleanup(func() { applyMockSystemProxySnapshot(ProxySnapshot{}) })
	orig := ProxySnapshot{Enabled: true, Server: "corp.proxy.local:8080", Override: "*.corp.local"}
	applyMockSystemProxySnapshot(orig)

	// Point backupPath at an existing directory so writeFileAtomic fails.
	badBackup := filepath.Join(t.TempDir(), "existing_dir")
	if err := os.MkdirAll(badBackup, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := EnableSystemProxyWithBackup("127.0.0.1:10809", badBackup); err == nil {
		t.Fatal("expected EnableSystemProxyWithBackup to fail when backupPath is a directory")
	}
	got := queryMockSystemProxy()
	if got != orig {
		t.Fatalf("OS proxy mutated on backup failure: got=%+v want=%+v", got, orig)
	}
}

func TestSystemProxyCorruptBackupPreservedAndOSUnchanged(t *testing.T) {
	SetNoSysProxy(true)
	orig := ProxySnapshot{Enabled: true, Server: "127.0.0.1:7890", Override: "<local>"}
	applyMockSystemProxySnapshot(orig)

	backupPath := filepath.Join(t.TempDir(), "sysproxy_backup.json")
	if err := os.WriteFile(backupPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := DisableAndRestoreSystemProxy(backupPath); err == nil {
		t.Fatal("expected DisableAndRestoreSystemProxy to fail on corrupt backup")
	}
	if _, err := os.Stat(backupPath + ".corrupt"); err != nil {
		t.Fatalf("expected corrupt backup preserved at %s.corrupt: %v", backupPath, err)
	}
	got := queryMockSystemProxy()
	if got != orig {
		t.Fatalf("OS proxy must remain untouched when backup is corrupt: got=%+v want=%+v", got, orig)
	}
}

func TestSystemProxyThirdPartyLoopbackAndManualChange(t *testing.T) {
	SetNoSysProxy(true)
	t.Cleanup(func() { applyMockSystemProxySnapshot(ProxySnapshot{}) })

	// 1. Late-starting third-party loopback proxy (closed port 127.0.0.1:7890) must be preserved.
	thirdParty := ProxySnapshot{Enabled: true, Server: "127.0.0.1:7890", Override: "localhost;<local>"}
	applyMockSystemProxySnapshot(thirdParty)

	backupPath := filepath.Join(t.TempDir(), "sysproxy_backup.json")
	if err := EnableSystemProxyWithBackup("127.0.0.1:10809", backupPath); err != nil {
		t.Fatalf("EnableSystemProxyWithBackup failed: %v", err)
	}
	if got := queryMockSystemProxy(); !got.Enabled || got.Server != "127.0.0.1:10809" {
		t.Fatalf("expected Kestrel proxy applied, got %+v", got)
	}

	// Port swap updates live HTTPAddr; DisableAndRestoreSystemProxyFor verifies ownership against current addr.
	if err := SetSystemProxy("127.0.0.1:10819", true); err != nil {
		t.Fatal(err)
	}
	if err := DisableAndRestoreSystemProxyFor(backupPath, "127.0.0.1:10819"); err != nil {
		t.Fatalf("DisableAndRestoreSystemProxyFor failed: %v", err)
	}
	if got := queryMockSystemProxy(); got != thirdParty {
		t.Fatalf("expected third-party loopback proxy restored field-for-field: got=%+v want=%+v", got, thirdParty)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after clean restore, stat err=%v", err)
	}

	// 2. Without backup, RecoverSystemProxyIfDirtyFor must NOT clear unrelated loopback proxy.
	recovered, err := RecoverSystemProxyIfDirtyFor(backupPath, "127.0.0.1:10809")
	if err != nil || recovered {
		t.Fatalf("must not clear unrelated third-party loopback proxy: recovered=%v err=%v", recovered, err)
	}
	if got := queryMockSystemProxy(); got != thirdParty {
		t.Fatalf("third-party proxy altered: got=%+v", got)
	}

	// 3. If user manually changes OS proxy during session, DisableAndRestoreSystemProxy must preserve user's change.
	applyMockSystemProxySnapshot(ProxySnapshot{Enabled: false})
	if err := EnableSystemProxyWithBackup("127.0.0.1:10809", backupPath); err != nil {
		t.Fatal(err)
	}
	userManual := ProxySnapshot{Enabled: true, Server: "manual.corp:3128", Override: "*.internal"}
	applyMockSystemProxySnapshot(userManual)

	if err := DisableAndRestoreSystemProxy(backupPath); err != nil {
		t.Fatalf("DisableAndRestoreSystemProxy failed: %v", err)
	}
	if got := queryMockSystemProxy(); got != userManual {
		t.Fatalf("manual proxy overwritten on disable: got=%+v want=%+v", got, userManual)
	}
}

func TestRestoreSystemProxySyncIdempotentAndUntakenThirdParty(t *testing.T) {
	SetNoSysProxy(true)
	t.Cleanup(func() { applyMockSystemProxySnapshot(ProxySnapshot{}) })

	thirdParty := ProxySnapshot{Enabled: true, Server: "127.0.0.1:7890", Override: "localhost;<local>"}
	applyMockSystemProxySnapshot(thirdParty)

	eng, err := NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// 1. Untaken engine: RestoreSystemProxySync must NOT disable third-party proxy.
	eng.RestoreSystemProxySync()
	if got := queryMockSystemProxy(); got != thirdParty {
		t.Fatalf("untaken RestoreSystemProxySync altered third-party proxy: got=%+v want=%+v", got, thirdParty)
	}

	// 2. Taken over, then two consecutive shutdown notifications (WM_QUERYENDSESSION + WM_ENDSESSION).
	if err := eng.RebindSystemProxy(); err != nil {
		t.Fatal(err)
	}
	eng.RestoreSystemProxySync()
	if got := queryMockSystemProxy(); got != thirdParty {
		t.Fatalf("first RestoreSystemProxySync mismatch: got=%+v want=%+v", got, thirdParty)
	}
	eng.RestoreSystemProxySync()
	if got := queryMockSystemProxy(); got != thirdParty {
		t.Fatalf("second RestoreSystemProxySync disabled restored third-party proxy: got=%+v want=%+v", got, thirdParty)
	}
}

func TestConnectHotSwapPortsThenDisconnectRestoresProxy(t *testing.T) {
	SetNoSysProxy(true)
	t.Cleanup(func() { applyMockSystemProxySnapshot(ProxySnapshot{}) })

	orig := ProxySnapshot{Enabled: true, Server: "127.0.0.1:7890", Override: "*.corp;<local>"}
	applyMockSystemProxySnapshot(orig)

	uri, stopSrv := startLocalTestServerForClient(t, "HotSwapRestore")
	defer stopSrv()
	link, err := gft.ParseLink(uri)
	if err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.OverrideListenAddrs("127.0.0.1:0", "127.0.0.1:0")
	if err := eng.StartServers(); err != nil {
		t.Fatal(err)
	}
	s1 := freeTestPort(t)
	h1 := freeTestPort(t)
	for h1 == s1 {
		h1 = freeTestPort(t)
	}
	if err := eng.SetProxyPorts(s1, h1); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetRouteMode(RouteRule); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetLink(link); err != nil {
		t.Fatal(err)
	}
	if err := eng.Connect(); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	// Online port swap while connected.
	s2 := freeTestPort(t)
	h2 := freeTestPort(t)
	for h2 == s2 || h2 == h1 || s2 == s1 {
		h2 = freeTestPort(t)
	}
	if err := eng.SetProxyPorts(s2, h2); err != nil {
		t.Fatalf("SetProxyPorts failed: %v", err)
	}
	if got := queryMockSystemProxy(); !got.Enabled || !strings.Contains(got.Server, fmt.Sprintf(":%d", h2)) {
		t.Fatalf("expected OS proxy switched to new port %d, got %+v", h2, got)
	}

	// Disconnect must restore original third-party proxy field-for-field.
	eng.Disconnect()
	if got := queryMockSystemProxy(); got != orig {
		t.Fatalf("Disconnect after port swap failed to restore original proxy: got=%+v want=%+v", got, orig)
	}
}

func TestColdStartOfflineAutoConnectRetryAndCancel(t *testing.T) {
	SetNoSysProxy(true)
	t.Cleanup(func() { applyMockSystemProxySnapshot(ProxySnapshot{}) })

	// 1. Offline node initially fails, then succeeds after OnSystemWake once server is up.
	uri, stopSrv := startLocalServerWithTransport(t, "tcp")
	defer stopSrv()
	liveLink, err := gft.ParseLink(uri)
	if err != nil {
		t.Fatal(err)
	}
	// Immediate-close listener so TCP dial fails deterministically in milliseconds on Windows.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer deadLn.Close()
	go func() {
		for {
			c, aerr := deadLn.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	deadLink := *liveLink
	_, deadPortStr, _ := net.SplitHostPort(deadLn.Addr().String())
	fmt.Sscanf(deadPortStr, "%d", &deadLink.Port)

	eng, err := NewEngine(filepath.Join(t.TempDir(), "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.OverrideListenAddrs("127.0.0.1:0", "127.0.0.1:0")
	_ = eng.SetRouteMode(RouteCore)
	if err := eng.SetLink(&deadLink); err != nil {
		t.Fatal(err)
	}

	eng.StartAutoConnectLoop()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st := eng.Status(); st["state"] == string(StateError) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := eng.Status(); st["state"] != string(StateError) {
		t.Fatalf("expected initial offline attempt to enter StateError, got %v", st["state"])
	}

	// Bring node online and wake engine.
	if err := eng.SetLink(liveLink); err != nil {
		t.Fatal(err)
	}
	eng.OnSystemWake()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if eng.IsConnected() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !eng.IsConnected() {
		t.Fatal("expected StartAutoConnectLoop to reconnect after OnSystemWake")
	}

	// 2. Manual Disconnect stops a pending retry loop immediately.
	eng.Disconnect()
	if err := eng.SetLink(&deadLink); err != nil {
		t.Fatal(err)
	}
	eng.StartAutoConnectLoop()
	time.Sleep(100 * time.Millisecond)
	eng.Disconnect()
	eng.autoConnMu.Lock()
	stopped := eng.autoConnStopCh == nil
	eng.autoConnMu.Unlock()
	if !stopped {
		t.Fatal("expected Disconnect to cancel auto-connect loop")
	}
}
