package client

import (
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ghostframe/internal/gft"
)

func TestTrafficStoreDailyWeeklyMonthlyAndNodeAggregation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	store := newTrafficStore(path)

	// 2026-12-07 is a Monday
	cur := time.Date(2026, 12, 7, 10, 0, 0, 0, beijingLoc)
	store.nowFn = func() time.Time { return cur }

	const mb = uint64(1024 * 1024)
	// Monday Dec 7: Node A = 3 MB, Node B = 2 MB
	store.Add("1.1.1.1:443", "HK-01", 1*mb, 2*mb)
	store.Add("2.2.2.2:443", "JP-01", 1*mb, 1*mb)

	// Previous week (Sunday Dec 6): Node A = 5 MB
	cur = time.Date(2026, 12, 6, 15, 0, 0, 0, beijingLoc)
	store.Add("1.1.1.1:443", "HK-01", 2*mb, 3*mb)

	// Previous month (Nov 20): Node B = 10 MB
	cur = time.Date(2026, 11, 20, 12, 0, 0, 0, beijingLoc)
	store.Add("2.2.2.2:443", "JP-01", 4*mb, 6*mb)

	// Evaluate snapshot on Monday Dec 7
	cur = time.Date(2026, 12, 7, 20, 0, 0, 0, beijingLoc)
	snap := store.Snapshot(map[string]string{
		"1.1.1.1:443": "HK-01-Live",
	})

	if snap.Today.Total != 5*mb || snap.Today.Up != 2*mb || snap.Today.Down != 3*mb {
		t.Fatalf("unexpected today totals: %+v", snap.Today)
	}
	if snap.Week.Total != 5*mb {
		t.Fatalf("unexpected week totals (Mon-Sun): %+v", snap.Week)
	}
	if snap.Month.Total != 10*mb {
		t.Fatalf("unexpected month totals (Dec): %+v", snap.Month)
	}
	if snap.AllTime.Total != 20*mb {
		t.Fatalf("unexpected all_time totals: %+v", snap.AllTime)
	}
	if len(snap.Daily) != trafficDailyWindowDays || snap.Daily[0].Key != "2026-12-07" || snap.Daily[0].Total != 5*mb {
		t.Fatalf("unexpected daily[0]: %+v", snap.Daily[0])
	}
	if len(snap.Weekly) != trafficWeeklyWindowWeeks || snap.Weekly[0].Total != 5*mb || snap.Weekly[1].Total != 5*mb {
		t.Fatalf("unexpected weekly buckets: %+v", snap.Weekly[:2])
	}
	if len(snap.Monthly) < 2 || snap.Monthly[0].Key != "2026-12" || snap.Monthly[0].Total != 10*mb || snap.Monthly[1].Key != "2026-11" || snap.Monthly[1].Total != 10*mb {
		t.Fatalf("unexpected monthly buckets: %+v", snap.Monthly)
	}
	if len(snap.NodesAll) != 2 {
		t.Fatalf("expected 2 nodes in NodesAll, got %+v", snap.NodesAll)
	}
	if snap.NodesAll[0].Key != "2.2.2.2:443" || snap.NodesAll[0].Total != 12*mb || snap.NodesAll[0].Pct != 60.0 {
		t.Fatalf("unexpected NodesAll[0]: %+v", snap.NodesAll[0])
	}
	if snap.NodesAll[1].Key != "1.1.1.1:443" || snap.NodesAll[1].Name != "HK-01-Live" || snap.NodesAll[1].Total != 8*mb || snap.NodesAll[1].Pct != 40.0 {
		t.Fatalf("unexpected NodesAll[1]: %+v", snap.NodesAll[1])
	}
}

func TestTrafficStoreSmallNodeMergedIntoDayOnFlush(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	store := newTrafficStore(path)

	cur := time.Date(2026, 12, 6, 12, 0, 0, 0, beijingLoc)
	store.nowFn = func() time.Time { return cur }

	// Yesterday: small node (< 1 MB) + large node (>= 1 MB)
	store.Add("small.node:443", "Tiny", 100*1024, 200*1024)
	store.Add("big.node:443", "Big", 2*1024*1024, 3*1024*1024)

	// Today: small node (< 1 MB) must be kept until today ends
	cur = time.Date(2026, 12, 7, 12, 0, 0, 0, beijingLoc)
	store.Add("today.small:443", "TodayTiny", 50*1024, 150*1024)

	if err := store.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	reloaded := newTrafficStore(path)
	reloaded.nowFn = func() time.Time { return cur }

	yBucket := reloaded.days["2026-12-06"]
	if yBucket == nil {
		t.Fatal("expected yesterday bucket")
	}
	if _, exists := yBucket.Nodes["small.node:443"]; exists {
		t.Fatal("expected small historical node to be merged into day total")
	}
	if yBucket.Up != 100*1024+2*1024*1024 || yBucket.Down != 200*1024+3*1024*1024 {
		t.Fatalf("day total must remain conserved after small-node merge: %+v", yBucket)
	}
	tBucket := reloaded.days["2026-12-07"]
	if tBucket == nil || tBucket.Nodes["today.small:443"].Up != 50*1024 {
		t.Fatalf("today small node should still be preserved: %+v", tBucket)
	}

	snap := reloaded.Snapshot(nil)
	foundOther := false
	for _, n := range snap.NodesAll {
		if n.Key == trafficOtherNodeKey && n.Up == 100*1024 && n.Down == 200*1024 {
			foundOther = true
		}
	}
	if !foundOther {
		t.Fatalf("expected _other node bucket with 300KB, got %+v", snap.NodesAll)
	}
}

func TestTrafficStoreArchiveOldDaysIntoMonths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	store := newTrafficStore(path)

	oldDay := time.Date(2025, 1, 15, 12, 0, 0, 0, beijingLoc)
	store.nowFn = func() time.Time { return oldDay }
	store.Add("n1:443", "Node1", 3*1024*1024, 7*1024*1024)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, beijingLoc)
	store.nowFn = func() time.Time { return now }
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	reloaded := newTrafficStore(path)
	reloaded.nowFn = func() time.Time { return now }
	if _, exists := reloaded.days["2025-01-15"]; exists {
		t.Fatal("expected >400d old day to be archived into archived_months")
	}
	arch := reloaded.archivedMonths["2025-01"]
	if arch == nil || arch.Up != 3*1024*1024 || arch.Down != 7*1024*1024 {
		t.Fatalf("unexpected archived month bucket: %+v", arch)
	}
	snap := reloaded.Snapshot(nil)
	if snap.AllTime.Total != 10*1024*1024 {
		t.Fatalf("expected archived traffic in AllTime, got %+v", snap.AllTime)
	}
}

func TestTrafficStoreLazyFlushAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	store := newTrafficStore(path)

	cur := time.Date(2026, 12, 7, 10, 0, 0, 0, beijingLoc)
	store.nowFn = func() time.Time { return cur }

	// Small traffic must NOT trigger disk write via MaybePeriodicFlush
	store.Add("1.1.1.1:443", "HK", 4096, 8192)
	if err := store.MaybePeriodicFlush(); err != nil {
		t.Fatalf("MaybePeriodicFlush failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected no disk file yet for small traffic, stat err=%v", err)
	}

	// Explicit Flush (on exit/shutdown) writes to disk
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	info1, err := os.Stat(path)
	if err != nil {
		t.Fatalf("expected file after Flush: %v", err)
	}

	// Subsequent Flush with no dirty data must be a no-op
	time.Sleep(20 * time.Millisecond)
	if err := store.Flush(); err != nil {
		t.Fatalf("second Flush failed: %v", err)
	}
	info2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info1.ModTime().Equal(info2.ModTime()) {
		t.Fatalf("expected clean Flush not to rewrite file")
	}

	reloaded := newTrafficStore(path)
	reloaded.nowFn = func() time.Time { return cur }
	ov := reloaded.Overview()
	if ov.Today.Up != 4096 || ov.Today.Down != 8192 {
		t.Fatalf("unexpected reloaded overview: %+v", ov)
	}
}

func TestTrafficStoreCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	if err := os.WriteFile(path, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	store := newTrafficStore(path)
	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatalf("expected corrupt backup file: %v", err)
	}
	if ov := store.Overview(); ov.AllTime.Total != 0 {
		t.Fatalf("expected clean empty store after corrupt recovery, got %+v", ov)
	}
}

func TestTrafficStoreAppAggregationAndSmallAppMerge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	store := newTrafficStore(path)

	cur := time.Date(2026, 12, 6, 12, 0, 0, 0, beijingLoc)
	store.nowFn = func() time.Time { return cur }

	const mb = uint64(1024 * 1024)
	store.Add("1.1.1.1:443", "HK", 2*mb, 4*mb)
	store.AddApp("chrome.exe", 1*mb, 3*mb)
	store.AddApp("tiny.exe", 100*1024, 100*1024) // < 1MB yesterday

	cur = time.Date(2026, 12, 7, 12, 0, 0, 0, beijingLoc)
	store.Add("1.1.1.1:443", "HK", 1*mb, 1*mb)
	store.AddApp("Cursor.exe", 200*1024, 300*1024) // < 1MB today: must stay

	if err := store.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	reloaded := newTrafficStore(path)
	reloaded.nowFn = func() time.Time { return cur }

	if _, ok := reloaded.days["2026-12-06"].Apps["tiny.exe"]; ok {
		t.Fatal("expected <1MB historical app to be pruned on Flush")
	}
	if reloaded.days["2026-12-06"].Apps["chrome.exe"].Down != 3*mb {
		t.Fatalf("expected chrome.exe preserved, got %+v", reloaded.days["2026-12-06"].Apps)
	}
	if reloaded.days["2026-12-07"].Apps["Cursor.exe"].Up != 200*1024 {
		t.Fatalf("expected today's small app preserved, got %+v", reloaded.days["2026-12-07"].Apps)
	}

	snap := reloaded.Snapshot(nil)
	if len(snap.AppsToday) != 1 || snap.AppsToday[0].Name != "Cursor.exe" || snap.AppsToday[0].Pct != 100.0 {
		t.Fatalf("unexpected AppsToday: %+v", snap.AppsToday)
	}
	if len(snap.AppsMonth) != 2 || snap.AppsMonth[0].Name != "chrome.exe" {
		t.Fatalf("unexpected AppsMonth: %+v", snap.AppsMonth)
	}
	// Total day bytes must not be inflated by AddApp
	if snap.AllTime.Total != 8*mb {
		t.Fatalf("expected AllTime.Total = 8MB (unchanged by AddApp), got %d", snap.AllTime.Total)
	}
}

func TestTrafficStoreFixedBeijingTimezone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_stats.json")
	store := newTrafficStore(path)

	pstLoc := time.FixedZone("PST", -8*3600)
	// 2026-12-07 17:12:39 -08:00 == 2026-12-08 09:12:39 +08:00
	cur := time.Date(2026, 12, 7, 17, 12, 39, 0, pstLoc)
	store.nowFn = func() time.Time { return cur }

	store.Add("1.1.1.1:443", "HK", 1024, 2048)
	store.AddApp("chrome.exe", 1024, 2048)
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	snap := store.Snapshot(nil)
	if len(snap.Daily) == 0 || snap.Daily[0].Key != "2026-12-08" {
		t.Fatalf("expected Beijing date 2026-12-08, got %+v", snap.Daily)
	}
	if snap.Today.Total != 3072 {
		t.Fatalf("expected Today.Total = 3072, got %+v", snap.Today)
	}
	if snap.LastFlushAt != "2026-12-08 09:12:39" {
		t.Fatalf("expected LastFlushAt 2026-12-08 09:12:39, got %q", snap.LastFlushAt)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var disk trafficStoreDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(disk.UpdatedAt, "+08:00") {
		t.Fatalf("expected disk updated_at to use +08:00 offset, got %q", disk.UpdatedAt)
	}
}

func TestMonotonicTrafficDeltaNoDoubleCountOnDip(t *testing.T) {
	var prev uint64
	if d := monotonicDelta(1000, &prev); d != 1000 || prev != 1000 {
		t.Fatalf("step1: got delta=%d prev=%d, want 1000/1000", d, prev)
	}
	if d := monotonicDelta(1000, &prev); d != 0 || prev != 1000 {
		t.Fatalf("step2: got delta=%d prev=%d, want 0/1000", d, prev)
	}
	// Counter dips below high-water mark: must return 0 and preserve high-water mark.
	if d := monotonicDelta(600, &prev); d != 0 || prev != 1000 {
		t.Fatalf("step3 dip: got delta=%d prev=%d, want 0/1000", d, prev)
	}
	// Counter rebounds back to high-water mark: must still return 0.
	if d := monotonicDelta(1000, &prev); d != 0 || prev != 1000 {
		t.Fatalf("step4 rebound: got delta=%d prev=%d, want 0/1000", d, prev)
	}
	// Counter grows past high-water mark: only the new 250 bytes are counted.
	if d := monotonicDelta(1250, &prev); d != 250 || prev != 1250 {
		t.Fatalf("step5 growth: got delta=%d prev=%d, want 250/1250", d, prev)
	}
}

func TestTrackedDataStreamRecordsChainAppTraffic(t *testing.T) {
	t.Setenv("KSL_NO_SYSPROXY", "1")
	eng, err := NewEngine(filepath.Join(t.TempDir(), "cfg.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Disconnect()

	// 1. CHAIN stream should record initUp (on SetApp), Write, and Read into AppsToday.
	c1, c2 := net.Pipe()
	defer c2.Close()

	ts := eng.registerTrackedStream(&trackedDataStream{
		DataStream: &stubDataStream{Conn: c1, target: "example.org:443"},
		eng:        eng,
		source:     "main",
		target:     "example.org:443",
		action:     "CHAIN",
	}, 64)
	ts.SetApp("chain-app.exe")

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		_, _ = c2.Read(buf)
		_, _ = c2.Write([]byte("reply-bytes"))
	}()
	if _, err := ts.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 32)
	if _, err := ts.Read(rbuf); err != nil {
		t.Fatal(err)
	}
	<-done
	_ = ts.Close()

	// 2. DIRECT stream should NOT be attributed into proxy AppsToday.
	d1, d2 := net.Pipe()
	defer d2.Close()
	ds := eng.registerTrackedStream(&trackedDataStream{
		DataStream: &stubDataStream{Conn: d1, target: "direct.cn:443"},
		eng:        eng,
		source:     "main",
		target:     "direct.cn:443",
		action:     "DIRECT",
	}, 32)
	ds.SetApp("direct-app.exe")
	doneDirect := make(chan struct{})
	go func() {
		defer close(doneDirect)
		buf := make([]byte, 64)
		_, _ = d2.Read(buf)
		_, _ = d2.Write([]byte("ok"))
	}()
	if _, err := ds.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.Read(rbuf); err != nil {
		t.Fatal(err)
	}
	<-doneDirect
	_ = ds.Close()

	snap := eng.TrafficStatsSnapshot()
	var foundChain, foundDirect bool
	for _, a := range snap.AppsToday {
		if a.Name == "chain-app.exe" {
			foundChain = true
			if a.Up != 69 || a.Down != 11 {
				t.Fatalf("unexpected chain-app.exe stats: %+v (want up=69 down=11)", a)
			}
		}
		if a.Name == "direct-app.exe" {
			foundDirect = true
		}
	}
	if !foundChain {
		t.Fatalf("expected chain-app.exe in AppsToday, got %+v", snap.AppsToday)
	}
	if foundDirect {
		t.Fatalf("did not expect DIRECT app in AppsToday, got %+v", snap.AppsToday)
	}
}

func TestNodeMonthUsageAndEngineMonthlyQuota(t *testing.T) {
	t.Setenv("KSL_NO_SYSPROXY", "1")
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	eng, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	uri := (&gft.Link{
		V:      3,
		Host:   "38.105.30.170",
		Port:   443,
		SNI:    "ftp.tsukuba.wide.ad.jp",
		PSK:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Verify: "ca",
		Remark: "GIA",
	}).Encode()
	idx, err := eng.ImportLink(uri, false)
	if err != nil {
		t.Fatal(err)
	}

	// Record traffic for this node in the current month and in a previous month.
	now := eng.trafficStore.nowFn().In(beijingLoc)
	eng.trafficStore.Add("38.105.30.170:443", "GIA", 100*1024*1024, 200*1024*1024)
	prevMonth := now.AddDate(0, -1, 0)
	eng.trafficStore.nowFn = func() time.Time { return prevMonth }
	eng.trafficStore.Add("38.105.30.170:443", "GIA", 50*1024*1024, 50*1024*1024)
	eng.trafficStore.nowFn = func() time.Time { return now }

	usage := eng.trafficStore.NodeMonthUsage()
	const wantUsed = uint64(300 * 1024 * 1024)
	if usage["38.105.30.170:443"] != wantUsed {
		t.Fatalf("expected current month usage=%d, got %d", wantUsed, usage["38.105.30.170:443"])
	}

	// Validation checks.
	if err := eng.SetNodeMonthlyQuota(idx, -1); err == nil {
		t.Fatal("expected error for negative quota")
	}
	if err := eng.SetNodeMonthlyQuota(idx, math.NaN()); err == nil {
		t.Fatal("expected error for NaN quota")
	}
	if err := eng.SetNodeMonthlyQuota(idx, 800); err != nil {
		t.Fatal(err)
	}

	st := eng.StatusForTab("nodes")
	nodes, _ := st["nodes"].([]NodeSummary)
	if len(nodes) != 1 || nodes[0].MonthlyQuotaGB != 800 || nodes[0].MonthUsedBytes != wantUsed {
		t.Fatalf("unexpected NodeSummary in status: %+v", nodes)
	}

	// Re-importing the same node URI must preserve existing MonthlyQuotaGB.
	if _, err := eng.ImportLink(uri, false); err != nil {
		t.Fatal(err)
	}
	st2 := eng.StatusForTab("nodes")
	nodes2, _ := st2["nodes"].([]NodeSummary)
	if len(nodes2) != 1 || nodes2[0].MonthlyQuotaGB != 800 {
		t.Fatalf("expected re-import to preserve MonthlyQuotaGB=800, got %+v", nodes2)
	}
	_ = eng.FlushTrafficStats()
	eng.Close()

	// Reload from disk and verify MonthlyQuotaGB + MonthUsedBytes persist.
	eng2, err := NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()
	st3 := eng2.StatusForTab("nodes")
	nodes3, _ := st3["nodes"].([]NodeSummary)
	if len(nodes3) != 1 || nodes3[0].MonthlyQuotaGB != 800 || nodes3[0].MonthUsedBytes != wantUsed {
		t.Fatalf("expected persisted quota=800 and used=%d after reload, got %+v", wantUsed, nodes3)
	}
}
