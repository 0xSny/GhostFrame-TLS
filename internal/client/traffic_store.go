package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	trafficStoreVersion         = 1
	trafficRetentionDays        = 400
	trafficSmallNodeMergeBytes  = uint64(1 * 1024 * 1024)  // 1 MB
	trafficAutoFlushMinBytes    = uint64(64 * 1024 * 1024) // 64 MB
	trafficAutoFlushMinInterval = 10 * time.Minute
	trafficDailyWindowDays      = 30
	trafficWeeklyWindowWeeks    = 12
	trafficMonthlyWindowMonths  = 24
	trafficOtherNodeKey         = "_other"
	trafficOtherNodeName        = "其他小额流量"
)

var beijingLoc = time.FixedZone("CST", 8*3600)

type trafficPair struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

type dayTrafficBucket struct {
	Up    uint64                 `json:"up"`
	Down  uint64                 `json:"down"`
	Nodes map[string]trafficPair `json:"nodes,omitempty"`
	Apps  map[string]trafficPair `json:"apps,omitempty"`
}

type trafficStoreDisk struct {
	Version        int                          `json:"version"`
	UpdatedAt      string                       `json:"updated_at,omitempty"`
	NodeNames      map[string]string            `json:"node_names,omitempty"`
	Days           map[string]*dayTrafficBucket `json:"days,omitempty"`
	ArchivedMonths map[string]*dayTrafficBucket `json:"archived_months,omitempty"`
}

// TrafficTotals represents upload, download, and combined bytes for a window or entity.
type TrafficTotals struct {
	Up    uint64 `json:"up"`
	Down  uint64 `json:"down"`
	Total uint64 `json:"total"`
}

// TrafficOverview is a compact summary embedded in /api/status for Overview quick pills.
type TrafficOverview struct {
	Today   TrafficTotals `json:"today"`
	Week    TrafficTotals `json:"week"`
	Month   TrafficTotals `json:"month"`
	AllTime TrafficTotals `json:"all_time"`
}

// TrafficPeriodBucket represents one day, week, or month bucket in TrafficStatsSnapshot.
type TrafficPeriodBucket struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Up    uint64 `json:"up"`
	Down  uint64 `json:"down"`
	Total uint64 `json:"total"`
}

// TrafficNodeStat represents aggregated traffic for a single node (or merged small-node bucket).
type TrafficNodeStat struct {
	Key   string  `json:"key"`
	Name  string  `json:"name"`
	Up    uint64  `json:"up"`
	Down  uint64  `json:"down"`
	Total uint64  `json:"total"`
	Pct   float64 `json:"pct"`
}

// TrafficAppStat represents aggregated proxy traffic for a single local process/app.
type TrafficAppStat struct {
	Name  string  `json:"name"`
	Up    uint64  `json:"up"`
	Down  uint64  `json:"down"`
	Total uint64  `json:"total"`
	Pct   float64 `json:"pct"`
}

// TrafficStatsSnapshot is the full persistent traffic breakdown returned to the UI.
type TrafficStatsSnapshot struct {
	Today        TrafficTotals         `json:"today"`
	Week         TrafficTotals         `json:"week"`
	Month        TrafficTotals         `json:"month"`
	AllTime      TrafficTotals         `json:"all_time"`
	Daily        []TrafficPeriodBucket `json:"daily"`
	Weekly       []TrafficPeriodBucket `json:"weekly"`
	Monthly      []TrafficPeriodBucket `json:"monthly"`
	NodesToday   []TrafficNodeStat     `json:"nodes_today"`
	NodesWeek    []TrafficNodeStat     `json:"nodes_week"`
	NodesMonth   []TrafficNodeStat     `json:"nodes_month"`
	NodesAll     []TrafficNodeStat     `json:"nodes_all"`
	AppsToday    []TrafficAppStat      `json:"apps_today"`
	AppsWeek     []TrafficAppStat      `json:"apps_week"`
	AppsMonth    []TrafficAppStat      `json:"apps_month"`
	AppsAll      []TrafficAppStat      `json:"apps_all"`
	PendingBytes uint64                `json:"pending_bytes"`
	LastFlushAt  string                `json:"last_flush_at"`
	StoragePath  string                `json:"storage_path"`
}

type trafficStore struct {
	mu             sync.Mutex
	flushMu        sync.Mutex
	path           string
	nowFn          func() time.Time
	nodeNames      map[string]string
	days           map[string]*dayTrafficBucket
	archivedMonths map[string]*dayTrafficBucket
	dirty          bool
	writeGen       uint64
	pendingBytes   uint64
	lastFlushAt    time.Time
	lastDayKey     string
	dayRolled      bool
}

func newTrafficStore(path string) *trafficStore {
	s := &trafficStore{
		path:           strings.TrimSpace(path),
		nowFn:          time.Now,
		nodeNames:      make(map[string]string),
		days:           make(map[string]*dayTrafficBucket),
		archivedMonths: make(map[string]*dayTrafficBucket),
	}
	s.loadFromDisk()
	return s
}

func (s *trafficStore) loadFromDisk() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var disk trafficStoreDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		corruptPath := s.path + ".corrupt"
		if _, serr := os.Stat(corruptPath); os.IsNotExist(serr) {
			_ = writeFileAtomic(corruptPath, raw, 0o600)
		}
		return
	}
	if disk.NodeNames != nil {
		s.nodeNames = disk.NodeNames
	}
	if disk.Days != nil {
		for k, v := range disk.Days {
			if v != nil {
				if v.Nodes == nil {
					v.Nodes = make(map[string]trafficPair)
				}
				if v.Apps == nil {
					v.Apps = make(map[string]trafficPair)
				}
				s.days[k] = v
			}
		}
	}
	if disk.ArchivedMonths != nil {
		for k, v := range disk.ArchivedMonths {
			if v != nil {
				if v.Nodes == nil {
					v.Nodes = make(map[string]trafficPair)
				}
				if v.Apps == nil {
					v.Apps = make(map[string]trafficPair)
				}
				s.archivedMonths[k] = v
			}
		}
	}
	if disk.UpdatedAt != "" {
		if t, perr := time.Parse(time.RFC3339, disk.UpdatedAt); perr == nil {
			s.lastFlushAt = t
		}
	}
}

func (s *trafficStore) Add(nodeKey, nodeName string, upDelta, downDelta uint64) {
	if upDelta == 0 && downDelta == 0 {
		return
	}
	now := s.nowFn().In(beijingLoc)
	dayKey := now.Format("2006-01-02")
	cleanKey := strings.TrimSpace(nodeKey)
	cleanName := strings.TrimSpace(nodeName)

	s.mu.Lock()
	if s.lastDayKey != "" && s.lastDayKey != dayKey {
		s.dayRolled = true
	}
	s.lastDayKey = dayKey

	b := s.days[dayKey]
	if b == nil {
		b = &dayTrafficBucket{Nodes: make(map[string]trafficPair)}
		s.days[dayKey] = b
	}
	b.Up += upDelta
	b.Down += downDelta

	if cleanKey != "" {
		if b.Nodes == nil {
			b.Nodes = make(map[string]trafficPair)
		}
		cur := b.Nodes[cleanKey]
		cur.Up += upDelta
		cur.Down += downDelta
		b.Nodes[cleanKey] = cur
		if cleanName != "" {
			s.nodeNames[cleanKey] = cleanName
		} else if _, exists := s.nodeNames[cleanKey]; !exists {
			s.nodeNames[cleanKey] = cleanKey
		}
	}

	s.pendingBytes += upDelta + downDelta
	s.dirty = true
	s.writeGen++
	s.mu.Unlock()
}

// AddApp records proxy traffic attribution for a local process/app into today's bucket
// without altering overall day Up/Down totals (already accounted by Add).
func (s *trafficStore) AddApp(appName string, upDelta, downDelta uint64) {
	if upDelta == 0 && downDelta == 0 {
		return
	}
	cleanApp := strings.TrimSpace(appName)
	if cleanApp == "" {
		cleanApp = "未知进程"
	}
	now := s.nowFn().In(beijingLoc)
	dayKey := now.Format("2006-01-02")

	s.mu.Lock()
	if s.lastDayKey != "" && s.lastDayKey != dayKey {
		s.dayRolled = true
	}
	s.lastDayKey = dayKey

	b := s.days[dayKey]
	if b == nil {
		b = &dayTrafficBucket{
			Nodes: make(map[string]trafficPair),
			Apps:  make(map[string]trafficPair),
		}
		s.days[dayKey] = b
	}
	if b.Apps == nil {
		b.Apps = make(map[string]trafficPair)
	}
	cur := b.Apps[cleanApp]
	cur.Up += upDelta
	cur.Down += downDelta
	b.Apps[cleanApp] = cur

	s.dirty = true
	s.writeGen++
	s.mu.Unlock()
}

func (s *trafficStore) compactLocked(today time.Time) {
	todayStr := today.Format("2006-01-02")
	cutoff := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, beijingLoc).AddDate(0, 0, -trafficRetentionDays)

	for dayKey, b := range s.days {
		if b == nil {
			delete(s.days, dayKey)
			continue
		}
		if dayKey < todayStr && len(b.Nodes) > 0 {
			for nk, pair := range b.Nodes {
				if pair.Up+pair.Down < trafficSmallNodeMergeBytes {
					delete(b.Nodes, nk)
				}
			}
			if len(b.Nodes) == 0 {
				b.Nodes = nil
			}
		}
		if dayKey < todayStr && len(b.Apps) > 0 {
			for ak, pair := range b.Apps {
				if pair.Up+pair.Down < trafficSmallNodeMergeBytes {
					delete(b.Apps, ak)
				}
			}
			if len(b.Apps) == 0 {
				b.Apps = nil
			}
		}
		dayTime, err := time.ParseInLocation("2006-01-02", dayKey, beijingLoc)
		if err == nil && dayTime.Before(cutoff) {
			monthKey := dayKey[:7]
			ab := s.archivedMonths[monthKey]
			if ab == nil {
				ab = &dayTrafficBucket{
					Nodes: make(map[string]trafficPair),
					Apps:  make(map[string]trafficPair),
				}
				s.archivedMonths[monthKey] = ab
			}
			ab.Up += b.Up
			ab.Down += b.Down
			for nk, pair := range b.Nodes {
				if ab.Nodes == nil {
					ab.Nodes = make(map[string]trafficPair)
				}
				cur := ab.Nodes[nk]
				cur.Up += pair.Up
				cur.Down += pair.Down
				ab.Nodes[nk] = cur
			}
			for ak, pair := range b.Apps {
				if ab.Apps == nil {
					ab.Apps = make(map[string]trafficPair)
				}
				cur := ab.Apps[ak]
				cur.Up += pair.Up
				cur.Down += pair.Down
				ab.Apps[ak] = cur
			}
			delete(s.days, dayKey)
		}
	}

	// Prune unreferenced node names
	used := make(map[string]struct{}, len(s.nodeNames))
	for _, b := range s.days {
		if b == nil {
			continue
		}
		for nk := range b.Nodes {
			used[nk] = struct{}{}
		}
	}
	for _, b := range s.archivedMonths {
		if b == nil {
			continue
		}
		for nk := range b.Nodes {
			used[nk] = struct{}{}
		}
	}
	for nk := range s.nodeNames {
		if _, ok := used[nk]; !ok {
			delete(s.nodeNames, nk)
		}
	}
}

func cloneBucketMap(src map[string]*dayTrafficBucket) map[string]*dayTrafficBucket {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]*dayTrafficBucket, len(src))
	for k, b := range src {
		if b == nil {
			continue
		}
		nb := &dayTrafficBucket{
			Up:   b.Up,
			Down: b.Down,
		}
		if len(b.Nodes) > 0 {
			nb.Nodes = make(map[string]trafficPair, len(b.Nodes))
			for nk, p := range b.Nodes {
				nb.Nodes[nk] = p
			}
		}
		if len(b.Apps) > 0 {
			nb.Apps = make(map[string]trafficPair, len(b.Apps))
			for ak, p := range b.Apps {
				nb.Apps[ak] = p
			}
		}
		out[k] = nb
	}
	return out
}

func cloneStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// MaybePeriodicFlush only flushes to disk on day rollover or when large un-flushed
// traffic has accumulated over a long interval; small amounts stay in memory.
func (s *trafficStore) MaybePeriodicFlush() error {
	if s.path == "" {
		return nil
	}
	now := s.nowFn()
	s.mu.Lock()
	shouldFlush := s.dirty && (s.dayRolled ||
		(s.pendingBytes >= trafficAutoFlushMinBytes &&
			(s.lastFlushAt.IsZero() || now.Sub(s.lastFlushAt) >= trafficAutoFlushMinInterval)))
	s.mu.Unlock()
	if !shouldFlush {
		return nil
	}
	return s.Flush()
}

// Flush compacts historical small-node fragments and atomically persists the store if dirty.
func (s *trafficStore) Flush() error {
	if s.path == "" {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	now := s.nowFn().In(beijingLoc)
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.compactLocked(now)
	snapGen := s.writeGen
	snapPending := s.pendingBytes
	disk := trafficStoreDisk{
		Version:        trafficStoreVersion,
		UpdatedAt:      now.Format(time.RFC3339),
		NodeNames:      cloneStringMap(s.nodeNames),
		Days:           cloneBucketMap(s.days),
		ArchivedMonths: cloneBucketMap(s.archivedMonths),
	}
	s.mu.Unlock()

	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	var writeErr error
	for attempt := 0; attempt < 3; attempt++ {
		if writeErr = writeFileAtomic(s.path, data, 0o600); writeErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if writeErr != nil {
		return writeErr
	}

	s.mu.Lock()
	s.lastFlushAt = now
	s.dayRolled = false
	if s.pendingBytes >= snapPending {
		s.pendingBytes -= snapPending
	} else {
		s.pendingBytes = 0
	}
	if s.writeGen == snapGen {
		s.dirty = false
	}
	s.mu.Unlock()
	return nil
}

// Reset clears all persisted and in-memory traffic stats and writes the empty file.
func (s *trafficStore) Reset() error {
	s.mu.Lock()
	s.nodeNames = make(map[string]string)
	s.days = make(map[string]*dayTrafficBucket)
	s.archivedMonths = make(map[string]*dayTrafficBucket)
	s.pendingBytes = 0
	s.dayRolled = false
	s.dirty = true
	s.writeGen++
	s.mu.Unlock()
	return s.Flush()
}

func weekStartMonday(t time.Time) time.Time {
	loc := t.Location()
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	offset := (int(d.Weekday()) + 6) % 7 // Monday=0 .. Sunday=6
	return d.AddDate(0, 0, -offset)
}

func makeTotals(up, down uint64) TrafficTotals {
	return TrafficTotals{Up: up, Down: down, Total: up + down}
}

func (s *trafficStore) Overview() TrafficOverview {
	now := s.nowFn().In(beijingLoc)
	todayKey := now.Format("2006-01-02")
	monthKey := now.Format("2006-01")
	weekStart := weekStartMonday(now)
	weekEnd := weekStart.AddDate(0, 0, 7)

	s.mu.Lock()
	defer s.mu.Unlock()

	var todayUp, todayDown uint64
	var weekUp, weekDown uint64
	var monthUp, monthDown uint64
	var allUp, allDown uint64

	for dayKey, b := range s.days {
		if b == nil {
			continue
		}
		allUp += b.Up
		allDown += b.Down
		if dayKey == todayKey {
			todayUp += b.Up
			todayDown += b.Down
		}
		if strings.HasPrefix(dayKey, monthKey) {
			monthUp += b.Up
			monthDown += b.Down
		}
		if dt, err := time.ParseInLocation("2006-01-02", dayKey, beijingLoc); err == nil {
			if !dt.Before(weekStart) && dt.Before(weekEnd) {
				weekUp += b.Up
				weekDown += b.Down
			}
		}
	}
	for mk, b := range s.archivedMonths {
		if b == nil {
			continue
		}
		allUp += b.Up
		allDown += b.Down
		if mk == monthKey {
			monthUp += b.Up
			monthDown += b.Down
		}
	}

	return TrafficOverview{
		Today:   makeTotals(todayUp, todayDown),
		Week:    makeTotals(weekUp, weekDown),
		Month:   makeTotals(monthUp, monthDown),
		AllTime: makeTotals(allUp, allDown),
	}
}

// NodeMonthUsage returns cumulative upload+download bytes per node key for the current Beijing calendar month.
func (s *trafficStore) NodeMonthUsage() map[string]uint64 {
	monthKey := s.nowFn().In(beijingLoc).Format("2006-01")
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make(map[string]uint64)
	for dayKey, b := range s.days {
		if b == nil || !strings.HasPrefix(dayKey, monthKey) {
			continue
		}
		for nk, pair := range b.Nodes {
			out[nk] += pair.Up + pair.Down
		}
	}
	if ab := s.archivedMonths[monthKey]; ab != nil {
		for nk, pair := range ab.Nodes {
			out[nk] += pair.Up + pair.Down
		}
	}
	return out
}

func buildNodeStats(
	totals TrafficTotals,
	nodeAgg map[string]trafficPair,
	liveNodeNames map[string]string,
	storedNames map[string]string,
) []TrafficNodeStat {
	var sumUp, sumDown uint64
	for _, pair := range nodeAgg {
		sumUp += pair.Up
		sumDown += pair.Down
	}
	out := make([]TrafficNodeStat, 0, len(nodeAgg)+1)
	for nk, pair := range nodeAgg {
		if pair.Up == 0 && pair.Down == 0 {
			continue
		}
		name := ""
		if liveNodeNames != nil {
			name = strings.TrimSpace(liveNodeNames[nk])
		}
		if name == "" && storedNames != nil {
			name = strings.TrimSpace(storedNames[nk])
		}
		if name == "" {
			name = nk
		}
		tot := pair.Up + pair.Down
		var pct float64
		if totals.Total > 0 {
			pct = math.Round((float64(tot)*100.0/float64(totals.Total))*10) / 10
		}
		out = append(out, TrafficNodeStat{
			Key:   nk,
			Name:  name,
			Up:    pair.Up,
			Down:  pair.Down,
			Total: tot,
			Pct:   pct,
		})
	}

	if totals.Up > sumUp || totals.Down > sumDown {
		remUp := uint64(0)
		if totals.Up > sumUp {
			remUp = totals.Up - sumUp
		}
		remDown := uint64(0)
		if totals.Down > sumDown {
			remDown = totals.Down - sumDown
		}
		remTot := remUp + remDown
		if remTot > 0 {
			var pct float64
			if totals.Total > 0 {
				pct = math.Round((float64(remTot)*100.0/float64(totals.Total))*10) / 10
			}
			out = append(out, TrafficNodeStat{
				Key:   trafficOtherNodeKey,
				Name:  trafficOtherNodeName,
				Up:    remUp,
				Down:  remDown,
				Total: remTot,
				Pct:   pct,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func addBucketApps(dst map[string]trafficPair, b *dayTrafficBucket) {
	if b == nil {
		return
	}
	for ak, pair := range b.Apps {
		cur := dst[ak]
		cur.Up += pair.Up
		cur.Down += pair.Down
		dst[ak] = cur
	}
}

func buildAppStats(appAgg map[string]trafficPair) []TrafficAppStat {
	var sumTotal uint64
	for _, pair := range appAgg {
		sumTotal += pair.Up + pair.Down
	}
	out := make([]TrafficAppStat, 0, len(appAgg))
	for name, pair := range appAgg {
		tot := pair.Up + pair.Down
		if tot == 0 {
			continue
		}
		var pct float64
		if sumTotal > 0 {
			pct = math.Round((float64(tot)*100.0/float64(sumTotal))*10) / 10
		}
		out = append(out, TrafficAppStat{
			Name:  name,
			Up:    pair.Up,
			Down:  pair.Down,
			Total: tot,
			Pct:   pct,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func addBucketNodes(dst map[string]trafficPair, b *dayTrafficBucket) {
	if b == nil {
		return
	}
	for nk, pair := range b.Nodes {
		cur := dst[nk]
		cur.Up += pair.Up
		cur.Down += pair.Down
		dst[nk] = cur
	}
}

// Snapshot returns full daily/weekly/monthly/per-node traffic breakdowns.
func (s *trafficStore) Snapshot(liveNodeNames map[string]string) TrafficStatsSnapshot {
	now := s.nowFn().In(beijingLoc)
	todayDate := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, beijingLoc)
	todayKey := todayDate.Format("2006-01-02")
	monthKey := todayDate.Format("2006-01")
	curWeekStart := weekStartMonday(todayDate)
	curWeekEnd := curWeekStart.AddDate(0, 0, 7)

	s.mu.Lock()
	days := cloneBucketMap(s.days)
	archived := cloneBucketMap(s.archivedMonths)
	storedNames := cloneStringMap(s.nodeNames)
	pending := s.pendingBytes
	lastFlush := ""
	if !s.lastFlushAt.IsZero() {
		lastFlush = s.lastFlushAt.In(beijingLoc).Format("2006-01-02 15:04:05")
	}
	path := s.path
	s.mu.Unlock()

	var todayUp, todayDown uint64
	var weekUp, weekDown uint64
	var monthUp, monthDown uint64
	var allUp, allDown uint64

	nodesToday := make(map[string]trafficPair)
	nodesWeek := make(map[string]trafficPair)
	nodesMonth := make(map[string]trafficPair)
	nodesAll := make(map[string]trafficPair)

	appsToday := make(map[string]trafficPair)
	appsWeek := make(map[string]trafficPair)
	appsMonth := make(map[string]trafficPair)
	appsAll := make(map[string]trafficPair)

	monthAgg := make(map[string]trafficPair)
	weekAgg := make(map[string]trafficPair)

	for dayKey, b := range days {
		allUp += b.Up
		allDown += b.Down
		addBucketNodes(nodesAll, b)
		addBucketApps(appsAll, b)

		if dayKey == todayKey {
			todayUp += b.Up
			todayDown += b.Down
			addBucketNodes(nodesToday, b)
			addBucketApps(appsToday, b)
		}
		if len(dayKey) >= 7 {
			mk := dayKey[:7]
			mp := monthAgg[mk]
			mp.Up += b.Up
			mp.Down += b.Down
			monthAgg[mk] = mp
			if mk == monthKey {
				monthUp += b.Up
				monthDown += b.Down
				addBucketNodes(nodesMonth, b)
				addBucketApps(appsMonth, b)
			}
		}
		if dt, err := time.ParseInLocation("2006-01-02", dayKey, beijingLoc); err == nil {
			if !dt.Before(curWeekStart) && dt.Before(curWeekEnd) {
				weekUp += b.Up
				weekDown += b.Down
				addBucketNodes(nodesWeek, b)
				addBucketApps(appsWeek, b)
			}
			ws := weekStartMonday(dt)
			wkKey := ws.Format("2006-01-02")
			wp := weekAgg[wkKey]
			wp.Up += b.Up
			wp.Down += b.Down
			weekAgg[wkKey] = wp
		}
	}

	for mk, b := range archived {
		allUp += b.Up
		allDown += b.Down
		addBucketNodes(nodesAll, b)
		addBucketApps(appsAll, b)

		mp := monthAgg[mk]
		mp.Up += b.Up
		mp.Down += b.Down
		monthAgg[mk] = mp
		if mk == monthKey {
			monthUp += b.Up
			monthDown += b.Down
			addBucketNodes(nodesMonth, b)
			addBucketApps(appsMonth, b)
		}
	}

	// Build Daily (last 30 days, newest first)
	daily := make([]TrafficPeriodBucket, 0, trafficDailyWindowDays)
	for i := 0; i < trafficDailyWindowDays; i++ {
		d := todayDate.AddDate(0, 0, -i)
		dk := d.Format("2006-01-02")
		var up, down uint64
		if b := days[dk]; b != nil {
			up = b.Up
			down = b.Down
		}
		lbl := d.Format("01/02")
		if i == 0 {
			lbl = "今天 (" + lbl + ")"
		}
		daily = append(daily, TrafficPeriodBucket{
			Key:   dk,
			Label: lbl,
			Up:    up,
			Down:  down,
			Total: up + down,
		})
	}

	// Build Weekly (last 12 calendar weeks, newest first)
	weekly := make([]TrafficPeriodBucket, 0, trafficWeeklyWindowWeeks)
	for i := 0; i < trafficWeeklyWindowWeeks; i++ {
		ws := curWeekStart.AddDate(0, 0, -7*i)
		we := ws.AddDate(0, 0, 6)
		wkKey := ws.Format("2006-01-02")
		p := weekAgg[wkKey]
		isoYear, isoWeek := ws.ISOWeek()
		key := fmt.Sprintf("%04d-W%02d", isoYear, isoWeek)
		lbl := fmt.Sprintf("%s-%s", ws.Format("01/02"), we.Format("01/02"))
		if i == 0 {
			lbl = "本周 (" + lbl + ")"
		}
		weekly = append(weekly, TrafficPeriodBucket{
			Key:   key,
			Label: lbl,
			Up:    p.Up,
			Down:  p.Down,
			Total: p.Up + p.Down,
		})
	}

	// Build Monthly (merge days + archived, newest first, always include current month)
	if _, exists := monthAgg[monthKey]; !exists {
		monthAgg[monthKey] = trafficPair{}
	}
	monthKeys := make([]string, 0, len(monthAgg))
	for mk := range monthAgg {
		monthKeys = append(monthKeys, mk)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(monthKeys)))
	if len(monthKeys) > trafficMonthlyWindowMonths {
		monthKeys = monthKeys[:trafficMonthlyWindowMonths]
	}
	monthly := make([]TrafficPeriodBucket, 0, len(monthKeys))
	for _, mk := range monthKeys {
		p := monthAgg[mk]
		lbl := mk
		if mk == monthKey {
			lbl = "本月 (" + mk + ")"
		}
		monthly = append(monthly, TrafficPeriodBucket{
			Key:   mk,
			Label: lbl,
			Up:    p.Up,
			Down:  p.Down,
			Total: p.Up + p.Down,
		})
	}

	todayTotals := makeTotals(todayUp, todayDown)
	weekTotals := makeTotals(weekUp, weekDown)
	monthTotals := makeTotals(monthUp, monthDown)
	allTotals := makeTotals(allUp, allDown)

	return TrafficStatsSnapshot{
		Today:        todayTotals,
		Week:         weekTotals,
		Month:        monthTotals,
		AllTime:      allTotals,
		Daily:        daily,
		Weekly:       weekly,
		Monthly:      monthly,
		NodesToday:   buildNodeStats(todayTotals, nodesToday, liveNodeNames, storedNames),
		NodesWeek:    buildNodeStats(weekTotals, nodesWeek, liveNodeNames, storedNames),
		NodesMonth:   buildNodeStats(monthTotals, nodesMonth, liveNodeNames, storedNames),
		NodesAll:     buildNodeStats(allTotals, nodesAll, liveNodeNames, storedNames),
		AppsToday:    buildAppStats(appsToday),
		AppsWeek:     buildAppStats(appsWeek),
		AppsMonth:    buildAppStats(appsMonth),
		AppsAll:      buildAppStats(appsAll),
		PendingBytes: pending,
		LastFlushAt:  lastFlush,
		StoragePath:  path,
	}
}
