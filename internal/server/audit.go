package server

import (
	"encoding/json"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

// AuditEntry aggregates failed probe/auth events for one IP.
type AuditEntry struct {
	IP      string         `json:"ip"`
	Count   int            `json:"count"`
	First   time.Time      `json:"first"`
	Last    time.Time      `json:"last"`
	Reasons map[string]int `json:"reasons"`
	Banned  bool           `json:"banned"`
}

type auditFile struct {
	Entries map[string]*AuditEntry `json:"entries"`
	Banned  []string               `json:"banned"`
}

// Audit stores failed knock/login records and the manual ban list.
type Audit struct {
	mu         sync.Mutex
	entries    map[string]*AuditEntry
	banned     map[string]bool
	path       string
	dirtyVer   uint64
	flushedVer uint64
}

const auditMax = 5000

func NewAudit(path string) *Audit {
	a := &Audit{entries: map[string]*AuditEntry{}, banned: map[string]bool{}, path: path}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			var f auditFile
			if json.Unmarshal(b, &f) == nil {
				if f.Entries != nil {
					a.entries = f.Entries
				}
				for _, ip := range f.Banned {
					a.banned[ip] = true
				}
			}
		}
	}
	return a
}

func (a *Audit) Record(ip, reason string) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entries[ip]
	if e == nil {
		if len(a.entries) >= auditMax {
			a.evictLocked()
		}
		e = &AuditEntry{IP: ip, First: now, Reasons: map[string]int{}}
		a.entries[ip] = e
	}
	e.Count++
	e.Last = now
	e.Reasons[reason]++
	a.dirtyVer++
}

func (a *Audit) evictLocked() {
	var oldest string
	var ot time.Time
	for ip, e := range a.entries {
		if a.banned[ip] {
			continue
		}
		if oldest == "" || e.Last.Before(ot) {
			oldest, ot = ip, e.Last
		}
	}
	if oldest != "" {
		delete(a.entries, oldest)
	}
}

func (a *Audit) IsBanned(ip string) bool {
	a.mu.Lock()
	b := a.banned[ip]
	a.mu.Unlock()
	return b
}

func (a *Audit) SetBan(ip string, ban bool) bool {
	if net.ParseIP(ip) == nil {
		return false
	}
	a.mu.Lock()
	if ban {
		a.banned[ip] = true
	} else {
		delete(a.banned, ip)
	}
	a.dirtyVer++
	a.mu.Unlock()
	return true
}

func (a *Audit) Count() int {
	a.mu.Lock()
	n := len(a.entries)
	for ip := range a.banned {
		if _, ok := a.entries[ip]; !ok {
			n++
		}
	}
	a.mu.Unlock()
	return n
}

func (a *Audit) List() []AuditEntry {
	out, _, _ := a.ListPage(0)
	return out
}

// ListPage returns the newest-first audit entries truncated to limit (limit <= 0 returns all),
// together with the untruncated total and the current change version for cheap conditional polling.
func (a *Audit) ListPage(limit int) (page []AuditEntry, total int, ver uint64) {
	out, ver := a.listAll()
	total = len(out)
	if limit > 0 && len(out) > limit {
		// Keep banned IPs reachable (for Unban) even when they fall past the newest-N window.
		page := out[:limit:limit]
		for _, e := range out[limit:] {
			if e.Banned {
				page = append(page, e)
			}
		}
		out = page
	}
	return out, total, ver
}

func (a *Audit) listAll() ([]AuditEntry, uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ver := a.dirtyVer
	out := make([]AuditEntry, 0, len(a.entries)+len(a.banned))
	seen := map[string]bool{}
	for ip, e := range a.entries {
		c := *e
		c.Reasons = map[string]int{}
		for k, v := range e.Reasons {
			c.Reasons[k] = v
		}
		c.Banned = a.banned[ip]
		out = append(out, c)
		seen[ip] = true
	}
	for ip := range a.banned {
		if !seen[ip] {
			out = append(out, AuditEntry{IP: ip, Banned: true, Reasons: map[string]int{}})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out, ver
}

// Clear empties all recorded audit events (preserving manual bans or clearing all when clearBans is true).
func (a *Audit) Clear(clearBans bool) {
	a.mu.Lock()
	a.entries = map[string]*AuditEntry{}
	if clearBans {
		a.banned = map[string]bool{}
	}
	a.dirtyVer++
	a.mu.Unlock()
	_ = a.Flush()
}

func (a *Audit) Flush() error {
	if a.path == "" {
		return nil
	}
	a.mu.Lock()
	if a.dirtyVer == a.flushedVer {
		a.mu.Unlock()
		return nil
	}
	ver := a.dirtyVer
	f := auditFile{Entries: a.entries}
	for ip := range a.banned {
		f.Banned = append(f.Banned, ip)
	}
	b, err := json.Marshal(f)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(b); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, a.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	a.mu.Lock()
	if ver > a.flushedVer {
		a.flushedVer = ver
	}
	a.mu.Unlock()
	return nil
}
