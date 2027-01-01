package server

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Settings, memory and state of the browser pool.

const (
	settingBrowserPlaces    = "browser_places"
	settingBrowserMinFreeMB = "browser_min_free_mb"

	defaultBrowserPlaces    = 3
	defaultBrowserMinFreeMB = 2048
	maxBrowserPlaces        = 10
	maxBrowserMinFreeMB     = 1 << 20
)

type browserLimits struct {
	Places    int
	MinFreeMB int64 // free memory of the host that a new browser must leave; 0: no limit
}

// alone: one place behaves as before the pool, without an order of the waiting tasks,
// without closing an unused browser by time and without the memory limit.
func (l browserLimits) alone() bool { return l.Places <= 1 }

// browserLimits reads the settings. They hold from the next decision on.
func (s *Server) browserLimits() browserLimits {
	l := browserLimits{Places: defaultBrowserPlaces, MinFreeMB: defaultBrowserMinFreeMB}
	for key, set := range map[string]func(int64){
		settingBrowserPlaces:    func(n int64) { l.Places = int(min(max(n, 1), maxBrowserPlaces)) },
		settingBrowserMinFreeMB: func(n int64) { l.MinFreeMB = min(max(n, 0), maxBrowserMinFreeMB) },
	} {
		raw, ok, err := s.m.pg.GetSetting(key)
		if err != nil {
			log.Printf("[browser] read the setting %s: %v", key, err)
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); ok && err == nil {
			set(n)
		}
	}
	return l
}

// putBrowserSettings stores the places and the memory limit. A field that is left out
// stays as it is. Lowering the places ends no run.
func (s *Server) putBrowserSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Places    *int   `json:"places"`
		MinFreeMB *int64 `json:"min_free_mb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	values := map[string]string{}
	if req.Places != nil {
		if *req.Places < 1 || *req.Places > maxBrowserPlaces {
			writeErr(w, 400, fmt.Sprintf("places must be from 1 to %d", maxBrowserPlaces))
			return
		}
		values[settingBrowserPlaces] = strconv.Itoa(*req.Places)
	}
	if req.MinFreeMB != nil {
		if *req.MinFreeMB < 0 || *req.MinFreeMB > maxBrowserMinFreeMB {
			writeErr(w, 400, fmt.Sprintf("min_free_mb must be from 0 to %d", maxBrowserMinFreeMB))
			return
		}
		values[settingBrowserMinFreeMB] = strconv.FormatInt(*req.MinFreeMB, 10)
	}
	if len(values) == 0 {
		writeErr(w, 400, "places or min_free_mb must be given")
		return
	}
	if err := s.m.pg.SaveSettings(r.Context(), values, nil); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if s.browser != nil {
		go s.browser.tidy()
	}
	s.browserStatus(w, r)
}

// SharedBrowserTaskRef names a task in the status.
type SharedBrowserTaskRef struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	Since *time.Time `json:"since,omitempty"`
	// Reason is why it waits: busy or memory.
	Reason string `json:"reason,omitempty"`
}

// browserInfo is one open browser in the list of the page.
type browserInfo struct {
	Browser  string                `json:"browser"` // its name in the other calls
	Task     *SharedBrowserTaskRef `json:"task,omitempty"`
	Operator bool                  `json:"operator"`
	Agent    string                `json:"agent"` // label of the run that drives it
	Since    *time.Time            `json:"since,omitempty"`
	LastUse  time.Time             `json:"last_use"`
	Starting bool                  `json:"starting,omitempty"`
	Captcha  bool                  `json:"captcha,omitempty"`
	MemoryMB int64                 `json:"memory_mb"` // 0: not known
}

// browserPoolStatus is the part of the status that is about all browsers.
type browserPoolStatus struct {
	// Browser is the name of the browser that the rest of the answer describes.
	Browser  string        `json:"browser,omitempty"`
	Browsers []browserInfo `json:"browsers"`
	Places   int           `json:"places"`
	// PlacesSet is the setting; it is above Places while OnlyOne holds.
	PlacesSet int   `json:"places_set"`
	PlacesMax int   `json:"places_max"`
	MinFreeMB int64 `json:"min_free_mb"`
	FreeMB    int64 `json:"free_mb"` // -1: not known
	LowMemory bool  `json:"low_memory,omitempty"`
	// OnlyOne: this server cannot give each browser its own user, so there is one.
	OnlyOne bool `json:"only_one,omitempty"`
}

// Status is the state of the whole pool and of the browser called name; without a
// name that of the first one.
func (p *browserPool) Status(name string) SharedBrowserStatus {
	p.dropWaits()
	l := p.limits()
	set := l
	if p.cfg.Limits != nil {
		set = p.cfg.Limits()
	}
	p.mu.Lock()
	now := p.now()
	type row struct {
		info browserInfo
		task int64
		b    *sharedBrowser
		pos  time.Time
	}
	var rows []row
	for scope, pl := range p.places {
		if pl.asleep {
			continue
		}
		in := browserInfo{Browser: scope, MemoryMB: pl.memoryMB, LastUse: pl.lastUse(), Starting: pl.starting > 0 && !pl.b.Running()}
		pl.b.mu.Lock()
		if pl.b.operatorActiveLocked(now) {
			in.Operator, in.Since = true, ptrTime(pl.b.operatorFrom)
		} else if pl.b.lease.activeLocked(now) {
			in.Agent, in.Since = pl.b.lease.label, ptrTime(pl.b.lease.since)
		}
		in.Captcha = len(pl.b.captcha) > 0
		pl.b.mu.Unlock()
		rows = append(rows, row{in, pl.task, pl.b, pl.since})
	}
	var waiting []SharedBrowserTaskRef
	for _, id := range p.waitingLocked() {
		w := p.waits[id]
		waiting = append(waiting, SharedBrowserTaskRef{ID: strconv.FormatInt(id, 10), Since: ptrTime(w.since), Reason: w.reason})
	}
	low := p.shortOfMemoryLocked(l, 0, now)
	lastErr := p.lastErr
	p.mu.Unlock()

	slices.SortFunc(rows, func(a, b row) int { return cmp.Or(a.pos.Compare(b.pos), cmp.Compare(a.task, b.task)) })
	st := SharedBrowserStatus{Enabled: true, Headed: p.cfg.Headed, Error: lastErr, Tabs: []sbPage{}, Width: sharedBrowserWidth, Height: sharedBrowserHeight}
	infos := make([]browserInfo, 0, len(rows))
	found := false
	for i, r := range rows {
		if r.task != 0 {
			info, _ := p.task(r.task)
			r.info.Task = &SharedBrowserTaskRef{ID: strconv.FormatInt(r.task, 10), Name: info.Name}
		}
		infos = append(infos, r.info)
		if r.info.Browser == name || name == "" && i == 0 {
			found = true
			st = r.b.Status()
			st.Task = r.info.Task
		}
	}
	if !found {
		st.Browser = name
	}
	for i := range waiting {
		id, _ := strconv.ParseInt(waiting[i].ID, 10, 64)
		info, _ := p.task(id)
		waiting[i].Name = info.Name
	}
	st.WaitingTasks = append([]SharedBrowserTaskRef{}, waiting...)
	st.Unguarded = p.unguarded()
	st.Browsers, st.Places, st.PlacesSet, st.PlacesMax, st.MinFreeMB = infos, l.Places, set.Places, maxBrowserPlaces, set.MinFreeMB
	st.OnlyOne = !p.own() && !p.cfg.sameUser
	st.LowMemory, st.FreeMB = low, -1
	if free, ok := p.freeMemory(); ok {
		st.FreeMB = free
	}
	return st
}

func ptrTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ---------- memory ----------

func (p *browserPool) freeMemory() (int64, bool) {
	if p.cfg.FreeMemory != nil {
		return p.cfg.FreeMemory()
	}
	return freeMemoryMB("/proc", "/sys/fs/cgroup")
}

// freeMemoryMB is what the kernel can give to new processes without swapping: of the
// host, or of the container when that has a lower limit.
func freeMemoryMB(proc, cgroup string) (int64, bool) {
	raw, err := os.ReadFile(filepath.Join(proc, "meminfo"))
	if err != nil {
		return 0, false
	}
	kb, ok := procField(raw, "MemAvailable:")
	if !ok {
		return 0, false
	}
	free := kb / 1024
	number := func(name string) (int64, bool) {
		raw, err := os.ReadFile(filepath.Join(cgroup, name))
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		return n, err == nil // "max" is no limit
	}
	if limit, ok := number("memory.max"); ok {
		if used, ok := number("memory.current"); ok {
			stat, _ := os.ReadFile(filepath.Join(cgroup, "memory.stat"))
			cache, _ := procField(stat, "inactive_file") // given back when needed
			free = min(free, max(0, limit-used+cache)>>20)
		}
	}
	return free, true
}

// procField reads the number behind name at the start of a line.
func procField(raw []byte, name string) (int64, bool) {
	for line := range bytes.Lines(raw) {
		if f := bytes.Fields(line); len(f) > 1 && string(f[0]) == name {
			n, err := strconv.ParseInt(string(f[1]), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// measure notes the memory of each browser.
func (p *browserPool) measure() {
	groups := map[int]*browserPlace{}
	p.mu.Lock()
	for _, pl := range p.places {
		pl.b.mu.Lock()
		if cmd := pl.b.cmd; cmd != nil && cmd.Process != nil {
			groups[cmd.Process.Pid] = pl
		}
		pl.b.mu.Unlock()
	}
	p.mu.Unlock()
	if len(groups) == 0 {
		return
	}
	used := groupMemoryMB("/proc")
	p.mu.Lock()
	for group, pl := range groups {
		if !pl.asleep {
			pl.memoryMB = used[group]
		}
	}
	p.mu.Unlock()
}

// groupMemoryMB adds the memory of each process group: what every process has for
// itself, and the program files once, as all processes of a Chromium share them.
func groupMemoryMB(proc string) map[int]int64 {
	own, files := map[int]int64{}, map[int]int64{}
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*"))
	for _, dir := range dirs {
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		// pid (name) state ppid pgrp: the name may hold anything, also brackets
		f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(f) < 3 {
			continue
		}
		group, err := strconv.Atoi(f[2])
		status, err2 := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil || err2 != nil {
			continue
		}
		var kb [3]int64
		sc := bufio.NewScanner(bytes.NewReader(status))
		for sc.Scan() {
			for i, name := range [...]string{"RssAnon:", "RssShmem:", "RssFile:"} {
				if rest, ok := strings.CutPrefix(sc.Text(), name); ok {
					kb[i], _ = strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
				}
			}
		}
		own[group] += kb[0] + kb[1]
		files[group] = max(files[group], kb[2])
	}
	for group := range own {
		own[group] = (own[group] + files[group]) / 1024
	}
	return own
}
