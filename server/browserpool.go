package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The browsers of the tasks (docs/TASK-BROWSER.md).
//
// Only a task whose option "Use browser" is on gets one. Up to Places tasks have a
// browser at the same time. Each sharedBrowser belongs to one task for its whole
// life and is thrown away afterwards, never handed on: a run holds the object of its
// own task, so no state can be left from another one. Which run of the task drives
// it stays with sharedbrowser.go.
//
// Locks: browserPool.mu is taken before sharedBrowser.mu. Starting and ending a
// Chromium happens outside of browserPool.mu.

const (
	// browserIdleClose is when a browser nobody used gives its memory back.
	browserIdleClose = 10 * time.Minute
	// browserShare is how long a task keeps getting new runs on its browser while
	// another task waits.
	browserShare = 20 * time.Minute
	// browserOffer is how long a free place is kept for the task that waits longest.
	// It doubles each time no run of it came, up to eight times.
	browserOffer = 5 * time.Minute
	// A browser that ended by itself is started again so many times in this time.
	browserRestarts      = 3
	browserRestartWindow = 10 * time.Minute
	// A browser that started a moment ago has not taken its memory yet.
	browserExpectedMB = 700
	browserWarmUp     = time.Minute
	browserPoolTick   = 10 * time.Second
)

// Why a task waits.
const (
	browserWaitBusy   = "busy"
	browserWaitMemory = "memory"
)

const browserGoneText = "The browser of this task was closed because another task needed the place. Continue with work that does not need the browser; a later run of this task gets one when a place is free."

// sharedBrowserTask is what the browser needs to know of a task.
type sharedBrowserTask struct {
	Name    string
	On      bool // option "Use browser"
	Running bool // neither paused, queued nor finished
}

// browserPlace is one browser with what the pool knows of it.
type browserPlace struct {
	b        *sharedBrowser
	task     int64       // 0: a profile without a task, started by the operator
	since    time.Time   // it has the place since then
	turn     time.Time   // start of the last run that got it
	runs     int         // runs that hold an access to it
	starting int         // starts that are going on
	asleep   bool        // Chromium was closed unused; the place is free
	starts   []time.Time // starts after a crash
	memoryMB int64       // as last measured
}

type browserWait struct {
	since   time.Time
	reason  string
	offered time.Time // a place is kept for it since then
	missed  int       // offers that ran out
	passed  bool      // others may go first until a run of it asks again
}

// browserPool owns all browsers.
type browserPool struct {
	parent context.Context
	cfg    sharedBrowserConfig
	users  browserUsers

	mu      sync.Mutex
	places  map[string]*browserPlace // by scope
	waits   map[int64]*browserWait
	closing map[string]chan struct{} // scopes whose Chromium is ending
	lastErr string

	ended chan struct{} // closed when the panel stops and all browsers are gone
}

func newBrowserPool(parent context.Context, cfg sharedBrowserConfig) *browserPool {
	p := &browserPool{
		parent:  parent,
		cfg:     cfg,
		places:  map[string]*browserPlace{},
		waits:   map[int64]*browserWait{},
		closing: map[string]chan struct{}{},
		ended:   make(chan struct{}),
	}
	if cfg.ProfileDir != "" {
		// Of a panel that did not end in order.
		_ = os.RemoveAll(p.tempRoot())
		p.lockProfiles()
	}
	go p.loop()
	context.AfterFunc(parent, p.shutdown)
	return p
}

// lockProfiles closes all profiles to everybody but root. No browser runs yet.
func (p *browserPool) lockProfiles() {
	root := &browserIdentity{Priv: p.cfg.Priv}
	entries, _ := os.ReadDir(p.cfg.ProfileDir)
	for _, e := range entries {
		if e.IsDir() && sanitizeProfileScope(e.Name()) == e.Name() {
			root.leaveProfile(p.cfg.ProfileDir, e.Name())
		}
	}
}

// shutdown closes all browsers when the panel stops. Server.Wait waits for it.
func (p *browserPool) shutdown() {
	defer close(p.ended)
	start := time.Now()
	p.mu.Lock()
	var all []*browserPlace
	var before []chan struct{} // ending already
	for _, pl := range p.places {
		all = append(all, pl)
	}
	for _, ch := range p.closing {
		before = append(before, ch)
	}
	end := p.evictLocked(all)
	p.mu.Unlock()
	end()
	for _, ch := range before {
		<-ch
	}
	if p.cfg.ProfileDir != "" {
		_ = os.RemoveAll(p.tempRoot())
	}
	if n := len(all) + len(before); n > 0 {
		log.Printf("[browser] %d browsers closed in %d ms, the server stops", n, time.Since(start).Milliseconds())
	}
}

func (p *browserPool) tempRoot() string {
	root, err := filepath.Abs(filepath.Join(filepath.Dir(p.cfg.ProfileDir), browserTempDir))
	if err != nil {
		return ""
	}
	return root
}

func (p *browserPool) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now()
	}
	return time.Now()
}

func (p *browserPool) loop() {
	t := time.NewTicker(browserPoolTick)
	defer t.Stop()
	for {
		select {
		case <-p.parent.Done():
			return
		case <-t.C:
			p.measure()
			p.tidy()
		}
	}
}

// own reports whether each browser gets a user of its own.
func (p *browserPool) own() bool { return p.cfg.Priv.Enabled }

// limits are the settings in force. Without a user for each browser there is one
// place: more would let one task reach the browser of another.
func (p *browserPool) limits() browserLimits {
	l := browserLimits{Places: 1}
	if p.cfg.Limits != nil {
		l = p.cfg.Limits()
	}
	if l.Places < 1 || !p.own() && !p.cfg.sameUser {
		l.Places = 1
	}
	return l
}

func taskProfileScope(id int64) string { return fmt.Sprintf("task-%d", id) }

// ofTask returns the browser of a task, nil when it has none.
func (p *browserPool) ofTask(id int64) *sharedBrowser {
	if p == nil || id == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if pl := p.places[taskProfileScope(id)]; pl != nil {
		return pl.b
	}
	return nil
}

// taskWants reports whether a run of the task may use a browser of the pool. Runs
// without a task (chats, retests) never do.
func (p *browserPool) taskWants(id int64) bool {
	if p.cfg.Task == nil {
		return id != 0
	}
	info, ok := p.cfg.Task(id)
	return ok && info.On
}

// sharedBrowserUnguarded is why a task gets no browser at all in that state.
const sharedBrowserUnguarded = "\"Use browser\" does not start while traffic capture is off and the sandbox is not required: block rules and the network target gate would not hold for what a page loads. Turn traffic capture on. ARTEX_SANDBOX=required lets it start too, but without traffic capture URL rules do not hold for what a page loads."

func (b *sharedBrowser) unguarded() bool { return b.cfg.Unguarded != nil && b.cfg.Unguarded() }
func (p *browserPool) unguarded() bool   { return p.cfg.Unguarded != nil && p.cfg.Unguarded() }

// ---------- places and queue ----------

// busy reports that the place must not be taken away: a run got it a moment ago,
// drives it or waits for an answer of the operator, or the operator holds it.
func (pl *browserPlace) busy(now time.Time) bool {
	if pl.starting > 0 || !pl.turn.IsZero() && now.Sub(pl.turn) < sharedBrowserLeaseIdle {
		return true
	}
	pl.b.mu.Lock()
	defer pl.b.mu.Unlock()
	return pl.b.lease.activeLocked(now) || pl.b.operatorActiveLocked(now)
}

func (pl *browserPlace) lastUse() time.Time {
	pl.b.mu.Lock()
	last := pl.b.lastUse
	pl.b.mu.Unlock()
	for _, t := range []time.Time{pl.turn, pl.since} {
		if t.After(last) {
			last = t
		}
	}
	return last
}

// unusedLocked lists the places that may be taken away, the longest unused first.
func (p *browserPool) unusedLocked(now time.Time, except string) []*browserPlace {
	var out []*browserPlace
	for scope, pl := range p.places {
		if scope != except && !pl.asleep && !pl.busy(now) {
			out = append(out, pl)
		}
	}
	slices.SortFunc(out, func(a, b *browserPlace) int { return a.lastUse().Compare(b.lastUse()) })
	return out
}

func (p *browserPool) liveLocked(except string) (n int) {
	for scope, pl := range p.places {
		if scope != except && !pl.asleep {
			n++
		}
	}
	return n
}

// shortOfMemoryLocked reports that a new browser would leave the host with less free
// memory than set, once freed MB are given back.
func (p *browserPool) shortOfMemoryLocked(l browserLimits, freed int64, now time.Time) bool {
	if l.alone() || l.MinFreeMB <= 0 {
		return false
	}
	free, ok := p.freeMemory()
	if !ok {
		return false
	}
	for _, pl := range p.places {
		if !pl.asleep && now.Sub(pl.since) < browserWarmUp {
			free -= max(0, browserExpectedMB-pl.memoryMB)
		}
	}
	return free+freed < l.MinFreeMB
}

// longerLocked orders waiting tasks, the one that waits longest first.
func (p *browserPool) longerLocked(a, b int64) int {
	return cmp.Or(p.waits[a].since.Compare(p.waits[b].since), cmp.Compare(a, b))
}

// queueLocked returns the waiting tasks that nobody may overtake, longest first.
func (p *browserPool) queueLocked() []int64 {
	var ids []int64
	for id, w := range p.waits {
		if !w.passed {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, p.longerLocked)
	return ids
}

// roomLocked decides whether scope gets a place now. evict are the unused browsers
// to close for it. reason is why not. A person does not stand in the queue.
func (p *browserPool) roomLocked(task int64, scope string, l browserLimits, now time.Time, person bool) (evict []*browserPlace, reason string) {
	unused := p.unusedLocked(now, scope)
	room := l.Places - p.liveLocked(scope) + len(unused)
	ahead := 0
	if !person && !l.alone() {
		mine, waits := p.waits[task]
		for _, id := range p.queueLocked() {
			if id != task && (!waits || p.waits[id].since.Before(mine.since)) {
				ahead++
			}
		}
	}
	if room <= ahead {
		return nil, browserWaitBusy
	}
	var freed int64
	take := func() {
		evict, freed = append(evict, unused[0]), freed+unused[0].memoryMB
		unused = unused[1:]
	}
	for p.liveLocked(scope)-len(evict) >= l.Places {
		take()
	}
	for p.shortOfMemoryLocked(l, freed, now) {
		if len(unused) == 0 {
			return nil, browserWaitMemory
		}
		take()
	}
	return evict, ""
}

func (p *browserPool) waitLocked(id int64, reason string, now time.Time) {
	if id == 0 {
		return
	}
	w := p.waits[id]
	if w == nil {
		w = &browserWait{since: now}
		p.waits[id] = w
	}
	// It asked again, so the next place that gets free is kept for it once more.
	w.reason, w.passed = reason, false
}

// mustYieldLocked: the task had its browser for its share, and another one waits
// that gets no place otherwise. The run that is going on is not touched.
func (p *browserPool) mustYieldLocked(scope string, pl *browserPlace, l browserLimits, now time.Time) bool {
	if l.alone() || pl.task == 0 || now.Sub(pl.since) < browserShare {
		return false
	}
	pl.b.mu.Lock()
	asked := now.Before(pl.b.lease.hold) // a run comes back with the operator's answer
	pl.b.mu.Unlock()
	if asked {
		return false
	}
	others := 0
	for _, id := range p.queueLocked() {
		if id != pl.task {
			others++
		}
	}
	return others > max(0, l.Places-p.liveLocked("")+len(p.unusedLocked(now, scope)))
}

// take gives scope a place, or says why not; then the task waits. Chromium does not
// run yet: the caller starts it and then calls started.
func (p *browserPool) take(ctx context.Context, task int64, scope string, person bool) (*browserPlace, string, error) {
	scope = sanitizeProfileScope(scope)
	p.dropWaits()
	l := p.limits()
	if err := p.lockWhenClosed(ctx, scope); err != nil {
		return nil, "", err
	}
	now := p.now()
	pl := p.places[scope]
	if pl == nil || pl.asleep || !person && p.mustYieldLocked(scope, pl, l, now) {
		reason := browserWaitBusy
		var evict []*browserPlace
		if pl == nil || pl.asleep {
			evict, reason = p.roomLocked(task, scope, l, now, person)
		}
		if reason != "" {
			if !person {
				p.waitLocked(task, reason, now)
			}
			p.mu.Unlock()
			return nil, reason, nil
		}
		if pl == nil {
			b, err := p.newBrowser(scope)
			if err != nil {
				p.mu.Unlock()
				return nil, "", err
			}
			pl = &browserPlace{b: b, task: task}
			p.places[scope] = pl
		}
		pl.asleep, pl.since, pl.memoryMB = false, now, 0
		pl.starting++
		end := p.evictLocked(evict)
		if !person {
			pl.turn = now
			delete(p.waits, task)
		}
		p.mu.Unlock()
		end()
		return pl, "", nil
	}
	if !person {
		pl.turn = now
		delete(p.waits, task)
	}
	pl.starting++
	p.mu.Unlock()
	return pl, "", nil
}

// lockWhenClosed takes p.mu once no Chromium of the scope is ending any more: two
// must never run on one profile.
func (p *browserPool) lockWhenClosed(ctx context.Context, scope string) error {
	for {
		p.mu.Lock()
		ch := p.closing[scope]
		if ch == nil {
			return nil
		}
		p.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// evictLocked takes the places away at once; the returned function ends the browsers.
func (p *browserPool) evictLocked(list []*browserPlace) func() {
	var ends []func()
	for _, pl := range list {
		ends = append(ends, p.closeLocked(pl))
	}
	return func() { sideBySide(ends) }
}

// sideBySide ends several browsers at once: each may take browserCloseWait.
func sideBySide(ends []func()) {
	var wg sync.WaitGroup
	for _, end := range ends {
		wg.Go(end)
	}
	wg.Wait()
}

// closeLocked removes a browser for good. Its runs are refused from now on.
func (p *browserPool) closeLocked(pl *browserPlace) func() {
	scope := pl.b.scope
	delete(p.places, scope)
	ch := make(chan struct{})
	p.closing[scope] = ch
	return func() {
		pl.b.Stop()
		pl.b.id.remove()
		close(pl.b.gone)
		p.closed(scope, ch)
	}
}

// sleepLocked ends Chromium and keeps the access of the runs that are going on.
func (p *browserPool) sleepLocked(pl *browserPlace) func() {
	if pl.runs == 0 {
		return p.closeLocked(pl)
	}
	pl.asleep, pl.memoryMB = true, 0
	ch := make(chan struct{})
	p.closing[pl.b.scope] = ch
	return func() {
		pl.b.suspend()
		p.closed(pl.b.scope, ch)
	}
}

func (p *browserPool) closed(scope string, ch chan struct{}) {
	p.mu.Lock()
	delete(p.closing, scope)
	p.mu.Unlock()
	close(ch)
}

// started ends a start that take or wake began. A browser that did not come up gives
// its place back unless another start of the same task is still going on.
func (p *browserPool) started(pl *browserPlace, err error) {
	p.mu.Lock()
	pl.starting--
	end := func() {}
	if err != nil {
		p.lastErr = err.Error()
	}
	if pl.b.Running() {
		if err == nil {
			p.lastErr = ""
		}
	} else if pl.starting == 0 && p.places[pl.b.scope] == pl {
		pl.turn = time.Time{}
		end = p.sleepLocked(pl)
	}
	p.mu.Unlock()
	end()
}

func (p *browserPool) newBrowser(scope string) (*sharedBrowser, error) {
	b := newSharedBrowser(p.parent, p.cfg)
	b.pool, b.scope, b.profileScope = p, scope, scope
	if !p.own() && !p.cfg.sameUser {
		return b, nil
	}
	id, err := makeBrowserDirs(p.tempRoot())
	if err != nil {
		return nil, fmt.Errorf("folders of the browser: %w", err)
	}
	if p.own() {
		uid := p.users.of(scope)
		if uid == 0 {
			err = errors.New("no user id is free")
		} else {
			err = id.give(uid, p.cfg.Priv.ScriptDir)
		}
		if err != nil {
			id.remove()
			return nil, fmt.Errorf("user of the browser: %w", err)
		}
	}
	b.id = id
	return b, nil
}

// dropWaits removes tasks that no longer wait: stopped, or the option is off.
func (p *browserPool) dropWaits() {
	p.mu.Lock()
	ids := p.waitingLocked()
	p.mu.Unlock()
	for _, id := range ids {
		if info, ok := p.task(id); !ok || !info.On || !info.Running {
			p.mu.Lock()
			delete(p.waits, id)
			p.mu.Unlock()
		}
	}
}

func (p *browserPool) waitingLocked() []int64 {
	ids := make([]int64, 0, len(p.waits))
	for id := range p.waits {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, p.longerLocked)
	return ids
}

// task looks a task up, never under p.mu: it takes the locks of the task list.
func (p *browserPool) task(id int64) (sharedBrowserTask, bool) {
	if p.cfg.Task == nil {
		return sharedBrowserTask{On: true, Running: true}, true
	}
	return p.cfg.Task(id)
}

// tidy gives memory back and keeps free places for the tasks that wait longest. With
// one place nothing is closed before another task needs it, as before the pool.
func (p *browserPool) tidy() {
	p.dropWaits()
	l := p.limits()
	p.mu.Lock()
	tasks := map[string]int64{}
	for scope, pl := range p.places {
		tasks[scope] = pl.task
	}
	p.mu.Unlock()
	stopped := map[string]bool{}
	for scope, id := range tasks {
		if id != 0 {
			info, ok := p.task(id)
			stopped[scope] = !ok || !info.On || !info.Running
		}
	}
	p.mu.Lock()
	now := p.now()
	var ends []func()
	over := p.liveLocked("") - l.Places
	for _, pl := range p.unusedLocked(now, "") {
		dead := !pl.b.Running()
		if dead || over > 0 || !l.alone() && (stopped[pl.b.scope] || now.Sub(pl.lastUse()) >= browserIdleClose) {
			ends = append(ends, p.sleepLocked(pl))
			over--
		}
	}
	if !l.alone() {
		p.offerLocked(l, now)
	}
	p.mu.Unlock()
	sideBySide(ends)
}

// offerLocked keeps the places that are free for the tasks that wait longest. One
// whose runs do not come lets the next one go first, but keeps its time.
func (p *browserPool) offerLocked(l browserLimits, now time.Time) {
	room := l.Places - p.liveLocked("") + len(p.unusedLocked(now, ""))
	if p.shortOfMemoryLocked(l, 0, now) {
		room = 0
	}
	for _, id := range p.queueLocked() {
		w := p.waits[id]
		if room <= 0 {
			w.offered = time.Time{}
			continue
		}
		if w.offered.IsZero() {
			w.offered = now
		} else if now.Sub(w.offered) >= browserOffer<<min(w.missed, 3) {
			w.offered, w.passed = time.Time{}, true
			w.missed++
			continue
		}
		room--
	}
}

// ---------- runs ----------

// TaskGate is asked before each browser call of a run that got a browser. The option
// may be off by now, the place may have gone to another task, and a browser that was
// closed unused or crashed is started again here.
func (b *sharedBrowser) TaskGate(ctx context.Context, id int64) string {
	if b.pool == nil || id == 0 {
		return ""
	}
	return b.pool.gate(ctx, b, id)
}

func (p *browserPool) gate(ctx context.Context, b *sharedBrowser, id int64) string {
	if b.scope != taskProfileScope(id) {
		return "This browser belongs to another task."
	}
	if !p.taskWants(id) {
		return "The operator turned the browser off for this task. Continue with work that does not need the browser."
	}
	if p.unguarded() {
		return sharedBrowserUnguarded
	}
	l := p.limits()
	if err := p.lockWhenClosed(ctx, b.scope); err != nil {
		return "The browser did not answer in time."
	}
	now := p.now()
	pl := p.places[b.scope]
	if pl == nil || pl.b != b {
		p.waitLocked(id, browserWaitBusy, now)
		p.mu.Unlock()
		return browserGoneText
	}
	if !l.alone() {
		pl.turn = now // not closed between this check and the call
	}
	b.mu.Lock()
	again, running := b.again, b.conn != nil
	b.mu.Unlock()
	if running && !pl.asleep || again == nil {
		p.mu.Unlock()
		return ""
	}
	// Chromium is not there: closed unused, or ended by itself.
	var evict []*browserPlace
	if pl.asleep {
		var reason string
		if evict, reason = p.roomLocked(id, b.scope, l, now, false); reason != "" {
			p.waitLocked(id, reason, now)
			p.mu.Unlock()
			if reason == browserWaitMemory {
				return "The browser of this task was closed unused, and the server has too little free memory to start it again now. Continue with work that does not need the browser."
			}
			return "The browser of this task was closed unused, and no place is free now. Continue with work that does not need the browser; a later run of this task gets one when a place is free."
		}
	} else {
		pl.starts = slices.DeleteFunc(pl.starts, func(t time.Time) bool { return now.Sub(t) > browserRestartWindow })
		if len(pl.starts) >= browserRestarts {
			p.mu.Unlock()
			return "The browser of this task ended by itself several times. It is not started again for some minutes: a page may be too much for it. Continue with work that does not need the browser."
		}
		if p.shortOfMemoryLocked(l, 0, now) {
			p.waitLocked(id, browserWaitMemory, now)
			p.mu.Unlock()
			return "The browser of this task ended, and the server has too little free memory to start it again now. Continue with work that does not need the browser."
		}
		pl.starts = append(pl.starts, now)
	}
	pl.asleep, pl.since, pl.turn = false, now, now
	pl.starting++
	delete(p.waits, id)
	end := p.evictLocked(evict)
	p.mu.Unlock()
	end()
	sctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	err := again(sctx)
	p.started(pl, err)
	if err != nil {
		log.Printf("[browser] start the browser of %s again: %v", b.scope, err)
		return "The browser of this task ended and did not start again. Continue with work that does not need the browser."
	}
	log.Printf("[browser] the browser of %s was started again", b.scope)
	return ""
}

// taskMCP is the browser server for a run of a task that wants the browser: one that
// drives the browser of this task, with that browser; the private headless one while
// all places are taken; or nil for none. revoke ends the access of the run.
func (p *browserPool) taskMCP(ctx context.Context, m *db.MCPServer, ri agent.RunInfo, holder string) (dial *db.MCPServer, b *sharedBrowser, revoke func()) {
	if p.unguarded() {
		// No private browser instead: it would be just as unguarded.
		log.Printf("[browser] task %d gets no browser: %s", ri.TaskID, sharedBrowserUnguarded)
		return nil, nil, nil
	}
	pl, reason, err := p.take(ctx, ri.TaskID, browserProfileScope(ri), false)
	if err != nil {
		log.Printf("[browser] task %d gets no browser: %v", ri.TaskID, err)
		return nil, nil, nil
	}
	if reason != "" {
		if p.cfg.Headed || agent.SandboxRequired() || reason == browserWaitMemory {
			return nil, nil, nil // it waits: no private one instead
		}
		return m, nil, nil
	}
	dial, shared, end := prepareSharedBrowserMCP(ctx, pl.b, m, ri, holder)
	p.mu.Lock()
	if shared {
		pl.runs++
	}
	p.mu.Unlock()
	if !shared {
		p.started(pl, errors.New(pl.b.lastError()))
		return dial, nil, end
	}
	p.started(pl, nil)
	var once sync.Once
	return dial, pl.b, func() {
		end()
		once.Do(func() { p.runEnded(pl) })
	}
}

func (b *sharedBrowser) lastError() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lastErr == "" {
		return "the browser did not start"
	}
	return b.lastErr
}

// runEnded forgets a run. A browser that sleeps is of no use without one.
func (p *browserPool) runEnded(pl *browserPlace) {
	p.mu.Lock()
	pl.runs--
	end := func() {}
	if pl.runs == 0 && pl.asleep && pl.starting == 0 && p.places[pl.b.scope] == pl && p.closing[pl.b.scope] == nil {
		end = p.closeLocked(pl)
	}
	p.mu.Unlock()
	end()
}

// start opens the browser of a scope for the operator.
func (p *browserPool) start(ctx context.Context, task int64, scope, proxy, caCertPath string) error {
	pl, reason, err := p.take(ctx, task, scope, true)
	if err != nil {
		return err
	}
	switch reason {
	case browserWaitBusy:
		return errBrowserPlacesTaken
	case browserWaitMemory:
		return errBrowserNoMemory
	}
	taskID := ""
	if task != 0 {
		taskID = strconv.FormatInt(task, 10)
	}
	err = pl.b.EnsureTask(ctx, scope, proxy, caCertPath, "", taskID)
	p.started(pl, err)
	return err
}

var (
	errBrowserPlacesTaken = errors.New("all browsers are in use now; try again when one is free, or allow more on this page")
	errBrowserNoMemory    = errors.New("the server has too little free memory for another browser")
	errBrowserNotOpen     = errors.New("this browser is not open any more")
	errBrowserWhich       = errors.New("several browsers are open: name the one that is meant")
)

// named returns the open browser with this name. Without a name it must be the only
// one: what a person types must never reach the browser of another task.
func (p *browserPool) named(name string) (*sharedBrowser, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if name != "" {
		if pl := p.places[name]; pl != nil && !pl.asleep {
			return pl.b, nil
		}
		return nil, errBrowserNotOpen
	}
	var only *sharedBrowser
	for _, pl := range p.places {
		if pl.asleep {
			continue
		}
		if only != nil {
			return nil, errBrowserWhich
		}
		only = pl.b
	}
	if only == nil {
		return nil, errors.New("the shared browser is not running")
	}
	return only, nil
}

// sharedBrowserTask looks a task up in the running task list.
func (m *Manager) sharedBrowserTask(id int64) (sharedBrowserTask, bool) {
	t, ok := m.Task(strconv.FormatInt(id, 10))
	if !ok || t == nil {
		return sharedBrowserTask{}, false
	}
	l := t.lifecycleSnapshot()
	return sharedBrowserTask{Name: l.Name, On: t.useBrowser.Load(), Running: !l.stopped()}, true
}

// sharedBrowserMCPReady reports whether the MCP server that drives the shared
// browser is enabled and an agent sees it. Without both no task gets browser tools,
// and on a new installation it is off and nobody sees it.
func (s *Server) sharedBrowserMCPReady() bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	all, err := s.m.pg.ListMCP()
	if err != nil {
		return false
	}
	for _, m := range all {
		if m.Enabled && isSharedBrowserMCP(m) {
			agents, err := s.m.pg.ResourceAgents("mcp", m.ID)
			return err == nil && len(agents) > 0
		}
	}
	return false
}

// ---------- Chromium's lines about a GPU ----------

var reGPULine = regexp.MustCompile(`^\[[^\]]*:ERROR:(?:(?:gpu|ui/gl|ui/ozone)/[^\]]*\]|[^\]]*\].*(?:vkCreateInstance|Vulkan|\bEGL\b|eglInitialize))`)

// isBrowserGPUWarning reports a line that Chromium marks as an error and that only
// says that it found no GPU. It then draws in software, as always on a server.
func isBrowserGPUWarning(line string) bool { return reGPULine.MatchString(line) }
