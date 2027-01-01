package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// testClock is the time of a pool under test.
type testClock struct{ ns atomic.Int64 }

func newTestClock() *testClock {
	c := &testClock{}
	c.ns.Store(time.Now().UnixNano())
	return c
}
func (c *testClock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *testClock) add(d time.Duration) { c.ns.Add(int64(d)) }

// testPool has running tasks with the option on, and browsers without a process.
func testPool(t *testing.T, places int, clock *testClock, change func(*sharedBrowserConfig), tasks ...int64) *browserPool {
	t.Helper()
	known := map[int64]bool{}
	for _, id := range tasks {
		known[id] = true
	}
	cfg := sharedBrowserConfig{
		ProfileDir: filepath.Join(t.TempDir(), sharedBrowserProfileDir),
		sameUser:   true,
		Limits:     func() browserLimits { return browserLimits{Places: places} },
		Task: func(id int64) (sharedBrowserTask, bool) {
			return sharedBrowserTask{Name: fmt.Sprint("job ", id), On: true, Running: true}, known[id]
		},
	}
	if clock != nil {
		cfg.Now = clock.now
	}
	if change != nil {
		change(&cfg)
	}
	return newBrowserPool(t.Context(), cfg)
}

// fakeUp gives a place a DevTools connection without a browser behind it.
func fakeUp(p *browserPool, pl *browserPlace) *sharedBrowser {
	up := func() {
		f := fakeRunning()
		pl.b.mu.Lock()
		pl.b.conn = f.conn
		pl.b.mu.Unlock()
	}
	up()
	pl.b.mu.Lock()
	pl.b.again = func(context.Context) error { up(); return nil }
	pl.b.mu.Unlock()
	p.started(pl, nil)
	return pl.b
}

// tryRun is a run of the task that starts: its browser, or why it has none.
func tryRun(t *testing.T, p *browserPool, id int64) (*sharedBrowser, string) {
	t.Helper()
	pl, reason, err := p.take(t.Context(), id, taskProfileScope(id), false)
	if err != nil {
		t.Fatal(err)
	}
	if pl == nil {
		return nil, reason
	}
	return fakeUp(p, pl), ""
}

func openFake(t *testing.T, p *browserPool, id int64) *sharedBrowser {
	t.Helper()
	b, reason := tryRun(t, p, id)
	if b == nil {
		t.Fatalf("task %d got no browser: %s", id, reason)
	}
	return b
}

func refused(t *testing.T, p *browserPool, id int64, want string) {
	t.Helper()
	if b, reason := tryRun(t, p, id); b != nil || reason != want {
		t.Fatalf("task %d: browser %v, reason %q, want %q", id, b != nil, reason, want)
	}
}

func drive(t *testing.T, b *sharedBrowser, holder string) {
	t.Helper()
	if r := b.AgentGate(t.Context(), holder, holder, "browser_snapshot"); r != "" {
		t.Fatal(r)
	}
}

func openNames(p *browserPool) string {
	var out []string
	for _, in := range p.Status("").Browsers {
		out = append(out, in.Browser)
	}
	return strings.Join(out, ",")
}

func waitingIDs(st SharedBrowserStatus) string {
	var ids []string
	for _, w := range st.WaitingTasks {
		ids = append(ids, w.ID)
	}
	return strings.Join(ids, ",")
}

// One place behaves as before the pool: one task has it while it drives and 90 s
// after, the next run of any other task that finds it free gets it, and an unused
// browser stays open.
func TestBrowserPoolWithOnePlace(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	free := int64(0)
	p := testPool(t, 1, c, func(cfg *sharedBrowserConfig) {
		cfg.FreeMemory = func() (int64, bool) { return free, true }
		cfg.Limits = func() browserLimits { return browserLimits{Places: 1, MinFreeMB: 4096} }
	}, 1, 2, 3)
	if p.taskWants(0) || p.taskWants(9) || !p.taskWants(1) {
		t.Fatal("only a task with the option on may use the browser")
	}
	one := openFake(t, p, 1)
	refused(t, p, 2, browserWaitBusy)
	if again := openFake(t, p, 1); again != one {
		t.Fatal("another run of the task got another browser")
	}
	st := p.Status("")
	if st.Task == nil || st.Task.ID != "1" || st.Task.Name != "job 1" || waitingIDs(st) != "2" {
		t.Fatalf("status: %+v waiting %q", st.Task, waitingIDs(st))
	}
	drive(t, one, "t1/i1")
	c.add(sharedBrowserLeaseIdle - time.Second)
	drive(t, one, "t1/i1")
	c.add(sharedBrowserLeaseIdle - time.Second)
	refused(t, p, 2, browserWaitBusy)
	one.AgentDone("t1/i1")
	// Task 2 waits longer, but with one place the next run that comes gets it.
	openFake(t, p, 3)
	if r := one.TaskGate(t.Context(), 1); r != browserGoneText {
		t.Fatalf("a run of task 1 after the browser went to task 3: %q", r)
	}
	if one.Status().Agent != "" {
		t.Fatal("the refused call took the lease")
	}
	c.add(3 * time.Hour)
	p.tidy()
	if openNames(p) != "task-3" {
		t.Fatalf("the unused browser was closed: %q", openNames(p))
	}
}

// Three tasks have a browser at the same time, each its own; the fourth waits.
func TestBrowserPoolThreePlaces(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	p := testPool(t, 3, c, nil, 1, 2, 3, 4)
	seen := map[*sharedBrowser]bool{}
	for id := int64(1); id <= 3; id++ {
		b := openFake(t, p, id)
		if seen[b] || b.scope != taskProfileScope(id) {
			t.Fatal("a browser is shared")
		}
		seen[b] = true
		drive(t, b, fmt.Sprintf("t%d/i1", id))
	}
	refused(t, p, 4, browserWaitBusy)
	one, two := p.ofTask(1), p.ofTask(2)
	if r := one.TaskGate(t.Context(), 2); r == "" {
		t.Fatal("a run of task 2 passed the gate of the browser of task 1")
	}
	if err := one.Ensure(t.Context(), taskProfileScope(2), "", "", "x"); err == nil {
		t.Fatal("the browser of task 1 took the profile of task 2")
	}
	// The operator takes one over; the others go on.
	one.SetOperator(true)
	if r := one.AgentGate(t.Context(), "t1/i1", "x", "browser_click"); !strings.Contains(r, "taken over") {
		t.Fatalf("task 1: %q", r)
	}
	drive(t, two, "t2/i1")
	st := p.Status("task-2")
	if st.Browser != "task-2" || st.Operator || st.Task.ID != "2" || len(st.Browsers) != 3 || !st.Browsers[0].Operator || st.Browsers[1].Agent != "t2/i1" || st.Browsers[1].Since == nil {
		t.Fatalf("status: %+v", st)
	}
	// Input without a name could reach the wrong task.
	if _, err := p.named(""); err != errBrowserWhich {
		t.Fatalf("no name with three browsers: %v", err)
	}
	if b, err := p.named("task-2"); err != nil || b != two {
		t.Fatal(err)
	}
	if _, err := p.named("task-4"); err != errBrowserNotOpen {
		t.Fatalf("a task without a browser: %v", err)
	}
}

// Fewer places end no run. A browser above the limit closes once nobody uses it.
func TestBrowserPoolLoweringPlaces(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	var places atomic.Int64
	places.Store(3)
	p := testPool(t, 3, c, func(cfg *sharedBrowserConfig) {
		cfg.Limits = func() browserLimits { return browserLimits{Places: int(places.Load())} }
	}, 1, 2, 3, 4)
	for id := int64(1); id <= 3; id++ {
		drive(t, openFake(t, p, id), fmt.Sprintf("t%d", id))
	}
	places.Store(2)
	p.tidy()
	if openNames(p) != "task-1,task-2,task-3" {
		t.Fatalf("a browser in use was closed: %q", openNames(p))
	}
	p.ofTask(3).AgentDone("t3")
	c.add(sharedBrowserLeaseIdle + time.Second)
	drive(t, p.ofTask(1), "t1")
	drive(t, p.ofTask(2), "t2")
	refused(t, p, 4, browserWaitBusy)
	p.tidy()
	if openNames(p) != "task-1,task-2" {
		t.Fatalf("open: %q", openNames(p))
	}
	places.Store(5)
	openFake(t, p, 4)
}

// A free place is kept for the task that waits longest. If no run of it comes, others
// go first after a while, and it is not forgotten.
func TestBrowserPoolQueueIsFair(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	p := testPool(t, 2, c, nil, 1, 2, 3, 4, 5)
	one, two := openFake(t, p, 1), openFake(t, p, 2)
	drive(t, one, "t1")
	drive(t, two, "t2")
	for id := int64(3); id <= 5; id++ {
		refused(t, p, id, browserWaitBusy)
		c.add(time.Second)
	}
	one.AgentDone("t1")
	c.add(sharedBrowserLeaseIdle)
	drive(t, two, "t2")
	p.tidy()
	refused(t, p, 5, browserWaitBusy)
	refused(t, p, 4, browserWaitBusy)
	openFake(t, p, 3)
	if openNames(p) != "task-2,task-3" || waitingIDs(p.Status("")) != "4,5" {
		t.Fatalf("open %q, waiting %q", openNames(p), waitingIDs(p.Status("")))
	}
	// Now 4 is next but has no run that starts.
	c.add(sharedBrowserLeaseIdle + time.Second)
	drive(t, two, "t2")
	p.tidy() // kept for 4 from here on
	c.add(browserOffer - time.Second)
	drive(t, two, "t2")
	p.tidy()
	refused(t, p, 5, browserWaitBusy)
	c.add(2 * time.Second)
	drive(t, two, "t2")
	p.tidy()
	openFake(t, p, 5)
	// It asks again: still before everybody who came later, and the offer is longer.
	refused(t, p, 4, browserWaitBusy)
	refused(t, p, 3, browserWaitBusy)
	c.add(sharedBrowserLeaseIdle + time.Second)
	drive(t, two, "t2")
	p.tidy()
	c.add(browserOffer + time.Second)
	drive(t, two, "t2")
	p.tidy()
	refused(t, p, 3, browserWaitBusy)
	openFake(t, p, 4)
}

// A task with one run after the other does not keep its browser for ever.
func TestBrowserPoolTaskYieldsAfterItsShare(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	p := testPool(t, 2, c, nil, 1, 2, 3)
	busy := func() {
		for id := int64(1); id <= 2; id++ {
			if b := p.ofTask(id); b != nil {
				drive(t, b, fmt.Sprint("t", id))
			}
		}
	}
	openFake(t, p, 1)
	c.add(time.Minute)
	openFake(t, p, 2)
	busy()
	for range int(browserShare / time.Minute) {
		c.add(time.Minute)
		busy()
	}
	openFake(t, p, 1) // nobody waits, so it may go on
	refused(t, p, 3, browserWaitBusy)
	refused(t, p, 1, browserWaitBusy)
	if r := p.ofTask(1).TaskGate(t.Context(), 1); r != "" {
		t.Fatalf("the run that is going on was stopped: %q", r)
	}
	c.add(sharedBrowserLeaseIdle + time.Second)
	drive(t, p.ofTask(2), "t2")
	openFake(t, p, 3)
	if openNames(p) != "task-2,task-3" {
		t.Fatalf("open: %q", openNames(p))
	}
}

// With six tasks for two places every task has its turn, whoever asks most.
func TestBrowserPoolNobodyStarves(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	ids := []int64{1, 2, 3, 4, 5, 6}
	p := testPool(t, 2, c, nil, ids...)
	got := map[int64]int{}
	for minute := range 6 * 60 {
		for _, id := range ids {
			// 1 and 2 start a run each minute, 6 only each 7 minutes.
			if id > 2 && minute%int(id+1) != 0 {
				continue
			}
			if b, _ := tryRun(t, p, id); b != nil {
				got[id]++
				drive(t, b, fmt.Sprint("t", id))
			}
		}
		p.tidy()
		c.add(time.Minute)
	}
	for _, id := range ids {
		if got[id] < 5 {
			t.Errorf("task %d had a browser %d times in 6 hours: %v", id, got[id], got)
		}
	}
}

func TestBrowserPoolMemoryLimit(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	var free atomic.Int64
	free.Store(8000)
	p := testPool(t, 3, c, func(cfg *sharedBrowserConfig) {
		cfg.FreeMemory = func() (int64, bool) { return free.Load(), true }
		cfg.Limits = func() browserLimits { return browserLimits{Places: 3, MinFreeMB: 2000} }
	}, 1, 2, 3)
	one := openFake(t, p, 1)
	drive(t, one, "t1")
	free.Store(1999)
	refused(t, p, 2, browserWaitMemory)
	st := p.Status("")
	if !st.LowMemory || st.FreeMB != 1999 || len(st.WaitingTasks) != 1 || st.WaitingTasks[0].Reason != browserWaitMemory {
		t.Fatalf("status: %+v", st)
	}
	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: "playwright-mcp"}
	if dial, b, _ := p.taskMCP(t.Context(), row, agent.RunInfo{TaskID: 2}, "h"); dial != nil || b != nil {
		t.Fatal("a private browser would need the same memory")
	}
	// A browser that started a moment ago has not taken its memory yet.
	free.Store(2100)
	refused(t, p, 2, browserWaitMemory)
	c.add(browserWarmUp)
	drive(t, one, "t1")
	openFake(t, p, 2)
	// An unused browser is closed when that gives enough memory.
	one.AgentDone("t1")
	c.add(sharedBrowserLeaseIdle)
	drive(t, p.ofTask(2), "t2")
	free.Store(1500)
	p.mu.Lock()
	p.places["task-1"].memoryMB = 900
	p.mu.Unlock()
	openFake(t, p, 3)
	if openNames(p) != "task-2,task-3" {
		t.Fatalf("open: %q", openNames(p))
	}
}

// Nobody used the browser: its memory comes back. The run that still has the access
// finds it again; without such a run nothing is kept.
func TestBrowserPoolClosesUnused(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	p := testPool(t, 2, c, nil, 1, 2, 3)
	one, two := openFake(t, p, 1), openFake(t, p, 2)
	p.mu.Lock()
	p.places["task-1"].runs = 1
	p.mu.Unlock()
	c.add(browserIdleClose - time.Second)
	p.tidy()
	if openNames(p) == "" {
		t.Fatal("closed too early")
	}
	c.add(time.Second)
	p.tidy()
	if openNames(p) != "" || p.ofTask(2) != nil || p.ofTask(1) != one {
		t.Fatalf("open %q", openNames(p))
	}
	if _, err := os.Stat(two.id.dir); !os.IsNotExist(err) {
		t.Errorf("the folders of the closed browser are still there: %v", err)
	}
	if r := one.TaskGate(t.Context(), 1); r != "" || !one.Running() || openNames(p) != "task-1" {
		t.Fatalf("the run did not find its browser again: %q", r)
	}
	// Asleep again, and all places are taken meanwhile.
	c.add(browserIdleClose)
	p.tidy()
	drive(t, openFake(t, p, 2), "t2")
	drive(t, openFake(t, p, 3), "t3")
	if r := one.TaskGate(t.Context(), 1); !strings.Contains(r, "no place is free") || waitingIDs(p.Status("")) != "1" {
		t.Fatalf("got %q", r)
	}
}

// A browser that ends by itself comes back for its task, but not without end.
func TestBrowserPoolRestartsACrashedBrowser(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	p := testPool(t, 2, c, nil, 1, 2)
	one, two := openFake(t, p, 1), openFake(t, p, 2)
	crash := func() {
		one.mu.Lock()
		one.conn = nil
		one.mu.Unlock()
	}
	for i := range browserRestarts {
		crash()
		if r := one.TaskGate(t.Context(), 1); r != "" || !one.Running() {
			t.Fatalf("restart %d: %q", i+1, r)
		}
	}
	crash()
	if r := one.TaskGate(t.Context(), 1); !strings.Contains(r, "several times") {
		t.Fatalf("got %q", r)
	}
	if !two.Running() {
		t.Fatal("the other browser ended too")
	}
	c.add(browserRestartWindow + time.Second)
	if p.ofTask(1) != one {
		t.Fatal("the place was lost")
	}
	if r := one.TaskGate(t.Context(), 1); r != "" {
		t.Fatalf("after the window: %q", r)
	}
}

// Without a user for each browser a second one is never started.
func TestBrowserPoolNeedsItsOwnUsers(t *testing.T) {
	t.Parallel()
	p := testPool(t, 3, nil, func(cfg *sharedBrowserConfig) { cfg.sameUser = false }, 1, 2)
	openFake(t, p, 1)
	refused(t, p, 2, browserWaitBusy)
	if st := p.Status(""); !st.OnlyOne || st.Places != 1 || st.PlacesSet != 3 {
		t.Fatalf("status: %+v", st)
	}
}

func TestBrowserUsersAreNeverShared(t *testing.T) {
	t.Parallel()
	var u browserUsers
	seen := map[uint32]string{}
	scopes := []string{"operator", "session-a", "task-7", fmt.Sprint("task-", 7+browserUIDCount), fmt.Sprint("task-", 7+2*browserUIDCount)}
	for i := range 2000 {
		scopes = append(scopes, fmt.Sprint("task-", 100+i), fmt.Sprint("session-", i))
	}
	for _, s := range scopes {
		uid := u.of(s)
		if uid < browserUIDFirst || uid >= browserUIDFirst+browserUIDCount || seen[uid] != "" {
			t.Fatalf("%s got user %d, which %q has", s, uid, seen[uid])
		}
		seen[uid] = s
		if u.of(s) != uid {
			t.Fatalf("%s changed its user", s)
		}
	}
}

// Many runs at once: never more browsers than places, never two for one task.
func TestBrowserPoolRaces(t *testing.T) {
	t.Parallel()
	c := newTestClock()
	ids := []int64{1, 2, 3, 4, 5, 6, 7, 8}
	p := testPool(t, 3, c, nil, ids...)
	var wg sync.WaitGroup
	for _, id := range ids {
		for range 2 {
			wg.Go(func() {
				for range 60 {
					if b, _ := tryRun(t, p, id); b != nil {
						if b.scope != taskProfileScope(id) {
							t.Errorf("task %d got %s", id, b.scope)
						}
						_ = b.TaskGate(t.Context(), id)
						b.AgentDone("x")
					}
					if st := p.Status(""); len(st.Browsers) > 3 {
						t.Errorf("%d browsers", len(st.Browsers))
					}
					c.add(20 * time.Second)
					p.tidy()
				}
			})
		}
	}
	wg.Wait()
}

func TestBrowserPoolSettings(t *testing.T) {
	g := newGateServer(t)
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingBrowserPlaces, settingBrowserMinFreeMB)
	})
	if l := g.s.browserLimits(); l.Places != defaultBrowserPlaces || l.MinFreeMB != defaultBrowserMinFreeMB {
		t.Fatalf("defaults: %+v", l)
	}
	g.s.browser = newBrowserPool(t.Context(), sharedBrowserConfig{ProfileDir: filepath.Join(t.TempDir(), "p"), sameUser: true, Limits: g.s.browserLimits, Task: g.m.sharedBrowserTask})
	for body, want := range map[string]int{`{"places":0}`: 400, `{"places":11}`: 400, `{"min_free_mb":-1}`: 400, `{}`: 400, `{`: 400} {
		if code, _ := g.do(t, "PUT", "/api/browser/settings", body); code != want {
			t.Errorf("%s: %d", body, code)
		}
	}
	code, body := g.do(t, "PUT", "/api/browser/settings", `{"places":5}`)
	if code != 200 || body["places"] != 5.0 || body["min_free_mb"] != float64(defaultBrowserMinFreeMB) || body["browsers"] == nil {
		t.Fatalf("%d %v", code, body)
	}
	if code, body = g.do(t, "PUT", "/api/browser/settings", `{"min_free_mb":0}`); code != 200 || body["places"] != 5.0 || body["min_free_mb"] != 0.0 {
		t.Fatalf("%d %v", code, body)
	}
}

func TestBrowserMemoryNumbers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := freeMemoryMB(dir, dir); ok {
		t.Error("no meminfo, but a number")
	}
	write("meminfo", "MemTotal: 16000000 kB\nMemAvailable:   8192000 kB\n")
	if mb, ok := freeMemoryMB(dir, dir); !ok || mb != 8000 {
		t.Errorf("host: %d %v", mb, ok)
	}
	write("memory.max", "max\n")
	write("memory.current", "1\n")
	if mb, _ := freeMemoryMB(dir, dir); mb != 8000 {
		t.Errorf("no limit: %d", mb)
	}
	write("memory.max", fmt.Sprint(4<<30, "\n"))
	write("memory.current", fmt.Sprint(3<<30, "\n"))
	write("memory.stat", fmt.Sprint("anon 5\ninactive_file ", 1<<29, "\n"))
	if mb, _ := freeMemoryMB(dir, dir); mb != 1536 {
		t.Errorf("container: %d", mb)
	}
	proc := func(pid, group int, name string, anon, shmem, file int) {
		write(fmt.Sprint(pid, "/stat"), fmt.Sprintf("%d (%s) S 1 %d 1 0", pid, name, group))
		write(fmt.Sprint(pid, "/status"), fmt.Sprintf("Name:\t%s\nRssAnon:\t%d kB\nRssFile:\t%d kB\nRssShmem:\t%d kB\n", name, anon, file, shmem))
	}
	proc(10, 10, "chrome", 102400, 1024, 204800)
	proc(11, 10, "a) S 1 99 (b", 51200, 0, 102400)
	proc(20, 20, "chrome", 1024, 0, 0)
	if got := groupMemoryMB(dir); got[10] != 351 || got[20] != 1 || len(got) != 2 {
		t.Errorf("groups: %v", got)
	}
}

func TestBrowserStatusForThePage(t *testing.T) {
	t.Parallel()
	p := testPool(t, 2, nil, nil, 1)
	raw, _ := json.Marshal(p.Status("task-5"))
	for _, want := range []string{`"browsers":[]`, `"waiting_tasks":[]`, `"browser":"task-5"`, `"running":false`, `"places":2`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s is missing in %s", want, raw)
		}
	}
}
