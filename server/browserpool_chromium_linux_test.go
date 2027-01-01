//go:build linux

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// Browsers of several tasks with a real Chromium and Playwright MCP, each as a user of
// its own. They need root, a database, playwright-mcp and ARTEX_TEST_CHROMIUM=<path of
// Chromium>; the sites are invented and answer on loopback.

type poolWorld struct {
	*gateServer
	f    *execRootFixture
	exe  string
	mu   sync.Mutex
	hits []string                                            // host and path of each request that reached a site
	more map[string]func(http.ResponseWriter, *http.Request) // pages of a test, by path
}

func newPoolWorld(t *testing.T) *poolWorld {
	t.Helper()
	exe := os.Getenv("ARTEX_TEST_CHROMIUM")
	if exe == "" {
		t.Skip("ARTEX_TEST_CHROMIUM is not set")
	}
	skipWithoutDSN(t)
	f := newExecRootFixture(t)
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("LLM_BASE_URL", "")
	w := &poolWorld{f: f, exe: exe}

	site := httptest.NewServer(http.HandlerFunc(w.site))
	t.Cleanup(site.Close)
	way, _ := startMockConnectProxy(t, "sites", strings.TrimPrefix(site.URL, "http://"))

	prev, lookup := agent.CurrentSandboxExecutor(), browserLookupNetIP
	t.Cleanup(func() { agent.SetSandboxExecutor(prev); browserLookupNetIP = lookup })
	browserLookupNetIP = inventedLookup
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = free.Close()
	m, err := NewManager(f.data, free.Addr().String()) // the recording proxy
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.SetGlobalProxy(way.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetGlobalProxy("") })
	if !m.TrafficEnabled() {
		if _, err := m.SetTrafficEnabled(true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.SetTrafficEnabled(false) })
	}
	// No engine: its context is over. The pool has one of its own.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithExecPrivilege(f.priv))
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	w.gateServer = &gateServer{s: s, m: m, token: token}
	return w
}

func inventedLookup(_ context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{ip}, nil
	}
	return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
}

func (w *poolWorld) site(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.hits = append(w.hits, r.Host+r.URL.Path)
	page := w.more[r.URL.Path]
	w.mu.Unlock()
	if page != nil {
		page(rw, r)
		return
	}
	v := r.URL.Query().Get("v")
	html := func(body string) {
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(rw, "<!doctype html><link rel=icon href='data:,'><title>%s</title><body>%s", r.Host, body)
	}
	switch r.URL.Path {
	case "/put":
		http.SetCookie(rw, &http.Cookie{Name: "who", Value: v, Path: "/", MaxAge: 86400})
		http.SetCookie(rw, &http.Cookie{Name: "session", Value: v, Path: "/"})
		html(fmt.Sprintf(`<p id=o></p><script>localStorage.who=%q;
const q=indexedDB.open('d',1);q.onupgradeneeded=()=>q.result.createObjectStore('s');
q.onsuccess=()=>{const x=q.result.transaction('s','readwrite');x.objectStore('s').put(%q,'who');x.oncomplete=()=>o.textContent='stored-'+%q}</script>`, v, v, v))
	case "/get":
		got := []string{}
		for _, c := range r.Cookies() {
			got = append(got, c.Name+":"+c.Value)
		}
		html(fmt.Sprintf(`<p>cookies[%s]</p><p id=o></p><script>
const q=indexedDB.open('d',1);q.onupgradeneeded=()=>q.result.createObjectStore('s');
q.onsuccess=()=>{const g=q.result.transaction('s').objectStore('s').get('who');g.onsuccess=()=>o.textContent='local['+(localStorage.who||'')+'] db['+(g.result||'')+']'}</script>`, strings.Join(got, " ")))
	case "/file":
		rw.Header().Set("Content-Disposition", "attachment; filename=report-"+v+".txt")
		_, _ = io.WriteString(rw, "download of "+v)
	case "/files":
		html(`<a id=a href="/file?v=` + v + `">report</a><script>setTimeout(()=>a.click(),1000)</script>`)
	case "/from":
		html(`<p>page</p><img src="http://` + v + `/pixel">`)
	case "/colour":
		html(`<style>body{margin:0;background:` + v + `}</style><h1>` + v + `</h1>`)
	default:
		html("<h1>welcome to " + r.Host + "</h1>")
	}
}

func (w *poolWorld) reached(what string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, h := range w.hits {
		if h == what {
			return true
		}
	}
	return false
}

// task creates a task whose scope are these names.
func (w *poolWorld) task(t *testing.T, name string, block []string, allow ...string) int64 {
	t.Helper()
	o := db.TaskCreateOptions{Name: name, UseBrowser: true, TargetGate: new(bool)}
	for _, h := range allow {
		o.InterceptRules = append(o.InterceptRules, db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: h})
	}
	o.InterceptRules = append(o.InterceptRules, db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: "cidr", Pattern: "203.0.113.0/24"})
	for _, h := range block {
		kind := "exact_domain"
		if strings.Contains(h, "/") {
			kind = "exact_url"
		}
		o.InterceptRules = append(o.InterceptRules, db.TaskInterceptRuleInput{Enabled: true, Action: "block", Kind: kind, Pattern: h})
	}
	id, err := strconv.ParseInt(w.newTask(t, o).ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// pool is a panel's pool over the data directory of this world.
func (w *poolWorld) pool(t *testing.T, places int, change func(*sharedBrowserConfig)) (*browserPool, func()) {
	t.Helper()
	cfg := sharedBrowserConfig{
		Executable: w.exe,
		ProfileDir: filepath.Join(w.f.data, sharedBrowserProfileDir),
		Priv:       w.f.priv,
		TaskProxy:  w.s.browserProxyForTask,
		Unguarded:  w.s.browserUnguarded,
		Task:       w.m.sharedBrowserTask,
		Limits:     func() browserLimits { return browserLimits{Places: places} },
	}
	if change != nil {
		change(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := newBrowserPool(ctx, cfg)
	w.s.browser = p
	var once sync.Once
	stop := func() {
		once.Do(func() {
			p.mu.Lock()
			var all []*browserPlace
			for _, pl := range p.places {
				all = append(all, pl)
			}
			end := p.evictLocked(all)
			p.mu.Unlock()
			end()
			cancel()
		})
	}
	t.Cleanup(stop)
	return p, stop
}

// poolRun is one run of a task with the tools it gets.
type poolRun struct {
	t        *testing.T
	ctx      context.Context
	task     int64
	holder   string
	b        *sharedBrowser
	endpoint string
	tools    map[string]actool.CoreTool
	end      func()
}

func (w *poolWorld) run(t *testing.T, p *browserPool, task, intent int64) *poolRun {
	t.Helper()
	r, err := w.tryRun(t, p, task, intent)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (w *poolWorld) tryRun(t *testing.T, p *browserPool, task, intent int64) (*poolRun, error) {
	id := strconv.FormatInt(task, 10)
	info, err := taskSandboxRunInfoCheckedContext(t.Context(), w.m.pg, w.m.dir, id)
	if err != nil {
		return nil, err
	}
	ctx := sandbox.WithResolver(agent.WithSandboxRunInfo(t.Context(), info), inventedLookup)
	ri := agent.RunInfo{TaskID: task, IntentID: intent}
	holder, label := browserRunHolder(ri, "worker")
	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: "playwright-mcp", Args: encodeJSON([]string{"--headless", "--isolated", "--no-sandbox"})}
	dial, b, revoke := p.taskMCP(ctx, row, ri, holder)
	if b == nil {
		return nil, fmt.Errorf("task %d got no browser: %q", task, p.Status("").Error)
	}
	cl, err := connectPreparedSharedBrowserMCP(ctx, dial, b.priv())
	if err != nil {
		revoke()
		return nil, err
	}
	r := &poolRun{t: t, ctx: ctx, task: task, holder: holder, b: b, tools: map[string]actool.CoreTool{}, endpoint: jsonStrMap(dial.Env)[envMCPEndpoint]}
	var once sync.Once
	r.end = func() {
		once.Do(func() {
			_ = cl.Close()
			revoke()
			b.AgentDone(holder)
		})
	}
	t.Cleanup(r.end)
	ts, err := cl.Tools(ctx)
	if err != nil {
		return nil, err
	}
	for _, tool := range filterSharedBrowserTools(ts) {
		r.tools[sharedBrowserToolBaseName(tool.Name())] = &sharedBrowserTool{CoreTool: tool, b: b, holder: holder, label: label, task: task}
	}
	r.tools["capture"] = w.s.captureTool(b, ri, holder, label)
	return r, nil
}

// call returns all of the answer as text, and whether it is an error.
func (r *poolRun) call(tool string, args map[string]any) (string, bool) {
	c := r.tools[tool]
	if c == nil {
		r.t.Errorf("no tool %s", tool)
		return "", true
	}
	ctx, cancel := context.WithTimeout(r.ctx, 40*time.Second)
	defer cancel()
	if args == nil {
		args = map[string]any{}
	}
	raw, _ := json.Marshal(args)
	res, err := c.Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		return err.Error(), true
	}
	out, _ := json.Marshal(res.Content)
	return string(out), res.IsError
}

func (r *poolRun) open(address string) {
	r.t.Helper()
	if out, bad := r.call("browser_navigate", map[string]any{"url": address}); bad {
		r.t.Errorf("task %d, %s: %s", r.task, address, out)
	}
}

// reads waits until the page shows want and returns its text.
func (r *poolRun) reads(want string) string {
	r.t.Helper()
	out := ""
	for range 20 {
		var bad bool
		if out, bad = r.call("browser_snapshot", nil); !bad && strings.Contains(out, want) {
			return out
		}
		time.Sleep(200 * time.Millisecond)
	}
	r.t.Errorf("task %d: the page does not show %q: %s", r.task, want, out)
	return out
}

func together(fs ...func()) {
	var wg sync.WaitGroup
	for _, f := range fs {
		wg.Go(f)
	}
	wg.Wait()
}

// as runs a shell command as another user: what a process can do that got out of a
// browser, or that an agent starts.
func as(uid uint32, script string) string {
	cmd := exec.Command("sh") // not as an argument, which everybody can read
	cmd.Stdin = strings.NewReader(script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	cmd.Env, cmd.Dir = []string{"PATH=" + os.Getenv("PATH")}, "/"
	out, _ := cmd.CombinedOutput()
	return string(out)
}

const sharedSite = "http://shared.example.com"

// Three tasks at the same time. All may open shared.example.com, where each signs in
// with a name of its own.
func TestPoolChromiumSeparatesTasks(t *testing.T) {
	w := newPoolWorld(t)
	p, _ := w.pool(t, 3, nil)
	names := []string{"one", "two", "three"}
	colours := []string{"red", "lime", "blue"}
	runs := make([]*poolRun, 3)
	var opens []func()
	for i, n := range names {
		block := []string{"blocked-" + n + ".example.com", sharedSite + "/secret-" + n}
		id := w.task(t, "job "+n, block, n+".example.com", "blocked-"+n+".example.com", "shared.example.com")
		opens = append(opens, func() {
			r, err := w.tryRun(t, p, id, 1)
			if err != nil {
				t.Error(err)
				return
			}
			runs[i] = r
		})
	}
	together(opens...)
	if t.Failed() {
		t.FailNow()
	}
	each := func(f func(i int, r *poolRun, n string)) {
		var fs []func()
		for i, r := range runs {
			fs = append(fs, func() { f(i, r, names[i]) })
		}
		together(fs...)
	}

	t.Run("cookies and storage", func(t *testing.T) {
		each(func(i int, r *poolRun, n string) {
			r.open(sharedSite + "/put?v=" + n)
			r.reads("stored-" + n)
		})
		each(func(i int, r *poolRun, n string) {
			r.open(sharedSite + "/get")
			r.reads("cookies[who:" + n + " session:" + n + "]")
			r.reads("local[" + n + "] db[" + n + "]")
		})
	})

	t.Run("scope and block rules", func(t *testing.T) {
		each(func(i int, r *poolRun, n string) {
			r.open("http://" + n + ".example.com/")
			r.reads("welcome to " + n + ".example.com")
			other := names[(i+1)%3]
			for _, no := range []string{"http://" + other + ".example.com/", "http://blocked-" + n + ".example.com/"} {
				if out, bad := r.call("browser_navigate", map[string]any{"url": no}); !bad {
					t.Errorf("task %s opened %s: %s", n, no, out)
				}
			}
			// What a page loads does not pass the tool: only the proxy can refuse it.
			r.open(sharedSite + "/from?v=" + other + ".example.com")
			r.open(sharedSite + "/from?v=blocked-" + n + ".example.com")
			_, _ = r.call("browser_navigate", map[string]any{"url": sharedSite + "/secret-" + n})
			r.open(sharedSite + "/secret-" + other) // the rule of the other task only
		})
		for _, n := range names {
			for _, h := range []string{n + ".example.com/pixel", "blocked-" + n + ".example.com/", "blocked-" + n + ".example.com/pixel"} {
				if w.reached(h) {
					t.Errorf("%s was reached", h)
				}
			}
		}
	})

	t.Run("pictures", func(t *testing.T) {
		each(func(i int, r *poolRun, n string) {
			r.open(sharedSite + "/colour?v=" + colours[i])
			r.reads(colours[i])
			page, err := r.b.Capture(r.ctx, "")
			if err != nil {
				t.Error(err)
				return
			}
			if got := mainColour(t, page.Data); got != colours[i] {
				t.Errorf("the picture of task %s is %s", n, got)
			}
			if out, bad := r.call("capture", map[string]any{}); bad {
				t.Errorf("capture_evidence: %s", out)
			}
		})
		for i, r := range runs {
			var n int
			var address string
			if err := w.m.pg.QueryRow(`SELECT count(*), max(url) FROM xfinit_finding_pictures WHERE task_id=$1`, r.task).Scan(&n, &address); err != nil {
				t.Fatal(err)
			}
			if n != 1 || !strings.Contains(address, colours[i]) {
				t.Errorf("task %d has %d pictures, %s", r.task, n, address)
			}
		}
	})

	t.Run("downloads", func(t *testing.T) {
		each(func(i int, r *poolRun, n string) {
			r.open(sharedSite + "/files?v=" + n)
			r.reads("report")
		})
		for i, r := range runs {
			own := 0
			for range 30 {
				if own = filesWith(r.b.id.dir, "download of "+names[i]); own > 0 {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if own == 0 {
				t.Errorf("the download of task %s is not in its folder", names[i])
			}
			for _, o := range runs {
				if o != r && filesWith(o.b.id.dir, "download of "+names[i]) > 0 {
					t.Errorf("the download of task %s is in the folder of another task", names[i])
				}
			}
			if n := filesWith(w.f.home, "download of "); n > 0 {
				t.Errorf("%d downloads are in the home of the agents", n)
			}
		}
	})

	t.Run("records of the proxy", func(t *testing.T) {
		rows, _, err := w.m.Traffic().Page(traffic.PageQuery{RespMin: -1, RespMax: -1}, 0, 500)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]int{}
		for _, e := range rows {
			for i, n := range names {
				if strings.Contains(e.URL, "v="+n) && !strings.Contains(e.URL, "/from") || e.Host == n+".example.com" {
					if e.TaskID != strconv.FormatInt(runs[i].task, 10) && e.Status < 400 {
						t.Errorf("%s is recorded for task %q", e.URL, e.TaskID)
					}
					seen[n]++
				}
			}
		}
		if len(seen) != 3 {
			t.Errorf("recorded: %v", seen)
		}
	})

	t.Run("no way into another browser", func(t *testing.T) {
		a, b := runs[0], runs[1]
		uidA, uidB := a.b.id.Priv.UID, b.b.id.Priv.UID
		if uidA == uidB || uidA == w.f.priv.UID || uidB == w.f.priv.UID {
			t.Fatalf("users %d and %d", uidA, uidB)
		}
		b.b.mu.Lock()
		pid, recording := b.b.cmd.Process.Pid, b.b.taskProxy.URL()
		b.b.mu.Unlock()
		profile := filepath.Join(w.f.data, sharedBrowserProfileDir, b.b.scope)
		u, err := url.Parse(b.endpoint)
		if err != nil {
			t.Fatal(err)
		}
		secret := strings.Split(u.Path, "/")[2]
		web := "http://" + u.Host + u.Path
		script := fmt.Sprintf(`
for f in %[1]s %[2]s/h %[2]s/t; do ls $f >/dev/null 2>&1 && echo LIST $f; done
cat "%[1]s/Default/Cookies" >/dev/null 2>&1 && echo COOKIES
cat /proc/%[3]d/environ >/dev/null 2>&1 && echo ENVIRON
ls -l /proc/%[3]d/fd >/dev/null 2>&1 && echo FD
kill -0 %[3]d 2>/dev/null && echo SIGNAL
grep -a -l "[%[4]c]%[8]s" /proc/[0-9]*/cmdline 2>/dev/null && echo TOKEN
curl -s -o /dev/null -w 'cdp=%%{http_code}\n' --max-time 5 %[5]s
curl -s -o /dev/null -w 'web=%%{http_code}\n' --max-time 5 -x %[6]s %[7]s/stolen
true`, profile, b.b.id.dir, pid, secret[0], web, recording, sharedSite, secret[1:])
		for who, uid := range map[string]uint32{"another browser": uidA, "the agents": w.f.priv.UID} {
			out := as(uid, script)
			if !strings.Contains(out, "cdp=403\n") || !strings.Contains(out, "web=000\n") || strings.Count(strings.TrimSpace(out), "\n") != 1 {
				t.Errorf("%s: %q", who, out)
			}
		}
		if w.reached("shared.example.com/stolen") {
			t.Error("the recording proxy served another user")
		}
		// The same script finds all of it as the user it belongs to, so it does look.
		if out := as(uidB, script); !strings.Contains(out, "COOKIES") || !strings.Contains(out, "FD") || !strings.Contains(out, "web=200") || strings.Contains(out, "TOKEN") {
			t.Errorf("the own user: %q", out)
		}
		// A run of one task with the browser of another is refused by the gate too.
		if r := b.b.TaskGate(t.Context(), a.task); r == "" {
			t.Error("the browser answers another task")
		}
	})

	t.Run("take over touches one browser", func(t *testing.T) {
		// The call below waits for all of the 30 seconds. So the connections that
		// Chromium opened in advance time out, and the next page must load all the same.
		code, _ := w.do(t, "POST", "/api/browser/control", fmt.Sprintf(`{"browser":%q,"action":"take"}`, runs[1].b.scope))
		if code != 200 {
			t.Fatal(code)
		}
		if out, bad := runs[1].call("browser_snapshot", nil); !bad || !strings.Contains(out, "taken over") {
			t.Errorf("the task works on: %s", out)
		}
		for _, r := range []*poolRun{runs[0], runs[2]} {
			r.open(sharedSite + "/get")
		}
		code, _ = w.do(t, "POST", "/api/browser/control", fmt.Sprintf(`{"browser":%q,"action":"goto","target":"%s/get"}`, runs[1].b.scope, sharedSite))
		if code != 200 {
			t.Error("goto:", code)
		}
		if code, _ = w.do(t, "POST", "/api/browser/input", `{"events":[]}`); code != 409 {
			t.Error("input without a name:", code)
		}
		if code, _ = w.do(t, "POST", "/api/browser/control", fmt.Sprintf(`{"browser":%q,"action":"release"}`, runs[1].b.scope)); code != 200 {
			t.Error("release:", code)
		}
		runs[1].reads("cookies[who:two session:two]")
	})

	t.Run("crash", func(t *testing.T) {
		b := runs[0].b
		b.mu.Lock()
		cmd := b.cmd
		b.mu.Unlock()
		_ = cmd.Process.Kill()
		for range 100 {
			if !b.Running() {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if b.Running() {
			t.Fatal("it runs on")
		}
		each(func(i int, r *poolRun, n string) {
			if i == 0 { // the same run goes on with a new Chromium and its profile
				if out, bad := r.call("browser_navigate", map[string]any{"url": sharedSite + "/get"}); bad {
					t.Logf("first call after the crash: %s", out)
					r.open(sharedSite + "/get")
				}
				r.reads("db[one]") // cookies of the last seconds may be lost
				return
			}
			r.reads("cookies[who:" + n + " session:" + n + "]")
		})
	})

	p.measure()
	for _, in := range p.Status("").Browsers {
		if in.MemoryMB < 150 || in.MemoryMB > 3000 {
			t.Errorf("memory of %s: %d MB", in.Browser, in.MemoryMB)
		}
	}
}

func filesWith(dir, text string) (n int) {
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if raw, err := os.ReadFile(path); err == nil && strings.HasPrefix(string(raw), text) {
				n++
			}
		}
		return nil
	})
	return n
}

func mainColour(t *testing.T, data []byte) string {
	t.Helper()
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		t.Error(err)
		return ""
	}
	r, g, b, _ := img.At(img.Bounds().Dx()-20, 200).RGBA()
	switch {
	case r > 0xd000 && g < 0x3000 && b < 0x3000:
		return "red"
	case g > 0xd000 && r < 0x3000 && b < 0x3000:
		return "lime"
	case b > 0xd000 && r < 0x3000 && g < 0x3000:
		return "blue"
	}
	return fmt.Sprint(r>>8, g>>8, b>>8)
}

// One place that two tasks use in turn: what the first leaves behind is closed to the
// second, and its own is there again when it comes back.
func TestPoolChromiumPlaceChangesOwner(t *testing.T) {
	w := newPoolWorld(t)
	clock := newTestClock()
	p, stop := w.pool(t, 2, func(c *sharedBrowserConfig) { c.Now = clock.now })
	a, b, c := w.task(t, "a", nil, "shared.example.com"), w.task(t, "b", nil, "shared.example.com"), w.task(t, "c", nil, "shared.example.com")
	ra, rb := w.run(t, p, a, 1), w.run(t, p, b, 1)
	ra.open(sharedSite + "/put?v=a")
	ra.reads("stored-a")
	rb.open(sharedSite + "/put?v=b")
	rb.reads("stored-b")
	if _, err := w.tryRun(t, p, c, 1); err == nil {
		t.Fatal("a third browser with two places")
	}
	oldUID, oldDir, oldEndpoint := ra.b.id.Priv.UID, ra.b.id.dir, ra.endpoint
	// The run of a is over, but its tools are still held, as by a run that hangs.
	ra.b.AgentDone(ra.holder)
	clock.add(sharedBrowserLeaseIdle + time.Second)
	rb.reads("stored-b")
	rc := w.run(t, p, c, 1)
	if rc.b == ra.b || rc.b.id.Priv.UID == oldUID || rc.endpoint == oldEndpoint {
		t.Fatal("the new task has something of the old one")
	}
	rc.open(sharedSite + "/get")
	rc.reads("cookies[]")
	rc.reads("local[] db[]")
	if out, bad := ra.call("browser_snapshot", nil); !bad || !strings.Contains(out, "closed because another task") {
		t.Errorf("the old run reads on: %s", out)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Error("the folders of the old browser are still there:", err)
	}
	profile := filepath.Join(w.f.data, sharedBrowserProfileDir, taskProfileScope(a))
	for _, uid := range []uint32{rc.b.id.Priv.UID, oldUID, w.f.priv.UID} {
		if out := as(uid, "ls "+profile+" >/dev/null 2>&1 && echo OPEN"); out != "" {
			t.Errorf("user %d reads the profile of a browser that is closed", uid)
		}
	}
	ra.end()
	// a comes back to its own profile; a session cookie ends with the browser.
	rc.end()
	clock.add(sharedBrowserLeaseIdle + time.Second)
	rb.reads("stored-b")
	ra = w.run(t, p, a, 2)
	ra.open(sharedSite + "/get")
	ra.reads("cookies[who:a]")
	ra.reads("local[a] db[a]")

	// Closed unused: the run that is still going on gets it back with its next call.
	clock.add(browserIdleClose + time.Minute)
	p.tidy()
	if ra.b.Running() || len(p.Status("").Browsers) != 0 {
		t.Fatal("an unused browser stays open")
	}
	if out, bad := ra.call("browser_navigate", map[string]any{"url": sharedSite + "/get"}); bad {
		t.Logf("first call after the browser was closed: %s", out)
		ra.open(sharedSite + "/get")
	}
	ra.reads("local[a] db[a]")

	// Another panel over the same data, with one place as before the pool.
	ra.end()
	rb.end()
	stop()
	if out, _ := exec.Command("pgrep", "-f", "user-data-dir="+w.f.data).Output(); len(out) > 0 {
		t.Errorf("Chromium runs on after the panel: %s", out)
	}
	p, _ = w.pool(t, 1, nil)
	rb = w.run(t, p, b, 2)
	rb.open(sharedSite + "/get")
	rb.reads("cookies[who:b]")
	rb.reads("local[b] db[b]")
	if _, err := w.tryRun(t, p, a, 3); err == nil {
		t.Fatal("two browsers with one place")
	}
}
