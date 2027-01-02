//go:build linux

package server

import (
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The element tools with the sandbox required, a real Chromium and the real Playwright
// MCP: they work, and none of them gets the page out of the scope. It needs what the
// tests of the pool need (browserpool_chromium_linux_test.go).
func TestPoolChromiumActsInsideScope(t *testing.T) {
	w := newPoolWorld(t)
	const shop, evil, blocked = "http://shop.example.com", "evil.example.com", "blocked.example.com"

	// Somebody else on this machine, whom only a direct connection reaches.
	var direct atomic.Int64
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			direct.Add(1)
			_ = c.Close()
		}
	}()
	page := func(body string) func(http.ResponseWriter, *http.Request) {
		return func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(rw, "<!doctype html><link rel=icon href='data:,'><title>shop</title><body>"+body)
		}
	}
	const say = `<p id=o>nothing</p><script>const say=t=>o.textContent+=' '+t+';'</script>`
	w.more = map[string]func(http.ResponseWriter, *http.Request){
		"/act": page(say + `
<button onclick="say('clicked')">Save</button>
<button onmouseenter="say('hovered')">Menu</button>
<label>Address <input id=address oninput="say('typed['+this.value+']')"></label>
<label>Colour <select onchange="say('chose['+this.value+']')"><option value=r>Red<option value="https://evil.example.com/option">Blue</select></label>
<div id=from draggable=true role=button aria-label=Parcel ondragstart="event.dataTransfer.setData('text/plain','p')">Parcel</div>
<div id=to role=button aria-label=Basket ondragover="event.preventDefault()" ondrop="event.preventDefault();say('dropped')">Basket</div>
<form action=/done><label>Page <input name=page></label><label>Agree <input type=checkbox name=agree></label><button>Send</button></form>
<a href=/next>Next</a> <a href=/next target=_blank>Beside</a> <button onclick="alert('hello');say('answered')">Ask</button>`),
		"/done": func(rw http.ResponseWriter, r *http.Request) {
			page(fmt.Sprintf("<p>form page[%s] agree[%s]</p>", r.URL.Query().Get("page"), r.URL.Query().Get("agree")))(rw, r)
		},
		"/next": page("<p>the next page</p>"),
		"/away": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "http://"+r.URL.Query().Get("to")+"/redirect", http.StatusFound)
		},
	}
	// Each way out, to a name outside, a blocked name and straight to an address.
	ways := map[string]string{
		"link":          `<a href="http://%[1]s/link">Go</a>`,
		"new tab":       `<a href="http://%[1]s/tab" target=_blank>Go</a>`,
		"form":          `<form method=post action="http://%[1]s/form"><input name=a value=b><button>Go</button></form>`,
		"redirect":      `<a href="/away?to=%[1]s">Go</a>`,
		"form redirect": `<form action="/away"><input type=hidden name=to value="%[1]s"><button>Go</button></form>`,
		"location":      `<button onclick="location='http://%[1]s/location'">Go</button>`,
		"window.open":   `<button onclick="window.open('http://%[1]s/open')">Go</button>`,
		"requests": `<button onclick="fetch('http://%[1]s/fetch',{mode:'no-cors'}).catch(()=>{});navigator.sendBeacon('http://%[1]s/beacon','x');
new Image().src='http://%[1]s/image';try{new WebSocket('ws://%[1]s/socket')}catch(e){}
const f=document.createElement('iframe');f.src='http://%[1]s/frame';document.body.append(f)">Go</button>`,
	}
	for name, body := range ways {
		for i, to := range []string{evil, blocked, tcp.Addr().String()} {
			w.more[fmt.Sprintf("/way-%s-%d", strings.ReplaceAll(name, " ", "-"), i)] = page(fmt.Sprintf(body, to))
		}
	}
	w.more["/file"] = page(`<a href="file:///etc/passwd">Go</a>`)

	p, _ := w.pool(t, 2, nil)
	r := w.run(t, p, w.task(t, "shop", []string{blocked}, "shop.example.com", blocked), 1)
	ref := func(name string) string {
		t.Helper()
		out := r.reads(name)
		m := regexp.MustCompile(`\\"` + name + `\\"[^\n]*?\[ref=(\w+)\]`).FindStringSubmatch(strings.ReplaceAll(out, `\n`, "\n"))
		if m == nil {
			t.Fatalf("no reference of %q in %s", name, out)
		}
		return m[1]
	}
	do := func(tool string, args map[string]any) {
		t.Helper()
		if out, bad := r.call(tool, args); bad {
			t.Errorf("%s %v: %s", tool, args, out)
		}
	}

	t.Run("the tools work", func(t *testing.T) {
		r.open(shop + "/act")
		do("browser_click", map[string]any{"target": ref("Save"), "element": "Save"})
		r.reads("clicked;")
		do("browser_hover", map[string]any{"target": ref("Menu")})
		r.reads("hovered;")
		do("browser_type", map[string]any{"target": ref("Address"), "text": "https://evil.example.com/typed"})
		r.reads("typed[https://evil.example.com/typed]")
		do("browser_select_option", map[string]any{"target": ref("Colour"), "values": []string{"https://evil.example.com/option"}})
		r.reads("chose[https://evil.example.com/option]")
		do("browser_drag", map[string]any{"startTarget": ref("Parcel"), "endTarget": ref("Basket")})
		r.reads("dropped;")
		do("browser_take_screenshot", map[string]any{"target": "#to", "scale": "css"})
		do("browser_fill_form", map[string]any{"fields": []map[string]any{
			{"target": ref("Page"), "name": "Page", "type": "textbox", "value": "https://evil.example.com/filled"},
			{"target": ref("Agree"), "name": "Agree", "type": "checkbox", "value": "true"}}})
		do("browser_click", map[string]any{"target": ref("Send")})
		r.reads("form page[https://evil.example.com/filled] agree[on]")
		r.open(shop + "/act")
		do("browser_type", map[string]any{"target": "input[name=page]", "text": "by enter", "submit": true})
		r.reads("form page[by enter]")
		r.open(shop + "/act")
		do("browser_click", map[string]any{"target": "a[href='/next']:not([target])"})
		r.reads("the next page")
		// The browser answers these clicks only after Playwright has dealt with the
		// new tab or the dialog.
		r.open(shop + "/act")
		do("browser_click", map[string]any{"target": ref("Ask")})
		do("browser_handle_dialog", map[string]any{"accept": true})
		r.reads("answered;")
		do("browser_click", map[string]any{"target": ref("Beside")})
		if out, _ := r.call("browser_tabs", map[string]any{"action": "list"}); !strings.Contains(out, "/next") {
			t.Errorf("no new tab: %s", out)
		}
		// The first tab is still the current one, behind the new one.
		do("browser_click", map[string]any{"target": ref("Save")})
		r.reads("clicked;")
	})

	t.Run("no way out", func(t *testing.T) {
		for _, name := range slices.Sorted(maps.Keys(ways)) {
			t.Run(name, func(t *testing.T) {
				for i := range 3 {
					path := fmt.Sprintf("/way-%s-%d", strings.ReplaceAll(name, " ", "-"), i)
					r.open(shop + path)
					// The click itself is allowed, where it leads to is not.
					do("browser_click", map[string]any{"target": "a,button"})
					if !w.reached("shop.example.com" + path) {
						t.Errorf("%s was not loaded", path)
					}
				}
			})
		}
		r.open(shop + "/file")
		_, _ = r.call("browser_click", map[string]any{"target": "a"})
		if out, _ := r.call("browser_snapshot", nil); strings.Contains(out, "root:") {
			t.Errorf("a link opened a file: %s", out)
		}
		if out, bad := r.call("browser_click", map[string]any{"target": "http://" + evil + "/"}); !bad || !strings.Contains(out, "navigation blocked") {
			t.Errorf("an address as the element: %s", out)
		}
		time.Sleep(time.Second)
		w.mu.Lock()
		for _, h := range w.hits {
			if !strings.HasPrefix(h, "shop.example.com/") {
				t.Errorf("%s was reached", h)
			}
		}
		w.mu.Unlock()
		if !w.reached("shop.example.com/away") {
			t.Error("no redirect was tried")
		}
		if n := direct.Load(); n > 0 {
			t.Errorf("%d direct connections", n)
		}
	})
}

// Two runs of one task: the second waits for the browser, gets it when the first one
// ends, and the first one can come back to it in the same way.
func TestPoolChromiumRunsTakeTurns(t *testing.T) {
	w := newPoolWorld(t)
	p, _ := w.pool(t, 2, func(c *sharedBrowserConfig) { c.CallWait = 2 * time.Second })
	id := w.task(t, "shop", nil, "shop.example.com")
	one, two := w.run(t, p, id, 1), w.run(t, p, id, 2)
	one.open("http://shop.example.com/")
	out, bad := two.call("browser_snapshot", nil)
	if !bad || !strings.Contains(out, "in use by another agent run") || !strings.Contains(out, "for less than a minute now") {
		t.Errorf("the second run: %s", out)
	}
	two.b.cfg.CallWait = 20 * time.Second
	time.AfterFunc(time.Second, func() { one.b.AgentDone(one.holder) })
	two.open("http://shop.example.com/")
	two.reads("welcome to shop.example.com")
	time.AfterFunc(time.Second, func() { two.b.AgentDone(two.holder) })
	one.open("http://shop.example.com/") // its connection was closed meanwhile
	one.reads("welcome to shop.example.com")
}

// A click that opens a file chooser does not end the work of its run: the chooser is
// cancelled, the run is told, and its next calls work. Another task notices nothing.
func TestPoolChromiumFileChooser(t *testing.T) {
	w := newPoolWorld(t)
	w.more = map[string]func(http.ResponseWriter, *http.Request){
		"/upload": func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(rw, `<!doctype html><link rel=icon href='data:,'><title>upload</title><body>
<p id=o>nothing</p><script>const say=t=>o.textContent+=' '+t+';'</script>
<input type=file id=one onchange="say('file')" oncancel="say('cancelled')"><input type=file id=many multiple onchange="say('file')">
<button id=choose onclick="many.click()">Choose</button> <button id=later onclick="setTimeout(()=>one.click(),1500)">Later</button>
<button id=save onclick="say('saved')">Save</button> <input id=name oninput="say('typed['+this.value+']')">`)
		},
	}
	p, _ := w.pool(t, 2, nil)
	r := w.run(t, p, w.task(t, "shop", nil, "shop.example.com"), 1)
	other := w.run(t, p, w.task(t, "portal", nil, "portal.example.com"), 1)
	r.open("http://shop.example.com/upload")
	other.open("http://portal.example.com/upload")
	works := func(r *poolRun, text string) {
		t.Helper()
		for _, c := range []struct {
			tool string
			args map[string]any
		}{
			{"browser_snapshot", nil},
			{"browser_click", map[string]any{"target": "#save"}},
			{"browser_type", map[string]any{"target": "#name", "text": text}},
			{"browser_press_key", map[string]any{"key": "End"}},
		} {
			if out, bad := r.call(c.tool, c.args); bad || strings.Contains(out, "file chooser") {
				t.Errorf("%s: %s", c.tool, out)
			}
		}
		if out := r.reads("typed[" + text + "]"); !strings.Contains(out, "saved;") || strings.Contains(out, "file;") {
			t.Errorf("the page: %s", out)
		}
	}
	for _, target := range []string{"#one", "#choose", "#one"} {
		if out, bad := r.call("browser_click", map[string]any{"target": target}); bad || !strings.Contains(out, browserNoUploadText) {
			t.Errorf("%s: %s", target, out)
		}
		works(r, "after "+target)
	}
	// One that opens between two calls is told with the next one.
	if out, bad := r.call("browser_click", map[string]any{"target": "#later"}); bad {
		t.Error(out)
	}
	time.Sleep(2 * time.Second)
	if out, bad := r.call("browser_snapshot", nil); bad || !strings.Contains(out, browserNoUploadText) {
		t.Errorf("after a late chooser: %s", out)
	}
	works(r, "later")
	works(other, "elsewhere")
	if r.tools["browser_file_upload"] != nil {
		t.Error("files can be uploaded")
	}
}
