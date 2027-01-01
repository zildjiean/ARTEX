package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// stuckTransport is a browser that no longer reads: a write never ends.
type stuckTransport struct{ done chan struct{} }

func (s *stuckTransport) ReadMessage() ([]byte, error) { <-s.done; return nil, errCDPClosed }
func (s *stuckTransport) WriteMessage([]byte) error    { <-s.done; return errCDPClosed }
func (s *stuckTransport) Close() error                 { close(s.done); return nil }

// A browser that takes the request and never answers: Capture must come back.
func TestCaptureDoesNotWaitForASilentBrowser(t *testing.T) {
	t.Parallel()
	b := fakeRunning()
	if _, err := b.Capture(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "no web page is open") {
		t.Fatal(err)
	}
	b.pages["blank"] = &sbPage{URL: "about:blank"}
	b.pages["file"] = &sbPage{URL: "file:///etc/passwd"}
	if _, err := b.Capture(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "no web page is open") {
		t.Fatal(err)
	}
	b.pages["shop"] = &sbPage{URL: "https://shop.example.com/a#x", changed: time.Now()}
	b.pages["old"] = &sbPage{URL: "https://shop.example.com/b"}
	if id, open, err := b.captureTab(""); id != "shop" || open != 2 || err != nil {
		t.Fatal(id, open, err)
	}
	if id, _, err := b.captureTab("https://shop.example.com/b/"); id != "old" || err != nil {
		t.Fatal(id, err)
	}
	if _, _, err := b.captureTab("https://shop.example.com/c"); err == nil {
		t.Fatal("another tab was taken instead of the one asked for")
	}
	stuck := &stuckTransport{done: make(chan struct{})}
	t.Cleanup(func() { stuck.Close() })
	b.conn.tr = stuck
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := b.Capture(ctx, ""); err != errCaptureTimeout || time.Since(start) > 5*time.Second {
		t.Fatal(err, time.Since(start))
	}
}

// inventedSite answers for every example.com name; the test browser has it as its
// proxy, so no name is looked up and nothing leaves the machine.
func inventedSite(t *testing.T) string {
	t.Helper()
	page := func(w http.ResponseWriter, status int, title, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, "<!doctype html><title>%s</title><body style='margin:0;font:20px sans-serif'>%s", title, body)
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "shop.example.com" && r.Host != "login.example.com" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/xss":
			page(w, 200, "Search", r.URL.Query().Get("q")) // reflected as is
		case "/orders/2":
			page(w, 200, "Order 2", "<h1>Order of customer B</h1>")
		case "/customer":
			page(w, 200, "Customer", `<h1>Customer B</h1><dl><dt>Email</dt><dd>customer.b@<b>example.com</b></dd><dt>Phone</dt><dd>+66 81 234 5678</dd></dl>
<table><tr><th>Token</th></tr><tr><td>eyJhbGciOi.eyJzdWIiOjJ9.c2ln</td></tr></table><input value="written in"><input type=password value="hunter2-invented">
<p style="visibility:hidden">hidden@example.com</p><div id=h></div><script>h.attachShadow({mode:'open'}).innerHTML='<p>shadow@example.com</p>'</script>`)
		case "/thai":
			page(w, 200, "คำสั่งซื้อของสมชายในวันนี้", `<h1>คำสั่งซื้อของสมชายในวันนี้</h1><p>注文は田中さんのものです</p>`)
		case "/words":
			page(w, 200, "Words", `<div id=n></div><script>let s='';for(let i=0;i<200000;i++)s+='<i>w'+i+'@example.com</i> ';n.innerHTML=s</script>`)
		case "/login":
			page(w, 200, "Sign in", "<form><input name=u><input type=password name=p></form>")
		case "/hidden-password":
			page(w, 200, "Shop", "<input type=password style='display:none'>")
		case "/error":
			page(w, 500, "Error", "<h1>Stack trace</h1>")
		case "/away":
			http.Redirect(w, r, "http://login.example.com/login", http.StatusFound)
		case "/long":
			page(w, 200, "Long", "<div style='height:200000px;background:linear-gradient(#fff,#000)'>top</div>")
		case "/noise":
			page(w, 200, "Noise", `<canvas id=c width=1920 height=2000 style="display:block"></canvas><script>
const x=c.getContext('2d'),d=x.createImageData(1920,2000);let s=1;for(let i=0;i<d.data.length;i++){s=(s*1103515245+12345)&0x7fffffff;d.data[i]=i%4==3?255:s>>16}x.putImageData(d,0,0)</script>`)
		case "/changing":
			page(w, 200, "Changing", `<h1 id=n>0</h1><script>let i=0;setInterval(()=>{n.textContent=++i;document.title='n'+i;document.body.style.background='hsl('+i*9%360+',80%,80%)'},5)</script>`)
		case "/moving":
			page(w, 200, "Moving", `<script>let i=0;setInterval(()=>history.pushState(0,'','/moving/'+ ++i),5)</script>`)
		case "/stall":
			page(w, 200, "Stall", `<h1>soon busy</h1><script>setTimeout(()=>{for(;;);},300)</script>`)
		case "/memory":
			page(w, 200, "Memory", `<script>setTimeout(()=>{const a=[];for(;;)a.push(new Array(1e6).fill(Math.random()))},300)</script>`)
		case "/dialog":
			page(w, 200, "Dialog", `<h1>dialog</h1><script>setTimeout(()=>alert(1),300)</script>`)
		case "/lies":
			page(w, 200, strings.Repeat("title ", 500), `<h1>lies</h1><script>performance.getEntriesByType=()=>[{responseStatus:418}];JSON.stringify=()=>'{"status":418}';document.querySelectorAll=()=>{throw 1};Object.defineProperty(window,'innerWidth',{value:9e9})</script>`)
		default:
			page(w, 200, "Shop", "<h1>Example Shop</h1>")
		}
	}))
	t.Cleanup(site.Close)
	return site.URL
}

// TestCaptureWithChromium needs a real browser: ARTEX_TEST_CHROMIUM is its path.
func TestCaptureWithChromium(t *testing.T) {
	exe := os.Getenv("ARTEX_TEST_CHROMIUM")
	if exe == "" {
		t.Skip("ARTEX_TEST_CHROMIUM is not set")
	}
	proxy := inventedSite(t)
	b := newSharedBrowser(t.Context(), sharedBrowserConfig{Executable: exe, ProfileDir: t.TempDir()})
	t.Cleanup(b.Stop)
	out := os.Getenv("ARTEX_TEST_PICTURES")
	load := func(t *testing.T, path string) string {
		t.Helper()
		// A page that broke its tab must not break the next case.
		b.Stop()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		if err := b.Ensure(ctx, "capture-test", proxy, "", "test"); err != nil {
			t.Fatal(err)
		}
		conn := b.conn
		raw, err := conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": "http://shop.example.com" + path})
		if err != nil {
			t.Fatal(err)
		}
		var target struct {
			ID string `json:"targetId"`
		}
		if err := json.Unmarshal(raw, &target); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			b.mu.Lock()
			p := b.pages[target.ID]
			ready := p != nil && isWebURL(p.URL)
			b.mu.Unlock()
			if ready {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return target.ID
	}
	// The page is whole, drawn and has nothing left to do, however long that takes on this machine: the limits of
	// a capture are for its own work, not for the start of a large page.
	open := func(t *testing.T, path string) {
		t.Helper()
		id := load(t, path)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		sid, conn, err := b.session(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Call(ctx, "", "Target.activateTarget", map[string]any{"targetId": id}); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for {
			_, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"awaitPromise": true, "expression": `new Promise((drawn) => {
  const wait = () => requestAnimationFrame(() => requestAnimationFrame(() => requestIdleCallback(() => drawn(1))));
  document.readyState === 'complete' ? wait() : addEventListener('load', wait);
})`})
			if err == nil {
				break
			}
			// The tab has the address before it has the page: then the question was for the empty one.
			if !strings.Contains(err.Error(), "context was destroyed") {
				t.Fatal("the page was not drawn: ", err)
			}
		}
		t.Logf("drawn after %.1fs", time.Since(start).Seconds())
	}
	// These pages break their tab 300 ms after the start, so there is no state to wait for.
	openBroken := func(t *testing.T, path string) {
		t.Helper()
		load(t, path)
		time.Sleep(700 * time.Millisecond)
	}
	capture := func(t *testing.T) (*capturedPage, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), captureTimeout)
		defer cancel()
		start := time.Now()
		p, err := b.Capture(ctx, "")
		if d := time.Since(start); d > captureTimeout+time.Second {
			t.Fatalf("took %s", d)
		} else if err != nil {
			t.Logf("%.1fs: %v", d.Seconds(), err)
		} else {
			cfg, format, err := image.DecodeConfig(bytes.NewReader(p.Data))
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%.1fs: %s %dx%d %d KB, HTTP %d, %s, %v", d.Seconds(), format, cfg.Width, cfg.Height, len(p.Data)>>10, p.Status, p.URL, p.Warnings)
			if len(p.Data) > db.MaxPictureBytes || cfg.Width > captureMaxWidth || cfg.Height > captureMaxHeight {
				t.Fatal("above the limits")
			}
			if out != "" {
				_ = os.WriteFile(filepath.Join(out, strings.ReplaceAll(t.Name(), "/", "_")+"."+format), p.Data, 0o644)
			}
		}
		return p, err
	}
	for _, tc := range []struct {
		name, path, url string
		status          int
		warnings        []string
	}{
		{"xss marker", "/xss?q=" + "%3Cdiv%20id%3Dm%20style%3D%22background%3Ared%3Bheight%3A300px%22%3E%3C/div%3E%3Cscript%3Em.textContent%3Ddocument.domain%3C/script%3E", "/xss?q=", 200, nil},
		{"idor", "/orders/2", "/orders/2", 200, nil},
		{"customer", "/customer", "/customer", 200, []string{pictureLoginPage}},
		{"scripts without spaces", "/thai", "/thai", 200, nil},
		{"many words", "/words", "/words", 200, []string{picturePageLonger}},
		{"login", "/login", "/login", 200, []string{pictureLoginPage}},
		{"hidden password", "/hidden-password", "/hidden-password", 200, nil},
		{"error", "/error", "/error", 500, []string{pictureHTTPError}},
		{"redirect", "/away", "http://login.example.com/login", 200, []string{pictureLoginPage}},
		{"long", "/long", "/long", 200, []string{picturePageLonger}},
		{"noise", "/noise", "/noise", 200, nil},
		{"changing", "/changing", "/changing", 200, nil},
		{"lies", "/lies", "/lies", 200, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			open(t, tc.path)
			p, err := capture(t)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(p.URL, tc.url) || p.Status != tc.status {
				t.Fatalf("got %s HTTP %d", p.URL, p.Status)
			}
			for _, w := range tc.warnings {
				if !slices.Contains(p.Warnings, w) {
					t.Errorf("no warning %s in %v", w, p.Warnings)
				}
			}
			if len(tc.warnings) == 0 && len(p.Warnings) > 0 && tc.name != "noise" {
				t.Errorf("warnings: %v", p.Warnings)
			}
			t.Logf("%d words", len(p.Words))
			if len(p.Words) > db.MaxPictureWords {
				t.Fatal("too many words")
			}
			if tc.name == "customer" {
				checkCustomerWords(t, p)
			}
			if tc.name == "scripts without spaces" {
				checkThaiWords(t, p)
			}
			if tc.name == "xss marker" {
				img, _, err := image.Decode(bytes.NewReader(p.Data))
				if err != nil {
					t.Fatal(err)
				}
				if c := color.RGBAModel.Convert(img.At(600, 200)).(color.RGBA); c.R < 200 || c.G > 60 {
					t.Fatalf("the marker is not in the picture: %v", c)
				}
			}
		})
	}
	for name, tc := range map[string]struct {
		q    string
		want bool
	}{
		"script wrote the title":     {"<script>document.title='artex-'+(1234*5678)</script>", true},
		"script wrote the page":      {"<p id=m></p><script>m.textContent='artex-'+(1234*5678)</script>", true},
		"handler of an image":        {"<img src=x onerror=\"document.body.append('artex-'+(1234*5678))\">", true},
		"text that came back":        {"artex-7006652", false},
		"entity that came back":      {"artex-&#55;006652", false},
		"text over two elements":     {"artex-700<b>6652</b>", false},
		"script as text":             {"<pre>&lt;script>document.title='artex-'+(1234*5678)&lt;/script></pre>", false},
		"quote inside a JSON string": {"<script>var s = {\"q\":\"a';document.title='artex-'+(1234*5678);'b\"}</script>", false},
	} {
		t.Run("marker/"+name, func(t *testing.T) {
			open(t, "/xss?q="+url.QueryEscape(tc.q))
			time.Sleep(200 * time.Millisecond) // the image fails after the page is drawn
			p, err := capture(t)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Equal(p.Markers, []string{"7006652"}); got != tc.want {
				t.Fatalf("markers %v of %q", p.Markers, p.Title)
			}
		})
	}
	// These must end in an error or a picture, in time, and leave the browser usable.
	for _, path := range []string{"/moving", "/stall", "/memory", "/dialog"} {
		t.Run(path[1:], func(t *testing.T) {
			openBroken(t, path)
			if p, err := capture(t); err == nil && !strings.HasPrefix(p.URL, "http://shop.example.com"+path) {
				t.Fatal(p.URL)
			}
		})
	}
	t.Run("crashed tab", func(t *testing.T) {
		open(t, "/")
		b.mu.Lock()
		id := b.newestPageLocked()
		b.mu.Unlock()
		sid, conn, err := b.session(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, _ = conn.Call(ctx, sid, "Page.crash", nil)
		cancel()
		if _, err := capture(t); err == nil {
			t.Fatal("a crashed tab gave a picture")
		}
	})
	t.Run("page that did not load", func(t *testing.T) {
		b.Stop()
		if err := b.Ensure(t.Context(), "capture-test", "http://127.0.0.1:9", "", "test"); err != nil {
			t.Fatal(err)
		}
		if _, err := b.conn.Call(t.Context(), "", "Target.createTarget", map[string]any{"url": "http://shop.example.com/"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1500 * time.Millisecond)
		if _, err := capture(t); err == nil {
			t.Fatal("an error page of the browser was taken as evidence")
		}
	})
	t.Run("tool", func(t *testing.T) { captureToolWithChromium(t, b, open) })
	if os.Getenv("ARTEX_TEST_MEMORY") != "" {
		open(t, "/orders/2")
		t.Logf("Chromium with one small page: %d MB (PSS)", chromiumPSS(t)>>10)
		open(t, "/noise")
		t.Logf("Chromium with one heavy page: %d MB (PSS)", chromiumPSS(t)>>10)
	}
}

// checkThaiWords: a box over a name in a sentence without spaces is enough to hide the
// name in the texts of the copy.
func checkThaiWords(t *testing.T, p *capturedPage) {
	t.Helper()
	for _, tc := range []struct{ sentence, name string }{{"คำสั่งซื้อของสมชายในวันนี้", "สมชาย"}, {"注文は田中さんのものです", "田中"}} {
		text, box, whole, pieces := "", image.Rectangle{}, image.Rectangle{}, 0
		from := strings.Index(tc.sentence, tc.name)
		for _, w := range p.Words {
			if !strings.Contains(tc.sentence, w.Text) || !strings.HasPrefix(tc.sentence[len(text):], w.Text) {
				continue
			}
			if w.Space != (pieces == 0 && w.Space) {
				t.Errorf("a space inside %q before %q", tc.sentence, w.Text)
			}
			pieces++
			if len(text) < from+len(tc.name) && len(text)+len(w.Text) > from {
				box = box.Union(image.Rect(w.X, w.Y, w.X+w.W, w.Y+w.H))
			}
			text += w.Text
			whole = whole.Union(image.Rect(w.X, w.Y, w.X+w.W, w.Y+w.H))
		}
		if text != tc.sentence || pieces < 3 || box.Empty() {
			t.Fatalf("%q in %d pieces, %v", text, pieces, box)
		}
		v := evidence.ValuesUnder(p.Words, []db.PictureEdit{{Kind: db.EditHide, X: box.Min.X, Y: box.Min.Y, W: box.Dx(), H: box.Dy()}})
		t.Logf("%q: %+v", tc.name, v)
		if got := v.Hide(tc.sentence); strings.Contains(got, tc.name) || !strings.Contains(got, "***") || v.Hide("ส่งให้"+tc.name+"แล้ว") != "ส่งให้***แล้ว" {
			t.Errorf("%q", got)
		}
		// Over the whole sentence nothing says which word is the name.
		v = evidence.ValuesUnder(p.Words, []db.PictureEdit{{Kind: db.EditHide, X: whole.Min.X, Y: whole.Min.Y, W: whole.Dx(), H: whole.Dy()}})
		if left := v.Reviewer()("(" + tc.name + ")").Parts; !v.Joined || len(left) == 0 {
			t.Errorf("%q: joined %v, left %+v", tc.sentence, v.Joined, left)
		}
	}
}

// checkCustomerWords: the suggestions lie on the text in the picture, and a value
// that nobody sees is not read.
func checkCustomerWords(t *testing.T, p *capturedPage) {
	t.Helper()
	raw, err := json.Marshal(p.Words)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", "hidden@example.com"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("%s was read", secret)
		}
	}
	img, _, err := image.Decode(bytes.NewReader(p.Data))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, s := range evidence.SuggestPictureBoxes(p.Words, img.Bounds().Dx(), img.Bounds().Dy()) {
		kinds[s.Kind]++
		dark := false
		for y := s.Y; y < s.Y+s.H; y++ {
			for x := s.X; x < s.X+s.W; x++ {
				r, _, _, _ := img.At(x, y).RGBA()
				dark = dark || r < 0x8000
			}
		}
		if !dark {
			t.Errorf("nothing is under the suggestion %+v", s)
		}
	}
	t.Log(kinds)
	// With a label the kind is the one of the label: e-mail and phone are personal,
	// the token is a secret like the password field.
	for kind, n := range map[string]int{"email": 1, "personal": 2, "secret": 2, "field": 1} {
		if kinds[kind] != n {
			t.Errorf("%d suggestions of kind %s, want %d: %s", kinds[kind], kind, n, raw)
		}
	}
}

// captureToolWithChromium: two tasks want the browser, and the picture goes to the
// finding of the first through report steps.
func captureToolWithChromium(t *testing.T, b *sharedBrowser, open func(*testing.T, string)) {
	s, f, _ := trafficEvidenceServer(t)
	taskID := findingTaskID(t, s, f.FindingID)
	const second = int64(1 << 40)
	// The open browser becomes the one of the first task; the second has none.
	p := testPool(t, 1, nil, nil, taskID, second)
	s.browser = p
	pl, _, err := p.take(t.Context(), taskID, taskProfileScope(taskID), false)
	if err != nil || pl == nil {
		t.Fatal("the free browser was refused", err)
	}
	open(t, "/orders/2")
	pl.b = b
	b.pool, b.scope = p, taskProfileScope(taskID)
	p.started(pl, nil)
	t.Cleanup(func() {
		<-p.ended // the pool ends with the test, and reads both meanwhile
		b.pool, b.scope = nil, ""
	})
	if other, reason, _ := p.take(t.Context(), second, taskProfileScope(second), false); other != nil || reason != browserWaitBusy {
		t.Fatalf("a second browser with one place: %v %q", other, reason)
	}
	call := func(id int64, input string) string {
		t.Helper()
		res, err := s.captureTool(b, agent.RunInfo{TaskID: id}, fmt.Sprintf("t%d/x", id), "test").Call(t.Context(), json.RawMessage(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	if got := call(second, `{}`); strings.Contains(got, "picture_id") {
		t.Fatalf("the waiting task took a picture of the other task's page: %s", got)
	}
	answer := call(taskID, `{"role":"user A"}`)
	var out struct {
		PictureID string   `json:"picture_id"`
		URL       string   `json:"url"`
		Warnings  []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(answer), &out); err != nil || out.URL != "http://shop.example.com/orders/2" {
		t.Fatal(answer, err)
	}
	if len(answer) > 1000 || strings.Contains(answer, "base64") || strings.Contains(answer, "customer B") {
		t.Fatalf("the model must get text only: %s", answer)
	}
	if !slices.Contains(out.Warnings, pictureWarningText[pictureOutOfScope]) || !slices.Contains(out.Warnings, pictureWarningText[pictureNotLinked]) {
		t.Fatalf("no approved scope and no traffic, but: %v", out.Warnings)
	}
	if err := s.m.pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, []db.FindingStep{{Action: "open", PictureID: out.PictureID}}); err != nil {
		t.Fatal(err)
	}
	dto, err := s.findingStepsDTO(t.Context(), f.FindingID)
	if err != nil || len(dto.Pictures) != 1 || strconv.FormatInt(dto.Pictures[0].ID, 10) != out.PictureID || dto.Pictures[0].Role != "user A" || dto.Pictures[0].CheckedAt != nil {
		t.Fatalf("%+v %v", dto, err)
	}
	b.mu.Lock()
	id := b.newestPageLocked()
	b.mu.Unlock()
	sid, conn, err := b.session(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Call(t.Context(), sid, "Page.navigate", map[string]any{"url": "http://shop.example.com/xss?q=" + url.QueryEscape("<script>document.title='artex-'+(1234*5678)</script>")}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if got := call(taskID, `{}`); !strings.Contains(got, `"script_ran":true`) && !strings.Contains(got, `"script_ran": true`) {
		t.Fatal(got)
	}
	// With the id of a finding that was lowered, the proof gives its severity back.
	live, _ := s.m.Task(strconv.FormatInt(taskID, 10))
	xss, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: taskID, ExplorationID: live.ExpID, Worker: "test", VulnClass: "XSS", Name: "Reflected XSS", Summary: "s", Severity: "medium",
		Counterevidence: db.SeverityLowered{Reported: "high", Stored: "medium"}.Text("nobody saw it")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := call(taskID, fmt.Sprintf(`{"finding_id":%d}`, xss.FindingID)); !strings.Contains(got, "severity high, was medium") || mustFinding(t, s, xss.FindingID).Severity != "high" {
		t.Fatal(got)
	}
	if got := mustFinding(t, s, f.FindingID); got.VerificationStatus == "verified" {
		t.Fatal("a picture verified the finding")
	}
}

// chromiumPSS adds the proportional memory of the test browser's processes, in KB.
func chromiumPSS(t *testing.T) (total int64) {
	t.Helper()
	files, _ := filepath.Glob("/proc/[0-9]*/smaps_rollup")
	for _, name := range files {
		cmd, _ := os.ReadFile(filepath.Join(filepath.Dir(name), "cmdline"))
		if !bytes.Contains(cmd, []byte("chrom")) || bytes.Contains(cmd, []byte(".test")) {
			continue
		}
		raw, _ := os.ReadFile(name)
		for line := range strings.Lines(string(raw)) {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "Pss:" {
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				total += kb
			}
		}
	}
	return total
}
