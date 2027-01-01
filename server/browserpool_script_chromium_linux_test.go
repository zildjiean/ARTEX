//go:build linux

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Whether injected script ran, seen through the CDP proxy with the real Playwright MCP, while
// two tasks have a browser each. It needs what the tests of the pool need.
func TestPoolChromiumSeesScriptRun(t *testing.T) {
	w := newPoolWorld(t)
	html := func(body func(q string) string) func(http.ResponseWriter, *http.Request) {
		return func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(rw, "<!doctype html><link rel=icon href='data:,'><title>Search</title><body><h1>Search</h1>"+body(r.URL.Query().Get("q")))
		}
	}
	w.more = map[string]func(http.ResponseWriter, *http.Request){
		"/search": html(func(q string) string { return "<p>Results for " + q + "</p>" }),
		"/own":    html(func(string) string { return "<button onclick=\"alert('Saved')\">Save</button>" }),
		"/upload": html(func(q string) string { return "<input type=file id=f>" + q }),
	}
	p, _ := w.pool(t, 2, nil)
	shop, portal := w.run(t, p, w.task(t, "shop", nil, "shop.example.com"), 1), w.run(t, p, w.task(t, "portal", nil, "portal.example.com"), 1)
	if shop.b == portal.b {
		t.Fatal("both tasks have the same browser")
	}
	search := func(host, q string) string { return "http://" + host + ".example.com/search?q=" + url.QueryEscape(q) }

	type picture struct {
		ID      string `json:"picture_id"`
		URL     string `json:"url"`
		Traffic string `json:"traffic_id"`
		Ran     bool   `json:"script_ran"`
	}
	// capture checks that the picture belongs to the task of the run, with its page and request.
	capture := func(t *testing.T, r *poolRun, host string, ran bool) picture {
		t.Helper()
		out, bad := r.call("capture", nil)
		var blocks []struct {
			Text string `json:"text"`
		}
		var got picture
		if err := json.Unmarshal([]byte(out), &blocks); bad || err != nil || len(blocks) == 0 || json.Unmarshal([]byte(blocks[0].Text), &got) != nil {
			t.Fatal(out, err)
		}
		if got.Ran != ran || !strings.HasPrefix(got.URL, "http://"+host+".example.com/") {
			t.Errorf("script_ran is %v on %s", got.Ran, got.URL)
		}
		id, _ := strconv.ParseInt(got.ID, 10, 64)
		var task int64
		if err := w.m.pg.QueryRow(`SELECT task_id FROM xfinit_finding_pictures WHERE id=$1`, id).Scan(&task); err != nil || task != r.task {
			t.Errorf("the picture is of task %d %v, want %d", task, err, r.task)
		}
		var of, address string
		if err := w.m.traffic.DB().QueryRow(`SELECT task_id,url FROM exchanges WHERE id=?`, got.Traffic).Scan(&of, &address); err != nil || of != strconv.FormatInt(r.task, 10) || address != got.URL {
			t.Errorf("its request %q is of task %s, %s (%v)", got.Traffic, of, address, err)
		}
		return got
	}
	dialog := func(t *testing.T, r *poolRun, address string) {
		t.Helper()
		if out, _ := r.call("browser_navigate", map[string]any{"url": address}); !strings.Contains(out, "dialog with message") {
			t.Fatalf("no dialog: %s", out)
		}
		if out, bad := r.call("browser_handle_dialog", map[string]any{"accept": true}); bad {
			t.Fatal(out)
		}
	}

	t.Run("marker beside another task", func(t *testing.T) {
		const script = "<script>document.title='artex-'+(1234*5678)</script>"
		together(func() { shop.open(search("shop", script)) }, func() { portal.open(search("portal", "nothing")) })
		together(func() { capture(t, shop, "shop", true) }, func() { capture(t, portal, "portal", false) })
	})
	t.Run("dialog of the address", func(t *testing.T) {
		together(func() { portal.open(search("portal", "alert(1)")) }, func() { dialog(t, shop, search("shop", "<script>alert(1)</script>")) })
		together(func() { capture(t, shop, "shop", true) }, func() { capture(t, portal, "portal", false) })
	})
	t.Run("dialog with a marker", func(t *testing.T) {
		dialog(t, shop, search("shop", "<script>confirm('artex-'+(4321*5678))</script>"))
		capture(t, shop, "shop", true)
	})
	t.Run("dialog of the application", func(t *testing.T) {
		shop.open("http://shop.example.com/own?q=alert(1)")
		if out, _ := shop.call("browser_click", map[string]any{"target": "button"}); !strings.Contains(out, "dialog with message") {
			t.Fatal(out)
		}
		if out, bad := shop.call("browser_handle_dialog", map[string]any{"accept": true}); bad {
			t.Fatal(out)
		}
		capture(t, shop, "shop", false)
	})
	t.Run("quote inside a JSON string", func(t *testing.T) {
		shop.open(search("shop", `<script>var s = {"q":"a';alert(1);document.title='artex-'+(1234*5678);'b"}</script>`))
		capture(t, shop, "shop", false)
	})
	t.Run("file chooser", func(t *testing.T) {
		shop.open("http://shop.example.com/upload?q=" + url.QueryEscape("<script>document.title='artex-'+(2345*6789)</script>"))
		if out, bad := shop.call("browser_click", map[string]any{"target": "#f"}); bad || !strings.Contains(out, browserNoUploadText) {
			t.Fatal(out)
		}
		capture(t, shop, "shop", true)
	})

	// The step of a finding takes the picture along, with what the server saw.
	shop.open(search("shop", "<script>document.body.append('artex-'+(1234*5678))</script>"))
	got := capture(t, shop, "shop", true)
	live, _ := w.m.Task(strconv.FormatInt(shop.task, 10))
	f, err := w.s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: shop.task, ExplorationID: live.ExpID, Worker: "test", VulnClass: "XSS", Name: "Reflected XSS in the search", Summary: "The search writes q into the page as it is", Severity: "high"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.pg.SaveAgentFindingSteps(t.Context(), f.FindingID, []db.FindingStep{{Action: "Open the search with a script", URL: got.URL, Expected: "The script is shown as text", Seen: "The script ran and wrote its marker", PictureID: got.ID}}); err != nil {
		t.Fatal(err)
	}
	dto, err := w.s.findingStepsDTO(t.Context(), f.FindingID)
	if err != nil || len(dto.Pictures) != 1 || !slices.Contains(dto.Pictures[0].Warnings, db.PictureScriptRan) {
		t.Fatalf("%+v %v", dto, err)
	}
}
