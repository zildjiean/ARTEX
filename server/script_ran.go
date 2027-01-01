package server

import (
	"context"
	"encoding/json"
	"html"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Did injected script run on the page of a picture? The server answers that from what it
// sees itself, and an XSS above Medium rests on the answer (agent/finding_xss_rule.go):
//
//   - The title or the text of the page has "artex-" and a number that nobody sent: it is
//     in neither the address, nor the source of the page, nor a request or an answer of
//     the task. Only a script can have worked it out.
//   - Or a dialog opened on the page with such a marker, or with what the address says in
//     alert(...), confirm(...) or prompt(...).
//
// A tool that runs script for the agent can make all of this, so after one the answer is no
// until the page is loaded again. docs/FINDING-PICTURES.md lists what stays a matter of trust.

var (
	scriptMarkerRe = regexp.MustCompile(`\bartex-(\d{5,20})\b`)
	scriptDialogRe = regexp.MustCompile(`(?m)^- \["(?:alert|confirm|prompt)" dialog with message "(.*)"\]: can be handled by `)
	scriptCallRe   = regexp.MustCompile("(?i)\\b(?:alert|confirm|prompt)\\s*[(`]([^)`]*)[)`]")
	htmlTagRe      = regexp.MustCompile(`<[^>]*>`)
)

// scriptMarkerRows are the newest requests of a task that are searched for a marker.
const scriptMarkerRows = 500

// --- what the browser tools did ---

const (
	maxScriptTasks   = 256
	maxScriptDialogs = 50
)

type scriptDialog struct {
	at      time.Time
	message string
}

type scriptTask struct {
	dialogs  []scriptDialog
	ownAt    time.Time // the last time a tool ran script of the agent
	ownStays bool      // script or a route that comes back on each page
	typed    map[string]bool
	used     time.Time
}

// scriptLog is kept in memory: after a restart the browser is a new one too.
type scriptLog struct {
	mu    sync.Mutex
	tasks map[int64]*scriptTask
}

var browserScripts = scriptLog{tasks: map[int64]*scriptTask{}}

// note records one call of a browser tool after it ended.
func (l *scriptLog) note(task int64, tool string, in json.RawMessage, out string) {
	own, stays := false, false
	switch sharedBrowserToolBaseName(tool) {
	case "browser_evaluate", "evaluate_js":
		own = true
	case "browser_add_init_script", "browser_route":
		own, stays = true, true
	case "browser_navigate":
		var v struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(in, &v)
		own = strings.HasPrefix(strings.ToLower(strings.TrimSpace(v.URL)), "javascript:")
	}
	markers := scriptMarkerRe.FindAllStringSubmatch(string(in), 20)
	dialogs := scriptDialogRe.FindAllStringSubmatch(out, 10)
	if !own && len(markers) == 0 && len(dialogs) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.tasks[task]
	if t == nil {
		if len(l.tasks) >= maxScriptTasks {
			oldest := int64(-1)
			for id, other := range l.tasks {
				if oldest < 0 || other.used.Before(l.tasks[oldest].used) {
					oldest = id
				}
			}
			delete(l.tasks, oldest)
		}
		t = &scriptTask{typed: map[string]bool{}}
		l.tasks[task] = t
	}
	now := time.Now()
	t.used = now
	if own {
		t.ownAt, t.ownStays = now, t.ownStays || stays
		return // what it opened is the agent's, not the page's
	}
	for _, m := range markers {
		if len(t.typed) < 1000 {
			t.typed[m[1]] = true
		}
	}
	for _, d := range dialogs {
		t.dialogs = append(t.dialogs, scriptDialog{now, d[1]})
	}
	if n := len(t.dialogs) - maxScriptDialogs; n > 0 {
		t.dialogs = slices.Clone(t.dialogs[n:])
	}
}

// since returns the dialogs of a page and the numbers the agent typed. own is true when script
// of the agent ran on it.
func (l *scriptLog) since(task int64, start time.Time) (dialogs []string, typed func(string) bool, own bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	known := map[string]bool{}
	t := l.tasks[task]
	if t == nil {
		return nil, func(string) bool { return false }, false
	}
	for n := range t.typed {
		known[n] = true
	}
	for _, d := range t.dialogs {
		if !d.at.Before(start) {
			dialogs = append(dialogs, d.message)
		}
	}
	return dialogs, func(n string) bool { return known[n] }, t.ownStays || !t.ownAt.Before(start)
}

// --- what the page shows ---

// markerProbe reads each text on its own: joined, the text of the next element would become part
// of the number. It runs in the isolated world.
const markerProbe = `(() => {
  const found = new Set(), read = (s) => { for (const m of String(s).match(/\bartex-\d{5,20}\b/g) || []) if (found.size < 20) found.add(m); };
  read(document.title || '');
  const texts = document.createTreeWalker(document.body || document.createElement('p'), NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) if (texts.currentNode.data.includes('artex-')) read(texts.currentNode.data);
  return [...found].join(' ');
})()`

// pageMarkers returns the numbers behind "artex-" in the title and the text of the page that
// its address and its source do not have. Nothing when the source cannot be read.
func pageMarkers(ctx context.Context, conn *cdpConn, sid, frameID, address string, world int64) []string {
	mctx, cancel := context.WithTimeout(ctx, captureWordsTimeout)
	defer cancel()
	raw, err := conn.Call(mctx, sid, "Runtime.evaluate", map[string]any{
		"expression": markerProbe,
		"contextId":  world, "returnByValue": true,
	})
	if err != nil {
		return nil
	}
	var result struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return nil
	}
	found := markerNumbers(result.Result.Value)
	if len(found) == 0 {
		return nil
	}
	if _, err := conn.Call(mctx, sid, "Page.enable", nil); err != nil {
		return nil
	}
	tree, err := conn.Call(mctx, sid, "Page.getFrameTree", nil)
	if err != nil {
		return nil
	}
	var frame struct {
		FrameTree struct {
			Frame struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			} `json:"frame"`
		} `json:"frameTree"`
	}
	if json.Unmarshal(tree, &frame) != nil || frame.FrameTree.Frame.ID != frameID {
		return nil
	}
	raw, err = conn.Call(mctx, sid, "Page.getResourceContent", map[string]any{"frameId": frameID, "url": frame.FrameTree.Frame.URL})
	if err != nil {
		return nil
	}
	var source struct {
		Content string `json:"content"`
		Base64  bool   `json:"base64Encoded"`
	}
	if json.Unmarshal(raw, &source) != nil || source.Base64 || source.Content == "" {
		return nil
	}
	return unsentNumbers(found, address, source.Content)
}

func markerNumbers(s string) (out []string) {
	for _, m := range scriptMarkerRe.FindAllStringSubmatch(s, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// unsentNumbers leaves out the numbers that the address or the source has, in any writing
// that a page turns into the same text.
func unsentNumbers(numbers []string, address, source string) []string {
	known := []string{decodedAddress(address), source, html.UnescapeString(source), html.UnescapeString(htmlTagRe.ReplaceAllString(source, ""))}
	return slices.DeleteFunc(slices.Clone(numbers), func(n string) bool {
		return slices.ContainsFunc(known, func(s string) bool { return strings.Contains(s, n) })
	})
}

// decodedAddress is the address as it is and decoded up to three times.
func decodedAddress(raw string) string {
	out := raw
	for range 3 {
		next, err := url.PathUnescape(strings.ReplaceAll(raw, "+", " "))
		if err != nil || next == raw {
			break
		}
		raw = next
		out += "\n" + raw
	}
	return out
}

// dialogOfAddress reports a dialog that says what the address tells it to say.
func dialogOfAddress(message, address string) bool {
	u, err := url.Parse(address)
	if err != nil || message == "" {
		return false
	}
	for _, m := range scriptCallRe.FindAllStringSubmatch(decodedAddress(address), -1) {
		switch said := strings.TrimSpace(m[1]); said {
		case "document.domain", "location.hostname":
			if message == u.Hostname() {
				return true
			}
		case "origin", "window.origin", "location.origin", "document.location.origin":
			if message == u.Scheme+"://"+u.Host {
				return true
			}
		default:
			if strings.Trim(said, "'\"` /\\") == message {
				return true
			}
		}
	}
	return false
}

// scriptRan is the answer for a picture that was just taken.
func (s *Server) scriptRan(ctx context.Context, taskID int64, page *capturedPage) bool {
	dialogs, typed, own := browserScripts.since(taskID, page.Started)
	if own {
		return false
	}
	numbers := slices.Clone(page.Markers)
	for _, message := range dialogs {
		if dialogOfAddress(message, page.URL) {
			return true
		}
		numbers = append(numbers, unsentNumbers(markerNumbers(message), page.URL, "")...)
	}
	return slices.ContainsFunc(numbers, func(n string) bool { return !typed(n) && !s.taskSent(ctx, taskID, n) })
}

// taskSent reports that the recorded traffic of the task has a number in an address or a body.
// When that cannot be read the answer is yes: then nothing shows that a script made it.
func (s *Server) taskSent(ctx context.Context, taskID int64, number string) bool {
	if s.m.traffic == nil || s.m.traffic.DB() == nil {
		return false
	}
	var found bool
	err := s.m.traffic.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM (SELECT id,url FROM exchanges WHERE task_id=? ORDER BY ts DESC, rowid DESC LIMIT ?) e
LEFT JOIN `+traffic.BodiesSQL+` b ON b.id=e.id
WHERE instr(e.url,?)>0 OR instr(CAST(b.req_body AS TEXT),?)>0 OR instr(CAST(b.resp_body AS TEXT),?)>0)`,
		strconv.FormatInt(taskID, 10), scriptMarkerRows, number, number, number).Scan(&found)
	if err != nil {
		log.Printf("[pictures] look for a marker in the traffic of task %d: %v", taskID, err)
		return true
	}
	return found
}

// --- what the finding page says ---

// severityLimitRe reads the line that the server wrote when it lowered an XSS.
var severityLimitRe = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(agent.SeverityRemark) + `reported as (high|critical), stored as (\w+)`)

// severityLimitDTO says on the finding page why the severity is lower than reported.
type severityLimitDTO struct {
	Reported   string `json:"reported"`
	ScriptRan  bool   `json:"script_ran"`  // a picture shows it by now: a person can raise the severity
	BrowserOff bool   `json:"browser_off"` // the task cannot show it in the browser
}

// severityLimit is nil once a person changed the severity.
func severityLimit(f *db.DBFinding, pictures []db.FindingPicture, browserOff bool) *severityLimitDTO {
	m := severityLimitRe.FindStringSubmatch(f.Counterevidence)
	if m == nil || db.NormalizeSeverity(f.Severity) != m[2] {
		return nil
	}
	return &severityLimitDTO{m[1], slices.ContainsFunc(pictures, func(p db.FindingPicture) bool { return slices.Contains(p.Warnings, db.PictureScriptRan) }), browserOff}
}
