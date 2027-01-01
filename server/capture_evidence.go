package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// capture_evidence: the server takes a picture of the page that is open in the
// shared browser, over its own DevTools connection. No request goes to the target
// and no model sees the picture (docs/FINDING-PICTURES.md).

const (
	captureEvidenceTool = "capture_evidence"
	captureTimeout      = 20 * time.Second
	capturePageTimeout  = 4 * time.Second
	captureShotTimeout  = 10 * time.Second
	captureWordsTimeout = 2 * time.Second
	// captureEvidenceNote is on browser_navigate, which every run that uses the browser
	// loads: the names of deferred tools alone do not say when to call this one.
	captureEvidenceNote = "\nWhen a page shows the proof of a finding, call capture_evidence (exactly this name) before you leave it."
	// The part of the window that is taken: the size of one answer on the DevTools
	// connection, which has no limit of its own, depends on it.
	captureMaxWidth  = 1920
	captureMaxHeight = 2000
)

// Warnings of a picture. They are codes; the finding page has the texts.
const (
	pictureOutOfScope    = "out_of_scope"
	pictureHTTPError     = "http_error"
	pictureUnknownStatus = "status_unknown"
	pictureLoginPage     = "login_page"
	pictureHumanCheck    = "human_check"
	picturePageLonger    = "page_longer"
	pictureNotLinked     = "not_linked"
	pictureRequestGone   = "request_gone"
	pictureOtherHost     = "other_host"
)

// pictureWarningText is what the agent reads.
var pictureWarningText = map[string]string{
	pictureOutOfScope:    "the address is outside the approved scope",
	pictureHTTPError:     "the page is an HTTP error",
	pictureUnknownStatus: "the browser reports no HTTP status",
	pictureLoginPage:     "the page has a password field, it may be a login page",
	pictureHumanCheck:    "the page shows a human check",
	picturePageLonger:    "the page is longer than the picture; scroll to the proof and capture again if it is not in view",
	pictureNotLinked:     "no recorded request fits this page",
	pictureRequestGone:   "the recorded request of this page was deleted meanwhile, so it cannot be bound: send it again",
}

// capturedPage is one picture and what the browser says about the page.
type capturedPage struct {
	Data     []byte
	URL      string
	Title    string
	Status   int
	Started  time.Time // start of the navigation
	Warnings []string
	Markers  []string         // "artex-" numbers that only a script can have made (script_ran.go)
	Words    []db.PictureWord // for the picture window only, never for the agent
}

var errCaptureTimeout = errors.New("the page did not answer in time, so there is no picture. If a dialog is open, close it and show the proof with a visible marker on the page")

// Capture takes the visible part of an open tab. wantURL picks the tab when several
// are open; without it the tab that changed last is taken. Nothing here waits longer
// than ctx, also when the browser no longer reads its connection.
func (b *sharedBrowser) Capture(ctx context.Context, wantURL string) (*capturedPage, error) {
	type answer struct {
		page *capturedPage
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		page, err := b.capture(ctx, wantURL)
		done <- answer{page, err}
	}()
	select {
	case a := <-done:
		if errors.Is(a.err, context.DeadlineExceeded) {
			a.err = errCaptureTimeout
		}
		return a.page, a.err
	case <-ctx.Done():
		return nil, errCaptureTimeout
	}
}

// captureTab returns the tab to take and the number of tabs that show a page.
func (b *sharedBrowser) captureTab(wantURL string) (string, int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return "", 0, errors.New("the shared browser is not running")
	}
	best, open, exact := "", 0, false
	for id, p := range b.pages {
		if !isWebURL(p.URL) {
			continue
		}
		open++
		if wantURL != "" && !sameAddress(p.URL, wantURL) {
			continue
		}
		same := p.URL == wantURL
		if best == "" || same && !exact || same == exact && p.changed.After(b.pages[best].changed) {
			best, exact = id, same
		}
	}
	if best == "" && wantURL != "" && open > 0 {
		return "", open, errors.New("no open tab has this address. Without url you get the tab that changed last; the answer says its address")
	}
	if best == "" {
		return "", 0, errors.New("no web page is open in the browser")
	}
	return best, open, nil
}

func isWebURL(raw string) bool {
	return strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
}

func withoutFragment(raw string) string {
	raw, _, _ = strings.Cut(raw, "#")
	return raw
}

func sameAddress(a, b string) bool {
	return plainAddress(a) == plainAddress(b)
}

// plainAddress writes an address in one way: a browser encodes signs that an agent
// writes as they are (%27 for a quote). Signs that divide an address, and the host,
// stay as they are, because encoded they mean something else.
func plainAddress(raw string) string {
	raw = strings.TrimSuffix(withoutFragment(raw), "/")
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw
	}
	end := strings.IndexAny(rest, "/?\\")
	if end < 0 {
		return raw
	}
	out := []byte(scheme + "://" + rest[:end])
	for i := end; i < len(rest); i++ {
		c, encoded := rest[i], false
		if c == '%' && i+2 < len(rest) {
			if v, err := strconv.ParseUint(rest[i+1:i+3], 16, 8); err == nil {
				c, encoded = byte(v), true
				i += 2
			}
		}
		letter := c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if letter || !encoded && strings.IndexByte("/\\?#&=+;%", c) >= 0 {
			out = append(out, c)
		} else {
			out = fmt.Appendf(out, "%%%02X", c)
		}
	}
	return string(out)
}

// capturePageProbe runs in an isolated world: scripts of the page cannot change
// what performance or document answer there. The page still chooses its title and
// what it shows.
const capturePageProbe = `(() => {
  const nav = performance.getEntriesByType('navigation')[0];
  const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden'; };
  const el = document.documentElement;
  return JSON.stringify({
    title: String(document.title || '').slice(0, 500),
    status: nav && nav.responseStatus || 0,
    start: performance.timeOrigin,
    width: innerWidth, height: innerHeight,
    page: el ? el.scrollHeight || 0 : 0,
    password: [...document.querySelectorAll('input[type=password]')].slice(0, 50).some(vis),
  });
})()`

func (b *sharedBrowser) capture(ctx context.Context, wantURL string) (*capturedPage, error) {
	id, open, err := b.captureTab(wantURL)
	if err != nil {
		return nil, err
	}
	sid, conn, err := b.session(ctx, id)
	if err != nil {
		return nil, err
	}
	if open > 1 {
		// A tab in the background may not draw.
		if _, err := conn.Call(ctx, "", "Target.activateTarget", map[string]any{"targetId": id}); err != nil {
			return nil, err
		}
	}
	for try := 0; ; try++ {
		page, moved, err := captureOnce(ctx, conn, sid, id)
		if err != nil {
			return nil, err
		}
		if !moved {
			if kind := b.inspectTab(ctx, id, page.URL); kind != "" {
				page.Warnings = append(page.Warnings, pictureHumanCheck)
			}
			return page, nil
		}
		if try == 1 {
			return nil, errors.New("the tab went to another address while the picture was taken; wait until it stays and capture again")
		}
	}
}

// captureOnce reads the address before and after the picture; moved means that they
// differ and the picture cannot be trusted to show either.
func captureOnce(ctx context.Context, conn *cdpConn, sid, targetID string) (page *capturedPage, moved bool, err error) {
	before, err := targetURL(ctx, conn, targetID)
	if err != nil {
		return nil, false, err
	}
	if !isWebURL(before) {
		return nil, false, errors.New("no web page is open in the browser")
	}
	page = &capturedPage{URL: before}

	pctx, cancel := context.WithTimeout(ctx, capturePageTimeout)
	defer cancel()
	raw, err := conn.Call(pctx, sid, "Page.getFrameTree", nil)
	if err != nil {
		return nil, false, err
	}
	var tree struct {
		FrameTree struct {
			Frame struct {
				ID             string `json:"id"`
				UnreachableURL string `json:"unreachableUrl"`
			} `json:"frame"`
		} `json:"frameTree"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil {
		return nil, false, err
	}
	if tree.FrameTree.Frame.UnreachableURL != "" {
		return nil, false, errors.New("the page did not load (blocked or not reachable), so there is nothing to take")
	}
	raw, err = conn.Call(pctx, sid, "Page.createIsolatedWorld", map[string]any{"frameId": tree.FrameTree.Frame.ID, "worldName": "artex-capture"})
	if err != nil {
		return nil, false, err
	}
	var world struct {
		ID int64 `json:"executionContextId"`
	}
	if err := json.Unmarshal(raw, &world); err != nil {
		return nil, false, err
	}
	raw, err = conn.Call(pctx, sid, "Runtime.evaluate", map[string]any{"expression": capturePageProbe, "contextId": world.ID, "returnByValue": true})
	if err != nil {
		return nil, false, err
	}
	var result struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	var info struct {
		Title    string  `json:"title"`
		Status   int     `json:"status"`
		Start    float64 `json:"start"`
		Width    float64 `json:"width"`
		Height   float64 `json:"height"`
		Page     float64 `json:"page"`
		Password bool    `json:"password"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal([]byte(result.Result.Value), &info); err != nil {
		return nil, false, errors.New("the page could not be read")
	}
	if info.Width < 1 || info.Height < 1 {
		return nil, false, errors.New("the browser window has no size")
	}
	page.Title, page.Status, page.Started = info.Title, info.Status, time.UnixMilli(int64(info.Start))
	switch {
	case info.Status == 0:
		page.Warnings = append(page.Warnings, pictureUnknownStatus)
	case info.Status >= 400:
		page.Warnings = append(page.Warnings, pictureHTTPError)
	}
	if info.Password {
		page.Warnings = append(page.Warnings, pictureLoginPage)
	}
	width, height := min(info.Width, captureMaxWidth), min(info.Height, captureMaxHeight)
	if info.Page > height+20 {
		page.Warnings = append(page.Warnings, picturePageLonger)
	}
	if page.Data, err = screenshot(ctx, conn, sid, width, height); err != nil {
		return nil, false, err
	}
	page.Markers = pageMarkers(ctx, conn, sid, tree.FrameTree.Frame.ID, before, world.ID)
	page.Words = pageWords(ctx, conn, sid, world.ID, width, page.Data)
	after, err := targetURL(ctx, conn, targetID)
	if err != nil {
		return nil, false, err
	}
	return page, withoutFragment(after) != withoutFragment(before), nil
}

// targetURL asks the browser process, not the page, for the address of a tab.
func targetURL(ctx context.Context, conn *cdpConn, targetID string) (string, error) {
	raw, err := conn.Call(ctx, "", "Target.getTargetInfo", map[string]any{"targetId": targetID})
	if err != nil {
		return "", err
	}
	var r struct {
		TargetInfo cdpTargetInfo `json:"targetInfo"`
	}
	return r.TargetInfo.URL, errors.Join(json.Unmarshal(raw, &r), nil)
}

// screenshot takes the top left width x height of what is in view. A picture above
// the limit is taken again as JPEG.
func screenshot(ctx context.Context, conn *cdpConn, sid string, width, height float64) ([]byte, error) {
	sctx, cancel := context.WithTimeout(ctx, captureShotTimeout)
	defer cancel()
	raw, err := conn.Call(sctx, sid, "Page.getLayoutMetrics", nil)
	if err != nil {
		return nil, err
	}
	var m struct {
		View struct {
			X float64 `json:"pageX"`
			Y float64 `json:"pageY"`
		} `json:"cssVisualViewport"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	params := map[string]any{"format": "png", "clip": map[string]any{"x": m.View.X, "y": m.View.Y, "width": width, "height": height, "scale": 1}}
	for {
		raw, err := conn.Call(sctx, sid, "Page.captureScreenshot", params)
		if err != nil {
			return nil, err
		}
		var shot struct {
			Data string `json:"data"`
		}
		if err := json.Unmarshal(raw, &shot); err != nil {
			return nil, err
		}
		data, err := base64.StdEncoding.DecodeString(shot.Data)
		if err != nil || len(data) == 0 {
			return nil, errors.New("the browser gave no picture")
		}
		if len(data) <= db.MaxPictureBytes || params["format"] == "jpeg" {
			return data, nil
		}
		params["format"], params["quality"] = "jpeg", 80
	}
}

// captureTool is given to a run together with the tools of the shared browser.
func (s *Server) captureTool(b *sharedBrowser, ri agent.RunInfo, holder, label string) actool.CoreTool {
	prop := func(kind, text string) map[string]any { return map[string]any{"type": kind, "description": text} }
	return actool.Build(actool.Spec{
		Name: captureEvidenceTool,
		Description: "Take a picture of the page open in the browser now, as evidence for a finding. Call it when the page shows the proof: XSS, IDOR, open admin or debug page, directory listing, default login, open redirect, clickjacking. " +
			"It opens nothing and sends no request. You get a picture_id, not the picture: put it in the matching step of report_finding. A step that needs no picture can say why in no_picture. " +
			"XSS above Medium needs script_ran true in the answer: let the script write the result of a sum behind \"artex-\", such as document.title='artex-'+(1234*5678), and load the page without browser_evaluate after it. A picture does not verify a finding; bind traffic as before.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"url":        prop("string", "address of the tab, only when several are open"),
			"role":       prop("string", "account the page is signed in as, e.g. user A"),
			"finding_id": prop("integer", "only for a finding that is saved already"),
		}},
		Run: func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				URL       string `json:"url"`
				Role      string `json:"role"`
				FindingID int64  `json:"finding_id"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf("invalid input: " + err.Error()), nil
				}
			}
			// Reading only: a CAPTCHA page may be taken too, with a warning.
			if refusal := b.MayCall(ctx, ri.TaskID, holder, label, "browser_take_screenshot"); refusal != "" {
				return actool.Errorf(refusal), nil
			}
			p, err := s.captureForTask(ctx, b, ri.TaskID, in.FindingID, strings.TrimSpace(in.URL), in.Role)
			if err != nil {
				return actool.Errorf("no picture: " + err.Error()), nil
			}
			checks := []string{}
			ran := false
			for _, w := range p.Warnings {
				if w == db.PictureScriptRan {
					ran = true
					continue
				}
				checks = append(checks, pictureWarningText[w])
			}
			answer := map[string]any{"picture_id": strconv.FormatInt(p.ID, 10), "url": p.URL, "title": p.Title, "http_status": p.HTTPStatus, "traffic_id": p.TrafficID, "script_ran": ran, "warnings": checks}
			if in.FindingID > 0 && ran {
				if said := agent.RaiseProven(ctx, s.m.pg, ri.TaskID); len(said) > 0 {
					answer["severity_check"] = strings.Join(said, " ")
				}
			}
			return jsonResult(answer)
		},
	})
}

func (s *Server) captureForTask(ctx context.Context, b *sharedBrowser, taskID, findingID int64, wantURL, role string) (*db.FindingPicture, error) {
	store := s.evidenceStore()
	p := db.FindingPicture{TaskID: &taskID, Source: db.PictureByServer, Role: role}
	if findingID > 0 {
		p.FindingID = &findingID
	}
	if err := store.PictureRoom(ctx, p.TaskID, p.FindingID); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, captureTimeout)
	defer cancel()
	page, err := b.Capture(cctx, wantURL)
	if err != nil {
		return nil, err
	}
	// The browser may have gone to another task while the page answered.
	if refusal := b.TaskGate(ctx, taskID); refusal != "" {
		return nil, errors.New(refusal)
	}
	p.URL, p.Title, p.HTTPStatus, p.Warnings = withoutUserinfo(page.URL), page.Title, page.Status, page.Warnings
	if u, err := url.Parse(page.URL); err != nil || !s.m.browserTaskScopeAllowsHost(ctx, strconv.FormatInt(taskID, 10), u.Hostname()) {
		p.Warnings = append(p.Warnings, pictureOutOfScope)
	}
	if p.TrafficID = s.pictureTraffic(ctx, taskID, page); p.TrafficID == "" {
		p.Warnings = append(p.Warnings, pictureNotLinked)
	}
	if s.scriptRan(ctx, taskID, page) {
		p.Warnings = append(p.Warnings, db.PictureScriptRan)
	}
	saved, err := store.SavePictureWithPage(ctx, p, page.Data, page.Words)
	if err == nil && s.requestGone(ctx, saved.TrafficID) {
		saved.Warnings = append(saved.Warnings, pictureRequestGone)
	}
	return saved, err
}

// requestGone reports that the traffic has no such request any more: the clean-up can
// delete it before the picture or step that names it is stored. From then on it stays.
func (s *Server) requestGone(ctx context.Context, id string) bool {
	if id == "" {
		return false
	}
	there, err := s.requestExists(ctx, id)
	if err != nil {
		log.Printf("[pictures] look up the request of a picture or step: %v", err)
	}
	return err == nil && !there
}

// requestExists says true when no traffic is recorded: then nothing is known.
func (s *Server) requestExists(ctx context.Context, id string) (bool, error) {
	if s.m.traffic == nil || s.m.traffic.DB() == nil {
		return true, nil
	}
	return s.m.traffic.ExchangeExists(ctx, id)
}

func withoutUserinfo(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}

// pictureTraffic finds the recorded request of the page: same task, address and
// status, sent since the navigation began. Requests with different methods, or
// none, give no link: it is never guessed.
func (s *Server) pictureTraffic(ctx context.Context, taskID int64, page *capturedPage) string {
	if s.m.traffic == nil || s.m.traffic.DB() == nil || page.Status == 0 {
		return ""
	}
	for try := 0; ; try++ {
		id, err := s.findPictureTraffic(ctx, taskID, page)
		if err != nil {
			log.Printf("[pictures] look up the traffic of a picture of task %d: %v", taskID, err)
			return ""
		}
		if id != "" || try == 3 {
			return id
		}
		select { // the exchange is recorded shortly after the page has it
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
			return ""
		}
	}
}

func (s *Server) findPictureTraffic(ctx context.Context, taskID int64, page *capturedPage) (string, error) {
	rows, err := s.m.traffic.DB().QueryContext(ctx, `SELECT id,method FROM exchanges
WHERE task_id=? AND ts>=? AND url=? AND status=? AND incomplete=0 ORDER BY ts DESC, rowid DESC LIMIT 50`,
		strconv.FormatInt(taskID, 10), page.Started.Unix()-2, withoutFragment(page.URL), page.Status)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	found, method := "", ""
	for rows.Next() {
		var id, m string
		if err := rows.Scan(&id, &m); err != nil {
			return "", err
		}
		if found != "" && m != method {
			return "", nil
		}
		if found == "" {
			found, method = id, m
		}
	}
	return found, rows.Err()
}

// seedPictureSchema adds picture_id and no_picture to the steps of tools that databases
// stored before pictures existed.
func (s *Server) seedPictureSchema() {
	for field, schema := range map[string]any{"picture_id": agent.StepPictureSchema(), "no_picture": agent.StepNoPictureSchema()} {
		property, _ := json.Marshal(schema)
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','steps','items','properties',$2::text],$1::jsonb,true),updated_at=now()
WHERE key IN ('report_finding','update_finding_report') AND system
AND jsonb_typeof(schema#>'{properties,steps,items,properties}')='object' AND NOT(schema#>'{properties,steps,items,properties}' ? $2::text)`, string(property), field); err != nil {
			log.Printf("[pictures] upgrade the steps schema: %v", fmt.Errorf("%w", err))
		}
	}
}
