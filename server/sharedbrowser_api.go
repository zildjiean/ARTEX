package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// Shared browser API (Function → Browser in the web UI).
//
//	GET  /api/browser/status   state: running, tabs, who drives it, CAPTCHA seen
//	GET  /api/browser/stream   SSE: status and JPEG frame events of the viewed tab
//	POST /api/browser/start    start the browser (opt-in; optional {task_id|session_id} profile scope)
//	POST /api/browser/control  {action: take|release|select_tab|goto|back|forward|reload|new_tab|close_tab, target}
//	POST /api/browser/input    {events: [...]} mouse, wheel, key and text input (takes control)
//	PUT  /api/browser/settings {places, min_free_mb} (browserpool_status.go)
//
// Several browsers can be open. status and stream take ?browser=<name>, control and
// input the field "browser"; without it there must be only one.
//
// All of them sit behind requireAuth like every other /api route.

func (s *Server) registerSharedBrowserRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/browser/status", perm.Authenticated, s.browserStatus)
	s.handle(mux, "GET /api/browser/stream", perm.Authenticated, s.browserStream)
	s.handle(mux, "POST /api/browser/start", perm.Authenticated, s.browserStart)
	s.handle(mux, "POST /api/browser/control", perm.Authenticated, s.browserControl)
	s.handle(mux, "POST /api/browser/input", perm.Authenticated, s.browserInput)
	s.handle(mux, "PUT /api/browser/settings", perm.Authenticated, s.putBrowserSettings)
}

func (s *Server) browserStatus(w http.ResponseWriter, r *http.Request) {
	if s.browser == nil {
		writeJSON(w, 200, SharedBrowserStatus{Tabs: []sbPage{}, WaitingTasks: []SharedBrowserTaskRef{}, MCPReady: s.sharedBrowserMCPReady(),
			browserPoolStatus: browserPoolStatus{Browsers: []browserInfo{}}})
		return
	}
	st := s.browser.Status(r.URL.Query().Get("browser"))
	st.MCPReady = s.sharedBrowserMCPReady()
	writeJSON(w, 200, st)
}

// browserStart starts the browser with the proxy the browser MCP row carries, so
// the operator can sign in before any task runs. Optional JSON body {task_id,
// session_id} selects an isolated profile; empty body uses the "operator" scope.
func (s *Server) browserStart(w http.ResponseWriter, r *http.Request) {
	if s.browser == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	scope := "operator"
	task := int64(0)
	if r.Body != nil {
		var req struct {
			TaskID    int64  `json:"task_id"`
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err == nil {
			switch {
			case req.TaskID > 0:
				if !s.browser.taskWants(req.TaskID) {
					writeErr(w, 409, "\"Use browser\" is off for this task")
					return
				}
				if s.browser.unguarded() {
					writeErr(w, 409, sharedBrowserUnguarded)
					return
				}
				scope = fmt.Sprintf("task-%d", req.TaskID)
				task = req.TaskID
			case strings.TrimSpace(req.SessionID) != "":
				scope = "session-" + sanitizeProfileScope(req.SessionID)
			}
		}
	}
	proxy, caCertPath := "", ""
	if s.m != nil && s.m.pg != nil {
		if servers, err := s.m.pg.ListMCP(); err == nil {
			for _, m := range servers {
				if isSharedBrowserMCP(m) {
					proxy, caCertPath = browserMCPProxy(jsonStrSlice(m.Args), jsonStrMap(m.Env))
					break
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := s.browser.start(ctx, task, scope, proxy, caCertPath); errors.Is(err, errBrowserPlacesTaken) || errors.Is(err, errBrowserNoMemory) {
		writeErr(w, 409, err.Error())
		return
	} else if err != nil {
		writeErr(w, 500, "start the shared browser: "+err.Error())
		return
	}
	writeJSON(w, 200, s.browser.Status(scope))
}

func (s *Server) browserControl(w http.ResponseWriter, r *http.Request) {
	if s.browser == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	var req struct {
		Browser string `json:"browser"`
		Action  string `json:"action"`
		Target  string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	b, err := s.browser.named(req.Browser)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	switch req.Action {
	case "take":
		b.SetOperator(true)
	case "release":
		b.SetOperator(false)
	case "select_tab":
		err = b.SelectTab(req.Target)
	case "goto", "back", "forward", "reload", "new_tab", "close_tab":
		err = b.Navigate(ctx, req.Action, req.Target)
	default:
		writeErr(w, 400, fmt.Sprintf("unknown action %q", req.Action))
		return
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, s.browser.Status(b.scope))
}

func (s *Server) browserInput(w http.ResponseWriter, r *http.Request) {
	if s.browser == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	var req struct {
		Browser string    `json:"browser"`
		Events  []sbInput `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if len(req.Events) > 200 {
		writeErr(w, 400, "too many events in one request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	b, err := s.browser.named(req.Browser)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if err := b.Input(ctx, req.Events); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	w.WriteHeader(204)
}

// browserStream is the live view of one browser: one status event on connect and on
// every change, and a frame event per screencast frame of the viewed tab. It ends
// with that browser; the page then reads the status.
func (s *Server) browserStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	tok := extractToken(r) // checked again on every keep-alive
	if s.browser == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	b, err := s.browser.named(r.URL.Query().Get("browser"))
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	// A long-lived stream must not be cut by the server's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	defer s.endWritesOnStop(w)()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := b.Subscribe()
	defer unsub()
	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.gone:
			return
		case <-s.ctx.Done():
			return // http.Server.Shutdown waits for this handler
		case ev := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", ev)
			flusher.Flush()
		case <-ping.C:
			if !s.sessionOK(ctx, tok) {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
