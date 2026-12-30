package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Only a task whose option "Use browser" is on may drive the shared browser. There
// is one browser, so one task has it at a time; this file keeps which task has the
// turn and which ones asked for it meanwhile. The lease of a single run inside the
// task stays with sharedbrowser.go.

// sharedBrowserTask is what the browser needs to know of a task.
type sharedBrowserTask struct {
	Name    string
	On      bool // option "Use browser"
	Running bool // neither paused, queued nor finished
}

// sbTurn is the task the browser was given to last.
type sbTurn struct {
	id    int64
	since time.Time // start of the last run that got the browser
}

// SharedBrowserTaskRef names a task in the status.
type SharedBrowserTaskRef struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	Since *time.Time `json:"since,omitempty"`
}

// taskWants reports whether a run of the task may use the shared browser. Runs
// without a task (chats, retests) never do.
func (b *sharedBrowser) taskWants(id int64) bool {
	if b.cfg.Task == nil {
		return true
	}
	info, ok := b.cfg.Task(id)
	return ok && info.On
}

// sharedBrowserUnguarded is why a task gets no browser at all in that state.
const sharedBrowserUnguarded = "\"Use browser\" does not start while traffic capture is off and the sandbox is not required: block rules and the network target gate would not hold for what a page loads. Turn traffic capture on. ARTEX_SANDBOX=required lets it start too, but without traffic capture URL rules do not hold for what a page loads."

func (b *sharedBrowser) unguarded() bool { return b.cfg.Unguarded != nil && b.cfg.Unguarded() }

// TakeTurn reserves the browser for a starting run of the task. It is false, and
// the task waits, while another task drives the browser, got it a moment ago, or
// the operator holds it.
func (b *sharedBrowser) TakeTurn(id int64) bool {
	b.mu.Lock()
	now := b.now()
	other := b.turn.id != 0 && b.turn.id != id
	foreign := b.conn != nil && b.profileScope != taskProfileScope(id)
	busy := other && (now.Sub(b.turn.since) < sharedBrowserLeaseIdle || b.lease.activeLocked(now)) ||
		foreign && (b.lease.activeLocked(now) || b.operatorActiveLocked(now))
	if busy {
		b.waitLocked(id, now)
	} else {
		b.turn = sbTurn{id: id, since: now}
		delete(b.waits, id)
	}
	b.mu.Unlock()
	b.broadcastStatus()
	return !busy
}

// DropTurn gives a turn back whose browser did not start.
func (b *sharedBrowser) DropTurn(id int64) {
	b.mu.Lock()
	if b.turn.id == id {
		b.turn = sbTurn{}
	}
	b.mu.Unlock()
}

func (b *sharedBrowser) waitLocked(id int64, now time.Time) {
	if b.waits == nil {
		b.waits = map[int64]time.Time{}
	}
	if _, ok := b.waits[id]; !ok {
		b.waits[id] = now
	}
}

// TaskGate is asked before each browser call of a run that got the browser. The
// option may be off by now, and the browser may have gone to another task: then
// the call must not take the lease from that task.
func (b *sharedBrowser) TaskGate(id int64) string {
	if id == 0 {
		return ""
	}
	if !b.taskWants(id) {
		return "The operator turned the browser off for this task. Continue with work that does not need the browser."
	}
	if b.unguarded() {
		return sharedBrowserUnguarded
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil && b.profileScope != taskProfileScope(id) {
		b.waitLocked(id, b.now())
		return "The shared browser is with another task now. Continue with work that does not need the browser; a later run of this task gets it when it is free."
	}
	return ""
}

// taskMCP is the browser server for a run of a task that wants the browser: the
// shared one, the private headless one while another task has it, or nil for none.
// shared tells which, and revoke ends the access of the run.
func (b *sharedBrowser) taskMCP(ctx context.Context, m *db.MCPServer, ri agent.RunInfo, holder string) (dial *db.MCPServer, shared bool, revoke func()) {
	if b.unguarded() {
		// No private browser instead: it would be just as unguarded.
		log.Printf("[browser] task %d gets no browser: %s", ri.TaskID, sharedBrowserUnguarded)
		return nil, false, nil
	}
	if !b.TakeTurn(ri.TaskID) {
		if b.cfg.Headed || agent.SandboxRequired() {
			return nil, false, nil // another task has the browser: no private one instead
		}
		return m, false, nil
	}
	dial, shared, revoke = prepareSharedBrowserMCP(ctx, b, m, ri, holder)
	if !shared {
		b.DropTurn(ri.TaskID)
	}
	return dial, shared, revoke
}

func taskProfileScope(id int64) string { return fmt.Sprintf("task-%d", id) }

// Status is the snapshot the live view renders, with the task that has the browser
// and the tasks that wait for it.
func (b *sharedBrowser) Status() SharedBrowserStatus {
	st := b.snapshot()
	st.WaitingTasks = []SharedBrowserTaskRef{}
	st.Unguarded = b.unguarded()
	if b.cfg.Task == nil {
		return st
	}
	if raw, ok := strings.CutPrefix(st.ProfileScope, "task-"); ok && st.Running {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
			if info, ok := b.cfg.Task(id); ok {
				st.Task = &SharedBrowserTaskRef{ID: raw, Name: info.Name}
			}
		}
	}
	b.mu.Lock()
	waits := make(map[int64]time.Time, len(b.waits))
	for id, since := range b.waits {
		waits[id] = since
	}
	b.mu.Unlock()
	for id, since := range waits {
		info, ok := b.cfg.Task(id) // not under b.mu: it takes the locks of the task list
		if !ok || !info.On || !info.Running {
			b.mu.Lock()
			delete(b.waits, id)
			b.mu.Unlock()
			continue
		}
		st.WaitingTasks = append(st.WaitingTasks, SharedBrowserTaskRef{ID: strconv.FormatInt(id, 10), Name: info.Name, Since: &since})
	}
	sort.Slice(st.WaitingTasks, func(i, j int) bool {
		return st.WaitingTasks[i].Since.Before(*st.WaitingTasks[j].Since)
	})
	return st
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
