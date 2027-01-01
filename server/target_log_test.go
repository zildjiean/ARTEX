package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// wantPrivateLog checks that the log names the task and the reason, and holds
// nothing of the task text.
func wantPrivateLog(t *testing.T, logged, taskID, reason string) {
	t.Helper()
	if !strings.Contains(logged, "task "+taskID+": ") && !strings.Contains(logged, "task #"+taskID) || !strings.Contains(logged, reason) {
		t.Errorf("log %q does not say %q for task %s", logged, reason, taskID)
	}
	for _, private := range []string{"example", "s3cret", "Acme", "203.0.113"} {
		if strings.Contains(logged, private) {
			t.Errorf("log %q holds %q from the task text", logged, private)
		}
	}
}

// A task text can hold credentials and names of customers. The log says only for
// which task something happened and why.
func TestSeedKeepsTaskTextOutOfLog(t *testing.T) {
	sink, _ := captureLogSink(t)
	(&Server{m: &Manager{}}).seed(&Task{ID: "42"}, "Acme login admin:s3cret, no host")
	wantPrivateLog(t, sinkText(sink), "42", "no root asset")

	s := &Server{m: &Manager{}}
	s.llmCfg.BaseURL = "https://llm.example.com/v1"
	sink, _ = captureLogSink(t)
	s.seed(&Task{ID: "43"}, "https://llm.example.com/s3cret")
	wantPrivateLog(t, sinkText(sink), "43", "LLM gateway")
}

// The whole way of a task: creation, root asset, failed start fingerprint,
// retarget.
func TestTaskKeepsItsTextOutOfLog(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateServer{s: s, m: m, token: token}

	sink, _ := captureLogSink(t)
	code, out := g.do(t, http.MethodPost, "/api/tasks", `{"description":"Acme login admin:s3cret","target":"https://shop.example.com","goal":"Target: https://shop.example.com/s3cret. Report every verified finding with steps to reproduce it."}`)
	id, _ := out["id"].(string)
	if code != http.StatusCreated || id == "" {
		t.Fatalf("create: %d %v", code, out)
	}
	g.cleanupTask(t, id)
	lines := func(tag string) string {
		var b strings.Builder
		for line := range strings.Lines(sinkText(sink)) {
			if strings.Contains(line, tag) {
				b.WriteString(line)
			}
		}
		return b.String()
	}
	wantPrivateLog(t, lines("[task]"), id, "created")
	wantPrivateLog(t, lines("[seed]"), id, "root asset created")

	task, _ := m.Task(id)
	s.fingerprintTaskAsync(task, "http://127.0.0.1:1/example-s3cret")
	for range 100 {
		if lines("[fingerprint]") != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	wantPrivateLog(t, lines("[fingerprint]"), id, "failed")

	if _, _, err := s.RetargetTask(ctx, id, "shop.example.com", "https://new.example.com"); err != nil {
		t.Fatal(err)
	}
	wantPrivateLog(t, lines("[retarget]"), id, "retargeted")
}

// A dropped activity and the browser name what went wrong, not what the task is about.
func TestActivityAndBrowserKeepTheTaskOutOfLog(t *testing.T) {
	if got := browserLogLine("[1:2:ERROR:ssl.cc(1)] handshake with https://shop.example.com/s3cret failed: -101"); got != "[1:2:ERROR:ssl.cc(1)] handshake with <url> failed: -101" {
		t.Errorf("browser line %q", got)
	}
	if got := browserLogLine(`[1:2:INFO:CONSOLE(1)] "s3cret", source: https://shop.example.com/a.js (1)`); got != "" {
		t.Errorf("console line %q", got)
	}

	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	task.Store = f.m.pg.Exploration(1 << 40) // a task that is gone
	sink, _ := captureLogSink(t)
	f.e.emitActivity(task, db.Activity{Worker: "work#1", Kind: "text", Summary: "Acme login admin:s3cret on shop.example.com"})
	wantPrivateLog(t, strings.ReplaceAll(sinkText(sink), "task "+task.ID+" ", "task "+task.ID+": "), task.ID, "SQLSTATE 23503")
}
