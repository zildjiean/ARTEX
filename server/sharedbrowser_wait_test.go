package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
)

// A call waits for the browser that another run or the operator has, and gets it.
func TestBrowserCallWaits(t *testing.T) {
	t.Parallel()
	for name, free := range map[string]func(*sharedBrowser){
		"the other run ends":       func(b *sharedBrowser) { b.AgentDone("t1/i1") },
		"the operator gives back":  func(b *sharedBrowser) { b.SetOperator(false) },
		"the other run goes quiet": func(b *sharedBrowser) { b.mu.Lock(); b.lease.last = b.lease.last.Add(-time.Hour); b.mu.Unlock() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := fakeRunningWithConfig(sharedBrowserConfig{CallWait: 20 * time.Second})
			_ = b.AgentGate(t.Context(), "t1/i1", "task 1 · intent 1", "browser_click")
			if strings.Contains(name, "operator") {
				b.AgentDone("t1/i1")
				b.SetOperator(true)
			}
			inner := &schemaTool{CoreTool: actool.Build(actool.Spec{Name: "browser_snapshot"})}
			tool := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t1/i2", label: "task 1 · intent 2"}
			got := make(chan actool.Result, 1)
			go func() {
				res, _ := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
				got <- res
			}()
			select {
			case res := <-got:
				t.Fatalf("it did not wait: %v", res)
			case <-time.After(400 * time.Millisecond):
			}
			_ = b.Status() // nobody is held up meanwhile
			free(b)
			select {
			case res := <-got:
				if res.IsError || inner.got == "" {
					t.Fatalf("refused: %v", res)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("it still waits")
			}
			if !b.UsedRecentlyBy("t1/i2") {
				t.Error("the browser is not the run's that waited")
			}
		})
	}
}

// After the wait the run is told something it can use; a stopped run waits no longer.
func TestBrowserCallGivesUp(t *testing.T) {
	t.Parallel()
	now := time.Now()
	b := fakeRunningWithConfig(sharedBrowserConfig{CallWait: 300 * time.Millisecond, Now: func() time.Time { return now }})
	_ = b.AgentGate(t.Context(), "t1/i1", "task 1 · intent 1", "browser_click")
	now = now.Add(80 * time.Second)
	_ = b.AgentGate(t.Context(), "t1/i1", "task 1 · intent 1", "browser_click")
	now = now.Add(80 * time.Second)
	refusal := b.MayCall(t.Context(), 0, "t1/i2", "x", "browser_click")
	for _, want := range []string{agent.BrowserBusy, "(task 1 · intent 1), for 2 minutes now", "other work", "90 seconds"} {
		if !strings.Contains(refusal, want) {
			t.Errorf("no %q in %q", want, refusal)
		}
	}
	b.SetOperator(true)
	now = now.Add(5 * time.Minute)
	if refusal = b.MayCall(t.Context(), 0, "t1/i1", "x", "browser_click"); !strings.Contains(refusal, agent.BrowserBusy) || !strings.Contains(refusal, "for 5 minutes now") {
		t.Errorf("operator: %q", refusal)
	}

	b.cfg.CallWait = time.Minute
	ctx, stop := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, stop)
	start := time.Now()
	if refusal = b.MayCall(ctx, 0, "t1/i2", "x", "browser_click"); !strings.Contains(refusal, "stopped") || time.Since(start) > 10*time.Second {
		t.Errorf("a stopped run: %q after %v", refusal, time.Since(start))
	}
}
