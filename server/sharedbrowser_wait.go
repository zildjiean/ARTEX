package server

import (
	"context"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/agent"
)

const (
	// browserCallWait is how long a browser call waits for a browser that another run
	// of the task, or the operator, has now.
	browserCallWait = 30 * time.Second
	browserCallPoll = 250 * time.Millisecond
)

// MayCall is asked before each browser call of a run: may the task use this browser, and
// is it this run's turn? When somebody else drives the browser the call waits a little.
// It holds no lock and no place meanwhile, there is no order among the waiting calls, and
// it ends at once with the run. It returns "" or the refusal that the model sees.
func (b *sharedBrowser) MayCall(ctx context.Context, task int64, holder, label, tool string) string {
	if refusal := b.TaskGate(ctx, task); refusal != "" {
		return refusal
	}
	refusal, busy := b.agentGate(ctx, holder, label, tool)
	if !busy {
		return refusal
	}
	wait := browserCallWait
	if b.cfg.CallWait > 0 {
		wait = b.cfg.CallWait
	}
	over := time.NewTimer(wait)
	defer over.Stop()
	poll := time.NewTicker(min(browserCallPoll, wait))
	defer poll.Stop()
	for busy {
		select {
		case <-ctx.Done():
			return "The run was stopped while it waited for the browser."
		case <-over.C:
			return refusal
		case <-poll.C:
			refusal, busy = b.agentGate(ctx, holder, label, tool)
		}
	}
	if refusal != "" {
		return refusal
	}
	// The option may be off by now, or the browser closed.
	return b.TaskGate(ctx, task)
}

// browserBusyText tells a run what it can do with a refusal: since is when the other one
// got the browser. The guard against failure loops does not count it.
func browserBusyText(who string, since, now time.Time, next string) string {
	had := ""
	if !since.IsZero() {
		switch d := now.Sub(since); {
		case d < time.Minute:
			had = ", for less than a minute now"
		case d < 2*time.Minute:
			had = ", for 1 minute now"
		default:
			had = fmt.Sprintf(", for %d minutes now", int(d/time.Minute))
		}
	}
	return agent.BrowserBusy + " " + who + had + ". " + next
}
