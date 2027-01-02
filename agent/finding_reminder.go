package agent

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// openPictures are the findings of a run that were asked for a picture.
type openPictures struct {
	mu       sync.Mutex
	ids      []int64
	reminded bool
}

func (o *openPictures) add(id int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !slices.Contains(o.ids, id) {
		o.ids = append(o.ids, id)
	}
}

const maxReminded = 20

// pictureReminder gives an agent that wants to end its run one more turn when findings of
// this run still have neither a picture nor a reason. It is a Stop hook: the turn belongs to
// the same run, with its budget and its conversation. The harness does not ask it when the
// run was stopped or paused, or winds up because its budget is used.
type pictureReminder struct {
	inner harness.HookRunner
	tools *ToolSet
	over  func() bool // the task or the run has no budget left
	emit  func(db.Activity)
}

func (t *ToolSet) withPictureReminder(inner harness.HookRunner, over func() bool, emit func(db.Activity)) harness.HookRunner {
	return pictureReminder{inner, t, over, emit}
}

func (h pictureReminder) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h pictureReminder) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h pictureReminder) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		if prevent, blocking, msg := h.inner.Stop(ctx, messages); prevent || len(blocking) > 0 {
			return prevent, blocking, msg
		}
	}
	if ctx.Err() != nil || h.over() || IsRefusalStop(LastStopReason(ctx)) {
		return false, nil, ""
	}
	if text := h.tools.pictureReminderText(ctx); text != "" {
		if h.emit != nil {
			h.emit(db.Activity{Kind: "text", Summary: firstLine(text, 200), Detail: text})
		}
		return false, []string{text}, ""
	}
	return false, nil, ""
}

// pictureReminderText lists what is still open, the first time there is something.
func (t *ToolSet) pictureReminderText(ctx context.Context) string {
	o := &t.openPictures
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.reminded || len(o.ids) == 0 {
		return ""
	}
	if on, err := t.ts.TaskUsesBrowser(ctx, t.taskID); err != nil || !on {
		return ""
	}
	found, err := t.ts.NamedFindings(ctx, t.taskID, o.ids)
	if err != nil {
		return ""
	}
	var lines []string
	for _, f := range found {
		if f.Dismissed || !slices.Contains(o.ids, f.ID) {
			continue
		}
		if state, err := t.ts.FindingPictureState(ctx, f.ID); err != nil || state.ByOperator || hasPictureOrReason(state) {
			continue
		}
		lines = append(lines, fmt.Sprintf("- finding_id %d: %s, %s", f.ID, firstLine(f.VulnClass, 80), firstLine(f.Name, 200)))
	}
	if len(lines) == 0 {
		return ""
	}
	o.reminded = true
	if more := len(lines) - maxReminded; more > 0 {
		lines = append(lines[:maxReminded], fmt.Sprintf("- and %d more that report_finding named", more))
	}
	return "[Picture check] Not finished yet: these findings of this run show on a web page and have neither a picture nor a reason.\n" + strings.Join(lines, "\n") +
		"\nDo one of the two for each of them now:\n1. Open the page with browser_navigate and call " + captureToolName + " with its finding_id. For an XSS let the script write a marker, so that its severity holds." +
		"\n2. If no picture is possible, " + reportAgain + ", with the real reason in no_picture of a step.\nDo no other work. You are asked only once. Then end with your conclusion on the whole run again, not only on the pictures."
}
