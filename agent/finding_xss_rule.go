package agent

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// The XSS rule: an XSS that nobody saw running is Medium at most, and carries no chain
// above that. Text that comes back in an answer is not execution. What counts is what the
// server saw itself: a picture of this task on which injected script ran (script_ran,
// server/script_ran.go), or a callback that a browser made. It holds for every agent,
// with and without the browser. A person sets the severity on the finding page as before.

// SeverityRemark begins the line in the counterevidence of a finding that was lowered.
const SeverityRemark = "Severity check: "

// BrowserCallbackReader is implemented by a FindingRecorder that knows whether a request of
// the task made a browser call back.
type BrowserCallbackReader interface {
	BrowserCalledBack(ctx context.Context, taskID int64, x traffic.AccessExchange) (bool, error)
}

// impactOtherClasses have a severity of their own, whatever else their name mentions.
var impactOtherClasses = []*regexp.Regexp{impactSQLiRe, impactNotSQLiRe, impactSSTIRe, impactRCERe, impactLFIRe, impactSSRFRe, impactXXERe, impactJWTRe, impactRaceRe}

var severityRanks = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

const showScriptHowTo = " To show it, let the script write the result of a sum behind \"artex-\", for example document.title='artex-'+(1234*5678) or the same text in the page or in an alert, open the page in the browser and call " + captureToolName +
	"; its answer says whether the server saw the script run. For a stored or blind XSS a callback from a browser counts, with that request in traffic_refs."

// isXSS reports a finding that is an XSS itself, not a chain.
func (c findingClaim) isXSS() bool {
	if c.kind() != claimPage {
		return false
	}
	class := claimWords(c.class)
	if claimXSSRe.MatchString(class) {
		return true
	}
	if claimPageRe.MatchString(class) {
		return false
	}
	return claimXSSRe.MatchString(claimWords(c.name))
}

func (c findingClaim) restsOnXSS() bool {
	return c.isXSS() || c.kind() == claimChain && c.says(claimXSSRe.MatchString)
}

type xssVerdict struct {
	severity, vector string
	remark           string // for the finding, "" when nothing was lowered
	note             string // for the agent
	execution        string // what showed that it ran, when no picture of the finding says so
}

// checkXSSSeverity returns the severity and the vector to store.
func (t *ToolSet) checkXSSSeverity(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) xssVerdict {
	out := xssVerdict{severity: in.Severity, vector: in.CVSSVector}
	steps, _ := db.ParseFindingSteps(in.Steps)
	c := findingClaim{in.VulnClass, in.Name, in.Summary, steps}
	chain := c.kind() == claimChain
	if !chain && !c.isXSS() {
		return out
	}
	parts, err := namedParts(ctx, t.ts, t.taskID, c)
	if err != nil {
		slog.Warn("[xss] the parts of a chain could not be read", "task_id", t.taskID, "err", err)
	}
	rests := func(f db.NamedFinding) bool { return claimOf(f).restsOnXSS() }
	if chain && !c.restsOnXSS() && !slices.ContainsFunc(parts, rests) {
		return out
	}
	if pictures, err := t.ts.PicturesOfTask(ctx, t.taskID, pictureIDs(steps)); err == nil {
		for _, p := range pictures {
			if p.ScriptRan && p.FindingID == 0 {
				return out
			}
		}
	}
	if t.browserCalledBack(ctx, refs) {
		out.execution = db.ExecutionRemark + "a browser called back because of a request of this finding."
		return out
	}
	// What the chain is worth without an XSS that nobody saw: the strongest finding that it
	// names and that is no such XSS. When each XSS it names was seen, nothing limits it.
	limit, by, seen, unseen := "medium", "", 0, 0
	for _, f := range parts {
		switch {
		case f.Dismissed:
			continue
		case rests(f) && !f.Executed:
			unseen++
			continue
		case rests(f):
			seen++
		}
		if sev := db.NormalizeSeverity(f.Severity); severityRanks[sev] > severityRanks[limit] {
			limit, by = sev, fmt.Sprintf(" (finding %d)", f.ID)
		}
	}
	if seen > 0 && unseen == 0 {
		return out
	}

	// A vector above the limit says the same as the severity above it.
	reported := db.NormalizeSeverity(in.Severity)
	if v, err := cvss.Parse(in.CVSSVector); err == nil {
		if rating := strings.ToLower(v.Rating()); severityRanks[rating] > severityRanks[limit] {
			out.vector = ""
			if severityRanks[rating] > severityRanks[reported] {
				reported = rating
			}
		}
	}
	if severityRanks[reported] <= severityRanks[limit] {
		return out
	}
	if severityRanks[db.NormalizeSeverity(in.Severity)] > severityRanks[limit] {
		out.severity = limit
	}
	why := "no browser showed that the script of this XSS ran"
	if chain {
		why = "it rests on an XSS that no browser showed running, and without it the strongest finding it names is " + limit + by
		if by == "" {
			why = "it rests on an XSS that no browser showed running, and it names no stronger finding"
		}
	}
	said := fmt.Sprintf("reported as %s, stored as %s: %s.", reported, db.NormalizeSeverity(out.severity), why)
	out.remark = SeverityRemark + said
	out.note = said
	if out.vector != in.CVSSVector {
		out.note += " The CVSS vector was not stored, its rating is above that."
	}
	if on, err := t.ts.TaskUsesBrowser(ctx, t.taskID); err == nil && !on {
		out.note += " This task has no browser, so only a callback from a browser can show it here."
	}
	out.note += showScriptHowTo
	if chain {
		out.note += " A chain keeps what its other parts prove: name them in the summary as \"finding <id>\"."
	}
	out.note += " For this finding, call " + captureToolName + " with its finding_id; a person then raises the severity on the finding page. Do not report it again."
	return out
}

func (t *ToolSet) browserCalledBack(ctx context.Context, refs []db.TrafficRef) bool {
	reader, ok := t.findingRecorder.(FindingExchangeReader)
	callbacks, known := t.findingRecorder.(BrowserCallbackReader)
	if !ok || !known || len(refs) > maxImpactRefs {
		return false
	}
	return slices.ContainsFunc(refs, func(ref db.TrafficRef) bool {
		if ref.Role == "baseline" {
			return false
		}
		x, err := reader.FindingExchange(ctx, t.taskID, ref.TrafficID)
		if err != nil {
			return false
		}
		called, err := callbacks.BrowserCalledBack(ctx, t.taskID, x)
		return err == nil && called
	})
}

// withoutRemark removes the lines that only the server writes from a text of an agent.
func withoutRemark(s, remark string) string {
	if !strings.Contains(s, strings.TrimSpace(remark)) {
		return s
	}
	lines := slices.DeleteFunc(strings.Split(s, "\n"), func(line string) bool {
		return strings.HasPrefix(strings.TrimSpace(line), strings.TrimSpace(remark))
	})
	return strings.TrimSpace(strings.Join(lines, "\n"))
}
