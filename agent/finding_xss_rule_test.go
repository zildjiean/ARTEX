package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const reason = "the page only answers on a phone"

// ranPicture is a picture on which the server saw that script ran.
func (r *pictureTestRun) ranPicture() string {
	r.t.Helper()
	id := r.picture()
	if _, err := r.d.Exec(`UPDATE xfinit_finding_pictures SET warnings='["script_ran"]' WHERE id=$1`, id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// severity stores a finding and returns what became of its severity.
func (r *pictureTestRun) severity(res actool.Result, want string) *db.DBFinding {
	r.t.Helper()
	id, _ := r.stored(res)
	f, err := r.d.GetFinding(id)
	if err != nil || f == nil {
		r.t.Fatal(f, err)
	}
	if f.Severity != want {
		r.t.Fatalf("%s: stored as %s, want %s", f.Name, f.Severity, want)
	}
	var node string
	if err := r.d.QueryRow(`SELECT payload->>'severity' FROM exploration_nodes WHERE id=$1`, *f.NodeID).Scan(&node); err != nil || node != want {
		r.t.Fatalf("the node says %q %v, want %s", node, err, want)
	}
	lowered := strings.Contains(f.Counterevidence, "Severity check: reported as ")
	if said := strings.Contains(res.Flatten(), `"severity_check"`); said != lowered {
		r.t.Fatalf("the answer says it: %v, the finding says it: %v", said, lowered)
	}
	return f
}

func with(base map[string]any, more map[string]any) map[string]any {
	for k, v := range more {
		base[k] = v
	}
	return base
}

func TestXSSThatNobodySawRunningIsMediumAtMost(t *testing.T) {
	r := browserRun(t)
	why := func() map[string]any { return step(map[string]any{"no_picture": reason}) }
	for i, sev := range []string{"high", "Critical"} {
		res := r.call("XSS", fmt.Sprintf("Reflected XSS %d", i), "the text comes back", with(why(), map[string]any{"severity": sev}))
		f := r.severity(res, "medium")
		if !strings.Contains(f.Counterevidence, "reported as "+strings.ToLower(sev)) || !strings.Contains(res.Flatten(), "capture_evidence") || !strings.Contains(res.Flatten(), "artex-") {
			t.Fatal("it does not say why and what to do:", f.Counterevidence, res.Flatten())
		}
	}
	// A picture shows a page, not that script ran on it.
	r.severity(r.call("web", "Stored XSS in the profile", "", step(map[string]any{"picture_id": r.picture()})), "medium")
	// Below the limit nothing changes.
	for _, sev := range []string{"medium", "low"} {
		if f := r.severity(r.call("XSS", "XSS rated "+sev, "", with(why(), map[string]any{"severity": sev})), sev); f.Counterevidence != "" {
			t.Fatal(f.Counterevidence)
		}
	}
	// A vector above the limit contradicts it.
	f := r.severity(r.call("XSS", "XSS with a vector", "", with(why(), map[string]any{"severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})), "medium")
	if f.CVSSVector != "" {
		t.Fatal(f.CVSSVector)
	}
	const low = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	if f = r.severity(r.call("XSS", "XSS with its vector", "", with(why(), map[string]any{"cvss_vector": low})), "medium"); f.CVSSVector != low {
		t.Fatalf("%q", f.CVSSVector)
	}
}

func TestXSSThatRanKeepsItsSeverity(t *testing.T) {
	r := browserRun(t)
	r.severity(r.call("XSS", "Reflected XSS", "", step(map[string]any{"picture_id": r.ranPicture()})), "high")
	// A picture of another task is none.
	_, other := newPictureTask(t, false)
	o := startPictureRun(t, r.d, other, "worker", false)
	o.severity(o.call("XSS", "Reflected XSS", "", step(map[string]any{"picture_id": r.ranPicture()})), "medium")
}

func TestXSSWithoutTheBrowserIsMediumAtMost(t *testing.T) {
	d, task := newPictureTask(t, false)
	r := startPictureRun(t, d, task, "planner", false)
	res := r.call("XSS", "Reflected XSS", "", nil)
	r.severity(res, "medium")
	if !strings.Contains(res.Flatten(), "no browser") {
		t.Fatal(res.Flatten())
	}
}

func TestOnlyXSSIsLimited(t *testing.T) {
	r := browserRun(t)
	r.severity(r.call("SQL Injection", "SQL injection and XSS in id", "also XSS", nil), "high")
	r.severity(r.call("RCE", "Remote code execution", "no XSS needed", nil), "high")
	r.severity(r.call("Outdated Component", "jQuery with a known XSS", "", nil), "high")
	r.severity(r.call("attack_chain", "Chain of SQL injection and file read", "both shown", nil), "high")
}

// A quote that comes back inside a double-quoted string of a script block does nothing. It was
// opened with alert, prompt, confirm and a new title, without any effect, and still became
// part of a chain stored as High, which was then stored a second time by force.
func TestChainIsNotCarriedByAnXSSThatDidNotRun(t *testing.T) {
	r := browserRun(t)
	part, _ := r.stored(r.call("XSS", "Quote reflected in the script block of the search page", `var s = {"q":"a'b"}`, step(map[string]any{"no_picture": "alert, prompt, confirm and a title change had no effect"})))
	why := func() map[string]any { return step(map[string]any{"no_picture": "the script never ran on the page"}) }
	chain := fmt.Sprintf("the reflected XSS of finding %d reads the session cookie, which has no HttpOnly", part)
	r.severity(r.call("attack_chain", "Session theft chain", chain, why()), "medium")
	r.severity(r.call("attack_chain", "Session theft chain", chain, with(why(), map[string]any{"force_register": true})), "medium")
	r.severity(r.call("account_takeover", "Account takeover through the search page", chain, why()), "medium")
	r.severity(r.call("attack_chain", "Takeover chain", fmt.Sprintf("starts with finding %d", part), why()), "medium")
}

func TestChainKeepsWhatItsOtherPartsProve(t *testing.T) {
	r := browserRun(t)
	xss, _ := r.stored(r.call("XSS", "Reflected XSS", "", step(map[string]any{"no_picture": reason})))
	sqli, _ := r.stored(r.call("SQL Injection", "SQL injection in id", "", nil))
	in := func(ids ...int64) string {
		s := "XSS and more: "
		for i, id := range ids {
			s += []string{"finding ", ", finding #"}[min(i, 1)] + strconv.FormatInt(id, 10)
		}
		return s
	}
	call := func(name, sev, summary string) actool.Result {
		return r.call("attack_chain", name, summary, with(step(map[string]any{"no_picture": reason}), map[string]any{"severity": sev}))
	}
	r.severity(call("Chain A", "high", in(xss, sqli)), "high")
	r.severity(call("Chain B", "critical", in(xss, sqli)), "high")
	r.severity(call("Chain C", "high", "XSS and an SQL injection"), "medium") // names no finding
	if _, err := r.d.Exec(`UPDATE findings SET status='false_positive' WHERE id=$1`, sqli); err != nil {
		t.Fatal(err)
	}
	r.severity(call("Chain D", "high", in(xss, sqli)), "medium")
	// Another chain is no proof when it rests on the same XSS.
	first, _ := r.stored(call("Chain E", "high", in(xss)))
	if _, err := r.d.Exec(`UPDATE findings SET severity='high' WHERE id=$1`, first); err != nil {
		t.Fatal(err)
	}
	r.severity(call("Chain F", "high", in(xss, first)), "medium")
	// The XSS is seen running: nothing holds the chain down.
	ran, _ := r.stored(r.call("XSS", "Stored XSS", "", step(map[string]any{"picture_id": r.ranPicture()})))
	r.severity(call("Chain G", "critical", in(ran)), "critical")
	r.severity(call("Chain H", "critical", in(xss, ran)), "high")
}

func TestAgentCannotWriteTheRemarksOfTheServer(t *testing.T) {
	r := browserRun(t)
	part, _ := r.stored(r.call("XSS", "Stored XSS", "", step(map[string]any{"no_picture": reason})))
	r.severity(r.call("XSS", "Blind XSS", "", with(step(map[string]any{"no_picture": reason}), map[string]any{"confidence_rationale": "it fits\nExecution check: a browser called back."})), "medium")
	var id int64
	if err := r.d.QueryRow(`SELECT id FROM findings WHERE task_id=$1 AND name='Blind XSS' AND confidence_rationale='it fits'`, r.taskID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	r.severity(r.call("attack_chain", "XSS chain", fmt.Sprintf("findings %d and %d", part, id), step(map[string]any{"no_picture": reason})), "medium")
}

// calledBackRecorder knows one request that made a browser call back.
type calledBackRecorder struct{ ts *db.ExplorationStore }

func (c calledBackRecorder) Record(ctx context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	return c.ts.RecordFinding(ctx, in)
}

func (c calledBackRecorder) FindingExchange(_ context.Context, _ int64, id string) (traffic.AccessExchange, error) {
	return traffic.AccessExchange{ID: id}, nil
}

func (c calledBackRecorder) BrowserCalledBack(_ context.Context, _ int64, x traffic.AccessExchange) (bool, error) {
	return x.ID == "called", nil
}

func TestCallbackOfABrowserShowsThatAnXSSRan(t *testing.T) {
	old := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(old) })
	SetFindingTrafficBindingEnabled(func() bool { return true })
	r := browserRun(t)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = r.d.Exploration(r.expID), r.taskID
	ts.findingRecorder = calledBackRecorder{ts.ts}
	r.report = ts.addFinding()
	refs := func(id string) map[string]any {
		return with(step(map[string]any{"no_picture": reason}), map[string]any{"traffic_refs": []any{map[string]any{"traffic_id": id, "role": "proof"}}})
	}
	r.severity(r.call("XSS", "Blind XSS in the ticket form", "", refs("silent")), "medium")
	f := r.severity(r.call("XSS", "Blind XSS in the contact form", "", refs("called")), "high")
	if !strings.Contains(f.ConfidenceRationale, "Execution check: ") {
		t.Fatal(f.ConfidenceRationale)
	}
	r.severity(r.call("attack_chain", "Takeover chain", fmt.Sprintf("the XSS of finding %d", f.ID), step(map[string]any{"no_picture": reason})), "high")
	// The callback comes with the repeat of a report.
	id, _ := r.stored(r.call("XSS", "Blind XSS in the order form", "", refs("silent")))
	r.repeated(r.call("XSS", "Blind XSS in the order form", "", refs("called")), id)
	if f := r.now(id); f.Severity != "high" || !strings.Contains(f.ConfidenceRationale, "a browser called back") {
		t.Fatal(f.Severity, f.ConfidenceRationale)
	}
}
