package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func (r *pictureTestRun) now(id int64) *db.DBFinding {
	r.t.Helper()
	f, err := r.d.GetFinding(id)
	if err != nil || f == nil {
		r.t.Fatal(f, err)
	}
	return f
}

// prove gives the finding a picture on which script ran, as capture_evidence with its id.
func (r *pictureTestRun) prove(id int64) []string {
	r.t.Helper()
	if _, err := r.d.Exec(`UPDATE xfinit_finding_pictures SET finding_id=$1 WHERE id=$2`, id, r.ranPicture()); err != nil {
		r.t.Fatal(err)
	}
	return RaiseProven(r.t.Context(), r.d, r.taskID)
}

func (r *pictureTestRun) setSeverity(id int64, patch db.FindingPatch) {
	r.t.Helper()
	if _, ok, _, err := r.d.PatchFinding(r.t.Context(), id, patch); err != nil || !ok {
		r.t.Fatal(ok, err)
	}
}

func TestProvenXSSGetsItsSeverityBack(t *testing.T) {
	r := browserRun(t)
	// By the picture with the id of the finding.
	id := r.unfinished(r.call("XSS", "Reflected XSS in q", "marker", map[string]any{"counterevidence": "a filter stops svg"}))
	if f := r.now(id); f.Severity != "medium" {
		t.Fatal(f.Severity)
	}
	// A picture without script is no proof.
	if _, err := r.d.Exec(`UPDATE xfinit_finding_pictures SET finding_id=$1 WHERE id=$2`, id, r.picture()); err != nil {
		t.Fatal(err)
	}
	if said := RaiseProven(t.Context(), r.d, r.taskID); len(said) != 0 || r.now(id).Severity != "medium" {
		t.Fatal(said)
	}
	if said := r.prove(id); len(said) != 1 || !strings.Contains(said[0], "severity high, was medium") {
		t.Fatal(said)
	}
	f := r.now(id)
	if f.Severity != "high" || f.Counterevidence != "a filter stops svg" || !strings.Contains(f.ConfidenceRationale, "Execution check: severity raised from medium to high, as first reported") {
		t.Fatalf("%s %q %q", f.Severity, f.Counterevidence, f.ConfidenceRationale)
	}
	var node, activity string
	if err := r.d.QueryRow(`SELECT payload->>'severity' FROM exploration_nodes WHERE id=$1`, *f.NodeID).Scan(&node); err != nil || node != "high" {
		t.Fatal(node, err)
	}
	if err := r.d.QueryRow(`SELECT string_agg(summary,'|') FROM activity WHERE exploration_id=$1 AND worker='system'`, r.expID).Scan(&activity); err != nil || activity != fmt.Sprintf("Finding %d: severity raised from medium to high, as first reported: the server saw the script run.", id) {
		t.Fatal(activity, err)
	}
	// Once: what a person sets afterwards stays.
	medium := "medium"
	r.setSeverity(id, db.FindingPatch{Severity: &medium})
	if said := r.prove(id); len(said) != 0 || r.now(id).Severity != "medium" {
		t.Fatal(said)
	}

	// By the same report again, also for a finding that has a reason already.
	for i, first := range []map[string]any{nil, step(map[string]any{"no_picture": reason})} {
		for _, force := range []bool{false, true} {
			name := fmt.Sprintf("Stored XSS in field %d%v", i, force)
			id, _ := r.stored(r.call("XSS", name, "marker", with(map[string]any{"severity": "critical"}, first)))
			n := r.findings()
			res := r.call("XSS", name, "marker", with(step(map[string]any{"picture_id": r.ranPicture()}), map[string]any{"force_register": force, "severity": "critical"}))
			r.repeated(res, id)
			if r.now(id).Severity != "critical" || r.findings() != n || !strings.Contains(res.Flatten(), "severity critical, was medium") {
				t.Fatal(r.now(id).Severity, r.findings()-n, res.Flatten())
			}
		}
	}
}

func TestProofBringsTheVectorBack(t *testing.T) {
	r := browserRun(t)
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	for sev, want := range map[string]string{"high": "high", "medium": "medium"} {
		id, _ := r.stored(r.call("XSS", "XSS in the vector of "+sev, "marker", map[string]any{"severity": sev, "cvss_vector": vector}))
		if f := r.now(id); f.Severity != "medium" || f.CVSSVector != "" {
			t.Fatal(f.Severity, f.CVSSVector)
		}
		r.prove(id)
		if f := r.now(id); f.Severity != want || f.CVSSVector != vector || f.Counterevidence != "" {
			t.Fatalf("%s %s %q", f.Severity, f.CVSSVector, f.Counterevidence)
		}
	}
}

func TestSeverityOfAPersonStays(t *testing.T) {
	r := browserRun(t)
	str := func(s string) *string { return &s }
	for name, patches := range map[string][]db.FindingPatch{
		"medium again":     {{Severity: str("medium")}},
		"low":              {{Severity: str("low")}},
		"high, and medium": {{Severity: str("high")}, {Severity: str("medium")}},
		"a vector":         {{CVSSVector: str("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")}},
	} {
		id, _ := r.stored(r.call("XSS", "XSS of a person: "+name, "marker", nil))
		for _, p := range patches {
			r.setSeverity(id, p)
		}
		before := r.now(id)
		if said := r.prove(id); len(said) != 0 {
			t.Fatal(name, said)
		}
		// Nor by a repeat, which makes no second finding at High.
		n := r.findings()
		r.repeated(r.call("XSS", "XSS of a person: "+name, "marker", step(map[string]any{"picture_id": r.ranPicture()})), id)
		if f := r.now(id); f.Severity != before.Severity || f.CVSSVector != before.CVSSVector || r.findings() != n || !strings.Contains(f.Counterevidence, "a person decided since") {
			t.Fatalf("%s: %s, was %s; %q", name, f.Severity, before.Severity, f.Counterevidence)
		}
	}
	// Another change is no decision on the severity. A dismissed finding is left alone.
	id, _ := r.stored(r.call("XSS", "XSS with a new state", "marker", nil))
	r.setSeverity(id, db.FindingPatch{Status: str("confirmed")})
	if r.prove(id); r.now(id).Severity != "high" {
		t.Fatal("not raised")
	}
	id, _ = r.stored(r.call("XSS", "XSS that is none", "marker", nil))
	r.setSeverity(id, db.FindingPatch{Status: str("false_positive")})
	if r.prove(id); r.now(id).Severity != "medium" {
		t.Fatal("a dismissed finding was raised")
	}
}

func TestChainFollowsItsXSS(t *testing.T) {
	r := browserRun(t)
	one, _ := r.stored(r.call("XSS", "XSS in the first field", "marker", nil))
	two, _ := r.stored(r.call("XSS", "XSS in the second field", "marker", nil))
	chain := func(name, summary string) int64 {
		id, _ := r.stored(r.call("attack_chain", name, summary, step(map[string]any{"no_picture": reason})))
		if got := r.now(id).Severity; got != "medium" {
			t.Fatal(name, got)
		}
		return id
	}
	both := chain("Takeover chain of both", fmt.Sprintf("findings %d and %d", one, two))
	first := chain("Takeover chain of one", fmt.Sprintf("starts with finding %d", one))
	outer := chain("Takeover chain of a chain", fmt.Sprintf("starts with finding %d", first))
	vague := chain("XSS chain without a number", "an XSS and a cookie")
	person := chain("Takeover chain of a person", fmt.Sprintf("finding %d", one))
	medium := "medium"
	r.setSeverity(person, db.FindingPatch{Severity: &medium})
	want := func(sev map[int64]string) {
		t.Helper()
		for id, s := range sev {
			if f := r.now(id); f.Severity != s {
				t.Errorf("%s is %s, want %s", f.Name, f.Severity, s)
			}
		}
	}
	r.prove(one)
	want(map[int64]string{one: "high", two: "medium", both: "medium", first: "high", outer: "high", vague: "medium", person: "medium"})
	r.prove(two)
	want(map[int64]string{two: "high", both: "high", vague: "medium", person: "medium"})
}
