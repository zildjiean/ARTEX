package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// The edit dialog sends every rule it shows. Only what the person changed in it becomes a
// decision of a person: the other rows keep who entered them, when and why.
func TestUpdateScopeKeepsUnchangedRules(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cs := d.Companies()
	id, _, err := cs.UpsertCompany(fmt.Sprintf("edit-%d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, id) })
	if _, _, invalid, errs := cs.AddScope(id, []string{"agent.example", "198.51.100.0/24", "198.51.100.7", "shop portal"}, "whois", false); invalid > 0 {
		t.Fatal(errs)
	}
	if _, _, invalid, errs := cs.AddScope(id, []string{"person.example", "gone.example"}, "contract", true); invalid > 0 {
		t.Fatal(errs)
	}
	type row struct {
		id       int64
		reason   string
		approved bool
		entered  bool
		at       time.Time
	}
	read := func() map[string]row {
		t.Helper()
		rows, err := d.Query(`SELECT c.raw,c.id,COALESCE(c.reason,''),c.approved_by_operator,o.scope_id IS NOT NULL,c.created_at
FROM company_scope c LEFT JOIN company_scope_operator o ON o.scope_id=c.id WHERE c.company_id=$1`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]row{}
		for rows.Next() {
			var raw string
			var r row
			if err := rows.Scan(&raw, &r.id, &r.reason, &r.approved, &r.entered, &r.at); err != nil {
				t.Fatal(err)
			}
			out[raw] = r
		}
		return out
	}
	before := read()
	if !before["person.example"].entered || before["agent.example"].entered {
		t.Fatalf("%+v", before)
	}
	var seen []int64
	for _, r := range before {
		seen = append(seen, r.id)
	}
	save := func(seen []int64, reason string, values ...string) (int, error) {
		inputs := make([]ScopeInput, len(values))
		for i, v := range values {
			inputs[i] = ScopeInput{Value: v}
		}
		n, _, _, err := cs.ReplaceScope(id, inputs, reason, seen, true)
		return n, err
	}
	n, err := save(seen, "", "agent.example", "198.51.100.0/24", "198.51.100.7", "shop portal", "person.example", "new.example", "second keyword")
	if err != nil || n != 7 {
		t.Fatal(n, err)
	}
	after := read()
	for _, raw := range []string{"agent.example", "198.51.100.0/24", "198.51.100.7", "shop portal", "person.example"} {
		if after[raw] != before[raw] {
			t.Errorf("%s: %+v, was %+v", raw, after[raw], before[raw])
		}
	}
	if r := after["new.example"]; !r.approved || !r.entered {
		t.Errorf("new.example: %+v", r)
	}
	if _, there := after["gone.example"]; there || len(after) != 7 {
		t.Errorf("%+v", after)
	}
	// The dialog was opened before that: it knows neither the new rules nor that one is gone.
	if _, err := save(seen, "", "agent.example", "gone.example"); !errors.Is(err, ErrCompanyScopeChanged) {
		t.Fatal(err)
	}
	if now := read(); len(now) != 7 {
		t.Fatalf("%+v", now)
	}
	// To enter the value of an agent by hand is a decision.
	if _, _, _, errs := cs.AddScope(id, []string{"agent.example"}, "", true); len(errs) > 0 {
		t.Fatal(errs)
	}
	if r := read()["agent.example"]; !r.approved || !r.entered {
		t.Errorf("agent.example: %+v", r)
	}
	// An agent that repeats a value changes nothing.
	cs.AddScope(id, []string{"198.51.100.7", "person.example"}, "", false)
	if now := read(); now["198.51.100.7"].entered || !now["person.example"].entered {
		t.Fatalf("%+v", now)
	}
}
