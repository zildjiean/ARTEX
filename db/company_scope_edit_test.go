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

// PostgreSQL and Go write such networks in different ways, and a rule from before
// company_scope_operator is approved but not entered.
func TestScopeRulesAreRecognized(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cs := d.Companies()
	id, _, err := cs.UpsertCompany(fmt.Sprintf("same-%d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, id) })
	raws := []string{"::5.6.7.8", "::5.6.7.0/120", "::1.2.0.0/112", "2001:db8::/48", "198.51.100.7"}
	if n, _, _, errs := cs.AddScope(id, raws, "", false); n != len(raws) {
		t.Fatal(n, errs)
	}
	state := func() (s string) {
		t.Helper()
		if err := d.QueryRow(`SELECT string_agg(c.id||' '||(o.scope_id IS NOT NULL),',' ORDER BY c.id)
FROM company_scope c LEFT JOIN company_scope_operator o ON o.scope_id=c.id WHERE c.company_id=$1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := state()
	inputs := make([]ScopeInput, len(raws))
	for i, raw := range raws {
		inputs[i] = ScopeInput{Value: raw}
	}
	if n, _, errs, err := cs.ReplaceScope(id, inputs, "", nil, true); err != nil || n != len(raws) {
		t.Fatal(n, errs, err)
	}
	if now := state(); now != before {
		t.Errorf("saved unchanged: %s, was %s", now, before)
	}

	if _, err := d.Exec(`UPDATE company_scope SET approved_by_operator=true WHERE company_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{len(raws), 0} { // confirmed, then nothing to do
		if n, skipped, _, errs := cs.AddScope(id, raws, "", true); n != want || skipped != len(raws)-want {
			t.Errorf("%d confirmed, %d skipped, want %d: %v", n, skipped, want, errs)
		}
	}
}
