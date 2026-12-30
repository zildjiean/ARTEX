package server

import (
	"slices"
	"testing"
)

// steps saves the steps of a finding as JSON.
func (f *agingFixture) steps(finding int64, steps string) {
	f.t.Helper()
	f.exec(`INSERT INTO xfinit_finding_steps(finding_id,steps) VALUES($1,$2::jsonb)
ON CONFLICT (finding_id) DO UPDATE SET steps=EXCLUDED.steps`, finding, steps)
}

// A request that a step names stays when the rest of its host is deleted, bound or not, and
// a host that only the steps name is held like one in the report.
func TestTrafficAgingKeepsWhatStepsName(t *testing.T) {
	f := newAgingFixture(t)
	task := f.task("old", 60)
	for _, h := range []string{"old.example.com", "named.example.net"} {
		f.subdomain(h, task)
		f.capture(h, 4, 60)
	}
	ids := f.exchanges("old.example.com")
	x := f.finding(task, `[]`)
	f.bind(x, ids[0])
	f.expect(f.plan(), map[string]string{"old.example.com": "delete/", "named.example.net": "delete/"})
	f.steps(x, `[{"action":"open","traffic_id":" `+ids[1]+` "},{"action":"look","traffic_id":""},{"action":"go on","url":"https://named.example.net/admin"}]`)
	f.expect(f.plan(), map[string]string{"old.example.com": "delete/", "named.example.net": "compress/finding"})
	f.on()
	if last := f.run(); last.Deleted != 2 || last.KeptBound != 2 {
		t.Fatalf("%+v", last)
	}
	got, want := f.exchanges("old.example.com"), ids[:2]
	slices.Sort(got)
	if want = slices.Sorted(slices.Values(want)); !slices.Equal(got, want) {
		t.Fatalf("left %v, want %v", got, want)
	}
	if n := len(f.exchanges("named.example.net")); n != 4 {
		t.Fatalf("%d of 4 left on the host in the steps", n)
	}
	// Without the step the request is like any other.
	f.steps(x, `[]`)
	if last := f.run(); last.Deleted != 5 {
		t.Fatalf("%+v", last)
	}
}
