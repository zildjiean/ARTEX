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

// The same for pictures, also one that is not on a finding yet. A host that only the address
// of a picture names is held while the finding has the picture.
func TestTrafficAgingKeepsWhatPicturesName(t *testing.T) {
	f := newAgingFixture(t)
	task := f.task("old", 60)
	for _, h := range []string{"old.example.com", "shown.example.net"} {
		f.subdomain(h, task)
		f.capture(h, 5, 60)
	}
	ids := f.exchanges("old.example.com")
	x := f.finding(task, `[]`)
	f.bind(x, ids[0])
	picture := func(finding any, url, exchange string) int64 {
		return f.id(`INSERT INTO xfinit_finding_pictures(finding_id,task_id,source,sha256,mime,size,width,height,url,traffic_id)
VALUES($1,$2,'server',repeat('a',64),'image/png',1,1,1,$3,$4) RETURNING id`, finding, task, url, exchange)
	}
	picture(x, "https://old.example.com/1", ids[1])
	picture(nil, "https://shown.example.net/", ids[2]) // not evidence of a finding, only its request stays
	f.expect(f.plan(), map[string]string{"old.example.com": "delete/", "shown.example.net": "delete/"})
	shown := picture(x, "https://shown.example.net/", "")
	f.expect(f.plan(), map[string]string{"old.example.com": "delete/", "shown.example.net": "compress/finding"})
	f.on()
	if last := f.run(); last.Deleted != 2 || last.KeptBound != 3 {
		t.Fatalf("%+v", last)
	}
	got := f.exchanges("old.example.com")
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(ids[:3])); !slices.Equal(got, want) {
		t.Fatalf("left %v, want %v", got, want)
	}
	if n := len(f.exchanges("shown.example.net")); n != 5 {
		t.Fatalf("%d of 5 left on the host of the picture", n)
	}
	f.exec(`DELETE FROM xfinit_finding_pictures WHERE id=$1`, shown)
	if last := f.run(); last.Deleted != 5 {
		t.Fatalf("%+v", last)
	}
}
