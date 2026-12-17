package db

import (
	"testing"
)

// TestOperatorApproveMarksExistingIPRow pins the scope banner approval of an
// agent-discovered address (ton-ai-pentest task 89): the banner sends the row's
// net ("203.0.113.34/32") with kind ip. The operator approval must promote that
// ip row instead of adding a cidr row beside it, which left the ip row
// unapproved and kept it in the banner. A legacy cidr /32 row for the same net
// is approved too, and a different net is left alone.
func TestOperatorApproveMarksExistingIPRow(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("operator approve ip row", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	if err := assets.AddAutoScope(task.ID, "ip", "", "", "203.0.113.34"); err != nil {
		t.Fatal(err)
	}
	// A row the pre-fix approval path wrote: same net, kind cidr, unapproved.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator)
		VALUES ($1, 'cidr', '203.0.113.34/32'::cidr, 'agent', FALSE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "ip", "", "", "203.0.113.35"); err != nil {
		t.Fatal(err)
	}

	ts, err := assets.AddOperatorScope(task.ID, "ip", "203.0.113.34/32", "")
	if err != nil {
		t.Fatal(err)
	}
	if ts.Kind != "ip" || !ts.ApprovedByOperator {
		t.Fatalf("approval result = %+v, want an approved ip row", ts)
	}

	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	type key struct{ kind, net string }
	got := map[key]bool{}
	for _, r := range rows {
		k := key{r.Kind, r.Net}
		if _, dup := got[k]; dup {
			t.Fatalf("duplicate scope row %+v", r)
		}
		got[k] = r.ApprovedByOperator
	}
	want := map[key]bool{
		{"ip", "203.0.113.34/32"}:   true,
		{"cidr", "203.0.113.34/32"}: true,
		{"ip", "203.0.113.35/32"}:   false,
	}
	if len(got) != len(want) {
		t.Fatalf("scope rows = %v, want %v", got, want)
	}
	for k, approved := range want {
		if v, ok := got[k]; !ok || v != approved {
			t.Fatalf("scope rows = %v, want %v", got, want)
		}
	}

	// Approving a wider range is a cidr row and does not mark the addresses inside it.
	ts, err = assets.AddOperatorScope(task.ID, "cidr", "203.0.113.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	if ts.Kind != "cidr" {
		t.Fatalf("range approval kind = %q, want cidr", ts.Kind)
	}

	// Egress is unchanged: the approved rows grant the approved nets only.
	egress, err := d.TaskEgressGrants(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	cidrs := map[string]bool{}
	for _, e := range egress {
		if e.Kind == "cidr" {
			cidrs[e.Value] = true
		}
	}
	if !cidrs["203.0.113.34/32"] || !cidrs["203.0.113.0/24"] || len(cidrs) != 2 {
		t.Fatalf("egress cidrs = %v, want 203.0.113.34/32 and 203.0.113.0/24", cidrs)
	}
}
