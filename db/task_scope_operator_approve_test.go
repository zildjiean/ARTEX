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

func TestCanonicalScopeNet(t *testing.T) {
	cases := []struct {
		in, net, kind string
		ok            bool
	}{
		{"203.0.113.7/32", "203.0.113.7/32", "ip", true},
		{" 203.0.113.7/32 ", "203.0.113.7/32", "ip", true},
		{"192.168.1.10/24", "192.168.1.0/24", "cidr", true},
		{"2001:0DB8::0001/128", "2001:db8::1/128", "ip", true},
		{"2001:db8::1/64", "2001:db8::/64", "cidr", true},
		{"::ffff:203.0.113.7/128", "203.0.113.7/32", "ip", true},
		{"203.0.113.7", "", "", false},
		{"203.0.113.7/", "", "", false},
		{"203.0.113.7/33", "", "", false},
		{"fe80::1%eth0/128", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		n, k, ok := canonicalScopeNet(c.in)
		if n != c.net || k != c.kind || ok != c.ok {
			t.Errorf("canonicalScopeNet(%q) = %q, %q, %v; want %q, %q, %v", c.in, n, k, ok, c.net, c.kind, c.ok)
		}
	}
	if got := ipToHostCIDR("::ffff:203.0.113.7"); got != "203.0.113.7/32" {
		t.Errorf("ipToHostCIDR(::ffff:203.0.113.7) = %q, want 203.0.113.7/32", got)
	}
	if got := ipToHostCIDR("2001:0db8::0001"); got != "2001:db8::1/128" {
		t.Errorf("ipToHostCIDR(2001:0db8::0001) = %q, want 2001:db8::1/128", got)
	}
}

// egressCIDRs returns the task's egress ranges as TaskEgressGrants reports them.
func egressCIDRs(t *testing.T, d *DB, taskID int64) map[string]bool {
	t.Helper()
	grants, err := d.TaskEgressGrants(taskID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, g := range grants {
		if g.Kind == "cidr" {
			out[g.Value] = true
		}
	}
	return out
}

// scopeRowsForNet returns the ids of the task's ip/cidr rows for one net.
func scopeRowsForNet(t *testing.T, d *DB, taskID int64, cidr string) []int64 {
	t.Helper()
	rows, err := d.Query(`SELECT id FROM task_scope WHERE task_id=$1 AND kind IN ('ip','cidr') AND net=$2::cidr ORDER BY id`, taskID, cidr)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// TestRevokeClosesEgressForSameNetRows pins the revoke side of the approval fix:
// whichever path wrote a single-host row, after the operator approves the net and
// revokes the one row they see, egress for that net is closed, as it was before.
func TestRevokeClosesEgressForSameNetRows(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	newTask := func(name string) int64 {
		task, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
		return task.ID
	}
	const host = "203.0.113.70/32"
	revokeOne := func(t *testing.T, taskID int64) {
		t.Helper()
		ids := scopeRowsForNet(t, d, taskID, host)
		if len(ids) == 0 {
			t.Fatal("no scope row for the net")
		}
		if !egressCIDRs(t, d, taskID)[host] {
			t.Fatalf("egress does not include %s after the approval", host)
		}
		deleted, err := assets.DeleteTaskScope(taskID, ids[0])
		if err != nil || !deleted {
			t.Fatalf("DeleteTaskScope = %v, %v", deleted, err)
		}
		if left := scopeRowsForNet(t, d, taskID, host); len(left) != 0 {
			t.Fatalf("rows left for %s after revoke: %v", host, left)
		}
		if egressCIDRs(t, d, taskID)[host] {
			t.Fatalf("egress still open for %s after revoke", host)
		}
	}

	t.Run("fresh agent row approved from the banner", func(t *testing.T) {
		taskID := newTask("revoke fresh")
		if err := assets.AddAutoScope(taskID, "ip", "", "", "203.0.113.70"); err != nil {
			t.Fatal(err)
		}
		if _, err := assets.AddOperatorScope(taskID, "cidr", host, ""); err != nil {
			t.Fatal(err)
		}
		if ids := scopeRowsForNet(t, d, taskID, host); len(ids) != 1 {
			t.Fatalf("rows for %s = %v, want one", host, ids)
		}
		revokeOne(t, taskID)
	})

	t.Run("legacy ip and cidr /32 twins", func(t *testing.T) {
		taskID := newTask("revoke legacy twin")
		if err := assets.AddAutoScope(taskID, "ip", "", "", "203.0.113.70"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator)
			VALUES ($1, 'cidr', $2::cidr, 'manual', TRUE)`, taskID, host); err != nil {
			t.Fatal(err)
		}
		if _, err := assets.AddOperatorScope(taskID, "ip", "203.0.113.70", ""); err != nil {
			t.Fatal(err)
		}
		if ids := scopeRowsForNet(t, d, taskID, host); len(ids) != 2 {
			t.Fatalf("rows for %s = %v, want the two legacy twins", host, ids)
		}
		revokeOne(t, taskID)
	})

	t.Run("manual assets page cidr /32", func(t *testing.T) {
		taskID := newTask("revoke manual assets")
		if err := assets.AddAutoScope(taskID, "ip", "", "", "203.0.113.70"); err != nil {
			t.Fatal(err)
		}
		if _, err := assets.RegisterTaskAssetScopes(taskID, []ScopeInput{{Kind: "cidr", Value: host}}); err != nil {
			t.Fatal(err)
		}
		if _, err := assets.AddOperatorScope(taskID, "cidr", host, ""); err != nil {
			t.Fatal(err)
		}
		ids := scopeRowsForNet(t, d, taskID, host)
		if len(ids) != 1 {
			t.Fatalf("rows for %s = %v, want one", host, ids)
		}
		revokeOne(t, taskID)
	})

	t.Run("revoke leaves other nets and other tasks alone", func(t *testing.T) {
		taskID := newTask("revoke isolation")
		other := newTask("revoke isolation other")
		for _, id := range []int64{taskID, other} {
			if _, err := assets.AddOperatorScope(id, "ip", "203.0.113.70", ""); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := assets.AddOperatorScope(taskID, "cidr", "203.0.113.0/24", ""); err != nil {
			t.Fatal(err)
		}
		revokeOne(t, taskID)
		if !egressCIDRs(t, d, taskID)["203.0.113.0/24"] {
			t.Fatal("revoking the /32 closed the /24")
		}
		if !egressCIDRs(t, d, other)[host] {
			t.Fatal("revoking in one task closed the net in another task")
		}
	})
}
