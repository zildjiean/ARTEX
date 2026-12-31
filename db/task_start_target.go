package db

import (
	"net/netip"
	"net/url"
	"strings"
)

// The target that a person confirmed for a task (TaskStartTarget) lets the agents of the task
// start further tasks on it. It is withdrawn in the same transaction that moves the task to
// another host, blocks the host or takes it out of the scope: from then on each of these
// tasks waits for a person. The task itself goes on; nothing that it does reads this.
// Taking the change back does not bring the confirmation back.

// withdrawConfirmedTargets takes the confirmation from the tasks, nil = from all, whose
// confirmed target is gone. The target itself stays as a suggestion for linked tasks.
func withdrawConfirmedTargets(q scopeQuerier, taskIDs []int64, gone func(target string) bool) error {
	rows, err := q.Query(`SELECT o.id, COALESCE(o.payload->>'start_target','') FROM tasks t
JOIN exploration_nodes o ON o.exploration_id=t.exploration_id AND o.kind='fact' AND o.state='origin'
WHERE ($1 OR t.id=ANY($2::bigint[])) AND o.payload->>'start_target_confirmed'='true' ORDER BY o.id FOR UPDATE OF o`, taskIDs == nil, taskIDs)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var target string
		if err := rows.Scan(&id, &target); err != nil {
			return err
		}
		if gone(target) {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return err
	}
	rows.Close()
	_, err = q.Exec(`UPDATE exploration_nodes SET payload=payload-'start_target_confirmed'-'start_target_confirmed_for' WHERE id=ANY($1)`, ids)
	return err
}

// companyTaskIDs are the tasks with the company in their scope, never nil.
func companyTaskIDs(q scopeQuerier, companyID int64) ([]int64, error) {
	rows, err := q.Query(`SELECT DISTINCT task_id FROM task_scope WHERE company_id=$1`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ruleChanged withdraws the confirmations that a change of a rule touches: a block rule that
// is new or switched on, and an allow rule that is gone or switched off. before and after are
// nil when there is no such rule.
func ruleChanged(q scopeQuerier, taskIDs []int64, before, after *AssetInterceptRule) error {
	allows := func(r *AssetInterceptRule, target string) bool {
		return r != nil && r.Enabled && r.Action == "allow" && ruleTouches(*r, target)
	}
	if (after == nil || !after.Enabled || after.Action == "allow") && (before == nil || !before.Enabled || before.Action != "allow") {
		return nil
	}
	return withdrawConfirmedTargets(q, taskIDs, func(target string) bool {
		return after != nil && after.Enabled && after.Action != "allow" && ruleTouches(*after, target) || allows(before, target) && !allows(after, target)
	})
}

// ruleTouches reports a rule about the host of target, also one for a page of it.
func ruleTouches(r AssetInterceptRule, target string) bool {
	host, ip := targetHost(target)
	r.Enabled = true
	var domains, ips []string
	if ip.IsValid() {
		ips = []string{host}
	} else {
		domains = []string{host}
	}
	_, _, hit := MatchAssetInterceptRules([]AssetInterceptRule{r}, domains, ips, []string{target, target + "/"})
	return hit || MentionsHost(r.Pattern, host)
}

// scopeRowHolds reports a scope row that covers the host of target, or may do so: what a
// company covers is not looked up.
func scopeRowHolds(kind, domain, network, target string) bool {
	host, ip := targetHost(target)
	if prefix, err := netip.ParsePrefix(network); err == nil {
		return ip.IsValid() && prefix.Contains(ip)
	}
	domain = strings.ToLower(strings.Trim(domain, "."))
	return kind == "company" || domain != "" && (host == domain || strings.HasSuffix(host, "."+domain))
}

func targetHost(target string) (host string, ip netip.Addr) {
	if u, err := url.Parse(target); err == nil {
		host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	ip, _ = netip.ParseAddr(host)
	return host, ip.Unmap()
}

// inTx runs f in a transaction, or in the one that the store already writes on.
func (s *AssetStore) inTx(f func(q scopeQuerier) error) error {
	if s.tx != nil {
		return f(s.tx)
	}
	return s.db.inTx(f)
}

func (d *DB) inTx(f func(q scopeQuerier) error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}
