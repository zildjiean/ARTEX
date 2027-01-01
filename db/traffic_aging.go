package db

import (
	"cmp"
	"context"
	"database/sql"
	"time"
)

// What the aging of captured traffic (server/traffic_aging.go) has to know from
// PostgreSQL: which hosts belong to which task, when a task ended, and which findings
// still need their traffic. The traffic index itself only knows hosts.

// AgingTask is one task, deleted and archived ones included.
type AgingTask struct {
	ID   int64
	Name string
	// Done is false for a created, queued, running or paused task.
	Done bool
	// Placed: a person said which hosts it is about, see agingPlaced.
	Placed bool
	// Waits: it waits for its target, see agingWaits.
	Waits bool
	// Since is when it ended, or when its archive was restored.
	Since time.Time
	// Uses are the tasks whose results this one reads.
	Uses []int64
}

// AgingHostRule says that a host belongs to a task. Some rules name a host, others only
// come near it: what the product registers by itself beside a target is no reason to
// delete the traffic of a host that nobody named.
//
//	exact    names this name or address
//	domain   names it and everything below it (a person or the scope of the task said so)
//	cidr     names every address in it
//	host     names it, and comes near what is below it
//	derived  comes near it and what is below it
//	near     comes near this name or address only
type AgingHostRule struct {
	TaskID      int64
	Kind, Value string
	Asset       int64 // of a finding, 0 otherwise
}

// AgingFinding is one finding.
type AgingFinding struct {
	ID, TaskID int64
	Rules      []AgingHostRule // from its assets
	Text       string          // all it says, for hosts it mentions
	Bound      []string        // hosts of the requests bound to it
	Released   []string        // hosts a person confirmed for it
}

// AgingHolder is something that may still need the traffic of a host: a task, a chat, a
// retest (with the id of its finding), a trigger of an agent, or a traffic rule or hook.
type AgingHolder struct {
	Kind string `json:"kind"`
	ID   int64  `json:"id"`
}

// Compare orders holders for display.
func (h AgingHolder) Compare(o AgingHolder) int {
	return cmp.Or(cmp.Compare(o.Kind, h.Kind), cmp.Compare(h.ID, o.ID))
}

// AgingName is something a holder says about hosts. Kind is text, operator (a text that a
// person wrote), task (all hosts of the task with this id), domain, exact, cidr, keyword,
// fuzzy_domain, fuzzy_ip or fuzzy_url.
type AgingName struct {
	Holder      AgingHolder
	Ended       time.Time // zero: not ended
	Kind, Value string
}

// AgingFacts is one consistent reading.
type AgingFacts struct {
	Tasks    []AgingTask
	Rules    []AgingHostRule
	Findings []AgingFinding
	// Names is what unfinished and recent work says about hosts.
	Names []AgingName
	// FindingTask is the task of each finding.
	FindingTask map[int64]int64
	// Bound are the ids of all exchanges that stay as evidence, see agingEvidence.
	Bound map[string]bool
	// Archiving is true while a task is being archived, restored or deleted.
	Archiving bool
	// Mark changes with everything above that can forbid a deletion.
	Mark AgingMark
	// Now is the clock of PostgreSQL.
	Now time.Time
}

// AgingMark is a fingerprint of the facts. Work changes with nearly everything a running
// task does, Rules only with what people decide or write, the states of tasks, and findings.
type AgingMark struct{ Rules, Work string }

// agingAssetValues lists the hosts of an asset. The product registers the root domain of
// every target as an asset of its own (linkHostAssets), so a root_domain asset alone does
// not say that anybody named it. One that a person, a goal or a tool call added has a scope
// row beside it. Addresses, DNS records and certificates were found, not named.
const agingAssetValues = `CROSS JOIN LATERAL (
    SELECT CASE WHEN a.type='root_domain' THEN 'derived' ELSE 'host' END AS kind, a.domain AS value
    UNION ALL SELECT 'derived', a.root_domain WHERE a.type='root_domain'
    UNION ALL SELECT CASE WHEN a.type='ip' OR COALESCE(a.domain,a.url,'')='' THEN 'exact' ELSE 'near' END, a.ip
    UNION ALL SELECT 'exact', substring(a.url from ` + agingURLHost + `)
    UNION ALL SELECT 'near', unnest(a.record_value)
    UNION ALL SELECT 'near', unnest(a.bound_domains)
) v`

const agingFindingAssets = `SELECT f.id AS finding_id, f.task_id, x.value::bigint AS asset_id FROM findings f
    CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END) x(value)
    WHERE x.value ~ '^[0-9]{1,18}$'`

// agingFindingExtra is what the structured steps and the pictures of finding f say (fork,
// patches AM and AO).
const agingFindingExtra = `(SELECT string_agg(v#>>'{}',E'\n') FROM xfinit_finding_steps x, jsonb_path_query(x.steps,'$[*].*') v WHERE x.finding_id=f.id),
    (SELECT string_agg(concat_ws(E'\n',x.url,x.title),E'\n') FROM xfinit_finding_pictures x WHERE x.finding_id=f.id)`

// agingEvidence are the ids of the exchanges that stay when the rest of their host is
// deleted: those copied as evidence, and those that a step or a picture names, also a picture
// that no finding has yet. They can name a request that is not bound, and then the store has
// its only copy.
const agingEvidence = `SELECT source_traffic_id FROM traffic_evidence_snapshots
UNION SELECT btrim(v#>>'{}') FROM xfinit_finding_steps, jsonb_path_query(steps,'$[*].traffic_id') v
UNION SELECT btrim(traffic_id) FROM xfinit_finding_pictures`

const agingArchiving = `SELECT EXISTS(SELECT 1 FROM task_archives WHERE state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting'))`

// When a task counts as done, and since when.
const (
	agingDone = `(t.deleted_at IS NOT NULL OR (t.status IN ('done','failed','timeout') AND NOT t.paused AND NOT t.queued))`
	agingEnd  = `GREATEST(COALESCE(t.completed_at,t.updated_at),t.deleted_at,r.restarted_at)`
)

// TargetApprovalReason begins the reason of every scope row that came with the approval of a
// target request.
const TargetApprovalReason = "target-gate approval"

// MarkTargetApproval marks the row of an address that is not yet a decision of a person,
// before the approval of a target request turns it into a manual one. Without the mark such a
// row would place the task, although the agent chose the address.
func MarkTargetApproval(tx *sql.Tx, taskID int64, value string) error {
	// The same form as AddOperatorScope stores: an IPv4 network can be written as IPv6.
	scope, err := ParseScopeLine(value)
	if err != nil || scope.Net == "" {
		return nil // a name, which agingPlaced does not count as exact_host, or no scope at all
	}
	_, err = tx.Exec(`UPDATE task_scope SET reason=concat_ws(': ',$3::text,NULLIF(reason,''))
 WHERE task_id=$1 AND net=$2::cidr AND source<>'manual' AND COALESCE(reason,'') NOT LIKE $3||'%'`, taskID, scope.Net, TargetApprovalReason)
	return err
}

// agingWaits is true for a task that waits for a person to choose its target and never ran a
// step. It has made no request, so there is no traffic of its own that an unknown host could
// hide. What its text names is held like the names of any other unfinished task.
const agingWaits = `(t.paused AND t.queue_mode='` + QueueModeTarget + `' AND t.first_run_at IS NULL)`

// agingPlaced is true for a task when a person said which hosts it is about, and a column
// proves that it was a person. Everything else places nothing and only adds holds: rows of
// agents, imports and the product itself, a source value that nobody has decided on, and
// tables that do not say who wrote a row. The table in the pull request of patch AD lists
// every writer; TestTrafficAgingOnlyPeoplePlaceATask runs them.
//
//   - a scope row with source manual that names a domain or a network. approved_by_operator is
//     no proof here: a task that an agent starts inherits it. A row that came with the approval
//     of a target request does not count, see MarkTargetApproval, and neither does exact_host.
//   - a scope row with source manual for a company that has a domain or a network that a
//     person entered (company_scope_operator). approved_by_operator is no proof here either:
//     migration 0025 and an older edit dialog set it for rows of agents. Assets of the company
//     never count, agents register them.
//   - an asset with a host that a person linked. An app has no host.
//
// An ICP number or a keyword leads only to what others register. Egress is copied from
// companies, once also from assets of agents. An allow rule and an approved target answer
// whether a host may be reached, not what the task is about, and do not say who wrote them
// or that an agent chose the host.
const agingPlaced = `(EXISTS (SELECT 1 FROM task_scope s WHERE s.task_id=t.id AND s.source='manual' AND COALESCE(s.reason,'') NOT LIKE '` + TargetApprovalReason + `%' AND (s.kind IN ('root_domain','subdomain','ip','cidr')
        OR s.kind='company' AND EXISTS (SELECT 1 FROM company_scope c JOIN company_scope_operator o ON o.scope_id=c.id
            WHERE c.company_id=s.company_id AND c.kind IN ('domain','ip','cidr'))))
    OR EXISTS (SELECT 1 FROM task_asset_links l JOIN assets a ON a.id=l.asset_id
        WHERE l.task_id=t.id AND l.source='manual' AND a.type<>'app' AND concat(a.domain,a.ip,a.url)<>''))`

const agingURLHost = `'^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?(\[[^\]]+\]|[^/:?#]+)'`

// agingNameQuery reads every place in which work that is not done, or ended after $1,
// names hosts. docs: the table in the pull request of patch AD.
var agingNameQuery = `WITH o AS (
    SELECT t.id, t.exploration_id, t.company_id, t.parent_ref, t.name, t.description, t.goal, CASE WHEN ` + agingDone + ` THEN ` + agingEnd + ` END AS ended
    FROM tasks t LEFT JOIN traffic_aging_restarts r ON r.task_id=t.id WHERE NOT ` + agingDone + ` OR ` + agingEnd + `>$1
), co AS (
    SELECT id, ended, company_id FROM o WHERE company_id IS NOT NULL
    UNION SELECT o.id, o.ended, s.company_id FROM o JOIN task_scope s ON s.task_id=o.id WHERE s.company_id IS NOT NULL
), icp AS (
    SELECT o.id, o.ended, s.value FROM o JOIN task_scope s ON s.task_id=o.id WHERE s.kind='icp'
    UNION SELECT co.id, co.ended, c.value FROM co JOIN company_scope c ON c.company_id=co.company_id WHERE c.kind='icp'
)
SELECT 'task', id, ended, 'operator', concat_ws(E'\n',name,description,goal) FROM o
UNION ALL SELECT 'task', o.id, o.ended, 'operator', concat_ws(E'\n',e.description,e.goal) FROM o JOIN explorations e ON e.id=o.exploration_id
UNION ALL SELECT 'task', o.id, o.ended, 'operator', c.text FROM o JOIN task_constraints c ON c.exploration_id=o.exploration_id
UNION ALL SELECT 'task', o.id, o.ended, 'text', n.payload::text FROM o JOIN exploration_nodes n ON n.exploration_id=o.exploration_id
UNION ALL SELECT 'task', o.id, o.ended, 'operator', concat_ws(E'\n',a.summary,a.detail) FROM o JOIN activity a ON a.exploration_id=o.exploration_id WHERE a.worker='user'
UNION ALL SELECT 'task', o.id, o.ended, 'text', concat_ws(E'\n',c.domain,c.note) FROM o JOIN task_credentials c ON c.task_id=o.id
UNION ALL SELECT 'task', o.id, o.ended, 'text', concat_ws(E'\n',c.surface,c.evidence) FROM o JOIN coverage_ledger c ON c.task_id=o.id
UNION ALL SELECT 'task', o.id, o.ended, 'text', concat_ws(E'\n',c.surface,c.evidence) FROM o JOIN coverage_frontier c ON c.task_id=o.id
UNION ALL SELECT 'task', o.id, o.ended, 'text', i.tool_input::text FROM o JOIN intercept_pending i ON i.task_id=o.id::text WHERE i.status IN ('pending','allowed')
UNION ALL SELECT 'task', o.id, o.ended, CASE WHEN s.net IS NOT NULL THEN 'cidr' WHEN s.kind='keyword' THEN 'keyword' ELSE 'domain' END, COALESCE(s.net::text,s.domain,s.value)
    FROM o JOIN task_scope s ON s.task_id=o.id WHERE s.kind NOT IN ('company','icp')
UNION ALL SELECT 'task', o.id, o.ended, s.kind, s.value FROM o JOIN task_scope_egress s ON s.task_id=o.id
UNION ALL SELECT 'task', o.id, o.ended, CASE WHEN i.kind LIKE 'fuzzy%' THEN i.kind WHEN i.kind='cidr' THEN 'cidr' ELSE 'domain' END, i.pattern
    FROM o JOIN task_intercept_rules i ON i.task_id=o.id WHERE i.enabled AND i.action='allow'
UNION ALL SELECT 'task', co.id, co.ended, CASE WHEN c.net IS NOT NULL THEN 'cidr' WHEN c.kind='keyword' THEN 'keyword' ELSE 'domain' END, COALESCE(c.net::text,c.domain,c.value)
    FROM co JOIN company_scope c ON c.company_id=co.company_id WHERE c.kind<>'icp'
UNION ALL SELECT DISTINCT 'task', co.id, co.ended, v.kind, v.value FROM co JOIN assets a ON a.company_id=co.company_id ` + agingAssetNames + `
UNION ALL SELECT DISTINCT 'task', icp.id, icp.ended, v.kind, v.value FROM icp JOIN assets a ON icp.value IN (` + agingICP("a.icp") + `,` + agingICP("a.app_icp") + `) ` + agingAssetNames + `
-- Assets of the task itself make the host belong to it; here only names that may be unreadable.
UNION ALL SELECT DISTINCT 'task', o.id, o.ended, v.kind, v.value FROM o JOIN assets a ON o.id=ANY(a.task_ids) OR EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id=o.id AND l.asset_id=a.id) ` + agingAssetNames + ` AND v.value ~ '[^\x01-\x7f]'
UNION ALL SELECT 'task', o.id, o.ended, 'task', o.parent_ref FROM o WHERE o.parent_ref ~ '^[0-9]{1,18}$'
UNION ALL SELECT 'task', o.id, o.ended, 'task', t.id::text FROM o JOIN tasks t ON t.parent_ref=o.id::text
-- An approval of a task counts as long as the task. One of a chat, or of nothing known, until it is revoked.
UNION ALL SELECT CASE WHEN p.task_id IS NOT NULL THEN 'task' ELSE 'chat' END, COALESCE(p.task_id,p.conversation_id,0), o.ended, 'domain', v.value
    FROM target_pins p LEFT JOIN o ON o.id=p.task_id CROSS JOIN LATERAL (SELECT p.host AS value UNION SELECT unnest(p.pinned_ips)) v
    WHERE p.status='active' AND (o.id IS NOT NULL OR p.task_id IS NULL OR NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id=p.task_id))
UNION ALL SELECT 'chat', c.id, c.updated_at, 'operator', c.title FROM conversations c WHERE c.updated_at>$1
UNION ALL SELECT 'chat', a.conversation_id, a.created_at, 'operator', concat_ws(E'\n',a.summary,a.detail) FROM conversation_activities a WHERE a.kind='user' AND a.created_at>$1
UNION ALL SELECT 'chat', i.conversation_id, i.created_at, 'text', i.tool_input::text FROM intercept_pending i WHERE i.conversation_id IS NOT NULL AND i.status IN ('pending','allowed') AND i.created_at>$1
UNION ALL SELECT CASE WHEN s.task_id IS NOT NULL THEN 'task' ELSE 'chat' END, COALESCE(s.task_id,s.conversation_id), q.created_at, 'operator', q.question
    FROM side_question_requests q JOIN side_question_sessions s USING (session_key) WHERE q.created_at>$1
UNION ALL SELECT 'retest', x.finding_id, x.ended, x.kind, x.value FROM (
    SELECT q.finding_id, CASE WHEN q.status IN ('completed','failed','stopped') THEN COALESCE(q.finished_at,q.created_at) END AS ended, v.kind, v.value
    FROM finding_retests q JOIN findings f ON f.id=q.finding_id CROSS JOIN LATERAL (
        SELECT 'text' AS kind, concat_ws(E'\n',q.notes,q.snapshot::text,q.summary,q.evidence,f.name,f.summary,f.evidence,f.report,` + agingFindingExtra + `) AS value
        UNION ALL SELECT 'task', f.task_id::text WHERE f.task_id IS NOT NULL) v) x WHERE x.ended IS NULL OR x.ended>$1
UNION ALL SELECT 'trigger', id, NULL, 'operator', concat_ws(E'\n',interval_message,finding_message,goal_message,task_timeout_message,tool_call_message,task_create_message) FROM agent_triggers WHERE enabled
UNION ALL SELECT 'rule', id, NULL, 'text', concat_ws(E'\n',name,note,matchers::text,actions::text) FROM traffic_rewrite_rules WHERE enabled
UNION ALL SELECT 'rule', id, NULL, 'text', concat_ws(E'\n',name,note,matchers::text) FROM traffic_tamper_hooks WHERE enabled`

// agingAssetNames: a certificate or DNS record of another owner says nothing about the
// work, so only what the asset itself is called counts here.
const agingAssetNames = `CROSS JOIN LATERAL (
    SELECT 'domain' AS kind, a.domain AS value
    UNION ALL SELECT 'domain', a.root_domain WHERE a.type='root_domain'
    UNION ALL SELECT 'exact', a.ip
    UNION ALL SELECT 'exact', substring(a.url from ` + agingURLHost + `)
    UNION ALL SELECT 'exact', unnest(a.bound_domains)
) v WHERE v.value<>''`

// agingICP is NormalizeICP in SQL. A scope stores the number in this form, an asset as it was
// found.
func agingICP(column string) string {
	return `lower(regexp_replace(` + column + `,'[[:space:]]+','','g'))`
}

// agingRows changes with every insert, update and delete in a table: a new version of a
// row carries the id of its transaction. It reads no long texts.
func agingRows(table string) string {
	return `(SELECT concat_ws(',',count(*),sum(xmin::text::bigint)) FROM ` + table + `)`
}

// agingAssetsKey counts the calls of the asset API. Its assets look like those of agents.
const agingAssetsKey = "traffic_aging_assets_entered"

// AssetsEntered has to follow when a person has written assets, so that a running deletion
// makes a new plan before it goes on.
func (d *DB) AssetsEntered() error {
	_, err := d.Exec(`INSERT INTO settings(key,value) VALUES($1,'1')
ON CONFLICT(key) DO UPDATE SET value=(settings.value::bigint+1)::text, updated_at=now()`, agingAssetsKey)
	return err
}

// agingMark is cheap enough to be asked before every batch. Every change of it costs a new
// plan before the next deletion, so it holds what people decide, and evidence. What a running
// task writes by itself, sometimes many times a second, belongs in agingWorkMark: a call that a
// rule or the model approved, a target that Turbo accepted, a goal, hint, login, constraint or
// scope row of an agent. Where the writer is not known, it counts as a person.
// A highest id alone is no mark: a lower one that is committed later would never be
// seen, nor with the count when another one is deleted meanwhile.
var agingMark = `SELECT concat_ws('/',
 (SELECT md5(COALESCE(string_agg(concat_ws(',',id,status,paused,queued,queue_mode='target',completed_at,deleted_at,company_id,parent_ref,exploration_id,hashtext(concat_ws(E'\n',name,description,goal))),';' ORDER BY id),'')) FROM tasks),
 (SELECT sum(hashtext(agent_triggers::text)) FROM (SELECT id,enabled,interval_message,finding_message,goal_message,task_timeout_message,tool_call_message,task_create_message FROM agent_triggers) agent_triggers),
 (SELECT sum(hashtext(x::text)) FROM (SELECT id,enabled,name,note,matchers,actions FROM traffic_rewrite_rules) x),
 (SELECT sum(hashtext(x::text)) FROM (SELECT id,enabled,name,note,matchers FROM traffic_tamper_hooks) x),
 (SELECT concat_ws(',',sum(a.n),sum(a.ids),max(a.id)) FROM tasks t CROSS JOIN LATERAL (SELECT count(*) AS n, sum(id) AS ids, max(id) AS id FROM activity WHERE exploration_id=t.exploration_id AND worker='user') a WHERE NOT ` + agingDone + `),
 (SELECT concat_ws(',',count(*),sum(id),max(id)) FROM conversation_activities WHERE kind='user'),
 (SELECT concat_ws(',',count(*),sum(ordinal),max(ordinal)) FROM side_question_requests),
 (SELECT sum(hashtext(id||title)) FROM conversations),
 (SELECT sum(hashtext(n.id||n.payload::text)) FROM tasks t JOIN exploration_nodes n ON n.exploration_id=t.exploration_id AND n.kind IN ('goal','hint') AND COALESCE(n.origin,'human')='human'),
 (SELECT sum(hashtext(concat_ws(E'\n',id,description,goal))) FROM explorations),
 (` + agingArchiving + `),
 ` + agingRows("task_constraints WHERE COALESCE(origin,'human')='human'") + `,` + agingRows("target_pins WHERE decided_by<>'turbo'") + `,` + agingRows("task_intercept_rules") + `,
 ` + agingRows("task_scope WHERE source='manual'") + `,` + agingRows("task_scope_egress") + `,` + agingRows("company_scope_operator") + `,` + agingRows("settings WHERE key='"+agingAssetsKey+"'") + `,` + agingRows("task_relations") + `,
 ` + agingRows("task_asset_links WHERE source='manual'") + `,` + agingRows("task_credentials WHERE source='user'") + `,` + agingRows("intercept_pending WHERE status='allowed' AND decided_by IN ('human','')") + `,
 ` + agingRows("findings") + `,` + agingRows("finding_retests") + `,` + agingRows("finding_traffic_bindings") + `,` + agingRows("traffic_evidence_snapshots") + `,` + agingRows("xfinit_finding_steps") + `,` + agingRows("xfinit_finding_pictures") + `,
 ` + agingRows("traffic_aging_releases") + `,` + agingRows("traffic_aging_restarts") + `)`

var agingWorkMark = `SELECT concat_ws('/',
 ` + agingRows("assets") + `,` + agingRows("task_asset_links") + `,` + agingRows("exploration_anchors") + `,` + agingRows("exploration_nodes") + `,
 ` + agingRows("coverage_ledger") + `,` + agingRows("coverage_frontier") + `,
 ` + agingRows("task_constraints") + `,` + agingRows("target_pins") + `,` + agingRows("task_scope") + `,` + agingRows("company_scope") + `,` + agingRows("task_credentials") + `,
 ` + agingRows("intercept_pending") + `)`

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// agingTx reads one state.
func (d *DB) agingTx(ctx context.Context) (*sql.Tx, error) {
	return d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
}

// TrafficAgingMark reads the present mark, through q when it is a transaction. Without
// work it leaves that part empty.
func (d *DB) TrafficAgingMark(ctx context.Context, q rowQuerier, work bool) (mark AgingMark, err error) {
	if q == nil {
		tx, err := d.agingTx(ctx)
		if err != nil {
			return mark, err
		}
		defer tx.Rollback() //nolint:errcheck // read only
		q = tx
	}
	// For the rest of the transaction, also when that goes on with the facts: compiling these
	// long queries takes PostgreSQL seconds, running them takes less.
	var jit string
	if err = q.QueryRowContext(ctx, `SELECT set_config('jit','off',true)`).Scan(&jit); err != nil {
		return mark, err
	}
	if err = q.QueryRowContext(ctx, agingMark).Scan(&mark.Rules); err != nil || !work {
		return mark, err
	}
	err = q.QueryRowContext(ctx, agingWorkMark).Scan(&mark.Work)
	return mark, err
}

// TrafficAgingFacts reads everything a plan is made of. Work that ended before cutoff no
// longer counts for the names.
func (d *DB) TrafficAgingFacts(ctx context.Context, cutoff time.Time) (f AgingFacts, err error) {
	tx, err := d.agingTx(ctx)
	if err != nil {
		return f, err
	}
	defer tx.Rollback() //nolint:errcheck // read only
	if f.Mark, err = d.TrafficAgingMark(ctx, tx, true); err != nil {
		return f, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT (`+agingArchiving+`), clock_timestamp()`).Scan(&f.Archiving, &f.Now); err != nil {
		return f, err
	}

	tasks := map[int64]int{}
	err = eachRow(ctx, tx, `SELECT t.id, COALESCE(NULLIF(t.name,''),left(t.description,80)),
 `+agingDone+`, `+agingEnd+`, `+agingDone+` OR `+agingPlaced+`, `+agingWaits+`
FROM tasks t LEFT JOIN traffic_aging_restarts r ON r.task_id=t.id ORDER BY t.id`, func(rows *sql.Rows) error {
		var t AgingTask
		if err := rows.Scan(&t.ID, &t.Name, &t.Done, &t.Since, &t.Placed, &t.Waits); err != nil {
			return err
		}
		tasks[t.ID] = len(f.Tasks)
		f.Tasks = append(f.Tasks, t)
		return nil
	})
	if err != nil {
		return f, err
	}
	err = eachRow(ctx, tx, `SELECT task_id, source_task_id FROM task_relations`, func(rows *sql.Rows) error {
		var id, uses int64
		if err := rows.Scan(&id, &uses); err != nil {
			return err
		}
		if i, ok := tasks[id]; ok {
			f.Tasks[i].Uses = append(f.Tasks[i].Uses, uses)
		}
		return nil
	})
	if err != nil {
		return f, err
	}

	err = eachRow(ctx, tx, `WITH link AS (
    SELECT unnest(task_ids) AS task_id, id AS asset_id FROM assets
    UNION SELECT task_id, asset_id FROM task_asset_links
    UNION SELECT t.id, x.asset_id FROM exploration_anchors x JOIN exploration_nodes n ON n.id=x.node_id JOIN tasks t ON t.exploration_id=n.exploration_id
    UNION SELECT fa.task_id, fa.asset_id FROM (`+agingFindingAssets+`) fa WHERE fa.task_id IS NOT NULL
)
SELECT l.task_id, v.kind, v.value FROM link l JOIN assets a ON a.id=l.asset_id `+agingAssetValues+` WHERE v.value<>''
-- An auto row stands for one asset an agent inserted, and a subdomain row for one name.
UNION SELECT task_id, CASE WHEN net IS NOT NULL THEN 'cidr' WHEN kind='root_domain' AND source<>'auto' THEN 'domain' ELSE 'host' END, COALESCE(net::text,domain) FROM task_scope WHERE COALESCE(net::text,domain,'')<>''
UNION SELECT s.task_id, CASE WHEN c.net IS NULL THEN 'domain' ELSE 'cidr' END, COALESCE(c.net::text,c.domain)
    FROM task_scope s JOIN company_scope c ON c.company_id=s.company_id WHERE s.kind='company' AND COALESCE(c.net::text,c.domain,'')<>''
UNION SELECT task_id, kind, value FROM task_scope_egress
UNION SELECT task_id, CASE kind WHEN 'cidr' THEN 'cidr' WHEN 'domain_suffix' THEN 'domain' ELSE 'exact' END,
    CASE kind WHEN 'exact_url' THEN substring(pattern from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?(\[[^\]]+\]|[^/:?#]+)') ELSE pattern END
    FROM task_intercept_rules WHERE enabled AND action='allow' AND kind IN ('exact_domain','exact_ip','exact_url','domain_suffix','cidr')`,
		func(rows *sql.Rows) error {
			var r AgingHostRule
			var value sql.NullString
			if err := rows.Scan(&r.TaskID, &r.Kind, &value); err != nil {
				return err
			}
			if r.Value = value.String; r.Value != "" {
				f.Rules = append(f.Rules, r)
			}
			return nil
		})
	if err != nil {
		return f, err
	}

	findings := map[int64]int{}
	err = eachRow(ctx, tx, `SELECT f.id, COALESCE(f.task_id,0), concat_ws(E'\n',f.name,f.summary,f.evidence,f.report,f.counterevidence,f.verification_note,f.confidence_rationale,`+agingFindingExtra+`)
FROM findings f ORDER BY f.id`, func(rows *sql.Rows) error {
		var x AgingFinding
		if err := rows.Scan(&x.ID, &x.TaskID, &x.Text); err != nil {
			return err
		}
		findings[x.ID] = len(f.Findings)
		f.Findings = append(f.Findings, x)
		return nil
	})
	if err != nil {
		return f, err
	}
	err = eachRow(ctx, tx, `SELECT DISTINCT b.finding_id, COALESCE(substring(s.url from `+agingURLHost+`),'')
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id`, func(rows *sql.Rows) error {
		var id int64
		var host string
		if err := rows.Scan(&id, &host); err != nil {
			return err
		}
		if i, ok := findings[id]; ok {
			f.Findings[i].Bound = append(f.Findings[i].Bound, host)
		}
		return nil
	})
	if err != nil {
		return f, err
	}
	err = eachRow(ctx, tx, `SELECT DISTINCT fa.finding_id, a.id, v.kind, v.value FROM (`+agingFindingAssets+`) fa
JOIN assets a ON a.id=fa.asset_id `+agingAssetValues+` WHERE v.value<>''`, func(rows *sql.Rows) error {
		var id int64
		var r AgingHostRule
		if err := rows.Scan(&id, &r.Asset, &r.Kind, &r.Value); err != nil {
			return err
		}
		if i, ok := findings[id]; ok {
			f.Findings[i].Rules = append(f.Findings[i].Rules, r)
		}
		return nil
	})
	if err != nil {
		return f, err
	}
	err = eachRow(ctx, tx, `SELECT finding_id, host FROM traffic_aging_releases`, func(rows *sql.Rows) error {
		var id int64
		var host string
		if err := rows.Scan(&id, &host); err != nil {
			return err
		}
		if i, ok := findings[id]; ok {
			f.Findings[i].Released = append(f.Findings[i].Released, host)
		}
		return nil
	})
	if err != nil {
		return f, err
	}

	f.FindingTask = map[int64]int64{}
	err = eachRow(ctx, tx, `SELECT id, task_id FROM findings WHERE task_id IS NOT NULL`, func(rows *sql.Rows) error {
		var id, task int64
		if err := rows.Scan(&id, &task); err != nil {
			return err
		}
		f.FindingTask[id] = task
		return nil
	})
	if err != nil {
		return f, err
	}
	err = eachRow(ctx, tx, agingNameQuery, func(rows *sql.Rows) error {
		var x AgingName
		var ended sql.NullTime
		var value sql.NullString
		if err := rows.Scan(&x.Holder.Kind, &x.Holder.ID, &ended, &x.Kind, &value); err != nil {
			return err
		}
		if x.Ended, x.Value = ended.Time, value.String; x.Value != "" {
			f.Names = append(f.Names, x)
		}
		return nil
	}, cutoff)
	if err != nil {
		return f, err
	}

	f.Bound = map[string]bool{}
	err = eachRow(ctx, tx, `SELECT id FROM (`+agingEvidence+`) e(id) WHERE id<>''`, func(rows *sql.Rows) error {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		f.Bound[id] = true
		return nil
	})
	return f, err
}

func eachRow(ctx context.Context, tx *sql.Tx, query string, scan func(*sql.Rows) error, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ReleaseTrafficHost records that a person confirmed the deletion of a host's traffic
// for exactly these findings.
func (d *DB) ReleaseTrafficHost(ctx context.Context, host string, findings []int64) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		for _, id := range findings {
			if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_aging_releases(finding_id,host)
SELECT id,$2 FROM findings WHERE id=$1 ON CONFLICT DO NOTHING`, id, host); err != nil {
				return err
			}
		}
		return nil
	})
}

// RestartTrafficAging lets the days of a task count from now.
func (d *DB) RestartTrafficAging(taskID int64) error {
	_, err := d.Exec(`INSERT INTO traffic_aging_restarts(task_id) VALUES($1)
ON CONFLICT (task_id) DO UPDATE SET restarted_at=now()`, taskID)
	return err
}

// AgingListed is a host that a run found deletable and listed.
type AgingListed struct {
	Host     string    `json:"host"`
	Requests int64     `json:"requests"`
	ListedAt time.Time `json:"listed_at"`
	Since    int64     `json:"-"` // from when its days count, unix milliseconds
	// Ripe: it was listed long enough ago.
	Ripe bool `json:"-"`
}

// ListTrafficAging makes hosts the list of what can be deleted now. One that was listed
// before keeps its time only when its days count from the same moment. added are the new
// ones. awake is for how long ARTEX has been running in all, and wait how long a host stays
// listed before it is ripe: by that measure, which no change of a clock and no restart can
// shorten, and by the clock of PostgreSQL.
func (d *DB) ListTrafficAging(ctx context.Context, hosts []AgingListed, awake, wait time.Duration) (all []AgingListed, added []string, err error) {
	names, since, requests := make([]string, len(hosts)), make([]int64, len(hosts)), make([]int64, len(hosts))
	for i, h := range hosts {
		names[i], since[i], requests[i] = h.Host, h.Since, h.Requests
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck // after a commit it does nothing
	const now = `WITH now_due AS (SELECT * FROM unnest($1::text[],$2::bigint[],$3::bigint[]) AS n(host,since,requests)) `
	// A time from the future comes from another clock or another database.
	if _, err = tx.ExecContext(ctx, now+`DELETE FROM traffic_aging_listed l WHERE l.awake>$4 OR l.listed_at>now()
OR NOT EXISTS (SELECT 1 FROM now_due n WHERE n.host=l.host AND n.since=l.since AND n.requests>=0)`, names, since, requests, awake.Milliseconds()); err != nil {
		return nil, nil, err
	}
	err = eachRow(ctx, tx, now+`INSERT INTO traffic_aging_listed(host,since,requests,awake) SELECT host,since,requests,$4 FROM now_due
ON CONFLICT (host) DO NOTHING RETURNING host`, func(rows *sql.Rows) error {
		var h string
		if err := rows.Scan(&h); err != nil {
			return err
		}
		added = append(added, h)
		return nil
	}, names, since, requests, awake.Milliseconds())
	if err != nil {
		return nil, nil, err
	}
	if all, err = agingListed(ctx, tx, awake, wait); err != nil {
		return nil, nil, err
	}
	return all, added, tx.Commit()
}

func agingListed(ctx context.Context, tx *sql.Tx, awake, wait time.Duration) (all []AgingListed, err error) {
	err = eachRow(ctx, tx, `SELECT host, since, requests, listed_at, awake+$2<=$1 AND listed_at+make_interval(secs=>$2/1000.0)<=now()
FROM traffic_aging_listed ORDER BY host`, func(rows *sql.Rows) error {
		var h AgingListed
		if err := rows.Scan(&h.Host, &h.Since, &h.Requests, &h.ListedAt, &h.Ripe); err != nil {
			return err
		}
		all = append(all, h)
		return nil
	}, awake.Milliseconds(), wait.Milliseconds())
	return all, err
}

// TrafficAgingListed is the present list. Ripe is not set.
func (d *DB) TrafficAgingListed(ctx context.Context) (all []AgingListed, err error) {
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // read only
	return agingListed(ctx, tx, 0, 0)
}

// UnlistTrafficAging takes hosts from the list, all without any.
func (d *DB) UnlistTrafficAging(ctx context.Context, hosts ...string) error {
	_, err := d.ExecContext(ctx, `DELETE FROM traffic_aging_listed WHERE $1::text[] IS NULL OR host=ANY($1)`, hosts)
	return err
}
