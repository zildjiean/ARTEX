package db

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Asset ids are numbers of one table that all tasks share, so an id that an
// agent made up or counted ("1") usually exists, in another task. A finding
// takes only the assets its task may use; this file decides which those are and
// finds the asset by the host in the finding when the id was wrong.

// findingTaskAssetsCTE selects the assets a finding of task $1 may name: those
// attached to the task or to a direct source task, and everything list_assets
// returns (the approved scope of these tasks, a whole company included).
const findingTaskAssetsCTE = scopeTargetCTE + `,
finding_assets AS (
  SELECT id FROM target
  UNION
  SELECT a.id FROM assets a WHERE a.task_ids && ARRAY(SELECT task_id FROM context_tasks)
)`

// findingAssetCandidates bounds the assets read for the hosts of one finding.
const findingAssetCandidates = 200

// FindingAssetCheck is what became of the asset ids of a report.
type FindingAssetCheck struct {
	IDs      []int64 // the assets to store, without duplicates
	Rejected []int64 // ids that are not an asset of the task, in the given order
	// ByHost is the asset that took the place of rejected ids: the only host the
	// finding names has it in this task. It is then also the only entry of IDs.
	ByHost *Asset
	// Candidates are assets of the task on the hosts the finding names. It is set
	// only when ids were rejected and none is left.
	Candidates []*Asset
}

// CheckFindingAssets sorts out which of ids a finding of the task may name.
//
// An asset outside the task is still right when the finding names its domain:
// there is one asset row per domain, so it is the system that was meant. An
// address does not count, because two customers can use the same private one.
func (s *ExplorationStore) CheckFindingAssets(ctx context.Context, taskID int64, ids []int64, name, summary, evidence string) (FindingAssetCheck, error) {
	var out FindingAssetCheck
	var given []int64
	for _, id := range ids {
		if id > 0 && !slices.Contains(given, id) {
			given = append(given, id)
		}
	}
	if taskID <= 0 || len(given) == 0 {
		out.IDs = given
		return out, nil
	}
	head := name + "\n" + summary
	all := head + "\n" + evidence
	allowed := map[int64]bool{}
	rows, err := s.db.QueryContext(ctx, `WITH `+findingTaskAssetsCTE+`
SELECT a.id, COALESCE(a.domain,''), a.id IN (SELECT id FROM finding_assets),
       NOT EXISTS (SELECT 1 FROM task_companies) OR a.company_id IS NULL OR a.company_id IN (SELECT company_id FROM task_companies)
FROM assets a WHERE a.id = ANY($2::bigint[])`, taskID, given)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	tokens := hostTokens(all)
	for rows.Next() {
		var id int64
		var domain string
		var ofTask, companyFits bool
		if err := rows.Scan(&id, &domain, &ofTask, &companyFits); err != nil {
			return out, err
		}
		domain = DomainKey(domain)
		_, addrErr := netip.ParseAddr(domain)
		allowed[id] = ofTask || (companyFits && addrErr != nil && slices.Contains(tokens, domain))
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	for _, id := range given {
		if allowed[id] {
			out.IDs = append(out.IDs, id)
		} else {
			out.Rejected = append(out.Rejected, id)
		}
	}
	if len(out.Rejected) == 0 || len(out.IDs) > 0 || len(tokens) == 0 {
		return out, nil
	}

	found, err := queryListContext(ctx, s.db, scanFindingHostAsset, `WITH `+findingTaskAssetsCTE+`
SELECT a.id, a.type, COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), a.port
FROM assets a
WHERE a.id IN (SELECT id FROM finding_assets) AND a.type IN ('root_domain','subdomain','ip','service')
  AND (`+normAssetDomain+` = ANY($2::text[]) OR (COALESCE(a.domain,'')='' AND a.ip = ANY($2::text[])))
ORDER BY CASE a.type WHEN 'subdomain' THEN 0 WHEN 'root_domain' THEN 1 WHEN 'ip' THEN 2 ELSE 3 END, a.id
LIMIT `+strconv.Itoa(findingAssetCandidates), taskID, tokens)
	if err != nil {
		return out, err
	}
	out.Candidates = found
	if out.ByHost = assetOfOnlyHost([]string{head, evidence}, found); out.ByHost != nil {
		out.IDs, out.Candidates = []int64{out.ByHost.ID}, nil
	}
	return out, nil
}

func scanFindingHostAsset(rows *sql.Rows) (*Asset, error) {
	a := &Asset{}
	var port sql.NullInt64
	if err := rows.Scan(&a.ID, &a.Type, &a.Domain, &a.IP, &a.URL, &port); err != nil {
		return nil, err
	}
	if port.Valid {
		p := int(port.Int64)
		a.Port = &p
	}
	return a, nil
}

func assetHost(a *Asset) string {
	if host := DomainKey(a.Domain); host != "" {
		return host
	}
	return DomainKey(a.IP)
}

// assetOfOnlyHost returns the asset of the finding's host when there is no doubt
// about it. The first text that names a host decides, and it must name just one:
// with two, one may be the login page or the server of the tester.
func assetOfOnlyHost(texts []string, assets []*Asset) *Asset {
	known := map[string]bool{}
	for _, a := range assets {
		known[assetHost(a)] = true
	}
	for _, text := range texts {
		hosts, ports := namedHosts(text, known)
		if len(hosts) == 0 {
			continue
		}
		if len(hosts) > 1 || !known[hosts[0]] {
			return nil
		}
		return assetOfHost(hosts[0], ports, assets)
	}
	return nil
}

// assetOfHost picks the service on the port of the finding's URL, else the host
// itself, else the only service of the host.
func assetOfHost(host string, ports []int, assets []*Asset) *Asset {
	var hostRow *Asset
	var services, onPort []*Asset
	for _, a := range assets { // host rows come first, see the query
		switch {
		case assetHost(a) != host:
		case a.Type != "service":
			if hostRow == nil {
				hostRow = a
			}
		default:
			services = append(services, a)
			if a.Port != nil && len(ports) == 1 && *a.Port == ports[0] {
				onPort = append(onPort, a)
			}
		}
	}
	switch {
	case len(onPort) == 1:
		return onPort[0]
	case hostRow != nil:
		return hostRow
	case len(services) == 1 && len(ports) == 0:
		return services[0]
	}
	return nil
}

var (
	findingURLRe  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>\x60\\)]+`)
	findingHostRe = regexp.MustCompile(`(?i)[a-z0-9_-]+(?:\.[a-z0-9_-]+)+`)
)

// fileSuffixes are file names that end like a domain of a country.
var fileSuffixes = []string{".py", ".sh", ".md", ".pl", ".rs", ".ps", ".so", ".zip", ".mov", ".cc", ".app"}

// hostTokens returns everything in text that could be a host, file names and
// versions included. A caller compares it with the hosts of real assets.
func hostTokens(text string) []string {
	var out []string
	add := func(host string) {
		if host = DomainKey(host); host != "" && !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	for _, raw := range findingURLRe.FindAllString(text, -1) {
		if u, err := url.Parse(strings.TrimRight(raw, ".,;:!?]}")); err == nil {
			add(u.Hostname())
		}
	}
	for _, at := range findingHostRe.FindAllStringIndex(text, -1) {
		if at[0] > 0 && text[at[0]-1] == '@' { // the domain of a mail address
			continue
		}
		add(text[at[0]:at[1]])
	}
	return out
}

// namedHosts returns the hosts text speaks of: those of its URLs, addresses,
// known ones, and names under a public suffix. ports are those of the URLs.
func namedHosts(text string, known map[string]bool) (hosts []string, ports []int) {
	fromURL := map[string]bool{}
	for _, raw := range findingURLRe.FindAllString(text, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:!?]}"))
		if err != nil || u.Hostname() == "" {
			continue
		}
		fromURL[DomainKey(u.Hostname())] = true
		if port := urlPort(u); port > 0 && !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	for _, host := range hostTokens(text) {
		if fromURL[host] || known[host] || net.ParseIP(host) != nil || looksLikeDomain(host) {
			hosts = append(hosts, host)
		}
	}
	return hosts, ports
}

func urlPort(u *url.URL) int {
	if port, err := strconv.Atoi(u.Port()); err == nil {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	}
	return 0
}

func looksLikeDomain(host string) bool {
	if slices.ContainsFunc(fileSuffixes, func(suffix string) bool { return strings.HasSuffix(host, suffix) }) {
		return false
	}
	_, icann := publicsuffix.PublicSuffix("a." + host[strings.LastIndexByte(host, '.')+1:])
	return icann
}

// LinkUnlinkedFinding gives a finding of the task that has no asset the assets
// in ids. It is the second half of a report whose ids were refused: the finding
// was stored without them, and the agent repeats the report with the right ones.
// Only the same class, name and summary count as that report. ids must have
// passed CheckFindingAssets.
func (s *ExplorationStore) LinkUnlinkedFinding(ctx context.Context, taskID int64, vulnClass, name, summary string, ids []int64) (findingID, nodeID int64, err error) {
	if taskID <= 0 || len(ids) == 0 {
		return 0, 0, nil
	}
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockTaskEvidenceTx(tx, taskID); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT f.id, f.node_id FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
WHERE f.task_id=$1 AND n.exploration_id=$2 AND f.asset_ids='[]'::jsonb
  AND f.vulnclass=$3 AND f.name=$4 AND f.summary=$5
ORDER BY f.id DESC LIMIT 1 FOR UPDATE OF f`, taskID, s.expID, vulnClass, name, summary).Scan(&findingID, &nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := checkAnchorAssetsContext(ctx, tx, ids); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id,asset_id)
SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING`, nodeID, ids); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE findings SET asset_ids=to_jsonb($2::bigint[]) WHERE id=$1`, findingID, ids)
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	return findingID, nodeID, nil
}
