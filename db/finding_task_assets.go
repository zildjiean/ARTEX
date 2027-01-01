package db

import (
	"context"
	"database/sql"
	"net"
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

// findingTaskAssetsCTE selects those of the assets $2 that a finding of task $1
// may name: those attached to the task or to a direct source task, and everything
// list_assets returns (the approved scope of these tasks, a whole company
// included), except private addresses that may be those of another customer. It
// judges only $2, because a task can have thousands of assets.
const findingTaskAssetsCTE = scopeTargetCTE + `,
asked AS MATERIALIZED (SELECT target.id FROM target WHERE target.id = ANY($2::bigint[])),
finding_assets AS (
  SELECT a.id FROM asked JOIN assets a ON a.id=asked.id WHERE NOT ` + unclearPrivateAsset + `
  UNION
  SELECT a.id FROM assets a WHERE a.id = ANY($2::bigint[]) AND a.task_ids && ARRAY(SELECT task_id FROM context_tasks)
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
// An asset outside the task is still right when its domain is the affected host
// (affectsOnly): there is one asset row per domain, so it is the system that was
// meant. An address does not count, because two customers can use the same
// private one, and neither does anything that belongs to another company.
func (s *ExplorationStore) CheckFindingAssets(ctx context.Context, taskID int64, ids []int64, vulnClass, name, summary, evidence string) (FindingAssetCheck, error) {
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
       NOT EXISTS (
         SELECT 1 FROM (
           SELECT a.company_id
           UNION SELECT company_id FROM `+assetHostCompanies+` h
           UNION SELECT company_id FROM `+assetTaskCompanies+` t
         ) owner
         WHERE owner.company_id IS NOT NULL
           AND owner.company_id NOT IN `+contextCompanies+`)
FROM assets a WHERE a.id = ANY($2::bigint[])`, taskID, given)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	tokens := hostTokens(all)
	for rows.Next() {
		var id int64
		var domain string
		var ofTask, noOtherCompany bool
		if err := rows.Scan(&id, &domain, &ofTask, &noOtherCompany); err != nil {
			return out, err
		}
		allowed[id] = ofTask || (noOtherCompany && affectsOnly(vulnClass+"\n"+name+"\n"+summary, domain))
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

	found, err := queryListContext(ctx, s.db, scanFindingHostAsset, `
SELECT a.id, a.type, COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), a.port
FROM assets a
WHERE a.type IN ('root_domain','subdomain','ip','service')
  AND (`+normAssetDomain+` = ANY($1::text[]) OR (COALESCE(a.domain,'')='' AND a.ip = ANY($1::text[])))
ORDER BY CASE a.type WHEN 'subdomain' THEN 0 WHEN 'root_domain' THEN 1 WHEN 'ip' THEN 2 ELSE 3 END, a.id`, tokens)
	if err != nil {
		return out, err
	}
	if found, err = s.KeepFindingAssets(ctx, taskID, found); err != nil {
		return out, err
	}
	found = found[:min(len(found), findingAssetCandidates)]
	out.Candidates = found
	if out.ByHost = assetOfOnlyHost([]string{head, evidence}, found); out.ByHost != nil {
		out.IDs, out.Candidates = []int64{out.ByHost.ID}, nil
	}
	return out, nil
}

// KeepFindingAssets returns the assets of list that a finding of the task may name.
func (s *ExplorationStore) KeepFindingAssets(ctx context.Context, taskID int64, list []*Asset) ([]*Asset, error) {
	if len(list) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(list))
	for _, a := range list {
		ids = append(ids, a.ID)
	}
	kept, err := queryListContext(ctx, s.db, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) },
		`WITH `+findingTaskAssetsCTE+` SELECT id FROM finding_assets WHERE id = ANY($2::bigint[])`, taskID, ids)
	if err != nil {
		return nil, err
	}
	known := make(map[int64]bool, len(kept))
	for _, id := range kept {
		known[id] = true
	}
	return slices.DeleteFunc(slices.Clone(list), func(a *Asset) bool { return !known[a.ID] }), nil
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
