package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The rules here decide whether two texts speak of one host. They look for
// reasons to say no: a finding that stands there twice can be closed by a
// person, one that went into the finding of another host is lost.

// LinkedFinding is a finding that got its asset from a repeated report.
type LinkedFinding struct {
	FindingID, NodeID int64
	EvidenceAdded     bool // the report had evidence the finding did not have
}

// LinkUnlinkedFinding gives a finding of the task that has no asset the assets of
// in, and adds what is new in the report. It is the second half of a report whose
// ids were refused: the finding was stored without them, and the agent repeats it
// with the right ones. in.AssetIDs must have passed CheckFindingAssets;
// trafficURLs are those of the exchanges the report cites.
//
// It returns nil unless exactly one finding is surely that report: open, with the
// same class, name, severity and summary, and neither side naming a host other
// than that of the assets. When the finding names no host at all, the report must
// repeat its evidence.
func (s *ExplorationStore) LinkUnlinkedFinding(ctx context.Context, in RecordFindingInput, trafficURLs []string) (*LinkedFinding, error) {
	if in.TaskID <= 0 || len(in.AssetIDs) == 0 {
		return nil, nil
	}
	in.Name = ResolveFindingName(in.Name, in.Summary, in.VulnClass)
	head := in.Name + "\n" + in.Summary
	var out *LinkedFinding
	err := s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		if err := checkAnchorAssetsContext(ctx, tx, in.AssetIDs); err != nil {
			return err
		}
		own, err := ownHostsTx(ctx, tx, in.AssetIDs)
		if err != nil {
			return err
		}
		if own.otherIn(head+"\n"+in.Evidence) || own.otherURL(trafficURLs) {
			return nil
		}
		earlier, err := unlinkedFindingsTx(ctx, tx, s.expID, in)
		if err != nil {
			return err
		}
		var same []unlinkedFinding
		for _, f := range earlier {
			text := head + "\n" + f.evidence
			if own.otherIn(text) || own.otherURL(f.urls) {
				continue
			}
			if !own.in(text) && len(f.urls) == 0 && !strings.Contains(in.Evidence, strings.TrimSpace(f.evidence)) {
				continue
			}
			same = append(same, f)
		}
		if len(same) != 1 {
			return nil
		}
		out, err = linkFindingTx(ctx, tx, same[0], in)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type unlinkedFinding struct {
	id, nodeID int64
	evidence   string
	urls       []string // of the bound traffic
}

func unlinkedFindingsTx(ctx context.Context, tx *sql.Tx, expID int64, in RecordFindingInput) ([]unlinkedFinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.id, f.node_id, COALESCE(f.evidence,''),
  COALESCE((SELECT jsonb_agg(s.url) FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=f.id),'[]'::jsonb)::text
FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
WHERE f.task_id=$1 AND n.exploration_id=$2 AND f.asset_ids='[]'::jsonb
  AND f.vulnclass=$3 AND f.name=$4 AND f.summary=$5 AND f.severity=$6
  AND COALESCE(f.status,$7) IN ($7,$8,$9) AND COALESCE(f.verification_status,'')<>$10
ORDER BY f.id FOR UPDATE OF f`, in.TaskID, expID, in.VulnClass, in.Name, in.Summary, NormalizeSeverity(in.Severity),
		FindingPending, FindingInProgress, FindingConfirmed, VerificationFalsePositive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []unlinkedFinding
	for rows.Next() {
		var f unlinkedFinding
		var urls string
		if err := rows.Scan(&f.id, &f.nodeID, &f.evidence, &urls); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(urls), &f.urls); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func linkFindingTx(ctx context.Context, tx *sql.Tx, f unlinkedFinding, in RecordFindingInput) (*LinkedFinding, error) {
	out := &LinkedFinding{FindingID: f.id, NodeID: f.nodeID}
	merged := f.evidence
	if added := strings.TrimSpace(in.Evidence); added != "" && !strings.Contains(merged, added) {
		out.EvidenceAdded = true
		if strings.TrimSpace(merged) == "" {
			merged = in.Evidence
		} else {
			merged = fmt.Sprintf("%s\n\n### From the repeated report (%s)\n\n%s", strings.TrimSpace(merged), time.Now().UTC().Format(time.DateOnly), added)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id,asset_id)
SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING`, f.nodeID, in.AssetIDs); err != nil {
		return nil, err
	}
	// Remarks are added, a CVSS vector only fills a gap.
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET asset_ids=to_jsonb($2::bigint[]), evidence=$3,
  counterevidence=CASE WHEN strpos(COALESCE(counterevidence,''),$4::text)>0 THEN counterevidence ELSE btrim(COALESCE(counterevidence,'')||E'\n'||$4::text, E' \n') END,
  confidence_rationale=CASE WHEN strpos(COALESCE(confidence_rationale,''),$5::text)>0 THEN confidence_rationale ELSE btrim(COALESCE(confidence_rationale,'')||E'\n'||$5::text, E' \n') END,
  cvss_vector=COALESCE(cvss_vector,NULLIF($6::text,''))
WHERE id=$1`, f.id, in.AssetIDs, merged, strings.TrimSpace(in.Counterevidence), strings.TrimSpace(in.ConfidenceRationale), in.CVSSVector); err != nil {
		return nil, err
	}
	if !out.EvidenceAdded {
		return out, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(payload,'{evidence,poc}',to_jsonb($2::text))
WHERE id=$1 AND jsonb_typeof(payload->'evidence')='object'`, f.nodeID, merged); err != nil {
		return nil, err
	}
	return out, bumpEvidenceVersionTx(tx, f.id) // a report written before is on older evidence
}

// ownHosts are the hosts of the assets of a report.
type ownHosts struct {
	hosts map[string]bool
	ports map[int]bool // nil unless every asset is a service with a port
}

func ownHostsTx(ctx context.Context, tx *sql.Tx, ids []int64) (ownHosts, error) {
	own := ownHosts{hosts: map[string]bool{}, ports: map[int]bool{}}
	rows, err := tx.QueryContext(ctx, `SELECT type, COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,''), COALESCE(port,0) FROM assets WHERE id=ANY($1::bigint[])`, ids)
	if err != nil {
		return own, err
	}
	defer rows.Close()
	onlyServices := true
	for rows.Next() {
		var kind, domain, ip, rawURL string
		var port int
		if err := rows.Scan(&kind, &domain, &ip, &rawURL, &port); err != nil {
			return own, err
		}
		for _, host := range []string{domain, ip, evidenceURLHost(rawURL)} {
			if host = canonicalHost(host); host != "" {
				own.hosts[host] = true
			}
		}
		own.ports[port] = true
		onlyServices = onlyServices && kind == "service" && port > 0
	}
	if !onlyServices {
		own.ports = nil
	}
	return own, rows.Err()
}

// otherIn reports whether text may name a host that is not one of the assets.
func (o ownHosts) otherIn(text string) bool {
	for host := range possibleHosts(text) {
		if !o.hosts[host] {
			return true
		}
	}
	_, ports := namedHosts(text, nil)
	return o.otherPort(ports)
}

func (o ownHosts) otherPort(ports []int) bool {
	return o.ports != nil && slices.ContainsFunc(ports, func(port int) bool { return !o.ports[port] })
}

func (o ownHosts) in(text string) bool {
	for host := range possibleHosts(text) {
		if o.hosts[host] {
			return true
		}
	}
	return false
}

// otherURL checks where requests went to; what stands in their path does not count.
func (o ownHosts) otherURL(urls []string) bool {
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || !o.hosts[canonicalHost(u.Hostname())] || o.otherPort([]int{urlPort(u)}) {
			return true
		}
	}
	return false
}

// NamedHosts returns everything in text that could be a host, sorted.
func NamedHosts(text string) []string { return slices.Sorted(maps.Keys(possibleHosts(text))) }

// NamesSeveralHosts reports whether text may speak of more than one host.
func NamesSeveralHosts(text string) bool { return len(possibleHosts(text)) > 1 }

var (
	authorityRe  = regexp.MustCompile(`(?i)(?:://|%3a%2f%2f)([^/\s?#"'<>\x60\\%]+)`)
	hostHeaderRe = regexp.MustCompile(`(?i)\b(?:host|authority):\s*([^\s"'\\,;]+)`)
	ipv6Re       = regexp.MustCompile(`(?i)[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*`)
)

// plainFiles are endings of file names that are not a domain.
var plainFiles = []string{"js", "php", "html", "htm", "json", "xml", "txt", "css", "asp", "aspx", "jsp", "exe", "log", "yml", "yaml", "ini", "conf", "png", "jpg", "gif", "svg", "csv", "sql", "pdf", "env", "bak"}

// possibleHosts returns everything in text that could be a host. Unlike
// namedHosts it takes a name it cannot place, such as one of an internal network
// or a wildcard, for a host: whoever asks wants to be sure that there is no other.
func possibleHosts(text string) map[string]bool {
	out := map[string]bool{}
	add := func(host string) {
		if host = canonicalHost(host); host != "" {
			out[host] = true
		}
	}
	for _, re := range []*regexp.Regexp{authorityRe, hostHeaderRe} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			add(hostOfAuthority(m[1]))
		}
	}
	for _, raw := range ipv6Re.FindAllString(text, -1) {
		if addr, err := netip.ParseAddr(raw); err == nil && !addr.IsUnspecified() {
			add(raw)
		}
	}
	for _, at := range findingHostRe.FindAllStringIndex(text, -1) {
		host := DomainKey(text[at[0]:at[1]])
		last := host[strings.LastIndexByte(host, '.')+1:]
		if strings.Trim(last, "0123456789") == "" {
			if _, err := netip.ParseAddr(host); err != nil {
				continue // a version
			}
		}
		if slices.Contains(plainFiles, last) {
			continue
		}
		if at[0] > 0 {
			if before := text[at[0]-1]; before == '.' || before >= 0x80 {
				host = "*." + host // part of a longer name: a wildcard, other letters
			}
		}
		add(host)
	}
	return out
}

func hostOfAuthority(raw string) string {
	raw = raw[strings.LastIndexByte(raw, '@')+1:]
	if strings.HasPrefix(raw, "[") {
		host, _, _ := strings.Cut(raw[1:], "]")
		return host
	}
	host, _, _ := strings.Cut(raw, ":")
	return strings.TrimRight(host, ".,;:!?)]}*_")
}

func canonicalHost(host string) string {
	host = DomainKey(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

var (
	affectedHostRe = regexp.MustCompile(`(?i)(?:^|[\s(])(?:on|at|affects|affected(?: (?:host|system|site|url))?|target|host)(?::\s*|\s+)["'\x60]?(?:https?://)?([a-z0-9_.-]+)(?::[0-9]+)?(?:[/?#\s"'\x60),;:]|$)`)
	// otherRoleRe are words that give a host another part than that of the
	// affected system.
	otherRoleRe = regexp.MustCompile(`(?i)redirect|origin|refer|cors|ssrf|forger|callback|hook|example|e\.g|such as|\blike\b|similar|same as|instead|unlike|\bnot (?:on|at)\b|attacker|evil|malicious|listen|\boob\b|out-of-band|payload|fetch|\brequest(?:s|ed)? to|proxy|proxied|forward|\blink|\bpoint|cname|third|extern|upstream|allow|whitelist|trust|\bvia\b|\bfrom\b|iframe|embed|\bload|\bsen[dt]|leak|\bimport\b|include|host(?:ed)? at`)
)

// affectsOnly reports whether head (class, name and summary) says beyond doubt that domain is
// the affected system: it is the only host there, a whole name, introduced as the
// place of the finding, and nothing hints at another part for it. Texts in other
// languages than English are not understood and do not count.
func affectsOnly(head, domain string) bool {
	domain = DomainKey(domain)
	if domain == "" || !strings.Contains(domain, ".") {
		return false
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return false
	}
	if !looksLikeDomain(domain) {
		return false // a name of an internal network is not unique
	}
	hosts := possibleHosts(head)
	if len(hosts) != 1 || !hosts[domain] || strings.ContainsFunc(head, func(r rune) bool { return r >= 0x80 && r != '–' && r != '—' && r != '’' }) {
		return false
	}
	if otherRoleRe.MatchString(strings.ReplaceAll(strings.ToLower(head), domain, " ")) {
		return false
	}
	return slices.ContainsFunc(affectedHostRe.FindAllStringSubmatch(head, -1), func(m []string) bool { return DomainKey(m[1]) == domain })
}
