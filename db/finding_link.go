package db

import (
	"cmp"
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
	"unicode"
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
// ids were missing or refused: the finding was stored without them, and the agent
// repeats it with the right ones. in.AssetIDs must have passed CheckFindingAssets;
// trafficURLs are those of every exchange the report cites, in its steps too.
//
// It returns nil unless exactly one finding is surely that report. Two findings
// that are one cost a person a moment, two that were joined lose one. So the
// finding must be open and have the same class, name, severity and summary, and
//   - it names the host of every one of the assets itself,
//   - neither it nor the report has a word that may mean another host (onlyIn),
//   - the report repeats all it says, steps included, so that nothing is lost.
func (s *ExplorationStore) LinkUnlinkedFinding(ctx context.Context, in RecordFindingInput, trafficURLs []string) (*LinkedFinding, error) {
	if in.TaskID <= 0 || len(in.AssetIDs) == 0 {
		return nil, nil
	}
	in.Name = ResolveFindingName(in.Name, in.Summary, in.VulnClass)
	steps, _ := ParseFindingSteps(in.Steps)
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
		if len(own.hosts) == 0 || !own.onlyIn(in.texts()) || own.otherURL(trafficURLs) {
			return nil
		}
		earlier, err := unlinkedFindingsTx(ctx, tx, s.expID, in)
		if err != nil {
			return err
		}
		var same []unlinkedFinding
		for _, f := range earlier {
			said := f.said.texts()
			if own.allIn(said) && own.onlyIn(said+"\n"+f.remarks) && !own.otherURL(f.urls) && f.repeatedBy(in, steps) {
				same = append(same, f)
			}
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

// texts is everything a report says, one field per line.
func (in RecordFindingInput) texts() string {
	return strings.Join([]string{in.Name, in.Summary, in.Evidence, in.Counterevidence, in.ConfidenceRationale, stepTexts(in.Steps)}, "\n")
}

// stepTexts returns every text in the steps as they were sent, also what
// ParseFindingSteps shortens or drops. Ids of traffic and pictures are no text.
func stepTexts(raw json.RawMessage) string {
	var out strings.Builder
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case string:
			var inner any
			if text := strings.TrimSpace(v); text != "" && strings.ContainsRune("[{\"", rune(text[0])) && json.Unmarshal([]byte(text), &inner) == nil {
				walk(key, inner)
				return
			}
			fmt.Fprintf(&out, "%s: %s\n", key, v) // a header in an object reads like a header
		case []any:
			for _, item := range v {
				walk(key, item)
			}
		case map[string]any:
			for _, name := range slices.Sorted(maps.Keys(v)) {
				if name != "traffic_id" && name != "picture_id" {
					walk(name, v[name])
				}
			}
		}
	}
	var steps any
	if len(raw) > 0 && json.Unmarshal(raw, &steps) != nil {
		return string(raw)
	}
	walk("step", steps)
	return out.String()
}

type unlinkedFinding struct {
	id, nodeID int64
	said       RecordFindingInput // the texts only
	remarks    string             // written about it later
	urls       []string           // of the bound traffic
}

// repeatedBy reports whether in has all that the finding says.
func (f unlinkedFinding) repeatedBy(in RecordFindingInput, steps []FindingStep) bool {
	has := func(whole, part string) bool { return strings.Contains(whole, strings.TrimSpace(part)) }
	if !has(in.Evidence, f.said.Evidence) || !has(in.Counterevidence, f.said.Counterevidence) || !has(in.ConfidenceRationale, f.said.ConfidenceRationale) {
		return false
	}
	before, _ := ParseFindingSteps(f.said.Steps)
	return !slices.ContainsFunc(before, func(step FindingStep) bool { return !slices.Contains(steps, step) })
}

func unlinkedFindingsTx(ctx context.Context, tx *sql.Tx, expID int64, in RecordFindingInput) ([]unlinkedFinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.id, f.node_id, COALESCE(f.evidence,''), COALESCE(f.counterevidence,''), COALESCE(f.confidence_rationale,''),
  COALESCE(f.report,'')||E'\n'||COALESCE(f.verification_note,''),
  COALESCE((SELECT x.steps FROM xfinit_finding_steps x WHERE x.finding_id=f.id),'[]'::jsonb)::text,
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
		f := unlinkedFinding{said: RecordFindingInput{Name: in.Name, Summary: in.Summary}}
		var steps, urls string
		if err := rows.Scan(&f.id, &f.nodeID, &f.said.Evidence, &f.said.Counterevidence, &f.said.ConfidenceRationale, &f.remarks, &steps, &urls); err != nil {
			return nil, err
		}
		f.said.Steps = json.RawMessage(steps)
		if err := json.Unmarshal([]byte(urls), &f.urls); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// linkFindingTx adds the report to f. Its texts take the place of those of f,
// because it repeats them (repeatedBy). A CVSS vector only fills a gap.
func linkFindingTx(ctx context.Context, tx *sql.Tx, f unlinkedFinding, in RecordFindingInput) (*LinkedFinding, error) {
	out := &LinkedFinding{FindingID: f.id, NodeID: f.nodeID, EvidenceAdded: strings.TrimSpace(in.Evidence) != strings.TrimSpace(f.said.Evidence)}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id,asset_id)
SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING`, f.nodeID, in.AssetIDs); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET asset_ids=to_jsonb($2::bigint[]),
  evidence=CASE WHEN $3::text='' THEN evidence ELSE $3::text END,
  counterevidence=CASE WHEN $4::text='' THEN counterevidence ELSE $4::text END,
  confidence_rationale=CASE WHEN $5::text='' THEN confidence_rationale ELSE $5::text END,
  cvss_vector=COALESCE(cvss_vector,NULLIF($6::text,''))
WHERE id=$1`, f.id, in.AssetIDs, in.Evidence, in.Counterevidence, in.ConfidenceRationale, in.CVSSVector); err != nil {
		return nil, err
	}
	if !out.EvidenceAdded {
		return out, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(payload,'{evidence,poc}',to_jsonb($2::text))
WHERE id=$1 AND jsonb_typeof(payload->'evidence')='object'`, f.nodeID, in.Evidence); err != nil {
		return nil, err
	}
	return out, bumpEvidenceVersionTx(tx, f.id) // a report written before is on older evidence
}

// SameFindingHosts reports whether the report in and a stored finding name the
// same hosts, short names included, in all they say. Of the steps it reads what is
// stored of them, or a report with too many steps would never be the same again.
func (s *ExplorationStore) SameFindingHosts(ctx context.Context, findingID int64, in RecordFindingInput) (bool, error) {
	var said RecordFindingInput
	var steps string
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(name,''), COALESCE(summary,''), COALESCE(evidence,''), COALESCE(counterevidence,''), COALESCE(confidence_rationale,''),
  COALESCE((SELECT x.steps FROM xfinit_finding_steps x WHERE x.finding_id=f.id),'[]'::jsonb)::text
FROM findings f WHERE id=$1`, findingID).Scan(&said.Name, &said.Summary, &said.Evidence, &said.Counterevidence, &said.ConfidenceRationale, &steps); err != nil {
		return false, err
	}
	said.Steps = json.RawMessage(steps)
	kept, _ := ParseFindingSteps(in.Steps)
	raw, err := json.Marshal(kept)
	if err != nil {
		return false, err
	}
	in.Steps = raw
	places := func(in RecordFindingInput) []string {
		text := in.texts()
		return slices.Concat(NamedHosts(text), slices.Compact(slices.Sorted(slices.Values(numberedNames(withoutAddresses(text))))))
	}
	return slices.Equal(places(said), places(in)), nil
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
		// The address of a named host is another one: many names can share it.
		if host := canonicalHost(cmp.Or(domain, evidenceURLHost(rawURL), ip)); host != "" {
			own.hosts[host] = true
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

func (o ownHosts) allIn(text string) bool {
	named := possibleHosts(text)
	for host := range o.hosts {
		if !named[host] {
			return false
		}
	}
	return true
}

var (
	addressRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>\x60\\),;|]+|(?:^|[\s"'(])/[^\s"'<>),;|]*`)
	wordRe    = regexp.MustCompile(`[a-z][a-z0-9_-]*`)
	// numberedTermRe are words with a number that are no host.
	numberedTermRe = regexp.MustCompile(`^(?:https?[123]|h2c?|sha-?(?:1|2|3|224|256|384|512)|md5|base(?:32|64)(?:url)?|utf-?(?:8|16)|iso-?8859-?1|ipv[46]|tlsv?1|sslv[23]|oauth2|(?:cve|cwe|rfc)-?[0-9-]+)$`)
	// relayRe are words of a text in which one host stands behind another.
	relayRe = regexp.MustCompile(`\b(?:via|over\s+[^\s0-9]|through|behind|reach\w*|prox\w+|tunnel\w*|forward\w*|jump\w*|pivot\w*|bastion|gateway|balancer|vhost\w*|virtual host|upstream|back-?end|internal\w*|intranet|localhost|another|other)`)
	// placeRe finds the word after "on": a short name such as "intern", unless it
	// is one of plainWords.
	placeRe = regexp.MustCompile(`\b(?:on|at|host|hostname|machine|node|vm)\s+["'\x60(]*([a-z][a-z0-9_-]*)`)
)

var plainWords = []string{"a", "all", "an", "any", "both", "each", "every", "has", "header", "is", "its", "least", "most", "once", "port", "that", "the", "these", "this", "those", "was", "which"}

func withoutAddresses(text string) string {
	return addressRe.ReplaceAllString(strings.ToLower(text), " . ")
}

// numberedNames returns the words of a lower-case text that look like the short
// name of a machine: web01, db-2.
func numberedNames(text string) []string {
	return slices.DeleteFunc(wordRe.FindAllString(text, -1), func(word string) bool {
		return !strings.ContainsAny(word, "0123456789") || numberedTermRe.MatchString(word)
	})
}

// onlyIn reports whether text surely speaks of no other host than these. A short
// name can be any word, so this looks for the signs of one, and a text in another
// language than English is never sure. It is meant to say no too often.
func (o ownHosts) onlyIn(text string) bool {
	if o.otherIn(text) || strings.ContainsFunc(text, func(r rune) bool { return r >= 0x80 && unicode.IsLetter(r) }) {
		return false
	}
	rest := withoutAddresses(text)
	for host := range o.hosts {
		rest = strings.ReplaceAll(rest, host, " . ")
	}
	return len(numberedNames(rest)) == 0 && !relayRe.MatchString(rest) &&
		!slices.ContainsFunc(placeRe.FindAllStringSubmatch(rest, -1), func(m []string) bool { return !slices.Contains(plainWords, m[1]) })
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
