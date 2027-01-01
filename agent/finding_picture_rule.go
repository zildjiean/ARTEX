package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The picture rule: in a run that has the browser, a finding whose effect shows on a web
// page needs a picture of its own or the reason why there is none. Which findings these are
// is read from fixed words in their class and name, never guessed by a model. The table
// is in docs/FINDING-PICTURES.md.
//
// A report without both is stored at once, with "No picture yet", and the answer asks for
// the picture. Nothing is held back: what is not in the database is gone when the panel
// dies. The same finding reported again completes the stored one (unfinishedReport).

const captureToolName = "capture_evidence"

// pictureRuleNote is on report_finding in a run with the browser.
const pictureRuleNote = "\nThis run has the browser. A finding whose effect shows on a web page (XSS, HTML injection, open redirect, clickjacking, defacement, data of another user, an open admin page or directory listing, and a chain with one of these) needs a picture or a reason: open the page, call capture_evidence first, and put its picture_id in the step. If no picture is possible, say why in no_picture of the step. Without both it is stored as unfinished and you are asked for the picture, and an XSS is Medium at most until a picture shows that its script ran."

// --- which findings ---

type findingClaim struct {
	class, name, summary string
	steps                []db.FindingStep
}

type claimKind int

const (
	claimOther  claimKind = iota // no word says that a page shows it
	claimPage                    // its effect shows on a page
	claimHidden                  // it only shows in headers, versions, TLS, DNS and the like
	claimChain                   // its parts decide
)

var (
	claimXSSRe = regexp.MustCompile(` \w*xss | cross ?site ?scripting | (?:java)?script injection | csti | client side template injection | cwe 0*(?:79|80|83|85|87) `)
	// Words of a defect that a page shows. XSS is in claimXSSRe.
	claimPageRe = regexp.MustCompile(` (?:html|css|iframe|markup|content|text|dom) injection | (?:content|text|page) spoofing ` +
		`| open ?redirect(?:ion|s)? | (?:unvalidated|arbitrary) (?:url )?(?:redirect|forward)(?:s|ion)? | url redirect(?:ion)? | cwe 0*601 ` +
		`| click ?jacking | ui redress(?:ing)? | cwe 0*1021 ` +
		`| deface(?:ment|d)? ` +
		`| idor | bola | insecure direct object \w+ | broken object level \w+ | cwe 0*639 | (?:other|another) (?:user|customer|account|tenant|client|member|patient|employee|person|people)s? | cross (?:user|account|tenant|customer) | horizontal (?:privilege|access) ` +
		`| directory (?:listing|index(?:ing)?) | open directory | cwe 0*548 | (?:open|exposed|unauthenticated|unprotected|public|publicly accessible) (?:admin|administration|debug|management) (?:page|panel|console|interface|dashboard) `)
	// A class that no page shows.
	claimHiddenClassRe = regexp.MustCompile(` cors | cross origin \w+ | headers? | hsts | csp | content security policy | x frame options ` +
		`| eol | end of life | outdated | obsolete | unsupported | vulnerable (?:and outdated )?(?:component|library|dependency|version|software)s? | known vulnerabilit(?:y|ies) | component | version | banner | fingerprint\w* ` +
		`| tls | ssl | certificates? | ciphers? | dns | dnssec | spf | dkim | dmarc | cookies? | cwe 0*(?:295|319|326|327|497|614|693|937|942|1004|1035|1104|1275) `)
	// The same in a name, where such a word may also be a place ("XSS in the DNS form").
	claimHiddenNameRe = regexp.MustCompile(` cors | cross origin resource | (?:missing|lacks?|lacking|absent|no|without|weak|insecure|permissive|incomplete|misconfigured) (?:\w+ ){0,2}(?:headers?|hsts|csp|policy|options|dnssec|spf|dkim|dmarc|caa|flags?|tls|ssl|ciphers?|certificates?|cookies?) ` +
		`| eol | end of life | outdated | obsolete | unsupported | vulnerable (?:\w+ ){0,2}(?:component|library|dependency|version)s? | cve \d+ | version (?:disclos|expos|leak)\w* | banner | (?:expired|self signed|deprecated) `)
	claimChainRe = regexp.MustCompile(` chain(?:s|ed|ing)? | attack path | combin(?:es|ed|ing|ation) | multi (?:step|stage) `)
	// What a page defect is used for. Its text says with which one.
	claimOutcomeRe = regexp.MustCompile(` (?:account|session|admin) (?:takeover|theft|hijack\w*|compromise) | (?:cookie|credential|token) theft | phishing `)
	// Chains of another kind, and a header that has XSS in its name.
	claimNoChainRe = regexp.MustCompile(` (?:certificate|cert|trust|supply|tls|ssl|block|filter) chains? | x xss protection `)

	// namedFindingRe finds "finding 12", "finding_id=12" and "findings #12, 13 and 14".
	namedFindingRe = regexp.MustCompile(`(?i)\bfindings?(?:[ _-]*(?:node[ _-]*)?ids?)?\s*[#:=]?\s*(\d{1,18}\b(?:\s*(?:,|and|&|\+|/|->|→)\s*(?:finding\s*)?#?\d{1,18}\b)*)`)
	numberRe       = regexp.MustCompile(`\d+`)
)

// claimWords writes a text as small words between single spaces, without the defects that
// it denies ("No XSS found", finding_negation.go).
func claimWords(s string) string {
	return withoutDenied(claimNoChainRe.ReplaceAllString(markedWords(s), " header "), claimXSSRe, claimPageRe, claimOutcomeRe, claimChainRe)
}

func showsPage(words string) bool {
	return claimXSSRe.MatchString(words) || claimPageRe.MatchString(words)
}

// kind: a chain is what its parts are. Else the class decides, and when it says nothing
// the word that the name has first: "Missing CSP allows XSS" is a header, "XSS, no CSP"
// is an XSS.
func (c findingClaim) kind() claimKind {
	class, name := claimWords(c.class), claimWords(c.name)
	switch {
	case claimChainRe.MatchString(class), claimChainRe.MatchString(name):
		return claimChain
	case showsPage(class):
		return claimPage
	case claimHiddenClassRe.MatchString(class):
		return claimHidden
	case slices.ContainsFunc(impactOtherClasses, func(re *regexp.Regexp) bool { return re.MatchString(class) }):
		return claimOther // SQL injection and the like, whatever else the name mentions
	case claimOutcomeRe.MatchString(class), claimOutcomeRe.MatchString(name):
		return claimChain
	}
	first := func(res ...*regexp.Regexp) int {
		at := len(name)
		for _, re := range res {
			if m := re.FindStringIndex(name); m != nil {
				at = min(at, m[0])
			}
		}
		return at
	}
	page, hidden := first(claimXSSRe, claimPageRe), first(claimHiddenNameRe)
	switch {
	case page < len(name) && page <= hidden:
		return claimPage
	case hidden < len(name):
		return claimHidden
	case claimChainRe.MatchString(claimWords(c.summary)):
		return claimChain
	}
	return claimOther
}

// texts is what a chain says of its parts.
func (c findingClaim) texts() []string {
	out := []string{c.class, c.name, c.summary}
	for _, s := range c.steps {
		out = append(out, s.Action, s.Seen, s.Detail)
	}
	return out
}

func (c findingClaim) says(match func(words string) bool) bool {
	return slices.ContainsFunc(c.texts(), func(s string) bool { return match(claimWords(s)) })
}

// named are the numbers that the texts give as findings.
func (c findingClaim) named() (ids []int64) {
	for _, text := range c.texts() {
		for _, m := range namedFindingRe.FindAllStringSubmatch(text, -1) {
			for _, n := range numberRe.FindAllString(m[1], -1) {
				if id, err := strconv.ParseInt(n, 10, 64); err == nil && id > 0 && !slices.Contains(ids, id) && len(ids) < 50 {
					ids = append(ids, id)
				}
			}
		}
	}
	return ids
}

func claimOf(f db.NamedFinding) findingClaim {
	return findingClaim{class: f.VulnClass, name: f.Name, summary: f.Summary}
}

// onPage reports whether a page shows the effect, parts is what a chain names.
func (c findingClaim) onPage(parts []db.NamedFinding) bool {
	switch c.kind() {
	case claimPage:
		return true
	case claimChain:
		return c.says(showsPage) || slices.ContainsFunc(parts, func(f db.NamedFinding) bool {
			p := claimOf(f)
			return p.kind() == claimPage || p.kind() == claimChain && p.says(showsPage)
		})
	}
	return false
}

// --- what counts as a reason ---

var reasonFillers = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq("no not none n a na nil null nothing any empty picture pictures pic image images screenshot screenshots capture captured evidence available applicable possible needed necessary required relevant taken provided given tbd todo unknown reason reasons why explain explanation here the there is was were be been because yet later see above below this that it its to of for in on at an and or but so as i we can could cannot take took make made have has had had with without step steps finding placeholder example test") {
		out[w] = true
	}
	return out
}()

// PictureReason reports whether a text says why there is no picture. Empty texts and
// placeholders do not: something must be left besides the words that every such text has.
func PictureReason(s string) bool {
	left := map[rune]bool{}
	n := 0
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r) }) {
		if reasonFillers[w] {
			continue
		}
		for _, r := range w {
			if unicode.IsLetter(r) {
				left[r] = true
				n++
			}
		}
	}
	return n >= 6 && len(left) >= 4
}

// --- the check ---

type pictureStore interface {
	TaskUsesBrowser(ctx context.Context, taskID int64) (bool, error)
	PicturesOfTask(ctx context.Context, taskID int64, ids []int64) (map[int64]db.TaskPicture, error)
	NamedFindings(ctx context.Context, taskID int64, ids []int64) ([]db.NamedFinding, error)
	FindingPictureState(ctx context.Context, findingID int64) (*db.FindingPictureState, error)
}

// PictureVerdict is the answer of the rule. Steps are the ones to store.
type PictureVerdict struct {
	Steps   json.RawMessage
	missing string // why the report has neither, "" when it has one or needs none
}

// Missing says, for the agent, what the stored finding lacks and how to complete it. again
// is the tool that takes the reason.
func (v PictureVerdict) Missing(findingID int64, again string) string {
	if v.missing == "" {
		return ""
	}
	return fmt.Sprintf("NO PICTURE YET. Finding %d is saved, but its effect shows on a web page, so it needs a picture of its own or a reason. %s"+
		" Do this now: open the page with browser_navigate and call %s (exactly this name) with finding_id %d; that is all, do not report it again."+
		" If no picture is possible, %s, with the real reason in no_picture of the step; that completes this finding.", findingID, v.missing, captureToolName, findingID, again)
}

// missingPicture says what a report lacks, "" when it has a picture or a reason. A chain
// that uses the picture of a finding it names gets a reason with the place of the picture:
// a picture belongs to one finding.
func missingPicture(ctx context.Context, store pictureStore, taskID, findingID int64, c findingClaim) (steps []db.FindingStep, missing string, err error) {
	parts, err := namedParts(ctx, store, taskID, c)
	if err != nil || !c.onPage(parts) {
		return c.steps, "", err
	}
	pictures, err := store.PicturesOfTask(ctx, taskID, pictureIDs(c.steps))
	if err != nil {
		return c.steps, "", err
	}
	steps = slices.Clone(c.steps)
	has := false
	var notes []string
	for i, s := range steps {
		if PictureReason(s.NoPicture) {
			has = true
		} else if s.NoPicture != "" {
			notes = append(notes, fmt.Sprintf("%q is no reason.", s.NoPicture))
		}
		ref := db.PictureRef(s.PictureID)
		if ref == "" {
			continue
		}
		id, _ := strconv.ParseInt(ref, 10, 64)
		switch p, ok := pictures[id]; {
		case !ok:
			notes = append(notes, fmt.Sprintf("Picture %s is no picture of this task.", ref))
		case p.FindingID == 0 || p.FindingID == findingID:
			has = true
		case c.kind() != claimChain:
			notes = append(notes, fmt.Sprintf("Picture %s belongs to finding %d.", ref, p.FindingID))
		case !slices.ContainsFunc(parts, func(f db.NamedFinding) bool { return f.ID == p.FindingID }):
			notes = append(notes, fmt.Sprintf("Picture %s belongs to finding %d: to use it, name finding %d in the summary of the chain.", ref, p.FindingID, p.FindingID))
		default:
			steps[i].PictureID, steps[i].NoPicture = "", fmt.Sprintf("Shown in picture %s of finding %d.", ref, p.FindingID)
			has = true
		}
	}
	if has {
		return steps, "", nil
	}
	if len(notes) == 0 {
		notes = []string{"No step has one."}
	}
	return steps, strings.Join(notes, " "), nil
}

func pictureIDs(steps []db.FindingStep) []int64 {
	ids := []int64{}
	for _, s := range steps {
		if id, err := strconv.ParseInt(db.PictureRef(s.PictureID), 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

func namedParts(ctx context.Context, store pictureStore, taskID int64, c findingClaim) ([]db.NamedFinding, error) {
	ids := c.named()
	if len(ids) == 0 || c.kind() != claimChain {
		return nil, nil
	}
	return store.NamedFindings(ctx, taskID, ids)
}

// ShowsOnPage is the rule for a stored finding, for the finding page.
func ShowsOnPage(ctx context.Context, store pictureStore, f *db.DBFinding, steps []db.FindingStep) bool {
	if f == nil || f.TaskID == nil {
		return false
	}
	c := findingClaim{f.VulnClass, f.Name, f.Summary, steps}
	parts, err := namedParts(ctx, store, *f.TaskID, c)
	return err == nil && c.onPage(parts)
}

// decidePicture says what is missing. A question that cannot be answered asks for nothing.
func decidePicture(ctx context.Context, store pictureStore, taskID, findingID int64, c findingClaim, raw json.RawMessage) PictureVerdict {
	out := PictureVerdict{Steps: raw}
	if !hasPictureRule(ctx) || store == nil {
		return out
	}
	on, err := store.TaskUsesBrowser(ctx, taskID)
	if err != nil || !on {
		return out
	}
	steps, missing, err := missingPicture(ctx, store, taskID, findingID, c)
	if err != nil {
		slog.Warn("[pictures] the picture of a finding was not checked", "task_id", taskID, "err", err)
		return out
	}
	if missing == "" {
		if !slices.Equal(steps, c.steps) {
			out.Steps, _ = json.Marshal(steps)
		}
		return out
	}
	out.missing = missing
	return out
}

func (t *ToolSet) checkPicture(ctx context.Context, in db.RecordFindingInput) PictureVerdict {
	steps, _ := db.ParseFindingSteps(in.Steps)
	return decidePicture(ctx, t.ts, t.taskID, 0, findingClaim{in.VulnClass, in.Name, in.Summary, steps}, in.Steps)
}

// CheckUpdatePicture is the rule for update_finding_report: the finding must have a picture or
// a reason afterwards. Steps that a person wrote are theirs, and nothing is asked then.
func CheckUpdatePicture(ctx context.Context, store pictureStore, f *db.DBFinding, raw json.RawMessage) PictureVerdict {
	out := PictureVerdict{Steps: raw}
	if !hasPictureRule(ctx) || f.TaskID == nil {
		return out
	}
	state, err := store.FindingPictureState(ctx, f.ID)
	if err != nil || state.ByOperator || hasPictureOrReason(state) {
		return out // new steps do not lose a saved reason (db.keepPictureReason)
	}
	steps, _ := db.ParseFindingSteps(raw)
	if len(steps) == 0 {
		steps = state.Steps
	}
	return decidePicture(ctx, store, *f.TaskID, f.ID, findingClaim{f.VulnClass, f.Name, f.Summary, steps}, raw)
}

func hasPictureOrReason(state *db.FindingPictureState) bool {
	return state.Pictures > 0 || slices.ContainsFunc(state.Steps, func(s db.FindingStep) bool { return PictureReason(s.NoPicture) })
}

// pictureForDuplicate gives a stored finding of this task the steps of a report that
// repeats it, when it has neither a picture nor a reason and the report has one. When
// both have none, res says what is missing.
func (t *ToolSet) pictureForDuplicate(ctx context.Context, res map[string]any, findingID int64, raw json.RawMessage) {
	if t.taskID <= 0 {
		return
	}
	if on, err := t.ts.TaskUsesBrowser(ctx, t.taskID); err != nil || !on {
		return
	}
	known, err := t.ts.NamedFindings(ctx, t.taskID, []int64{findingID})
	i := slices.IndexFunc(known, func(f db.NamedFinding) bool { return f.ID == findingID })
	if err != nil || i < 0 {
		return
	}
	state, err := t.ts.FindingPictureState(ctx, findingID)
	if err != nil || state.ByOperator || hasPictureOrReason(state) {
		return
	}
	c := claimOf(known[i])
	c.steps, _ = db.ParseFindingSteps(raw)
	steps, missing, err := missingPicture(ctx, t.ts, t.taskID, findingID, c)
	if err != nil {
		return
	}
	if missing != "" {
		if hasPictureRule(ctx) {
			t.openPictures.add(findingID)
			res["picture_check"] = PictureVerdict{missing: missing}.Missing(findingID, reportAgain)
		}
		return
	}
	if parts, err := namedParts(ctx, t.ts, t.taskID, c); err != nil || len(steps) == 0 || !c.onPage(parts) {
		return
	}
	clean, _ := json.Marshal(steps)
	res["steps_status"] = t.saveFindingSteps(ctx, findingID, clean)
}

const reportAgain = "call report_finding again with the same class, name and summary"

// --- the same finding again ---

// unfinishedReport finds the stored finding that a report completes: one of this task that
// a page shows, with the same class and name, which has neither a picture nor a reason, or
// which has the picture that the report names, or whose severity was lowered and the report
// has the proof. It asks the database, so it also finds what
// an earlier run stored before the panel died. A forced report says that it is another
// defect: it completes one only when the summary is the same too.
//
// A report that is the same in class, name, summary and assets is that finding also when
// nothing is missing any more, unless it is forced.
func (t *ToolSet) unfinishedReport(ctx context.Context, in db.RecordFindingInput, force bool, execution string) (findingFingerprintMatch, bool) {
	none := findingFingerprintMatch{}
	if t.ts == nil || t.taskID <= 0 {
		return none, false
	}
	steps, _ := db.ParseFindingSteps(in.Steps)
	proof := execution != "" || t.freeProof(ctx, steps) > 0
	if on, err := t.ts.TaskUsesBrowser(ctx, t.taskID); err != nil || !on && !proof {
		return none, false
	}
	c := findingClaim{in.VulnClass, in.Name, in.Summary, steps}
	if k := c.kind(); k != claimPage && k != claimChain {
		return none, false
	}
	stored, err := t.ts.ReportedFindings(ctx, t.taskID)
	if err != nil {
		slog.Warn("[pictures] the findings of the task were not compared with a report", "task_id", t.taskID, "err", err)
		return none, false
	}
	var pictures map[int64]db.TaskPicture
	if ids := pictureIDs(steps); len(ids) > 0 {
		pictures, _ = t.ts.PicturesOfTask(ctx, t.taskID, ids)
	}
	complete := none
	for _, f := range stored {
		old := findingClaim{class: f.VulnClass, name: f.Name, summary: f.Summary}
		if !sameClaim(old, c, force) || !sameAssets(f.AssetIDs, in.AssetIDs) ||
			!samePlace([2]string{f.Name + "\n" + f.Summary, f.Evidence}, [2]string{in.Name + "\n" + in.Summary, in.Evidence}) ||
			otherOperation(db.RecordFindingInput{Name: f.Name, Summary: f.Summary, Evidence: f.Evidence}, in) {
			continue
		}
		named := false
		for _, p := range pictures {
			named = named || p.FindingID == f.ID
		}
		if !named && !(proof && db.SeverityWasChecked(f.Counterevidence)) {
			if !force && complete.FindingID == 0 && len(in.DroppedAssetIDs) == 0 && plainText(f.Summary) == plainText(in.Summary) &&
				within(f.AssetIDs, in.AssetIDs) && within(in.AssetIDs, f.AssetIDs) {
				complete = findingFingerprintMatch{FindingID: f.ID, NodeID: f.NodeID, Complete: true}
			}
			state, err := t.ts.FindingPictureState(ctx, f.ID)
			if err != nil || hasPictureOrReason(state) {
				continue
			}
			if parts, err := namedParts(ctx, t.ts, t.taskID, old); err != nil || !old.onPage(parts) {
				// The steps of a chain can name its parts too.
				old.steps = state.Steps
				if parts, err = namedParts(ctx, t.ts, t.taskID, old); err != nil || !old.onPage(parts) {
					continue
				}
			}
		}
		return findingFingerprintMatch{FindingID: f.ID, NodeID: f.NodeID}, true
	}
	return complete, complete.Complete
}

// sameClaim compares class and name, whatever their case, spaces and punctuation. A name
// that only repeats the class ("Reflected XSS") says nothing: then the summary decides.
func sameClaim(a, b findingClaim, summary bool) bool {
	class := func(c findingClaim) string {
		if c.isXSS() {
			return "xss"
		}
		return plainText(c.class)
	}
	// Without the spaces too: Thai has none between words, but quotes leave some.
	same := func(a, b string) bool {
		return strings.ReplaceAll(plainText(a), " ", "") == strings.ReplaceAll(plainText(b), " ", "")
	}
	if class(a) != class(b) || !same(a.name, b.name) {
		return false
	}
	if summary || !strings.ContainsFunc(genericNameRe.ReplaceAllString(" "+strings.ReplaceAll(plainText(genericThaiRe.ReplaceAllString(b.name, " ")), " ", "  ")+" ", ""), unicode.IsLetter) {
		return same(a.summary, b.summary)
	}
	return true
}

// Words that say which kind of defect it is, not where.
var genericNameRe = regexp.MustCompile(` (?:reflected|stored|persistent|dom|based|blind|self|client|side|xss|cross|site|scripting|html|css|content|text|script|javascript|injection|open|url|redirect|redirection|unvalidated|clickjacking|idor|bola|insecure|direct|object|reference|broken|level|authorization|access|control|directory|listing|indexing|exposed|unauthenticated|admin|debug|page|panel|console|attack|chain|account|session|takeover|theft|vulnerability|issue|finding|web|app|application|in|on|of|the|a|an|via|with|and|to|for|by|cwe) `)

// The same for the few Thai words around a kind ("พบช่องโหว่ XSS ในหน้าเว็บ").
var genericThaiRe = regexp.MustCompile(`ช่องโหว่|พบ|หน้าเว็บ|เว็บไซต์|เว็บ|หน้า|ระบบ|ใน|บน|ที่|ของ`)

// plainText keeps the letters and digits of every script, in small letters, as words.
func plainText(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r)
	}), " ")
}

func sameAssets(a, b []int64) bool { return within(a, b) || within(b, a) }

// within: an empty list says nothing, so it fits any other.
func within[T comparable](a, b []T) bool {
	return !slices.ContainsFunc(a, func(x T) bool { return !slices.Contains(b, x) })
}

// samePlace is false when the texts name different hosts, paths or parameters. Each is a
// name with the summary, and the evidence, which counts where the first names nothing.
func samePlace(a, b [2]string) bool {
	x, y := placesOf(a[0]), placesOf(b[0])
	for i := range x {
		if len(x[i]) == 0 || len(y[i]) == 0 {
			x[i], y[i] = placesOf(a[0] + "\n" + a[1])[i], placesOf(b[0] + "\n" + b[1])[i]
		}
		if !within(x[i], y[i]) && !within(y[i], x[i]) {
			return false
		}
	}
	return true
}

// placesOf are the hosts, paths and parameters that a text names.
func placesOf(text string) (out [3][]string) {
	add := func(path, query string) {
		if p := normalizeEndpointPath(path); p != "" {
			out[1] = append(out[1], p)
		}
		out[2] = append(out[2], sortedQueryParamNames(query)...)
	}
	for _, raw := range fpURLRe.FindAllString(text, -1) {
		if u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)")); err == nil {
			out[0] = append(out[0], canonicalURLHost(u))
			add(u.EscapedPath(), u.RawQuery)
		}
	}
	text = fpURLRe.ReplaceAllString(text, " ")
	for _, re := range []*regexp.Regexp{fpMethodPathRe, fpBarePathRe} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			path, query, _ := strings.Cut(strings.TrimRight(m[1], ".,;:!?)"), "?")
			add(path, query)
		}
	}
	out[2] = append(out[2], namedParams(text, -1)...)
	return out
}

// --- the run ---

type pictureRuleKey struct{}

// hasPictureRule: the call comes from a run that can take pictures.
func hasPictureRule(ctx context.Context) bool { return ctx.Value(pictureRuleKey{}) != nil }

// pictureRuleTool tells a tool that stores a finding that its run can take pictures.
type pictureRuleTool struct{ actool.CoreTool }

func (p *pictureRuleTool) AcceptsRawInput() bool {
	r, ok := p.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (p *pictureRuleTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return p.CoreTool.Call(context.WithValue(ctx, pictureRuleKey{}, true), in, tc)
}

// withPictureRule puts the rule on the tools that store a finding, in place, when the run
// can take pictures.
func withPictureRule(tools []actool.CoreTool) {
	if !hasResolvedTool(tools, captureToolName) {
		return
	}
	for i, tool := range tools {
		switch tool.Name() {
		case "report_finding":
			tools[i] = &pictureRuleTool{DecorateTool(tool, tool.Description()+pictureRuleNote, tool.InputSchema())}
		case "update_finding_report":
			tools[i] = &pictureRuleTool{tool}
		}
	}
}
