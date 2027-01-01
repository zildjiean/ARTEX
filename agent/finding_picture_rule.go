package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The picture rule: in a run that has the browser, a finding whose effect shows on a web
// page needs a picture of its own or the reason why there is none. Which findings these are
// is read from fixed words in their class and name, never guessed by a model. The table
// is in docs/FINDING-PICTURES.md.
//
// A report without both is refused, twice at most. What was refused and not reported
// again is stored when the run ends, so that no finding is lost.

const (
	maxPictureRefusals    = 2  // for one finding
	maxRunPictureRefusals = 20 // for one run, whatever names it gives
	captureToolName       = "capture_evidence"
)

// pictureRuleNote is on report_finding in a run with the browser.
const pictureRuleNote = "\nThis run has the browser. A finding whose effect shows on a web page (XSS, HTML injection, open redirect, clickjacking, defacement, data of another user, an open admin page or directory listing, and a chain with one of these) needs a picture or a reason: open the page, call capture_evidence first, and put its picture_id in the step. If no picture is possible, say why in no_picture of the step."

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

// claimWords writes a text as small words between single spaces.
func claimWords(s string) string {
	return claimNoChainRe.ReplaceAllString(" "+strings.ReplaceAll(normalizeFingerprintToken(s), "_", " ")+" ", " header ")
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
	Refusal string // not stored now, and what to do
	Missing string // stored all the same, and what is missing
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

const pictureHowTo = " Open the page with browser_navigate, call " + captureToolName + " (exactly this name; without url it takes the page you opened last) and report again with its picture_id in the step. If no picture is possible, report again with the real reason in no_picture of the step."

// decidePicture refuses or lets pass. A question that cannot be answered refuses nothing.
func decidePicture(ctx context.Context, store pictureStore, taskID, findingID int64, c findingClaim, raw json.RawMessage) PictureVerdict {
	out := PictureVerdict{Steps: raw}
	call := pictureCallFrom(ctx)
	if call == nil || store == nil {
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
	if n, refused := call.refuse(); refused {
		out.Refusal = fmt.Sprintf("NOT saved yet (%d of %d): the effect of this finding shows on a web page, so it needs a picture of its own or a reason. %s", n, maxPictureRefusals, missing) + pictureHowTo
		return out
	}
	out.Missing = "Saved without a picture and without a reason; the finding page shows \"No picture yet\". You can still open the page and call " + captureToolName + " with this finding_id. Do not report the finding again."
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
	call := pictureCallFrom(ctx)
	if call == nil || f.TaskID == nil {
		return out
	}
	call.begin("update " + strconv.FormatInt(f.ID, 10))
	state, err := store.FindingPictureState(ctx, f.ID)
	if err != nil || state.ByOperator || state.Pictures > 0 ||
		slices.ContainsFunc(state.Steps, func(s db.FindingStep) bool { return PictureReason(s.NoPicture) }) {
		return out // new steps do not lose a saved reason (db.keepPictureReason)
	}
	steps, _ := db.ParseFindingSteps(raw)
	if len(steps) == 0 {
		steps = state.Steps
	}
	return decidePicture(ctx, store, *f.TaskID, f.ID, findingClaim{f.VulnClass, f.Name, f.Summary, steps}, raw)
}

// pictureForDuplicate gives a stored finding of this task the steps of a report that
// repeats it, when it has neither a picture nor a reason and the report has one.
func (t *ToolSet) pictureForDuplicate(ctx context.Context, res map[string]any, findingID int64, raw json.RawMessage) {
	if pictureCallFrom(ctx) == nil {
		return
	}
	steps, _ := db.ParseFindingSteps(raw)
	known, err := t.ts.NamedFindings(ctx, t.taskID, []int64{findingID})
	i := slices.IndexFunc(known, func(f db.NamedFinding) bool { return f.ID == findingID })
	if err != nil || i < 0 || len(steps) == 0 {
		return
	}
	state, err := t.ts.FindingPictureState(ctx, findingID)
	if err != nil || state.ByOperator || state.Pictures > 0 ||
		slices.ContainsFunc(state.Steps, func(s db.FindingStep) bool { return PictureReason(s.NoPicture) }) {
		return
	}
	c := claimOf(known[i])
	c.steps = steps
	if parts, err := namedParts(ctx, t.ts, t.taskID, c); err != nil || !c.onPage(parts) {
		return
	}
	steps, missing, err := missingPicture(ctx, t.ts, t.taskID, findingID, c)
	if err != nil || missing != "" {
		return
	}
	clean, _ := json.Marshal(steps)
	res["steps_status"] = t.saveFindingSteps(ctx, findingID, clean)
}

// --- the run ---

type pictureCallKey struct{}

// pictureCall is one call of a tool that stores a finding, in a run with the browser.
type pictureCall struct {
	run  *pictureRun
	ctx  context.Context
	in   json.RawMessage
	tool actool.CoreTool
	key  string
	last bool // the run ends: store it
}

func pictureCallFrom(ctx context.Context) *pictureCall {
	c, _ := ctx.Value(pictureCallKey{}).(*pictureCall)
	return c
}

// begin says which finding the call is about. A nil call is one without the rule.
func (c *pictureCall) begin(finding string) {
	if c != nil {
		c.key = c.tool.Name() + " " + strings.ToLower(strings.Join(strings.Fields(finding), " "))
	}
}

// refuse keeps the report for the end of the run. It is false when the report has to be
// stored now.
func (c *pictureCall) refuse() (n int, refused bool) {
	r := c.run
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.last || r.refused[c.key] >= maxPictureRefusals || r.total >= maxRunPictureRefusals {
		return 0, false
	}
	r.refused[c.key]++
	r.total++
	r.held[c.key] = c
	return r.refused[c.key], true
}

type pictureRun struct {
	mu      sync.Mutex
	refused map[string]int
	total   int
	held    map[string]*pictureCall // the last refused report of each finding
}

// storeHeld stores what was refused and never reported again.
func (r *pictureRun) storeHeld() {
	r.mu.Lock()
	held := r.held
	r.held = map[string]*pictureCall{}
	r.mu.Unlock()
	keys := make([]string, 0, len(held))
	for key := range held {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		c := held[key]
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), time.Minute)
		last := *c
		last.last = true
		res, err := c.tool.Call(context.WithValue(ctx, pictureCallKey{}, &last), c.in, nil)
		cancel()
		if err != nil || res.IsError {
			slog.Warn("[pictures] a report that was refused could not be stored at the end of the run", "tool", c.tool.Name(), "err", err, "refused", res.IsError)
		} else {
			slog.Info("[pictures] stored a report without a picture at the end of the run", "tool", c.tool.Name())
		}
	}
}

// pictureRuleTool gives each call of a tool the state of its run.
type pictureRuleTool struct {
	actool.CoreTool
	run *pictureRun
}

func (p *pictureRuleTool) AcceptsRawInput() bool {
	r, ok := p.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (p *pictureRuleTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	c := &pictureCall{run: p.run, ctx: ctx, in: slices.Clone(in), tool: guardPanic(p.CoreTool)}
	res, err := p.CoreTool.Call(context.WithValue(ctx, pictureCallKey{}, c), in, tc)
	if err == nil && !res.IsError && c.key != "" {
		p.run.mu.Lock()
		delete(p.run.held, c.key)
		p.run.mu.Unlock()
	}
	return res, err
}

// withPictureRule puts the rule on the tools that store a finding, in place, when the run
// can take pictures. The returned func stores what is still held back; nil without the rule.
func withPictureRule(tools []actool.CoreTool) func() {
	if !hasResolvedTool(tools, captureToolName) {
		return nil
	}
	run := &pictureRun{refused: map[string]int{}, held: map[string]*pictureCall{}}
	for i, tool := range tools {
		switch tool.Name() {
		case "report_finding":
			tools[i] = &pictureRuleTool{DecorateTool(tool, tool.Description()+pictureRuleNote, tool.InputSchema()), run}
		case "update_finding_report":
			tools[i] = &pictureRuleTool{tool, run}
		}
	}
	return run.storeHeld
}
