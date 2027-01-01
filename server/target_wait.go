package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A task whose target nobody named or confirmed waits: it is created
// paused with queue_mode "target", and only chooseTarget lifts that. Nothing else
// admits it (admitTaskWhen, ApplyTaskAdmission), and its chat is closed, so it makes
// no request and no LLM call until a person chooses a target or starts it without one.

// awaitsTarget reports a task that waits for a person to choose its target.
func (l taskLifecycleState) awaitsTarget() bool {
	return l.Paused && l.QueueMode == db.QueueModeTarget && !isTerminalStatus(l.Status)
}

func (t *Task) awaitsTarget() bool { return t.lifecycleSnapshot().awaitsTarget() }

var errTaskAwaitsTarget = errors.New("the task waits for a target: choose the target on the task page, or start the task without a target")

const (
	noTargetRead    = "no_target"
	noTargetSure    = "unconfirmed" // hosts are there, but a person has to say which one
	noTargetBlocked = "blocked"
	noTargetGateway = "llm_gateway"
	noTargetAndroid = "android" // an app needs no web target: the task starts without one
)

// message says to people, API callers and agents why there is no root.
func (p startPlan) message() string {
	if p.held != "" {
		return p.held
	}
	switch p.reason {
	case noTargetRead:
		return "No target could be read from the task."
	case noTargetSure:
		return "No person confirmed the target yet."
	case noTargetBlocked:
		return "The target of the task, " + p.refused + ", is covered by " + p.rule.String() + "."
	case noTargetGateway:
		return "The target of the task, " + p.refused + ", is the LLM gateway of this installation."
	}
	return ""
}

const waitingHint = "The task waits: no agent runs and no request goes out until a person chooses the target or starts the task without one."

// waitingAdvice tells the agent that created such a task how to go on.
const waitingAdvice = "This is no error and nothing is lost: the task is stored and starts as soon as a person chooses its target on the task page. " +
	"You cannot choose it, and creating the task again would only make a second one that waits. " +
	"Do not wait for it and do not test its host from here instead. Go on with the rest of your work, and tell the operator the number of the task and that it waits for its target."

// startInput is what the start of a task is decided on.
type startInput struct {
	text           string           // taskText
	later          []string         // goals and constraints that were added while the task waited
	creators       []db.TaskCreator // the tasks whose agents led to this one, which does not get their texts itself
	lost           int64            // one of them of which nothing is known any more, 0 = none
	llm            []string         // the hosts of the LLM gateway and of the LLM profiles, never a target
	allow, block   []db.AssetInterceptRule
	domains, cidrs []string    // the scope that the task has or will have
	sources        []foundHost // the root of each source task, or of the task whose agent starts this one
	android        bool
}

// startPlan is what a new task starts with. It is made before the task exists, so that
// the form can show it and the row is stored as waiting from its first moment.
type startPlan struct {
	target    string         // the root as a URL, "" = none
	reason    string         // why there is no root
	held      string         // why the task of an agent does not start by itself
	refused   string         // the target that a rule or the gateway takes out
	rule      *blockHit      // the block rule that does
	found     []foundHost    // the hosts to pick from, when there is no root
	fill      string         // the target that the form fills in; a person still has to start
	fromLabel bool           // fill comes from a target label, next to other hosts or not
	unfilled  string         // a placeholder of a template that is still in the text
	chosen    *chosenTarget  // the operator named the target
	without   bool           // start without a root
	byChoice  bool           // without is the choice of a person or a caller
	reasons   []string       // why the chosen target needed a confirmation, which it got
	unnamed   bool           // the text does not name it: it comes from the task below
	from      int64          // a person confirmed it for this task, whose agent starts the new one
	lines     []string       // the lines of the text to compare the target with (textNotes)
	more      int            // how many of them are left out
	seen      bool           // the person had them in sight
	shown     string         // the mark of what this plan shows (startInput.mark)
	noneShown string         // the same mark for a person who names no target
	confirm   *targetRefusal // the second confirmation that fill needs
}

func (p startPlan) waits() bool { return p.target == "" && !p.without }

// suggest is the plan of a task whose target nobody named: it waits, with what its text, its
// rules and its source tasks suggest.
func (s *Server) suggest(in startInput) startPlan {
	rules := exactAllowTargets(in.allow)
	reading := readText(in.full(), rules)
	p := s.propose(reading, rules, in)
	p.fromLabel = p.fill != "" && reading.byName[hostOf(p.fill)] != nil && reading.byName[hostOf(p.fill)].labelled
	examples, _ := placeholders(in.full())
	p.unfilled = firstPlaceholder(examples)
	if !in.android {
		return p
	}
	// An app has a web target only when nothing else can be meant.
	if named := len(reading.hosts)+len(rules)+len(in.sources) > 0; named && p.fill != "" && slices.Equal(p.found, []foundHost{{Target: p.fill}}) {
		if _, _, _, ok := parseTargetForTask(p.fill, nil, true); ok {
			return p
		}
	}
	return startPlan{reason: noTargetAndroid, found: p.found, fill: p.fill, unfilled: p.unfilled}
}

// propose is the plan of a task that waits: the target to show and the hosts to pick from.
func (s *Server) propose(reading *textReading, rules []ruleTarget, in startInput) startPlan {
	found := reading.found()
	fill := reading.shown(rules)
	if len(reading.hosts) == 0 && !reading.ranges && !reading.unread && fill == "" {
		found = slices.Clone(in.sources)
		if len(found) == 0 {
			found = onlyDomain(in.domains, in.cidrs)
		}
		if fill = oneSource(found); fill != "" && !reading.clear(hostOf(fill), nil) {
			fill = ""
		}
	}
	if scheme, host, port, ok := parseTarget(fill); ok {
		fill = rootTargetURL(scheme, host, port)
		if !slices.ContainsFunc(found, func(f foundHost) bool { return f.Target == fill }) {
			found = append([]foundHost{{fill, restricts(reading.raw), reading.excludes(canonicalTargetHost(host), nil), false}}, found...)
		}
	}
	examples, rest := placeholders(in.full())
	example := func(target string) bool { return placeholderOf(examples, hostOf(target)) != nil }
	found = slices.DeleteFunc(found, func(f foundHost) bool {
		if !example(f.Target) {
			return false
		}
		_, itself := namesHost(rest, hostOf(f.Target))
		return !itself
	})
	if inside, _ := inBrackets(in.full()); example(fill) || inside[hostOf(fill)] {
		fill = ""
	}
	if len(in.creators) > 0 { // what they refuse counts like the text itself
		whole := readText(in.whole(), rules)
		refuses := restricts(whole.raw)
		for i, f := range found {
			var page *url.URL
			if h := reading.byName[hostOf(f.Target)]; h != nil {
				page = h.page
			}
			found[i].Restricted = f.Restricted || refuses
			found[i].Excluded = f.Excluded || whole.excludes(hostOf(f.Target), page)
		}
		rank := func(f foundHost) int {
			switch {
			case f.Lookup:
				return 2
			case f.Excluded:
				return 1
			}
			return 0
		}
		slices.SortStableFunc(found, func(a, b foundHost) int { return rank(a) - rank(b) })
		if fill != "" && whole.excludes(hostOf(fill), nil) {
			fill = ""
		}
	}
	p := startPlan{reason: noTargetRead, found: s.offerable(slices.Clone(found), in)}
	switch refused := cmp.Or(fill, firstTarget(found)); {
	case len(found) == 0:
		return p
	case fill == "" && len(p.found) > 0:
	case slices.ContainsFunc(p.found, func(f foundHost) bool { return f.Target == fill }):
		p.fill = fill
	default: // say why the target of the text cannot be chosen
		if why, out := s.refusedStart(hostOf(refused), refused, refused, in); out {
			why.found = p.found
			return why
		}
	}
	p.reason = noTargetSure
	return p
}

func firstTarget(found []foundHost) string {
	if len(found) == 0 {
		return ""
	}
	return found[0].Target
}

func hostOf(target string) string {
	_, host, _, _ := parseTarget(target)
	return canonicalTargetHost(host)
}

// oneSource returns the target when all of them are the same one.
func oneSource(found []foundHost) string {
	first := firstTarget(found)
	if slices.ContainsFunc(found, func(f foundHost) bool { return f.Target != first }) {
		return ""
	}
	return first
}

// refusedStart is the plan for a target that a block rule or the LLM gateway takes out.
func (s *Server) refusedStart(host, raw, target string, in startInput) (startPlan, bool) {
	if hit := s.blockedByRules(host, raw, in.block); hit != nil {
		return startPlan{reason: noTargetBlocked, refused: target, rule: hit}, true
	}
	if slices.Contains(in.llm, host) {
		return startPlan{reason: noTargetGateway, refused: target}, true
	}
	return startPlan{}, false
}

// offerable drops the hosts that a person could not choose anyway.
func (s *Server) offerable(found []foundHost, in startInput) []foundHost {
	return slices.DeleteFunc(found, func(f foundHost) bool {
		_, host, _, ok := parseTarget(f.Target)
		if _, err := parseChosenTarget(f.Target); err != nil {
			return true // "http://168364297/"
		}
		return !ok || slices.Contains(in.llm, canonicalTargetHost(host)) || s.blockedByRules(host, f.Target, in.block) != nil
	})
}

func onlyDomain(domains, cidrs []string) []foundHost {
	if len(domains) != 1 || len(cidrs) != 0 {
		return nil
	}
	return []foundHost{{Target: "https://" + strings.TrimPrefix(domains[0], "*.")}}
}

func splitRuleInputs(rules []db.TaskInterceptRuleInput) (allow, block []db.AssetInterceptRule) {
	for i, r := range rules {
		rule := db.AssetInterceptRule{ID: int64(i + 1), Enabled: r.Enabled, Action: r.Action, Kind: r.Kind, Pattern: r.Pattern}
		if r.Action == "allow" {
			allow = append(allow, rule)
		} else {
			block = append(block, rule)
		}
	}
	return allow, block
}

func (s *Server) isLLMGateway(host string) bool {
	gw := s.llmHost()
	return gw != "" && host == gw
}

// llmHosts are the hosts that the LLM calls of this installation go to: those of the gateway
// and of every stored profile, because a task can change to another one while it runs.
func (s *Server) llmHosts(ctx context.Context) ([]string, error) {
	hosts := []string{canonicalTargetHost(s.llmHost())}
	add := func(cfg agent.Config) {
		if u, err := url.Parse(cfg.EffectiveBaseURL()); err == nil {
			hosts = append(hosts, canonicalTargetHost(u.Hostname()))
		}
	}
	s.cfgMu.Lock()
	global := s.llmCfg
	s.cfgMu.Unlock()
	if global.APIKey != "" {
		add(global)
	}
	if s.m != nil && s.m.pg != nil {
		profiles, err := s.m.pg.ListProfilesContext(ctx)
		if err != nil {
			return nil, fmt.Errorf("read the LLM profiles: %w", err)
		}
		for _, p := range profiles {
			cfg, _ := s.profileConfig(p)
			add(cfg)
		}
	}
	return slices.DeleteFunc(hosts, func(h string) bool { return h == "" }), nil
}

// full is everything that people wrote for the task.
func (in startInput) full() string {
	return strings.Join(append([]string{in.text}, in.later...), "\n\n"+goalMark)
}

// whole is full and what people wrote for the tasks whose agents led to this one. Only what
// speaks against a target is read from it, never a target.
func (in startInput) whole() string {
	parts := []string{in.full()}
	for _, c := range in.creators {
		parts = append(parts, taskText(c.Name, c.Description, c.Goal))
		for _, n := range c.Notes {
			parts = append(parts, n.Text)
		}
	}
	return strings.Join(parts, "\n\n"+goalMark)
}

// notes are the lines to compare the target with. What was added while the task waited, or
// to a task that led to this one, is always among them, and the lines of such a task that name
// the target come right behind. Lines of such a task begin with its number. The line of the
// own text that names the target stands first and is never left out.
func (in startInput) notes(target string) (lines []string, more int) {
	all, first := readNotes(in.text, target)
	i := slices.Index(all, first)
	if i >= 0 {
		all = slices.Delete(all, i, i+1)
	}
	var added []string
	add := func(prefix, text string) {
		for line := range strings.Lines(newlines.Replace(text)) {
			if line = strings.TrimSpace(line); line != "" {
				added = append(added, prefix+line)
			}
		}
	}
	for _, text := range in.later {
		add("", text)
	}
	for _, c := range in.creators {
		prefix := "#" + strconv.FormatInt(c.Task, 10) + ": "
		for _, n := range c.Notes {
			add(prefix, n.Text)
		}
		theirs, names := readNotes(taskText(c.Name, c.Description, c.Goal), target)
		if names != "" && !slices.Contains(theirs, names) {
			theirs = append([]string{names}, theirs...)
		}
		for _, line := range theirs {
			if target != "" && strings.Contains(strings.ToLower(line), target) {
				lines = append(lines, prefix+line)
			} else {
				all = append(all, prefix+line)
			}
		}
	}
	lines, more = cutNotes(append(added, lines...))
	if inside, _ := inBrackets(in.full()); i < 0 && len(lines)+len(all) == 0 && !inside[target] {
		first = "" // nothing to compare
	}
	own, rest := cutNotes(all)
	if lines = append(lines, own...); first != "" {
		lines = append([]string{shortNote(first)}, lines...)
	}
	return lines, more + rest
}

// chosenTarget is a target that a person typed: a host, an address or a URL.
type chosenTarget struct {
	scheme, host string
	port         int
	url          *url.URL
}

var (
	reTargetScheme = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
	reTargetHost   = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$`)
	reNumericHost  = regexp.MustCompile(`^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+))*$`)
)

func parseChosenTarget(raw string) (*chosenTarget, error) {
	bad := errors.New("enter one host, IP address or http(s) URL, for example shop.example.com or https://shop.example.com:8443")
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n,;<>\"'`\\") {
		return nil, bad
	}
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Is6() {
		raw = "[" + raw + "]"
	}
	if !reTargetScheme.MatchString(raw) {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" {
		return nil, bad
	}
	c := &chosenTarget{scheme: strings.ToLower(u.Scheme), host: canonicalTargetHost(u.Hostname()), port: 443}
	switch c.scheme {
	case "http":
		c.port = 80
	case "https":
	default:
		return nil, bad
	}
	if p := u.Port(); p != "" {
		if c.port, err = strconv.Atoi(p); err != nil || c.port < 1 || c.port > 65535 {
			return nil, bad
		}
	}
	if _, err := netip.ParseAddr(c.host); err != nil && (len(c.host) > 253 || !reTargetHost.MatchString(c.host) || reNumericHost.MatchString(c.host)) {
		return nil, bad
	}
	// A bare "10.0.0.0/24" is a network, not one target.
	if _, err := netip.ParsePrefix(strings.TrimPrefix(raw, "https://")); err == nil {
		return nil, bad
	}
	u.Scheme, u.Fragment, u.RawFragment = c.scheme, "", ""
	u.Host = strings.TrimPrefix(rootTargetURL(c.scheme, c.host, c.port), c.scheme+"://")
	c.url = u
	return c, nil
}

// targetRefusal says why a chosen target is not taken. A refusal with reasons can be
// confirmed; one without cannot.
type targetRefusal struct {
	Code    string    `json:"code"` // target_invalid | target_blocked | target_gateway | target_placeholder | target_confirm | target_changed
	Reasons []string  `json:"reasons,omitempty"`
	Target  string    `json:"target,omitempty"`
	Rule    *blockHit `json:"rule,omitempty"`        // with target_blocked
	Example string    `json:"placeholder,omitempty"` // with target_placeholder: it stands in there
	Lines   []string  `json:"lines,omitempty"`       // with target_confirm: the lines of the text to compare the target with
	More    int       `json:"more_lines,omitempty"`
	Shown   string    `json:"target_shown,omitempty"` // to send with the confirmation
	Message string    `json:"error"`
}

func (r *targetRefusal) Error() string { return r.Message }

const (
	confirmExcluded   = "excluded"
	confirmRestricted = "restricted"      // several hosts, and the text refuses something
	confirmLine       = "restricted_line" // one host, and a line that names it refuses something
	confirmLater      = "later_note"      // goals or constraints were added while the task waited
	confirmCreator    = "creator_note"    // or to a task that led to this one
	confirmLost       = "creator_lost"    // what people wrote for such a task is not known any more
	confirmBracket    = "bracket"         // it stands only in brackets or quotes beside other words, or belongs to an example
	confirmScope      = "out_of_scope"
)

// check holds a chosen target against the block rules, the exclusions of the text and the
// scope. A block rule is final. The other two need the person's confirmation: the reading
// of a text can be wrong, and a scope can be older than the wish. When the text names
// several hosts and refuses anything, every choice needs it, since the reading cannot tell
// which host is meant. Only the one target that the form fills in and shows does not,
// when it has a label on its own line: a heading or an allow rule is not enough. What was
// added while the task waited always needs it, whatever it says. The texts of the tasks that
// led to this one count like its own: it does not get them, so a person has to know them.
func (s *Server) check(in startInput, opts startOptions) (startPlan, error) {
	c, err := parseChosenTarget(opts.Target)
	if err != nil {
		return startPlan{}, &targetRefusal{Code: "target_invalid", Message: err.Error()}
	}
	target := c.url.String()
	if hit := s.blockedByRules(c.host, target, in.block); hit != nil {
		return startPlan{}, &targetRefusal{Code: "target_blocked", Target: target, Rule: hit,
			Message: hit.String() + " covers " + c.host + "; change the rule first if this is the target"}
	}
	if slices.Contains(in.llm, c.host) {
		return startPlan{}, &targetRefusal{Code: "target_gateway", Target: target, Message: c.host + " is the LLM gateway of this installation and cannot be a target"}
	}
	examples, rest := placeholders(in.full())
	example := placeholderOf(examples, c.host)
	inside, _ := inBrackets(in.full())
	if example != nil && !example.unsure {
		if named, _ := namesHost(rest, c.host); !named || inside[c.host] {
			return startPlan{}, &targetRefusal{Code: "target_placeholder", Target: target, Example: example.text,
				Message: c.host + " stands in the placeholder " + example.text + " of the text; put the target in its place, without the words around it"}
		}
	}
	p := startPlan{target: target, chosen: c, seen: opts.Shown != "" || opts.preview}
	p.unfilled = firstPlaceholder(examples)
	p.lines, p.more = in.notes(c.host)
	var reasons, why []string
	var page *url.URL
	if hasPage(c.url) {
		page = c.url
	}
	rules := exactAllowTargets(in.allow)
	reading := readText(in.whole(), append(slices.Clone(rules), ruleTarget{host: c.host}))
	switch {
	case reading.excludes(c.host, page):
		reasons, why = append(reasons, confirmExcluded), append(why, "the text of the task may exclude "+c.host)
	case reading.several() && restricts(reading.raw) && !(p.seen && len(rules) == 0 && reading.fillsDirectly(c.host)):
		reasons, why = append(reasons, confirmRestricted), append(why, "the text of the task names several hosts and has restrictions, which may be about "+c.host)
	case reading.sameLine && reading.only() == c.host:
		reasons, why = append(reasons, confirmLine), append(why, "a line of the text that names "+c.host+" has a restriction")
	}
	if example != nil || inside[c.host] {
		reasons, why = append(reasons, confirmBracket), append(why, "the text has "+c.host+" in brackets or quotes or as an example, so it may be a placeholder")
	}
	if len(in.later) > 0 {
		reasons, why = append(reasons, confirmLater), append(why, "goals or constraints were added while the task waited")
	}
	if i := slices.IndexFunc(in.creators, func(c db.TaskCreator) bool { return len(c.Notes) > 0 }); i >= 0 {
		reasons, why = append(reasons, confirmCreator), append(why, fmt.Sprintf("goals or constraints were added to task #%d, which led to this one", in.creators[i].Task))
	}
	if in.lost > 0 {
		reasons, why = append(reasons, confirmLost), append(why, fmt.Sprintf("the text of task #%d, which led to this one, is gone", in.lost))
	}
	if len(in.domains)+len(in.cidrs) > 0 && !inScope(c.host, in.domains, in.cidrs) {
		reasons, why = append(reasons, confirmScope), append(why, c.host+" is not in the scope of the task")
	}
	p.shown = in.mark(target, reasons)
	if opts.Shown != "" && opts.Shown != p.shown {
		return startPlan{}, errTargetChanged(target)
	}
	if len(reasons) > 0 && !opts.ConfirmTarget {
		return startPlan{}, &targetRefusal{Code: "target_confirm", Reasons: reasons, Target: target, Lines: p.lines, More: p.more, Shown: p.shown,
			Message: strings.Join(why, " and ") + "; confirm to use it anyway"}
	}
	p.reasons = why
	return p, nil
}

// mark is the mark of what a person was shown for a target: it changes with every field,
// rule and scope that the target was held against. A start that brings an old one is
// refused, so that the person sees the target again.
func (in startInput) mark(target string, reasons []string) string {
	rules := []string{}
	for _, r := range slices.Concat(in.allow, in.block) {
		if r.Enabled {
			rules = append(rules, r.Action+" "+r.Kind+" "+r.Pattern)
		}
	}
	raw, _ := json.Marshal([]any{newlines.Replace(in.full()), rules, in.domains, in.cidrs, target, reasons, in.creators, in.lost})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func errTargetChanged(target string) error {
	return &targetRefusal{Code: "target_changed", Target: target, Message: "the task was changed after its target was shown; look at the target again"}
}

func inScope(host string, domains, cidrs []string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return hostCoveredByScopeDomains(host, domains)
	}
	return slices.ContainsFunc(cidrs, func(c string) bool {
		if p, err := netip.ParsePrefix(c); err == nil {
			return p.Contains(addr)
		}
		a, err := netip.ParseAddr(c)
		return err == nil && a == addr
	})
}

// targetNote is the line that a choice adds to the goal: the goal is what every agent of
// the task reads, also the one that decomposes it.
func (p startPlan) targetNote() string {
	note := "\n\nTarget (chosen by the operator): " + p.target
	if len(p.lines) > 0 {
		note += "\nThe operator confirmed that this is the target. Every other rule of the text above stays in force."
	}
	return note
}

// startOptions are the fields of a creation request that decide its start.
type startOptions struct {
	Target             string `json:"target,omitempty"`               // the target, chosen by the operator; the text is not read for one then
	Shown              string `json:"target_shown,omitempty"`         // target_shown of the preview that the person saw; without a target: the person saw that there is none
	ConfirmTarget      bool   `json:"confirm_target,omitempty"`       // use target although the text excludes it or it is outside the scope
	StartWithoutTarget bool   `json:"start_without_target,omitempty"` // start although nobody named a target, instead of waiting for one
	preview            bool   // the answer shows the target, nothing starts
}

// newTaskText is the text and the links of a task that is to be created.
type newTaskText struct {
	Name, Description, Goal string
	Rules                   []db.TaskInterceptRuleInput
	CompanyIDs, SourceIDs   []int64
	Android                 bool
	ByAgent                 bool
	Parent                  int64 // the task of that agent, 0 = a person talks to it in a chat
}

func (s *Server) startInput(ctx context.Context, n newTaskText) (in startInput, err error) {
	in = startInput{text: taskText(n.Name, n.Description, n.Goal), android: n.Android}
	if in.llm, err = s.llmHosts(ctx); err != nil {
		return in, err
	}
	in.allow, in.block = splitRuleInputs(n.Rules)
	if in.domains, in.cidrs, err = s.plannedScope(ctx, in.allow, n.CompanyIDs); err != nil {
		return in, err
	}
	in.sources, err = s.sourceTargets(ctx, n.SourceIDs)
	return in, err
}

// showFill adds what a person has to see beside the target that the form fills in.
func (s *Server) showFill(in startInput, p *startPlan) {
	p.noneShown = in.mark("", nil)
	if p.fill = cmp.Or(p.fill, p.target); p.fill == "" {
		p.lines, p.more = in.notes("")
		return
	}
	checked, err := s.check(in, startOptions{Target: p.fill, preview: true})
	if errors.As(err, &p.confirm) {
		p.lines, p.more, p.shown = p.confirm.Lines, p.confirm.More, p.confirm.Shown
		return
	}
	p.lines, p.more, p.shown = checked.lines, checked.more, checked.shown
}

// planStart decides how a new task starts: on the target in opts, without one when a person
// or the caller says so, or on what a person confirmed for the task whose agent creates it.
// Every other task waits. The text is only read for what a person is shown.
func (s *Server) planStart(ctx context.Context, n newTaskText, opts startOptions) (startPlan, error) {
	in, err := s.startInput(ctx, n)
	if err != nil {
		return startPlan{}, err
	}
	if strings.TrimSpace(opts.Target) != "" {
		return s.check(in, opts)
	}
	if n.ByAgent {
		return s.planSpawn(ctx, in, n.Parent)
	}
	if opts.Shown != "" && opts.Shown != in.mark("", nil) { // a person saw the task and named no target
		return startPlan{}, errTargetChanged("")
	}
	p := s.suggest(in)
	// The form says that an app needs no web target, so its start is the choice of a person.
	p.without = in.android && (opts.Shown != "" || opts.preview && p.fill == "")
	if opts.StartWithoutTarget {
		p.without, p.byChoice = true, true
	}
	if opts.preview || p.waits() {
		s.showFill(in, &p)
	}
	return p, nil
}

// startTarget returns the target that a task started with, as far as the task still names it.
// A move of the task takes it away (db.RetargetTask).
func (s *Server) startTarget(ctx context.Context, id int64) (db.TaskStartTarget, error) {
	t, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok || t.Store == nil {
		return db.TaskStartTarget{}, nil
	}
	launch, err := t.Store.LaunchOptions(ctx)
	if err != nil {
		return db.TaskStartTarget{}, fmt.Errorf("read the target of task #%d: %w", id, err)
	}
	if launch.StartTarget == "" {
		return db.TaskStartTarget{}, nil
	}
	_, allow, err := s.m.Assets().TaskInterceptRulesSplitContext(ctx, id)
	if err != nil {
		return db.TaskStartTarget{}, fmt.Errorf("read the rules of task #%d: %w", id, err)
	}
	host := hostOf(launch.StartTarget)
	if readText(t.targetText(), []ruleTarget{{host: host}}).byName[host] == nil &&
		!slices.ContainsFunc(exactAllowTargets(allow), func(r ruleTarget) bool { return r.host == host }) {
		return db.TaskStartTarget{}, nil
	}
	return launch.TaskStartTarget, nil
}

func (t *Task) targetText() string {
	return taskText(t.lifecycleSnapshot().Name, t.Description, t.goalSnapshot())
}

func (s *Server) sourceTargets(ctx context.Context, ids []int64) (out []foundHost, err error) {
	for _, id := range ids {
		target, err := s.startTarget(ctx, id)
		if err != nil {
			return nil, err
		}
		if target.StartTarget != "" {
			out = append(out, foundHost{Target: target.StartTarget})
		}
	}
	return out, nil
}

// plannedScope is the scope that a new task would get from its allow rules and companies
// (see taskSandboxRunInfoCheckedContext for the scope of a task that exists).
func (s *Server) plannedScope(ctx context.Context, allow []db.AssetInterceptRule, companyIDs []int64) (domains, cidrs []string, err error) {
	for _, r := range allow {
		switch {
		case !r.Enabled:
		case r.Kind == "exact_domain" || r.Kind == "domain_suffix":
			domains = append(domains, strings.TrimPrefix(strings.TrimPrefix(r.Pattern, "*"), "."))
		case r.Kind == "cidr" || r.Kind == "exact_ip":
			cidrs = append(cidrs, r.Pattern)
		}
	}
	if len(companyIDs) == 0 || s.m.pg == nil {
		return domains, cidrs, nil
	}
	entries, err := s.m.pg.CompanyApprovedScope(ctx, companyIDs)
	for _, e := range entries {
		if e.Kind == "domain" {
			domains = append(domains, e.Value)
		} else {
			cidrs = append(cidrs, e.Value)
		}
	}
	return domains, cidrs, err
}

// writeTargetError answers a refused target with its code and reasons.
func writeTargetError(w http.ResponseWriter, err error) {
	var refusal *targetRefusal
	if !errors.As(err, &refusal) {
		writeErr(w, 500, err.Error())
		return
	}
	code := http.StatusConflict
	if refusal.Code == "target_invalid" {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, refusal)
}

// previewTarget handles POST /api/tasks/target-preview: what a task with this text and
// these rules would start with. It stores nothing.
func (s *Server) previewTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string                 `json:"name"`
		Description     string                 `json:"description"`
		Goal            string                 `json:"goal"`
		CoverageProfile string                 `json:"coverage_profile"`
		CompanyIDs      []int64                `json:"company_ids"`
		SourceTaskIDs   []string               `json:"source_task_ids"`
		InterceptRules  []taskInterceptRuleReq `json:"intercept_rules"`
		startOptions
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid task-level intercept rules: "+err.Error())
		return
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sources := make([]int64, 0, len(req.SourceTaskIDs))
	for _, raw := range req.SourceTaskIDs[:min(len(req.SourceTaskIDs), db.MaxTaskSourceCount)] {
		if id, err := parseTaskID(raw); err == nil {
			sources = append(sources, id)
		}
	}
	req.Shown, req.preview = "", true // the answer has a new one
	plan, err := s.planStart(r.Context(), newTaskText{Name: req.Name, Description: req.Description, Goal: req.Goal, Rules: rules, CompanyIDs: companyIDs,
		SourceIDs: sources, Android: isAndroidProfile(req.CoverageProfile)}, req.startOptions)
	if err != nil {
		writeTargetError(w, err)
		return
	}
	writeJSON(w, 200, plan.answer())
}

func (p startPlan) answer() map[string]any {
	reasons := []string{} // why the target that is filled in needs the second confirmation
	if p.confirm != nil {
		reasons = p.confirm.Reasons
	}
	return map[string]any{"target": p.target, "waits": p.waits(), "reason": p.reason, "refused": p.refused, "rule": p.rule, "fill": p.fill,
		"message": p.message(), "suggestions": append([]foundHost{}, p.found...),
		"lines": append([]string{}, p.lines...), "more_lines": p.more, "target_shown": p.shown,
		"none_shown": p.noneShown, "reasons": reasons, "from_label": p.fromLabel, "placeholder": p.unfilled}
}

// waitingInput is the startInput of a task that waits.
func (s *Server) waitingInput(ctx context.Context, t *Task) (in startInput, err error) {
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		return in, err
	}
	in.text, in.android = t.targetText(), isAndroidProfile(t.CoverageProfile)
	if in.llm, err = s.llmHosts(ctx); err != nil {
		return in, err
	}
	later, err := t.laterNotes()
	if err != nil {
		return in, fmt.Errorf("read the goals and constraints of the task: %w", err)
	}
	for _, n := range later {
		in.later = append(in.later, n.Text)
	}
	if in.creators, in.lost, err = s.m.pg.TaskCreators(taskID); err != nil {
		return in, fmt.Errorf("read the tasks that led to task #%d: %w", taskID, err)
	}
	if in.block, in.allow, err = s.m.Assets().TaskInterceptRulesSplitContext(ctx, taskID); err != nil {
		return in, fmt.Errorf("read the rules of the task: %w", err)
	}
	info, err := taskSandboxRunInfoCheckedContext(ctx, s.m.pg, s.m.dir, t.ID)
	if err != nil {
		return in, fmt.Errorf("read the scope of the task: %w", err)
	}
	in.domains, in.cidrs = info.ScopeDomains, info.ScopeCIDRs
	in.sources, err = s.sourceTargets(ctx, t.lifecycleSnapshot().SourceTaskIDs)
	return in, err
}

// waitingTarget handles GET /api/tasks/{id}/target: why the task waits, and the hosts that a
// person can pick for it. With ?target= it says what speaks against that target.
func (s *Server) waitingTarget(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !t.awaitsTarget() {
		writeJSON(w, 200, startPlan{without: true}.answer())
		return
	}
	in, err := s.waitingInput(r.Context(), t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var plan startPlan
	if target := r.URL.Query().Get("target"); target != "" {
		if plan, err = s.check(in, startOptions{Target: target, ConfirmTarget: r.URL.Query().Get("confirm_target") == "true", preview: true}); err != nil {
			writeTargetError(w, err)
			return
		}
	} else {
		plan = s.suggest(in)
		s.showFill(in, &plan)
	}
	out := plan.answer()
	out["waits"] = true
	writeJSON(w, 200, out)
}

func isAndroidProfile(profile string) bool {
	return strings.EqualFold(strings.TrimSpace(profile), "android_apk")
}

func (p startPlan) startTarget() db.TaskStartTarget {
	return db.TaskStartTarget{StartTarget: p.target, TargetConfirmed: p.chosen != nil || p.from > 0, ConfirmedFor: p.from}
}

// prepareStart puts the plan into the options that create the task, and returns its goal.
func (p startPlan) prepareStart(goal string, opts *db.TaskCreateOptions, seedFirstIntent, skipGoals bool) string {
	if p.waits() {
		opts.AwaitTarget = true
		opts.Launch.WaitingSeedIntent, opts.Launch.WaitingSkipGoals = seedFirstIntent, skipGoals
	}
	opts.Launch.TaskStartTarget = p.startTarget()
	switch {
	case p.chosen != nil:
		goal += p.targetNote()
	case p.unnamed:
		goal += "\n\nTarget: " + p.target
	}
	return goal
}

// awaitTarget is the start of a task that waits: a barrier and a line in the activity.
func (s *Server) awaitTarget(t *Task, reason string) {
	s.engine.holdExecution(t.ID, agent.AbortPausedByUser)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: reason + " " + waitingHint})
	log.Printf("[seed] task %s: nobody confirmed a target; it waits for a person", t.ID)
}

// recordStartWithoutTarget records who let a task start without a target at its creation.
func (s *Server) recordStartWithoutTarget(t *Task, by string) {
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "Started without a target by " + by})
}

// recordTarget records who chose the target, and the lines of the text that stood beside it.
func (s *Server) recordTarget(t *Task, p startPlan, by string) {
	if p.chosen == nil {
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("Target %s: the one that a person confirmed for task #%d, whose agent created this task", p.target, p.from)})
		return
	}
	summary := "Target " + p.target + " chosen by " + by
	if len(p.reasons) > 0 {
		summary += ", confirmed although " + strings.Join(p.reasons, " and ")
	}
	if n := len(p.lines) + p.more; n > 0 {
		summary += fmt.Sprintf(". Lines of the text to compare it with: %d, ", n)
		if p.seen {
			summary += "shown"
		} else {
			summary += "not shown (the target came with the request)"
		}
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary, Detail: strings.Join(p.lines, "\n")})
}

func orUnknown(name string) string {
	if name == "" {
		return "an unknown user"
	}
	return name
}

// chooseTargetHandler handles POST /api/tasks/{id}/target for a task that waits:
// {"target": "...", "target_shown": "...", "confirm_target": true} or {"start_without_target": true}.
func (s *Server) chooseTargetHandler(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req startOptions
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if (strings.TrimSpace(req.Target) != "") == req.StartWithoutTarget {
		writeErr(w, 400, "give either target or start_without_target")
		return
	}
	startErr, err := s.chooseTarget(r.Context(), t, req, orUnknown(s.approver(r)))
	if err != nil {
		if errors.Is(err, errNotAwaitingTarget) || errors.Is(err, errTargetTaskDeleting) {
			writeErr(w, 409, err.Error())
			return
		}
		writeTargetError(w, err)
		return
	}
	out := struct {
		TaskDTO
		StartError string `json:"start_error,omitempty"`
	}{TaskDTO: taskDTO(t, s.resolvedTaskStatus(t))}
	if startErr != nil {
		out.StartError = startErr.Error()
	}
	writeJSON(w, 200, out)
}

var (
	errNotAwaitingTarget  = errors.New("the task does not wait for a target")
	errTargetTaskDeleting = errors.New("the task is being deleted")
)

// chooseTarget ends the wait of a task and starts it. startErr tells that the choice is
// stored, but the task could not be admitted: it is an ordinary paused task then.
func (s *Server) chooseTarget(ctx context.Context, t *Task, req startOptions, by string) (startErr, err error) {
	if !s.engine.beginTaskOperation(t.ID) {
		return nil, errTargetTaskDeleting
	}
	defer s.engine.decInflight(t.ID)
	t.targetChoiceMu.Lock()
	defer t.targetChoiceMu.Unlock()
	if !t.awaitsTarget() {
		return nil, errNotAwaitingTarget
	}
	var plan startPlan
	note := ""
	if !req.StartWithoutTarget {
		in, err := s.waitingInput(ctx, t)
		if err != nil {
			return nil, err
		}
		if plan, err = s.check(in, req); err != nil {
			return nil, err
		}
		// The root first: a task never leaves the wait without the target it was given.
		if c := plan.chosen; !s.seedTarget(t, c.scheme, c.host, c.port, "chosen by the operator") {
			return nil, errors.New("the target could not be stored; try again")
		}
		note = plan.targetNote()
	}
	launch, err := t.Store.LaunchOptions(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the start options of the task: %w", err)
	}
	if err := s.m.EndTargetWait(ctx, t.ID, note, plan.startTarget()); err != nil {
		return nil, err
	}
	if plan.chosen != nil {
		s.recordTarget(t, plan, by)
		if startFingerprint(taskText("", t.Description, t.goalSnapshot())) {
			s.fingerprintTaskAsync(t, plan.target)
		}
	} else {
		s.recordStartWithoutTarget(t, by)
	}
	if launch.WaitingSeedIntent {
		s.seedFirstIntent(t)
	}
	if launch.WaitingSkipGoals {
		s.skipGoalDecomposition(t)
	}
	log.Printf("[seed] task %s: the wait for a target ended", t.ID)
	_, startErr = s.admitPausedTask(t)
	if startErr != nil {
		log.Printf("[concurrency] task %s failed to start: %v", t.ID, startErr)
	}
	return startErr, nil
}
