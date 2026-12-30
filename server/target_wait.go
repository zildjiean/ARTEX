package server

import (
	"context"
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

// A task whose root cannot be read from its text and rules waits: it is created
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
	noTargetBlocked = "blocked"
	noTargetGateway = "llm_gateway"
	noTargetAndroid = "android" // an app needs no web target: the task starts without one
)

// message says to people, API callers and agents why there is no root.
func (p startPlan) message() string {
	switch p.reason {
	case noTargetRead:
		return "No target could be read from the goal."
	case noTargetBlocked:
		return "The target in the goal, " + p.refused + ", is covered by " + p.rule.String() + "."
	case noTargetGateway:
		return "The target in the goal, " + p.refused + ", is the LLM gateway of this installation."
	}
	return ""
}

const waitingHint = "The task waits: no agent runs and no request goes out until a person chooses the target or starts the task without one."

// startPlan is what a new task starts with. It is made before the task exists, so that
// the form can show it and the row is stored as waiting from its first moment.
type startPlan struct {
	root      string        // text that seed reads the root from, "" = none
	target    string        // the root as a URL, for people
	reason    string        // why there is no root
	refused   string        // the target of the text that a rule or the gateway takes out
	rule      *blockHit     // the block rule that does
	found     []foundHost   // the hosts of the text to pick from, when there is no root
	chosen    *chosenTarget // the operator named the target
	without   bool          // start without a root
	byChoice  bool          // without is the choice of a person or a caller
	confirmed bool          // the chosen target needed a confirmation and got it
	warning   string        // what was shown to the person who chose the target
	fill      string        // the target to fill the field with; a person still has to start
}

func (p startPlan) waits() bool { return p.target == "" && !p.without }

// readStart reads the root of a task from its text and its rules.
func (s *Server) readStart(text string, rules []db.TaskInterceptRuleInput, android bool) startPlan {
	allow, block := splitRuleInputs(rules)
	return s.readStartRules(text, allow, block, android)
}

func (s *Server) readStartRules(text string, allow, block []db.AssetInterceptRule, android bool) startPlan {
	targets := exactAllowTargets(allow)
	reading := readText(text, targets)
	root := reading.root(targets)
	scheme, host, port, ok := parseTargetForTask(root, nil, android)
	if !ok && !android {
		found := reading.found()
		offered := s.offerable(slices.Clone(found), block)
		if len(found) > 0 && len(offered) == 0 {
			// The text names a host, but none that a person could choose: say why.
			if _, host, _, ok := parseTarget(found[0].Target); ok {
				if p, out := s.refusedStart(host, found[0].Target, found[0].Target, block); out {
					return p
				}
			}
		}
		return startPlan{reason: noTargetRead, found: offered, fill: reading.fill(offered)}
	}
	if ok {
		target := rootTargetURL(scheme, host, port)
		p, out := s.refusedStart(host, root, target, block)
		if !out {
			return startPlan{root: root, target: target}
		}
		if !android {
			return p
		}
	}
	return startPlan{reason: noTargetAndroid, without: true}
}

// refusedStart is the plan for a target that a block rule or the LLM gateway takes out.
func (s *Server) refusedStart(host, raw, target string, block []db.AssetInterceptRule) (startPlan, bool) {
	if hit := s.blockedByRules(host, raw, block); hit != nil {
		return startPlan{reason: noTargetBlocked, refused: target, rule: hit}, true
	}
	if s.isLLMGateway(host) {
		return startPlan{reason: noTargetGateway, refused: target}, true
	}
	return startPlan{}, false
}

// fill returns the target to fill the field with beforehand: the only one that is offered,
// unless the text names more hosts, or a range or a suffix.
func (r *textReading) fill(offered []foundHost) string {
	if len(offered) != 1 || r.only() == "" && (len(r.hosts) > 0 || r.ranges || r.unread) {
		return ""
	}
	return offered[0].Target
}

// offerable drops the hosts that a person could not choose anyway.
func (s *Server) offerable(found []foundHost, block []db.AssetInterceptRule) []foundHost {
	return slices.DeleteFunc(found, func(f foundHost) bool {
		_, host, _, ok := parseTarget(f.Target)
		return !ok || s.isLLMGateway(host) || s.blockedByRules(host, f.Target, block) != nil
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
	Code    string    `json:"code"` // target_invalid | target_blocked | target_gateway | target_confirm
	Reasons []string  `json:"reasons,omitempty"`
	Target  string    `json:"target,omitempty"`
	Rule    *blockHit `json:"rule,omitempty"` // with target_blocked
	Message string    `json:"error"`
}

func (r *targetRefusal) Error() string { return r.Message }

const (
	confirmExcluded    = "excluded"
	confirmRestriction = "restriction" // no confirmation when its warning was shown
	confirmScope       = "out_of_scope"
)

// checkTarget holds a chosen target against the block rules, the exclusions of the text
// and the scope. A block rule is final. The other two need the person's confirmation: the
// reading of a text can be wrong, and a scope can be older than the wish. confirmed
// tells that the target needed the confirmation. warning is the text for a target with only
// a restriction near it: to start it with the warning in sight (warned) is the confirmation.
func (s *Server) checkTarget(c *chosenTarget, text string, block []db.AssetInterceptRule, domains, cidrs []string, opts startOptions) (confirmed bool, warning string, err error) {
	target := c.url.String()
	if hit := s.blockedByRules(c.host, target, block); hit != nil {
		return false, "", &targetRefusal{Code: "target_blocked", Target: target, Rule: hit,
			Message: hit.String() + " covers " + c.host + "; change the rule first if this is the target"}
	}
	if s.isLLMGateway(c.host) {
		return false, "", &targetRefusal{Code: "target_gateway", Target: target, Message: c.host + " is the LLM gateway of this installation and cannot be a target"}
	}
	var reasons, why []string
	switch textWarns(text, c) {
	case confirmExcluded:
		reasons, why = append(reasons, confirmExcluded), append(why, "the description or goal may exclude "+c.host)
	case confirmRestriction:
		warning = "A restriction stands near " + target + " in the text of the task. Check that it does not exclude this target."
		if !opts.WarningShown {
			reasons, why = append(reasons, confirmRestriction), append(why, "a restriction stands near "+c.host+" in the description or goal")
		}
	}
	if len(domains)+len(cidrs) > 0 && !inScope(c.host, domains, cidrs) {
		reasons, why = append(reasons, confirmScope), append(why, c.host+" is not in the scope of the task")
	}
	if len(reasons) > 0 && !opts.ConfirmTarget {
		return false, "", &targetRefusal{Code: "target_confirm", Reasons: reasons, Target: target, Message: strings.Join(why, " and ") + "; confirm to use it anyway"}
	}
	return len(reasons) > 0, warning, nil
}

// textWarns reports whether the text takes the target out, or may do so (textReading.warns).
func textWarns(text string, c *chosenTarget) string {
	var page *url.URL
	if hasPage(c.url) {
		page = c.url
	}
	return readText(text, []ruleTarget{{host: c.host}}).warns(c.host, page)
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
func targetNote(c *chosenTarget, text string) string {
	note := "\n\nTarget (chosen by the operator): " + c.url.String()
	if textWarns(text, c) != "" {
		note += "\nThe operator confirmed that this is the target. Every other rule of the text above stays in force."
	}
	return note
}

// startOptions are the fields of a creation request that decide its start.
type startOptions struct {
	Target             string `json:"target,omitempty"`               // the target, chosen by the operator; goes before the text
	ConfirmTarget      bool   `json:"confirm_target,omitempty"`       // use target although the text excludes it or it is outside the scope
	WarningShown       bool   `json:"warning_shown,omitempty"`        // the caller has seen the warning of the preview
	StartWithoutTarget bool   `json:"start_without_target,omitempty"` // start also when no target can be read, instead of waiting for one
}

// planStart decides how a new task starts.
func (s *Server) planStart(ctx context.Context, description, goal string, opts startOptions, rules []db.TaskInterceptRuleInput, companyIDs []int64, android bool) (startPlan, error) {
	text := taskText(description, goal)
	if strings.TrimSpace(opts.Target) == "" {
		p := s.readStart(text, rules, android)
		if opts.StartWithoutTarget || goalTargetlessRE.MatchString(goal) {
			p.without, p.byChoice = true, true
		}
		if p.waits() && p.reason == noTargetRead && len(p.found) == 0 && len(companyIDs) == 1 {
			// The one domain of the one company of the task is a suggestion as well.
			allow, block := splitRuleInputs(rules)
			domains, cidrs, err := s.plannedScope(ctx, allow, companyIDs)
			if err != nil {
				return startPlan{}, err
			}
			p.found = s.offerable(onlyDomain(domains, cidrs), block)
			p.fill = readText(text, nil).fill(p.found)
		}
		return p, nil
	}
	c, err := parseChosenTarget(opts.Target)
	if err != nil {
		return startPlan{}, &targetRefusal{Code: "target_invalid", Message: err.Error()}
	}
	allow, block := splitRuleInputs(rules)
	domains, cidrs, err := s.plannedScope(ctx, allow, companyIDs)
	if err != nil {
		return startPlan{}, err
	}
	confirmed, warning, err := s.checkTarget(c, text, block, domains, cidrs, opts)
	if err != nil {
		return startPlan{}, err
	}
	return startPlan{target: c.url.String(), chosen: c, confirmed: confirmed, warning: warning}, nil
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
		Description     string                 `json:"description"`
		Goal            string                 `json:"goal"`
		TaskMode        string                 `json:"task_mode"`
		CoverageProfile string                 `json:"coverage_profile"`
		CompanyIDs      []int64                `json:"company_ids"`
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
	req.WarningShown = true // the answer shows it
	plan, err := s.planStart(r.Context(), req.Description, req.Goal, req.startOptions, rules, companyIDs, isAndroidProfile(req.CoverageProfile))
	if err != nil {
		writeTargetError(w, err)
		return
	}
	writeJSON(w, 200, plan.answer())
}

func (p startPlan) answer() map[string]any {
	return map[string]any{"target": p.target, "waits": p.waits(), "reason": p.reason, "refused": p.refused, "rule": p.rule, "warning": p.warning, "fill": p.fill,
		"message": p.message(), "suggestions": append([]foundHost{}, p.found...)}
}

// targetSuggestions handles GET /api/tasks/{id}/target: why the task waits, and the hosts
// that a person can pick for it.
func (s *Server) targetSuggestions(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var plan startPlan
	waits := t.awaitsTarget()
	if waits {
		taskID, err := parseTaskID(t.ID)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		block, allow, err := s.m.Assets().TaskInterceptRulesSplitContext(r.Context(), taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		text := taskText(t.Description, t.goalSnapshot())
		plan = s.readStartRules(text, allow, block, false)
		if plan.target != "" { // a rule changed since: the target is still for a person to choose
			plan = startPlan{found: []foundHost{{Target: plan.target}}}
			plan.fill = readText(text, exactAllowTargets(allow)).fill(plan.found)
		}
		if plan.reason == noTargetRead && len(plan.found) == 0 {
			info, err := taskSandboxRunInfoCheckedContext(r.Context(), s.m.pg, s.m.dir, t.ID)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			plan.found = s.offerable(onlyDomain(info.ScopeDomains, info.ScopeCIDRs), block)
			plan.fill = readText(text, nil).fill(plan.found)
		}
	}
	out := plan.answer()
	out["waits"] = waits
	writeJSON(w, 200, out)
}

func isAndroidProfile(profile string) bool {
	return strings.EqualFold(strings.TrimSpace(profile), "android_apk")
}

// prepareStart puts the plan into the options that create the task, and returns its goal.
func (p startPlan) prepareStart(description, goal string, opts *db.TaskCreateOptions, seedFirstIntent, skipGoals bool) string {
	if p.waits() {
		opts.AwaitTarget = true
		opts.Launch.WaitingSeedIntent, opts.Launch.WaitingSkipGoals = seedFirstIntent, skipGoals
	}
	if p.chosen != nil {
		goal += targetNote(p.chosen, taskText(description, goal))
	}
	return goal
}

// awaitTarget is the start of a task that waits: a barrier and a line in the activity.
func (s *Server) awaitTarget(t *Task, reason string) {
	s.engine.holdExecution(t.ID, agent.AbortPausedByUser)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: reason + " " + waitingHint})
	log.Printf("[seed] task %s: no target could be read; it waits for a person", t.ID)
}

// recordStartWithoutTarget records who let a task start without a target at its creation.
func (s *Server) recordStartWithoutTarget(t *Task, by string) {
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "Started without a target by " + by})
}

func (s *Server) recordChosenTarget(t *Task, c *chosenTarget, by string, confirmed bool, warning string) {
	summary := "Target " + c.url.String() + " chosen by " + by
	if confirmed {
		summary += ", confirmed although the text may exclude it or it is outside the scope"
	}
	if warning != "" {
		summary += `. Warning shown: "` + warning + `"`
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
}

func orUnknown(name string) string {
	if name == "" {
		return "an unknown user"
	}
	return name
}

// chooseTargetHandler handles POST /api/tasks/{id}/target for a task that waits:
// {"target": "...", "confirm_target": true, "warning_shown": true} or {"start_without_target": true}.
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
	text := taskText(t.Description, t.goalSnapshot())
	var c *chosenTarget
	note, warning, confirmed := "", "", false
	if !req.StartWithoutTarget {
		if c, err = parseChosenTarget(req.Target); err != nil {
			return nil, &targetRefusal{Code: "target_invalid", Message: err.Error()}
		}
		taskID, err := parseTaskID(t.ID)
		if err != nil {
			return nil, err
		}
		block, _, err := s.m.Assets().TaskInterceptRulesSplitContext(ctx, taskID)
		if err != nil {
			return nil, fmt.Errorf("read the rules of the task: %w", err)
		}
		info, err := taskSandboxRunInfoCheckedContext(ctx, s.m.pg, s.m.dir, t.ID)
		if err != nil {
			return nil, fmt.Errorf("read the scope of the task: %w", err)
		}
		if confirmed, warning, err = s.checkTarget(c, text, block, info.ScopeDomains, info.ScopeCIDRs, req); err != nil {
			return nil, err
		}
		// The root first: a task never leaves the wait without the target it was given.
		if !s.seedTarget(t, c.scheme, c.host, c.port, "chosen by the operator") {
			return nil, errors.New("the target could not be stored; try again")
		}
		note = targetNote(c, text)
	}
	launch, err := t.Store.LaunchOptions(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the start options of the task: %w", err)
	}
	if err := s.m.EndTargetWait(ctx, t.ID, note); err != nil {
		return nil, err
	}
	if c != nil {
		s.recordChosenTarget(t, c, by, confirmed, warning)
		if startFingerprint(text) {
			s.fingerprintTaskAsync(t, c.url.String())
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
