package server

import (
	"cmp"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// What a task text excludes: domains, wildcards, IPs, networks, ranges, URLs,
// single pages and hosts without a dot. The words that exclude are those of
// start_target.go; the kinds follow BaaRai/ARTEX#1273.

// ruleTarget is the target that an exact allow rule of the task names.
type ruleTarget struct {
	seed string   // text that parseTarget reads it from
	host string   // canonical
	page *url.URL // set when the rule names a page, not a whole host
}

// exactAllowTargets returns the targets that enabled allow rules name exactly
// (exact_url, exact_domain, exact_ip), first by id.
func exactAllowTargets(rules []db.AssetInterceptRule) (out []ruleTarget) {
	rules = slices.Clone(rules)
	slices.SortStableFunc(rules, func(a, b db.AssetInterceptRule) int { return cmp.Compare(a.ID, b.ID) })
	for _, r := range rules {
		p := strings.TrimSpace(r.Pattern)
		if !r.Enabled || r.Action != "allow" || p == "" {
			continue
		}
		switch r.Kind {
		case "exact_url":
			if _, host, _, ok := parseTarget(p); ok {
				u, err := url.Parse(p)
				if err != nil || !hasPage(u) {
					u = nil
				}
				out = append(out, ruleTarget{p, canonicalTargetHost(host), u})
			}
		case "exact_domain":
			out = append(out, ruleTarget{"https://" + p, canonicalTargetHost(p), nil})
		case "exact_ip":
			out = append(out, ruleTarget{p, canonicalTargetHost(p), nil})
		}
	}
	return out
}

// canonicalTargetHost spells a host the way the intercept rules compare it.
func canonicalTargetHost(host string) string {
	if ip, ok := db.CanonicalInterceptIP(host); ok {
		return ip
	}
	return db.CanonicalInterceptDomain(host)
}

func hasPage(u *url.URL) bool { return strings.Trim(u.Path, "/") != "" || u.RawQuery != "" }

// hostMention is one host, network or range in a text, with its path if it has
// one, at text[start:end].
type hostMention struct {
	start, end int
	names      []string // canonical; more than one where names overlap
	wildcard   bool     // "https://*.example.com"
	partial    bool     // a URL with a path
	page       *url.URL
	// The addresses of a network or a range.
	first, last netip.Addr
	// The target that a label before the mention can name, nil for the kinds that
	// the text alone never gives as a target. candidateEnd is where it ends.
	candidate    *targetCandidate
	candidateEnd int
}

var (
	reIPv6Token = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
	// reIPv6End matches the bracket, port and slash behind an address.
	reIPv6End   = regexp.MustCompile(`^\s*\]\s*(?::\d{1,5})?/?`)
	reNameToken = regexp.MustCompile(`[\p{L}\p{M}\p{N}_-]+(?:\.[\p{L}\p{M}\p{N}_-]+)*`)
	rePort      = regexp.MustCompile(`^:\d{1,5}\b`)
	reNetBits   = regexp.MustCompile(`^/\d{1,3}\b`)
	// reRangeEnd matches the rest of an IPv4 range: "-10.0.0.20", "-20".
	reRangeEnd = regexp.MustCompile(`^(?:\s*[-–]\s*((?:\d{1,3}\.){3}\d{1,3})|-(\d{1,3}))\b`)
	rePath     = regexp.MustCompile(`^/[^\s,;'"]*`)
	// reNotUsed matches text that ends by telling not to use the URL after it. Not
	// to use a page means not to use its host.
	// reNotUsedList is the same where nothing stands between the words and the URLs:
	// "Do not use sqlmap on:" is about sqlmap.
	reNotUsedList = regexp.MustCompile(`(?i)(?:\b(?:not|never|don['’]?t)\s+use|(?:ห้าม|อย่า|ไม่ต้อง|ไม่ให้)\s*ใช้)(?:\s*(?:\b(?:the|these|following|reference|hosts?|sites?|urls?|pages?|domains?)\b|เว็บไซต์|เว็บ|โดเมน|โฮสต์|ต่อไปนี้|เหล่านี้))*\s*[:：]?\s*(?:(?:[*•–-]|\d{1,3}[.)])\s*)?$`)
	reNotUsed     = regexp.MustCompile(`(?i)(?:\b(?:not|never|don['’]?t)\s+use\b|(?:ห้าม|อย่า|ไม่ต้อง|ไม่ให้|ไม่)\s*ใช้)[^.;\n]*$`)
	// reOthers matches words that spare the addresses the text names itself: "the
	// rest of 10.0.0.0/24", "only this host, not the whole 10.0.0.0/24".
	reOthers = regexp.MustCompile(`(?i)\b(?:others?|else|rest|remaining|not\s+(?:the\s+)?(?:whole|entire|all))\b|อื่น|เหลือ|ไม่ใช่ทั้ง`)
	// rePluralAfter and reConjunction show that what stands behind the last name of
	// a list is about the names before it too.
	rePluralAfter = regexp.MustCompile(`(?i)^(?:[^\p{L}\n]*(?:are|were|both|all)\b|[ \t:*"'` + "`" + `]*(?:excluded|out[ -]of[ -]scope|off[ -]limits)\b)`)
	reConjunction = regexp.MustCompile(`(?i)\b(?:and|or)\b|[&+]|และ|หรือ|กับ`)
)

// hostMentions returns the hosts of a text by position. It also finds the given
// hosts where they do not look like a domain or an IP: "juiceshop",
// "bücher.example", "my_app.example.com".
func hostMentions(text string, hosts []string) []hostMention {
	var all []hostMention
	for _, c := range findTargetCandidates(text, nil, false) {
		m := hostMention{start: c.start, end: c.end, partial: c.partial, candidate: &c, candidateEnd: c.end}
		host, wildcard := strings.CutPrefix(c.host, "*.")
		m.names, m.wildcard = []string{canonicalTargetHost(host)}, wildcard
		if c.fragment { // it keeps its place in a list, but is not a target
			m.names = []string{canonicalTargetHost(strings.ToLower(text[c.start:c.end])), m.names[0]}
			m.candidate = nil
		}
		if c.url {
			if u, err := url.Parse(text[c.start:c.end]); err == nil && hasPage(u) {
				m.page = u
			}
		} else {
			m.extendNetwork(text)
		}
		all = append(all, m)
	}
	for _, loc := range reIPv6Token.FindAllStringIndex(text, -1) {
		token := text[loc[0]:loc[1]]
		addr, err := netip.ParseAddr(token)
		if err != nil {
			token = strings.TrimRight(token, ".:") // the end of a sentence
			if addr, err = netip.ParseAddr(token); err != nil {
				continue
			}
		}
		m := hostMention{start: loc[0], end: loc[0] + len(token), names: []string{canonicalTargetHost(addr.String())}}
		m.extendNetwork(text)
		m.end += len(reIPv6End.FindString(firstBytes(text[m.end:])))
		all = append(all, m)
	}
	if len(hosts) > 0 {
		thai := func(r rune) bool { return unicode.Is(unicode.Thai, r) }
		for _, loc := range reNameToken.FindAllStringIndex(text, -1) {
			token := text[loc[0]:loc[1]]
			for _, name := range []string{token, strings.TrimLeftFunc(token, thai)} { // Thai has no space before a name
				if host := canonicalTargetHost(name); name != "" && slices.Contains(hosts, host) {
					end := loc[1] + len(rePort.FindString(firstBytes(text[loc[1]:])))
					all = append(all, hostMention{start: loc[1] - len(name), end: end, names: []string{host}})
					break
				}
			}
		}
	}
	slices.SortStableFunc(all, func(a, b hostMention) int { return a.start - b.start })

	// Names that overlap ("10.0.0.1" in "10.0.0.1.nip.io") become one mention.
	merged := all[:0]
	for _, m := range all {
		if n := len(merged); n > 0 && m.start < merged[n-1].end {
			p := &merged[n-1]
			p.end, p.candidateEnd = max(p.end, m.end), max(p.candidateEnd, m.candidateEnd)
			p.names = append(p.names, m.names...)
			continue
		}
		merged = append(merged, m)
	}

	// "example.com/admin" is a page, "a.example.com/b.example.com" are two hosts.
	out := merged[:0]
	for i, m := range merged {
		if n := len(out); n > 0 && m.start < out[n-1].end { // "login.php" in a path
			out[n-1].candidateEnd = max(out[n-1].candidateEnd, m.candidateEnd)
			continue
		}
		if m.last.IsValid() || m.candidate != nil && m.candidate.url {
			out = append(out, m)
			continue
		}
		suffix := ""
		if i+1 == len(merged) || merged[i+1].start != m.end+1 || namesFile(merged[i+1].names[0]) {
			if strings.HasPrefix(text[m.end:], "/") {
				suffix = trimURLTail(rePath.FindString(text[m.end:]))
			}
		}
		m.end += len(suffix)
		if u, err := url.Parse(suffix); err == nil && hasPage(u) {
			m.page = u
		}
		out = append(out, m)
	}
	return out
}

// maxNameLen bounds the walk back to the start of a name: a DNS name has at most 253
// letters, of up to four bytes.
const maxNameLen = 253 * utf8.UTFMax

// nameStart returns where the name begins whose ASCII end is at text[start:end]:
// at the "b" of "bücher.example" for "cher.example", else at start. A letter that is
// not Latin, or an emoji, is often written right against a name that it does not
// belong to: "ทดสอบexample.com", "ข้อ ก.example.com".
func nameStart(text string, start, end int) int {
	at := start
	for at > 0 && start-at < maxNameLen {
		r, size := utf8.DecodeLastRuneInString(text[:at])
		if !unicode.In(r, unicode.L, unicode.M, unicode.N) && r != '-' && r != '.' && r != '_' || size == 1 && r == utf8.RuneError {
			break
		}
		at -= size
	}
	at += len(text[at:start]) - len(strings.TrimLeft(text[at:start], "-._"))
	before := text[at:start]
	label, isLabel := strings.CutSuffix(before, ".")
	label = label[strings.LastIndexByte(label, '.')+1:]
	switch {
	case label == "":
		return start
	case strings.ContainsFunc(label, func(r rune) bool { return r >= utf8.RuneSelf && unicode.Is(unicode.Latin, r) }), hasAccent(label):
		return at // "bücher.example", "bücher.shop.example"
	case isLabel && utf8.RuneCountInString(label) > 2 && strings.Count(text[start:end], ".") == 1 && strings.ContainsFunc(label, isForeignLetter):
		return at // "ธนาคาร.example", a label of its own below the last two
	}
	return start
}

// nameEnd returns where the name ends whose ASCII start ends at text[end]: behind
// "www.grün.example" for "www.gr", else end. Other letters than Latin ones are
// often written right behind a name: "example.comด้วย".
func nameEnd(text string, end int) int {
	at := end
	for at < len(text) && at-end < maxNameLen {
		r, size := utf8.DecodeRuneInString(text[at:])
		if at == end && !(r >= utf8.RuneSelf && (unicode.Is(unicode.Latin, r) || unicode.Is(unicode.Mn, r) && r < 0x0370)) ||
			!unicode.In(r, unicode.L, unicode.M, unicode.N) && r != '-' && r != '.' {
			break
		}
		at += size
	}
	return end + len(strings.TrimRight(text[end:at], "-."))
}

func isForeignLetter(r rune) bool { return r >= utf8.RuneSelf && unicode.IsLetter(r) }

// hasAccent reports a Latin letter with a combining mark behind it: "u\u0308".
func hasAccent(label string) bool {
	latin := false
	for _, r := range label {
		if latin && unicode.Is(unicode.Mn, r) && !unicode.Is(unicode.Variation_Selector, r) {
			return true
		}
		latin = unicode.Is(unicode.Latin, r)
	}
	return false
}

func namesFile(host string) bool {
	return looksLikeFileName(host) || pageSuffixes[host[strings.LastIndexByte(host, '.')+1:]]
}

// extendNetwork takes the rest of a network or a range into the mention of its
// first address: "/24", "-10.0.0.20", "-20".
func (m *hostMention) extendNetwork(text string) {
	first, err := netip.ParseAddr(m.names[0])
	if err != nil || m.candidate != nil && strings.Contains(text[m.start:m.end], ":") { // with a port
		return
	}
	rest := text[m.end:]
	if bits := reNetBits.FindString(firstBytes(rest)); bits != "" && !strings.HasPrefix(rest[len(bits):], "/") {
		if p, err := netip.ParsePrefix(m.names[0] + bits); err == nil {
			last := p.Masked().Addr().AsSlice()
			for i := p.Bits(); i < len(last)*8; i++ {
				last[i/8] |= 1 << (7 - i%8)
			}
			m.first = p.Masked().Addr()
			m.last, _ = netip.AddrFromSlice(last)
			m.end += len(bits)
		}
		return
	}
	if r := reRangeEnd.FindStringSubmatch(firstBytes(rest)); r != nil && first.Is4() {
		end := cmp.Or(r[1], m.names[0][:strings.LastIndexByte(m.names[0], '.')+1]+r[2])
		if last, err := netip.ParseAddr(end); err == nil && first.Compare(last) <= 0 {
			m.first, m.last = first, last
			m.end += len(r[0])
		}
	}
}

// firstBytes returns the start of text. A pattern that is tied to the start takes time
// for the whole text, which would be done again for every host.
func firstBytes(text string) string { return text[:min(200, len(text))] }

// exclusions are the hosts, networks and pages that a text excludes.
type exclusions struct {
	names, parents map[string]bool // parents stand for all hosts below them
	spoken         map[string]bool // hosts that the text names without excluding them
	named          map[string]bool // those that a label or a verb names as the target
	guarded        map[string]bool // those that guardExcluded found
	pages          map[string][]excludedPage
	nets           []excludedNet
}

type excludedPage struct {
	url  *url.URL
	host bool // the text says not to use it, which means its host
}

type excludedNet struct {
	first, last netip.Addr
	others      bool // "the rest of 10.0.0.0/24"
}

func newExclusions() *exclusions {
	return &exclusions{names: map[string]bool{}, parents: map[string]bool{}, spoken: map[string]bool{}, named: map[string]bool{}, guarded: map[string]bool{}, pages: map[string][]excludedPage{}}
}

// host reports whether the text excludes a host that it names itself.
func (x *exclusions) host(host string) bool {
	host = canonicalTargetHost(host)
	if x.names[host] {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return slices.ContainsFunc(x.nets, func(n excludedNet) bool {
			return n.first.Compare(addr) <= 0 && addr.Compare(n.last) <= 0 && !(n.others && x.spoken[host])
		})
	}
	return anyParent(host, x.parents)
}

func anyParent(host string, set map[string]bool) bool {
	if len(host) > 253 { // not a DNS name; keeps the walk short
		return false
	}
	for more := true; more; {
		if _, host, more = strings.Cut(host, "."); set[host] {
			return true
		}
	}
	return false
}

// rule reports whether the text excludes the target of an allow rule. When the
// text does not name that host otherwise, nothing in it speaks for the host and
// doubt counts against it: "example.com" then excludes its subdomains too, and
// "*.example.com" example.com itself.
//
// A host that both the rule and the text name as the target stays the target when
// only its network or a wildcard is excluded. So does one without a dot, which can be
// any word: "Test http://shop:3000. Do not brute force the shop login."
func (x *exclusions) rule(r ruleTarget) bool {
	kept := x.named[r.host] && (!x.names[r.host] || !strings.ContainsAny(r.host, ".:"))
	if !kept && x.host(r.host) {
		return true
	}
	spoken := x.spoken[r.host]
	if slices.ContainsFunc(x.pages[r.host], func(p excludedPage) bool {
		return p.host && !spoken || r.page != nil && coversPage(p.url, r.page)
	}) {
		return true
	}
	_, err := netip.ParseAddr(r.host)
	return !spoken && err != nil && (x.parents[r.host] || anyParent(r.host, x.names))
}

// coversPage reports whether page is the excluded one or below it. An excluded
// page with a query is only that one.
func coversPage(excluded, page *url.URL) bool {
	clean := func(u *url.URL) string { return strings.ToLower(path.Clean("/" + u.Path)) }
	e, p := clean(excluded), clean(page)
	if excluded.RawQuery != "" {
		return e == p && excluded.RawQuery == page.RawQuery
	}
	return e != "/" && (e == p || strings.HasPrefix(p, e+"/"))
}
