package server

import (
	"cmp"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The server contacts nothing when a task starts: the agents read the whole text and make
// the first request, under the gate of the task. No reading of free text is ever complete,
// so the text does not decide what is tested. A person does, who sees the target and the
// lines of the text that may speak against it (target_wait.go). The text is read for this:
//
//   - shown: the target that the form fills in, and that a person confirms;
//   - found and warns: the hosts to pick from, with a mark or a second question;
//   - notes: the lines that the person compares the target with;
//   - namesOnly and mayName: what keeps the task of an agent from starting on the target
//     that a person confirmed for the task of that agent (target_spawn.go).
//
// No reading starts a task.

// startFingerprint reports whether the server may fetch the first URL of the
// text at start (ARTEX_START_FINGERPRINT=on). Even then a text with any sign of
// a restriction is not used.
func startFingerprint(text string) bool {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_START_FINGERPRINT")), "on") {
		return false
	}
	return !restricts(maskHosts(text, hostMentions(text, nil))) && !reLimits.MatchString(text)
}

// taskText is the text of a task that its target is read from: all fields that a person
// writes. goalMark ends a list of excluded hosts at the end of a field; an empty line alone
// does not.
func taskText(name, description, goal string) string {
	if strings.TrimSpace(name) != "" {
		description = name + "\n\n" + goalMark + description
	}
	return description + "\n\n" + goalMark + goal
}

const (
	goalMark = "\f"
	hostMark = "\x01" // fills the place of a host while the words around it are read
)

// newlines makes every end of a line the same, and drops what cannot be seen.
var newlines = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "", "\u00ad", "",
	"\r\n", "\n", "\r", "\n", "\v", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n", "\u00a0", " ")

// namesOnly reports that a text names no host but this one, on this port (0 = any), and holds
// nothing else that looks like a name or a range.
func (r *textReading) namesOnly(host string, port int) bool {
	if r.ranges || r.unread || reDotted.MatchString(r.raw) {
		return false
	}
	for _, m := range r.mentions {
		if m.last.IsValid() || m.namesSuffix(r.raw) || slices.ContainsFunc(m.names, func(n string) bool { return n != host }) {
			return false
		}
		if port == 0 {
			continue
		}
		named := r.text[m.start:m.end]
		colon := strings.LastIndexByte(named, ':')
		switch c := m.candidate; {
		case c != nil && (c.url || colon >= 0):
			if c.port != port {
				return false
			}
		case c == nil && colon >= 0 && (!strings.Contains(host, ":") || strings.Contains(named, "]:")):
			if named[colon+1:] != strconv.Itoa(port) {
				return false
			}
		}
	}
	return true
}

// mayName reports that a text names the host, a domain above it or a range that holds it, or
// something that is not read and may be it. What the text says about it does not count.
func (r *textReading) mayName(host string) bool {
	_, err := netip.ParseAddr(host)
	short := func(n string) bool { return err == nil && reShortAddress.MatchString(n) }
	return r.ranges || r.unread || reDotted.MatchString(r.raw) || slices.ContainsFunc(r.mentions, func(m hostMention) bool {
		return wideExclusion{first: m.first, last: m.last}.covers(host) ||
			slices.ContainsFunc(m.names, func(n string) bool { return n == twin(host) || short(n) || wideExclusion{parent: n}.covers(host) })
	})
}

// siteURL returns where the only host of a text listens: its first URL says more than its
// name. "" when two URLs differ or there is none.
func (r *textReading) siteURL() string {
	var at *targetCandidate
	for _, m := range r.mentions {
		if c := m.candidate; c != nil && c.url && m.names[0] == r.only() {
			if at != nil && (at.scheme != c.scheme || at.port != c.port) {
				return ""
			}
			at = c
		}
	}
	if at == nil {
		return ""
	}
	return rootTargetURL(at.scheme, at.host, at.port)
}

// reShortAddress matches a name that begins like an address: "10.0.0.xxx".
var reShortAddress = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\..*\pL`)

// reDotted matches a name, an address or a version that is not read as a host, also one that
// goes on with a host.
var reDotted = regexp.MustCompile(`[\pL\pM\pN_][.．。｡][\pL\pN_` + hostMark + `]`)

// shown returns the target that the form fills in for a person to confirm: the only host of
// the text, the one that an exact allow rule names, or the only one behind a target label.
// With several hosts it has to be free of restrictions; without a clear one the person picks.
func (r *textReading) shown(rules []ruleTarget) string {
	if r.sameLine {
		return "" // "Not in scope: /admin1, /admin2, docs.example.org"
	}
	if len(rules) > 0 {
		var rule *ruleTarget
		for i, o := range rules {
			h := r.byName[o.host]
			switch {
			case r.only() == o.host:
			case !r.clear(o.host, o.page), restricts(r.raw) && len(r.hosts) > 0 && (h == nil || !h.labelled):
				continue // a rule does not say which of several hosts a refusal is about
			}
			switch {
			case rule != nil && !sameSite(o.host, rule.host):
				return ""
			case rule == nil:
				rule = &rules[i]
			}
		}
		if rule == nil {
			return ""
		}
		named := len(r.hosts) == 0
		for _, h := range r.hosts {
			if sameSite(h.host, rule.host) {
				named = true
			} else if h.labelled {
				return "" // the text has another target
			}
		}
		if !named {
			return ""
		}
		if r.only() == rule.host {
			return cmp.Or(r.siteURL(), rule.seed)
		}
		return rule.seed
	}
	if r.only() == "" && (r.unreadTarget || unreadTarget(r.raw)) {
		return ""
	}
	name, only := "", r.only()
	for _, h := range r.hosts {
		if h.target == nil || h.host != only && !h.labelled {
			continue
		}
		if name != "" || h.host != only && !r.clear(h.host, h.page) {
			return ""
		}
		name = h.url()
	}
	if only != "" && name != "" {
		return cmp.Or(r.siteURL(), name)
	}
	return name
}

// fillsDirectly reports that the form fills this host in because a label on its own line
// names it as the target.
func (r *textReading) fillsDirectly(host string) bool {
	h := r.byName[host]
	return h != nil && h.direct && hostOf(r.shown(nil)) == host
}

func sameSite(a, b string) bool {
	return strings.TrimPrefix(a, "www.") == strings.TrimPrefix(b, "www.")
}

// textReading is what a text says about the hosts in it.
type textReading struct {
	text     string
	raw      string // the text with its hosts masked
	mentions []hostMention
	hosts    []*hostReading // by their first mention
	byName   map[string]*hostReading
	ranges   bool // it holds a range of hosts that is not read
	unread   bool // something looks like a host, but is not read as one
	out      bool // with one host: words of the text may take it out (takesOut)
	refused  bool // with one host: a sentence without a host refuses it (refusesAll)
	sameLine bool // with one host, and no target label: a line that names it has a sign of a restriction
	wide     []wideExclusion
	spans    []wideExclusion       // every range, network and suffix but those that the target label names
	pages    map[string][]*url.URL // the excluded pages of a host

	unreadTarget bool // a target label stands before a range, a wildcard or half of a name
}

// hostReading is what a text says about one host.
type hostReading struct {
	host     string
	target   *targetCandidate // its first mention outside a restriction, nil if the text alone cannot name it
	page     *url.URL         // the page of that mention
	labelled bool             // it stands behind a target label
	direct   bool             // a label on its own line, not only the heading of a list
	spoken   bool             // it is named other than by an excluded page
	doubt    bool             // a restriction stands where it can speak of the host
	unclear  bool             // it has a target label, and a text that is not understood
	excluded bool             // doubt, and the wording does not show that another host is meant
}

func (h *hostReading) url() string {
	return rootTargetURL(h.target.scheme, strings.TrimPrefix(h.target.host, "*."), h.target.port)
}

func rootTargetURL(scheme, host string, port int) string {
	u := scheme + "://"
	if strings.Contains(host, ":") {
		u += "[" + host + "]"
	} else {
		u += host
	}
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		return u
	}
	return u + ":" + strconv.Itoa(port)
}

// wideExclusion is a restricted wildcard, network or range.
type wideExclusion struct {
	parent      string // "example.com" for "*.example.com"
	first, last netip.Addr
	others      bool // "the rest of 10.0.0.0/24"
}

// free reports that no restriction can speak of the host.
func (r *textReading) free(host string) bool {
	if h := r.byName[host]; h != nil && (h.doubt || !h.spoken) {
		return false
	}
	// "www.example.com" and "example.com" are one site.
	if h := r.byName[twin(host)]; h != nil && h.doubt {
		return false
	}
	return !r.excludesWider(host)
}

func twin(host string) string {
	if bare, ok := strings.CutPrefix(host, "www."); ok {
		return bare
	}
	return "www." + host
}

func (w wideExclusion) covers(host string) bool {
	if w.parent != "" && !w.last.IsValid() {
		return host == w.parent || strings.HasSuffix(host, "."+w.parent)
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && w.first.Compare(addr) <= 0 && addr.Compare(w.last) <= 0
}

// excludesWider reports whether a restriction on something wider covers the host: a
// wildcard, a network, or a parent domain when the text does not name the host itself.
func (r *textReading) excludesWider(host string) bool {
	h := r.byName[host]
	_, err := netip.ParseAddr(host)
	if slices.ContainsFunc(r.wide, func(w wideExclusion) bool { return w.covers(host) && !(w.others && h != nil && !h.doubt) }) {
		return true
	}
	if h != nil || err == nil || len(host) > 253 {
		return false
	}
	out := func(name string) bool { p := r.byName[name]; return p != nil && p.doubt }
	for name, more := host, true; more; {
		if _, name, more = strings.Cut(name, "."); more && out(name) {
			return true
		}
	}
	return out("www." + host)
}

func (r *textReading) coversPage(host string, page *url.URL) bool {
	return page != nil && slices.ContainsFunc(r.pages[host], func(p *url.URL) bool { return coversPage(p, page) })
}

// excludes reports whether the text most likely takes a host, or a page of it, out.
func (r *textReading) excludes(host string, page *url.URL) bool {
	h := r.byName[host]
	if r.only() == host {
		return r.out && h.doubt || r.refused || r.coversPage(host, page)
	}
	return h != nil && (h.excluded || !h.spoken) || r.excludesWider(host) || r.coversPage(host, page)
}

// clear reports whether nothing near the host may speak against it, not even a text that
// is not understood.
func (r *textReading) clear(host string, page *url.URL) bool {
	h := r.byName[host]
	return !r.excludes(host, page) && r.free(host) && !(h != nil && h.unclear) && !r.ranges &&
		!slices.ContainsFunc(r.spans, func(w wideExclusion) bool { return w.covers(host) })
}

// only returns the host of a text that names exactly one, and no range, no suffix and
// nothing else that looks like a host.
func (r *textReading) only() string {
	name := ""
	for _, h := range r.hosts {
		switch {
		case h.target != nil && h.target.incidental || reCallback.MatchString(h.host):
		case name != "":
			return ""
		default:
			name = h.host
		}
	}
	if r.ranges || r.unread || len(r.spans) > 0 {
		return ""
	}
	return name
}

// several reports a text that names more than one host, or may do so.
func (r *textReading) several() bool {
	return r.only() == "" && (len(r.hosts) > 0 || r.ranges || r.unread)
}

// The signs of a restriction. "*" ends a stem. generalSigns say no to anything ("do not
// delete data"), the others mostly take a host out.
const (
	generalSigns = "no not never none nothing nobody nowhere neither nor non cannot cant wont isnt arent doesnt shouldnt mustnt dont* but refrain* abstain* stop* keep unless until rather instead beware wait " +
		"ห้าม อย่า ไม่ งด ระวัง หยุด มิให้ มิได้ แทน 不 勿 禁 "
	excludingSigns = "exclu* excl except excepts excepted excepting exception exceptions exempt* former* previous* old avoid* skip* without omit* ignor* " +
		"forgo forbid* forbad* prohibit* disallow* ban bans banned black* blocklist* denylist* deny denied out outside oos off stay steer hands leave leaving halt cease disregard* drop* cancel* decommission* deprecat* retire* shut* " +
		"besides barring minus sans apart aside third belong* own owns owned untouch* spare miss forget remove* descop* de-scop* unauthori* refus* vendor* supplier* restrict* reserved block* hold legal " +
		"ไม่รวม ไม่อยู่ใน เว้น เลี่ยง ข้าม นอก เลิก ปล่อย เป็นของ ของคนอื่น บุคคลที่สาม ยุ่ง ตัดออก เอาออก สงวน พ้น เดิม เก่า " +
		"除 别 范围外 范围之外 超出 跳过 忽略 停 第三方 替 旧 原 " +
		"nicht kein* ohne außer ausgenommen ausgeschlossen verboten excepto salvo fuera sin prohibido ne pas sauf hors interdit* não exceto fora sem jangan kecuali bukan tidak dilarang luar değil hariç dışı* yasak không trừ ngoài cấm đừng"
)

var startSigns, outSigns = indexSigns(generalSigns + excludingSigns), indexSigns(excludingSigns)

// indexSigns sorts words by their first letter, or by the third byte in Thai and
// Chinese.
func indexSigns(words string) (index [256][]string) {
	for _, w := range strings.Fields(words) {
		k := w[0]
		if k >= utf8.RuneSelf {
			k = w[2]
		}
		index[k] = append(index[k], w)
	}
	return index
}

// restricts reports whether text holds a sign of a restriction. One pass over the
// bytes is far cheaper than a pattern of all words.
func restricts(text string) bool { return hasSign(text, &startSigns, true) }

// takesOut reports whether the text of a task with one host may take this host out: a word
// that excludes, a "do not test", or a "no" without anything else that it speaks of. It
// tells "do not test it" from "do not delete data".
func takesOut(words string) bool {
	if hasSign(words, &outSigns, false) || reNoTest.MatchString(words) || reNotInScope.MatchString(words) {
		return true
	}
	return bareRefusal(words, true)
}

// refusesAll reports a sentence of its own that refuses the whole test: "This is
// cancelled.", "do not test". The heading of a list does not.
func refusesAll(words string) bool { return bareRefusal(words, false) }

func bareRefusal(words string, withHost bool) bool {
	for line := range strings.Lines(words) {
		for _, s := range sentences(line) {
			part := line[s[0]:s[1]]
			if !withHost && (strings.Contains(part, hostMark) || strings.HasSuffix(strings.TrimRight(part, " \t\n*_"), ":") || strings.HasPrefix(strings.TrimSpace(part), "#")) {
				continue
			}
			if restricts(part) && aboutHosts(reLabelWord.ReplaceAllString(part, " ")) {
				return true
			}
		}
	}
	return false
}

func hasSign(text string, signs *[256][]string, short bool) bool {
	letter := func(i int) bool {
		return i >= 0 && i < len(text) && (text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z')
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case letter(i) && !letter(i-1):
			for _, w := range signs[c|0x20] {
				stem, isStem := strings.CutSuffix(w, "*")
				if end := i + len(stem); end <= len(text) && strings.EqualFold(text[i:end], stem) && (isStem || !letter(end)) {
					return true
				}
			}
			if short && c|0x20 == 't' && reNt.MatchString(text[max(0, i-4):i]) { // "don't"
				return true
			}
		case c >= utf8.RuneSelf && i+2 < len(text):
			for _, w := range signs[text[i+2]] {
				if strings.HasPrefix(text[i:], w) && !partOfThaiWord(text, i, w) {
					return true
				}
			}
		}
	}
	return reMarkedOut.MatchString(text)
}

// partOfThaiWord reports a sign that is only part of another word: อย่างละเอียด
// (thoroughly), แสดง (show), ลงด้วย, where a vowel or tone mark follows.
func partOfThaiWord(text string, i int, sign string) bool {
	next, _ := utf8.DecodeRuneInString(text[i+len(sign):])
	return unicode.Is(unicode.Mn, next) || sign == "อย่า" && next == 'ง' || sign == "งด" && strings.HasSuffix(text[:i], "แส")
}

const (
	labelWords  = `(?:targets?|scope|เป้าหมาย|ขอบเขต|目标|(?:测试)?范围)`
	labelBefore = `(?:(?:the|our|my|main|primary|real|actual|new|only|in|and|then|list\s+of|allowed|authori[sz]ed|และ|ให้|โดย|ส่วน)[\s-]+|และ|โดย|ข้อมูล|รายการ|รายชื่อ|ระบบ|เว็บไซต์|เว็บ|โดเมน|本次|测试|渗透)*`
	labelRest   = `[\s:：=–>*_|"'()\[\]<` + "`" + `•/-]|\d{1,3}[.)]\s|` +
		`\b(?:urls?|hosts?|domains?|sites?|websites?|web|app|application|system|status|is|are|list|the|at|of|work|this|test|only|production|staging|new)\b|` +
		`หลัก|จริง|ใหม่|เต็ม|เช่น|ของงาน|การทดสอบ|ที่ทดสอบ|ในการทดสอบ|คือ|ได้แก่|เป็น|เว็บไซต์|เว็บ|ระบบ|โดเมน|แอป|นี้|ที่|https?|网站|系统|地址|域名|测试|为|是|` + labelWords
	labelStart = `(?i)(?:^|[\n\f.,:：!?()|\]>])[\s#>*_|{\["'•–-]*(?:\d{1,3}[.)]\s*)?` + labelBefore + labelWords
	// testWords are verbs of a test.
	testWords  = `(?:pen-?test|test|scan|audit|check|attack|assess|touch|access|visit)(?:n?ed|n?ing|s|es)?|ทดสอบ|เทสต์|เทส|สแกน|ตรวจสอบ|ตรวจ|เจาะ|โจมตี|แตะต้อง|แตะ|ยิง|เข้า|测试|扫描`
	otherHosts = `(?:\b(?:(?:other|others|another|remaining)(?:\s+(?:assets?|hosts?|systems?|(?:sub-?)?domains?|sites?|servers?|targets?|machines?|apps?|applications?|services?|websites?|urls?|ips?))?|(?:anything|everything)\s+else)\b|` +
		`(?:assets?|hosts?|targets?|(?:sub-?)?domains?|systems?|servers?|websites?|web|ips?|urls?|โดเมน|โฮสต์|ซับโดเมน|ระบบ|เว็บไซต์|เว็บ|เครื่อง|เป้าหมาย|ทรัพย์สิน|สินทรัพย์|บริการ|สิ่ง)\s*อื่น|其他|其它|其余)`
)

var (
	reNt = regexp.MustCompile("(?i)n(?:['’‘`´ʼ′])$")
	// reMarkedOut matches a mark that crosses an entry of a list out.
	reMarkedOut = regexp.MustCompile(`~~|[✗✘❌🚫⛔]|(?i:(?:^|[\s\[(|` + hostMark + `])(?:x|n/?a)(?:$|[\s\])|.,]))`)
	// reNotInScope matches "<host> (not in scope", which speaks of the host in front of it.
	reNotInScope = regexp.MustCompile(`(?i)` + hostMark + `[\s\-–—:(\[,|*/]*(?:(?:is|are)?\s*(?:isn.t|not)\s+(?:in|within|part\s+of)\s+(?:the\s+|our\s+)?scope|ไม่(?:เกี่ยว|(?:ได้)?อยู่ใน))`)
	// reNoTest matches "do not test" in its forms.
	reNoTest    = regexp.MustCompile(`(?i)(?:\b(?:not|never|no|nobody|stop|refrain\s+from|cannot|cant|dont|wont|mustnt|shouldnt)|n['’‘` + "`" + `´ʼ′]t|ห้าม|อย่า|ไม่|งด|หยุด|มิให้|不|勿|禁止?)\s*(?:(?:be|to|yet|ever|please|any|longer|for|ต้อง|ได้|ให้|ควร|อนุญาตให้|ทำการ|ไป|要|得|能|可)\s*)*(?:` + testWords + `|target|probe|use|ยุ่ง|攻击)`)
	reLabelWord = regexp.MustCompile(`(?i)\b(?:urls?|domains?|web|app|website|status|note)\b|` + hostMark + `+|` + labelWords)
	// reLimits matches softer words that only matter for a request at the start.
	reLimits = regexp.MustCompile(`(?i)\b(?:only|solely|limit|allow|permi|other|careful|caution)|เฉพาะ|เท่านั้น|อื่น|จำกัด|อนุญาต`)
	// reGlued matches what may stand right behind a name without a space.
	reGlued  = regexp.MustCompile(`([A-Za-z0-9/])([\p{Thai}\p{Han}，。；：！？（）「」]|,http)`)
	reQuote  = regexp.MustCompile("\\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\\]|[\\[\\]()<>|`（）]|\\*\\*")
	reScheme = regexp.MustCompile(`(?i)https?://`)
	reHost   = regexp.MustCompile(`^[a-z0-9.:-]+$`)

	// reLabel matches text that ends by labelling the host after it, or a heading that
	// labels the list below it. The label starts a line or a part of one.
	reLabel = regexp.MustCompile(labelStart + `(?:` + labelRest + `)*$`)

	// reField is the name of a field of the entry above: "Status: out of scope".
	reField = regexp.MustCompile(`(?i)^[\s*_•–-]*(?:status|state|note|remark|สถานะ|หมายเหตุ|状态|备注)[\s*_]*[:：]`)

	// Three kinds of words restrict something, but none of the hosts beside them. They are
	// not read at all.
	// "other assets found during the recon are out of scope". Group 1 is what ends the part before it.
	reOtherHosts = regexp.MustCompile(`(?i)(^|[\n\f.;,:(：，。；（]|\bonly\b|เท่านั้น)[\s*•>-]*(?:(?:and|but|also|แต่|และ|ส่วน|โดย|但)\s*)*(?:(?:do\s+not|don['’]?t|never|no|ห้าม|อย่า|ไม่ต้อง|不要|禁止|请勿)\s*(?:(?:` + testWords + `)\s*(?:กับ)?\s*)?)?(?:(?:any|all|the|ทุก|所有)\s*)*` +
		otherHosts + `[^.;()\n\f。；` + hostMark + `]*`)
	// "no denial of service", "without a login"
	reAction = regexp.MustCompile(`(?i)(?:\b(?:do\s+not|don['’]?t|never|no|avoid|without)|ห้าม|อย่า|ไม่|งด|不要|禁止)\s*(?:(?:run|perform|do|use|any|launch|attempt|cause|valid|an?|ทำการ|ทำ|ใช้|ยิง|การโจมตีแบบ|โจมตีแบบ|进行)\s*)*` +
		`(?:d?dos\b(?:\s*/\s*d?dos\b)?|denial[\s-]of[\s-]service|brute[\s-]?force|social\s+engineering|phishing|rate[\s-]limit(?:s|ing)?|login\b|credentials?|authentication|account\b)(?:\s+attacks?\b)?`)
	// "; record one row as evidence and stop." ends the work, not the test of a host.
	reThenStop = regexp.MustCompile(`(?i)(?:^|[;,.\n]\s*)(?:record|save|store)\s+(?:one|an?|the|\d+)\s+(?:\w+\s+){1,4}((?:and|then)\s+stop)\b[ \t]*(?:[.\n]|$)`)
	// "do not leave the scope", "ห้ามทดสอบนอกขอบเขต"
	reStayInside = regexp.MustCompile(`(?i)(?:\b(?:do\s+not|don['’]?t|never|no)|ห้าม|อย่า|ไม่)\s*(?:(?:` + testWords + `|go|ทำ|ออก|ไป|อะไร|anything|ระบบ|เว็บ)\s*)*(?:(?:leave|exceed|out\s+of|outside(?:\s+of)?|beyond)\s+(?:the\s+|this\s+)?scope\b|(?:ที่)?(?:อยู่)?นอก(?:เหนือ)?(?:จาก)?\s*(?:ขอบเขต|scope|เป้าหมาย))|\bstay\s+(?:with)?in\s+(?:the\s+)?scope\b`)
	// "**Exclusions**", "[Do not test]", but not "**are out of scope**"
	reWrapped = regexp.MustCompile(`(?i)^\s*(?:\*\*|__|\[|【)\s*(?:[^\s*_\[\]【】` + hostMark + `][^*_\[\]【】` + hostMark + `]*)(?:\*\*|__|\]|】)\s*[:：]?\s*$`)
	// what a bold line right below a list starts with when it speaks of that list
	reAbove = regexp.MustCompile(`(?i)^[\s*_]*(?:(?:all\s+)?(?:of\s+)?(?:these|those|they|this|it|both|the\s+above)\b|(?:is|are|was|were)\b|อยู่|ไม่|ถือว่า|ทั้งหมด|以上)`)
	// "[https://shop.example.com](https://shop.example.com)"
	reLink = regexp.MustCompile(`\[[^\[\]()\s]+\]\([^\[\]()\s]+\)`)
	// "shop.example.com and all subdomains of example.com"
	reAndBelow = regexp.MustCompile("(?i)^[\\s>)\\]*_`]*" + `(?:and|และ|及)\s*(?:all|any|every|ทุก|所有)?\s*(?:the\s+|its\s+)?(?:` + subdomains + `)(?:\s*(?:of|under|below|ของ|ภายใต้))?[\s<]*$`)
	// "not /admin", "ยกเว้น /pay and /cart", at the end of its part of the line
	rePages = regexp.MustCompile(`(?i)(?:\b(?:(?:but\s+)?not|except(?:\s+for)?|excluding|exclude|without|(?:do\s+not|don['’]?t|never)\s+(?:test|touch|scan|attack))|ไม่รวม|ยกเว้น|ห้าม(?:ทดสอบ|แตะ|เข้า|สแกน)|ไม่ต้องทดสอบ|不包括|除了|不要测试)(?:\s*(?:the|pages?|paths?|folders?|หน้า|:|：))*` +
		`\s*/[\pL\pN][^\s,;)` + hostMark + `]*(?:\s*(?:,|\band\b|\bor\b|และ|หรือ|和)\s*/[\pL\pN][^\s,;)` + hostMark + `]*)*`)

	// reItem matches the start of an entry of a list or a table.
	reItem = regexp.MustCompile(`^\s*(?:[•–|-]|\*[^*]|\d{1,3}[.)]\s)`)
	// reKey matches "Website: " before a host.
	reKey = regexp.MustCompile(`^[\s*_>]*[\pL\pM][\pL\pM\pN ()/_-]{0,40}[:：=][^\pL\pN]*$`)
	// reActionWords match what a sentence without a host can restrict instead of one.
	reActionWords = regexp.MustCompile(`(?i)\b(?:d?dos|denial|brute|data|delet|destr|crash|passwords?|log[ -]?ins?|accounts?|night|hours?|weekend|weekday|rate|limits?|load|traffic|social|phishing|malware|reports?|spam|e?mails?|credentials?|users?|customers?|databases?|files?|payments?|orders?)|ข้อมูล|รหัส|ลบ|แก้ไข|ล่ม|โหลด|ผู้ใช้|บัญชี|กลางคืน|เวลา|รายงาน|การโจมตี|数据|密码|破坏`)
	// rePointer matches a word that points back at a host.
	rePointer = regexp.MustCompile(`(?i)\b(?:this|that|it|these|those|they|them|above|both)\b|นี้|นั้น|ดังกล่าว|ข้างต้น|ทั้งหมด|ทั้งคู่|ทั้งสอง|该|此|以上|上述`)
	// reOutWords match all that a sentence about the scope is made of.
	reOutWords = regexp.MustCompile(`(?i)\b(?:exclu\w*|excepted|except|out|outside|of|off|limits?|scope|oos|do|does|don|t|not|never|no|longer|any|more|anymore|skip\w*|ignored?|avoid\w*|forbidden|prohibited|hands|stay|away|leave|alone|be|to|in|is|are|was|were|must|should|may|can|will|has|have|been|now|for|from|part|allowed|please|all|both|this|that|it|them|these|those|the|sites?|hosts?|systems?|targets?|` + testWords + `)\b|` +
		`ข้อ|รายการ|ห้าม|อย่า|ไม่|ต้อง|ให้|ได้|งด|ยกเว้น|ละเว้น|เว้น|ข้าม|นอก|ขอบเขต|เป้าหมาย|อยู่|ใน|รวม|ใช่|ยกเลิก|ตัดออก|เอาออก|แล้ว|นะ|ครับ|ค่ะ|ขอ|ถือว่า|เป็น|ทั้งหมด|ทั้งคู่|นี้|นั้น|เว็บไซต์|เว็บ|ระบบ|ตัว|อัน|ไป|เลย|` + testWords + `|不|在|要|禁止|范围|内|外|排除|除外|请|勿|该|此|目标`)
	reTestVerb = regexp.MustCompile(`(?i)\b(?:` + testWords + `|targets?|focus|use|only|scope)\b|ทดสอบ|เทส|สแกน|ตรวจ|เจาะ|เป้าหมาย|ขอบเขต|测试|目标`)
	reTurn     = regexp.MustCompile(`(?i)[,(，]|\b(?:but|then)\b|แต่|แล้ว|ให้`)
	reOr       = regexp.MustCompile(`(?i)\b(?:n?or)\b|หรือ`)
	reInstead  = regexp.MustCompile(`(?i)\b(?:instead|only)\b|แทน|อย่างเดียว|เท่านั้น`)
	// reLeads matches the words between two hosts that exclude the second one.
	reLeads = regexp.MustCompile(`(?i)^[\s,(\[–:=>→-]*(?:(?:but|and|with|แต่|และ|โดย|ให้|ส่วน|ที่)\s*)*(?:except(?:\s+for)?|exclud(?:e|es|ing)|(?:excluded|out[\s-]+of[\s-]+scope|not\s+in\s+scope|off[\s-]limits|นอกขอบเขต|นอกเป้าหมาย|范围外)\s*(?:คือ|[:：])|not|without|skip|avoid|ignore|` +
		`(?:do\s+not|don['’]?t|never|ห้าม|อย่า|ไม่ต้อง|不要|禁止)\s*(?:` + testWords + `|ยุ่งกับ|ยุ่ง)|ยกเว้น|ไม่รวม(?:ถึง)?|เว้น|ข้าม|หลีกเลี่ยง|除了|不包括|排除)[\s:：(\["']*(?:(?:the|host|site|domain|เว็บ|โดเมน|ระบบ)\s*)*$`)
	// reListBelow matches a line about the hosts below it: "โดเมนที่ out of scope".
	reListBelow = regexp.MustCompile(`(?i)\b(?:following|below|these)\b|ที่\s|ที่(?:ถือ|เป็น|อยู่|ให้|นอก)|รายการ|ดังนี้|ต่อไปนี้|ด้านล่าง|以下`)
	reListed    = regexp.MustCompile(`(?i)^(?:[\s,&/+"'“”‘’*` + "`" + `，、]|\band\b|\bor\b|และ|หรือ|กับ|和)*$`)
	// reCallback matches hosts that only receive callbacks.
	reCallback = regexp.MustCompile(`(?:^|\.)(?:oast\.\w+|interact\.sh|burpcollaborator\.net|oastify\.com|webhook\.site)$`)
)

// maskHosts replaces the hosts by marks, so that only the words around them are read.
func maskHosts(text string, mentions []hostMention) string {
	b := []byte(text)
	for _, m := range mentions {
		for i := m.start; i < min(m.end, len(b)); i++ {
			b[i] = hostMark[0]
		}
	}
	return string(b)
}

// blankHarmless blanks what restricts something else than a host of the text.
func blankHarmless(text string) string {
	blank := func(re *regexp.Regexp, where func(text string, m []int) (from, to int)) {
		b := []byte(text)
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			i, to := where(text, m)
			if strings.Contains(strings.TrimSpace(text[i:to]), "\n") {
				continue // "customer data: do not touch\n\nOut of scope:"
			}
			for ; i < to; i++ {
				b[i] = ' '
			}
		}
		text = string(b)
	}
	action := func(text string, m []int) (from, to int) {
		rest, _, _ := strings.Cut(text[m[1]:], "\n")
		if rest = strings.Trim(rest, " \t\r*_"); rest == ":" || rest == "：" || strings.HasPrefix(strings.TrimLeft(text[m[1]:], " \t\r\n*•–:-"), hostMark) {
			return 0, 0 // the heading of a list
		}
		return m[0], m[1]
	}
	blank(reAction, action)
	blank(reThenStop, func(_ string, m []int) (from, to int) { return m[2], m[3] })
	blank(reStayInside, action)
	blank(reOtherHosts, func(text string, m []int) (from, to int) {
		// "docs.example.org, other hosts are out of scope" and "other hosts such as
		// docs.example.org" can include the host.
		before := strings.TrimRight(text[:m[0]], " \t")
		if strings.HasPrefix(text[m[1]:], hostMark) || strings.ContainsAny(text[m[0]:m[3]], ",，") && strings.HasSuffix(before, hostMark) {
			return 0, 0
		}
		return m[3], m[1]
	})
	blank(rePages, func(text string, m []int) (from, to int) {
		rest, _, _ := strings.Cut(text[m[1]:], "\n")
		if strings.Contains(rest, hostMark) || strings.TrimSpace(rest) != "" && !strings.ContainsAny(strings.TrimSpace(rest)[:1], ",.;)") {
			return 0, 0
		}
		return m[0], m[1]
	})
	return text
}

// aboutHosts reports whether a sentence without a host speaks of the hosts before it:
// "This one is out of scope", "ห้ามทดสอบ".
func aboutHosts(s string) bool {
	s = reField.ReplaceAllString(s, "")
	return !strings.ContainsFunc(reOutWords.ReplaceAllString(s, ""), unicode.IsLetter) ||
		rePointer.MatchString(s) && !reActionWords.MatchString(s)
}

// aboutFirst reports it for the first sentence of a line.
func aboutFirst(line string) bool {
	s := sentences(line)[0]
	return restricts(line[s[0]:s[1]]) && aboutHosts(line[s[0]:s[1]])
}

// partOfName reports a mention whose name may be longer than what was read: names that
// overlap ("example.com.münchen.example"), or a dot that ties it to a word with other
// letters than ASCII ("ร้านค้า.shop.example.com"). A rule that has the longest of the
// names ("my_app.example.com") settles it.
func partOfName(text string, m hostMention, rules []string) bool {
	longest := slices.MaxFunc(m.names, func(a, b string) int { return len(a) - len(b) })
	if slices.Contains(rules, longest) {
		return false
	}
	if slices.ContainsFunc(m.names, func(name string) bool { return name != longest }) {
		return true
	}
	inWord := func(r rune) bool { return unicode.In(r, unicode.L, unicode.M, unicode.N) || r == '-' }
	other := func(r rune) bool { return r >= utf8.RuneSelf }
	if before, ok := strings.CutSuffix(text[:m.start], "."); ok {
		word := before[len(strings.TrimRightFunc(before, inWord)):]
		if strings.ContainsFunc(word, other) {
			return true
		}
	}
	after, ok := strings.CutPrefix(text[m.end:], ".")
	word := after[:len(after)-len(strings.TrimLeftFunc(after, inWord))]
	return ok && strings.ContainsFunc(word, other)
}

// readText reads what a text says about its hosts. It looks for the hosts of the rules
// too, whatever they look like.
func readText(text string, rules []ruleTarget) *textReading {
	names := make([]string, len(rules))
	for i, rule := range rules {
		names[i] = rule.host
	}
	text = spacedOut(text)
	mentions := slices.DeleteFunc(hostMentions(text, names), func(m hostMention) bool { return namesNoHost(text, m) })
	raw := maskHosts(text, mentions)
	words := blankHarmless(raw)

	n := len(mentions)
	doubt, excluded, labelled, direct := make([]bool, n), make([]bool, n), make([]bool, n), make([]bool, n)
	for i, m := range mentions {
		doubt[i] = partOfName(text, m, names)
	}
	ban := func(from, to int, surely bool) {
		for i := from; i < to; i++ {
			doubt[i], excluded[i] = true, excluded[i] || surely
		}
	}
	type textLine struct {
		form        byte // 'b' an entry with a bullet, 'h' one that starts with a host, 0 anything else
		indent      int
		sign, label bool
		sure        bool // sign is about the hosts below it, not only about those on the line
		opens       bool // the words of the line say that a list follows
		heading     bool // it ends with a colon or starts with "#"
		used        bool // a host stood below it
	}
	var title, prev textLine
	block, next := 0, 0 // the first mention of the lines with hosts right above, and of the line
	for start := 0; start < len(text); {
		end := len(text)
		if i := strings.IndexByte(text[start:], '\n'); i >= 0 {
			end = start + i + 1
		}
		first := next
		for next < n && mentions[next].start < end {
			next++
		}
		line, at := words[start:end], start
		start = end
		if strings.Contains(line, goalMark) { // the goal starts, below the description
			title, prev, block = textLine{}, textLine{}, first
		}
		if strings.TrimSpace(line) == "" {
			prev.opens = false
			if strings.TrimSpace(raw[at:end]) != "" { // a line about something else
				prev = textLine{}
			}
			continue
		}
		trimmed := strings.TrimRight(line, " \t\r\n*_]")
		cur := textLine{
			indent:  end - at - len(strings.TrimLeft(raw[at:end], " \t")),
			sign:    restricts(line),
			heading: strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "：") || strings.HasPrefix(strings.TrimSpace(line), "#") || reWrapped.MatchString(line) && (strings.HasSuffix(raw[:at], "\n\n") || !reAbove.MatchString(line)),
		}
		before := line
		if first < next {
			before = line[:mentions[first].start-at]
		}
		switch {
		case reItem.MatchString(line):
			cur.form = 'b'
		case first < next && !strings.ContainsFunc(before, unicode.IsLetter):
			cur.form = 'h'
		}

		if first == next { // a line without a host
			switch {
			case !strings.ContainsFunc(line, unicode.IsLetter): // a ruler of a table
			case cur.sign && !cur.heading && aboutFirst(line) && !(reListBelow.MatchString(line) && listFollows(words[end:])):
				ban(block, first, true) // "- a.example.com\n- b.example.com\nare out of scope"
				if cur.indent <= prev.indent && listFollows(words[end:]) && !strings.HasSuffix(trimmed, ".") {
					cur.sure, cur.opens = true, true // or a heading of the list below: about the one or the other
					title = cur
				}
			case cur.form == 'b' && !cur.heading && !(cur.sign && aboutHosts(line)):
			default:
				cur.sure, cur.opens = true, cur.heading || aboutHosts(line)
				cur.label = !cur.sign && reLabel.MatchString(trimmed)
				cur.sign = cur.sign || title.sign && title.heading && !title.used
				title = cur
			}
			prev, block = cur, first
			continue
		}

		// The sentences of the line.
		k := first
		for _, s := range sentences(line) {
			from := k
			for k < next && mentions[k].start < at+s[1] {
				k++
			}
			part := line[s[0]:s[1]]
			sign := restricts(part)
			switch {
			case from == k && sign:
				if open := strings.TrimRight(part, " \t\r\n*_"); strings.HasSuffix(open, ":") && listFollows(words[end:]) {
					continue // "Test shop.example.com. Out of scope:"
				}
				if about := aboutHosts(part); about || !reActionWords.MatchString(part) {
					ban(first, k, about)
				}
			case from < k:
				gaps := make([]string, 0, k-from+1)
				g := s[0]
				for _, m := range mentions[from:k] {
					gaps = append(gaps, line[min(g, m.start-at):m.start-at])
					g = min(m.end-at, s[1])
				}
				gaps = append(gaps, line[g:s[1]])
				for i := range k - from {
					lead := line[max(s[0], mentions[from+i].start-at-300) : mentions[from+i].start-at]
					lead = strings.ToValidUTF8(lead, " ")
					direct[from+i] = reLabel.MatchString(lead)
					labelled[from+i] = direct[from+i] || i > 0 && labelled[from+i-1] && reListed.MatchString(gaps[i])
				}
				if sign {
					for i := range k - from {
						ban(from+i, from+i+1, !namedForTest(gaps, i))
					}
					if last := gaps[len(gaps)-1]; from > first && strings.Contains(gaps[0], ":") && strings.ContainsFunc(last, unicode.IsLetter) {
						ban(first, from, false) // "docs.example.org. Out of scope: vendor.example.net owns it"
					}
				}
			}
		}

		// The heading above.
		own := labelled[first]
		keyed := cur.form == 0 && !own && reKey.MatchString(before)
		cur.opens = cur.heading || reListBelow.MatchString(line)
		cur.sure = cur.opens || restricts(line[min(mentions[next-1].end-at, len(line)):])
		if cur.form != 0 && prev.form != 0 && prev.sign {
			// "- docs.example.org out of scope\n- mail.example.org": about the one or the other
			title = textLine{sign: true, sure: title.sign && title.sure || prev.sure && (prev.form != cur.form || prev.opens) || prev.indent < cur.indent, label: title.label}
		}
		if own && prev.sign && prev.opens { // "Do not test:\nTarget: docs.example.org"
			ban(first, next, true)
			cur.sign, cur.sure, cur.opens = true, true, true
		}
		if cur.form != 0 || keyed {
			if title.sign {
				ban(first, next, title.sure)
			}
			labelled[first] = own || title.label && (cur.form != 0 || title.heading)
			title.used = true
			if cur.heading || keyed && cur.sign {
				title = textLine{sign: cur.sign || title.sign, sure: cur.sure, label: title.label, heading: true}
			}
		} else {
			cur.label = own
			title = cur
		}
		if prev.form == 0 && cur.form != 0 || block == first || title == cur {
			block = first
		}
		prev = cur
	}
	r := newTextReading(raw, mentions, doubt, excluded, labelled)
	r.text, r.raw, r.mentions = text, raw, mentions
	r.ranges = unreadRange(raw, mentions)
	r.unread = reUnread.MatchString(raw)
	for i, m := range mentions {
		r.unread = r.unread || partOfName(text, m, names)
		if h := r.byName[m.names[0]]; h != nil && direct[i] {
			h.direct = true
		}
		own := raw[max(strings.LastIndexByte(raw[:m.start], '\n')+1, m.start-300):m.start] // a long line is not read again for each host
		own = strings.ToValidUTF8(own, " ")
		wild := m.wildcard || m.candidate == nil || strings.HasSuffix(own, "*.")
		if labelled[i] && m.last.IsValid() || !r.unreadTarget && (wild || partOfName(text, m, names)) && reLabel.MatchString(strings.TrimSuffix(own, "*.")) {
			r.unreadTarget = true
		}
		if m.last.IsValid() || m.namesSuffix(raw) {
			if labelled[i] && !doubt[i] && !m.last.IsValid() && !wild && reLabel.MatchString(own) || i > 0 && labelled[i-1] && !doubt[i] && reAndBelow.MatchString(raw[mentions[i-1].end:max(m.start, mentions[i-1].end)]) {
				continue // "Target: shop.example.com and all subdomains of example.com"
			}
			for _, name := range m.names {
				r.spans = append(r.spans, wideExclusion{parent: name, first: m.first, last: m.last})
			}
		}
		if h := r.byName[m.names[0]]; h != nil && labelled[i] && unclearAround(raw, words, mentions, i) {
			h.unclear = true
		}
	}
	if r.only() != "" {
		r.out, r.refused = takesOut(words), refusesAll(words)
		one := r.byName[r.only()]
		for _, m := range mentions {
			from, to := strings.LastIndexByte(raw[:m.start], '\n')+1, len(raw)
			if i := strings.IndexByte(raw[m.end:], '\n'); i >= 0 {
				to = m.end + i
			}
			r.sameLine = r.sameLine || !one.direct && r.byName[m.names[0]] == one && restricts(raw[from:to])
		}
	}
	return r
}

// spacedOut gives a text one spelling of its line ends and schemes, and spaces around what
// may be glued to a host.
func spacedOut(text string) string {
	text = reScheme.ReplaceAllStringFunc(newlines.Replace(text), strings.ToLower)
	text = reLink.ReplaceAllStringFunc(text, func(link string) string {
		if shown, to, _ := strings.Cut(link[1:len(link)-1], "]("); strings.TrimSuffix(shown, "/") == strings.TrimSuffix(to, "/") {
			return " " + to + " " // one mention, not two
		} else if strings.Contains(shown, ".") {
			return " " + shown + " and " + to + " "
		}
		return link
	})
	text = reQuote.ReplaceAllStringFunc(text, func(q string) string {
		if len(q) > 4 { // "[2001:db8::7]"
			return q
		}
		return " " + q + " "
	})
	return reGlued.ReplaceAllString(text, "$1 $2")
}

// namesNoHost reports a mail address or the name of a page: "soc@example.com", "login.php".
func namesNoHost(text string, m hostMention) bool {
	if m.candidate == nil || m.candidate.url {
		return false
	}
	before := text[max(0, m.start-100):m.start]
	return strings.HasSuffix(before, "@") && !reRemoteLogin.MatchString(before) || pageSuffixes[m.candidate.host[strings.LastIndexByte(m.candidate.host, '.')+1:]]
}

// newTextReading puts the readings of the single mentions together by host.
func newTextReading(raw string, mentions []hostMention, doubt, excluded, labelled []bool) *textReading {
	r := &textReading{byName: map[string]*hostReading{}, pages: map[string][]*url.URL{}}
	for i, m := range mentions {
		if doubt[i] && m.last.IsValid() {
			line := raw[max(0, m.start-200):m.start]
			line = line[strings.LastIndexByte(line, '\n')+1:]
			r.wide = append(r.wide, wideExclusion{first: m.first, last: m.last, others: reOtherAddresses.MatchString(line)})
		}
		for j, name := range m.names {
			if doubt[i] && m.namesSuffix(raw) {
				r.wide = append(r.wide, wideExclusion{parent: name})
			}
			h := r.byName[name]
			if h == nil {
				h = &hostReading{host: name}
				r.byName[name] = h
				if j == 0 {
					r.hosts = append(r.hosts, h)
				}
			}
			if doubt[i] && m.page != nil && !labelled[i] {
				r.pages[name] = append(r.pages[name], m.page) // the page, not its host
				if h.target == nil && j == 0 {
					h.target = m.candidate
				}
				continue
			}
			if m.last.IsValid() && doubt[i] {
				continue
			}
			if c := m.candidate; c != nil && j == 0 && !m.last.IsValid() && reHost.MatchString(strings.TrimPrefix(c.host, "*.")) && (h.target == nil || !h.spoken) {
				h.target, h.page = c, m.page
			}
			h.spoken = true
			h.labelled = h.labelled || labelled[i] && !doubt[i]
			h.doubt, h.excluded = h.doubt || doubt[i], h.excluded || excluded[i]
		}
	}
	return r
}

// namedForTest reports whether a sentence with a restriction names host i as the one to
// test all the same: "Do not test docs.example.org, test shop.example.com instead". It
// only decides whether a person who picks the host has to confirm it. gaps are the texts
// around the hosts.
func namedForTest(gaps []string, i int) bool {
	before := gaps[i]
	if t := reTurn.FindAllStringIndex(before, -1); t != nil && reTestVerb.MatchString(before[t[len(t)-1][1]:]) {
		before = before[t[len(t)-1][1]:]
	}
	if !reTestVerb.MatchString(before) || reOr.MatchString(before) || restricts(before) {
		return false
	}
	for i++; i < len(gaps); i++ {
		switch gap := reInstead.ReplaceAllString(gaps[i], " "); {
		case !restricts(gap):
			if !reListed.MatchString(gap) {
				return true
			}
		default:
			return i < len(gaps)-1 && reLeads.MatchString(gap)
		}
	}
	return true
}

// listFollows reports whether the next line with text is an entry of a list.
func listFollows(text string) bool {
	for text != "" {
		var line string
		if line, text, _ = strings.Cut(text, "\n"); strings.Contains(line, goalMark) {
			return false
		} else if strings.TrimSpace(line) == "" {
			continue
		}
		mark := strings.Index(line, hostMark)
		return reItem.MatchString(line) || mark >= 0 && (!strings.ContainsFunc(line[:mark], unicode.IsLetter) || reKey.MatchString(line[:mark]) && !reLabel.MatchString(line[:mark]))
	}
	return false
}

// sentences returns where the sentences of a line start and end.
func sentences(line string) (out [][2]int) {
	from := 0
	for i, c := range line {
		size := utf8.RuneLen(c)
		switch c {
		case ';', '!', '?', '。', '；', '！', '？':
		case '.':
			if i+1 < len(line) && !unicode.IsSpace(rune(line[i+1])) || strings.Trim(line[from:i], " \t0123456789#*") == "" {
				continue // "1. shop.example.com"
			}
		default:
			continue
		}
		out = append(out, [2]int{from, i + size})
		from = i + size
	}
	return append(out, [2]int{from, len(line)})
}

// foundHost is a host of the text that a person can pick as the target.
type foundHost struct {
	Target     string `json:"target"`
	Restricted bool   `json:"restricted,omitempty"` // the text refuses something, maybe this host
	Excluded   bool   `json:"excluded,omitempty"`   // the text most likely excludes it
	Lookup     bool   `json:"lookup,omitempty"`     // a public lookup service, hardly the target
}

const maxFoundHosts = 6 // and as many lookup services

// found returns the hosts that a person can pick, those that the text most likely excludes
// behind the others, and lookup services last. As soon as the text refuses anything, each has a mark: a host without one would
// look as if it were fine.
func (r *textReading) found() (out []foundHost) {
	refuses := restricts(r.raw)
	for _, lookup := range []bool{false, true} {
		limit := len(out) + maxFoundHosts
		for _, excluded := range []bool{false, true} {
			for _, h := range r.hosts {
				if h.target == nil || h.target.incidental || reCallback.MatchString(h.host) || isLookupHost(h.host) != lookup || r.excludes(h.host, h.page) != excluded || len(out) == limit {
					continue
				}
				out = append(out, foundHost{h.url(), refuses, excluded, lookup})
			}
		}
	}
	return out
}
