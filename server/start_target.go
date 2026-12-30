package server

import (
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

// The server contacts nothing when a task starts: the agents read the whole text and
// make the first request, under the gate of the task. The text still gives the root
// asset, but only in a clear case:
//
//   - the text has one of the plain forms of plainTargets, and
//   - no restriction stands anywhere where it could speak of that host.
//
// In every other case the task waits, and a person picks one of the hosts found
// (target_wait.go). So a wording that is not understood costs a click, not a test on an
// excluded host. The words of a restriction only matter when the text names one host, and
// to mark the hosts that are offered.

// startFingerprint reports whether the server may fetch the first URL of the
// text at start (ARTEX_START_FINGERPRINT=on). Even then a text with any sign of
// a restriction is not used.
func startFingerprint(text string) bool {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_START_FINGERPRINT")), "on") {
		return false
	}
	return !restricts(maskHosts(text, hostMentions(text, nil))) && !reLimits.MatchString(text)
}

// taskText is the text of a task that its root is read from. goalMark ends a list of
// excluded hosts at the end of the description; an empty line alone does not.
func taskText(description, goal string) string { return description + "\n\n" + goalMark + goal }

const (
	goalMark = "\f"
	hostMark = "\x01" // fills the place of a host while the words around it are read
)

// newlines makes every end of a line the same, and drops what cannot be seen.
var newlines = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "", "\u00ad", "",
	"\r\n", "\n", "\r", "\n", "\v", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n", "\u00a0", " ")

// rootText returns what the root of a task with this text is seeded from, "" for none.
// rules are the targets of the operator's exact allow rules.
func rootText(text string, rules ...ruleTarget) string { return readText(text, rules).root(rules) }

// root is the seed of the root. An exact allow rule chooses among the hosts that the text
// names clearly, and stands alone when the text names no host. It never outweighs the
// text: a rule for a host that the text restricts, or rules that leave out the target of
// the text, contradict it, and a contradiction gives no root.
func (r *textReading) root(rules []ruleTarget) string {
	if r.ranges {
		return "" // the host may be in it
	}
	var clear []*hostReading
	for _, h := range r.hosts {
		if slices.Contains(r.plain, h.host) && r.free(h.host) && !r.coversPage(h.host, h.page) {
			clear = append(clear, h)
		}
	}
	for _, rule := range rules {
		named := slices.ContainsFunc(clear, func(h *hostReading) bool { return sameSite(h.host, rule.host) })
		unnamed := len(r.hosts) == 0
		if (named || unnamed) && r.free(rule.host) && !r.coversPage(rule.host, rule.page) {
			return rule.seed
		}
	}
	if len(rules) == 0 {
		for _, h := range clear {
			if h.target != nil {
				return h.url()
			}
		}
	}
	return ""
}

func sameSite(a, b string) bool {
	return strings.TrimPrefix(a, "www.") == strings.TrimPrefix(b, "www.")
}

// textReading is what a text says about the hosts in it.
type textReading struct {
	hosts  []*hostReading // by their first mention
	byName map[string]*hostReading
	plain  []string // the targets of a text in a plain form
	ranges bool     // it holds a range of hosts that is not read
	unread bool     // something looks like a host, but is not read as one
	out    bool     // with one host: words of the text take it out (takesOut)
	wide   []wideExclusion
	near   []wideExclusion       // the same behind a text that is not understood
	pages  map[string][]*url.URL // the excluded pages of a host
}

// hostReading is what a text says about one host.
type hostReading struct {
	host     string
	target   *targetCandidate // its first mention outside a restriction, nil if the text alone cannot name it
	page     *url.URL         // the page of that mention
	spoken   bool             // it is named other than by an excluded page
	doubt    bool             // a restriction stands where it can speak of the host
	unclear  bool             // so does a text that is not understood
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
	if w.parent != "" {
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

// excludes reports whether the text most likely takes a host, or a page of it, out. It only
// sorts the hosts that are offered.
func (r *textReading) excludes(host string, page *url.URL) bool {
	h := r.byName[host]
	return h != nil && (h.excluded || !h.spoken) || r.excludesWider(host) || r.coversPage(host, page)
}

// needsConfirmation reports whether a person who picks the host has to confirm it: the text
// excludes it, or holds something near it that may.
func (r *textReading) needsConfirmation(host string, page *url.URL) bool {
	h := r.byName[host]
	return r.excludes(host, page) || !r.free(host) || h != nil && h.unclear || r.ranges ||
		slices.ContainsFunc(r.near, func(w wideExclusion) bool { return w.covers(host) })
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
	if r.ranges || r.unread || len(r.wide)+len(r.near) > 0 {
		return ""
	}
	return name
}

// warns says what a person who picks the host has to know: "" = nothing, confirmExcluded =
// the text may exclude it, which needs a confirmation, confirmRestriction = it is the only
// host of the text, and only a restriction about something else stands near it.
func (r *textReading) warns(host string, page *url.URL) string {
	switch {
	case !r.needsConfirmation(host, page):
		return ""
	case r.only() == host && !r.out && !r.coversPage(host, page):
		return confirmRestriction
	}
	return confirmExcluded
}

// The signs of a restriction. "*" ends a stem. generalSigns say no to anything ("do not
// delete data"), the others mostly take a host out.
const (
	generalSigns = "no not never none nothing nobody nowhere neither nor non cannot cant wont isnt arent doesnt shouldnt mustnt dont* but refrain* abstain* stop* keep unless until rather instead beware wait " +
		"ห้าม อย่า ไม่ งด ระวัง หยุด มิให้ มิได้ แทน 不 勿 禁 "
	excludingSigns = "exclu* excl except excepts excepted excepting exception exceptions exempt* former* previous* old avoid* skip* without omit* ignor* " +
		"forgo forbid* forbad* prohibit* disallow* ban bans banned black* blocklist* denylist* deny denied out outside oos off stay steer hands leave leaving halt cease disregard* drop* cancel* decommission* deprecat* retire* shut* " +
		"besides barring minus sans apart aside third belong* own owns owned untouch* spare miss forget remove* descop* de-scop* unauthori* refus* vendor* supplier* restrict* reserved block* hold legal " +
		"เว้น เลี่ยง ข้าม นอก เลิก ปล่อย เป็นของ ของคนอื่น บุคคลที่สาม ยุ่ง ตัดออก เอาออก สงวน พ้น เดิม เก่า " +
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
	if hasSign(words, &outSigns, false) || reNoTest.MatchString(words) {
		return true
	}
	for line := range strings.Lines(words) {
		for _, s := range sentences(line) {
			if part := line[s[0]:s[1]]; restricts(part) && aboutHosts(reLabelWord.ReplaceAllString(part, " ")) {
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
		`หลัก|จริง|ใหม่|ของงาน|การทดสอบ|ที่ทดสอบ|ในการทดสอบ|คือ|ได้แก่|เป็น|เว็บไซต์|เว็บ|ระบบ|โดเมน|แอป|นี้|ที่|https?|网站|系统|地址|域名|测试|为|是|` + labelWords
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
	text = newlines.Replace(text)
	text = reScheme.ReplaceAllStringFunc(text, strings.ToLower)
	text = reQuote.ReplaceAllStringFunc(text, func(q string) string {
		if len(q) > 4 { // "[2001:db8::7]"
			return q
		}
		return " " + q + " "
	})
	text = reGlued.ReplaceAllString(text, "$1 $2")
	mentions := slices.DeleteFunc(hostMentions(text, names), func(m hostMention) bool { return namesNoHost(text, m) })
	raw := maskHosts(text, mentions)
	words := blankHarmless(raw)

	n := len(mentions)
	doubt, excluded, labelled := make([]bool, n), make([]bool, n), make([]bool, n)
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
			heading: strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "：") || strings.HasPrefix(strings.TrimSpace(line), "#"),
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
					labelled[from+i] = reLabel.MatchString(lead) || i > 0 && labelled[from+i-1] && reListed.MatchString(gaps[i])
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
	r.plain = plainTargets(raw, words, mentions)
	r.ranges = unreadRange(raw, mentions)
	r.unread = reUnread.MatchString(raw)
	for i, m := range mentions {
		if unclearAround(raw, words, mentions, i) {
			if m.last.IsValid() {
				r.near = append(r.near, wideExclusion{first: m.first, last: m.last})
			}
			for _, name := range m.names {
				if m.namesSuffix(raw) {
					r.near = append(r.near, wideExclusion{parent: name})
				}
				if h := r.byName[name]; h != nil {
					h.unclear = true
				}
			}
		}
	}
	r.out = r.only() != "" && takesOut(words)
	return r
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
	Restricted bool   `json:"restricted,omitempty"` // a restriction or an unclear text stands near it
	Excluded   bool   `json:"excluded,omitempty"`   // the only host of the text, and the text excludes it
}

const maxFoundHosts = 6

// found returns the hosts that a person can pick: those that need a confirmation behind
// the others, and those that the text most likely excludes last.
func (r *textReading) found() (out []foundHost) {
	rank := func(h *hostReading) int {
		switch {
		case r.excludes(h.host, h.page):
			return 2
		case r.needsConfirmation(h.host, h.page):
			return 1
		}
		return 0
	}
	for i := range 3 {
		for _, h := range r.hosts {
			if h.target == nil || h.target.incidental || reCallback.MatchString(h.host) || rank(h) != i || len(out) == maxFoundHosts {
				continue
			}
			out = append(out, foundHost{h.url(), i > 0, r.only() == h.host && r.warns(h.host, h.page) == confirmExcluded})
		}
	}
	return out
}
