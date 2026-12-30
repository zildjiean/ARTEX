package server

import (
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The server contacts nothing when a task starts: the agents read the whole
// text and make the first request, under the gate of the task. The text still
// gives the root asset. Once it holds any sign of a restriction, only a host
// with an explicit label ("Target: example.com") becomes the root, and never one
// that the text excludes as well.

// startFingerprint reports whether the server may fetch the first URL of the
// text at start (ARTEX_START_FINGERPRINT=on). Even then a text with any sign of
// a restriction is not used.
func startFingerprint(text string) bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_START_FINGERPRINT")), "on") && !restricted(text)
}

// taskText is the text of a task that its root is read from. goalMark ends a list of
// excluded hosts at the end of the description; an empty line alone does not.
func taskText(description, goal string) string { return description + "\n\n" + goalMark + goal }

const goalMark = "\f"

// rootText returns what the root of a task with this text is seeded from. rules
// are the targets of the operator's exact allow rules: the first one that the text
// does not exclude goes before the target in the text.
func rootText(text string, rules ...ruleTarget) string {
	if !restricted(text) {
		if len(rules) > 0 {
			return rules[0].seed
		}
		return text
	}
	hosts := make([]string, len(rules))
	for i, r := range rules {
		hosts[i] = r.host
	}
	target, excluded := labelledTarget(text, hosts)
	for _, r := range rules {
		if !excluded.rule(r) && !excluded.guarded[r.host] {
			return r.seed
		}
	}
	if target == nil || excluded.guarded[canonicalTargetHost(target.host)] {
		return ""
	}
	return target.scheme + "://" + net.JoinHostPort(target.host, strconv.Itoa(target.port))
}

// restricted reports any sign of a restriction outside the names of the hosts.
func restricted(text string) bool {
	any := func(s string) bool { return hasSign(s, hardSigns) || hasSign(s, softSigns) }
	if !any(text) {
		return false
	}
	rest := []byte(text)
	hosts := findTargetCandidates(text, nil, false)
	for _, c := range hosts {
		end := c.end
		if len(hosts) == 1 { // no other host that the text could mean
			end += len(reHarmless.FindString(text[end:]))
		}
		for i := c.start; i < end; i++ {
			rest[i] = '.'
		}
	}
	return any(string(rest))
}

// The signs of a restriction. "*" ends a stem. Only hardSigns exclude the hosts
// they stand before.
var (
	hardSigns = indexSigns("no not never none nothing nobody nowhere neither nor non cannot dont* exclu* excl except excepts excepted excepting exception exceptions exempt* avoid* skip* without omit* ignor* refrain* abstain* " +
		"forgo forbid* forbad* prohibit* disallow* ban bans banned blacklist* blocklist* denylist* deny denied out outside oos off stay steer keep hands leave leaving stop halt cease " +
		"unless until besides barring minus sans apart aside rather instead third belong* owned untouch* spare beware miss forget drop remove* descop* de-scop* unauthori* refus* vendor* " +
		"ห้าม อย่า เว้น ไม่ งด เลี่ยง ข้าม นอก ระวัง เลิก หยุด มิให้ มิได้ ปล่อย เป็นของ บุคคลที่สาม ยุ่ง ยกเลิก ตัดออก เอาออก 不 勿 禁 除 别")
	softSigns = indexSigns("only solely scope limit* restrict* allow* permi* other others else another party parties careful* caution* reserved block* wait hold someone somebody supplier* legal " +
		"เฉพาะ เท่านั้น ขอบเขต อื่น จำกัด อนุญาต สงวน เกี่ยวข้อง")
)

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

// hasSign reports whether text holds one of the words. One pass over the bytes
// is far cheaper than a pattern of all words.
func hasSign(text string, index [256][]string) bool {
	letter := func(i int) bool {
		return i >= 0 && i < len(text) && (text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z')
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case letter(i) && !letter(i-1):
			for _, w := range index[c|0x20] {
				stem, isStem := strings.CutSuffix(w, "*")
				if end := i + len(stem); end <= len(text) && strings.EqualFold(text[i:end], stem) && (isStem || !letter(end)) {
					return true
				}
			}
			if c|0x20 == 't' && len(index['n']) > 0 && reNt.MatchString(text[max(0, i-4):i]) { // "don't"
				return true
			}
		case c >= utf8.RuneSelf && i+2 < len(text):
			for _, w := range index[text[i+2]] {
				if strings.HasPrefix(text[i:], w) && !partOfThaiWord(text, i, w) {
					return true
				}
			}
		}
	}
	return false
}

// partOfThaiWord reports a sign that is only part of another word: อย่างละเอียด
// (thoroughly), แสดง (show), ลงด้วย, where a vowel or tone mark follows.
func partOfThaiWord(text string, i int, sign string) bool {
	next, _ := utf8.DecodeRuneInString(text[i+len(sign):])
	return unicode.Is(unicode.Mn, next) || sign == "อย่า" && next == 'ง' || sign == "งด" && strings.HasSuffix(text[:i], "แส")
}

const excludedEnd = `(?:\b(?:exclude[ds]?|out[ -]of[ -]scope|oos|off[ -]limits|not\s+in\s+scope|skip(?:ped)?)|(?:ไม่(?:ได้)?(?:อยู่|รวม)ใน|นอก|ไม่ใช่)\s*(?:scope|target|สโคป|ขอบเขต|เป้าหมาย)|ไม่เกี่ยว|ยกเว้น|ละเว้น|ข้าม(?:ไป)?(?:ได้)?(?:เลย)?|` +
	`(?:\b(?:do\s+)?not\s+(?:to\s+)?(?:be\s+)?|\bdon['’]?t\s+|\bnever\s+|(?:ห้าม|อย่า|ไม่ต้อง|ไม่ให้)[ \t]*)(?:test(?:ed)?|scan(?:ned)?|touch(?:ed)?|ทดสอบ|เทสต์|เทส|สแกน|แตะต้อง|แตะ|ยุ่ง))[\s.)\]*_|:]*$`

const (
	labelWords = `(?:targets?|scope|เป้าหมาย|ขอบเขต)`
	labelRest  = `[\s:：=–>*_|"'()\[\]<` + "`" + `•-]|\d{1,3}[.)]\s|` +
		`\b(?:urls?|hosts?|domains?|sites?|websites?|web|app|application|system|is|are|list|the|at|of|this|test|only|targets?|production|staging)\b|` +
		`หลัก|จริง|ของงาน|การทดสอบ|ที่ทดสอบ|ในการทดสอบ|คือ|ได้แก่|เป็น|เว็บไซต์|เว็บ|ระบบ|โดเมน|แอป|นี้|ที่|https?`
)

var (
	reNt = regexp.MustCompile("(?i)n(?:['’‘`´ʼ′])$")
	// reGlued matches what may stand right behind a name without a space.
	reGlued = regexp.MustCompile(`([A-Za-z0-9/])([\p{Thai}\p{Han}，。；：！？（）「」]|,http)`)
	reQuote = regexp.MustCompile("[\\[\\]()<>|`]|\\*\\*")
	// reHarmless matches words behind the only host that say how to test it.
	reHarmless = regexp.MustCompile(`(?i)^(?:/[^\s,()]*)?[ ,(–-]*(?:without (?:any |valid )?(?:login|credentials?|authentication|an account)|(?:with |has )?no rate[ -]limit(?:s|ing)?)\b`)
	reScheme   = regexp.MustCompile(`(?i)https?://`)
	reHost     = regexp.MustCompile(`^[a-z0-9.:-]+$`)
	// reLabel matches text that ends by labelling the host after it. The label
	// starts a line, a sentence or a part of one, or follows another host.
	reLabel = regexp.MustCompile(`(?i)(?:^|[\n.;,:!?()|\]>])[\s#>*_|{"'•–-]*(?:\d{1,3}[.)]\s*)?` +
		`(?:(?:the|our|my|main|primary|real|actual|only|in|and|but|then|allowed|authori[sz]ed|แต่|และ|ให้|โดย|ส่วน)[\s-]+|แต่|และ|โดย|ระบบ|เว็บไซต์|เว็บ|โดเมน)*` +
		labelWords + `(?:` + labelRest + `)*$`)
	// reWeakLabel matches a label anywhere, also with a description after its
	// colon: "Target: the shop (https://". It does not outweigh an exclusion.
	reWeakLabel = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{M}]|ข้อมูล)` + labelWords + `(?:(?:` + labelRest + `)*|` +
		`[^\n.;!?]*[:：=][^\n.;!?]*(?:\n[\s*•>-]*(?:url|link|เว็บไซต์|เว็บ)\s*[:：][\s*]*)?)$`)
	// reExcludedAfter matches what excludes the host in front of it, and not a
	// restriction on an action: "example.com, no denial of service".
	reExcludedAfter = regexp.MustCompile(`(?i)^[ \t"'\])*_|:` + "`" + `–—-]*(?:(?:is|are|was|must|should|may|can|has|which)\s+(?:not|never|no)\b|\(\s*(?:not?|never|do\s+not|don['’]?t|ไม่|ห้าม|อย่า)[^.:()\n]*\)|` +
		`(?:[(\[]\s*)?(?:(?:is|are|which|that)\s+(?:(?:both|all)\s+)?|อยู่|เป็น)?(?:excluded|out[\s-]+of|off[\s-]limits|oos\b|cancel|forbidden|prohibited|นอก|ไม่อยู่ใน(?:ขอบเขต|เป้าหมาย)|ต้องห้าม|ไม่ใช่เป้าหมาย)|` +
		`(?:[(\[]\s*)?(?:not\s+in\s+scope|excluding\s*[:：])|` +
		`(?:[(\[]\s*)?(?:ให้ข้าม|(?:do\s+not|don['’]?t|never|no|ห้าม|อย่า|ไม่ต้อง|ไม่ให้)\s*(?:test(?:ing)?|scan(?:ning|s)?|touch|access|visit|attack|ทดสอบ|สแกน|แตะต้อง|แตะ|ยุ่ง|เข้า|โจมตี|เจาะ|ยิง))\s*(?:$|[\n.,:：;)\]]))`)
	// reTiedAfter matches an English exclusion that is tied to the host in front of it
	// by nothing but signs and these words: "docs.example.org ถือว่า out of scope",
	// "docs.example.org: exclude". Any other word begins a new subject, as in
	// "shop.example.com ระบบชำระเงิน out of scope". Group 1 are the words, group 2 is an
	// "exclude", which can also have an object behind it.
	reTiedAfter = regexp.MustCompile(`(?i)^[ \t"'\])*_|:：(\[=>` + "`" + `–—-]*((?:(?:ถือว่า|ถือเป็น|นับเป็น|เป็น|อยู่|ให้|ขอ|ต้อง|ถูก|โดน|จะ|(?:อัน|ตัว|ระบบ|โดเมน|เว็บ|เครื่อง)?นี้|นั้น|是|属于|被|视为|算)[ \t]*)*)` +
		`(?:\b(exclude)\b|\b(?:excluded|out[ -]of[ -]scope|oos|off[ -]limits|not[ ]in[ ]scope)\b|(?:ไม่(?:ได้)?(?:อยู่|รวม)ใน|นอก)\s*(?:scope|target|สโคป|ขอบเขต|เป้าหมาย))`)
	// reNoObject matches what may stand behind an "exclude" without an object.
	reNoObject = regexp.MustCompile(`(?i)^[ \t]*(?:$|[\r\n.,;!?)\]|。；，]|ออก|แล้ว|ด้วย|ไป|ไว้|เลย|เพราะ|เนื่องจาก|แต่|ครับ|ค่ะ|นะ|(?:and|but|then|test|because|since|please)\b|(?:ให้)?ทดสอบ(?:เว็บ|เฉพาะ)?\s*$)`)
	// reNamesExcluded matches a line end that names the hosts below it as excluded:
	// "โดเมนที่ out of scope", "รายการที่ให้ exclude".
	reNamesExcluded = regexp.MustCompile(`(?i)ที่\s*(?:(?:ถือว่า|ถือเป็น|เป็น|อยู่|ให้|ขอ|ต้อง|ถูก)\s*)*(?:\b(?:exclude[ds]?|out[ -]of[ -]scope)|นอก\s*(?:ขอบเขต|scope)|ไม่อยู่ใน\s*(?:scope|ขอบเขต))[\s)\]*_]*$`)
	// reHeads matches the text between an exclusion and the host it is the heading of.
	reHeads  = regexp.MustCompile(`(?i)^[^\n]*(?:[:：]|ดังนี้|ต่อไปนี้)[ \t]*\r?\n[\s*•>-]*(?:\d{1,3}[.)]\s*)?$`)
	reListed = regexp.MustCompile(`(?i)^(?:[\s,&/+|"'“”‘’<>()\[\]*` + "`" + `•–-]|\d{1,3}[.)]|\band\b|\bor\b|และ|หรือ|กับ)*$`)
	// reListedBefore matches what joins two names of one list on one line. It is
	// narrower than reListed: "shop.example.com (docs.example.org and
	// mail.example.org are out of scope)" is no list of three.
	reListedBefore = regexp.MustCompile(`(?i)^[ \t"'“”‘’)>\]*` + "`" + `]*(?:[,&/+]|\band\b|\bor\b|และ|หรือ|กับ)(?:[ \t,&/+"'“”‘’<>()\[\]*` + "`" + `]|\band\b|\bor\b|และ|หรือ|กับ)*$`)
	// reNamesTarget matches the part of a sentence before a host that gives the
	// host as the target: "Test shop.example.com, docs.example.org and
	// mail.example.org are out of scope". "Testing" and "การทดสอบ" do not.
	reNamesTarget = regexp.MustCompile(`(?i)\b(?:test|pentest|pen-test|scan|assess|audit|check|attack|hack|exploit|examine|review|focus|start|find|capture|(?:is|runs?|lives|hosted|located|found)\s+(?:at|on|under))\b|` +
		`\b(?:urls?|links?|websites?|sites?|apps?|web)\s*[:：]|(?:เว็บไซต์|เว็บ|ระบบ|แอป)\s*[:：]|` +
		`(?:^|ต้องการ|[^ร]|[^า]ร|[^ก]าร)(?:ทดสอบ|สแกน|ตรวจสอบ|เจาะ|โจมตี)`)
	// reNounTest matches where a word of reNamesTarget is part of a name: "the test site".
	reNounTest = regexp.MustCompile(`(?i)\b(?:the|our|your|their|these|those|all|both|other|old)\s+(?:test|pentest|pen-test|scan|audit|review)\b|(?:เว็บไซต์|เว็บ|ระบบ|แอป|เครื่อง|โดเมน)(?:ที่ใช้|สำหรับ)?ทดสอบ`)
	// reManyNames matches words that name all hosts of the list behind them, so that
	// "Web: a.example.com and b.example.com are out of scope" is about both.
	reManyNames = regexp.MustCompile(`(?i)(?:\b(?:web|urls|links|websites|sites|apps)|เว็บไซต์|เว็บ|ระบบ|แอป)\s*[:：]\W*$|` +
		`\b(?:test|scan|audit|review)\s+(?:[a-z]+\s+)?(?:sites|websites|systems|hosts|servers|domains|machines|environments|apps|applications|urls)\W*$`)
	reColonBefore = regexp.MustCompile(`[:：][^\p{L}\p{N}\n]*$`)
	// reOneAfter and reBothAfter tell whether "a.example.com and b.example.com" goes on
	// with something about one or about both.
	reOneAfter  = regexp.MustCompile(`(?i)^[^\p{L}\n]*(?:is|was|has)\b|^\s*[(\[]`)
	reBothAfter = regexp.MustCompile(`(?i)^[^\p{L}\n]*(?:are|were|both|all)\b`)
	// reAreBelow matches the last line of "- a.example.com\n- b.example.com\nare out of scope".
	reAreBelow = regexp.MustCompile(`(?i)^[ \t]*\r?\n[ \t]*(?:(?:are|were)\s+(?:(?:both|all)\s+)?(?:excluded|out\s+of\s+scope|off[\s-]limits)\b|(?:ทั้งหมด)?อยู่นอก)`)
	// reLabelBehind matches a label that speaks of the host in front of it.
	reLabelBehind = regexp.MustCompile(`(?i)(?:\b(?:in|within)\s+scope|\b(?:is|are)\s[^.;:]*\b(?:targets?|scope)|(?:ใน|เป็น|คือ)(?:ขอบเขต|เป้าหมาย))[\s.,)*|]*$`)
	// reItem is reBullet without markup such as "**Target:**", and with table rows.
	reItem    = regexp.MustCompile(`^\s*(?:[•–|-]|\*[^*]|\d{1,3}[.)]\s)`)
	reButTurn = regexp.MustCompile(`(?i)\bbut\b|แล้ว|แต่`)
	// reIsExcluded matches a line that goes on behind a host with nothing but its
	// exclusion. "shop.example.com, payment is out of scope" has a subject of its own.
	reIsExcluded = regexp.MustCompile(`(?i)^[^\p{L}\p{M}\p{N}\n]*(?:(?:is|are|was|must|should|to|be|ถือว่า|ถือเป็น|นับเป็น|เป็น|อยู่|ให้|ขอ|ต้อง|ถูก|โดน|จะ|นี้|นั้น|ที่|ซึ่ง|(?:ชื่อ)?โดเมน|โฮสต์|เว็บไซต์|เว็บ|ระบบ(?:เก่า)?)[^\p{L}\p{M}\p{N}\n]*)*` + excludedEnd)
	// reEndsExcluded matches a line that ends that way, whatever its subject is.
	reEndsExcluded = regexp.MustCompile(`(?i)` + excludedEnd)
	// rePartEnd ends what a line says about the host in front of it.
	rePartEnd   = regexp.MustCompile(`[;!?,)]|\.\s|(?:ให้|แล้ว)(?:ทดสอบ|เทส)`)
	reLabelWord = regexp.MustCompile(`(?i)` + labelWords + `|ต้องทดสอบ`)
	reNote      = regexp.MustCompile(`^[ \t]*(?:\([^()\n]*\)|,)`)
	reOnlyOne   = regexp.MustCompile(`(?i)^[^\p{L}\n(\[]*(?:is|was|has)\b`)
	reLineEnd   = regexp.MustCompile(`^/?[ \t.]*(?:\r?\n|$)`)
	reBullet    = regexp.MustCompile(`^\s*(?:[*•–-]|\d{1,3}[.)])`)
	// reScopeColon matches an exclusion with a colon behind a host. What follows is a
	// list of its own, "Test shop.example.com (out of scope: docs.example.org)", or
	// the reason why that host is excluded, "docs.example.org (out of scope: vendor)".
	reScopeColon = regexp.MustCompile(`(?i)^[ \t(\[:–-]*(?:excluded|excluding|out[ -]of[ -]scope|not[ ]in[ ]scope|oos|off[ -]limits|(?:อยู่)?นอกขอบเขต|(?:อยู่)?นอกเป้าหมาย|ไม่อยู่ใน(?:ขอบเขต|เป้าหมาย)|ให้ข้าม|` +
		`(?:do\s+not|don['’]?t|never|no|ห้าม|อย่า|ไม่ต้อง|ไม่ให้)\s*(?:test(?:ing)?|scan(?:ning|s)?|touch|access|visit|attack|ทดสอบ|สแกน|แตะต้อง|แตะ|ยุ่ง|เข้า|โจมตี|เจาะ|ยิง))[ \t]*[:：]`)
	// reNameEnds matches what may stand behind a host of a list: "out of scope:
	// vendor.example.net owns it" is no list.
	reNameEnds = regexp.MustCompile(`(?i)^[ \t"'“”‘’*` + "`" + `]*(?:$|[\r\n,.;&/+)\]|]|(?:and|or)\b|และ|หรือ|กับ)`)
	// reGoesOn matches a line that ends, or a next one that starts, inside a list.
	reGoesOn = regexp.MustCompile(`(?i)(?:[,&/+]|\b(?:and|or)\b|และ|หรือ|กับ)[ \t]*\r?\n|\n\s*(?:&|(?:and|or)\b|และ|หรือ|กับ)`)
)

// labelledTarget returns the host that an explicit label names as the target,
// and what the text excludes. It looks for hosts too, whatever they look like.
func labelledTarget(text string, hosts []string) (target *targetCandidate, excluded *exclusions) {
	text = reScheme.ReplaceAllStringFunc(text, strings.ToLower)
	text = reGlued.ReplaceAllString(reQuote.ReplaceAllString(text, " $0 "), "$1 $2")
	type reading struct {
		gap        string // the text since the mention before
		out, after bool   // the text before it, or behind it, excludes it
		tied       bool   // after comes from excludedTied
		notUsed    bool   // it is in a list of what not to use
		fromList   bool   // after comes from a later name of its list
		labels     bool   // a label or a verb names it as the target
		colon      bool   // a colon stands before it: "Target: ", "Website: "
		many       bool   // the words before it name the hosts behind it too
		above      bool   // the line below the list excludes it
		bullet     bool   // it starts a line with a bullet
		wildcard   bool   // "*." stands before it
	}
	mentions := hostMentions(text, hosts)
	read := make([]reading, len(mentions))
	type label struct {
		targetCandidate
		at     int  // the mention
		strong bool // reLabel, not reWeakLabel
	}
	var labelled []label
	var heading, last bool      // the heading above, and the host before, exclude
	strictFrom := len(mentions) // from this mention on only an explicit label names the target
	var notUsed bool            // the heading above says not to use
	var bullets bool            // the lines below the heading start with bullets
	prevEnd, candidateEnd := 0, 0
	// goesOn reports a gap that does not end the list of names before it. A new
	// bullet and a blank line end it, unless a comma or an "and" joins the next name;
	// a bare name right below may still belong to it, but not below a page.
	goesOn := func(gap string) bool {
		if !reListed.MatchString(gap) {
			return false
		}
		_, below, more := strings.Cut(gap, "\n")
		return !more || reGoesOn.MatchString(gap) || !strings.Contains(below, "\n") && !reBullet.MatchString(below)
	}
	for i, m := range mentions {
		gap := text[prevEnd:m.start]
		line := gap[strings.LastIndexByte(gap, '\n')+1:]
		above := gap[:len(gap)-len(line)]
		if prevEnd > 0 { // the end of the line of the host before
			var tail string
			tail, above, _ = strings.Cut(above, "\n")
			tail = strings.TrimSpace(tail)
			// "Target: shop.example.com โดเมนที่ out of scope\n- docs.example.org"
			title := !read[i-1].out && !read[i-1].after && reNamesExcluded.MatchString(tail)
			if (strings.HasSuffix(tail, ":") || title) && strings.TrimSpace(above) == "" {
				above = tail[lastClause(tail):] // "Test shop.example.com. Out of scope:"
			}
		}
		prevEnd = m.end
		if above = strings.TrimSpace(above); above != "" {
			title := above[strings.LastIndexByte(above, '\n')+1:]
			heading, bullets, notUsed = hasSign(title, hardSigns), reBullet.MatchString(line), reNotUsedList.MatchString(strings.Trim(title, " *_[]"))
		} else if i > 0 && len(line) < len(gap) && !reBullet.MatchString(line) &&
			(namesTarget(line) || bullets && strings.Count(gap, "\n") > 1) || strings.Contains(gap, goalMark) {
			heading = false // a request, a blank line below bullets, or the goal ends the lines below a heading
		}
		r := &read[i]
		r.bullet = len(line) < len(gap) && reBullet.MatchString(line)
		r.gap, r.wildcard = strings.CutSuffix(gap, "*.")
		listed := last && goesOn(r.gap) && (mentions[i-1].page == nil || !strings.Contains(gap, "\n") || reGoesOn.MatchString(gap))
		below := heading && len(line) < len(gap)
		r.out = hasSign(line[lastClause(line):], hardSigns) || below || listed
		r.notUsed = reNotUsedList.MatchString(r.gap) || below && notUsed || listed && read[i-1].notUsed
		rest := firstBytes(text[m.end:])
		r.above = reAreBelow.MatchString(rest)
		if loc := reExcludedAfter.FindStringIndex(rest); loc != nil {
			r.after = true
			if colon := reScopeColon.FindString(rest); colon != "" && i+1 < len(mentions) {
				// It is about the next names only when they follow at once and the text names
				// this host as the target. In doubt it is about this host.
				next := mentions[i+1]
				between := strings.TrimSuffix(text[min(m.end+len(colon), next.start):next.start], "*.")
				named := namesTarget(line[lastClause(line):]) || reLabel.MatchString(line)
				r.after = !(named && reListed.MatchString(between) && reNameEnds.MatchString(firstBytes(text[next.end:])))
			}
		} else {
			next := len(text)
			if i+1 < len(mentions) {
				next = mentions[i+1].start
			}
			r.tied = excludedTied(rest, text[m.end:next], next < len(text))
			r.after = r.tied
		}
		r.after = r.after || r.above
		if c := m.candidate; c != nil {
			before := text[min(candidateEnd, m.start):m.start]
			before = strings.ToValidUTF8(before[max(0, len(before)-200):], " ")
			candidateEnd = m.candidateEnd
			own := before
			if i > 0 {
				own = ownLabel(before)
			}
			// Behind a host that is tied to an exclusion only an explicit label names the
			// target: the "scope" of "out of scope" does not.
			if r.tied {
				strictFrom = min(strictFrom, i)
			}
			if !r.after && reHost.MatchString(c.host) && (reLabel.MatchString(own) || !r.out && reWeakLabel.MatchString(own)) {
				labelled = append(labelled, label{*c, i, reLabel.MatchString(own)})
				r.labels, r.out, heading = true, false, false
			} else if !r.after && !r.out && own != before && reHost.MatchString(c.host) && reWeakLabel.MatchString(before) &&
				(namesTarget(line) || reLineEnd.MatchString(rest)) {
				// "docs.example.org is out of scope\nTest shop.example.com"
				labelled = append(labelled, label{*c, i, false})
			}
		}
		candidateEnd = max(candidateEnd, m.candidateEnd)
		r.labels = r.labels || namesTarget(line[lastClause(line):])
		r.colon, r.many = reColonBefore.MatchString(line), reManyNames.MatchString(line[lastClause(line):])
		last = r.out || r.after
	}
	// "a.example.com and b.example.com are out of scope"
	lastAt := make(map[string]int, len(mentions))
	for i, m := range mentions {
		lastAt[m.names[0]] = i
	}
	for i := len(mentions) - 2; i >= 0; i-- {
		r, next := &read[i], read[i+1]
		if next.above && next.bullet && !r.labels && !r.out && !r.after && strings.Count(next.gap, "\n") == 1 && reListed.MatchString(next.gap) {
			r.after, r.above = true, true
			continue
		}
		if !next.after || r.out || r.after || !reListedBefore.MatchString(next.gap) {
			continue
		}
		if next.tied && lastAt[mentions[i].names[0]] > i+1 {
			continue // "a.example.com and b.example.com - exclude; target a.example.com"
		}
		behind, and := firstBytes(text[mentions[i+1].end:]), reConjunction.MatchString(next.gap)
		switch {
		case !r.labels:
			r.after = next.fromList || and || rePluralAfter.MatchString(behind)
		case r.many: // "Web: a.example.com, b.example.com and c.example.com are out of scope"
			r.after = next.fromList || (and || !strings.Contains(next.gap, "\n")) && !reOneAfter.MatchString(behind)
		case r.colon: // "Website: a.example.com and b.example.com are out of scope"
			r.after = !next.fromList && and && !reOneAfter.MatchString(behind)
		default: // "Test a.example.com and b.example.com are out of scope"
			r.after = !next.fromList && and && reBothAfter.MatchString(behind)
		}
		r.fromList = r.after
		if r.tied = r.after && next.tied; r.tied && r.labels {
			strictFrom = min(strictFrom, i)
		}
	}

	excluded = newExclusions()
	guardExcluded(text, mentions, excluded.guarded)
	for i, m := range mentions {
		r := read[i]
		if r.labels && !r.out && !r.after {
			for _, name := range m.names {
				excluded.named[name] = true
			}
		}
		switch {
		case !r.out && !r.after:
			for _, name := range m.names {
				excluded.spoken[name] = true
			}
			continue
		case m.last.IsValid():
			excluded.nets = append(excluded.nets, excludedNet{m.first, m.last, reOthers.MatchString(r.gap)})
		case m.page != nil:
			for _, name := range m.names {
				excluded.pages[name] = append(excluded.pages[name], excludedPage{m.page, r.notUsed || reNotUsed.MatchString(r.gap)})
			}
		}
		if m.partial || m.page != nil && !r.out {
			continue
		}
		set := excluded.names
		if r.wildcard || m.wildcard {
			set = excluded.parents
		}
		for _, name := range m.names {
			set[name] = true
		}
	}
	if i := slices.IndexFunc(labelled, func(c label) bool { return !excluded.host(c.host) && (c.strong || c.at < strictFrom) }); i >= 0 {
		target = &labelled[i].targetCandidate
	}
	return target, excluded
}

// guardExcluded is the last guard of the root. It does not follow sentences, only
// where a host stands. A host is guarded when an exclusion stands in front of it in
// its part of the line, or is tied to it from behind, also through a list of names,
// or when the line above its list excludes. A label right before the host, or above
// its list, places it as a target; then only an exclusion that is tied to it counts.
// "Target: a.example.com - out of scope" with a list below excludes the one or the
// other, so both are guarded. A guarded host is never the root, whatever else the
// text says about it.
func guardExcluded(text string, mentions []hostMention, guarded map[string]bool) {
	guard := func(names []string) {
		for _, name := range names {
			if strings.ContainsAny(name, ".:") { // a bare word is also part of other sentences
				guarded[name] = true
			}
		}
	}
	type textLine struct {
		form              byte // 'b' starts with a bullet, 'h' with a host, 0 is anything else
		out, label, colon bool // it excludes or labels the list below it, it ends with a colon
	}
	var above, title textLine  // the line before, and the one above the list
	var either, named []string // hosts of the line before that its exclusion or the list can mean
	var orTitle []string       // either of the line above the list
	var placed string          // the last host with a label or a verb of its own
	var doubt []string         // such hosts of a line that goes on with excluded ones
	blank, next := false, 0
	for start := 0; start < len(text); {
		end := len(text)
		if i := strings.IndexByte(text[start:], '\n'); i >= 0 {
			end = start + i + 1
		}
		first := next
		for next < len(mentions) && mentions[next].start < end {
			next++
		}
		here := mentions[first:next]
		if strings.Contains(text[start:end], goalMark) { // the goal starts, below the description
			above, title = textLine{}, textLine{}
		}
		if strings.TrimSpace(text[start:end]) == "" {
			blank, start = true, end
			continue
		}
		// parts are the texts around the hosts.
		parts, at := make([]string, 0, len(here)+1), start
		for _, m := range here {
			parts = append(parts, text[min(at, m.start):m.start])
			at = min(max(at, m.end), end)
		}
		parts = append(parts, text[at:end])
		last := parts[len(here)]
		line := textLine{colon: strings.HasSuffix(strings.TrimRight(last, " \t\r\n*_]"), ":")}
		switch {
		case len(here) == 0 && line.colon:
		case reItem.MatchString(text[start:end]):
			line.form = 'b'
		case len(here) > 0 && !strings.ContainsFunc(parts[0], unicode.IsLetter):
			line.form = 'h'
		}
		isTitle := line.form != 0 && line.form != above.form && (!blank || above.colon || line.form == 'b')
		if isTitle {
			title, orTitle = above, either
		} else if line.form == 0 || line.form != above.form {
			title = textLine{}
		}
		if !isTitle || len(here) == 0 {
			guard(named) // it is no heading
		}
		either, named = nil, nil

		// From the end of the line: is host k excluded from behind?
		listed := title.label || reWeakLabel.MatchString(parts[0])
		// tied means directly, behind also through the hosts that follow.
		tied, behind := make([]bool, len(here)), make([]bool, len(here))
		for k := len(here) - 1; k >= 0; k-- {
			gap := parts[k+1]
			tied[k] = excludes(gap, k+1 == len(here))
			if note := reNote.FindString(gap); !tied[k] && !line.colon {
				tied[k] = excludes(gap[len(note):], k+1 == len(here)) // "docs.example.org (the old site) is out of scope"
			}
			behind[k] = tied[k] || k+1 < len(here) && behind[k+1] && (listed && reListed.MatchString(gap) && !strings.Contains(gap, "(") || reListedBefore.MatchString(gap)) && !reOnlyOne.MatchString(parts[k+2])
		}
		out, label, direct := false, title.label, false
		for k, m := range here {
			before := parts[k]
			if k == 0 {
				before = before[len(reItem.FindString(before)):]
			}
			if i := lastClause(before); i > 0 {
				before, out, label, direct = before[i:], false, false, false
			}
			if i := reButTurn.FindAllStringIndex(before, -1); i != nil {
				before, out = before[i[len(i)-1][1]:], false // "do not test docs.example.org but test shop.example.com"
			}
			sign := hasSign(before, hardSigns)
			if reLabel.MatchString("\n"+before) || reWeakLabel.MatchString(before) {
				out, label, direct = false, !sign, true
			} else if !out && !sign && namesTarget(before) {
				label, direct = true, true
			}
			if out = out || sign; out {
				label = false
			}
			if !out && !title.out && k == 0 && strings.HasPrefix(text[m.start:], "http") {
				label, direct = true, true
			}
			gap := parts[k+1]
			single := k == len(here)-1
			switch {
			case m.page != nil || strings.HasSuffix(before, "*."):
			case label && single && tied[k] && (line.colon || reNamesExcluded.MatchString(strings.TrimRight(gap, " \t\r\n"))):
				named = m.names // "the domains that are out of scope", if a list is below
			case label && !tied[k] && direct && behind[k]:
				doubt = append(doubt, m.names...)
			case label && !tied[k] && !behind[k]:
				if direct && len(m.names) > 0 && !slices.Contains(doubt, m.names[0]) {
					placed = m.names[0]
				}
			case out || behind[k] || single && !line.colon && reEndsExcluded.MatchString(gap):
				guard(m.names)
			case title.out:
				guard(m.names)
				if !title.colon {
					guard(orTitle)
				}
			}
			if label && (single || behind[k]) {
				line.out = line.out || behind[k] || hasSign(gap, hardSigns)
				if behind[k] && named == nil {
					either = append(either, m.names...)
				}
			}
		}
		if i := lastClause(last); len(here) == 0 || line.colon && (i > 0 || !line.out) {
			if i > 0 {
				either = nil
			}
			line.out = hasSign(last[i:], hardSigns) || len(here) > 0 && i == 0 && out
			line.label = !line.out && reLabelWord.MatchString(last)
		}
		above, blank, start = line, false, end
	}
	guard(named)
	if placed != "" && !slices.Contains(doubt, placed) {
		guard(doubt) // the target stands elsewhere
	}
}

// excludes reports whether gap, the text behind a host, says nothing about it but that
// it is excluded. A next host on the line can be what the words are about, unless they
// end before it.
func excludes(gap string, last bool) bool {
	if i := rePartEnd.FindStringIndex(gap); i != nil {
		return reIsExcluded.MatchString(gap[:i[0]])
	}
	return last && reIsExcluded.MatchString(gap)
}

// excludedTied reports whether rest, the text behind a host, excludes that host with
// an English word that is tied to it (see reTiedAfter). between ends at the next host,
// if there is one.
func excludedTied(rest, between string, more bool) bool {
	m := reTiedAfter.FindStringSubmatchIndex(rest)
	if m == nil {
		return false
	}
	behind := between[min(m[1], len(between)):]
	if more && reHeads.MatchString(behind) {
		return false // "shop.example.com ถือว่า out of scope ดังนี้:\n- docs.example.org"
	}
	if m[4] >= 0 {
		return reNoObject.MatchString(behind) && !(more && strings.Trim(behind, " \t") == "")
	}
	// "shop.example.com ให้ out of scope docs.example.org"
	return !(more && strings.TrimSpace(rest[m[2]:m[3]]) == "ให้" && strings.Trim(strings.Replace(behind, "คือ", "", 1), " \t:") == "")
}

// ownLabel drops from the text before a host the end of the line of the host
// before when its label is about that host: "docs.example.org is out of scope" and
// "shop.example.com is in scope" label nothing on the next line.
func ownLabel(before string) string {
	tail, next, more := strings.Cut(before, "\n")
	if !more || !hasSign(tail[lastClause(tail):], hardSigns) && !reLabelBehind.MatchString(tail) {
		return before
	}
	return "\n" + next
}

// namesTarget reports whether the text before a host asks to test it.
func namesTarget(text string) bool {
	return reNamesTarget.MatchString(reNounTest.ReplaceAllString(text, " "))
}

// lastClause returns where the last part of a line starts.
func lastClause(line string) int {
	at := strings.LastIndexAny(line, ";!?") + 1
	return max(at, strings.LastIndex(line, ". ")+1)
}
