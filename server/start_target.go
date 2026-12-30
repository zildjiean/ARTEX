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
		if !excluded.rule(r) {
			return r.seed
		}
	}
	if target == nil {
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
	// reMixedAfter matches an English exclusion that Thai or Chinese words, a colon or
	// a dash join to the host in front of it: "docs.example.org ถือว่า out of scope",
	// "docs.example.org: exclude". Group 1 is what joins them, group 2 a bare
	// "exclude", which can also have an object of its own.
	reMixedAfter = regexp.MustCompile(`(?i)^([^\p{Latin}\p{N}\n.;,!?。；，]*?)(?:\b(exclude)\b|\b(?:excluded|out[ -]of[ -]scope|oos|off[ -]limits|not\s+in\s+scope)\b|ไม่อยู่ใน\s*(?:scope|target)\b)`)
	// reJoins matches words that join an exclusion to the host before it.
	// reNewSubject matches those that begin something else, or negate the exclusion.
	reJoins      = regexp.MustCompile(`[\p{Thai}\p{Han}:：(–—-]`)
	reNewSubject = regexp.MustCompile(`แต่|และ|โดย|ส่วน|ยกเว้น|กับ|หรือ|รายการ|สิ่ง|สำหรับ|พร้อม|(?:ไม่|ไม่มี|ไม่ต้อง|ไม่ได้|อย่า|ห้าม|不|不要|别|勿|没有|但|和|或)\s*$`)
	// reNoObject matches what follows an "exclude" without an object.
	reNoObject = regexp.MustCompile(`(?i)^(?:\s*(?:$|[\n.,;!?)\]。；，]|ออก|ด้วย|ทดสอบ|แล้ว|ไป|ไว้|เลย|เพราะ|เนื่องจาก|จาก|และ|แต่|ครับ|ค่ะ|เป้าหมาย|ขอบเขต|掉|因|测试|測試)|\s+(?:and|but|then|test|because|since|from|please)\b)`)
	// reIs matches a word that ties the exclusion to the host before it.
	// reIntroduces and reNames match the text between an exclusion and the host it is
	// about: ": the host ", " คือ ".
	reIs         = regexp.MustCompile(`ถือว่า|เป็น|อยู่|是|属于`)
	reNames      = regexp.MustCompile(`[:：]|คือ|ได้แก่`)
	reIntroduces = regexp.MustCompile(`(?i)^(?:[\s:：*•"'“‘–-]|\b(?:the|hosts?|domains?|sites?|urls?)\b|โดเมน|เว็บไซต์|เว็บ|โฮสต์|ระบบ|คือ|ทั้ง|ได้แก่|域名|网站|主机)*$`)
	reListed     = regexp.MustCompile(`(?i)^(?:[\s,&/+|"'“”‘’<>()\[\]*` + "`" + `•–-]|\d{1,3}[.)]|\band\b|\bor\b|และ|หรือ|กับ)*$`)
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
	reLineEnd     = regexp.MustCompile(`^/?[ \t.]*(?:\r?\n|$)`)
	reBullet      = regexp.MustCompile(`^\s*(?:[*•–-]|\d{1,3}[.)])`)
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
		fromList   bool   // after comes from a later name of its list
		labels     bool   // a label or a verb names it as the target
		colon      bool   // a colon stands before it: "Target: ", "Website: "
		notUsed    bool   // it is in a list of what not to use
		many       bool   // the words before it name the hosts behind it too
		mixed      bool   // after comes from excludedInMixedText
		above      bool   // the line below the list excludes it
		bullet     bool   // it starts a line with a bullet
		wildcard   bool   // "*." stands before it
	}
	mentions := hostMentions(text, hosts)
	read := make([]reading, len(mentions))
	var labelled []targetCandidate
	var heading, last bool // the heading above, and the host before, exclude
	var notUsed bool       // the heading above says not to use
	var bullets bool       // the lines below the heading start with bullets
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
			if tail = strings.TrimSpace(tail); strings.HasSuffix(tail, ":") && strings.TrimSpace(above) == "" {
				above = tail[lastClause(tail):] // "Test shop.example.com. Out of scope:"
			}
		}
		prevEnd = m.end
		if above = strings.TrimSpace(above); above != "" {
			title := above[strings.LastIndexByte(above, '\n')+1:]
			heading, bullets, notUsed = hasSign(title, hardSigns), reBullet.MatchString(line), reNotUsed.MatchString(title)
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
		r.notUsed = reNotUsed.MatchString(r.gap) || below && notUsed || listed && read[i-1].notUsed
		rest := text[m.end:min(m.end+200, len(text))]
		r.above = reAreBelow.MatchString(rest)
		if loc := reExcludedAfter.FindStringIndex(rest); loc != nil {
			r.after = true
			if colon := reScopeColon.FindString(rest); colon != "" && i+1 < len(mentions) {
				// It is about the next names only when they follow at once and the text names
				// this host as the target. In doubt it is about this host.
				next := mentions[i+1]
				between := strings.TrimSuffix(text[min(m.end+len(colon), next.start):next.start], "*.")
				named := namesTarget(line[lastClause(line):]) || reLabel.MatchString(line)
				r.after = !(named && reListed.MatchString(between) && reNameEnds.MatchString(text[next.end:]))
			}
		} else {
			between := rest
			if i+1 < len(mentions) {
				between = text[m.end:mentions[i+1].start]
			}
			r.after = excludedInMixedText(rest, between)
			r.mixed = r.after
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
			if !r.after && reHost.MatchString(c.host) && (reLabel.MatchString(own) || !r.out && reWeakLabel.MatchString(own)) {
				labelled = append(labelled, *c)
				r.labels, r.out, heading = true, false, false
			} else if !r.after && !r.out && own != before && reHost.MatchString(c.host) && reWeakLabel.MatchString(before) &&
				(namesTarget(line) || reLineEnd.MatchString(rest)) {
				// "docs.example.org is out of scope\nTest shop.example.com"
				labelled = append(labelled, *c)
			}
		}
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
		if next.mixed && lastAt[mentions[i].names[0]] > i+1 {
			continue // "a.example.com and b.example.com - exclude; target a.example.com"
		}
		behind, and := text[mentions[i+1].end:], reConjunction.MatchString(next.gap)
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
	}

	excluded = newExclusions()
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
				excluded.pages[name] = append(excluded.pages[name], excludedPage{m.page, r.notUsed})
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
	if i := slices.IndexFunc(labelled, func(c targetCandidate) bool { return !excluded.host(c.host) }); i >= 0 {
		target = &labelled[i]
	}
	return target, excluded
}

// excludedInMixedText reports whether rest, the text behind a host, excludes it with
// an English word behind Thai or Chinese ones or a colon. between ends at the next
// host: "ส่วนที่ out of scope: docs.example.org" is about that one.
func excludedInMixedText(rest, between string) bool {
	m := reMixedAfter.FindStringSubmatchIndex(rest)
	if m == nil || !reJoins.MatchString(rest[:m[1]]) || reNewSubject.MatchString(rest[:m[3]]) {
		return false
	}
	if m[4] >= 0 {
		return reNoObject.MatchString(rest[m[1]:])
	}
	// "ให้ out of scope docs.example.org", ": docs.example.org", " คือ docs.example.org"
	behind := between[min(m[1], len(between)):]
	about := behind != "" && len(between) < len(rest) && reIntroduces.MatchString(behind) && !strings.Contains(behind, "\n") && !reIs.MatchString(rest[:m[1]])
	return !about && !(reIntroduces.MatchString(behind) && reNames.MatchString(behind))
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
