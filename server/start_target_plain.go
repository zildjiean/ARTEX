package server

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// A target is taken by itself only from a text in one of three plain forms:
//
//  1. The text names one host, nothing else that looks like one (reUnread), and holds no sign
//     of a restriction for it.
//  2. One line is a target label and one host, or one host is the only entry below a
//     target label. Every other host of the text stands behind or below an exclusion
//     label, in a line that holds nothing else (an entry below such a label may have a
//     note), or in front of one, and no other text touches the target line.
//  3. The first line of the owner's long goals (reOwnGoal), word for word.
//
// The forms say what is known. Any other text, whatever its words mean, gives no target:
// the task waits and a person picks. So no list of refusals has to be complete.

const (
	lineStart = `(?i)^[\s\f#>*_|{\["'•–-]*(?:\d{1,3}[.)]\s*)?`
	// exclusionLabel says that the hosts behind or below it are out.
	exclusionLabel = `(?:out[\s-]+of[\s-]+scope|not\s+in\s+scope|off[\s-]limits|exclu(?:de|des|ded|ding|sions?)|except|(?:do\s+not|don['’]t)\s+(?:test|touch|scan|attack)|` +
		`นอกขอบเขต|นอกเป้าหมาย|ไม่อยู่ในขอบเขต|ยกเว้น|ไม่รวม|ห้ามทดสอบ|ห้ามแตะ|ไม่ต้องทดสอบ|范围外|不在范围内|排除|禁止测试|不要测试|不包括)(?:\s+(?:hosts?|systems?|assets?|targets?|domains?|sites?))?`
	ownHosts = hostMark + `+(?:(?:[\s,<>]|และ)*` + hostMark + `+)*`
)

var (
	rePlainLabel = regexp.MustCompile(lineStart + labelBefore + labelWords + `(?:` + labelRest + `)*$`)
	reOutLabel   = regexp.MustCompile(lineStart + exclusionLabel + `[\s*_]*[:：]?[\s*_"'<(\[` + "`" + `]*$`)
	reOutHeading = regexp.MustCompile(lineStart + exclusionLabel + `[\s*_]*[:：][\s*_]*$|(?i)^\s*#+[\s*_]*` + exclusionLabel + `[\s*_]*$`)
	// reOutBehind is the same behind the hosts of a line: "docs.example.org is out of scope".
	reOutBehind    = regexp.MustCompile(`(?i)^[\s*_|"'>)\],;:(–—-]*(?:(?:is|are|also|both|ถือว่า|ถือเป็น|อยู่|也)\s*)*` + exclusionLabel + `[\s*_|"'>)\].,;。，；]*$`)
	rePlainEntry   = regexp.MustCompile(`^[\s\f>*_|"'•–<(\[` + "`" + `-]*(?:\d{1,3}[.)]\s+)?[\s*_"'<(\[` + "`" + `]*$`)
	rePlainBetween = regexp.MustCompile(`(?i)^(?:[\s,;&|*_"'、，；` + "`" + `]|\band\b|และ|和)+$`)
	// reTestLead matches what leads to a host that is to be tested: "Test ", "ช่วยทดสอบเว็บ ".
	reTestLead   = regexp.MustCompile(`(?i)^[^\pL]*(?:(?:please|and|then|ช่วย|และ|请)\s*)*(?:` + testWords + `)(?:\s*(?:the\s+)?(?:site|website|web|host|server|app|เว็บไซต์|เว็บ|ระบบ|网站))?[\s:：*_]*$`)
	reHeading    = regexp.MustCompile(`^\s*(?:#|\*\*|\[)|[:：][\s*_\])]*$`)
	reListNumber = regexp.MustCompile(`^[\s*•–-]*\d{1,3}[.)]?\s*$`)
	rePlainEnd   = regexp.MustCompile(`^[\s*_|"'>)\].,;。，；` + "`" + `]*$`)
	// reUnread matches what looks like a host, but is not read as one: "ร้านค้า.ไทย", "localhost",
	// "juiceshop:3000", "shop[.]example[.]com", "ftp://...".
	reUnread = regexp.MustCompile(`(?i)\blocalhost\b|[a-z][a-z0-9-]*:(?:80|443|3000|5000|8000|8080|8081|8443|8888|9000)\b|[\[({]\s*(?:\.|dot)\s*[\])}]|\w\s?[．｡]\s?\w|[a-z0-9]\s?。[a-z0-9-]+\s?。[a-z]|` +
		`\w dot \w|[a-z][a-z0-9+]*://[^\s` + hostMark + `]|[\pL\pM\pN-]{3,}\.[\pL\pM]*[^\x00-\x7f][\pL\pM]+|\p{Han}\.\p{Han}|[Ａ-Ｚａ-ｚ]`)
	// reUnreadRange matches a range of hosts that is not read as one: "10.0.0.*", "10.0.0.x",
	// "10.0.0.[1-9]", "10.0.0.1 to 9", "10.0.0.0 255.255.255.0", "docs.example.*".
	reUnreadRange = regexp.MustCompile(`(?i)\d+\.\d+\.(?:\d+|[*x])\.\s?[*x\[{(]|\b(?:10|127|172|192)(?:(?:\.\d{1,3}){1,2}\.|(?:\.\d{1,3}){2})(?:[\s,;:，；：]|$)|\b(?:10/8\b|(?:10|172|192)(?:\.\d{1,3}){1,2}\.?/\d)|[\pL\pN` + hostMark + `-]\.\*`)
	// reOpenRange matches it behind an address: "10.0.0.1 to 9".
	reOpenRange = regexp.MustCompile(`(?i)^\s*(?:to|through|thru|until|ถึง|至|到|[-–—~～…]|\.{2,3})\s*\.?\d`)
	// reOwnGoal is the line "เป้าหมาย: <host> และทุก subdomain ของ <domain> (asset อื่นที่เจอ...)".
	// Group 1 holds the targets.
	reOwnGoal = regexp.MustCompile(`(?:^|[\n\f])[ \t]*เป้าหมาย:[\s<]*(?:TARGET URL เต็ม เช่น\s*)?(` + ownHosts + `)[\s>]*และทุก subdomain ของ[\s<]*` + ownHosts +
		`[\s>]*\(\s*(?:เฉพาะ host ที่ระบุใน Target และ subdomain;\s*)?asset อื่นที่เจอระหว่าง recon จดใน ledger ว่า out-of-scope ห้ามทดสอบ\s*\)`)
)

// unreadRange reports a range of hosts that is not read, and so may hold any of the hosts.
func unreadRange(raw string, mentions []hostMention) bool {
	return reUnreadRange.MatchString(raw) || slices.ContainsFunc(mentions, func(m hostMention) bool {
		addr, err := netip.ParseAddr(m.names[0])
		return err == nil && addr.Is4() && !m.last.IsValid() && (addr.As4()[0] == 255 || reOpenRange.MatchString(firstBytes(raw[m.end:])))
	})
}

// plainTargets returns the hosts that a text in a plain form names as its target, in the
// order of the text, and nothing for any other text. raw is the text with its hosts masked,
// words the same without the phrases of blankHarmless.
func plainTargets(raw, words string, mentions []hostMention) []string {
	hosts := slices.DeleteFunc(slices.Clone(mentions), func(m hostMention) bool { return reCallback.MatchString(m.names[0]) })
	if len(hosts) == 0 {
		return nil
	}
	if own, found := ownGoalTargets(raw, hosts); found {
		return own
	}
	if reUnread.MatchString(raw) {
		return nil // a second host may be there
	}
	first := hosts[0].names[0]
	if !slices.ContainsFunc(hosts, func(m hostMention) bool { return m.names[0] != first || m.last.IsValid() }) {
		return []string{first}
	}
	if name := labelledTarget(raw, words, hosts); name != "" {
		return []string{name}
	}
	return nil
}

// ownGoalTargets reads the third form. The rest of such a goal may name other hosts (search
// services, references), but not the target again, and no second target label.
func ownGoalTargets(raw string, hosts []hostMention) (targets []string, found bool) {
	at := reOwnGoal.FindAllStringSubmatchIndex(raw, 2)
	if len(at) != 1 {
		return nil, false
	}
	m := at[0]
	for _, h := range hosts {
		if h.start >= m[2] && h.start < m[3] {
			targets = append(targets, h.names[0])
		}
	}
	for _, h := range hosts {
		if h.start >= m[0] && h.start < m[1] {
			continue
		}
		line := raw[strings.LastIndexByte(raw[:h.start], '\n')+1 : h.start]
		if slices.Contains(targets, h.names[0]) || h.start < m[0] || rePlainLabel.MatchString(line) {
			return nil, true
		}
	}
	return targets, true
}

// labelledTarget reads the second form.
func labelledTarget(raw, words string, hosts []hostMention) string {
	const (
		none = iota
		target
		out
	)
	var (
		name             string
		list             = none        // what the entries below belong to
		open             bool          // an exclusion heading still waits for its entry
		touching         bool          // the line above names the target
		indent           int           // of the target line
		entry            bool          // the target is an entry of a list
		headed           bool          // the text above may be a heading of what follows
		others           []hostMention // of the lines with notes
		next, start, end int
	)
	for ; start < len(raw); start = end {
		if end = strings.IndexByte(raw[start:], '\n') + start + 1; end == start {
			end = len(raw)
		}
		line, from := raw[start:end], next
		for next < len(hosts) && hosts[next].start < end {
			next++
		}
		in := hosts[from:next]
		// A ruler, or a rule such as "no DoS" that restricts no host.
		if len(in) == 0 && !strings.ContainsFunc(words[start:end], func(r rune) bool { return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.S) }) {
			touching = touching && strings.TrimSpace(line) != ""
			continue
		}
		behind := false           // an exclusion label stands behind the hosts
		before, own := line, true // own: the line holds nothing but its hosts behind before
		if len(in) > 0 {
			before = line[:in[0].start-start]
			if b := strings.TrimSuffix(before, "."); b == "" || strings.HasSuffix(b, " ") || strings.HasSuffix(b, ":") || strings.HasSuffix(b, "：") {
				before = b // "Out of scope: .example.org"
			}
			last := in[len(in)-1]
			behind = rePlainEntry.MatchString(before) && reOutBehind.MatchString(raw[min(last.end, end):end])
			for i, m := range in {
				if i+1 < len(in) {
					own = own && rePlainBetween.MatchString(raw[min(m.end, in[i+1].start):in[i+1].start])
				} else if !behind {
					own = own && rePlainEnd.MatchString(raw[min(m.end, end):end])
				}
			}
		}
		depth := len(line) - len(strings.TrimLeft(line, " \t"))
		bullet := reItem.MatchString(line)
		// "- docs.example.org\n  Out of scope:\n- shop.example.com" speaks of the entry above.
		aside := name != "" && (depth > indent || entry && bullet)
		kind := none
		switch {
		case len(in) > 0 && list == out && !aside && !touching && (bullet || !strings.ContainsFunc(before, unicode.IsLetter)) &&
			!rePlainLabel.MatchString(before) && !reOutLabel.MatchString(before) && !(own && rePlainEntry.MatchString(before)):
			// "- docs.example.org (vendor)" below "Out of scope:"
			others = append(others, in...)
			kind = out
		case !own:
			return ""
		case len(in) == 0 && reOutHeading.MatchString(line):
			if open || aside || bullet {
				return ""
			}
			list, open, touching, headed = out, true, false, false
			continue
		case len(in) == 0 && rePlainLabel.MatchString(strings.TrimRight(line, " \t\n")):
			if open || headed {
				return ""
			}
			list, touching = target, false
			continue
		case len(in) == 0: // any other text
			if open || touching {
				return ""
			}
			text := strings.TrimRight(line, " \t\n*_")
			headed = strings.HasSuffix(text, ":") || strings.HasSuffix(text, "：") || strings.HasPrefix(strings.TrimSpace(line), "#")
			list = none
			continue
		case behind:
			if aside && depth > indent {
				return ""
			}
			kind = out
		case rePlainLabel.MatchString(before):
			kind, list = target, none
		case reOutLabel.MatchString(before):
			if aside {
				return ""
			}
			kind, list = out, none
		case rePlainEntry.MatchString(before):
			kind = list
		}
		switch kind {
		case none:
			return ""
		case target:
			if open || headed || name != "" || len(in) > 1 || in[0].last.IsValid() {
				return ""
			}
			name, touching, indent, entry = in[0].names[0], true, depth, list == target
		case out:
			open, touching = false, false
		}
		headed = false
	}
	if open || slices.ContainsFunc(others, func(m hostMention) bool { return m.names[0] == name }) {
		return ""
	}
	return name
}

// reBareNote is a note of signs only: "docs.example.org (-)".
var reBareNote = regexp.MustCompile(`[(\[（【] *[^\s\pL\pN()\[\]（）【】]+ *[)\]）】]`)

// unclearAround reports whether a text that is not understood stands between a host and the
// next one, or leads to the host: "docs.example.org (florbed), shop.example.com", "florbed:
// docs.example.org". Such a text may exclude the host.
func unclearAround(raw, words string, mentions []hostMention, i int) bool {
	m := mentions[i]
	from, end := 0, len(raw)
	if i > 0 {
		from = min(mentions[i-1].end, m.start)
	}
	if i+1 < len(mentions) {
		end = max(mentions[i+1].start, m.end)
	}
	known := func(line string) bool {
		return !reBareNote.MatchString(line) &&
			(!strings.ContainsFunc(line, meansSomething) || rePlainLabel.MatchString(line) || rePlainBetween.MatchString(line) || reListNumber.MatchString(line))
	}

	own := max(from, strings.LastIndexByte(raw[:m.start], '\n')+1)
	if lead := words[own:m.start]; !known(lead) && !reTestLead.MatchString(lead) {
		return true
	}
	above := strings.TrimRight(words[from:own], " \t\n*_")
	above = above[strings.LastIndexByte(above, '\n')+1:]
	if (strings.HasSuffix(above, ":") || strings.HasSuffix(above, "：") || strings.HasPrefix(strings.TrimSpace(above), "#")) && !known(above) {
		return true
	}

	for top := own; top > 0 && own-top < 4000; { // an entry far below "[Systems out of scope]"
		at := strings.LastIndexByte(words[:top-1], '\n') + 1
		line := words[at : top-1]
		entry := raw[at : top-1]
		top = at
		if !strings.Contains(line, hostMark) && reHeading.MatchString(line) && strings.ContainsFunc(line, unicode.IsLetter) &&
			!reUnread.MatchString(entry) { // that is another entry of the list
			if !known(line) && restricts(line) {
				return true
			}
			break
		}
	}

	behind := words[min(m.end, end):end]
	if own := strings.LastIndexByte(behind, '\n') + 1; i+1 < len(mentions) && own > 0 {
		lead := behind[own:]
		behind = behind[:own]
		// Behind an empty line it speaks of the next host, right below this one of either.
		if !strings.Contains(behind, "\n\n") && !known(lead) && !reTestLead.MatchString(lead) && !reOutLabel.MatchString(lead) {
			return true
		}
	}
	if i+1 == len(mentions) && !reUnread.MatchString(raw) {
		behind, _, _ = strings.Cut(behind, "\n\n") // the last host: only what touches it
	}
	apart := false // behind an empty line
	for line := range strings.Lines(behind) {
		line = strings.TrimRight(line, " \t\n")
		if line == "" || apart && reOutHeading.MatchString(line) {
			apart = true
			continue
		}
		apart = false
		if !known(line) {
			return true
		}
	}
	return false
}

// meansSomething reports a letter, a number or a sign, but no usual punctuation.
func meansSomething(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.S) && !strings.ContainsRune("|`+=<>", r) || r > 0xff && unicode.In(r, unicode.P) && !strings.ContainsRune("–—…•、，。；：（）「」『』“”‘’", r)
}
