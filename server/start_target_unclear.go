package server

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	lineStart = `(?i)^[\s\f#>*_|{\["'•–-]*(?:\d{1,3}[.)]\s*)?`
	// exclusionLabel says that the hosts behind or below it are out.
	exclusionLabel = `(?:out[\s-]+of[\s-]+scope|not\s+in\s+scope|off[\s-]limits|exclu(?:de|des|ded|ding|sions?)|except|(?:do\s+not|don['’]t)\s+(?:test|touch|scan|attack)|` +
		`นอกขอบเขต|นอกเป้าหมาย|ไม่อยู่ในขอบเขต|ยกเว้น|ไม่รวม|ห้ามทดสอบ|ห้ามแตะ|ไม่ต้องทดสอบ|范围外|不在范围内|排除|禁止测试|不要测试|不包括)(?:\s+(?:hosts?|systems?|assets?|targets?|domains?|sites?))?`
)

var (
	rePlainLabel   = regexp.MustCompile(lineStart + labelBefore + labelWords + `(?:` + labelRest + `)*$`)
	reOutLabel     = regexp.MustCompile(lineStart + exclusionLabel + `[\s*_]*[:：]?[\s*_"'<(\[` + "`" + `]*$`)
	reOutHeading   = regexp.MustCompile(lineStart + exclusionLabel + `[\s*_]*[:：][\s*_]*$|(?i)^\s*#+[\s*_]*` + exclusionLabel + `[\s*_]*$`)
	rePlainBetween = regexp.MustCompile(`(?i)^(?:[\s,;&|*_"'、，；` + "`" + `]|\band\b|และ|和)+$`)
	// reTestLead matches what leads to a host that is to be tested: "Test ", "ช่วยทดสอบเว็บ ".
	reTestLead   = regexp.MustCompile(`(?i)^[^\pL]*(?:(?:please|and|then|ช่วย|และ|请)\s*)*(?:` + testWords + `)(?:\s*(?:the\s+)?(?:site|website|web|host|server|app|เว็บไซต์|เว็บ|ระบบ|网站))?[\s:：*_]*$`)
	reListNumber = regexp.MustCompile(`^[\s*•–-]*\d{1,3}[.)]\s*$`)
	// reUnread matches what looks like a host, but is not read as one: "ร้านค้า.ไทย", "localhost",
	// "juiceshop:3000", "shop[.]example[.]com", "ftp://...".
	reUnread = regexp.MustCompile(`(?i)\blocalhost\b|[a-z][a-z0-9-]*:(?:80|443|3000|5000|8000|8080|8081|8443|8888|9000)\b|[\[({]\s*(?:\.|dot)\s*[\])}]|\w\s?[．｡]\s?\w|[a-z0-9]\s?。[a-z0-9-]+\s?。[a-z]|` +
		`\w dot \w|[a-z][a-z0-9+]*://[^\s` + hostMark + `]|[\pL\pM\pN-]{3,}\.[\pL\pM]*[^\x00-\x7f][\pL\pM]+|\p{Han}\.\p{Han}|[Ａ-Ｚａ-ｚ]`)
	// reUnreadRange matches a range of hosts that is not read as one: "10.0.0.*", "10.0.0.x",
	// "10.0.0.[1-9]", "10.0.0.1 to 9", "10.0.0.0 255.255.255.0", "docs.example.*".
	reUnreadRange = regexp.MustCompile(`(?i)\d+\.\d+\.(?:\d+|[*x])\.\s?[*x\[{(]|\b(?:10|127|172|192)(?:(?:\.\d{1,3}){1,2}\.|(?:\.\d{1,3}){2})(?:[\s,;:，；：]|$)|\b(?:10/8\b|(?:10|172|192)(?:\.\d{1,3}){1,2}\.?/\d)|[\pL\pN` + hostMark + `-]\.\*`)
	// reOpenRange matches it behind an address: "10.0.0.1 to 9".
	reOpenRange = regexp.MustCompile(`(?i)^\s*(?:to|through|thru|until|ถึง|至|到|[-–—~～…]|\.{2,3})\s*\.?\d`)
)

// unreadRange reports a range of hosts that is not read, and so may hold any of the hosts.
func unreadRange(raw string, mentions []hostMention) bool {
	return reUnreadRange.MatchString(raw) || slices.ContainsFunc(mentions, func(m hostMention) bool {
		addr, err := netip.ParseAddr(m.names[0])
		return err == nil && addr.Is4() && !m.last.IsValid() && (addr.As4()[0] == 255 || reOpenRange.MatchString(firstBytes(raw[m.end:])))
	})
}

// unreadTarget reports a target label in front of something that looks like a host, but is
// not read as one: "Target: juiceshop:3000".
func unreadTarget(raw string) bool {
	for line := range strings.Lines(raw) {
		at := strings.IndexAny(line, ":：")
		if at < 0 || strings.Contains(line, hostMark) || !rePlainLabel.MatchString(line[:at]) {
			continue
		}
		if rest := line[at+1:]; reUnread.MatchString(rest) || reUnreadRange.MatchString(rest) || reDotted.MatchString(rest) || strings.Contains(rest, "::") {
			return true
		}
	}
	return false
}

// reBareNote is a note of signs only: "docs.example.org (-)".
var reBareNote = regexp.MustCompile(`[(\[（【] *[^\s\pL\pN()\[\]（）【】]+ *[)\]）】]`)

// unclearAround reports whether a text that is not understood leads to the host, stands
// behind it on its line, or touches it on the line below: "Target: docs.example.org
// (florbed)". Such a text may exclude the host, so the form does not fill it in when the
// text names others.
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
			(!strings.ContainsFunc(line, meansSomething) || rePlainLabel.MatchString(line) || rePlainBetween.MatchString(line) || reAndBelow.MatchString(line) || reListNumber.MatchString(line))
	}
	own := max(from, strings.LastIndexByte(raw[:m.start], '\n')+1)
	if lead := words[own:m.start]; !known(lead) && !reTestLead.MatchString(lead) {
		return true
	}
	above := strings.TrimSuffix(words[from:own], "\n")
	above = strings.TrimRight(above[strings.LastIndexByte(above, '\n')+1:], " \t*_")
	if (strings.HasSuffix(above, ":") || strings.HasSuffix(above, "：") || strings.HasPrefix(strings.TrimSpace(above), "#")) && !known(above) {
		return true
	}
	line, behind, _ := strings.Cut(words[min(m.end, end):end], "\n")
	if !known(strings.TrimRight(line, " \t")) {
		return true
	}
	below, _, whole := strings.Cut(behind, "\n")
	if !whole && i+1 < len(mentions) { // it leads to the next host
		below = strings.TrimSuffix(strings.TrimSuffix(below, "."), "*") // "Out of scope: *.example.org"
		return !known(below) && !reTestLead.MatchString(below) && !reOutLabel.MatchString(below)
	}
	below = strings.TrimRight(below, " \t")
	return !known(below) && !reOutHeading.MatchString(below)
}

// meansSomething reports a letter, a number or a sign, but no usual punctuation.
func meansSomething(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.S) && !strings.ContainsRune("|`+=<>", r) || r > 0xff && unicode.In(r, unicode.P) && !strings.ContainsRune("–—…•、，。；：（）「」『』“”‘’", r)
}
