package server

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// lookupHosts are public lookup services and resolvers. A template names them as sources, so
// the form offers them last. They are the passive sources of egress-guard/lists/base-domains.txt
// and those that our templates name; each covers what is below it.
var lookupHosts = []string{
	"crt.sh", "rapiddns.io", "api.certspotter.com", "api.hackertarget.com", "api.threatminer.org", "archive.org",
	"otx.alienvault.com", "urlscan.io", "services.nvd.nist.gov", "api.osv.dev",
	"api.subdomain.center", "dns.google", "cloudflare-dns.com",
}

func isLookupHost(host string) bool {
	return slices.ContainsFunc(lookupHosts, func(l string) bool { return host == l || strings.HasSuffix(host, "."+l) })
}

// placeholder is a part of a template that nobody filled in: "<TARGET URL, for example
// https://www.example.com>".
type placeholder struct {
	text   string
	hosts  []string // the examples in it
	unsure bool     // only the form of the line says so: a person can confirm the host
}

var (
	rePlaceholder = regexp.MustCompile(`<([^<>\n]{1,200})>|\{\{?([^{}\n]{1,200})\}\}?|\[([^\[\]\n]{1,200})\]`)
	reMarkupTag   = regexp.MustCompile(`^[/!?]?[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z:-]+\s*=.*|\s*/?)$`)
	reBeforeSpace = regexp.MustCompile(`^\S*`)
)

// exampleWords tell that what stands beside them is an example, and not the target itself.
const exampleWords = `\be\.\s?g\b|\bz\.\s?B\b|\b(?:for example|for instance|example|such as|por ejemplo|por exemplo|par exemple|zum beispiel|contoh|misalnya|örnek)\b|ví dụ|เช่น|ตัวอย่าง|例如|比如|示例|範例`

// reTemplateWord matches them, and the words that stand where the target belongs. A word that
// is missing here makes the host doubtful, no more (brackets).
var (
	reExampleWord  = regexp.MustCompile(`(?i)` + exampleWords)
	reTemplateWord = regexp.MustCompile(`(?i)` + exampleWords + `|\b(?:placeholder|(?:target|your)[ _-]?(?:url|host|domain|site|address|ip|target))\b`)
)

// placeholders returns the brackets that hold an example of a host, and those that stand
// where the target belongs. "<https://shop.example.com>" is only a way to write a URL.
// In curly brackets it can be code, and in square ones a remark: these count only behind a
// target label. A line with a target label and no such bracket can be one as well (openPlaceholder).
// rest is the text without them.
func placeholders(text string) (out []placeholder, rest string) {
	lines := strings.Split(newlines.Replace(text), "\n")
	above := "" // the last line with text
	for i, line := range lines {
		n := len(out)
		cut := []byte(line)
		for _, at := range rePlaceholder.FindAllStringSubmatchIndex(line, -1) {
			angle := at[2] >= 0
			from, to := max(at[2], at[4], at[6]), max(at[3], at[5], at[7])
			inside := spacedOut(line[from:to])
			words, hosts := inside, []string{}
			for _, m := range slices.Backward(hostMentions(inside, nil)) {
				if namesNoHost(inside, m) || m.last.IsValid() {
					continue
				}
				end := m.start + len(reBeforeSpace.FindString(inside[m.start:]))
				words = words[:m.start] + words[min(max(end, m.end), len(words)):]
				hosts = append(hosts, m.names[0])
			}
			words = reScheme.ReplaceAllString(words, "")
			labelled := reLabel.MatchString(strings.ToValidUTF8(line[max(0, at[0]-300):at[0]], " "))
			switch {
			case !strings.ContainsFunc(words, unicode.IsLetter), strings.ContainsAny(words, "|\""):
				continue
			case len(hosts) == 0 && !(labelled && at[6] < 0), !angle && !labelled:
				continue
			case len(hosts) > 0 && !reTemplateWord.MatchString(words):
				continue // "<admin of shop.example.com>"
			case angle && reMarkupTag.MatchString(line[from:to]) && !labelled:
				continue
			}
			out = append(out, placeholder{text: line[at[0]:at[1]], hosts: hosts})
			for j := at[0]; j < at[1]; j++ {
				cut[j] = ' '
			}
		}
		lines[i] = string(cut)
		if len(out) == n {
			if p, without, ok := openPlaceholder(line, above); ok {
				out, lines[i] = append(out, p), without
			}
		}
		if strings.TrimSpace(line) != "" {
			above = line
		}
	}
	return out, strings.Join(lines, "\n")
}

var (
	// reTargetLead matches the target label that a line starts with.
	reTargetLead = regexp.MustCompile(lineStart + labelBefore + labelWords)
	reLabelEnd   = regexp.MustCompile(`[:：=|–—]|\s-\s`)
	reTargetWord = regexp.MustCompile(`(?i)\btargets?\b|เป้าหมาย|目标`)
	// reAboutTarget matches a remark that ends with the target: "replace with the target".
	reAboutTarget = regexp.MustCompile(`(?i)^(.*)(?:\btargets?\b|เป้าหมาย|目标)(?:` + labelRest + `|[.,!])*(?:\pL+[\s).,!\]]*)?$`)
	reLabelFill   = regexp.MustCompile(`(?i)` + labelRest + `|` + labelBefore)
	tightBrackets = strings.NewReplacer("( ", "(", " )", ")")
)

// openPlaceholder reads a placeholder without brackets from the form of a line: behind its
// target label, or behind the one in the line above, stand
//   - words that call the host an example: "Target: TARGET URL, for example https://www.example.com";
//   - or the word "target" once more, before the host or at the end of a remark behind it:
//     "Target: https://www.example.com (replace with the target)". This one is unsure.
//
// without is the line without the sentence of the placeholder.
func openPlaceholder(line, above string) (p placeholder, without string, ok bool) {
	text := spacedOut(line)
	mentions := slices.DeleteFunc(hostMentions(text, nil), func(m hostMention) bool { return m.last.IsValid() || namesNoHost(text, m) })
	if len(mentions) == 0 {
		return p, "", false
	}
	first, from, label := mentions[0], 0, ""
	before := text[:first.start]
	if value, found := behindLabel(before); found {
		from = len(before) - len(value)
		label, before = before[:from], value
	} else if value, found := behindLabel(above); found && len(hostMentions(spacedOut(above), nil)) == 0 {
		label, before = above[:len(above)-len(value)], value+" "+before
	} else {
		return p, "", false
	}
	// The sentence of the host goes on behind its address.
	end := len(text)
	if i := strings.IndexAny(text[first.start:], endOfAddress); i >= 0 {
		end = first.start + i
	}
	end = max(first.end, first.start+len(strings.TrimRight(text[first.start:end], ".,;!?。；，")))
	to := end + sentences("x" + text[end:])[0][1] - 1 // "x" stands for the address
	remark := text[end:to]
	for _, m := range mentions {
		if m.start >= first.start && m.start < to {
			p.hosts = append(p.hosts, m.names...)
		}
		if m.start >= end && m.start < to && len(remark) > m.start-end {
			remark = text[end:m.start]
		}
	}
	// A host in brackets is left to inBrackets, which is never sure.
	if !reExampleWord.MatchString(before) || strings.ContainsAny(before, openers) {
		if i := strings.IndexAny(remark, ")]>）】"); i >= 0 {
			remark = remark[:i]
		}
		about := reAboutTarget.FindStringSubmatch(blankHarmless(remark)) // not "no other targets"
		again := reTemplateWord.MatchString(before) || reTargetWord.MatchString(label) && reTargetWord.MatchString(before)
		if !again && (about == nil || !strings.ContainsFunc(reLabelFill.ReplaceAllString(about[1], ""), unicode.IsLetter)) {
			return p, "", false
		}
		p.unsure = true
	}
	p.text = shortNote(tightBrackets.Replace(strings.Join(strings.Fields(before+text[first.start:to]), " ")))
	return p, text[:from] + " " + text[to:], true
}

// behindLabel returns what stands behind the target label that a line starts with.
func behindLabel(line string) (value string, ok bool) {
	lead := reTargetLead.FindStringIndex(line)
	if lead == nil {
		return "", false
	}
	if end := reLabelEnd.FindStringIndex(line[lead[1]:]); end != nil {
		return line[lead[1]+end[1]:], true
	}
	return "", rePlainLabel.MatchString(line) // "# Target"
}

// namesHost reports whether a text names a host, and whether it does so for the host itself
// and not for all below it.
func namesHost(text, host string) (named, itself bool) {
	text = spacedOut(text)
	mentions := hostMentions(text, []string{host})
	raw := maskHosts(text, mentions)
	for _, m := range mentions {
		if slices.Contains(m.names, host) && !namesNoHost(text, m) {
			named, itself = true, itself || !m.namesSuffix(raw)
		}
	}
	return named, itself
}

// placeholderOf returns the placeholder that a host is only an example of: the host itself,
// its www twin, or a domain above it.
func placeholderOf(all []placeholder, host string) *placeholder {
	for i, p := range all {
		if slices.ContainsFunc(p.hosts, func(h string) bool { return h == host || h == twin(host) || strings.HasSuffix(h, "."+host) }) {
			return &all[i]
		}
	}
	return nil
}

// closers are the ends of the forms that a template, or a remark, is written in.
var closers = map[rune]string{'>': "<", ')': "(", ']': "[", '}': "{", '＞': "＜", '）': "（", '］': "［", '｝': "｛", '»': "«", '«': "»", '›': "‹",
	'」': "「", '』': "『", '】': "【", '》': "《", '〉': "〈", '”': "“„", '“': "„", '’': "‘‚", '"': "\"", '\'': "'", '`': "`"}

const (
	openers      = "<([{＜（［｛«»‹「『【《〈“„‘‚\"'`"
	quotes       = "\"'`"
	maxOpen      = 64 // brackets inside each other
	endOfAddress = " \t\n|<>()[]{}＜＞（）［］｛｝«»‹›「」『』【】《》〈〉“”„‘’‚\"'`"
)

// inBrackets returns the hosts that a text names only inside brackets or quotes together with
// other words, in any form: that can be a placeholder as well as the target, so the form does
// not fill them in, and a person who picks one confirms it a second time. outside are the
// hosts that stand elsewhere, too.
// Both are empty for a text without any of these signs.
func inBrackets(text string) (inside, outside map[string]bool) {
	inside, outside = map[string]bool{}, map[string]bool{}
	if !strings.ContainsAny(text, openers) {
		return inside, outside
	}
	text = strings.ToValidUTF8(spacedOut(text), " ")
	// A bracket of another script is no part of a name: "«https://shop.example.com»".
	var plain strings.Builder
	for _, c := range text {
		if c >= utf8.RuneSelf && (closers[c] != "" || strings.ContainsRune(openers, c)) {
			plain.WriteString(strings.Repeat(" ", utf8.RuneLen(c)))
		} else {
			plain.WriteRune(c)
		}
	}
	mentions := slices.DeleteFunc(hostMentions(plain.String(), nil), func(m hostMention) bool { return m.last.IsValid() || namesNoHost(plain.String(), m) })
	if len(mentions) == 0 {
		return inside, outside
	}
	slices.SortFunc(mentions, func(a, b hostMention) int { return a.start - b.start })
	words := []byte(text) // without the addresses
	for _, m := range mentions {
		end := len(text)
		if i := strings.IndexAny(text[m.start:], endOfAddress); i >= 0 {
			end = m.start + i // also when the reading took the bracket for a part of the address
		}
		for i := m.start; i < end; i++ {
			words[i] = ' '
		}
	}
	rest := reScheme.ReplaceAllStringFunc(strings.ToValidUTF8(string(words), " "), func(s string) string { return strings.Repeat(" ", len(s)) })
	enclosed := make([]bool, len(mentions))
	type opened struct {
		at     int
		by     rune
		letter int // how many letters stand before it
	}
	var stack []opened
	letters, prev := 0, ' '
	for at, c := range rest {
		if unicode.IsLetter(c) {
			letters++
		}
		next, _ := utf8.DecodeRuneInString(rest[at+utf8.RuneLen(c):])
		switch {
		case c == '\n': // a quote ends in its line, a single one may be an inch or an apostrophe
			stack = slices.DeleteFunc(stack, func(o opened) bool { return strings.ContainsRune(quotes, o.by) })
		case strings.ContainsRune(openers, c) || closers[c] != "":
			from := -1
			if c != '\'' || !unicode.IsLetter(next) {
				for i := len(stack) - 1; i >= 0 && from < 0; i-- {
					if strings.ContainsRune(closers[c], stack[i].by) {
						from = i
					}
				}
			}
			if from < 0 {
				if strings.ContainsRune(openers, c) && (c != '\'' || !unicode.IsLetter(prev)) {
					if len(stack) == maxOpen {
						stack = stack[1:]
					}
					stack = append(stack, opened{at, c, letters})
				}
				break
			}
			o := stack[from]
			stack = stack[:from]
			first, _ := slices.BinarySearchFunc(mentions, o.at, func(m hostMention, at int) int { return m.start - at })
			link := o.by == '<' && strings.HasPrefix(strings.TrimLeft(rest[o.at+1:at], " "), "|") // "<https://shop.example.com|the shop>"
			for i := first; i < len(mentions) && mentions[i].start < at && letters > o.letter && !link; i++ {
				enclosed[i] = true
			}
		}
		prev = c
	}
	for i, m := range mentions {
		for _, name := range m.names {
			inside[name] = inside[name] || enclosed[i]
			outside[name] = outside[name] || !enclosed[i]
		}
	}
	for name := range outside {
		inside[name] = inside[name] && !outside[name]
	}
	return inside, outside
}

func firstPlaceholder(all []placeholder) string {
	if len(all) == 0 {
		return ""
	}
	return all[0].text
}
