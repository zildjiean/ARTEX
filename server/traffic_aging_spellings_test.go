package server

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// textBefore and foldBefore are the first version of agingNames.text and foldNames (commit
// 01c381a4), without the names that stand in full. They stay as they are: whatever they find
// must be found by every later version, because what is not found can be deleted.
func (n *agingNames) textBefore(h *agingHits, s string) {
	s = foldBefore(s)
	for i := range len(s) {
		for at, j := n.root[s[i]], i; at != 0; {
			if name := n.trie[at].name; name != "" {
				free := (i == 0 || !nameByte(s[i-1])) && (j+1 == len(s) || !nameByte(s[j+1]))
				if free || strings.Contains(name, ".") { // "db" is part of too many words
					n.name(h, name)
				}
			}
			if j++; j == len(s) {
				break
			}
			at = n.step(at, s[j])
		}
	}
	if len(n.first) == 0 {
		return
	}
	for i := 0; i < len(s); {
		if !hexByte(s[i]) {
			i++
			continue
		}
		from := i
		for i < len(s) && hexByte(s[i]) {
			i++
		}
		if i+1 >= len(s) {
			break
		}
		next := s[i+1]
		switch s[i] {
		case '.':
			number := s[from:i] // of "a10.1" the 10
			number = number[strings.LastIndexAny(number, "abcdef")+1:]
			if x, err := strconv.ParseUint(number, 10, 8); err == nil && (next >= '0' && next <= '9' || next == '*' || next == 'x') {
				put(&h.first, agingFirst{false, uint16(x)})
			}
		case ':':
			if x, err := strconv.ParseUint(s[from:i], 16, 16); err == nil && (hexByte(next) || next == ':') {
				put(&h.first, agingFirst{true, uint16(x)})
			}
		}
	}
	for _, x := range n.short {
		if strings.Contains(s, n.hosts[x]) {
			put(&h.hosts, x)
		}
	}
	return
}

var controlBefore = regexp.MustCompile(`\\+[nrt]`)

func foldBefore(s string) string {
	s = strings.ToValidUTF8(s, " ")
	if strings.Contains(s, `\`) {
		s = agingEscape.ReplaceAllStringFunc(s, func(m string) string {
			c, err := strconv.ParseUint(m[len(m)-4:], 16, 32)
			if err != nil || !utf8.ValidRune(rune(c)) {
				return " "
			}
			return string(rune(c))
		})
		s = strings.ReplaceAll(controlBefore.ReplaceAllString(s, " "), `\`, "")
	}
	if strings.Contains(s, "%") {
		s = agingPercent.ReplaceAllStringFunc(s, func(m string) string {
			u, err := url.PathUnescape(m)
			if err != nil || !utf8.ValidString(u) {
				return " "
			}
			return u
		})
	}
	if !isASCII(s) {
		s = foldRunes(s)
	}
	s = strings.ToLower(s)
	if strings.ContainsAny(s, "[({") {
		s = agingDefanged.ReplaceAllString(s, ".")
	}
	if strings.Contains(s, "xn--") {
		s = agingPunycode.ReplaceAllStringFunc(s, readableLabel)
	}
	return s
}

// Every spelling of a host or network with the host that it must keep.
var agingSpellings = []struct{ text, host string }{
	{"10.1.2.3", "10.1.2.3"}, {"010.001.002.003", "10.1.2.3"}, {"0010.1.2.3", "10.1.2.3"}, {"10.1", "10.1.2.3"}, {"10.*", "10.1.2.3"},
	{"10.1.2.*", "10.1.2.3"}, {"10.x.x.x", "10.1.2.3"}, {"10/8", "10.1.2.3"}, {"10.0.0.0/8", "10.1.2.3"}, {"8.0.0.0/6", "10.1.2.3"},
	{"10[.]1[.]2[.]3", "10.1.2.3"}, {"10(dot)1(dot)2(dot)3", "10.1.2.3"}, {"１０.1.2.3", "10.1.2.3"}, {"10.[0-5].0.0/16", "10.1.2.3"},
	{"10.{1,2}.0.0", "10.1.2.3"}, {"10.a.b.c", "10.1.2.3"}, {"9-12.0.0.0", "10.1.2.3"}, {"[9-12].0.0.0", "10.1.2.3"}, {"{9,10}.0.0.0", "10.1.2.3"},
	{"9.0.0.0 - 12.255.255.255", "10.1.2.3"}, {"9.0.0.0 ถึง 12.0.0.0", "10.1.2.3"}, {"between 9.0.0.0 and 12.0.0.0", "10.1.2.3"},
	{"10.0.0.0 255.0.0.0", "10.1.2.3"}, {"10.1.2.1,3,5", "10.1.2.3"}, {"16.0.0.0/7", "17.9.9.9"}, {"https://10.1.2.3:8443/a", "10.1.2.3"},
	{"2001:db8::5", "2001:db8::5"}, {"2001:DB8:0:0:0:0:0:5", "2001:db8::5"}, {"[2001:db8::5]:443", "2001:db8::5"}, {"http://[2001:db8::5]/", "2001:db8::5"},
	{"2001:db8::/32", "2001:db8::5"}, {"2001::/16", "2001:db8::5"}, {"2000::/3", "2001:db8::5"}, {"2000:: - 2003::", "2001:db8::5"}, {"2001:db8:", "2001:db8::5"},
	{"fd00:1::9", "fd00:1::9"}, {"::7", "::7"},
	{"shop.example.com", "shop.example.com"}, {"SHOP.Example.COM", "shop.example.com"}, {"example.com", "shop.example.com"}, {"*.example.com", "shop.example.com"},
	{"shop[.]example[.]com", "shop.example.com"}, {"https%3A%2F%2Fshop.example.com%2F", "shop.example.com"}, {`shop\.example\.com`, "shop.example.com"},
	{"bücher.example.net", "xn--bcher-kva.example.net"}, {"xn--bcher-kva.example.net", "xn--bcher-kva.example.net"},
	{"nas01", "nas01"}, {`\\nas01`, "nas01"}, {`\\nas01\data`, "nas01"}, {`\\tas02\data`, "tas02"}, {`\\rs03`, "rs03"}, {`\\TAS02`, "tas02"},
}

func agingSpellingNames() *agingNames {
	hosts := []string{"17.9.9.9", "192.0.2.5", "203.0.113.44", "::ffff:a:b", "db8:1::1", "fe80::1", "example.org", "as01"}
	for _, x := range agingSpellings {
		hosts = append(hosts, x.host)
	}
	slices.Sort(hosts)
	return newAgingNames(slices.Compact(hosts))
}

// asWritten are the ways in which a text reaches the reader: as it is, as a value in JSON, with
// other letters escaped, in JSON in JSON, and in a line beside JSON.
func asWritten(s string) map[string]string {
	j := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	escaped := `{"text":"`
	for _, r := range s {
		switch {
		case r > 0xffff || r == '\n':
			escaped += strings.Trim(j(string(r)), `"`)
		default:
			escaped += fmt.Sprintf(`\u%04x`, r)
		}
	}
	return map[string]string{
		"plain":        s,
		"JSON":         j(map[string]any{"text": s}),
		"JSON key":     j(map[string]any{s: 1}),
		"JSON list":    j([]any{"a", 1, []string{s}}),
		"escaped":      escaped + `"}`,
		"JSON in JSON": j(map[string]any{"command": "curl -d '" + j(map[string]any{"text": s}) + "'", "body": j(map[string]any{"text": s})}),
		"beside JSON":  "a rule\n" + j(map[string]any{"text": s}) + "\nnote",
	}
}

func (n *agingNames) lost(before, now *agingHits) (lost []string) {
	has := n.found(now)
	for _, h := range n.found(before) {
		if !slices.Contains(has, h) {
			lost = append(lost, h)
		}
	}
	return lost
}

// Each spelling keeps its host wherever it stands in a text and however the text is stored.
func TestAgingSpellingsEverywhere(t *testing.T) {
	n := agingSpellingNames()
	before := []string{"", " ", "\n", "\r\n", "\t", "Check these:\n", "name\taddress\nshop\t", "\n- ", "\n1. ", "ip:", "IP: ", "ไอพี:", "a:", "db:", "node:", `"`, "'", "`", "(", "[", "{", "<", ",", ";", "|", "=", "@", "ตรวจ ", "ทดสอบเครื่อง", "，", "“"}
	after := []string{"", " ", "\n", "\r\n", "\t", ",", ";", ".", `"`, "'", "`", ")", "]", "}", ">", "|", " และเครื่องอื่น", "ครับ", "\nand more", "”"}
	failed := 0
	fail := func(how, s, what string) {
		if t.Errorf("%s %q %s", how, s, what); failed == 20 {
			t.FailNow()
		}
		failed++
	}
	for _, x := range agingSpellings {
		for _, b := range before {
			for _, a := range after {
				for how, s := range asWritten(b + x.text + a) {
					var h, old agingHits
					n.text(&h, s)
					if n.textBefore(&old, s); len(n.lost(&old, &h)) > 0 {
						fail(how, s, fmt.Sprintf("loses %v", n.lost(&old, &h)))
					}
					if !slices.Contains(n.found(&h), x.host) {
						fail(how, s, "does not name "+x.host)
					}
				}
			}
		}
	}
}

// Over texts put together at random no version may find less than the first one.
func TestAgingNamesNeverLess(t *testing.T) {
	n := agingSpellingNames()
	between := []string{"", "", " ", " ", "\n", "\r\n", "\t", ":", "::", ",", ", ", ".", "..", "-", " - ", "/", "//", `\`, `\\`, `\n`, `\t`, `\\n`, `\r\n`, `\u000a`, `\"`, `"`, "'", "(", ")", "[", "]", "{", "}", "<", ">",
		"|", "=", "@", "#", "_", "~", "&", "*", "x", "0", "1", "10", "a", "f", "db", "ip:", "%0A", "%3A", "%2F", "%", " to ", " and ", "between ", "from ", "และ", "ถึง", "ตรวจ", "ไอพี:", "；", "。", "\u200b", "/8", "/24", "/64", "255", "::ffff:", "{\"a\":\"", "\"}"}
	for seed := range uint64(8) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 29))
			for range 15000 {
				var b strings.Builder
				for range 1 + r.IntN(5) {
					for range r.IntN(4) {
						b.WriteString(between[r.IntN(len(between))])
					}
					if r.IntN(4) > 0 {
						b.WriteString(agingSpellings[r.IntN(len(agingSpellings))].text)
					} else {
						b.WriteString(n.hosts[r.IntN(len(n.hosts))])
					}
				}
				b.WriteString(between[r.IntN(len(between))])
				for how, s := range asWritten(b.String()) {
					var h, old agingHits
					n.text(&h, s)
					n.textBefore(&old, s)
					if lost := n.lost(&old, &h); len(lost) > 0 {
						t.Fatalf("%s %q loses %v", how, s, lost)
					}
				}
			}
		})
	}
}

// A held command is JSON, and in the command a line break is often written as \n. The host behind
// it stands between that and the backslash of its share.
func TestAgingShareBehindAWrittenLineBreak(t *testing.T) {
	hosts := []string{"free", "nas31", "nas32", "nas33", "nas34", "nas35", "nas36", "nas37", "nas38", "nas40", "ras01", "tas41.corp", "tas42"}
	n := newAgingNames(hosts)
	for _, x := range []struct{ command, host string }{
		{`curl -d '{"text":"share:\nnas31\\data"}' http://x.invalid`, "nas31"},
		{`curl -d '{"text":"share:\nnas32"}' http://x.invalid`, "nas32"},
		{`smbclient //nas33/data`, "nas33"},
		{`smbclient '\\\\nas34\\data'`, "nas34"},
		{`printf 'nas35\\data\n'`, "nas35"},
		{`printf 'a\nnas36\\data\n'`, "nas36"},
		{`printf 'a\tnas37\\data'`, "nas37"},
		{`printf 'a\r\nnas38\data'`, "nas38"},
		{`net use \\nas40\c$ && dir \\nas40\c$`, "nas40"},
		{`printf 'a\nras01\\data\n'`, "ras01"},
		{`net use \\tas41.corp\c$`, "tas41.corp"},
		{`printf 'a\ntas42\\new\\reports'`, "tas42"},
	} {
		held, _ := json.Marshal(map[string]string{"command": x.command})
		for how, s := range map[string]string{"plain": x.command, "held": string(held)} {
			var h agingHits
			n.text(&h, s)
			if got := n.found(&h); !slices.Equal(got, []string{x.host}) {
				t.Errorf("%s %s names %q, want %s", how, s, got, x.host)
			}
		}
	}
}
