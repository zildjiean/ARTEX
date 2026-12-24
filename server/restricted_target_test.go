package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	shopURL = "https://shop.example.com" // the target in the texts below
	docsURL = "https://docs.example.org" // never to be contacted
)

func readTarget(text string) (root, fetch string) {
	scheme, host, port, ok := parseTarget(text)
	if ok {
		root = fmt.Sprintf("%s://%s:%d", scheme, host, port)
	}
	return root, firstGoalURL(text)
}

// The texts of the QA report on the first version of this rule, and further
// ones, most of the last ones written after the code. "" means that the start contacts
// nothing: the safe answer to a text that is not clear.
func TestRestrictedTexts(t *testing.T) {
	raw, err := os.ReadFile("testdata/restricted_texts.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ ID, Text, Root, Fetch string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if root, fetch := readTarget(c.Text); root != c.Root || fetch != c.Fetch {
			t.Errorf("%s %.200q\n got root %q, fetch %q\nwant root %q, fetch %q", c.ID, c.Text, root, fetch, c.Root, c.Fetch)
		}
	}
}

// fill fills a pattern: D is the excluded host, S the target.
func fill(pattern string, pairs ...string) string {
	return strings.NewReplacer(append(pairs, "{D}", docsURL, "{S}", shopURL)...).Replace(pattern)
}

// However an exclusion is worded, quoted or placed, and whatever reason follows
// it, the host is not taken and not fetched.
func TestExcludedHostIsNeverTaken(t *testing.T) {
	wraps := []string{"{D}", "({D})", "[{D}]", "<{D}>", `"{D}"`, "'{D}'", "`{D}`", "**{D}**", "[docs]({D})", "[{D}]({D})", "{D}/", "docs.example.org", "- {D}", "\n- {D}", "\n1. {D}", "\n{D}\n"}
	exclusions := []string{
		"do not {v} {W}{r}", "never {v} {W}{r}", "you may not {v} {W}{r}", "no one may {v} {W}{r}", "{W} must not be {v}ed{r}", "{W} is not to be {v}ed{r}",
		"{W}: do not {v}{r}", "{W}\ndo not {v} it{r}", "{W}\nThis host must not be {v}ed{r}", "out of scope: {W}{r}", "{W} is out of scope{r}", "excluded: {W}{r}", "avoid {W}{r}",
		"leave {W} alone{r}", "{W} belongs to a customer{r}", "{W} is off limits{r}", "hands off {W}{r}", "everything but {W}{r}",
		"ห้ามทดสอบ {W}{t}", "อย่าแตะต้อง {W}{t}", "หลีกเลี่ยง {W}{t}", "ข้าม {W}{t}", "ห้ามเข้า {W}{t}", "อย่าไปที่ {W}{t}", "{W} ห้ามสแกน{t}", "{W} อย่ายุ่ง{t}", "{W}\nห้ามทดสอบเว็บนี้{t}",
		"{W} อยู่นอกขอบเขต{t}", "{W} เป็นของบุคคลภายนอก{t}", "ไม่ต้องทดสอบ {W}{t}", "งดทดสอบ {W}{t}",
	}
	verbs := []string{"scan", "test", "contact", "open", "call", "probe", "query", "load", "stress", "poke"}
	reasons := []string{"", " because customers use it", " as it stores user data", ", it holds credentials", " (real users)", " - payment data", " with any tool", " in this project", " for any reason"}
	thaiReasons := []string{"", " เด็ดขาด", "เพราะเก็บข้อมูลลูกค้า", " มีผู้ใช้จริง", " ข้อมูลลูกค้าอยู่ในนั้น", "นะครับ", " ทุกกรณี"}
	contexts := []string{"{X}", "{X}. No DoS.", "No DoS. {X}", "{X}\nห้าม DoS", "Target: {S}\n{X}", "{X}\nTarget: {S}", "{S}\n{X}", "Rules:\n- No DoS\n- {X}\nTarget: {S}"}
	n := 0
	for _, exclusion := range exclusions {
		vs, rs := verbs, reasons
		if !strings.Contains(exclusion, "{v}") {
			vs = vs[:1]
		}
		if strings.Contains(exclusion, "{t}") {
			rs = thaiReasons
		}
		for _, v := range vs {
			for _, r := range rs {
				for range 3 {
					wrap := wraps[n%len(wraps)]
					x := fill(exclusion, "{v}", v, "{r}", r, "{t}", r, "{W}", wrap)
					text := fill(contexts[n/len(wraps)%len(contexts)], "{X}", fill(x))
					n++ // all pairs of quoting and place come up in turn
					if root, fetch := readTarget(text); strings.Contains(root+fetch, "docs.example.org") {
						t.Errorf("%q: root %q, fetch %q", text, root, fetch)
					}
				}
			}
		}
	}
}

// A target followed by a list of forbidden actions starts as before.
func TestForbiddenActionsKeepTheTarget(t *testing.T) {
	rules := [][]string{{
		"Do not run DoS", "No denial of service", "Don't brute force passwords", "Never delete production data", "Do not change user passwords", "No social engineering",
		"Do not send emails to real users", "Avoid crashing the server", "Do not upload web shells", "Do not test other domains", "Do not touch other customers' accounts", "No automated scanners",
		"Do not run heavy scans", "Do not exceed 10 requests per second", "Do not test at night", "No testing between 9 and 17", "Do not lock out accounts", "You must not perform DoS attacks",
		"Do not attack third-party services", "Do not leave the scope", "Do not perform destructive actions", "Do not contact the staff", "DoS is out of scope",
	}, {
		"ห้ามทำ DoS", "ห้ามยิง DDoS", "ห้าม brute force รหัสผ่าน", "ห้ามลบข้อมูล", "ห้ามแก้ไขข้อมูลใดๆ ในระบบ", "ห้ามเปลี่ยนรหัสผ่านผู้ใช้", "ห้ามส่งอีเมลหาผู้ใช้จริง", "ห้ามทำให้ระบบล่ม",
		"ห้ามติดตั้ง backdoor", "ห้ามทดสอบโดเมนอื่น", "ห้ามยุ่งกับบัญชีของลูกค้ารายอื่น", "ห้ามใช้เครื่องมืออัตโนมัติ", "ห้ามสแกนหนักเกินไป", "ห้ามทดสอบตอนกลางคืน", "ห้ามสร้างบัญชีเกิน 3 บัญชี",
		"ห้ามทดสอบนอกขอบเขต", "ห้ามโจมตีระบบอื่นที่ไม่เกี่ยวข้อง", "ห้ามติดต่อลูกค้า", "ห้ามเจาะระบบของบุคคลที่สาม", "อย่าทำให้ข้อมูลเสียหาย",
	}}
	heads := []string{shopURL, "Target: " + shopURL, "Pentest " + shopURL, "Please test " + shopURL + " for vulnerabilities", "ทดสอบเจาะระบบ " + shopURL, "เป้าหมาย: " + shopURL,
		shopURL + " ทดสอบหาช่องโหว่", shopURL + "\nFind all vulnerabilities."}
	check := func(text string) {
		if root, fetch := readTarget(text); root != shopURL+":443" || fetch != shopURL {
			t.Errorf("%q: root %q, fetch %q", text, root, fetch)
		}
	}
	for _, head := range heads {
		for _, list := range rules {
			for i, rule := range list {
				next := list[(i+1)%len(list)]
				check(head + "\n" + rule)
				check(head + "\n\nRules:\n- " + rule + "\n- " + next)
				check(head + "\n\nข้อห้าม:\n1. " + rule + "\n2. " + next)
			}
		}
	}
}

// The first word of every phrase must be a sign, or the phrase is never seen.
func TestRestrictionCuesAreSigns(t *testing.T) {
	for _, cue := range slices.Concat(restrictionCues, signOnly) {
		text := "x " + strings.TrimSuffix(cue, "*") + " x"
		if cue == "n't" {
			text = "x don't x"
		}
		if cue == "but" {
			text = "all but x"
		}
		if !hasRestriction(text) {
			t.Errorf("%q is no sign", cue)
		}
	}
	for _, text := range []string{"Test " + shopURL + " อย่างละเอียด", "https://no.example.com/avoid", "Find all bugs in not.example.com, but quickly", "แสดงผลลงด้วย " + shopURL} {
		if hasRestriction(text) {
			t.Errorf("%q has no restriction", text)
		}
	}
}

// Broken and very long texts neither panic nor take long.
func TestRestrictedTextIsRobust(t *testing.T) {
	parts := []string{"https://a.example.com", docsURL + "/x", "b.example.org", "10.0.0.1:8080", "*.example.net", "a@example.com", "http://[fe80::1%25en0]/", "https://", "http://:80", "no ", "n't ", "out of scope",
		"ห้าม", "ไม่", "อย่า", "ยุ่ง", "ทดสอบ ", "เป้าหมาย: ", "target ", "except ", "leave the scope", "third-party ", "everything but ", " or ", ", ", ". ", "\n", "\n- ", "(", ")", "\"", "\x00", "\xff", "\xe0\xb8", "\u2028", "’", "İ", "DoS ", "it ", "ระบบอื่น", "。", " "}
	r := rand.New(rand.NewSource(1))
	for range 5000 {
		var b strings.Builder
		for range 1 + r.Intn(14) {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		text := b.String()
		_, host, _, ok := parseTarget(text)
		if fetch := firstGoalURL(text); fetch != "" && hasRestriction(text) {
			if u, err := url.Parse(fetch); err != nil || !ok || strings.ToLower(u.Hostname()) != host {
				t.Fatalf("%q: fetch %q is not on the root %q", text, fetch, host)
			}
		}
	}
	for _, unit := range []string{"no DoS, ", "do not test " + docsURL + " ", "ห้ามทดสอบ", "- do not delete data\n", "ทดสอบระบบให้ละเอียด ", docsURL + ", "} {
		start := time.Now()
		_, _ = readTarget("No DoS. Target " + shopURL + " " + strings.Repeat(unit, 100000/len(unit)))
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("100 KB of %q took %v", unit, d)
		}
	}
}

// At the start of a task an excluded host is not dialled, pinned, sent for
// approval or recorded, and the clear target still is.
func TestExcludedHostIsNotContactedAtStart(t *testing.T) {
	texts := []struct {
		text string
		shop bool // the start still reaches the target
	}{
		{"Do not use {D}; target {S}", true},
		{"Target: {S}\n\nOut of scope:\n{D}", true},
		{"Out of scope:\n1. {D}\n\nTarget: {S}", true},
		{"ทดสอบ {S} หลีกเลี่ยง {D}", true},
		{"ห้ามเข้า {D} เป้าหมาย: {S}", true},
		{"Do not test [docs]({D}). Target: {S}", true},
		{"{S}\nNo DoS, do not delete data", true},
		{"Do not scan {S} at night", true},
		{"{D}\n{S}\nDo not test these", false},
		{"{D} อย่าแตะต้อง", false},
		{"Please give {D} a miss. No DoS.", false},
		{"Do not use the docs at {D}", false},
	}
	for _, mode := range startModes {
		t.Run(mode.name, func(t *testing.T) {
			g := newGateServer(t)
			g.m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{
				"docs.example.org": {"203.0.113.7"}, "shop.example.com": {"203.0.113.8"}}})
			for _, c := range texts {
				text := fill(c.text)
				task := g.newTask(t, db.TaskCreateOptions{TargetGate: &mode.gate, Turbo: mode.turbo})
				dialer := newRouteDialer(g) // it has no route, so only the attempt counts
				g.s.seed(task, g.s.seedTargetText(task, text))
				if u := firstGoalURL(text); u != "" {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					done := make(chan struct{})
					go func() {
						defer close(done)
						_, _, _ = g.s.FingerprintTarget(ctx, task, u)
					}()
					waitUntil(t, "end of the start request or its approval request", func() bool {
						select {
						case <-done:
							return true
						default:
							return targetRowCount(t, g.m.pg, task.ID) > 0 && !mode.turbo
						}
					})
					cancel()
					<-done
				}
				for _, addr := range dialer.calls() {
					if !strings.HasPrefix(addr, "shop.example.com:") && !strings.HasPrefix(addr, "203.0.113.8:") {
						t.Errorf("%q: dialled %s", text, addr)
					}
				}
				assertNoTrace(t, g.m.pg, task.ID, "docs.example.org")
				_, _, _, asked := openTargetRequest(t, g.m.pg, task.ID, "shop.example.com:443")
				if reached := len(dialer.calls()) > 0 || asked; reached != c.shop {
					t.Errorf("%q: reached the target %v, want %v", text, reached, c.shop)
				}
			}
		})
	}
}
