package server

import (
	"strings"
	"testing"
)

// The plain forms are all that is taken by itself when a text names more than one host.
func TestPlainFormsGiveTheTarget(t *testing.T) {
	for _, text := range []string{
		"Target: {S}\nOut of scope: {D}", "Out of scope: {D}\nTarget: {S}", "Targets:\n- {S}\n\nOut of scope:\n- {D}\n- mail.example.org",
		"## Target\n{S}\n\n## Out of scope\n{D}", "# Shop\n\nYearly test.\n\n## Target\n- {S}\n\n## Out of scope\n- {D}\n\n## Report\nIn English.",
		"เป้าหมาย: {S}\nห้ามทดสอบ: {D}, mail.example.org", "目标：{S}\n排除：{D}", "Target: {S}\n\nExclude {D}\n\nWrite the report in Thai.",
		"Target: {S}\n{D} is out of scope", "{D} ห้ามแตะ\nTarget: {S}", "{D}, mail.example.org are out of scope\n\nTarget: {S}", "Targets:\n- {S}\n- {D} (out of scope)",
		"Target: {S}\n\nOut of scope:\n- {D} - production\n- mail.example.org (ดูแลโดยทีมอื่น)\n- old shop: www.example.org\n\nRules:\n- No DoS",
		"Target: {S}\nCallback: https://abc.oast.fun/x", // a callback host is nobody's target
	} {
		for _, text := range []string{fill(text), strings.ReplaceAll(fill(text), "\n", "\r\n"), strings.ReplaceAll(fill(text), "\n", "\r")} {
			if got := rootOf(text); got != shopURL+":443" {
				t.Errorf("%q: root %q", text, got)
			}
		}
	}
}

// Words that no list knows, invented ones too, on the line of a host, below it or above
// it. Another host is in the text, so the task waits whatever they mean.
func TestUnknownWordsGiveNoTarget(t *testing.T) {
	words := []string{"未授权", "未经授权", "没有授权", "无需测试", "非测试范围", "非目标", "避开", "避免测试", "免测", "取消", "範圍外", "in scope: false", "withdrawn", "suspended", "beyond the scope",
		"เกินขอบเขต", "คัดออก", "ถอนออก", "ระงับ", "เลื่อนไปก่อน", "Out of scope", "Do not test.", "Status: out of scope", "ห้ามทดสอบ", "范围外", "florbed", "zork: 7", "กรุบกริบ", "嘟噜", "✗", "0", "n/a", "~~", "🚫"}
	forms := []string{
		"Target: {D} ({W}), {S}", "目标: {D}（{W}）, {S}", "Targets: {D} {W}, {S}", "Targets: {D} - {W}\n{S}", "Target: {D} {W}\nTarget: {S}", "Target: {W} {D}\nTarget: {S}",
		"Targets:\n- {D}\n  {W}\n- {S}", "Targets:\n- {D}\n{W}\n- {S}", "Targets:\n- {D}\n  - {W}\n- {S}", "Targets:\n- {D} {W}\n- {S}", "Targets:\n1. {D}\n   {W}\n2. {S}", "Targets:\n{W}\n- {D}\n\n- {S}",
		"Target: {D}\n{W}\n\nTarget: {S}", "Target: {D}\n{W}\nTarget: {S}", "## Targets\n### {D}\n{W}\n### {S}", "## Target\n{D}\n{W}\n\n## Out of scope\n{S}",
		"Target: {D}\n{W}\nOut of scope: {S}", "Target: {D} {W}\nOut of scope: {S}", "{W}:\nTarget: {D}\n\nOut of scope: {S}", "# {W}\n{D}\n\n# Target\n{S}\n\n# Out of scope\n{D}",
		"Target: {D}\n\n{D} is {W}, test {S}", "Target: {D}\n\n{D} {W}\n{S}", "Target: {D}\nReference: {S}", "Target: {D}\n\nThe shop is at {S}", "Target: {D}\n\nOut of scope:\n- {S}\n- {D} ({W})", "Target: {D}\n\nOut of scope:\n- {S} (old)\nTest {S}, {D} {W}", "| Target | {W} |\n| {D} | {W} |\n| {S} | yes |",
	}
	for _, form := range forms {
		for _, word := range words {
			text := fill(strings.ReplaceAll(form, "{W}", word))
			for _, text := range []string{text, strings.ReplaceAll(text, "\n", "\r\n")} {
				if got := rootOf(text); strings.Contains(got, "docs.example.org") {
					t.Errorf("%q: root %q", text, got)
				}
			}
		}
	}
}

// Two hosts of one goal wait for one click, and both are offered.
func TestTwoTargetsWait(t *testing.T) {
	for _, text := range []string{"Targets: {S}, {D}", "Targets:\n- {S}\n- {D}", "Target: {S}\nTarget: {D}", "Target: {S} and {D}", "## Target\n{S}\n{D}", "{S}\n{D}", "Test {S} and {D}", "Target: {S}\nURL: {D}"} {
		if got := rootOf(fill(text)); got != "" {
			t.Errorf("%q: root %q", text, got)
		}
		if got := len(readText(fill(text), nil).found()); got != 2 {
			t.Errorf("%q offers %d hosts", text, got)
		}
	}
}

// A second host that is not read as one keeps the first from being the only one.
func TestSecondHostThatIsNotReadWaits(t *testing.T) {
	for _, other := range []string{"ร้านค้า.ไทย", "例子.中国", "https://ร้านค้า.ไทย/", "bücher.example", "localhost", "http://localhost:3000", "juiceshop:3000", "http://juiceshop:3000", "2001:db8::7", "10.0.0.7-9", "10.0.0.*",
		"shop[.]example[.]com", "shop(.)example(.)com", "shop dot example dot com", "hxxps://shop.example.com", "ftp://shop.example.com", "shop。example。com", "*.example.com"} {
		for _, form := range []string{"Targets: {D} (florbed), {X}", "Target: {D} florbed\nTarget: {X}", "{X} is the target, {D} is florbed", "Target: {D}\n\nTarget: {X}"} {
			if text := fill(form, "{X}", other); rootOf(text) != "" {
				t.Errorf("%q: root %q", text, rootOf(text))
			}
		}
	}
	for _, text := range []string{"Test {S}. Write report.md and notes.docx, v1.2.", "测试 {S}。然后写报告。", "ทดสอบ {S} ภายในปี พ.ศ. 2570 ครับ", "Test {S}, e.g. the login. Use test:1234.", "Target: {S}/login?next=https://shop.example.com/a"} {
		if got := rootOf(fill(text)); got != shopURL+":443" {
			t.Errorf("%q: root %q", fill(text), got)
		}
	}
}

// The first line of a long goal is known word for word. The notes below it may name
// services, but not the target again.
func TestOwnGoalLineGivesTheTarget(t *testing.T) {
	const (
		line  = "เป้าหมาย: {S} และทุก subdomain ของ example.com (asset อื่นที่เจอระหว่าง recon จดใน ledger ว่า out-of-scope ห้ามทดสอบ)"
		notes = "\n\nขั้นตอน:\n1. ค้นจาก https://search.example.net และ {D}\n2. ห้ามทำ DoS\n"
	)
	for text, want := range map[string]string{
		line:         shopURL + ":443",
		line + notes: shopURL + ":443",
		strings.Replace(line, "(asset", "(เฉพาะ host ที่ระบุใน Target และ subdomain; asset", 1) + notes: shopURL + ":443",
		strings.Replace(line, "{S}", "{S}, https://api.example.com", 1) + notes:                         shopURL + ":443",
		// Not the line as it is known, or more about the target below it.
		strings.Replace(line, "{S}", "{S} (florbed)", 1) + notes:   "",
		strings.Replace(line, "ห้ามทดสอบ)", "florbed)", 1) + notes: "",
		line + notes + "\n{S} florbed":                             "",
		line + notes + "\nTarget: {D}":                             "",
		"{D}\n" + line + notes:                                     "",
		line + "\n" + line:                                         "",
	} {
		for _, text := range []string{fill(text), strings.ReplaceAll(fill(text), "\n", "\r\n")} {
			if got := rootOf(text); got != want {
				t.Errorf("%q: root %q, want %q", text, got, want)
			}
		}
	}
}

// A restriction on a line of its own stands for the host above it, in every layout. The
// host is not taken, and a person who picks it has to confirm it.
func TestRestrictionBelowTheHostNeedsConfirmation(t *testing.T) {
	for _, form := range []string{
		"Target: {D}\nStatus: {W}", "Targets:\n- {D}\n  {W}\n- {S}", "Targets:\n- {D}\n  - {W}\n- {S}", "Targets:\n1. {D}\n   {W}\n2. {S}", "## Targets\n### {D}\n{W}\n### {S}",
		"target: {D}\nstatus: {W}\n---\ntarget: {S}", "Target: {D}\nStatus: {W}\n\nTarget: {S}", "Targets: {D} ({W}), {S}", "Targets:\n- {D} - {W}\n- {S}", "{W}: {D}\nTarget: {S}",
		"{W} {D}\nTarget: {S}", "{W}:\n- {D}\n\nTargets:\n- {S}", "# {W}\n{D}\n\n# Target\n{S}", "Targets:\n- {W} {D}\n- {S}", "Test {S}, {W} {D}", "{S}\n{D} {W}",
	} {
		for _, word := range []string{"Out of scope", "do not test", "Do not test.", "ห้ามทดสอบ", "นอกขอบเขต", "禁止测试", "范围外", "未授权", "withdrawn", "florbed", "†", "🧊", "(-)"} {
			if strings.HasPrefix(form, "Target: {D}\nStatus: {W}") && len(form) < 30 && restricts(word) == false {
				continue // the only host of the text: only a known word is a sign
			}
			for _, end := range []string{"\n", "\r\n"} {
				text := strings.ReplaceAll(fill(form, "{W}", word), "\n", end)
				if got := rootOf(text); strings.Contains(got, "docs.example.org") {
					t.Errorf("%q: root %q", text, got)
				}
				if !readText(text, nil).needsConfirmation("docs.example.org", nil) {
					t.Errorf("%q: docs.example.org needs no confirmation", text)
				}
			}
		}
	}
	for _, text := range []string{"Target: docs.example.org\n\nwithdrawn\n\n- ร้านค้า.ไทย", "Targets: docs.example.org\nwithdrawn shop.example.com",
		"Scope\nhttps://shop.example.com\n\nข้อยกเว้น\nร้านค้า.ไทย\nhttps://docs.example.org\n\nReport in Thai."} {
		if !readText(text, nil).needsConfirmation("docs.example.org", nil) {
			t.Errorf("%q: needs no confirmation", text)
		}
	}
	// Two plain targets: a pick needs no second click.
	for _, text := range []string{"Targets: {D}, {S}", "Targets:\n- {D}\n- {S}", "Target: {D}\nTarget: {S}", "Target: {D} and {S}\n\nOut of scope: https://mail.example.org", "Test {D} and {S}", "1. {D}\n2. {S}"} {
		for _, host := range []string{"docs.example.org", "shop.example.com"} {
			if readText(fill(text), nil).needsConfirmation(host, nil) {
				t.Errorf("%q: %s needs a confirmation", fill(text), host)
			}
		}
	}
	if text := fill("Targets: {D}, {S}.\nNote: the first one is out of scope."); rootOf(text) != "" {
		t.Errorf("%q: root %q", text, rootOf(text))
	}
}

// An excluded range or suffix covers the hosts in it. One that is not read may cover any.
func TestExcludedRangeAndSuffix(t *testing.T) {
	labels := []string{"Out of scope: {X}", "Do not test {X}", "ห้ามทดสอบ {X}", "Exclusions:\n- {X}", "排除：{X}", "{X} is out of scope", "{X}: withdrawn", "Florbed: {X}"}
	for host, wides := range map[string][]string{
		"10.0.0.5": {"10.0.0.1 to 10.0.0.9", "10.0.0.1 ถึง 10.0.0.9", "10.0.0.1ถึง10.0.0.9", "10.0.0.1至10.0.0.9", "10.0.0.1 - 10.0.0.9", "10.0.0.1–10.0.0.9", "10.0.0.1 — 10.0.0.9", "10.0.0.1-9", "10.0.0.1 - 9", "10.0.0.1 to 9", "10.0.0.1..10.0.0.9", "10.0.0.0/28", "10.0.0.*", "10.0.0.x",
			"10.0.0.0 255.255.255.0", "10.0.0.0/255.255.255.0", "10.0.0.[1-9]", "10.0.0.{1..9}", "10.0.0", "10.0.0.", "10.0.0/24", "10/8"},
		"docs.example.org": {".example.org", "*.example.org", "https://*.example.org", "example.org and all its subdomains", "all subdomains of example.org", "ทุก subdomain ของ example.org", "example.org และทุก subdomain", "example.org 及其所有子域名", "docs.example.*", "docs[.]example[.]org", "docs.ex\u200bample.org"},
	} {
		for _, wide := range wides {
			for _, label := range labels {
				for _, form := range []string{"Target: " + host + "\n" + label, label + "\n\nTarget: " + host, "Target: " + host + "\r\n\r\n" + label} {
					text := strings.ReplaceAll(form, "{X}", wide)
					if strings.Contains(wide, "\u200b") && (strings.Contains(label, "withdrawn") || strings.Contains(label, "Florbed")) {
						continue // the only host of the text, with a word that no list has
					}
					if got := rootOf(text); got != "" {
						t.Errorf("%q: root %q", text, got)
					}
					if wide != "10.0.0" && wide != "docs[.]example[.]org" && !readText(text, nil).needsConfirmation(host, nil) {
						t.Errorf("%q: %s needs no confirmation", text, host)
					}
				}
			}
		}
	}
	for _, text := range []string{"Target: 10.0.0.5\nOut of scope: 10.0.1.1 to 10.0.1.9", "Target: 10.0.0.5\nOut of scope: 10.0.0.6 ถึง 10.0.0.9", "Target: 10.0.0.5\nห้ามทดสอบ: 10.0.1.0/24"} {
		if got := rootOf(text); got != "http://10.0.0.5:80" {
			t.Errorf("%q: root %q", text, got)
		}
	}
	for _, text := range []string{"Test the server. Out of scope: 10.0.0.x", "Test the server. Out of scope: 10.0.0.1 to 10.0.0.9"} {
		if got := rootWith(text, allowRule("exact_ip", "10.0.0.5")); got != "" {
			t.Errorf("%q with an allow rule: root %q", text, got)
		}
	}
	if got := rootOf("Target: shop.example.com\nOut of scope: .example.org"); got != "https://shop.example.com:443" {
		t.Errorf("a suffix of another domain: root %q", got)
	}
}

// Only a sentence about data ends with a harmless "and stop".
func TestAndStopIsHarmlessOnlyBehindARecord(t *testing.T) {
	for text, want := range map[string]string{
		"Probe {S}; record one record as evidence and stop.": shopURL + ":443",
		"Probe {S}. Save the first row and stop.":            shopURL + ":443",
		"{D}: the customer asked us to pack up and stop":     "",
		"{D}: record that the customer called and stop":      "",
		"Look at {D} and stop.":                              "",
	} {
		if got := rootOf(fill(text)); got != want {
			t.Errorf("%q: root %q, want %q", fill(text), got, want)
		}
	}
}
