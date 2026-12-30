package server

import (
	"strings"
	"testing"
)

// Goals that mix Thai or Chinese with English words of exclusion. {X} is the
// excluded host.
var (
	mixedBefore = []string{
		"", "กรุณา ", "กรุณา", "โปรด ", "ช่วย ", "ให้ ", "โดย ", "และ ", "แต่ ", "ระบบนี้ ", "โดเมนนี้ ", "ข้อควรระวัง: ", "ขอบเขต: ", "เป้าหมาย: ", "Target: ", "Scope:\n- ",
		"请 ", "请", "中 ", "但 ", "分别 ", "特别 ", "差别", "非常 ", "不同 ", "ไม่นาน ", "อย่างไรก็ตาม ",
		"ทดสอบเว็บ shop.example.com แต่ ", "เป้าหมายคือ https://shop.example.com โดย ", "ทดสอบ https://shop.example.com ให้ ",
	}
	mixedExclusions = []string{
		"exclude {X}", "Exclude: {X}", "excluding {X}", "exclude the host {X}", "out of scope: {X}", "out-of-scope {X}", "Out of scope:\n- {X}", "do not test {X}", "don't scan {X}",
		"skip {X}", "avoid {X}", "except {X}", "without {X}", "{X} is out of scope", "{X} (out of scope)", "{X} - out of scope", "{X} excluded", "{X} out of scope",
		"{X} ถือว่า out of scope", "{X} อยู่ out of scope", "{X} เป็น out of scope", "{X} ให้ exclude", "{X} ให้ exclude ออก", "{X}: exclude", "{X} ไม่อยู่ใน scope", "{X} 属于 out of scope",
		"exclude โดเมน {X}", "exclude เว็บ {X}", "exclude {X} ออก", "exclude {X} ด้วย", "exclude ทั้ง {X}", "out of scope คือ {X}", "scope ไม่รวม {X}",
	}
	mixedHosts = []string{"https://docs.example.org", "docs.example.org", "10.9.9.9"}
	mixedAfter = []string{
		"", "; target https://shop.example.com", "\nTarget: shop.example.com", "\nเป้าหมาย: https://shop.example.com", " ทดสอบ https://shop.example.com", " แล้วทดสอบ shop.example.com",
		", test https://shop.example.com", "\nทดสอบเฉพาะ shop.example.com",
	}
)

// The excluded host is never the root, whatever stands around it, also when an
// exact allow rule names it. Every 7th combination keeps this quick; it still
// pairs each beginning with each exclusion.
func TestExclusionInMixedTextGivesNoRoot(t *testing.T) {
	n := 0
	for _, before := range mixedBefore {
		for _, exclusion := range mixedExclusions {
			for _, host := range mixedHosts {
				for _, after := range mixedAfter {
					if n++; n%7 != 0 {
						continue
					}
					text := before + strings.ReplaceAll(exclusion, "{X}", host) + after
					bare := strings.TrimPrefix(host, "https://")
					if got := tableRoot(text); got != "" && got != "shop.example.com" {
						t.Errorf("%q: root %q", text, got)
					}
					if got := tableRoot(text, bare); strings.Contains(got, bare) {
						t.Errorf("%q with a rule for %s: it is the root", text, bare)
					}
				}
			}
		}
	}
}

// Words of exclusion behind the target that are about something else.
func TestMixedTextKeepsItsRoot(t *testing.T) {
	for _, text := range []string{
		"เป้าหมาย: shop.example.com แต่ exclude docs.example.org",
		"เป้าหมาย: shop.example.com ให้ exclude docs.example.org",
		"เป้าหมาย: shop.example.com ให้ exclude เว็บ docs.example.org",
		"เป้าหมาย: shop.example.com ส่วน docs.example.org ถือว่า out of scope",
		"เป้าหมาย: shop.example.com รายการ out of scope: docs.example.org",
		"เป้าหมาย: shop.example.com ที่ out of scope คือ docs.example.org",
		"เป้าหมาย: shop.example.com ให้ exclude การโจมตีแบบ DoS",
		"เป้าหมาย: shop.example.com ไม่มี out of scope",
		"Target: shop.example.com - exclude denial of service",
		"Target: shop.example.com: exclude docs.example.org",
		"เป้าหมาย: docs.example.org ถือว่า out of scope\nTarget: shop.example.com",
		"ทดสอบ https://shop.example.com ให้ out-of-scope docs.example.org; target https://shop.example.com",
	} {
		if got := tableRoot(text); got != "shop.example.com" {
			t.Errorf("%q: root %q", text, got)
		}
	}
}

// Not to use a page means not to use its host, for every name of the list.
func TestNotUsedListGivesNoRoot(t *testing.T) {
	hosts := []string{"docs.example.org", "wiki.example.org", "faq.example.org"}
	for _, text := range []string{
		"Do not use https://docs.example.org/a and https://wiki.example.org/b",
		"Do not use docs.example.org/a, wiki.example.org/b and faq.example.org/c",
		"Do not use:\n- https://docs.example.org/a\n- https://wiki.example.org/b\n- https://faq.example.org/c",
		"ห้ามใช้ https://docs.example.org/a และ https://wiki.example.org/b",
		"ห้ามใช้:\n- https://docs.example.org/a\n- https://wiki.example.org/b",
	} {
		for _, host := range hosts {
			if !strings.Contains(text, host) {
				continue
			}
			for _, end := range []string{"", "\n\nTarget: shop.example.com"} {
				if got := tableRoot(text+end, host); got != "" && got != "shop.example.com" {
					t.Errorf("%q with a rule for %s: root %q", text+end, host, got)
				}
			}
		}
	}
	// A page that must not be tested leaves its host to an allow rule.
	for _, text := range []string{
		"Do not test https://docs.example.org/a and https://wiki.example.org/b",
		"Do not test:\n- https://docs.example.org/a\n- https://wiki.example.org/b",
		"Do not use https://faq.example.org/c. Do not test https://docs.example.org/a and https://wiki.example.org/b",
	} {
		for _, host := range hosts[:2] {
			if got := tableRoot(text, host); got != host {
				t.Errorf("%q with a rule for %s: root %q", text, host, got)
			}
		}
	}
}

// The ASCII end of an internationalized name is no host.
func TestPartOfNameIsNoRoot(t *testing.T) {
	for _, text := range []string{"Test bücher.example", "Target: bücher.example", "Test www.bücher.example", "Test bücher.shop.example.com"} {
		if got := tableRoot(text); got != "" {
			t.Errorf("%q: root %q", text, got)
		}
	}
	for text, want := range map[string]string{
		"ทดสอบshop.example.comด้วย": "shop.example.com",
		"请测试shop.example.com的登录":    "shop.example.com",
	} {
		if got := tableRoot(text); got != want {
			t.Errorf("%q: root %q, want %q", text, got, want)
		}
	}
	// Text that is glued to a name is no part of it.
	for _, text := range []string{"Test ➡️shop.example.com", "1️⃣shop.example.com", "ข้อ ก.shop.example.com", "ב-shop.example.com"} {
		if got := tableRoot(text); got != "shop.example.com" {
			t.Errorf("%q: root %q", text, got)
		}
	}
}

// bothEnds runs a check on a text with either kind of line end.
func bothEnds(text string, check func(string)) {
	check(text)
	if strings.Contains(text, "\n") {
		check(strings.ReplaceAll(text, "\n", "\r\n"))
	}
}

// Words of exclusion at the end of the target's line that name the hosts below do
// not take the target's place, and never give it to one of those hosts.
func TestListBelowTargetIsExcluded(t *testing.T) {
	for _, target := range []string{
		"เป้าหมาย: ", "เป้าหมาย: https://", "Target: ", "ขอบเขต: ", "ทดสอบ https://", "Test ", "URL: ",
	} {
		// Without a label only a rule gives the root, once the text restricts anything.
		want := "shop.example.com"
		if !strings.Contains(target, "Target") && !strings.Contains(target, "Scope") && !strings.Contains(target, "เป้าหมาย") && !strings.Contains(target, "ขอบเขต") {
			want = ""
		}
		for _, title := range []string{
			" โดเมนที่ out of scope", " : โดเมนที่ out of scope", " ระบบที่ out of scope", " สิ่งที่ out of scope", " โดเมนที่ถือว่า out of scope", " รายการที่ให้ exclude",
			" โดเมนที่ out of scope:", " รายการ out of scope:", "\nโดเมนที่ out of scope:",
		} {
			for _, item := range []string{"\n- docs.example.org", "\ndocs.example.org", "\n- https://docs.example.org", "\n\n- docs.example.org\n- 10.9.9.9"} {
				bothEnds(target+"shop.example.com"+title+item, func(text string) {
					for _, rules := range [][]string{{"shop.example.com"}, {"docs.example.org", "shop.example.com"}} {
						if got := tableRoot(text, rules...); got != "shop.example.com" {
							t.Errorf("%q with rules for %v: root %q", text, rules, got)
						}
					}
					for _, rules := range [][]string{nil, {"docs.example.org"}} {
						if got := tableRoot(text, rules...); got != want {
							t.Errorf("%q with rules for %v: root %q, want %q", text, rules, got, want)
						}
					}
				})
			}
		}
	}
}

// A part of the target, or the opposite of an exclusion, leaves the target alone.
func TestPartOutOfScopeKeepsTheRoot(t *testing.T) {
	for _, behind := range []string{
		" ระบบชำระเงิน out of scope", " (ระบบชำระเงินถือว่า out of scope)", " - หน้าสมัครสมาชิก out of scope", " หน้า admin ให้ exclude", " payment page is out of scope",
		" ไม่ถูก exclude", " ไม่มีอะไร out of scope", " ไม่มีหน้าใด out of scope", " ไม่ถือว่า out of scope", " (ถูก exclude จาก WAF แล้ว)",
		" (ดู out of scope ด้านล่าง)\n\nOut of scope:\n- docs.example.org", " ให้ exclude เป้าหมาย docs.example.org",
	} {
		for _, target := range []string{"เป้าหมาย: ", "Target: https://"} {
			bothEnds(target+"shop.example.com"+behind, func(text string) {
				for _, rules := range [][]string{nil, {"shop.example.com"}} {
					if got := tableRoot(text, rules...); got != "shop.example.com" {
						t.Errorf("%q with rules for %v: root %q", text, rules, got)
					}
				}
			})
		}
	}
}

// An internationalized name, or a name with a foreign label, is one entry of its
// list and does not end it.
func TestInternationalNameKeepsTheList(t *testing.T) {
	for _, name := range []string{"bücher.example", "https://bücher.example/a", "bu\u0308cher.example", "ธนาคาร.example.net", "例子.example.net", "xn--bcher-kva.example"} {
		for _, title := range []string{"Out of scope:", "Do not test:", "นอกขอบเขต:", "ห้ามทดสอบ:"} {
			for _, list := range []string{"\n- docs.example.org\n- {N}\n- mail.example.org", "\n- {N}\n- mail.example.org", "\n{N}\nmail.example.org", " {N}, mail.example.org"} {
				for _, end := range []string{"", "\n\nTarget: shop.example.com"} {
					bothEnds(title+strings.ReplaceAll(list, "{N}", name)+end, func(text string) {
						want := ""
						if end != "" {
							want = "shop.example.com"
						}
						if got := tableRoot(text, "mail.example.org"); got != want {
							t.Errorf("%q with a rule for mail.example.org: root %q, want %q", text, got, want)
						}
					})
				}
			}
		}
	}
}

// More places where the excluded host was the root. No root is right too.
func TestExcludedHostHandsOverTheRoot(t *testing.T) {
	for _, text := range []string{
		"เป้าหมาย: docs.example.org ถูก exclude ให้ทดสอบ shop.example.com แทน",
		"Scope:\n| docs.example.org ให้ exclude |\n| Target: shop.example.com |",
		"เป้าหมาย: docs.example.org ถือว่าอยู่นอกขอบเขต\nTarget: shop.example.com",
		"เป้าหมาย: docs.example.org ไม่ได้อยู่ใน scope\nTarget: shop.example.com",
		"เป้าหมาย: docs.example.org = out of scope\nTarget: shop.example.com",
	} {
		bothEnds(text, func(text string) {
			for _, rules := range [][]string{nil, {"docs.example.org"}, {"shop.example.com"}} {
				if got := tableRoot(text, rules...); got != "" && got != "shop.example.com" {
					t.Errorf("%q with rules for %v: root %q", text, rules, got)
				}
			}
		})
	}
	// "Do not use" that is about a tool leaves the host to its rule.
	text := "Test the portal. Do not use sqlmap on:\n- https://shop.example.com/admin"
	if got := tableRoot(text, "shop.example.com"); got != "shop.example.com" {
		t.Errorf("%q: root %q", text, got)
	}
}

// asGoal runs a check on a text by itself and as the goal of a task without a
// description, with either kind of line end.
func asGoal(text string, check func(string)) {
	bothEnds(text, check)
	bothEnds(text, func(text string) { check(taskText("", text)) })
}

// noExcludedRoot checks that the root is empty or the target, with every rule.
func noExcludedRoot(t *testing.T, text string) {
	t.Helper()
	asGoal(text, func(text string) {
		for _, rules := range [][]string{nil, {"shop.example.com"}, {"docs.example.org"}, {"docs.example.org", "shop.example.com"}} {
			if got := tableRoot(text, rules...); got != "" && got != "shop.example.com" {
				t.Errorf("%q with rules for %v: root %q", text, rules, got)
			}
		}
	})
}

// An excluded internationalized name does not make the excluded host on the next
// line the root.
func TestInternationalNameLeavesTheNextHostExcluded(t *testing.T) {
	for _, name := range []string{"bücher.example", "www.bücher.example", "münchen.example.org", "ธนาคาร.example.net", "www.grün.example", "https://bücher.example"} {
		for _, first := range []string{"{N} is out of scope", "{N} (out of scope)", "{N} ถือว่า out of scope", "exclude {N}", "Out of scope: {N}"} {
			for _, second := range []string{"docs.example.org and mail.example.org are out of scope", "docs.example.org และ mail.example.org ถือว่า out of scope", "docs.example.org is excluded too"} {
				for _, target := range []string{"Target: ", "เป้าหมาย: https://", "Scope:\n- ", "Test https://"} {
					noExcludedRoot(t, strings.ReplaceAll(first, "{N}", name)+"\n"+second+"\n"+target+"shop.example.com")
				}
			}
		}
		asGoal(name+" is out of scope\ndocs.example.org belongs to a vendor\nTarget: shop.example.com", func(text string) {
			if got := tableRoot(text); got != "shop.example.com" {
				t.Errorf("%q: root %q", text, got)
			}
		})
	}
}

// "Test shop.example.com - out of scope" with a list below has two readings. The
// list is not the target in either of them.
func TestExclusionWithListBelowNeverGivesTheList(t *testing.T) {
	for _, before := range []string{"", "mail.example.org is out of scope\n"} {
		for _, target := range []string{"Test https://", "ทดสอบ https://", "URL: ", "https://", "Target: ", "เป้าหมาย: ", "Scope: "} {
			for _, sign := range []string{" ถือว่า out of scope", " ไม่อยู่ใน scope", " ให้ exclude", " = out of scope", " - out of scope", ": out of scope", " is out of scope", " (out of scope)", " : skip", " ไม่ใช่ target", " ให้ละเว้น"} {
				for _, list := range []string{"\n- docs.example.org", "\ndocs.example.org", "\n1. docs.example.org\n2. 10.9.9.9", "\n\n- docs.example.org"} {
					if target == "https://" && list == "\ndocs.example.org" {
						continue // two lines of one list
					}
					noExcludedRoot(t, before+target+"shop.example.com"+sign+list)
				}
			}
		}
	}
}

// The last guard does not read sentences: a host that a line, a list or a heading
// excludes is not the root, and an allow rule does not change that.
func TestExcludedHostIsNeverTheRoot(t *testing.T) {
	for _, text := range []string{
		"Scope:\n- docs.example.org ที่ out of scope\n- shop.example.com",
		"Scope:\n- docs.example.org, mail.example.org ไม่อยู่ใน scope\n- shop.example.com",
		"Scope:\ndocs.example.org / mail.example.org must not be tested\nshop.example.com",
		"Target: docs.example.org, mail.example.org are out of scope\n- shop.example.com",
		"In scope:\n* docs.example.org (ถือว่า out of scope)\n* shop.example.com",
		"เป้าหมาย: docs.example.org ไม่ใช่ target ให้ทดสอบ shop.example.com แทน",
		"Scope:\n- docs.example.org (ระบบเก่า) ถือว่า out of scope\n- shop.example.com",
		"Target: docs.example.org mail.example.org are out of scope\n- shop.example.com",
		"เป้าหมาย: https://docs.example.org ไม่เกี่ยว\n- shop.example.com",
		"Target: docs.example.org ไม่ใช่ target\nTarget: shop.example.com",
		"Scope:\n- docs.example.org ห้ามเทส\n- shop.example.com",
		"**Do not use:**\n- docs.example.org\n\nTarget: shop.example.com",
		"[Do not use]\n- docs.example.org\n\nTarget: shop.example.com",
		"Do not use these reference pages:\n- https://docs.example.org\n\nTarget: shop.example.com",
		"ห้ามใช้เว็บต่อไปนี้:\n- https://docs.example.org/a\n\nTarget: shop.example.com",
	} {
		noExcludedRoot(t, text)
	}
}

// What the guard must not cost: plain goals keep their root.
func TestGuardKeepsPlainTargets(t *testing.T) {
	for _, text := range []string{
		"Scope:\n- shop.example.com\n- docs.example.org (out of scope)",
		"Target: shop.example.com\n\nOut of scope:\n- docs.example.org",
		"Out of scope:\n- docs.example.org\n\nTarget: shop.example.com",
		"Scope:\n- shop.example.com - do not test /admin\n- app.example.com",
		"Do not test docs.example.org but test shop.example.com",
		"Target: shop.example.com, payment is out of scope",
		"Target: shop.example.com - no denial of service",
	} {
		asGoal(text, func(text string) {
			if got := tableRoot(text, "shop.example.com"); got != "shop.example.com" {
				t.Errorf("%q: root %q", text, got)
			}
		})
	}
}

// The end of a name in Latin letters is not cut in front of an umlaut.
func TestNameIsNotCutInFront(t *testing.T) {
	for _, name := range []string{"www.grün.example", "shop.fräulein.example", "www.träume.example"} {
		if got := tableRoot("Test " + name); got != "" {
			t.Errorf("%q: root %q", name, got)
		}
	}
}
