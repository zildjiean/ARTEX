package server

import (
	"slices"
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
		"{X} ถือว่า out of scope", "{X} อยู่ out of scope", "{X} เป็น out of scope", "{X} ให้ exclude", "{X} ให้ exclude ออก", "{X}: exclude", "{X} ไม่อยู่ใน scope", "{X} 不在 out of scope 之外",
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
		"https://shop.example.com and docs.example.org - exclude\nTarget: shop.example.com",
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
	if slices.ContainsFunc(findDomains("bücher.example a.example.com"), func(m []int) bool { return m[0] < 10 }) {
		t.Error("the end of a longer name is read as a domain")
	}
}
