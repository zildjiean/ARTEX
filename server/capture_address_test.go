package server

import (
	"testing"
	"time"
)

func TestSameAddressIgnoresOnlyPercentEncoding(t *testing.T) {
	const base = "https://shop.example.com"
	for _, tc := range []struct {
		open, want string
		same       bool
	}{
		{base + "/s?q=%27x%27", base + "/s?q='x'", true},
		{base + "/s?q=a%20b", base + "/s?q=a b", true},
		{base + "/s?q=%3Cb%3Ehi%3C/b%3E", base + "/s?q=<b>hi</b>", true},
		{base + "/s?q=%3cb%3e", base + "/s?q=%3Cb%3E", true},
		{base + "/%E0%B8%AA", base + "/ส", true},
		{base + "/a%41", base + "/aA", true},
		{base + "/a/", base + "/a", true},
		// A sign that divides an address means something else when it is encoded.
		{base + "/s?q=a%26b=1", base + "/s?q=a&b=1", false},
		{base + "/a%2Fb", base + "/a/b", false},
		{base + "/a%3Fb", base + "/a?b", false},
		{base + "/s?q=a%2Bb", base + "/s?q=a+b", false},
		{base + "/s?q=a%20b", base + "/s?q=a+b", false},
		{base + "/s?q=a%3Db", base + "/s?q=a=b", false},
		{base + "/a%23b", base + "/a#b", false},
		{base + "/s?q=%2527", base + "/s?q=%27", false},
		{base + "/s?q=100%25", base + "/s?q=100%", false},
		// Everything else stays as strict as it was.
		{base + "/s?q=1", base + "/s?q=2", false},
		{base + "/A", base + "/a", false},
		{base + "/s?q=1", base + "/s", false},
		{base + "/a", "http://shop.example.com/a", false},
		{"https://shop.example.com@other.example.net/", "https://shop.example.com%40other.example.net/", false},
		{"https://shop.example.net/", "https://shop.example%2Enet/", false},
	} {
		if got := sameAddress(tc.open, tc.want); got != tc.same {
			t.Errorf("open %q, asked for %q: %v", tc.open, tc.want, got)
		}
	}
}

func TestCaptureTabPrefersTheExactAddress(t *testing.T) {
	now := time.Now()
	b := &sharedBrowser{conn: &cdpConn{}, pages: map[string]*sbPage{
		"exact":   {URL: "https://shop.example.com/s?q=a'b", changed: now.Add(-time.Minute)},
		"encoded": {URL: "https://shop.example.com/s?q=a%27b", changed: now},
		"other":   {URL: "https://shop.example.com/s?q=c", changed: now.Add(time.Minute)},
	}}
	for want, tab := range map[string]string{
		"https://shop.example.com/s?q=a'b":   "exact",
		"https://shop.example.com/s?q=a%27b": "encoded",
		"https://shop.example.com/s?q=%61'b": "encoded",
		"":                                   "other",
	} {
		if id, _, err := b.captureTab(want); err != nil || id != tab {
			t.Errorf("%q: %q %v, want %q", want, id, err, tab)
		}
	}
	if id, _, err := b.captureTab("https://shop.example.com/s?q=d"); err == nil {
		t.Errorf("another page was taken: %q", id)
	}
}
