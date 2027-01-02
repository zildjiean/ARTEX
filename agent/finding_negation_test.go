package agent

import (
	"testing"
)

func TestDeniedDefectIsNone(t *testing.T) {
	type text struct{ class, name string }
	for _, c := range []text{
		{"Recon", "No XSS found in the search page"}, {"no_xss", "Informational note"}, {"Application Info", "No XSS was found"},
		{"Recon", "XSS not found"}, {"Recon", "XSS: not found"}, {"Recon", "XSS - none"}, {"Recon", "XSS (not found)"}, {"Recon", "XSS was not detected in q"},
		{"Recon", "No open redirect in login"}, {"no open redirect", "Login"}, {"Recon", "The server reports no directory listing"},
		{"Recon", "No reflected or stored XSS"}, {"Recon", "No open redirect or XSS"}, {"Recon", "No evidence of XSS"}, {"Recon", "Not vulnerable to XSS"},
		{"Recon", "Search isn't vulnerable to cross-site scripting"}, {"Recon", "Site without XSS"}, {"Recon", "Does not allow clickjacking"},
		{"Recon", "XSS false positive"}, {"Recon", "False positive: XSS in q"}, {"Recon", "XSS is fixed"}, {"Recon", "Fixed XSS in q"}, {"non-xss", "Note"},
		{"Recon", "No access to data of another user"}, {"Recon", "IDOR not possible"}, {"Recon", "No XSS, no CSRF, no open redirect"},
	} {
		if k := (findingClaim{class: c.class, name: c.name}).kind(); k == claimPage || k == claimChain {
			t.Errorf("%q %q is asked for a picture", c.class, c.name)
		}
	}
	for _, c := range []text{
		{"XSS", "Reflected XSS in q"}, {"web", "XSS, no CSP"}, {"web", "XSS (no CSP)"}, {"web", "XSS without user interaction"}, {"web", "XSS: no login needed"},
		{"web", "No output encoding allows XSS"}, {"web", "No XSS filter in the search"}, {"web", "No protection against XSS"}, {"web", "No findings before: XSS in q"},
		{"web", "XSS in the Not Found page"}, {"web", "XSS not found page"}, {"web", "XSS not blocked by the WAF"}, {"web", "XSS still not fixed"}, {"web", "XSS fixed, still works with a tab"},
		{"web", "Fixed XSS is back again"}, {"web", "Not only XSS"}, {"web", "No XSS in q, XSS in r"}, {"web", "No CSRF, but open redirect in next"},
		{"web", "Not a false positive: XSS in q"}, {"web", "XSS not confirmed in a browser"}, {"web", "XSS did not run"}, {"web", "Open admin page without login"},
		{"web", "No login needed for data of another user"}, {"web", "No rate limit. XSS in q"},
	} {
		if k := (findingClaim{class: c.class, name: c.name}).kind(); k != claimPage {
			t.Errorf("%q %q is not asked for a picture", c.class, c.name)
		}
	}
	for _, name := range []string{"No CSP header", "Missing CSP allows XSS", "Without HSTS"} {
		if k := (findingClaim{class: "web", name: name}).kind(); k != claimHidden {
			t.Errorf("%q is %v", name, k)
		}
	}
	// A chain that needs no XSS does not rest on one.
	chain := findingClaim{class: "attack_chain", name: "Takeover chain", summary: "SQL injection gives the password. No XSS needed."}
	if chain.restsOnXSS() || chain.onPage(nil) {
		t.Error("a denied XSS carries the chain")
	}
	if chain.summary = "XSS, then a cookie without HttpOnly; no CSP"; !chain.restsOnXSS() {
		t.Error("the XSS of the chain is gone")
	}
}
