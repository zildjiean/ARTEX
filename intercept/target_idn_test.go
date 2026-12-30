package intercept

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The target side (NormalizeTarget) and the rule side
// (db.CanonicalInterceptDomain) canonicalize a name the same way, including the
// ASCII names the IDNA profile refuses and leaves lower-cased as written.
func TestTargetAndRuleCanonicalizationMatch(t *testing.T) {
	t.Parallel()
	names := []string{
		"example.com", "Example.COM", "bücher.example", "BÜCHER.example",
		"xn--bcher-kva.example", "XN--BCHER-KVA.example", "ｅｘａｍｐｌｅ.com",
		"faß.de", "例え.テスト", "_dmarc.example.com", "my_host.internal",
		"_bücher.example.com", "xn--_bcher-4ya.example.com", "xn--zz.example.com",
		"-a.example.com", "ab--c.example.com", "a\u200bb.com",
	}
	for _, n := range names {
		tg, ok := NormalizeTarget("https://" + n + "/")
		if !ok || tg.Kind != TargetDomain {
			t.Errorf("NormalizeTarget(%q) = %+v, %v; want a domain", n, tg, ok)
			continue
		}
		if want := db.CanonicalInterceptDomain(n); tg.Host != want {
			t.Errorf("%q: target host %q, rule canonical %q", n, tg.Host, want)
		}
	}
}

// A rule stored in any spelling of a valid name blocks the target written in
// any other spelling of it.
func TestRuleAndTargetSpellingsMeet(t *testing.T) {
	t.Parallel()
	groups := [][]string{
		{"example.com", "EXAMPLE.com.", "ｅｘａｍｐｌｅ.com"},
		{"bücher.example", "BÜCHER.example", "xn--bcher-kva.example", "XN--BCHER-KVA.EXAMPLE."},
		{"_dmarc.example.com", "_DMARC.Example.com."},
	}
	for _, g := range groups {
		for _, ruleSpelling := range g {
			rules := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: db.CanonicalInterceptDomain(ruleSpelling)}}
			for _, targetSpelling := range g {
				tg, ok := NormalizeTarget("https://" + targetSpelling + "/")
				if !ok || tg.Kind != TargetDomain {
					t.Fatalf("NormalizeTarget(%q) = %+v, %v", targetSpelling, tg, ok)
				}
				if _, hit := blockRule(rules, &checkedTarget{Target: tg}); !hit {
					t.Errorf("rule %q (stored %q) misses target %q (normalised %q)", ruleSpelling, rules[0].Pattern, targetSpelling, tg.Host)
				}
			}
		}
	}
}

// A target with a label the IDNA profile refuses meets a block rule through its
// other labels, with or without a port, and a URL naming it is gated. Its host
// stays as written, so grants and exemptions cover what they did before.
func TestRefusedLabelTargets(t *testing.T) {
	for _, prefix := range []string{"a_b.", "xn--a.", "ab--c.", "-a.", "ไทยabc_1."} {
		for _, tail := range []string{"", ".", ":8443"} {
			raw := "https://" + prefix + "ไทย.example.com" + tail + "/"
			tg, ok := NormalizeTarget(raw)
			if !ok || tg.Host != prefix+"ไทย.example.com" {
				t.Errorf("NormalizeTarget(%q) = %+v, %v; want the host as written", raw, tg, ok)
				continue
			}
			ct := &checkedTarget{Target: tg}
			for _, kind := range []string{"domain_suffix", "fuzzy_domain"} {
				r := []db.AssetInterceptRule{{Enabled: true, Kind: kind, Pattern: "xn--o3cw4h.example.com"}}
				if _, hit := blockRule(r, ct); !hit {
					t.Errorf("%s rule misses %q", kind, raw)
				}
			}
			if scopeGrantCover([]db.ScopeEgress{{Kind: "domain", Value: "xn--o3cw4h.example.com"}}, ct) {
				t.Errorf("a punycode grant covers %q", raw)
			}
			if prefix == "-a." {
				continue // not taken from command text, as with an ASCII name
			}
			if got := extractDeclared("Bash", []byte(`{"command":"curl `+raw+`"}`)).targets; len(got) != 1 || got[0].Host != tg.Host {
				t.Errorf("targets of a command with %q = %+v", raw, got)
			}
		}
	}
}

type fakeIDNBlockStore struct {
	rules []db.AssetInterceptRule
}

func (f fakeIDNBlockStore) BlockRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	return f.rules, nil
}
func (f fakeIDNBlockStore) TaskAllowRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	return nil, nil
}
func (f fakeIDNBlockStore) ScopePins(db.TargetScopeRef) ([]*db.TargetPin, error) { return nil, nil }
func (f fakeIDNBlockStore) EgressGrants(db.TargetScopeRef) ([]db.ScopeEgress, error) {
	return nil, nil
}
func (f fakeIDNBlockStore) Exemptions() ([]db.TargetExemption, string, error) { return nil, "e", nil }
func (f fakeIDNBlockStore) LogDecision(db.TargetDecision) error               { return nil }

func TestIDNBlockRuleWithRefusedLabel(t *testing.T) {
	t.Parallel()
	ic := New(nil)
	ic.targets = fakeIDNBlockStore{
		rules: []db.AssetInterceptRule{{
			Enabled: true,
			Kind:    "domain_suffix",
			Pattern: db.DomainSuffixPattern("ไทย.example.com"),
			Note:    "blocked IDN suffix",
		}},
	}
	scope := TargetScope{TaskID: "1", Enabled: func() bool { return true }}
	hosts := []string{
		"www.ไทย.example.com",
		"a_b.ไทย.example.com",
		"-a.ไทย.example.com",
		"ab--c.ไทย.example.com",
		"a_b.xn--o3cw4h.example.com",
	}
	for _, h := range hosts {
		bashIn := bashInput("curl -s https://" + h + "/")
		if got := ExtractTargets("Bash", bashIn); len(got) == 0 {
			t.Errorf("Bash ExtractTargets(%s) returned 0 targets", h)
		}
		reqs, out := ic.CheckTargets(context.Background(), scope, "Bash", bashIn)
		if out.Code != TargetRuleBlocked || len(reqs) != 0 {
			t.Errorf("Bash %s: code=%q requests=%d, want %s", h, out.Code, len(reqs), TargetRuleBlocked)
		}
		fetchIn, _ := json.Marshal(map[string]string{"url": "https://" + h + "/"})
		reqs, out = ic.CheckTargets(context.Background(), scope, "WebFetch", fetchIn)
		if out.Code != TargetRuleBlocked || len(reqs) != 0 {
			t.Errorf("WebFetch %s: code=%q requests=%d, want %s", h, out.Code, len(reqs), TargetRuleBlocked)
		}
	}
	// Shell metacharacters/template syntax in URL hosts must still be ignored.
	for _, cmd := range []string{"curl https://$TARGET/x", "curl https://*.ไทย.example.com/x", "curl 'https://{a,b}.ไทย.example.com/'"} {
		if got := ExtractTargets("Bash", bashInput(cmd)); len(got) != 0 {
			t.Errorf("unexpected target extracted from %q: %+v", cmd, got)
		}
	}
}
