package db

import (
	"strings"
	"testing"
)

// refusedPrefixes are labels the IDNA profile refuses. Under example.com, each
// used to keep an internationalized label next to it from reaching punycode.
var refusedPrefixes = map[string]string{
	"underscore":            "a_b.",
	"invalid punycode":      "xn--a.",
	"hyphens in 3 and 4":    "ab--c.",
	"leading hyphen":        "-a.",
	"wildcard":              "*.",
	"long Unicode label":    strings.Repeat("ก", 70) + "_.",
	"mixed with underscore": "ไทยabc_1.",
}

func gate(kind, pattern, domain string) (blocked, allowed bool) {
	r := []AssetInterceptRule{{Enabled: true, Kind: kind, Pattern: pattern}}
	return !EvaluateAssetGate(r, nil, []string{domain}, nil, nil).Allowed,
		EvaluateAssetGate(nil, r, []string{domain}, nil, nil).Allowed
}

// A block rule meets a name label by label, whichever spelling the rule and the
// name use. An allow rule keeps comparing the whole name, so it does not admit
// more than before.
func TestBlockRuleMatchesByLabel(t *testing.T) {
	const uni, puny = "ไทย.example.com", "xn--o3cw4h.example.com"
	for name, prefix := range refusedPrefixes {
		for _, dot := range []string{"", "."} {
			host := prefix + uni + dot
			for _, kind := range []string{"domain_suffix", "fuzzy_domain"} {
				for _, pattern := range []string{uni, puny} {
					blocked, allowed := gate(kind, pattern, host)
					if !blocked {
						t.Errorf("%s: block %s %q misses %q", name, kind, pattern, host)
					}
					// The Unicode pattern is stored, and compared, as punycode.
					if allowed {
						t.Errorf("%s: allow %s %q admits %q", name, kind, pattern, host)
					}
				}
			}
			if blocked, _ := gate("exact_domain", prefix+puny, host); !blocked {
				t.Errorf("%s: block exact_domain %q misses %q", name, prefix+puny, host)
			}
			if blocked, _ := gate("exact_domain", prefix+uni, prefix+puny+dot); !blocked {
				t.Errorf("%s: block exact_domain %q misses its punycode spelling", name, prefix+uni)
			}
			if blocked, _ := gate("domain_suffix", "example.org", host); blocked {
				t.Errorf("%s: a rule for another domain blocks %q", name, host)
			}
		}
	}
}

// ASCII names the profile refuses are compared as written, by both rule types.
func TestRefusedASCIINamesUnchanged(t *testing.T) {
	for _, host := range []string{"a_b.example.com", "xn--a.example.com", "ab--c.example.com", "-a.example.com", strings.Repeat("a", 64) + ".example.com"} {
		for _, kind := range []string{"exact_domain", "domain_suffix", "fuzzy_domain"} {
			pattern := "example.com"
			if kind == "exact_domain" {
				pattern = strings.ToUpper(host)
			}
			if blocked, allowed := gate(kind, pattern, host); !blocked || !allowed {
				t.Errorf("%s %q on %q: block %v, allow %v; want both to match", kind, pattern, host, blocked, allowed)
			}
		}
	}
}

// The canonical form does not depend on how the module treats an empty "xn--"
// label: golang.org/x/net maps it to an empty label before v0.64.0 and refuses
// the name from then on.
func TestEmptyPunycodeLabel(t *testing.T) {
	for in, want := range map[string]string{
		"xn--.ไทย.example.com":  ".xn--o3cw4h.example.com",
		"a.xn--.example.com":    "a..example.com",
		"XN--.example.com.":     ".example.com",
		"ไทย.example.com":       "xn--o3cw4h.example.com",
		"xn--o3cw4h.example.co": "xn--o3cw4h.example.co",
	} {
		if got := CanonicalInterceptDomain(in); got != want {
			t.Errorf("CanonicalInterceptDomain(%q) = %q, want %q", in, got, want)
		}
	}
	if blocked, _ := gate("domain_suffix", "ไทย.example.com", "xn--.ไทย.example.com"); !blocked {
		t.Error("a suffix rule misses the name under an empty punycode label")
	}
}

// A non-ASCII label longer than a DNS name cannot be mapped or exist: every
// domain block rule meets it and no allow rule does.
func TestImpossibleNameIsBlocked(t *testing.T) {
	host := strings.Repeat("ก", 300) + ".example.com"
	for _, kind := range []string{"exact_domain", "domain_suffix", "fuzzy_domain"} {
		if blocked, allowed := gate(kind, "example.com", host); !blocked || allowed {
			t.Errorf("%s: block %v, allow %v; want blocked and not allowed", kind, blocked, allowed)
		}
	}
	if ImpossibleDomain(strings.Repeat("a", 300) + ".example.com") {
		t.Error("an over-long ASCII label maps to itself and is compared as written")
	}
}

// Canonicalizing a stored pattern again returns it: existing rows need no change.
func TestStoredPatternsStayCanonical(t *testing.T) {
	for _, p := range []string{"example.com", "ไทย.example.com", "_dmarc.example.com", "ab--c.example.com", "-a.example.com", "BÜCHER.example"} {
		stored, err := ValidInterceptDomain(p)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if again := CanonicalInterceptDomain(stored); again != stored {
			t.Errorf("%q is stored as %q and read back as %q", p, stored, again)
		}
		if b := BlockDomain(stored); b != stored {
			t.Errorf("%q is stored as %q and block rules compare %q", p, stored, b)
		}
	}
}
