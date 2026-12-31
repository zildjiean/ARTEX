package server

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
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
	text  string
	hosts []string // the examples in it
}

var (
	rePlaceholder = regexp.MustCompile(`<([^<>\n]{1,200})>|\{\{?([^{}\n]{1,200})\}\}?|\[([^\[\]\n]{1,200})\]`)
	reMarkupTag   = regexp.MustCompile(`^[/!?]?[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z:-]+\s*=.*|\s*/?)$`)
	reBeforeSpace = regexp.MustCompile(`^\S*`)
)

// placeholders returns the brackets that hold words and an example of a host, and those that
// stand where the target belongs. "<https://shop.example.com>" is only a way to write a URL.
// In curly brackets it can be code, and in square ones a remark: these count only behind a
// target label.
func placeholders(text string) (out []placeholder) {
	for line := range strings.SplitSeq(newlines.Replace(text), "\n") {
		if !strings.ContainsAny(line, "<{[") {
			continue
		}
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
			case angle && reMarkupTag.MatchString(line[from:to]) && !labelled:
				continue
			}
			out = append(out, placeholder{line[at[0]:at[1]], hosts})
		}
	}
	return out
}

// placeholderOf returns the placeholder that a host is only an example of: the host itself,
// its www twin, or a domain above it.
func placeholderOf(all []placeholder, host string) string {
	for _, p := range all {
		if slices.ContainsFunc(p.hosts, func(h string) bool { return h == host || h == twin(host) || strings.HasSuffix(h, "."+host) }) {
			return p.text
		}
	}
	return ""
}

func firstPlaceholder(all []placeholder) string {
	if len(all) == 0 {
		return ""
	}
	return all[0].text
}
