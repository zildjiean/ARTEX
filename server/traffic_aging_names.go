package server

import (
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"

	"github.com/Autumn-27/artex/db"
)

// How traffic aging compares host names. A recorded host, an asset, a scope row, a rule
// and a finding may spell one name differently, and people write names into sentences.
// Everything is compared in one form, IDNA ASCII.
//
// A name that only appears in a text never makes a host belong to a task. It can only
// keep the host from being deleted.

// normalAgingHost is the form in which recorded hosts and other names are compared.
func normalAgingHost(s string) string {
	if u, err := url.PathUnescape(s); err == nil && utf8.ValidString(u) {
		s = u // the host of a stored URL
	}
	s = strings.TrimPrefix(strings.TrimSpace(s), "*.")
	if strings.HasPrefix(s, "[") {
		s, _, _ = strings.Cut(s[1:], "]")
	} else if strings.Count(s, ":") == 1 {
		s, _, _ = strings.Cut(s, ":") // a port
	}
	if ip, ok := db.CanonicalInterceptIP(strings.TrimSuffix(s, ".")); ok {
		return ip
	}
	s = db.CanonicalInterceptDomain(s)
	if !isASCII(s) || strings.Contains(s, "_") {
		s = asciiLabels(s) // one label that IDNA refuses must not keep the others from mapping
	}
	if ip, ok := db.CanonicalInterceptIP(s); ok {
		return ip // fullwidth digits
	}
	return s
}

// asciiLabels maps a name to ASCII label by label: a label the IDNA profile refuses does
// not keep the others from reaching punycode, as it does in db.CanonicalInterceptDomain.
func asciiLabels(s string) string {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(s), "."), ".")
	for i, l := range labels {
		// ToASCII also returns what it could map of a refused label. For a refused
		// "xn--" label that is another name, so it stays as written.
		a, err := idna.Lookup.ToASCII(l)
		if a != "" && (err == nil || !strings.HasPrefix(l, "xn--")) {
			labels[i] = a
		}
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) < 0
}

// readableHost reports whether a name in normal form can be compared at all.
func readableHost(n string) bool {
	return n != "" && isASCII(n) && len(n) <= 253 && !strings.ContainsAny(n, " *%/") &&
		!slices.ContainsFunc(strings.Split(n, "."), func(l string) bool { return len(l) > 63 })
}

// agingNames finds recorded hosts by the names in rules and texts. A host is its number in
// hosts.
type agingNames struct {
	hosts  []string // normal form, sorted
	spell  []string // readable form
	area   []string // see agingArea
	id     map[string]int32
	covers map[string][]int32     // a name -> the hosts at and below it
	nets   []agingIP              // sorted by address
	first  map[agingFirst][]int32 // the addresses that begin with a number
	short  []int32                // the IPv6 addresses that begin with ::
	trie   []trieNode             // over the readable form of the hosts and their registrable domains
	root   [256]int32             // the edges of trie[0]
}

type agingIP struct {
	addr netip.Addr
	host int32
}

// agingFirst is the first number of an address: of 10.1.2.3 the 10, of 2001:db8::1 the 2001.
type agingFirst struct {
	v6     bool
	number uint16
}

type trieNode struct {
	next []trieEdge
	name string // that ends here
}

type trieEdge struct {
	c  byte
	to int32
}

func newAgingNames(hosts []string) *agingNames {
	n := &agingNames{hosts: hosts, id: map[string]int32{}, covers: map[string][]int32{}, first: map[agingFirst][]int32{}, trie: make([]trieNode, 1)}
	for i, h := range hosts {
		id := int32(i)
		n.id[h] = id
		n.spell, n.area = append(n.spell, readableName(h)), append(n.area, agingArea(h))
		if ip, err := netip.ParseAddr(h); err == nil {
			n.covers[h] = []int32{id}
			a := ip.As16()
			k := agingFirst{true, uint16(a[0])<<8 | uint16(a[1])}
			if ip.Is4() {
				k = agingFirst{false, uint16(a[12])}
			}
			n.first[k] = append(n.first[k], id)
			if strings.HasPrefix(h, "::") {
				n.short = append(n.short, id)
			}
			if ip.Zone() == "" { // no network contains one with a zone
				n.nets = append(n.nets, agingIP{ip, id})
			}
			continue
		}
		for name, ok := h, true; ok && name != ""; _, name, ok = strings.Cut(name, ".") {
			if name == h || strings.Contains(name, ".") {
				n.covers[name] = append(n.covers[name], id)
			}
		}
		n.learn(h)
		n.learn(n.area[i])
	}
	slices.SortFunc(n.nets, func(a, b agingIP) int { return a.addr.Compare(b.addr) })
	return n
}

func (n *agingNames) step(at int32, c byte) int32 {
	if at == 0 {
		return n.root[c]
	}
	for _, e := range n.trie[at].next {
		if e.c == c {
			return e.to
		}
	}
	return 0
}

func (n *agingNames) learn(name string) {
	at := int32(0)
	for _, c := range []byte(readableName(name)) {
		to := n.step(at, c)
		if to == 0 {
			to = int32(len(n.trie))
			n.trie = append(n.trie, trieNode{})
			if at == 0 {
				n.root[c] = to
			} else {
				n.trie[at].next = append(n.trie[at].next, trieEdge{c, to})
			}
		}
		at = to
	}
	n.trie[at].name = name
}

// agingArea is where a bound request counts for a host that a text only means: the
// registrable domain of a name, and the /24 or /64 of an address.
func agingArea(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		bits := 64
		if ip.Is4() {
			bits = 24
		}
		p, _ := ip.Prefix(bits)
		return p.String()
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// agingHits is what something names. One name in a text can mean thousands of hosts, and
// thousands of texts can say it, so the names are collected and turned into hosts once.
type agingHits struct {
	names map[string]bool // keys of agingNames.covers
	first map[agingFirst]bool
	hosts map[int32]bool
	tasks map[int64]bool // all hosts of these
	// unreadable: it names a host in a way that cannot be resolved.
	unreadable bool
}

func put[K comparable](set *map[K]bool, k K) {
	if *set == nil {
		*set = map[K]bool{}
	}
	(*set)[k] = true
}

// agingSet is a set of recorded hosts that can be used again after clear.
type agingSet struct {
	has  []bool
	list []int32
}

func (s *agingSet) add(hosts ...int32) {
	for _, h := range hosts {
		if !s.has[h] {
			s.has[h] = true
			s.list = append(s.list, h)
		}
	}
}

func (s *agingSet) clear() {
	for _, h := range s.list {
		s.has[h] = false
	}
	s.list = s.list[:0]
}

// resolve adds the hosts that h names.
func (n *agingNames) resolve(h *agingHits, hostsOf map[int64][]int32, into *agingSet) {
	for name := range h.names {
		into.add(n.covers[name]...)
	}
	for k := range h.first {
		into.add(n.first[k]...)
	}
	for host := range h.hosts {
		into.add(host)
	}
	for id := range h.tasks {
		into.add(hostsOf[id]...)
	}
}

// within lists the recorded addresses of a network.
func (n *agingNames) within(p netip.Prefix) (hosts []int32) {
	p = p.Masked()
	i, _ := slices.BinarySearchFunc(n.nets, p.Addr(), func(x agingIP, a netip.Addr) int { return x.addr.Compare(a) })
	for ; i < len(n.nets) && p.Contains(n.nets[i].addr); i++ {
		hosts = append(hosts, n.nets[i].host)
	}
	return hosts
}

// value resolves the value of a rule, scope row or approval. It is read more widely than
// for the question which hosts belong to a task: here a wrong hit only keeps traffic.
func (n *agingNames) value(h *agingHits, kind, value string) {
	v := strings.TrimSpace(value)
	if v == "" {
		return
	}
	switch kind {
	case "keyword": // the name of an organisation or a product, seldom of a host
		if k := foldNames(v); utf8.RuneCountInString(k) >= 3 {
			n.containing(h, k)
		}
		return
	case "fuzzy_ip":
		n.containing(h, strings.ToLower(v))
		if ip, ok := db.CanonicalInterceptIP(v); ok {
			n.name(h, ip)
		}
		return
	case "fuzzy_domain":
		v = strings.TrimRight(v, "*")
		v = v[strings.LastIndex(v, "*")+1:]
		n.containing(h, foldNames(v))
		n.containing(h, readableName(db.CanonicalInterceptDomain(v)))
		h.unreadable = h.unreadable || strings.Trim(v, ".*") == ""
		return
	case "fuzzy_url":
		// A part of any URL. Only one with a name in it says which host is meant.
		if _, rest, ok := strings.Cut(v, "://"); ok {
			v = rest
		}
		v, _, _ = strings.Cut(v, "/")
		v, _, _ = strings.Cut(v, "?")
		if f := foldNames(v); strings.Contains(strings.Trim(f, "."), ".") {
			_, host, ok := strings.Cut(f, "@")
			if !ok {
				host = f
			}
			host, _, _ = strings.Cut(host, ":")
			n.containing(h, host)
			return
		}
		h.unreadable = true
		return
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		for _, x := range n.within(p) {
			put(&h.hosts, x)
		}
		return
	}
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "*"); i >= 0 { // shop-*.example.com: all below example.com
		_, v, _ = strings.Cut(v[i:], ".")
	}
	name := normalAgingHost(v)
	if !readableHost(name) {
		h.unreadable = true
		return
	}
	n.name(h, name)
}

func (n *agingNames) name(h *agingHits, name string) {
	if len(n.covers[name]) > 0 {
		put(&h.names, name)
	}
}

func (n *agingNames) containing(h *agingHits, part string) {
	if part == "" {
		return
	}
	for i, host := range n.hosts {
		if strings.Contains(n.spell[i], part) || strings.Contains(host, part) {
			put(&h.hosts, int32(i))
		}
	}
}

// text finds the recorded hosts a text may mean. Nobody can read free text for certain, so
// this is only good for keeping traffic, and it takes a name for its whole area: every host
// under its registrable domain. People write networks in too many ways to read them, so what
// begins like an address (10.2, or 2001:d) means every address with the same first number.
// own are the names, not the addresses, that stand there in full; folded is the text as it
// was searched.
//
// It looks for the recorded names in the text and not the other way round: Thai or Chinese
// words stand right beside a name, so a text cannot be cut into names safely.
func (n *agingNames) text(h *agingHits, s string) (own map[string]bool, folded string) {
	s = foldNames(s)
	for i := range len(s) {
		for at, j := n.root[s[i]], i; at != 0; {
			if name := n.trie[at].name; name != "" {
				free := (i == 0 || !nameByte(s[i-1])) && (j+1 == len(s) || !nameByte(s[j+1]))
				if free || strings.Contains(name, ".") { // "db" is part of too many words
					n.name(h, name)
				}
				if free && (i == 0 || s[i-1] != '.' && s[i-1] != '-') {
					put(&own, name)
				}
			}
			if j++; j == len(s) {
				break
			}
			at = n.step(at, s[j])
		}
	}
	if len(n.first) == 0 {
		return own, s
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
	return own, s
}

func hexByte(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

var (
	agingEscape   = regexp.MustCompile(`(?i)\\+u([0-9a-f]{4})`)
	agingControl  = regexp.MustCompile(`\\+[nrt]`)
	agingPercent  = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2})+`)
	agingDefanged = regexp.MustCompile(`\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?`)
	agingPunycode = regexp.MustCompile(`xn--[a-z0-9-]+`)
)

// foldNames brings a text into the form in which the trie holds the names: escapes of
// JSON and URLs resolved, lower case, one kind of dot, and punycode labels readable.
func foldNames(s string) string {
	s = strings.ToValidUTF8(s, " ")
	if strings.Contains(s, `\`) {
		s = agingEscape.ReplaceAllStringFunc(s, func(m string) string {
			c, err := strconv.ParseUint(m[len(m)-4:], 16, 32)
			if err != nil || !utf8.ValidRune(rune(c)) {
				return " "
			}
			return string(rune(c))
		})
		s = strings.ReplaceAll(agingControl.ReplaceAllString(s, " "), `\`, "")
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

func foldRunes(s string) string {
	return norm.NFKC.String(strings.Map(func(r rune) rune {
		switch {
		case r == '。' || r == '．' || r == '｡':
			return '.'
		case r > unicode.MaxASCII && unicode.Is(unicode.Cf, r):
			return -1 // zero width characters
		}
		return r
	}, s))
}

func readableLabel(l string) string {
	if u, err := idna.Punycode.ToUnicode(l); err == nil {
		return strings.ToLower(norm.NFKC.String(u))
	}
	return l
}

func readableName(ascii string) string {
	labels := strings.Split(ascii, ".")
	for i, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			labels[i] = readableLabel(l)
		}
	}
	return strings.Join(labels, ".")
}

// agingNumber finds "#12", "task 12" or "งาน 12" in what a person wrote.
var agingNumber = regexp.MustCompile(`(?i)(?:#|(?:\b(?:tasks?|findings?|jobs?)|งาน|ช่องโหว่|ข้อค้นพบ)\s*(?:no\.?|id|number|ที่|หมายเลข|เลขที่|รหัส)?\s*[:#]?\s*)(\d{1,12})\b`)

func agingNumbers(text string) (ids []int64) {
	for _, m := range agingNumber.FindAllStringSubmatch(norm.NFKC.String(text), -1) {
		if id, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// agingNamed is the answer to: which hosts does unfinished or recent work still name?
type agingNamed struct {
	hosts [][]db.AgingHolder
	// all hold every host: they mean a host, but nothing says which.
	all []db.AgingHolder
}

// agingWork applies facts.Names. current reports whether something that ended at a time
// still counts; hostsOf are the hosts of each task.
//
// Free text only ever adds hosts. An unfinished task that is not placed holds every host,
// whatever its text seems to say (agingPlan.Unscoped).
func agingWork(facts db.AgingFacts, names *agingNames, hostsOf map[int64][]int32, current func(db.AgingName) bool) agingNamed {
	hits := map[db.AgingHolder]*agingHits{}
	for _, x := range facts.Names {
		if !current(x) {
			continue
		}
		h := hits[x.Holder]
		if h == nil {
			h = &agingHits{}
			hits[x.Holder] = h
		}
		switch x.Kind {
		case "text", "operator":
			names.text(h, x.Value)
		case "task":
			id, _ := strconv.ParseInt(x.Value, 10, 64)
			put(&h.tasks, id)
		default:
			names.value(h, x.Kind, x.Value)
		}
		if x.Kind == "operator" {
			for _, id := range agingNumbers(x.Value) {
				put(&h.tasks, id)
				put(&h.tasks, facts.FindingTask[id])
			}
		}
		if x.Holder.Kind == "retest" && x.Ended.IsZero() && len(hostsOf[facts.FindingTask[x.Holder.ID]]) == 0 {
			h.unreadable = true // the hosts of its task are unknown
		}
	}
	out := agingNamed{hosts: make([][]db.AgingHolder, len(names.hosts))}
	set := agingSet{has: make([]bool, len(names.hosts))}
	for _, by := range slices.SortedFunc(maps.Keys(hits), db.AgingHolder.Compare) {
		names.resolve(hits[by], hostsOf, &set)
		for _, host := range set.list {
			out.hosts[host] = append(out.hosts[host], by)
		}
		set.clear()
		if hits[by].unreadable {
			out.all = append(out.all, by)
		}
	}
	return out
}
