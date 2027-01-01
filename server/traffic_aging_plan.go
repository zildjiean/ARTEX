package server

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// The rules of traffic aging, without any I/O. For each recorded host:
//
//   - It belongs to every task that has an asset, a scope row or an allow rule that
//     covers it, and to every task that reads the results of such a task.
//   - A host of no task is listed and never touched.
//   - One that no task named, but that is below a domain the product registered by itself or
//     is an address it found, is compressed and never deleted.
//   - One of its tasks is not done: nothing happens.
//   - The days count from the last of: the end of its tasks, the restore of an archive,
//     and its newest exchange.
//   - After the first limit it is compressed, after the second deleted.
//   - It is not deleted while a finding on it has no bound traffic there, unless a person
//     confirmed that for this finding and host.
//   - Nothing is deleted while the clocks contradict each other.
//   - It is not deleted while work that is not done, or ended within the second limit,
//     names it (traffic_aging_names.go). Free text only ever keeps a host; it does not make
//     the host belong to a task, does not stop the compression, and is never a reason to
//     think that the host of a task or finding is known.
//   - Nothing is deleted while the host of an unfinished task or of a finding is unknown.
//   - What can be deleted is listed first and deleted by a later run, see agingWait.

// Reasons why a host is not deleted (or not touched) now.
const (
	agingNoTask   = "no_task"     // belongs to no known task
	agingActive   = "task_active" // one of its tasks is not done
	agingNotDue   = "not_due"     // the next limit is in the future
	agingFinding  = "finding"     // a finding on it has no bound traffic there
	agingUnplaced = "unplaced"    // the host of a finding without bound traffic is unknown
	agingDerived  = "derived"     // no task named it, only something the product registered itself
	agingClocks   = "clock"       // the clocks contradict each other
	agingNamedBy  = "named"       // unfinished or recent work names it
	agingUnclear  = "unclear"     // the hosts of unfinished work are unknown
)

// What a run does with a host.
const (
	agingKeep     = "keep"
	agingCompress = "compress"
	agingDelete   = "delete"
)

type agingHostPlan struct {
	Host   string // as recorded
	Tasks  []int64
	Active []int64 // those that are not done
	Action string
	Reason string
	// Blocked: it is due, and only work or findings that hold back every deletion keep it.
	Blocked  bool
	Findings []int64          // that hold it
	Holders  []db.AgingHolder // work that names it
	Since    time.Time
	Next     time.Time // when the next limit is reached, zero when none is
	Newest   int64
	Imported int64
	Requests int64
}

type agingPlan struct {
	Hosts     map[string]agingHostPlan
	Unplaced  []int64          // findings that block every deletion
	Unscoped  []int64          // unfinished tasks that nothing places, they block every deletion
	Unclear   []db.AgingHolder // work with a name that cannot be read, it does too
	Waiting   []int64          // the tasks among Unclear that wait for their target
	Held      int              // hosts that are due and that an unfinished task keeps
	HeldBy    []int64          // those tasks
	Bound     map[string]bool
	Mark      db.AgingMark
	Archiving bool
	Clock     bool // the clocks contradict each other
	// Unchecked: nobody has seen a dry run of these rules, so nothing is deleted.
	Unchecked bool
	At        time.Time
}

// agingClockSlack is how far clocks may be apart.
const agingClockSlack = time.Hour

// agingMatcher finds the tasks a host belongs to.
type agingMatcher struct {
	exact, below map[string][]agingOwner
	nets         map[netip.Prefix][]agingOwner
	bits         []int // the lengths of nets, for both families
}

type agingOwner struct {
	id int64
	// named: it named this host, see db.AgingHostRule.
	named bool
}

func (m *agingMatcher) add(owner int64, kind, value string) {
	if m.exact == nil {
		m.exact, m.below, m.nets = map[string][]agingOwner{}, map[string][]agingOwner{}, map[netip.Prefix][]agingOwner{}
	}
	if kind == "cidr" {
		value = strings.TrimSpace(value)
		if p, err := netip.ParsePrefix(value); err == nil {
			if p, o := p.Masked(), (agingOwner{owner, true}); !slices.Contains(m.nets[p], o) {
				m.nets[p] = append(m.nets[p], o)
			}
			if !slices.Contains(m.bits, p.Bits()) {
				m.bits = append(m.bits, p.Bits())
			}
			return
		}
		kind = "exact"
	}
	h := normalAgingHost(value)
	if h == "" || strings.ContainsAny(h, " /*") {
		return
	}
	put := func(set map[string][]agingOwner, named bool) {
		if o := (agingOwner{owner, named}); !slices.Contains(set[h], o) {
			set[h] = append(set[h], o)
		}
	}
	put(m.exact, kind != "derived" && kind != "near")
	_, err := netip.ParseAddr(h)
	if covers := kind == "domain" || kind == "host" || kind == "derived"; covers && err != nil && strings.Contains(h, ".") {
		put(m.below, kind == "domain")
	}
}

// owners returns the tasks of a host, and whether one of them named it.
func (m *agingMatcher) owners(host string) (ids []int64, named bool) {
	add := func(owners ...agingOwner) {
		for _, o := range owners {
			ids, named = append(ids, o.id), named || o.named
		}
	}
	add(m.exact[host]...)
	if ip, err := netip.ParseAddr(host); err == nil {
		for _, bits := range m.bits {
			if p, err := ip.Prefix(bits); err == nil && ip.Zone() == "" {
				add(m.nets[p]...)
			}
		}
	} else {
		for _, d, ok := strings.Cut(host, "."); ok; _, d, ok = strings.Cut(d, ".") {
			add(m.below[d]...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), named
}

func planTrafficAging(facts db.AgingFacts, recorded []traffic.AgingHost, packAfter, deleteAfter time.Duration, now time.Time) agingPlan {
	plan := agingPlan{Hosts: map[string]agingHostPlan{}, Bound: facts.Bound, Mark: facts.Mark, Archiving: facts.Archiving, At: now}
	plan.Clock = !facts.Now.IsZero() && now.Sub(facts.Now).Abs() > agingClockSlack

	// Recorded names that differ in case or a trailing dot are one host.
	names := map[string]time.Time{} // normal name -> newest exchange or import
	for _, h := range recorded {
		n := normalAgingHost(h.Host)
		if t := time.Unix(max(h.Newest, h.Imported), 0); t.After(names[n]) {
			names[n] = t
		}
		plan.Clock = plan.Clock || names[n].Sub(now) > agingClockSlack
	}

	var byTask agingMatcher
	for _, r := range facts.Rules {
		byTask.add(r.TaskID, r.Kind, r.Value)
	}
	tasks := map[int64]db.AgingTask{}
	usedBy := map[int64][]int64{}
	for _, t := range facts.Tasks {
		tasks[t.ID] = t
		for _, u := range t.Uses {
			usedBy[u] = append(usedBy[u], t.ID)
		}
	}
	lookup := newAgingNames(slices.Sorted(maps.Keys(names)))
	ownersOf := make([][]int64, len(lookup.hosts))
	isNamed := make([]bool, len(lookup.hosts))
	hostsOf := map[int64][]int32{} // task -> recorded hosts, without the reading tasks
	for n, host := range lookup.hosts {
		direct, named := byTask.owners(host)
		isNamed[n] = named
		for _, id := range direct {
			hostsOf[id] = append(hostsOf[id], int32(n))
		}
		seen := map[int64]bool{}
		for queue := direct; len(queue) > 0; {
			id := queue[0]
			queue = queue[1:]
			if seen[id] {
				continue
			}
			seen[id] = true
			ownersOf[n] = append(ownersOf[n], id)
			queue = append(queue, usedBy[id]...)
		}
		slices.Sort(ownersOf[n])
	}

	holders := agingHolders(facts.Findings, lookup, &byTask, hostsOf, &plan)
	named := agingWork(facts, lookup, hostsOf, func(x db.AgingName) bool {
		return x.Ended.IsZero() || now.Before(x.Ended.Add(deleteAfter))
	})
	plan.Unclear = named.all
	for _, t := range facts.Tasks {
		if !t.Done && !t.Placed && !t.Waits {
			plan.Unscoped = append(plan.Unscoped, t.ID)
		}
	}

	held := map[int64]bool{}
	blockers := slices.Clone(plan.Unscoped) // the tasks that hold back every deletion
	for _, h := range plan.Unclear {
		if h.Kind == "task" && !tasks[h.ID].Done {
			blockers = append(blockers, h.ID)
			if tasks[h.ID].Waits {
				plan.Waiting = append(plan.Waiting, h.ID)
			}
		}
	}
	for _, h := range recorded {
		host := normalAgingHost(h.Host)
		n := lookup.id[host]
		p := agingHostPlan{Host: h.Host, Tasks: ownersOf[n], Findings: holders[n], Holders: named.hosts[n], Action: agingKeep, Newest: h.Newest, Imported: h.Imported, Requests: h.Requests, Since: names[host]}
		for _, id := range p.Tasks {
			t, known := tasks[id]
			if !known || !t.Done {
				p.Active = append(p.Active, id)
			}
			if t.Since.After(p.Since) {
				p.Since = t.Since
			}
		}
		packAt, deleteAt := p.Since.Add(packAfter), p.Since.Add(deleteAfter)
		switch {
		case len(p.Tasks) == 0:
			p.Reason = agingNoTask
		case len(p.Active) > 0:
			p.Reason = agingActive
		case now.Before(packAt):
			p.Reason, p.Next = agingNotDue, packAt
		case now.Before(deleteAt):
			p.Action, p.Reason, p.Next = agingCompress, agingNotDue, deleteAt
		case plan.Clock:
			p.Action, p.Reason = agingCompress, agingClocks
		case !isNamed[n]:
			p.Action, p.Reason = agingCompress, agingDerived
		case !readableHost(host):
			p.Action, p.Reason = agingCompress, agingUnclear // it cannot be compared
		case len(p.Holders) > 0:
			p.Action, p.Reason = agingCompress, agingNamedBy
		case len(plan.Unscoped)+len(plan.Unclear) > 0:
			p.Action, p.Reason = agingCompress, agingUnclear
		case len(p.Findings) > 0:
			p.Action, p.Reason = agingCompress, agingFinding
		case len(plan.Unplaced) > 0:
			p.Action, p.Reason = agingCompress, agingUnplaced
		default:
			p.Action = agingDelete
		}
		p.Blocked = (p.Reason == agingUnclear || p.Reason == agingUnplaced) && readableHost(host) && len(p.Findings) == 0
		plan.Hosts[h.Host] = p
		var heldBy []int64
		switch {
		case p.Reason == agingUnclear && p.Blocked:
			heldBy = blockers
		case p.Reason == agingNamedBy:
			for _, by := range p.Holders {
				if by.Kind == "task" && !tasks[by.ID].Done {
					heldBy = append(heldBy, by.ID)
				}
			}
		}
		if len(heldBy) > 0 {
			plan.Held++
			for _, id := range heldBy {
				held[id] = true
			}
		}
	}
	plan.HeldBy = slices.Sorted(maps.Keys(held))
	return plan
}

// agingHolders says which findings hold which hosts. What the text of a finding names is
// always held.
//
// Without bound traffic a finding also holds the recorded hosts of its assets. When it has
// none, its evidence may be on any host of its task, so it holds all of them. When those are
// unknown too, or an asset cannot be read, it blocks every deletion until a person has
// looked at it.
//
// With bound traffic it holds the hosts it names and has no request of: an asset, or a
// domain or network in its text, is settled by a bound request on any host it covers.
func agingHolders(findings []db.AgingFinding, lookup *agingNames, tasks *agingMatcher, hostsOf map[int64][]int32, plan *agingPlan) [][]int64 {
	out := newAgingLists[int64](len(lookup.hosts))
	set := func() agingSet { return agingSet{has: make([]bool, len(lookup.hosts))} }
	named, held := set(), set()
	for _, f := range findings {
		bound, areas, released := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, h := range f.Bound {
			n := normalAgingHost(h)
			bound[n], areas[agingArea(n)] = true, true
		}
		for _, h := range f.Released {
			released[normalAgingHost(h)] = true
		}
		var hits agingHits
		own, folded := lookup.text(&hits, f.Text)
		lookup.resolve(&hits, nil, &named)
		if len(bound) == 0 {
			held.add(named.list...)
		} else {
			for _, x := range named.list {
				h := lookup.hosts[x]
				if !bound[h] && (!areas[lookup.area[x]] || own[h] || lookup.address(x) && strings.Contains(folded, h)) {
					held.add(x)
				}
			}
		}
		named.clear()
		var assets, itself agingMatcher
		unknown := false // its own host
		known := false
		for _, r := range f.Rules {
			assets.add(r.Asset, r.Kind, r.Value)
			if r.Kind != "near" { // an address or record that was only found beside it
				itself.add(r.Asset, r.Kind, r.Value)
				unknown = unknown || !agingReadable(r)
			}
		}
		settled := map[int64]bool{}
		for h := range bound {
			ids, _ := assets.owners(h)
			for _, id := range ids {
				settled[id] = true
			}
		}
		for _, r := range f.Rules {
			near := lookup.near(r)
			known = known || r.Kind != "near" && len(near) > 0
			if !settled[r.Asset] {
				held.add(near...)
			}
		}
		if len(f.Bound) == 0 {
			// A host whose traffic a person has released, and that is gone since, was known.
			var gone bool
			for h := range released {
				ids, _ := itself.owners(h)
				known = known || len(ids) > 0
				ids, _ = tasks.owners(h)
				gone = gone || slices.Contains(ids, f.TaskID)
			}
			if !known {
				held.add(hostsOf[f.TaskID]...)
				unknown = unknown || len(hostsOf[f.TaskID]) == 0 && !gone
			}
		}
		if unknown && !released[""] {
			plan.Unplaced = append(plan.Unplaced, f.ID)
		}
		out.add(f.ID, held.list, func(x int32) bool { return !released[lookup.hosts[x]] })
		held.clear()
	}
	return out.all(cmp.Compare[int64])
}

// agingLists collects a list for each host. Thousands of hosts below one domain can be held
// by the same thousands of findings, so hosts with the same list share one: each points at
// its last entry, and the entries of equal lists are the same.
type agingLists[T comparable] struct {
	last  []int32 // of each host, 0 = empty
	nodes []agingListNode[T]
	moved map[int32]int32
}

type agingListNode[T comparable] struct {
	before int32
	value  T
}

func newAgingLists[T comparable](hosts int) *agingLists[T] {
	return &agingLists[T]{last: make([]int32, hosts), nodes: make([]agingListNode[T], 1), moved: map[int32]int32{}}
}

// add puts v at the end of the lists of the given hosts, each named once, that want it.
func (l *agingLists[T]) add(v T, hosts []int32, want func(int32) bool) {
	clear(l.moved)
	for _, x := range hosts {
		if want != nil && !want(x) {
			continue
		}
		to, ok := l.moved[l.last[x]]
		if !ok {
			to = int32(len(l.nodes))
			l.nodes = append(l.nodes, agingListNode[T]{l.last[x], v})
			l.moved[l.last[x]] = to
		}
		l.last[x] = to
	}
}

// all returns the sorted list of each host. They are shared: never change one.
func (l *agingLists[T]) all(compare func(a, b T) int) [][]T {
	made := map[int32][]T{0: nil}
	out := make([][]T, len(l.last))
	for x, last := range l.last {
		list, ok := made[last]
		if !ok {
			n := 0
			for at := last; at != 0; at = l.nodes[at].before {
				n++
			}
			list = make([]T, 0, n)
			for at := last; at != 0; at = l.nodes[at].before {
				list = append(list, l.nodes[at].value)
			}
			slices.SortFunc(list, compare)
			made[last] = list
		}
		out[x] = list
	}
	return out
}

func (n *agingNames) address(host int32) bool {
	_, err := netip.ParseAddr(n.hosts[host])
	return err == nil
}

// near lists the recorded hosts that the asset of a finding covers.
func (n *agingNames) near(r db.AgingHostRule) []int32 {
	if p, err := netip.ParsePrefix(strings.TrimSpace(r.Value)); err == nil {
		return n.within(p)
	}
	name := normalAgingHost(r.Value)
	if r.Kind != "exact" && r.Kind != "near" {
		return n.covers[name]
	}
	if x, ok := n.id[name]; ok {
		return []int32{x}
	}
	return nil
}

// agingReadable reports whether the value of an asset can be compared.
func agingReadable(r db.AgingHostRule) bool {
	_, err := netip.ParsePrefix(strings.TrimSpace(r.Value))
	return err == nil || readableHost(normalAgingHost(r.Value))
}

// targets are the hosts a run works on. Only those of ripe are deleted.
func (p agingPlan) targets(ripe map[string]bool) []traffic.AgingTarget {
	var due []agingHostPlan
	for _, h := range p.Hosts {
		if h.Action != agingKeep {
			due = append(due, h)
		}
	}
	slices.SortFunc(due, func(a, b agingHostPlan) int {
		return cmp.Or(a.Since.Compare(b.Since), cmp.Compare(a.Host, b.Host))
	})
	out := make([]traffic.AgingTarget, 0, len(due))
	for _, h := range due {
		out = append(out, traffic.AgingTarget{Host: h.Host, UpTo: h.Newest, Delete: h.Action == agingDelete && !p.Unchecked && ripe[h.Host]})
	}
	return out
}

// allows reports whether the plan still permits what a target asks for.
func (p agingPlan) allows(t traffic.AgingTarget) bool {
	h, ok := p.Hosts[t.Host]
	return ok && !p.Archiving && h.Newest <= t.UpTo && (h.Action == agingDelete && !(t.Delete && p.Unchecked) || h.Action == agingCompress && !t.Delete)
}
