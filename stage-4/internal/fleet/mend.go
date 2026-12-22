package fleet

import (
	"sort"
	"strings"
	"time"

	"exposure/internal/rules"
)

// mender checks and finds sets of one deployment's upgrades that rule 3 allows to join a plan
// together (stage 3, rules 3 and 4).
//
// A set starts from one package moved to a target. While a requirement on or of a moved
// package does not hold, the first such requirement in package order is mended by moving the
// required package into the requirement's range, or the requiring package to a newer release;
// each package moves at most once. Every set rule 3 allows contains one this search reaches.
// A plan only grows, so a set that does not fit or cannot be mended now never will for the
// same planned moves of the deployment: the mender remembers what it searched until those
// change.
type mender struct {
	plan     *plan
	d        *Deployment
	revision int
	pkgs     []PackageID // what d runs, in package order
	index    map[PackageID]int
	base     []rules.Version // each package's version once the plan's moves are carried out
	planned  []int           // the packages the plan moves already
	isPlan   []bool
	users    [][]int  // for each package, the packages whose base version requires it
	needs    [][]edge // what each package's base version requires
	edges    map[edgeKey][]edge
	targets  map[int][]rules.Version
	memo     map[string]searched
	cut      bool // whether the last search stopped a set for its size
}

// choice is one package of a set moved to a release; a set's choices are in package order.
type choice struct {
	i int
	v rules.Version
}

type edgeKey struct {
	i   int
	key string
}

// edge is a requirement between two packages of the deployment; dep is -1 for a package the
// deployment does not run, which never holds.
type edge struct {
	dep int
	rng rules.Range
}

type searched struct {
	left   int      // the further moves it was searched with
	result []choice // what it found, or nil
}

// mender returns the plan's mender for d, made again when d's planned moves have changed.
func (p *plan) mender(d *Deployment) *mender {
	if m := p.menders[d.ID]; m != nil && m.revision == p.revision(d) {
		return m
	}
	m := &mender{plan: p, d: d, revision: p.revision(d), pkgs: d.packages(),
		index: map[PackageID]int{}, edges: map[edgeKey][]edge{}, targets: map[int][]rules.Version{},
		memo: map[string]searched{}}
	m.base = make([]rules.Version, len(m.pkgs))
	m.isPlan = make([]bool, len(m.pkgs))
	m.users = make([][]int, len(m.pkgs))
	m.needs = make([][]edge, len(m.pkgs))
	for i, pkg := range m.pkgs {
		m.index[pkg] = i
		m.base[i] = d.Running[pkg]
		if v, moved := p.moved[d.ID][pkg]; moved {
			m.base[i], m.isPlan[i] = v, true
			m.planned = append(m.planned, i)
		}
	}
	for i := range m.pkgs {
		m.needs[i] = m.requires(i, m.base[i])
		for _, e := range m.needs[i] {
			if e.dep >= 0 {
				m.users[e.dep] = append(m.users[e.dep], i)
			}
		}
	}
	p.menders[d.ID] = m
	return m
}

// requires is what package i at version v requires, as edges between d's packages.
func (m *mender) requires(i int, v rules.Version) []edge {
	if m.needs[i] != nil && v.Key == m.base[i].Key {
		return m.needs[i]
	}
	k := edgeKey{i, v.Key}
	if edges, ok := m.edges[k]; ok {
		return edges
	}
	var edges []edge
	for _, r := range m.plan.state.needs(m.pkgs[i], v) {
		dep, runs := m.index[r.Package]
		if !runs {
			dep = -1
		}
		edges = append(edges, edge{dep, r.Range})
	}
	m.edges[k] = edges
	return edges
}

// newer are the releases a plan may move package i to, oldest first.
func (m *mender) newer(i int) []rules.Version {
	t, ok := m.targets[i]
	if !ok {
		t = m.plan.state.targets(m.pkgs[i], m.d.Running[m.pkgs[i]])
		m.targets[i] = t
	}
	return t
}

func (m *mender) after(chosen []choice, i int) rules.Version {
	for _, c := range chosen {
		if c.i == i {
			return c.v
		}
	}
	return m.base[i]
}

func (m *mender) moved(chosen []choice, i int) bool {
	if m.isPlan[i] {
		return true
	}
	for _, c := range chosen {
		if c.i == i {
			return true
		}
	}
	return false
}

// breach finds the first requirement, by the requiring package's order, on or of a package
// the plan or chosen moves that does not hold once both are carried out (rule 3).
func (m *mender) breach(chosen []choice) (holder int, need edge, broken bool) {
	holder = len(m.pkgs)
	consider := func(h int) {
		if h >= holder {
			return
		}
		hMoved := m.moved(chosen, h)
		for _, e := range m.requires(h, m.after(chosen, h)) {
			if !hMoved && (e.dep < 0 || !m.moved(chosen, e.dep)) {
				continue
			}
			if e.dep < 0 || !e.rng.Contains(m.after(chosen, e.dep)) {
				holder, need, broken = h, e, true
				return
			}
		}
	}
	for _, list := range [][]int{m.planned, indices(chosen)} {
		for _, p := range list {
			consider(p)
			for _, u := range m.users[p] {
				consider(u)
			}
		}
	}
	return holder, need, broken
}

func indices(chosen []choice) []int {
	out := make([]int, len(chosen))
	for k, c := range chosen {
		out[k] = c.i
	}
	return out
}

// extra is the slots chosen adds to the plan.
func (m *mender) extra(chosen []choice) int {
	n := 0
	var counted []group
	for _, c := range chosen {
		pkg := m.pkgs[c.i]
		if pkg.Ecosystem == rules.Plain {
			n++
			continue
		}
		g := group{pkg, c.v.Key}
		if !m.plan.groups[g] && !containsGroup(counted, g) {
			counted = append(counted, g)
			n++
		}
	}
	return n
}

func (m *mender) fits(chosen []choice) bool { return m.plan.used+m.extra(chosen) <= m.plan.slots }

// allows reports whether rule 3 lets set join the plan beside d's planned moves.
func (m *mender) allows(set moves) bool {
	chosen, ok := m.choices(set)
	if !ok {
		return false
	}
	_, _, broken := m.breach(chosen)
	return !broken
}

func (m *mender) choices(set moves) ([]choice, bool) {
	chosen := make([]choice, 0, len(set))
	for pkg, v := range set {
		i, runs := m.index[pkg]
		if !runs {
			return nil, false
		}
		chosen = append(chosen, choice{i, v})
	}
	sort.Slice(chosen, func(a, b int) bool { return chosen[a].i < chosen[b].i })
	return chosen, true
}

func (m *mender) moves(chosen []choice) moves {
	set := make(moves, len(chosen))
	for _, c := range chosen {
		set[m.pkgs[c.i]] = c.v
	}
	return set
}

// find returns a set with at most size upgrades that moves pkg to one of targets, or nil.
func (m *mender) find(pkg PackageID, targets []rules.Version, size int) moves {
	m.cut = false
	i, runs := m.index[pkg]
	if !runs || m.isPlan[i] {
		return nil
	}
	for _, v := range targets {
		if m.doomed(nil, i, v) {
			continue
		}
		if found := m.search([]choice{{i, v}}, size-1); found != nil {
			return m.moves(found)
		}
	}
	return nil
}

// fewest returns a set with the fewest upgrades, at most most, that moves pkg to one of
// targets, or nil. Of sets with as few upgrades, it is the first the search reaches: targets
// oldest first, and each broken requirement mended by the required package's releases oldest
// first, then the requiring package's.
func (m *mender) fewest(pkg PackageID, targets []rules.Version, most int) moves {
	for size := 1; size <= most; size++ {
		if set := m.find(pkg, targets, size); set != nil || !m.cut {
			return set
		}
	}
	return nil
}

// any returns a set of any size that moves pkg to one of targets, or nil: whether rule 4
// still owes the deployment's exposure to pkg.
func (m *mender) any(pkg PackageID, targets []rules.Version) moves {
	return m.find(pkg, targets, len(m.pkgs))
}

func (m *mender) search(chosen []choice, left int) []choice {
	if m.plan.expired() {
		return nil
	}
	key := chosenKey(chosen)
	if seen, ok := m.memo[key]; ok {
		if seen.result == nil && seen.left >= left {
			return nil
		}
		if seen.result != nil && len(seen.result)-len(chosen) <= left && m.fits(seen.result) {
			return seen.result
		}
	}
	found := m.expand(chosen, left)
	m.memo[key] = searched{left: left, result: found}
	return found
}

func (m *mender) expand(chosen []choice, left int) []choice {
	if !m.fits(chosen) {
		return nil
	}
	holder, need, broken := m.breach(chosen)
	if !broken {
		return chosen
	}
	if left == 0 {
		m.cut = true
		return nil
	}
	try := func(i int, ok func(rules.Version) bool) []choice {
		if i < 0 || m.moved(chosen, i) {
			return nil
		}
		for _, v := range m.newer(i) {
			if !ok(v) || m.doomed(chosen, i, v) {
				continue
			}
			if found := m.search(with(chosen, choice{i, v}), left-1); found != nil {
				return found
			}
		}
		return nil
	}
	if found := try(need.dep, need.rng.Contains); found != nil {
		return found
	}
	return try(holder, func(rules.Version) bool { return true })
}

// with is chosen and one more choice, in package order.
func with(chosen []choice, c choice) []choice {
	out := make([]choice, 0, len(chosen)+1)
	at := sort.Search(len(chosen), func(k int) bool { return chosen[k].i > c.i })
	out = append(out, chosen[:at]...)
	out = append(out, c)
	return append(out, chosen[at:]...)
}

// doomed reports whether moving package i to v beside chosen breaks a requirement between i
// and a package that can no longer move: chosen, planned or not run. No mending reaches a set
// rule 3 allows from there, so the search need not look.
func (m *mender) doomed(chosen []choice, i int, v rules.Version) bool {
	for _, e := range m.requires(i, v) {
		if e.dep < 0 || (m.moved(chosen, e.dep) && !e.rng.Contains(m.after(chosen, e.dep))) {
			return true
		}
	}
	for _, list := range [][]int{m.planned, indices(chosen)} {
		for _, h := range list {
			for _, e := range m.requires(h, m.after(chosen, h)) {
				if e.dep == i && !e.rng.Contains(v) {
					return true
				}
			}
		}
	}
	return false
}

// chosenKey names a set of choices canonically within one mender.
func chosenKey(chosen []choice) string {
	var b strings.Builder
	for _, c := range chosen {
		b.WriteByte(byte(c.i >> 8))
		b.WriteByte(byte(c.i))
		b.WriteByte(byte(len(c.v.Key) >> 8))
		b.WriteByte(byte(len(c.v.Key)))
		b.WriteString(c.v.Key)
	}
	return b.String()
}

// signature names a set of upgrades canonically.
func signature(set moves) string {
	keys := make([]string, 0, len(set))
	for pkg, v := range set {
		keys = append(keys, pkg.Ecosystem+"/"+pkg.Name+"@"+v.Key)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// expired reports whether the plan has run out of the time it may take to search; set by a
// planner that must answer within the request limit (spec §2).
func (p *plan) expired() bool {
	if p.deadline.IsZero() {
		return false
	}
	p.ticks++
	if p.ticks%64 != 0 {
		return p.late
	}
	p.late = time.Now().After(p.deadline)
	return p.late
}
