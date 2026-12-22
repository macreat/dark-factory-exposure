package fleet

import (
	"sort"
	"time"

	"exposure/internal/rules"
)

// Upgrade is one entry of a plan (§10, stage 2). Version is the release as it was released.
type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

// Planner chooses a day's upgrades. Every planner must follow rules 3 and 4 of §1 as stage 3
// states them.
type Planner func(s *State, day int64, slots int) []Upgrade

// moves are upgrades of one deployment: each package to the release it moves to.
type moves map[PackageID]rules.Version

// StartingPolicy is the policy of §14 as stages 3 and 4 state it. Open exposures not accepted
// on the plan's day, by weight, each
// upgraded to the oldest release that closes it and that rule 3 allows to join the plan; a
// walk that adds something is followed by another. When a walk adds nothing, the first
// exposure that a set of its deployment's upgrades would close gets such a set with the
// fewest upgrades, and the walks go on; they stop when there is none.
func StartingPolicy(s *State, day int64, slots int) []Upgrade {
	plan := newPlan(s, slots)
	if plan.full() {
		return plan.upgrades
	}
	type candidate struct {
		d        *Deployment
		advisory string
		pkg      PackageID
		weight   int64
		closers  []rules.Version
		tried    int // the plan revision of d when a walk last found no closer that fits
	}
	var candidates []*candidate
	for _, id := range s.order {
		d := s.deployments[id]
		if !d.Patchable(day) {
			continue
		}
		for _, e := range d.Open {
			if d.acceptedUntil(e.Advisory.ID, day) != nil {
				continue
			}
			if closers := s.closers(d, e); len(closers) > 0 {
				candidates = append(candidates, &candidate{d, e.Advisory.ID, e.Advisory.Package,
					weight(d, e, day), closers, -1})
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.weight != b.weight {
			return a.weight > b.weight
		}
		if a.d.ID != b.d.ID {
			return a.d.ID < b.d.ID
		}
		return a.advisory < b.advisory
	})
	for {
		added := false
		for _, c := range candidates {
			if plan.has(c.d, c.pkg) || c.tried == plan.revision(c.d) {
				continue
			}
			for _, v := range c.closers {
				if plan.add(c.d, moves{c.pkg: v}) {
					added = true
					break
				}
			}
			if !plan.has(c.d, c.pkg) {
				c.tried = plan.revision(c.d)
			}
		}
		if added {
			continue
		}
		mended := false
		for _, c := range candidates {
			if plan.has(c.d, c.pkg) {
				continue
			}
			if set := plan.mender(c.d).fewest(c.pkg, c.closers, len(c.d.Running)); set != nil && plan.add(c.d, set) {
				mended = true
				break
			}
		}
		if !mended {
			return plan.upgrades
		}
	}
}

// closers are the releases a plan may move d to that close e, oldest first.
func (s *State) closers(d *Deployment, e *Exposure) []rules.Version {
	a := e.Advisory
	var out []rules.Version
	for _, v := range s.targets(a.Package, d.Running[a.Package]) {
		if !rules.Inside(v, a.Ranges) {
			out = append(out, v)
		}
	}
	return out
}

// plan collects upgrades under rule 3 as stage 3 states it: the upgrades of one wren, heron or
// crane package to one version share a slot and each plain upgrade takes its own (stage 2); a
// deployment gets at most one upgrade per package; and once a deployment's upgrades are
// carried out together, every requirement on or of a package they move holds.
type plan struct {
	state       *State
	slots, used int
	upgrades    []Upgrade
	moved       map[string]moves // by deployment id
	groups      map[group]bool
	revisions   map[string]int // by deployment id: how many times its moves grew
	menders     map[string]*mender

	deadline time.Time // when searching must stop, if set
	ticks    int
	late     bool
}

type group struct {
	pkg     PackageID
	version string // the version's key
}

func newPlan(s *State, slots int) *plan {
	return &plan{state: s, slots: slots, upgrades: []Upgrade{}, moved: map[string]moves{},
		groups: map[group]bool{}, revisions: map[string]int{}, menders: map[string]*mender{}}
}

func (p *plan) full() bool { return p.used >= p.slots }

func (p *plan) has(d *Deployment, pkg PackageID) bool {
	_, ok := p.moved[d.ID][pkg]
	return ok
}

// open reports whether none of set's packages is planned for d yet.
func (p *plan) open(d *Deployment, set moves) bool {
	for pkg := range set {
		if p.has(d, pkg) {
			return false
		}
	}
	return true
}

func (p *plan) revision(d *Deployment) int { return p.revisions[d.ID] }

// extra is the slots a set of upgrades adds to the plan.
func (p *plan) extra(set moves) int {
	n := 0
	var counted []group
	for pkg, v := range set {
		if pkg.Ecosystem == rules.Plain {
			n++
			continue
		}
		g := group{pkg, v.Key}
		if !p.groups[g] && !containsGroup(counted, g) {
			counted = append(counted, g)
			n++
		}
	}
	return n
}

func containsGroup(groups []group, g group) bool {
	for _, x := range groups {
		if x == g {
			return true
		}
	}
	return false
}

// fits reports whether the set's slots fit what the plan has left.
func (p *plan) fits(set moves) bool { return p.used+p.extra(set) <= p.slots }

// with is d's planned moves together with set.
func (p *plan) with(d *Deployment, set moves) moves {
	all := make(moves, len(p.moved[d.ID])+len(set))
	for pkg, v := range p.moved[d.ID] {
		all[pkg] = v
	}
	for pkg, v := range set {
		all[pkg] = v
	}
	return all
}

// add adds a set of d's upgrades when rule 3 allows them to join the plan together.
func (p *plan) add(d *Deployment, set moves) bool {
	if !p.open(d, set) || !p.fits(set) {
		return false
	}
	if !p.mender(d).allows(set) {
		return false
	}
	all := p.with(d, set)
	p.used += p.extra(set)
	for _, pkg := range sortedPackages(set) {
		v := set[pkg]
		p.groups[group{pkg, v.Key}] = true
		p.upgrades = append(p.upgrades, Upgrade{DeploymentID: d.ID, Ecosystem: pkg.Ecosystem,
			Package: pkg.Name, Version: v.Text})
	}
	p.moved[d.ID] = all
	p.revisions[d.ID]++
	return true
}
