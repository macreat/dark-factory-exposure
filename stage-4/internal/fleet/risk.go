package fleet

import (
	"container/heap"
	"sort"
	"strings"
	"time"

	"exposure/internal/rules"
)

// Tuning of RiskPolicy, chosen by playing sample quarters against the starting policy.
const (
	// lookahead is how many days of an exposure's weight an upgrade is credited with: enough
	// to see a fix-by day coming, short enough to stay about the exposures open now.
	lookahead = 7
	// waitBonus raises an upgrade's saving by this share for each further day its deployment
	// waits for its next window: a deployment patched once a week goes first on a tie.
	waitBonus = 0.1
	// setSize is the most upgrades one option moves together on a deployment.
	setSize = 4
	// blockedShare is the share of its saving an option keeps when its team seems unable to
	// carry out upgrades (blockedTeams): it goes after every other option.
	blockedShare = 0.05
	// chooseBudget and owedBudget bound the time from a plan's start until it stops choosing
	// what is worth most and until it stops adding what rule 4 owes: well inside the 1 s every
	// request has (spec §2), with room for a slower machine.
	chooseBudget = 200 * time.Millisecond
	owedBudget   = 450 * time.Millisecond
)

// RiskPolicy plans the upgrades that save the most loss (§11) for the slots they take.
//
// Every set of one deployment's upgrades that rule 3 allows and that closes an open exposure
// is an option, worth the weight of the exposures it closes less those it opens. Options that
// move the same packages of wren, heron or crane to the same versions take their slots
// together and form a bundle (one with a plain upgrade is a bundle of its own). The plan takes
// the bundle worth most for the slots it adds, with every option in it worth something, until
// the slots run out or nothing left is worth anything. If slots remain, it adds what rule 4
// owes: the options left, best first, then any set that still closes an open exposure.
func RiskPolicy(s *State, day int64, slots int) []Upgrade {
	plan := newPlan(s, slots)
	if plan.full() {
		return plan.upgrades
	}
	start := time.Now()
	plan.deadline = start.Add(chooseBudget)
	options := s.options(day, plan)
	queue := bundleQueue{}
	for _, b := range bundlesOf(options) {
		b.value = b.ratio(plan)
		queue = append(queue, b)
	}
	heap.Init(&queue)
	for !plan.full() && len(queue) > 0 {
		b := heap.Pop(&queue).(*bundle)
		if b.value = b.ratio(plan); b.value <= 0 {
			continue
		}
		if len(queue) > 0 && b.value < queue[0].value {
			heap.Push(&queue, b) // worth less than when queued: weigh it again later
			continue
		}
		for _, o := range b.options {
			if o.saving > 0 {
				plan.add(o.deployment, o.set)
			}
		}
	}
	plan.deadline, plan.late = start.Add(owedBudget), false
	s.addOwed(plan, day, options)
	return plan.upgrades
}

// option is a set of one deployment's upgrades a plan may make and the loss it saves.
type option struct {
	deployment *Deployment
	set        moves
	saving     float64
}

// options lists, for every deployment patchable on day, the sets of its upgrades with the
// fewest upgrades that move one package with an open exposure to a release closing one.
func (s *State) options(day int64, plan *plan) []option {
	cover := coverage{state: s, cache: map[PackageID]map[string][]*Advisory{}}
	opening := openingCosts{day: day, cache: map[openingKey]float64{}}
	blocked := s.blockedTeams(day)
	var out []option
	for _, id := range s.order {
		d := s.deployments[id]
		if !d.Patchable(day) || len(d.Open) == 0 {
			continue
		}
		if plan.expired() {
			break
		}
		bonus := 1 + waitBonus*float64(d.daysToNextWindow(day)-1)
		if blocked[d.Team] {
			bonus *= blockedShare
		}
		open := openCosts(d, day)
		found := map[string]bool{}
		for _, pkg := range sortedPackages(open) {
			// Releases inside the same advisories close and open the same exposures of pkg:
			// of each such class, only the oldest a set can move to is an option.
			classes := map[string]bool{}
			for _, target := range s.targets(pkg, d.Running[pkg]) {
				covering := cover.of(pkg, target)
				class := classOf(covering)
				if _, closes := upgradeSaving(d, open[pkg], covering, opening); !closes || classes[class] {
					continue
				}
				set := moves{pkg: target}
				if !plan.mender(d).allows(set) {
					if set = plan.mender(d).fewest(pkg, []rules.Version{target}, setSize); set == nil {
						continue
					}
				}
				classes[class] = true
				if found[signature(set)] {
					continue
				}
				found[signature(set)] = true
				saving := 0.0
				for moved, v := range set {
					costs := open[moved]
					if costs == nil {
						costs = &packageCosts{costs: map[*Advisory]float64{}}
					}
					part, _ := upgradeSaving(d, costs, cover.of(moved, v), opening)
					saving += part
				}
				out = append(out, option{d, set, saving * bonus})
			}
		}
	}
	return out
}

// classOf names a set of advisories.
func classOf(advisories []*Advisory) string {
	ids := make([]string, len(advisories))
	for i, a := range advisories {
		ids[i] = a.ID
	}
	return strings.Join(ids, "\n")
}

// addOwed adds, while slots remain, what rule 4 owes: the options not taken, best first, then
// for each deployment any set that still closes one of its open exposures not accepted on
// day (stage 4, Accepted risk).
func (s *State) addOwed(plan *plan, day int64, options []option) {
	sort.SliceStable(options, func(i, j int) bool { return options[i].saving > options[j].saving })
	for _, o := range options {
		if plan.full() {
			return
		}
		plan.add(o.deployment, o.set)
	}
	var queue []*Deployment
	for _, id := range s.order {
		if d := s.deployments[id]; d.Patchable(day) && len(d.Open) > 0 {
			queue = append(queue, d)
		}
	}
	for i := 0; i < len(queue) && !plan.full() && !plan.expired(); i++ {
		d := queue[i]
		for _, id := range sortedKeys(d.Open) {
			e := d.Open[id]
			if plan.has(d, e.Advisory.Package) || d.acceptedUntil(id, day) != nil {
				continue
			}
			closers := s.closers(d, e)
			if len(closers) == 0 {
				continue
			}
			if set := plan.mender(d).any(e.Advisory.Package, closers); set != nil && plan.add(d, set) {
				queue = append(queue, d) // its moves grew: what it still owes may change
				break
			}
		}
	}
}

// packageCosts are a deployment's open exposures to one package, each with its cost.
type packageCosts struct {
	costs map[*Advisory]float64
	total float64
}

// openCosts groups d's open exposures by package, costing each once for every target.
func openCosts(d *Deployment, day int64) map[PackageID]*packageCosts {
	byPackage := map[PackageID]*packageCosts{}
	for _, e := range d.Open {
		pc := byPackage[e.Advisory.Package]
		if pc == nil {
			pc = &packageCosts{costs: map[*Advisory]float64{}}
			byPackage[e.Advisory.Package] = pc
		}
		a := e.Advisory
		c := cost(d.Criticality, a, e.FixBy(), day, func(t int64) bool { return d.acceptedUntil(a.ID, t) != nil })
		pc.costs[e.Advisory] = c
		pc.total += c
	}
	return byPackage
}

// upgradeSaving is what moving d's package to a release inside the covering advisories saves:
// the open exposures it closes less those it opens. closes reports whether it closes any.
func upgradeSaving(d *Deployment, open *packageCosts, covering []*Advisory, opening openingCosts) (saving float64, closes bool) {
	saving, stay := open.total, 0
	for _, a := range covering {
		if c, isOpen := open.costs[a]; isOpen {
			saving -= c
			stay++
		} else {
			saving -= opening.of(d.Criticality, a)
		}
	}
	return saving, stay < len(open.costs)
}

// openingCosts remembers, for one plan, what an exposure opened on its day would cost.
type openingCosts struct {
	day   int64
	cache map[openingKey]float64
}

type openingKey struct {
	criticality int
	advisory    *Advisory
}

func (o openingCosts) of(criticality int, a *Advisory) float64 {
	key := openingKey{criticality, a}
	c, ok := o.cache[key]
	if !ok {
		c = cost(criticality, a, rules.FixBy(o.day+1, a.Severity), o.day, nil)
		o.cache[key] = c
	}
	return c
}

// bundle is the options that take their slots together: the same packages of wren, heron or
// crane moved to the same versions, on however many deployments.
type bundle struct {
	options []option
	value   float64
}

// ratio is what the bundle's options the plan can still take save, for each slot they add.
func (b *bundle) ratio(plan *plan) float64 {
	extra := plan.extra(b.options[0].set)
	if plan.used+extra > plan.slots {
		return 0
	}
	total := 0.0
	for _, o := range b.options {
		if o.saving > 0 && plan.open(o.deployment, o.set) {
			total += o.saving
		}
	}
	return total / max(float64(extra), 0.5)
}

func bundlesOf(options []option) []*bundle {
	shared := map[string]*bundle{}
	var bundles []*bundle
	for _, o := range options {
		key := signature(o.set)
		for pkg := range o.set {
			if pkg.Ecosystem == rules.Plain { // a plain upgrade's slot is its own
				key = ""
			}
		}
		if key == "" {
			bundles = append(bundles, &bundle{options: []option{o}})
			continue
		}
		if shared[key] == nil {
			shared[key] = &bundle{}
			bundles = append(bundles, shared[key])
		}
		shared[key].options = append(shared[key].options, o)
	}
	return bundles
}

// bundleQueue is a max-heap of bundles by value; equal values keep their insertion order.
type bundleQueue []*bundle

func (q bundleQueue) Len() int           { return len(q) }
func (q bundleQueue) Less(i, j int) bool { return q[i].value > q[j].value }
func (q bundleQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *bundleQueue) Push(x any)        { *q = append(*q, x.(*bundle)) }
func (q *bundleQueue) Pop() any {
	old := *q
	b := old[len(old)-1]
	*q = old[:len(old)-1]
	return b
}

// cost is the weight an exposure to a adds over the lookahead from day if it stays open: none
// on the days accepted reports (stage 4, Accepted risk).
func cost(criticality int, a *Advisory, fixBy, day int64, accepted func(int64) bool) float64 {
	total := int64(0)
	for t := day; t < day+lookahead; t++ {
		if accepted != nil && accepted(t) {
			continue
		}
		total += rules.Weight(criticality, a.Severity, a.ExploitedBy(t), t > fixBy)
	}
	return float64(total)
}

// daysToNextWindow is how many days after day the deployment's next window comes.
func (d *Deployment) daysToNextWindow(day int64) int64 {
	for k := int64(1); k < 7; k++ {
		if d.InWindow(day + k) {
			return k
		}
	}
	return 7
}

// coverage remembers, for one plan, which advisories cover each release.
type coverage struct {
	state *State
	cache map[PackageID]map[string][]*Advisory
}

func (c coverage) of(pkg PackageID, v rules.Version) []*Advisory {
	byVersion, ok := c.cache[pkg]
	if !ok {
		byVersion = map[string][]*Advisory{}
		c.cache[pkg] = byVersion
	}
	covering, ok := byVersion[v.Key]
	if !ok {
		for _, a := range c.state.byPackage[pkg] {
			if rules.Inside(v, a.Ranges) {
				covering = append(covering, a)
			}
		}
		byVersion[v.Key] = covering
	}
	return covering
}
