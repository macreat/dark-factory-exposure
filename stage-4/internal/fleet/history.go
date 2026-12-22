package fleet

import (
	"slices"
	"sort"

	"exposure/internal/rules"
)

// The past (stage 3, Reading the past; stage 4, Exposures over time). A deployment keeps its
// settings at the end of each day they changed, and its scans in moment order. Each exposure
// it had is worked out moment by moment from those scans and the advisory's revisions, so a
// late scan, which lands among earlier moments, is worked into the days it covers.

// setting is a deployment's criticality and windows as they stood at the end of day.
type setting struct {
	day         int64
	criticality int
	windows     []int
}

// scan is what a deployment runs from a moment until its next scan.
type scan struct {
	at      moment
	running map[PackageID]rules.Version
	via     map[PackageID][]string // the top-level packages that reach each one
}

// record is one exposure: it holds from day opened until day closed (forever while it
// holds), with the version and via it had at the end of each day they changed.
type record struct {
	advisory       *Advisory
	opened, closed int64
	changes        []change
}

type change struct {
	day     int64
	version rules.Version
	via     []string
}

// acceptance is a team's acceptance of an exposure's risk (stage 4, Accepted risk).
type acceptance struct {
	from, until int64
}

// remember records d's settings as they stand at the end of day so far.
func (d *Deployment) remember(day int64) {
	now := setting{day, d.Criticality, d.Windows}
	if n := len(d.settings); n > 0 && d.settings[n-1].day == day {
		d.settings[n-1] = now
		return
	}
	d.settings = append(d.settings, now)
}

// settingAt is d's settings as they stood at the end of day.
func (d *Deployment) settingAt(day int64) setting {
	i := sort.Search(len(d.settings), func(i int) bool { return d.settings[i].day > day })
	return d.settings[i-1] // the first setting is the reset's, day 0
}

// addScan puts a scan among d's in moment order; what d runs now is its last.
func (d *Deployment) addScan(sc scan) *scan {
	i := sort.Search(len(d.scans), func(i int) bool { return sc.at.before(d.scans[i].at) })
	d.scans = slices.Insert(d.scans, i, sc)
	last := d.scans[len(d.scans)-1]
	d.Running, d.via, d.sorted = last.running, last.via, nil
	if d.LastScan == nil || *d.LastScan < sc.at.day {
		day := sc.at.day
		d.LastScan = &day
	}
	for pkg := range sc.running {
		d.ran[pkg] = true
	}
	return &d.scans[i]
}

// scanAt is d's latest scan by the end of day, if any.
func (d *Deployment) scanAt(day int64) *scan {
	i := sort.Search(len(d.scans), func(i int) bool { return d.scans[i].at.day > day })
	if i == 0 {
		return nil
	}
	return &d.scans[i-1]
}

// step brings d's exposures to a, recs, to moment m, when d runs what sc reported: a scan of
// d or a revision of a at that moment (§1 rule 2, §9 as stage 4 restates them).
func step(recs []record, a *Advisory, m moment, sc *scan) []record {
	v, runs := sc.running[a.Package]
	ranges, covers := a.covering(m)
	n := len(recs)
	open := n > 0 && recs[n-1].closed == forever
	if !runs || !covers || !rules.Inside(v, ranges) {
		if open {
			recs[n-1].closed = m.day
		}
		return recs
	}
	if !open {
		recs = append(recs, record{advisory: a, opened: m.day, closed: forever})
		n++
	}
	r := &recs[n-1]
	if k := len(r.changes); k > 0 && r.changes[k-1].day == m.day {
		r.changes = r.changes[:k-1] // the end of the day sees only its last change
	}
	via := sc.via[a.Package]
	if k := len(r.changes); k == 0 || r.changes[k-1].version.Text != v.Text || !slices.Equal(r.changes[k-1].via, via) {
		r.changes = append(r.changes, change{m.day, v, via})
	}
	return recs
}

// chronicle works out every exposure of d to a from d's first scan on, moment by moment,
// counting only the scans accepted before request cut.
func (d *Deployment) chronicle(a *Advisory, cut int64) []record {
	var recs []record
	var current *scan
	events := a.events()
	i, j := 0, 0
	for i < len(d.scans) || j < len(events) {
		if i < len(d.scans) && (j == len(events) || d.scans[i].at.before(events[j])) {
			if d.scans[i].at.seq < cut {
				current = &d.scans[i]
				recs = step(recs, a, current.at, current)
			}
			i++
			continue
		}
		if current != nil { // nothing runs before the first scan
			recs = step(recs, a, events[j], current)
		}
		j++
	}
	return recs
}

// advance brings d's exposures to the moment of sc, its latest scan.
func (s *State) advance(d *Deployment, sc *scan) {
	check := map[*Advisory]bool{}
	for pkg := range sc.running {
		for _, a := range s.byPackage[pkg] {
			check[a] = true
		}
	}
	for _, e := range d.Open {
		check[e.Advisory] = true
	}
	for a := range check {
		d.update(a, step(d.records[a.ID], a, sc.at, sc))
	}
}

// rebuild works out every exposure of d again, after a late scan.
func (s *State) rebuild(d *Deployment) {
	d.records, d.Open = map[string][]record{}, map[string]*Exposure{}
	for pkg := range d.ran {
		for _, a := range s.byPackage[pkg] {
			d.update(a, d.chronicle(a, forever))
		}
	}
}

// revise brings the exposures to a of every deployment running its package to the moment of
// a's latest revision or withdrawal.
func (s *State) revise(a *Advisory) {
	for _, id := range s.order {
		d := s.deployments[id]
		if _, runs := d.Running[a.Package]; runs {
			d.update(a, step(d.records[a.ID], a, s.at, &d.scans[len(d.scans)-1]))
		}
	}
}

// update stores d's exposures to a and whether one holds now.
func (d *Deployment) update(a *Advisory, recs []record) {
	if len(recs) == 0 {
		delete(d.records, a.ID)
		delete(d.Open, a.ID)
		return
	}
	d.records[a.ID] = recs
	last := recs[len(recs)-1]
	if last.closed != forever {
		delete(d.Open, a.ID)
		return
	}
	now := last.changes[len(last.changes)-1]
	d.Open[a.ID] = &Exposure{Advisory: a, Version: now.version, Opened: last.opened}
}

// recordsOf is every exposure of d as the service knew it before request cut, as far as the
// end of day: a scan accepted from cut on but dated by day changes what it knew.
func (s *State) recordsOf(d *Deployment, day, cut int64) map[string][]record {
	unknown := false
	for _, sc := range d.scans {
		if sc.at.seq >= cut && sc.at.day <= day {
			unknown = true
			break
		}
	}
	if !unknown {
		return d.records
	}
	known := map[string][]record{}
	for pkg := range d.ran {
		for _, a := range s.byPackage[pkg] {
			if recs := d.chronicle(a, cut); len(recs) > 0 {
				known[a.ID] = recs
			}
		}
	}
	return known
}

// openAt lists d's exposures that stood open at the end of day as known before request cut,
// by advisory id.
func (s *State) openAt(d *Deployment, day, cut int64) []*record {
	var out []*record
	for _, recs := range s.recordsOf(d, day, cut) {
		for i := range recs {
			if r := &recs[i]; r.opened <= day && day < r.closed {
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].advisory.ID < out[j].advisory.ID })
	return out
}

// changeAt is r's version and via at the end of day.
func (r *record) changeAt(day int64) change {
	i := sort.Search(len(r.changes), func(i int) bool { return r.changes[i].day > day })
	return r.changes[i-1]
}

// acceptedUntil is the highest `until` among the acceptances of d's exposure to the advisory
// that cover day, or nil (stage 4, Accepted risk).
func (d *Deployment) acceptedUntil(advisoryID string, day int64) *int64 {
	var until *int64
	for _, acc := range d.accepted[advisoryID] {
		if acc.from <= day && day <= acc.until && (until == nil || acc.until > *until) {
			u := acc.until
			until = &u
		}
	}
	return until
}

// DeploymentAt is a deployment record as it stood at the end of day.
func DeploymentAt(d *Deployment, day int64) map[string]any {
	at := d.settingAt(day)
	sc := d.scanAt(day)
	if sc == nil {
		return deploymentView(d, at.criticality, at.windows, nil, nil)
	}
	scanned := sc.at.day
	return deploymentView(d, at.criticality, at.windows, sc.running, &scanned)
}

// rowAt is an exposure as GET /exposures lists it at the end of day, known before request cut.
func rowAt(d *Deployment, r *record, day, cut int64) ExposureRow {
	a, now := r.advisory, r.changeAt(day)
	fixBy := rules.FixBy(r.opened, a.severityOn(day))
	until := d.acceptedUntil(a.ID, day)
	return ExposureRow{
		DeploymentID: d.ID, AdvisoryID: a.ID, Ecosystem: a.Package.Ecosystem, Package: a.Package.Name,
		Version: now.version.Text, Via: now.via, OpenedDay: r.opened, FixBy: fixBy,
		Exploited: a.exploitedOn(day, cut), Overdue: day > fixBy && until == nil, AcceptedUntil: until,
	}
}

// summaryAt is the summary of the end of day as known before request cut (spec §11 on that
// day's exposures; an accepted exposure weighs nothing).
func (s *State) summaryAt(day, cut int64) Summary {
	sum := Summary{Day: day}
	for _, id := range s.order {
		d := s.deployments[id]
		criticality := d.settingAt(day).criticality
		for _, r := range s.openAt(d, day, cut) {
			row := rowAt(d, r, day, cut)
			sum.OpenExposures++
			if row.Overdue {
				sum.Overdue++
			}
			if row.Exploited {
				sum.ExploitedOpen++
			}
			if row.AcceptedUntil == nil {
				sum.Risk += rules.Weight(criticality, r.advisory.severityOn(day), row.Exploited, row.Overdue)
			}
		}
	}
	return sum
}
