package fleet

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"exposure/internal/rules"
)

// Outcome is the answer to a request: a status and a JSON body.
type Outcome struct {
	Status int
	Body   any
}

// Refusal is an error outcome (spec §4).
func Refusal(status int, code, message string) Outcome {
	return Outcome{Status: status, Body: ErrorBody{Error: ErrorDetail{Code: code, Message: message}}}
}

// ErrorBody is the shape of every error (spec §4).
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the inside of an ErrorBody.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Succeeded reports whether the outcome is a 200 or 201, the answers that accept a day.
func (o Outcome) Succeeded() bool { return o.Status == http.StatusOK || o.Status == http.StatusCreated }

// Command is one state-changing request, parsed and valid in shape. Apply checks the state it
// needs and changes it only when it succeeds.
type Command interface {
	Day() int64
	Apply(s *State) Outcome
}

// Operations that change state, as the journal and the API name them.
const (
	OpTokens    = "tokens"
	OpReleases  = "releases"
	OpAdvisory  = "advisories"
	OpExploited = "exploited"
	OpScans     = "scans"
	OpChanges   = "changes"
	OpPlans     = "plans"
	OpYanks     = "yanks"
	OpFreezes   = "freezes"
	OpAmend     = "amendments"
	OpWithdraw  = "withdrawal"
	OpAccept    = "acceptances"
)

// Parse reads the body of a state-changing operation that caller makes on target (the id in
// its path, if any, which s holds). Only an amendment reads s, for its advisory's ecosystem.
func Parse(s *State, op, caller, target string, body json.RawMessage, planner Planner) (Command, error) {
	switch op {
	case OpAmend:
		return parseAmendment(s.advisories[target], body)
	case OpWithdraw:
		return parseWithdrawal(target, body)
	case OpAccept:
		return parseAcceptance(caller, body)
	case OpYanks:
		return parseYank(body)
	case OpFreezes:
		return parseFreeze(caller, body)
	case OpTokens:
		return parseToken(body)
	case OpReleases:
		return parseRelease(body)
	case OpAdvisory:
		return parseAdvisory(body)
	case OpExploited:
		return parseExploit(target, body)
	case OpScans:
		return parseScan(target, body)
	case OpChanges:
		return parseChange(target, body)
	case OpPlans:
		return parsePlan(body, planner)
	}
	return nil, invalid("unknown operation %q", op)
}

// ---- tokens (spec §5) ----

type tokenCmd struct {
	day          int64
	role, teamID string
	token        string
}

func (c *tokenCmd) Day() int64 { return c.day }

func parseToken(body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"token", "day"}, []string{"role", "team_id"})
	if err != nil {
		return nil, err
	}
	c := &tokenCmd{}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if c.token, err = o.nonEmptyText("token"); err != nil {
		return nil, err
	}
	switch {
	case o.has("role") == o.has("team_id"):
		return nil, invalid("the body must name exactly one of %q and %q", "role", "team_id")
	case o.has("role"):
		if c.role, err = o.text("role"); err != nil {
			return nil, err
		}
		if c.role != Feed && c.role != Scanner {
			return nil, invalid("%q must be %q or %q", "role", Feed, Scanner)
		}
	default:
		if c.teamID, err = o.id("team_id"); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *tokenCmd) Apply(s *State) Outcome {
	caller := c.role
	if c.teamID != "" {
		if !s.teams[c.teamID] {
			return Refusal(http.StatusNotFound, "not_found", "no team "+c.teamID)
		}
		caller = TeamCaller(c.teamID)
	}
	if s.used[c.token] {
		return Refusal(http.StatusConflict, "token_taken", "that token is or was held by a caller")
	}
	delete(s.tokens, s.current[caller])
	s.tokens[c.token], s.current[caller], s.used[c.token] = caller, c.token, true
	view := map[string]any{"day": c.day}
	if c.teamID != "" {
		view["team_id"] = c.teamID
	} else {
		view["role"] = c.role
	}
	return Outcome{Status: http.StatusOK, Body: map[string]any{"token": view}}
}

// ---- releases (spec §6) ----

type releaseCmd struct {
	day      int64
	pkg      PackageID
	version  rules.Version
	requires []Requirement
}

func (c *releaseCmd) Day() int64 { return c.day }

func parseRelease(body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"package", "version", "day"}, []string{"ecosystem", "requires"})
	if err != nil {
		return nil, err
	}
	c := &releaseCmd{}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if c.pkg, err = o.packageID(); err != nil {
		return nil, err
	}
	if c.version, err = o.version("version", c.pkg.Ecosystem); err != nil {
		return nil, err
	}
	if c.requires, err = readRequires(o, c.pkg); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *releaseCmd) Apply(s *State) Outcome {
	if _, released := s.release(c.pkg, c.version); released {
		return Refusal(http.StatusConflict, "already_released",
			describe(c.pkg, c.version)+" is already released")
	}
	versions := append(s.releases[c.pkg], c.version)
	sort.SliceStable(versions, func(i, j int) bool { return versions[i].Less(versions[j]) })
	s.releases[c.pkg] = versions
	if len(c.requires) > 0 {
		if s.requires[c.pkg] == nil {
			s.requires[c.pkg] = map[string][]Requirement{}
		}
		// No deployment runs the version yet: a scan names only released versions.
		s.requires[c.pkg][c.version.Key] = c.requires
	}
	return Outcome{Status: http.StatusCreated, Body: map[string]any{"release": map[string]any{
		"ecosystem": c.pkg.Ecosystem, "package": c.pkg.Name, "version": c.version.Text, "day": c.day,
		"requires": RequiresView(c.requires)}}}
}

func describe(pkg PackageID, v rules.Version) string {
	return pkg.String() + " " + v.Text
}

// ---- advisories (spec §7) ----

type advisoryCmd struct {
	day      int64
	advisory Advisory
}

func (c *advisoryCmd) Day() int64 { return c.day }

func parseAdvisory(body json.RawMessage) (Command, error) {
	o, err := readObject("body", body,
		[]string{"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
		[]string{"ecosystem"})
	if err != nil {
		return nil, err
	}
	c := &advisoryCmd{}
	a := &c.advisory
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	a.Published = c.day
	if a.ID, err = o.id("advisory_id"); err != nil {
		return nil, err
	}
	if a.Package, err = o.packageID(); err != nil {
		return nil, err
	}
	severity, err := o.integer("severity", 0, 100)
	if err != nil {
		return nil, err
	}
	likelihood, err := o.integer("likelihood", 0, 1000)
	if err != nil {
		return nil, err
	}
	a.Severity, a.Likelihood = int(severity), int(likelihood)
	if a.Ranges, err = readRanges(o, a.Package.Ecosystem); err != nil {
		return nil, err
	}
	return c, nil
}

// readRanges reads an advisory's `ranges` in ecosystem (spec §7).
func readRanges(o object, ecosystem string) ([]rules.Range, error) {
	items, err := o.list("ranges")
	if err != nil {
		return nil, err
	}
	if len(items) < 1 || len(items) > 10 {
		return nil, invalid("%q must hold 1 to 10 ranges", "ranges")
	}
	ranges := make([]rules.Range, 0, len(items))
	for _, raw := range items {
		r, err := readRange(raw, ecosystem)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, r)
	}
	return ranges, nil
}

func readRange(raw json.RawMessage, ecosystem string) (rules.Range, error) {
	o, err := readObject("range", raw, []string{"introduced", "fixed"}, nil)
	if err != nil {
		return rules.Range{}, err
	}
	var r rules.Range
	for _, bound := range []struct {
		name string
		into **rules.Version
	}{{"introduced", &r.Introduced}, {"fixed", &r.Fixed}} {
		if o.isNull(bound.name) {
			continue
		}
		v, err := o.version(bound.name, ecosystem)
		if err != nil {
			return rules.Range{}, err
		}
		*bound.into = &v
	}
	if r.Introduced != nil && r.Fixed != nil && !r.Introduced.Less(*r.Fixed) {
		return rules.Range{}, invalid("a range's %q must be older than its %q", "introduced", "fixed")
	}
	return r, nil
}

func (c *advisoryCmd) Apply(s *State) Outcome {
	if _, known := s.advisories[c.advisory.ID]; known {
		return Refusal(http.StatusConflict, "already_exists", "advisory "+c.advisory.ID+" exists")
	}
	a := c.advisory
	a.revisions = []revision{{s.at, a.Ranges, a.Severity}}
	s.advisories[a.ID] = &a
	s.byPackage[a.Package] = append(s.byPackage[a.Package], &a)
	s.revise(&a)
	return Outcome{Status: http.StatusCreated, Body: map[string]any{"advisory": AdvisoryView(&a)}}
}

// exploitCmd flags an advisory exploited, since a day it may name (stage 4, Exploits found
// late).
type exploitCmd struct {
	day   int64
	id    string
	since int64
}

func (c *exploitCmd) Day() int64 { return c.day }

func parseExploit(target string, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"day"}, []string{"since"})
	if err != nil {
		return nil, err
	}
	c := &exploitCmd{id: target}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	c.since = c.day
	if o.has("since") {
		if c.since, err = o.integer("since", 0, c.day); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *exploitCmd) Apply(s *State) Outcome {
	a := s.advisories[c.id]
	if a.Withdrawn != nil {
		return withdrawn(a)
	}
	if a.Exploited != nil {
		return Refusal(http.StatusConflict, "already_exploited", "advisory "+a.ID+" is already flagged")
	}
	if c.since < a.Published {
		return Refusal(http.StatusConflict, "before_publication",
			fmt.Sprintf("advisory %s was published on day %d, after day %d", a.ID, a.Published, c.since))
	}
	since := c.since
	a.Exploited, a.flagged = &since, s.at.seq
	return Outcome{Status: http.StatusOK, Body: map[string]any{"advisory": AdvisoryView(a)}}
}

// ---- scans and changes (spec §8) ----

type scanCmd struct {
	day        int64
	deployment string
	running    map[PackageID]rules.Version
}

func (c *scanCmd) Day() int64 { return c.day }

func parseScan(target string, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"day", "packages"}, nil)
	if err != nil {
		return nil, err
	}
	c := &scanCmd{deployment: target, running: map[PackageID]rules.Version{}}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	rows, err := o.objects("packages", "package", []string{"package", "version"}, []string{"ecosystem"})
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		pkg, err := row.packageID()
		if err != nil {
			return nil, err
		}
		v, err := row.version("version", pkg.Ecosystem)
		if err != nil {
			return nil, err
		}
		if _, twice := c.running[pkg]; twice {
			return nil, invalid("package %q is listed twice", pkg.String())
		}
		c.running[pkg] = v
	}
	return c, nil
}

func (c *scanCmd) Apply(s *State) Outcome {
	for _, pkg := range sortedPackages(c.running) {
		if v := c.running[pkg]; !released(s, pkg, v) {
			return Refusal(http.StatusConflict, "unknown_release", describe(pkg, v)+" is not released")
		}
	}
	d := s.deployments[c.deployment]
	sc := d.addScan(scan{at: s.at, running: c.running, via: s.viaOf(c.running)})
	if c.day < s.Day {
		s.rebuild(d) // a late scan: what follows it is worked out again
	} else {
		s.advance(d, sc)
	}
	return Outcome{Status: http.StatusOK, Body: map[string]any{"deployment": DeploymentView(d)}}
}

type changeCmd struct {
	day         int64
	deployment  string
	criticality int
	windows     []int
}

func (c *changeCmd) Day() int64 { return c.day }

func parseChange(target string, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"day"}, []string{"criticality", "windows"})
	if err != nil {
		return nil, err
	}
	c := &changeCmd{deployment: target}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if !o.has("criticality") && !o.has("windows") {
		return nil, invalid("a change carries %q or %q", "criticality", "windows")
	}
	if o.has("criticality") {
		if c.criticality, err = o.criticality(); err != nil {
			return nil, err
		}
	}
	if o.has("windows") {
		if c.windows, err = o.windows(); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *changeCmd) Apply(s *State) Outcome {
	d := s.deployments[c.deployment]
	if c.criticality != 0 {
		d.Criticality = c.criticality
	}
	if c.windows != nil {
		d.Windows = c.windows
	}
	d.remember(c.day)
	return Outcome{Status: http.StatusOK, Body: map[string]any{"deployment": DeploymentView(d)}}
}

// ---- plans (spec §10) ----

type planCmd struct {
	day     int64
	slots   int
	planner Planner
}

func (c *planCmd) Day() int64 { return c.day }

func parsePlan(body json.RawMessage, planner Planner) (Command, error) {
	o, err := readObject("body", body, []string{"day", "slots"}, nil)
	if err != nil {
		return nil, err
	}
	c := &planCmd{planner: planner}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	slots, err := o.integer("slots", 0, 1000)
	if err != nil {
		return nil, err
	}
	c.slots = int(slots)
	return c, nil
}

func (c *planCmd) Apply(s *State) Outcome {
	if _, planned := s.plans[c.day]; planned {
		return Refusal(http.StatusConflict, "already_planned", "the day already has a plan")
	}
	upgrades := c.planner(s, c.day, c.slots)
	if upgrades == nil {
		upgrades = []Upgrade{}
	}
	s.plans[c.day] = upgrades
	return Outcome{Status: http.StatusCreated, Body: map[string]any{"plan": map[string]any{
		"day": c.day, "slots": c.slots, "upgrades": upgrades}}}
}

func released(s *State, pkg PackageID, v rules.Version) bool {
	_, ok := s.release(pkg, v)
	return ok
}

// sortedPackages lists a map's packages in ecosystem, then name order.
func sortedPackages[V any](m map[PackageID]V) []PackageID {
	keys := make([]PackageID, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
	return keys
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
