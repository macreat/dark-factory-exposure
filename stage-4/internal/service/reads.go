package service

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"exposure/internal/fleet"
	"exposure/internal/rules"
)

// Reads a caller may make (spec §5).
const (
	ReadDeployment = "deployment"
	ReadExposures  = "exposures"
	ReadAdvisory   = "advisory"
	ReadSummary    = "summary"
)

// Get is a read.
type Get struct {
	Read   string
	Target string // the id in the path, if any
	Path   string
	Token  string
	Query  url.Values
}

// Read answers a read.
func (s *Service) Read(req Get) fleet.Outcome {
	s.mu.RLock()
	defer s.mu.RUnlock()
	caller, ok := s.state.Caller(req.Token)
	if !ok {
		return unauthenticated()
	}
	team, isTeam := fleet.TeamOf(caller)
	teamMay := req.Read == ReadDeployment || req.Read == ReadExposures
	if caller != fleet.Ops && !(isTeam && teamMay) {
		return forbidden()
	}
	visible := fleet.Everyone
	if isTeam {
		visible = fleet.Owns(team)
	}
	switch req.Read {
	case ReadDeployment:
		d, ok := s.state.Deployment(req.Target)
		if !ok || !visible(d) {
			return notFound(req.Path)
		}
		asOf, refused := s.asOf(req.Query)
		if refused != nil {
			return *refused
		}
		if asOf != nil {
			return ok200(map[string]any{"deployment": fleet.DeploymentAt(d, *asOf)})
		}
		return ok200(map[string]any{"deployment": fleet.DeploymentView(d)})
	case ReadAdvisory:
		a, ok := s.state.Advisory(req.Target)
		if !ok {
			return notFound(req.Path)
		}
		return ok200(map[string]any{"advisory": fleet.AdvisoryView(a)})
	case ReadSummary:
		asOf, refused := s.asOf(req.Query)
		if refused != nil {
			return *refused
		}
		known, refused := s.known(req.Query, asOf)
		if refused != nil {
			return *refused
		}
		if asOf != nil {
			return ok200(s.state.SummaryAt(*asOf, known))
		}
		return ok200(s.state.Summarize())
	default:
		return s.exposures(req.Query, visible)
	}
}

// exposures answers GET /exposures (spec §9).
func (s *Service) exposures(query url.Values, visible func(*fleet.Deployment) bool) fleet.Outcome {
	q := fleet.ExposureQuery{Visible: visible, Limit: 100}
	if query.Has("limit") {
		limit, err := strconv.Atoi(query.Get("limit"))
		if err != nil || limit < 1 || limit > 500 {
			return validation("limit must be an integer from 1 to 500")
		}
		q.Limit = limit
	}
	if query.Has("after") {
		d, a, found := strings.Cut(query.Get("after"), "/")
		if !found || !rules.ValidID(d) || !rules.ValidID(a) {
			return validation("after must be <deployment_id>/<advisory_id>")
		}
		q.After = &[2]string{d, a}
	}
	asOf, refused := s.asOf(query)
	if refused != nil {
		return *refused
	}
	q.AsOf = asOf
	if q.Known, refused = s.known(query, asOf); refused != nil {
		return *refused
	}
	if query.Has("ecosystem") {
		q.Ecosystem = query.Get("ecosystem")
		if !rules.ValidEcosystem(q.Ecosystem) {
			return validation("ecosystem must be one of plain, wren, heron and crane")
		}
	}
	if query.Has("deployment_id") {
		q.Deployment = query.Get("deployment_id")
		d, ok := s.state.Deployment(q.Deployment)
		if !ok || !visible(d) {
			return notFound("deployment " + q.Deployment)
		}
	}
	rows, more := s.state.Exposures(q)
	return ok200(map[string]any{"exposures": rows, "has_more": more})
}

// asOf reads the optional as_of of a read of the past (stage 3, Reading the past): a day from
// the earliest one the past is kept for up to the highest accepted day.
func (s *Service) asOf(query url.Values) (*int64, *fleet.Outcome) {
	if !query.Has("as_of") {
		return nil, nil
	}
	return s.day(query, "as_of", s.state.Horizon())
}

// known reads the optional known of a read of what was known (stage 4, Reading what was
// known): with as_of, a day from as_of, and from the last day of a document from an earlier
// stage, up to the highest accepted day.
func (s *Service) known(query url.Values, asOf *int64) (*int64, *fleet.Outcome) {
	if !query.Has("known") {
		return nil, nil
	}
	if asOf == nil {
		refused := validation("known needs as_of")
		return nil, &refused
	}
	return s.day(query, "known", max(*asOf, s.state.Settled()))
}

// day reads the query parameter name as a day from earliest up to the highest accepted day.
func (s *Service) day(query url.Values, name string, earliest int64) (*int64, *fleet.Outcome) {
	text := query.Get(name)
	day, err := strconv.ParseInt(text, 10, 64)
	if err != nil || !decimal.MatchString(text) || day < earliest || day > s.state.Day {
		refused := validation(fmt.Sprintf("%s must be a day from %d to %d", name, earliest, s.state.Day))
		return nil, &refused
	}
	return &day, nil
}

// decimal is a non-negative integer written plainly.
var decimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

func ok200(body any) fleet.Outcome { return fleet.Outcome{Status: http.StatusOK, Body: body} }
