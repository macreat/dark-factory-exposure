package fleet

import (
	"encoding/json"
	"net/http"

	"exposure/internal/rules"
)

// ---- amendments and withdrawals (stage 4) ----

type amendCmd struct {
	day      int64
	id       string
	ranges   []rules.Range // nil when the amendment keeps them
	severity *int
}

func (c *amendCmd) Day() int64 { return c.day }

func parseAmendment(a *Advisory, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"day"}, []string{"ranges", "severity"})
	if err != nil {
		return nil, err
	}
	c := &amendCmd{id: a.ID}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if !o.has("ranges") && !o.has("severity") {
		return nil, invalid("an amendment carries %q or %q", "ranges", "severity")
	}
	if o.has("ranges") {
		if c.ranges, err = readRanges(o, a.Package.Ecosystem); err != nil {
			return nil, err
		}
	}
	if o.has("severity") {
		severity, err := o.integer("severity", 0, 100)
		if err != nil {
			return nil, err
		}
		n := int(severity)
		c.severity = &n
	}
	return c, nil
}

func (c *amendCmd) Apply(s *State) Outcome {
	a := s.advisories[c.id]
	if a.Withdrawn != nil {
		return withdrawn(a)
	}
	if c.ranges != nil {
		a.Ranges = c.ranges
	}
	if c.severity != nil {
		a.Severity = *c.severity
	}
	day := c.day
	a.Amended = &day
	a.revisions = append(a.revisions, revision{s.at, a.Ranges, a.Severity})
	s.revise(a)
	return Outcome{Status: http.StatusOK, Body: map[string]any{"advisory": AdvisoryView(a)}}
}

type withdrawCmd struct {
	day int64
	id  string
}

func (c *withdrawCmd) Day() int64 { return c.day }

func parseWithdrawal(target string, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"day"}, nil)
	if err != nil {
		return nil, err
	}
	day, err := o.day()
	if err != nil {
		return nil, err
	}
	return &withdrawCmd{day: day, id: target}, nil
}

func (c *withdrawCmd) Apply(s *State) Outcome {
	a := s.advisories[c.id]
	if a.Withdrawn != nil {
		return withdrawn(a)
	}
	day := c.day
	a.Withdrawn, a.gone = &day, s.at
	s.revise(a)
	return Outcome{Status: http.StatusOK, Body: map[string]any{"advisory": AdvisoryView(a)}}
}

func withdrawn(a *Advisory) Outcome {
	return Refusal(http.StatusConflict, "withdrawn", "advisory "+a.ID+" is withdrawn")
}

// ---- accepted risk (stage 4) ----

type acceptCmd struct {
	day        int64
	caller     string
	deployment string
	advisory   string
	until      int64
}

func (c *acceptCmd) Day() int64 { return c.day }

func parseAcceptance(caller string, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"deployment_id", "advisory_id", "until", "day"}, nil)
	if err != nil {
		return nil, err
	}
	c := &acceptCmd{caller: caller}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if c.deployment, err = o.id("deployment_id"); err != nil {
		return nil, err
	}
	if c.advisory, err = o.id("advisory_id"); err != nil {
		return nil, err
	}
	if c.until, err = o.integer("until", c.day, maxDay); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *acceptCmd) Apply(s *State) Outcome {
	d, ok := s.deployments[c.deployment]
	if team, isTeam := TeamOf(c.caller); !ok || (isTeam && d.Team != team) {
		return Refusal(http.StatusNotFound, "not_found", "no deployment "+c.deployment)
	}
	if _, open := d.Open[c.advisory]; !open {
		return Refusal(http.StatusConflict, "not_exposed",
			"deployment "+d.ID+" has no open exposure to advisory "+c.advisory)
	}
	d.accepted[c.advisory] = append(d.accepted[c.advisory], acceptance{from: c.day, until: c.until})
	return Outcome{Status: http.StatusCreated, Body: map[string]any{"acceptance": map[string]any{
		"deployment_id": d.ID, "advisory_id": c.advisory, "from": c.day, "until": c.until}}}
}
