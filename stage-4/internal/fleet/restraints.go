package fleet

import (
	"encoding/json"
	"net/http"

	"exposure/internal/rules"
)

// ---- yanks (stage 2, Yanked releases) ----

type yankCmd struct {
	day     int64
	pkg     PackageID
	version rules.Version
}

func (c *yankCmd) Day() int64 { return c.day }

func parseYank(body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"package", "version", "day"}, []string{"ecosystem"})
	if err != nil {
		return nil, err
	}
	c := &yankCmd{}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if c.pkg, err = o.packageID(); err != nil {
		return nil, err
	}
	if c.version, err = o.version("version", c.pkg.Ecosystem); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *yankCmd) Apply(s *State) Outcome {
	release, ok := s.release(c.pkg, c.version)
	if !ok {
		return Refusal(http.StatusConflict, "unknown_release", describe(c.pkg, c.version)+" is not released")
	}
	if s.yanked[c.pkg][release.Key] {
		return Refusal(http.StatusConflict, "already_yanked", describe(c.pkg, release)+" is already yanked")
	}
	if s.yanked[c.pkg] == nil {
		s.yanked[c.pkg] = map[string]bool{}
	}
	s.yanked[c.pkg][release.Key] = true
	return Outcome{Status: http.StatusOK, Body: map[string]any{"yank": map[string]any{
		"ecosystem": c.pkg.Ecosystem, "package": c.pkg.Name, "version": release.Text, "day": c.day}}}
}

// ---- freezes (stage 2, Freezes) ----

type freezeCmd struct {
	day         int64
	caller      string
	deployment  string
	from, until int64
}

func (c *freezeCmd) Day() int64 { return c.day }

func parseFreeze(caller string, body json.RawMessage) (Command, error) {
	o, err := readObject("body", body, []string{"deployment_id", "from", "until", "day"}, nil)
	if err != nil {
		return nil, err
	}
	c := &freezeCmd{caller: caller}
	if c.day, err = o.day(); err != nil {
		return nil, err
	}
	if c.deployment, err = o.id("deployment_id"); err != nil {
		return nil, err
	}
	if c.from, err = o.integer("from", c.day, maxDay); err != nil {
		return nil, err
	}
	if c.until, err = o.integer("until", c.from, maxDay); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *freezeCmd) Apply(s *State) Outcome {
	d, ok := s.deployments[c.deployment]
	if team, isTeam := TeamOf(c.caller); !ok || (isTeam && d.Team != team) {
		return Refusal(http.StatusNotFound, "not_found", "no deployment "+c.deployment)
	}
	d.Freezes = append(d.Freezes, [2]int64{c.from, c.until})
	return Outcome{Status: http.StatusCreated, Body: map[string]any{"freeze": map[string]any{
		"deployment_id": c.deployment, "from": c.from, "until": c.until, "day": c.day}}}
}
