package fleet

import "exposure/internal/rules"

// Teams fail to carry out some upgrades (stage 4, Upgrades that fail), and a team can fail
// every upgrade for days on end. The scanner shows which upgrades were carried out: a
// deployment's next scan reports the upgraded version.

// blockedFor is how many days after a plan its team's failures are taken as a sign that it
// cannot carry out upgrades.
const blockedFor = 3

// blockedTeams are the teams whose upgrades on their latest plan day of the last blockedFor
// days, two or more of them, all failed to show in a scan dated after that day.
func (s *State) blockedTeams(day int64) map[string]bool {
	latest := map[string][]Upgrade{}
	for p := day - 1; p >= day-blockedFor && p >= 0; p-- {
		byTeam := map[string][]Upgrade{}
		for _, u := range s.plans[p] {
			if d, ok := s.deployments[u.DeploymentID]; ok {
				byTeam[d.Team] = append(byTeam[d.Team], u)
			}
		}
		for team, upgrades := range byTeam {
			if _, seen := latest[team]; !seen {
				latest[team] = upgrades
				if !s.anyCarried(upgrades, p) && len(upgrades) >= 2 {
					latest[team] = nil // blocked: marked below
				}
			}
		}
	}
	blocked := map[string]bool{}
	for team, upgrades := range latest {
		if upgrades == nil {
			blocked[team] = true
		}
	}
	return blocked
}

// anyCarried reports whether a scan dated after day shows any of the upgrades planned on
// day carried out.
func (s *State) anyCarried(upgrades []Upgrade, day int64) bool {
	for _, u := range upgrades {
		d := s.deployments[u.DeploymentID]
		pkg := PackageID{u.Ecosystem, u.Package}
		v, ok := rules.ParseVersion(u.Ecosystem, u.Version)
		if !ok {
			continue
		}
		for i := len(d.scans) - 1; i >= 0 && d.scans[i].at.day > day; i-- {
			if now, runs := d.scans[i].running[pkg]; runs && !now.Less(v) {
				return true
			}
		}
	}
	return false
}
