package fleet

import "exposure/internal/rules"

// DeploymentView is a deployment record (spec §8).
func DeploymentView(d *Deployment) map[string]any {
	return deploymentView(d, d.Criticality, d.Windows, d.Running, d.LastScan)
}

func deploymentView(d *Deployment, criticality int, windows []int, running map[PackageID]rules.Version,
	lastScan *int64) map[string]any {
	packages := make([]map[string]string, 0, len(running))
	for _, pkg := range sortedPackages(running) {
		packages = append(packages, map[string]string{
			"ecosystem": pkg.Ecosystem, "package": pkg.Name, "version": running[pkg].Text})
	}
	return map[string]any{
		"deployment_id": d.ID, "team_id": d.Team, "criticality": criticality,
		"windows": windows, "packages": packages, "last_scan_day": lastScan,
	}
}

// AdvisoryView is an advisory record (spec §7).
func AdvisoryView(a *Advisory) map[string]any {
	ranges := make([]map[string]any, 0, len(a.Ranges))
	for _, r := range a.Ranges {
		ranges = append(ranges, RangeView(r))
	}
	return map[string]any{
		"advisory_id": a.ID, "ecosystem": a.Package.Ecosystem, "package": a.Package.Name, "ranges": ranges, "severity": a.Severity,
		"likelihood": a.Likelihood, "published_day": a.Published, "exploited_day": a.Exploited,
		"amended_day": a.Amended, "withdrawn_day": a.Withdrawn,
	}
}

// ExposureRow is one open exposure as GET /exposures lists it (spec §9).
type ExposureRow struct {
	DeploymentID  string   `json:"deployment_id"`
	AdvisoryID    string   `json:"advisory_id"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	Via           []string `json:"via"`
	OpenedDay     int64    `json:"opened_day"`
	FixBy         int64    `json:"fix_by"`
	Exploited     bool     `json:"exploited"`
	Overdue       bool     `json:"overdue"`
	AcceptedUntil *int64   `json:"accepted_until"`
}

// ExposureQuery selects a page of open exposures.
type ExposureQuery struct {
	Visible    func(*Deployment) bool // which deployments the caller may see
	Deployment string                 // only this deployment's, when set
	Ecosystem  string                 // only packages of this ecosystem, when set
	After      *[2]string             // continue after this (deployment_id, advisory_id)
	Limit      int
	AsOf       *int64 // as the exposures stood at the end of this day, when set
	Known      *int64 // with AsOf: as the service knew that day at the end of this one
}

// Exposures lists a page of open exposures in (deployment_id, advisory_id) order, and whether
// more follow.
func (s *State) Exposures(q ExposureQuery) ([]ExposureRow, bool) {
	day, cut := s.Day, forever
	if q.AsOf != nil {
		day = *q.AsOf
	}
	if q.Known != nil {
		cut = s.cut(*q.Known)
	}
	rows := []ExposureRow{}
	for _, id := range s.order {
		d := s.deployments[id]
		if (q.Deployment != "" && id != q.Deployment) || !q.Visible(d) ||
			(q.After != nil && id < q.After[0]) {
			continue
		}
		for _, r := range s.openAt(d, day, cut) {
			row := rowAt(d, r, day, cut)
			if (q.After != nil && id == q.After[0] && row.AdvisoryID <= q.After[1]) ||
				(q.Ecosystem != "" && row.Ecosystem != q.Ecosystem) {
				continue
			}
			if len(rows) == q.Limit {
				return rows, true
			}
			rows = append(rows, row)
		}
	}
	return rows, false
}

// Summary is the fleet as of the highest accepted day (spec §11).
type Summary struct {
	Day           int64 `json:"day"`
	OpenExposures int   `json:"open_exposures"`
	Overdue       int   `json:"overdue"`
	ExploitedOpen int   `json:"exploited_open"`
	Risk          int64 `json:"risk"`
}

// Summarize weighs every open exposure on the highest accepted day.
func (s *State) Summarize() Summary { return s.summaryAt(s.Day, forever) }

// SummaryAt is the summary of the end of day asOf (stage 3, Reading the past), as the service
// knew it at the end of day known when that is set (stage 4, Reading what was known).
func (s *State) SummaryAt(asOf int64, known *int64) Summary {
	cut := forever
	if known != nil {
		cut = s.cut(*known)
	}
	return s.summaryAt(asOf, cut)
}

// Owns reports whether a team owns a deployment.
func Owns(teamID string) func(*Deployment) bool {
	return func(d *Deployment) bool { return d.Team == teamID }
}

// Everyone lets a caller see every deployment.
func Everyone(*Deployment) bool { return true }
