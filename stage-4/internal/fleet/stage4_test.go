package fleet

import (
	"encoding/json"
	"reflect"
	"testing"
)

// run makes one request on s and returns its answer.
func run(t *testing.T, s *State, op, target, body string) Outcome {
	t.Helper()
	cmd, err := Parse(s, op, Ops, target, json.RawMessage(body), RiskPolicy)
	if err != nil {
		t.Fatalf("%s %s: %v", op, body, err)
	}
	return s.Run(cmd)
}

// libz is the stage-4 sample's start: libz 1.0.0 to 1.2.0, A1 (severity 50) below 1.1.0.
func libz(t *testing.T) *State {
	return world(t, release("1.0.0"), release("1.1.0"), release("1.2.0"),
		advise("A1", `[{"introduced": null, "fixed": "1.1.0"}]`, "50"))
}

func scanBody(day, version string) string {
	if version == "" {
		return `{"day": ` + day + `, "packages": []}`
	}
	return `{"day": ` + day + `, "packages": [{"package": "libz", "version": "` + version + `"}]}`
}

// opened lists each open exposure of d at the end of day, known at the end of known, as
// advisory@opened_day/fix_by.
func opened(s *State, d string, day int64, known *int64) []string {
	rows, _ := s.Exposures(ExposureQuery{Visible: Everyone, Deployment: d, Limit: 500, AsOf: &day, Known: known})
	out := []string{}
	for _, r := range rows {
		out = append(out, r.AdvisoryID+"@"+itoa(int(r.OpenedDay))+"/"+itoa(int(r.FixBy)))
	}
	return out
}

func day(n int64) *int64 { return &n }

func TestALateScanRewritesTheDaysItCovers(t *testing.T) {
	s := libz(t)
	run(t, s, OpReleases, "", `{"package": "libq", "version": "1.0.0", "day": 20}`)
	if out := run(t, s, OpScans, "d1", scanBody("6", "1.0.0")); out.Status != 200 {
		t.Fatalf("late scan: %v", out)
	}
	if got := opened(s, "d1", 20, nil); !reflect.DeepEqual(got, []string{"A1@6/96"}) {
		t.Fatalf("now: %v", got)
	}
	if got := opened(s, "d1", 5, nil); len(got) != 0 {
		t.Fatalf("as of day 5: %v", got)
	}
	if got := opened(s, "d1", 6, day(19)); len(got) != 0 {
		t.Fatalf("day 6 as known on day 19, before the late scan: %v", got)
	}
	if got := opened(s, "d1", 6, day(20)); !reflect.DeepEqual(got, []string{"A1@6/96"}) {
		t.Fatalf("day 6 as known on day 20: %v", got)
	}
	if out := run(t, s, OpScans, "d2", scanBody("5", "")); out.Status != 409 {
		t.Fatalf("a scan 15 days late: %v", out)
	}
}

func TestALateScanCountsOnlyUntilTheNextScan(t *testing.T) {
	s := libz(t)
	run(t, s, OpScans, "d1", scanBody("0", "1.1.0"))
	run(t, s, OpScans, "d1", scanBody("10", "1.1.0"))
	run(t, s, OpScans, "d1", scanBody("5", "1.0.0"))
	d := s.deployments["d1"]
	if d.Running[PackageID{"plain", "libz"}].Text != "1.1.0" || *d.LastScan != 10 || len(d.Open) != 0 {
		t.Fatalf("now: runs %v, last scan %d, open %v", d.Running, *d.LastScan, d.Open)
	}
	for _, c := range []struct {
		day  int64
		want []string
	}{{4, []string{}}, {5, []string{"A1@5/95"}}, {9, []string{"A1@5/95"}}, {10, []string{}}} {
		if got := opened(s, "d1", c.day, nil); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("as of day %d: %v, want %v", c.day, got, c.want)
		}
	}
	at := DeploymentAt(d, 7)
	if *at["last_scan_day"].(*int64) != 5 || at["packages"].([]map[string]string)[0]["version"] != "1.0.0" {
		t.Fatalf("deployment as of day 7: %v", at)
	}
}

func TestAnAmendmentMovesCoverageAndFixBy(t *testing.T) {
	s := libz(t)
	run(t, s, OpScans, "d1", scanBody("0", "1.0.0"))
	run(t, s, OpScans, "d2", scanBody("2", "1.1.0"))
	out := run(t, s, OpAmend, "A1", `{"day": 3, "ranges": [{"introduced": null, "fixed": "1.2.0"}], "severity": 95}`)
	if out.Status != 200 {
		t.Fatalf("amendment: %v", out)
	}
	if view := out.Body.(map[string]any)["advisory"].(map[string]any); *view["amended_day"].(*int64) != 3 || view["severity"] != 95 {
		t.Fatalf("advisory: %v", view)
	}
	if got := opened(s, "d1", 2, nil); !reflect.DeepEqual(got, []string{"A1@0/90"}) {
		t.Fatalf("d1 as of day 2: %v", got)
	}
	if got := opened(s, "d1", 3, nil); !reflect.DeepEqual(got, []string{"A1@0/7"}) {
		t.Fatalf("d1 as of day 3: %v", got)
	}
	if got := opened(s, "d2", 3, nil); !reflect.DeepEqual(got, []string{"A1@3/10"}) {
		t.Fatalf("d2 as of day 3: %v", got)
	}
}

func TestAWithdrawnAdvisoryExposesNothingAndTakesNoMore(t *testing.T) {
	s := libz(t)
	run(t, s, OpScans, "d1", scanBody("0", "1.0.0"))
	if out := run(t, s, OpWithdraw, "A1", `{"day": 4}`); out.Status != 200 {
		t.Fatalf("withdrawal: %v", out)
	}
	if got := opened(s, "d1", 4, nil); len(got) != 0 {
		t.Fatalf("after the withdrawal: %v", got)
	}
	if got := opened(s, "d1", 3, nil); !reflect.DeepEqual(got, []string{"A1@0/90"}) {
		t.Fatalf("as of day 3: %v", got)
	}
	for _, r := range [][2]string{{OpAmend, `{"day": 5, "severity": 10}`}, {OpWithdraw, `{"day": 5}`}, {OpExploited, `{"day": 5}`}} {
		if out := run(t, s, r[0], "A1", r[1]); out.Status != 409 || out.Body.(ErrorBody).Error.Code != "withdrawn" {
			t.Fatalf("%s on a withdrawn advisory: %v", r[0], out)
		}
	}
}

func TestAnExploitFlagMaySayWhenItBegan(t *testing.T) {
	s := world(t, release("1.0.0"), [3]string{OpAdvisory, "", `{"advisory_id": "A1", "package": "libz",
		"ranges": [{"introduced": null, "fixed": null}], "severity": 50, "likelihood": 10, "day": 3}`})
	if _, err := Parse(s, OpExploited, Feed, "A1", json.RawMessage(`{"day": 5, "since": 6}`), RiskPolicy); err == nil {
		t.Fatal("a since after the flag's day was taken")
	}
	if out := run(t, s, OpExploited, "A1", `{"day": 5, "since": 2}`); out.Status != 409 ||
		out.Body.(ErrorBody).Error.Code != "before_publication" {
		t.Fatalf("since before publication: %v", out)
	}
	if out := run(t, s, OpExploited, "A1", `{"day": 5, "since": 4}`); out.Status != 200 || *s.advisories["A1"].Exploited != 4 {
		t.Fatalf("since day 4: %v", out)
	}
}

func TestAnAcceptedExposureWeighsNothing(t *testing.T) {
	s := libz(t)
	run(t, s, OpScans, "d3", scanBody("0", "1.0.0"))
	if out := run(t, s, OpAccept, "", `{"deployment_id": "d3", "advisory_id": "A2", "until": 20, "day": 5}`); out.Status != 409 {
		t.Fatalf("accepting an advisory it is not exposed to: %v", out)
	}
	if out := run(t, s, OpAccept, "", `{"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}`); out.Status != 201 {
		t.Fatalf("acceptance: %v", out)
	}
	if sum := s.Summarize(); sum.Risk != 0 || sum.OpenExposures != 1 {
		t.Fatalf("summary now: %+v", sum)
	}
	if sum := s.SummaryAt(4, nil); sum.Risk != 2*50 {
		t.Fatalf("summary as of day 4: %+v", sum)
	}
	if plan := StartingPolicy(s, 7, 5); len(plan) != 0 {
		t.Fatalf("the starting policy planned an accepted exposure: %v", plan)
	}
}

func TestATeamWhoseUpgradesAllFailedIsBlocked(t *testing.T) {
	s := libz(t)
	run(t, s, OpScans, "d1", scanBody("0", "1.0.0"))
	run(t, s, OpScans, "d3", scanBody("0", "1.0.0"))
	if out := run(t, s, OpPlans, "", `{"day": 7, "slots": 5}`); out.Status != 201 || len(s.plans[7]) != 2 {
		t.Fatalf("plan: %v", out)
	}
	if !s.blockedTeams(8)["t1"] || s.blockedTeams(11)["t1"] {
		t.Fatal("t1 should be blocked from day 8 to day 10 only")
	}
	run(t, s, OpScans, "d3", scanBody("8", "1.1.0"))
	if s.blockedTeams(9)["t1"] {
		t.Fatal("t1 carried out an upgrade, yet is blocked")
	}
}
