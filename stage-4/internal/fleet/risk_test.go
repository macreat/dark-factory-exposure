package fleet

import (
	"encoding/json"
	"testing"
)

// world builds a state from a reset body and state-changing requests, each as (op, target, body).
func world(t *testing.T, requests ...[3]string) *State {
	t.Helper()
	s, err := Reset(json.RawMessage(`{"teams": [{"team_id": "t1", "token": "a"}],
	 "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
	                 {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
	                 {"deployment_id": "d3", "team_id": "t1", "criticality": 2, "windows": [0]}],
	 "feed_token": "f", "scanner_token": "s", "ops_token": "o"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range requests {
		cmd, err := Parse(s, r[0], Feed, r[1], json.RawMessage(r[2]), RiskPolicy)
		if err != nil {
			t.Fatalf("%v: %v", r, err)
		}
		if out := s.Run(cmd); !out.Succeeded() {
			t.Fatalf("%v answered %d %v", r, out.Status, out.Body)
		}
	}
	return s
}

func release(v string) [3]string {
	return [3]string{OpReleases, "", `{"package": "libz", "version": "` + v + `", "day": 0}`}
}

func advise(id, ranges string, severity string) [3]string {
	return [3]string{OpAdvisory, "", `{"advisory_id": "` + id + `", "package": "libz", "ranges": ` + ranges +
		`, "severity": ` + severity + `, "likelihood": 10, "day": 0}`}
}

func scanOf(deployment, v string) [3]string {
	return [3]string{OpScans, deployment, `{"day": 0, "packages": [{"package": "libz", "version": "` + v + `"}]}`}
}

func TestOneUpgradeClosesEveryAdvisoryItCan(t *testing.T) {
	s := world(t, release("1.0.0"), release("1.1.0"), release("1.2.0"), release("1.3.0"),
		advise("A1", `[{"introduced": "1.0.0", "fixed": "1.1.0"}]`, "50"),
		advise("A2", `[{"introduced": "1.0.0", "fixed": "1.3.0"}]`, "50"),
		scanOf("d1", "1.0.0"))
	// The starting policy moves to the oldest release outside one advisory and leaves A2 open.
	if got := StartingPolicy(s, 0, 5); len(got) != 1 || got[0].Version != "1.1.0" {
		t.Fatalf("starting policy planned %v", got)
	}
	if got := RiskPolicy(s, 0, 5); len(got) != 1 || got[0].Version != "1.3.0" {
		t.Fatalf("risk policy planned %v, want one upgrade to 1.3.0", got)
	}
}

func TestATargetThatOpensAnotherExposureCountsAgainstIt(t *testing.T) {
	s := world(t, release("1.0.0"), release("1.1.0"), release("1.2.0"),
		advise("A1", `[{"introduced": "1.0.0", "fixed": "1.1.0"}]`, "20"),
		advise("A2", `[{"introduced": "1.2.0", "fixed": null}]`, "90"),
		scanOf("d1", "1.0.0"))
	if got := RiskPolicy(s, 0, 5); len(got) != 1 || got[0].Version != "1.1.0" {
		t.Fatalf("planned %v, want 1.1.0, which opens nothing", got)
	}
}

func TestPlansKeepToWindowsAndFillTheirSlots(t *testing.T) {
	s := world(t, release("1.0.0"), release("1.1.0"),
		advise("A1", `[{"introduced": null, "fixed": "1.1.0"}]`, "50"),
		scanOf("d1", "1.0.0"), scanOf("d2", "1.0.0"))
	for _, policy := range []Planner{StartingPolicy, RiskPolicy} {
		got := policy(s, 0, 5) // day 0: only d1 is in its window
		if len(got) != 1 || got[0].DeploymentID != "d1" {
			t.Fatalf("day 0 planned %v", got)
		}
		if got := policy(s, 1, 0); len(got) != 0 {
			t.Fatalf("no slots planned %v", got)
		}
	}
}

func crane(op, body string) [3]string {
	return [3]string{op, "", body}
}

func TestUpgradesToOneVersionShareASlot(t *testing.T) {
	s := world(t,
		crane(OpReleases, `{"ecosystem": "crane", "package": "libq", "version": "1.0-1", "day": 0}`),
		crane(OpReleases, `{"ecosystem": "crane", "package": "libq", "version": "1.0-2", "day": 0}`),
		crane(OpAdvisory, `{"advisory_id": "A1", "ecosystem": "crane", "package": "libq",
			"ranges": [{"introduced": null, "fixed": "1.0-2"}], "severity": 50, "likelihood": 10, "day": 0}`),
		[3]string{OpScans, "d1", `{"day": 0, "packages": [{"ecosystem": "crane", "package": "libq", "version": "0:1.0-1"}]}`},
		[3]string{OpScans, "d3", `{"day": 0, "packages": [{"ecosystem": "crane", "package": "libq", "version": "1.0-1"}]}`})
	for _, policy := range []Planner{StartingPolicy, RiskPolicy} {
		got := policy(s, 0, 1)
		if len(got) != 2 || got[0].Version != "1.0-2" || got[1].Version != "1.0-2" {
			t.Fatalf("one slot planned %v, want d1 and d3 to 1.0-2", got)
		}
	}
}

func TestFrozenAndYankedAreNeverPlanned(t *testing.T) {
	s := world(t, release("1.0.0"), release("1.1.0"), release("1.2.0"),
		advise("A1", `[{"introduced": null, "fixed": "1.1.0"}]`, "50"),
		scanOf("d1", "1.0.0"), scanOf("d3", "1.0.0"),
		[3]string{OpYanks, "", `{"package": "libz", "version": "1.1.0", "day": 0}`},
		[3]string{OpFreezes, "", `{"deployment_id": "d3", "from": 0, "until": 2, "day": 0}`})
	for _, policy := range []Planner{StartingPolicy, RiskPolicy} {
		got := policy(s, 0, 5)
		if len(got) != 1 || got[0].DeploymentID != "d1" || got[0].Version != "1.2.0" {
			t.Fatalf("planned %v, want only d1 to 1.2.0", got)
		}
	}
}

// A stage-1 request is refused in stage-1 words, so a refusal repeated after a stage-1 import
// is the same answer; another ecosystem's refusals name it.
func TestPlainRefusalsKeepStageOneWords(t *testing.T) {
	s := world(t, release("1.0.0"))
	refusals := []struct{ op, target, body, want string }{
		{OpReleases, "", `{"package": "libz", "version": "bad", "day": 1}`, `"version" is not a version`},
		{OpReleases, "", `{"ecosystem": "heron", "package": "libz", "version": "x", "day": 1}`,
			`"version" is not a heron version`},
		{OpScans, "d1", `{"day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
			{"package": "libz", "version": "1.0.0"}]}`, `package "libz" is listed twice`},
	}
	for _, r := range refusals {
		if _, err := Parse(Empty(), r.op, Scanner, r.target, json.RawMessage(r.body), RiskPolicy); err == nil || err.Error() != r.want {
			t.Errorf("%s refused with %v, want %q", r.body, err, r.want)
		}
	}
	crane := `{"ecosystem": "crane", "package": "libz", "version": "1.0", "day": 1}`
	for _, r := range []struct{ body, want string }{
		{`{"package": "libz", "version": "1.0.0", "day": 1}`, "libz 1.0.0 is already released"},
		{crane, ""},
		{crane, "crane libz 1.0 is already released"},
	} {
		cmd, err := Parse(Empty(), OpReleases, Feed, "", json.RawMessage(r.body), RiskPolicy)
		if err != nil {
			t.Fatal(err)
		}
		message := ""
		if refused, ok := cmd.Apply(s).Body.(ErrorBody); ok {
			message = refused.Error.Message
		}
		if message != r.want {
			t.Errorf("%s answered %q, want %q", r.body, message, r.want)
		}
	}
}
