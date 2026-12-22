package service

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"

	"exposure/internal/fleet"
)

const resetBody = `{"teams": [{"team_id": "t1", "token": "team-1"}, {"team_id": "t2", "token": "team-2"}],
 "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                 {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]}],
 "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}`

type harness struct {
	t   *testing.T
	dir string
	svc *Service
	key int
}

func start(t *testing.T, policy fleet.Planner) *harness {
	t.Helper()
	h := &harness{t: t, dir: t.TempDir()}
	h.open(policy)
	if got := h.svc.Reset([]byte(resetBody)); got.Status != 204 {
		t.Fatalf("reset answered %d", got.Status)
	}
	return h
}

func (h *harness) open(policy fleet.Planner) {
	svc, err := Open(h.dir, policy)
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
}

// post sends a request with a fresh key and returns its status and decoded body.
func (h *harness) post(token, op, target, body string) (int, map[string]any) {
	h.key++
	return h.postKey(token, op, target, body, fmt.Sprint("k", h.key))
}

func (h *harness) postKey(token, op, target, body, key string) (int, map[string]any) {
	path := "/" + op
	if target != "" {
		path = "/x/" + target + "/" + op
	}
	got := h.svc.Do(Post{Op: op, Target: target, Path: path, Token: token, Key: key, HasKey: true,
		Body: []byte(body)})
	return got.Status, decode(h.t, got.Body)
}

func (h *harness) get(token, read, target string, query url.Values) (int, map[string]any) {
	got := h.svc.Read(Get{Read: read, Target: target, Path: "/" + read, Token: token, Query: query})
	return got.Status, decode(h.t, got.Body)
}

func decode(t *testing.T, body any) map[string]any {
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func code(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

// libz releases libz 1.0.0, 1.1.0 and 1.2.0, publishes A1 on [1.0.0, 1.2.0) and scans d1
// running 1.0.0, all on day 0.
func (h *harness) libz() {
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		h.mustPost(201, "feed", fleet.OpReleases, "", `{"package": "libz", "version": "`+v+`", "day": 0}`)
	}
	h.mustPost(201, "feed", fleet.OpAdvisory, "", `{"advisory_id": "A1", "package": "libz",
		"ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 10, "day": 0}`)
	h.mustPost(200, "scanner", fleet.OpScans, "d1", `{"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}`)
}

func (h *harness) mustPost(status int, token, op, target, body string) map[string]any {
	h.t.Helper()
	got, answer := h.post(token, op, target, body)
	if got != status {
		h.t.Fatalf("POST %s %s answered %d %v, want %d", op, body, got, answer, status)
	}
	return answer
}

func exposures(t *testing.T, h *harness) []any {
	t.Helper()
	status, body := h.get("ops", ReadExposures, "", url.Values{})
	if status != 200 {
		t.Fatalf("GET /exposures answered %d", status)
	}
	return body["exposures"].([]any)
}

func TestScanOpensAndClosesAnExposure(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	open := exposures(t, h)
	if len(open) != 1 || open[0].(map[string]any)["fix_by"] != 30.0 {
		t.Fatalf("exposures = %v", open)
	}
	plan := h.mustPost(201, "ops", fleet.OpPlans, "", `{"day": 0, "slots": 5}`)["plan"].(map[string]any)
	upgrades := plan["upgrades"].([]any)
	if len(upgrades) != 1 || upgrades[0].(map[string]any)["version"] != "1.2.0" {
		t.Fatalf("plan = %v", plan)
	}
	if len(exposures(t, h)) != 1 {
		t.Fatal("a plan must not change what runs")
	}
	h.mustPost(200, "scanner", fleet.OpScans, "d1", `{"day": 1, "packages": [{"package": "libz", "version": "1.2.0"}]}`)
	if open := exposures(t, h); len(open) != 0 {
		t.Fatalf("exposures after the upgrade = %v", open)
	}
}

func TestCheckOrder(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	cases := []struct {
		token, op, target, body string
		status                  int
		code                    string
	}{
		{"nobody", fleet.OpScans, "nope", `{}`, 401, "unauthenticated"},
		{"feed", fleet.OpScans, "nope", `{}`, 403, "forbidden"},
		{"scanner", fleet.OpScans, "nope", `{}`, 404, "not_found"},
		{"scanner", fleet.OpScans, "d1", `{"day": 0}`, 422, "validation_failed"},
		{"scanner", fleet.OpScans, "d1", `{"day": 0, "packages": [], "extra": 1}`, 422, "validation_failed"},
		{"feed", fleet.OpReleases, "", `{"package": "libz", "version": "1.02.0", "day": 0}`, 422, "validation_failed"},
		{"feed", fleet.OpReleases, "", `{"package": "libz", "version": "1.0.0", "day": "0"}`, 422, "validation_failed"},
		{"feed", fleet.OpReleases, "", `{"package": "libz", "version": "1.0.0", "day": 0}`, 409, "already_released"},
		{"scanner", fleet.OpScans, "d1", `{"day": 0, "packages": [{"package": "libz", "version": "9.0.0"}]}`, 409, "unknown_release"},
		{"ops", fleet.OpTokens, "", `{"role": "feed", "team_id": "t1", "token": "x", "day": 0}`, 422, "validation_failed"},
		{"ops", fleet.OpTokens, "", `{"team_id": "t9", "token": "x", "day": 0}`, 404, "not_found"},
		{"ops", fleet.OpTokens, "", `{"team_id": "t1", "token": "feed", "day": 0}`, 409, "token_taken"},
	}
	for _, c := range cases {
		status, body := h.post(c.token, c.op, c.target, c.body)
		if status != c.status || code(body) != c.code {
			t.Errorf("%s %s as %s: %d %s, want %d %s", c.op, c.body, c.token, status, code(body), c.status, c.code)
		}
	}
}

func TestStaleTimeAndTheAcceptedDay(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	h.mustPost(409, "feed", fleet.OpReleases, "", `{"package": "libz", "version": "1.0.0", "day": 9}`)
	h.mustPost(201, "feed", fleet.OpReleases, "", `{"package": "libz", "version": "2.0.0", "day": 5}`)
	if _, body := h.post("feed", fleet.OpReleases, "", `{"package": "libz", "version": "3.0.0", "day": 4}`); code(body) != "stale_time" {
		t.Fatalf("an older day answered %v", body)
	}
	if _, summary := h.get("ops", ReadSummary, "", nil); summary["day"] != 5.0 {
		t.Fatalf("summary day = %v; a refusal must not raise it", summary["day"])
	}
}

func TestRepeatsReturnTheFirstAnswer(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	release := `{"package": "libz", "version": "2.0.0", "day": 3}`
	first, _ := h.postKey("feed", fleet.OpReleases, "", release, "same")
	again, _ := h.postKey("feed", fleet.OpReleases, "", "{\"day\":3, \"package\":\"libz\",\"version\":\"2.0.0\"}", "same")
	if first != 201 || again != 201 {
		t.Fatalf("first %d, repeat %d", first, again)
	}
	if status, body := h.postKey("feed", fleet.OpReleases, "", `{"package": "libz", "version": "2.1.0", "day": 3}`, "same"); status != 409 || code(body) != "idempotency_key_reuse" {
		t.Fatalf("another body under the key answered %d %v", status, body)
	}
	// A refusal is a first answer too, and a repeat comes before stale_time.
	h.postKey("feed", fleet.OpReleases, "", release, "refused")
	h.mustPost(201, "feed", fleet.OpReleases, "", `{"package": "libz", "version": "4.0.0", "day": 8}`)
	if status, body := h.postKey("feed", fleet.OpReleases, "", release, "refused"); status != 409 || code(body) != "already_released" {
		t.Fatalf("repeat of a refusal answered %d %v", status, body)
	}
	// Keys belong to the caller, not to its token.
	h.mustPost(200, "ops", fleet.OpTokens, "", `{"role": "feed", "token": "feed-2", "day": 8}`)
	if status, _ := h.postKey("feed-2", fleet.OpReleases, "", release, "same"); status != 201 {
		t.Fatalf("repeat with the new token answered %d", status)
	}
	if status, _ := h.post("feed", fleet.OpReleases, "", release); status != 401 {
		t.Fatalf("the old token answered %d", status)
	}
}

func TestStateSurvivesARestart(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	_, plan := h.postKey("ops", fleet.OpPlans, "", `{"day": 0, "slots": 1}`, "plan")
	h.open(fleet.StartingPolicy) // a different planner must not change a recorded plan
	if len(exposures(t, h)) != 1 {
		t.Fatal("the exposure is gone after a restart")
	}
	if _, again := h.postKey("ops", fleet.OpPlans, "", `{"day": 0, "slots": 1}`, "plan"); fmt.Sprint(again) != fmt.Sprint(plan) {
		t.Fatalf("repeat after a restart answered %v, first %v", again, plan)
	}
	if _, body := h.post("ops", fleet.OpPlans, "", `{"day": 0, "slots": 1}`); code(body) != "already_planned" {
		t.Fatalf("a second plan for day 0 answered %v", body)
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	exported, _ := json.Marshal(h.svc.Export().Body)
	other := start(t, fleet.RiskPolicy)
	if got := other.svc.Import(exported); got.Status != 204 {
		t.Fatalf("import answered %d %v", got.Status, got.Body)
	}
	if len(exposures(t, other)) != 1 {
		t.Fatal("the import lost the exposure")
	}
	var doc map[string]any
	json.Unmarshal(exported, &doc)
	doc["entries"].([]any)[1].(map[string]any)["status"] = 409.0
	forged, _ := json.Marshal(doc)
	for _, body := range [][]byte{forged, []byte(`{}`), []byte(`{"teams": []}`), []byte(`[`)} {
		if got := other.svc.Import(body); got.Status != 422 {
			t.Errorf("import of %.40s answered %d", body, got.Status)
		}
	}
	if len(exposures(t, other)) != 1 {
		t.Fatal("a refused import changed the state")
	}
}

func TestTeamsSeeOnlyTheirOwn(t *testing.T) {
	h := start(t, fleet.RiskPolicy)
	h.libz()
	if status, _ := h.get("team-2", ReadDeployment, "d1", nil); status != 404 {
		t.Fatalf("another team's deployment answered %d", status)
	}
	if status, body := h.get("team-2", ReadExposures, "", url.Values{}); status != 200 || len(body["exposures"].([]any)) != 0 {
		t.Fatalf("team 2 sees %v", body)
	}
	if status, _ := h.get("team-2", ReadExposures, "", url.Values{"deployment_id": {"d1"}}); status != 404 {
		t.Fatalf("filtering on another team's deployment answered %d", status)
	}
	if status, _ := h.get("team-1", ReadSummary, "", nil); status != 403 {
		t.Fatalf("a team reading the summary answered %d", status)
	}
}
