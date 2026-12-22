package fleet

import (
	"encoding/json"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// wren is a wren release body; requires are "package introduced fixed", "-" for an open bound.
func wren(pkg, version string, day int, requires ...string) [3]string {
	var rows []string
	for _, r := range requires {
		f := strings.Fields(r)
		bound := func(s string) string {
			if s == "-" {
				return "null"
			}
			return `"` + s + `"`
		}
		rows = append(rows, `{"package": "`+f[0]+`", "range": {"introduced": `+bound(f[1])+`, "fixed": `+bound(f[2])+`}}`)
	}
	return [3]string{OpReleases, "", `{"ecosystem": "wren", "package": "` + pkg + `", "version": "` + version +
		`", "day": ` + itoa(day) + `, "requires": [` + strings.Join(rows, ", ") + `]}`}
}

func itoa(n int) string { return strconv.Itoa(n) }

func wrenScan(deployment string, day int, running ...string) [3]string {
	var rows []string
	for _, r := range running {
		pkg, v, _ := strings.Cut(r, "@")
		rows = append(rows, `{"ecosystem": "wren", "package": "`+pkg+`", "version": "`+v+`"}`)
	}
	return [3]string{OpScans, deployment, `{"day": ` + itoa(day) + `, "packages": [` + strings.Join(rows, ", ") + `]}`}
}

func wrenAdvisory(id, fixed string, day int) [3]string {
	return [3]string{OpAdvisory, "", `{"advisory_id": "` + id + `", "ecosystem": "wren", "package": "libz",
		"ranges": [{"introduced": null, "fixed": "` + fixed + `"}], "severity": 80, "likelihood": 100, "day": ` + itoa(day) + `}`}
}

// The example of stage 3, Plans: only moving both clients and libz together closes the
// exposure, and moving libz to 2.0.0 would break the worker.
func bundleWorld(t *testing.T) *State {
	return world(t,
		wren("libz", "1.0.0", 0), wren("libz", "1.1.0", 0), wren("libz", "2.0.0", 0),
		wren("api", "1.0.0", 0, "libz - 1.1.0"), wren("api", "2.0.0", 0, "libz 1.1.0 -"),
		wren("worker", "1.0.0", 0, "libz - 1.1.0"), wren("worker", "2.0.0", 0, "libz 1.1.0 2.0.0"),
		wrenAdvisory("A1", "1.1.0", 0),
		wrenScan("d1", 0, "libz@1.0.0", "api@1.0.0", "worker@1.0.0"))
}

func TestABundleMovesTogetherOrNotAtAll(t *testing.T) {
	want := []Upgrade{{"d1", "wren", "api", "2.0.0"}, {"d1", "wren", "libz", "1.1.0"}, {"d1", "wren", "worker", "2.0.0"}}
	for name, policy := range map[string]Planner{"starting": StartingPolicy, "risk": RiskPolicy} {
		s := bundleWorld(t)
		if got := policy(s, 0, 3); !reflect.DeepEqual(got, want) {
			t.Errorf("%s with 3 slots planned %v, want %v", name, got, want)
		}
		if got := policy(s, 0, 2); len(got) != 0 {
			t.Errorf("%s with 2 slots planned %v, want nothing", name, got)
		}
	}
}

func TestViaNamesTheTopLevelPackages(t *testing.T) {
	s := bundleWorld(t)
	d := s.deployments["d1"]
	if got := d.via[PackageID{"wren", "libz"}]; !reflect.DeepEqual(got, []string{"api", "worker"}) {
		t.Fatalf("libz is reached via %v", got)
	}
	if got := d.via[PackageID{"wren", "api"}]; !reflect.DeepEqual(got, []string{"api"}) {
		t.Fatalf("a top-level package is reached via %v, want itself", got)
	}
	// Two packages that require each other: neither is top-level, and nothing reaches them.
	s = world(t, wren("a", "1.0.0", 0, "b - -"), wren("b", "1.0.0", 0, "a - -"), wrenScan("d1", 0, "a@1.0.0", "b@1.0.0"))
	if got := s.deployments["d1"].via[PackageID{"wren", "a"}]; len(got) != 0 {
		t.Fatalf("a package in a cycle is reached via %v", got)
	}
}

func TestRequiresAreChecked(t *testing.T) {
	for _, body := range []string{
		`{"package": "app", "version": "1.0.0", "day": 0, "requires": [{"package": "app", "range": {"introduced": null, "fixed": null}}]}`,
		`{"package": "app", "version": "1.0.0", "day": 0, "requires": [{"package": "x", "range": {"introduced": null, "fixed": null}},
			{"package": "x", "range": {"introduced": null, "fixed": null}}]}`,
		`{"package": "app", "version": "1.0.0", "day": 0, "requires": [{"package": "x", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}]}`,
		`{"package": "app", "version": "1.0.0", "day": 0, "requires": [{"package": "x"}]}`,
		`{"package": "app", "version": "1.0.0", "day": 0, "requires": {}}`,
	} {
		if _, err := Parse(Empty(), OpReleases, Feed, "", json.RawMessage(body), RiskPolicy); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	var many []string
	for _, name := range strings.Fields("a b c d e f g h i j k") {
		many = append(many, `{"package": "`+name+`", "range": {"introduced": null, "fixed": null}}`)
	}
	body := `{"package": "app", "version": "1.0.0", "day": 0, "requires": [` + strings.Join(many, ",") + `]}`
	if _, err := Parse(Empty(), OpReleases, Feed, "", json.RawMessage(body), RiskPolicy); err == nil {
		t.Errorf("accepted 11 requirements")
	}
}

func TestThePastIsKeptByDay(t *testing.T) {
	s := world(t, wren("libz", "1.0.0", 0), wren("libz", "1.1.0", 0), wrenAdvisory("A1", "1.1.0", 0),
		wrenScan("d1", 0, "libz@1.0.0"), wrenScan("d1", 2, "libz@1.1.0"))
	d := s.deployments["d1"]
	ids := func(day int64) []string {
		var out []string
		for _, r := range s.openAt(d, day, forever) {
			out = append(out, r.advisory.ID+"@"+r.changeAt(day).version.Text)
		}
		sort.Strings(out)
		return out
	}
	if got := ids(1); !reflect.DeepEqual(got, []string{"A1@1.0.0"}) {
		t.Fatalf("as of day 1: %v", got)
	}
	if got := ids(2); len(got) != 0 {
		t.Fatalf("as of day 2: %v", got)
	}
	if sum := s.SummaryAt(1, nil); sum.OpenExposures != 1 || sum.Risk != 3*80 || sum.Day != 1 {
		t.Fatalf("summary as of day 1: %+v", sum)
	}
	if at := DeploymentAt(d, 1); *at["last_scan_day"].(*int64) != 0 {
		t.Fatalf("deployment as of day 1: %v", at)
	}
}
