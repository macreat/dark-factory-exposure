package rules

import (
	"strings"
	"testing"
)

func mustParse(t *testing.T, ecosystem, text string) Version {
	t.Helper()
	v, ok := ParseVersion(ecosystem, text)
	if !ok {
		t.Fatalf("%s %q should be a version", ecosystem, text)
	}
	return v
}

func TestVersionText(t *testing.T) {
	cases := map[string]map[string]bool{
		Plain: {"0.0.0": true, "1.10.0": true, "999999999.0.1": true, "01.0.0": false, "1.0": false,
			"1.0.0.0": false, "1.0.0\n": false, "1000000000.0.0": false, "1.0.0-rc.1": false},
		Wren: {"1.4.0": true, "1.4.0-rc.2": true, "1.4.0+exp.7": true, "1.4.0-rc.2+exp.7": true,
			"1.0.0-0abc": true, "1.0.0-x-y": true, "1.0.0+001": true, "1.0.0-01": false,
			"1.0.0-": false, "1.0.0-a..b": false, "1.0.0+": false, "1.0": false, "1.0.0-1234567890": false},
		Heron: {"2.0": true, "1.4.2": true, "1!0.3": true, "2.0rc1": true, "2.0.post3": true,
			"3.1.dev0": true, "1.2.3.4.5": true, "1.2.3.4.5.6": false, "2.0.rc1": false, "2.0post1": false,
			"2.0rc": false, "01!1.0": false, "2.0rc1.post1": false, "v1.0": false},
		Crane: {"1.2": true, "1.2-3": true, "2:0.9~rc1-1": true, "1.10+dfsg.1": true, "1.007": true,
			"a1.0": false, "1.0-": false, "1.0-1-2": false, "1:2:3": false, "01:1.0": false,
			"1.1234567890": false, "1.0 ": false},
	}
	for ecosystem, texts := range cases {
		for text, ok := range texts {
			if _, got := ParseVersion(ecosystem, text); got != ok {
				t.Errorf("%s %q: ok = %v, want %v", ecosystem, text, got, ok)
			}
		}
	}
	long := "1.0.0+" + strings.Repeat("a", 59)
	if _, ok := ParseVersion(Wren, long); ok || len(long) <= 64 {
		t.Errorf("a %d-character version must be refused", len(long))
	}
	if _, ok := ParseVersion("pip", "1.0.0"); ok {
		t.Error("an unknown ecosystem has no versions")
	}
}

// Each list is in strictly increasing order.
var ascending = map[string][]string{
	Plain: {"0.0.9", "1.9.0", "1.10.0", "2.0.0"},
	Wren: {"1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-1", "1.0.0", "1.0.1-rc.1", "1.0.1", "2.0.0-rc.1", "2.0.0"},
	Heron: {"1.0.dev0", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.0.post2",
		"1.0.1.dev3", "1.0.1", "1.1", "9.0", "1!0.1", "2!0.0.1"},
	Crane: {"1.0~rc1-1", "1.0-1", "1.0-1.1", "1.0-2", "1.0a", "1.0.1", "1.0+dfsg1-1", "1.10",
		"1.10+dfsg.1", "2.0", "1:0.1"},
}

func TestVersionOrder(t *testing.T) {
	for ecosystem, list := range ascending {
		for i := range list {
			for j := range list {
				a, b := mustParse(t, ecosystem, list[i]), mustParse(t, ecosystem, list[j])
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got := a.Compare(b); got != want {
					t.Errorf("%s: compare(%s, %s) = %d, want %d", ecosystem, list[i], list[j], got, want)
				}
			}
		}
	}
}

func TestOneVersionWrittenTwoWays(t *testing.T) {
	for _, same := range [][3]string{
		{Heron, "2.0", "2.0.0"}, {Heron, "1.0", "0!1.0"}, {Heron, "2.1", "2.1.0.0.0"},
		{Wren, "1.0.0+build.1", "1.0.0"}, {Wren, "1.0.0-rc.1+a", "1.0.0-rc.1+b"},
		{Crane, "1.0", "0:1.0"}, {Crane, "1.0", "1.0-0"}, {Crane, "1.007", "1.7"}, {Crane, "1.0a", "1.0a0"},
	} {
		a, b := mustParse(t, same[0], same[1]), mustParse(t, same[0], same[2])
		if !a.Same(b) {
			t.Errorf("%s %s and %s must be the same version", same[0], same[1], same[2])
		}
	}
}

func TestRangeBounds(t *testing.T) {
	v := func(s string) *Version { x := mustParse(t, Plain, s); return &x }
	r := Range{Introduced: v("1.0.0"), Fixed: v("1.2.0")}
	for text, inside := range map[string]bool{"0.9.9": false, "1.0.0": true, "1.1.9": true, "1.2.0": false} {
		if got := r.Contains(*v(text)); got != inside {
			t.Errorf("%s inside [1.0.0, 1.2.0) = %v, want %v", text, got, inside)
		}
	}
	if !(Range{}).Contains(*v("5.0.0")) {
		t.Error("a range with no bounds holds every version")
	}
}

func TestFixByBands(t *testing.T) {
	for severity, days := range map[int]int64{100: 7, 90: 7, 89: 30, 70: 30, 69: 90, 40: 90, 39: 180, 0: 180} {
		if got := FixBy(10, severity); got != 10+days {
			t.Errorf("FixBy(10, %d) = %d, want %d", severity, got, 10+days)
		}
	}
}

func TestWeight(t *testing.T) {
	if got := Weight(3, 75, true, true); got != 3*75*10*5 {
		t.Fatalf("Weight = %d", got)
	}
}
