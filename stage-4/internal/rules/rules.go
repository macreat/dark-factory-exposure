// Package rules holds the arithmetic of the spec: ecosystems and their versions, ranges,
// names, fix-by days and weights. It has no state.
package rules

import "regexp"

// Range is an advisory range (stage 1 §3); a nil bound is open. Bounds are in the advisory's
// ecosystem.
type Range struct {
	Introduced *Version
	Fixed      *Version
}

// Contains reports whether v lies inside the range.
func (r Range) Contains(v Version) bool {
	return (r.Introduced == nil || !v.Less(*r.Introduced)) && (r.Fixed == nil || v.Less(*r.Fixed))
}

// Inside reports whether v lies inside any of ranges.
func Inside(v Version, ranges []Range) bool {
	for _, r := range ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

var (
	packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// ValidPackage reports whether name is a package name (stage 1 §3).
func ValidPackage(name string) bool { return packagePattern.MatchString(name) }

// ValidID reports whether id is a team, deployment or advisory id (stage 1 §3).
func ValidID(id string) bool { return idPattern.MatchString(id) }

// FixBy is the fix-by day of an exposure opened on opened to an advisory of severity (§9).
func FixBy(opened int64, severity int) int64 {
	switch {
	case severity >= 90:
		return opened + 7
	case severity >= 70:
		return opened + 30
	case severity >= 40:
		return opened + 90
	default:
		return opened + 180
	}
}

// Factors of §11.
const (
	ExploitedFactor = 10
	OverdueFactor   = 5
)

// Weight is an open exposure's weight on a day (§11).
func Weight(criticality, severity int, exploited, overdue bool) int64 {
	w := int64(criticality) * int64(severity)
	if exploited {
		w *= ExploitedFactor
	}
	if overdue {
		w *= OverdueFactor
	}
	return w
}
