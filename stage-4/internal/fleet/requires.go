package fleet

import (
	"sort"

	"exposure/internal/rules"
)

// Requirement is one entry of a release's `requires` (stage 3, Requirements): another package
// of the release's ecosystem and the range of its versions the release works with.
type Requirement struct {
	Package PackageID
	Range   rules.Range
}

// maxRequires is how many requirements one release may list.
const maxRequires = 10

// readRequires reads a release's optional `requires` for pkg.
func readRequires(o object, pkg PackageID) ([]Requirement, error) {
	if !o.has("requires") {
		return nil, nil
	}
	items, err := o.list("requires")
	if err != nil {
		return nil, err
	}
	if len(items) > maxRequires {
		return nil, invalid("%q must hold at most %d requirements", "requires", maxRequires)
	}
	var out []Requirement
	named := map[string]bool{}
	for _, raw := range items {
		row, err := readObject("requirement", raw, []string{"package", "range"}, nil)
		if err != nil {
			return nil, err
		}
		name, err := row.pkg("package")
		if err != nil {
			return nil, err
		}
		if name == pkg.Name {
			return nil, invalid("a release cannot require its own package %q", name)
		}
		if named[name] {
			return nil, invalid("package %q is required twice", name)
		}
		named[name] = true
		r, err := readRange(row["range"], pkg.Ecosystem)
		if err != nil {
			return nil, err
		}
		out = append(out, Requirement{Package: PackageID{pkg.Ecosystem, name}, Range: r})
	}
	return out, nil
}

// RequiresView is a release's `requires` as its record shows it: [] when there is none.
func RequiresView(requires []Requirement) []map[string]any {
	out := make([]map[string]any, 0, len(requires))
	for _, r := range requires {
		out = append(out, map[string]any{"package": r.Package.Name, "range": RangeView(r.Range)})
	}
	return out
}

// RangeView is a range as records show it, with its bounds as written.
func RangeView(r rules.Range) map[string]any {
	row := map[string]any{"introduced": nil, "fixed": nil}
	if r.Introduced != nil {
		row["introduced"] = r.Introduced.Text
	}
	if r.Fixed != nil {
		row["fixed"] = r.Fixed.Text
	}
	return row
}

// needs is what the release of pkg that is the same version as v requires; nothing when that
// version has no release.
func (s *State) needs(pkg PackageID, v rules.Version) []Requirement {
	return s.requires[pkg][v.Key]
}

// viaOf works out, for each package of running, the top-level packages that reach it by
// following requirements between packages of running (stage 3, Top-level packages), as sorted
// names.
func (s *State) viaOf(running map[PackageID]rules.Version) map[PackageID][]string {
	edges := map[PackageID][]PackageID{}
	required := map[PackageID]bool{}
	for pkg, v := range running {
		for _, r := range s.needs(pkg, v) {
			if _, runs := running[r.Package]; runs {
				edges[pkg] = append(edges[pkg], r.Package)
				required[r.Package] = true
			}
		}
	}
	reached := map[PackageID]map[string]bool{}
	for top := range running {
		if required[top] {
			continue
		}
		seen := map[PackageID]bool{}
		stack := []PackageID{top}
		for len(stack) > 0 {
			pkg := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[pkg] {
				continue
			}
			seen[pkg] = true
			if reached[pkg] == nil {
				reached[pkg] = map[string]bool{}
			}
			reached[pkg][top.Name] = true
			stack = append(stack, edges[pkg]...)
		}
	}
	via := make(map[PackageID][]string, len(running))
	for pkg := range running {
		names := make([]string, 0, len(reached[pkg]))
		for name := range reached[pkg] {
			names = append(names, name)
		}
		sort.Strings(names)
		via[pkg] = names
	}
	return via
}

// packages lists what d runs in package order, computed once per scan.
func (d *Deployment) packages() []PackageID {
	if d.sorted == nil {
		d.sorted = sortedPackages(d.Running)
	}
	return d.sorted
}
