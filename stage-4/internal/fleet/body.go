package fleet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"

	"exposure/internal/rules"
)

// Invalid is a request body that breaks the spec's shape: 422 validation_failed.
type Invalid struct{ Message string }

func (e *Invalid) Error() string { return e.Message }

func invalid(format string, args ...any) *Invalid {
	return &Invalid{Message: fmt.Sprintf(format, args...)}
}

// object is one JSON object of a request, read strictly: only named fields, exact types.
type object map[string]json.RawMessage

// readObject parses raw as an object with every required field and no field outside
// required and optional.
func readObject(what string, raw json.RawMessage, required, optional []string) (object, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, invalid("%s must be a JSON object", what)
	}
	var fields object
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, invalid("%s is not valid JSON: %v", what, err)
	}
	return fields, fields.named(what, required, optional)
}

// named checks that o has every required field and no field outside required and optional.
func (o object) named(what string, required, optional []string) error {
	for name := range o {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return invalid("%s has a field %q that is not named for it", what, name)
		}
	}
	for _, name := range required {
		if _, ok := o[name]; !ok {
			return invalid("%s is missing %q", what, name)
		}
	}
	return nil
}

// objects reads the list name as objects, each read as readObject reads one. A list of
// objects is read in one pass; anything else is read item by item, for the item at fault.
func (o object) objects(name, what string, required, optional []string) ([]object, error) {
	var rows []object
	isNil := func(row object) bool { return row == nil }
	if json.Unmarshal(o[name], &rows) == nil && !slices.ContainsFunc(rows, isNil) {
		for _, row := range rows {
			if err := row.named(what, required, optional); err != nil {
				return nil, err
			}
		}
		return rows, nil
	}
	items, err := o.list(name)
	if err != nil {
		return nil, err
	}
	rows = make([]object, 0, len(items))
	for _, raw := range items {
		row, err := readObject(what, raw, required, optional)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (o object) has(name string) bool {
	_, ok := o[name]
	return ok
}

func (o object) isNull(name string) bool {
	return bytes.Equal(bytes.TrimSpace(o[name]), []byte("null"))
}

// integer reads a whole number from min to max. Strings, floats, booleans and null are refused.
func (o object) integer(name string, min, max int64) (int64, error) {
	n, err := strconv.ParseInt(string(bytes.TrimSpace(o[name])), 10, 64)
	if err != nil {
		return 0, invalid("%q must be an integer", name)
	}
	if n < min || n > max {
		return 0, invalid("%q must be from %d to %d", name, min, max)
	}
	return n, nil
}

func (o object) text(name string) (string, error) {
	raw := bytes.TrimSpace(o[name])
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", invalid("%q must be a string", name)
	}
	return s, nil
}

func (o object) nonEmptyText(name string) (string, error) {
	s, err := o.text(name)
	if err == nil && s == "" {
		return "", invalid("%q must not be empty", name)
	}
	return s, err
}

func (o object) id(name string) (string, error) {
	s, err := o.text(name)
	if err == nil && !rules.ValidID(s) {
		return "", invalid("%q is not a valid id", name)
	}
	return s, err
}

func (o object) pkg(name string) (string, error) {
	s, err := o.text(name)
	if err == nil && !rules.ValidPackage(s) {
		return "", invalid("%q is not a valid package name", name)
	}
	return s, err
}

// packageID reads `package` and the optional `ecosystem` beside it (stage 2, Ecosystems).
func (o object) packageID() (PackageID, error) {
	p := PackageID{Ecosystem: rules.Plain}
	var err error
	if o.has("ecosystem") {
		if p.Ecosystem, err = o.text("ecosystem"); err != nil {
			return p, err
		}
		if !rules.ValidEcosystem(p.Ecosystem) {
			return p, invalid("%q must be one of plain, wren, heron and crane", "ecosystem")
		}
	}
	p.Name, err = o.pkg("package")
	return p, err
}

// version reads a version of ecosystem.
func (o object) version(name, ecosystem string) (rules.Version, error) {
	s, err := o.text(name)
	if err != nil {
		return rules.Version{}, err
	}
	v, ok := rules.ParseVersion(ecosystem, s)
	if !ok && ecosystem == rules.Plain {
		return rules.Version{}, invalid("%q is not a version", name) // stage 1's words, as in PackageID.String
	}
	if !ok {
		return rules.Version{}, invalid("%q is not a %s version", name, ecosystem)
	}
	return v, nil
}

func (o object) list(name string) ([]json.RawMessage, error) {
	raw := bytes.TrimSpace(o[name])
	var items []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &items) != nil {
		return nil, invalid("%q must be a list", name)
	}
	return items, nil
}

// day reads the `day` every state-changing request carries (spec §3).
func (o object) day() (int64, error) {
	return o.integer("day", 0, maxDay)
}

// maxDay is the largest day the service keeps exact: every day fits int64 with room for the
// fix-by and look-ahead days added to it.
const maxDay = math.MaxInt64 - 1<<10

func (o object) criticality() (int, error) {
	n, err := o.integer("criticality", 1, 5)
	return int(n), err
}

// windows reads a non-empty list of distinct days of the week (spec §4).
func (o object) windows() ([]int, error) {
	items, err := o.list("windows")
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, invalid("%q must not be empty", "windows")
	}
	seen := map[int64]bool{}
	windows := make([]int, 0, len(items))
	for _, item := range items {
		n, err := object{"windows": item}.integer("windows", 0, 6)
		if err != nil {
			return nil, err
		}
		if seen[n] {
			return nil, invalid("%q must not repeat a day", "windows")
		}
		seen[n] = true
		windows = append(windows, int(n))
	}
	return windows, nil
}
