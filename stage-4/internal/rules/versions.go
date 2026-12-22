package rules

import (
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Ecosystems (stage 2). A package without one is in Plain.
const (
	Plain = "plain"
	Wren  = "wren"
	Heron = "heron"
	Crane = "crane"
)

// Ecosystems lists every ecosystem in name order.
var Ecosystems = []string{Crane, Heron, Plain, Wren}

// ValidEcosystem reports whether name is an ecosystem.
func ValidEcosystem(name string) bool {
	return name == Plain || name == Wren || name == Heron || name == Crane
}

// Version is a version as written, with the key it sorts by in its ecosystem. Two versions
// are the same version exactly when their keys are equal, however they are written.
type Version struct {
	Text string
	Key  string // big-endian uint64s, compared as bytes: a shorter prefix is older
}

// Compare returns -1, 0 or 1 as v is older than, the same as or newer than o.
func (v Version) Compare(o Version) int { return strings.Compare(v.Key, o.Key) }

// Less reports whether v is older than o.
func (v Version) Less(o Version) bool { return v.Key < o.Key }

// Same reports whether v and o are the same version.
func (v Version) Same(o Version) bool { return v.Key == o.Key }

// longest is the most characters a version may have (stage 2, Versions).
const longest = 64

// known remembers versions already read, by ecosystem and text, up to knownLimit of them: a
// fleet reports the same versions in scan after scan.
var (
	known      sync.Map
	knownCount atomic.Int64
)

const knownLimit = 1 << 16

// ParseVersion reads text as a version of ecosystem, reporting whether it is one.
func ParseVersion(ecosystem, text string) (Version, bool) {
	name := ecosystem + "\x00" + text
	if v, ok := known.Load(name); ok {
		return v.(Version), true
	}
	v, ok := parseVersion(ecosystem, text)
	if ok && knownCount.Load() < knownLimit {
		if _, loaded := known.LoadOrStore(name, v); !loaded {
			knownCount.Add(1)
		}
	}
	return v, ok
}

func parseVersion(ecosystem, text string) (Version, bool) {
	if len(text) > longest {
		return Version{}, false
	}
	var parse func(string) ([]uint64, bool)
	switch ecosystem {
	case Plain:
		parse = plainKey
	case Wren:
		parse = wrenKey
	case Heron:
		parse = heronKey
	case Crane:
		parse = craneKey
	default:
		return Version{}, false
	}
	key, ok := parse(text)
	if !ok {
		return Version{}, false
	}
	buf := make([]byte, 8*len(key))
	for i, n := range key {
		binary.BigEndian.PutUint64(buf[8*i:], n)
	}
	return Version{Text: text, Key: string(buf)}, true
}

// number is a non-negative decimal integer of at most 9 digits with no leading zero, captured;
// digits is the same without the capture.
const (
	number = `(` + digits + `)`
	digits = `(?:0|[1-9][0-9]{0,8})`
)

var (
	plainPattern = regexp.MustCompile(`^` + number + `\.` + number + `\.` + number + `$`)
	wrenPattern  = regexp.MustCompile(`^` + number + `\.` + number + `\.` + number +
		`(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	heronPattern = regexp.MustCompile(`^(?:` + number + `!)?(` + digits + `(?:\.` + digits + `){0,4})` +
		`(?:(a|b|rc)` + number + `|\.(post|dev)` + number + `)?$`)
	cranePattern = regexp.MustCompile(`^(?:` + number + `:)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$`)
	numberOnly   = regexp.MustCompile(`^` + number + `$`)
	digitsOnly   = regexp.MustCompile(`^[0-9]+$`)
	longDigits   = regexp.MustCompile(`[0-9]{10}`)
	runs         = regexp.MustCompile(`([^0-9]*)([0-9]*)`)
)

func num(text string) uint64 {
	n, _ := strconv.ParseUint(text, 10, 64)
	return n
}

// plainKey: MAJOR.MINOR.PATCH, by component.
func plainKey(text string) ([]uint64, bool) {
	m := plainPattern.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	return []uint64{num(m[1]), num(m[2]), num(m[3])}, true
}

// wrenKey: the core, then 1 for no pre-release or 0 followed by the pre-release identifiers.
// An alphanumeric identifier is 0, its characters plus one, and 0 to end it; a numeric one
// is 1 and its value, so it sorts after every alphanumeric one. Build metadata is dropped.
func wrenKey(text string) ([]uint64, bool) {
	m := wrenPattern.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	key := []uint64{num(m[1]), num(m[2]), num(m[3])}
	if m[4] == "" {
		return append(key, 1), true
	}
	key = append(key, 0)
	for _, id := range strings.Split(m[4], ".") {
		if digitsOnly.MatchString(id) {
			if !numberOnly.MatchString(id) {
				return nil, false
			}
			key = append(key, 1, num(id))
			continue
		}
		key = append(key, 0)
		for _, c := range []byte(id) {
			key = append(key, uint64(c)+1)
		}
		key = append(key, 0)
	}
	return key, true
}

var heronSuffix = map[string]uint64{"dev": 0, "a": 1, "b": 2, "rc": 3, "": 4, "post": 5}

// heronKey: the epoch, the release padded to five numbers, the suffix's rank and number.
func heronKey(text string) ([]uint64, bool) {
	m := heronPattern.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	key := []uint64{num(m[1])}
	release := strings.Split(m[2], ".")
	for i := 0; i < 5; i++ {
		n := uint64(0)
		if i < len(release) {
			n = num(release[i])
		}
		key = append(key, n)
	}
	kind, n := m[3], m[4]
	if kind == "" {
		kind, n = m[5], m[6]
	}
	return append(key, heronSuffix[kind], num(n)), true
}

// Weights of the characters of a crane non-digit run, in the order of stage 2: `~` is older
// than the end of a run, which is older than letters, then `.`, then `+`.
const (
	craneTilde  = 1
	craneEnd    = 2
	cranePeriod = 300
	cranePlus   = 301
)

// craneKey: the epoch, then the upstream part, then the revision ("0" when absent).
func craneKey(text string) ([]uint64, bool) {
	m := cranePattern.FindStringSubmatch(text)
	if m == nil || longDigits.MatchString(text) {
		return nil, false
	}
	revision := m[3]
	if revision == "" {
		revision = "0"
	}
	key := append([]uint64{num(m[1])}, cranePart(m[2])...)
	return append(key, cranePart(revision)...), true
}

// cranePart is a part's runs, each its non-digit characters, an end mark and its digit run's
// value, closed by an empty run so a part that ends sorts as the end of a run.
func cranePart(text string) []uint64 {
	var key []uint64
	for _, run := range runs.FindAllStringSubmatch(text, -1) {
		letters, digits := run[1], run[2]
		if letters == "" && digits == "" {
			continue
		}
		for _, c := range []byte(letters) {
			key = append(key, craneWeight(c))
		}
		key = append(key, craneEnd, num(digits))
	}
	return append(key, craneEnd, 0)
}

func craneWeight(c byte) uint64 {
	switch c {
	case '~':
		return craneTilde
	case '.':
		return cranePeriod
	case '+':
		return cranePlus
	}
	return uint64(c)
}
