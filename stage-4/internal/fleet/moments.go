package fleet

import (
	"encoding/json"
	"fmt"
	"net/http"

	"exposure/internal/rules"
)

// moment is when the service accepted a request (stage 4, Exposures over time): requests are
// ordered by day, and requests of one day by the order the service accepted them, which seq
// counts.
type moment struct {
	day, seq int64
}

func (m moment) before(o moment) bool {
	return m.day < o.day || (m.day == o.day && m.seq < o.seq)
}

const (
	// forever is a day after every day, and never a sequence number the service reaches.
	forever = int64(1<<63 - 1)
	// lateScans is how many days before the highest accepted day a scan may be dated (stage 4,
	// Late scans).
	lateScans = 14
)

// Run checks a command's day (§3, stage 4 Late scans) and applies it; a command that
// succeeds is accepted at the next moment.
func (s *State) Run(c Command) Outcome {
	if refused := s.stale(c); refused != nil {
		return *refused
	}
	s.at = moment{c.Day(), s.seq + 1}
	outcome := c.Apply(s)
	if outcome.Succeeded() {
		s.accept(c.Day())
	}
	return outcome
}

// Replay applies again a command that answered status and response when it was first run: a
// plan is taken from its answer, not planned again; any other command must answer the same.
func (s *State) Replay(c Command, status int, response []byte) error {
	if s.stale(c) != nil {
		return fmt.Errorf("day %d is stale", c.Day())
	}
	s.at = moment{c.Day(), s.seq + 1}
	if p, isPlan := c.(*planCmd); isPlan {
		var answer struct {
			Plan struct {
				Upgrades []Upgrade `json:"upgrades"`
			} `json:"plan"`
		}
		if err := json.Unmarshal(response, &answer); err != nil {
			return fmt.Errorf("the plan's answer does not read: %w", err)
		}
		for i := range answer.Plan.Upgrades {
			if answer.Plan.Upgrades[i].Ecosystem == "" { // stage 1's plans name plain packages only
				answer.Plan.Upgrades[i].Ecosystem = rules.Plain
			}
		}
		s.plans[p.day] = answer.Plan.Upgrades
	} else if got := c.Apply(s).Status; got != status {
		return fmt.Errorf("answers %d on replay, %d first", got, status)
	}
	s.accept(c.Day())
	return nil
}

// stale refuses a command dated before the earliest day it may carry: the highest accepted
// day, or for a scan up to 14 days before it, though never before the last day of a document
// from an earlier stage (stage 4, Upgrades).
func (s *State) stale(c Command) *Outcome {
	earliest, what := s.Day, "already accepted"
	if _, isScan := c.(*scanCmd); isScan {
		earliest, what = max(s.Day-lateScans, s.settled), "the earliest a scan may be dated"
	}
	if c.Day() >= earliest {
		return nil
	}
	refused := Refusal(http.StatusConflict, "stale_time", fmt.Sprintf("day %d is before day %d, %s", c.Day(), earliest, what))
	return &refused
}

// accept records that the request at s.at succeeded: the highest accepted day rises with it.
func (s *State) accept(day int64) {
	s.seq++
	if day > s.Day {
		s.rises = append(s.rises, moment{day, s.seq})
		s.Day = day
	}
}

// cut is the first request the service did not yet know at the end of day known (stage 4,
// Reading what was known): the first it accepted with a day greater than known. Every request
// before it, and only those, were known then.
func (s *State) cut(known int64) int64 {
	for _, r := range s.rises {
		if r.day > known {
			return r.seq
		}
	}
	return forever
}

// Settled is the last day of a document from an earlier stage the service was restored from:
// no scan may be dated before it, and what was known can be read from it on.
func (s *State) Settled() int64 { return s.settled }

// Settle records the last day of such a document.
func (s *State) Settle(day int64) { s.settled = day }
