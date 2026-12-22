// Package service runs requests against the fleet in the order spec §4 gives, keeps the
// answers retries need (spec §12), and journals every change before answering (spec §2).
package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"unicode/utf8"

	"exposure/internal/fleet"
	"exposure/internal/journal"
)

// Service is the whole service behind one lock.
type Service struct {
	mu      sync.RWMutex
	state   *fleet.State
	replies map[replyKey]reply
	entries []journal.Entry
	journal *journal.Journal
	planner fleet.Planner
}

// replyKey is an idempotency key, scoped to its caller (spec §12).
type replyKey struct{ caller, key string }

// reply is the first answer given under an idempotency key.
type reply struct {
	path     string
	body     string // canonical JSON
	status   int
	response json.RawMessage
}

// Open loads the journal in dir and replays it.
func Open(dir string, planner fleet.Planner) (*Service, error) {
	j, entries, err := journal.Open(dir)
	if err != nil {
		return nil, err
	}
	state, replies, err := replay(entries, planner)
	if err != nil {
		return nil, fmt.Errorf("replay journal: %w", err)
	}
	return &Service{state: state, replies: replies, entries: entries, journal: j, planner: planner}, nil
}

// Post is a state-changing request.
type Post struct {
	Op     string // one of the fleet.Op* operations
	Target string // the id in the path, if any
	Path   string
	Token  string
	Key    string
	HasKey bool
	Body   []byte
}

var postedBy = map[string]string{
	fleet.OpTokens: fleet.Ops, fleet.OpChanges: fleet.Ops, fleet.OpPlans: fleet.Ops,
	fleet.OpReleases: fleet.Feed, fleet.OpAdvisory: fleet.Feed, fleet.OpExploited: fleet.Feed,
	fleet.OpYanks: fleet.Feed, fleet.OpScans: fleet.Scanner, fleet.OpFreezes: fleet.Ops,
	fleet.OpAmend: fleet.Feed, fleet.OpWithdraw: fleet.Feed, fleet.OpAccept: fleet.Ops,
}

// may reports whether caller may make op (§5): a team may also freeze its own deployments
// (stage 2) and accept the risk of their exposures (stage 4).
func may(caller, op string) bool {
	_, isTeam := fleet.TeamOf(caller)
	return postedBy[op] == caller || ((op == fleet.OpFreezes || op == fleet.OpAccept) && isTeam)
}

// Do runs a state-changing request.
func (s *Service) Do(req Post) fleet.Outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	caller, ok := s.state.Caller(req.Token)
	if !ok {
		return unauthenticated()
	}
	if !may(caller, req.Op) {
		return forbidden()
	}
	if !targetExists(s.state, req.Op, req.Target) {
		return notFound(req.Path)
	}
	if !req.HasKey || req.Key == "" || utf8.RuneCountInString(req.Key) > 200 {
		return validation("an Idempotency-Key header of 1 to 200 characters is required")
	}
	cmd, err := fleet.Parse(s.state, req.Op, caller, req.Target, req.Body, s.planner)
	if err != nil {
		return validation(err.Error())
	}
	body, err := canonical(req.Body)
	if err != nil {
		return validation(err.Error())
	}
	id := replyKey{caller, req.Key}
	if first, repeated := s.replies[id]; repeated {
		if first.path != req.Path || first.body != string(body) {
			return fleet.Refusal(http.StatusConflict, "idempotency_key_reuse",
				"this key was used for a different request")
		}
		return fleet.Outcome{Status: first.status, Body: first.response}
	}
	outcome := s.state.Run(cmd)
	response, err := json.Marshal(outcome.Body)
	if err == nil {
		response, err = canonical(response) // journal entries are canonical: see digestOf
	}
	if err != nil {
		panic(err)
	}
	entry := journal.Entry{Caller: caller, Op: req.Op, Target: req.Target, Path: req.Path,
		Key: req.Key, Body: body, Status: outcome.Status, Response: response}
	if err := s.journal.Append(entry); err != nil {
		// The state already holds a change the disk does not: stop rather than answer.
		panic(fmt.Sprintf("journal append: %v", err))
	}
	s.entries = append(s.entries, entry)
	s.replies[id] = reply{path: req.Path, body: string(body), status: outcome.Status, response: response}
	return fleet.Outcome{Status: outcome.Status, Body: json.RawMessage(response)}
}

func targetExists(state *fleet.State, op, target string) bool {
	switch op {
	case fleet.OpScans, fleet.OpChanges:
		_, ok := state.Deployment(target)
		return ok
	case fleet.OpExploited, fleet.OpAmend, fleet.OpWithdraw:
		_, ok := state.Advisory(target)
		return ok
	}
	return true
}

// Reset replaces all state (spec §4).
func (s *Service) Reset(body []byte) fleet.Outcome {
	state, err := fleet.Reset(body)
	if err != nil {
		return validation(err.Error())
	}
	raw, err := canonical(body)
	if err != nil {
		return validation(err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := []journal.Entry{{Reset: raw}}
	if err := s.journal.Replace(entries); err != nil {
		panic(fmt.Sprintf("journal replace: %v", err))
	}
	s.state, s.replies, s.entries = state, map[replyKey]reply{}, entries
	return fleet.Outcome{Status: http.StatusNoContent}
}

func unauthenticated() fleet.Outcome {
	return fleet.Refusal(http.StatusUnauthorized, "unauthenticated", "a known bearer token is required")
}

func forbidden() fleet.Outcome {
	return fleet.Refusal(http.StatusForbidden, "forbidden", "this caller may not make this call")
}

func notFound(what string) fleet.Outcome {
	return fleet.Refusal(http.StatusNotFound, "not_found", "nothing at "+what)
}

func validation(message string) fleet.Outcome {
	return fleet.Refusal(http.StatusUnprocessableEntity, "validation_failed", message)
}
