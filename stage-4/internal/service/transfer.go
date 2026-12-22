package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"

	"exposure/internal/fleet"
	"exposure/internal/journal"
)

// format names the export document (§13): the journal itself, with a digest that tells the
// service's own documents from any other. The services of stages 1 to 3 wrote the same journal
// under their own names: their requests name plain packages or carry their ecosystem, their
// releases require what they list, and their advisories were never amended or withdrawn,
// which is what they mean here too. A document of theirs settles its last day: no scan may be
// dated before it, and what was known is read from it on (stage 4, Upgrades). The services of
// stages 1 and 2 kept no past either, so theirs also leaves a horizon: the past before that
// day cannot be read (stage 3, Upgrades).
const format = "exposure-journal/4"

var importable = map[string]bool{"exposure-journal/1": true, "exposure-journal/2": true,
	"exposure-journal/3": true, format: true}

var pastless = map[string]bool{"exposure-journal/1": true, "exposure-journal/2": true}

type document struct {
	Format  string          `json:"format"`
	Entries []journal.Entry `json:"entries"`
	Digest  string          `json:"digest"`
}

// Export returns the document from which Import restores the service.
func (s *Service) Export() fleet.Outcome {
	s.mu.RLock()
	defer s.mu.RUnlock()
	digest, err := digestOf(s.entries)
	if err != nil {
		panic(err)
	}
	entries := s.entries
	if entries == nil {
		entries = []journal.Entry{}
	}
	return ok200(document{Format: format, Entries: entries, Digest: digest})
}

// Import restores the service from an exported document, or changes nothing.
func (s *Service) Import(body []byte) fleet.Outcome {
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil || decoder.More() {
		return validation("not an export of this service")
	}
	digest, err := digestOf(doc.Entries)
	if err != nil || !importable[doc.Format] || digest != doc.Digest {
		return validation("not an export of this service")
	}
	for i := range doc.Entries {
		if err := canonicalEntry(&doc.Entries[i]); err != nil {
			return validation("not an export of this service")
		}
	}
	state, replies, err := replay(doc.Entries, s.planner)
	if err != nil {
		return validation("the export does not replay: " + err.Error())
	}
	if doc.Format != format {
		last := state.Day
		if pastless[doc.Format] {
			doc.Entries = append(doc.Entries, journal.Entry{Horizon: &last})
			state.SetHorizon(last)
		}
		doc.Entries = append(doc.Entries, journal.Entry{Settled: &last})
		state.Settle(last)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.journal.Replace(doc.Entries); err != nil {
		panic(fmt.Sprintf("journal replace: %v", err))
	}
	s.state, s.replies, s.entries = state, replies, doc.Entries
	return fleet.Outcome{Status: http.StatusNoContent}
}

// replay rebuilds the state and the stored answers from journal entries. Refused requests
// changed nothing, so only their answers are kept; plans are restored from their answers.
func replay(entries []journal.Entry, planner fleet.Planner) (*fleet.State, map[replyKey]reply, error) {
	state, replies := fleet.Empty(), map[replyKey]reply{}
	for i, e := range entries {
		if e.Horizon != nil {
			state.SetHorizon(*e.Horizon)
			continue
		}
		if e.Settled != nil {
			state.Settle(*e.Settled)
			continue
		}
		if e.Reset != nil {
			next, err := fleet.Reset(e.Reset)
			if err != nil {
				return nil, nil, fmt.Errorf("entry %d: %w", i, err)
			}
			state, replies = next, map[replyKey]reply{}
			continue
		}
		cmd, err := fleet.Parse(state, e.Op, e.Caller, e.Target, e.Body, planner)
		if err != nil || !targetExists(state, e.Op, e.Target) || e.Key == "" {
			return nil, nil, fmt.Errorf("entry %d is not a request this service accepted", i)
		}
		if e.Status == http.StatusOK || e.Status == http.StatusCreated {
			if err := state.Replay(cmd, e.Status); err != nil {
				return nil, nil, fmt.Errorf("entry %d: %w", i, err)
			}
		}
		replies[replyKey{e.Caller, e.Key}] = reply{path: e.Path, body: string(e.Body),
			status: e.Status, response: e.Response}
	}
	return state, replies, nil
}

// canonical rewrites JSON with sorted keys and no spacing, so two writings of one value match.
func canonical(raw []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("the body is not valid JSON")
	}
	if decoder.More() {
		return nil, fmt.Errorf("the body holds more than one JSON value")
	}
	return json.Marshal(value)
}

// canonicalEntry rewrites an entry's JSON parts canonically.
func canonicalEntry(e *journal.Entry) error {
	for _, part := range []*json.RawMessage{&e.Reset, &e.Body, &e.Response} {
		if *part == nil {
			continue
		}
		c, err := canonical(*part)
		if err != nil {
			return err
		}
		*part = c
	}
	return nil
}

// digestOf hashes entries in canonical form, however the document was re-encoded on its way.
func digestOf(entries []journal.Entry) (string, error) {
	hash := sha256.New()
	for _, e := range entries {
		if err := canonicalEntry(&e); err != nil {
			return "", err
		}
		line, err := json.Marshal(e)
		if err != nil {
			return "", err
		}
		hash.Write(append(line, '\n'))
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
