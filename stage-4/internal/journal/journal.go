// Package journal keeps the service's history on disk: one JSON line per accepted request,
// synced before the service answers, so every answer survives a crash.
package journal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Entry is one line of the journal: a reset, a request that reached the state with the answer
// it got, or a day an import from an earlier stage leaves: its horizon, before which the past
// cannot be read, or the day it settles, before which no scan may be dated.
type Entry struct {
	Reset    json.RawMessage `json:"reset,omitempty"`
	Horizon  *int64          `json:"horizon,omitempty"`
	Settled  *int64          `json:"settled,omitempty"`
	Caller   string          `json:"caller,omitempty"`
	Op       string          `json:"op,omitempty"`
	Target   string          `json:"target,omitempty"`
	Path     string          `json:"path,omitempty"`
	Key      string          `json:"key,omitempty"`
	Body     json.RawMessage `json:"body,omitempty"`
	Status   int             `json:"status,omitempty"`
	Response json.RawMessage `json:"response,omitempty"`
}

// Journal is the open journal file.
type Journal struct {
	dir  string
	file *os.File
}

const name = "journal.jsonl"

// Open opens the journal in dir and returns the entries it holds. A torn last line, from a
// write the process never finished and so never answered, is cut off.
func Open(dir string) (*Journal, []Entry, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	path := filepath.Join(dir, name)
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, nil, err
	}
	entries, good, err := read(file)
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if err := file.Truncate(good); err != nil {
		file.Close()
		return nil, nil, err
	}
	if _, err := file.Seek(good, io.SeekStart); err != nil {
		file.Close()
		return nil, nil, err
	}
	return &Journal{dir: dir, file: file}, entries, nil
}

// read returns the whole entries of r and the byte length they span.
func read(r io.Reader) ([]Entry, int64, error) {
	var entries []Entry
	var good int64
	reader := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := reader.ReadBytes('\n')
		if err == io.EOF {
			return entries, good, nil // an unterminated line is torn
		}
		if err != nil {
			return nil, 0, err
		}
		var e Entry
		if json.Unmarshal(bytes.TrimSpace(line), &e) != nil {
			return entries, good, nil
		}
		entries = append(entries, e)
		good += int64(len(line))
	}
}

// Append writes one entry and syncs it to disk.
func (j *Journal) Append(e Entry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := j.file.Write(append(line, '\n')); err != nil {
		return err
	}
	return j.file.Sync()
}

// Replace swaps the whole journal for entries, atomically: after a crash the journal is either
// the old one or the new one.
func (j *Journal) Replace(entries []Entry) error {
	tmp := filepath.Join(j.dir, name+".tmp")
	file, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(file, 1<<20)
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			file.Close()
			return err
		}
		w.Write(append(line, '\n'))
	}
	if err := w.Flush(); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(j.dir, name)); err != nil {
		return err
	}
	if err := syncDir(j.dir); err != nil {
		return err
	}
	j.file.Close()
	j.file, err = os.OpenFile(filepath.Join(j.dir, name), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("reopen journal: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
