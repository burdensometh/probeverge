package cache

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type JournalOperation string

const (
	OpSeed       JournalOperation = "seed"
	OpOutcome    JournalOperation = "outcome"
	OpPublish    JournalOperation = "publish"
	OpBackoff    JournalOperation = "backoff"
	OpInvalidate JournalOperation = "invalidate"
	OpPin        JournalOperation = "pin"
	OpUnpin      JournalOperation = "unpin"
)

type JournalEntry struct {
	Version    int              `json:"version"`
	Operation  JournalOperation `json:"operation"`
	At         time.Time        `json:"at"`
	Record     *Record          `json:"record,omitempty"`
	Evidence   *Evidence        `json:"evidence,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	DeliveryID string           `json:"delivery_id,omitempty"`
}

func (e JournalEntry) Validate() error {
	if e.Version != 1 {
		return fmt.Errorf("unsupported journal entry version %d", e.Version)
	}
	switch e.Operation {
	case OpSeed, OpOutcome, OpPublish, OpBackoff, OpInvalidate, OpPin, OpUnpin:
	default:
		return fmt.Errorf("unknown journal operation %q", e.Operation)
	}
	if e.At.IsZero() || e.Record == nil {
		return errors.New("journal entry time and record are required")
	}
	if err := e.Record.Validate(); err != nil {
		return fmt.Errorf("journal record: %w", err)
	}
	return nil
}

type Journal interface {
	Append(JournalEntry) error
}

type NopJournal struct{}

func (NopJournal) Append(JournalEntry) error { return nil }

type MemoryJournal struct {
	mu      sync.Mutex
	entries []JournalEntry
	failAt  int
}

func (m *MemoryJournal) Append(entry JournalEntry) error {
	if err := entry.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAt > 0 && len(m.entries)+1 == m.failAt {
		return errors.New("injected journal failure")
	}
	m.entries = append(m.entries, entry)
	return nil
}

func (m *MemoryJournal) Entries() []JournalEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]JournalEntry(nil), m.entries...)
}

func (m *MemoryJournal) FailAt(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failAt = n
}

type FileJournal struct {
	mu   sync.Mutex
	path string
	mode os.FileMode
}

func NewFileJournal(path string, mode os.FileMode) (*FileJournal, error) {
	if path == "" {
		return nil, errors.New("journal path is required")
	}
	if mode == 0 {
		mode = 0o600
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create journal directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, mode)
	if err != nil {
		return nil, fmt.Errorf("create journal: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return &FileJournal{path: path, mode: mode}, nil
}

func (j *FileJournal) Append(entry JournalEntry) error {
	if err := entry.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	file, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, j.mode)
	if err != nil {
		return fmt.Errorf("open journal: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("append journal: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync journal: %w", err)
	}
	return nil
}

func ReadJournal(reader io.Reader) ([]JournalEntry, error) {
	scanner := bufio.NewScanner(reader)
	buffer := make([]byte, 64*1024)
	scanner.Buffer(buffer, 4*1024*1024)
	var entries []JournalEntry
	line := 0
	for scanner.Scan() {
		line++
		var entry JournalEntry
		decErr := json.Unmarshal(scanner.Bytes(), &entry)
		if decErr != nil {
			return nil, fmt.Errorf("journal line %d: %w", line, decErr)
		}
		if err := entry.Validate(); err != nil {
			return nil, fmt.Errorf("journal line %d: %w", line, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func ReplayJournal(entries []JournalEntry) ([]Record, error) {
	latest := make(map[string]Record)
	var previous time.Time
	for i, entry := range entries {
		if err := entry.Validate(); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if !previous.IsZero() && entry.At.Before(previous) {
			return nil, fmt.Errorf("entry %d time moves backwards", i)
		}
		previous = entry.At
		key := recordKey(entry.Record.Identity)
		if old, ok := latest[key]; ok && entry.Record.UpdatedAt.Before(old.UpdatedAt) {
			return nil, fmt.Errorf("entry %d regresses record %s", i, key)
		}
		latest[key] = entry.Record.Clone()
	}
	records := make([]Record, 0, len(latest))
	for _, record := range latest {
		records = append(records, record)
	}
	return records, nil
}
