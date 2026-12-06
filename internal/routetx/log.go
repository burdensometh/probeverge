// Package routetx implements the durable lifecycle log for route registration
// and generation transitions.
//
// A route change is recorded as a transaction with three explicit states:
//
//   - prepared: the full intent (old and new definitions, plan, listen
//     address) is durable and fallible resources (the UDP router) have been
//     allocated, but nothing visible has switched;
//   - committed: the commit record is fsynced. This is the atomic commit
//     point; recovery must finish applying the change ("continue");
//   - aborted: the intent was discarded and prepared resources released;
//     recovery may treat the transaction as settled ("rollback" already
//     performed or still required).
//
// The log is append-only JSON Lines with one self-contained Record per state
// transition. Folding the records by transaction id yields the latest state
// and therefore the recovery decision for every unfinished transaction.
package routetx

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	pathspec "probeverge/internal/path"
)

const Version1 = 1

// State is the lifecycle state of a route transaction.
type State string

const (
	// StatePrepared means the intent is durable and resources are staged,
	// but the visible route table has not switched.
	StatePrepared State = "prepared"
	// StateCommitted is the durable commit point.
	StateCommitted State = "committed"
	// StateAborted means the change was rolled back.
	StateAborted State = "aborted"
)

// Kind identifies the route operation a transaction performs.
type Kind string

const (
	KindRegister   Kind = "register"
	KindTransition Kind = "transition"
)

// LeaseRef describes one active delivery lease held against an old generation
// evidence record at prepare time.
type LeaseRef struct {
	MessageID string `json:"message_id"`
	Refs      uint64 `json:"refs"`
}

// Record is one durable transaction state record. Every append carries the
// complete intent so a single line is enough to reconstruct the operation.
type Record struct {
	Version        int                      `json:"version"`
	ID             string                   `json:"id"`
	IdempotencyKey string                   `json:"idempotency_key,omitempty"`
	Kind           Kind                     `json:"kind"`
	State          State                    `json:"state"`
	Reason         string                   `json:"reason,omitempty"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
	Old            *pathspec.Definition     `json:"old,omitempty"`
	New            pathspec.Definition      `json:"new"`
	Listen         string                   `json:"listen,omitempty"`
	Actions        []pathspec.PlannedAction `json:"actions,omitempty"`
	Leases         []LeaseRef               `json:"leases,omitempty"`
	AbortCode      string                   `json:"abort_code,omitempty"`
	AbortDetail    string                   `json:"abort_detail,omitempty"`
	// RequestFingerprint hashes the caller-supplied request before server
	// defaults; it supports idempotency-key conflict detection across retries.
	RequestFingerprint string `json:"request_fingerprint,omitempty"`
}

// Validate checks a record that is about to be appended. State transition
// records repeat the full payload, so the same validation applies to all
// states.
func (r Record) Validate() error {
	if r.Version != Version1 {
		return fmt.Errorf("unsupported route transaction version %d", r.Version)
	}
	if r.ID == "" {
		return errors.New("route transaction id is required")
	}
	switch r.Kind {
	case KindRegister, KindTransition:
	default:
		return fmt.Errorf("unknown route transaction kind %q", r.Kind)
	}
	switch r.State {
	case StatePrepared, StateCommitted, StateAborted:
	default:
		return fmt.Errorf("unknown route transaction state %q", r.State)
	}
	if r.CreatedAt.IsZero() || r.UpdatedAt.IsZero() {
		return errors.New("route transaction timestamps are required")
	}
	if err := r.New.Validate(); err != nil {
		return fmt.Errorf("new definition: %w", err)
	}
	if _, err := pathspec.NewActionPlan(r.Actions); err != nil {
		return fmt.Errorf("action plan: %w", err)
	}
	switch r.Kind {
	case KindRegister:
		if r.Old != nil {
			return errors.New("register transaction must not carry an old definition")
		}
	case KindTransition:
		if r.Old == nil {
			return errors.New("transition transaction requires the old definition")
		}
		if err := r.Old.Validate(); err != nil {
			return fmt.Errorf("old definition: %w", err)
		}
		if r.Old.Key.Source != r.New.Key.Source || r.Old.Key.Target != r.New.Key.Target {
			return errors.New("transition must preserve logical source and target")
		}
	}
	seenLeases := make(map[string]struct{}, len(r.Leases))
	for _, lease := range r.Leases {
		if lease.MessageID == "" || lease.Refs == 0 {
			return errors.New("lease reference requires a message id and positive count")
		}
		if _, ok := seenLeases[lease.MessageID]; ok {
			return fmt.Errorf("duplicate lease reference for message %q", lease.MessageID)
		}
		seenLeases[lease.MessageID] = struct{}{}
	}
	return nil
}

// WithState returns a copy of the record moved to the given state with an
// updated timestamp. The payload is preserved verbatim.
func (r Record) WithState(state State, at time.Time) Record {
	copy := r
	copy.State = state
	copy.UpdatedAt = at.UTC()
	return copy
}

// Fingerprint is a stable hash of the operation payload used to detect
// idempotency-key reuse with a different request. Actions are canonicalized
// (sorted by attempt) before hashing.
func (r Record) Fingerprint() string {
	canonical := r
	if plan, err := pathspec.NewActionPlan(r.Actions); err == nil {
		canonical.Actions = plan.Actions()
	}
	type fingerprint struct {
		Kind           Kind                     `json:"kind"`
		Old            *pathspec.Definition     `json:"old,omitempty"`
		New            pathspec.Definition      `json:"new"`
		Listen         string                   `json:"listen,omitempty"`
		Actions        []pathspec.PlannedAction `json:"actions,omitempty"`
		IdempotencyKey string                   `json:"idempotency_key,omitempty"`
	}
	payload := fingerprint{
		Kind: canonical.Kind, Old: canonical.Old, New: canonical.New,
		Listen: canonical.Listen, Actions: canonical.Actions,
		IdempotencyKey: canonical.IdempotencyKey,
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Log appends durable transaction records.
type Log interface {
	Append(Record) error
}

// MemoryLog is an in-memory Log used by tests and by services without a
// configured transaction file. It can inject an append failure at a chosen
// 1-based append position.
type MemoryLog struct {
	mu      sync.Mutex
	records []Record
	failAt  int
}

func NewMemoryLog() *MemoryLog { return &MemoryLog{} }

func (m *MemoryLog) Append(record Record) error {
	if err := record.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAt > 0 && len(m.records)+1 == m.failAt {
		return errors.New("injected route transaction log failure")
	}
	m.records = append(m.records, record)
	return nil
}

// Records returns a copy of all appended records in append order.
func (m *MemoryLog) Records() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.records...)
}

// ReadLog implements the control LogReader interface.
func (m *MemoryLog) ReadLog() ([]Record, bool, error) {
	return m.Records(), false, nil
}

// FailAt makes the append at the given 1-based position fail. Zero disables
// injection.
func (m *MemoryLog) FailAt(position int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failAt = position
}

// FileLog is an append-only, fsynced JSON Lines transaction log with
// owner-only permissions.
type FileLog struct {
	mu   sync.Mutex
	path string
	mode os.FileMode
}

func NewFileLog(path string, mode os.FileMode) (*FileLog, error) {
	if path == "" {
		return nil, errors.New("route transaction log path is required")
	}
	if mode == 0 {
		mode = 0o600
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create route transaction log directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, mode)
	if err != nil {
		return nil, fmt.Errorf("create route transaction log: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return &FileLog{path: path, mode: mode}, nil
}

func (l *FileLog) Path() string { return l.path }

// ReadLog replays the file and reports a torn final tail.
func (l *FileLog) ReadLog() ([]Record, bool, error) { return ReadFile(l.path) }

func (l *FileLog) Append(record Record) error {
	if err := record.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, l.mode)
	if err != nil {
		return fmt.Errorf("open route transaction log: %w", err)
	}
	defer file.Close()
	for len(data) > 0 {
		n, writeErr := file.Write(data)
		if writeErr != nil {
			return fmt.Errorf("append route transaction: %w", writeErr)
		}
		if n == 0 {
			return errors.New("append route transaction made no progress")
		}
		data = data[n:]
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync route transaction log: %w", err)
	}
	return nil
}

// ReadRecords decodes a JSON Lines log. A malformed final fragment (a torn
// write from a crash mid-append) is reported via tornTail instead of failing:
// that record never reached its durable commit point and must be rolled back.
// Corruption in any earlier complete line is an error.
func ReadRecords(reader io.Reader) (records []Record, tornTail bool, err error) {
	buffered := bufio.NewReaderSize(reader, 1<<20)
	lineNumber := 0
	for {
		raw, readErr := buffered.ReadBytes('\n')
		if len(raw) > 0 {
			lineNumber++
			completeLine := bytes.HasSuffix(raw, []byte{'\n'})
			line := bytes.TrimSuffix(raw, []byte{'\n'})
			line = bytes.TrimSuffix(line, []byte{'\r'})
			var record Record
			parseErr := json.Unmarshal(line, &record)
			if parseErr == nil {
				parseErr = record.Validate()
			}
			if parseErr != nil {
				if !completeLine {
					// Partial final write: the crashed process never completed
					// this record, so the last valid fold state decides.
					return records, true, nil
				}
				return nil, false, fmt.Errorf("route transaction log line %d: %w", lineNumber, parseErr)
			}
			records = append(records, record)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, false, readErr
		}
	}
	return records, false, nil
}

// ReadFile reads a transaction log file.
func ReadFile(path string) ([]Record, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("open route transaction log: %w", err)
	}
	defer file.Close()
	return ReadRecords(file)
}

// Decision is the recovery conclusion for one transaction id.
type Decision struct {
	ID       string
	Kind     Kind
	State    State
	Action   string // "continue" (committed), "rollback" (prepared without commit), "settled" (aborted)
	Record   Record
	TornTail bool
}

const (
	ActionContinue = "continue"
	ActionRollback = "rollback"
	ActionSettled  = "settled"
)

// Fold replays records in append order and returns the latest record per
// transaction id in first-seen order.
func Fold(records []Record) []Decision {
	latest := make(map[string]Record)
	order := make([]string, 0)
	for _, record := range records {
		if _, seen := latest[record.ID]; !seen {
			order = append(order, record.ID)
		}
		latest[record.ID] = record
	}
	decisions := make([]Decision, 0, len(order))
	for _, id := range order {
		record := latest[id]
		action := ActionSettled
		switch record.State {
		case StateCommitted:
			action = ActionContinue
		case StatePrepared:
			action = ActionRollback
		case StateAborted:
			action = ActionSettled
		}
		decisions = append(decisions, Decision{ID: id, Kind: record.Kind, State: record.State, Action: action, Record: record})
	}
	return decisions
}

// CommittedSequence returns the payload records of transactions whose latest
// state is committed, in commit order. It is the desired route-operation
// sequence used to reconstruct the route table after a restart.
func CommittedSequence(records []Record) []Record {
	decisions := Fold(records)
	out := make([]Record, 0, len(decisions))
	for _, decision := range decisions {
		if decision.Action == ActionContinue {
			out = append(out, decision.Record)
		}
	}
	return out
}

// SortedLeases returns lease references sorted by message id for stable JSON.
func SortedLeases(leases map[string]uint64) []LeaseRef {
	out := make([]LeaseRef, 0, len(leases))
	for messageID, refs := range leases {
		out = append(out, LeaseRef{MessageID: messageID, Refs: refs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MessageID < out[j].MessageID })
	return out
}
