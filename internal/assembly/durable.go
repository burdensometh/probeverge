package assembly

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

	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

// DurableVersion is the assembly event-log format version.
const DurableVersion = 1

// DurableOp names the state transition recorded in the assembly event log.
type DurableOp string

const (
	// DurableFrame records one newly accepted, unique frame together with the
	// exact evidence commit that authorized it.
	DurableFrame DurableOp = "frame"
	// DurableComplete records verified completion of a message. Frames alone
	// are sufficient to recompute completion, but the marker preserves the
	// original completion timestamp.
	DurableComplete DurableOp = "complete"
	// DurableAck records that the consumer acknowledged the completed result
	// and the evidence lease was released.
	DurableAck DurableOp = "ack"
	// DurableRelease records that the message state was cleaned up and the
	// message ID is now a durable tombstone: later submissions must not
	// re-allocate buffer or leases.
	DurableRelease DurableOp = "release"
)

// DurableEvent is one JSON object appended to the assembly log. The log is the
// receiver's source of truth for restart; every append is fsynced before the
// corresponding in-memory state becomes visible to callers.
type DurableEvent struct {
	Version     int               `json:"version"`
	At          time.Time         `json:"at"`
	Op          DurableOp         `json:"op"`
	MessageID   string            `json:"message_id"`
	Identity    pathspec.Identity `json:"identity"`
	Contract    string            `json:"contract,omitempty"`
	Total       int               `json:"total,omitempty"`
	Count       int               `json:"count,omitempty"`
	Digest      string            `json:"digest,omitempty"`
	Budget      int               `json:"budget,omitempty"`
	Overhead    int               `json:"protocol_overhead,omitempty"`
	Binding     *EvidenceBinding  `json:"evidence_commit,omitempty"`
	Frame       *fragment.Frame   `json:"frame,omitempty"`
	CompletedAt time.Time         `json:"completed_at,omitempty"`
	AckedAt     time.Time         `json:"acked_at,omitempty"`
	ReleasedAt  time.Time         `json:"released_at,omitempty"`
	Reason      string            `json:"reason,omitempty"`
}

// Validate checks an event's shape and the internal agreement between its
// envelope, contract fields and embedded frame/binding.
func (e DurableEvent) Validate() error {
	if e.Version != DurableVersion {
		return fmt.Errorf("unsupported durable event version %d", e.Version)
	}
	if e.At.IsZero() {
		return errors.New("durable event time is required")
	}
	if e.MessageID == "" {
		return errors.New("durable event message id is required")
	}
	if err := e.Identity.Validate(); err != nil {
		return err
	}
	switch e.Op {
	case DurableFrame:
		if e.Frame == nil {
			return errors.New("frame event requires an embedded frame")
		}
		if err := e.Frame.ValidateShape(); err != nil {
			return fmt.Errorf("durable frame: %w", err)
		}
		h := e.Frame.Header
		if h.MessageID != e.MessageID {
			return errors.New("frame message id disagrees with event message id")
		}
		if e.Contract != "" && h.Contract != e.Contract {
			return errors.New("frame contract disagrees with event contract")
		}
		if e.Total != 0 && h.Total != e.Total {
			return errors.New("frame total disagrees with event total")
		}
		if e.Count != 0 && h.Count != e.Count {
			return errors.New("frame count disagrees with event count")
		}
		if e.Digest != "" && h.MessageDigest != e.Digest {
			return errors.New("frame message digest disagrees with event digest")
		}
		if e.Budget != 0 && h.PublishedBudget != e.Budget {
			return errors.New("frame budget disagrees with event budget")
		}
		if h.PathDigest != e.Identity.Key.Digest() || h.Generation != e.Identity.Generation {
			return errors.New("frame path identity disagrees with event identity")
		}
		if e.Binding == nil {
			return errors.New("frame event requires an evidence commit binding")
		}
		if err := e.Binding.Validate(); err != nil {
			return fmt.Errorf("evidence binding: %w", err)
		}
		if e.Binding.PathDigest != h.PathDigest ||
			e.Binding.Generation != h.Generation ||
			e.Binding.PublishedBudget != h.PublishedBudget {
			return errors.New("evidence binding disagrees with the accepted frame")
		}
	case DurableComplete:
		if e.CompletedAt.IsZero() {
			return errors.New("complete event requires completed_at")
		}
		if e.Digest == "" {
			return errors.New("complete event requires message digest")
		}
	case DurableAck:
		if e.AckedAt.IsZero() {
			return errors.New("ack event requires acked_at")
		}
	case DurableRelease:
		if e.ReleasedAt.IsZero() {
			return errors.New("release event requires released_at")
		}
	default:
		return fmt.Errorf("unknown durable operation %q", e.Op)
	}
	return nil
}

// DurableLog appends one durable event. Implementations must persist and sync
// before returning nil.
type DurableLog interface {
	AppendEvent(event DurableEvent) error
}

// FileDurableLog is an append-only, owner-only JSON-lines event log with
// per-append fsync, matching the evidence journal's durability contract.
type FileDurableLog struct {
	mu   sync.Mutex
	path string
	mode os.FileMode
}

func NewFileDurableLog(path string) (*FileDurableLog, error) {
	if path == "" {
		return nil, errors.New("assembly durable log path is required")
	}
	mode := os.FileMode(0o600)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create assembly log directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, mode)
	if err != nil {
		return nil, fmt.Errorf("create assembly log: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return &FileDurableLog{path: path, mode: mode}, nil
}

func (l *FileDurableLog) Path() string { return l.path }

func (l *FileDurableLog) AppendEvent(event DurableEvent) error {
	if err := event.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, l.mode)
	if err != nil {
		return fmt.Errorf("open assembly log: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("append assembly log: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync assembly log: %w", err)
	}
	return nil
}

// ReadDurableEvents decodes every event line. Corrupt or invalid lines are
// returned as errors so recovery fails closed instead of silently dropping
// received ranges.
func ReadDurableEvents(reader io.Reader) ([]DurableEvent, error) {
	scanner := bufio.NewScanner(reader)
	buffer := make([]byte, 64*1024)
	scanner.Buffer(buffer, 4*1024*1024)
	var events []DurableEvent
	line := 0
	for scanner.Scan() {
		line++
		var event DurableEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return nil, fmt.Errorf("assembly log line %d: %w", line, err)
		}
		if err := event.Validate(); err != nil {
			return nil, fmt.Errorf("assembly log line %d: %w", line, err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// ReadDurableEventsFile loads the assembly log. A missing file means no
// receiver state was ever persisted and yields an empty event set.
func ReadDurableEventsFile(path string) ([]DurableEvent, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()
	return ReadDurableEvents(file)
}

// MemoryDurableLog is an in-memory DurableLog for tests and embedded use.
type MemoryDurableLog struct {
	mu     sync.Mutex
	events []DurableEvent
	failAt int
}

func NewMemoryDurableLog() *MemoryDurableLog { return &MemoryDurableLog{} }

func (l *MemoryDurableLog) AppendEvent(event DurableEvent) error {
	if err := event.Validate(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failAt > 0 && len(l.events)+1 == l.failAt {
		return errors.New("injected assembly log failure")
	}
	l.events = append(l.events, event)
	return nil
}

func (l *MemoryDurableLog) Events() []DurableEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]DurableEvent(nil), l.events...)
}

func (l *MemoryDurableLog) FailAt(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failAt = n
}
