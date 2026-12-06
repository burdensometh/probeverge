package assembly

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

type EvidenceLeaser interface {
	Pin(pathspec.Identity, string) error
	Unpin(pathspec.Identity, string) error
}

type Limits struct {
	MaxMessages       int           `json:"max_messages"`
	MaxBufferedBytes  int           `json:"max_buffered_bytes"`
	MaxMessageBytes   int           `json:"max_message_bytes"`
	MaxFramesPerMsg   int           `json:"max_frames_per_message"`
	IdleTimeout       time.Duration `json:"idle_timeout"`
	CompletedKeepTime time.Duration `json:"completed_keep_time"`
}

func DefaultLimits() Limits {
	return Limits{MaxMessages: 128, MaxBufferedBytes: 64 << 20, MaxMessageBytes: 16 << 20, MaxFramesPerMsg: 65536, IdleTimeout: 2 * time.Minute, CompletedKeepTime: 10 * time.Minute}
}

func (l Limits) Validate() error {
	if l.MaxMessages <= 0 || l.MaxBufferedBytes <= 0 || l.MaxMessageBytes < 0 || l.MaxFramesPerMsg <= 0 {
		return errors.New("assembly limits must be positive")
	}
	if l.MaxMessageBytes > l.MaxBufferedBytes {
		return errors.New("single-message limit cannot exceed global buffer limit")
	}
	if l.IdleTimeout <= 0 || l.CompletedKeepTime < 0 {
		return errors.New("invalid assembly retention duration")
	}
	return nil
}

type State string

const (
	StateCollecting State = "collecting"
	StateComplete   State = "complete"
	StateRejected   State = "rejected"
	StateReleased   State = "released"
)

type Receipt struct {
	MessageID     string     `json:"message_id"`
	State         State      `json:"state"`
	Code          string     `json:"code"`
	Detail        string     `json:"detail,omitempty"`
	AcceptedRange Interval   `json:"accepted_range"`
	CoveredBytes  int        `json:"covered_bytes"`
	TotalBytes    int        `json:"total_bytes"`
	Missing       []Interval `json:"missing,omitempty"`
	Duplicate     bool       `json:"duplicate"`
	CompletedAt   time.Time  `json:"completed_at,omitempty"`
	MessageDigest string     `json:"message_digest,omitempty"`
}

type MessageView struct {
	MessageID       string            `json:"message_id"`
	State           State             `json:"state"`
	Identity        pathspec.Identity `json:"identity"`
	Total           int               `json:"total"`
	Covered         int               `json:"covered"`
	Missing         []Interval        `json:"missing,omitempty"`
	FrameCount      int               `json:"frame_count"`
	UniqueFrames    int               `json:"unique_frames"`
	Duplicates      int               `json:"duplicates"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	CompletedAt     time.Time         `json:"completed_at,omitempty"`
	MessageDigest   string            `json:"message_digest"`
	PublishedBudget int               `json:"published_budget"`
	LeaseHeld       bool              `json:"lease_held"`
}

// PolicyFunc resolves the fragment policy for one acceptance. It is the
// backward-compatible policy provider used by NewManager.
type PolicyFunc func(pathspec.Identity, int) (fragment.FragmentPolicy, error)

// CommitBinder stamps the exact evidence commit that authorized an accepted
// frame. The control service supplies one backed by its commit index.
type CommitBinder func(pathspec.Identity, fragment.FragmentPolicy) (EvidenceBinding, error)

// Tombstone remembers a message ID whose state has been acknowledged and
// released (cleaned up, or reconstructed from a release event after restart).
// Any later submission for the ID is rejected without allocating pieces,
// buffer bytes or evidence leases.
type Tombstone struct {
	MessageID  string            `json:"message_id"`
	State      State             `json:"state"`
	Identity   pathspec.Identity `json:"identity"`
	Total      int               `json:"total"`
	Covered    int               `json:"covered"`
	Digest     string            `json:"digest,omitempty"`
	AckedAt    time.Time         `json:"acked_at,omitempty"`
	ReleasedAt time.Time         `json:"released_at"`
	Reason     string            `json:"reason,omitempty"`
}

type messageState struct {
	identity        pathspec.Identity
	contract        string
	total           int
	count           int
	digest          string
	publishedBudget int
	overhead        int
	pieces          map[int]fragment.Frame
	intervals       IntervalSet
	duplicates      int
	state           State
	data            []byte
	createdAt       time.Time
	updatedAt       time.Time
	completedAt     time.Time
	ackedAt         time.Time
	leaseHeld       bool
}

type Manager struct {
	mu            sync.Mutex
	limits        Limits
	policy        PolicyFunc
	leaser        EvidenceLeaser
	now           func() time.Time
	log           DurableLog
	resolver      CommitResolver
	binder        CommitBinder
	messages      map[string]*messageState
	tombstones    map[string]Tombstone
	bufferedBytes int
	recovered     bool
}

// Option configures optional durability and commit-verification behavior.
type Option func(*Manager)

// WithDurableLog attaches the append-only assembly event log. When set, every
// accepted unique frame, completion, acknowledgement and release is
// persisted (and fsynced) before the corresponding in-memory transition is
// visible.
func WithDurableLog(log DurableLog) Option {
	return func(m *Manager) { m.log = log }
}

// WithCommitResolver supplies exact-commit resolution for recovery.
func WithCommitResolver(resolver CommitResolver) Option {
	return func(m *Manager) { m.resolver = resolver }
}

// WithCommitBinder stamps the evidence commit used by live accepts.
func WithCommitBinder(binder CommitBinder) Option {
	return func(m *Manager) { m.binder = binder }
}

func NewManager(limits Limits, policy PolicyFunc, leaser EvidenceLeaser, now func() time.Time) (*Manager, error) {
	return NewManagerWithOptions(limits, policy, leaser, now)
}

func NewManagerWithOptions(limits Limits, policy PolicyFunc, leaser EvidenceLeaser, now func() time.Time, opts ...Option) (*Manager, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if policy == nil || leaser == nil {
		return nil, errors.New("assembly manager requires policy provider and evidence leaser")
	}
	if now == nil {
		now = time.Now
	}
	manager := &Manager{
		limits:     limits,
		policy:     policy,
		leaser:     leaser,
		now:        now,
		messages:   make(map[string]*messageState),
		tombstones: make(map[string]Tombstone),
	}
	for _, opt := range opts {
		opt(manager)
	}
	return manager, nil
}

// IsTombstone reports whether the message ID was acknowledged and released.
func (m *Manager) IsTombstone(messageID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.tombstones[messageID]
	return ok
}

// Tombstones returns the retained released-message markers.
func (m *Manager) Tombstones() []Tombstone {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]Tombstone, 0, len(m.tombstones))
	for _, tombstone := range m.tombstones {
		items = append(items, tombstone)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].MessageID < items[j].MessageID })
	return items
}

func (m *Manager) Accept(frame fragment.Frame, identity pathspec.Identity) (Receipt, error) {
	if err := frame.ValidateShape(); err != nil {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "invalid_shape", Detail: err.Error()}, nil
	}
	policy, err := m.policy(identity, frame.Header.PublishedBudget)
	if err != nil {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "policy_unavailable", Detail: err.Error()}, nil
	}
	verdict := policy.Verify(frame)
	if !verdict.Accepted {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: verdict.Code, Detail: verdict.Detail, AcceptedRange: Interval{Start: frame.Header.Offset, End: frame.Header.End}, TotalBytes: frame.Header.Total}, nil
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	messageID := frame.Header.MessageID
	if tombstone, ok := m.tombstones[messageID]; ok {
		// The message was acknowledged and its state released (and the
		// release was durably recorded). Re-submission is answered from the
		// tombstone without creating state, pinning evidence or buffering.
		return Receipt{
			MessageID: messageID, State: StateReleased, Code: "message_released",
			Detail:        "message was acknowledged and released; repeated submission is not buffered",
			AcceptedRange: Interval{Start: frame.Header.Offset, End: frame.Header.End},
			CoveredBytes:  tombstone.Covered, TotalBytes: tombstone.Total,
			MessageDigest: tombstone.Digest, CompletedAt: tombstone.ReleasedAt,
		}, nil
	}
	state, exists := m.messages[messageID]
	if !exists {
		if len(m.messages) >= m.limits.MaxMessages {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "message_limit", Detail: "too many active messages"}, nil
		}
		if frame.Header.Total > m.limits.MaxMessageBytes || frame.Header.Count > m.limits.MaxFramesPerMsg {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "message_too_large", Detail: "declared message exceeds assembly limits"}, nil
		}
		if err := m.leaser.Pin(identity, frame.Header.MessageID); err != nil {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "evidence_lease", Detail: err.Error()}, nil
		}
		state = &messageState{
			identity: identity, contract: frame.Header.Contract, total: frame.Header.Total,
			count: frame.Header.Count, digest: frame.Header.MessageDigest,
			publishedBudget: frame.Header.PublishedBudget, overhead: policy.ProtocolOverhead,
			pieces: make(map[int]fragment.Frame),
			state:  StateCollecting, createdAt: now, updatedAt: now, leaseHeld: true,
		}
		m.messages[frame.Header.MessageID] = state
	}
	if state.state == StateComplete {
		return Receipt{MessageID: frame.Header.MessageID, State: StateComplete, Code: "already_complete", Duplicate: true, CoveredBytes: state.total, TotalBytes: state.total, CompletedAt: state.completedAt, MessageDigest: state.digest}, nil
	}
	if state.state != StateCollecting {
		return Receipt{MessageID: frame.Header.MessageID, State: state.state, Code: "message_not_collecting"}, nil
	}
	if state.identity.Canonical() != identity.Canonical() || state.contract != frame.Header.Contract || state.total != frame.Header.Total || state.count != frame.Header.Count || state.digest != frame.Header.MessageDigest || state.publishedBudget != frame.Header.PublishedBudget {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "contract_mismatch", Detail: "fragment disagrees with existing message contract", TotalBytes: state.total, CoveredBytes: state.intervals.Covered(), Missing: state.intervals.Missing(state.total)}, nil
	}
	interval := Interval{Start: frame.Header.Offset, End: frame.Header.End}
	if existing, ok := state.pieces[frame.Header.Offset]; ok {
		if existing.Header.End == frame.Header.End && existing.Header.PayloadDigest == frame.Header.PayloadDigest {
			state.duplicates++
			state.updatedAt = now
			// A retry of the final frame after a persistence hiccup can reach
			// the duplicate branch while completion was never finalized.
			if state.state == StateCollecting && state.intervals.Complete(state.total) {
				receipt, err := m.finalizeLocked(messageID, state, now, interval)
				if err != nil {
					return Receipt{}, err
				}
				return receipt, nil
			}
			return Receipt{MessageID: messageID, State: StateCollecting, Code: "duplicate", AcceptedRange: interval, CoveredBytes: state.intervals.Covered(), TotalBytes: state.total, Missing: state.intervals.Missing(state.total), Duplicate: true}, nil
		}
		return Receipt{MessageID: messageID, State: StateRejected, Code: "conflicting_duplicate", Detail: "same offset carries different bytes", AcceptedRange: interval, CoveredBytes: state.intervals.Covered(), TotalBytes: state.total}, nil
	}
	insert, err := state.intervals.Insert(interval)
	if err != nil {
		return Receipt{}, err
	}
	if insert.Overlap {
		return Receipt{MessageID: messageID, State: StateRejected, Code: "overlap", Detail: "fragment overlaps accepted byte range", AcceptedRange: interval, CoveredBytes: insert.Covered, TotalBytes: state.total, Missing: state.intervals.Missing(state.total)}, nil
	}
	if m.bufferedBytes+len(frame.Payload) > m.limits.MaxBufferedBytes {
		state.intervals = rebuildIntervals(state.pieces)
		return Receipt{MessageID: messageID, State: StateRejected, Code: "buffer_limit", Detail: "global assembly buffer limit reached", TotalBytes: state.total, CoveredBytes: state.intervals.Covered(), Missing: state.intervals.Missing(state.total)}, nil
	}
	state.pieces[frame.Header.Offset] = cloneFrame(frame)
	m.bufferedBytes += len(frame.Payload)
	state.updatedAt = now
	// Durability gate: the frame (and its exact evidence-commit binding) must
	// be fsynced before the acceptance becomes visible to the caller. On
	// failure roll the in-memory insertion back so memory matches the log.
	if err := m.appendFrameEvent(messageID, state, frame, now, policy); err != nil {
		delete(state.pieces, frame.Header.Offset)
		m.bufferedBytes -= len(frame.Payload)
		state.intervals = rebuildIntervals(state.pieces)
		if len(state.pieces) == 0 {
			// This was the first frame of a brand-new message: discard the
			// empty shell and release the evidence lease taken for it.
			delete(m.messages, messageID)
			if state.leaseHeld {
				_ = m.leaser.Unpin(state.identity, messageID)
			}
		} else {
			state.updatedAt = m.now().UTC()
		}
		return Receipt{}, fmt.Errorf("persist accepted frame: %w", err)
	}
	if !state.intervals.Complete(state.total) {
		return Receipt{MessageID: messageID, State: StateCollecting, Code: "accepted", AcceptedRange: interval, CoveredBytes: state.intervals.Covered(), TotalBytes: state.total, Missing: state.intervals.Missing(state.total)}, nil
	}
	return m.finalizeLocked(messageID, state, now, interval)
}

// appendFrameEvent writes the durable frame event bound to the exact evidence
// commit the live policy was resolved from.
func (m *Manager) appendFrameEvent(messageID string, state *messageState, frame fragment.Frame, now time.Time, policy fragment.FragmentPolicy) error {
	if m.log == nil {
		return nil
	}
	binding := EvidenceBinding{
		Identity:        state.identity,
		PathDigest:      state.identity.Key.Digest(),
		Generation:      state.identity.Generation,
		PublishedBudget: state.publishedBudget,
		RecordUpdatedAt: policy.EvidenceUpdatedAt,
	}
	if m.binder != nil {
		stamped, err := m.binder(state.identity, policy)
		if err != nil {
			return fmt.Errorf("bind evidence commit: %w", err)
		}
		binding = stamped
	}
	cloned := cloneFrame(frame)
	event := DurableEvent{
		Version: DurableVersion, At: now, Op: DurableFrame, MessageID: messageID,
		Identity: state.identity, Contract: state.contract, Total: state.total, Count: state.count,
		Digest: state.digest, Budget: state.publishedBudget, Overhead: state.overhead,
		Binding: &binding, Frame: &cloned,
	}
	return m.log.AppendEvent(event)
}

// finalizeLocked joins the ordered pieces, verifies the full-message digest,
// stores the completed bytes and records the completion event. The caller
// must hold m.mu.
func (m *Manager) finalizeLocked(messageID string, state *messageState, now time.Time, last Interval) (Receipt, error) {
	ordered := make([]fragment.Frame, 0, len(state.pieces))
	for _, item := range state.pieces {
		ordered = append(ordered, item)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Header.Offset < ordered[j].Header.Offset })
	data := make([]byte, 0, state.total)
	for _, item := range ordered {
		data = append(data, item.Payload...)
	}
	if err := fragment.VerifyCompleted(ordered, data); err != nil {
		state.state = StateRejected
		state.updatedAt = now
		return Receipt{MessageID: messageID, State: StateRejected, Code: "completion_invalid", Detail: err.Error(), CoveredBytes: state.intervals.Covered(), TotalBytes: state.total}, nil
	}
	state.data = data
	state.state = StateComplete
	state.completedAt = now
	state.updatedAt = now
	if m.log != nil {
		event := DurableEvent{
			Version: DurableVersion, At: now, Op: DurableComplete, MessageID: messageID,
			Identity: state.identity, Contract: state.contract, Total: state.total, Count: state.count,
			Digest: state.digest, Budget: state.publishedBudget, Overhead: state.overhead,
			CompletedAt: now,
		}
		if err := m.log.AppendEvent(event); err != nil {
			// All frame events are durable and recovery recomputes this same
			// completion; surface the failure so the caller can retry.
			return Receipt{}, fmt.Errorf("persist completion: %w", err)
		}
	}
	return Receipt{MessageID: messageID, State: StateComplete, Code: "complete", AcceptedRange: last, CoveredBytes: state.total, TotalBytes: state.total, CompletedAt: now, MessageDigest: state.digest}, nil
}

func cloneFrame(frame fragment.Frame) fragment.Frame {
	frame.Payload = append([]byte(nil), frame.Payload...)
	return frame
}

func rebuildIntervals(pieces map[int]fragment.Frame) IntervalSet {
	var set IntervalSet
	offsets := make([]int, 0, len(pieces))
	for offset := range pieces {
		offsets = append(offsets, offset)
	}
	sort.Ints(offsets)
	for _, offset := range offsets {
		frame := pieces[offset]
		_, _ = set.Insert(Interval{Start: frame.Header.Offset, End: frame.Header.End})
	}
	return set
}

func (m *Manager) Data(messageID string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok || state.state != StateComplete {
		return nil, false
	}
	return append([]byte(nil), state.data...), true
}

func (m *Manager) View(messageID string) (MessageView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok {
		return MessageView{}, false
	}
	return viewOf(messageID, state), true
}

func (m *Manager) List() []MessageView {
	m.mu.Lock()
	defer m.mu.Unlock()
	views := make([]MessageView, 0, len(m.messages))
	for id, state := range m.messages {
		views = append(views, viewOf(id, state))
	}
	sort.Slice(views, func(i, j int) bool { return views[i].MessageID < views[j].MessageID })
	return views
}

func viewOf(id string, state *messageState) MessageView {
	return MessageView{
		MessageID: id, State: state.state, Identity: state.identity, Total: state.total,
		Covered: state.intervals.Covered(), Missing: state.intervals.Missing(state.total),
		FrameCount: state.count, UniqueFrames: len(state.pieces), Duplicates: state.duplicates,
		CreatedAt: state.createdAt, UpdatedAt: state.updatedAt, CompletedAt: state.completedAt,
		MessageDigest: state.digest, PublishedBudget: state.publishedBudget, LeaseHeld: state.leaseHeld,
	}
}

// Acknowledge releases the evidence lease only after a consumer has observed
// the delivered bytes. The completed receipt remains queryable until cleanup.
// The acknowledgement is durably recorded so a restart keeps the message
// released and repeated submissions cannot re-occupy the buffer. Repeated
// acknowledgement of an already-released ID is idempotent.
func (m *Manager) Acknowledge(messageID string) error {
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok {
		if _, released := m.tombstones[messageID]; released {
			return nil
		}
		return errors.New("message not found")
	}
	if state.state != StateComplete {
		return fmt.Errorf("message is %s, not complete", state.state)
	}
	if !state.leaseHeld {
		// The lease was already released in this process (or reconstructed
		// from the evidence journal during recovery); the durable ack marker
		// is already present in that case.
		state.ackedAt = now
		state.updatedAt = now
		return nil
	}
	if err := m.leaser.Unpin(state.identity, messageID); err != nil {
		return err
	}
	state.leaseHeld = false
	state.ackedAt = now
	state.updatedAt = now
	if m.log != nil {
		event := DurableEvent{
			Version: DurableVersion, At: now, Op: DurableAck, MessageID: messageID,
			Identity: state.identity, Contract: state.contract, Total: state.total,
			Count: state.count, Digest: state.digest, Budget: state.publishedBudget,
			Overhead: state.overhead, AckedAt: now,
		}
		if err := m.log.AppendEvent(event); err != nil {
			return fmt.Errorf("persist acknowledgement: %w", err)
		}
	}
	return nil
}

type CleanupResult struct {
	Removed           []string `json:"removed"`
	ReleasedBytes     int      `json:"released_bytes"`
	ReleasesPersisted int      `json:"releases_persisted,omitempty"`
	Tombstones        int      `json:"tombstones"`
}

// Cleanup evicts idle collecting messages and acknowledged completed messages
// past their keep window. Every eviction first releases any held evidence
// lease and then persists a release tombstone, so a restart never resurrects
// the message or lets a repeated submission re-occupy the buffer.
func (m *Manager) Cleanup() (CleanupResult, error) {
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	result := CleanupResult{Removed: []string{}}
	for id, state := range m.messages {
		remove := false
		reason := ""
		if state.state == StateCollecting && now.Sub(state.updatedAt) >= m.limits.IdleTimeout {
			remove = true
			reason = "idle_timeout"
		}
		if state.state == StateComplete && !state.leaseHeld && now.Sub(state.completedAt) >= m.limits.CompletedKeepTime {
			remove = true
			reason = "completed_keep_time"
		}
		if !remove {
			continue
		}
		if state.leaseHeld {
			if err := m.leaser.Unpin(state.identity, id); err != nil {
				return result, err
			}
			state.leaseHeld = false
		}
		releasedAt := m.now().UTC()
		if m.log != nil {
			event := DurableEvent{
				Version: DurableVersion, At: releasedAt, Op: DurableRelease, MessageID: id,
				Identity: state.identity, Contract: state.contract, Total: state.total,
				Count: state.count, Digest: state.digest, Budget: state.publishedBudget,
				Overhead: state.overhead, ReleasedAt: releasedAt, Reason: reason,
			}
			if err := m.log.AppendEvent(event); err != nil {
				return result, fmt.Errorf("persist release of message %s: %w", id, err)
			}
			result.ReleasesPersisted++
		}
		m.tombstones[id] = Tombstone{
			MessageID: id, State: StateReleased, Identity: state.identity,
			Total: state.total, Covered: state.intervals.Covered(), Digest: state.digest,
			AckedAt: state.ackedAt, ReleasedAt: releasedAt, Reason: reason,
		}
		for _, frame := range state.pieces {
			m.bufferedBytes -= len(frame.Payload)
			result.ReleasedBytes += len(frame.Payload)
		}
		delete(m.messages, id)
		result.Removed = append(result.Removed, id)
	}
	sort.Strings(result.Removed)
	result.Tombstones = len(m.tombstones)
	return result, nil
}
