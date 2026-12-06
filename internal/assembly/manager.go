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
	Contract        string            `json:"contract"`
	Total           int               `json:"total"`
	Covered         int               `json:"covered"`
	CoveredRanges   []Interval        `json:"covered_ranges,omitempty"`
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

type messageState struct {
	identity        pathspec.Identity
	contract        string
	total           int
	count           int
	digest          string
	publishedBudget int
	pieces          map[int]fragment.Frame
	intervals       IntervalSet
	duplicates      int
	state           State
	data            []byte
	createdAt       time.Time
	updatedAt       time.Time
	completedAt     time.Time
	leaseHeld       bool
}

type Manager struct {
	mu            sync.Mutex
	limits        Limits
	policy        func(pathspec.Identity, int, bool) (fragment.FragmentPolicy, error)
	leaser        EvidenceLeaser
	now           func() time.Time
	messages      map[string]*messageState
	bufferedBytes int
}

// NewManager wires the assembly limits to a policy provider and evidence
// leaser. The policy callback receives resumed=true when the frame belongs to
// a message that is already collecting: such a frame keeps its original
// contract and must not be re-checked against a newer publication.
func NewManager(limits Limits, policy func(pathspec.Identity, int, bool) (fragment.FragmentPolicy, error), leaser EvidenceLeaser, now func() time.Time) (*Manager, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if policy == nil || leaser == nil {
		return nil, errors.New("assembly manager requires policy provider and evidence leaser")
	}
	if now == nil {
		now = time.Now
	}
	return &Manager{limits: limits, policy: policy, leaser: leaser, now: now, messages: make(map[string]*messageState)}, nil
}

func (m *Manager) Accept(frame fragment.Frame, identity pathspec.Identity) (Receipt, error) {
	if err := frame.ValidateShape(); err != nil {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "invalid_shape", Detail: err.Error()}, nil
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	state, exists := m.messages[frame.Header.MessageID]
	// An accepted message keeps the published budget it started with. Only a
	// new message must prove that its frames follow the value published now.
	if exists {
		if state.state == StateComplete {
			return Receipt{MessageID: frame.Header.MessageID, State: StateComplete, Code: "already_complete", Duplicate: true, CoveredBytes: state.total, TotalBytes: state.total, CompletedAt: state.completedAt, MessageDigest: state.digest}, nil
		}
		if state.state != StateCollecting {
			return Receipt{MessageID: frame.Header.MessageID, State: state.state, Code: "message_not_collecting"}, nil
		}
		if state.identity.Canonical() != identity.Canonical() || state.contract != frame.Header.Contract || state.total != frame.Header.Total || state.count != frame.Header.Count || state.digest != frame.Header.MessageDigest || state.publishedBudget != frame.Header.PublishedBudget {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "contract_mismatch", Detail: "fragment disagrees with existing message contract", TotalBytes: state.total, CoveredBytes: state.intervals.Covered(), Missing: state.intervals.Missing(state.total)}, nil
		}
		policy, err := m.policy(identity, state.publishedBudget, true)
		if err != nil {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "policy_unavailable", Detail: err.Error()}, nil
		}
		// The message already started under this budget; a fresh publication
		// applies only to new messages, never to its resumed fragments.
		verdict := policy.VerifyResumed(frame)
		if !verdict.Accepted {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: verdict.Code, Detail: verdict.Detail, AcceptedRange: Interval{Start: frame.Header.Offset, End: frame.Header.End}, TotalBytes: frame.Header.Total}, nil
		}
	} else {
		policy, err := m.policy(identity, frame.Header.PublishedBudget, false)
		if err != nil {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "policy_unavailable", Detail: err.Error()}, nil
		}
		verdict := policy.Verify(frame)
		if !verdict.Accepted {
			return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: verdict.Code, Detail: verdict.Detail, AcceptedRange: Interval{Start: frame.Header.Offset, End: frame.Header.End}, TotalBytes: frame.Header.Total}, nil
		}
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
			publishedBudget: frame.Header.PublishedBudget, pieces: make(map[int]fragment.Frame),
			state: StateCollecting, createdAt: now, updatedAt: now, leaseHeld: true,
		}
		m.messages[frame.Header.MessageID] = state
	}
	interval := Interval{Start: frame.Header.Offset, End: frame.Header.End}
	if existing, ok := state.pieces[frame.Header.Offset]; ok {
		if existing.Header.End == frame.Header.End && existing.Header.PayloadDigest == frame.Header.PayloadDigest {
			state.duplicates++
			state.updatedAt = now
			return Receipt{MessageID: frame.Header.MessageID, State: StateCollecting, Code: "duplicate", AcceptedRange: interval, CoveredBytes: state.intervals.Covered(), TotalBytes: state.total, Missing: state.intervals.Missing(state.total), Duplicate: true}, nil
		}
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "conflicting_duplicate", Detail: "same offset carries different bytes", AcceptedRange: interval, CoveredBytes: state.intervals.Covered(), TotalBytes: state.total}, nil
	}
	insert, err := state.intervals.Insert(interval)
	if err != nil {
		return Receipt{}, err
	}
	if insert.Overlap {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "overlap", Detail: "fragment overlaps accepted byte range", AcceptedRange: interval, CoveredBytes: insert.Covered, TotalBytes: state.total, Missing: state.intervals.Missing(state.total)}, nil
	}
	if m.bufferedBytes+len(frame.Payload) > m.limits.MaxBufferedBytes {
		state.intervals = rebuildIntervals(state.pieces)
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "buffer_limit", Detail: "global assembly buffer limit reached", TotalBytes: state.total, CoveredBytes: state.intervals.Covered(), Missing: state.intervals.Missing(state.total)}, nil
	}
	state.pieces[frame.Header.Offset] = cloneFrame(frame)
	m.bufferedBytes += len(frame.Payload)
	state.updatedAt = now
	if !state.intervals.Complete(state.total) {
		return Receipt{MessageID: frame.Header.MessageID, State: StateCollecting, Code: "accepted", AcceptedRange: interval, CoveredBytes: state.intervals.Covered(), TotalBytes: state.total, Missing: state.intervals.Missing(state.total)}, nil
	}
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
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "completion_invalid", Detail: err.Error(), CoveredBytes: state.intervals.Covered(), TotalBytes: state.total}, nil
	}
	state.data = data
	state.state = StateComplete
	state.completedAt = now
	state.updatedAt = now
	return Receipt{MessageID: frame.Header.MessageID, State: StateComplete, Code: "complete", AcceptedRange: interval, CoveredBytes: state.total, TotalBytes: state.total, CompletedAt: now, MessageDigest: state.digest}, nil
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

// Contract describes the message contract that an assembler already accepted.
// A retry of that message must keep this contract instead of adopting a newer
// published datagram value.
type Contract struct {
	MessageID       string            `json:"message_id"`
	Identity        pathspec.Identity `json:"identity"`
	Contract        string            `json:"contract"`
	Total           int               `json:"total"`
	Count           int               `json:"count"`
	Digest          string            `json:"message_digest"`
	PublishedBudget int               `json:"published_budget"`
	State           State             `json:"state"`
}

func (m *Manager) Contract(messageID string) (Contract, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok || state.state == StateRejected || state.state == StateReleased {
		return Contract{}, false
	}
	return Contract{
		MessageID: messageID, Identity: state.identity, Contract: state.contract,
		Total: state.total, Count: state.count, Digest: state.digest,
		PublishedBudget: state.publishedBudget, State: state.state,
	}, true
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
		MessageID: id, State: state.state, Identity: state.identity, Contract: state.contract, Total: state.total,
		Covered: state.intervals.Covered(), CoveredRanges: state.intervals.Items(), Missing: state.intervals.Missing(state.total),
		FrameCount: state.count, UniqueFrames: len(state.pieces), Duplicates: state.duplicates,
		CreatedAt: state.createdAt, UpdatedAt: state.updatedAt, CompletedAt: state.completedAt,
		MessageDigest: state.digest, PublishedBudget: state.publishedBudget, LeaseHeld: state.leaseHeld,
	}
}

// Acknowledge releases the evidence lease only after a consumer has observed
// the delivered bytes. The completed receipt remains queryable until cleanup.
func (m *Manager) Acknowledge(messageID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok {
		return errors.New("message not found")
	}
	if state.state != StateComplete {
		return fmt.Errorf("message is %s, not complete", state.state)
	}
	if !state.leaseHeld {
		return nil
	}
	if err := m.leaser.Unpin(state.identity, messageID); err != nil {
		return err
	}
	state.leaseHeld = false
	state.updatedAt = m.now().UTC()
	return nil
}

type CleanupResult struct {
	Removed       []string `json:"removed"`
	ReleasedBytes int      `json:"released_bytes"`
}

func (m *Manager) Cleanup() (CleanupResult, error) {
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	var result CleanupResult
	for id, state := range m.messages {
		remove := false
		if state.state == StateCollecting && now.Sub(state.updatedAt) >= m.limits.IdleTimeout {
			remove = true
		}
		if state.state == StateComplete && !state.leaseHeld && now.Sub(state.completedAt) >= m.limits.CompletedKeepTime {
			remove = true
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
		for _, frame := range state.pieces {
			m.bufferedBytes -= len(frame.Payload)
			result.ReleasedBytes += len(frame.Payload)
		}
		delete(m.messages, id)
		result.Removed = append(result.Removed, id)
	}
	sort.Strings(result.Removed)
	return result, nil
}
