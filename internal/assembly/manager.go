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
	// RevokedKeepTime is how long a terminal revocation tombstone (with its
	// original-evidence attribution and path lease) is retained. The lease is
	// released only when the tombstone is purged after this window, so late
	// retries keep receiving the revoked verdict instead of re-declaring the
	// message.
	RevokedKeepTime time.Duration `json:"revoked_keep_time"`
}

func DefaultLimits() Limits {
	return Limits{MaxMessages: 128, MaxBufferedBytes: 64 << 20, MaxMessageBytes: 16 << 20, MaxFramesPerMsg: 65536, IdleTimeout: 2 * time.Minute, CompletedKeepTime: 10 * time.Minute, RevokedKeepTime: 10 * time.Minute}
}

func (l Limits) Validate() error {
	if l.MaxMessages <= 0 || l.MaxBufferedBytes <= 0 || l.MaxMessageBytes < 0 || l.MaxFramesPerMsg <= 0 {
		return errors.New("assembly limits must be positive")
	}
	if l.MaxMessageBytes > l.MaxBufferedBytes {
		return errors.New("single-message limit cannot exceed global buffer limit")
	}
	if l.IdleTimeout <= 0 || l.CompletedKeepTime < 0 || l.RevokedKeepTime < 0 {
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
	// StateRevoked is the immutable terminal verdict for a message the receiver
	// abandoned (for example because the upper layer cancelled after
	// reassembly). It is attributed to the message's original path evidence and
	// can never transition back to complete.
	StateRevoked State = "revoked"
	// StateCanceled is a spelling alias for StateRevoked so callers using the
	// cancellation vocabulary observe the same terminal state value.
	StateCanceled  State = StateRevoked
	StateCancelled State = StateRevoked
)

// ErrMessageNotFound is returned when a terminal action names an unknown id.
var ErrMessageNotFound = errors.New("message not found")

// Receipt codes returned for terminal revocation handling.
const CodeMessageRevoked = "message_revoked"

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
	// Revocation terminal attribution. Populated when State is StateRevoked so
	// retries and duplicate requests carry the same reason as the verdict.
	RevokeReason     string    `json:"revoke_reason,omitempty"`
	RevocationReason string    `json:"revocation_reason,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	RevokedAt        time.Time `json:"revoked_at,omitempty"`
	// CancelReason is a spelling alias of RevokeReason for cancellation-style
	// clients and HTTP consumers.
	CancelReason string    `json:"cancel_reason,omitempty"`
	CancelledAt  time.Time `json:"cancelled_at,omitempty"`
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
	// Revocation outcome. The revoked fields are the canonical record; the
	// cancel/cancelled and reason aliases are identical projections for
	// callers using other vocabularies.
	Revoked          bool      `json:"revoked"`
	RevokeReason     string    `json:"revoke_reason,omitempty"`
	RevocationReason string    `json:"revocation_reason,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	RevokeDetail     string    `json:"revoke_detail,omitempty"`
	RevokedBy        string    `json:"revoked_by,omitempty"`
	RevokedAt        time.Time `json:"revoked_at,omitempty"`
	CancelReason     string    `json:"cancel_reason,omitempty"`
	CancelDetail     string    `json:"cancel_detail,omitempty"`
	CancelledBy      string    `json:"cancelled_by,omitempty"`
	CancelledAt      time.Time `json:"cancelled_at,omitempty"`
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
	revocation      *Revocation
}

type Manager struct {
	mu            sync.Mutex
	limits        Limits
	policy        func(pathspec.Identity, int) (fragment.FragmentPolicy, error)
	leaser        EvidenceLeaser
	now           func() time.Time
	messages      map[string]*messageState
	bufferedBytes int
}

func NewManager(limits Limits, policy func(pathspec.Identity, int) (fragment.FragmentPolicy, error), leaser EvidenceLeaser, now func() time.Time) (*Manager, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if policy == nil || leaser == nil {
		return nil, errors.New("assembly manager requires policy provider and evidence leaser")
	}
	if now == nil {
		now = time.Now
	}
	if limits.RevokedKeepTime == 0 {
		// When a caller configures only the completed retention, revoked
		// tombstones inherit it; otherwise use the product default.
		if limits.CompletedKeepTime > 0 {
			limits.RevokedKeepTime = limits.CompletedKeepTime
		} else {
			limits.RevokedKeepTime = DefaultLimits().RevokedKeepTime
		}
	}
	return &Manager{limits: limits, policy: policy, leaser: leaser, now: now, messages: make(map[string]*messageState)}, nil
}

func (m *Manager) Accept(frame fragment.Frame, identity pathspec.Identity) (Receipt, error) {
	if err := frame.ValidateShape(); err != nil {
		return Receipt{MessageID: frame.Header.MessageID, State: StateRejected, Code: "invalid_shape", Detail: err.Error()}, nil
	}
	// A revoked message is a terminal tombstone owned by this manager. Answer
	// every later frame for its id with the revoked verdict before consulting
	// the evidence policy: network retries must never re-declare the message,
	// even after its path evidence became unavailable.
	if receipt, ok := m.revokedTombstoneReceipt(frame); ok {
		return receipt, nil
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
	state, exists := m.messages[frame.Header.MessageID]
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
			publishedBudget: frame.Header.PublishedBudget, pieces: make(map[int]fragment.Frame),
			state: StateCollecting, createdAt: now, updatedAt: now, leaseHeld: true,
		}
		m.messages[frame.Header.MessageID] = state
	}
	if state.state == StateRevoked {
		return revokedReceiptLocked(frame.Header.MessageID, state, frame), nil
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
	view := MessageView{
		MessageID: id, State: state.state, Identity: state.identity, Total: state.total,
		Covered: state.intervals.Covered(), Missing: state.intervals.Missing(state.total),
		FrameCount: state.count, UniqueFrames: len(state.pieces), Duplicates: state.duplicates,
		CreatedAt: state.createdAt, UpdatedAt: state.updatedAt, CompletedAt: state.completedAt,
		MessageDigest: state.digest, PublishedBudget: state.publishedBudget, LeaseHeld: state.leaseHeld,
	}
	if state.revocation != nil {
		rev := state.revocation
		view.Revoked = true
		view.RevokeReason = rev.Reason
		view.RevocationReason = rev.Reason
		view.Reason = rev.Reason
		view.RevokeDetail = rev.Detail
		view.RevokedBy = rev.RevokedBy
		view.RevokedAt = rev.RevokedAt
		// Cancellation-spelling aliases keep JSON and Go callers on either
		// vocabulary observing the same terminal attribution.
		view.CancelReason = rev.Reason
		view.CancelDetail = rev.Detail
		view.CancelledBy = rev.RevokedBy
		view.CancelledAt = rev.RevokedAt
	}
	return view
}

// Acknowledge releases the evidence lease only after a consumer has observed
// the delivered bytes. The completed receipt remains queryable until cleanup.
// A revoked message can never be acknowledged into success: the transition is
// rejected and the revocation (and its lease) are left untouched.
func (m *Manager) Acknowledge(messageID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrMessageNotFound, messageID)
	}
	if state.state == StateRevoked {
		return fmt.Errorf("message %s is revoked (%s), not delivered", messageID, state.revocation.Reason)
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
		// A revoked tombstone is retained (with its attribution and lease)
		// until RevokedKeepTime elapses. Only then is the old message evidence
		// considered unused: the record and its path lease are removed together,
		// so no retained verdict still pins the evidence and no late retry can
		// observe a stale lease.
		if state.state == StateRevoked {
			revokedAt := state.updatedAt
			if state.revocation != nil {
				revokedAt = state.revocation.RevokedAt
			}
			if now.Sub(revokedAt) >= m.limits.RevokedKeepTime {
				remove = true
			}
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
