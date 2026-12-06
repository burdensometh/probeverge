package assembly

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

// RevokeReason is the machine-readable cause of a terminal revocation. Callers
// may supply their own non-empty code; the constants below cover the product's
// standard cancellation vocabulary. The reason is stored with the verdict so
// delivered and revoked outcomes can be queried separately with their causes.
type RevokeReason string

const (
	// RevokeReasonUpperCancelled is the case this feature exists for: the upper
	// layer cancelled the receiver after (or while) the message reassembled.
	RevokeReasonUpperCancelled RevokeReason = "upper_layer_cancelled"
	RevokeReasonUpperCanceled  RevokeReason = "upper_layer_canceled"
	RevokeReasonConsumerGone   RevokeReason = "consumer_gone"
	RevokeReasonCancelled      RevokeReason = "cancelled"
	RevokeReasonCanceled       RevokeReason = "canceled"
	RevokeReasonAborted        RevokeReason = "aborted"
	RevokeReasonManual         RevokeReason = "manual_revoke"
	RevokeReasonTimeout        RevokeReason = "revoke_timeout"
)

// DefaultRevokeReason is used when a revocation request carries no reason.
const DefaultRevokeReason RevokeReason = RevokeReasonUpperCancelled

// Revocation is the immutable terminal record for an abandoned message. It is
// attributed to the exact original evidence the message was accepted under:
// the path identity (including generation), contract, declared total, full
// message digest and published budget.
type Revocation struct {
	Reason    string            `json:"reason"`
	Detail    string            `json:"detail,omitempty"`
	RevokedBy string            `json:"revoked_by,omitempty"`
	RevokedAt time.Time         `json:"revoked_at"`
	Identity  pathspec.Identity `json:"identity"`
	Contract  string            `json:"contract"`
	Total     int               `json:"total"`
	Digest    string            `json:"message_digest"`
	Budget    int               `json:"published_budget"`
}

// RevokeRequest names the message and the cause, and optionally guards the
// transition against the original evidence attribution. When an attribution
// field is supplied it must match the message's recorded evidence; a mismatch
// is rejected and the message keeps its prior state.
type RevokeRequest struct {
	MessageID     string             `json:"message_id"`
	Reason        string             `json:"reason"`
	Detail        string             `json:"detail,omitempty"`
	RevokedBy     string             `json:"revoked_by,omitempty"`
	Identity      *pathspec.Identity `json:"identity,omitempty"`
	Generation    uint64             `json:"generation,omitempty"`
	MessageDigest string             `json:"message_digest,omitempty"`
	Budget        int                `json:"published_budget,omitempty"`
}

// Outcome is the coarse, separately queryable terminal outcome class.
type Outcome string

const (
	// OutcomeDelivered marks messages that reached verified completion.
	OutcomeDelivered Outcome = "delivered"
	// OutcomeRevoked marks messages that received the terminal revocation.
	OutcomeRevoked Outcome = "revoked"
)

// MessageQuery selects messages for the separate delivered/revoked queries.
type MessageQuery struct {
	State    State              // optional exact state filter
	Outcome  Outcome            // optional delivered|revoked shortcut
	Reason   string             // optional exact revocation reason
	Identity *pathspec.Identity // optional original-evidence identity filter
	Limit    int                // optional maximum number of views (<=0 unlimited)
}

// Revoke marks messageID as permanently revoked with the given reason. It is
// the house-style terminal action (mirroring Acknowledge): it returns an error
// only when the message is unknown or the attribution guard fails. Repeated
// revocations are idempotent and preserve the first verdict and reason; a
// revocation can never turn into completion or success. When no reason is
// supplied the standard upper-layer-cancelled reason is used.
//
// The path evidence lease is intentionally not released here: the revoked
// tombstone still belongs to the original evidence and late retries may arrive.
// The lease is released by Cleanup together with the expired tombstone.
func (m *Manager) Revoke(messageID string, reasons ...string) error {
	reason := string(DefaultRevokeReason)
	if len(reasons) > 0 && strings.TrimSpace(reasons[0]) != "" {
		reason = reasons[0]
	}
	_, err := m.RevokeRequest(RevokeRequest{MessageID: messageID, Reason: reason})
	return err
}

// RevokeMessage is the zero-reason alias for Revoke using the standard
// upper-layer-cancelled cause.
func (m *Manager) RevokeMessage(messageID string) error {
	return m.Revoke(messageID, string(DefaultRevokeReason))
}

// RevokeWithDetail is Revoke with an additional human-readable explanation.
func (m *Manager) RevokeWithDetail(messageID string, reason, detail string) error {
	_, err := m.RevokeRequest(RevokeRequest{MessageID: messageID, Reason: reason, Detail: detail})
	return err
}

// RevokeView performs the revocation and returns the resulting view.
func (m *Manager) RevokeView(messageID string, reason string) (MessageView, error) {
	return m.RevokeRequest(RevokeRequest{MessageID: messageID, Reason: reason})
}

// RevokeReceipt performs the revocation and returns the terminal receipt that
// Accept would produce for a retried frame of the same message.
func (m *Manager) RevokeReceipt(messageID string, reason string) (Receipt, error) {
	view, err := m.RevokeRequest(RevokeRequest{MessageID: messageID, Reason: reason})
	if err != nil {
		return Receipt{}, err
	}
	return Receipt{
		MessageID: view.MessageID, State: StateRevoked, Code: CodeMessageRevoked,
		Detail:       fmt.Sprintf("message revoked: %s", view.RevokeReason),
		CoveredBytes: view.Covered, TotalBytes: view.Total, Missing: view.Missing,
		CompletedAt: view.CompletedAt, MessageDigest: view.MessageDigest,
		RevokeReason:     view.RevokeReason,
		RevocationReason: view.RevocationReason,
		Reason:           view.Reason,
		RevokedAt:        view.RevokedAt,
		CancelReason:     view.CancelReason, CancelledAt: view.CancelledAt,
	}, nil
}

// Cancel is the cancellation-vocabulary alias for Revoke. With no reason it
// uses the standard upper-layer-cancelled cause; an optional reason overrides
// it.
func (m *Manager) Cancel(messageID string, reasons ...string) error {
	if len(reasons) > 0 {
		return m.Revoke(messageID, reasons[0])
	}
	return m.Revoke(messageID, string(DefaultRevokeReason))
}

// CancelWithReason is the cancellation-vocabulary alias for Revoke.
func (m *Manager) CancelWithReason(messageID, reason string) error {
	return m.Revoke(messageID, reason)
}

// Abort is another vocabulary alias for Revoke.
func (m *Manager) Abort(messageID, reason string) error {
	return m.Revoke(messageID, reason)
}

// RevokeRequest applies a fully specified revocation request and returns the
// resulting message view. It is safe for concurrent use.
func (m *Manager) RevokeRequest(request RevokeRequest) (MessageView, error) {
	request.MessageID = strings.TrimSpace(request.MessageID)
	if request.MessageID == "" {
		return MessageView{}, errors.New("message id is required")
	}
	reason := strings.TrimSpace(request.Reason)
	if reason == "" {
		reason = string(DefaultRevokeReason)
	}
	if len(reason) > 128 {
		return MessageView{}, errors.New("revocation reason must be at most 128 characters")
	}
	now := m.now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[request.MessageID]
	if !ok {
		return MessageView{}, fmt.Errorf("%w: %s", ErrMessageNotFound, request.MessageID)
	}
	if err := checkRevokeAttribution(state, request); err != nil {
		return MessageView{}, err
	}
	if state.state == StateRevoked {
		// Idempotent duplicate revocation: the first terminal verdict (and
		// its reason/attribution) is immutable. Never re-open or re-complete.
		return viewOf(request.MessageID, state), nil
	}
	state.revocation = &Revocation{
		Reason:    reason,
		Detail:    strings.TrimSpace(request.Detail),
		RevokedBy: strings.TrimSpace(request.RevokedBy),
		RevokedAt: now,
		Identity:  state.identity,
		Contract:  state.contract,
		Total:     state.total,
		Digest:    state.digest,
		Budget:    state.publishedBudget,
	}
	state.state = StateRevoked
	state.updatedAt = now
	return viewOf(request.MessageID, state), nil
}

func checkRevokeAttribution(state *messageState, request RevokeRequest) error {
	if request.Identity != nil {
		if err := request.Identity.Validate(); err != nil {
			return fmt.Errorf("revocation attribution identity invalid: %w", err)
		}
		if request.Identity.Canonical() != state.identity.Canonical() {
			return fmt.Errorf("revocation attribution mismatch: evidence belongs to %s but revocation names %s",
				state.identity.Canonical(), request.Identity.Canonical())
		}
	}
	if request.Generation != 0 && request.Generation != state.identity.Generation {
		return fmt.Errorf("revocation generation mismatch: original evidence generation %d, request %d",
			state.identity.Generation, request.Generation)
	}
	if request.MessageDigest != "" && request.MessageDigest != state.digest {
		return errors.New("revocation message digest does not match the original evidence digest")
	}
	if request.Budget != 0 && request.Budget != state.publishedBudget {
		return fmt.Errorf("revocation budget mismatch: original published budget %d, request %d",
			state.publishedBudget, request.Budget)
	}
	return nil
}

// RevocationOf returns the immutable revocation record for a message.
func (m *Manager) RevocationOf(messageID string) (Revocation, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[messageID]
	if !ok || state.revocation == nil {
		return Revocation{}, false
	}
	return *state.revocation, true
}

// Delivered returns all messages that reached verified completion, ordered by
// message id. This is the successful outcome query, kept separate from the
// revoked outcome. LeaseHeld on each view tells whether the consumer has
// already acknowledged (released the evidence lease).
func (m *Manager) Delivered() []MessageView {
	return m.QueryMessages(MessageQuery{Outcome: OutcomeDelivered})
}

// Revoked returns all terminal revocation tombstones with their reasons,
// ordered by message id.
func (m *Manager) Revoked() []MessageView {
	return m.QueryMessages(MessageQuery{Outcome: OutcomeRevoked})
}

// QueryMessages returns views matching the query, ordered by message id.
func (m *Manager) QueryMessages(query MessageQuery) []MessageView {
	m.mu.Lock()
	defer m.mu.Unlock()
	views := make([]MessageView, 0, len(m.messages))
	for id, state := range m.messages {
		view := viewOf(id, state)
		if query.State != "" && view.State != query.State {
			continue
		}
		switch query.Outcome {
		case OutcomeDelivered:
			if view.State != StateComplete {
				continue
			}
		case OutcomeRevoked:
			if view.State != StateRevoked {
				continue
			}
		case "":
		default:
			// Unknown outcome filter matches nothing rather than leaking.
			continue
		}
		if query.Reason != "" && view.RevokeReason != query.Reason {
			continue
		}
		if query.Identity != nil && view.Identity.Canonical() != query.Identity.Canonical() {
			continue
		}
		views = append(views, view)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].MessageID < views[j].MessageID })
	if query.Limit > 0 && len(views) > query.Limit {
		views = views[:query.Limit]
	}
	return views
}

// revokedTombstoneReceipt returns the terminal revoked receipt for a frame
// whose message id is a retained revocation tombstone. It performs no policy or
// evidence lookup so the verdict is stable across retries and route changes.
func (m *Manager) revokedTombstoneReceipt(frame fragment.Frame) (Receipt, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.messages[frame.Header.MessageID]
	if !ok || state.state != StateRevoked {
		return Receipt{}, false
	}
	return revokedReceiptLocked(frame.Header.MessageID, state, frame), true
}

// revokedReceiptLocked builds the stable terminal receipt for a revoked
// message. Callers must hold m.mu (or be the single caller within Accept).
func revokedReceiptLocked(messageID string, state *messageState, frame fragment.Frame) Receipt {
	reason := ""
	revokedAt := time.Time{}
	if state.revocation != nil {
		reason = state.revocation.Reason
		revokedAt = state.revocation.RevokedAt
	}
	receipt := Receipt{
		MessageID:        messageID,
		State:            StateRevoked,
		Code:             CodeMessageRevoked,
		Detail:           fmt.Sprintf("message %q is revoked: %s", messageID, reason),
		CoveredBytes:     state.intervals.Covered(),
		TotalBytes:       state.total,
		Missing:          state.intervals.Missing(state.total),
		CompletedAt:      state.completedAt,
		MessageDigest:    state.digest,
		RevokeReason:     reason,
		RevocationReason: reason,
		Reason:           reason,
		RevokedAt:        revokedAt,
		CancelReason:     reason,
		CancelledAt:      revokedAt,
	}
	if frame.Header.MessageID == messageID {
		interval := Interval{Start: frame.Header.Offset, End: frame.Header.End}
		receipt.AcceptedRange = interval
		if existing, ok := state.pieces[frame.Header.Offset]; ok &&
			existing.Header.End == frame.Header.End && existing.Header.PayloadDigest == frame.Header.PayloadDigest {
			receipt.Duplicate = true
		}
	}
	return receipt
}

// RevokeReasonCounts summarizes revocation causes for stats/audit.
func (m *Manager) RevokeReasonCounts() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	counts := make(map[string]int)
	for _, state := range m.messages {
		if state.state == StateRevoked && state.revocation != nil {
			counts[state.revocation.Reason]++
		}
	}
	return counts
}
