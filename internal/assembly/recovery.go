package assembly

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

// RecoveryReport summarizes a restart replay of the durable assembly log.
type RecoveryReport struct {
	Events         int `json:"events"`
	Messages       int `json:"messages"`
	RestoredFrames int `json:"restored_frames"`
	Collecting     int `json:"collecting"`
	Complete       int `json:"complete"`
	Acked          int `json:"acked"`
	Tombstones     int `json:"tombstones"`
	BufferedBytes  int `json:"buffered_bytes"`
}

// Recover replays durable events into a fresh Manager. Every frame is re-read
// through a policy built from the EXACT evidence commit its binding names; the
// current path record is never consulted. A missing or mismatched original
// commit aborts recovery with *RecoveryBlockedError and leaves the manager
// without restored state.
func (m *Manager) Recover(events []DurableEvent, resolver CommitResolver) (RecoveryReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var report RecoveryReport
	if len(m.messages) != 0 || m.bufferedBytes != 0 || len(m.tombstones) != 0 {
		return report, ErrRecoveryNotFresh
	}
	if len(events) == 0 {
		m.recovered = true
		return report, nil
	}
	if resolver == nil {
		return report, ErrCommitResolverRequired
	}

	states := make(map[string]*messageState)
	tombs := make(map[string]Tombstone)
	ackedAt := make(map[string]time.Time)
	released := make(map[string]struct{})
	var order []string

	ensure := func(event DurableEvent) *messageState {
		id := event.MessageID
		state, ok := states[id]
		if !ok {
			state = &messageState{
				identity:        event.Identity,
				contract:        event.Contract,
				total:           event.Total,
				count:           event.Count,
				digest:          event.Digest,
				publishedBudget: event.Budget,
				overhead:        event.Overhead,
				pieces:          make(map[int]fragment.Frame),
				state:           StateCollecting,
				createdAt:       event.At,
				updatedAt:       event.At,
				leaseHeld:       true, // reconciled against the evidence journal later
			}
			states[id] = state
			order = append(order, id)
		}
		return state
	}

	for index, event := range events {
		if err := event.Validate(); err != nil {
			return report, blockedError(event.MessageID, RecoveryCodeCorruptEvent,
				fmt.Sprintf("event %d (%s): %v", index+1, event.Op, err), nil, err)
		}
		report.Events++
		id := event.MessageID

		switch event.Op {
		case DurableFrame:
			if _, isReleased := released[id]; isReleased {
				return report, blockedError(id, RecoveryCodeCorruptEvent,
					"frame event arrives after release marker", event.Binding, nil)
			}
			binding := event.Binding
			record, err := resolveBinding(*binding, resolver)
			if err != nil {
				code := RecoveryCodeEvidenceMissing
				if errors.Is(err, ErrEvidenceCommitMismatch) {
					code = RecoveryCodeEvidenceMismatch
				}
				return report, blockedError(id, code, err.Error(), binding, err)
			}
			// Re-verify the frame against the bound commit's policy. Age
			// enforcement is disabled: the evidence was fresh when accepted
			// and recovery must judge the historical contract, not wall clock.
			policy := fragment.FragmentPolicy{
				Identity:          record.Identity,
				PublishedDatagram: record.PublishedDatagram,
				ProtocolOverhead:  event.Overhead,
				AllowedContracts:  map[string]bool{event.Contract: true},
				Now:               m.now,
			}
			verdict := policy.Verify(*event.Frame)
			if !verdict.Accepted {
				return report, blockedError(id, RecoveryCodeEvidenceMismatch,
					fmt.Sprintf("restored frame rejected by bound evidence policy: %s (%s)", verdict.Code, verdict.Detail),
					binding, ErrEvidenceCommitMismatch)
			}
			state := ensure(event)
			header := event.Frame.Header
			if state.contract != header.Contract || state.total != header.Total ||
				state.count != header.Count || state.digest != header.MessageDigest ||
				state.publishedBudget != header.PublishedBudget ||
				state.identity.Canonical() != record.Identity.Canonical() {
				return report, blockedError(id, RecoveryCodeContract,
					"frame disagrees with the restored message contract", binding, nil)
			}
			if existing, ok := state.pieces[header.Offset]; ok {
				if existing.Header.End != header.End || existing.Header.PayloadDigest != header.PayloadDigest {
					return report, blockedError(id, RecoveryCodeContract,
						fmt.Sprintf("duplicate offset %d carries different bytes in log", header.Offset), binding, nil)
				}
				state.duplicates++
				continue
			}
			interval := Interval{Start: header.Offset, End: header.End}
			insert, err := state.intervals.Insert(interval)
			if err != nil {
				return report, blockedError(id, RecoveryCodeCorruptEvent, err.Error(), binding, err)
			}
			if insert.Overlap {
				return report, blockedError(id, RecoveryCodeOverlap,
					fmt.Sprintf("durable ranges overlap at [%d,%d)", header.Offset, header.End), binding, nil)
			}
			state.pieces[header.Offset] = cloneFrame(*event.Frame)
			m.bufferedBytes += len(event.Frame.Payload)
			state.updatedAt = event.At
			report.RestoredFrames++

		case DurableComplete:
			state := states[id]
			if state == nil {
				return report, blockedError(id, RecoveryCodeCorruptEvent,
					"complete event has no preceding frame events", nil, nil)
			}
			if event.Digest != "" && event.Digest != state.digest {
				return report, blockedError(id, RecoveryCodeContract,
					"complete digest disagrees with message contract", nil, nil)
			}
			state.completedAt = event.CompletedAt
			state.updatedAt = event.CompletedAt

		case DurableAck:
			ackedAt[id] = event.AckedAt
			if state := states[id]; state != nil {
				state.ackedAt = event.AckedAt
				state.leaseHeld = false
			}

		case DurableRelease:
			released[id] = struct{}{}
			tomb := Tombstone{
				MessageID:  id,
				State:      StateReleased,
				Identity:   event.Identity,
				Total:      event.Total,
				Digest:     event.Digest,
				AckedAt:    ackedAt[id],
				ReleasedAt: event.ReleasedAt,
				Reason:     event.Reason,
			}
			if state := states[id]; state != nil {
				tomb.Covered = state.intervals.Covered()
				// The replayed frame bytes were counted into the manager
				// buffer; the terminal release marker returns them.
				for _, frame := range state.pieces {
					m.bufferedBytes -= len(frame.Payload)
				}
			}
			tombs[id] = tomb
			delete(states, id)
			delete(ackedAt, id)
		}
	}

	for _, id := range order {
		state := states[id]
		if state == nil {
			continue // released terminal marker
		}
		report.Messages++
		if at, ok := ackedAt[id]; ok {
			state.ackedAt = at
			state.leaseHeld = false
			report.Acked++
		}
		if state.intervals.Complete(state.total) && len(state.pieces) > 0 {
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
				return report, blockedError(id, RecoveryCodeCompletion, err.Error(), nil, err)
			}
			state.data = data
			state.state = StateComplete
			if state.completedAt.IsZero() {
				state.completedAt = state.updatedAt
			}
			report.Complete++
		} else {
			state.state = StateCollecting
			report.Collecting++
		}
	}

	m.messages = states
	m.tombstones = tombs
	report.Tombstones = len(tombs)
	report.BufferedBytes = m.bufferedBytes
	m.recovered = true
	return report, nil
}

// RecoverFile reads a durable log file and replays it. A missing file is an
// empty recovery.
func (m *Manager) RecoverFile(path string, resolver CommitResolver) (RecoveryReport, error) {
	events, err := ReadDurableEventsFile(path)
	if err != nil {
		return RecoveryReport{}, err
	}
	return m.Recover(events, resolver)
}

// SyncLeases reconciles each restored message's lease flag with the evidence
// store's delivery references. The evidence journal replay already
// reconstructed Pin/Unpin state, so recovery must not re-Pin (which would
// double-count references). Returns the number of flags changed.
func (m *Manager) SyncLeases(held func(identity pathspec.Identity, messageID string) bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := 0
	for id, state := range m.messages {
		want := held(state.identity, id)
		if state.leaseHeld != want {
			state.leaseHeld = want
			changed++
		}
	}
	return changed
}
