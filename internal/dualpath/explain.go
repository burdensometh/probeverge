package dualpath

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
)

// CandidateExplanation explains why one candidate is or is not selectable.
type CandidateExplanation struct {
	View          CandidateView `json:"view"`
	Selectable    bool          `json:"selectable"`
	NotSelectable string        `json:"not_selectable_reason,omitempty"`
	// EvidenceReplay re-derives the proven interval from the signed receipts
	// stored on the candidate's own record, proving no value was borrowed.
	EvidenceReplay *EvidenceReplay `json:"evidence_replay,omitempty"`
}

// EvidenceReplay is the independent replay of one candidate's evidence.
type EvidenceReplay struct {
	Identity          pathspec.Identity `json:"identity"`
	ConservativeSeed  int               `json:"conservative_seed"`
	ReplayedSafe      int               `json:"replayed_proven_safe"`
	ReplayedTooBig    int               `json:"replayed_proven_too_big,omitempty"`
	StoredSafe        int               `json:"stored_proven_safe"`
	StoredTooBig      int               `json:"stored_proven_too_big,omitempty"`
	PublishedDatagram int               `json:"published_datagram"`
	TrustedReceipts   int               `json:"trusted_receipts"`
	AmbiguousLosses   int               `json:"ambiguous_losses"`
	UntrustedResults  int               `json:"untrusted_results"`
	MatchesStore      bool              `json:"matches_store"`
}

// Explanation is the full answer to a routing query: the current candidates,
// the reason each can or cannot be chosen and the ordered decision history.
type Explanation struct {
	Group         string                       `json:"group"`
	At            time.Time                    `json:"at"`
	Target        LogicalTarget                `json:"target"`
	Preferred     string                       `json:"preferred_label,omitempty"`
	Candidates    []CandidateExplanation       `json:"candidates"`
	Decisions     []DecisionEvent              `json:"decisions"`
	BoundMessages map[string]pathspec.Identity `json:"bound_messages,omitempty"`
}

// Explain reconstructs the selection basis for every candidate and returns the
// complete decision history. The replay for each candidate reads only that
// candidate's own evidence record, which is the structural guarantee that a
// failed path's unproven value never reaches the surviving path.
func (m *Manager) Explain(name string) (Explanation, error) {
	m.mu.Lock()
	state, ok := m.groups[name]
	if !ok {
		m.mu.Unlock()
		return Explanation{}, fmt.Errorf("unknown dualpath group %q", name)
	}
	labels := make([]string, 0, len(state.group.Candidates))
	for label := range state.group.Candidates {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	explanation := Explanation{
		Group: name, At: m.now().UTC(), Target: state.group.Target,
		Preferred: state.selected, Decisions: append([]DecisionEvent(nil), state.events...),
		BoundMessages: make(map[string]pathspec.Identity, len(state.messages)),
	}
	for id, identity := range state.messages {
		explanation.BoundMessages[id] = identity
	}
	for _, label := range labels {
		candidate := state.group.Candidates[label]
		item := CandidateExplanation{View: m.candidateViewLocked(candidate)}
		switch {
		case candidate.State == StateFailed:
			item.NotSelectable = "candidate failed: " + candidate.Reason
		case candidate.State != StateProven || candidate.Proof == nil:
			item.NotSelectable = "candidate has not produced a trusted proof"
		default:
			record, err := m.evidence.Current(candidate.Identity())
			if err != nil {
				item.NotSelectable = "evidence is not current: " + err.Error()
			} else if record.Identity.Generation != candidate.Identity().Generation {
				item.NotSelectable = fmt.Sprintf("evidence generation %d does not match current generation %d", record.Identity.Generation, candidate.Identity().Generation)
			} else if record.PublishedDatagram <= 0 || record.PublishedDatagram > record.ProvenSafe {
				item.NotSelectable = "published datagram lies outside the proven interval"
			} else if record.PublishedDatagram-candidate.Definition.PacketOverhead() <= 0 {
				item.NotSelectable = "published datagram leaves no payload after path overhead"
			} else {
				item.Selectable = true
			}
			replay, replayErr := replayEvidence(record)
			if replayErr != nil {
				item.NotSelectable = "evidence replay failed: " + replayErr.Error()
				item.Selectable = false
			} else {
				item.EvidenceReplay = &replay
			}
		}
		explanation.Candidates = append(explanation.Candidates, item)
	}
	m.mu.Unlock()
	sort.Slice(explanation.Candidates, func(i, j int) bool {
		return explanation.Candidates[i].View.Label < explanation.Candidates[j].View.Label
	})
	return explanation, nil
}

// Decisions returns the ordered routing decisions for a group.
func (m *Manager) Decisions(name string) ([]DecisionEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[name]
	if !ok {
		return nil, fmt.Errorf("unknown dualpath group %q", name)
	}
	return append([]DecisionEvent(nil), state.events...), nil
}

// replayEvidence independently walks one record's evidence and checks that the
// re-derived bounds equal the stored bounds. Drops and untrusted results are
// counted but never move a bound.
func replayEvidence(record cache.Record) (EvidenceReplay, error) {
	if err := record.Validate(); err != nil {
		return EvidenceReplay{}, err
	}
	safe := record.ConservativeSeed
	tooBig := 0
	replay := EvidenceReplay{Identity: record.Identity, ConservativeSeed: record.ConservativeSeed, StoredSafe: record.ProvenSafe, StoredTooBig: record.ProvenTooBig, PublishedDatagram: record.PublishedDatagram}
	for _, evidence := range record.Evidence {
		switch evidence.Kind {
		case cache.OutcomeAck:
			replay.TrustedReceipts++
			if evidence.DatagramSize > safe {
				safe = evidence.DatagramSize
			}
		case cache.OutcomeTooBig:
			replay.TrustedReceipts++
			bound := evidence.DatagramSize
			if evidence.ObservedMax > 0 && evidence.ObservedMax+1 < bound {
				bound = evidence.ObservedMax + 1
			}
			if tooBig == 0 || bound < tooBig {
				tooBig = bound
			}
		case cache.OutcomeDrop:
			replay.AmbiguousLosses++
		case cache.OutcomeUntrusted:
			replay.UntrustedResults++
		default:
			return EvidenceReplay{}, fmt.Errorf("unknown evidence kind %q", evidence.Kind)
		}
	}
	replay.ReplayedSafe = safe
	replay.ReplayedTooBig = tooBig
	replay.MatchesStore = safe == record.ProvenSafe && tooBig == record.ProvenTooBig
	if !replay.MatchesStore {
		return replay, errors.New("replayed bounds do not match stored evidence")
	}
	return replay, nil
}
