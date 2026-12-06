package cache

import (
	"errors"
	"fmt"
	"sort"
	"time"

	pathspec "probeverge/internal/path"
)

type TimelinePoint struct {
	Attempt      uint64      `json:"attempt"`
	At           time.Time   `json:"at"`
	Outcome      OutcomeKind `json:"outcome"`
	DatagramSize int         `json:"datagram_size"`
	SafeBefore   int         `json:"safe_before"`
	SafeAfter    int         `json:"safe_after"`
	TooBigBefore int         `json:"too_big_before,omitempty"`
	TooBigAfter  int         `json:"too_big_after,omitempty"`
	ChangedBound bool        `json:"changed_bound"`
}

type Explanation struct {
	Identity               pathspec.Identity `json:"identity"`
	ConservativeSeed       int               `json:"conservative_seed"`
	PublishedDatagram      int               `json:"published_datagram"`
	PublishedAt            time.Time         `json:"published_at"`
	KeyGeneration          string            `json:"key_generation,omitempty"`
	LastCompactedEvent     uint64            `json:"last_compacted_event,omitempty"`
	PendingAttemptBoundary uint64            `json:"pending_attempt_boundary,omitempty"`
	Timeline               []TimelinePoint   `json:"timeline"`
	AmbiguousLosses        int               `json:"ambiguous_losses"`
	UntrustedResults       int               `json:"untrusted_results"`
	TrustedReceipts        int               `json:"trusted_receipts"`
	Current                bool              `json:"current"`
	CurrentReason          string            `json:"current_reason"`
}

// ProofInterval is the recovered proven interval [Safe, TooBig) for one
// record. Recovery trusts it only after the surviving evidence replays onto
// the stored bounds exactly.
type ProofInterval struct {
	Safe   int `json:"safe"`
	TooBig int `json:"too_big,omitempty"`
}

// replayBase returns the interval the surviving evidence replays from. With
// no compaction the fold starts at the conservative seed; once events were
// compacted away the stored bounds are the base, because the compacted prefix
// was already folded into them by the live fold rule.
func replayBase(record Record) (safe, tooBig int) {
	if record.LastCompactedEvent > 0 {
		return record.ProvenSafe, record.ProvenTooBig
	}
	return record.ConservativeSeed, 0
}

// RecoverInterval replays the record's surviving evidence events and returns
// the proven interval. Events at or below the compaction watermark were
// already folded into the stored bounds, so replay starts there. The replayed
// interval must equal the stored bounds exactly; therefore a recovered record
// always yields the same interval as an event-by-event replay of its
// pre-migration history, and a record whose evidence contradicts its bounds
// is rejected.
func RecoverInterval(record Record) (ProofInterval, error) {
	if err := record.Validate(); err != nil {
		return ProofInterval{}, err
	}
	safe, tooBig := replayBase(record)
	for i, event := range record.Evidence {
		if event.Attempt <= record.LastCompactedEvent {
			return ProofInterval{}, fmt.Errorf("evidence[%d] attempt %d is at or below compaction watermark %d", i, event.Attempt, record.LastCompactedEvent)
		}
		safe, tooBig = applyOutcome(safe, tooBig, event)
	}
	if safe != record.ProvenSafe || tooBig != record.ProvenTooBig {
		return ProofInterval{}, fmt.Errorf("evidence replay produced [%d,%d), record stores [%d,%d)", safe, tooBig, record.ProvenSafe, record.ProvenTooBig)
	}
	return ProofInterval{Safe: safe, TooBig: tooBig}, nil
}

// ReceiptTrust classifies how recovery should treat a record's trusted
// receipts under the current keyring.
type ReceiptTrust string

const (
	// ReceiptTrustNone means the record holds no trusted receipts at all.
	ReceiptTrustNone ReceiptTrust = "none"
	// ReceiptTrustCurrent means the signing key generation is known to the
	// keyring and has not been retired.
	ReceiptTrustCurrent ReceiptTrust = "current"
	// ReceiptTrustRetired means the signing key generation was retired after
	// a rotation; receipts from it are no longer vouched for new proofs.
	ReceiptTrustRetired ReceiptTrust = "retired"
	// ReceiptTrustUnknown means the signing key generation is absent from the
	// keyring or was never recorded, as with v1/v2 migrated evidence.
	ReceiptTrustUnknown ReceiptTrust = "unknown"
)

// KeyStatusLookup reports whether a receipt key id is known and retired. It
// is satisfied by verify.Keyring.
type KeyStatusLookup interface {
	KeyStatus(id string) (known bool, retired bool)
}

// ReceiptTrust judges whether the record's trusted receipts remain
// trustworthy under the current keyring, using the key generation recorded in
// the v3 snapshot.
func (r Record) ReceiptTrust(keys KeyStatusLookup) ReceiptTrust {
	if r.LastReceiptSeq == 0 {
		return ReceiptTrustNone
	}
	if r.KeyGeneration == "" || keys == nil {
		return ReceiptTrustUnknown
	}
	known, retired := keys.KeyStatus(r.KeyGeneration)
	switch {
	case !known:
		return ReceiptTrustUnknown
	case retired:
		return ReceiptTrustRetired
	default:
		return ReceiptTrustCurrent
	}
}

func Explain(record Record, now time.Time) (Explanation, error) {
	if err := record.Validate(); err != nil {
		return Explanation{}, err
	}
	explanation := Explanation{
		Identity: record.Identity, ConservativeSeed: record.ConservativeSeed,
		PublishedDatagram: record.PublishedDatagram, PublishedAt: record.PublishedAt,
		KeyGeneration: record.KeyGeneration, LastCompactedEvent: record.LastCompactedEvent,
		PendingAttemptBoundary: record.PendingAttemptBoundary,
		Current:                record.Active(now),
	}
	safe, tooBig := replayBase(record)
	for i, evidence := range record.Evidence {
		if evidence.Attempt <= record.LastCompactedEvent {
			return Explanation{}, fmt.Errorf("evidence[%d] attempt %d is at or below compaction watermark %d", i, evidence.Attempt, record.LastCompactedEvent)
		}
		point := TimelinePoint{Attempt: evidence.Attempt, At: evidence.At, Outcome: evidence.Kind, DatagramSize: evidence.DatagramSize, SafeBefore: safe, TooBigBefore: tooBig}
		switch evidence.Kind {
		case OutcomeAck:
			explanation.TrustedReceipts++
		case OutcomeTooBig:
			explanation.TrustedReceipts++
		case OutcomeDrop:
			explanation.AmbiguousLosses++
		case OutcomeUntrusted:
			explanation.UntrustedResults++
		}
		safe, tooBig = applyOutcome(safe, tooBig, evidence)
		point.SafeAfter, point.TooBigAfter = safe, tooBig
		point.ChangedBound = point.SafeBefore != point.SafeAfter || point.TooBigBefore != point.TooBigAfter
		explanation.Timeline = append(explanation.Timeline, point)
	}
	if safe != record.ProvenSafe || tooBig != record.ProvenTooBig {
		return Explanation{}, fmt.Errorf("evidence replay produced [%d,%d), record stores [%d,%d)", safe, tooBig, record.ProvenSafe, record.ProvenTooBig)
	}
	switch {
	case !record.InvalidatedAt.IsZero():
		explanation.CurrentReason = "invalidated: " + record.InvalidReason
	case !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt):
		explanation.CurrentReason = "expired"
	default:
		explanation.CurrentReason = "active"
	}
	return explanation, nil
}

type GenerationComparison struct {
	LogicalSource  string              `json:"logical_source"`
	LogicalTarget  string              `json:"logical_target"`
	Generations    []GenerationSummary `json:"generations"`
	Newest         uint64              `json:"newest"`
	PublishedDelta int                 `json:"published_delta"`
}

type GenerationSummary struct {
	Identity          pathspec.Identity `json:"identity"`
	PublishedDatagram int               `json:"published_datagram"`
	ProvenSafe        int               `json:"proven_safe"`
	EvidenceEvents    int               `json:"evidence_events"`
	UpdatedAt         time.Time         `json:"updated_at"`
	Active            bool              `json:"active"`
}

func CompareGenerations(records []Record, source, target string, now time.Time) (GenerationComparison, error) {
	comparison := GenerationComparison{LogicalSource: source, LogicalTarget: target}
	for _, record := range records {
		if record.Identity.Key.Source != source || record.Identity.Key.Target != target {
			continue
		}
		if err := record.Validate(); err != nil {
			return GenerationComparison{}, err
		}
		comparison.Generations = append(comparison.Generations, GenerationSummary{Identity: record.Identity, PublishedDatagram: record.PublishedDatagram, ProvenSafe: record.ProvenSafe, EvidenceEvents: len(record.Evidence), UpdatedAt: record.UpdatedAt, Active: record.Active(now)})
	}
	if len(comparison.Generations) == 0 {
		return GenerationComparison{}, errors.New("no generations for logical endpoints")
	}
	sort.Slice(comparison.Generations, func(i, j int) bool {
		return comparison.Generations[i].Identity.Generation < comparison.Generations[j].Identity.Generation
	})
	comparison.Newest = comparison.Generations[len(comparison.Generations)-1].Identity.Generation
	comparison.PublishedDelta = comparison.Generations[len(comparison.Generations)-1].PublishedDatagram - comparison.Generations[0].PublishedDatagram
	return comparison, nil
}
