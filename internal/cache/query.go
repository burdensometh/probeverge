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
	Identity          pathspec.Identity `json:"identity"`
	ConservativeSeed  int               `json:"conservative_seed"`
	PublishedDatagram int               `json:"published_datagram"`
	PublishedAt       time.Time         `json:"published_at"`
	Timeline          []TimelinePoint   `json:"timeline"`
	AmbiguousLosses   int               `json:"ambiguous_losses"`
	UntrustedResults  int               `json:"untrusted_results"`
	TrustedReceipts   int               `json:"trusted_receipts"`
	Current           bool              `json:"current"`
	CurrentReason     string            `json:"current_reason"`
}

func Explain(record Record, now time.Time) (Explanation, error) {
	if err := record.Validate(); err != nil {
		return Explanation{}, err
	}
	explanation := Explanation{Identity: record.Identity, ConservativeSeed: record.ConservativeSeed, PublishedDatagram: record.PublishedDatagram, PublishedAt: record.PublishedAt, Current: record.Active(now)}
	safe := record.ConservativeSeed
	tooBig := 0
	for _, evidence := range record.Evidence {
		point := TimelinePoint{Attempt: evidence.Attempt, At: evidence.At, Outcome: evidence.Kind, DatagramSize: evidence.DatagramSize, SafeBefore: safe, TooBigBefore: tooBig}
		switch evidence.Kind {
		case OutcomeAck:
			explanation.TrustedReceipts++
			if evidence.DatagramSize > safe {
				safe = evidence.DatagramSize
			}
		case OutcomeTooBig:
			explanation.TrustedReceipts++
			bound := evidence.DatagramSize
			if evidence.ObservedMax > 0 && evidence.ObservedMax+1 < bound {
				bound = evidence.ObservedMax + 1
			}
			if tooBig == 0 || bound < tooBig {
				tooBig = bound
			}
		case OutcomeDrop:
			explanation.AmbiguousLosses++
		case OutcomeUntrusted:
			explanation.UntrustedResults++
		}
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
