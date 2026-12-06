package probe

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"probeverge/internal/cache"
)

type AuditIssue struct {
	Attempt uint64 `json:"attempt,omitempty"`
	Code    string `json:"code"`
	Detail  string `json:"detail"`
}

type ProofAudit struct {
	Valid            bool                      `json:"valid"`
	Issues           []AuditIssue              `json:"issues,omitempty"`
	Attempts         int                       `json:"attempts"`
	ByOutcome        map[cache.OutcomeKind]int `json:"by_outcome"`
	MaximumDatagram  int                       `json:"maximum_datagram"`
	MinimumDatagram  int                       `json:"minimum_datagram"`
	FirstReceiptSeq  uint64                    `json:"first_receipt_sequence,omitempty"`
	LastReceiptSeq   uint64                    `json:"last_receipt_sequence,omitempty"`
	Elapsed          time.Duration             `json:"elapsed"`
	ConvergenceWidth int                       `json:"convergence_width,omitempty"`
}

func AuditProof(proof Proof) ProofAudit {
	audit := ProofAudit{Valid: true, ByOutcome: make(map[cache.OutcomeKind]int), MinimumDatagram: int(^uint(0) >> 1)}
	add := func(attempt uint64, code, detail string) {
		audit.Valid = false
		audit.Issues = append(audit.Issues, AuditIssue{Attempt: attempt, Code: code, Detail: detail})
	}
	if err := proof.Validate(); err != nil {
		add(0, "proof_shape", err.Error())
	}
	audit.Attempts = len(proof.Attempts)
	audit.Elapsed = proof.CompletedAt.Sub(proof.StartedAt)
	var previousAttempt, previousReceipt uint64
	var current *Bounds
	for index, attempt := range proof.Attempts {
		audit.ByOutcome[attempt.Outcome]++
		if attempt.DatagramSize < audit.MinimumDatagram {
			audit.MinimumDatagram = attempt.DatagramSize
		}
		if attempt.DatagramSize > audit.MaximumDatagram {
			audit.MaximumDatagram = attempt.DatagramSize
		}
		if attempt.Number <= previousAttempt {
			add(attempt.Number, "attempt_order", fmt.Sprintf("attempt follows %d", previousAttempt))
		}
		previousAttempt = attempt.Number
		if index > 0 && current != nil && attempt.BoundsBefore != *current {
			add(attempt.Number, "bounds_discontinuity", "bounds before attempt do not equal prior bounds after")
		}
		if attempt.BoundsBefore.LastTried != 0 && index == 0 { /* resumed records may start after prior work */
		}
		if attempt.BoundsAfter.LastTried != attempt.DatagramSize {
			add(attempt.Number, "last_tried", "bounds do not record attempted datagram")
		}
		if attempt.ReceiptSeq > 0 {
			if previousReceipt > 0 && attempt.ReceiptSeq <= previousReceipt {
				add(attempt.Number, "receipt_order", fmt.Sprintf("receipt %d follows %d", attempt.ReceiptSeq, previousReceipt))
			}
			if audit.FirstReceiptSeq == 0 {
				audit.FirstReceiptSeq = attempt.ReceiptSeq
			}
			previousReceipt = attempt.ReceiptSeq
			audit.LastReceiptSeq = attempt.ReceiptSeq
		}
		switch attempt.Outcome {
		case cache.OutcomeAck:
			if attempt.ReceiptSeq == 0 {
				add(attempt.Number, "ack_without_receipt", "ack has no trusted sequence")
			}
			if attempt.BoundsAfter.Safe < attempt.DatagramSize {
				add(attempt.Number, "ack_not_applied", "ack did not advance safe bound")
			}
			if attempt.BoundsAfter.TooBig > 0 && attempt.BoundsAfter.Safe >= attempt.BoundsAfter.TooBig {
				add(attempt.Number, "bound_overlap", "ack crossed too-big bound")
			}
		case cache.OutcomeTooBig:
			if attempt.ReceiptSeq == 0 || attempt.ObservedMax <= 0 || attempt.ObservedMax >= attempt.DatagramSize {
				add(attempt.Number, "invalid_too_big", "too-big attempt lacks trusted lower observed maximum")
			}
			if attempt.BoundsAfter.TooBig == 0 || attempt.BoundsAfter.TooBig > attempt.DatagramSize {
				add(attempt.Number, "too_big_not_applied", "too-big result did not narrow upper bound")
			}
		case cache.OutcomeDrop, cache.OutcomeUntrusted:
			if attempt.BoundsAfter.Safe != attempt.BoundsBefore.Safe || attempt.BoundsAfter.TooBig != attempt.BoundsBefore.TooBig {
				add(attempt.Number, "ambiguous_changed_bounds", "drop or untrusted receipt changed proof interval")
			}
		default:
			add(attempt.Number, "unknown_outcome", string(attempt.Outcome))
		}
		copyBounds := attempt.BoundsAfter
		current = &copyBounds
	}
	if len(proof.Attempts) == 0 {
		audit.MinimumDatagram = 0
	}
	if proof.ProvenTooBig > 0 {
		audit.ConvergenceWidth = proof.ProvenTooBig - proof.ProvenSafe
	}
	if proof.PublishedDatagram != proof.ProvenSafe {
		degradedToSeed := proof.Backoff != nil &&
			proof.Backoff.Stage == cache.BackoffStageBlackhole &&
			proof.Backoff.DegradedToSeed
		switch {
		case degradedToSeed:
			if proof.ConservativeSeed <= 0 || proof.PublishedDatagram != proof.ConservativeSeed {
				add(0, "degraded_publication", fmt.Sprintf("black-hole downgrade must publish exact conservative seed %d, published=%d", proof.ConservativeSeed, proof.PublishedDatagram))
			}
			if proof.PublishedDatagram > proof.ProvenSafe {
				add(0, "downgrade_forged_proof", "degraded publication exceeds proven safe bound")
			}
		default:
			add(0, "publication_not_max_safe", fmt.Sprintf("published=%d safe=%d", proof.PublishedDatagram, proof.ProvenSafe))
		}
	}
	if proof.Backoff != nil {
		if err := proof.Backoff.Validate(); err != nil {
			add(0, "backoff_shape", err.Error())
		}
		if proof.Backoff.Stage == cache.BackoffStageBlackhole && proof.Backoff.DegradedToSeed && proof.PublishedDatagram != proof.ConservativeSeed {
			add(0, "backoff_downgrade_mismatch", "blackhole stage is not reflected in the published value")
		}
		if proof.Backoff.Stage == cache.BackoffStageTransient && proof.PublishedDatagram < proof.ProvenSafe {
			add(0, "transient_downgrade", "brief-loss stage must retain the proven safe published value")
		}
	}
	if current != nil {
		degradedRound := proof.Backoff != nil &&
			proof.Backoff.Stage == cache.BackoffStageBlackhole &&
			proof.Backoff.DegradedToSeed
		if degradedRound {
			lastAttempt := proof.Attempts[len(proof.Attempts)-1].Number
			// A black-hole retry round intentionally re-probes from the
			// conservative seed floor, so its terminal attempt interval need
			// not equal the record's historical proven high-water mark. The
			// round must never claim a safe bound below the seed or above the
			// historical proof without a trusted receipt in this chain.
			if proof.ConservativeSeed > 0 && current.Safe < proof.ConservativeSeed {
				add(lastAttempt, "degraded_interval_below_seed", fmt.Sprintf("terminal safe=%d below conservative seed=%d", current.Safe, proof.ConservativeSeed))
			}
			if current.Safe > proof.ProvenSafe {
				add(lastAttempt, "downgrade_forged_proof", fmt.Sprintf("recovery chain advanced safe=%d beyond historical proven=%d", current.Safe, proof.ProvenSafe))
			}
		} else {
			if current.Safe != proof.ProvenSafe {
				add(0, "final_safe_mismatch", fmt.Sprintf("attempt=%d proof=%d", current.Safe, proof.ProvenSafe))
			}
			if current.TooBig != proof.ProvenTooBig {
				add(0, "final_upper_mismatch", fmt.Sprintf("attempt=%d proof=%d", current.TooBig, proof.ProvenTooBig))
			}
		}
	}
	sort.SliceStable(audit.Issues, func(i, j int) bool {
		if audit.Issues[i].Attempt != audit.Issues[j].Attempt {
			return audit.Issues[i].Attempt < audit.Issues[j].Attempt
		}
		return audit.Issues[i].Code < audit.Issues[j].Code
	})
	return audit
}

type Comparison struct {
	SameIdentity     bool          `json:"same_identity"`
	SafeDelta        int           `json:"safe_delta"`
	PublishedDelta   int           `json:"published_delta"`
	AttemptDelta     int           `json:"attempt_delta"`
	ElapsedDelta     time.Duration `json:"elapsed_delta"`
	LeftStatus       ResultStatus  `json:"left_status"`
	RightStatus      ResultStatus  `json:"right_status"`
	LeftValid        bool          `json:"left_valid"`
	RightValid       bool          `json:"right_valid"`
	Comparable       bool          `json:"comparable"`
	NotComparableWhy string        `json:"not_comparable_why,omitempty"`
}

func CompareProofs(left, right Proof) Comparison {
	leftAudit, rightAudit := AuditProof(left), AuditProof(right)
	comparison := Comparison{
		SameIdentity:   left.Identity.Canonical() == right.Identity.Canonical(),
		SafeDelta:      right.ProvenSafe - left.ProvenSafe,
		PublishedDelta: right.PublishedDatagram - left.PublishedDatagram,
		AttemptDelta:   len(right.Attempts) - len(left.Attempts),
		ElapsedDelta:   right.CompletedAt.Sub(right.StartedAt) - left.CompletedAt.Sub(left.StartedAt),
		LeftStatus:     left.Status, RightStatus: right.Status, LeftValid: leftAudit.Valid, RightValid: rightAudit.Valid,
	}
	switch {
	case !comparison.SameIdentity:
		comparison.NotComparableWhy = "proofs belong to different path generations"
	case !comparison.LeftValid || !comparison.RightValid:
		comparison.NotComparableWhy = "one or both proof histories are internally inconsistent"
	default:
		comparison.Comparable = true
	}
	return comparison
}

func RequireValidProof(proof Proof) error {
	audit := AuditProof(proof)
	if audit.Valid {
		return nil
	}
	if len(audit.Issues) == 0 {
		return errors.New("proof audit failed without issue detail")
	}
	first := audit.Issues[0]
	return fmt.Errorf("proof audit failed at attempt %d: %s: %s", first.Attempt, first.Code, first.Detail)
}
