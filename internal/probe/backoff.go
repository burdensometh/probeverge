package probe

import (
	"fmt"
	"time"

	"probeverge/internal/cache"
)

// BackoffPolicy tunes the per-path loss stage machine. A probe round is one
// Engine.Run that may retry a few ambiguous losses inside the attempt budget.
// When a round ends in loss the persisted stage advances:
//
//   - the first failed round (and every round before BlackholeRounds) is
//     "transient": the proven safe value stays published and the next probe is
//     deferred with exponential backoff;
//   - the BlackholeRounds-th consecutive failed round is "blackhole": the
//     published value is explicitly lowered to the conservative seed and the
//     path keeps being retried on a capped exponential schedule;
//   - any round that obtains a trusted receipt settles the stage back to
//     healthy and resumes normal expand/narrow probing.
type BackoffPolicy struct {
	// BlackholeRounds is the number of consecutive loss-ended rounds (the
	// declaring round inclusive) that classifies a path as a persistent black
	// hole. Must be positive after normalization.
	BlackholeRounds int `json:"blackhole_rounds"`
	// InitialDelay is the deferral after the first brief-loss round.
	InitialDelay time.Duration `json:"initial_delay"`
	// MaxDelay caps the exponential backoff ladder.
	MaxDelay time.Duration `json:"max_delay"`
	// DelayFactor multiplies the delay for each further loss round. Values
	// below 2 are treated as 2 after normalization.
	DelayFactor int `json:"delay_factor"`
}

func DefaultBackoffPolicy() BackoffPolicy {
	return BackoffPolicy{
		BlackholeRounds: 2,
		InitialDelay:    200 * time.Millisecond,
		MaxDelay:        10 * time.Second,
		DelayFactor:     2,
	}
}

// Normalize fills zero values with the product defaults. Negative values are
// left for Validate to reject.
func (p BackoffPolicy) Normalize() BackoffPolicy {
	if p.BlackholeRounds <= 0 {
		p.BlackholeRounds = DefaultBackoffPolicy().BlackholeRounds
	}
	if p.InitialDelay <= 0 {
		p.InitialDelay = DefaultBackoffPolicy().InitialDelay
	}
	if p.MaxDelay <= 0 {
		p.MaxDelay = DefaultBackoffPolicy().MaxDelay
	}
	if p.DelayFactor <= 0 {
		p.DelayFactor = DefaultBackoffPolicy().DelayFactor
	}
	if p.MaxDelay < p.InitialDelay {
		p.MaxDelay = p.InitialDelay
	}
	return p
}

func (p BackoffPolicy) Validate() error {
	if p.BlackholeRounds < 0 {
		return fmt.Errorf("blackhole rounds cannot be negative")
	}
	if p.InitialDelay < 0 || p.MaxDelay < 0 {
		return fmt.Errorf("backoff delays cannot be negative")
	}
	if p.DelayFactor < 0 {
		return fmt.Errorf("backoff delay factor cannot be negative")
	}
	if p.MaxDelay > 0 && p.InitialDelay > p.MaxDelay {
		return fmt.Errorf("backoff max delay must be at least initial delay")
	}
	return nil
}

// DelayForRound returns the exponential backoff delay for the given 1-based
// loss round, capped at MaxDelay.
func (p BackoffPolicy) DelayForRound(round int) time.Duration {
	p = p.Normalize()
	if round <= 1 {
		return p.InitialDelay
	}
	delay := p.InitialDelay
	for r := 2; r <= round; r++ {
		if p.DelayFactor > 1 {
			delay *= time.Duration(p.DelayFactor)
		}
		if delay >= p.MaxDelay {
			return p.MaxDelay
		}
	}
	if delay > p.MaxDelay {
		return p.MaxDelay
	}
	return delay
}

// AdvanceLoss applies one loss-ended round to the previous persisted state and
// returns the next stage state. failedAttempts is the number of dropped probes
// in the round. The clock is supplied by the engine so tests can drive time
// deterministically.
func (p BackoffPolicy) AdvanceLoss(prev cache.Backoff, now time.Time, failedAttempts int) cache.Backoff {
	p = p.Normalize()
	if failedAttempts < 0 {
		failedAttempts = 0
	}
	next := prev
	next.LossStreak += failedAttempts
	next.Round++
	next.LastLossAt = now
	next.Delay = p.DelayForRound(next.Round)
	next.NextAttemptAt = now.Add(next.Delay)

	if next.Stage != cache.BackoffStageBlackhole && next.Round >= p.BlackholeRounds {
		next.Stage = cache.BackoffStageBlackhole
		next.BlackholeAt = now
		next.DegradedToSeed = true
		next.Reason = fmt.Sprintf(
			"persistent black hole after %d consecutive loss round(s) and %d dropped probe(s); published value lowered to explicit conservative seed",
			next.Round, next.LossStreak)
		return next
	}

	if next.Stage == cache.BackoffStageBlackhole {
		// The black hole persisted through another scheduled retry. Keep the
		// seed downgrade and re-arm the capped ladder.
		next.DegradedToSeed = true
		next.Reason = fmt.Sprintf(
			"black hole persists after %d loss round(s) and %d dropped probe(s); published value remains at the conservative seed; next retry after %s",
			next.Round, next.LossStreak, next.Delay)
		return next
	}

	next.Stage = cache.BackoffStageTransient
	if next.Since.IsZero() {
		next.Since = now
	}
	next.Reason = fmt.Sprintf(
		"brief loss after %d dropped probe(s) in round %d; retaining proven safe value and deferring next probe for %s",
		next.LossStreak, next.Round, next.Delay)
	return next
}

// Recover clears the backoff episode after a round that obtained a trusted
// receipt. The caller is responsible for publishing the freshly proven safe
// value in the same round commit.
func RecoverBackoff() cache.Backoff {
	return cache.HealthyBackoff()
}

// BackoffReport is the probe-facing view of the persisted stage together with
// the scheduling decision for the observation instant.
type BackoffReport struct {
	cache.Backoff
	ConservativeSeed int           `json:"conservative_seed"`
	RetainedSafe     int           `json:"retained_safe"`
	AttemptAllowed   bool          `json:"attempt_allowed"`
	WaitRemaining    time.Duration `json:"wait_remaining,omitempty"`
}

// NewBackoffReport builds a report for a proof. retainedSafe is the value the
// round published while in a non-degraded posture; it equals the proven safe
// bound for transient rounds and the conservative seed for black-hole rounds.
func NewBackoffReport(state cache.Backoff, now time.Time, conservativeSeed, retainedSafe int) BackoffReport {
	return BackoffReport{
		Backoff:          state,
		ConservativeSeed: conservativeSeed,
		RetainedSafe:     retainedSafe,
		AttemptAllowed:   state.Due(now),
		WaitRemaining:    state.WaitRemaining(now),
	}
}
