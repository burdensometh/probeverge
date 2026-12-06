package cache

import (
	"errors"
	"fmt"
	"time"
)

// BackoffStage is the per-path-generation loss state. A path generation keeps
// one stage for its whole lifetime; advancing a generation starts from the
// healthy zero value because the new identity has its own Record.
type BackoffStage string

const (
	// BackoffStageHealthy means no unresolved loss episode: probes run the
	// normal expand/narrow strategy and no retry gate is armed.
	BackoffStageHealthy BackoffStage = "healthy"
	// BackoffStageTransient marks a brief loss episode. The last proven safe
	// value stays published and the next probe is deferred until
	// NextAttemptAt with an exponential delay.
	BackoffStageTransient BackoffStage = "transient"
	// BackoffStageBlackhole marks a persistent loss episode that survived
	// several backoff retries. Publication has been explicitly lowered to the
	// record's conservative seed; the historical proven high-water mark is
	// retained as history but is no longer the published budget.
	BackoffStageBlackhole BackoffStage = "blackhole"
)

// Backoff is the journaled scheduling state for one path generation. It lives
// inside Record so every stage transition is persisted before it becomes
// visible and survives snapshots and journal replay.
type Backoff struct {
	Stage          BackoffStage  `json:"stage"`
	LossStreak     int           `json:"loss_streak"`
	Round          int           `json:"round"`
	Delay          time.Duration `json:"delay,omitempty"`
	Since          time.Time     `json:"since,omitempty"`
	LastLossAt     time.Time     `json:"last_loss_at,omitempty"`
	NextAttemptAt  time.Time     `json:"next_attempt_at,omitempty"`
	BlackholeAt    time.Time     `json:"blackhole_at,omitempty"`
	Reason         string        `json:"reason,omitempty"`
	DegradedToSeed bool          `json:"degraded_to_seed"`
}

// Validate enforces the stage invariants. The zero value (Stage == "") is
// accepted as healthy so records and journals written before backoff existed
// keep replaying.
func (b Backoff) Validate() error {
	if b.LossStreak < 0 || b.Round < 0 {
		return errors.New("backoff counters cannot be negative")
	}
	if b.Delay < 0 {
		return errors.New("backoff delay cannot be negative")
	}
	switch b.Stage {
	case "", BackoffStageHealthy:
		if b.DegradedToSeed {
			return errors.New("seed degradation marker requires blackhole stage")
		}
	case BackoffStageTransient:
		if b.Round < 1 {
			return errors.New("transient backoff requires at least one loss round")
		}
		if b.NextAttemptAt.IsZero() {
			return errors.New("transient backoff requires next_attempt_at")
		}
		if b.DegradedToSeed {
			return errors.New("brief-loss stage must retain the proven safe value, not the seed")
		}
	case BackoffStageBlackhole:
		if b.Round < 1 {
			return errors.New("blackhole backoff requires at least one loss round")
		}
		if b.NextAttemptAt.IsZero() {
			return errors.New("blackhole backoff requires next_attempt_at")
		}
		if !b.DegradedToSeed {
			return errors.New("blackhole stage must record the explicit conservative-seed downgrade")
		}
	default:
		return fmt.Errorf("unknown backoff stage %q", b.Stage)
	}
	return nil
}

// Due reports whether a probe is allowed at now. Healthy paths and states
// without a deadline are always due; an armed backoff is due once the clock
// reaches NextAttemptAt.
func (b Backoff) Due(now time.Time) bool {
	if b.Stage != BackoffStageTransient && b.Stage != BackoffStageBlackhole {
		return true
	}
	if b.NextAttemptAt.IsZero() {
		return true
	}
	return !now.Before(b.NextAttemptAt)
}

// WaitRemaining returns the time still to wait before the next allowed
// attempt. It is zero when the path is due or healthy.
func (b Backoff) WaitRemaining(now time.Time) time.Duration {
	if !b.Due(now) {
		if d := b.NextAttemptAt.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// Healthy returns the cleared backoff state used after a trusted receipt
// resumes normal probing.
func HealthyBackoff() Backoff {
	return Backoff{Stage: BackoffStageHealthy}
}
