package probe

import (
	"errors"
	"fmt"
)

type Phase string

const (
	PhaseExpand   Phase = "expand"
	PhaseNarrow   Phase = "narrow"
	PhaseFallback Phase = "fallback"
	PhaseComplete Phase = "complete"
)

type Bounds struct {
	Safe       int `json:"safe"`
	TooBig     int `json:"too_big,omitempty"`
	Ceiling    int `json:"ceiling"`
	LastTried  int `json:"last_tried,omitempty"`
	DropStreak int `json:"drop_streak"`
}

func (b Bounds) Validate() error {
	if b.Safe <= 0 || b.Ceiling < b.Safe {
		return errors.New("bounds require a positive safe value not above the ceiling")
	}
	if b.TooBig > 0 && (b.TooBig <= b.Safe || b.TooBig > b.Ceiling+1) {
		return fmt.Errorf("too-big bound %d is outside (%d,%d]", b.TooBig, b.Safe, b.Ceiling+1)
	}
	if b.DropStreak < 0 {
		return errors.New("drop streak cannot be negative")
	}
	return nil
}

func (b Bounds) Converged() bool {
	return b.TooBig > 0 && b.TooBig-b.Safe <= 1
}

type Strategy struct {
	GrowthNumerator   int `json:"growth_numerator"`
	GrowthDenominator int `json:"growth_denominator"`
	MinimumStep       int `json:"minimum_step"`
}

func DefaultStrategy() Strategy {
	return Strategy{GrowthNumerator: 3, GrowthDenominator: 2, MinimumStep: 64}
}

func (s Strategy) Validate() error {
	if s.GrowthNumerator <= s.GrowthDenominator || s.GrowthDenominator <= 0 {
		return errors.New("growth ratio must be greater than one")
	}
	if s.MinimumStep <= 0 {
		return errors.New("minimum step must be positive")
	}
	return nil
}

func (s Strategy) Next(bounds Bounds) (int, Phase, error) {
	if err := s.Validate(); err != nil {
		return 0, "", err
	}
	if err := bounds.Validate(); err != nil {
		return 0, "", err
	}
	if bounds.Converged() {
		return bounds.Safe, PhaseComplete, nil
	}
	if bounds.TooBig > 0 {
		next := bounds.Safe + (bounds.TooBig-bounds.Safe)/2
		if next <= bounds.Safe {
			return bounds.Safe, PhaseComplete, nil
		}
		return next, PhaseNarrow, nil
	}
	grown := bounds.Safe * s.GrowthNumerator / s.GrowthDenominator
	if grown-bounds.Safe < s.MinimumStep {
		grown = bounds.Safe + s.MinimumStep
	}
	if grown > bounds.Ceiling {
		grown = bounds.Ceiling
	}
	if grown <= bounds.Safe {
		return bounds.Safe, PhaseComplete, nil
	}
	return grown, PhaseExpand, nil
}
