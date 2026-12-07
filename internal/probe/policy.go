package probe

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// LowPeakWindow is a daily recurring window in which a logical entry is
// allowed to send active probes. Clock values use 24h "HH:MM" or
// "HH:MM:SS" and are interpreted in LowPeakPolicy.Timezone (UTC when empty).
// A window whose start is later than its end wraps past midnight.
type LowPeakWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
	// Days optionally restricts the window to weekdays; 0 is Sunday and 6 is
	// Saturday, matching time.Weekday. Empty means every day.
	Days []int `json:"days,omitempty"`
}

func parseClock(raw string) (time.Duration, error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 && len(parts) != 3 {
		return 0, fmt.Errorf("clock %q must be HH:MM or HH:MM:SS", raw)
	}
	hours, err := strconv.Atoi(parts[0])
	if err != nil || hours < 0 || hours > 23 {
		return 0, fmt.Errorf("clock %q has invalid hour", raw)
	}
	minutes, err := strconv.Atoi(parts[1])
	if err != nil || minutes < 0 || minutes > 59 {
		return 0, fmt.Errorf("clock %q has invalid minute", raw)
	}
	seconds := 0
	if len(parts) == 3 {
		seconds, err = strconv.Atoi(parts[2])
		if err != nil || seconds < 0 || seconds > 59 {
			return 0, fmt.Errorf("clock %q has invalid second", raw)
		}
	}
	return time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute + time.Duration(seconds)*time.Second, nil
}

func clockOf(t time.Time) time.Duration {
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute +
		time.Duration(t.Second())*time.Second + time.Duration(t.Nanosecond())
}

func (w LowPeakWindow) Validate() error {
	start, err := parseClock(w.Start)
	if err != nil {
		return err
	}
	end, err := parseClock(w.End)
	if err != nil {
		return err
	}
	if start == end {
		return errors.New("low-peak window start and end must differ")
	}
	for _, day := range w.Days {
		if day < 0 || day > 6 {
			return fmt.Errorf("low-peak weekday %d is outside 0..6", day)
		}
	}
	return nil
}

func (w LowPeakWindow) allows(t time.Time) bool {
	if len(w.Days) > 0 {
		wanted := int(t.Weekday())
		matched := false
		for _, day := range w.Days {
			if day == wanted {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	clock := clockOf(t)
	start, _ := parseClock(w.Start)
	end, _ := parseClock(w.End)
	if start < end {
		return clock >= start && clock < end
	}
	// Overnight window: [start, 24h) union [0, end).
	return clock >= start || clock < end
}

// LowPeakPolicy gates active probing for one logical entry.
type LowPeakPolicy struct {
	Enabled  bool            `json:"enabled"`
	Windows  []LowPeakWindow `json:"windows"`
	Timezone string          `json:"timezone,omitempty"`
}

func (p LowPeakPolicy) Location() (*time.Location, error) {
	if strings.TrimSpace(p.Timezone) == "" || strings.EqualFold(p.Timezone, "UTC") {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		return nil, fmt.Errorf("unknown low-peak timezone %q: %w", p.Timezone, err)
	}
	return loc, nil
}

func (p LowPeakPolicy) Validate() error {
	if !p.Enabled {
		return nil
	}
	if len(p.Windows) == 0 {
		return errors.New("enabled low-peak policy requires at least one window")
	}
	if _, err := p.Location(); err != nil {
		return err
	}
	for i, window := range p.Windows {
		if err := window.Validate(); err != nil {
			return fmt.Errorf("low-peak windows[%d]: %w", i, err)
		}
	}
	return nil
}

// Allows reports whether active probing is permitted at at. A disabled
// policy always permits probing.
func (p LowPeakPolicy) Allows(at time.Time) bool {
	if !p.Enabled {
		return true
	}
	loc, err := p.Location()
	if err != nil {
		// Validation rejects unknown timezones before a run; fail closed here.
		return false
	}
	local := at.In(loc)
	for _, window := range p.Windows {
		if window.allows(local) {
			return true
		}
	}
	return false
}

// NextOpen returns the earliest window-opening instant at or after at (in
// the policy location) and true when one exists within the following week.
func (p LowPeakPolicy) NextOpen(at time.Time) (time.Time, bool) {
	if !p.Enabled || len(p.Windows) == 0 {
		return time.Time{}, false
	}
	loc, err := p.Location()
	if err != nil {
		return time.Time{}, false
	}
	nowLocal := at.In(loc)
	var best time.Time
	consider := func(candidate time.Time) {
		if candidate.Before(at) {
			return
		}
		if best.IsZero() || candidate.Before(best) {
			best = candidate
		}
	}
	for _, window := range p.Windows {
		start, _ := parseClock(window.Start)
		hour := int(start / time.Hour)
		minute := int((start % time.Hour) / time.Minute)
		second := int((start % time.Minute) / time.Second)
		for offset := 0; offset <= 7; offset++ {
			day := nowLocal.AddDate(0, 0, offset)
			if len(window.Days) > 0 {
				wanted := int(day.Weekday())
				matched := false
				for _, d := range window.Days {
					if d == wanted {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			candidate := time.Date(day.Year(), day.Month(), day.Day(), hour, minute, second, 0, loc).UTC()
			consider(candidate)
		}
	}
	if best.IsZero() {
		return time.Time{}, false
	}
	return best, true
}

// GovernancePolicy is the per-route probing governance contract. The zero
// value means an unlimited budget with no low-peak restriction, preserving
// the baseline synchronous probe behavior.
type GovernancePolicy struct {
	// Budget is the cumulative active-probe time allowance for one logical
	// entry. It is consumed by measured attempt time and survives restart via
	// the durable governance ledger. Zero means unlimited.
	Budget time.Duration `json:"probe_time_budget"`
	// LowPeak gates when new active probes may be sent.
	LowPeak LowPeakPolicy `json:"low_peak"`
	// LateReceiptWindow bounds how long an open pending attempt may still
	// accept a late receipt after its attempt deadline. Zero uses the default.
	LateReceiptWindow time.Duration `json:"late_receipt_window"`
	// WaitForWindow makes Measure block until a low-peak window opens instead
	// of returning low_peak_closed immediately.
	WaitForWindow bool `json:"wait_for_window"`
	// MaxWait caps the blocking wait for a low-peak window. Zero means the
	// request context deadline is the only bound.
	MaxWait time.Duration `json:"max_wait"`
}

const DefaultLateReceiptWindow = 5 * time.Minute

func (p GovernancePolicy) Validate() error {
	if p.Budget < 0 {
		return errors.New("probe time budget cannot be negative")
	}
	if p.LateReceiptWindow < 0 || p.MaxWait < 0 {
		return errors.New("governance durations cannot be negative")
	}
	if err := p.LowPeak.Validate(); err != nil {
		return err
	}
	return nil
}

func (p GovernancePolicy) LateWindow() time.Duration {
	if p.LateReceiptWindow > 0 {
		return p.LateReceiptWindow
	}
	return DefaultLateReceiptWindow
}

// MeasureState is the explicit probe/governance outcome returned by the
// governed entry point. It keeps proven and pending states distinguishable.
type MeasureState string

const (
	// MeasureProven means the current generation already carries converged
	// verified evidence; no new attempt was sent.
	MeasureProven MeasureState = "proven"
	// MeasureCompleted means this run sent attempts and reached convergence.
	MeasureCompleted MeasureState = "completed"
	// MeasureBudgetExhausted means the per-entry time budget is spent; open
	// pending attempts keep their attribution for late receipts.
	MeasureBudgetExhausted MeasureState = "budget_exhausted"
	// MeasureWindowClosed means the low-peak gate rejected active probing.
	MeasureWindowClosed MeasureState = "low_peak_closed"
	// MeasureWaitTimeout means the blocking wait for a low-peak window ended
	// without the window opening.
	MeasureWaitTimeout MeasureState = "window_wait_timeout"
	// MeasureAttemptLimit means the per-run maximum attempt count was reached.
	MeasureAttemptLimit MeasureState = "attempt_limit"
	// MeasureFallback means loss/untrusted behavior forced the conservative
	// fallback path.
	MeasureFallback MeasureState = "fallback"
)

// ResultStatus values extend the proof status vocabulary with governance
// stops. Proof.Status already uses ResultStatus.
const (
	StatusBudgetExhausted ResultStatus = "budget_exhausted"
	StatusWindowClosed    ResultStatus = "low_peak_closed"
)

// WindowStatus is the observable low-peak gate state at one instant.
type WindowStatus struct {
	Allowed    bool          `json:"allowed"`
	At         time.Time     `json:"at"`
	Timezone   string        `json:"timezone,omitempty"`
	NextOpenAt time.Time     `json:"next_open_at,omitempty"`
	Waiting    bool          `json:"waiting,omitempty"`
	Waited     time.Duration `json:"waited,omitempty"`
}
