package probe

import (
	"testing"
	"time"
)

func TestLowPeakWindowMatchingAndOvernight(t *testing.T) {
	day := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) // Sunday noon UTC
	overnight := LowPeakWindow{Start: "02:00", End: "06:00"}
	if overnight.allows(time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)) != true {
		t.Fatal("03:00 should be inside 02:00-06:00")
	}
	if overnight.allows(day) != false {
		t.Fatal("noon should be outside 02:00-06:00")
	}
	wrap := LowPeakWindow{Start: "22:00", End: "02:00"}
	if wrap.allows(time.Date(2026, 12, 6, 23, 30, 0, 0, time.UTC)) != true {
		t.Fatal("23:30 should be inside overnight window")
	}
	if wrap.allows(time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC)) != true {
		t.Fatal("01:00 should be inside overnight window")
	}
	if wrap.allows(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)) != false {
		t.Fatal("noon should be outside overnight window")
	}
	withSeconds := LowPeakWindow{Start: "01:02:03", End: "01:02:04"}
	if err := withSeconds.Validate(); err != nil {
		t.Fatal(err)
	}
	if !withSeconds.allows(time.Date(2026, 12, 6, 1, 2, 3, 500_000_000, time.UTC)) {
		t.Fatal("01:02:03.5 should be inside second-precision window")
	}
}

func TestLowPeakWeekdayFilter(t *testing.T) {
	// 2026-12-06 is a Sunday (weekday 0); restrict to Mondays (1).
	window := LowPeakWindow{Start: "00:00", End: "23:59", Days: []int{1}}
	sunday := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	monday := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if window.allows(sunday) {
		t.Fatal("Sunday must not match Monday-only window")
	}
	if !window.allows(monday) {
		t.Fatal("Monday must match Monday-only window")
	}
}

func TestLowPeakPolicyAllowsAndNextOpen(t *testing.T) {
	policy := LowPeakPolicy{Enabled: true, Timezone: "UTC", Windows: []LowPeakWindow{{Start: "02:00", End: "06:00"}}}
	closed := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if policy.Allows(closed) {
		t.Fatal("policy should be closed at noon")
	}
	next, ok := policy.NextOpen(closed)
	if !ok {
		t.Fatal("expected next open")
	}
	if want := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC); !next.Equal(want) {
		t.Fatalf("next open=%s want %s", next, want)
	}
	inside := time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)
	if !policy.Allows(inside) {
		t.Fatal("policy should allow inside window")
	}
	if _, ok := policy.NextOpen(inside); !ok {
		// NextOpen returns the window start at or after `at`; the same day
		// 02:00 is before 03:00 so the next candidate is tomorrow 02:00.
		t.Fatal("expected a future opening candidate")
	}
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	disabled := LowPeakPolicy{}
	if !disabled.Allows(closed) {
		t.Fatal("disabled policy must always allow")
	}
	bad := LowPeakPolicy{Enabled: true, Windows: []LowPeakWindow{{Start: "25:00", End: "06:00"}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid clock accepted")
	}
	badTZ := LowPeakPolicy{Enabled: true, Timezone: "Not/AZone", Windows: []LowPeakWindow{{Start: "02:00", End: "06:00"}}}
	if err := badTZ.Validate(); err == nil {
		t.Fatal("unknown timezone accepted")
	}
}

func TestGovernancePolicyValidationAndDefaultWindow(t *testing.T) {
	policy := GovernancePolicy{Budget: -1}
	if err := policy.Validate(); err == nil {
		t.Fatal("negative budget accepted")
	}
	policy = GovernancePolicy{LowPeak: LowPeakPolicy{Enabled: true}}
	if err := policy.Validate(); err == nil {
		t.Fatal("enabled low-peak without windows accepted")
	}
	if got := (GovernancePolicy{}).LateWindow(); got != DefaultLateReceiptWindow {
		t.Fatalf("default late window=%s", got)
	}
	custom := GovernancePolicy{LateReceiptWindow: 30 * time.Second}
	if custom.LateWindow() != 30*time.Second {
		t.Fatal("custom late window not honored")
	}
}
