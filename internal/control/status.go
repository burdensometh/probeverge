package control

import (
	"sort"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
)

// PathBackoffStatus is the per-path-generation scheduling view required by
// the status interface. It always reports the stage and, while a backoff gate
// is armed, the exact next time a probe is allowed and the reason.
type PathBackoffStatus struct {
	Identity          pathspec.Identity  `json:"identity"`
	Stage             cache.BackoffStage `json:"stage"`
	BackoffActive     bool               `json:"backoff_active"`
	LossStreak        int                `json:"loss_streak"`
	Round             int                `json:"round"`
	Delay             time.Duration      `json:"delay,omitempty"`
	Since             time.Time          `json:"since,omitempty"`
	LastLossAt        time.Time          `json:"last_loss_at,omitempty"`
	NextAttemptAt     time.Time          `json:"next_attempt_at,omitempty"`
	WaitRemaining     time.Duration      `json:"wait_remaining,omitempty"`
	AttemptAllowed    bool               `json:"attempt_allowed"`
	Reason            string             `json:"reason,omitempty"`
	ConservativeSeed  int                `json:"conservative_seed"`
	PublishedDatagram int                `json:"published_datagram"`
	ProvenSafe        int                `json:"proven_safe"`
	DegradedToSeed    bool               `json:"degraded_to_seed"`
}

type Status struct {
	At          time.Time                `json:"at"`
	Healthy     bool                     `json:"healthy"`
	RouteCount  int                      `json:"route_count"`
	ProbeEvents int                      `json:"probe_events"`
	Routers     []pathspec.RouterSummary `json:"routers"`
	Backoff     []PathBackoffStatus      `json:"backoff"`
	Assembly    assembly.Stats           `json:"assembly"`
	AuditErrors int                      `json:"audit_errors"`
}

type StatusDelta struct {
	From            time.Time      `json:"from"`
	To              time.Time      `json:"to"`
	Comparable      bool           `json:"comparable"`
	Reason          string         `json:"reason,omitempty"`
	RouteDelta      int            `json:"route_delta"`
	ProbeEventDelta int            `json:"probe_event_delta"`
	MessageDelta    int            `json:"message_delta"`
	BufferedDelta   int            `json:"buffered_delta"`
	CoveredDelta    int            `json:"covered_delta"`
	AuditErrorDelta int            `json:"audit_error_delta"`
	NewRouteEvents  map[string]int `json:"new_route_events,omitempty"`
}

func (s *Service) Status(recentPerRoute, largestMessages int) Status {
	report := s.Audit()
	status := Status{At: s.now().UTC(), Healthy: report.Healthy, RouteCount: report.Routes, Assembly: s.assembly.Stats(largestMessages), Backoff: s.BackoffStatuses()}
	s.mu.RLock()
	for _, router := range s.routers {
		summary := router.Summary(recentPerRoute)
		status.ProbeEvents += summary.Observations
		status.Routers = append(status.Routers, summary)
	}
	s.mu.RUnlock()
	sort.Slice(status.Routers, func(i, j int) bool { return status.Routers[i].Route.Canonical() < status.Routers[j].Route.Canonical() })
	for _, finding := range report.Findings {
		if finding.Severity == SeverityError {
			status.AuditErrors++
		}
	}
	return status
}

// BackoffStatuses returns the loss-backoff stage for every active route
// generation, joined with its durable evidence record. Routes without
// evidence yet report the healthy stage with no gate.
func (s *Service) BackoffStatuses() []PathBackoffStatus {
	now := s.now().UTC()
	views := s.Routes()
	out := make([]PathBackoffStatus, 0, len(views))
	for _, view := range views {
		identity := view.Definition.Identity()
		st := PathBackoffStatus{Identity: identity, Stage: cache.BackoffStageHealthy, AttemptAllowed: true}
		if view.Evidence != nil {
			record := *view.Evidence
			st.ConservativeSeed = record.ConservativeSeed
			st.PublishedDatagram = record.PublishedDatagram
			st.ProvenSafe = record.ProvenSafe
			b := record.Backoff
			if b.Stage != "" {
				st.Stage = b.Stage
			}
			st.BackoffActive = b.Stage == cache.BackoffStageTransient || b.Stage == cache.BackoffStageBlackhole
			st.LossStreak = b.LossStreak
			st.Round = b.Round
			st.Delay = b.Delay
			st.Since = b.Since
			st.LastLossAt = b.LastLossAt
			st.NextAttemptAt = b.NextAttemptAt
			st.Reason = b.Reason
			st.DegradedToSeed = b.DegradedToSeed
			st.AttemptAllowed = b.Due(now)
			st.WaitRemaining = b.WaitRemaining(now)
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity.Canonical() < out[j].Identity.Canonical() })
	return out
}

// CompareStatus reports monotonic activity between two observations. It does
// not treat route removal or cleanup as lost events: per-route event deltas are
// only emitted for identities present in both observations, while aggregate
// gauges retain their signed change.
func CompareStatus(before, after Status) StatusDelta {
	delta := StatusDelta{
		From: before.At, To: after.At,
		RouteDelta:      after.RouteCount - before.RouteCount,
		ProbeEventDelta: after.ProbeEvents - before.ProbeEvents,
		MessageDelta:    after.Assembly.Messages - before.Assembly.Messages,
		BufferedDelta:   after.Assembly.BufferedBytes - before.Assembly.BufferedBytes,
		CoveredDelta:    after.Assembly.CoveredBytes - before.Assembly.CoveredBytes,
		AuditErrorDelta: after.AuditErrors - before.AuditErrors,
		NewRouteEvents:  make(map[string]int),
	}
	if before.At.IsZero() || after.At.IsZero() {
		delta.Reason = "both observations require timestamps"
		return delta
	}
	if after.At.Before(before.At) {
		delta.Reason = "observations are in reverse time order"
		return delta
	}
	previous := make(map[string]int, len(before.Routers))
	for _, router := range before.Routers {
		previous[router.Route.Canonical()] = router.Observations
	}
	for _, router := range after.Routers {
		key := router.Route.Canonical()
		old, existed := previous[key]
		if !existed {
			delta.NewRouteEvents[key] = router.Observations
			continue
		}
		change := router.Observations - old
		if change < 0 {
			delta.Reason = "router observation count moved backwards for " + key
			return delta
		}
		if change > 0 {
			delta.NewRouteEvents[key] = change
		}
	}
	delta.Comparable = true
	return delta
}

func (d StatusDelta) HasActivity() bool {
	if !d.Comparable {
		return false
	}
	if d.RouteDelta != 0 || d.ProbeEventDelta != 0 || d.MessageDelta != 0 || d.BufferedDelta != 0 || d.CoveredDelta != 0 || d.AuditErrorDelta != 0 {
		return true
	}
	for _, count := range d.NewRouteEvents {
		if count != 0 {
			return true
		}
	}
	return false
}
