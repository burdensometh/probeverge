package control

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
)

type AuditSeverity string

const (
	SeverityInfo    AuditSeverity = "info"
	SeverityWarning AuditSeverity = "warning"
	SeverityError   AuditSeverity = "error"
)

type Finding struct {
	Severity AuditSeverity `json:"severity"`
	Code     string        `json:"code"`
	Subject  string        `json:"subject"`
	Detail   string        `json:"detail"`
}

type AuditReport struct {
	At              time.Time              `json:"at"`
	Healthy         bool                   `json:"healthy"`
	Routes          int                    `json:"routes"`
	EvidenceRecords int                    `json:"evidence_records"`
	Messages        int                    `json:"messages"`
	Findings        []Finding              `json:"findings,omitempty"`
	PathSummaries   []PathAuditSummary     `json:"path_summaries"`
	MessageStates   map[assembly.State]int `json:"message_states"`
}

type PathAuditSummary struct {
	Identity           pathspec.Identity  `json:"identity"`
	Active             bool               `json:"active"`
	ProvenSafe         int                `json:"proven_safe,omitempty"`
	ProvenTooBig       int                `json:"proven_too_big,omitempty"`
	PublishedDatagram  int                `json:"published_datagram,omitempty"`
	EvidenceEvents     int                `json:"evidence_events,omitempty"`
	DeliveryReferences int                `json:"delivery_references,omitempty"`
	BackoffStage       cache.BackoffStage `json:"backoff_stage,omitempty"`
	NextAttemptAt      time.Time          `json:"next_attempt_at,omitempty"`
	BackoffReason      string             `json:"backoff_reason,omitempty"`
	DegradedToSeed     bool               `json:"degraded_to_seed,omitempty"`
	Expired            bool               `json:"expired"`
	InvalidReason      string             `json:"invalid_reason,omitempty"`
}

func (s *Service) Audit() AuditReport {
	now := s.now().UTC()
	routes := s.Routes()
	records := s.store.List()
	messages := s.assembly.List()
	report := AuditReport{At: now, Healthy: true, Routes: len(routes), EvidenceRecords: len(records), Messages: len(messages), MessageStates: make(map[assembly.State]int)}
	active := make(map[string]RouteView, len(routes))
	for _, route := range routes {
		active[route.Definition.Identity().Canonical()] = route
	}
	for _, record := range records {
		summary := PathAuditSummary{Identity: record.Identity, ProvenSafe: record.ProvenSafe, ProvenTooBig: record.ProvenTooBig, PublishedDatagram: record.PublishedDatagram, EvidenceEvents: len(record.Evidence), InvalidReason: record.InvalidReason, Active: record.Active(now), Expired: !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt), BackoffStage: record.Backoff.Stage, NextAttemptAt: record.Backoff.NextAttemptAt, BackoffReason: record.Backoff.Reason, DegradedToSeed: record.Backoff.DegradedToSeed}
		for _, count := range record.DeliveryRefs {
			summary.DeliveryReferences += int(count)
		}
		if err := record.Validate(); err != nil {
			report.add(SeverityError, "invalid_evidence_record", record.Identity.Canonical(), err.Error())
		}
		if record.Backoff.Stage == cache.BackoffStageBlackhole {
			report.add(SeverityWarning, "path_blackhole", record.Identity.Canonical(), record.Backoff.Reason)
		} else if record.Backoff.Stage == cache.BackoffStageTransient {
			report.add(SeverityInfo, "path_brief_loss_backoff", record.Identity.Canonical(), record.Backoff.Reason)
		}
		_, routeActive := active[record.Identity.Canonical()]
		if routeActive && !summary.Active {
			report.add(SeverityError, "active_route_without_active_evidence", record.Identity.Canonical(), "active router is paired with expired or invalidated evidence")
		}
		if !routeActive && summary.Active && summary.DeliveryReferences == 0 {
			report.add(SeverityWarning, "orphan_active_evidence", record.Identity.Canonical(), "evidence is active although its route generation is not")
		}
		report.PathSummaries = append(report.PathSummaries, summary)
	}
	for _, route := range routes {
		if _, ok := findRecord(records, route.Definition.Identity()); !ok {
			report.add(SeverityInfo, "route_not_measured", route.Definition.Identity().Canonical(), "route has no evidence record yet")
		}
	}
	for _, message := range messages {
		report.MessageStates[message.State]++
		record, ok := findRecord(records, message.Identity)
		if !ok {
			report.add(SeverityError, "message_without_evidence", message.MessageID, "assembly refers to a missing path record")
			continue
		}
		if message.LeaseHeld && record.DeliveryRefs[message.MessageID] == 0 {
			report.add(SeverityError, "message_lease_missing", message.MessageID, "assembly says a lease is held but the cache has none")
		}
		if !message.LeaseHeld && record.DeliveryRefs[message.MessageID] > 0 {
			report.add(SeverityWarning, "stale_cache_lease", message.MessageID, "cache retains a lease already released by assembly")
		}
		if message.State == assembly.StateComplete && message.Covered != message.Total {
			report.add(SeverityError, "incomplete_coverage_marked_complete", message.MessageID, fmt.Sprintf("covered=%d total=%d", message.Covered, message.Total))
		}
	}
	sort.Slice(report.PathSummaries, func(i, j int) bool {
		return report.PathSummaries[i].Identity.Canonical() < report.PathSummaries[j].Identity.Canonical()
	})
	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].Severity != report.Findings[j].Severity {
			return report.Findings[i].Severity > report.Findings[j].Severity
		}
		if report.Findings[i].Code != report.Findings[j].Code {
			return report.Findings[i].Code < report.Findings[j].Code
		}
		return report.Findings[i].Subject < report.Findings[j].Subject
	})
	return report
}

func (r *AuditReport) add(severity AuditSeverity, code, subject, detail string) {
	r.Findings = append(r.Findings, Finding{Severity: severity, Code: code, Subject: subject, Detail: detail})
	if severity == SeverityError {
		r.Healthy = false
	}
}

func findRecord(records []cache.Record, identity pathspec.Identity) (cache.Record, bool) {
	for _, record := range records {
		if record.Identity.Canonical() == identity.Canonical() {
			return record, true
		}
	}
	return cache.Record{}, false
}

func (r AuditReport) RequireHealthy() error {
	if r.Healthy {
		return nil
	}
	for _, finding := range r.Findings {
		if finding.Severity == SeverityError {
			return fmt.Errorf("%s (%s): %s", finding.Code, finding.Subject, finding.Detail)
		}
	}
	return errors.New("audit is unhealthy without an error finding")
}
