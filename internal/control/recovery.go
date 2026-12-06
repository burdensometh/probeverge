package control

import (
	"fmt"

	"probeverge/internal/assembly"
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

// RecoveryReport is the operator-visible result of restart recovery.
type RecoveryReport struct {
	EvidenceJournal      string `json:"evidence_journal,omitempty"`
	AssemblyJournal      string `json:"assembly_journal,omitempty"`
	EvidenceCommits      int    `json:"evidence_commits"`
	AlreadyRecovered     bool   `json:"already_recovered,omitempty"`
	LeaseReconciliations int    `json:"lease_reconciliations"`
	DanglingRefsReleased int    `json:"dangling_refs_released"`
	assembly.RecoveryReport
}

// serviceCommitResolver resolves assembly bindings against the exact evidence
// commit history loaded from the evidence journal. It has no current-record
// fallback: a missing or altered commit is a blocking error.
type serviceCommitResolver struct {
	index *cache.CommitIndex
}

func (r *serviceCommitResolver) ResolveEvidenceCommit(binding assembly.EvidenceBinding) (cache.Record, error) {
	if binding.Seq > 0 {
		commit, ok := r.index.Get(binding.Seq)
		if !ok {
			return cache.Record{}, fmt.Errorf("%w: commit seq %d is absent from the evidence journal",
				assembly.ErrEvidenceCommitNotFound, binding.Seq)
		}
		if binding.Hash != "" && commit.Hash != binding.Hash {
			return cache.Record{}, fmt.Errorf("%w: commit seq %d content hash does not match the binding",
				assembly.ErrEvidenceCommitMismatch, binding.Seq)
		}
		return commit.Entry.Record.Clone(), nil
	}
	// Fingerprint-only path for bindings without an ordinal (e.g. logs
	// produced by embedded in-memory setups). Match the exact record
	// fingerprint; never merely the identity's latest record.
	for _, commit := range r.index.All() {
		record := commit.Entry.Record
		if record.Identity.Canonical() != binding.Identity.Canonical() {
			continue
		}
		if binding.PathDigest != "" && record.Identity.Key.Digest() != binding.PathDigest {
			continue
		}
		if binding.Generation != 0 && record.Identity.Generation != binding.Generation {
			continue
		}
		if binding.PublishedBudget > 0 && record.PublishedDatagram != binding.PublishedBudget {
			continue
		}
		if !binding.RecordUpdatedAt.IsZero() && !record.UpdatedAt.Equal(binding.RecordUpdatedAt) {
			continue
		}
		return record.Clone(), nil
	}
	return cache.Record{}, fmt.Errorf("%w: no evidence commit matches %s published budget %d",
		assembly.ErrEvidenceCommitNotFound, binding.Identity.Canonical(), binding.PublishedBudget)
}

// bindEvidenceCommit stamps the exact evidence record version the frame
// policy was resolved from (identity, published budget and record timestamp),
// including its journal sequence and content hash. The manager invokes this
// while holding the assembly lock immediately after the delivery pin, but
// matching on the policy record fingerprint — rather than the newest commit
// for the path — keeps the binding tied to the evidence that actually
// authorized the frame even when probes for the same path run concurrently.
func (s *Service) bindEvidenceCommit(identity pathspec.Identity, policy fragment.FragmentPolicy) (assembly.EvidenceBinding, error) {
	binding := assembly.EvidenceBinding{
		Identity:        identity,
		PathDigest:      identity.Key.Digest(),
		Generation:      identity.Generation,
		PublishedBudget: policy.PublishedDatagram,
		RecordUpdatedAt: policy.EvidenceUpdatedAt,
	}
	if s.commitIndex != nil {
		if commit, ok := s.commitIndex.FindRecordVersion(identity.Canonical(), policy.PublishedDatagram, policy.EvidenceUpdatedAt); ok {
			record := commit.Entry.Record
			binding.Seq = commit.Seq
			binding.Hash = commit.Hash
			binding.Identity = record.Identity
			binding.PathDigest = record.Identity.Key.Digest()
			binding.Generation = record.Identity.Generation
			binding.PublishedBudget = record.PublishedDatagram
			binding.RecordUpdatedAt = record.UpdatedAt
		}
	}
	return binding, nil
}

// Recover replays the evidence journal and the durable assembly log and
// restores the receiver. It is invoked automatically when persistence paths
// are configured and is idempotent afterwards. A commit-binding failure
// returns *assembly.RecoveryBlockedError and the service must not serve the
// recovered state.
func (s *Service) Recover() (RecoveryReport, error) {
	s.mu.Lock()
	if s.recoveryDone {
		report := s.recoveryReport
		s.mu.Unlock()
		report.AlreadyRecovered = true
		return report, nil
	}
	s.mu.Unlock()

	report := RecoveryReport{
		EvidenceJournal: s.evidenceJournalPath,
		AssemblyJournal: s.assemblyJournalPath,
	}

	if s.evidenceJournalPath != "" {
		commits, err := cache.ReadJournalCommitsFile(s.evidenceJournalPath)
		if err != nil {
			return report, fmt.Errorf("read evidence journal %s: %w", s.evidenceJournalPath, err)
		}
		if err := s.commitIndex.Reset(commits); err != nil {
			return report, err
		}
		entries := make([]cache.JournalEntry, 0, len(commits))
		for _, commit := range commits {
			entries = append(entries, commit.Entry)
		}
		records, err := cache.ReplayJournal(entries)
		if err != nil {
			return report, fmt.Errorf("replay evidence journal: %w", err)
		}
		if err := s.store.Replace(records); err != nil {
			return report, err
		}
		report.EvidenceCommits = len(commits)
	}

	var events []assembly.DurableEvent
	if s.assemblyJournalPath != "" {
		loaded, err := assembly.ReadDurableEventsFile(s.assemblyJournalPath)
		if err != nil {
			return report, fmt.Errorf("read assembly journal %s: %w", s.assemblyJournalPath, err)
		}
		events = loaded
	}

	assemblyReport, err := s.assembly.Recover(events, &serviceCommitResolver{index: s.commitIndex})
	report.RecoveryReport = assemblyReport
	if err != nil {
		// Do not mark recovery done: an operator may restore the evidence
		// journal and call Recover again on a fresh process. Within this
		// process the manager may hold partial local maps only on a successful
		// replay; a blocked replay leaves it untouched because Recover builds
		// state in local maps and assigns only on success.
		return report, err
	}

	// The evidence journal replay already reconstructed Pin/Unpin reference
	// counts. Mirror them onto the restored message flags without re-pinning.
	report.LeaseReconciliations = s.assembly.SyncLeases(func(identity pathspec.Identity, messageID string) bool {
		record, ok := s.store.Get(identity)
		return ok && record.DeliveryRefs[messageID] > 0
	})

	// Release evidence references left by the narrow crash window between a
	// Pin append and the first durable frame event. Such refs have no
	// restored message and no tombstone.
	report.DanglingRefsReleased = s.reconcileDanglingLeases()

	s.mu.Lock()
	s.recoveryDone = true
	s.recoveryReport = report
	s.mu.Unlock()
	return report, nil
}

// reconcileDanglingLeases unpins delivery references that no assembly message
// or tombstone owns. Only references already present in the replayed evidence
// journal are touched; every released path record thereby becomes eligible
// for invalidation/cleanup.
func (s *Service) reconcileDanglingLeases() int {
	released := 0
	for _, record := range s.store.List() {
		for messageID, count := range record.DeliveryRefs {
			if _, ok := s.assembly.View(messageID); ok {
				continue
			}
			if s.assembly.IsTombstone(messageID) {
				continue
			}
			for i := 0; i < int(count); i++ {
				if err := s.store.Unpin(record.Identity, messageID); err != nil {
					break
				}
				released++
			}
		}
	}
	return released
}
