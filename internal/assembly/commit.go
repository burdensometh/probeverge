package assembly

import (
	"errors"
	"fmt"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
)

// Recovery blocking codes.
const (
	RecoveryCodeEvidenceMissing  = "evidence_commit_missing"
	RecoveryCodeEvidenceMismatch = "evidence_commit_mismatch"
	RecoveryCodeContract         = "contract_disagreement"
	RecoveryCodeCorruptEvent     = "corrupt_durable_event"
	RecoveryCodeOverlap          = "overlap_in_durable_log"
	RecoveryCodeCompletion       = "completion_invalid"
)

var (
	// ErrEvidenceCommitNotFound means the exact evidence commit a recovered
	// interval set was bound to is absent from the evidence history. Recovery
	// must stop rather than re-validate against the current path record.
	ErrEvidenceCommitNotFound = errors.New("evidence commit not found")
	// ErrEvidenceCommitMismatch means the found commit does not carry the
	// path generation, digest or published budget the frames were accepted
	// under.
	ErrEvidenceCommitMismatch = errors.New("evidence commit does not match recovered intervals")
	// ErrCommitResolverRequired is returned when durable events are recovered
	// without a way to resolve their evidence commits.
	ErrCommitResolverRequired = errors.New("commit resolver is required to recover durable messages")
	// ErrRecoveryNotFresh is returned when recovery is attempted on a manager
	// that already holds state.
	ErrRecoveryNotFresh = errors.New("assembly recovery requires a fresh manager")
)

// EvidenceBinding names the exact evidence commit that authorized a message's
// accepted byte intervals. It is persisted with every durable frame event so
// restart recovery can prove the recovered ranges and the path evidence are
// from the same committed state.
type EvidenceBinding struct {
	Seq             int64             `json:"seq"`
	Hash            string            `json:"hash,omitempty"`
	Identity        pathspec.Identity `json:"identity"`
	PathDigest      string            `json:"path_digest"`
	Generation      uint64            `json:"generation"`
	PublishedBudget int               `json:"published_budget"`
	RecordUpdatedAt time.Time         `json:"record_updated_at,omitempty"`
}

func (b EvidenceBinding) Validate() error {
	if err := b.Identity.Validate(); err != nil {
		return err
	}
	if b.PathDigest == "" {
		return errors.New("evidence binding requires path digest")
	}
	if b.PublishedBudget <= 0 {
		return errors.New("evidence binding requires positive published budget")
	}
	return nil
}

// CommitResolver resolves a persisted binding to the EXACT committed evidence
// record. Implementations must never substitute the current record for a
// missing or different historical commit.
type CommitResolver interface {
	ResolveEvidenceCommit(binding EvidenceBinding) (cache.Record, error)
}

// RecoveryBlockedError is the explicit, non-recoverable failure raised when a
// restart cannot tie recovered interval history to its original evidence
// commit or when the durable log is internally inconsistent. The process
// should refuse to serve the recovered state; operators must restore the
// original evidence journal or quarantine the state directory.
type RecoveryBlockedError struct {
	MessageID string
	Code      string
	Detail    string
	Binding   *EvidenceBinding
	Cause     error
}

func (e *RecoveryBlockedError) Error() string {
	msg := fmt.Sprintf("receiver recovery blocked for message %q: %s", e.MessageID, e.Code)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.Binding != nil && e.Binding.Seq > 0 {
		msg += fmt.Sprintf(" (evidence commit seq=%d hash=%s…)", e.Binding.Seq, truncateHash(e.Binding.Hash))
	}
	if e.Cause != nil {
		msg += " (" + e.Cause.Error() + ")"
	}
	return msg
}

func (e *RecoveryBlockedError) Unwrap() error { return e.Cause }

func truncateHash(hash string) string {
	if len(hash) <= 12 {
		return hash
	}
	return hash[:12]
}

func blockedError(messageID, code, detail string, binding *EvidenceBinding, cause error) *RecoveryBlockedError {
	return &RecoveryBlockedError{MessageID: messageID, Code: code, Detail: detail, Binding: binding, Cause: cause}
}

// resolveBinding resolves the exact commit and verifies every fingerprint
// field against the binding. This is the single same-commit gate used by
// recovery.
func resolveBinding(binding EvidenceBinding, resolver CommitResolver) (cache.Record, error) {
	if resolver == nil {
		return cache.Record{}, ErrCommitResolverRequired
	}
	if err := binding.Validate(); err != nil {
		return cache.Record{}, err
	}
	record, err := resolver.ResolveEvidenceCommit(binding)
	if err != nil {
		return cache.Record{}, err
	}
	if record.Identity.Canonical() != binding.Identity.Canonical() {
		return cache.Record{}, fmt.Errorf("%w: identity %s != bound %s",
			ErrEvidenceCommitMismatch, record.Identity.Canonical(), binding.Identity.Canonical())
	}
	if binding.PathDigest != "" && record.Identity.Key.Digest() != binding.PathDigest {
		return cache.Record{}, fmt.Errorf("%w: path digest of commit %s != binding %s",
			ErrEvidenceCommitMismatch, record.Identity.Key.Digest(), binding.PathDigest)
	}
	if binding.Generation != 0 && record.Identity.Generation != binding.Generation {
		return cache.Record{}, fmt.Errorf("%w: generation %d != bound %d",
			ErrEvidenceCommitMismatch, record.Identity.Generation, binding.Generation)
	}
	if binding.PublishedBudget > 0 && record.PublishedDatagram != binding.PublishedBudget {
		return cache.Record{}, fmt.Errorf("%w: published datagram %d != bound budget %d",
			ErrEvidenceCommitMismatch, record.PublishedDatagram, binding.PublishedBudget)
	}
	if !binding.RecordUpdatedAt.IsZero() && !record.UpdatedAt.Equal(binding.RecordUpdatedAt) {
		return cache.Record{}, fmt.Errorf("%w: record updated_at %s != bound %s",
			ErrEvidenceCommitMismatch, record.UpdatedAt.UTC().Format(time.RFC3339Nano), binding.RecordUpdatedAt.UTC().Format(time.RFC3339Nano))
	}
	return record, nil
}
