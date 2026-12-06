package assembly

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

type staticCommitResolver struct {
	records  map[int64]cache.Record
	fallback *cache.Record
}

func (r *staticCommitResolver) ResolveEvidenceCommit(binding EvidenceBinding) (cache.Record, error) {
	if record, ok := r.records[binding.Seq]; ok {
		return record.Clone(), nil
	}
	if r.fallback != nil {
		return r.fallback.Clone(), nil
	}
	return cache.Record{}, fmt.Errorf("%w: seq %d", ErrEvidenceCommitNotFound, binding.Seq)
}

func recoveryIdentity() pathspec.Identity {
	return pathspec.Identity{Key: pathspec.Key{
		RouteID: "rec", Source: "127.0.0.1:10001", Target: "127.0.0.1:10002", Family: pathspec.FamilyIPv4,
	}, Generation: 1}
}

func recoveryPayload(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + i/13)
	}
	return data
}

// recoverySetup builds a durable manager (m1) that writes events to an
// in-memory log and a fresh manager (m2) used to replay them, plus the shared
// evidence store and the split frames.
func recoverySetup(t *testing.T, keepTime time.Duration) (m1, m2 *Manager, log *MemoryDurableLog, resolver *staticCommitResolver, store *cache.Store, identity pathspec.Identity, frames []fragment.Frame, want []byte, record cache.Record) {
	t.Helper()
	now := time.Now
	identity = recoveryIdentity()
	store = cache.NewStore(now, cache.NopJournal{})
	record, err := store.Seed(identity, 100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want = recoveryPayload(100)
	budget := fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36, EvidenceUpdatedAt: record.UpdatedAt}
	frames, err = fragment.Split(want, budget, fragment.SplitOptions{MessageID: "rec-message"})
	if err != nil {
		t.Fatal(err)
	}
	policy := func(got pathspec.Identity, published int) (fragment.FragmentPolicy, error) {
		return fragment.FragmentPolicy{
			Identity: got, PublishedDatagram: published, ProtocolOverhead: 64,
			AllowedContracts:  map[string]bool{"byte-range-v2": true},
			EvidenceUpdatedAt: record.UpdatedAt, MaxEvidenceAge: time.Hour, Now: now,
		}, nil
	}
	limits := DefaultLimits()
	if keepTime >= 0 {
		limits.CompletedKeepTime = keepTime
	}
	log = NewMemoryDurableLog()
	binding := EvidenceBinding{
		Seq: 1, Hash: "0123456789abcdef0123456789abcdef",
		Identity: identity, PathDigest: identity.Key.Digest(), Generation: 1,
		PublishedBudget: 100, RecordUpdatedAt: record.UpdatedAt,
	}
	binder := func(pathspec.Identity, fragment.FragmentPolicy) (EvidenceBinding, error) {
		return binding, nil
	}
	resolver = &staticCommitResolver{records: map[int64]cache.Record{1: record}}
	m1, err = NewManagerWithOptions(limits, PolicyFunc(policy), store, now,
		WithDurableLog(log), WithCommitResolver(resolver), WithCommitBinder(binder))
	if err != nil {
		t.Fatal(err)
	}
	m2, err = NewManagerWithOptions(limits, PolicyFunc(policy), store, now,
		WithCommitResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	return m1, m2, log, resolver, store, identity, frames, want, record
}

func bindingResolver(record cache.Record) CommitResolver {
	return &staticCommitResolver{records: map[int64]cache.Record{1: record}}
}

func TestRecoverPartialMessageAndContinue(t *testing.T) {
	m1, m2, log, _, _, identity, frames, want, record := recoverySetup(t, time.Hour)
	// Accept frames 0 ([0,36)) and 2 ([72,100)); leave frame 1 ([36,72)).
	for _, index := range []int{0, 2} {
		receipt, err := m1.Accept(frames[index], identity)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == StateRejected {
			t.Fatalf("frame %d rejected: %#v", index, receipt)
		}
	}
	if len(log.Events()) != 2 {
		t.Fatalf("durable events=%d want 2", len(log.Events()))
	}

	report, err := m2.Recover(log.Events(), bindingResolver(record))
	if err != nil {
		t.Fatalf("recovery failed: %v", err)
	}
	if report.Messages != 1 || report.Collecting != 1 || report.RestoredFrames != 2 ||
		report.BufferedBytes != len(frames[0].Payload)+len(frames[2].Payload) {
		t.Fatalf("unexpected recovery report %#v", report)
	}
	view, ok := m2.View("rec-message")
	if !ok {
		t.Fatal("recovered message missing")
	}
	if view.State != StateCollecting || view.Covered != 64 {
		t.Fatalf("unexpected view %#v", view)
	}
	missing := view.Missing
	if len(missing) != 1 || missing[0] != (Interval{Start: 36, End: 72}) {
		t.Fatalf("missing intervals=%v want [[36,72)]", missing)
	}

	// The restarted receiver continues with the missing frame.
	receipt, err := m2.Accept(frames[1], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != StateComplete || receipt.Code != "complete" {
		t.Fatalf("completion receipt=%#v", receipt)
	}
	data, ok := m2.Data("rec-message")
	if !ok || !bytes.Equal(data, want) {
		t.Fatalf("recovered+completed bytes mismatch ok=%v", ok)
	}
}

func TestRecoverCompletedUnackedReturnsSameResultAndLease(t *testing.T) {
	m1, m2, log, _, store, identity, frames, want, record := recoverySetup(t, time.Hour)
	for _, index := range []int{2, 0, 1} { // out of order
		if _, err := m1.Accept(frames[index], identity); err != nil {
			t.Fatal(err)
		}
	}
	data1, ok := m1.Data("rec-message")
	if !ok || !bytes.Equal(data1, want) {
		t.Fatal("original completion missing")
	}
	// The completed-but-unacknowledged delivery holds the evidence lease.
	before, exists := store.Get(identity)
	if !exists || before.DeliveryRefs["rec-message"] == 0 {
		t.Fatalf("expected active delivery reference, refs=%#v exists=%v", before.DeliveryRefs, exists)
	}
	if _, err := store.Invalidate(identity, "route change"); err == nil {
		t.Fatal("completed unacked message lost evidence protection")
	}

	report, err := m2.Recover(log.Events(), bindingResolver(record))
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete != 1 || report.Messages != 1 {
		t.Fatalf("report=%#v want one complete", report)
	}
	data2, ok := m2.Data("rec-message")
	if !ok || !bytes.Equal(data2, data1) || !bytes.Equal(data2, want) {
		t.Fatal("restart did not return the same completed bytes")
	}
	view, _ := m2.View("rec-message")
	if view.MessageDigest != fragment.Digest(want) || view.State != StateComplete || !view.LeaseHeld {
		t.Fatalf("restored view wrong: %#v", view)
	}
	// Reconcile lease flags with the replayed evidence references (no re-Pin).
	changed := m2.SyncLeases(func(id pathspec.Identity, messageID string) bool {
		rec, ok := store.Get(id)
		return ok && rec.DeliveryRefs[messageID] > 0
	})
	if changed != 0 {
		t.Fatalf("lease flag changed unexpectedly: %d", changed)
	}
	// Acknowledge after restart releases the lease; invalidation then succeeds.
	if err := m2.Acknowledge("rec-message"); err != nil {
		t.Fatal(err)
	}
	after, _ := store.Get(identity)
	if after.DeliveryRefs["rec-message"] != 0 {
		t.Fatalf("lease still referenced after ack: %#v", after.DeliveryRefs)
	}
	if _, err := store.Invalidate(identity, "route change"); err != nil {
		t.Fatalf("evidence not releasable after ack: %v", err)
	}
}

func TestRecoverBlocksWhenEvidenceCommitMissing(t *testing.T) {
	m1, m2, log, resolver, _, identity, frames, _, _ := recoverySetup(t, time.Hour)
	if _, err := m1.Accept(frames[0], identity); err != nil {
		t.Fatal(err)
	}
	events := log.Events()

	// Resolver has no commit for the binding seq: the original evidence is gone.
	blockingResolver := &staticCommitResolver{records: map[int64]cache.Record{}}
	_, err := m2.Recover(events, blockingResolver)
	var blocked *RecoveryBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("expected RecoveryBlockedError, got %T: %v", err, err)
	}
	if blocked.Code != RecoveryCodeEvidenceMissing {
		t.Fatalf("block code=%q want %q", blocked.Code, RecoveryCodeEvidenceMissing)
	}
	if !errors.Is(err, ErrEvidenceCommitNotFound) {
		t.Fatal("blocked error must wrap ErrEvidenceCommitNotFound")
	}
	if _, ok := m2.View("rec-message"); ok {
		t.Fatal("blocked recovery must not expose restored state")
	}
	// With the original evidence commit available the same log recovers.
	if _, err := m2.Recover(events, resolver); err != nil {
		t.Fatalf("retry with intact evidence should succeed: %v", err)
	}
}

func TestRecoverBlocksWhenEvidenceCommitDoesNotMatch(t *testing.T) {
	m1, m2, log, _, _, identity, frames, _, original := recoverySetup(t, time.Hour)
	if _, err := m1.Accept(frames[0], identity); err != nil {
		t.Fatal(err)
	}
	tampered := original.Clone()
	tampered.PublishedDatagram = 576 // a different current-path value
	badResolver := &staticCommitResolver{records: map[int64]cache.Record{1: tampered}}
	_, err := m2.Recover(log.Events(), badResolver)
	var blocked *RecoveryBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("expected blocked mismatch, got %v", err)
	}
	if blocked.Code != RecoveryCodeEvidenceMismatch {
		t.Fatalf("code=%q want mismatch", blocked.Code)
	}
	if !errors.Is(err, ErrEvidenceCommitMismatch) {
		t.Fatal("must wrap mismatch sentinel")
	}
}

func TestRecoverReleaseMarkerIsTombstoneAndResubmitDoesNotBuffer(t *testing.T) {
	// CompletedKeepTime=0 makes Cleanup evict an acknowledged message at once.
	m1, m2, log, _, _, identity, frames, _, record := recoverySetup(t, 0)
	for _, frame := range frames {
		if _, err := m1.Accept(frame, identity); err != nil {
			t.Fatal(err)
		}
	}
	if err := m1.Acknowledge("rec-message"); err != nil {
		t.Fatal(err)
	}
	result, err := m1.Cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Removed) != 1 || result.ReleasesPersisted != 1 || result.Tombstones != 1 {
		t.Fatalf("cleanup result=%#v", result)
	}
	if !m1.IsTombstone("rec-message") {
		t.Fatal("cleanup did not retain tombstone")
	}

	report, err := m2.Recover(log.Events(), bindingResolver(record))
	if err != nil {
		t.Fatalf("recovery with release marker failed: %v", err)
	}
	if report.Messages != 0 || report.Tombstones != 1 {
		t.Fatalf("report=%#v want only tombstone", report)
	}
	if !m2.IsTombstone("rec-message") {
		t.Fatal("restart did not restore tombstone")
	}
	if len(m2.List()) != 0 || m2.Stats(0).BufferedBytes != 0 {
		t.Fatal("tombstoned message occupies manager state or buffer")
	}
	// Repeated submission after confirmation is answered from the tombstone
	// without allocating any piece or buffer.
	receipt, err := m2.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != StateReleased || receipt.Code != "message_released" {
		t.Fatalf("resubmit receipt=%#v want released/message_released", receipt)
	}
	if len(m2.List()) != 0 || m2.Stats(0).BufferedBytes != 0 {
		t.Fatal("resubmission re-occupied buffer")
	}
	// Repeated acknowledgement of the released ID is idempotent.
	if err := m2.Acknowledge("rec-message"); err != nil {
		t.Fatalf("re-acknowledge failed: %v", err)
	}
}

func TestAckedButNotCleanedRestoresCompleteAndDuplicateIsIdempotent(t *testing.T) {
	m1, m2, log, _, _, identity, frames, want, record := recoverySetup(t, time.Hour)
	for _, frame := range frames {
		if _, err := m1.Accept(frame, identity); err != nil {
			t.Fatal(err)
		}
	}
	if err := m1.Acknowledge("rec-message"); err != nil {
		t.Fatal(err)
	}
	report, err := m2.Recover(log.Events(), bindingResolver(record))
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete != 1 || report.Acked != 1 {
		t.Fatalf("report=%#v", report)
	}
	data, ok := m2.Data("rec-message")
	if !ok || !bytes.Equal(data, want) {
		t.Fatal("acked completed result not returned after restart")
	}
	before := m2.Stats(0).BufferedBytes
	receipt, err := m2.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != StateComplete || receipt.Code != "already_complete" || !receipt.Duplicate {
		t.Fatalf("post-ack duplicate receipt=%#v", receipt)
	}
	if m2.Stats(0).BufferedBytes != before {
		t.Fatal("duplicate submission changed buffered bytes")
	}
	// Ack again is a no-op because the lease was already released durably.
	if err := m2.Acknowledge("rec-message"); err != nil {
		t.Fatalf("idempotent ack failed: %v", err)
	}
}

func TestDurableFrameFailureRollsBackAcceptance(t *testing.T) {
	now := time.Now
	identity := recoveryIdentity()
	store := cache.NewStore(now, cache.NopJournal{})
	if _, err := store.Seed(identity, 100, time.Hour); err != nil {
		t.Fatal(err)
	}
	budget := fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36}
	frames, err := fragment.Split(recoveryPayload(100), budget, fragment.SplitOptions{MessageID: "fail-msg"})
	if err != nil {
		t.Fatal(err)
	}
	policy := func(pathspec.Identity, int) (fragment.FragmentPolicy, error) {
		return fragment.FragmentPolicy{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64,
			AllowedContracts:  map[string]bool{"byte-range-v2": true},
			EvidenceUpdatedAt: now(), MaxEvidenceAge: time.Hour, Now: now}, nil
	}
	log := NewMemoryDurableLog()
	log.FailAt(1)
	manager, err := NewManagerWithOptions(DefaultLimits(), PolicyFunc(policy), store, now, WithDurableLog(log))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Accept(frames[0], identity); err == nil {
		t.Fatal("durable append failure did not surface")
	}
	if _, ok := manager.View("fail-msg"); ok {
		t.Fatal("failed first-frame acceptance left a message shell")
	}
	if manager.Stats(0).BufferedBytes != 0 {
		t.Fatal("failed acceptance leaked buffered bytes")
	}
}
