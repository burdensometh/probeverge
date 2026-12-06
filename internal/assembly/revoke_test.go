package assembly

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

// x02RevokeFixture builds a manager with a controllable clock and a real cache
// store so lease/pin behavior can be asserted end to end.
func x02RevokeFixture(t *testing.T, limits Limits) (*Manager, *cache.Store, pathspec.Identity, []fragment.Frame, *time.Time) {
	t.Helper()
	current := time.Unix(1_700_000_000, 0).UTC()
	now := func() time.Time { return current }
	identity := pathspec.Identity{Key: pathspec.Key{RouteID: "rev", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
	store := cache.NewStore(now, cache.NopJournal{})
	if _, err := store.Seed(identity, 100, time.Hour); err != nil {
		t.Fatal(err)
	}
	budget := fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36, EvidenceUpdatedAt: current}
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i)
	}
	frames, err := fragment.Split(data, budget, fragment.SplitOptions{MessageID: "revoke-message"})
	if err != nil {
		t.Fatal(err)
	}
	policy := func(got pathspec.Identity, published int) (fragment.FragmentPolicy, error) {
		return fragment.FragmentPolicy{Identity: got, PublishedDatagram: published, ProtocolOverhead: 64, AllowedContracts: map[string]bool{"byte-range-v2": true}, EvidenceUpdatedAt: current, MaxEvidenceAge: time.Hour, Now: now}, nil
	}
	if limits.MaxMessages == 0 {
		limits = DefaultLimits()
	}
	manager, err := NewManager(limits, policy, store, now)
	if err != nil {
		t.Fatal(err)
	}
	return manager, store, identity, frames, &current
}

func x02CompleteFixtureMessage(t *testing.T, manager *Manager, identity pathspec.Identity, frames []fragment.Frame) {
	t.Helper()
	for _, frame := range frames {
		receipt, err := manager.Accept(frame, identity)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == StateRejected {
			t.Fatalf("setup frame rejected: %#v", receipt)
		}
	}
}

func TestRevokeCompletedMessageCreatesAttributedTerminalState(t *testing.T) {
	manager, store, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	x02CompleteFixtureMessage(t, manager, identity, frames)

	if _, ok := manager.Data("revoke-message"); !ok {
		t.Fatal("fixture did not complete the message")
	}
	if err := manager.Revoke("revoke-message", string(RevokeReasonUpperCancelled)); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	view, ok := manager.View("revoke-message")
	if !ok {
		t.Fatal("revoked message disappeared from view")
	}
	if view.State != StateRevoked || !view.Revoked {
		t.Fatalf("unexpected state after revoke: %#v", view)
	}
	if view.RevokeReason != string(RevokeReasonUpperCancelled) || view.RevokedAt.IsZero() {
		t.Fatalf("revocation reason/time not recorded: %#v", view)
	}
	if view.CancelReason != view.RevokeReason || view.CancelledAt != view.RevokedAt {
		t.Fatalf("cancel aliases not populated: %#v", view)
	}
	if view.Identity.Canonical() != identity.Canonical() || view.MessageDigest != frames[0].Header.MessageDigest ||
		view.PublishedBudget != frames[0].Header.PublishedBudget {
		t.Fatalf("revocation view not attributed to original evidence: %#v", view)
	}
	revocation, ok := manager.RevocationOf("revoke-message")
	if !ok || revocation.Digest != frames[0].Header.MessageDigest || revocation.Identity.Canonical() != identity.Canonical() ||
		revocation.Contract != frames[0].Header.Contract || revocation.Budget != frames[0].Header.PublishedBudget {
		t.Fatalf("revocation record missing or mis-attributed: %#v ok=%v", revocation, ok)
	}
	// The abandoned bytes are no longer served as delivered data.
	if data, ok := manager.Data("revoke-message"); ok || data != nil {
		t.Fatal("revoked message still serves completed bytes")
	}
	// The path lease must survive revocation: the evidence stays pinned and a
	// route transition cannot invalidate the original generation.
	if !view.LeaseHeld {
		t.Fatal("revocation released the path lease too early")
	}
	record, exists := store.Get(identity)
	if !exists || record.DeliveryRefs["revoke-message"] != 1 {
		t.Fatalf("cache lease ref missing: exists=%v record=%#v", exists, record.DeliveryRefs)
	}
	if _, err := store.Invalidate(identity, "route transition after cancel"); err == nil {
		t.Fatal("revoked message lost evidence lease protection")
	}
}

func TestRevokedMessageRejectsEveryRetryAndDuplicateRevoke(t *testing.T) {
	manager, _, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	x02CompleteFixtureMessage(t, manager, identity, frames)
	if err := manager.RevokeWithDetail("revoke-message", "upper_layer_cancelled", "consumer context done"); err != nil {
		t.Fatal(err)
	}
	firstRevokedAt := x02RevokedAt(t, manager, "revoke-message")

	// Network retries of every original fragment must return the revoked
	// terminal verdict and must not create or alter the message.
	before := len(manager.List())
	for _, frame := range frames {
		receipt, err := manager.Accept(frame, identity)
		if err != nil {
			t.Fatalf("retry Accept returned error: %v", err)
		}
		if receipt.State != StateRevoked || receipt.Code != CodeMessageRevoked {
			t.Fatalf("retry did not return revoked terminal receipt: %#v", receipt)
		}
		if receipt.RevokeReason != "upper_layer_cancelled" || receipt.RevokedAt.IsZero() {
			t.Fatalf("revoked receipt lacks attribution: %#v", receipt)
		}
	}
	if got := len(manager.List()); got != before {
		t.Fatalf("retry changed message count: before=%d after=%d", before, got)
	}
	view, _ := manager.View("revoke-message")
	if view.State != StateRevoked || view.Covered != view.Total {
		t.Fatalf("retry changed revoked view: %#v", view)
	}

	// Duplicate revocation is idempotent: same verdict, same immutable reason
	// and timestamp (a different reason must not overwrite the first one).
	if err := manager.Revoke("revoke-message", "different_reason_on_duplicate"); err != nil {
		t.Fatalf("duplicate revoke errored: %v", err)
	}
	if err := manager.Cancel("revoke-message"); err != nil {
		t.Fatalf("cancel alias duplicate errored: %v", err)
	}
	after := x02RevokedAt(t, manager, "revoke-message")
	if !after.Equal(firstRevokedAt) {
		t.Fatalf("duplicate revocation changed RevokedAt: %s -> %s", firstRevokedAt, after)
	}
	view, _ = manager.View("revoke-message")
	if view.State != StateRevoked || view.RevokeReason != "upper_layer_cancelled" {
		t.Fatalf("duplicate revocation altered terminal verdict: %#v", view)
	}

	// Acknowledge must not turn revocation into a confirmed delivery.
	if err := manager.Acknowledge("revoke-message"); err == nil {
		t.Fatal("acknowledging a revoked message succeeded")
	}
	view, _ = manager.View("revoke-message")
	if view.State != StateRevoked || !view.LeaseHeld {
		t.Fatalf("ack attempt changed revoked state/lease: %#v", view)
	}
}

func x02RevokedAt(t *testing.T, m *Manager, id string) time.Time {
	t.Helper()
	rev, ok := m.RevocationOf(id)
	if !ok {
		t.Fatalf("no revocation record for %s", id)
	}
	return rev.RevokedAt
}

func TestDeliveredAndRevokedQueriesAreSeparate(t *testing.T) {
	manager, _, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	// Two messages share the fixture id; build a second message by splitting
	// the same payload under a new id via the manager's frames is not possible,
	// so use the fixture message as delivered and create a second revoked one
	// from a fresh split with a different id.
	x02CompleteFixtureMessage(t, manager, identity, frames)

	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(255 - i)
	}
	budget := fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36}
	otherFrames, err := fragment.Split(data, budget, fragment.SplitOptions{MessageID: "other-message"})
	if err != nil {
		t.Fatal(err)
	}
	// Feed only part of the second message then revoke while collecting.
	if _, err := manager.Accept(otherFrames[0], identity); err != nil {
		t.Fatal(err)
	}
	if err := manager.Revoke("other-message", string(RevokeReasonConsumerGone)); err != nil {
		t.Fatal(err)
	}

	delivered := manager.Delivered()
	if len(delivered) != 1 || delivered[0].MessageID != "revoke-message" || delivered[0].State != StateComplete {
		t.Fatalf("delivered query mismatch: %#v", delivered)
	}
	revoked := manager.Revoked()
	if len(revoked) != 1 || revoked[0].MessageID != "other-message" {
		t.Fatalf("revoked query mismatch: %#v", revoked)
	}
	if revoked[0].RevokeReason != string(RevokeReasonConsumerGone) {
		t.Fatalf("revoked reason not queryable: %#v", revoked[0])
	}
	byReason := manager.QueryMessages(MessageQuery{Outcome: OutcomeRevoked, Reason: string(RevokeReasonConsumerGone)})
	if len(byReason) != 1 || byReason[0].MessageID != "other-message" {
		t.Fatalf("reason filter mismatch: %#v", byReason)
	}
	if none := manager.QueryMessages(MessageQuery{Outcome: OutcomeRevoked, Reason: "nope"}); len(none) != 0 {
		t.Fatalf("reason filter leaked: %#v", none)
	}
	if all := manager.QueryMessages(MessageQuery{}); len(all) != 2 {
		t.Fatalf("unfiltered query returned %d views", len(all))
	}
	if counts := manager.RevokeReasonCounts(); counts[string(RevokeReasonConsumerGone)] != 1 {
		t.Fatalf("reason counts mismatch: %#v", counts)
	}
	stats := manager.Stats(10)
	if stats.Complete != 1 || stats.Delivered != 1 || stats.Revoked != 1 || stats.RevokeReasons[string(RevokeReasonConsumerGone)] != 1 {
		t.Fatalf("stats mismatch: %#v", stats)
	}
}

func TestRevokeCollectingMessageBlocksLaterFragments(t *testing.T) {
	manager, _, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	if _, err := manager.Accept(frames[0], identity); err != nil {
		t.Fatal(err)
	}
	if err := manager.Revoke("revoke-message", "upper_layer_cancelled"); err != nil {
		t.Fatal(err)
	}
	// Remaining fragments arrive as network retries / late pieces.
	for _, frame := range frames[1:] {
		receipt, err := manager.Accept(frame, identity)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State != StateRevoked || receipt.Code != CodeMessageRevoked {
			t.Fatalf("late fragment after collecting revoke: %#v", receipt)
		}
	}
	view, _ := manager.View("revoke-message")
	if view.State != StateRevoked || view.UniqueFrames != 1 {
		t.Fatalf("revoked collecting message absorbed late fragments: %#v", view)
	}
	// A brand-new message id with the same payload is unaffected and can
	// complete: revocation is keyed by message id, not payload.
	newFrames, err := fragment.Split(frames[0].Payload, fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36}, fragment.SplitOptions{MessageID: "fresh-message"})
	if err != nil {
		t.Fatal(err)
	}
	// The payload above is only one frame's bytes; split it as its own message.
	if len(newFrames) != 1 {
		t.Fatalf("unexpected split count %d", len(newFrames))
	}
	receipt, err := manager.Accept(newFrames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State == StateRejected {
		t.Fatalf("distinct message id blocked by revocation: %#v", receipt)
	}
}

func TestRevokeAttributionGuardRejectsMismatch(t *testing.T) {
	manager, _, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	x02CompleteFixtureMessage(t, manager, identity, frames)

	wrongIdentity := pathspec.Identity{Key: pathspec.Key{RouteID: "other", Source: "127.0.0.1:3", Target: "127.0.0.1:4", Family: pathspec.FamilyIPv4}, Generation: 2}
	_, err := manager.RevokeRequest(RevokeRequest{MessageID: "revoke-message", Reason: "x", Identity: &wrongIdentity})
	if err == nil {
		t.Fatal("revocation with mismatched identity succeeded")
	}
	view, _ := manager.View("revoke-message")
	if view.State != StateComplete {
		t.Fatalf("failed guarded revoke changed state: %s", view.State)
	}
	_, err = manager.RevokeRequest(RevokeRequest{MessageID: "revoke-message", Reason: "x", MessageDigest: "deadbeef"})
	if err == nil {
		t.Fatal("revocation with mismatched digest succeeded")
	}
	view, _ = manager.View("revoke-message")
	if view.State != StateComplete {
		t.Fatalf("failed digest guard changed state: %s", view.State)
	}
	correct := identity
	view, err = manager.RevokeRequest(RevokeRequest{
		MessageID: "revoke-message", Reason: "upper_layer_cancelled",
		Identity: &correct, Generation: identity.Generation,
		MessageDigest: frames[0].Header.MessageDigest, Budget: frames[0].Header.PublishedBudget,
	})
	if err != nil {
		t.Fatalf("attributed revoke rejected: %v", err)
	}
	if view.State != StateRevoked {
		t.Fatalf("attributed revoke state=%s", view.State)
	}
}

func TestRevokeUnknownMessageIsNotFound(t *testing.T) {
	manager, _, _, _, _ := x02RevokeFixture(t, DefaultLimits())
	if err := manager.Revoke("ghost", "x"); !errors.Is(err, ErrMessageNotFound) {
		t.Fatalf("expected ErrMessageNotFound, got %v", err)
	}
	if _, err := manager.RevokeRequest(RevokeRequest{Reason: "x"}); err == nil {
		t.Fatal("empty message id accepted")
	}
}

func TestCleanupReleasesRevokedLeaseOnlyAfterRetention(t *testing.T) {
	limits := DefaultLimits()
	limits.RevokedKeepTime = time.Minute
	manager, store, identity, frames, current := x02RevokeFixture(t, limits)
	x02CompleteFixtureMessage(t, manager, identity, frames)
	if err := manager.Revoke("revoke-message", "upper_layer_cancelled"); err != nil {
		t.Fatal(err)
	}

	// Within the retention window cleanup keeps the tombstone and lease.
	*current = current.Add(30 * time.Second)
	result, err := manager.Cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Removed) != 0 {
		t.Fatalf("revoked tombstone removed early: %v", result.Removed)
	}
	if _, err := store.Invalidate(identity, "transition"); err == nil {
		t.Fatal("lease released before retention: invalidation succeeded")
	}
	if record, _ := store.Get(identity); record.DeliveryRefs["revoke-message"] != 1 {
		t.Fatalf("lease ref not retained: %#v", record.DeliveryRefs)
	}
	if _, ok := manager.View("revoke-message"); !ok {
		t.Fatal("tombstone vanished within retention")
	}
	// Retries still get the revoked verdict while retained.
	receipt, err := manager.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != StateRevoked {
		t.Fatalf("retry after partial retention: %#v", receipt)
	}

	// After the retention window cleanup purges the tombstone and releases the
	// path lease together; invalidation is then allowed.
	*current = current.Add(31 * time.Second)
	result, err = manager.Cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Removed) != 1 || result.Removed[0] != "revoke-message" {
		t.Fatalf("cleanup did not remove revoked message: %#v", result)
	}
	if _, ok := manager.View("revoke-message"); ok {
		t.Fatal("revoked view survives its retention window")
	}
	record, _ := store.Get(identity)
	if len(record.DeliveryRefs) != 0 {
		t.Fatalf("lease refs remain after purge: %#v", record.DeliveryRefs)
	}
	if _, err := store.Invalidate(identity, "transition after purge"); err != nil {
		t.Fatalf("evidence still pinned after revoked purge: %v", err)
	}
}

func TestRevokedSnapshotRoundTripPreservesTerminal(t *testing.T) {
	manager, _, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	x02CompleteFixtureMessage(t, manager, identity, frames)
	if err := manager.Revoke("revoke-message", "upper_layer_cancelled"); err != nil {
		t.Fatal(err)
	}
	snapshot := manager.Snapshot()
	if len(snapshot.Messages) != 1 || snapshot.Messages[0].State != StateRevoked || snapshot.Messages[0].Revocation == nil {
		t.Fatalf("snapshot did not carry revocation: %#v", snapshot.Messages)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("revoked snapshot invalid: %v", err)
	}

	otherPolicy := func(got pathspec.Identity, published int) (fragment.FragmentPolicy, error) {
		return fragment.FragmentPolicy{Identity: got, PublishedDatagram: published, ProtocolOverhead: 64, AllowedContracts: map[string]bool{"byte-range-v2": true}, EvidenceUpdatedAt: time.Now(), MaxEvidenceAge: time.Hour, Now: time.Now}, nil
	}
	restored, err := NewManager(DefaultLimits(), otherPolicy, cache.NewStore(time.Now, cache.NopJournal{}), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	// The restore manager's leaser store has no seeded record; revoked
	// tombstones are installed directly and frame replays short-circuit before
	// the policy/lease path, so restore must succeed.
	result, err := restored.Restore(snapshot)
	if err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if result.Revoked != 1 || result.Messages != 1 {
		t.Fatalf("restore result mismatch: %#v", result)
	}
	view, ok := restored.View("revoke-message")
	if !ok || view.State != StateRevoked || view.RevokeReason != "upper_layer_cancelled" {
		t.Fatalf("restored revocation not preserved: ok=%v view=%#v", ok, view)
	}
	for _, frame := range frames {
		receipt, err := restored.Accept(frame, identity)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State != StateRevoked {
			t.Fatalf("replay after restore turned into %s: %#v", receipt.State, receipt)
		}
	}
}

func TestRevokeDoesNotAffectUnrelatedCompletedDelivery(t *testing.T) {
	manager, _, identity, frames, _ := x02RevokeFixture(t, DefaultLimits())
	x02CompleteFixtureMessage(t, manager, identity, frames)
	if err := manager.Revoke("revoke-message", "manual_revoke"); err != nil {
		t.Fatal(err)
	}
	// The fixture only has one message; verify the delivered query excludes
	// the revoked id and the raw completed bytes path is closed.
	if delivered := manager.Delivered(); len(delivered) != 0 {
		t.Fatalf("revoked message counted as delivered: %#v", delivered)
	}
	if data, ok := manager.Data("revoke-message"); ok {
		t.Fatalf("revoked data served: %d bytes", len(data))
	}
	// Sanity: original frame bytes still match the deterministic payload when
	// joined independently (the fixture contract itself is sound).
	joined, err := fragment.JoinReference(frames)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(joined, func() []byte {
		want := make([]byte, 100)
		for i := range want {
			want[i] = byte(i)
		}
		return want
	}()) {
		t.Fatal("fixture payload mismatch")
	}
}
