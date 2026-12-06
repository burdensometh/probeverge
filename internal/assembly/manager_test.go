package assembly

import (
	"bytes"
	"testing"
	"time"

	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

func assemblyFixture(t *testing.T) (*Manager, *cache.Store, pathspec.Identity, []fragment.Frame) {
	t.Helper()
	now := time.Now
	identity := pathspec.Identity{Key: pathspec.Key{RouteID: "r", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
	store := cache.NewStore(now, cache.NopJournal{})
	if _, err := store.Seed(identity, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	budget := fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36, EvidenceUpdatedAt: time.Now()}
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i)
	}
	frames, err := fragment.Split(data, budget, fragment.SplitOptions{MessageID: "message"})
	if err != nil {
		t.Fatal(err)
	}
	policy := func(got pathspec.Identity, published int, resumed bool) (fragment.FragmentPolicy, error) {
		record, err := store.Current(got)
		if err != nil {
			return fragment.FragmentPolicy{}, err
		}
		return fragment.FragmentPolicy{Identity: got, PublishedDatagram: published, CurrentPublished: record.PublishedDatagram, ProtocolOverhead: 64, AllowedContracts: map[string]bool{"byte-range-v2": true}, EvidenceUpdatedAt: time.Now(), MaxEvidenceAge: time.Minute, Now: time.Now}, nil
	}
	manager, err := NewManager(DefaultLimits(), policy, store, now)
	if err != nil {
		t.Fatal(err)
	}
	return manager, store, identity, frames
}

func TestAssemblyAcceptsOutOfOrderAndDuplicate(t *testing.T) {
	manager, store, identity, frames := assemblyFixture(t)
	order := []int{2, 0, 0, 1}
	for _, index := range order {
		receipt, err := manager.Accept(frames[index], identity)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == StateRejected {
			t.Fatalf("frame %d rejected: %#v", index, receipt)
		}
	}
	data, ok := manager.Data("message")
	if !ok || len(data) != 100 {
		t.Fatalf("completion missing: %v len=%d", ok, len(data))
	}
	want := make([]byte, 100)
	for i := range want {
		want[i] = byte(i)
	}
	if !bytes.Equal(data, want) {
		t.Fatal("assembled bytes differ")
	}
	if _, err := store.Invalidate(identity, "route change"); err == nil {
		t.Fatal("completed unacknowledged delivery lost evidence protection")
	}
	if err := manager.Acknowledge("message"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Invalidate(identity, "route change"); err != nil {
		t.Fatal(err)
	}
}

func TestRejectedCorruptFrameDoesNotIncreaseCoverage(t *testing.T) {
	manager, _, identity, frames := assemblyFixture(t)
	frames[1].Payload[0] ^= 0xff
	receipt, err := manager.Accept(frames[1], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != StateRejected || receipt.Code != "payload_digest_mismatch" {
		t.Fatalf("unexpected receipt %#v", receipt)
	}
	if _, ok := manager.View("message"); ok {
		t.Fatal("rejected first frame created assembly state")
	}
}

func TestOverlapIsRejectedWithoutCoverageChange(t *testing.T) {
	manager, _, identity, frames := assemblyFixture(t)
	first, err := manager.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	overlap := frames[1]
	overlap.Header.Offset = frames[0].Header.End - 3
	overlap.Header.End = overlap.Header.Offset + len(overlap.Payload)
	overlap.Header.PayloadDigest = fragment.Digest(overlap.Payload)
	receipt, err := manager.Accept(overlap, identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Code != "overlap" || receipt.CoveredBytes != first.CoveredBytes {
		t.Fatalf("overlap changed coverage: before=%#v after=%#v", first, receipt)
	}
}

func TestResumedMessageKeepsItsContractAfterRepublish(t *testing.T) {
	manager, store, identity, frames := assemblyFixture(t)
	first, err := manager.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if first.Code != "accepted" {
		t.Fatalf("first frame rejected: %#v", first)
	}
	if _, err := store.RecordOutcome(identity, cache.Evidence{Attempt: 1, Nonce: "republish-1", DatagramSize: 128, Kind: cache.OutcomeAck, ReceiptSeq: 1, At: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(identity, 128, time.Minute); err != nil {
		t.Fatal(err)
	}
	// The message started under 100. Retrying its remaining frames must not
	// adopt the new publication value, and must keep old coverage.
	second, err := manager.Accept(frames[1], identity)
	if err != nil {
		t.Fatal(err)
	}
	if second.Code != "accepted" {
		t.Fatalf("resumed frame rejected after republish: %#v", second)
	}
	if second.CoveredBytes != first.CoveredBytes+len(frames[1].Payload) {
		t.Fatalf("coverage=%d want %d", second.CoveredBytes, first.CoveredBytes+len(frames[1].Payload))
	}
	// A duplicate retry of the already accepted first frame must remain
	// idempotent and must not increase coverage.
	again, err := manager.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if again.Code != "duplicate" || again.CoveredBytes != second.CoveredBytes {
		t.Fatalf("duplicate retry=%#v coverage changed from %d", again, second.CoveredBytes)
	}
}

func TestNewMessageMustUseCurrentPublication(t *testing.T) {
	manager, store, identity, _ := assemblyFixture(t)
	if _, err := store.RecordOutcome(identity, cache.Evidence{Attempt: 1, Nonce: "republish-2", DatagramSize: 128, Kind: cache.OutcomeAck, ReceiptSeq: 1, At: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(identity, 128, time.Minute); err != nil {
		t.Fatal(err)
	}
	oldBudget := fragment.Budget{Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64, PayloadCapacity: 36, EvidenceUpdatedAt: time.Now()}
	oldFrames, err := fragment.Split([]byte("old budget"), oldBudget, fragment.SplitOptions{MessageID: "fresh-after-republish"})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := manager.Accept(oldFrames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != StateRejected || receipt.Code != "budget_mismatch" {
		t.Fatalf("new message accepted a stale budget: %#v", receipt)
	}
}
