package cache

import (
	"bytes"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
)

func identity() pathspec.Identity {
	return pathspec.Identity{Key: pathspec.Key{RouteID: "r", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
}

func TestStoreDoesNotTreatDropAsTooBig(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	store := NewStore(func() time.Time { return now }, &MemoryJournal{})
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	record, err := store.RecordOutcome(identity(), Evidence{Attempt: 1, Nonce: "n1", DatagramSize: 1200, Kind: OutcomeDrop, At: now})
	if err != nil {
		t.Fatal(err)
	}
	if record.ProvenTooBig != 0 {
		t.Fatalf("drop created too-big bound %d", record.ProvenTooBig)
	}
	if record.ProvenSafe != 576 {
		t.Fatalf("drop changed safe bound %d", record.ProvenSafe)
	}
	if _, err := store.Publish(identity(), 1200, time.Minute); err == nil {
		t.Fatal("unproven publish succeeded")
	}
}

func TestJournalFailureLeavesRecordUnchanged(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	journal := &MemoryJournal{}
	journal.FailAt(2)
	store := NewStore(func() time.Time { return now }, journal)
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	_, err := store.RecordOutcome(identity(), Evidence{Attempt: 1, Nonce: "n1", DatagramSize: 1000, Kind: OutcomeAck, ReceiptSeq: 1, At: now})
	if err == nil {
		t.Fatal("injected journal failure did not surface")
	}
	record, _ := store.Get(identity())
	if record.ProvenSafe != 576 || len(record.Evidence) != 0 {
		t.Fatal("failed journal append mutated visible record")
	}
}

func TestLegacyV1Migration(t *testing.T) {
	legacy := SnapshotV1{Version: 1, CreatedUnix: 100, Route: identity().Key, Generation: 1, SafeSize: 1200, UpperFailure: 1401, Attempts: []EvidenceV1{{Number: 1, Nonce: "a", Size: 1200, Result: "ok", Unix: 101}, {Number: 2, Nonce: "b", Size: 1500, Result: "large", Unix: 102}}}
	var buffer bytes.Buffer
	if err := WriteLegacyV1(&buffer, legacy); err != nil {
		t.Fatal(err)
	}
	snapshot, err := ReadSnapshot(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Version != 2 || len(snapshot.Records) != 1 {
		t.Fatalf("unexpected snapshot %#v", snapshot)
	}
	record := snapshot.Records[0]
	if record.PublishedDatagram != 1200 || record.ProvenTooBig != 1401 || len(record.Evidence) != 2 {
		t.Fatalf("unexpected migrated record %#v", record)
	}
}

func TestPinBlocksInvalidation(t *testing.T) {
	store := NewStore(time.Now, NopJournal{})
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Pin(identity(), "message"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Invalidate(identity(), "route change"); err == nil {
		t.Fatal("active delivery did not block invalidation")
	}
	if err := store.Unpin(identity(), "message"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Invalidate(identity(), "route change"); err != nil {
		t.Fatal(err)
	}
}

// TestClonePreservesDeliveryReferences guards the copy semantics used by Get
// and List: a clone must retain active lease counts so callers (route
// transactions and audit) can see old-message leases.
func TestClonePreservesDeliveryReferences(t *testing.T) {
	original := Record{DeliveryRefs: map[string]uint64{"message-a": 2, "message-b": 1}}
	cloned := original.Clone()
	if len(cloned.DeliveryRefs) != 2 || cloned.DeliveryRefs["message-a"] != 2 || cloned.DeliveryRefs["message-b"] != 1 {
		t.Fatalf("clone dropped lease references: %#v", cloned.DeliveryRefs)
	}
	// Mutating the clone must not alias the original map.
	cloned.DeliveryRefs["message-a"] = 9
	if original.DeliveryRefs["message-a"] != 2 {
		t.Fatal("clone aliased the original lease map")
	}

	store := NewStore(time.Now, &MemoryJournal{})
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Pin(identity(), "message-a"); err != nil {
		t.Fatal(err)
	}
	got, ok := store.Get(identity())
	if !ok || got.DeliveryRefs["message-a"] != 1 {
		t.Fatalf("Get lost the pinned lease: %#v ok=%v", got.DeliveryRefs, ok)
	}
}
