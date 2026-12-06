package cache

import (
	"testing"
	"time"

	pathspec "probeverge/internal/path"
)

func TestRecordClonePreservesDeliveryRefs(t *testing.T) {
	id := pathspec.Identity{Key: pathspec.Key{RouteID: "clone", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
	store := NewStore(time.Now, NopJournal{})
	if _, err := store.Seed(id, 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Pin(id, "message-a"); err != nil {
		t.Fatal(err)
	}
	if err := store.Pin(id, "message-b"); err != nil {
		t.Fatal(err)
	}
	record, ok := store.Get(id)
	if !ok {
		t.Fatal("record missing")
	}
	if record.DeliveryRefs["message-a"] != 1 || record.DeliveryRefs["message-b"] != 1 || len(record.DeliveryRefs) != 2 {
		t.Fatalf("Clone/Get dropped delivery refs: %#v", record.DeliveryRefs)
	}
	listed := store.List()
	if len(listed) != 1 || len(listed[0].DeliveryRefs) != 2 {
		t.Fatalf("List clone dropped delivery refs: %#v", listed)
	}
	// Mutating a clone must not affect the stored record.
	record.DeliveryRefs["message-a"] = 99
	again, _ := store.Get(id)
	if again.DeliveryRefs["message-a"] != 1 {
		t.Fatal("clone map aliases stored map")
	}
	if err := store.Unpin(id, "message-a"); err != nil {
		t.Fatal(err)
	}
	after, _ := store.Get(id)
	if _, ok := after.DeliveryRefs["message-a"]; ok {
		t.Fatal("unpin did not remove the reference")
	}
	if after.DeliveryRefs["message-b"] != 1 {
		t.Fatalf("unpin dropped unrelated reference: %#v", after.DeliveryRefs)
	}
}
