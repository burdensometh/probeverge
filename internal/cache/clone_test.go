package cache

import (
	"testing"
	"time"
)

func TestRecordClonePreservesDeliveryRefs(t *testing.T) {
	now := time.Now
	store := NewStore(now, NopJournal{})
	id := identity()
	if _, err := store.Seed(id, 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Pin(id, "message-a"); err != nil {
		t.Fatal(err)
	}
	if err := store.Pin(id, "message-b"); err != nil {
		t.Fatal(err)
	}
	// Pin twice for message-a to exercise count > 1 as well.
	if err := store.Pin(id, "message-a"); err != nil {
		t.Fatal(err)
	}
	got, ok := store.Get(id)
	if !ok {
		t.Fatal("record missing")
	}
	if got.DeliveryRefs["message-a"] != 2 || got.DeliveryRefs["message-b"] != 1 {
		t.Fatalf("clone lost delivery refs: %#v", got.DeliveryRefs)
	}
	// Mutating the clone must not affect the stored record.
	got.DeliveryRefs["message-a"] = 99
	again, _ := store.Get(id)
	if again.DeliveryRefs["message-a"] != 2 {
		t.Fatalf("clone aliased the stored map: %#v", again.DeliveryRefs)
	}
	records := store.List()
	if len(records) != 1 || records[0].DeliveryRefs["message-b"] != 1 {
		t.Fatalf("List clone lost refs: %#v", records)
	}
}
