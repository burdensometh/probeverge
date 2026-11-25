package pathspec

import (
	"testing"
	"time"
)

func testDefinition() Definition {
	return Definition{Key: Key{RouteID: "a", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: FamilyIPv4}, Generation: 1, MaxDatagram: 1437, TransportHeader: 8, ApplicationHead: 36, CreatedAt: time.Unix(1, 0).UTC(), EvidenceTTL: time.Minute}
}

func TestDefinitionBudget(t *testing.T) {
	def := testDefinition()
	if err := def.Validate(); err != nil {
		t.Fatal(err)
	}
	if got, want := def.PacketOverhead(), 64; got != want {
		t.Fatalf("overhead=%d want %d", got, want)
	}
	if got, want := def.MaxPayload(), 1373; got != want {
		t.Fatalf("payload=%d want %d", got, want)
	}
}

func TestRegistryTransitionChangesGenerationAndPreservesHistory(t *testing.T) {
	now := time.Unix(10, 0).UTC()
	registry := NewRegistry(func() time.Time { return now })
	old, err := registry.Register(testDefinition())
	if err != nil {
		t.Fatal(err)
	}
	next := old
	next.Key.RouteID = "b"
	next.Key.Family = FamilyIPv6
	next.Key.Source = "[::1]:1"
	next.Key.Target = "[::1]:2"
	if _, err := registry.Transition(old.Key, next, "family changed"); err == nil {
		t.Fatal("expected endpoint-family transition to reject logical endpoint change")
	}
	next = old
	next.Key.RouteID = "b"
	next.MaxDatagram = 1280
	change, err := registry.Transition(old.Key, next, "new simulated route")
	if err != nil {
		t.Fatal(err)
	}
	if change.After.Generation != 2 {
		t.Fatalf("generation=%d", change.After.Generation)
	}
	if _, ok := registry.Current(old.Key); ok {
		t.Fatal("old key remained current")
	}
	if len(registry.History(old.Key.Source, old.Key.Target)) != 1 {
		t.Fatal("transition history missing")
	}
}

func TestKeyRejectsNonLoopback(t *testing.T) {
	key := Key{RouteID: "bad", Source: "192.0.2.1:1", Target: "127.0.0.1:2", Family: FamilyIPv4}
	if err := key.Validate(); err == nil {
		t.Fatal("expected non-loopback key rejection")
	}
}
