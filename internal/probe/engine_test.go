package probe

import (
	"context"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

func integrationDefinition(max int) pathspec.Definition {
	return pathspec.Definition{Key: pathspec.Key{RouteID: "loop", Source: "127.0.0.1:10", Target: "127.0.0.1:20", Family: pathspec.FamilyIPv4}, Generation: 1, MaxDatagram: max, TransportHeader: 8, ApplicationHead: 36, CreatedAt: time.Now().UTC(), EvidenceTTL: time.Minute}
}

func TestLoopbackProbeSeparatesDropFromTooBig(t *testing.T) {
	keyring, err := verify.NewKeyring("test", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	def := integrationDefinition(1437)
	plan, err := pathspec.NewActionPlan([]pathspec.PlannedAction{{Attempt: 2, Action: pathspec.ActionDrop}})
	if err != nil {
		t.Fatal(err)
	}
	router, err := pathspec.StartLoopbackRouter(pathspec.RouterConfig{Definition: def, Keyring: keyring, Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	config := DefaultConfig()
	config.CeilingDatagram = 2048
	config.AttemptTimeout = 40 * time.Millisecond
	store := cache.NewStore(time.Now, cache.NopJournal{})
	engine := &Engine{Config: config, Store: store, Keys: keyring, Now: time.Now}
	proof, err := engine.Run(context.Background(), def, pathspec.UDPTransport{Address: router.Address(), Timeout: config.AttemptTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if proof.Status != StatusProven {
		t.Fatalf("status=%s reason=%s", proof.Status, proof.FallbackReason)
	}
	if proof.PublishedDatagram != 1437 {
		t.Fatalf("published=%d want 1437", proof.PublishedDatagram)
	}
	if proof.ProvenTooBig != 1438 {
		t.Fatalf("too-big=%d want 1438", proof.ProvenTooBig)
	}
	foundDrop, foundTooBig := false, false
	for _, attempt := range proof.Attempts {
		if attempt.Outcome == cache.OutcomeDrop {
			foundDrop = true
		}
		if attempt.Outcome == cache.OutcomeTooBig {
			foundTooBig = true
		}
	}
	if !foundDrop || !foundTooBig {
		t.Fatalf("attempts missing drop/too-big: %#v", proof.Attempts)
	}
}

func TestLossBudgetFallsBackToProvenSafe(t *testing.T) {
	keyring, _ := verify.NewKeyring("test", []byte("0123456789abcdef0123456789abcdef"))
	def := integrationDefinition(2000)
	plan, _ := pathspec.NewActionPlan([]pathspec.PlannedAction{{Attempt: 1, Action: pathspec.ActionDrop}, {Attempt: 2, Action: pathspec.ActionDrop}})
	router, err := pathspec.StartLoopbackRouter(pathspec.RouterConfig{Definition: def, Keyring: keyring, Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	config := DefaultConfig()
	config.LossRetries = 1
	config.AttemptTimeout = 20 * time.Millisecond
	store := cache.NewStore(time.Now, cache.NopJournal{})
	engine := &Engine{Config: config, Store: store, Keys: keyring, Now: time.Now}
	proof, err := engine.Run(context.Background(), def, pathspec.UDPTransport{Address: router.Address(), Timeout: config.AttemptTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if proof.Status != StatusFallback || proof.PublishedDatagram != config.ConservativeDatagram || proof.ProvenTooBig != 0 {
		t.Fatalf("unexpected fallback %#v", proof)
	}
}
