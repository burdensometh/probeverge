package probe

import (
	"context"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

// TestProbeInFlightAcrossRotationUsesOldKey is the wire-level proof of the
// rotation contract: attempt 1 is issued under key generation 1 and the
// planned delayed reply crosses the rotation to generation 2. The router
// answers that attempt with the old generation (bound in the probe
// datagram) and the engine accepts it through the old key's grace window;
// every later attempt is signed by and adjudicated under generation 2.
func TestPv04ProbeInFlightAcrossRotationUsesOldKey(t *testing.T) {
	key1 := []byte("0123456789abcdef0123456789abcdef")
	key2 := []byte("abcdef0123456789abcdef0123456789")
	keyring, err := verify.NewKeyring("k1", key1)
	if err != nil {
		t.Fatal(err)
	}
	def := integrationDefinition(1437)
	// Attempt 1 stalls long enough for the test to rotate while it is in
	// flight; after the delay the auto decision is an ack (864 <= 1437).
	plan, err := pathspec.NewActionPlan([]pathspec.PlannedAction{
		{Attempt: 1, Action: pathspec.ActionDelay, Delay: 800 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	router, err := pathspec.StartLoopbackRouter(pathspec.RouterConfig{
		Definition: def, Keyring: keyring, Plan: plan,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	config := DefaultConfig()
	config.CeilingDatagram = 4096
	config.AttemptTimeout = 10 * time.Second
	config.ReceiptMaxAge = time.Minute
	store := cache.NewStore(time.Now, cache.NopJournal{})
	engine := &Engine{Config: config, Store: store, Keys: keyring, Now: time.Now}

	type runResult struct {
		proof Proof
		err   error
	}
	resultCh := make(chan runResult, 1)
	go func() {
		proof, runErr := engine.Run(context.Background(), def, pathspec.UDPTransport{Address: router.Address(), Timeout: config.AttemptTimeout})
		resultCh <- runResult{proof: proof, err: runErr}
	}()

	// Let attempt 1 reach the router's delayed handler, then rotate. The old
	// generation gets a generous fixed grace window; its deadline must not be
	// affected by anything later in the run.
	time.Sleep(250 * time.Millisecond)
	if err := keyring.RotateKey("k2", key2, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	if keyring.ActiveGeneration() != 2 {
		t.Fatalf("active generation after rotation=%d", keyring.ActiveGeneration())
	}

	result := <-resultCh
	if result.err != nil {
		t.Fatalf("engine run: %v", result.err)
	}
	proof := result.proof
	if proof.Status != StatusProven {
		t.Fatalf("proof status=%s reason=%s", proof.Status, proof.FallbackReason)
	}
	if proof.PublishedDatagram != 1437 {
		t.Fatalf("published=%d want 1437", proof.PublishedDatagram)
	}
	if len(proof.Attempts) < 2 {
		t.Fatalf("attempts=%d", len(proof.Attempts))
	}

	first := proof.Attempts[0]
	if first.Number != 1 {
		t.Fatalf("first attempt number=%d", first.Number)
	}
	if first.Outcome != cache.OutcomeAck {
		t.Fatalf("in-flight attempt outcome=%s detail=%s", first.Outcome, first.Detail)
	}
	if first.ReceiptKeyID != "k1" || first.ReceiptKeyGeneration != 1 {
		t.Fatalf("in-flight receipt key=%q gen=%d want k1/1", first.ReceiptKeyID, first.ReceiptKeyGeneration)
	}
	if first.AcceptanceReason != verify.CodeAcceptedGrace {
		t.Fatalf("in-flight acceptance reason=%s want %s (detail=%s)", first.AcceptanceReason, verify.CodeAcceptedGrace, first.Detail)
	}

	for _, attempt := range proof.Attempts[1:] {
		if attempt.ReceiptKeyID != "k2" || attempt.ReceiptKeyGeneration != 2 {
			t.Fatalf("attempt %d used key=%q gen=%d want k2/2", attempt.Number, attempt.ReceiptKeyID, attempt.ReceiptKeyGeneration)
		}
		if attempt.AcceptanceReason != verify.CodeAcceptedActive {
			t.Fatalf("attempt %d reason=%s detail=%s", attempt.Number, attempt.AcceptanceReason, attempt.Detail)
		}
	}

	// The router observation for attempt 1 records the key binding the probe
	// carried.
	observations := router.Observations()
	if len(observations) == 0 || observations[0].KeyID != "k1" {
		t.Fatalf("router observations missing k1 binding: %#v", observations)
	}

	// The keyring audit trail contains the grace adjudication for gen 1.
	var sawGrace bool
	for _, check := range keyring.Checks(0) {
		if check.KeyID == "k1" && check.KeyGeneration == 1 && check.Code == verify.CodeAcceptedGrace && check.Accepted {
			sawGrace = true
		}
	}
	if !sawGrace {
		t.Fatalf("keyring audit trail lacks accepted_grace for k1: %#v", keyring.Checks(0))
	}
}
