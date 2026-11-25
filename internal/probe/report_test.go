package probe

import (
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
)

func TestAuditProofRejectsDropThatChangesBound(t *testing.T) {
	now := time.Now().UTC()
	identity := pathspec.Identity{Key: pathspec.Key{RouteID: "r", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
	proof := Proof{Identity: identity, Status: StatusFallback, PublishedDatagram: 600, ProvenSafe: 600, Attempts: []Attempt{{Number: 1, Nonce: "n", DatagramSize: 800, Outcome: cache.OutcomeDrop, BoundsBefore: Bounds{Safe: 576, Ceiling: 2000}, BoundsAfter: Bounds{Safe: 600, Ceiling: 2000, LastTried: 800}}}, StartedAt: now, CompletedAt: now.Add(time.Second), FallbackReason: "loss"}
	audit := AuditProof(proof)
	if audit.Valid {
		t.Fatal("invalid bound transition passed audit")
	}
	found := false
	for _, issue := range audit.Issues {
		if issue.Code == "ambiguous_changed_bounds" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing ambiguous bound issue: %#v", audit.Issues)
	}
}
