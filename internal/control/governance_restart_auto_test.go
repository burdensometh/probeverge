package control

import (
	"context"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

// TestGovernanceNewServiceAutoReplaysMemoryJournal verifies that two service
// instances sharing one in-memory journal continue the same budget and
// pending attribution without an explicit Restore call.
func TestGovernanceNewServiceAutoReplaysMemoryJournal(t *testing.T) {
	journal := &cache.MemoryJournal{}
	cfg := govTestConfig()
	svc1 := newGovTestService(t, journal, cfg)
	def := govRouteDefinition("gov-mem-auto", "41050", "42050", 1437)
	budget := &GovernanceConfig{ProbeTimeBudget: Duration(5 * time.Millisecond)}
	drop := []pathspec.PlannedAction{{Attempt: 1, Action: pathspec.ActionDrop}}
	if _, err := svc1.RegisterRoute(RegisterRouteRequest{Definition: def, Governance: budget, Actions: drop}); err != nil {
		t.Fatal(err)
	}
	report, err := svc1.Probe(context.Background(), def.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != probe.MeasureBudgetExhausted || len(report.Pending) != 1 {
		t.Fatalf("first run state=%s pending=%#v", report.State, report.Pending)
	}
	nonce := report.Pending[0].Nonce
	if err := svc1.Close(); err != nil {
		t.Fatal(err)
	}

	svc2, err := NewService(Options{
		Now: func() time.Time { return govFixedClock }, Journal: journal, ProbeConfig: cfg,
		ReceiptKeyID: "gov-test", ReceiptKey: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc2.Close() })
	registered, err := svc2.RegisterRoute(RegisterRouteRequest{Definition: def, Governance: budget, Actions: drop})
	if err != nil {
		t.Fatal(err)
	}
	view := svc2.GovernanceViewFor(registered.Definition)
	if !view.Budget.Exhausted || view.PendingCount != 1 || view.Pending[0].Nonce != nonce {
		t.Fatalf("constructor auto-replay lost state: budget=%#v pending=%#v", view.Budget, view.Pending)
	}
}
