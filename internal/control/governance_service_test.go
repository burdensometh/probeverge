package control

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

var govFixedClock = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func govTestConfig() probe.Config {
	cfg := probe.DefaultConfig()
	cfg.CeilingDatagram = 2048
	cfg.AttemptTimeout = 20 * time.Millisecond
	return cfg
}

func newGovTestService(t *testing.T, journal cache.Journal, cfg probe.Config) *Service {
	t.Helper()
	svc, err := NewService(Options{
		Now:          func() time.Time { return govFixedClock },
		Journal:      journal,
		ProbeConfig:  cfg,
		ReceiptKeyID: "gov-test",
		ReceiptKey:   []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return svc
}

func govRouteDefinition(routeID, sourcePort, targetPort string, max int) pathspec.Definition {
	return pathspec.Definition{
		Key: pathspec.Key{
			RouteID: routeID, Source: "127.0.0.1:" + sourcePort, Target: "127.0.0.1:" + targetPort,
			Family: pathspec.FamilyIPv4,
		},
		Generation: 1, MaxDatagram: max, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: govFixedClock, EvidenceTTL: time.Minute,
	}
}

func govClosedPeak() *GovernanceConfig {
	return &GovernanceConfig{LowPeak: &LowPeakConfig{
		Enabled: true, Timezone: "UTC",
		Windows: []LowPeakWindowConfig{{Start: "03:00", End: "04:00"}},
	}}
}

func govOpenPeak() *GovernanceConfig {
	return &GovernanceConfig{LowPeak: &LowPeakConfig{
		Enabled: true, Timezone: "UTC",
		Windows: []LowPeakWindowConfig{{Start: "11:00", End: "13:00"}},
	}}
}

// TestFragmentInterfaceDistinguishesProvenAndPending is the shard-contract
// requirement: before any verified probe the fragment endpoint may still use
// the conservative seed but must label the state pending_probe; after a
// converged measurement it reports proven with the published value.
func TestFragmentInterfaceDistinguishesProvenAndPending(t *testing.T) {
	svc := newGovTestService(t, &cache.MemoryJournal{}, govTestConfig())

	pendingDef := govRouteDefinition("gov-pending", "41010", "42010", 1301)
	view, err := svc.RegisterRoute(RegisterRouteRequest{Definition: pendingDef, Governance: govClosedPeak()})
	if err != nil {
		t.Fatal(err)
	}
	if view.Governance == nil || view.Governance.EvidenceState != cache.EvidencePending {
		t.Fatalf("register view governance=%#v", view.Governance)
	}
	frag, err := svc.Fragment(FragmentRequest{Identity: pendingDef.Identity(), Data: []byte("pending-shard-bytes")})
	if err != nil {
		t.Fatal(err)
	}
	if frag.EvidenceState != cache.EvidencePending || frag.Converged {
		t.Fatalf("pending fragment state=%s converged=%v", frag.EvidenceState, frag.Converged)
	}
	if frag.PublishedBudget != 576 || frag.PayloadCapacity != 512 {
		t.Fatalf("conservative budget published=%d capacity=%d", frag.PublishedBudget, frag.PayloadCapacity)
	}
	report, err := svc.Probe(context.Background(), pendingDef.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != probe.MeasureWindowClosed || report.Proof != nil {
		t.Fatalf("closed window report state=%s proof=%v", report.State, report.Proof)
	}

	provenDef := govRouteDefinition("gov-proven", "41011", "42011", 1301)
	if _, err := svc.RegisterRoute(RegisterRouteRequest{Definition: provenDef, Governance: govOpenPeak()}); err != nil {
		t.Fatal(err)
	}
	done, err := svc.Probe(context.Background(), provenDef.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if done.State != probe.MeasureCompleted || done.Proof == nil || done.Proof.PublishedDatagram != 1301 {
		t.Fatalf("open-window probe report=%#v", done)
	}
	frag2, err := svc.Fragment(FragmentRequest{Identity: provenDef.Identity(), Data: []byte("proven-shard-bytes")})
	if err != nil {
		t.Fatal(err)
	}
	if frag2.EvidenceState != cache.EvidenceProven || !frag2.Converged {
		t.Fatalf("proven fragment state=%s converged=%v", frag2.EvidenceState, frag2.Converged)
	}
	if frag2.PublishedBudget != 1301 || frag2.PayloadCapacity != 1237 {
		t.Fatalf("proven budget published=%d capacity=%d", frag2.PublishedBudget, frag2.PayloadCapacity)
	}
}

// TestGovernanceRestartContinuesBudgetAndPending proves the ledger survives
// restart: consumed budget and open attempt attribution are rebuilt from the
// journal, the remaining budget stays spent, and a restored pending can still
// accept a valid late receipt.
func TestGovernanceRestartContinuesBudgetAndPending(t *testing.T) {
	journal := &cache.MemoryJournal{}
	cfg := govTestConfig()
	svc1 := newGovTestService(t, journal, cfg)
	def := govRouteDefinition("gov-restart", "41020", "42020", 1437)
	budget := &GovernanceConfig{ProbeTimeBudget: Duration(5 * time.Millisecond)}
	actions := []pathspec.PlannedAction{{Attempt: 1, Action: pathspec.ActionDrop}}
	if _, err := svc1.RegisterRoute(RegisterRouteRequest{Definition: def, Governance: budget, Actions: actions}); err != nil {
		t.Fatal(err)
	}
	report, err := svc1.Probe(context.Background(), def.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != probe.MeasureBudgetExhausted || len(report.Pending) != 1 {
		t.Fatalf("first run report state=%s pending=%#v", report.State, report.Pending)
	}
	originalNonce := report.Pending[0].Nonce
	originalAttempt := report.Pending[0].Attempt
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
	if err := svc2.RestoreJournalEntries(journal.Entries()); err != nil {
		t.Fatal(err)
	}
	registered, err := svc2.RegisterRoute(RegisterRouteRequest{Definition: def, Governance: budget, Actions: actions})
	if err != nil {
		t.Fatal(err)
	}
	view := svc2.GovernanceViewFor(registered.Definition)
	if !view.Budget.Exhausted || view.Budget.Consumed != Duration(5*time.Millisecond) {
		t.Fatalf("restored budget view=%#v", view.Budget)
	}
	if view.PendingCount != 1 || len(view.Pending) != 1 || view.Pending[0].Nonce != originalNonce || view.Pending[0].Attempt != originalAttempt {
		t.Fatalf("restored pending attribution=%#v", view.Pending)
	}
	again, err := svc2.Probe(context.Background(), def.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if again.State != probe.MeasureBudgetExhausted || again.Proof != nil {
		t.Fatalf("post-restart probe state=%s proof=%v", again.State, again.Proof)
	}
	found := false
	for _, pending := range again.Pending {
		if pending.Nonce == originalNonce && pending.State == cache.PendingOpen {
			found = true
		}
	}
	if !found {
		t.Fatalf("restarted service lost pending attribution: %#v", again.Pending)
	}

	// The restored pending remains valid and can count a late receipt after
	// restart, using the same receipt key material.
	pending := view.Pending[0]
	receipt, err := svc2.keys.Sign(govReceiptClaims(pending, 7, govFixedClock))
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc2.SubmitLateReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Accepted || result.State != "accepted" {
		t.Fatalf("late receipt after restart not counted: %#v", result)
	}
}

// TestGovernanceFileJournalAutoReplay exercises the real process-restart
// path: a FileJournal is replayed automatically when a new Service opens it.
func TestGovernanceFileJournalAutoReplay(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), "journal.jsonl")
	fileJournal1, err := cache.NewFileJournal(journalPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cfg := govTestConfig()
	svc1 := newGovTestService(t, fileJournal1, cfg)
	def := govRouteDefinition("gov-file-restart", "41021", "42021", 1437)
	budget := &GovernanceConfig{ProbeTimeBudget: Duration(5 * time.Millisecond)}
	actions := []pathspec.PlannedAction{{Attempt: 1, Action: pathspec.ActionDrop}}
	if _, err := svc1.RegisterRoute(RegisterRouteRequest{Definition: def, Governance: budget, Actions: actions}); err != nil {
		t.Fatal(err)
	}
	report, err := svc1.Probe(context.Background(), def.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != probe.MeasureBudgetExhausted || len(report.Pending) != 1 {
		t.Fatalf("file-journal first run: %#v", report)
	}
	nonce := report.Pending[0].Nonce
	if err := svc1.Close(); err != nil {
		t.Fatal(err)
	}

	fileJournal2, err := cache.NewFileJournal(journalPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	svc2, err := NewService(Options{
		Now: func() time.Time { return govFixedClock }, Journal: fileJournal2, ProbeConfig: cfg,
		ReceiptKeyID: "gov-test", ReceiptKey: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc2.Close() })
	registered, err := svc2.RegisterRoute(RegisterRouteRequest{Definition: def, Governance: budget, Actions: actions})
	if err != nil {
		t.Fatal(err)
	}
	view := svc2.GovernanceViewFor(registered.Definition)
	if !view.Budget.Exhausted || view.PendingCount != 1 || view.Pending[0].Nonce != nonce {
		t.Fatalf("file journal replay view=%#v pending=%#v", view.Budget, view.Pending)
	}
}

// TestGovernanceEntriesDoNotShareBudget registers two entries and verifies
// charging one never deducts the other's ledger through the service views.
func TestGovernanceEntriesDoNotShareBudget(t *testing.T) {
	svc := newGovTestService(t, &cache.MemoryJournal{}, govTestConfig())
	defA := govRouteDefinition("entry-a", "41030", "42030", 1437)
	defB := govRouteDefinition("entry-b", "41031", "42031", 1200)
	budgetA := &GovernanceConfig{ProbeTimeBudget: Duration(5 * time.Millisecond)}
	budgetB := &GovernanceConfig{ProbeTimeBudget: Duration(10 * time.Second)}
	drop := []pathspec.PlannedAction{{Attempt: 1, Action: pathspec.ActionDrop}}
	if _, err := svc.RegisterRoute(RegisterRouteRequest{Definition: defA, Governance: budgetA, Actions: drop}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RegisterRoute(RegisterRouteRequest{Definition: defB, Governance: budgetB, Actions: drop}); err != nil {
		t.Fatal(err)
	}
	reportA, err := svc.Probe(context.Background(), defA.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if reportA.State != probe.MeasureBudgetExhausted {
		t.Fatalf("entry A state=%s", reportA.State)
	}
	viewA := svc.GovernanceViewFor(defA)
	viewB := svc.GovernanceViewFor(defB)
	if !viewA.Budget.Exhausted || viewA.Budget.Consumed == 0 {
		t.Fatalf("entry A budget=%#v", viewA.Budget)
	}
	if viewB.Budget.Consumed != 0 || viewB.Budget.Exhausted {
		t.Fatalf("entry B must be untouched: %#v", viewB.Budget)
	}
	accounts := svc.GovernanceAccounts()
	if len(accounts) < 2 {
		t.Fatalf("accounts=%#v", accounts)
	}
}
