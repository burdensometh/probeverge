package probe

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

// govScriptedTransport is a deterministic Transport: each Exchange records the
// wire datagram and returns a scripted result/error. Elapsed is explicit so
// budget charging is independent of scheduler timing.
type govScriptedTransport struct {
	mu      sync.Mutex
	calls   []pathspec.ProbeDatagram
	respond func(d pathspec.ProbeDatagram, call int) (pathspec.TransportResult, error)
}

func (t *govScriptedTransport) Exchange(_ context.Context, d pathspec.ProbeDatagram) (pathspec.TransportResult, error) {
	t.mu.Lock()
	t.calls = append(t.calls, d)
	call := len(t.calls) - 1
	respond := t.respond
	t.mu.Unlock()
	if respond == nil {
		return pathspec.TransportResult{}, nil
	}
	return respond(d, call)
}

func (t *govScriptedTransport) CallCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.calls)
}

func (t *govScriptedTransport) Last() pathspec.ProbeDatagram {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls[len(t.calls)-1]
}

func newGovTestEngine(t *testing.T, now func() time.Time, journal cache.Journal) (*Engine, *verify.Keyring) {
	t.Helper()
	keyring, err := verify.NewKeyring("test", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	config := DefaultConfig()
	config.CeilingDatagram = 2048
	config.AttemptTimeout = 40 * time.Millisecond
	config.ReceiptMaxAge = time.Minute
	// Keep the loss fallback from racing the time-budget stop in scripted
	// budget tests; loss behavior itself is covered by the engine tests.
	config.LossRetries = 100
	store := cache.NewStore(now, journal)
	var nonceCounter uint64
	engine := &Engine{Config: config, Store: store, Keys: keyring, Now: now, Nonce: func() (string, error) {
		nonceCounter++
		return "test-nonce-" + strconv.FormatUint(nonceCounter, 10), nil
	}}
	return engine, keyring
}

func govProbeDef(routeID string) pathspec.Definition {
	return pathspec.Definition{
		Key:        pathspec.Key{RouteID: routeID, Source: "127.0.0.1:10", Target: "127.0.0.1:20", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: 1437, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Unix(1000, 0).UTC(), EvidenceTTL: time.Minute,
	}
}

// TestGovernorBudgetExhaustionPreservesPendingAttribution verifies that a
// spent per-route budget stops new attempts, keeps every unresolved attempt
// attributed in the durable ledger, and never touches another entry's budget.
func TestGovernorBudgetExhaustionPreservesPendingAttribution(t *testing.T) {
	base := time.Unix(5000, 0).UTC()
	now := func() time.Time { return base }
	journal := &cache.MemoryJournal{}
	engine, _ := newGovTestEngine(t, now, journal)
	gov := cache.NewGovernance(now, journal)
	g, err := NewGovernor(engine, gov)
	if err != nil {
		t.Fatal(err)
	}
	dropTransport := &govScriptedTransport{respond: func(_ pathspec.ProbeDatagram, _ int) (pathspec.TransportResult, error) {
		return pathspec.TransportResult{Elapsed: 25 * time.Millisecond}, context.DeadlineExceeded
	}}
	policy := GovernancePolicy{Budget: 60 * time.Millisecond}
	report, err := g.Measure(context.Background(), govProbeDef("budget-a"), dropTransport, policy)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != MeasureBudgetExhausted {
		t.Fatalf("state=%s reason=%s", report.State, report.Reason)
	}
	if report.Proof == nil || report.Proof.Status != StatusBudgetExhausted {
		t.Fatalf("proof status=%v", report.Proof)
	}
	if len(report.Pending) != 3 {
		t.Fatalf("pending count=%d want 3: %#v", len(report.Pending), report.Pending)
	}
	for _, pending := range report.Pending {
		if pending.State != cache.PendingOpen || pending.Nonce == "" || pending.Attempt == 0 {
			t.Fatalf("pending attribution incomplete: %#v", pending)
		}
		if pending.Identity.Canonical() != govProbeDef("budget-a").Identity().Canonical() {
			t.Fatalf("pending bound to wrong identity %s", pending.Identity.Canonical())
		}
	}
	if report.Budget == nil || report.Budget.Consumed != 60*time.Millisecond || !report.Budget.Exhausted() {
		t.Fatalf("budget account=%#v", report.Budget)
	}
	if dropTransport.CallCount() != 3 {
		t.Fatalf("calls=%d want 3", dropTransport.CallCount())
	}

	// A second logical entry has its own ledger and is not charged by A.
	otherTransport := &govScriptedTransport{respond: func(_ pathspec.ProbeDatagram, _ int) (pathspec.TransportResult, error) {
		return pathspec.TransportResult{Elapsed: 25 * time.Millisecond}, context.DeadlineExceeded
	}}
	otherPolicy := GovernancePolicy{Budget: time.Millisecond}
	otherReport, err := g.Measure(context.Background(), govProbeDef("budget-b"), otherTransport, otherPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if otherReport.State != MeasureBudgetExhausted || len(otherReport.Pending) != 1 {
		t.Fatalf("other entry report=%#v", otherReport)
	}
	accountA, _ := gov.Account(govProbeDef("budget-a").Key.Canonical())
	accountB, _ := gov.Account(govProbeDef("budget-b").Key.Canonical())
	if accountA.Consumed != 60*time.Millisecond {
		t.Fatalf("entry A consumed=%s", accountA.Consumed)
	}
	if accountB.Consumed != time.Millisecond {
		t.Fatalf("entry B consumed=%s want 1ms (no cross-charging)", accountB.Consumed)
	}
}

// TestGovernorLateReceiptCountedOnlyForValidOriginal verifies the late-receipt
// path: a receipt matching an open pending attempt is verified and counted
// once with original-attempt attribution; duplicates are not double counted.
func TestGovernorLateReceiptCountedForValidPending(t *testing.T) {
	base := time.Unix(6000, 0).UTC()
	now := func() time.Time { return base }
	journal := &cache.MemoryJournal{}
	engine, keyring := newGovTestEngine(t, now, journal)
	gov := cache.NewGovernance(now, journal)
	g, err := NewGovernor(engine, gov)
	if err != nil {
		t.Fatal(err)
	}
	var wire pathspec.ProbeDatagram
	dropTransport := &govScriptedTransport{respond: func(d pathspec.ProbeDatagram, _ int) (pathspec.TransportResult, error) {
		wire = d
		return pathspec.TransportResult{Elapsed: 100 * time.Millisecond}, context.DeadlineExceeded
	}}
	policy := GovernancePolicy{Budget: 100 * time.Millisecond, LateReceiptWindow: time.Hour}
	report, err := g.Measure(context.Background(), govProbeDef("late-a"), dropTransport, policy)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != MeasureBudgetExhausted || len(report.Pending) != 1 {
		t.Fatalf("unexpected report state=%s pending=%d", report.State, len(report.Pending))
	}
	pending := report.Pending[0]
	if pending.Nonce != wire.Nonce || pending.Attempt != wire.Attempt || pending.DatagramSize != wire.DeclaredSize {
		t.Fatalf("pending/wire mismatch pending=%#v wire=%#v", pending, wire)
	}

	claims := verify.ReceiptClaims{
		Version: 1, Path: wire.Path, Generation: wire.Generation, Nonce: wire.Nonce,
		DeclaredSize: wire.DeclaredSize, Kind: verify.ReceiptAck,
		IssuedUnixNS: base.UnixNano(), Sequence: 1,
	}
	receipt, err := keyring.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	result, err := g.AcceptLateReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Accepted || result.State != "accepted" {
		t.Fatalf("late receipt not accepted: %#v", result)
	}
	if result.Record.ProvenSafe != wire.DeclaredSize {
		t.Fatalf("proven safe=%d want %d", result.Record.ProvenSafe, wire.DeclaredSize)
	}
	if len(result.Record.Evidence) != 1 || result.Record.Evidence[0].OriginalAttempt != pending.Attempt {
		t.Fatalf("late evidence attribution wrong: %#v", result.Record.Evidence)
	}
	if result.Record.PublishedDatagram != wire.DeclaredSize {
		t.Fatalf("published=%d want %d", result.Record.PublishedDatagram, wire.DeclaredSize)
	}
	got, _ := gov.GetPending(wire.Nonce)
	if got.State != cache.PendingAccepted {
		t.Fatalf("pending state=%s want accepted", got.State)
	}

	// A repeated receipt for the same resolved attempt is a duplicate and the
	// evidence timeline is not appended to again.
	dup, err := g.AcceptLateReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if dup.Accepted || dup.State != "duplicate" {
		t.Fatalf("duplicate receipt result=%#v", dup)
	}
	record, _ := engine.Store.Get(govProbeDef("late-a").Identity())
	if len(record.Evidence) != 1 {
		t.Fatalf("duplicate receipt added evidence: %#v", record.Evidence)
	}

	// A receipt with no matching pending attempt is rejected, not counted.
	unknown := claims
	unknown.Nonce = "never-issued-nonce"
	unknownReceipt, err := keyring.Sign(unknown)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := g.AcceptLateReceipt(unknownReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if missing.Accepted || missing.State != "rejected" {
		t.Fatalf("unknown nonce receipt result=%#v", missing)
	}
}

// TestGovernorLateReceiptValidityGates covers expiry, tampering and generation
// mismatch: a late receipt counts only while the original attempt is valid.
func TestGovernorLateReceiptValidityGates(t *testing.T) {
	base := time.Unix(7000, 0).UTC()
	clock := base
	now := func() time.Time { return clock }
	journal := &cache.MemoryJournal{}
	engine, keyring := newGovTestEngine(t, now, journal)
	gov := cache.NewGovernance(now, journal)
	g, err := NewGovernor(engine, gov)
	if err != nil {
		t.Fatal(err)
	}
	var wire pathspec.ProbeDatagram
	transport := &govScriptedTransport{respond: func(d pathspec.ProbeDatagram, _ int) (pathspec.TransportResult, error) {
		wire = d
		return pathspec.TransportResult{Elapsed: time.Millisecond}, context.DeadlineExceeded
	}}
	policy := GovernancePolicy{Budget: time.Millisecond, LateReceiptWindow: time.Minute}
	report, err := g.Measure(context.Background(), govProbeDef("late-expire"), transport, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Pending) != 1 {
		t.Fatalf("pending=%#v", report.Pending)
	}
	claims := verify.ReceiptClaims{
		Version: 1, Path: wire.Path, Generation: wire.Generation, Nonce: wire.Nonce,
		DeclaredSize: wire.DeclaredSize, Kind: verify.ReceiptAck, IssuedUnixNS: base.UnixNano(), Sequence: 1,
	}
	receipt, err := keyring.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	// Advance past the attempt validity window.
	clock = base.Add(2 * time.Minute)
	expired, err := g.AcceptLateReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if expired.Accepted || expired.State != "rejected" || expired.Pending.State != cache.PendingExpired {
		t.Fatalf("expired receipt result=%#v", expired)
	}

	// Fresh attempt for the tamper/generation checks.
	clock = base
	wire = pathspec.ProbeDatagram{}
	report2, err := g.Measure(context.Background(), govProbeDef("late-tamper"), transport, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(report2.Pending) != 1 {
		t.Fatalf("second pending=%#v", report2.Pending)
	}
	tampered := claims
	tampered.Nonce = report2.Pending[0].Nonce
	tamperedReceipt, err := keyring.Sign(tampered)
	if err != nil {
		t.Fatal(err)
	}
	tamperedReceipt.Signature = "forged-" + tamperedReceipt.Signature
	badSig, err := g.AcceptLateReceipt(tamperedReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if badSig.Accepted || badSig.State != "rejected" || badSig.Pending.State != cache.PendingInvalid {
		t.Fatalf("tampered receipt result=%#v", badSig)
	}

	// Third entry: a receipt whose generation binding does not match the
	// original attempt must be rejected and the pending marked invalid.
	report3, err := g.Measure(context.Background(), govProbeDef("late-gen"), transport, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(report3.Pending) != 1 {
		t.Fatalf("third pending=%#v", report3.Pending)
	}
	genClaims := verify.ReceiptClaims{
		Version: 1, Path: wire.Path, Generation: 99, Nonce: report3.Pending[0].Nonce,
		DeclaredSize: report3.Pending[0].DatagramSize, Kind: verify.ReceiptAck,
		IssuedUnixNS: base.UnixNano(), Sequence: 2,
	}
	genReceipt, err := keyring.Sign(genClaims)
	if err != nil {
		t.Fatal(err)
	}
	genResult, err := g.AcceptLateReceipt(genReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if genResult.Accepted || genResult.State != "rejected" || genResult.Pending.State != cache.PendingInvalid {
		t.Fatalf("generation-mismatch receipt result=%#v", genResult)
	}
}

// TestGovernorLowPeakGateBlocksAndWaits checks the schedule gate: a closed
// window with WaitForWindow=false performs zero probes; the wait path times
// out against MaxWait without sending anything.
func TestGovernorLowPeakGateBlocksAndWaits(t *testing.T) {
	base := time.Unix(8000, 0).UTC()
	now := func() time.Time { return base }
	journal := &cache.MemoryJournal{}
	engine, _ := newGovTestEngine(t, now, journal)
	gov := cache.NewGovernance(now, journal)
	g, err := NewGovernor(engine, gov)
	if err != nil {
		t.Fatal(err)
	}
	transport := &govScriptedTransport{}
	closedWindow := LowPeakPolicy{Enabled: true, Timezone: "UTC", Windows: []LowPeakWindow{{Start: "03:00", End: "04:00"}}}
	// base is 1970-01-01 02:13:20 UTC -> outside 03:00-04:00.
	policy := GovernancePolicy{LowPeak: closedWindow}
	report, err := g.Measure(context.Background(), govProbeDef("peak-closed"), transport, policy)
	if err != nil {
		t.Fatal(err)
	}
	if report.State != MeasureWindowClosed {
		t.Fatalf("state=%s", report.State)
	}
	if transport.CallCount() != 0 {
		t.Fatalf("probes sent during closed window: %d", transport.CallCount())
	}
	if report.Window == nil || report.Window.Allowed {
		t.Fatalf("window status=%#v", report.Window)
	}

	// Waiting with a short MaxWait against the frozen clock returns wait
	// timeout; use a real clock governor for the wait loop's own deadline.
	realEngine, _ := newGovTestEngine(t, time.Now, journal)
	realGov := cache.NewGovernance(time.Now, journal)
	realG, err := NewGovernor(realEngine, realGov)
	if err != nil {
		t.Fatal(err)
	}
	realG.WaitTick = time.Millisecond
	later := time.Now().UTC().Add(2 * time.Hour)
	farWindow := LowPeakPolicy{Enabled: true, Timezone: "UTC", Windows: []LowPeakWindow{{
		Start: later.Format("15:04:05"), End: later.Add(time.Hour).Format("15:04:05"),
	}}}
	waitPolicy := GovernancePolicy{LowPeak: farWindow, WaitForWindow: true, MaxWait: 30 * time.Millisecond}
	waitTransport := &govScriptedTransport{}
	start := time.Now()
	waitReport, err := realG.Measure(context.Background(), govProbeDef("peak-wait"), waitTransport, waitPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if waitReport.State != MeasureWaitTimeout {
		t.Fatalf("wait state=%s reason=%s", waitReport.State, waitReport.Reason)
	}
	if waitTransport.CallCount() != 0 {
		t.Fatal("probe sent while waiting for a far window")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("wait took %s", elapsed)
	}
}

// TestGovernorProvenShortCircuitUsesNoNewEvidence runs a real loopback router
// to convergence and then confirms a second Measure returns the proven value
// without sending another packet.
func TestGovernorProvenShortCircuitUsesNoNewEvidence(t *testing.T) {
	keyring, err := verify.NewKeyring("test", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	def := govProbeDef("real-converge")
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
	// Generous enough that immediate loopback receipts never time out under
	// race/parallel load; the planned ActionDrop at attempt 2 never replies.
	config.AttemptTimeout = 250 * time.Millisecond
	journal := &cache.MemoryJournal{}
	store := cache.NewStore(time.Now, journal)
	engine := &Engine{Config: config, Store: store, Keys: keyring, Now: time.Now}
	gov := cache.NewGovernance(time.Now, journal)
	g, err := NewGovernor(engine, gov)
	if err != nil {
		t.Fatal(err)
	}
	transport := pathspec.UDPTransport{Address: router.Address(), Timeout: config.AttemptTimeout}
	report, err := g.Measure(context.Background(), def, transport, GovernancePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if report.State != MeasureCompleted || report.Proof == nil {
		t.Fatalf("first run state=%s err-report reason=%s", report.State, report.Reason)
	}
	if report.Proof.PublishedDatagram != 1437 || report.Proof.ProvenTooBig != 1438 {
		t.Fatalf("convergence published=%d toobig=%d", report.Proof.PublishedDatagram, report.Proof.ProvenTooBig)
	}
	observationsAfterFirst := len(router.Observations())
	if observationsAfterFirst == 0 {
		t.Fatal("router saw no probes")
	}
	second, err := g.Measure(context.Background(), def, transport, GovernancePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if second.State != MeasureProven || !second.AlreadyProven {
		t.Fatalf("second measure state=%s already=%v", second.State, second.AlreadyProven)
	}
	if len(router.Observations()) != observationsAfterFirst {
		t.Fatalf("short-circuit sent new probes: %d -> %d", observationsAfterFirst, len(router.Observations()))
	}
	// The planned drop at attempt 2 remains an attributed open pending even
	// though the route converged; every receipt-bearing attempt is settled.
	var openAttempts []uint64
	for _, pending := range second.Pending {
		if pending.State == cache.PendingOpen {
			openAttempts = append(openAttempts, pending.Attempt)
		}
	}
	if len(openAttempts) != 1 || openAttempts[0] != 2 {
		t.Fatalf("open pending attempts=%v, want [2]; all=%#v", openAttempts, second.Pending)
	}
}
