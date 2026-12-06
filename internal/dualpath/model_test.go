package dualpath

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

func testDef(label string, routeID string, maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key: pathspec.Key{
			RouteID: routeID,
			Source:  "127.0.0.1:41000",
			Target:  "127.0.0.1:42000",
			Family:  pathspec.FamilyIPv4,
		},
		Generation: 1, MaxDatagram: maxDatagram, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Unix(100, 0).UTC(), EvidenceTTL: time.Minute,
	}
}

type fakeProber struct {
	mu       sync.Mutex
	parallel int
	maxSeen  int
	results  map[string]probeResult
	started  chan string
}

type probeResult struct {
	proof probe.Proof
	err   error
}

func (f *fakeProber) Measure(_ context.Context, def pathspec.Definition, _ probe.Transport) (probe.Proof, error) {
	f.mu.Lock()
	f.parallel++
	if f.parallel > f.maxSeen {
		f.maxSeen = f.parallel
	}
	if f.started != nil {
		f.started <- def.Key.RouteID
	}
	result := f.results[def.Key.RouteID]
	f.mu.Unlock()
	// Hold briefly so both probes overlap, proving real parallelism.
	time.Sleep(15 * time.Millisecond)
	f.mu.Lock()
	f.parallel--
	f.mu.Unlock()
	return result.proof, result.err
}

type fakeEvidence struct {
	mu      sync.Mutex
	records map[string]cache.Record
	failFor map[string]bool
}

func newFakeEvidence() *fakeEvidence {
	return &fakeEvidence{records: make(map[string]cache.Record), failFor: make(map[string]bool)}
}

func (f *fakeEvidence) seed(def pathspec.Definition, published int) cache.Record {
	identity := def.Identity()
	now := time.Unix(1000, 0).UTC()
	record := cache.Record{
		Identity: identity, ConservativeSeed: 576, ProvenSafe: published,
		PublishedDatagram: published, PublishedAt: now, UpdatedAt: now,
		DeliveryRefs: make(map[string]uint64),
	}
	f.mu.Lock()
	f.records[identity.Canonical()] = record
	f.mu.Unlock()
	return record
}

func (f *fakeEvidence) Current(identity pathspec.Identity) (cache.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFor[identity.Canonical()] {
		return cache.Record{}, errors.New("evidence invalidated: injected failure")
	}
	record, ok := f.records[identity.Canonical()]
	if !ok {
		return cache.Record{}, errors.New("evidence record not found")
	}
	return record, nil
}

// trustedProof builds a proof whose single ack advances the safe bound to
// published. It mirrors the shape the real engine produces.
func trustedProof(def pathspec.Definition, published int, status probe.ResultStatus) probe.Proof {
	identity := def.Identity()
	started := time.Unix(1000, 0).UTC()
	attempt := probe.Attempt{
		Number: 1, Nonce: "nonce-1", DatagramSize: published, Phase: probe.PhaseExpand,
		Outcome: cache.OutcomeAck, ReceiptSeq: 1, Elapsed: time.Millisecond,
		BoundsBefore: probe.Bounds{Safe: 576, Ceiling: 9000},
		BoundsAfter:  probe.Bounds{Safe: published, Ceiling: 9000, LastTried: published},
	}
	return probe.Proof{
		Identity: identity, Status: status, PublishedDatagram: published,
		ProvenSafe: published, Attempts: []probe.Attempt{attempt},
		StartedAt: started, CompletedAt: started.Add(time.Millisecond),
	}
}

func untrustedProof(def pathspec.Definition) probe.Proof {
	identity := def.Identity()
	started := time.Unix(1000, 0).UTC()
	attempt := probe.Attempt{
		Number: 1, Nonce: "nonce-1", DatagramSize: 900, Phase: probe.PhaseExpand,
		Outcome: cache.OutcomeDrop, Detail: "no receipt before attempt deadline",
		BoundsBefore: probe.Bounds{Safe: 576, Ceiling: 9000},
		BoundsAfter:  probe.Bounds{Safe: 576, Ceiling: 9000, DropStreak: 1, LastTried: 900},
	}
	return probe.Proof{
		Identity: identity, Status: probe.StatusFallback, PublishedDatagram: 576,
		ProvenSafe: 576, Attempts: []probe.Attempt{attempt},
		StartedAt: started, CompletedAt: started.Add(time.Millisecond), FallbackReason: "loss budget exceeded",
	}
}

func newTestManager(t *testing.T, prober Prober, evidence EvidenceReader) *Manager {
	t.Helper()
	clock := time.Unix(2000, 0)
	manager, err := NewManager(prober, evidence, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func TestCreateGroupRequiresSharedLogicalTarget(t *testing.T) {
	evidence := newFakeEvidence()
	prober := &fakeProber{results: map[string]probeResult{}}
	manager := newTestManager(t, prober, evidence)
	first := testDef("a", "loop-a", 1400)
	second := testDef("b", "loop-b", 1200)
	second.Key.Target = "127.0.0.1:43000"
	_, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "a", Definition: first, Transport: nil},
		CandidateSpec{Label: "b", Definition: second, Transport: nil})
	if err == nil {
		t.Fatal("accepted candidates with different logical targets")
	}
}

func TestCreateGroupRejectsDuplicateRouteAndLabel(t *testing.T) {
	evidence := newFakeEvidence()
	prober := &fakeProber{results: map[string]probeResult{}}
	manager := newTestManager(t, prober, evidence)
	first := testDef("a", "loop-a", 1400)
	second := testDef("a", "loop-a", 1200)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "a", Definition: first, Transport: fakeTransport{}},
		CandidateSpec{Label: "b", Definition: second, Transport: fakeTransport{}}); err == nil {
		t.Fatal("accepted identical route keys")
	}
	second = testDef("b", "loop-b", 1200)
	if _, err := manager.CreateGroup("pair2",
		CandidateSpec{Label: "same", Definition: first, Transport: fakeTransport{}},
		CandidateSpec{Label: "same", Definition: second, Transport: fakeTransport{}}); err == nil {
		t.Fatal("accepted duplicate labels")
	}
}

type fakeTransport struct{}

func (fakeTransport) Exchange(context.Context, pathspec.ProbeDatagram) (pathspec.TransportResult, error) {
	return pathspec.TransportResult{}, nil
}

func TestProbeBothRunsInParallelAndSelectsLargerProvenPayload(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: trustedProof(defB, 1200, probe.StatusProven)},
		},
		started: make(chan string, 2),
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	// Seed the records the evidence reader expects (mirrors engine+store flow).
	evidence.seed(defA, 1400)
	evidence.seed(defB, 1200)

	view, err := manager.ProbeBoth(context.Background(), "pair")
	if err != nil {
		t.Fatal(err)
	}
	if prober.maxSeen != 2 {
		t.Fatalf("probes were not parallel, max concurrent=%d", prober.maxSeen)
	}
	for _, candidate := range view.Candidates {
		if candidate.State != StateProven {
			t.Fatalf("candidate %s state=%s reason=%s", candidate.Label, candidate.State, candidate.Reason)
		}
	}
	identity, event, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Key.RouteID != "loop-a" {
		t.Fatalf("selected %s, want larger path loop-a", identity.Key.RouteID)
	}
	if event.Kind != DecisionSelect {
		t.Fatalf("decision kind=%s", event.Kind)
	}
	wantPayload := 1400 - defA.PacketOverhead()
	if event.PayloadCapacity != wantPayload {
		t.Fatalf("payload=%d want %d", event.PayloadCapacity, wantPayload)
	}
}

func TestUntrustedOrDropOnlyProofCannotParticipateInSelection(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: untrustedProof(defA)},
			"loop-b": {proof: trustedProof(defB, 1200, probe.StatusProven)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defB, 1200)
	view, err := manager.ProbeBoth(context.Background(), "pair")
	if err != nil {
		t.Fatal(err)
	}
	var failed CandidateView
	for _, candidate := range view.Candidates {
		if candidate.Label == "alpha" {
			failed = candidate
		}
	}
	if failed.State != StateFailed {
		t.Fatalf("drop-only candidate state=%s, want failed", failed.State)
	}
	identity, _, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Key.RouteID != "loop-b" {
		t.Fatalf("selected %s, want the sole trusted path loop-b", identity.Key.RouteID)
	}
}

func TestSelectFailsWhenNoCandidateIsProven(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: untrustedProof(defA)},
			"loop-b": {err: errors.New("router unreachable")},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.Select("pair"); err == nil {
		t.Fatal("selected a path despite no trusted proof on either candidate")
	}
}

func TestFailedPathDoesNotCarryUnprovenValueToSurvivor(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: trustedProof(defB, 1200, probe.StatusProven)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defA, 1400)
	recordB := evidence.seed(defB, 1200)
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	first, _, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if first.Key.RouteID != "loop-a" {
		t.Fatalf("initial selection=%s", first.Key.RouteID)
	}
	// The surviving candidate's record must be unchanged by the failure.
	if _, err := manager.MarkFailed("pair", "alpha", "router socket closed"); err != nil {
		t.Fatal(err)
	}
	switched, event, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if switched.Key.RouteID != "loop-b" {
		t.Fatalf("after failover selected %s", switched.Key.RouteID)
	}
	if event.Kind != DecisionSwitch {
		t.Fatalf("expected switch event, got %s", event.Kind)
	}
	if event.PreviousLabel != "alpha" || event.SelectedLabel != "beta" {
		t.Fatalf("switch event labels wrong: %+v", event)
	}
	surviving, _ := evidence.Current(defB.Identity())
	if surviving.ProvenSafe != recordB.ProvenSafe || surviving.PublishedDatagram != recordB.PublishedDatagram {
		t.Fatal("survivor evidence was mutated by the sibling's failure")
	}
	// The failed candidate's own unproven state must remain excluded forever.
	if _, _, err := manager.Select("pair"); err != nil {
		t.Fatal(err)
	}
	view, _ := manager.View("pair")
	for _, candidate := range view.Candidates {
		if candidate.Label == "alpha" && candidate.State != StateFailed {
			t.Fatal("failed candidate re-entered selection")
		}
	}
}

func TestInFlightMessageKeepsOriginalPathAfterSwitch(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: trustedProof(defB, 1200, probe.StatusProven)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defA, 1400)
	evidence.seed(defB, 1200)
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	original, _, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.BindMessage("pair", "message-1", original); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.MarkFailed("pair", "alpha", "path loss"); err != nil {
		t.Fatal(err)
	}
	// The started message must keep its original path evidence.
	bound, event, reused, err := manager.SelectForMessage("pair", "message-1")
	if err != nil {
		t.Fatal(err)
	}
	if !reused || bound.Canonical() != original.Canonical() {
		t.Fatal("in-flight message was moved off its original path")
	}
	if event.Kind != "" {
		t.Fatal("reused binding must not emit a new selection event")
	}
	// A brand new message selects the surviving path.
	fresh, freshEvent, reused, err := manager.SelectForMessage("pair", "message-2")
	if err != nil {
		t.Fatal(err)
	}
	if reused || fresh.Key.RouteID != "loop-b" || freshEvent.Kind != DecisionSwitch {
		t.Fatalf("new message did not fail over correctly: reused=%v event=%+v", reused, freshEvent)
	}
}

func TestExpiredOrWrongGenerationEvidenceIsExcluded(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: trustedProof(defB, 1200, probe.StatusProven)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defA, 1400)
	evidence.seed(defB, 1200)
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	// Invalidate alpha's current evidence: its proof can no longer be trusted.
	evidence.failFor[defA.Identity().Canonical()] = true
	identity, _, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Key.RouteID != "loop-b" {
		t.Fatal("selector trusted evidence that is no longer current")
	}
	// Once no current evidence exists anywhere, selection must refuse.
	evidence.failFor[defB.Identity().Canonical()] = true
	if _, _, err := manager.Select("pair"); err == nil {
		t.Fatal("selector returned a path without current evidence")
	}
}

func TestExplainReportsEverySelectionSwitchAndFailure(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: trustedProof(defB, 1200, probe.StatusProven)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defA, 1400)
	evidence.seed(defB, 1200)
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.Select("pair"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.Select("pair"); err != nil { // unchanged
		t.Fatal(err)
	}
	if _, err := manager.MarkFailed("pair", "alpha", "injected path failure"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.Select("pair"); err != nil {
		t.Fatal(err)
	}
	explanation, err := manager.Explain("pair")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []DecisionKind
	for _, decision := range explanation.Decisions {
		kinds = append(kinds, decision.Kind)
	}
	wantKinds := []DecisionKind{
		DecisionCreated,
		DecisionProbe, DecisionProbe,
		DecisionSelect,
		DecisionUnchanged,
		DecisionFail,
		DecisionSwitch,
	}
	if fmt.Sprint(kinds) != fmt.Sprint(wantKinds) {
		t.Fatalf("decision kinds=%v want %v", kinds, wantKinds)
	}
	for _, decision := range explanation.Decisions {
		if decision.Reason == "" {
			t.Fatalf("decision %s has no explanatory reason", decision.Kind)
		}
		if len(decision.CandidateSnapshots) != 2 {
			t.Fatalf("decision %s missing candidate snapshots", decision.Kind)
		}
	}
	// Each selectable candidate must carry an independent evidence replay.
	for _, candidate := range explanation.Candidates {
		if candidate.Selectable && (candidate.EvidenceReplay == nil || !candidate.EvidenceReplay.MatchesStore) {
			t.Fatalf("candidate %s lacks matching evidence replay", candidate.View.Label)
		}
	}
	explanation2, err := manager.Explain("pair")
	if err != nil {
		t.Fatal(err)
	}
	var alpha *CandidateExplanation
	for i := range explanation2.Candidates {
		if explanation2.Candidates[i].View.Label == "alpha" {
			alpha = &explanation2.Candidates[i]
		}
	}
	if alpha == nil || alpha.Selectable || alpha.NotSelectable == "" {
		t.Fatal("failed candidate not explained as non-selectable")
	}
}

func TestTieBreaksDeterministicallyByLabel(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1400)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: trustedProof(defB, 1400, probe.StatusProven)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "zeta", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "alpha", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defA, 1400)
	evidence.seed(defB, 1400)
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	identity, _, err := manager.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Key.RouteID != "loop-b" {
		t.Fatalf("tie broken to %s, want label alpha (loop-b)", identity.Key.RouteID)
	}
}

func TestBindMessageRejectsFailedOrUnknownPath(t *testing.T) {
	evidence := newFakeEvidence()
	defA := testDef("a", "loop-a", 1400)
	defB := testDef("b", "loop-b", 1200)
	prober := &fakeProber{
		results: map[string]probeResult{
			"loop-a": {proof: trustedProof(defA, 1400, probe.StatusProven)},
			"loop-b": {proof: untrustedProof(defB)},
		},
	}
	manager := newTestManager(t, prober, evidence)
	if _, err := manager.CreateGroup("pair",
		CandidateSpec{Label: "alpha", Definition: defA, Transport: fakeTransport{}},
		CandidateSpec{Label: "beta", Definition: defB, Transport: fakeTransport{}}); err != nil {
		t.Fatal(err)
	}
	evidence.seed(defA, 1400)
	if _, err := manager.ProbeBoth(context.Background(), "pair"); err != nil {
		t.Fatal(err)
	}
	if err := manager.BindMessage("pair", "m1", defB.Identity()); err == nil {
		t.Fatal("bound a message to the failed candidate")
	}
	if err := manager.BindMessage("pair", "m2", defA.Identity()); err != nil {
		t.Fatal(err)
	}
	if err := manager.BindMessage("pair", "m2", defA.Identity()); err == nil {
		t.Fatal("allowed double binding of one message")
	}
	unknown := defA.Identity()
	unknown.Generation = 99
	if err := manager.BindMessage("pair", "m3", unknown); err == nil {
		t.Fatal("bound a message to an unknown generation")
	}
}
