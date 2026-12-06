package probe

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

type pvBackoffClock struct {
	mu sync.Mutex
	t  time.Time
}

func newPVBackoffClock() *pvBackoffClock {
	return &pvBackoffClock{t: time.Unix(1700000000, 0).UTC()}
}

func (c *pvBackoffClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t.UTC()
}

func (c *pvBackoffClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type pvFuncTransport struct {
	mu    sync.Mutex
	calls int
	fn    func(context.Context, pathspec.ProbeDatagram, int) (pathspec.TransportResult, error)
}

func (t *pvFuncTransport) Exchange(ctx context.Context, d pathspec.ProbeDatagram) (pathspec.TransportResult, error) {
	t.mu.Lock()
	t.calls++
	n := t.calls
	fn := t.fn
	t.mu.Unlock()
	return fn(ctx, d, n)
}

func (t *pvFuncTransport) CallCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

func pvDropTransport() *pvFuncTransport {
	return &pvFuncTransport{fn: func(context.Context, pathspec.ProbeDatagram, int) (pathspec.TransportResult, error) {
		return pathspec.TransportResult{Elapsed: time.Millisecond}, context.DeadlineExceeded
	}}
}

// pvAutoRouterTransport behaves like the loopback router's auto action: sizes at
// or below max are acked; larger sizes get a signed too_big with observed max.
// Receipt sequences start at startSeq so tests can align with a seeded
// LastReceiptSeq watermark.
func pvAutoRouterTransport(keyring *verify.Keyring, clock *pvBackoffClock, maxDatagram int, startSeq uint64) *pvFuncTransport {
	var seq atomic.Uint64
	seq.Store(startSeq - 1)
	return &pvFuncTransport{fn: func(_ context.Context, d pathspec.ProbeDatagram, _ int) (pathspec.TransportResult, error) {
		kind := verify.ReceiptAck
		observedMax := 0
		if d.DeclaredSize > maxDatagram {
			kind = verify.ReceiptTooBig
			observedMax = maxDatagram
			if observedMax >= d.DeclaredSize {
				observedMax = d.DeclaredSize - 1
			}
		}
		receipt, err := keyring.Sign(verify.ReceiptClaims{
			Version: 1, Path: d.Path, Generation: d.Generation, Nonce: d.Nonce,
			DeclaredSize: d.DeclaredSize, ObservedMax: observedMax, Kind: kind,
			IssuedUnixNS: clock.Now().UnixNano(), Sequence: seq.Add(1),
		})
		if err != nil {
			return pathspec.TransportResult{}, err
		}
		return pathspec.TransportResult{Receipt: &receipt, Elapsed: time.Millisecond}, nil
	}}
}

func pvBackoffDefinition() pathspec.Definition {
	return pathspec.Definition{
		Key:        pathspec.Key{RouteID: "backoff-unit", Source: "127.0.0.1:31000", Target: "127.0.0.1:32000", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: 1437, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Unix(1700000000, 0).UTC(), EvidenceTTL: time.Hour,
	}
}

func pvBackoffConfig() Config {
	cfg := DefaultConfig()
	cfg.CeilingDatagram = 4096
	cfg.AttemptTimeout = time.Millisecond
	cfg.LossRetries = 1
	cfg.EvidenceTTL = time.Hour
	cfg.ReceiptMaxAge = time.Hour
	cfg.Backoff = BackoffPolicy{BlackholeRounds: 2, InitialDelay: 10 * time.Second, MaxDelay: time.Minute, DelayFactor: 2}
	return cfg
}

func newPVBackoffEngine(t *testing.T, clock *pvBackoffClock) (*Engine, *cache.Store, *verify.Keyring) {
	t.Helper()
	keyring, err := verify.NewKeyring("test", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	store := cache.NewStore(clock.Now, cache.NopJournal{})
	engine := &Engine{Config: pvBackoffConfig(), Store: store, Keys: keyring, Now: clock.Now}
	return engine, store, keyring
}

// pvSeedProvenRecord creates the state of a path that has already proved safe
// at provenSafe via a trusted ack and published it with a healthy stage.
func pvSeedProvenRecord(t *testing.T, store *cache.Store, clock *pvBackoffClock, identity pathspec.Identity, provenSafe int) {
	t.Helper()
	if _, err := store.Seed(identity, 576, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordOutcome(identity, cache.Evidence{
		Attempt: 1, Nonce: "seed-ack", DatagramSize: provenSafe,
		Kind: cache.OutcomeAck, ReceiptSeq: 1, At: clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitProbeRound(identity, provenSafe, time.Hour, cache.HealthyBackoff()); err != nil {
		t.Fatal(err)
	}
}

// TestPVBackoffPolicyLadder verifies the exponential schedule and classification
// thresholds as pure state transitions.
func TestPVBackoffPolicyLadder(t *testing.T) {
	policy := DefaultBackoffPolicy()
	if got := policy.DelayForRound(1); got != 200*time.Millisecond {
		t.Fatalf("round1 delay=%s want 200ms", got)
	}
	if got := policy.DelayForRound(2); got != 400*time.Millisecond {
		t.Fatalf("round2 delay=%s want 400ms", got)
	}
	if got := policy.DelayForRound(10); got != policy.MaxDelay {
		t.Fatalf("round10 delay=%s want cap %s", got, policy.MaxDelay)
	}
	now := time.Unix(1000, 0).UTC()
	first := policy.AdvanceLoss(cache.Backoff{}, now, 2)
	if first.Stage != cache.BackoffStageTransient || first.Round != 1 || first.LossStreak != 2 {
		t.Fatalf("first loss round state=%#v", first)
	}
	if !first.NextAttemptAt.Equal(now.Add(200 * time.Millisecond)) {
		t.Fatalf("next=%s want %s", first.NextAttemptAt, now.Add(200*time.Millisecond))
	}
	second := policy.AdvanceLoss(first, now.Add(200*time.Millisecond), 3)
	if second.Stage != cache.BackoffStageBlackhole || !second.DegradedToSeed {
		t.Fatalf("second loss round should declare blackhole: %#v", second)
	}
	if second.LossStreak != 5 || second.Round != 2 {
		t.Fatalf("counters not accumulated: %#v", second)
	}
	if err := second.Validate(); err != nil {
		t.Fatalf("blackhole state invalid: %v", err)
	}
	if !second.Due(second.NextAttemptAt) {
		t.Fatal("deadline instant must be due")
	}
	if second.Due(second.NextAttemptAt.Add(-time.Second)) {
		t.Fatal("state must not be due before next_attempt_at")
	}
	third := policy.AdvanceLoss(second, second.NextAttemptAt, 1)
	if third.Stage != cache.BackoffStageBlackhole || !third.DegradedToSeed {
		t.Fatalf("persistent blackhole regressed: %#v", third)
	}
}

// TestPVBriefLossRetainsSafeThenBlackholeDowngrade drives the full sequence from
// an already-proven high-water mark: a brief-loss round keeps the proven safe
// value and arms the gate, gated calls send no traffic, and a second failed
// round downgrades honestly to the conservative seed without rewriting the
// historical proof.
func TestPVBriefLossRetainsSafeThenBlackholeDowngrade(t *testing.T) {
	clock := newPVBackoffClock()
	engine, store, _ := newPVBackoffEngine(t, clock)
	def := pvBackoffDefinition()
	ctx := context.Background()
	pvSeedProvenRecord(t, store, clock, def.Identity(), 1437)

	// First loss round: two dropped probes (LossRetries=1 ends the round after
	// the second consecutive drop). The strategy grows from 1437 toward the
	// 4096 ceiling, so the dropped size is 2155.
	loss := pvDropTransport()
	first, err := engine.Run(ctx, def, loss)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != StatusFallback {
		t.Fatalf("brief loss status=%s want fallback: %s", first.Status, first.FallbackReason)
	}
	if first.Backoff == nil || first.Backoff.Stage != cache.BackoffStageTransient {
		t.Fatalf("expected transient stage: %#v", first.Backoff)
	}
	if first.PublishedDatagram != 1437 || first.ProvenSafe != 1437 {
		t.Fatalf("brief loss must retain proven safe 1437: pub=%d safe=%d", first.PublishedDatagram, first.ProvenSafe)
	}
	wantNext := clock.Now().Add(10 * time.Second)
	if !first.Backoff.NextAttemptAt.Equal(wantNext) {
		t.Fatalf("next_attempt_at=%s want %s", first.Backoff.NextAttemptAt, wantNext)
	}
	if first.Backoff.AttemptAllowed {
		t.Fatal("report at arming instant must show the attempt as not allowed")
	}
	if loss.CallCount() != 2 {
		t.Fatalf("first loss round sent %d probes want 2", loss.CallCount())
	}
	record, ok := store.Get(def.Identity())
	if !ok {
		t.Fatal("record missing")
	}
	if record.PublishedDatagram != 1437 || record.Backoff.Stage != cache.BackoffStageTransient {
		t.Fatalf("store did not persist retained value/stage: pub=%d backoff=%#v", record.PublishedDatagram, record.Backoff)
	}
	if err := RequireValidProof(first); err != nil {
		t.Fatalf("transient proof must audit valid: %v", err)
	}

	// Immediate and mid-window re-measures are gated: no traffic and waiting
	// proofs carrying the schedule and reason.
	for _, advance := range []time.Duration{0, 5 * time.Second} {
		if advance > 0 {
			clock.Advance(advance)
		}
		gated, err := engine.Run(ctx, def, loss)
		if err != nil {
			t.Fatal(err)
		}
		if gated.Status != StatusWaiting || len(gated.Attempts) != 0 {
			t.Fatalf("gated call at +%s must return waiting proof without attempts: %#v", advance, gated)
		}
		if gated.Backoff == nil || gated.Backoff.Stage != cache.BackoffStageTransient || gated.Backoff.AttemptAllowed {
			t.Fatalf("gated report wrong at +%s: %#v", advance, gated.Backoff)
		}
		if gated.FallbackReason == "" {
			t.Fatal("waiting proof must carry the backoff reason")
		}
	}
	if loss.CallCount() != 2 {
		t.Fatalf("gated calls sent %d extra probes", loss.CallCount()-2)
	}

	// Reach the deadline and run the second failed round -> black hole.
	clock.Advance(5 * time.Second)
	blackhole, err := engine.Run(ctx, def, loss)
	if err != nil {
		t.Fatal(err)
	}
	if blackhole.Status != StatusBlackhole {
		t.Fatalf("second loss round status=%s want blackhole: %s", blackhole.Status, blackhole.FallbackReason)
	}
	if blackhole.Backoff == nil || blackhole.Backoff.Stage != cache.BackoffStageBlackhole || !blackhole.Backoff.DegradedToSeed {
		t.Fatalf("blackhole report wrong: %#v", blackhole.Backoff)
	}
	if blackhole.PublishedDatagram != 576 || blackhole.ConservativeSeed != 576 {
		t.Fatalf("blackhole must publish explicit seed 576: pub=%d seed=%d", blackhole.PublishedDatagram, blackhole.ConservativeSeed)
	}
	// The historical proof high-water mark is preserved, not rewritten.
	if blackhole.ProvenSafe != 1437 {
		t.Fatalf("historical proven safe must remain 1437: %d", blackhole.ProvenSafe)
	}
	wantBlackholeNext := clock.Now().Add(20 * time.Second) // round 2 delay = 10s * factor 2
	if !blackhole.Backoff.NextAttemptAt.Equal(wantBlackholeNext) {
		t.Fatalf("blackhole next=%s want %s", blackhole.Backoff.NextAttemptAt, wantBlackholeNext)
	}
	if blackhole.Backoff.Reason == "" {
		t.Fatal("blackhole report must explain the classification")
	}
	if err := RequireValidProof(blackhole); err != nil {
		t.Fatalf("blackhole downgrade proof must audit as honest: %v", err)
	}
	record, _ = store.Get(def.Identity())
	if record.PublishedDatagram != 576 || record.ProvenSafe != 1437 {
		t.Fatalf("store downgrade inconsistent: pub=%d safe=%d", record.PublishedDatagram, record.ProvenSafe)
	}
	if err := record.Validate(); err != nil {
		t.Fatalf("persisted record invalid after downgrade: %v", err)
	}

	// Fragmentation must now budget from the seed, not the stale high value.
	budget, err := fragment.NewBudget(def, record)
	if err != nil {
		t.Fatal(err)
	}
	if budget.PublishedDatagram != 576 || budget.PayloadCapacity != 576-def.PacketOverhead() {
		t.Fatalf("fragment budget not bound to seed: %#v overhead=%d", budget, def.PacketOverhead())
	}

	// Another failed scheduled retry stays blackhole, keeps the seed and the
	// audit accepts the seed-floor recovery chain.
	clock.Advance(20 * time.Second)
	persist, err := engine.Run(ctx, def, loss)
	if err != nil {
		t.Fatal(err)
	}
	if persist.Status != StatusBlackhole || persist.PublishedDatagram != 576 {
		t.Fatalf("persistent blackhole round wrong: status=%s pub=%d", persist.Status, persist.PublishedDatagram)
	}
	if err := RequireValidProof(persist); err != nil {
		t.Fatalf("persistent blackhole proof audit failed: %v", err)
	}
}

// TestPVTrustedReceiptRecoversBackoff drives a fresh path into blackhole and then
// lets a trusted auto-responding round re-probe from the seed floor, converge
// on the route maximum, clear the stage and republish the proven value.
func TestPVTrustedReceiptRecoversBackoff(t *testing.T) {
	clock := newPVBackoffClock()
	engine, store, keyring := newPVBackoffEngine(t, clock)
	def := pvBackoffDefinition()
	ctx := context.Background()

	loss := pvDropTransport()
	if _, err := engine.Run(ctx, def, loss); err != nil {
		t.Fatal(err)
	}
	clock.Advance(10 * time.Second)
	if _, err := engine.Run(ctx, def, loss); err != nil {
		t.Fatal(err)
	}
	record, _ := store.Get(def.Identity())
	if record.Backoff.Stage != cache.BackoffStageBlackhole || record.PublishedDatagram != 576 {
		t.Fatalf("precondition failed: %#v pub=%d", record.Backoff, record.PublishedDatagram)
	}

	// Deadline opens; a fully trusted round recovers and re-expands from seed.
	clock.Advance(20 * time.Second)
	auto := pvAutoRouterTransport(keyring, clock, def.MaxDatagram, 1)
	recovered, err := engine.Run(ctx, def, auto)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Status != StatusProven {
		t.Fatalf("recovery status=%s reason=%s", recovered.Status, recovered.FallbackReason)
	}
	if recovered.Backoff == nil || recovered.Backoff.Stage != cache.BackoffStageHealthy || !recovered.Backoff.AttemptAllowed {
		t.Fatalf("recovery did not clear stage: %#v", recovered.Backoff)
	}
	if recovered.PublishedDatagram != 1437 || recovered.ProvenSafe != 1437 || recovered.ProvenTooBig != 1438 {
		t.Fatalf("recovery did not re-converge on 1437/1438: pub=%d safe=%d toobig=%d", recovered.PublishedDatagram, recovered.ProvenSafe, recovered.ProvenTooBig)
	}
	if err := RequireValidProof(recovered); err != nil {
		t.Fatalf("recovered proof audit invalid: %v", err)
	}
	record, _ = store.Get(def.Identity())
	if record.Backoff.Stage != cache.BackoffStageHealthy || !record.Backoff.NextAttemptAt.IsZero() || record.PublishedDatagram != 1437 {
		t.Fatalf("store not recovered: backoff=%#v pub=%d", record.Backoff, record.PublishedDatagram)
	}
	if auto.CallCount() < 8 {
		t.Fatalf("recovery should re-expand and narrow through many probes, got %d", auto.CallCount())
	}
}

// TestPVBlackholeCommitCannotForgeProof exercises the store-level guard that a
// black-hole commit can only publish the explicit seed and that the transition
// is journaled.
func TestPVBlackholeCommitCannotForgeProof(t *testing.T) {
	clock := newPVBackoffClock()
	journal := &cache.MemoryJournal{}
	store := cache.NewStore(clock.Now, journal)
	identity := pvBackoffDefinition().Identity()
	pvSeedProvenRecord(t, store, clock, identity, 1437)
	blackhole := cache.Backoff{Stage: cache.BackoffStageBlackhole, Round: 2, LossStreak: 4, Delay: time.Second, NextAttemptAt: clock.Now().Add(time.Second), DegradedToSeed: true, Reason: "x"}
	if _, err := store.CommitProbeRound(identity, 1437, time.Hour, blackhole); err == nil {
		t.Fatal("blackhole commit publishing the high-water value was accepted")
	}
	committed, err := store.CommitProbeRound(identity, 576, time.Hour, blackhole)
	if err != nil {
		t.Fatalf("seed downgrade commit rejected: %v", err)
	}
	if committed.PublishedDatagram != 576 || committed.ProvenSafe != 1437 {
		t.Fatalf("commit changed proof interval: pub=%d safe=%d", committed.PublishedDatagram, committed.ProvenSafe)
	}
	var sawBackoff bool
	for _, entry := range journal.Entries() {
		if entry.Operation == cache.OpBackoff && entry.Record != nil && entry.Record.Backoff.Stage == cache.BackoffStageBlackhole {
			sawBackoff = true
		}
	}
	if !sawBackoff {
		t.Fatal("blackhole transition was not journaled as a backoff entry")
	}
}
