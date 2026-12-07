package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
)

func govCacheIdentity() pathspec.Identity {
	return pathspec.Identity{Key: pathspec.Key{RouteID: "gov", Source: "127.0.0.1:10", Target: "127.0.0.1:20", Family: pathspec.FamilyIPv4}, Generation: 1}
}

func TestGovernanceBudgetPerEntryIsolationAndClamp(t *testing.T) {
	journal := &MemoryJournal{}
	clock := time.Unix(2000, 0).UTC()
	gov := NewGovernance(func() time.Time { return clock }, journal)
	aKey := govCacheIdentity().Key.Canonical()
	bKey := govCacheIdentity().Key.Canonical() + "|other"

	a, err := gov.UpsertAccount(aKey, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if a.Epoch != 1 || a.govRemainingMust() != 100*time.Millisecond {
		t.Fatalf("unexpected account %#v", a)
	}
	if _, err := gov.UpsertAccount(bKey, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	charged, exhausted, err := gov.Charge(aKey, 40*time.Millisecond)
	if err != nil || exhausted {
		t.Fatalf("charge1 exhausted=%v err=%v account=%#v", exhausted, err, charged)
	}
	if charged.Consumed != 40*time.Millisecond {
		t.Fatalf("consumed=%s", charged.Consumed)
	}
	charged, exhausted, err = gov.Charge(aKey, 80*time.Millisecond)
	if err != nil || !exhausted {
		t.Fatalf("charge2 exhausted=%v err=%v", exhausted, err)
	}
	if charged.Consumed != 100*time.Millisecond {
		t.Fatalf("budget clamp consumed=%s want 100ms", charged.Consumed)
	}
	// The other entry never shares or deducts from A.
	b, ok := gov.Account(bKey)
	if !ok || b.Consumed != 0 || b.Total != 50*time.Millisecond {
		t.Fatalf("entry B affected by A charges: %#v ok=%v", b, ok)
	}
	if len(journal.Entries()) != 4 { // 2 upserts + 2 charges
		t.Fatalf("journal entries=%d want 4", len(journal.Entries()))
	}
}

// govRemainingMust is a test helper avoiding the (duration,bool) return in checks.
func (a BudgetAccount) govRemainingMust() time.Duration {
	r, unlimited := a.Remaining()
	if unlimited {
		return -1
	}
	return r
}

func TestGovernancePendingLifecycleAndReplay(t *testing.T) {
	journal := &MemoryJournal{}
	now := time.Unix(3000, 0).UTC()
	gov := NewGovernance(func() time.Time { return now }, journal)
	identity := govCacheIdentity()
	pending := PendingAttempt{
		EntryKey: identity.Key.Canonical(), Identity: identity, Attempt: 7, Nonce: "nonce-7",
		DatagramSize: 1437, Phase: "expand", StartedAt: now, ValidUntil: now.Add(time.Minute),
		BudgetEpoch: 1, State: PendingOpen,
	}
	if err := gov.OpenPending(pending); err != nil {
		t.Fatal(err)
	}
	if err := gov.OpenPending(pending); err == nil {
		t.Fatal("duplicate nonce accepted")
	}
	got, ok := gov.GetPending("nonce-7")
	if !ok || got.Attempt != 7 || got.State != PendingOpen {
		t.Fatalf("pending not stored: %#v ok=%v", got, ok)
	}
	resolved, err := gov.ResolvePending("nonce-7", PendingAccepted, OutcomeAck, "late receipt counted")
	if err != nil || resolved.State != PendingAccepted {
		t.Fatalf("resolve: %#v err=%v", resolved, err)
	}
	// Resolving twice is idempotent and does not append another entry.
	before := len(journal.Entries())
	again, err := gov.ResolvePending("nonce-7", PendingAccepted, OutcomeAck, "duplicate")
	if err != nil || again.State != PendingAccepted {
		t.Fatalf("idempotent resolve failed: %#v %v", again, err)
	}
	if len(journal.Entries()) != before {
		t.Fatal("terminal pending resolution appended a journal entry")
	}
	// Restart: rebuild a fresh ledger from the shared journal entries.
	replayed := NewGovernance(time.Now, &MemoryJournal{})
	for _, entry := range journal.Entries() {
		if err := replayed.ApplyEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	account, ok := replayed.Account(identity.Key.Canonical())
	_ = account
	if _, ok := replayed.GetPending("nonce-7"); !ok {
		t.Fatal("pending attribution lost across replay")
	}
	items := replayed.ListPending(identity.Key.Canonical())
	if len(items) != 1 || items[0].State != PendingAccepted {
		t.Fatalf("replayed pending=%#v", items)
	}
}

func TestReplayJournalSkipsGovernanceEntries(t *testing.T) {
	journal := &MemoryJournal{}
	store := NewStore(time.Now, journal)
	identity := govCacheIdentity()
	if _, err := store.Seed(identity, 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	gov := NewGovernance(time.Now, journal)
	if _, err := gov.UpsertAccount(identity.Key.Canonical(), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := gov.OpenPending(PendingAttempt{
		EntryKey: identity.Key.Canonical(), Identity: identity, Attempt: 1, Nonce: "n1",
		DatagramSize: 1000, StartedAt: time.Now().UTC(), ValidUntil: time.Now().Add(time.Minute), State: PendingOpen,
	}); err != nil {
		t.Fatal(err)
	}
	records, err := ReplayJournal(journal.Entries())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Identity.Canonical() != identity.Canonical() {
		t.Fatalf("records=%#v", records)
	}
}

func TestEvidenceStateClassification(t *testing.T) {
	seed := Record{ConservativeSeed: 576, ProvenSafe: 576, PublishedDatagram: 576, UpdatedAt: time.Now()}
	if EvidenceState(seed) != EvidencePending {
		t.Fatal("seed-only record must be pending_probe")
	}
	verified := seed
	verified.Evidence = []Evidence{{Attempt: 1, Nonce: "n", DatagramSize: 864, Kind: OutcomeAck, ReceiptSeq: 1, At: time.Now()}}
	verified.ProvenSafe = 864
	if EvidenceState(verified) != EvidenceProven || !verified.HasTrustedEvidence() {
		t.Fatal("ack evidence must classify as proven")
	}
	converged := verified
	converged.ProvenTooBig = 865
	if !converged.Converged() {
		t.Fatal("width 1 must converge")
	}
}

func TestCompactionPreservesBudgetAndOpenPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	journal, err := NewFileJournal(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(9000, 0).UTC()
	clock := func() time.Time { return now }
	store := NewStore(clock, journal)
	gov := NewGovernance(clock, journal)
	identity := govCacheIdentity()
	if _, err := store.Seed(identity, 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	key := identity.Key.Canonical()
	if _, err := gov.UpsertAccount(key, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gov.Charge(key, 750*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := gov.OpenPending(PendingAttempt{
		EntryKey: key, Identity: identity, Attempt: 3, Nonce: "compact-nonce",
		DatagramSize: 1437, Phase: "expand", StartedAt: now, ValidUntil: now.Add(time.Hour),
		BudgetEpoch: 1, State: PendingOpen,
	}); err != nil {
		t.Fatal(err)
	}
	policy := CompactionPolicy{MinimumEntries: 1, MinimumBytes: 1, KeepEvidence: 64}
	result, err := CompactJournalFile(path, policy, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Performed {
		t.Fatal("compaction did not run")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ReadJournal(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	records, err := ReplayJournal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("compacted records=%d", len(records))
	}
	recovered := NewGovernance(clock, NopJournal{})
	for _, entry := range entries {
		if err := recovered.ApplyEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	account, ok := recovered.Account(key)
	if !ok || account.Total != 2*time.Second || account.Consumed != 750*time.Millisecond {
		t.Fatalf("budget not preserved by compaction: %#v ok=%v", account, ok)
	}
	pending, ok := recovered.GetPending("compact-nonce")
	if !ok || pending.State != PendingOpen || pending.Attempt != 3 {
		t.Fatalf("open pending not preserved: %#v ok=%v", pending, ok)
	}
}
