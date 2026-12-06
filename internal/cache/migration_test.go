package cache

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

func v2Record(identity pathspec.Identity, seed, safe, tooBig int, lastAttempt uint64, evidence []Evidence) Record {
	return Record{
		Identity: identity, ConservativeSeed: seed, ProvenSafe: safe, ProvenTooBig: tooBig,
		PublishedDatagram: safe, PublishedAt: time.Unix(500, 0).UTC(), UpdatedAt: time.Unix(500, 0).UTC(),
		LastAttempt: lastAttempt, LastReceiptSeq: lastAttempt, Evidence: evidence,
	}
}

func v2SnapshotJSON(t *testing.T, records ...Record) []byte {
	t.Helper()
	raw, err := json.Marshal(Snapshot{Version: 2, CreatedAt: time.Unix(1000, 0).UTC(), Records: records})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestV2MigrationDerivesWatermarks(t *testing.T) {
	full := v2Record(identity(), 576, 1200, 0, 2, []Evidence{
		{Attempt: 1, Nonce: "a", DatagramSize: 1000, Kind: OutcomeAck, ReceiptSeq: 1, At: time.Unix(1, 0).UTC()},
		{Attempt: 2, Nonce: "b", DatagramSize: 1200, Kind: OutcomeAck, ReceiptSeq: 2, At: time.Unix(2, 0).UTC()},
	})
	compactedIdentity := pathspec.Identity{Key: pathspec.Key{RouteID: "c", Source: "127.0.0.1:3", Target: "127.0.0.1:4", Family: pathspec.FamilyIPv4}, Generation: 1}
	compacted := v2Record(compactedIdentity, 576, 1200, 1400, 6, []Evidence{
		{Attempt: 5, Nonce: "e", DatagramSize: 1100, Kind: OutcomeAck, ReceiptSeq: 5, At: time.Unix(5, 0).UTC()},
		{Attempt: 6, Nonce: "f", DatagramSize: 1400, Kind: OutcomeTooBig, ReceiptSeq: 6, ObservedMax: 1399, At: time.Unix(6, 0).UTC()},
	})
	drainedIdentity := pathspec.Identity{Key: pathspec.Key{RouteID: "d", Source: "127.0.0.1:5", Target: "127.0.0.1:6", Family: pathspec.FamilyIPv4}, Generation: 1}
	drained := v2Record(drainedIdentity, 576, 900, 0, 3, nil)

	snapshot, err := ReadSnapshot(bytes.NewReader(v2SnapshotJSON(t, full, compacted, drained)))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Version != 3 {
		t.Fatalf("version=%d want 3", snapshot.Version)
	}
	if !snapshot.CreatedAt.Equal(time.Unix(1000, 0).UTC()) {
		t.Fatalf("migration did not preserve creation time: %s", snapshot.CreatedAt)
	}
	byID := make(map[string]Record)
	for _, record := range snapshot.Records {
		byID[record.Identity.Key.RouteID] = record
	}
	if got := byID["r"]; got.LastCompactedEvent != 0 || got.PendingAttemptBoundary != 2 || got.KeyGeneration != "" {
		t.Fatalf("uncompacted record watermarks %#v", got)
	}
	if got := byID["c"]; got.LastCompactedEvent != 4 || got.PendingAttemptBoundary != 6 {
		t.Fatalf("compacted record watermarks %#v", got)
	}
	if got := byID["d"]; got.LastCompactedEvent != 3 || got.PendingAttemptBoundary != 3 {
		t.Fatalf("fully compacted record watermarks %#v", got)
	}
}

func TestWriteOnlyV3(t *testing.T) {
	store := NewStore(time.Now, NopJournal{})
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot()
	if snapshot.Version != 3 {
		t.Fatalf("store snapshot version=%d want 3", snapshot.Version)
	}
	var buffer bytes.Buffer
	if err := WriteSnapshot(&buffer, snapshot); err != nil {
		t.Fatal(err)
	}
	reread, err := ReadSnapshot(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if reread.Version != 3 || len(reread.Records) != 1 {
		t.Fatalf("unexpected v3 round trip %#v", reread)
	}
	stale := snapshot
	stale.Version = 2
	if err := WriteSnapshot(&bytes.Buffer{}, stale); err == nil {
		t.Fatal("writer accepted a v2 snapshot")
	}
}

func TestMigrationRetryConvergesToUniqueResult(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "evidence-v2.json")
	record := v2Record(identity(), 576, 1200, 1400, 6, []Evidence{
		{Attempt: 5, Nonce: "e", DatagramSize: 1200, Kind: OutcomeAck, ReceiptSeq: 5, At: time.Unix(5, 0).UTC()},
		{Attempt: 6, Nonce: "f", DatagramSize: 1400, Kind: OutcomeTooBig, ReceiptSeq: 6, ObservedMax: 1399, At: time.Unix(6, 0).UTC()},
	})
	if err := os.WriteFile(source, v2SnapshotJSON(t, record), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(dir, "out-first.json")
	second := filepath.Join(dir, "out-second.json")
	if _, err := MigrateSnapshotFile(source, first); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateSnapshotFile(source, second); err != nil {
		t.Fatal(err)
	}
	firstBytes, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Fatal("repeated migrations produced different results")
	}
	// Simulate an interrupted first attempt: the destination vanishes and the
	// retry must converge to the same unique result.
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateSnapshotFile(source, first); err != nil {
		t.Fatal(err)
	}
	retried, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retried, secondBytes) {
		t.Fatal("retried migration diverged from the first result")
	}
	after, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("migration modified the source snapshot")
	}
	migrated, err := ReadSnapshot(bytes.NewReader(retried))
	if err != nil {
		t.Fatal(err)
	}
	if migrated.Version != 3 || migrated.Records[0].LastCompactedEvent != 4 {
		t.Fatalf("unexpected migrated snapshot %#v", migrated)
	}
}

func TestMigrationRefusesInPlace(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "evidence-v2.json")
	record := v2Record(identity(), 576, 1200, 0, 1, []Evidence{
		{Attempt: 1, Nonce: "a", DatagramSize: 1200, Kind: OutcomeAck, ReceiptSeq: 1, At: time.Unix(1, 0).UTC()},
	})
	if err := os.WriteFile(source, v2SnapshotJSON(t, record), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateSnapshotFile(source, source); err == nil {
		t.Fatal("in-place migration was not refused")
	}
	after, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refused migration still touched the source")
	}
}

func TestRecoveredIntervalMatchesPreMigrationReplay(t *testing.T) {
	now := time.Unix(2000, 0).UTC()
	store := NewStore(func() time.Time { return now }, &MemoryJournal{})
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	events := []Evidence{
		{Attempt: 1, Nonce: "n1", DatagramSize: 1000, Kind: OutcomeAck, ReceiptSeq: 1, KeyID: "k1", At: now},
		{Attempt: 2, Nonce: "n2", DatagramSize: 1300, Kind: OutcomeDrop, At: now},
		{Attempt: 3, Nonce: "n3", DatagramSize: 1200, Kind: OutcomeAck, ReceiptSeq: 2, KeyID: "k1", At: now},
		{Attempt: 4, Nonce: "n4", DatagramSize: 1500, Kind: OutcomeTooBig, ReceiptSeq: 3, KeyID: "k1", ObservedMax: 1400, At: now},
	}
	var record Record
	var err error
	for _, event := range events {
		record, err = store.RecordOutcome(identity(), event)
		if err != nil {
			t.Fatal(err)
		}
	}
	want, err := RecoverInterval(record)
	if err != nil {
		t.Fatal(err)
	}
	if want.Safe != 1200 || want.TooBig != 1401 {
		t.Fatalf("unexpected pre-migration interval %#v", want)
	}

	// Uncompacted v2 snapshot: recovery after migration replays every event.
	raw := v2SnapshotJSON(t, record)
	migrated, err := ReadSnapshot(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecoverInterval(migrated.Records[0])
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("recovered interval %#v differs from pre-migration replay %#v", got, want)
	}

	// Compacted v2 snapshot: the surviving suffix replays over the stored
	// bounds and recovery still lands on the pre-migration interval.
	compacted := record
	compacted.Evidence = append([]Evidence(nil), record.Evidence[2:]...)
	migrated, err = ReadSnapshot(bytes.NewReader(v2SnapshotJSON(t, compacted)))
	if err != nil {
		t.Fatal(err)
	}
	recovered := migrated.Records[0]
	if recovered.LastCompactedEvent != 2 {
		t.Fatalf("compaction watermark=%d want 2", recovered.LastCompactedEvent)
	}
	got, err = RecoverInterval(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("compacted recovery %#v differs from pre-migration replay %#v", got, want)
	}
	if _, err := Explain(recovered, now); err != nil {
		t.Fatalf("compacted record does not explain: %v", err)
	}
}

func TestCompactionRecordsWatermark(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "journal.jsonl")
	journal, err := NewFileJournal(journalPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(3000, 0).UTC()
	store := NewStore(func() time.Time { return now }, journal)
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		size := 1000 + i
		if i == 5 {
			size = 1200
		}
		if _, err := store.RecordOutcome(identity(), Evidence{Attempt: uint64(i), Nonce: "n", DatagramSize: size, Kind: OutcomeAck, ReceiptSeq: uint64(i), KeyID: "k1", At: now}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := store.Get(identity())
	want, err := RecoverInterval(before)
	if err != nil {
		t.Fatal(err)
	}
	policy := CompactionPolicy{MinimumEntries: 1, KeepEvidence: 2}
	result, err := CompactJournalFile(journalPath, policy, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Performed || result.EvidenceDropped != 3 {
		t.Fatalf("unexpected compaction result %#v", result)
	}
	file, err := os.Open(journalPath)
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
		t.Fatalf("expected one compacted record, got %d", len(records))
	}
	recovered := records[0]
	if recovered.LastCompactedEvent != 3 {
		t.Fatalf("compaction watermark=%d want 3", recovered.LastCompactedEvent)
	}
	if len(recovered.Evidence) != 2 || recovered.PendingAttemptBoundary != 5 || recovered.KeyGeneration != "k1" {
		t.Fatalf("unexpected compacted record %#v", recovered)
	}
	got, err := RecoverInterval(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("compacted recovery %#v differs from live replay %#v", got, want)
	}
	if _, err := Explain(recovered, now); err != nil {
		t.Fatalf("compacted record does not explain: %v", err)
	}
}

func TestReceiptTrustClassification(t *testing.T) {
	keyring, err := verify.NewKeyring("k1", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	record := Record{LastReceiptSeq: 3, KeyGeneration: "k1"}
	if got := record.ReceiptTrust(keyring); got != ReceiptTrustCurrent {
		t.Fatalf("trust=%s want current", got)
	}
	if err := keyring.Add("k2", []byte("fedcba9876543210fedcba9876543210"), true); err != nil {
		t.Fatal(err)
	}
	if err := keyring.Retire("k1", time.Unix(4000, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	if got := record.ReceiptTrust(keyring); got != ReceiptTrustRetired {
		t.Fatalf("trust=%s want retired", got)
	}
	record.KeyGeneration = "missing"
	if got := record.ReceiptTrust(keyring); got != ReceiptTrustUnknown {
		t.Fatalf("trust=%s want unknown", got)
	}
	record.KeyGeneration = ""
	if got := record.ReceiptTrust(keyring); got != ReceiptTrustUnknown {
		t.Fatalf("trust=%s want unknown for legacy record", got)
	}
	record = Record{KeyGeneration: "k1"}
	if got := record.ReceiptTrust(keyring); got != ReceiptTrustNone {
		t.Fatalf("trust=%s want none without trusted receipts", got)
	}
}

func TestRecordOutcomeTracksKeyGenerationAndBoundary(t *testing.T) {
	now := time.Unix(5000, 0).UTC()
	store := NewStore(func() time.Time { return now }, &MemoryJournal{})
	if _, err := store.Seed(identity(), 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	record, err := store.RecordOutcome(identity(), Evidence{Attempt: 1, Nonce: "a", DatagramSize: 1000, Kind: OutcomeAck, ReceiptSeq: 1, KeyID: "k9", At: now})
	if err != nil {
		t.Fatal(err)
	}
	if record.KeyGeneration != "k9" || record.PendingAttemptBoundary != 1 {
		t.Fatalf("unexpected record after trusted outcome %#v", record)
	}
	record, err = store.RecordOutcome(identity(), Evidence{Attempt: 2, Nonce: "b", DatagramSize: 1100, Kind: OutcomeDrop, At: now})
	if err != nil {
		t.Fatal(err)
	}
	if record.KeyGeneration != "k9" || record.PendingAttemptBoundary != 2 || record.SettledAttempt() != 2 {
		t.Fatalf("drop moved key generation or boundary %#v", record)
	}
	if _, err := store.RecordOutcome(identity(), Evidence{Attempt: 2, Nonce: "c", DatagramSize: 1100, Kind: OutcomeDrop, At: now}); err == nil {
		t.Fatal("attempt at the pending boundary was accepted")
	}
}

func TestValidateV3RejectsBadWatermarks(t *testing.T) {
	base := v2Record(identity(), 576, 1200, 0, 2, []Evidence{
		{Attempt: 1, Nonce: "a", DatagramSize: 1000, Kind: OutcomeAck, ReceiptSeq: 1, At: time.Unix(1, 0).UTC()},
		{Attempt: 2, Nonce: "b", DatagramSize: 1200, Kind: OutcomeAck, ReceiptSeq: 2, At: time.Unix(2, 0).UTC()},
	})
	cases := []struct {
		name   string
		mutate func(*Record)
	}{
		{"watermark beyond last attempt", func(r *Record) { r.LastCompactedEvent = 3 }},
		{"boundary before last attempt", func(r *Record) { r.PendingAttemptBoundary = 1 }},
		{"evidence at watermark", func(r *Record) { r.LastCompactedEvent = 2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := base.Clone()
			record.PendingAttemptBoundary = 2
			tc.mutate(&record)
			if err := record.ValidateV3(); err == nil {
				t.Fatal("invalid v3 watermarks accepted")
			}
		})
	}
	if err := base.ValidateV3(); err == nil {
		t.Fatal("v2-shaped record without pending boundary passed v3 validation")
	}
	base.PendingAttemptBoundary = base.LastAttempt
	if err := base.ValidateV3(); err != nil {
		t.Fatalf("valid v3 record rejected: %v", err)
	}
}
