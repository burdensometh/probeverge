package cache

import (
	"bytes"
	"testing"
	"time"
)

func TestPVBackoffStateValidationAndDue(t *testing.T) {
	now := time.Unix(2000, 0).UTC()
	healthy := Backoff{Stage: BackoffStageHealthy}
	if err := healthy.Validate(); err != nil {
		t.Fatalf("healthy backoff invalid: %v", err)
	}
	if !healthy.Due(now) {
		t.Fatal("healthy stage must always be due")
	}
	transient := Backoff{Stage: BackoffStageTransient, Round: 1, LossStreak: 2, NextAttemptAt: now.Add(time.Second)}
	if err := transient.Validate(); err != nil {
		t.Fatalf("transient backoff invalid: %v", err)
	}
	if transient.Due(now) || transient.WaitRemaining(now) != time.Second {
		t.Fatalf("transient gate timing wrong: due=%v wait=%s", transient.Due(now), transient.WaitRemaining(now))
	}
	if !transient.Due(now.Add(time.Second)) {
		t.Fatal("transient must be due at deadline")
	}
	bad := Backoff{Stage: BackoffStageTransient}
	if err := bad.Validate(); err == nil {
		t.Fatal("transient without deadline/round accepted")
	}
	blackhole := Backoff{Stage: BackoffStageBlackhole, Round: 2, NextAttemptAt: now.Add(time.Second), DegradedToSeed: true}
	if err := blackhole.Validate(); err != nil {
		t.Fatalf("blackhole backoff invalid: %v", err)
	}
	withoutMarker := blackhole
	withoutMarker.DegradedToSeed = false
	if err := withoutMarker.Validate(); err == nil {
		t.Fatal("blackhole without seed marker accepted")
	}
	unknown := Backoff{Stage: "mystery"}
	if err := unknown.Validate(); err == nil {
		t.Fatal("unknown stage accepted")
	}
	// Zero value (records from before the feature) validates as healthy.
	var zero Backoff
	if err := zero.Validate(); err != nil {
		t.Fatalf("zero backoff must validate: %v", err)
	}
}

func TestPVCommitProbeRoundPersistsBackoffInSnapshot(t *testing.T) {
	clock := time.Unix(3000, 0).UTC()
	now := func() time.Time { return clock }
	store := NewStore(now, &MemoryJournal{})
	id := identity()
	if _, err := store.Seed(id, 576, time.Hour); err != nil {
		t.Fatal(err)
	}
	transient := Backoff{
		Stage: BackoffStageTransient, Round: 1, LossStreak: 3,
		Delay: 200 * time.Millisecond, Since: clock, LastLossAt: clock,
		NextAttemptAt: clock.Add(200 * time.Millisecond), Reason: "brief loss",
	}
	record, err := store.CommitProbeRound(id, 576, time.Hour, transient)
	if err != nil {
		t.Fatal(err)
	}
	if record.Backoff.Stage != BackoffStageTransient || record.Backoff.Reason != "brief loss" {
		t.Fatalf("committed backoff missing: %#v", record.Backoff)
	}

	snapshot := store.Snapshot()
	var buffer bytes.Buffer
	if err := WriteSnapshot(&buffer, snapshot); err != nil {
		t.Fatal(err)
	}
	restored, err := ReadSnapshot(&buffer)
	if err != nil {
		t.Fatalf("snapshot with backoff rejected: %v", err)
	}
	if len(restored.Records) != 1 || restored.Records[0].Backoff.Stage != BackoffStageTransient {
		t.Fatalf("backoff did not survive snapshot round trip: %#v", restored.Records)
	}
	if !restored.Records[0].Backoff.NextAttemptAt.Equal(transient.NextAttemptAt) {
		t.Fatal("next_attempt_at did not survive JSON round trip")
	}

	// A v2 record written without the backoff field (baseline shape) still
	// loads and validates with the zero/healthy stage.
	baseline := `{"version":2,"created_at":"2024-01-01T00:00:00Z","records":[{
		"identity":{"key":{"route_id":"r","source":"127.0.0.1:1","target":"127.0.0.1:2","family":"ipv4"},"generation":1},
		"conservative_seed":576,"proven_safe":576,"published_datagram":576,
		"updated_at":"2024-01-01T00:00:00Z","evidence":[]
	}]}`
	old, err := ReadSnapshot(bytes.NewBufferString(baseline))
	if err != nil {
		t.Fatalf("baseline v2 snapshot without backoff rejected: %v", err)
	}
	if old.Records[0].Backoff.Stage != "" {
		t.Fatalf("missing backoff should decode as zero stage, got %q", old.Records[0].Backoff.Stage)
	}
}

func TestPVJournalReplayCarriesBackoffTransitions(t *testing.T) {
	journal := &MemoryJournal{}
	clock := time.Unix(4000, 0).UTC()
	store := NewStore(func() time.Time { return clock }, journal)
	id := identity()
	if _, err := store.Seed(id, 576, time.Hour); err != nil {
		t.Fatal(err)
	}
	blackhole := Backoff{Stage: BackoffStageBlackhole, Round: 2, LossStreak: 6, Delay: time.Second, NextAttemptAt: clock.Add(time.Second), BlackholeAt: clock, DegradedToSeed: true, Reason: "black hole"}
	if _, err := store.CommitProbeRound(id, 576, time.Hour, blackhole); err != nil {
		t.Fatal(err)
	}
	records, err := ReplayJournal(journal.Entries())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Backoff.Stage != BackoffStageBlackhole || !records[0].Backoff.DegradedToSeed {
		t.Fatalf("journal replay lost backoff: %#v", records)
	}
}
