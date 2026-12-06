package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCommitHashMatchesFileJournalLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.journal")
	journal, err := NewFileJournal(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	identity := identity()
	store := NewStore(func() time.Time { return now }, NewTrackingJournal(journal, NewCommitIndex()))
	if _, err := store.Seed(identity, 576, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(identity, 576, time.Minute); err != nil {
		t.Fatal(err)
	}

	commits, err := ReadJournalCommitsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 2 {
		t.Fatalf("commits=%d want 2", len(commits))
	}
	for _, commit := range commits {
		expected, err := CommitHash(commit.Entry)
		if err != nil {
			t.Fatal(err)
		}
		if commit.Hash != expected {
			t.Fatalf("commit seq %d raw-line hash %s != canonical hash %s", commit.Seq, commit.Hash, expected)
		}
		if commit.Seq != int64(commit.Seq) || commit.Seq == 0 {
			t.Fatalf("bad seq %d", commit.Seq)
		}
	}

	// The tracking index assigns the same sequences as file line numbers and
	// keeps exact history rather than collapsing to the latest record.
	index := NewCommitIndex()
	if err := index.Reset(commits); err != nil {
		t.Fatal(err)
	}
	first, ok := index.Get(1)
	if !ok || first.Entry.Operation != OpSeed {
		t.Fatalf("seq 1 missing or wrong: %#v", first)
	}
	second, ok := index.Get(2)
	if !ok || second.Entry.Operation != OpPublish {
		t.Fatalf("seq 2 missing or wrong: %#v", second)
	}
	latest, ok := index.Latest(recordKey(identity))
	if !ok || latest.Seq != 2 {
		t.Fatalf("latest=%#v ok=%v want seq 2", latest, ok)
	}
	// Both fixed-time entries share UpdatedAt and published 576; the newest
	// matching record version must be returned.
	match, ok := index.FindRecordVersion(recordKey(identity), 576, now)
	if !ok || match.Seq != 2 {
		t.Fatalf("FindRecordVersion=%#v ok=%v want seq 2", match, ok)
	}
	if _, ok := index.FindRecordVersion(recordKey(identity), 1200, now); ok {
		t.Fatal("record version with different budget matched")
	}
	if _, ok := index.Get(99); ok {
		t.Fatal("unknown seq resolved")
	}
}

func TestReadJournalCommitsMissingFileIsEmpty(t *testing.T) {
	commits, err := ReadJournalCommitsFile(filepath.Join(t.TempDir(), "absent.journal"))
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 0 {
		t.Fatalf("expected no commits, got %d", len(commits))
	}
}

func TestReadJournalCommitsRejectsCorruptLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.journal")
	if err := os.WriteFile(path, []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournalCommitsFile(path); err == nil {
		t.Fatal("corrupt journal line accepted")
	}
}
