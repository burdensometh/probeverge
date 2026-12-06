package cache

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Commit is one append-only evidence journal line. Seq is the 1-based ordinal
// of the line in the journal file and Hash is the SHA-256 of the exact
// persisted JSON line. Together they name one immutable evidence commit.
type Commit struct {
	Seq   int64        `json:"seq"`
	Hash  string       `json:"hash"`
	Entry JournalEntry `json:"entry"`
}

// CommitHash returns the hash of the canonical JSON encoding of an entry. The
// file journal writes exactly json.Marshal(entry) followed by a newline, so
// this equals the hash computed over the raw journal line on replay.
func CommitHash(entry JournalEntry) (string, error) {
	data, err := json.Marshal(entry)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func hashLine(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// ReadJournalCommits reads every journal line as an immutable commit while
// retaining the raw line bytes for content hashing.
func ReadJournalCommits(reader io.Reader) ([]Commit, error) {
	scanner := bufio.NewScanner(reader)
	buffer := make([]byte, 64*1024)
	scanner.Buffer(buffer, 4*1024*1024)
	var commits []Commit
	line := 0
	for scanner.Scan() {
		line++
		raw := append([]byte(nil), scanner.Bytes()...)
		var entry JournalEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, fmt.Errorf("journal line %d: %w", line, err)
		}
		if err := entry.Validate(); err != nil {
			return nil, fmt.Errorf("journal line %d: %w", line, err)
		}
		commits = append(commits, Commit{Seq: int64(line), Hash: hashLine(raw), Entry: entry})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return commits, nil
}

// ReadJournalCommitsFile loads commits from a journal file. A missing journal
// is reported as an empty commit set; callers that require evidence must
// treat the absence of the bound commit as a blocking recovery error.
func ReadJournalCommitsFile(path string) ([]Commit, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()
	return ReadJournalCommits(file)
}

// CommitIndex keeps the full commit history for exact lookups. Unlike
// ReplayJournal it does not collapse a path's history to its latest record,
// which is what lets receiver recovery prove that recovered intervals were
// accepted against the exact evidence commit recorded at acceptance time.
type CommitIndex struct {
	mu          sync.RWMutex
	commits     []Commit
	bySeq       map[int64]Commit
	byHash      map[string]Commit
	latestByKey map[string]int64
	nextSeq     int64
}

func NewCommitIndex() *CommitIndex {
	return &CommitIndex{
		bySeq:       make(map[int64]Commit),
		byHash:      make(map[string]Commit),
		latestByKey: make(map[string]int64),
	}
}

// Reset replaces the index contents with commits replayed from a journal file.
func (x *CommitIndex) Reset(commits []Commit) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.commits = make([]Commit, 0, len(commits))
	x.bySeq = make(map[int64]Commit, len(commits))
	x.byHash = make(map[string]Commit, len(commits))
	x.latestByKey = make(map[string]int64)
	var maxSeq int64
	for _, commit := range commits {
		if commit.Seq <= 0 {
			return fmt.Errorf("commit sequence must be positive, got %d", commit.Seq)
		}
		if _, exists := x.bySeq[commit.Seq]; exists {
			return fmt.Errorf("duplicate commit sequence %d", commit.Seq)
		}
		x.bySeq[commit.Seq] = commit
		if commit.Hash != "" {
			x.byHash[commit.Hash] = commit
		}
		key := recordKey(commit.Entry.Record.Identity)
		if commit.Seq > x.latestByKey[key] {
			x.latestByKey[key] = commit.Seq
		}
		x.commits = append(x.commits, commit)
		if commit.Seq > maxSeq {
			maxSeq = commit.Seq
		}
	}
	x.nextSeq = maxSeq + 1
	return nil
}

// Append indexes a runtime journal entry as the next commit. The caller is
// expected to have successfully appended the entry to the durable journal.
func (x *CommitIndex) Append(entry JournalEntry) (Commit, error) {
	if err := entry.Validate(); err != nil {
		return Commit{}, err
	}
	hash, err := CommitHash(entry)
	if err != nil {
		return Commit{}, err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	seq := x.nextSeq
	x.nextSeq++
	commit := Commit{Seq: seq, Hash: hash, Entry: entry}
	x.commits = append(x.commits, commit)
	x.bySeq[seq] = commit
	x.byHash[hash] = commit
	key := recordKey(entry.Record.Identity)
	x.latestByKey[key] = seq
	return commit, nil
}

func (x *CommitIndex) Get(seq int64) (Commit, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	commit, ok := x.bySeq[seq]
	return commit, ok
}

func (x *CommitIndex) GetHash(hash string) (Commit, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	commit, ok := x.byHash[hash]
	return commit, ok
}

// Latest returns the newest commit touching the given record key.
func (x *CommitIndex) Latest(key string) (Commit, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	seq, ok := x.latestByKey[key]
	if !ok {
		return Commit{}, false
	}
	return x.bySeq[seq], true
}

// FindRecordVersion returns the newest commit whose record matches the given
// path key, published datagram and record update timestamp. It lets live
// acceptance stamp the EXACT evidence record version the frame policy was
// resolved from, rather than whatever commit happened to be appended last.
func (x *CommitIndex) FindRecordVersion(key string, published int, updatedAt time.Time) (Commit, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	var found Commit
	for _, commit := range x.commits {
		record := commit.Entry.Record
		if recordKey(record.Identity) != key || record.PublishedDatagram != published {
			continue
		}
		if !updatedAt.IsZero() && !record.UpdatedAt.Equal(updatedAt) {
			continue
		}
		found = commit // commits are ordered; keep the newest match
	}
	return found, found.Seq != 0
}

func (x *CommitIndex) All() []Commit {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return append([]Commit(nil), x.commits...)
}

// TrackingJournal wraps a Journal and records every successfully appended
// entry in a CommitIndex so live accepts can stamp the exact commit they used.
type TrackingJournal struct {
	inner Journal
	index *CommitIndex
}

func NewTrackingJournal(inner Journal, index *CommitIndex) *TrackingJournal {
	if inner == nil {
		inner = NopJournal{}
	}
	if index == nil {
		index = NewCommitIndex()
	}
	return &TrackingJournal{inner: inner, index: index}
}

func (j *TrackingJournal) Append(entry JournalEntry) error {
	if err := j.inner.Append(entry); err != nil {
		return err
	}
	_, err := j.index.Append(entry)
	return err
}

func (j *TrackingJournal) Index() *CommitIndex { return j.index }
