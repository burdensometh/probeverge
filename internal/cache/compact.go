package cache

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type JournalStats struct {
	Entries          int                      `json:"entries"`
	Records          int                      `json:"records"`
	Bytes            int64                    `json:"bytes"`
	FirstAt          time.Time                `json:"first_at,omitempty"`
	LastAt           time.Time                `json:"last_at,omitempty"`
	ByOperation      map[JournalOperation]int `json:"by_operation"`
	EvidenceOutcomes map[OutcomeKind]int      `json:"evidence_outcomes"`
	ActiveDeliveries int                      `json:"active_deliveries"`
	InvalidRecords   int                      `json:"invalid_records"`
	LatestUpdatedAt  map[string]time.Time     `json:"latest_updated_at"`
}

func AnalyzeJournal(reader io.Reader) (JournalStats, error) {
	counting := &countingReader{reader: reader}
	entries, err := ReadJournal(counting)
	if err != nil {
		return JournalStats{}, err
	}
	stats := JournalStats{Bytes: counting.bytes, ByOperation: make(map[JournalOperation]int), EvidenceOutcomes: make(map[OutcomeKind]int), LatestUpdatedAt: make(map[string]time.Time)}
	latest := make(map[string]Record)
	for index, entry := range entries {
		stats.Entries++
		stats.ByOperation[entry.Operation]++
		if index == 0 || entry.At.Before(stats.FirstAt) {
			stats.FirstAt = entry.At
		}
		if entry.At.After(stats.LastAt) {
			stats.LastAt = entry.At
		}
		if entry.Evidence != nil {
			stats.EvidenceOutcomes[entry.Evidence.Kind]++
		}
		if entry.Record == nil {
			continue
		}
		key := recordKey(entry.Record.Identity)
		latest[key] = entry.Record.Clone()
		stats.LatestUpdatedAt[key] = entry.Record.UpdatedAt
	}
	stats.Records = len(latest)
	for _, record := range latest {
		if !record.InvalidatedAt.IsZero() {
			stats.InvalidRecords++
		}
		for _, count := range record.DeliveryRefs {
			stats.ActiveDeliveries += int(count)
		}
	}
	return stats, nil
}

type countingReader struct {
	reader io.Reader
	bytes  int64
}

func (r *countingReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	r.bytes += int64(n)
	return n, err
}

type CompactionPolicy struct {
	MinimumEntries int           `json:"minimum_entries"`
	MinimumBytes   int64         `json:"minimum_bytes"`
	KeepEvidence   int           `json:"keep_evidence"`
	InvalidMaxAge  time.Duration `json:"invalid_max_age"`
}

func DefaultCompactionPolicy() CompactionPolicy {
	return CompactionPolicy{MinimumEntries: 1000, MinimumBytes: 4 << 20, KeepEvidence: 64, InvalidMaxAge: 24 * time.Hour}
}

func (p CompactionPolicy) Validate() error {
	if p.MinimumEntries < 0 || p.MinimumBytes < 0 || p.KeepEvidence < 0 || p.InvalidMaxAge < 0 {
		return errors.New("compaction policy values cannot be negative")
	}
	return nil
}

type CompactionResult struct {
	Performed       bool         `json:"performed"`
	Before          JournalStats `json:"before"`
	After           JournalStats `json:"after"`
	RecordsWritten  int          `json:"records_written"`
	RecordsDropped  int          `json:"records_dropped"`
	EvidenceDropped int          `json:"evidence_dropped"`
	BackupPath      string       `json:"backup_path,omitempty"`
}

func CompactJournalFile(path string, policy CompactionPolicy, now time.Time) (CompactionResult, error) {
	if err := policy.Validate(); err != nil {
		return CompactionResult{}, err
	}
	if path == "" {
		return CompactionResult{}, errors.New("journal path is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return CompactionResult{}, err
	}
	before, err := AnalyzeJournal(file)
	file.Close()
	if err != nil {
		return CompactionResult{}, err
	}
	result := CompactionResult{Before: before}
	if before.Entries < policy.MinimumEntries && before.Bytes < policy.MinimumBytes {
		result.After = before
		return result, nil
	}
	file, err = os.Open(path)
	if err != nil {
		return CompactionResult{}, err
	}
	entries, err := ReadJournal(file)
	file.Close()
	if err != nil {
		return CompactionResult{}, err
	}
	records, err := ReplayJournal(entries)
	if err != nil {
		return CompactionResult{}, err
	}
	kept := make([]Record, 0, len(records))
	for _, record := range records {
		if !record.InvalidatedAt.IsZero() && len(record.DeliveryRefs) == 0 && policy.InvalidMaxAge > 0 && now.Sub(record.InvalidatedAt) > policy.InvalidMaxAge {
			result.RecordsDropped++
			result.EvidenceDropped += len(record.Evidence)
			continue
		}
		if policy.KeepEvidence > 0 && len(record.Evidence) > policy.KeepEvidence {
			drop := len(record.Evidence) - policy.KeepEvidence
			record.Evidence = append([]Evidence(nil), record.Evidence[drop:]...)
			result.EvidenceDropped += drop
		}
		kept = append(kept, record)
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Identity.Canonical() < kept[j].Identity.Canonical() })

	// Preserve governance state (per-entry budget ledgers and still-open
	// pending attribution) so compaction cannot reset remaining budgets or
	// drop late-receipt ownership. Terminal pending states need no carry-over.
	gov := NewGovernance(func() time.Time { return now }, NopJournal{})
	for _, entry := range entries {
		if err := gov.ApplyEntry(entry); err != nil {
			return CompactionResult{}, err
		}
	}
	var governanceEntries []JournalEntry
	for _, account := range gov.ListAccounts() {
		acct := account
		governanceEntries = append(governanceEntries, JournalEntry{Version: 1, Operation: OpBudgetUpsert, At: now.UTC(), Budget: &acct})
	}
	for _, pending := range gov.ListAllPending() {
		if pending.State != PendingOpen {
			continue
		}
		pendingCopy := pending
		governanceEntries = append(governanceEntries, JournalEntry{Version: 1, Operation: OpPendingOpen, At: now.UTC(), Pending: &pendingCopy})
	}

	directory := filepath.Dir(path)
	temp, err := os.CreateTemp(directory, ".probeverge-journal-compact-*")
	if err != nil {
		return CompactionResult{}, err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return CompactionResult{}, err
	}
	writer := bufio.NewWriter(temp)
	for _, record := range kept {
		entry := JournalEntry{Version: 1, Operation: OpSeed, At: now.UTC(), Record: &record, Reason: "compacted current state"}
		if err := entry.Validate(); err != nil {
			temp.Close()
			return CompactionResult{}, err
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			temp.Close()
			return CompactionResult{}, err
		}
		if _, err := writer.Write(append(encoded, '\n')); err != nil {
			temp.Close()
			return CompactionResult{}, err
		}
	}
	for _, entry := range governanceEntries {
		if err := entry.Validate(); err != nil {
			temp.Close()
			return CompactionResult{}, err
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			temp.Close()
			return CompactionResult{}, err
		}
		if _, err := writer.Write(append(encoded, '\n')); err != nil {
			temp.Close()
			return CompactionResult{}, err
		}
	}
	if err := writer.Flush(); err != nil {
		temp.Close()
		return CompactionResult{}, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return CompactionResult{}, err
	}
	if err := temp.Close(); err != nil {
		return CompactionResult{}, err
	}
	backup := fmt.Sprintf("%s.before-%d", path, now.UTC().UnixNano())
	if err := os.Rename(path, backup); err != nil {
		return CompactionResult{}, err
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Rename(backup, path)
		return CompactionResult{}, err
	}
	result.Performed = true
	result.BackupPath = backup
	result.RecordsWritten = len(kept)
	compacted, err := os.Open(path)
	if err != nil {
		return result, err
	}
	result.After, err = AnalyzeJournal(compacted)
	compacted.Close()
	return result, err
}
