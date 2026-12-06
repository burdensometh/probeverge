package cache

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	pathspec "probeverge/internal/path"
)

// SnapshotVersion is the only version this writer produces. Version 3 records
// the receipt key generation, the log compaction watermark and the pending
// attempt boundary for every proof, so a recovered record can be checked
// against an event-by-event replay and old receipts can be judged against the
// current keyring.
const SnapshotVersion = 3

// Legacy snapshot versions accepted by ReadSnapshot. Writes never use them.
const (
	snapshotVersionV1 = 1
	snapshotVersionV2 = 2
)

type Snapshot struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Records   []Record  `json:"records"`
}

func (s Snapshot) Validate() error {
	if s.Version != SnapshotVersion {
		return fmt.Errorf("unsupported snapshot version %d", s.Version)
	}
	if s.CreatedAt.IsZero() {
		return errors.New("snapshot creation time is required")
	}
	seen := make(map[string]struct{}, len(s.Records))
	for i, record := range s.Records {
		if err := record.ValidateV3(); err != nil {
			return fmt.Errorf("record[%d]: %w", i, err)
		}
		key := recordKey(record.Identity)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate snapshot record %s", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (s *Store) Snapshot() Snapshot {
	items := s.List()
	sort.Slice(items, func(i, j int) bool { return items[i].Identity.Canonical() < items[j].Identity.Canonical() })
	return Snapshot{Version: SnapshotVersion, CreatedAt: s.now().UTC(), Records: items}
}

func WriteSnapshot(writer io.Writer, snapshot Snapshot) error {
	if err := snapshot.Validate(); err != nil {
		return err
	}
	enc := json.NewEncoder(writer)
	enc.SetIndent("", "  ")
	return enc.Encode(snapshot)
}

func WriteSnapshotFile(path string, snapshot Snapshot) error {
	if path == "" {
		return errors.New("snapshot path is required")
	}
	if err := snapshot.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".probeverge-snapshot-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if err := WriteSnapshot(temp, snapshot); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, path)
}

// SnapshotV1 mirrors the historical writer used by the legacy-sample command.
// V1 stored one route and called the total datagram value safe_size.
type SnapshotV1 struct {
	Version      int          `json:"version"`
	CreatedUnix  int64        `json:"created_unix"`
	Route        pathspec.Key `json:"route"`
	Generation   uint64       `json:"generation"`
	SafeSize     int          `json:"safe_size"`
	UpperFailure int          `json:"upper_failure,omitempty"`
	Attempts     []EvidenceV1 `json:"attempts"`
}

type EvidenceV1 struct {
	Number int    `json:"number"`
	Nonce  string `json:"nonce"`
	Size   int    `json:"size"`
	Result string `json:"result"`
	Unix   int64  `json:"unix"`
}

func WriteLegacyV1(writer io.Writer, legacy SnapshotV1) error {
	if legacy.Version != 1 || legacy.CreatedUnix <= 0 || legacy.Generation == 0 || legacy.SafeSize <= 0 {
		return errors.New("invalid legacy v1 snapshot")
	}
	if err := legacy.Route.Validate(); err != nil {
		return err
	}
	enc := json.NewEncoder(writer)
	enc.SetIndent("", "  ")
	return enc.Encode(legacy)
}

func ReadSnapshot(reader io.Reader) (Snapshot, error) {
	data, err := io.ReadAll(io.LimitReader(reader, 32*1024*1024))
	if err != nil {
		return Snapshot{}, err
	}
	var envelope struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return Snapshot{}, fmt.Errorf("decode snapshot version: %w", err)
	}
	switch envelope.Version {
	case SnapshotVersion:
		var snapshot Snapshot
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&snapshot); err != nil {
			return Snapshot{}, fmt.Errorf("decode v3 snapshot: %w", err)
		}
		if err := snapshot.Validate(); err != nil {
			return Snapshot{}, err
		}
		return snapshot, nil
	case snapshotVersionV2:
		var legacy Snapshot
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&legacy); err != nil {
			return Snapshot{}, fmt.Errorf("decode v2 snapshot: %w", err)
		}
		return migrateV2(legacy)
	case snapshotVersionV1:
		var legacy SnapshotV1
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&legacy); err != nil {
			return Snapshot{}, fmt.Errorf("decode v1 snapshot: %w", err)
		}
		return migrateV1(legacy)
	default:
		return Snapshot{}, fmt.Errorf("unsupported snapshot version %d", envelope.Version)
	}
}

// migrateV2 upgrades a version 2 snapshot in memory. V2 never recorded the
// receipt key generation, the compaction watermark or the pending attempt
// boundary, so the migration derives them deterministically from the stored
// evidence: the pending boundary is the last settled attempt, the compaction
// watermark is the gap between the first surviving event and attempt one, and
// the key generation stays unknown. The source creation time is preserved so
// repeated migrations of the same input produce one unique result.
func migrateV2(legacy Snapshot) (Snapshot, error) {
	if legacy.Version != snapshotVersionV2 {
		return Snapshot{}, fmt.Errorf("unsupported snapshot version %d", legacy.Version)
	}
	if legacy.CreatedAt.IsZero() {
		return Snapshot{}, errors.New("snapshot creation time is required")
	}
	seen := make(map[string]struct{}, len(legacy.Records))
	records := make([]Record, 0, len(legacy.Records))
	for i, record := range legacy.Records {
		if err := record.Validate(); err != nil {
			return Snapshot{}, fmt.Errorf("record[%d]: %w", i, err)
		}
		key := recordKey(record.Identity)
		if _, ok := seen[key]; ok {
			return Snapshot{}, fmt.Errorf("duplicate snapshot record %s", key)
		}
		seen[key] = struct{}{}
		record.PendingAttemptBoundary = record.LastAttempt
		if len(record.Evidence) == 0 {
			// Every recorded event was compacted away (or none exists yet).
			record.LastCompactedEvent = record.LastAttempt
		} else {
			// Events before the first surviving one are not in the log any
			// more; the stored bounds already fold them in.
			record.LastCompactedEvent = record.Evidence[0].Attempt - 1
		}
		records = append(records, record)
	}
	snapshot := Snapshot{Version: SnapshotVersion, CreatedAt: legacy.CreatedAt, Records: records}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

// MigrateSnapshotFile reads a v1, v2 or v3 snapshot from inPath and writes the
// migrated v3 snapshot to outPath. The source is only read, never modified,
// and the destination is replaced atomically through a temporary-file rename,
// so an interrupted migration leaves either the old or the new destination
// and a retry converges to one unique result. Migrating a file onto itself is
// refused: old snapshots are never destroyed in place.
func MigrateSnapshotFile(inPath, outPath string) (Snapshot, error) {
	if inPath == "" || outPath == "" {
		return Snapshot{}, errors.New("migration source and destination are required")
	}
	inAbs, err := filepath.Abs(inPath)
	if err != nil {
		return Snapshot{}, err
	}
	outAbs, err := filepath.Abs(outPath)
	if err != nil {
		return Snapshot{}, err
	}
	if inAbs == outAbs {
		return Snapshot{}, errors.New("refusing to migrate snapshot in place: source and destination must differ")
	}
	if inInfo, err := os.Stat(inPath); err == nil {
		if outInfo, statErr := os.Stat(outPath); statErr == nil && os.SameFile(inInfo, outInfo) {
			return Snapshot{}, errors.New("refusing to migrate snapshot in place: source and destination resolve to the same file")
		}
	}
	file, err := os.Open(inPath)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot, err := ReadSnapshot(file)
	file.Close()
	if err != nil {
		return Snapshot{}, err
	}
	if err := WriteSnapshotFile(outPath, snapshot); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func migrateV1(legacy SnapshotV1) (Snapshot, error) {
	if legacy.Version != 1 || legacy.CreatedUnix <= 0 || legacy.Generation == 0 || legacy.SafeSize <= 0 {
		return Snapshot{}, errors.New("invalid legacy v1 snapshot")
	}
	if err := legacy.Route.Validate(); err != nil {
		return Snapshot{}, err
	}
	created := time.Unix(legacy.CreatedUnix, 0).UTC()
	record := Record{
		Identity:         pathspec.Identity{Key: legacy.Route, Generation: legacy.Generation},
		ConservativeSeed: legacy.SafeSize, ProvenSafe: legacy.SafeSize,
		ProvenTooBig: legacy.UpperFailure, PublishedDatagram: legacy.SafeSize,
		PublishedAt: created, UpdatedAt: created, DeliveryRefs: make(map[string]uint64),
	}
	var lastAttempt uint64
	for i, item := range legacy.Attempts {
		if item.Number <= 0 || uint64(item.Number) <= lastAttempt || item.Size <= 0 || item.Nonce == "" || item.Unix <= 0 {
			return Snapshot{}, fmt.Errorf("invalid v1 attempt at index %d", i)
		}
		kind := OutcomeDrop
		switch item.Result {
		case "ok":
			kind = OutcomeAck
		case "large":
			kind = OutcomeTooBig
		case "lost":
		default:
			return Snapshot{}, fmt.Errorf("unknown v1 result %q", item.Result)
		}
		evidence := Evidence{Attempt: uint64(item.Number), Nonce: item.Nonce, DatagramSize: item.Size, Kind: kind, At: time.Unix(item.Unix, 0).UTC(), Detail: "migrated from v1"}
		if kind == OutcomeAck || kind == OutcomeTooBig {
			evidence.ReceiptSeq = uint64(item.Number)
		}
		if kind == OutcomeTooBig {
			evidence.ObservedMax = legacy.UpperFailure - 1
			if evidence.ObservedMax <= 0 || evidence.ObservedMax >= evidence.DatagramSize {
				evidence.ObservedMax = evidence.DatagramSize - 1
			}
		}
		record.Evidence = append(record.Evidence, evidence)
		lastAttempt = evidence.Attempt
		if evidence.ReceiptSeq > record.LastReceiptSeq {
			record.LastReceiptSeq = evidence.ReceiptSeq
		}
		if evidence.At.After(record.UpdatedAt) {
			record.UpdatedAt = evidence.At
		}
	}
	record.LastAttempt = lastAttempt
	// A v1 file is a complete history: nothing was ever compacted from it,
	// so the watermark stays zero and recovery replays every event. V1 never
	// recorded the signing key, so the key generation stays unknown.
	record.PendingAttemptBoundary = lastAttempt
	snapshot := Snapshot{Version: SnapshotVersion, CreatedAt: created, Records: []Record{record}}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}
