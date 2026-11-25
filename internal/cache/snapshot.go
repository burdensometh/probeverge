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

const SnapshotVersion = 2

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
		if err := record.Validate(); err != nil {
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
			return Snapshot{}, fmt.Errorf("decode v2 snapshot: %w", err)
		}
		if err := snapshot.Validate(); err != nil {
			return Snapshot{}, err
		}
		return snapshot, nil
	case 1:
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
	snapshot := Snapshot{Version: SnapshotVersion, CreatedAt: created, Records: []Record{record}}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}
