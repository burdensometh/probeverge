package routetx

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
)

func txDefinition(gen uint64, routeID string, max int) pathspec.Definition {
	return pathspec.Definition{
		Key:        pathspec.Key{RouteID: routeID, Source: "127.0.0.1:41000", Target: "127.0.0.1:42000", Family: pathspec.FamilyIPv4},
		Generation: gen, MaxDatagram: max, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Unix(100, 0).UTC(), EvidenceTTL: time.Minute,
	}
}

func preparedRecord(id string, state State) Record {
	now := time.Unix(200, 0).UTC()
	return Record{
		Version: Version1, ID: id, Kind: KindRegister, State: state,
		CreatedAt: now, UpdatedAt: now, New: txDefinition(1, "loop-a", 1437),
	}
}

func TestMemoryLogFoldDecisions(t *testing.T) {
	log := NewMemoryLog()
	// tx-1 reaches committed; tx-2 stays prepared; tx-3 aborted.
	rec1 := preparedRecord("tx-1", StatePrepared)
	if err := log.Append(rec1); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(rec1.WithState(StateCommitted, time.Unix(201, 0).UTC())); err != nil {
		t.Fatal(err)
	}
	rec2 := preparedRecord("tx-2", StatePrepared)
	if err := log.Append(rec2); err != nil {
		t.Fatal(err)
	}
	rec3 := preparedRecord("tx-3", StatePrepared)
	if err := log.Append(rec3); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(rec3.WithState(StateAborted, time.Unix(202, 0).UTC())); err != nil {
		t.Fatal(err)
	}
	decisions := Fold(log.Records())
	if len(decisions) != 3 {
		t.Fatalf("decisions=%d", len(decisions))
	}
	want := map[string]string{"tx-1": ActionContinue, "tx-2": ActionRollback, "tx-3": ActionSettled}
	for _, d := range decisions {
		if d.Action != want[d.ID] {
			t.Fatalf("%s action=%s want %s (state=%s)", d.ID, d.Action, want[d.ID], d.State)
		}
	}
	committed := CommittedSequence(log.Records())
	if len(committed) != 1 || committed[0].ID != "tx-1" || committed[0].State != StateCommitted {
		t.Fatalf("committed sequence=%#v", committed)
	}
}

func TestMemoryLogFailureInjection(t *testing.T) {
	log := NewMemoryLog()
	log.FailAt(2)
	if err := log.Append(preparedRecord("tx-1", StatePrepared)); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(preparedRecord("tx-2", StatePrepared)); err == nil {
		t.Fatal("expected injected append failure")
	}
	if len(log.Records()) != 1 {
		t.Fatalf("failed append was recorded: %d", len(log.Records()))
	}
}

func TestRecordValidationRejectsBadTransition(t *testing.T) {
	rec := preparedRecord("tx-x", StatePrepared)
	rec.Kind = KindTransition
	rec.Old = nil
	if err := rec.Validate(); err == nil {
		t.Fatal("transition without old definition accepted")
	}
	old := txDefinition(1, "loop-a", 1437)
	rec.Old = &old
	next := txDefinition(2, "loop-a", 1200)
	next.Key.Target = "127.0.0.1:9999"
	rec.New = next
	if err := rec.Validate(); err == nil {
		t.Fatal("transition changing logical target accepted")
	}
}

func TestFingerprintStableAcrossActionOrder(t *testing.T) {
	rec1 := preparedRecord("tx-1", StatePrepared)
	rec1.Actions = []pathspec.PlannedAction{
		{Attempt: 2, Action: pathspec.ActionDrop},
		{Attempt: 1, Action: pathspec.ActionAck},
	}
	rec2 := preparedRecord("tx-1", StatePrepared)
	rec2.Actions = []pathspec.PlannedAction{
		{Attempt: 1, Action: pathspec.ActionAck},
		{Attempt: 2, Action: pathspec.ActionDrop},
	}
	if rec1.Fingerprint() != rec2.Fingerprint() {
		t.Fatal("fingerprint not canonical for action order")
	}
}

func TestFileLogRoundTripAndTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "tx.log")
	log, err := NewFileLog(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append(preparedRecord("tx-1", StatePrepared)); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(preparedRecord("tx-1", StatePrepared).WithState(StateCommitted, time.Unix(201, 0).UTC())); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("perm=%o", info.Mode().Perm())
	}
	records, torn, err := ReadFile(path)
	if err != nil || torn {
		t.Fatalf("read: records=%d torn=%v err=%v", len(records), torn, err)
	}
	if len(records) != 2 {
		t.Fatalf("records=%d", len(records))
	}

	// Append a partial (torn) JSON line simulating a crash mid-write.
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"version":1,"id":"tx-9","state":"prepared",`); err != nil {
		t.Fatal(err)
	}
	file.Close()
	records, torn, err = ReadFile(path)
	if err != nil {
		t.Fatalf("torn tail should be tolerated: %v", err)
	}
	if !torn {
		t.Fatal("expected tornTail=true")
	}
	if len(records) != 2 {
		t.Fatalf("torn fragment must not decode as record, got %d", len(records))
	}
	decisions := Fold(records)
	if len(decisions) != 1 || decisions[0].Action != ActionContinue {
		t.Fatalf("fold after torn tail=%#v", decisions)
	}
}

func TestReadRecordsRejectsCorruptMiddleLine(t *testing.T) {
	var buffer bytes.Buffer
	good, err := json.Marshal(preparedRecord("tx-1", StatePrepared))
	if err != nil {
		t.Fatal(err)
	}
	buffer.Write(good)
	buffer.WriteByte('\n')
	buffer.WriteString(`{"version":1,"id":"bad"` + "\n")
	_, torn, err := ReadRecords(&buffer)
	if err == nil {
		t.Fatalf("expected corruption error, torn=%v", torn)
	}
}
