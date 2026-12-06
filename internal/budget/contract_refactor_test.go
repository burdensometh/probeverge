package budget_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"probeverge/internal/budget"
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

func pvIPv4Definition(maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key:        pathspec.Key{RouteID: "pv-r", Source: "127.0.0.1:41000", Target: "127.0.0.1:42000", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: maxDatagram, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Unix(1, 0).UTC(), EvidenceTTL: time.Minute,
	}
}

func pvIPv6Definition(maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key:        pathspec.Key{RouteID: "pv-r6", Source: "[::1]:41000", Target: "[::1]:42000", Family: pathspec.FamilyIPv6},
		Generation: 1, MaxDatagram: maxDatagram, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Unix(1, 0).UTC(), EvidenceTTL: time.Minute,
	}
}

func TestPVContractResolvesFamilyOverheadAndCapacity(t *testing.T) {
	v4, err := budget.FromDefinition(pvIPv4Definition(1437))
	if err != nil {
		t.Fatal(err)
	}
	if v4.Version != budget.CurrentVersion || v4.Name != budget.NameV2 {
		t.Fatalf("unexpected current contract %#v", v4)
	}
	if got, want := v4.Overhead(), 20+8+36; got != want {
		t.Fatalf("ipv4 overhead=%d want %d", got, want)
	}
	if got, want := v4.PayloadCapacity(1437), 1373; got != want {
		t.Fatalf("ipv4 capacity=%d want %d", got, want)
	}
	if !v4.Fits(1437, 1373) || v4.Fits(1437, 1374) {
		t.Fatal("Fits boundary arithmetic wrong")
	}
	if err := v4.CheckPayload(1437, 1374); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected exceeds error, got %v", err)
	}

	v6, err := budget.FromDefinition(pvIPv6Definition(1437))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := v6.Overhead(), 40+8+36; got != want {
		t.Fatalf("ipv6 overhead=%d want %d", got, want)
	}
	if got, want := v6.PayloadCapacity(1437), 1353; got != want {
		t.Fatalf("ipv6 capacity=%d want %d", got, want)
	}
}

func TestPVLegacyContractRemainsReadable(t *testing.T) {
	legacy, err := budget.Legacy(pathspec.FamilyIPv4, 64)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Version != budget.VersionV1 || legacy.Name != budget.NameV1 {
		t.Fatalf("legacy contract wrong: %#v", legacy)
	}
	if legacy.Overhead() != 64 || legacy.PayloadCapacity(1200) != 1136 {
		t.Fatalf("legacy arithmetic wrong: overhead=%d capacity=%d", legacy.Overhead(), legacy.PayloadCapacity(1200))
	}
	data, err := budget.Encode(legacy)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := budget.Decode(data)
	if err != nil {
		t.Fatalf("legacy contract not readable: %v\n%s", err, data)
	}
	if decoded.Version != budget.VersionV1 || decoded.Overhead() != 64 {
		t.Fatalf("decoded legacy mismatch %#v", decoded)
	}
	if v, err := budget.ResolveFrameVersion(1, budget.NameV1); err != nil || v != budget.VersionV1 {
		t.Fatalf("v1 frame resolution=%d err=%v", v, err)
	}
	if v, err := budget.ResolveFrameVersion(2, budget.NameV2); err != nil || v != budget.VersionV2 {
		t.Fatalf("v2 frame resolution=%d err=%v", v, err)
	}
	if _, err := budget.ResolveFrameVersion(9, "byte-range-v2"); !errors.Is(err, budget.ErrUnsupportedVersion) {
		t.Fatalf("unknown frame version should wrap ErrUnsupportedVersion, got %v", err)
	}
}

func TestPVContractFileRejectsVersionMismatchBeforeOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contract.json")
	v1, err := budget.Legacy(pathspec.FamilyIPv4, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := budget.WriteContractFile(path, v1); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	v2, err := budget.FromDefinition(pvIPv4Definition(1437))
	if err != nil {
		t.Fatal(err)
	}
	err = budget.WriteContractFile(path, v2)
	if err == nil {
		t.Fatal("version mismatch write was accepted")
	}
	var mismatch *budget.VersionMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected *VersionMismatchError, got %T: %v", err, err)
	}
	if !errors.Is(err, budget.ErrVersionMismatch) {
		t.Fatalf("mismatch error must wrap ErrVersionMismatch: %v", err)
	}
	if mismatch.Expected != budget.VersionV1 || mismatch.Actual != budget.VersionV2 {
		t.Fatalf("mismatch fields wrong: %#v", mismatch)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("destination contract file was overwritten despite version mismatch")
	}
	existing, err := budget.ReadContractFile(path)
	if err != nil || existing.Version != budget.VersionV1 {
		t.Fatalf("existing contract no longer readable as v1: %#v err=%v", existing, err)
	}

	// Same-version rewrite is allowed and replaces atomically.
	v1again := v1
	v1again.OverheadBytes = 72
	if err := budget.WriteContractFile(path, v1again); err != nil {
		t.Fatalf("same-version rewrite rejected: %v", err)
	}
	rewritten, err := budget.ReadContractFile(path)
	if err != nil || rewritten.Overhead() != 72 {
		t.Fatalf("same-version rewrite did not persist: %#v %v", rewritten, err)
	}

	// An unsupported incoming version is rejected before any file creation.
	missing := filepath.Join(t.TempDir(), "never.json")
	bad := budget.Contract{Version: 99, Family: pathspec.FamilyIPv4}
	if err := budget.WriteContractFile(missing, bad); !errors.Is(err, budget.ErrUnsupportedVersion) {
		t.Fatalf("unsupported version error=%v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("unsupported contract created a file: stat err=%v", err)
	}
}

func TestPVContractDecodeRejectsUnknownFieldsAndGarbage(t *testing.T) {
	if _, err := budget.Decode([]byte(`{"version":2,"family":"ipv4","ip_header_bytes":20,"transport_header_bytes":8,"application_header_bytes":36,"bogus":1}`)); err == nil {
		t.Fatal("unknown contract field accepted")
	}
	if _, err := budget.Decode([]byte(`{"version":3,"family":"ipv4"}`)); !errors.Is(err, budget.ErrUnsupportedVersion) {
		t.Fatalf("bad version error=%v", err)
	}
	if _, err := budget.Decode([]byte(`not json`)); err == nil {
		t.Fatal("garbage contract accepted")
	}
}

// TestPVThreeConsumersShareOneContract exercises the full chain: the probe
// geometry contract builds the fragmentation budget (payload cap), the
// splitter stamps the contract version into every frame, and the receiver
// policy verifies against the same contract.
func TestPVThreeConsumersShareOneContract(t *testing.T) {
	def := pvIPv4Definition(1437)
	identity := def.Identity()
	store := cache.NewStore(time.Now, cache.NopJournal{})
	// Seed the conservative bound at the published value; the budget test
	// focuses on contract arithmetic, not the probe bound-expansion flow.
	if _, err := store.Seed(identity, 1437, time.Minute); err != nil {
		t.Fatal(err)
	}
	record, err := store.Publish(identity, 1437, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if record.PublishedDatagram != 1437 {
		t.Fatalf("publish=%d", record.PublishedDatagram)
	}
	bw, err := fragment.NewBudget(def, record)
	if err != nil {
		t.Fatal(err)
	}
	if bw.Contract.Version != budget.VersionV2 || bw.ProtocolOverhead != 64 || bw.PayloadCapacity != 1373 {
		t.Fatalf("budget not derived from contract: %#v", bw)
	}

	data := make([]byte, 5000)
	frames, err := fragment.Split(data, bw, fragment.SplitOptions{MessageID: "pv-shared"})
	if err != nil {
		t.Fatal(err)
	}
	for i, frame := range frames {
		if frame.Header.ContractVersion != budget.VersionV2 {
			t.Fatalf("frame %d missing contract version: %d", i, frame.Header.ContractVersion)
		}
		if !bw.Contract.Fits(frame.Header.PublishedBudget, len(frame.Payload)) {
			t.Fatalf("frame %d violates shared contract", i)
		}
	}

	contract := bw.Contract
	policy := fragment.FragmentPolicy{
		Identity: identity, PublishedDatagram: 1437,
		ProtocolOverhead: contract.Overhead(), Contract: &contract,
		AllowedContracts:  map[string]bool{budget.NameV2: true},
		EvidenceUpdatedAt: record.UpdatedAt, MaxEvidenceAge: time.Minute, Now: time.Now,
	}
	for i, frame := range frames {
		verdict := policy.Verify(frame)
		if !verdict.Accepted {
			t.Fatalf("frame %d rejected by shared-contract policy: %s %s", i, verdict.Code, verdict.Detail)
		}
	}

	// A policy bound to the legacy v1 contract must reject the v2 frames at
	// the contract-version gate, before any assembly write can occur.
	legacy, err := budget.Legacy(pathspec.FamilyIPv4, 64)
	if err != nil {
		t.Fatal(err)
	}
	legacyPolicy := fragment.FragmentPolicy{
		Identity: identity, PublishedDatagram: 1437,
		ProtocolOverhead: 64, Contract: &legacy,
		AllowedContracts:  map[string]bool{budget.NameV2: true},
		EvidenceUpdatedAt: record.UpdatedAt, MaxEvidenceAge: time.Minute, Now: time.Now,
	}
	verdict := legacyPolicy.Verify(frames[0])
	if verdict.Accepted || verdict.Code != "contract_version_mismatch" {
		t.Fatalf("expected contract_version_mismatch, got accepted=%v code=%s detail=%s", verdict.Accepted, verdict.Code, verdict.Detail)
	}
}

// TestPVLegacyFrameAcceptedUnderLegacyContract proves old contracts remain
// readable and verifiable end-to-end through the receive policy.
func TestPVLegacyFrameAcceptedUnderLegacyContract(t *testing.T) {
	identity := pathspec.Identity{Key: pvIPv4Definition(1200).Key, Generation: 1}
	legacy, err := budget.Legacy(pathspec.FamilyIPv4, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Build a current frame then downgrade its wire/contract binding to v1.
	bw := fragment.Budget{
		Identity: identity, PublishedDatagram: 1200, ProtocolOverhead: 64,
		PayloadCapacity: 1136, EvidenceUpdatedAt: time.Now().UTC(),
	}
	frames, err := fragment.Split([]byte("legacy-contract-bytes"), bw, fragment.SplitOptions{MessageID: "pv-legacy"})
	if err != nil {
		t.Fatal(err)
	}
	frame := frames[0]
	frame.Header.Version = fragment.LegacyFrameVersion
	frame.Header.Contract = budget.NameV1
	frame.Header.ContractVersion = budget.VersionV1

	policy := fragment.FragmentPolicy{
		Identity: identity, PublishedDatagram: 1200,
		ProtocolOverhead: 64, Contract: &legacy,
		AllowedContracts:  map[string]bool{budget.NameV1: true},
		AllowLegacyV1:     true,
		EvidenceUpdatedAt: time.Now().UTC(), MaxEvidenceAge: time.Minute, Now: time.Now,
	}
	verdict := policy.Verify(frame)
	if !verdict.Accepted {
		t.Fatalf("legacy frame not accepted under legacy contract: %s %s", verdict.Code, verdict.Detail)
	}

	// Without the legacy opt-in the existing classification must still fire.
	policy.AllowLegacyV1 = false
	if verdict := policy.Verify(frame); verdict.Accepted || verdict.Code != "legacy_disabled" {
		t.Fatalf("expected legacy_disabled, got %#v", verdict)
	}
}
