package assembly_test

import (
	"bytes"
	"testing"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/budget"
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

func pvGateIdentity() pathspec.Identity {
	return pathspec.Identity{Key: pathspec.Key{RouteID: "pv-gate", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
}

func pvGateFrames(t *testing.T, identity pathspec.Identity) []fragment.Frame {
	t.Helper()
	budget := fragment.Budget{
		Identity: identity, PublishedDatagram: 100, ProtocolOverhead: 64,
		PayloadCapacity: 36, EvidenceUpdatedAt: time.Now(),
	}
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i)
	}
	frames, err := fragment.Split(data, budget, fragment.SplitOptions{MessageID: "pv-gate-message"})
	if err != nil {
		t.Fatal(err)
	}
	return frames
}

// TestPVMismatchedContractRejectedBeforeAssemblyWrite verifies that a frame
// whose budget contract version disagrees with the receiver policy is rejected
// by the policy gate before the assembly manager creates message state or
// stores any piece.
func TestPVMismatchedContractRejectedBeforeAssemblyWrite(t *testing.T) {
	identity := pvGateIdentity()
	store := cache.NewStore(time.Now, cache.NopJournal{})
	if _, err := store.Seed(identity, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	frames := pvGateFrames(t, identity)

	legacy, err := budget.Legacy(pathspec.FamilyIPv4, 64)
	if err != nil {
		t.Fatal(err)
	}
	rejectPolicy := func(got pathspec.Identity, published int) (fragment.FragmentPolicy, error) {
		return fragment.FragmentPolicy{
			Identity: got, PublishedDatagram: published, ProtocolOverhead: 64, Contract: &legacy,
			AllowedContracts:  map[string]bool{budget.NameV2: true},
			EvidenceUpdatedAt: time.Now(), MaxEvidenceAge: time.Minute, Now: time.Now,
		}, nil
	}
	rejectMgr, err := assembly.NewManager(assembly.DefaultLimits(), rejectPolicy, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := rejectMgr.Accept(frames[0], identity)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != assembly.StateRejected || receipt.Code != "contract_version_mismatch" {
		t.Fatalf("unexpected receipt: state=%s code=%s detail=%s", receipt.State, receipt.Code, receipt.Detail)
	}
	if _, ok := rejectMgr.View("pv-gate-message"); ok {
		t.Fatal("mismatched-contract frame created assembly message state")
	}
	if data, ok := rejectMgr.Data("pv-gate-message"); ok || data != nil {
		t.Fatal("mismatched-contract frame produced stored data")
	}
}

// TestPVMatchingContractAcceptsOutOfOrder verifies the production-shaped
// v2 contract policy drives the normal assembly completion path.
func TestPVMatchingContractAcceptsOutOfOrder(t *testing.T) {
	identity := pvGateIdentity()
	store := cache.NewStore(time.Now, cache.NopJournal{})
	if _, err := store.Seed(identity, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	frames := pvGateFrames(t, identity)
	contract := budget.Contract{
		Version: budget.VersionV2, Name: budget.NameV2, Family: pathspec.FamilyIPv4,
		IPHeaderBytes: 20, TransportHeaderBytes: 8, ApplicationHeaderBytes: 36,
	}
	acceptPolicy := func(got pathspec.Identity, published int) (fragment.FragmentPolicy, error) {
		return fragment.FragmentPolicy{
			Identity: got, PublishedDatagram: published, ProtocolOverhead: contract.Overhead(), Contract: &contract,
			AllowedContracts:  map[string]bool{budget.NameV2: true},
			EvidenceUpdatedAt: time.Now(), MaxEvidenceAge: time.Minute, Now: time.Now,
		}, nil
	}
	manager, err := assembly.NewManager(assembly.DefaultLimits(), acceptPolicy, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{2, 0, 1} {
		receipt, err := manager.Accept(frames[index], identity)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == assembly.StateRejected {
			t.Fatalf("frame %d rejected: %s %s", index, receipt.Code, receipt.Detail)
		}
	}
	data, ok := manager.Data("pv-gate-message")
	if !ok || len(data) != 100 {
		t.Fatalf("completion missing ok=%v len=%d", ok, len(data))
	}
	want := make([]byte, 100)
	for i := range want {
		want[i] = byte(i)
	}
	if !bytes.Equal(data, want) {
		t.Fatal("assembled bytes differ")
	}
}
