// Package budget is the versioned packet-budget contract surface consumed by
// the probe, fragmentation and receive-verification layers.
//
// The canonical contract type and its versioning, arithmetic and persisted
// write gate live in probeverge/internal/path (the package that already owns
// route families and header geometry). This package re-exports them under the
// budget name so the three consumers depend on one versioned contract rather
// than recomputing overhead separately.
package budget

import (
	pathspec "probeverge/internal/path"
)

// Contract is the versioned packet-budget contract (alias of pathspec.Contract).
type Contract = pathspec.Contract

// Budget and VersionedContract are alternative names for the same
// versioned contract, provided so callers can name the budget concept
// directly.
type (
	Budget            = pathspec.Contract
	VersionedContract = pathspec.Contract
)

// BudgetContract and PacketContract are descriptive aliases.
type (
	BudgetContract = pathspec.Contract
	PacketContract = pathspec.Contract
)

// New builds an explicit VersionV2 contract from its header components.
func New(family pathspec.Family, ipHeaderBytes, transportHeaderBytes, applicationHeaderBytes int) Contract {
	return Contract{
		Version:                VersionV2,
		Name:                   NameV2,
		Family:                 family,
		IPHeaderBytes:          ipHeaderBytes,
		TransportHeaderBytes:   transportHeaderBytes,
		ApplicationHeaderBytes: applicationHeaderBytes,
	}
}

// NewBudgetContract is the descriptive constructor alias for FromDefinition.
func NewBudgetContract(def pathspec.Definition) (Contract, error) {
	return pathspec.NewContractFromDefinition(def)
}

// Version constants.
const (
	VersionV1      = pathspec.ContractVersionV1
	VersionV2      = pathspec.ContractVersionV2
	CurrentVersion = pathspec.CurrentContractVersion

	NameV1      = pathspec.ContractNameV1
	NameV2      = pathspec.ContractNameV2
	CurrentName = pathspec.CurrentContractName
)

// Sentinel and typed errors.
var (
	ErrVersionMismatch         = pathspec.ErrContractVersionMismatch
	ErrContractVersionMismatch = pathspec.ErrContractVersionMismatch
	ErrUnsupportedVersion      = pathspec.ErrUnsupportedContractVersion
)

// VersionMismatchError is the typed mismatch error (alias).
type VersionMismatchError = pathspec.ContractVersionMismatchError

// NewVersionMismatch builds a mismatch error.
func NewVersionMismatch(expected, actual int) *VersionMismatchError {
	return pathspec.NewContractVersionMismatch(expected, actual)
}

// CheckVersion returns a mismatch error when expected != actual.
func CheckVersion(expected, actual int) error {
	return pathspec.CheckContractVersion(expected, actual)
}

// FromDefinition builds the current contract for a route definition.
func FromDefinition(def pathspec.Definition) (Contract, error) {
	return pathspec.NewContractFromDefinition(def)
}

// ForDefinition is FromDefinition for already-validated definitions.
func ForDefinition(def pathspec.Definition) Contract {
	return pathspec.ContractForDefinition(def)
}

// Legacy builds a readable VersionV1 lump-sum contract.
func Legacy(family pathspec.Family, overhead int) (Contract, error) {
	return pathspec.NewLegacyContract(family, overhead)
}

// ResolveFrameVersion maps a frame wire version/name to a contract version.
func ResolveFrameVersion(frameVersion int, contractName string) (int, error) {
	return pathspec.ResolveFrameContractVersion(frameVersion, contractName)
}

// Decode parses a contract document.
func Decode(data []byte) (Contract, error) { return pathspec.DecodeContract(data) }

// Encode serializes a contract.
func Encode(c Contract) ([]byte, error) { return pathspec.EncodeContract(c) }

// ReadContractFile loads a contract document from disk.
func ReadContractFile(path string) (Contract, error) {
	return pathspec.ReadContractFile(path)
}

// ReadFile is the short alias for ReadContractFile.
func ReadFile(path string) (Contract, error) { return pathspec.ReadContractFile(path) }

// WriteContractFile persists a contract with the pre-overwrite version gate.
func WriteContractFile(path string, c Contract) error {
	return pathspec.WriteContractFile(path, c)
}

// WriteFile is the short alias for WriteContractFile.
func WriteFile(path string, c Contract) error { return pathspec.WriteContractFile(path, c) }
