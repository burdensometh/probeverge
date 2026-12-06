package pathspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Contract versioning for the packet budget. The contract is the single
// source of truth for the protocol overhead subtracted from a published
// datagram: the probe engine declares sizes against it, the splitter derives
// the fragment payload cap from it, and the receiver verifies frames with
// the same versioned arithmetic.
//
// ContractVersionV2 is the structured IP/transport/application decomposition
// used by the byte-range-v2 frame contract. ContractVersionV1 is the
// historical lump-sum budget and remains readable.
const (
	ContractVersionV1 = 1
	ContractVersionV2 = 2

	// CurrentContractVersion is the contract version produced by current writers.
	CurrentContractVersion = ContractVersionV2

	ContractNameV1 = "byte-range-v1"
	ContractNameV2 = "byte-range-v2"

	// CurrentContractName is the contract name produced by current writers.
	CurrentContractName = ContractNameV2

	maxContractBytes = 1 << 20
)

var (
	// ErrContractVersionMismatch marks a contract version that does not
	// match the version bound to the target policy or persisted document.
	ErrContractVersionMismatch = errors.New("budget contract version mismatch")
	// ErrUnsupportedContractVersion marks a contract version this build cannot read.
	ErrUnsupportedContractVersion = errors.New("unsupported budget contract version")
)

// ContractVersionMismatchError describes a rejected contract version
// comparison. It wraps ErrContractVersionMismatch so callers can use errors.Is.
type ContractVersionMismatchError struct {
	// Path is the persisted document involved, empty for in-memory checks.
	Path string
	// Expected is the version already bound to the target (policy/document).
	Expected int
	// Actual is the version presented by the incoming contract/frame.
	Actual int
}

func (e *ContractVersionMismatchError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%s: contract version mismatch: expected v%d, got v%d", e.Path, e.Expected, e.Actual)
	}
	return fmt.Sprintf("contract version mismatch: expected v%d, got v%d", e.Expected, e.Actual)
}

// Unwrap exposes ErrContractVersionMismatch for errors.Is/As.
func (e *ContractVersionMismatchError) Unwrap() error { return ErrContractVersionMismatch }

// NewContractVersionMismatch builds a mismatch error.
func NewContractVersionMismatch(expected, actual int) *ContractVersionMismatchError {
	return &ContractVersionMismatchError{Expected: expected, Actual: actual}
}

// Contract is a versioned packet budget.
//
// For ContractVersionV2 the overhead is the sum of the explicit header
// components; NewContractFromDefinition is the canonical constructor. For
// ContractVersionV1 (legacy) only the lump OverheadBytes value is populated.
// Overhead resolves both shapes to the single number every consumer uses.
type Contract struct {
	// Version is the budget-contract format version (1 or 2).
	Version int `json:"version"`
	// Name identifies the named frame/budget contract (e.g. byte-range-v2).
	Name string `json:"name,omitempty"`
	// Family is the route address family whose IP header participates.
	Family Family `json:"family"`

	// IPHeaderBytes is the family-dependent IP header size (v2 decomposition).
	IPHeaderBytes int `json:"ip_header_bytes,omitempty"`
	// TransportHeaderBytes is the transport (UDP) header size.
	TransportHeaderBytes int `json:"transport_header_bytes,omitempty"`
	// ApplicationHeaderBytes is the application-layer header budget.
	ApplicationHeaderBytes int `json:"application_header_bytes,omitempty"`

	// OverheadBytes is the authoritative lump overhead used by legacy v1
	// contracts. It is ignored when any decomposed component is populated.
	OverheadBytes int `json:"overhead_bytes,omitempty"`
}

// BudgetContract is a descriptive alias for Contract.
type BudgetContract = Contract

// Validate checks the contract shape and version.
func (c Contract) Validate() error {
	switch c.Version {
	case ContractVersionV1, ContractVersionV2:
	default:
		return fmt.Errorf("%w: %d", ErrUnsupportedContractVersion, c.Version)
	}
	if err := c.Family.Validate(); err != nil {
		return err
	}
	if c.IPHeaderBytes < 0 || c.TransportHeaderBytes < 0 || c.ApplicationHeaderBytes < 0 || c.OverheadBytes < 0 {
		return errors.New("contract header sizes must be non-negative")
	}
	if c.Version == ContractVersionV2 {
		if c.componentTotal() == 0 && c.OverheadBytes == 0 {
			return errors.New("v2 contract requires header decomposition")
		}
		if c.OverheadBytes != 0 && c.OverheadBytes != c.componentTotal() {
			return fmt.Errorf("contract overhead %d disagrees with component sum %d", c.OverheadBytes, c.componentTotal())
		}
	}
	if c.Version == ContractVersionV1 && c.componentTotal() != 0 && c.OverheadBytes != 0 && c.OverheadBytes != c.Overhead() {
		return fmt.Errorf("legacy contract overhead %d disagrees with decomposition %d", c.OverheadBytes, c.Overhead())
	}
	return nil
}

func (c Contract) componentTotal() int {
	return c.IPHeaderBytes + c.TransportHeaderBytes + c.ApplicationHeaderBytes
}

// Overhead returns the total wire overhead in bytes that must be subtracted
// from a published datagram. It is the only arithmetic the three consumers
// are allowed to perform.
func (c Contract) Overhead() int {
	if c.componentTotal() > 0 {
		return c.componentTotal()
	}
	return c.OverheadBytes
}

// TotalOverhead is the descriptive alias for Overhead.
func (c Contract) TotalOverhead() int { return c.Overhead() }

// PayloadCapacity returns the maximum fragment payload for a published
// datagram under this contract. A non-positive result means the published
// value leaves no payload (the caller must reject the budget).
func (c Contract) PayloadCapacity(publishedDatagram int) int {
	return publishedDatagram - c.Overhead()
}

// MaxPayload is an alias for PayloadCapacity mirroring Definition.MaxPayload.
func (c Contract) MaxPayload(publishedDatagram int) int {
	return c.PayloadCapacity(publishedDatagram)
}

// Fits reports whether a payload of payloadBytes plus the contract overhead
// fits inside publishedDatagram.
func (c Contract) Fits(publishedDatagram, payloadBytes int) bool {
	return payloadBytes >= 0 && payloadBytes+c.Overhead() <= publishedDatagram
}

// CheckPayload returns an error describing the budget violation, or nil when
// the payload fits. It does not classify rejections; callers map the error
// to their stable verdict code.
func (c Contract) CheckPayload(publishedDatagram, payloadBytes int) error {
	if publishedDatagram <= 0 {
		return errors.New("published datagram must be positive")
	}
	if c.Overhead() >= publishedDatagram {
		return fmt.Errorf("published datagram %d leaves no payload after overhead %d", publishedDatagram, c.Overhead())
	}
	if payloadBytes < 0 {
		return errors.New("payload length must be non-negative")
	}
	if !c.Fits(publishedDatagram, payloadBytes) {
		return fmt.Errorf("payload %d plus overhead %d exceeds %d", payloadBytes, c.Overhead(), publishedDatagram)
	}
	return nil
}

// SameVersion reports whether two contracts share a format version.
func (c Contract) SameVersion(other Contract) bool { return c.Version == other.Version }

// CheckContractVersion returns a ContractVersionMismatchError when actual
// does not equal expected.
func CheckContractVersion(expected, actual int) error {
	if expected == actual {
		return nil
	}
	return NewContractVersionMismatch(expected, actual)
}

// NewContractFromDefinition builds the current (ContractVersionV2) contract
// for a validated route definition. The family supplies the IP header size;
// the definition supplies transport and application header budgets.
func NewContractFromDefinition(def Definition) (Contract, error) {
	if err := def.Validate(); err != nil {
		return Contract{}, err
	}
	return Contract{
		Version:                CurrentContractVersion,
		Name:                   CurrentContractName,
		Family:                 def.Key.Family,
		IPHeaderBytes:          def.Key.Family.IPHeaderBytes(),
		TransportHeaderBytes:   def.TransportHeader,
		ApplicationHeaderBytes: def.ApplicationHead,
	}, nil
}

// ContractForDefinition is NewContractFromDefinition for callers that have
// already validated the definition; it returns the zero contract when the
// definition is invalid.
func ContractForDefinition(def Definition) Contract {
	c, err := NewContractFromDefinition(def)
	if err != nil {
		return Contract{}
	}
	return c
}

// NewLegacyContract builds a readable ContractVersionV1 contract from a route
// family and the historical lump-sum protocol overhead.
func NewLegacyContract(family Family, overhead int) (Contract, error) {
	if err := family.Validate(); err != nil {
		return Contract{}, err
	}
	if overhead < 0 {
		return Contract{}, errors.New("legacy overhead must be non-negative")
	}
	return Contract{Version: ContractVersionV1, Name: ContractNameV1, Family: family, OverheadBytes: overhead}, nil
}

// ResolveFrameContractVersion maps a frame wire version (and optional
// contract name) to the budget contract version that governs its arithmetic.
// Numeric wire version is authoritative; the name is accepted as a hint.
func ResolveFrameContractVersion(frameVersion int, contractName string) (int, error) {
	name := strings.TrimSpace(contractName)
	switch frameVersion {
	case 1:
		if name != "" && name != ContractNameV1 && name != ContractNameV2 {
			return 0, fmt.Errorf("%w: frame v1 carries unknown contract name %q", ErrUnsupportedContractVersion, name)
		}
		return ContractVersionV1, nil
	case 2:
		return ContractVersionV2, nil
	default:
		return 0, fmt.Errorf("%w: frame version %d", ErrUnsupportedContractVersion, frameVersion)
	}
}

// DecodeContract reads a versioned contract document from JSON bytes.
// Unknown fields are rejected so a future contract shape cannot be silently
// misread.
func DecodeContract(data []byte) (Contract, error) {
	if len(data) == 0 {
		return Contract{}, errors.New("empty budget contract document")
	}
	if len(data) > maxContractBytes {
		return Contract{}, errors.New("budget contract document exceeds size limit")
	}
	var c Contract
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Contract{}, fmt.Errorf("decode budget contract: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Contract{}, errors.New("budget contract document must contain one JSON value")
		}
		return Contract{}, fmt.Errorf("decode budget contract: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Contract{}, err
	}
	return c, nil
}

// EncodeContract serializes a contract as indented JSON after validation.
func EncodeContract(c Contract) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ReadContractFile loads and validates a contract document from path.
func ReadContractFile(path string) (Contract, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Contract{}, err
	}
	return DecodeContract(data)
}

// WriteContractFile atomically persists c to path. The version gate runs
// before any temporary file or rename: when an existing document binds a
// different contract version, the call returns *ContractVersionMismatchError
// and the destination file is left byte-for-byte untouched. An unsupported
// incoming version is likewise rejected before the filesystem is touched.
func WriteContractFile(path string, c Contract) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("contract path is required")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if existing, err := ReadContractFile(path); err == nil {
		if existing.Version != c.Version {
			return &ContractVersionMismatchError{Path: path, Expected: existing.Version, Actual: c.Version}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read existing contract before overwrite: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create contract directory: %w", err)
		}
	}
	data, err := EncodeContract(c)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".probeverge-contract-*")
	if err != nil {
		return fmt.Errorf("create contract temp file: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write contract temp file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("replace contract file: %w", err)
	}
	return nil
}
