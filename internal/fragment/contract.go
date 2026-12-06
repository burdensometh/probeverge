package fragment

import (
	"fmt"

	"probeverge/internal/budget"
)

// The fragment package re-exports the versioned packet-budget contract so
// callers that already depend on fragment for frame policy can consume the
// same contract type without importing a second package.
type (
	// Contract is the versioned packet-budget contract.
	Contract = budget.Contract
	// BudgetContract is the descriptive alias for the same contract.
	BudgetContract = budget.Contract
	// PacketContract is an alias for the same contract.
	PacketContract = budget.Contract
)

const (
	// BudgetVersionV1 is the legacy lump-sum budget contract version.
	BudgetVersionV1 = budget.VersionV1
	// BudgetVersionV2 is the current structured budget contract version.
	BudgetVersionV2 = budget.VersionV2
	// CurrentBudgetVersion is the contract version emitted by current splitters.
	CurrentBudgetVersion = budget.CurrentVersion

	// ContractNameV1 / ContractNameV2 are the named frame contracts.
	ContractNameV1 = budget.NameV1
	ContractNameV2 = budget.NameV2
)

// FrameContractVersion resolves the budget contract version bound to a frame
// header. An explicit ContractVersion takes precedence; legacy headers that
// omit it resolve through the frame wire version and contract name.
func FrameContractVersion(h Header) (int, error) {
	if h.ContractVersion > 0 {
		return h.ContractVersion, nil
	}
	return budget.ResolveFrameVersion(h.Version, h.Contract)
}

// MustFrameContractVersion resolves the frame contract version and returns 0
// for a header that cannot be mapped; callers performing strict verification
// should use FrameContractVersion instead.
func MustFrameContractVersion(h Header) int {
	version, err := FrameContractVersion(h)
	if err != nil {
		return 0
	}
	return version
}

// contractOverhead returns the authoritative overhead for a policy. When the
// policy carries a versioned contract its arithmetic wins; the legacy
// ProtocolOverhead field remains for hand-built policies and older callers.
func (p FragmentPolicy) contractOverhead() int {
	if p.Contract != nil && p.Contract.Version > 0 {
		return p.Contract.Overhead()
	}
	return p.ProtocolOverhead
}

// checkContractVersion enforces that the frame binds the same budget contract
// version as the receiver policy. It returns the stable rejection code and
// detail when versions diverge.
func (p FragmentPolicy) checkContractVersion(h Header) (code, detail string, ok bool) {
	if p.Contract == nil || p.Contract.Version == 0 {
		return "", "", true
	}
	frameVersion, err := FrameContractVersion(h)
	if err != nil {
		return "unsupported_version", err.Error(), false
	}
	if frameVersion != p.Contract.Version {
		return "contract_version_mismatch", fmt.Sprintf(
			"frame binds budget contract v%d but policy requires v%d", frameVersion, p.Contract.Version), false
	}
	if p.Contract.Family != p.Identity.Key.Family {
		return "policy_invalid", fmt.Sprintf("contract family %q does not match path family %q", p.Contract.Family, p.Identity.Key.Family), false
	}
	return "", "", true
}
