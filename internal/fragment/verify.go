package fragment

import (
	"errors"
	"fmt"
	"time"

	"probeverge/internal/budget"
	pathspec "probeverge/internal/path"
)

type FragmentPolicy struct {
	Identity          pathspec.Identity
	PublishedDatagram int
	// ProtocolOverhead is the legacy lump overhead. It is used when Contract
	// is nil (hand-built policies and older callers); production policies
	// populate Contract so every consumer shares one versioned calculation.
	ProtocolOverhead  int
	Contract          *budget.Contract
	AllowedContracts  map[string]bool
	AllowLegacyV1     bool
	EvidenceUpdatedAt time.Time
	MaxEvidenceAge    time.Duration
	Now               func() time.Time
}

type FragmentVerdict struct {
	Accepted     bool   `json:"accepted"`
	Code         string `json:"code"`
	Detail       string `json:"detail,omitempty"`
	PayloadBytes int    `json:"payload_bytes"`
}

func (p FragmentPolicy) Verify(frame Frame) FragmentVerdict {
	reject := func(code, detail string) FragmentVerdict {
		return FragmentVerdict{Accepted: false, Code: code, Detail: detail, PayloadBytes: len(frame.Payload)}
	}
	if err := frame.ValidateShape(); err != nil {
		return reject("invalid_shape", err.Error())
	}
	if frame.Header.Version == LegacyFrameVersion && !p.AllowLegacyV1 {
		return reject("legacy_disabled", "v1 fragment contract is not accepted")
	}
	if frame.Header.Version != FrameVersion && frame.Header.Version != LegacyFrameVersion {
		return reject("unsupported_version", fmt.Sprintf("version %d", frame.Header.Version))
	}
	if len(p.AllowedContracts) > 0 && !p.AllowedContracts[frame.Header.Contract] {
		return reject("contract_rejected", frame.Header.Contract)
	}
	if err := p.Identity.Validate(); err != nil {
		return reject("policy_invalid", err.Error())
	}
	if p.Contract != nil {
		if err := p.Contract.Validate(); err != nil {
			return reject("policy_invalid", err.Error())
		}
	}
	if code, detail, ok := p.checkContractVersion(frame.Header); !ok {
		return reject(code, detail)
	}
	if frame.Header.PathDigest != p.Identity.Key.Digest() {
		return reject("path_mismatch", "fragment belongs to another path")
	}
	if frame.Header.Generation != p.Identity.Generation {
		return reject("generation_mismatch", fmt.Sprintf("got %d want %d", frame.Header.Generation, p.Identity.Generation))
	}
	overhead := p.contractOverhead()
	if p.PublishedDatagram <= 0 || overhead < 0 || p.PublishedDatagram <= overhead {
		return reject("policy_invalid", "published datagram leaves no payload")
	}
	if frame.Header.PublishedBudget != p.PublishedDatagram {
		return reject("budget_mismatch", fmt.Sprintf("got %d want %d", frame.Header.PublishedBudget, p.PublishedDatagram))
	}
	if len(frame.Payload)+overhead > p.PublishedDatagram {
		return reject("fragment_too_large", fmt.Sprintf("payload %d plus overhead %d exceeds %d", len(frame.Payload), overhead, p.PublishedDatagram))
	}
	if Digest(frame.Payload) != frame.Header.PayloadDigest {
		return reject("payload_digest_mismatch", "payload bytes do not match header digest")
	}
	if p.MaxEvidenceAge > 0 {
		now := time.Now().UTC()
		if p.Now != nil {
			now = p.Now().UTC()
		}
		if p.EvidenceUpdatedAt.IsZero() || now.Sub(p.EvidenceUpdatedAt) > p.MaxEvidenceAge {
			return reject("evidence_expired", "fragment budget evidence is stale")
		}
	}
	return FragmentVerdict{Accepted: true, Code: "accepted", PayloadBytes: len(frame.Payload)}
}

func VerifyCompleted(frames []Frame, data []byte) error {
	if len(frames) == 0 {
		return errors.New("completion requires frames")
	}
	first := frames[0].Header
	if len(data) != first.Total {
		return fmt.Errorf("completed length %d does not match declared %d", len(data), first.Total)
	}
	if Digest(data) != first.MessageDigest {
		return errors.New("completed message digest mismatch")
	}
	for i, frame := range frames {
		if frame.Header.MessageID != first.MessageID || frame.Header.MessageDigest != first.MessageDigest || frame.Header.Total != first.Total {
			return fmt.Errorf("frame %d belongs to another completion contract", i)
		}
	}
	return nil
}
