package fragment

import (
	"errors"
	"fmt"
	"time"

	pathspec "probeverge/internal/path"
)

type FragmentPolicy struct {
	Identity          pathspec.Identity
	PublishedDatagram int
	// CurrentPublished is the datagram value the route publishes right now.
	// It is zero when the caller does not distinguish new messages from a
	// resumed message contract. New messages must carry the current value; an
	// already accepted message keeps the budget it started with.
	CurrentPublished  int
	ProtocolOverhead  int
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
	return p.verify(frame, true)
}

// VerifyResumed checks a frame that belongs to a message already accepted
// under this policy's budget. The message keeps the published value it
// started with, so a later publication must not be imposed on it; the frame
// still has to satisfy the path, contract, size and evidence checks.
func (p FragmentPolicy) VerifyResumed(frame Frame) FragmentVerdict {
	return p.verify(frame, false)
}

func (p FragmentPolicy) verify(frame Frame, requireCurrent bool) FragmentVerdict {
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
	if frame.Header.PathDigest != p.Identity.Key.Digest() {
		return reject("path_mismatch", "fragment belongs to another path")
	}
	if frame.Header.Generation != p.Identity.Generation {
		return reject("generation_mismatch", fmt.Sprintf("got %d want %d", frame.Header.Generation, p.Identity.Generation))
	}
	if p.PublishedDatagram <= 0 || p.ProtocolOverhead < 0 || p.PublishedDatagram <= p.ProtocolOverhead {
		return reject("policy_invalid", "published datagram leaves no payload")
	}
	if frame.Header.PublishedBudget != p.PublishedDatagram {
		return reject("budget_mismatch", fmt.Sprintf("got %d want %d", frame.Header.PublishedBudget, p.PublishedDatagram))
	}
	if requireCurrent && p.CurrentPublished > 0 && frame.Header.PublishedBudget != p.CurrentPublished {
		return reject("budget_mismatch", fmt.Sprintf("got %d want current %d", frame.Header.PublishedBudget, p.CurrentPublished))
	}
	if len(frame.Payload)+p.ProtocolOverhead > p.PublishedDatagram {
		return reject("fragment_too_large", fmt.Sprintf("payload %d plus overhead %d exceeds %d", len(frame.Payload), p.ProtocolOverhead, p.PublishedDatagram))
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
