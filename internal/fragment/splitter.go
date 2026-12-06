package fragment

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
)

type Budget struct {
	Identity          pathspec.Identity `json:"identity"`
	PublishedDatagram int               `json:"published_datagram"`
	ProtocolOverhead  int               `json:"protocol_overhead"`
	PayloadCapacity   int               `json:"payload_capacity"`
	EvidenceUpdatedAt time.Time         `json:"evidence_updated_at"`
}

func NewBudget(def pathspec.Definition, record cache.Record) (Budget, error) {
	if err := def.Validate(); err != nil {
		return Budget{}, err
	}
	if err := record.Validate(); err != nil {
		return Budget{}, err
	}
	if def.Identity().Canonical() != record.Identity.Canonical() {
		return Budget{}, errors.New("path definition and evidence record identify different generations")
	}
	if record.PublishedDatagram <= 0 || record.PublishedDatagram > record.ProvenSafe {
		return Budget{}, errors.New("record has no valid published datagram")
	}
	return budgetForDefinition(def, record.PublishedDatagram, record.UpdatedAt)
}

// ResumeBudget reconstructs the budget of a message that was already accepted
// under publishedDatagram. It deliberately does not consult a newer publication:
// fragments of a resumed message keep the contract they started with.
func ResumeBudget(def pathspec.Definition, publishedDatagram int, evidenceUpdatedAt time.Time) (Budget, error) {
	if publishedDatagram <= 0 {
		return Budget{}, errors.New("resumed budget requires a positive published datagram")
	}
	return budgetForDefinition(def, publishedDatagram, evidenceUpdatedAt)
}

func budgetForDefinition(def pathspec.Definition, publishedDatagram int, evidenceUpdatedAt time.Time) (Budget, error) {
	if err := def.Validate(); err != nil {
		return Budget{}, err
	}
	capacity := publishedDatagram - def.PacketOverhead()
	if capacity <= 0 {
		return Budget{}, fmt.Errorf("published datagram %d leaves no payload after overhead %d", publishedDatagram, def.PacketOverhead())
	}
	return Budget{Identity: def.Identity(), PublishedDatagram: publishedDatagram, ProtocolOverhead: def.PacketOverhead(), PayloadCapacity: capacity, EvidenceUpdatedAt: evidenceUpdatedAt}, nil
}

func (b Budget) Validate() error {
	if err := b.Identity.Validate(); err != nil {
		return err
	}
	if b.PublishedDatagram <= 0 || b.ProtocolOverhead < 0 || b.PayloadCapacity <= 0 {
		return errors.New("invalid fragmentation budget")
	}
	if b.PayloadCapacity+b.ProtocolOverhead != b.PublishedDatagram {
		return errors.New("fragmentation budget arithmetic mismatch")
	}
	return nil
}

type SplitOptions struct {
	MessageID string
	Contract  string
}

func NewMessageID() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}

func Split(data []byte, budget Budget, options SplitOptions) ([]Frame, error) {
	if err := budget.Validate(); err != nil {
		return nil, err
	}
	if options.MessageID == "" {
		id, err := NewMessageID()
		if err != nil {
			return nil, err
		}
		options.MessageID = id
	}
	if options.Contract == "" {
		options.Contract = defaultContractName
	}
	if len(data) > math.MaxInt32 {
		return nil, errors.New("message exceeds supported size")
	}
	count := 1
	if len(data) > 0 {
		count = (len(data) + budget.PayloadCapacity - 1) / budget.PayloadCapacity
	}
	messageDigest := Digest(data)
	frames := make([]Frame, 0, count)
	for index, offset := 0, 0; index < count; index++ {
		end := offset + budget.PayloadCapacity
		if end > len(data) {
			end = len(data)
		}
		payload := append([]byte(nil), data[offset:end]...)
		header := Header{
			Version: FrameVersion, Contract: options.Contract, MessageID: options.MessageID,
			PathDigest: budget.Identity.Key.Digest(), Generation: budget.Identity.Generation,
			Offset: offset, End: end, Total: len(data), Index: index, Count: count,
			PayloadDigest: Digest(payload), MessageDigest: messageDigest,
			PublishedBudget: budget.PublishedDatagram,
		}
		frame := Frame{Header: header, Payload: payload}
		if err := frame.ValidateShape(); err != nil {
			return nil, err
		}
		frames = append(frames, frame)
		offset = end
	}
	return frames, nil
}

type Manifest struct {
	MessageID       string            `json:"message_id"`
	MessageDigest   string            `json:"message_digest"`
	Total           int               `json:"total"`
	Path            pathspec.Identity `json:"path"`
	PublishedBudget int               `json:"published_budget"`
	Ranges          [][2]int          `json:"ranges"`
}

func BuildManifest(frames []Frame, identity pathspec.Identity) (Manifest, error) {
	if len(frames) == 0 {
		return Manifest{}, errors.New("at least one frame is required")
	}
	ordered := append([]Frame(nil), frames...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Header.Offset < ordered[j].Header.Offset })
	first := ordered[0].Header
	manifest := Manifest{MessageID: first.MessageID, MessageDigest: first.MessageDigest, Total: first.Total, Path: identity, PublishedBudget: first.PublishedBudget}
	cursor := 0
	for i, frame := range ordered {
		if err := frame.ValidateShape(); err != nil {
			return Manifest{}, fmt.Errorf("frame %d: %w", i, err)
		}
		h := frame.Header
		if h.MessageID != first.MessageID || h.MessageDigest != first.MessageDigest || h.Total != first.Total || h.PathDigest != first.PathDigest || h.Generation != first.Generation || h.PublishedBudget != first.PublishedBudget {
			return Manifest{}, errors.New("frames do not share one message contract")
		}
		if h.Offset != cursor {
			return Manifest{}, fmt.Errorf("frame coverage gap or overlap at %d", cursor)
		}
		manifest.Ranges = append(manifest.Ranges, [2]int{h.Offset, h.End})
		cursor = h.End
	}
	if cursor != first.Total {
		return Manifest{}, fmt.Errorf("frame coverage ends at %d, expected %d", cursor, first.Total)
	}
	if first.PathDigest != identity.Key.Digest() || first.Generation != identity.Generation {
		return Manifest{}, errors.New("manifest identity does not match frames")
	}
	return manifest, nil
}

func JoinReference(frames []Frame) ([]byte, error) {
	if len(frames) == 0 {
		return nil, errors.New("at least one frame is required")
	}
	ordered := append([]Frame(nil), frames...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Header.Offset < ordered[j].Header.Offset })
	first := ordered[0].Header
	result := make([]byte, 0, first.Total)
	cursor := 0
	for _, frame := range ordered {
		if err := frame.ValidateShape(); err != nil {
			return nil, err
		}
		if frame.Header.MessageID != first.MessageID || frame.Header.Offset != cursor {
			return nil, errors.New("reference join requires exact ordered coverage of one message")
		}
		if Digest(frame.Payload) != frame.Header.PayloadDigest {
			return nil, errors.New("payload digest mismatch")
		}
		result = append(result, frame.Payload...)
		cursor = frame.Header.End
	}
	if cursor != first.Total || Digest(result) != first.MessageDigest {
		return nil, errors.New("joined message does not match declared total or digest")
	}
	return result, nil
}
