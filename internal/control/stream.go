package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"

	"probeverge/internal/assembly"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

// StreamRequest describes the contract a streamed message must follow. The
// identity selects the route generation; message_id resumes an accepted
// message; contract overrides the default frame contract for new messages.
type StreamRequest struct {
	Identity   pathspec.Identity `json:"identity"`
	MessageID  string            `json:"message_id,omitempty"`
	Contract   string            `json:"contract,omitempty"`
	TempDir    string            `json:"temp_dir,omitempty"`
	BufferSize int               `json:"buffer_size,omitempty"`
}

// StreamSummary is the whole-message digest derived before any frame is
// emitted. Every frame of the stream carries this digest and this budget.
type StreamSummary struct {
	MessageID        string            `json:"message_id"`
	Identity         pathspec.Identity `json:"identity"`
	Contract         string            `json:"contract"`
	MessageDigest    string            `json:"message_digest"`
	TotalBytes       int64             `json:"total_bytes"`
	FrameCount       int               `json:"frame_count"`
	PublishedBudget  int               `json:"published_budget"`
	ProtocolOverhead int               `json:"protocol_overhead"`
	PayloadCapacity  int               `json:"payload_capacity"`
}

const (
	StreamEventPrepared = "prepared"
	StreamEventFrame    = "frame"
	StreamEventReceipt  = "receipt"
	StreamEventComplete = "complete"
	StreamEventError    = "error"
)

// StreamEvent is the ordered NDJSON record emitted by the HTTP stream. The
// first event is always prepared and carries the whole-message summary.
type StreamEvent struct {
	Type            string            `json:"type"`
	Summary         *StreamSummary    `json:"summary,omitempty"`
	Frame           *fragment.Frame   `json:"frame,omitempty"`
	Receipt         *assembly.Receipt `json:"receipt,omitempty"`
	CompletedDigest string            `json:"completed_digest,omitempty"`
	ByteEqual       bool              `json:"byte_equal,omitempty"`
	Error           string            `json:"error,omitempty"`
}

func (s *Service) streamBudget(request StreamRequest) (fragment.Budget, string, error) {
	if err := request.Identity.Validate(); err != nil {
		return fragment.Budget{}, "", err
	}
	budget, err := s.fragmentBudget(request.Identity, request.MessageID)
	if err != nil {
		return fragment.Budget{}, "", err
	}
	contract := request.Contract
	if contract == "" {
		contract = "byte-range-v2"
	}
	return budget, contract, nil
}

// StreamFragments is the streaming send entry point. It first spools the
// source and derives the whole-message digest, reports the prepared summary,
// then emits exactly one frame at a time. The sink runs synchronously in the
// producer goroutine, so a slow downstream applies backpressure instead of
// growing an in-memory frame queue. Cancelling ctx stops frame production and
// removes the temporary spool before the method returns.
func (s *Service) StreamFragments(ctx context.Context, request StreamRequest, reader io.Reader, emit func(StreamEvent) error) (StreamSummary, error) {
	return s.stream(ctx, request, reader, emit, nil)
}

// StreamDeliver streams the source into the production assembly path. Each
// accepted frame yields a receipt; rejected frames stop the stream so that no
// further fragments are produced from a contract the receiver already refused.
// errStreamDone tells the splitter that the receiver already holds the whole
// message, so no further frames should be produced.
var errStreamDone = errors.New("stream already complete")

func (s *Service) StreamDeliver(ctx context.Context, request StreamRequest, reader io.Reader, emit func(StreamEvent) error) (StreamSummary, error) {
	var summary StreamSummary
	completedReported := false
	// The prepared event is the first record in the stream; capture its summary
	// so the completion record can compare against the same whole-message digest.
	send := func(event StreamEvent) error {
		if event.Type == StreamEventPrepared && event.Summary != nil {
			summary = *event.Summary
		}
		if emit == nil {
			return nil
		}
		return emit(event)
	}
	deliver := func(frame fragment.Frame) error {
		receipt, err := s.assembly.Accept(frame, request.Identity)
		if err != nil {
			return err
		}
		if err := send(StreamEvent{Type: StreamEventReceipt, Receipt: &receipt}); err != nil {
			return err
		}
		if receipt.State == assembly.StateRejected {
			return fmt.Errorf("receiver rejected frame [%d,%d): %s", frame.Header.Offset, frame.Header.End, receipt.Code)
		}
		if receipt.State == assembly.StateComplete {
			if completedReported {
				return errStreamDone
			}
			completedReported = true
			if emit == nil {
				return errStreamDone
			}
			completed, ok := s.assembly.Data(frame.Header.MessageID)
			if !ok {
				return errors.New("receiver reported completion without bytes")
			}
			if err := send(StreamEvent{
				Type: StreamEventComplete, Summary: &summary,
				CompletedDigest: fragment.Digest(completed),
				ByteEqual:       fragment.Digest(completed) == summary.MessageDigest && int64(len(completed)) == summary.TotalBytes,
			}); err != nil {
				return err
			}
			return errStreamDone
		}
		return nil
	}
	_, err := s.stream(ctx, request, reader, send, deliver)
	if errors.Is(err, errStreamDone) {
		return summary, nil
	}
	return summary, err
}

func (s *Service) stream(ctx context.Context, request StreamRequest, reader io.Reader, emit func(StreamEvent) error, sink fragment.FrameSink) (StreamSummary, error) {
	if reader == nil {
		return StreamSummary{}, errors.New("stream reader is required")
	}
	budget, contract, err := s.streamBudget(request)
	if err != nil {
		return StreamSummary{}, err
	}
	limits := s.limits
	options := fragment.StreamOptions{
		MessageID: request.MessageID, Contract: contract, TempDir: request.TempDir, BufferSize: request.BufferSize,
		MaxBytes: int64(limits.MaxMessageBytes), MaxFrames: limits.MaxFramesPerMsg,
	}
	if limits.MaxMessageBytes <= 0 {
		options.MaxBytes = math.MaxInt64
	}
	var summary StreamSummary
	options.OnPrepared = func(result fragment.StreamResult) error {
		summary = StreamSummary{
			MessageID: result.MessageID, Identity: budget.Identity, Contract: contract,
			MessageDigest: result.MessageDigest, TotalBytes: result.TotalBytes, FrameCount: result.FrameCount,
			PublishedBudget: budget.PublishedDatagram, ProtocolOverhead: budget.ProtocolOverhead,
			PayloadCapacity: budget.PayloadCapacity,
		}
		if emit == nil {
			return nil
		}
		return emit(StreamEvent{Type: StreamEventPrepared, Summary: &summary})
	}
	produce := func(frame fragment.Frame) error {
		if emit != nil {
			if err := emit(StreamEvent{Type: StreamEventFrame, Frame: &frame}); err != nil {
				return err
			}
		}
		if sink != nil {
			return sink(frame)
		}
		return nil
	}
	if _, err := fragment.SplitReader(ctx, reader, budget, options, produce); err != nil {
		return StreamSummary{}, err
	}
	return summary, nil
}

// ValidateStream reports whether a stream could start without invoking the
// source. It lets the HTTP layer reject an unknown route or malformed identity
// with a normal JSON error instead of a 200 response that only carries a
// streamed error event.
func (s *Service) ValidateStream(request StreamRequest) error {
	_, _, err := s.streamBudget(request)
	return err
}

// StreamLimit reports the largest source the streaming assembly path accepts.
func (s *Service) StreamLimit() int64 {
	if s.limits.MaxMessageBytes > 0 {
		return int64(s.limits.MaxMessageBytes)
	}
	return 0
}
