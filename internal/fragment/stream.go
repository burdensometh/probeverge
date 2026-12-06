package fragment

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

type StreamOptions struct {
	MessageID  string
	Contract   string
	MaxBytes   int64
	MaxFrames  int
	BufferSize int
	TempDir    string
	// OnPrepared runs after the source has been fully read and the whole-message
	// digest is known, but before any frame is emitted. Returning an error
	// aborts the stream without delivering a partial message.
	OnPrepared func(StreamResult) error
}

type StreamResult struct {
	MessageID     string `json:"message_id"`
	MessageDigest string `json:"message_digest"`
	TotalBytes    int64  `json:"total_bytes"`
	FrameCount    int    `json:"frame_count"`
}

type FrameSink func(Frame) error

// SplitReader provides a bounded-memory fragmentation entry point. It first
// spools the source into an owner-only temporary file while computing the full
// digest, because every frame must carry that digest. The second pass emits one
// frame at a time to sink. No incomplete frame is emitted when the source read
// fails, and the spool is removed on every return path.
func SplitReader(ctx context.Context, reader io.Reader, budget Budget, options StreamOptions, sink FrameSink) (StreamResult, error) {
	if err := budget.Validate(); err != nil {
		return StreamResult{}, err
	}
	if reader == nil || sink == nil {
		return StreamResult{}, errors.New("stream reader and frame sink are required")
	}
	if options.MessageID == "" {
		id, err := NewMessageID()
		if err != nil {
			return StreamResult{}, err
		}
		options.MessageID = id
	}
	if options.Contract == "" {
		options.Contract = defaultContractName
	}
	if options.MaxBytes <= 0 {
		options.MaxBytes = 1 << 30
	}
	if options.BufferSize <= 0 {
		options.BufferSize = 64 * 1024
	}
	if options.BufferSize < 4096 {
		return StreamResult{}, errors.New("stream buffer must be at least 4096 bytes")
	}
	if err := os.MkdirAll(options.TempDir, 0o700); err != nil && options.TempDir != "" {
		return StreamResult{}, fmt.Errorf("create stream temp directory: %w", err)
	}
	spool, err := os.CreateTemp(options.TempDir, ".probeverge-message-*")
	if err != nil {
		return StreamResult{}, fmt.Errorf("create stream spool: %w", err)
	}
	spoolPath := spool.Name()
	defer os.Remove(spoolPath)
	if err := spool.Chmod(0o600); err != nil {
		spool.Close()
		return StreamResult{}, err
	}
	hash := sha256.New()
	buffer := make([]byte, options.BufferSize)
	var total int64
	for {
		select {
		case <-ctx.Done():
			spool.Close()
			return StreamResult{}, ctx.Err()
		default:
		}
		n, readErr := reader.Read(buffer)
		if n > 0 {
			total += int64(n)
			if total > options.MaxBytes {
				spool.Close()
				return StreamResult{}, fmt.Errorf("message exceeds stream limit %d", options.MaxBytes)
			}
			if _, err := spool.Write(buffer[:n]); err != nil {
				spool.Close()
				return StreamResult{}, fmt.Errorf("write stream spool: %w", err)
			}
			_, _ = hash.Write(buffer[:n])
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			spool.Close()
			return StreamResult{}, fmt.Errorf("read message stream: %w", readErr)
		}
		if n == 0 {
			spool.Close()
			return StreamResult{}, errors.New("message reader returned no data and no error")
		}
	}
	if err := spool.Sync(); err != nil {
		spool.Close()
		return StreamResult{}, err
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		spool.Close()
		return StreamResult{}, err
	}
	count := 1
	if total > 0 {
		count = int((total + int64(budget.PayloadCapacity) - 1) / int64(budget.PayloadCapacity))
	}
	if options.MaxFrames > 0 && count > options.MaxFrames {
		spool.Close()
		return StreamResult{}, fmt.Errorf("message would need %d frames, above stream limit %d", count, options.MaxFrames)
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	result := StreamResult{MessageID: options.MessageID, MessageDigest: digest, TotalBytes: total, FrameCount: count}
	if options.OnPrepared != nil {
		if err := options.OnPrepared(result); err != nil {
			spool.Close()
			return StreamResult{}, fmt.Errorf("stream preparation rejected: %w", err)
		}
	}
	readerBuffer := bufio.NewReaderSize(spool, options.BufferSize)
	for index, offset := 0, int64(0); index < count; index++ {
		select {
		case <-ctx.Done():
			spool.Close()
			return StreamResult{}, ctx.Err()
		default:
		}
		remaining := total - offset
		payloadSize := int64(budget.PayloadCapacity)
		if remaining < payloadSize {
			payloadSize = remaining
		}
		payload := make([]byte, int(payloadSize))
		if payloadSize > 0 {
			if _, err := io.ReadFull(readerBuffer, payload); err != nil {
				spool.Close()
				return StreamResult{}, fmt.Errorf("read stream spool frame %d: %w", index, err)
			}
		}
		frame := Frame{Header: Header{
			Version: FrameVersion, Contract: options.Contract, MessageID: options.MessageID,
			PathDigest: budget.Identity.Key.Digest(), Generation: budget.Identity.Generation,
			Offset: int(offset), End: int(offset + payloadSize), Total: int(total), Index: index, Count: count,
			PayloadDigest: Digest(payload), MessageDigest: digest, PublishedBudget: budget.PublishedDatagram,
		}, Payload: payload}
		if err := frame.ValidateShape(); err != nil {
			spool.Close()
			return StreamResult{}, err
		}
		if err := sink(frame); err != nil {
			spool.Close()
			return StreamResult{}, fmt.Errorf("frame sink rejected index %d: %w", index, err)
		}
		offset += payloadSize
	}
	if err := spool.Close(); err != nil {
		return StreamResult{}, err
	}
	return result, nil
}
