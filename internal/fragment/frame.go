package fragment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	FrameVersion        = 2
	LegacyFrameVersion  = 1
	defaultContractName = "byte-range-v2"
	maxHeaderBytes      = 64 * 1024
)

// Header is the versioned byte-range frame envelope. Version is the frame
// wire format version (1 = legacy, 2 = current). ContractVersion is the
// version of the packet-budget contract whose overhead arithmetic governed
// this frame; when absent (legacy encoded headers) it is resolved from
// Version/Contract via budget.ResolveFrameVersion.
type Header struct {
	Version         int    `json:"version"`
	Contract        string `json:"contract"`
	ContractVersion int    `json:"contract_version,omitempty"`
	MessageID       string `json:"message_id"`
	PathDigest      string `json:"path_digest"`
	Generation      uint64 `json:"generation"`
	Offset          int    `json:"offset"`
	End             int    `json:"end"`
	Total           int    `json:"total"`
	Index           int    `json:"index"`
	Count           int    `json:"count"`
	PayloadDigest   string `json:"payload_digest"`
	MessageDigest   string `json:"message_digest"`
	PublishedBudget int    `json:"published_budget"`
}

func (h Header) Validate() error {
	if h.Version != FrameVersion && h.Version != LegacyFrameVersion {
		return fmt.Errorf("unsupported frame version %d", h.Version)
	}
	if strings.TrimSpace(h.Contract) == "" || strings.TrimSpace(h.MessageID) == "" || strings.TrimSpace(h.PathDigest) == "" {
		return errors.New("contract, message id and path digest are required")
	}
	if h.Generation == 0 || h.Total < 0 || h.Offset < 0 || h.End < h.Offset || h.End > h.Total {
		return errors.New("invalid generation or byte range")
	}
	if h.Index < 0 || h.Count <= 0 || h.Index >= h.Count {
		return errors.New("invalid frame index or count")
	}
	if len(h.PayloadDigest) != sha256.Size*2 || len(h.MessageDigest) != sha256.Size*2 {
		return errors.New("frame digests must be sha256 hex")
	}
	if _, err := hex.DecodeString(h.PayloadDigest); err != nil {
		return errors.New("invalid payload digest")
	}
	if _, err := hex.DecodeString(h.MessageDigest); err != nil {
		return errors.New("invalid message digest")
	}
	if h.PublishedBudget <= 0 {
		return errors.New("published budget must be positive")
	}
	return nil
}

type Frame struct {
	Header  Header `json:"header"`
	Payload []byte `json:"payload"`
}

func (f Frame) ValidateShape() error {
	if err := f.Header.Validate(); err != nil {
		return err
	}
	if len(f.Payload) != f.Header.End-f.Header.Offset {
		return fmt.Errorf("payload length %d does not match range [%d,%d)", len(f.Payload), f.Header.Offset, f.Header.End)
	}
	return nil
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func Encode(frame Frame) ([]byte, error) {
	if err := frame.ValidateShape(); err != nil {
		return nil, err
	}
	header, err := json.Marshal(frame.Header)
	if err != nil {
		return nil, err
	}
	if len(header) > maxHeaderBytes {
		return nil, errors.New("frame header exceeds encoding limit")
	}
	buffer := bytes.NewBuffer(make([]byte, 0, 4+len(header)+len(frame.Payload)))
	if err := binary.Write(buffer, binary.BigEndian, uint32(len(header))); err != nil {
		return nil, err
	}
	buffer.Write(header)
	buffer.Write(frame.Payload)
	return buffer.Bytes(), nil
}

func Decode(data []byte) (Frame, error) {
	return DecodeReader(bytes.NewReader(data), int64(len(data)))
}

func DecodeReader(reader io.Reader, limit int64) (Frame, error) {
	if limit <= 4 || limit > 128*1024*1024 {
		return Frame{}, fmt.Errorf("invalid frame size limit %d", limit)
	}
	limited := &io.LimitedReader{R: reader, N: limit}
	var headerSize uint32
	if err := binary.Read(limited, binary.BigEndian, &headerSize); err != nil {
		return Frame{}, fmt.Errorf("read header length: %w", err)
	}
	if headerSize == 0 || headerSize > maxHeaderBytes || int64(headerSize) > limited.N {
		return Frame{}, fmt.Errorf("invalid header length %d", headerSize)
	}
	headerData := make([]byte, int(headerSize))
	if _, err := io.ReadFull(limited, headerData); err != nil {
		return Frame{}, fmt.Errorf("read header: %w", err)
	}
	var header Header
	dec := json.NewDecoder(bytes.NewReader(headerData))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&header); err != nil {
		return Frame{}, fmt.Errorf("decode header: %w", err)
	}
	if err := header.Validate(); err != nil {
		return Frame{}, err
	}
	payloadSize := header.End - header.Offset
	if int64(payloadSize) != limited.N {
		return Frame{}, fmt.Errorf("encoded payload length %d does not match header range length %d", limited.N, payloadSize)
	}
	payload := make([]byte, payloadSize)
	if _, err := io.ReadFull(limited, payload); err != nil {
		return Frame{}, fmt.Errorf("read payload: %w", err)
	}
	frame := Frame{Header: header, Payload: payload}
	if err := frame.ValidateShape(); err != nil {
		return Frame{}, err
	}
	return frame, nil
}
