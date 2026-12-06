package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ReceiptKind string

const (
	ReceiptAck      ReceiptKind = "ack"
	ReceiptTooBig   ReceiptKind = "too_big"
	ReceiptRejected ReceiptKind = "rejected"
)

// ReceiptClaims is the canonical, signed receipt payload. KeyID and
// KeyGeneration identify the signing key generation; both are covered by the
// HMAC because canonicalReceipt marshals the whole struct.
type ReceiptClaims struct {
	Version       int         `json:"version"`
	KeyID         string      `json:"key_id"`
	KeyGeneration uint64      `json:"key_generation,omitempty"`
	Path          string      `json:"path"`
	Generation    uint64      `json:"generation"`
	Nonce         string      `json:"nonce"`
	DeclaredSize  int         `json:"declared_size"`
	ObservedMax   int         `json:"observed_max,omitempty"`
	Kind          ReceiptKind `json:"kind"`
	IssuedUnixNS  int64       `json:"issued_unix_ns"`
	Sequence      uint64      `json:"sequence"`
}

func (c ReceiptClaims) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported receipt version %d", c.Version)
	}
	if strings.TrimSpace(c.KeyID) == "" || strings.TrimSpace(c.Path) == "" || strings.TrimSpace(c.Nonce) == "" {
		return errors.New("key id, path and nonce are required")
	}
	if c.Generation == 0 || c.Sequence == 0 {
		return errors.New("generation and sequence must be positive")
	}
	if c.DeclaredSize <= 0 {
		return errors.New("declared size must be positive")
	}
	switch c.Kind {
	case ReceiptAck:
		if c.ObservedMax != 0 && c.ObservedMax < c.DeclaredSize {
			return errors.New("ack cannot report an observed maximum below declared size")
		}
	case ReceiptTooBig:
		if c.ObservedMax <= 0 || c.ObservedMax >= c.DeclaredSize {
			return errors.New("too_big must report a positive maximum below declared size")
		}
	case ReceiptRejected:
	default:
		return fmt.Errorf("unsupported receipt kind %q", c.Kind)
	}
	if c.IssuedUnixNS <= 0 {
		return errors.New("issued time is required")
	}
	return nil
}

type SignedReceipt struct {
	Claims    ReceiptClaims `json:"claims"`
	Signature string        `json:"signature"`
}

// VerifyOptions binds a receipt to the probe attempt that requested it.
type VerifyOptions struct {
	Now             time.Time
	MaxAge          time.Duration
	ExpectedPath    string
	ExpectedGen     uint64
	ExpectedNonce   string
	ExpectedSize    int
	MinimumSequence uint64
}

func canonicalReceipt(claims ReceiptClaims) ([]byte, error) {
	return json.Marshal(claims)
}

func EncodeReceipt(receipt SignedReceipt) ([]byte, error) {
	if err := receipt.Claims.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(receipt.Signature) == "" {
		return nil, errors.New("receipt signature is required")
	}
	return json.Marshal(receipt)
}

func DecodeReceipt(data []byte) (SignedReceipt, error) {
	var receipt SignedReceipt
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		return SignedReceipt{}, fmt.Errorf("decode receipt: %w", err)
	}
	if err := receipt.Claims.Validate(); err != nil {
		return SignedReceipt{}, err
	}
	if strings.TrimSpace(receipt.Signature) == "" {
		return SignedReceipt{}, errors.New("receipt signature is required")
	}
	return receipt, nil
}

// signMAC computes the raw URL-safe base64 HMAC-SHA256 signature over the
// canonical claims.
func signMAC(key []byte, claims ReceiptClaims) (string, error) {
	payload, err := canonicalReceipt(claims)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func verifyMAC(key []byte, claims ReceiptClaims, signature string) error {
	payload, err := canonicalReceipt(claims)
	if err != nil {
		return err
	}
	want, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("decode receipt signature: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	if !hmac.Equal(want, mac.Sum(nil)) {
		return errors.New("receipt signature mismatch")
	}
	return nil
}
