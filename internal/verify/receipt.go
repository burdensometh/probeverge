package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type ReceiptKind string

const (
	ReceiptAck      ReceiptKind = "ack"
	ReceiptTooBig   ReceiptKind = "too_big"
	ReceiptRejected ReceiptKind = "rejected"
)

type ReceiptClaims struct {
	Version      int         `json:"version"`
	KeyID        string      `json:"key_id"`
	Path         string      `json:"path"`
	Generation   uint64      `json:"generation"`
	Nonce        string      `json:"nonce"`
	DeclaredSize int         `json:"declared_size"`
	ObservedMax  int         `json:"observed_max,omitempty"`
	Kind         ReceiptKind `json:"kind"`
	IssuedUnixNS int64       `json:"issued_unix_ns"`
	Sequence     uint64      `json:"sequence"`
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

type Keyring struct {
	mu      sync.RWMutex
	keys    map[string][]byte
	active  string
	retired map[string]time.Time
}

func NewKeyring(active string, key []byte) (*Keyring, error) {
	k := &Keyring{keys: make(map[string][]byte), retired: make(map[string]time.Time)}
	if err := k.Add(active, key, true); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *Keyring) Add(id string, key []byte, makeActive bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("key id is required")
	}
	if len(key) < 16 {
		return errors.New("receipt key must contain at least 16 bytes")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	copyKey := append([]byte(nil), key...)
	if existing, ok := k.keys[id]; ok && !hmac.Equal(existing, copyKey) {
		return fmt.Errorf("key id %q already has different material", id)
	}
	k.keys[id] = copyKey
	delete(k.retired, id)
	if makeActive || k.active == "" {
		k.active = id
	}
	return nil
}

func (k *Keyring) Retire(id string, after time.Time) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.keys[id]; !ok {
		return fmt.Errorf("cannot retire unknown key %q", id)
	}
	if id == k.active {
		return errors.New("cannot retire the active key")
	}
	k.retired[id] = after.UTC()
	return nil
}

func (k *Keyring) ActiveID() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.active
}

// KeyStatus reports whether id is known to the keyring and whether it has
// been retired. Recovery uses it to judge whether receipts signed under a
// recorded key generation remain trustworthy.
func (k *Keyring) KeyStatus(id string) (known bool, retired bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	_, known = k.keys[id]
	_, retired = k.retired[id]
	return known, retired
}

func (k *Keyring) IDs() []string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	ids := make([]string, 0, len(k.keys))
	for id := range k.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (k *Keyring) Sign(claims ReceiptClaims) (SignedReceipt, error) {
	k.mu.RLock()
	id := k.active
	key := append([]byte(nil), k.keys[id]...)
	k.mu.RUnlock()
	claims.KeyID = id
	if err := claims.Validate(); err != nil {
		return SignedReceipt{}, err
	}
	payload, err := canonicalReceipt(claims)
	if err != nil {
		return SignedReceipt{}, err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return SignedReceipt{Claims: claims, Signature: base64.RawURLEncoding.EncodeToString(mac.Sum(nil))}, nil
}

type VerifyOptions struct {
	Now             time.Time
	MaxAge          time.Duration
	ExpectedPath    string
	ExpectedGen     uint64
	ExpectedNonce   string
	ExpectedSize    int
	MinimumSequence uint64
}

func (k *Keyring) Verify(receipt SignedReceipt, opts VerifyOptions) error {
	if err := receipt.Claims.Validate(); err != nil {
		return err
	}
	k.mu.RLock()
	key, ok := k.keys[receipt.Claims.KeyID]
	key = append([]byte(nil), key...)
	retiredAt, retired := k.retired[receipt.Claims.KeyID]
	k.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown receipt key %q", receipt.Claims.KeyID)
	}
	issued := time.Unix(0, receipt.Claims.IssuedUnixNS).UTC()
	if retired && !issued.Before(retiredAt) {
		return fmt.Errorf("receipt key %q was retired at %s", receipt.Claims.KeyID, retiredAt.Format(time.RFC3339Nano))
	}
	payload, err := canonicalReceipt(receipt.Claims)
	if err != nil {
		return err
	}
	want, err := base64.RawURLEncoding.DecodeString(receipt.Signature)
	if err != nil {
		return fmt.Errorf("decode receipt signature: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	if !hmac.Equal(want, mac.Sum(nil)) {
		return errors.New("receipt signature mismatch")
	}
	if opts.ExpectedPath != "" && receipt.Claims.Path != opts.ExpectedPath {
		return fmt.Errorf("receipt path mismatch: got %q want %q", receipt.Claims.Path, opts.ExpectedPath)
	}
	if opts.ExpectedGen != 0 && receipt.Claims.Generation != opts.ExpectedGen {
		return fmt.Errorf("receipt generation mismatch: got %d want %d", receipt.Claims.Generation, opts.ExpectedGen)
	}
	if opts.ExpectedNonce != "" && receipt.Claims.Nonce != opts.ExpectedNonce {
		return fmt.Errorf("receipt nonce mismatch: got %q want %q", receipt.Claims.Nonce, opts.ExpectedNonce)
	}
	if opts.ExpectedSize != 0 && receipt.Claims.DeclaredSize != opts.ExpectedSize {
		return fmt.Errorf("receipt size mismatch: got %d want %d", receipt.Claims.DeclaredSize, opts.ExpectedSize)
	}
	if opts.MinimumSequence != 0 && receipt.Claims.Sequence < opts.MinimumSequence {
		return fmt.Errorf("receipt sequence %d precedes minimum %d", receipt.Claims.Sequence, opts.MinimumSequence)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if issued.After(now.Add(time.Second)) {
		return errors.New("receipt issued in the future")
	}
	if opts.MaxAge > 0 && now.Sub(issued) > opts.MaxAge {
		return fmt.Errorf("receipt is older than %s", opts.MaxAge)
	}
	return nil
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
