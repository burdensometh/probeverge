package verify

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Stable audit vocabulary for receipt adjudication. The same codes are emitted
// by VerifyDetailed and recorded in the keyring audit trail so callers can
// report exactly which key generation accepted a receipt and why.
const (
	CodeAcceptedActive    = "accepted_active_key"
	CodeAcceptedGrace     = "accepted_grace_key"
	CodeRejectedClaims    = "rejected_invalid_claims"
	CodeRejectedUnknown   = "rejected_unknown_key"
	CodeRejectedGrace     = "rejected_grace_expired"
	CodeRejectedRetired   = "rejected_key_retired"
	CodeRejectedSignature = "rejected_signature"
	CodeRejectedPath      = "rejected_path_mismatch"
	CodeRejectedGen       = "rejected_generation_mismatch"
	CodeRejectedNonce     = "rejected_nonce_mismatch"
	CodeRejectedSize      = "rejected_size_mismatch"
	CodeRejectedSeq       = "rejected_sequence"
	CodeRejectedFuture    = "rejected_issued_in_future"
	CodeRejectedAge       = "rejected_receipt_too_old"
)

// KeyStatus is the lifecycle state of one key generation.
type KeyStatus string

const (
	KeyStatusActive  KeyStatus = "active"
	KeyStatusGrace   KeyStatus = "grace"
	KeyStatusExpired KeyStatus = "expired"
	KeyStatusRetired KeyStatus = "retired"
)

const defaultCheckCap = 256

// KeyInfo is a point-in-time view of one key generation. Material is never
// included unless the caller explicitly asks for it.
type KeyInfo struct {
	ID             string        `json:"key_id"`
	Generation     uint64        `json:"key_generation"`
	Status         KeyStatus     `json:"status"`
	CreatedAt      time.Time     `json:"created_at"`
	RotatedAt      time.Time     `json:"rotated_at,omitempty"`
	GraceUntil     time.Time     `json:"grace_until,omitempty"`
	GraceRemaining time.Duration `json:"grace_remaining,omitempty"`
	HasMaterial    bool          `json:"has_material"`
	KeyHex         string        `json:"key_hex,omitempty"`
}

// ReceiptCheck is one adjudication record for the audit trail.
type ReceiptCheck struct {
	At            time.Time   `json:"at"`
	KeyID         string      `json:"key_id"`
	KeyGeneration uint64      `json:"key_generation"`
	Accepted      bool        `json:"accepted"`
	Code          string      `json:"reason_code"`
	Reason        string      `json:"reason"`
	ReceiptKind   ReceiptKind `json:"receipt_kind,omitempty"`
	ReceiptSeq    uint64      `json:"receipt_sequence,omitempty"`
	Nonce         string      `json:"nonce,omitempty"`
	Detail        string      `json:"detail,omitempty"`
}

// Verdict is the structured result of verifying one receipt. On rejection the
// returned error carries the human-readable detail; the Verdict carries the
// stable reason code and the key generation that was attempted.
type Verdict struct {
	Accepted      bool      `json:"accepted"`
	Code          string    `json:"reason_code"`
	Reason        string    `json:"reason"`
	KeyID         string    `json:"key_id"`
	KeyGeneration uint64    `json:"key_generation"`
	CheckedAt     time.Time `json:"checked_at"`
	GraceUntil    time.Time `json:"grace_until,omitempty"`
}

// RotationRecord is the immutable history entry for one online rotation.
type RotationRecord struct {
	RotationID         uint64        `json:"rotation_id"`
	At                 time.Time     `json:"at"`
	PreviousKeyID      string        `json:"previous_key_id"`
	PreviousGeneration uint64        `json:"previous_key_generation"`
	NewKeyID           string        `json:"new_key_id"`
	NewGeneration      uint64        `json:"new_key_generation"`
	Grace              time.Duration `json:"grace"`
	GraceUntil         time.Time     `json:"grace_until,omitempty"`
	Reason             string        `json:"reason,omitempty"`
}

// KeyringView is the serializable state exposed by GET /v1/keys and the audit
// report.
type KeyringView struct {
	At               time.Time        `json:"at"`
	ActiveKeyID      string           `json:"active_key_id"`
	ActiveGeneration uint64           `json:"active_key_generation"`
	StatePath        string           `json:"state_path,omitempty"`
	Keys             []KeyInfo        `json:"keys"`
	Rotations        []RotationRecord `json:"rotations,omitempty"`
	RecentChecks     []ReceiptCheck   `json:"recent_checks,omitempty"`
}

type keyEntry struct {
	id         string
	generation uint64
	material   []byte
	createdAt  time.Time
	rotatedAt  time.Time
	graceUntil time.Time
}

// Keyring holds all receipt key generations, the single active signing key and
// the per-generation grace deadlines used by verification. All exported methods
// are safe for concurrent use.
type Keyring struct {
	mu        sync.RWMutex
	now       func() time.Time
	statePath string

	keys           map[string]*keyEntry
	active         string
	nextGeneration uint64

	// retired preserves the original explicit-retirement semantics: a receipt
	// whose issued timestamp is not before the cutoff is rejected. Rotation
	// grace deadlines live on the superseded key entries and are enforced
	// against the verification clock.
	retired map[string]time.Time

	rotations []RotationRecord
	checks    []ReceiptCheck
	checkCap  int
}

// NewKeyring creates a keyring with one active key generation numbered 1.
func NewKeyring(active string, key []byte) (*Keyring, error) {
	return NewKeyringWithClock(active, key, nil)
}

// NewKeyringWithClock is NewKeyring with an injectable clock (used by tests
// and by services that already own a clock).
func NewKeyringWithClock(active string, key []byte, now func() time.Time) (*Keyring, error) {
	if now == nil {
		now = time.Now
	}
	k := &Keyring{
		now:      now,
		keys:     make(map[string]*keyEntry),
		retired:  make(map[string]time.Time),
		checkCap: defaultCheckCap,
	}
	if err := k.Add(active, key, true); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *Keyring) clock() time.Time {
	if k.now == nil {
		return time.Now().UTC()
	}
	return k.now().UTC()
}

// Add registers a key generation. Adding an id that already exists with the
// same material is idempotent; the same id with different material is an
// error. When makeActive is true the key becomes the active signing key;
// unlike Rotate it does not install a grace window for the previous active
// key (use Rotate for the online rotation flow).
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
	if existing, ok := k.keys[id]; ok {
		if !hmac.Equal(existing.material, copyKey) {
			return fmt.Errorf("key id %q already has different material", id)
		}
		delete(k.retired, id)
		if makeActive || k.active == "" {
			k.active = id
		}
		return k.saveStateLocked()
	}
	generation := k.nextGeneration + 1
	entry := &keyEntry{id: id, generation: generation, material: copyKey, createdAt: k.clock()}
	k.keys[id] = entry
	k.nextGeneration = generation
	delete(k.retired, id)
	if makeActive || k.active == "" {
		k.active = id
	}
	return k.saveStateLocked()
}

// Retire marks a non-active key with an explicit issue-time cutoff. Receipts
// claiming issuance at or after after are rejected. This is the legacy
// retirement primitive; online rotation with a grace window uses Rotate.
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
	return k.saveStateLocked()
}

// ActiveID returns the id of the current signing key generation.
func (k *Keyring) ActiveID() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.active
}

// ActiveGeneration returns the monotonic generation number of the active key.
func (k *Keyring) ActiveGeneration() uint64 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if entry, ok := k.keys[k.active]; ok {
		return entry.generation
	}
	return 0
}

// IDs returns all known key ids sorted lexicographically.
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

// Sign signs claims with the active key generation and stamps its id and
// generation into the claims before computing the MAC.
func (k *Keyring) Sign(claims ReceiptClaims) (SignedReceipt, error) {
	return k.signWith(k.ActiveID(), claims)
}

// SignWithKey signs claims with a specific registered key generation. The
// loopback router uses this when a probe datagram names the key generation
// that was active when the probe was issued, so a probe in flight across a
// rotation keeps being answered by its original key.
func (k *Keyring) SignWithKey(id string, claims ReceiptClaims) (SignedReceipt, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return SignedReceipt{}, errors.New("key id is required")
	}
	return k.signWith(id, claims)
}

func (k *Keyring) signWith(id string, claims ReceiptClaims) (SignedReceipt, error) {
	k.mu.RLock()
	entry, ok := k.keys[id]
	key := append([]byte(nil), entry.material...)
	generation := entry.generation
	k.mu.RUnlock()
	if !ok {
		return SignedReceipt{}, fmt.Errorf("unknown receipt key %q", id)
	}
	claims.KeyID = id
	claims.KeyGeneration = generation
	if err := claims.Validate(); err != nil {
		return SignedReceipt{}, err
	}
	signature, err := signMAC(key, claims)
	if err != nil {
		return SignedReceipt{}, err
	}
	return SignedReceipt{Claims: claims, Signature: signature}, nil
}

// Verify validates a receipt exactly like VerifyDetailed but returns only the
// rejection error (nil when accepted). It is the backward-compatible entry
// point used by the probe engine and the native tests.
func (k *Keyring) Verify(receipt SignedReceipt, opts VerifyOptions) error {
	_, err := k.VerifyDetailed(receipt, opts)
	return err
}

// VerifyResult is the structured adjudication result; it is an alias for
// Verdict so callers can use either vocabulary.
type VerifyResult = Verdict

// VerifyReceipt is an alias for VerifyDetailed returning the structured
// result and rejection error.
func (k *Keyring) VerifyReceipt(receipt SignedReceipt, opts VerifyOptions) (VerifyResult, error) {
	return k.VerifyDetailed(receipt, opts)
}

// VerifyDetailed adjudicates a receipt and returns the structured verdict
// (including the key generation and stable acceptance reason) together with
// the rejection error. Every adjudication is appended to the audit trail.
func (k *Keyring) VerifyDetailed(receipt SignedReceipt, opts VerifyOptions) (Verdict, error) {
	now := opts.Now
	if now.IsZero() {
		now = k.clock()
	}
	now = now.UTC()
	verdict := Verdict{CheckedAt: now, KeyID: receipt.Claims.KeyID, KeyGeneration: receipt.Claims.KeyGeneration}

	finish := func(code string, accepted bool, reason string, err error) (Verdict, error) {
		verdict.Accepted = accepted
		verdict.Code = code
		verdict.Reason = reason
		k.recordCheck(receipt, verdict, err)
		return verdict, err
	}

	if err := receipt.Claims.Validate(); err != nil {
		return finish(CodeRejectedClaims, false, "receipt claims failed validation", err)
	}

	k.mu.RLock()
	entry, known := k.keys[receipt.Claims.KeyID]
	var material []byte
	var graceUntil time.Time
	active := false
	if known {
		material = append([]byte(nil), entry.material...)
		verdict.KeyGeneration = entry.generation
		graceUntil = entry.graceUntil
		active = entry.id == k.active
	}
	cutoff, hasCutoff := k.retired[receipt.Claims.KeyID]
	k.mu.RUnlock()

	if !known {
		err := fmt.Errorf("unknown receipt key %q", receipt.Claims.KeyID)
		return finish(CodeRejectedUnknown, false, "receipt names a key generation the keyring does not hold", err)
	}

	issued := time.Unix(0, receipt.Claims.IssuedUnixNS).UTC()

	// Legacy explicit retirement cutoff: issue-time bound.
	if hasCutoff && !issued.Before(cutoff.UTC()) {
		verdict.GraceUntil = cutoff.UTC()
		err := fmt.Errorf("receipt key %q was retired at %s", receipt.Claims.KeyID, cutoff.UTC().Format(time.RFC3339Nano))
		return finish(CodeRejectedRetired, false, "receipt was issued at or after the key retirement cutoff", err)
	}

	// Rotation grace: a superseded generation stays accepted until its
	// immutable grace deadline, judged at verification time. This is the
	// window that covers probes already in flight when the rotation happened.
	if !active && !graceUntil.IsZero() && !now.Before(graceUntil) {
		verdict.GraceUntil = graceUntil
		err := fmt.Errorf("receipt key generation %d (%q) grace deadline %s has passed",
			entry.generation, receipt.Claims.KeyID, graceUntil.Format(time.RFC3339Nano))
		return finish(CodeRejectedGrace, false, "old key generation is past its grace deadline and is no longer accepted", err)
	}

	if err := verifyMAC(material, receipt.Claims, receipt.Signature); err != nil {
		return finish(CodeRejectedSignature, false, "HMAC signature does not match the key generation", err)
	}

	if opts.ExpectedPath != "" && receipt.Claims.Path != opts.ExpectedPath {
		err := fmt.Errorf("receipt path mismatch: got %q want %q", receipt.Claims.Path, opts.ExpectedPath)
		return finish(CodeRejectedPath, false, "receipt path does not match the probe path", err)
	}
	if opts.ExpectedGen != 0 && receipt.Claims.Generation != opts.ExpectedGen {
		err := fmt.Errorf("receipt generation mismatch: got %d want %d", receipt.Claims.Generation, opts.ExpectedGen)
		return finish(CodeRejectedGen, false, "receipt route generation does not match the active route generation", err)
	}
	if opts.ExpectedNonce != "" && receipt.Claims.Nonce != opts.ExpectedNonce {
		err := fmt.Errorf("receipt nonce mismatch: got %q want %q", receipt.Claims.Nonce, opts.ExpectedNonce)
		return finish(CodeRejectedNonce, false, "receipt nonce does not match the outstanding probe", err)
	}
	if opts.ExpectedSize != 0 && receipt.Claims.DeclaredSize != opts.ExpectedSize {
		err := fmt.Errorf("receipt size mismatch: got %d want %d", receipt.Claims.DeclaredSize, opts.ExpectedSize)
		return finish(CodeRejectedSize, false, "receipt declared size does not match the probed datagram", err)
	}
	if opts.MinimumSequence != 0 && receipt.Claims.Sequence < opts.MinimumSequence {
		err := fmt.Errorf("receipt sequence %d precedes minimum %d", receipt.Claims.Sequence, opts.MinimumSequence)
		return finish(CodeRejectedSeq, false, "receipt sequence is not after the trusted watermark", err)
	}
	if issued.After(now.Add(time.Second)) {
		err := errors.New("receipt issued in the future")
		return finish(CodeRejectedFuture, false, "receipt issue timestamp is in the future", err)
	}
	if opts.MaxAge > 0 && now.Sub(issued) > opts.MaxAge {
		err := fmt.Errorf("receipt is older than %s", opts.MaxAge)
		return finish(CodeRejectedAge, false, "receipt exceeds the maximum accepted age", err)
	}

	if active {
		verdict.Code = CodeAcceptedActive
		verdict.Reason = fmt.Sprintf("signed by the active key generation %d (%q)", entry.generation, receipt.Claims.KeyID)
	} else {
		verdict.Code = CodeAcceptedGrace
		verdict.GraceUntil = graceUntil
		verdict.Reason = fmt.Sprintf("signed by superseded key generation %d (%q) within grace until %s",
			entry.generation, receipt.Claims.KeyID, graceUntil.UTC().Format(time.RFC3339Nano))
	}
	verdict.Accepted = true
	k.recordCheck(receipt, verdict, nil)
	return verdict, nil
}

func (k *Keyring) recordCheck(receipt SignedReceipt, verdict Verdict, err error) {
	entry := ReceiptCheck{
		At:            verdict.CheckedAt,
		KeyID:         verdict.KeyID,
		KeyGeneration: verdict.KeyGeneration,
		Accepted:      verdict.Accepted,
		Code:          verdict.Code,
		Reason:        verdict.Reason,
		ReceiptKind:   receipt.Claims.Kind,
		ReceiptSeq:    receipt.Claims.Sequence,
		Nonce:         receipt.Claims.Nonce,
	}
	if err != nil {
		entry.Detail = err.Error()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.checks = append(k.checks, entry)
	if k.checkCap > 0 && len(k.checks) > k.checkCap {
		k.checks = append([]ReceiptCheck(nil), k.checks[len(k.checks)-k.checkCap:]...)
	}
}

// Checks returns the most recent adjudication records (newest retained order;
// limit <= 0 returns all retained).
func (k *Keyring) Checks(limit int) []ReceiptCheck {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := append([]ReceiptCheck(nil), k.checks...)
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Rotations returns the rotation history, oldest first.
func (k *Keyring) Rotations() []RotationRecord {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return append([]RotationRecord(nil), k.rotations...)
}

// KeyStates returns a sorted view of all key generations. If includeMaterial
// is true the raw key hex is populated (admin/bootstrapping use only).
func (k *Keyring) KeyStates(now time.Time, includeMaterial bool) []KeyInfo {
	if now.IsZero() {
		now = k.clock()
	}
	now = now.UTC()
	k.mu.RLock()
	defer k.mu.RUnlock()
	infos := make([]KeyInfo, 0, len(k.keys))
	for _, entry := range k.keys {
		info := KeyInfo{
			ID: entry.id, Generation: entry.generation,
			CreatedAt: entry.createdAt.UTC(), RotatedAt: entry.rotatedAt.UTC(),
			GraceUntil: entry.graceUntil.UTC(), HasMaterial: len(entry.material) > 0,
		}
		if includeMaterial && len(entry.material) > 0 {
			info.KeyHex = encodeKeyHex(entry.material)
		}
		switch {
		case entry.id == k.active:
			info.Status = KeyStatusActive
		case !entry.graceUntil.IsZero():
			if now.Before(entry.graceUntil) {
				info.Status = KeyStatusGrace
				info.GraceRemaining = entry.graceUntil.Sub(now)
			} else {
				info.Status = KeyStatusExpired
			}
		default:
			info.Status = KeyStatusRetired
		}
		infos = append(infos, info)
	}
	sort.Slice(infos, func(i, j int) bool {
		if infos[i].Generation != infos[j].Generation {
			return infos[i].Generation < infos[j].Generation
		}
		return infos[i].ID < infos[j].ID
	})
	return infos
}

// View returns the full serializable keyring state for status and audit
// endpoints.
func (k *Keyring) View(now time.Time, includeMaterial bool, checkLimit int) KeyringView {
	if now.IsZero() {
		now = k.clock()
	}
	now = now.UTC()
	view := KeyringView{
		At: now, ActiveKeyID: k.ActiveID(), ActiveGeneration: k.ActiveGeneration(),
		StatePath: k.statePath, Keys: k.KeyStates(now, includeMaterial),
		Rotations: k.Rotations(), RecentChecks: k.Checks(checkLimit),
	}
	return view
}
