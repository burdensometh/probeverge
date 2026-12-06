package verify

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RotationParams describes one online key rotation. The previous active key
// generation is retained for Grace and its deadline is fixed at rotation time
// plus Grace; later rotations never move or shorten that deadline.
type RotationParams struct {
	// NewKeyID is the id of the new active generation. Empty defaults to
	// "local-v<next-generation>".
	NewKeyID string
	// NewKey is the raw key material (at least 16 bytes). When nil/empty a
	// fresh 32-byte key is generated and returned in RotationResult.NewKeyHex.
	NewKey []byte
	// Grace is how long the previous active generation keeps accepting
	// receipts after the rotation. Zero means no grace (old key rejected at
	// once); callers that want a product default apply it before calling.
	Grace time.Duration
	// At overrides the rotation instant (tests and injected clocks). Zero uses
	// the keyring clock.
	At time.Time
	// Reason is recorded in the rotation history and audit trail.
	Reason string
}

// RotationResult is returned by Rotate.
type RotationResult struct {
	Record    RotationRecord `json:"rotation"`
	Previous  KeyInfo        `json:"previous"`
	Current   KeyInfo        `json:"current"`
	NewKeyHex string         `json:"new_key_hex,omitempty"`
	Generated bool           `json:"generated_key"`
	StatePath string         `json:"state_path,omitempty"`
}

// Rotate installs a new active key generation with the given id and material
// and opens a grace window of the given duration for the previous active
// generation. It follows the same positional, error-only convention as Add
// and Retire. Repeated rotations only add new deadlines; existing grace
// deadlines are never recomputed or shortened. For clock injection and the
// structured result use RotateWith.
func (k *Keyring) Rotate(newKeyID string, newKey []byte, grace time.Duration) error {
	_, err := k.RotateWith(RotationParams{NewKeyID: newKeyID, NewKey: newKey, Grace: grace})
	return err
}

// RotateWith is the full rotation operation with explicit timing, reason and
// a structured result.
func (k *Keyring) RotateWith(params RotationParams) (RotationResult, error) {
	if params.Grace < 0 {
		return RotationResult{}, errors.New("grace duration cannot be negative")
	}
	at := params.At
	if at.IsZero() {
		at = k.clock()
	}
	at = at.UTC()

	material := append([]byte(nil), params.NewKey...)
	generated := false
	if len(material) == 0 {
		material = make([]byte, 32)
		if _, err := rand.Read(material); err != nil {
			return RotationResult{}, fmt.Errorf("generate receipt key: %w", err)
		}
		generated = true
	}
	if len(material) < 16 {
		return RotationResult{}, errors.New("receipt key must contain at least 16 bytes")
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	snapshot := k.snapshotLocked()

	newID := strings.TrimSpace(params.NewKeyID)
	newGeneration := k.nextGeneration + 1
	if newID == "" {
		newID = fmt.Sprintf("local-v%d", newGeneration)
	}
	if existing, ok := k.keys[newID]; ok {
		if !hmac.Equal(existing.material, material) {
			return RotationResult{}, fmt.Errorf("key id %q already has different material", newID)
		}
		// Idempotent rotation onto the already-active same generation: do not
		// touch any deadline or history.
		if newID == k.active {
			return RotationResult{
				Record:    RotationRecord{RotationID: uint64(len(k.rotations) + 1), At: at, NewKeyID: newID, NewGeneration: existing.generation, Grace: params.Grace, Reason: params.Reason},
				Current:   k.keyInfoLocked(existing, at, false),
				Generated: generated, StatePath: k.statePath,
			}, nil
		}
		// Re-activating a known (retired/grace) id with identical material:
		// clear its grace state and retire the current active instead.
		existing.graceUntil = time.Time{}
		existing.rotatedAt = time.Time{}
		newGeneration = existing.generation
	}

	previousID := k.active
	previous := k.keys[previousID]
	var previousInfo KeyInfo
	var record RotationRecord
	graceUntil := time.Time{}
	if previous != nil {
		previous.rotatedAt = at
		if params.Grace > 0 {
			graceUntil = at.Add(params.Grace)
			previous.graceUntil = graceUntil
		} else {
			// Zero grace: pin the deadline at the rotation instant so the
			// old generation is expired immediately.
			graceUntil = at
			previous.graceUntil = graceUntil
		}
		previousInfo = k.keyInfoLocked(previous, at, false)
	}

	if _, exists := k.keys[newID]; !exists {
		k.keys[newID] = &keyEntry{id: newID, generation: newGeneration, material: material, createdAt: at}
		k.nextGeneration = newGeneration
	}
	k.active = newID
	delete(k.retired, newID)

	record = RotationRecord{
		RotationID:    uint64(len(k.rotations) + 1),
		At:            at,
		PreviousKeyID: previousID,
		PreviousGeneration: func() uint64 {
			if previous != nil {
				return previous.generation
			}
			return 0
		}(),
		NewKeyID:      newID,
		NewGeneration: newGeneration,
		Grace:         params.Grace,
		GraceUntil:    graceUntil,
		Reason:        params.Reason,
	}
	k.rotations = append(k.rotations, record)

	// Durability before the rotation is observable through the returned
	// result. On a persistence failure roll the in-memory ring back to the
	// pre-rotation snapshot so callers can retry without shortening windows.
	if k.statePath != "" {
		state := k.stateLocked()
		if err := WriteKeyringStateFile(k.statePath, state); err != nil {
			k.restoreLocked(snapshot)
			return RotationResult{}, fmt.Errorf("persist keyring rotation: %w", err)
		}
	}

	current := k.keys[newID]
	result := RotationResult{
		Record:    record,
		Previous:  previousInfo,
		Current:   k.keyInfoLocked(current, at, false),
		Generated: generated,
		StatePath: k.statePath,
	}
	if generated || len(params.NewKey) > 0 {
		result.NewKeyHex = encodeKeyHex(material)
	}
	return result, nil
}

// RotateKey is an alias for the positional Rotate operation.
func (k *Keyring) RotateKey(newID string, newKey []byte, grace time.Duration) error {
	return k.Rotate(newID, newKey, grace)
}

// RotateAt performs a rotation at an explicit instant (tests and injected
// clocks) and returns the structured result.
func (k *Keyring) RotateAt(newID string, newKey []byte, grace time.Duration, at time.Time) (RotationResult, error) {
	return k.RotateWith(RotationParams{NewKeyID: newID, NewKey: newKey, Grace: grace, At: at})
}

func (k *Keyring) keyInfoLocked(entry *keyEntry, now time.Time, includeMaterial bool) KeyInfo {
	info := KeyInfo{
		ID: entry.id, Generation: entry.generation,
		CreatedAt: entry.createdAt.UTC(), RotatedAt: entry.rotatedAt.UTC(),
		GraceUntil: entry.graceUntil.UTC(), HasMaterial: len(entry.material) > 0,
	}
	if includeMaterial {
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
	return info
}

func encodeKeyHex(key []byte) string { return hex.EncodeToString(key) }

// keyringSnapshot is a deep copy of the mutable ring state used to roll back
// a rotation whose durable write failed.
type keyringSnapshot struct {
	active         string
	nextGeneration uint64
	retired        map[string]time.Time
	rotations      []RotationRecord
	checks         []ReceiptCheck
	keys           map[string]*keyEntry
}

func (k *Keyring) snapshotLocked() keyringSnapshot {
	snap := keyringSnapshot{
		active:         k.active,
		nextGeneration: k.nextGeneration,
		retired:        make(map[string]time.Time, len(k.retired)),
		rotations:      append([]RotationRecord(nil), k.rotations...),
		checks:         append([]ReceiptCheck(nil), k.checks...),
		keys:           make(map[string]*keyEntry, len(k.keys)),
	}
	for id, cutoff := range k.retired {
		snap.retired[id] = cutoff
	}
	for id, entry := range k.keys {
		copied := *entry
		copied.material = append([]byte(nil), entry.material...)
		snap.keys[id] = &copied
	}
	return snap
}

func (k *Keyring) restoreLocked(snap keyringSnapshot) {
	k.active = snap.active
	k.nextGeneration = snap.nextGeneration
	k.retired = make(map[string]time.Time, len(snap.retired))
	for id, cutoff := range snap.retired {
		k.retired[id] = cutoff
	}
	k.rotations = append([]RotationRecord(nil), snap.rotations...)
	k.checks = append([]ReceiptCheck(nil), snap.checks...)
	k.keys = make(map[string]*keyEntry, len(snap.keys))
	for id, entry := range snap.keys {
		copied := *entry
		copied.material = append([]byte(nil), entry.material...)
		k.keys[id] = &copied
	}
}

// KeyringState is the durable on-disk representation of the key generations,
// their monotonic numbers and their grace deadlines. Key material is stored as
// hex in a 0600 file because restart must keep verifying receipts signed by
// generations that are still inside their grace window.
const KeyringStateVersion = 1

type KeyringState struct {
	Version        int               `json:"version"`
	UpdatedAt      time.Time         `json:"updated_at"`
	Active         string            `json:"active"`
	NextGeneration uint64            `json:"next_generation"`
	Keys           []KeyringKeyState `json:"keys"`
	Rotations      []RotationRecord  `json:"rotations,omitempty"`
}

type KeyringKeyState struct {
	ID         string    `json:"key_id"`
	Generation uint64    `json:"key_generation"`
	KeyHex     string    `json:"key_hex"`
	CreatedAt  time.Time `json:"created_at"`
	RotatedAt  time.Time `json:"rotated_at,omitempty"`
	GraceUntil time.Time `json:"grace_until,omitempty"`
}

func (s KeyringState) Validate() error {
	if s.Version != KeyringStateVersion {
		return fmt.Errorf("unsupported keyring state version %d", s.Version)
	}
	if strings.TrimSpace(s.Active) == "" {
		return errors.New("keyring state active key is required")
	}
	if len(s.Keys) == 0 {
		return errors.New("keyring state must contain at least one key")
	}
	seenIDs := make(map[string]struct{}, len(s.Keys))
	seenGens := make(map[uint64]struct{}, len(s.Keys))
	var maxGen uint64
	activeFound := false
	for i, key := range s.Keys {
		if strings.TrimSpace(key.ID) == "" {
			return fmt.Errorf("keys[%d]: key id is required", i)
		}
		if key.Generation == 0 {
			return fmt.Errorf("keys[%d]: key generation must be positive", i)
		}
		material, err := hex.DecodeString(key.KeyHex)
		if err != nil || len(material) < 16 {
			return fmt.Errorf("keys[%d]: key_hex must encode at least 16 bytes", i)
		}
		if _, dup := seenIDs[key.ID]; dup {
			return fmt.Errorf("duplicate key id %q", key.ID)
		}
		if _, dup := seenGens[key.Generation]; dup {
			return fmt.Errorf("duplicate key generation %d", key.Generation)
		}
		seenIDs[key.ID] = struct{}{}
		seenGens[key.Generation] = struct{}{}
		if key.Generation > maxGen {
			maxGen = key.Generation
		}
		if key.ID == s.Active {
			activeFound = true
		}
	}
	if !activeFound {
		return fmt.Errorf("active key %q is not present in keyring state", s.Active)
	}
	if s.NextGeneration != 0 && s.NextGeneration < maxGen {
		return errors.New("next_generation precedes the highest stored generation")
	}
	return nil
}

func (k *Keyring) stateLocked() KeyringState {
	state := KeyringState{
		Version: KeyringStateVersion, UpdatedAt: k.clock(),
		Active: k.active, NextGeneration: k.nextGeneration,
		Keys:      make([]KeyringKeyState, 0, len(k.keys)),
		Rotations: append([]RotationRecord(nil), k.rotations...),
	}
	for _, entry := range k.keys {
		state.Keys = append(state.Keys, KeyringKeyState{
			ID: entry.id, Generation: entry.generation, KeyHex: encodeKeyHex(entry.material),
			CreatedAt: entry.createdAt.UTC(), RotatedAt: entry.rotatedAt.UTC(), GraceUntil: entry.graceUntil.UTC(),
		})
	}
	sortKeyStates(state.Keys)
	return state
}

func sortKeyStates(keys []KeyringKeyState) {
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j-1].Generation > keys[j].Generation; j-- {
			keys[j-1], keys[j] = keys[j], keys[j-1]
		}
	}
}

func (k *Keyring) applyState(state KeyringState) error {
	if err := state.Validate(); err != nil {
		return err
	}
	k.keys = make(map[string]*keyEntry, len(state.Keys))
	k.retired = make(map[string]time.Time)
	k.rotations = append([]RotationRecord(nil), state.Rotations...)
	maxGen := uint64(0)
	for _, key := range state.Keys {
		material, _ := hex.DecodeString(key.KeyHex)
		entry := &keyEntry{
			id: key.ID, generation: key.Generation, material: append([]byte(nil), material...),
			createdAt: key.CreatedAt.UTC(), rotatedAt: key.RotatedAt.UTC(), graceUntil: key.GraceUntil.UTC(),
		}
		k.keys[key.ID] = entry
		if key.Generation > maxGen {
			maxGen = key.Generation
		}
	}
	k.active = state.Active
	k.nextGeneration = state.NextGeneration
	if k.nextGeneration < maxGen {
		k.nextGeneration = maxGen
	}
	return nil
}

func (k *Keyring) saveStateLocked() error {
	if k.statePath == "" {
		return nil
	}
	return WriteKeyringStateFile(k.statePath, k.stateLocked())
}

// WriteKeyringStateFile atomically writes the keyring state with owner-only
// permissions (temp file in the same directory, fsync, rename).
func WriteKeyringStateFile(path string, state KeyringState) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("keyring state path is required")
	}
	if err := state.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create keyring state directory: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".probeverge-keys-*")
	if err != nil {
		return fmt.Errorf("create keyring state temp file: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write keyring state: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync keyring state: %w", err)
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("publish keyring state: %w", err)
	}
	return nil
}

// LoadKeyringState reads and validates a keyring state file.
func LoadKeyringState(path string) (KeyringState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return KeyringState{}, err
	}
	var state KeyringState
	if err := json.Unmarshal(data, &state); err != nil {
		return KeyringState{}, fmt.Errorf("decode keyring state %s: %w", path, err)
	}
	if err := state.Validate(); err != nil {
		return KeyringState{}, fmt.Errorf("invalid keyring state %s: %w", path, err)
	}
	return state, nil
}

// OpenKeyring opens a persistent keyring at statePath. If the file does not
// exist yet, a fresh generation is seeded from fallbackID/fallbackKey and the
// state file is created immediately so a later restart keeps the bootstrap
// generation as well. An empty statePath yields an in-memory keyring.
func OpenKeyring(statePath, fallbackID string, fallbackKey []byte, now func() time.Time) (*Keyring, error) {
	if now == nil {
		now = time.Now
	}
	if strings.TrimSpace(statePath) == "" {
		return NewKeyringWithClock(fallbackID, fallbackKey, now)
	}
	state, err := LoadKeyringState(statePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		k, err := NewKeyringWithClock(fallbackID, fallbackKey, now)
		if err != nil {
			return nil, err
		}
		k.statePath = statePath
		k.mu.Lock()
		saveErr := k.saveStateLocked()
		k.mu.Unlock()
		if saveErr != nil {
			return nil, saveErr
		}
		return k, nil
	}
	k := &Keyring{now: now, statePath: statePath, checkCap: defaultCheckCap}
	if err := k.applyState(state); err != nil {
		return nil, err
	}
	return k, nil
}
