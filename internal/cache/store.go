package cache

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	pathspec "probeverge/internal/path"
)

type OutcomeKind string

const (
	OutcomeAck       OutcomeKind = "ack"
	OutcomeTooBig    OutcomeKind = "too_big"
	OutcomeDrop      OutcomeKind = "drop"
	OutcomeUntrusted OutcomeKind = "untrusted"
)

type Evidence struct {
	Attempt      uint64      `json:"attempt"`
	Nonce        string      `json:"nonce"`
	DatagramSize int         `json:"datagram_size"`
	Kind         OutcomeKind `json:"kind"`
	ObservedMax  int         `json:"observed_max,omitempty"`
	ReceiptSeq   uint64      `json:"receipt_sequence,omitempty"`
	KeyID        string      `json:"key_id,omitempty"`
	At           time.Time   `json:"at"`
	Detail       string      `json:"detail,omitempty"`
}

func (e Evidence) Validate() error {
	if e.Attempt == 0 || e.DatagramSize <= 0 {
		return errors.New("evidence attempt and datagram size must be positive")
	}
	if e.Nonce == "" {
		return errors.New("evidence nonce is required")
	}
	switch e.Kind {
	case OutcomeAck:
		if e.ReceiptSeq == 0 {
			return errors.New("ack evidence requires receipt sequence")
		}
	case OutcomeTooBig:
		if e.ReceiptSeq == 0 || e.ObservedMax <= 0 || e.ObservedMax >= e.DatagramSize {
			return errors.New("too_big evidence requires receipt and lower observed maximum")
		}
	case OutcomeDrop:
	case OutcomeUntrusted:
	default:
		return fmt.Errorf("unknown outcome kind %q", e.Kind)
	}
	if e.At.IsZero() {
		return errors.New("evidence time is required")
	}
	return nil
}

type Record struct {
	Identity          pathspec.Identity `json:"identity"`
	ConservativeSeed  int               `json:"conservative_seed"`
	ProvenSafe        int               `json:"proven_safe"`
	ProvenTooBig      int               `json:"proven_too_big,omitempty"`
	PublishedDatagram int               `json:"published_datagram"`
	PublishedAt       time.Time         `json:"published_at,omitempty"`
	UpdatedAt         time.Time         `json:"updated_at"`
	ExpiresAt         time.Time         `json:"expires_at,omitempty"`
	InvalidatedAt     time.Time         `json:"invalidated_at,omitempty"`
	InvalidReason     string            `json:"invalid_reason,omitempty"`
	LastAttempt       uint64            `json:"last_attempt"`
	LastReceiptSeq    uint64            `json:"last_receipt_sequence"`
	// KeyGeneration identifies the receipt key generation that vouched for
	// the record's latest trusted receipts. It is empty when the signing
	// key generation is unknown, which is the case for evidence migrated
	// from v1/v2 snapshots that never recorded it.
	KeyGeneration string `json:"key_generation,omitempty"`
	// LastCompactedEvent is the log compaction watermark: evidence events
	// with attempts at or below it were compacted away and their effect is
	// already folded into the stored bounds. Zero means no compaction.
	LastCompactedEvent uint64 `json:"last_compacted_event,omitempty"`
	// PendingAttemptBoundary is the settled-attempt watermark: attempts at
	// or below it are settled, attempts above it are pending and must be
	// recorded with strictly larger numbers. It never trails LastAttempt.
	PendingAttemptBoundary uint64            `json:"pending_attempt_boundary,omitempty"`
	Evidence               []Evidence        `json:"evidence"`
	DeliveryRefs           map[string]uint64 `json:"delivery_refs,omitempty"`
}

func (r Record) Validate() error {
	if err := r.Identity.Validate(); err != nil {
		return err
	}
	if r.ConservativeSeed <= 0 {
		return errors.New("conservative seed must be positive")
	}
	if r.ProvenSafe < r.ConservativeSeed {
		return errors.New("proven safe cannot be below conservative seed")
	}
	if r.ProvenTooBig > 0 && r.ProvenTooBig <= r.ProvenSafe {
		return errors.New("proven too-big bound must exceed proven safe bound")
	}
	if r.PublishedDatagram > r.ProvenSafe {
		return errors.New("published datagram cannot exceed proven safe bound")
	}
	if r.PublishedDatagram > 0 && r.PublishedDatagram < r.ConservativeSeed {
		return errors.New("published datagram cannot be below conservative seed")
	}
	if r.UpdatedAt.IsZero() {
		return errors.New("updated time is required")
	}
	var attempt, sequence uint64
	for i, event := range r.Evidence {
		if err := event.Validate(); err != nil {
			return fmt.Errorf("evidence[%d]: %w", i, err)
		}
		if event.Attempt <= attempt {
			return errors.New("evidence attempts must be strictly increasing")
		}
		attempt = event.Attempt
		if event.ReceiptSeq > 0 {
			if event.ReceiptSeq <= sequence {
				return errors.New("receipt sequences must be strictly increasing")
			}
			sequence = event.ReceiptSeq
		}
	}
	if attempt > r.LastAttempt || sequence > r.LastReceiptSeq {
		return errors.New("record watermarks precede evidence")
	}
	return nil
}

// ValidateV3 enforces the additional invariants version 3 snapshots carry on
// top of the core record rules: the compaction watermark must stay below the
// surviving evidence and the attempt watermarks, and the pending attempt
// boundary must cover every settled attempt.
func (r Record) ValidateV3() error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.LastCompactedEvent > r.LastAttempt {
		return fmt.Errorf("compaction watermark %d exceeds last attempt %d", r.LastCompactedEvent, r.LastAttempt)
	}
	if r.PendingAttemptBoundary < r.LastAttempt {
		return fmt.Errorf("pending attempt boundary %d precedes last attempt %d", r.PendingAttemptBoundary, r.LastAttempt)
	}
	for i, event := range r.Evidence {
		if event.Attempt <= r.LastCompactedEvent {
			return fmt.Errorf("evidence[%d] attempt %d is at or below compaction watermark %d", i, event.Attempt, r.LastCompactedEvent)
		}
	}
	return nil
}

// SettledAttempt is the attempt watermark below which every attempt is
// settled: new attempts must exceed it. It is the pending attempt boundary,
// which always covers the last recorded attempt.
func (r Record) SettledAttempt() uint64 {
	if r.PendingAttemptBoundary > r.LastAttempt {
		return r.PendingAttemptBoundary
	}
	return r.LastAttempt
}

// applyOutcome folds one evidence event into the proven interval. It is the
// single bound-transition rule shared by the live store, journal compaction
// and snapshot recovery so a recovered interval always matches an
// event-by-event replay.
func applyOutcome(safe, tooBig int, event Evidence) (int, int) {
	switch event.Kind {
	case OutcomeAck:
		if event.DatagramSize > safe {
			safe = event.DatagramSize
		}
	case OutcomeTooBig:
		bound := event.DatagramSize
		if event.ObservedMax > 0 && event.ObservedMax+1 < bound {
			bound = event.ObservedMax + 1
		}
		if tooBig == 0 || bound < tooBig {
			tooBig = bound
		}
	}
	return safe, tooBig
}

func (r Record) Active(now time.Time) bool {
	if !r.InvalidatedAt.IsZero() {
		return false
	}
	return r.ExpiresAt.IsZero() || now.Before(r.ExpiresAt)
}

func (r Record) Clone() Record {
	r.Evidence = append([]Evidence(nil), r.Evidence...)
	if r.DeliveryRefs != nil {
		r.DeliveryRefs = make(map[string]uint64, len(r.DeliveryRefs))
		for id, count := range r.DeliveryRefs {
			r.DeliveryRefs[id] = count
		}
	}
	return r
}

type Store struct {
	mu      sync.RWMutex
	records map[string]Record
	now     func() time.Time
	journal Journal
}

func NewStore(now func() time.Time, journal Journal) *Store {
	if now == nil {
		now = time.Now
	}
	if journal == nil {
		journal = NopJournal{}
	}
	return &Store{records: make(map[string]Record), now: now, journal: journal}
}

func recordKey(identity pathspec.Identity) string { return identity.Canonical() }

func (s *Store) Seed(identity pathspec.Identity, conservative int, ttl time.Duration) (Record, error) {
	if err := identity.Validate(); err != nil {
		return Record{}, err
	}
	if conservative <= 0 {
		return Record{}, errors.New("conservative seed must be positive")
	}
	if ttl < 0 {
		return Record{}, errors.New("ttl cannot be negative")
	}
	now := s.now().UTC()
	record := Record{Identity: identity, ConservativeSeed: conservative, ProvenSafe: conservative, PublishedDatagram: conservative, PublishedAt: now, UpdatedAt: now, DeliveryRefs: make(map[string]uint64)}
	if ttl > 0 {
		record.ExpiresAt = now.Add(ttl)
	}
	key := recordKey(identity)
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.records[key]; ok {
		return existing.Clone(), fmt.Errorf("record already seeded: %s", key)
	}
	if err := s.journal.Append(JournalEntry{Version: 1, Operation: OpSeed, At: now, Record: &record}); err != nil {
		return Record{}, err
	}
	s.records[key] = record
	return record.Clone(), nil
}

func (s *Store) RecordOutcome(identity pathspec.Identity, evidence Evidence) (Record, error) {
	if err := evidence.Validate(); err != nil {
		return Record{}, err
	}
	key := recordKey(identity)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[key]
	if !ok {
		return Record{}, fmt.Errorf("unknown evidence record: %s", key)
	}
	if !record.InvalidatedAt.IsZero() {
		return Record{}, fmt.Errorf("record invalidated: %s", record.InvalidReason)
	}
	if evidence.Attempt <= record.SettledAttempt() {
		return Record{}, fmt.Errorf("attempt %d is not after watermark %d", evidence.Attempt, record.SettledAttempt())
	}
	if evidence.ReceiptSeq > 0 && evidence.ReceiptSeq <= record.LastReceiptSeq {
		return Record{}, fmt.Errorf("receipt sequence %d is not after watermark %d", evidence.ReceiptSeq, record.LastReceiptSeq)
	}
	next := record.Clone()
	next.LastAttempt = evidence.Attempt
	next.PendingAttemptBoundary = evidence.Attempt
	if evidence.ReceiptSeq > 0 {
		next.LastReceiptSeq = evidence.ReceiptSeq
	}
	if evidence.KeyID != "" && evidence.ReceiptSeq > 0 {
		// Only a trusted, receipt-bearing outcome vouches for its key
		// generation; drops and untrusted results must not move it.
		next.KeyGeneration = evidence.KeyID
	}
	next.UpdatedAt = s.now().UTC()
	next.Evidence = append(next.Evidence, evidence)
	next.ProvenSafe, next.ProvenTooBig = applyOutcome(next.ProvenSafe, next.ProvenTooBig, evidence)
	if err := next.Validate(); err != nil {
		return Record{}, fmt.Errorf("record outcome would violate invariant: %w", err)
	}
	if err := s.journal.Append(JournalEntry{Version: 1, Operation: OpOutcome, At: next.UpdatedAt, Record: &next, Evidence: &evidence}); err != nil {
		return Record{}, err
	}
	s.records[key] = next
	return next.Clone(), nil
}

func (s *Store) Publish(identity pathspec.Identity, datagram int, ttl time.Duration) (Record, error) {
	key := recordKey(identity)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[key]
	if !ok {
		return Record{}, fmt.Errorf("unknown record: %s", key)
	}
	if !record.InvalidatedAt.IsZero() {
		return Record{}, fmt.Errorf("record invalidated: %s", record.InvalidReason)
	}
	if datagram < record.ConservativeSeed || datagram > record.ProvenSafe {
		return Record{}, fmt.Errorf("cannot publish %d outside proven interval [%d,%d]", datagram, record.ConservativeSeed, record.ProvenSafe)
	}
	if record.ProvenTooBig > 0 && datagram >= record.ProvenTooBig {
		return Record{}, fmt.Errorf("cannot publish %d at or above too-big bound %d", datagram, record.ProvenTooBig)
	}
	now := s.now().UTC()
	next := record.Clone()
	next.PublishedDatagram = datagram
	next.PublishedAt = now
	next.UpdatedAt = now
	if ttl > 0 {
		next.ExpiresAt = now.Add(ttl)
	} else if ttl < 0 {
		return Record{}, errors.New("ttl cannot be negative")
	}
	if err := s.journal.Append(JournalEntry{Version: 1, Operation: OpPublish, At: now, Record: &next}); err != nil {
		return Record{}, err
	}
	s.records[key] = next
	return next.Clone(), nil
}

func (s *Store) Get(identity pathspec.Identity) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.records[recordKey(identity)]
	return record.Clone(), ok
}

func (s *Store) Current(identity pathspec.Identity) (Record, error) {
	record, ok := s.Get(identity)
	if !ok {
		return Record{}, errors.New("evidence record not found")
	}
	if !record.Active(s.now().UTC()) {
		if !record.InvalidatedAt.IsZero() {
			return Record{}, fmt.Errorf("evidence invalidated: %s", record.InvalidReason)
		}
		return Record{}, errors.New("evidence expired")
	}
	return record, nil
}

func (s *Store) Invalidate(identity pathspec.Identity, reason string) (Record, error) {
	if reason == "" {
		return Record{}, errors.New("invalidation reason is required")
	}
	key := recordKey(identity)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[key]
	if !ok {
		return Record{}, fmt.Errorf("unknown record: %s", key)
	}
	if len(record.DeliveryRefs) > 0 {
		return Record{}, fmt.Errorf("record has %d active delivery references", len(record.DeliveryRefs))
	}
	if !record.InvalidatedAt.IsZero() {
		return record.Clone(), nil
	}
	now := s.now().UTC()
	next := record.Clone()
	next.InvalidatedAt = now
	next.InvalidReason = reason
	next.UpdatedAt = now
	if err := s.journal.Append(JournalEntry{Version: 1, Operation: OpInvalidate, At: now, Record: &next, Reason: reason}); err != nil {
		return Record{}, err
	}
	s.records[key] = next
	return next.Clone(), nil
}

func (s *Store) Pin(identity pathspec.Identity, deliveryID string) error {
	if deliveryID == "" {
		return errors.New("delivery id is required")
	}
	key := recordKey(identity)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[key]
	if !ok {
		return fmt.Errorf("unknown record: %s", key)
	}
	if !record.Active(s.now().UTC()) {
		return errors.New("cannot pin inactive evidence")
	}
	next := record.Clone()
	if next.DeliveryRefs == nil {
		next.DeliveryRefs = make(map[string]uint64)
	}
	next.DeliveryRefs[deliveryID]++
	next.UpdatedAt = s.now().UTC()
	if err := s.journal.Append(JournalEntry{Version: 1, Operation: OpPin, At: next.UpdatedAt, Record: &next, DeliveryID: deliveryID}); err != nil {
		return err
	}
	s.records[key] = next
	return nil
}

func (s *Store) Unpin(identity pathspec.Identity, deliveryID string) error {
	key := recordKey(identity)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[key]
	if !ok {
		return fmt.Errorf("unknown record: %s", key)
	}
	count := record.DeliveryRefs[deliveryID]
	if count == 0 {
		return fmt.Errorf("delivery %q has no evidence reference", deliveryID)
	}
	next := record.Clone()
	if count == 1 {
		delete(next.DeliveryRefs, deliveryID)
	} else {
		next.DeliveryRefs[deliveryID] = count - 1
	}
	next.UpdatedAt = s.now().UTC()
	if err := s.journal.Append(JournalEntry{Version: 1, Operation: OpUnpin, At: next.UpdatedAt, Record: &next, DeliveryID: deliveryID}); err != nil {
		return err
	}
	s.records[key] = next
	return nil
}

func (s *Store) List() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]Record, 0, len(s.records))
	for _, record := range s.records {
		items = append(items, record.Clone())
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Identity.Canonical() < items[j].Identity.Canonical() })
	return items
}

func (s *Store) Replace(records []Record) error {
	next := make(map[string]Record, len(records))
	for i, record := range records {
		if err := record.Validate(); err != nil {
			return fmt.Errorf("record[%d]: %w", i, err)
		}
		key := recordKey(record.Identity)
		if _, exists := next[key]; exists {
			return fmt.Errorf("duplicate record %s", key)
		}
		next[key] = record.Clone()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = next
	return nil
}
