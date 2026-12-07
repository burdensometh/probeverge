package cache

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	pathspec "probeverge/internal/path"
)

// Evidence state labels exposed by the shard/fragmentation interface. The
// binary distinction is deliberate: a route is either backed by trusted
// receipt evidence for its current generation, or its published value is
// still only the conservative seed / work in progress.
const (
	EvidenceProven  = "proven"
	EvidencePending = "pending_probe"
)

// EvidenceState classifies a current evidence record for the shard API.
func EvidenceState(record Record) string {
	for _, event := range record.Evidence {
		if event.Kind == OutcomeAck || event.Kind == OutcomeTooBig {
			return EvidenceProven
		}
	}
	return EvidencePending
}

// HasTrustedEvidence reports whether any trusted receipt-backed outcome has
// been recorded for the generation.
func (r Record) HasTrustedEvidence() bool {
	return EvidenceState(r) == EvidenceProven
}

// Converged reports the narrow interval invariant used by the probe strategy.
func (r Record) Converged() bool {
	return r.ProvenTooBig > 0 && r.ProvenTooBig-r.ProvenSafe <= 1
}

// BudgetAccount is the durable per-logical-entry probe time ledger. The key
// is pathspec.Key.Canonical(), which is generation-independent so a route
// transition of the same logical entry keeps the remaining budget while
// distinct entries never share or deduct from each other.
type BudgetAccount struct {
	EntryKey  string        `json:"entry_key"`
	Epoch     uint64        `json:"epoch"`
	Total     time.Duration `json:"total"`
	Consumed  time.Duration `json:"consumed"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
}

func (a BudgetAccount) Validate() error {
	if a.EntryKey == "" {
		return errors.New("budget account entry key is required")
	}
	if a.Total < 0 || a.Consumed < 0 {
		return errors.New("budget durations cannot be negative")
	}
	if a.Total > 0 && a.Consumed > a.Total {
		return errors.New("budget consumed exceeds total")
	}
	if a.CreatedAt.IsZero() || a.UpdatedAt.IsZero() {
		return errors.New("budget account timestamps are required")
	}
	return nil
}

// Remaining returns the unspent allowance. When Total is zero the budget is
// unlimited and unlimited is true.
func (a BudgetAccount) Remaining() (remaining time.Duration, unlimited bool) {
	if a.Total == 0 {
		return 0, true
	}
	remaining = a.Total - a.Consumed
	if remaining < 0 {
		remaining = 0
	}
	return remaining, false
}

func (a BudgetAccount) Exhausted() bool {
	return a.Total > 0 && a.Consumed >= a.Total
}

// PendingState tracks the attribution lifecycle of one outstanding attempt.
type PendingState string

const (
	PendingOpen     PendingState = "open"
	PendingAccepted PendingState = "accepted" // a late receipt was verified and counted
	PendingSettled  PendingState = "settled"  // resolved by a synchronous receipt
	PendingExpired  PendingState = "expired"  // late-receipt validity lapsed
	PendingInvalid  PendingState = "invalid"  // superseded generation or rejected receipt
)

// PendingAttempt preserves the ownership/attribution of an attempt whose
// result was not settled synchronously. It is journaled so a service restart
// keeps the attribution and can still accept a valid late receipt.
type PendingAttempt struct {
	EntryKey     string            `json:"entry_key"`
	Identity     pathspec.Identity `json:"identity"`
	Attempt      uint64            `json:"attempt"`
	Nonce        string            `json:"nonce"`
	DatagramSize int               `json:"datagram_size"`
	Phase        string            `json:"phase,omitempty"`
	StartedAt    time.Time         `json:"started_at"`
	ValidUntil   time.Time         `json:"valid_until"`
	BudgetEpoch  uint64            `json:"budget_epoch"`
	State        PendingState      `json:"state"`
	Outcome      OutcomeKind       `json:"outcome,omitempty"`
	Detail       string            `json:"detail,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

func (p PendingAttempt) Validate() error {
	if p.EntryKey == "" {
		return errors.New("pending attempt entry key is required")
	}
	if err := p.Identity.Validate(); err != nil {
		return err
	}
	if p.Attempt == 0 || p.Nonce == "" || p.DatagramSize <= 0 {
		return errors.New("pending attempt requires number, nonce and positive size")
	}
	if p.StartedAt.IsZero() || p.ValidUntil.IsZero() || p.ValidUntil.Before(p.StartedAt) {
		return errors.New("pending attempt requires a valid validity interval")
	}
	switch p.State {
	case PendingOpen, PendingAccepted, PendingSettled, PendingExpired, PendingInvalid:
	default:
		return fmt.Errorf("unknown pending state %q", p.State)
	}
	return nil
}

// Governance is the concurrency-safe durable ledger for per-entry budgets and
// pending attempt attribution. Every mutation is journaled before the visible
// in-memory state changes, matching the store's persistence rule.
type Governance struct {
	mu       sync.RWMutex
	now      func() time.Time
	journal  Journal
	accounts map[string]BudgetAccount
	pending  map[string]*PendingAttempt // keyed by receipt nonce
}

func NewGovernance(now func() time.Time, journal Journal) *Governance {
	if now == nil {
		now = time.Now
	}
	if journal == nil {
		journal = NopJournal{}
	}
	return &Governance{now: now, journal: journal, accounts: make(map[string]BudgetAccount), pending: make(map[string]*PendingAttempt)}
}

func (g *Governance) nowUTC() time.Time { return g.now().UTC() }

// UpsertAccount registers or refreshes the configured total for an entry.
// Consumed allowance is preserved across re-registration and restart replay;
// a changed total starts a new budget epoch while keeping consumed history.
func (g *Governance) UpsertAccount(entryKey string, total time.Duration) (BudgetAccount, error) {
	if entryKey == "" {
		return BudgetAccount{}, errors.New("budget entry key is required")
	}
	if total < 0 {
		return BudgetAccount{}, errors.New("budget total cannot be negative")
	}
	now := g.nowUTC()
	g.mu.Lock()
	defer g.mu.Unlock()
	account, exists := g.accounts[entryKey]
	if !exists {
		account = BudgetAccount{EntryKey: entryKey, Epoch: 1, Total: total, CreatedAt: now, UpdatedAt: now}
	} else {
		if account.Total != total {
			account.Total = total
			account.Epoch++
		}
		account.UpdatedAt = now
	}
	if err := account.Validate(); err != nil {
		return BudgetAccount{}, err
	}
	if err := g.journal.Append(JournalEntry{Version: 1, Operation: OpBudgetUpsert, At: now, Budget: &account}); err != nil {
		return BudgetAccount{}, err
	}
	g.accounts[entryKey] = account
	return account.Clone(), nil
}

func (a BudgetAccount) Clone() BudgetAccount { return a }

// Charge deducts measured probe time from the entry's budget. Charges are
// clamped at the configured total so the ledger never reports negative
// remaining time.
func (g *Governance) Charge(entryKey string, charged time.Duration) (BudgetAccount, bool, error) {
	if entryKey == "" {
		return BudgetAccount{}, false, errors.New("budget entry key is required")
	}
	if charged < 0 {
		charged = 0
	}
	now := g.nowUTC()
	g.mu.Lock()
	defer g.mu.Unlock()
	account, exists := g.accounts[entryKey]
	if !exists {
		// Governance used without explicit registration: track usage but do
		// not enforce an unlimited budget.
		account = BudgetAccount{EntryKey: entryKey, Epoch: 1, Total: 0, CreatedAt: now, UpdatedAt: now}
	}
	account.Consumed += charged
	if account.Total > 0 && account.Consumed > account.Total {
		account.Consumed = account.Total
	}
	account.UpdatedAt = now
	if err := account.Validate(); err != nil {
		return BudgetAccount{}, false, err
	}
	if err := g.journal.Append(JournalEntry{Version: 1, Operation: OpBudgetCharge, At: now, Budget: &account}); err != nil {
		return BudgetAccount{}, false, err
	}
	g.accounts[entryKey] = account
	return account.Clone(), account.Exhausted(), nil
}

func (g *Governance) Account(entryKey string) (BudgetAccount, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	account, ok := g.accounts[entryKey]
	return account.Clone(), ok
}

func (g *Governance) ListAccounts() []BudgetAccount {
	g.mu.RLock()
	defer g.mu.RUnlock()
	items := make([]BudgetAccount, 0, len(g.accounts))
	for _, account := range g.accounts {
		items = append(items, account.Clone())
	}
	sort.Slice(items, func(i, j int) bool { return items[i].EntryKey < items[j].EntryKey })
	return items
}

// MigrateEntry moves a budget account to a new entry key when a transition
// changes the route key while keeping the same logical endpoints. Consumed
// budget and epoch carry over; the old key is removed.
func (g *Governance) MigrateEntry(oldKey, newKey string) error {
	if oldKey == newKey {
		return nil
	}
	now := g.nowUTC()
	g.mu.Lock()
	defer g.mu.Unlock()
	account, ok := g.accounts[oldKey]
	if !ok {
		return nil
	}
	delete(g.accounts, oldKey)
	account.EntryKey = newKey
	account.UpdatedAt = now
	if err := g.journal.Append(JournalEntry{Version: 1, Operation: OpBudgetUpsert, At: now, Budget: &account}); err != nil {
		g.accounts[oldKey] = account
		return err
	}
	g.accounts[newKey] = account
	return nil
}

// OpenPending records attribution for a newly launched attempt before the
// packet is sent. A duplicate nonce is rejected.
func (g *Governance) OpenPending(pending PendingAttempt) error {
	if pending.State == "" {
		pending.State = PendingOpen
	}
	if pending.State != PendingOpen {
		return errors.New("only open pending attempts can be registered")
	}
	pending.UpdatedAt = g.nowUTC()
	if err := pending.Validate(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.pending[pending.Nonce]; exists {
		return fmt.Errorf("pending attempt with nonce %q already registered", pending.Nonce)
	}
	copy := pending
	if err := g.journal.Append(JournalEntry{Version: 1, Operation: OpPendingOpen, At: pending.UpdatedAt, Pending: &copy}); err != nil {
		return err
	}
	g.pending[pending.Nonce] = &copy
	return nil
}

func (g *Governance) GetPending(nonce string) (PendingAttempt, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	pending, ok := g.pending[nonce]
	if !ok {
		return PendingAttempt{}, false
	}
	return *pending, true
}

// ListPending returns pending attribution for one generation-independent
// entry key, ordered by original attempt number.
func (g *Governance) ListPending(entryKey string) []PendingAttempt {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var items []PendingAttempt
	for _, pending := range g.pending {
		if pending.EntryKey == entryKey {
			items = append(items, *pending)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Attempt != items[j].Attempt {
			return items[i].Attempt < items[j].Attempt
		}
		return items[i].Nonce < items[j].Nonce
	})
	return items
}

// ListPendingForIdentity returns pending attempts belonging to one exact
// path generation.
func (g *Governance) ListPendingForIdentity(identity pathspec.Identity) []PendingAttempt {
	canonical := identity.Canonical()
	g.mu.RLock()
	defer g.mu.RUnlock()
	var items []PendingAttempt
	for _, pending := range g.pending {
		if pending.Identity.Canonical() == canonical {
			items = append(items, *pending)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Attempt < items[j].Attempt })
	return items
}

func (g *Governance) ListAllPending() []PendingAttempt {
	g.mu.RLock()
	defer g.mu.RUnlock()
	items := make([]PendingAttempt, 0, len(g.pending))
	for _, pending := range g.pending {
		items = append(items, *pending)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].EntryKey != items[j].EntryKey {
			return items[i].EntryKey < items[j].EntryKey
		}
		return items[i].Attempt < items[j].Attempt
	})
	return items
}

// ResolvePending transitions an open pending attempt to a terminal state.
// Resolving an already-terminal attempt returns the stored attempt without
// appending another journal entry; callers that need strict CAS semantics
// should inspect the returned state first.
func (g *Governance) ResolvePending(nonce string, state PendingState, outcome OutcomeKind, detail string) (PendingAttempt, error) {
	now := g.nowUTC()
	g.mu.Lock()
	defer g.mu.Unlock()
	pending, ok := g.pending[nonce]
	if !ok {
		return PendingAttempt{}, fmt.Errorf("unknown pending attempt nonce %q", nonce)
	}
	if pending.State != PendingOpen {
		return *pending, nil
	}
	next := *pending
	next.State = state
	next.Outcome = outcome
	next.Detail = detail
	next.UpdatedAt = now
	if err := next.Validate(); err != nil {
		return PendingAttempt{}, err
	}
	if err := g.journal.Append(JournalEntry{Version: 1, Operation: OpPendingResolve, At: now, Pending: &next}); err != nil {
		return PendingAttempt{}, err
	}
	copy := next
	g.pending[nonce] = &copy
	return copy, nil
}

// InvalidatePendingForIdentity marks every open attempt of one exact
// generation invalid. A route transition supersedes the generation, so late
// receipts bound to it are no longer valid.
func (g *Governance) InvalidatePendingForIdentity(identity pathspec.Identity, reason string) ([]PendingAttempt, error) {
	canonical := identity.Canonical()
	var invalidated []PendingAttempt
	g.mu.Lock()
	open := make([]string, 0)
	for nonce, pending := range g.pending {
		if pending.Identity.Canonical() == canonical && pending.State == PendingOpen {
			open = append(open, nonce)
		}
	}
	g.mu.Unlock()
	for _, nonce := range open {
		resolved, err := g.ResolvePending(nonce, PendingInvalid, "", reason)
		if err != nil {
			return invalidated, err
		}
		invalidated = append(invalidated, resolved)
	}
	return invalidated, nil
}

// ApplyEntry replays one governance journal entry into the ledger. It is used
// both for startup recovery and for tests sharing a MemoryJournal.
func (g *Governance) ApplyEntry(entry JournalEntry) error {
	switch entry.Operation {
	case OpBudgetUpsert, OpBudgetCharge:
		if entry.Budget == nil {
			return errors.New("governance journal entry lacks budget payload")
		}
		account := *entry.Budget
		if err := account.Validate(); err != nil {
			return err
		}
		g.mu.Lock()
		g.accounts[account.EntryKey] = account
		g.mu.Unlock()
	case OpPendingOpen, OpPendingResolve:
		if entry.Pending == nil {
			return errors.New("governance journal entry lacks pending payload")
		}
		pending := *entry.Pending
		if err := pending.Validate(); err != nil {
			return err
		}
		g.mu.Lock()
		copy := pending
		g.pending[pending.Nonce] = &copy
		g.mu.Unlock()
	default:
		// Record-only operations do not touch the governance ledger.
	}
	return nil
}
