package control

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	pathspec "probeverge/internal/path"
	"probeverge/internal/routetx"
)

// Router is the subset of *pathspec.LoopbackRouter the service depends on.
// The interface lets tests inject instrumented or failing routers while the
// production factory wires the real loopback UDP process.
type Router interface {
	Address() string
	Definition() pathspec.Definition
	Close() error
	Observations() []pathspec.RouterObservation
	Summary(recent int) pathspec.RouterSummary
}

// RouterFactory allocates the UDP router for a prepared route transaction.
type RouterFactory func(pathspec.RouterConfig) (Router, error)

func defaultRouterFactory(config pathspec.RouterConfig) (Router, error) {
	return pathspec.StartLoopbackRouter(config)
}

// RouteChange is the unified input for a register or transition transaction.
type RouteChange struct {
	Kind           routetx.Kind
	IdempotencyKey string
	Current        pathspec.Key // transition only: the active key being replaced
	Definition     pathspec.Definition
	Reason         string
	Listen         string
	Actions        []pathspec.PlannedAction
}

// RetiredEvidence tracks an old-generation evidence record whose route has been
// replaced. It is invalidated once every delivery lease on it is released;
// LastError keeps a failed invalidation explainable and retryable.
type RetiredEvidence struct {
	Identity  pathspec.Identity `json:"identity"`
	TxID      string            `json:"tx_id"`
	Reason    string            `json:"reason"`
	Since     time.Time         `json:"since"`
	LastError string            `json:"last_error,omitempty"`
}

type idemCall struct {
	done chan struct{}
	view RouteView
	err  error
}

// Evidence disposition codes reported in a transaction view.
const (
	EvidenceNone               = "none"
	EvidencePlannedInvalidate  = "planned_invalidate"
	EvidenceInvalidated        = "invalidated"
	EvidenceRetainedLease      = "retained_lease"
	EvidenceInvalidationFailed = "invalidation_failed"
)

// EvidenceDisposition explains what happened to the old generation's evidence
// and its message leases during a transition.
type EvidenceDisposition struct {
	Identity string             `json:"identity"`
	Action   string             `json:"action"`
	Reason   string             `json:"reason,omitempty"`
	Leases   []routetx.LeaseRef `json:"leases,omitempty"`
	Error    string             `json:"error,omitempty"`
}

// TxView is the explainable, JSON-serializable snapshot of a route transaction.
type TxView struct {
	ID                 string               `json:"id"`
	IdempotencyKey     string               `json:"idempotency_key,omitempty"`
	Kind               routetx.Kind         `json:"kind"`
	State              routetx.State        `json:"state"`
	Reason             string               `json:"reason,omitempty"`
	CreatedAt          time.Time            `json:"created_at"`
	UpdatedAt          time.Time            `json:"updated_at"`
	OldIdentity        string               `json:"old_identity,omitempty"`
	NewIdentity        string               `json:"new_identity"`
	Router             string               `json:"router,omitempty"`
	RequestFingerprint string               `json:"request_fingerprint,omitempty"`
	IdempotentReplay   bool                 `json:"idempotent_replay,omitempty"`
	Recovered          bool                 `json:"recovered,omitempty"`
	Warnings           []string             `json:"warnings,omitempty"`
	CloseFailures      []string             `json:"close_failures,omitempty"`
	AbortCause         string               `json:"abort_cause,omitempty"`
	Evidence           *EvidenceDisposition `json:"evidence,omitempty"`
}

// ErrIdempotencyConflict is returned when an idempotency key is reused with a
// different request payload.
var ErrIdempotencyConflict = errors.New("idempotency key reused with a different route request")

// RouteTx is one prepare/commit/abort lifecycle transaction for a single route
// registration or generation transition. The high-level Service methods run
// it to completion; callers that need explicit control can use BeginRouteChange
// and call Prepare, Commit or Abort themselves.
type RouteTx struct {
	service *Service
	mu      sync.Mutex
	done    chan struct{}

	rec              routetx.Record
	plan             pathspec.ActionPlan
	router           Router
	transport        pathspec.UDPTransport
	state            routetx.State // "" means resolved but not yet persisted
	commitPersisted  bool
	view             RouteView
	viewSet          bool
	abortCause       string
	warnings         []string
	closeFailures    []string
	evidence         *EvidenceDisposition
	recovered        bool
	idempotentReplay bool
}

// ID returns the transaction id.
func (tx *RouteTx) ID() string { return tx.rec.ID }

// State returns the current lifecycle state ("created", prepared, committed or
// aborted).
func (tx *RouteTx) State() routetx.State {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.state
}

// Record returns a copy of the durable record currently held by the tx.
func (tx *RouteTx) Record() routetx.Record {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.rec
}

// View returns the committed route view after a successful Commit.
func (tx *RouteTx) View() (RouteView, bool) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.view, tx.viewSet
}

func (tx *RouteTx) commitIsDurable() bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.commitPersisted
}

func (tx *RouteTx) signalDone() {
	select {
	case <-tx.done:
	default:
		close(tx.done)
	}
}

// TxView builds a stable DTO snapshot of the transaction outcome.
func (tx *RouteTx) TxView() TxView {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	state := tx.state
	if state == "" {
		state = routetx.State("created")
	}
	view := TxView{
		ID:                 tx.rec.ID,
		IdempotencyKey:     tx.rec.IdempotencyKey,
		Kind:               tx.rec.Kind,
		State:              state,
		Reason:             tx.rec.Reason,
		CreatedAt:          tx.rec.CreatedAt,
		UpdatedAt:          tx.rec.UpdatedAt,
		NewIdentity:        tx.rec.New.Identity().Canonical(),
		RequestFingerprint: tx.rec.RequestFingerprint,
		IdempotentReplay:   tx.idempotentReplay,
		Recovered:          tx.recovered,
		Warnings:           append([]string(nil), tx.warnings...),
		CloseFailures:      append([]string(nil), tx.closeFailures...),
		AbortCause:         tx.abortCause,
	}
	if tx.rec.Old != nil {
		view.OldIdentity = tx.rec.Old.Identity().Canonical()
	}
	if tx.router != nil {
		view.Router = tx.router.Address()
	}
	if tx.viewSet {
		view.Router = tx.view.Router
	}
	if tx.evidence != nil {
		disposition := *tx.evidence
		disposition.Leases = append([]routetx.LeaseRef(nil), tx.evidence.Leases...)
		view.Evidence = &disposition
	}
	return view
}

// changeFingerprint hashes the caller-supplied request before server-side
// defaults are applied, so identical retries compare equal even when the
// server stamps timestamps. Actions are canonicalized by attempt number.
func changeFingerprint(change RouteChange) string {
	actions := change.Actions
	if plan, err := pathspec.NewActionPlan(actions); err == nil {
		actions = plan.Actions()
	}
	payload := struct {
		Kind       string                   `json:"kind"`
		Current    pathspec.Key             `json:"current"`
		Definition pathspec.Definition      `json:"definition"`
		Listen     string                   `json:"listen,omitempty"`
		Actions    []pathspec.PlannedAction `json:"actions,omitempty"`
	}{
		Kind:       string(change.Kind),
		Current:    change.Current,
		Definition: change.Definition,
		Listen:     change.Listen,
		Actions:    actions,
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Service) newTxID() string {
	seq := s.txSeq.Add(1)
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	return fmt.Sprintf("tx-%012d-%s", seq, hex.EncodeToString(suffix[:]))
}

// newRouteTx resolves and validates the change into a durable record. It does
// not append anything or allocate resources; Prepare does that.
func (s *Service) newRouteTx(change RouteChange) (*RouteTx, error) {
	now := s.now().UTC()
	fingerprint := changeFingerprint(change)
	tx := &RouteTx{service: s, done: make(chan struct{})}
	record := routetx.Record{
		Version:            routetx.Version1,
		ID:                 s.newTxID(),
		IdempotencyKey:     change.IdempotencyKey,
		Kind:               change.Kind,
		State:              routetx.StatePrepared, // Prepare persists this intent record
		Reason:             change.Reason,
		CreatedAt:          now,
		UpdatedAt:          now,
		Listen:             change.Listen,
		RequestFingerprint: fingerprint,
	}
	switch change.Kind {
	case routetx.KindRegister:
		definition := change.Definition
		if definition.Generation == 0 {
			definition.Generation = 1
		}
		if definition.CreatedAt.IsZero() {
			definition.CreatedAt = now
		}
		if definition.EvidenceTTL == 0 {
			definition.EvidenceTTL = s.engine.Config.EvidenceTTL
		}
		definition.Key.Source = normalizeEndpoint(definition.Key.Source, definition.Key.Family)
		definition.Key.Target = normalizeEndpoint(definition.Key.Target, definition.Key.Family)
		if err := definition.Validate(); err != nil {
			return nil, err
		}
		if _, exists := s.registry.Current(definition.Key); exists {
			return nil, fmt.Errorf("route already registered: %s", definition.Key.Canonical())
		}
		plan, err := pathspec.NewActionPlan(change.Actions)
		if err != nil {
			return nil, err
		}
		record.New = definition
		record.Actions = plan.Actions()
		if record.Reason == "" {
			record.Reason = "route registration"
		}
		tx.plan = plan
	case routetx.KindTransition:
		s.mu.RLock()
		currentEntry := s.routeKeys[change.Current.Canonical()]
		var current pathspec.Definition
		if currentEntry != nil {
			current = currentEntry.definition
		}
		s.mu.RUnlock()
		if currentEntry == nil {
			return nil, errors.New("current route not found")
		}
		next := change.Definition
		next.Key.Source = normalizeEndpoint(next.Key.Source, next.Key.Family)
		next.Key.Target = normalizeEndpoint(next.Key.Target, next.Key.Family)
		after, _, err := s.registry.PlanTransition(change.Current, next, change.Reason)
		if err != nil {
			return nil, err
		}
		plan, err := pathspec.NewActionPlan(change.Actions)
		if err != nil {
			return nil, err
		}
		old := current
		record.Old = &old
		record.New = after
		record.Actions = plan.Actions()
		tx.plan = plan
	default:
		return nil, fmt.Errorf("unsupported route change kind %q", change.Kind)
	}
	if err := record.Validate(); err != nil {
		return nil, err
	}
	tx.rec = record
	return tx, nil
}

// BeginRouteChange creates and registers a transaction handle without running
// it. The caller drives Prepare, Commit and Abort explicitly.
func (s *Service) BeginRouteChange(change RouteChange) (*RouteTx, error) {
	tx, err := s.newRouteTx(change)
	if err != nil {
		return nil, err
	}
	s.txMu.Lock()
	s.txs[tx.ID()] = tx
	s.txMu.Unlock()
	return tx, nil
}

// runChange executes a change as a full transaction with idempotent replay
// and concurrent duplicate coalescing. It is the engine behind the existing
// RegisterRoute and TransitionRoute service methods.
func (s *Service) runChange(change RouteChange) (RouteView, error) {
	key := strings.TrimSpace(change.IdempotencyKey)
	change.IdempotencyKey = key
	fingerprint := changeFingerprint(change)

	if key == "" {
		return s.executeNewTx(change)
	}

	// Settled idempotency key: replay the original outcome or reject a
	// different payload BEFORE any registry uniqueness check can mask the
	// duplicate request.
	s.txMu.Lock()
	if existingID, ok := s.idem[key]; ok {
		existing := s.txs[existingID]
		s.txMu.Unlock()
		if existing != nil {
			return s.replayIdempotent(existing, fingerprint, key)
		}
	}
	if call, ok := s.inflight[key]; ok {
		s.txMu.Unlock()
		<-call.done
		return call.view, call.err
	}
	call := &idemCall{done: make(chan struct{})}
	s.inflight[key] = call
	s.txMu.Unlock()

	finish := func(view RouteView, callErr error) (RouteView, error) {
		s.txMu.Lock()
		delete(s.inflight, key)
		s.txMu.Unlock()
		call.view = view
		call.err = callErr
		close(call.done)
		return view, callErr
	}

	view, err := s.executeNewTx(change)
	return finish(view, err)
}

// replayIdempotent returns the stored outcome of a prior transaction with the
// same idempotency key, or a conflict error when the payload fingerprint
// differs.
func (s *Service) replayIdempotent(existing *RouteTx, fingerprint, key string) (RouteView, error) {
	if existing.Record().RequestFingerprint != fingerprint {
		return RouteView{}, fmt.Errorf("%w: key %q", ErrIdempotencyConflict, key)
	}
	switch existing.State() {
	case routetx.StateCommitted:
		view, _ := existing.View()
		replay := existing.TxView()
		replay.IdempotentReplay = true
		view.Transaction = &replay
		return view, nil
	case routetx.StateAborted:
		return RouteView{}, fmt.Errorf("duplicate request for idempotency key %q hit aborted transaction %s: %s", key, existing.ID(), existing.TxView().AbortCause)
	default:
		<-existing.done
		return s.replayIdempotent(existing, fingerprint, key)
	}
}

// executeNewTx resolves, stores and runs one transaction to completion with
// automatic abort on pre-commit failure.
func (s *Service) executeNewTx(change RouteChange) (RouteView, error) {
	tx, err := s.newRouteTx(change)
	if err != nil {
		return RouteView{}, err
	}
	s.txMu.Lock()
	s.txs[tx.ID()] = tx
	s.txMu.Unlock()

	if prepareErr := tx.Prepare(); prepareErr != nil {
		abortErr := tx.Abort(prepareErr)
		return RouteView{}, errors.Join(prepareErr, abortErr)
	}
	view, commitErr := tx.Commit()
	if commitErr != nil {
		if tx.State() == routetx.StatePrepared && !tx.commitIsDurable() {
			_ = tx.Abort(commitErr)
		}
		return RouteView{}, commitErr
	}
	txView := tx.TxView()
	view.Transaction = &txView
	return view, nil
}

// Prepare persists the prepared intent and allocates the new UDP router. It
// performs no visibility change: readers still observe the previous route (or
// no route for a registration).
func (tx *RouteTx) Prepare() error {
	tx.mu.Lock()
	if tx.state != "" {
		state := tx.state
		tx.mu.Unlock()
		return fmt.Errorf("route transaction %s is already in state %q", tx.rec.ID, state)
	}
	now := tx.service.now().UTC()
	record := tx.rec
	record.State = routetx.StatePrepared
	record.UpdatedAt = now
	if err := record.Validate(); err != nil {
		tx.mu.Unlock()
		return err
	}
	if err := tx.service.txLog.Append(record); err != nil {
		tx.mu.Unlock()
		return fmt.Errorf("persist prepared route transaction: %w", err)
	}
	tx.rec = record
	tx.state = routetx.StatePrepared
	tx.mu.Unlock()

	// Compute the evidence/lease disposition from the current old record.
	tx.buildEvidencePlan()

	// Allocate the fallible resource outside the visible table.
	router, err := tx.service.routerFactory(pathspec.RouterConfig{
		Definition: tx.rec.New, Listen: tx.rec.Listen, Keyring: tx.service.keys,
		Plan: tx.plan, Now: tx.service.now,
	})
	if err != nil {
		return fmt.Errorf("start route UDP router: %w", err)
	}
	tx.mu.Lock()
	tx.router = router
	tx.transport = pathspec.UDPTransport{Address: router.Address(), Timeout: tx.service.engine.Config.AttemptTimeout}
	tx.mu.Unlock()
	return nil
}

// Commit writes the durable COMMITTED record (the atomic commit point) and then
// swaps registry and the route table in one locked critical section. The old
// router is closed after the swap; its close failure is recorded rather than
// rolling back an already committed route.
func (tx *RouteTx) Commit() (RouteView, error) {
	s := tx.service
	tx.mu.Lock()
	if tx.state != routetx.StatePrepared {
		state := tx.state
		tx.mu.Unlock()
		return RouteView{}, fmt.Errorf("route transaction %s is in state %q, commit requires prepared", tx.rec.ID, state)
	}
	tx.mu.Unlock()

	// Serialize commit decisions so the final conflict check and swap are
	// stable against concurrent route changes and recovery.
	s.txMu.Lock()
	defer s.txMu.Unlock()

	rec := tx.Record()
	s.mu.RLock()
	switch rec.Kind {
	case routetx.KindRegister:
		if _, exists := s.routeKeys[rec.New.Key.Canonical()]; exists {
			s.mu.RUnlock()
			return RouteView{}, fmt.Errorf("route already registered: %s", rec.New.Key.Canonical())
		}
		if _, exists := s.registry.Current(rec.New.Key); exists {
			s.mu.RUnlock()
			return RouteView{}, fmt.Errorf("route already registered: %s", rec.New.Key.Canonical())
		}
	case routetx.KindTransition:
		if rec.Old == nil {
			s.mu.RUnlock()
			return RouteView{}, errors.New("transition transaction is missing the old definition")
		}
		if _, exists := s.routeKeys[rec.Old.Key.Canonical()]; !exists {
			s.mu.RUnlock()
			return RouteView{}, errors.New("current route is no longer active")
		}
		if _, exists := s.routeKeys[rec.New.Key.Canonical()]; exists && rec.New.Key.Canonical() != rec.Old.Key.Canonical() {
			s.mu.RUnlock()
			return RouteView{}, fmt.Errorf("target route key already active: %s", rec.New.Key.Canonical())
		}
	default:
		s.mu.RUnlock()
		return RouteView{}, fmt.Errorf("unsupported route change kind %q", rec.Kind)
	}
	s.mu.RUnlock()

	// Atomic commit point: once this record is fsynced, recovery must continue
	// the transaction even if the process dies before the in-memory swap.
	committed := rec.WithState(routetx.StateCommitted, s.now())
	if err := s.txLog.Append(committed); err != nil {
		return RouteView{}, fmt.Errorf("persist committed route transaction: %w", err)
	}
	tx.mu.Lock()
	tx.commitPersisted = true
	tx.rec = committed
	tx.mu.Unlock()

	// Publish the complete new route in one atomic table + registry swap.
	s.mu.Lock()
	var oldEntry *routeEntry
	var applied RouteView
	switch rec.Kind {
	case routetx.KindRegister:
		registered, err := s.registry.Register(rec.New)
		if err != nil {
			s.mu.Unlock()
			return RouteView{}, fmt.Errorf("publish registered route: %w", err)
		}
		entry := &routeEntry{
			identity: registered.Identity(), definition: registered,
			router: tx.router, transport: tx.transport, txID: rec.ID,
		}
		s.putRouteEntryLocked(entry)
		applied = RouteView{Definition: registered, Router: tx.router.Address()}
	case routetx.KindTransition:
		change, err := s.registry.Transition(rec.Old.Key, rec.New, rec.Reason)
		if err != nil {
			s.mu.Unlock()
			return RouteView{}, fmt.Errorf("publish transition: %w", err)
		}
		after := change.After
		oldEntry = s.routeKeys[rec.Old.Key.Canonical()]
		if oldEntry != nil {
			s.removeRouteEntryLocked(oldEntry)
		} else {
			delete(s.routes, rec.Old.Identity().Canonical())
		}
		entry := &routeEntry{
			identity: after.Identity(), definition: after,
			router: tx.router, transport: tx.transport, txID: rec.ID,
		}
		s.putRouteEntryLocked(entry)
		applied = RouteView{Definition: after, Router: tx.router.Address()}
	}
	s.mu.Unlock()

	// The old UDP process is retired only after the new entry is visible.
	// A close error is an explained warning on the committed transaction, not
	// a reason to resurrect the old route.
	if oldEntry != nil && oldEntry.router != nil {
		if closeErr := oldEntry.router.Close(); closeErr != nil {
			detail := fmt.Sprintf("close old router %s: %v", rec.Old.Identity().Canonical(), closeErr)
			tx.mu.Lock()
			tx.closeFailures = append(tx.closeFailures, detail)
			tx.warnings = append(tx.warnings, detail)
			tx.mu.Unlock()
		}
	}

	// Evidence and lease disposition (best-effort durable invalidation; leases
	// are reconciled later when they release).
	tx.applyEvidenceDisposition()

	tx.mu.Lock()
	tx.state = routetx.StateCommitted
	tx.view = applied
	tx.viewSet = true
	tx.mu.Unlock()

	s.txs[rec.ID] = tx
	if key := rec.IdempotencyKey; key != "" {
		s.idem[key] = rec.ID
	}
	tx.signalDone()
	return applied, nil
}

// Abort discards a prepared transaction: it records ABORTED durably when
// possible and closes the staged router. It is idempotent. Aborting after the
// COMMITTED record is durable is refused because recovery owns that outcome.
func (tx *RouteTx) Abort(cause error) error {
	tx.mu.Lock()
	if tx.state == routetx.StateCommitted {
		tx.mu.Unlock()
		return errors.New("cannot abort a committed route transaction")
	}
	if tx.commitPersisted {
		tx.mu.Unlock()
		return errors.New("the commit record is durable; abort is impossible and recovery will continue")
	}
	if tx.state == routetx.StateAborted {
		tx.mu.Unlock()
		return nil
	}
	causeText := ""
	if cause != nil {
		causeText = cause.Error()
	}
	rec := tx.rec
	var cleanupErr error
	if tx.state == routetx.StatePrepared {
		aborted := rec.WithState(routetx.StateAborted, tx.service.now())
		aborted.AbortDetail = causeText
		if err := tx.service.txLog.Append(aborted); err != nil {
			tx.warnings = append(tx.warnings, "persist abort record: "+err.Error())
		} else {
			tx.rec = aborted
		}
		if tx.router != nil {
			if closeErr := tx.router.Close(); closeErr != nil {
				cleanupErr = fmt.Errorf("close staged router %s: %w", rec.New.Identity().Canonical(), closeErr)
				tx.closeFailures = append(tx.closeFailures, cleanupErr.Error())
				tx.warnings = append(tx.warnings, cleanupErr.Error())
			}
		}
	}
	tx.state = routetx.StateAborted
	tx.abortCause = causeText
	tx.mu.Unlock()
	tx.signalDone()
	return cleanupErr
}

func (tx *RouteTx) addWarning(message string) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	tx.warnings = append(tx.warnings, message)
}

// buildEvidencePlan snapshots the old evidence lease state for the tx view.
func (tx *RouteTx) buildEvidencePlan() {
	disp := &EvidenceDisposition{}
	if tx.rec.Kind != routetx.KindTransition || tx.rec.Old == nil {
		disp.Identity = tx.rec.New.Identity().Canonical()
		disp.Action = EvidenceNone
		tx.evidence = disp
		return
	}
	oldIdentity := tx.rec.Old.Identity()
	disp.Identity = oldIdentity.Canonical()
	record, ok := tx.service.store.Get(oldIdentity)
	if !ok {
		disp.Action = EvidenceNone
		tx.evidence = disp
		return
	}
	disp.Leases = routetx.SortedLeases(record.DeliveryRefs)
	if len(disp.Leases) > 0 {
		disp.Action = EvidenceRetainedLease
		disp.Reason = "active delivery lease(s) protect old evidence from invalidation"
	} else {
		disp.Action = EvidencePlannedInvalidate
		disp.Reason = fmt.Sprintf("route generation replaced by transaction %s", tx.rec.ID)
	}
	tx.evidence = disp
}

// applyEvidenceDisposition performs the evidence side of a committed
// transition. Invalidation is journaled by the store before the in-memory
// record changes; a failure is recorded and the identity enters the retired
// set for later reconciliation.
func (tx *RouteTx) applyEvidenceDisposition() {
	disp := tx.evidence
	if disp == nil || tx.rec.Kind != routetx.KindTransition || tx.rec.Old == nil {
		return
	}
	oldIdentity := tx.rec.Old.Identity()
	reason := fmt.Sprintf("route transition %s: %s", tx.rec.ID, tx.rec.Reason)
	switch disp.Action {
	case EvidencePlannedInvalidate:
		if _, err := tx.service.store.Invalidate(oldIdentity, reason); err != nil {
			disp.Action = EvidenceInvalidationFailed
			disp.Error = err.Error()
			tx.addWarning("old evidence invalidation failed and will be retried: " + err.Error())
			tx.service.addRetired(oldIdentity, tx.rec.ID, reason, err.Error())
		} else {
			disp.Action = EvidenceInvalidated
			disp.Reason = reason
		}
	case EvidenceRetainedLease:
		disp.Reason = reason + "; deferred invalidation after delivery leases release"
		tx.service.addRetired(oldIdentity, tx.rec.ID, reason, "")
	}
}

func (s *Service) addRetired(identity pathspec.Identity, txID, reason, lastError string) {
	key := identity.Canonical()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retired[key] = RetiredEvidence{Identity: identity, TxID: txID, Reason: reason, Since: s.now().UTC(), LastError: lastError}
}

// reconcileRetiredEvidence retries durable invalidation for retired
// generations whose delivery leases have all released. A zero identity
// reconciles every retired entry (used by cleanup).
func (s *Service) reconcileRetiredEvidence(filter pathspec.Identity) {
	filterAll := filter.Generation == 0 && filter.Key.RouteID == ""
	s.mu.RLock()
	pending := make(map[string]RetiredEvidence)
	for key, retired := range s.retired {
		if !filterAll && retired.Identity.Canonical() != filter.Canonical() {
			continue
		}
		pending[key] = retired
	}
	s.mu.RUnlock()

	for key, retired := range pending {
		record, ok := s.store.Get(retired.Identity)
		if !ok {
			s.mu.Lock()
			delete(s.retired, key)
			s.mu.Unlock()
			continue
		}
		if !record.InvalidatedAt.IsZero() {
			s.mu.Lock()
			delete(s.retired, key)
			s.mu.Unlock()
			continue
		}
		if len(record.DeliveryRefs) > 0 {
			// Leases still held; the next acknowledge/cleanup retries.
			continue
		}
		if _, err := s.store.Invalidate(retired.Identity, retired.Reason); err != nil {
			s.mu.Lock()
			retired.LastError = err.Error()
			s.retired[key] = retired
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		delete(s.retired, key)
		s.mu.Unlock()
	}
}

// RouteTransactions returns all known transaction views, oldest first.
func (s *Service) RouteTransactions() []TxView {
	s.txMu.Lock()
	txs := make([]*RouteTx, 0, len(s.txs))
	for _, tx := range s.txs {
		txs = append(txs, tx)
	}
	s.txMu.Unlock()
	views := make([]TxView, 0, len(txs))
	for _, tx := range txs {
		views = append(views, tx.TxView())
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].CreatedAt.Equal(views[j].CreatedAt) {
			return views[i].ID < views[j].ID
		}
		return views[i].CreatedAt.Before(views[j].CreatedAt)
	})
	return views
}

// GetRouteTransaction returns one transaction view.
func (s *Service) GetRouteTransaction(id string) (TxView, bool) {
	s.txMu.Lock()
	tx, ok := s.txs[id]
	s.txMu.Unlock()
	if !ok {
		return TxView{}, false
	}
	return tx.TxView(), true
}

func (s *Service) transactionByID(id string) *RouteTx {
	s.txMu.Lock()
	defer s.txMu.Unlock()
	return s.txs[id]
}

// RecoveryDecision is the per-transaction conclusion of crash recovery.
type RecoveryDecision struct {
	TxID     string       `json:"tx_id"`
	Kind     routetx.Kind `json:"kind"`
	Action   string       `json:"action"` // continue | rollback | settled
	Identity string       `json:"identity,omitempty"`
	Detail   string       `json:"detail,omitempty"`
}

// RecoveryReport summarizes crash recovery.
type RecoveryReport struct {
	RecoveredAt time.Time          `json:"recovered_at"`
	TornTail    bool               `json:"torn_tail"`
	Decisions   []RecoveryDecision `json:"decisions"`
	Continued   int                `json:"continued"`
	RolledBack  int                `json:"rolled_back"`
	Settled     int                `json:"settled"`
	Routes      int                `json:"routes"`
}

// LogReader is implemented by durable logs that can replay their records.
type LogReader interface {
	ReadLog() ([]routetx.Record, bool, error)
}

// RecoverRouteTransactions replays the durable transaction log and resolves
// every unfinished transaction:
//
//   - latest state committed  -> continue: the committed records are folded to
//     the final route set and the registry/table/UDP routers are reconciled
//     to it (idempotent on repeated recovery);
//   - latest state prepared   -> rollback: a live staged transaction is
//     aborted (router closed, ABORTED appended); a log-only intent gets an
//     ABORTED recovery record;
//   - latest state aborted    -> settled.
//
// A torn final log fragment is reported and treated as an incomplete intent.
func (s *Service) RecoverRouteTransactions() (RecoveryReport, error) {
	reader, ok := s.txLog.(LogReader)
	if !ok {
		return RecoveryReport{}, errors.New("route transaction log does not support replay")
	}
	records, tornTail, err := reader.ReadLog()
	if err != nil {
		return RecoveryReport{}, fmt.Errorf("read route transaction log: %w", err)
	}
	decisions := routetx.Fold(records)
	report := RecoveryReport{RecoveredAt: s.now().UTC(), TornTail: tornTail, Decisions: make([]RecoveryDecision, 0, len(decisions))}

	var liveRollback []*RouteTx
	for _, decision := range decisions {
		item := RecoveryDecision{TxID: decision.ID, Kind: decision.Kind, Action: decision.Action, Identity: decision.Record.New.Identity().Canonical()}
		switch decision.Action {
		case routetx.ActionContinue:
			report.Continued++
			item.Detail = "durable commit found; re-applying committed route change"
		case routetx.ActionRollback:
			report.RolledBack++
			item.Detail = "prepared intent without a commit record; rolling back"
			s.txMu.Lock()
			tx := s.txs[decision.ID]
			s.txMu.Unlock()
			if tx != nil && tx.State() == routetx.StatePrepared {
				liveRollback = append(liveRollback, tx)
			}
		case routetx.ActionSettled:
			report.Settled++
			item.Detail = "transaction already aborted"
		}
		report.Decisions = append(report.Decisions, item)
	}

	// Roll back transactions whose staged resources live in this process.
	for _, tx := range liveRollback {
		if err := tx.Abort(errors.New("recovery: prepared transaction has no durable commit")); err != nil {
			// The cleanup failure is already recorded on the tx view.
			_ = err
		}
	}

	// Converge log-only prepared intents (process restart) with ABORTED.
	for _, decision := range decisions {
		if decision.Action != routetx.ActionRollback {
			continue
		}
		s.txMu.Lock()
		_, live := s.txs[decision.ID]
		s.txMu.Unlock()
		if live {
			continue
		}
		aborted := decision.Record.WithState(routetx.StateAborted, s.now())
		aborted.AbortCode = "recovery_rollback"
		aborted.AbortDetail = "no committed record found during crash recovery"
		if err := s.txLog.Append(aborted); err != nil {
			return report, fmt.Errorf("record recovery rollback for transaction %s: %w", decision.ID, err)
		}
		recovered := s.recoveredTx(aborted)
		s.txMu.Lock()
		s.txs[decision.ID] = recovered
		s.txMu.Unlock()
	}

	// Continue committed changes: fold the records to the final desired route
	// set and converge the registry, table and routers to it. This is
	// idempotent and converges even if recovery runs again.
	if err := s.reconcileCommittedRoutes(records); err != nil {
		return report, err
	}

	// Retry any evidence dispositions left pending by the replay.
	s.reconcileRetiredEvidence(pathspec.Identity{})

	report.Routes = len(s.Routes())
	return report, nil
}

func (s *Service) recoveredTx(record routetx.Record) *RouteTx {
	tx := &RouteTx{service: s, done: make(chan struct{}), rec: record, state: record.State, recovered: true}
	tx.signalDone()
	return tx
}

// reconcileCommittedRoutes converges the registry and the visible route table
// to the final desired set implied by all committed transactions. The logical
// operation sequence is replayed into the registry (so later live transitions
// can resolve current keys), while the table is reconciled to the folded
// final route per Key and UDP routers are (re)started only for those final
// generations. Repeated calls converge to the same set.
func (s *Service) reconcileCommittedRoutes(records []routetx.Record) error {
	committed := routetx.CommittedSequence(records)

	// Fold the sequence to the final desired record per path Key. A transition
	// removes the old Key (which may differ from the new Key when route id or
	// family changes) and installs the after definition.
	desired := make(map[string]routetx.Record)
	for _, rec := range committed {
		switch rec.Kind {
		case routetx.KindRegister:
			desired[rec.New.Key.Canonical()] = rec
		case routetx.KindTransition:
			delete(desired, rec.Old.Key.Canonical())
			desired[rec.New.Key.Canonical()] = rec
		}
	}
	keys := make([]string, 0, len(desired))
	for key := range desired {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	// Converge the registry to the final desired definitions. The registry
	// backs transition planning; replaying every historical operation would
	// re-register superseded generations and make a repeated recovery fail on
	// the already-applied target key.
	for _, key := range keys {
		rec := desired[key]
		if _, ok := s.registry.Current(rec.New.Key); !ok {
			if _, err := s.registry.Register(rec.New); err != nil {
				return fmt.Errorf("restore registry route %s: %w", key, err)
			}
		}
	}

	// Retire live entries that no committed transaction desires.
	s.mu.Lock()
	var obsolete []*routeEntry
	for key, entry := range s.routeKeys {
		if _, wanted := desired[key]; !wanted {
			obsolete = append(obsolete, entry)
			s.removeRouteEntryLocked(entry)
		}
	}
	s.mu.Unlock()
	for _, entry := range obsolete {
		if entry.router != nil {
			_ = entry.router.Close()
		}
	}

	// 4) Ensure each desired route is live with its exact committed identity.
	for _, key := range keys {
		rec := desired[key]
		wantDef := rec.New
		wantIdentity := wantDef.Identity().Canonical()

		s.mu.RLock()
		entry := s.routeKeys[key]
		s.mu.RUnlock()
		if entry != nil && entry.identity.Canonical() == wantIdentity && entry.router != nil {
			s.mu.Lock()
			entry.txID = rec.ID
			s.mu.Unlock()
		} else {
			if entry != nil {
				s.mu.Lock()
				s.removeRouteEntryLocked(entry)
				s.mu.Unlock()
				if entry.router != nil {
					_ = entry.router.Close()
				}
			}
			plan, err := pathspec.NewActionPlan(rec.Actions)
			if err != nil {
				return err
			}
			router, err := s.routerFactory(pathspec.RouterConfig{
				Definition: wantDef, Listen: rec.Listen, Keyring: s.keys, Plan: plan, Now: s.now,
			})
			if err != nil {
				return fmt.Errorf("restart recovered router for %s: %w", wantIdentity, err)
			}
			newEntry := &routeEntry{
				identity: wantDef.Identity(), definition: wantDef, router: router,
				transport: pathspec.UDPTransport{Address: router.Address(), Timeout: s.engine.Config.AttemptTimeout},
				txID:      rec.ID,
			}
			s.mu.Lock()
			if live, ok := s.routeKeys[key]; ok && live.identity.Canonical() == wantIdentity {
				s.mu.Unlock()
				_ = router.Close()
			} else {
				s.putRouteEntryLocked(newEntry)
				s.mu.Unlock()
			}
		}

		s.txMu.Lock()
		if _, exists := s.txs[rec.ID]; !exists {
			s.txs[rec.ID] = s.recoveredTx(rec)
		}
		if rec.IdempotencyKey != "" {
			s.idem[rec.IdempotencyKey] = rec.ID
		}
		s.txMu.Unlock()
	}
	return nil
}
