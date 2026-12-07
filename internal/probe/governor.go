package probe

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

// GovernedReport is the explicit result of a governance-aware measurement.
// It separates the probe state machine outcome from the durable evidence
// state and carries the per-entry budget and pending attribution.
type GovernedReport struct {
	State         MeasureState           `json:"state"`
	EvidenceState string                 `json:"evidence_state"`
	AlreadyProven bool                   `json:"already_proven,omitempty"`
	EntryKey      string                 `json:"entry_key"`
	Policy        GovernancePolicy       `json:"policy"`
	Budget        *cache.BudgetAccount   `json:"budget,omitempty"`
	Window        *WindowStatus          `json:"low_peak,omitempty"`
	Pending       []cache.PendingAttempt `json:"pending,omitempty"`
	Proof         *Proof                 `json:"proof,omitempty"`
	Waited        time.Duration          `json:"waited,omitempty"`
	Reason        string                 `json:"reason,omitempty"`
}

// LateReceiptResult describes how an out-of-band late receipt was handled.
type LateReceiptResult struct {
	Accepted bool                 `json:"accepted"`
	State    string               `json:"state"` // accepted | duplicate | rejected
	Pending  cache.PendingAttempt `json:"pending"`
	Record   cache.Record         `json:"record,omitempty"`
	Evidence *cache.Evidence      `json:"evidence,omitempty"`
	Detail   string               `json:"detail,omitempty"`
}

// Governor runs probes under a per-entry time budget and low-peak gate while
// keeping unresolved attempts attributed for late-receipt settlement.
type Governor struct {
	Engine   *Engine
	Gov      *cache.Governance
	Now      func() time.Time
	WaitTick time.Duration
}

func NewGovernor(engine *Engine, gov *cache.Governance) (*Governor, error) {
	if engine == nil {
		return nil, errors.New("governor requires a probe engine")
	}
	if err := engine.prepare(); err != nil {
		return nil, err
	}
	if gov == nil {
		gov = cache.NewGovernance(engine.Now, cache.NopJournal{})
	}
	now := engine.Now
	if now == nil {
		now = time.Now
	}
	return &Governor{Engine: engine, Gov: gov, Now: now, WaitTick: 20 * time.Millisecond}, nil
}

func (g *Governor) nowUTC() time.Time { return g.Now().UTC() }

// Measure executes one governance-aware probe pass for a route generation.
func (g *Governor) Measure(ctx context.Context, def pathspec.Definition, transport Transport, policy GovernancePolicy) (GovernedReport, error) {
	if err := g.Engine.prepare(); err != nil {
		return GovernedReport{}, err
	}
	if err := def.Validate(); err != nil {
		return GovernedReport{}, err
	}
	if transport == nil {
		return GovernedReport{}, errors.New("probe transport is required")
	}
	if err := policy.Validate(); err != nil {
		return GovernedReport{}, err
	}
	if g.WaitTick <= 0 {
		g.WaitTick = 20 * time.Millisecond
	}
	now := g.nowUTC()
	identity := def.Identity()
	entryKey := def.Key.Canonical()
	report := GovernedReport{EntryKey: entryKey, Policy: policy, EvidenceState: cache.EvidencePending}

	account, err := g.Gov.UpsertAccount(entryKey, policy.Budget)
	if err != nil {
		return GovernedReport{}, err
	}
	report.Budget = &account

	// Rule 1: an already converged, verified value is never re-derived as new
	// evidence. This short-circuit runs before any waiting or probing, so a
	// repeated or delayed request returns the existing proof with zero new
	// attempts and zero budget charge.
	if record, ok := g.Engine.Store.Get(identity); ok && record.Active(now) {
		report.EvidenceState = cache.EvidenceState(record)
		if record.Converged() {
			report.State = MeasureProven
			report.AlreadyProven = true
			pending := g.Gov.ListPending(entryKey)
			report.Pending = pending
			status := g.buildWindowStatus(policy, now, false, 0)
			report.Window = &status
			if accountCopy, ok := g.Gov.Account(entryKey); ok {
				report.Budget = &accountCopy
			}
			return report, nil
		}
	}

	// Rule 2: active probing is restricted to low-peak windows. Waiting only
	// blocks on the schedule; it never manufactures evidence.
	if policy.LowPeak.Enabled && !policy.LowPeak.Allows(now) {
		status := g.buildWindowStatus(policy, now, false, 0)
		report.Window = &status
		if !policy.WaitForWindow {
			report.State = MeasureWindowClosed
			report.Reason = "active probing is only permitted inside the configured low-peak windows"
			report.Pending = g.Gov.ListPending(entryKey)
			return report, nil
		}
		waited, waitErr := g.waitForWindow(ctx, policy)
		report.Waited = waited
		if waitErr != nil && !errors.Is(waitErr, context.DeadlineExceeded) {
			return report, waitErr
		}
		now = g.nowUTC()
		if !policy.LowPeak.Allows(now) {
			report.State = MeasureWaitTimeout
			report.Reason = "low-peak window did not open before the wait budget expired"
			status = g.buildWindowStatus(policy, now, true, waited)
			report.Window = &status
			report.Pending = g.Gov.ListPending(entryKey)
			return report, nil
		}
		status = g.buildWindowStatus(policy, now, true, waited)
		report.Window = &status
	} else {
		status := g.buildWindowStatus(policy, now, false, 0)
		report.Window = &status
	}

	// Rule 3: a spent per-entry budget stops new attempts. Open attempts are
	// already durably attributed and remain available for late settlement.
	if account.Exhausted() {
		report.State = MeasureBudgetExhausted
		report.Reason = "probe time budget is exhausted; unresolved attempts keep their attribution"
		report.Pending = g.Gov.ListPending(entryKey)
		return report, nil
	}

	proof, state, reason, finalAccount, err := g.run(ctx, def, transport, policy, entryKey, account)
	if err != nil {
		return report, err
	}
	report.Budget = &finalAccount
	report.Proof = proof
	report.Reason = reason
	if record, ok := g.Engine.Store.Get(identity); ok {
		report.EvidenceState = cache.EvidenceState(record)
	}
	report.Pending = g.Gov.ListPending(entryKey)
	report.State = state
	return report, nil
}

func (g *Governor) buildWindowStatus(policy GovernancePolicy, at time.Time, waiting bool, waited time.Duration) WindowStatus {
	status := WindowStatus{At: at, Allowed: policy.LowPeak.Allows(at), Waiting: waiting, Waited: waited}
	if policy.LowPeak.Enabled {
		loc, err := policy.LowPeak.Location()
		if err == nil {
			status.Timezone = loc.String()
		}
		if next, ok := policy.LowPeak.NextOpen(at); ok && !status.Allowed {
			status.NextOpenAt = next
		}
	}
	return status
}

func (g *Governor) waitForWindow(ctx context.Context, policy GovernancePolicy) (time.Duration, error) {
	start := g.nowUTC()
	var maxWait time.Time
	if policy.MaxWait > 0 {
		maxWait = start.Add(policy.MaxWait)
	}
	ticker := time.NewTicker(g.WaitTick)
	defer ticker.Stop()
	for {
		now := g.nowUTC()
		if policy.LowPeak.Allows(now) {
			return g.nowUTC().Sub(start), nil
		}
		if !maxWait.IsZero() && !now.Before(maxWait) {
			return now.Sub(start), nil
		}
		select {
		case <-ctx.Done():
			return g.nowUTC().Sub(start), ctx.Err()
		case <-ticker.C:
		}
	}
}

// run executes the expansion/narrowing loop with governance checkpoints.
func (g *Governor) run(ctx context.Context, def pathspec.Definition, transport Transport, policy GovernancePolicy, entryKey string, account cache.BudgetAccount) (*Proof, MeasureState, string, cache.BudgetAccount, error) {
	e := g.Engine
	if err := e.prepare(); err != nil {
		return nil, "", "", account, err
	}
	if e.Config.ConservativeDatagram <= def.PacketOverhead() {
		return nil, "", "", account, fmt.Errorf("conservative datagram %d leaves no payload after overhead %d", e.Config.ConservativeDatagram, def.PacketOverhead())
	}
	identity := def.Identity()
	now := g.nowUTC()
	record, ok := e.Store.Get(identity)
	if !ok {
		seeded, err := e.Store.Seed(identity, e.Config.ConservativeDatagram, e.Config.EvidenceTTL)
		if err != nil {
			return nil, "", "", account, err
		}
		record = seeded
	} else if !record.Active(now) {
		return nil, "", "", account, errors.New("existing evidence is expired or invalidated; seed a new generation")
	}
	bounds := Bounds{Safe: record.ProvenSafe, TooBig: record.ProvenTooBig, Ceiling: e.Config.CeilingDatagram, LastTried: 0}
	if bounds.TooBig > bounds.Ceiling+1 {
		bounds.TooBig = 0
	}
	proof := &Proof{Identity: identity, StartedAt: g.nowUTC()}
	baseAttempt := record.LastAttempt
	var fallbackReason string
	state := MeasureCompleted
	for len(proof.Attempts) < e.Config.MaximumAttempts {
		if err := ctx.Err(); err != nil {
			return proof, "", "", account, err
		}
		if policy.LowPeak.Enabled && !policy.LowPeak.Allows(g.nowUTC()) {
			state = MeasureWindowClosed
			break
		}
		if account.Exhausted() {
			state = MeasureBudgetExhausted
			break
		}
		next, phase, err := e.Config.Strategy.Next(bounds)
		if err != nil {
			return nil, "", "", account, err
		}
		if phase == PhaseComplete || next == bounds.Safe {
			state = MeasureCompleted
			break
		}
		nonce, err := e.Nonce()
		if err != nil {
			return nil, "", "", account, err
		}
		attemptNo := baseAttempt + uint64(len(proof.Attempts)) + 1
		attemptTimeout := e.Config.AttemptTimeout
		if policy.Budget > 0 {
			remaining, unlimited := account.Remaining()
			if !unlimited && remaining < attemptTimeout {
				attemptTimeout = remaining
			}
			if attemptTimeout <= 0 {
				state = MeasureBudgetExhausted
				break
			}
		}
		startedAt := g.nowUTC()
		pending := cache.PendingAttempt{
			EntryKey: entryKey, Identity: identity, Attempt: attemptNo, Nonce: nonce,
			DatagramSize: next, Phase: string(phase), StartedAt: startedAt,
			ValidUntil: startedAt.Add(policy.LateWindow()), BudgetEpoch: account.Epoch,
			State: cache.PendingOpen,
		}
		if err := g.Gov.OpenPending(pending); err != nil {
			return nil, "", "", account, err
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		wire := pathspec.ProbeDatagram{Version: 1, Path: identity.Key.Digest(), Generation: identity.Generation, Nonce: nonce, Attempt: attemptNo, DeclaredSize: next}
		realStart := time.Now()
		result, exchangeErr := transport.Exchange(attemptCtx, wire)
		cancel()
		elapsed := result.Elapsed
		if elapsed <= 0 {
			elapsed = time.Since(realStart)
		}
		charged, _, chargeErr := g.Gov.Charge(entryKey, elapsed)
		if chargeErr != nil {
			return nil, "", "", account, chargeErr
		}
		account = charged
		attempt := Attempt{Number: attemptNo, Nonce: nonce, DatagramSize: next, Phase: phase, Elapsed: elapsed, BoundsBefore: bounds}
		evidence := cache.Evidence{Attempt: attemptNo, Nonce: nonce, DatagramSize: next, At: g.nowUTC()}

		switch {
		case exchangeErr != nil && (errors.Is(exchangeErr, context.DeadlineExceeded) || errors.Is(exchangeErr, context.Canceled)):
			// Ambiguous timeout: the attempt stays open with full attribution
			// so a late receipt can still settle it. No drop evidence is
			// appended yet; the in-memory loss streak still drives fallback.
			attempt.Outcome = cache.OutcomeDrop
			attempt.Detail = "no receipt before attempt deadline; attempt remains pending for a late receipt"
			bounds.DropStreak++
			if bounds.DropStreak > e.Config.LossRetries {
				fallbackReason = fmt.Sprintf("loss budget exceeded at datagram %d", next)
			}
		case exchangeErr != nil:
			return nil, "", "", account, exchangeErr
		case result.Receipt == nil:
			return nil, "", "", account, errors.New("transport returned neither error nor receipt")
		default:
			receipt := *result.Receipt
			verifyErr := e.Keys.Verify(receipt, verify.VerifyOptions{
				Now: g.nowUTC(), MaxAge: e.Config.ReceiptMaxAge,
				ExpectedPath: identity.Key.Digest(), ExpectedGen: identity.Generation,
				ExpectedNonce: nonce, ExpectedSize: next, MinimumSequence: record.LastReceiptSeq + 1,
			})
			if verifyErr != nil {
				attempt.Outcome = cache.OutcomeUntrusted
				attempt.Detail = verifyErr.Error()
				evidence.Kind = cache.OutcomeUntrusted
				evidence.Detail = verifyErr.Error()
				fallbackReason = "router returned an untrusted receipt"
				if _, err := g.Gov.ResolvePending(nonce, cache.PendingSettled, cache.OutcomeUntrusted, verifyErr.Error()); err != nil {
					return nil, "", "", account, err
				}
			} else {
				evidence.ReceiptSeq = receipt.Claims.Sequence
				attempt.ReceiptSeq = receipt.Claims.Sequence
				switch receipt.Claims.Kind {
				case verify.ReceiptAck:
					attempt.Outcome = cache.OutcomeAck
					evidence.Kind = cache.OutcomeAck
					bounds.Safe = next
					bounds.DropStreak = 0
				case verify.ReceiptTooBig:
					attempt.Outcome = cache.OutcomeTooBig
					attempt.ObservedMax = receipt.Claims.ObservedMax
					evidence.Kind = cache.OutcomeTooBig
					evidence.ObservedMax = receipt.Claims.ObservedMax
					upper := next
					if receipt.Claims.ObservedMax+1 < upper {
						upper = receipt.Claims.ObservedMax + 1
					}
					if bounds.TooBig == 0 || upper < bounds.TooBig {
						bounds.TooBig = upper
					}
					bounds.DropStreak = 0
				default:
					attempt.Outcome = cache.OutcomeUntrusted
					evidence.Kind = cache.OutcomeUntrusted
					attempt.Detail = "router rejected probe"
					evidence.Detail = attempt.Detail
					fallbackReason = attempt.Detail
				}
				updated, storeErr := e.Store.RecordOutcome(identity, evidence)
				if storeErr != nil {
					return nil, "", "", account, storeErr
				}
				record = updated
				if _, err := g.Gov.ResolvePending(nonce, cache.PendingSettled, evidence.Kind, "synchronous receipt settled the attempt"); err != nil {
					return nil, "", "", account, err
				}
			}
		}

		bounds.LastTried = next
		attempt.BoundsAfter = bounds
		proof.Attempts = append(proof.Attempts, attempt)
		if fallbackReason != "" {
			state = MeasureFallback
			break
		}
		if account.Exhausted() {
			state = MeasureBudgetExhausted
			break
		}
	}

	if len(proof.Attempts) == 0 {
		return proof, state, fallbackReason, account, errors.New("governed probe had no work to perform")
	}
	status := StatusProven
	switch state {
	case MeasureFallback:
		status = StatusFallback
	case MeasureBudgetExhausted:
		status = StatusBudgetExhausted
		if fallbackReason == "" {
			fallbackReason = "probe time budget reached; unresolved attempts retained"
		}
	case MeasureWindowClosed:
		status = StatusWindowClosed
		if fallbackReason == "" {
			fallbackReason = "low-peak window closed before convergence"
		}
	case MeasureAttemptLimit:
		status = StatusLimited
		fallbackReason = "maximum attempts reached"
	default:
		if len(proof.Attempts) >= e.Config.MaximumAttempts && !bounds.Converged() {
			state = MeasureAttemptLimit
			status = StatusLimited
			fallbackReason = "maximum attempts reached"
		} else {
			state = MeasureCompleted
		}
	}
	published := bounds.Safe
	publishedRecord, err := e.Store.Publish(identity, published, e.Config.EvidenceTTL)
	if err != nil {
		return proof, state, fallbackReason, account, err
	}
	proof.Status = status
	proof.PublishedDatagram = publishedRecord.PublishedDatagram
	proof.ProvenSafe = publishedRecord.ProvenSafe
	proof.ProvenTooBig = publishedRecord.ProvenTooBig
	proof.CompletedAt = g.nowUTC()
	proof.FallbackReason = fallbackReason
	if err := proof.Validate(); err != nil {
		return proof, state, fallbackReason, account, err
	}
	return proof, state, fallbackReason, account, nil
}

// AcceptLateReceipt validates a receipt presented after its original attempt
// was left pending and counts it exactly once when the original attempt is
// still valid. The late outcome is appended at the current evidence
// watermark while retaining the original attempt number via
// Evidence.OriginalAttempt and the durable pending attribution.
func (g *Governor) AcceptLateReceipt(receipt verify.SignedReceipt) (LateReceiptResult, error) {
	if err := g.Engine.prepare(); err != nil {
		return LateReceiptResult{}, err
	}
	now := g.nowUTC()
	nonce := receipt.Claims.Nonce
	pending, ok := g.Gov.GetPending(nonce)
	if !ok {
		return LateReceiptResult{State: "rejected", Detail: "no pending attempt matches the receipt nonce"}, nil
	}
	if pending.State != cache.PendingOpen {
		return LateReceiptResult{State: "duplicate", Pending: pending, Detail: "original attempt already resolved as " + string(pending.State)}, nil
	}
	if now.After(pending.ValidUntil) {
		resolved, err := g.Gov.ResolvePending(nonce, cache.PendingExpired, "", "late receipt arrived after the attempt validity window")
		if err != nil {
			return LateReceiptResult{}, err
		}
		return LateReceiptResult{State: "rejected", Pending: resolved, Detail: "original attempt validity window elapsed"}, nil
	}
	record, _ := g.Engine.Store.Get(pending.Identity)
	verifyErr := g.Engine.Keys.Verify(receipt, verify.VerifyOptions{
		Now: now, MaxAge: g.Engine.Config.ReceiptMaxAge,
		ExpectedPath: pending.Identity.Key.Digest(), ExpectedGen: pending.Identity.Generation,
		ExpectedNonce: pending.Nonce, ExpectedSize: pending.DatagramSize,
	})
	if verifyErr != nil {
		resolved, resolveErr := g.Gov.ResolvePending(nonce, cache.PendingInvalid, cache.OutcomeUntrusted, verifyErr.Error())
		if resolveErr != nil {
			return LateReceiptResult{}, resolveErr
		}
		return LateReceiptResult{State: "rejected", Pending: resolved, Detail: verifyErr.Error()}, nil
	}
	for _, event := range record.Evidence {
		if receipt.Claims.Sequence > 0 && event.ReceiptSeq == receipt.Claims.Sequence {
			resolved, _ := g.Gov.ResolvePending(nonce, cache.PendingInvalid, cache.OutcomeUntrusted, "receipt sequence already recorded")
			return LateReceiptResult{State: "duplicate", Pending: resolved, Detail: "receipt sequence " + fmt.Sprint(receipt.Claims.Sequence) + " was already counted"}, nil
		}
	}
	var kind cache.OutcomeKind
	switch receipt.Claims.Kind {
	case verify.ReceiptAck:
		kind = cache.OutcomeAck
	case verify.ReceiptTooBig:
		kind = cache.OutcomeTooBig
	default:
		kind = cache.OutcomeUntrusted
	}
	evidence := cache.Evidence{
		Attempt:         record.LastAttempt + 1,
		OriginalAttempt: pending.Attempt,
		Nonce:           pending.Nonce,
		DatagramSize:    pending.DatagramSize,
		Kind:            kind,
		ObservedMax:     receipt.Claims.ObservedMax,
		ReceiptSeq:      receipt.Claims.Sequence,
		At:              now,
		Detail:          fmt.Sprintf("late receipt counted for original attempt %d", pending.Attempt),
	}
	updated, err := g.Engine.Store.RecordOutcome(pending.Identity, evidence)
	if err != nil {
		return LateReceiptResult{}, err
	}
	// Advance the published value to the newly proven bound when the late
	// receipt improved it. Publish keeps the proven interval invariants.
	if _, err := g.Engine.Store.Publish(pending.Identity, updated.ProvenSafe, g.Engine.Config.EvidenceTTL); err != nil {
		return LateReceiptResult{}, err
	}
	resolved, err := g.Gov.ResolvePending(nonce, cache.PendingAccepted, kind, "late receipt verified and counted for original attempt "+fmt.Sprint(pending.Attempt))
	if err != nil {
		return LateReceiptResult{}, err
	}
	published, _ := g.Engine.Store.Get(pending.Identity)
	return LateReceiptResult{Accepted: true, State: "accepted", Pending: resolved, Record: published, Evidence: &evidence}, nil
}

// GovernedService serializes governed measurements per exact path generation
// while allowing unrelated entries to run independently, mirroring Service.
type GovernedService struct {
	gov    *Governor
	mu     sync.Mutex
	active map[string]*governedFlight
}

type governedFlight struct {
	done   chan struct{}
	report GovernedReport
	err    error
}

func NewGovernedService(gov *Governor) *GovernedService {
	return &GovernedService{gov: gov, active: make(map[string]*governedFlight)}
}

func (s *GovernedService) Measure(ctx context.Context, def pathspec.Definition, transport Transport, policy GovernancePolicy) (GovernedReport, error) {
	key := def.Identity().Canonical()
	s.mu.Lock()
	if running, ok := s.active[key]; ok {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return GovernedReport{}, ctx.Err()
		case <-running.done:
			return running.report, running.err
		}
	}
	running := &governedFlight{done: make(chan struct{})}
	s.active[key] = running
	s.mu.Unlock()

	running.report, running.err = s.gov.Measure(ctx, def, transport, policy)
	close(running.done)
	s.mu.Lock()
	delete(s.active, key)
	s.mu.Unlock()
	return running.report, running.err
}
