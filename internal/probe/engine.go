package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

type Transport interface {
	Exchange(context.Context, pathspec.ProbeDatagram) (pathspec.TransportResult, error)
}

type NonceSource func() (string, error)

func RandomNonce() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}

type Config struct {
	ConservativeDatagram int           `json:"conservative_datagram"`
	CeilingDatagram      int           `json:"ceiling_datagram"`
	LossRetries          int           `json:"loss_retries"`
	MaximumAttempts      int           `json:"maximum_attempts"`
	EvidenceTTL          time.Duration `json:"evidence_ttl"`
	ReceiptMaxAge        time.Duration `json:"receipt_max_age"`
	AttemptTimeout       time.Duration `json:"attempt_timeout"`
	Strategy             Strategy      `json:"strategy"`
	Backoff              BackoffPolicy `json:"backoff"`
}

func DefaultConfig() Config {
	return Config{
		ConservativeDatagram: 576, CeilingDatagram: 9000, LossRetries: 2,
		MaximumAttempts: 32, EvidenceTTL: 10 * time.Minute,
		ReceiptMaxAge: time.Minute, AttemptTimeout: 250 * time.Millisecond,
		Strategy: DefaultStrategy(), Backoff: DefaultBackoffPolicy(),
	}
}

func (c Config) Validate() error {
	if c.ConservativeDatagram <= 0 || c.CeilingDatagram <= c.ConservativeDatagram {
		return errors.New("conservative datagram must be positive and below ceiling")
	}
	if c.LossRetries < 0 || c.MaximumAttempts <= 0 {
		return errors.New("loss retries cannot be negative and maximum attempts must be positive")
	}
	if c.EvidenceTTL < 0 || c.ReceiptMaxAge <= 0 || c.AttemptTimeout <= 0 {
		return errors.New("invalid evidence or timeout duration")
	}
	if err := c.Strategy.Validate(); err != nil {
		return err
	}
	return c.Backoff.Validate()
}

type Attempt struct {
	Number       uint64            `json:"number"`
	Nonce        string            `json:"nonce"`
	DatagramSize int               `json:"datagram_size"`
	Phase        Phase             `json:"phase"`
	Outcome      cache.OutcomeKind `json:"outcome"`
	ObservedMax  int               `json:"observed_max,omitempty"`
	ReceiptSeq   uint64            `json:"receipt_sequence,omitempty"`
	Elapsed      time.Duration     `json:"elapsed"`
	Detail       string            `json:"detail,omitempty"`
	BoundsBefore Bounds            `json:"bounds_before"`
	BoundsAfter  Bounds            `json:"bounds_after"`
}

type ResultStatus string

const (
	StatusProven    ResultStatus = "proven"
	StatusFallback  ResultStatus = "fallback"
	StatusLimited   ResultStatus = "attempt_limit"
	StatusWaiting   ResultStatus = "backoff_wait"
	StatusBlackhole ResultStatus = "blackhole"
)

type Proof struct {
	Identity          pathspec.Identity `json:"identity"`
	Status            ResultStatus      `json:"status"`
	PublishedDatagram int               `json:"published_datagram"`
	ConservativeSeed  int               `json:"conservative_seed,omitempty"`
	ProvenSafe        int               `json:"proven_safe"`
	ProvenTooBig      int               `json:"proven_too_big,omitempty"`
	Backoff           *BackoffReport    `json:"backoff,omitempty"`
	Attempts          []Attempt         `json:"attempts"`
	StartedAt         time.Time         `json:"started_at"`
	CompletedAt       time.Time         `json:"completed_at"`
	FallbackReason    string            `json:"fallback_reason,omitempty"`
}

func (p Proof) Validate() error {
	if err := p.Identity.Validate(); err != nil {
		return err
	}
	if p.PublishedDatagram <= 0 || p.PublishedDatagram > p.ProvenSafe {
		return errors.New("proof published value is outside proven safe range")
	}
	if p.ConservativeSeed > 0 && p.PublishedDatagram < p.ConservativeSeed {
		return errors.New("proof published value is below the explicit conservative seed")
	}
	if p.ProvenTooBig > 0 && p.ProvenTooBig <= p.ProvenSafe {
		return errors.New("proof bounds overlap")
	}
	if p.StartedAt.IsZero() || p.CompletedAt.Before(p.StartedAt) {
		return errors.New("invalid proof times")
	}
	if len(p.Attempts) == 0 && p.Status != StatusWaiting {
		return errors.New("proof must contain at least one attempt")
	}
	if p.Backoff != nil && p.Backoff.Stage == cache.BackoffStageBlackhole && p.Backoff.DegradedToSeed {
		if p.ConservativeSeed <= 0 || p.PublishedDatagram != p.ConservativeSeed {
			return errors.New("black-hole proof must publish exactly the conservative seed")
		}
	}
	return nil
}

type Engine struct {
	Config Config
	Store  *cache.Store
	Keys   *verify.Keyring
	Now    func() time.Time
	Nonce  NonceSource
}

func (e *Engine) prepare() error {
	if err := e.Config.Validate(); err != nil {
		return err
	}
	if e.Store == nil || e.Keys == nil {
		return errors.New("probe engine requires evidence store and receipt keyring")
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Nonce == nil {
		e.Nonce = RandomNonce
	}
	return nil
}

func (e *Engine) Run(ctx context.Context, def pathspec.Definition, transport Transport) (Proof, error) {
	if err := e.prepare(); err != nil {
		return Proof{}, err
	}
	// Normalize a local copy so concurrent Runs for unrelated paths never
	// mutate the shared Engine configuration.
	backoffPolicy := e.Config.Backoff.Normalize()
	if err := def.Validate(); err != nil {
		return Proof{}, err
	}
	if transport == nil {
		return Proof{}, errors.New("probe transport is required")
	}
	if e.Config.ConservativeDatagram <= def.PacketOverhead() {
		return Proof{}, fmt.Errorf("conservative datagram %d leaves no payload after overhead %d", e.Config.ConservativeDatagram, def.PacketOverhead())
	}
	identity := def.Identity()
	startedAt := e.Now().UTC()
	record, ok := e.Store.Get(identity)
	if !ok {
		var err error
		record, err = e.Store.Seed(identity, e.Config.ConservativeDatagram, e.Config.EvidenceTTL)
		if err != nil {
			return Proof{}, err
		}
	} else if !record.Active(startedAt) {
		return Proof{}, errors.New("existing evidence is expired or invalidated; seed a new generation")
	}
	previousBackoff := record.Backoff
	// Backoff gate: while a scheduled retry is not yet due, send no probes and
	// report the next allowed attempt time together with the stage reason.
	if !previousBackoff.Due(startedAt) {
		return e.waitingProof(identity, record, previousBackoff, startedAt)
	}
	bounds := Bounds{Safe: record.ProvenSafe, TooBig: record.ProvenTooBig, Ceiling: e.Config.CeilingDatagram, LastTried: 0}
	if bounds.TooBig > bounds.Ceiling+1 {
		bounds.TooBig = 0
	}
	// A black-hole generation is re-probed from the explicit conservative
	// floor instead of resuming the stale high-water interval: the path must
	// prove reachability again before larger sizes are trusted.
	recoveringFromBlackhole := previousBackoff.Stage == cache.BackoffStageBlackhole && previousBackoff.DegradedToSeed
	if recoveringFromBlackhole {
		bounds.Safe = record.ConservativeSeed
		bounds.TooBig = 0
	}
	proof := Proof{Identity: identity, ConservativeSeed: record.ConservativeSeed, StartedAt: startedAt}
	baseAttempt := record.LastAttempt
	var (
		untrustedReason string
		lossBudgetBreak bool
		trustedReceipts int
	)
	for len(proof.Attempts) < e.Config.MaximumAttempts {
		next, phase, err := e.Config.Strategy.Next(bounds)
		if err != nil {
			return Proof{}, err
		}
		if phase == PhaseComplete || next == bounds.Safe {
			break
		}
		nonce, err := e.Nonce()
		if err != nil {
			return Proof{}, err
		}
		attemptNo := baseAttempt + uint64(len(proof.Attempts)) + 1
		before := bounds
		attemptCtx, cancel := context.WithTimeout(ctx, e.Config.AttemptTimeout)
		wire := pathspec.ProbeDatagram{Version: 1, Path: identity.Key.Digest(), Generation: identity.Generation, Nonce: nonce, Attempt: attemptNo, DeclaredSize: next}
		result, exchangeErr := transport.Exchange(attemptCtx, wire)
		cancel()
		attempt := Attempt{Number: attemptNo, Nonce: nonce, DatagramSize: next, Phase: phase, Elapsed: result.Elapsed, BoundsBefore: before}
		evidence := cache.Evidence{Attempt: attemptNo, Nonce: nonce, DatagramSize: next, At: e.Now().UTC()}
		switch {
		case exchangeErr != nil:
			if errors.Is(exchangeErr, context.DeadlineExceeded) || errors.Is(exchangeErr, context.Canceled) {
				attempt.Outcome = cache.OutcomeDrop
				attempt.Detail = "no receipt before attempt deadline"
				evidence.Kind = cache.OutcomeDrop
				evidence.Detail = attempt.Detail
				bounds.DropStreak++
				if bounds.DropStreak > e.Config.LossRetries {
					lossBudgetBreak = true
				}
			} else {
				return Proof{}, exchangeErr
			}
		case result.Receipt == nil:
			return Proof{}, errors.New("transport returned neither error nor receipt")
		default:
			receipt := *result.Receipt
			verifyErr := e.Keys.Verify(receipt, verify.VerifyOptions{
				Now: e.Now().UTC(), MaxAge: e.Config.ReceiptMaxAge,
				ExpectedPath: identity.Key.Digest(), ExpectedGen: identity.Generation,
				ExpectedNonce: nonce, ExpectedSize: next, MinimumSequence: record.LastReceiptSeq + 1,
			})
			if verifyErr != nil {
				attempt.Outcome = cache.OutcomeUntrusted
				attempt.Detail = verifyErr.Error()
				evidence.Kind = cache.OutcomeUntrusted
				evidence.Detail = verifyErr.Error()
				untrustedReason = "router returned an untrusted receipt"
			} else {
				evidence.ReceiptSeq = receipt.Claims.Sequence
				attempt.ReceiptSeq = receipt.Claims.Sequence
				switch receipt.Claims.Kind {
				case verify.ReceiptAck:
					attempt.Outcome = cache.OutcomeAck
					evidence.Kind = cache.OutcomeAck
					bounds.Safe = next
					bounds.DropStreak = 0
					trustedReceipts++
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
					trustedReceipts++
				default:
					attempt.Outcome = cache.OutcomeUntrusted
					evidence.Kind = cache.OutcomeUntrusted
					attempt.Detail = "router rejected probe"
					evidence.Detail = attempt.Detail
					untrustedReason = attempt.Detail
				}
			}
		}
		bounds.LastTried = next
		attempt.BoundsAfter = bounds
		record, err = e.Store.RecordOutcome(identity, evidence)
		if err != nil {
			return Proof{}, err
		}
		proof.Attempts = append(proof.Attempts, attempt)
		if lossBudgetBreak || untrustedReason != "" {
			break
		}
	}
	if len(proof.Attempts) == 0 {
		return Proof{}, errors.New("probe had no work because existing bounds were already converged")
	}

	settledAt := e.Now().UTC()
	status := StatusProven
	fallbackReason := ""
	settleBackoff := cache.HealthyBackoff()
	published := bounds.Safe

	switch {
	case untrustedReason != "":
		// An untrusted receipt is a security ambiguity, not packet loss: it
		// never drives the loss stage machine. A trusted receipt earlier in
		// the same round already restored the path, so clear the schedule.
		status = StatusFallback
		fallbackReason = untrustedReason
		if trustedReceipts > 0 {
			settleBackoff = cache.HealthyBackoff()
		} else {
			settleBackoff = previousBackoff
		}
		published = bounds.Safe
	case lossBudgetBreak:
		settleBackoff = backoffPolicy.AdvanceLoss(previousBackoff, settledAt, bounds.DropStreak)
		switch settleBackoff.Stage {
		case cache.BackoffStageBlackhole:
			status = StatusBlackhole
			// Explicit downgrade to the conservative seed; CommitProbeRound
			// rejects any attempt to publish above the proven interval.
			published = record.ConservativeSeed
			fallbackReason = settleBackoff.Reason
		default:
			status = StatusFallback
			// Brief loss: keep the proven safe value untouched.
			published = bounds.Safe
			fallbackReason = settleBackoff.Reason
		}
	case len(proof.Attempts) >= e.Config.MaximumAttempts && !bounds.Converged():
		status = StatusLimited
		fallbackReason = "maximum attempts reached"
		if trustedReceipts == 0 {
			settleBackoff = backoffPolicy.AdvanceLoss(previousBackoff, settledAt, bounds.DropStreak)
			if settleBackoff.Stage == cache.BackoffStageBlackhole {
				status = StatusBlackhole
				published = record.ConservativeSeed
				fallbackReason = settleBackoff.Reason
			}
		}
	default:
		// The round converged or completed its strategy step on trusted
		// receipts: recover the normal stage and publish the new proven safe.
		status = StatusProven
		settleBackoff = cache.HealthyBackoff()
		published = bounds.Safe
	}

	committed, err := e.Store.CommitProbeRound(identity, published, e.Config.EvidenceTTL, settleBackoff)
	if err != nil {
		return Proof{}, err
	}
	report := NewBackoffReport(settleBackoff, settledAt, committed.ConservativeSeed, published)
	proof.Status = status
	proof.PublishedDatagram = committed.PublishedDatagram
	proof.ConservativeSeed = committed.ConservativeSeed
	proof.ProvenSafe = committed.ProvenSafe
	proof.ProvenTooBig = committed.ProvenTooBig
	proof.Backoff = &report
	proof.CompletedAt = settledAt
	proof.FallbackReason = fallbackReason
	if err := proof.Validate(); err != nil {
		return Proof{}, err
	}
	return proof, nil
}

// waitingProof builds the no-traffic response returned when a per-path
// backoff gate has not opened yet.
func (e *Engine) waitingProof(identity pathspec.Identity, record cache.Record, state cache.Backoff, now time.Time) (Proof, error) {
	report := NewBackoffReport(state, now, record.ConservativeSeed, record.PublishedDatagram)
	proof := Proof{
		Identity:          identity,
		Status:            StatusWaiting,
		PublishedDatagram: record.PublishedDatagram,
		ConservativeSeed:  record.ConservativeSeed,
		ProvenSafe:        record.ProvenSafe,
		ProvenTooBig:      record.ProvenTooBig,
		Backoff:           &report,
		StartedAt:         now,
		CompletedAt:       now,
		FallbackReason:    state.Reason,
	}
	if err := proof.Validate(); err != nil {
		return Proof{}, err
	}
	return proof, nil
}

// Service serializes probes per logical path generation while allowing probes
// for unrelated paths to proceed independently.
type Service struct {
	engine *Engine
	mu     sync.Mutex
	active map[string]*activeProbe
}

type activeProbe struct {
	done  chan struct{}
	proof Proof
	err   error
}

func NewService(engine *Engine) (*Service, error) {
	if engine == nil {
		return nil, errors.New("probe engine is required")
	}
	if err := engine.prepare(); err != nil {
		return nil, err
	}
	return &Service{engine: engine, active: make(map[string]*activeProbe)}, nil
}

func (s *Service) Measure(ctx context.Context, def pathspec.Definition, transport Transport) (Proof, error) {
	key := def.Identity().Canonical()
	s.mu.Lock()
	if running, ok := s.active[key]; ok {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return Proof{}, ctx.Err()
		case <-running.done:
			return running.proof, running.err
		}
	}
	running := &activeProbe{done: make(chan struct{})}
	s.active[key] = running
	s.mu.Unlock()

	running.proof, running.err = s.engine.Run(ctx, def, transport)
	close(running.done)
	s.mu.Lock()
	delete(s.active, key)
	s.mu.Unlock()
	return running.proof, running.err
}
