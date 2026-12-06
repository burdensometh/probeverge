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
}

func DefaultConfig() Config {
	return Config{
		ConservativeDatagram: 576, CeilingDatagram: 9000, LossRetries: 2,
		MaximumAttempts: 32, EvidenceTTL: 10 * time.Minute,
		ReceiptMaxAge: time.Minute, AttemptTimeout: 250 * time.Millisecond,
		Strategy: DefaultStrategy(),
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
	return c.Strategy.Validate()
}

type Attempt struct {
	Number       uint64            `json:"number"`
	Nonce        string            `json:"nonce"`
	DatagramSize int               `json:"datagram_size"`
	Phase        Phase             `json:"phase"`
	Outcome      cache.OutcomeKind `json:"outcome"`
	ObservedMax  int               `json:"observed_max,omitempty"`
	ReceiptSeq   uint64            `json:"receipt_sequence,omitempty"`
	// ReceiptKeyID/ReceiptKeyGeneration name the key generation that signed
	// the receipt; AcceptanceReason is the keyring's stable adjudication code.
	ReceiptKeyID         string `json:"receipt_key_id,omitempty"`
	ReceiptKeyGeneration uint64 `json:"receipt_key_generation,omitempty"`
	AcceptanceReason     string `json:"acceptance_reason,omitempty"`
	// Compact aliases for key provenance on each attempt.
	KeyID         string        `json:"key_id,omitempty"`
	KeyGeneration uint64        `json:"key_generation,omitempty"`
	Reason        string        `json:"reason,omitempty"`
	Elapsed       time.Duration `json:"elapsed"`
	Detail        string        `json:"detail,omitempty"`
	BoundsBefore  Bounds        `json:"bounds_before"`
	BoundsAfter   Bounds        `json:"bounds_after"`
}

type ResultStatus string

const (
	StatusProven   ResultStatus = "proven"
	StatusFallback ResultStatus = "fallback"
	StatusLimited  ResultStatus = "attempt_limit"
)

type Proof struct {
	Identity          pathspec.Identity `json:"identity"`
	Status            ResultStatus      `json:"status"`
	PublishedDatagram int               `json:"published_datagram"`
	ProvenSafe        int               `json:"proven_safe"`
	ProvenTooBig      int               `json:"proven_too_big,omitempty"`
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
	if p.ProvenTooBig > 0 && p.ProvenTooBig <= p.ProvenSafe {
		return errors.New("proof bounds overlap")
	}
	if p.StartedAt.IsZero() || p.CompletedAt.Before(p.StartedAt) {
		return errors.New("invalid proof times")
	}
	if len(p.Attempts) == 0 {
		return errors.New("proof must contain at least one attempt")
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
	record, ok := e.Store.Get(identity)
	if !ok {
		var err error
		record, err = e.Store.Seed(identity, e.Config.ConservativeDatagram, e.Config.EvidenceTTL)
		if err != nil {
			return Proof{}, err
		}
	} else if !record.Active(e.Now().UTC()) {
		return Proof{}, errors.New("existing evidence is expired or invalidated; seed a new generation")
	}
	bounds := Bounds{Safe: record.ProvenSafe, TooBig: record.ProvenTooBig, Ceiling: e.Config.CeilingDatagram, LastTried: 0}
	if bounds.TooBig > bounds.Ceiling+1 {
		bounds.TooBig = 0
	}
	proof := Proof{Identity: identity, StartedAt: e.Now().UTC()}
	baseAttempt := record.LastAttempt
	var fallbackReason string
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
		// Bind the probe to the key generation active when it is issued. The
		// router answers with that generation's key; if a rotation happens while
		// the attempt is in flight, the old receipt remains verifiable through
		// the old generation's grace window.
		wire.KeyID = e.Keys.ActiveID()
		wire.KeyGeneration = e.Keys.ActiveGeneration()
		result, exchangeErr := transport.Exchange(attemptCtx, wire)
		cancel()
		attempt := Attempt{Number: attemptNo, Nonce: nonce, DatagramSize: next, Phase: phase, Elapsed: result.Elapsed, BoundsBefore: before}
		evidence := cache.Evidence{Attempt: attemptNo, Nonce: nonce, DatagramSize: next, At: e.Now().UTC()}
		if exchangeErr != nil {
			if errors.Is(exchangeErr, context.DeadlineExceeded) || errors.Is(exchangeErr, context.Canceled) {
				attempt.Outcome = cache.OutcomeDrop
				attempt.Detail = "no receipt before attempt deadline"
				evidence.Kind = cache.OutcomeDrop
				evidence.Detail = attempt.Detail
				bounds.DropStreak++
				if bounds.DropStreak > e.Config.LossRetries {
					fallbackReason = fmt.Sprintf("loss budget exceeded at datagram %d", next)
				}
			} else {
				return Proof{}, exchangeErr
			}
		} else if result.Receipt == nil {
			return Proof{}, errors.New("transport returned neither error nor receipt")
		} else {
			receipt := *result.Receipt
			verdict, verifyErr := e.Keys.VerifyDetailed(receipt, verify.VerifyOptions{
				Now: e.Now().UTC(), MaxAge: e.Config.ReceiptMaxAge,
				ExpectedPath: identity.Key.Digest(), ExpectedGen: identity.Generation,
				ExpectedNonce: nonce, ExpectedSize: next, MinimumSequence: record.LastReceiptSeq + 1,
			})
			attempt.ReceiptKeyID = verdict.KeyID
			attempt.ReceiptKeyGeneration = verdict.KeyGeneration
			attempt.AcceptanceReason = verdict.Code
			attempt.KeyID = verdict.KeyID
			attempt.KeyGeneration = verdict.KeyGeneration
			attempt.Reason = verdict.Code
			evidence.ReceiptKeyID = verdict.KeyID
			evidence.ReceiptKeyGeneration = verdict.KeyGeneration
			evidence.AcceptanceReason = verdict.Code
			evidence.KeyID = verdict.KeyID
			evidence.KeyGeneration = verdict.KeyGeneration
			evidence.Reason = verdict.Code
			if verifyErr != nil {
				attempt.Outcome = cache.OutcomeUntrusted
				attempt.Detail = verifyErr.Error()
				evidence.Kind = cache.OutcomeUntrusted
				evidence.Detail = verifyErr.Error()
				fallbackReason = "router returned an untrusted receipt"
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
			}
		}
		bounds.LastTried = next
		attempt.BoundsAfter = bounds
		var storeErr error
		record, storeErr = e.Store.RecordOutcome(identity, evidence)
		if storeErr != nil {
			return Proof{}, storeErr
		}
		proof.Attempts = append(proof.Attempts, attempt)
		if fallbackReason != "" {
			break
		}
	}
	if len(proof.Attempts) == 0 {
		return Proof{}, errors.New("probe had no work because existing bounds were already converged")
	}
	status := StatusProven
	if fallbackReason != "" {
		status = StatusFallback
	} else if len(proof.Attempts) >= e.Config.MaximumAttempts && !bounds.Converged() {
		status = StatusLimited
		fallbackReason = "maximum attempts reached"
	}
	published := bounds.Safe
	record, err := e.Store.Publish(identity, published, e.Config.EvidenceTTL)
	if err != nil {
		return Proof{}, err
	}
	proof.Status = status
	proof.PublishedDatagram = record.PublishedDatagram
	proof.ProvenSafe = record.ProvenSafe
	proof.ProvenTooBig = record.ProvenTooBig
	proof.CompletedAt = e.Now().UTC()
	proof.FallbackReason = fallbackReason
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
