package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
	"probeverge/internal/routetx"
	"probeverge/internal/verify"
)

type RouteView struct {
	Definition  pathspec.Definition `json:"definition"`
	Evidence    *cache.Record       `json:"evidence,omitempty"`
	Router      string              `json:"router,omitempty"`
	Transaction *TxView             `json:"transaction,omitempty"`
}

type Delivery struct {
	MessageID        string             `json:"message_id"`
	Identity         pathspec.Identity  `json:"identity"`
	PublishedBudget  int                `json:"published_budget"`
	ProtocolOverhead int                `json:"protocol_overhead"`
	PayloadCapacity  int                `json:"payload_capacity"`
	Frames           []fragment.Frame   `json:"frames"`
	Receipts         []assembly.Receipt `json:"receipts,omitempty"`
	OriginalDigest   string             `json:"original_digest"`
	CompletedDigest  string             `json:"completed_digest,omitempty"`
	ByteEqual        bool               `json:"byte_equal"`
}

// routeEntry is one complete, fully wired route generation. It is the atomic
// visibility unit: a map swap under Service.mu publishes the whole entry at
// once, so observers never see a registry definition without its router or a
// router without its transport.
type routeEntry struct {
	identity   pathspec.Identity
	definition pathspec.Definition
	router     Router
	transport  pathspec.UDPTransport
	txID       string
}

type Service struct {
	mu       sync.RWMutex // guards routes, the visible route table
	now      func() time.Time
	registry *pathspec.Registry
	store    *cache.Store
	keys     *verify.Keyring
	engine   *probe.Engine
	probes   *probe.Service
	assembly *assembly.Manager
	// routes is the visibility frontier keyed by full Identity canonical
	// (key + generation), used by assembly/policy and Route(identity).
	routes map[string]*routeEntry
	// routeKeys is the same entries keyed by path Key canonical (without
	// generation), used by Measure(Key) and transition resolution. The two
	// indexes are updated together under mu so they never disagree.
	routeKeys map[string]*routeEntry

	// Transaction machinery. txMu guards txs/idem/inflight and serializes
	// commit decisions. Lock order is per-tx mutex -> txMu -> mu; recovery
	// and Close snapshot under txMu and release it before touching a tx.
	txMu          sync.Mutex
	txSeq         atomic.Uint64
	txLog         routetx.Log
	txs           map[string]*RouteTx
	idem          map[string]string
	inflight      map[string]*idemCall
	retired       map[string]RetiredEvidence
	routerFactory RouterFactory
}

type Options struct {
	Now          func() time.Time
	Journal      cache.Journal
	ReceiptKeyID string
	ReceiptKey   []byte
	ProbeConfig  probe.Config
	Limits       assembly.Limits
	// RouteLog persists prepare/commit/abort route transactions. When nil an
	// in-memory log is used (enough for a single process and tests).
	RouteLog routetx.Log
	// RouterFactory starts the UDP router for a prepared transaction. Tests
	// inject a failing or instrumented factory here; production uses the real
	// loopback router.
	RouterFactory RouterFactory
}

func NewService(options Options) (*Service, error) {
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.ReceiptKeyID == "" {
		options.ReceiptKeyID = "local-v1"
	}
	if len(options.ReceiptKey) == 0 {
		sum := sha256.Sum256([]byte("probeverge-local-loopback-key"))
		options.ReceiptKey = sum[:]
	}
	keys, err := verify.NewKeyring(options.ReceiptKeyID, options.ReceiptKey)
	if err != nil {
		return nil, err
	}
	if options.ProbeConfig.ConservativeDatagram == 0 {
		options.ProbeConfig = probe.DefaultConfig()
	}
	if err := options.ProbeConfig.Validate(); err != nil {
		return nil, err
	}
	if options.Limits.MaxMessages == 0 {
		options.Limits = assembly.DefaultLimits()
	}
	if err := options.Limits.Validate(); err != nil {
		return nil, err
	}
	store := cache.NewStore(options.Now, options.Journal)
	engine := &probe.Engine{Config: options.ProbeConfig, Store: store, Keys: keys, Now: options.Now}
	probes, err := probe.NewService(engine)
	if err != nil {
		return nil, err
	}
	routeLog := options.RouteLog
	if routeLog == nil {
		routeLog = routetx.NewMemoryLog()
	}
	routerFactory := options.RouterFactory
	if routerFactory == nil {
		routerFactory = defaultRouterFactory
	}
	service := &Service{
		now: options.Now, registry: pathspec.NewRegistry(options.Now), store: store,
		keys: keys, engine: engine, probes: probes,
		routes:        make(map[string]*routeEntry),
		routeKeys:     make(map[string]*routeEntry),
		txLog:         routeLog,
		txs:           make(map[string]*RouteTx),
		idem:          make(map[string]string),
		inflight:      make(map[string]*idemCall),
		retired:       make(map[string]RetiredEvidence),
		routerFactory: routerFactory,
	}
	manager, err := assembly.NewManager(options.Limits, service.fragmentPolicy, store, options.Now)
	if err != nil {
		return nil, err
	}
	service.assembly = manager
	return service, nil
}

// Close stops every committed router and aborts any transaction left in the
// prepared state. All routers are closed even if one close fails; the returned
// error aggregates every failure with its route identity so shutdown outcomes
// stay explainable instead of losing the first error or leaking sockets.
func (s *Service) Close() error {
	// Snapshot unfinished transactions under txMu, then release it before
	// calling Abort (which takes the per-transaction lock).
	s.txMu.Lock()
	var pending []*RouteTx
	for _, tx := range s.txs {
		if tx.State() == routetx.StatePrepared {
			pending = append(pending, tx)
		}
	}
	s.txMu.Unlock()

	var errs []error
	for _, tx := range pending {
		if err := tx.Abort(errors.New("service shutdown aborted prepared transaction")); err != nil {
			errs = append(errs, fmt.Errorf("abort route transaction %s: %w", tx.ID(), err))
		}
	}

	s.mu.Lock()
	entries := make([]*routeEntry, 0, len(s.routes))
	for _, entry := range s.routes {
		entries = append(entries, entry)
	}
	s.routes = make(map[string]*routeEntry)
	s.routeKeys = make(map[string]*routeEntry)
	s.mu.Unlock()

	for _, entry := range entries {
		if err := entry.router.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close router %s at %s: %w", entry.identity.Canonical(), entry.router.Address(), err))
		}
	}
	return errors.Join(errs...)
}

// putRouteEntryLocked publishes an entry in both indexes. Caller must hold s.mu
// for writing (or be in the single-threaded construction path).
func (s *Service) putRouteEntryLocked(entry *routeEntry) {
	s.routes[entry.identity.Canonical()] = entry
	s.routeKeys[entry.definition.Key.Canonical()] = entry
}

// removeRouteEntryLocked removes an entry from both indexes.
func (s *Service) removeRouteEntryLocked(entry *routeEntry) {
	delete(s.routes, entry.identity.Canonical())
	delete(s.routeKeys, entry.definition.Key.Canonical())
}

type RegisterRouteRequest struct {
	Definition pathspec.Definition      `json:"definition"`
	Listen     string                   `json:"listen,omitempty"`
	Actions    []pathspec.PlannedAction `json:"actions,omitempty"`
	// IdempotencyKey uniquely identifies the registration intent. Retrying the
	// same key with the same payload returns the original transaction result
	// without starting a second router; reuse with a different payload is a
	// conflict. When empty, the route uniqueness check provides the guarantee.
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

// RegisterRoute runs a register lifecycle transaction: validate and persist
// the intent (prepare), start the UDP router outside the visible table, then
// atomically publish registry definition + router + transport (commit). Any
// failure before commit aborts the staged router and leaves the route set
// unchanged.
func (s *Service) RegisterRoute(request RegisterRouteRequest) (RouteView, error) {
	return s.runChange(RouteChange{
		Kind:           routetx.KindRegister,
		IdempotencyKey: request.IdempotencyKey,
		Definition:     request.Definition,
		Reason:         "route registration",
		Listen:         request.Listen,
		Actions:        request.Actions,
	})
}

func normalizeEndpoint(endpoint string, family pathspec.Family) string {
	if endpoint != "" {
		return endpoint
	}
	if family == pathspec.FamilyIPv6 {
		return "[::1]:1"
	}
	return "127.0.0.1:1"
}

type TransitionRouteRequest struct {
	Current        pathspec.Key             `json:"current"`
	Next           pathspec.Definition      `json:"next"`
	Reason         string                   `json:"reason"`
	Listen         string                   `json:"listen,omitempty"`
	Actions        []pathspec.PlannedAction `json:"actions,omitempty"`
	IdempotencyKey string                   `json:"idempotency_key,omitempty"`
}

// TransitionRoute runs a generation-replacement lifecycle transaction. The old
// route stays fully visible and servable until the commit swap; the new route
// appears as one complete entry. Old evidence leases are carried through the
// transaction result and reconciled when their leases release.
func (s *Service) TransitionRoute(request TransitionRouteRequest) (RouteView, error) {
	return s.runChange(RouteChange{
		Kind:           routetx.KindTransition,
		IdempotencyKey: request.IdempotencyKey,
		Current:        request.Current,
		Definition:     request.Next,
		Reason:         request.Reason,
		Listen:         request.Listen,
		Actions:        request.Actions,
	})
}

func (s *Service) Measure(ctx context.Context, key pathspec.Key) (probe.Proof, error) {
	s.mu.RLock()
	entry := s.routeKeys[key.Canonical()]
	var definition pathspec.Definition
	var transport pathspec.UDPTransport
	if entry != nil {
		definition = entry.definition
		transport = entry.transport
	}
	s.mu.RUnlock()
	if entry == nil {
		return probe.Proof{}, errors.New("route not found or has no active transport")
	}
	return s.probes.Measure(ctx, definition, transport)
}

func (s *Service) Routes() []RouteView {
	s.mu.RLock()
	entries := make([]*routeEntry, 0, len(s.routes))
	for _, entry := range s.routes {
		entries = append(entries, entry)
	}
	s.mu.RUnlock()
	views := make([]RouteView, 0, len(entries))
	for _, entry := range entries {
		view := RouteView{Definition: entry.definition, Router: entry.router.Address()}
		if record, ok := s.store.Get(entry.identity); ok {
			copyRecord := record
			view.Evidence = &copyRecord
		}
		if tx := s.transactionByID(entry.txID); tx != nil {
			txView := tx.TxView()
			view.Transaction = &txView
		}
		views = append(views, view)
	}
	sort.Slice(views, func(i, j int) bool {
		return views[i].Definition.Identity().Canonical() < views[j].Definition.Identity().Canonical()
	})
	return views
}

func (s *Service) Route(identity pathspec.Identity) (RouteView, bool) {
	s.mu.RLock()
	entry, ok := s.routes[identity.Canonical()]
	s.mu.RUnlock()
	if !ok {
		return RouteView{}, false
	}
	view := RouteView{Definition: entry.definition, Router: entry.router.Address()}
	if record, exists := s.store.Get(identity); exists {
		view.Evidence = &record
	}
	if tx := s.transactionByID(entry.txID); tx != nil {
		txView := tx.TxView()
		view.Transaction = &txView
	}
	return view, true
}

type FragmentRequest struct {
	Identity  pathspec.Identity `json:"identity"`
	MessageID string            `json:"message_id,omitempty"`
	Data      []byte            `json:"data"`
}

func (s *Service) Fragment(request FragmentRequest) (Delivery, error) {
	view, ok := s.Route(request.Identity)
	if !ok {
		return Delivery{}, errors.New("route generation not active")
	}
	record, err := s.store.Current(request.Identity)
	if err != nil {
		return Delivery{}, err
	}
	budget, err := fragment.NewBudget(view.Definition, record)
	if err != nil {
		return Delivery{}, err
	}
	frames, err := fragment.Split(request.Data, budget, fragment.SplitOptions{MessageID: request.MessageID})
	if err != nil {
		return Delivery{}, err
	}
	return Delivery{
		MessageID: frames[0].Header.MessageID, Identity: request.Identity,
		PublishedBudget: budget.PublishedDatagram, ProtocolOverhead: budget.ProtocolOverhead,
		PayloadCapacity: budget.PayloadCapacity, Frames: frames,
		OriginalDigest: fragment.Digest(request.Data),
	}, nil
}

func (s *Service) Deliver(request FragmentRequest, order []int) (Delivery, error) {
	delivery, err := s.Fragment(request)
	if err != nil {
		return Delivery{}, err
	}
	frames := delivery.Frames
	if len(order) == 0 {
		order = make([]int, len(frames))
		for i := range frames {
			order[i] = len(frames) - i - 1
		}
	}
	for _, index := range order {
		if index < 0 || index >= len(frames) {
			return Delivery{}, fmt.Errorf("delivery order index %d outside frame range", index)
		}
		receipt, err := s.assembly.Accept(frames[index], request.Identity)
		if err != nil {
			return Delivery{}, err
		}
		delivery.Receipts = append(delivery.Receipts, receipt)
	}
	completed, ok := s.assembly.Data(delivery.MessageID)
	if ok {
		delivery.CompletedDigest = fragment.Digest(completed)
		delivery.ByteEqual = delivery.CompletedDigest == delivery.OriginalDigest && len(completed) == len(request.Data)
	}
	return delivery, nil
}

func (s *Service) Accept(frame fragment.Frame, identity pathspec.Identity) (assembly.Receipt, error) {
	return s.assembly.Accept(frame, identity)
}

func (s *Service) Message(id string) (assembly.MessageView, []byte, bool) {
	view, ok := s.assembly.View(id)
	if !ok {
		return assembly.MessageView{}, nil, false
	}
	data, _ := s.assembly.Data(id)
	return view, data, true
}

// Acknowledge releases the completed message's evidence lease. Once the lease
// is gone, any old-generation evidence retired by a transition is reconciled
// (invalidated durably) so the retired path converges to an explained state.
func (s *Service) Acknowledge(id string) error {
	if err := s.assembly.Acknowledge(id); err != nil {
		return err
	}
	if view, ok := s.assembly.View(id); ok {
		s.reconcileRetiredEvidence(view.Identity)
	}
	return nil
}

// Cleanup removes idle messages and releases their leases; afterwards retired
// evidence whose last lease was just released is invalidated.
func (s *Service) Cleanup() (assembly.CleanupResult, error) {
	result, err := s.assembly.Cleanup()
	if err != nil {
		return result, err
	}
	s.reconcileRetiredEvidence(pathspec.Identity{})
	return result, nil
}

func (s *Service) Snapshot() cache.Snapshot { return s.store.Snapshot() }

func (s *Service) Restore(snapshot cache.Snapshot) error {
	if err := snapshot.Validate(); err != nil {
		return err
	}
	return s.store.Replace(snapshot.Records)
}

func (s *Service) fragmentPolicy(identity pathspec.Identity, published int) (fragment.FragmentPolicy, error) {
	record, err := s.store.Current(identity)
	if err != nil {
		return fragment.FragmentPolicy{}, err
	}
	if record.PublishedDatagram != published {
		return fragment.FragmentPolicy{}, fmt.Errorf("fragment budget %d is not current published value %d", published, record.PublishedDatagram)
	}
	view, ok := s.Route(identity)
	if !ok {
		return fragment.FragmentPolicy{}, errors.New("path generation is no longer active")
	}
	return fragment.FragmentPolicy{
		Identity: identity, PublishedDatagram: published,
		ProtocolOverhead: view.Definition.PacketOverhead(),
		AllowedContracts: map[string]bool{"byte-range-v2": true},
		AllowLegacyV1:    false, EvidenceUpdatedAt: record.UpdatedAt,
		MaxEvidenceAge: view.Definition.EvidenceTTL, Now: s.now,
	}, nil
}

func DecodeHexData(value string) ([]byte, error) {
	data, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode hex data: %w", err)
	}
	return data, nil
}
