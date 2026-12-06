package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/budget"
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
	"probeverge/internal/verify"
)

type RouteView struct {
	Definition     pathspec.Definition `json:"definition"`
	BudgetContract budget.Contract     `json:"budget_contract"`
	Evidence       *cache.Record       `json:"evidence,omitempty"`
	Router         string              `json:"router,omitempty"`
}

type Delivery struct {
	MessageID        string             `json:"message_id"`
	Identity         pathspec.Identity  `json:"identity"`
	BudgetContract   budget.Contract    `json:"budget_contract"`
	PublishedBudget  int                `json:"published_budget"`
	ProtocolOverhead int                `json:"protocol_overhead"`
	PayloadCapacity  int                `json:"payload_capacity"`
	Frames           []fragment.Frame   `json:"frames"`
	Receipts         []assembly.Receipt `json:"receipts,omitempty"`
	OriginalDigest   string             `json:"original_digest"`
	CompletedDigest  string             `json:"completed_digest,omitempty"`
	ByteEqual        bool               `json:"byte_equal"`
}

type Service struct {
	mu         sync.RWMutex
	now        func() time.Time
	registry   *pathspec.Registry
	store      *cache.Store
	keys       *verify.Keyring
	engine     *probe.Engine
	probes     *probe.Service
	assembly   *assembly.Manager
	routers    map[string]*pathspec.LoopbackRouter
	transports map[string]pathspec.UDPTransport
}

type Options struct {
	Now          func() time.Time
	Journal      cache.Journal
	ReceiptKeyID string
	ReceiptKey   []byte
	ProbeConfig  probe.Config
	Limits       assembly.Limits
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
	service := &Service{
		now: options.Now, registry: pathspec.NewRegistry(options.Now), store: store,
		keys: keys, engine: engine, probes: probes, routers: make(map[string]*pathspec.LoopbackRouter),
		transports: make(map[string]pathspec.UDPTransport),
	}
	manager, err := assembly.NewManager(options.Limits, service.fragmentPolicy, store, options.Now)
	if err != nil {
		return nil, err
	}
	service.assembly = manager
	return service, nil
}

func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	for id, router := range s.routers {
		if err := router.Close(); err != nil && first == nil {
			first = fmt.Errorf("close router %s: %w", id, err)
		}
	}
	s.routers = make(map[string]*pathspec.LoopbackRouter)
	s.transports = make(map[string]pathspec.UDPTransport)
	return first
}

type RegisterRouteRequest struct {
	Definition pathspec.Definition      `json:"definition"`
	Listen     string                   `json:"listen,omitempty"`
	Actions    []pathspec.PlannedAction `json:"actions,omitempty"`
}

func (s *Service) RegisterRoute(request RegisterRouteRequest) (RouteView, error) {
	definition := request.Definition
	if definition.Generation == 0 {
		definition.Generation = 1
	}
	if definition.CreatedAt.IsZero() {
		definition.CreatedAt = s.now().UTC()
	}
	if definition.EvidenceTTL == 0 {
		definition.EvidenceTTL = s.engine.Config.EvidenceTTL
	}
	definition.Key.Target = normalizeEndpoint(definition.Key.Target, definition.Key.Family)
	definition.Key.Source = normalizeEndpoint(definition.Key.Source, definition.Key.Family)
	registered, err := s.registry.Register(definition)
	if err != nil {
		return RouteView{}, err
	}
	plan, err := pathspec.NewActionPlan(request.Actions)
	if err != nil {
		return RouteView{}, err
	}
	router, err := pathspec.StartLoopbackRouter(pathspec.RouterConfig{Definition: registered, Listen: request.Listen, Keyring: s.keys, Plan: plan, Now: s.now})
	if err != nil {
		return RouteView{}, err
	}
	identityKey := registered.Identity().Canonical()
	s.mu.Lock()
	s.routers[identityKey] = router
	s.transports[identityKey] = pathspec.UDPTransport{Address: router.Address(), Timeout: s.engine.Config.AttemptTimeout}
	s.mu.Unlock()
	return routeView(registered, router.Address(), nil), nil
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

// contractFor resolves the versioned packet-budget contract for a route
// definition. Definitions reaching the service have already been validated by
// the registry, so a failure yields the zero contract (the caller surfaces the
// original validation error earlier).
func contractFor(definition pathspec.Definition) budget.Contract {
	return budget.ForDefinition(definition)
}

func routeView(definition pathspec.Definition, routerAddress string, evidence *cache.Record) RouteView {
	view := RouteView{Definition: definition, BudgetContract: contractFor(definition), Router: routerAddress}
	if evidence != nil {
		copyRecord := *evidence
		view.Evidence = &copyRecord
	}
	return view
}

type TransitionRouteRequest struct {
	Current pathspec.Key             `json:"current"`
	Next    pathspec.Definition      `json:"next"`
	Reason  string                   `json:"reason"`
	Listen  string                   `json:"listen,omitempty"`
	Actions []pathspec.PlannedAction `json:"actions,omitempty"`
}

func (s *Service) TransitionRoute(request TransitionRouteRequest) (RouteView, error) {
	current, ok := s.registry.Current(request.Current)
	if !ok {
		return RouteView{}, errors.New("current route not found")
	}
	request.Next.Key.Source = normalizeEndpoint(request.Next.Key.Source, request.Next.Key.Family)
	request.Next.Key.Target = normalizeEndpoint(request.Next.Key.Target, request.Next.Key.Family)
	change, err := s.registry.Transition(request.Current, request.Next, request.Reason)
	if err != nil {
		return RouteView{}, err
	}
	plan, err := pathspec.NewActionPlan(request.Actions)
	if err != nil {
		return RouteView{}, err
	}
	router, err := pathspec.StartLoopbackRouter(pathspec.RouterConfig{Definition: change.After, Listen: request.Listen, Keyring: s.keys, Plan: plan, Now: s.now})
	if err != nil {
		return RouteView{}, err
	}
	oldIdentity := current.Identity()
	s.mu.Lock()
	if oldRouter := s.routers[oldIdentity.Canonical()]; oldRouter != nil {
		_ = oldRouter.Close()
	}
	delete(s.routers, oldIdentity.Canonical())
	delete(s.transports, oldIdentity.Canonical())
	s.routers[change.After.Identity().Canonical()] = router
	s.transports[change.After.Identity().Canonical()] = pathspec.UDPTransport{Address: router.Address(), Timeout: s.engine.Config.AttemptTimeout}
	s.mu.Unlock()
	if old, exists := s.store.Get(oldIdentity); exists && len(old.DeliveryRefs) == 0 {
		_, _ = s.store.Invalidate(oldIdentity, request.Reason)
	}
	return routeView(change.After, router.Address(), nil), nil
}

func (s *Service) Measure(ctx context.Context, key pathspec.Key) (probe.Proof, error) {
	definition, ok := s.registry.Current(key)
	if !ok {
		return probe.Proof{}, errors.New("route not found")
	}
	s.mu.RLock()
	transport, ok := s.transports[definition.Identity().Canonical()]
	s.mu.RUnlock()
	if !ok {
		return probe.Proof{}, errors.New("route has no active loopback transport")
	}
	return s.probes.Measure(ctx, definition, transport)
}

func (s *Service) Routes() []RouteView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	views := make([]RouteView, 0, len(s.routers))
	for identityKey, router := range s.routers {
		definition := router.Definition()
		var evidence *cache.Record
		if record, ok := s.store.Get(definition.Identity()); ok {
			copyRecord := record
			evidence = &copyRecord
		}
		views = append(views, routeView(definition, router.Address(), evidence))
		_ = identityKey
	}
	sort.Slice(views, func(i, j int) bool {
		return views[i].Definition.Identity().Canonical() < views[j].Definition.Identity().Canonical()
	})
	return views
}

func (s *Service) Route(identity pathspec.Identity) (RouteView, bool) {
	s.mu.RLock()
	router, ok := s.routers[identity.Canonical()]
	s.mu.RUnlock()
	if !ok {
		return RouteView{}, false
	}
	view := routeView(router.Definition(), router.Address(), nil)
	if record, exists := s.store.Get(identity); exists {
		copyRecord := record
		view.Evidence = &copyRecord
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
	bw, err := fragment.NewBudget(view.Definition, record)
	if err != nil {
		return Delivery{}, err
	}
	frames, err := fragment.Split(request.Data, bw, fragment.SplitOptions{MessageID: request.MessageID})
	if err != nil {
		return Delivery{}, err
	}
	return Delivery{
		MessageID: frames[0].Header.MessageID, Identity: request.Identity,
		BudgetContract:  bw.Contract,
		PublishedBudget: bw.PublishedDatagram, ProtocolOverhead: bw.ProtocolOverhead,
		PayloadCapacity: bw.PayloadCapacity, Frames: frames,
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

func (s *Service) Acknowledge(id string) error { return s.assembly.Acknowledge(id) }

func (s *Service) Cleanup() (assembly.CleanupResult, error) { return s.assembly.Cleanup() }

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
	contract, err := budget.FromDefinition(view.Definition)
	if err != nil {
		return fragment.FragmentPolicy{}, err
	}
	return fragment.FragmentPolicy{
		Identity: identity, PublishedDatagram: published,
		ProtocolOverhead: contract.Overhead(), Contract: &contract,
		AllowedContracts: map[string]bool{budget.NameV2: true},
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
