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
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
	"probeverge/internal/verify"
)

type RouteView struct {
	Definition pathspec.Definition `json:"definition"`
	Evidence   *cache.Record       `json:"evidence,omitempty"`
	Router     string              `json:"router,omitempty"`
	Governance *GovernanceView     `json:"governance,omitempty"`
}

// GovernanceView is the shard/route-facing projection of the per-entry probe
// budget, low-peak gate and pending attribution.
type GovernanceView struct {
	Policy        GovernanceConfig       `json:"policy"`
	Budget        BudgetView             `json:"budget"`
	EvidenceState string                 `json:"evidence_state"`
	Converged     bool                   `json:"converged"`
	Window        *probe.WindowStatus    `json:"low_peak,omitempty"`
	PendingCount  int                    `json:"pending_count"`
	Pending       []cache.PendingAttempt `json:"pending,omitempty"`
}

// BudgetView is the JSON-friendly per-entry budget ledger projection.
type BudgetView struct {
	EntryKey  string   `json:"entry_key"`
	Epoch     uint64   `json:"epoch"`
	Total     Duration `json:"total"`
	Consumed  Duration `json:"consumed"`
	Remaining Duration `json:"remaining"`
	Unlimited bool     `json:"unlimited"`
	Exhausted bool     `json:"exhausted"`
}

type Delivery struct {
	MessageID        string             `json:"message_id"`
	Identity         pathspec.Identity  `json:"identity"`
	PublishedBudget  int                `json:"published_budget"`
	ProtocolOverhead int                `json:"protocol_overhead"`
	PayloadCapacity  int                `json:"payload_capacity"`
	EvidenceState    string             `json:"evidence_state"`
	Converged        bool               `json:"converged"`
	PendingCount     int                `json:"pending_count,omitempty"`
	Frames           []fragment.Frame   `json:"frames"`
	Receipts         []assembly.Receipt `json:"receipts,omitempty"`
	OriginalDigest   string             `json:"original_digest"`
	CompletedDigest  string             `json:"completed_digest,omitempty"`
	ByteEqual        bool               `json:"byte_equal"`
}

type Service struct {
	mu         sync.RWMutex
	policyMu   sync.RWMutex
	now        func() time.Time
	registry   *pathspec.Registry
	store      *cache.Store
	gov        *cache.Governance
	keys       *verify.Keyring
	engine     *probe.Engine
	probes     *probe.Service
	governor   *probe.Governor
	governed   *probe.GovernedService
	policies   map[string]probe.GovernancePolicy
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
	journal := options.Journal
	if journal == nil {
		journal = cache.NopJournal{}
	}
	store := cache.NewStore(options.Now, journal)
	gov := cache.NewGovernance(options.Now, journal)
	engine := &probe.Engine{Config: options.ProbeConfig, Store: store, Keys: keys, Now: options.Now}
	probes, err := probe.NewService(engine)
	if err != nil {
		return nil, err
	}
	governor, err := probe.NewGovernor(engine, gov)
	if err != nil {
		return nil, err
	}
	governed := probe.NewGovernedService(governor)
	service := &Service{
		now: options.Now, registry: pathspec.NewRegistry(options.Now), store: store, gov: gov,
		keys: keys, engine: engine, probes: probes, governor: governor, governed: governed,
		policies:   make(map[string]probe.GovernancePolicy),
		routers:    make(map[string]*pathspec.LoopbackRouter),
		transports: make(map[string]pathspec.UDPTransport),
	}
	// A durable journal is replayed on construction so a restarted service
	// continues with the original evidence and the original remaining budget.
	// File journals are read from disk; in-memory journals that retain their
	// entries (tests) are replayed from the shared instance.
	if entries, readErr := journalEntries(journal); readErr != nil {
		return nil, readErr
	} else if len(entries) > 0 {
		if restoreErr := service.RestoreJournalEntries(entries); restoreErr != nil {
			return nil, restoreErr
		}
	}
	manager, err := assembly.NewManager(options.Limits, service.fragmentPolicy, store, options.Now)
	if err != nil {
		return nil, err
	}
	service.assembly = manager
	return service, nil
}

// RestoreJournalEntries rebuilds evidence records and governance state from
// journal entries. It is used for file-journal startup replay and by tests
// that share an in-memory journal across service instances.
func (s *Service) RestoreJournalEntries(entries []cache.JournalEntry) error {
	records, err := cache.ReplayJournal(entries)
	if err != nil {
		return fmt.Errorf("replay evidence journal: %w", err)
	}
	if err := s.store.Replace(records); err != nil {
		return fmt.Errorf("restore evidence records: %w", err)
	}
	for _, entry := range entries {
		if err := s.gov.ApplyEntry(entry); err != nil {
			return fmt.Errorf("replay governance entry %s: %w", entry.Operation, err)
		}
	}
	return nil
}

// journalEntries reads the full entry log from a journal when the concrete
// implementation supports it. Journals without a reader (for example the
// nop journal) yield no entries.
func journalEntries(journal cache.Journal) ([]cache.JournalEntry, error) {
	switch j := journal.(type) {
	case *cache.FileJournal:
		return j.ReadEntries()
	case interface{ Entries() []cache.JournalEntry }:
		return j.Entries(), nil
	default:
		return nil, nil
	}
}

func (s *Service) setPolicy(entryKey string, policy probe.GovernancePolicy) {
	s.policyMu.Lock()
	s.policies[entryKey] = policy
	s.policyMu.Unlock()
}

func (s *Service) policyFor(entryKey string) probe.GovernancePolicy {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.policies[entryKey]
}

// GovernanceView builds the route-facing governance projection for one
// active route definition.
func (s *Service) GovernanceViewFor(definition pathspec.Definition) *GovernanceView {
	key := definition.Key
	entryKey := key.Canonical()
	policy := s.policyFor(entryKey)
	view := &GovernanceView{Policy: GovernanceConfig{
		ProbeTimeBudget:   Duration(policy.Budget),
		LateReceiptWindow: Duration(policy.LateReceiptWindow),
		WaitForWindow:     policy.WaitForWindow,
		MaxWait:           Duration(policy.MaxWait),
	}}
	if policy.LowPeak.Enabled {
		view.Policy.LowPeak = &LowPeakConfig{Enabled: true, Timezone: policy.LowPeak.Timezone}
		for _, window := range policy.LowPeak.Windows {
			view.Policy.LowPeak.Windows = append(view.Policy.LowPeak.Windows, LowPeakWindowConfig{
				Start: window.Start, End: window.End, Days: append([]int(nil), window.Days...),
			})
		}
	}
	account, ok := s.gov.Account(entryKey)
	if !ok {
		account = cache.BudgetAccount{EntryKey: entryKey, Total: policy.Budget}
	}
	remaining, unlimited := account.Remaining()
	view.Budget = BudgetView{
		EntryKey: account.EntryKey, Epoch: account.Epoch,
		Total: Duration(account.Total), Consumed: Duration(account.Consumed),
		Remaining: Duration(remaining), Unlimited: unlimited, Exhausted: account.Exhausted(),
	}
	now := s.now().UTC()
	status := probe.WindowStatus{At: now, Allowed: policy.LowPeak.Allows(now)}
	if policy.LowPeak.Enabled {
		if loc, err := policy.LowPeak.Location(); err == nil {
			status.Timezone = loc.String()
		}
		if next, exists := policy.LowPeak.NextOpen(now); exists && !status.Allowed {
			status.NextOpenAt = next
		}
	}
	view.Window = &status
	if record, exists := s.store.Get(definition.Identity()); exists {
		view.EvidenceState = cache.EvidenceState(record)
		view.Converged = record.Converged()
	} else {
		view.EvidenceState = cache.EvidencePending
	}
	pending := s.gov.ListPending(entryKey)
	view.Pending = pending
	for _, item := range pending {
		if item.State == cache.PendingOpen {
			view.PendingCount++
		}
	}
	return view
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
	Governance *GovernanceConfig        `json:"governance,omitempty"`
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
	policy := probe.GovernancePolicy{}
	if request.Governance != nil {
		parsed, err := request.Governance.Policy()
		if err != nil {
			return RouteView{}, fmt.Errorf("invalid governance policy: %w", err)
		}
		policy = parsed
	}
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
	entryKey := registered.Key.Canonical()
	s.mu.Lock()
	s.routers[identityKey] = router
	s.transports[identityKey] = pathspec.UDPTransport{Address: router.Address(), Timeout: s.engine.Config.AttemptTimeout}
	s.mu.Unlock()
	s.setPolicy(entryKey, policy)
	if _, err := s.gov.UpsertAccount(entryKey, policy.Budget); err != nil {
		return RouteView{}, err
	}
	view := RouteView{Definition: registered, Router: router.Address(), Governance: s.GovernanceViewFor(registered)}
	return view, nil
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
	Current    pathspec.Key             `json:"current"`
	Next       pathspec.Definition      `json:"next"`
	Reason     string                   `json:"reason"`
	Listen     string                   `json:"listen,omitempty"`
	Actions    []pathspec.PlannedAction `json:"actions,omitempty"`
	Governance *GovernanceConfig        `json:"governance,omitempty"`
}

func (s *Service) TransitionRoute(request TransitionRouteRequest) (RouteView, error) {
	current, ok := s.registry.Current(request.Current)
	if !ok {
		return RouteView{}, errors.New("current route not found")
	}
	policy := s.policyFor(current.Key.Canonical())
	if request.Governance != nil {
		parsed, err := request.Governance.Policy()
		if err != nil {
			return RouteView{}, fmt.Errorf("invalid governance policy: %w", err)
		}
		policy = parsed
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
	oldEntryKey := current.Key.Canonical()
	newEntryKey := change.After.Key.Canonical()
	s.mu.Lock()
	if oldRouter := s.routers[oldIdentity.Canonical()]; oldRouter != nil {
		_ = oldRouter.Close()
	}
	delete(s.routers, oldIdentity.Canonical())
	delete(s.transports, oldIdentity.Canonical())
	s.routers[change.After.Identity().Canonical()] = router
	s.transports[change.After.Identity().Canonical()] = pathspec.UDPTransport{Address: router.Address(), Timeout: s.engine.Config.AttemptTimeout}
	s.mu.Unlock()
	// Governance follows the logical entry: the budget ledger is keyed without
	// generation, so a same-key transition keeps the remaining allowance; a
	// key change with unchanged endpoints migrates the account. The old
	// generation's open attempts are no longer valid for late receipts.
	s.setPolicy(newEntryKey, policy)
	if oldEntryKey != newEntryKey {
		if err := s.gov.MigrateEntry(oldEntryKey, newEntryKey); err != nil {
			return RouteView{}, err
		}
	}
	if _, err := s.gov.UpsertAccount(newEntryKey, policy.Budget); err != nil {
		return RouteView{}, err
	}
	if _, err := s.gov.InvalidatePendingForIdentity(oldIdentity, "route generation transitioned: "+request.Reason); err != nil {
		return RouteView{}, err
	}
	if old, exists := s.store.Get(oldIdentity); exists && len(old.DeliveryRefs) == 0 {
		_, _ = s.store.Invalidate(oldIdentity, request.Reason)
	}
	return RouteView{Definition: change.After, Router: router.Address(), Governance: s.GovernanceViewFor(change.After)}, nil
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
		view := RouteView{Definition: definition, Router: router.Address(), Governance: s.GovernanceViewFor(definition)}
		if record, ok := s.store.Get(definition.Identity()); ok {
			copyRecord := record
			view.Evidence = &copyRecord
		}
		_ = identityKey
		views = append(views, view)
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
	view := RouteView{Definition: router.Definition(), Router: router.Address(), Governance: s.GovernanceViewFor(router.Definition())}
	if record, exists := s.store.Get(identity); exists {
		view.Evidence = &record
	}
	return view, true
}

// Probe runs the governance-aware measurement for the route's current
// generation using its configured per-entry budget and low-peak policy. When
// wait is true the request-level call may block until a low-peak window opens
// (bounded by the context and the policy MaxWait).
func (s *Service) Probe(ctx context.Context, key pathspec.Key, wait bool) (probe.GovernedReport, error) {
	definition, ok := s.registry.Current(key)
	if !ok {
		return probe.GovernedReport{}, errors.New("route not found")
	}
	s.mu.RLock()
	transport, ok := s.transports[definition.Identity().Canonical()]
	s.mu.RUnlock()
	if !ok {
		return probe.GovernedReport{}, errors.New("route has no active loopback transport")
	}
	policy := s.policyFor(definition.Key.Canonical())
	if wait {
		policy.WaitForWindow = true
	}
	return s.governed.Measure(ctx, definition, transport, policy)
}

// SubmitLateReceipt feeds a signed receipt for a previously pending attempt.
// It is counted only when the original attempt is still open and valid.
func (s *Service) SubmitLateReceipt(receipt verify.SignedReceipt) (probe.LateReceiptResult, error) {
	return s.governor.AcceptLateReceipt(receipt)
}

// PendingAttempts lists unresolved attempts for a logical entry key.
func (s *Service) PendingAttempts(key pathspec.Key) []cache.PendingAttempt {
	return s.gov.ListPending(key.Canonical())
}

// GovernanceAccounts exposes the durable per-entry budget ledgers.
func (s *Service) GovernanceAccounts() []cache.BudgetAccount {
	return s.gov.ListAccounts()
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
	if len(request.Data) == 0 {
		return Delivery{}, errors.New("fragment data must not be empty")
	}
	record, err := s.store.Current(request.Identity)
	if err != nil {
		// A registered route that has never been measured still has the
		// conservative seed floor available for fragmentation. Seed it
		// lazily and label the shard result pending_probe so callers can
		// distinguish the conservative value from verified MTU evidence.
		if _, exists := s.store.Get(request.Identity); !exists {
			record, err = s.store.Seed(request.Identity, s.engine.Config.ConservativeDatagram, s.engine.Config.EvidenceTTL)
			if err != nil {
				return Delivery{}, err
			}
		} else {
			return Delivery{}, err
		}
	}
	budget, err := fragment.NewBudget(view.Definition, record)
	if err != nil {
		return Delivery{}, err
	}
	frames, err := fragment.Split(request.Data, budget, fragment.SplitOptions{MessageID: request.MessageID})
	if err != nil {
		return Delivery{}, err
	}
	pendingOpen := 0
	for _, pending := range s.gov.ListPendingForIdentity(request.Identity) {
		if pending.State == cache.PendingOpen {
			pendingOpen++
		}
	}
	return Delivery{
		MessageID: frames[0].Header.MessageID, Identity: request.Identity,
		PublishedBudget: budget.PublishedDatagram, ProtocolOverhead: budget.ProtocolOverhead,
		PayloadCapacity: budget.PayloadCapacity,
		EvidenceState:   cache.EvidenceState(record), Converged: record.Converged(),
		PendingCount: pendingOpen, Frames: frames,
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
