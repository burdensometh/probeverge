package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
	"probeverge/internal/routetx"
	"probeverge/internal/verify"
)

// ---- test infrastructure ----

func txProbeConfig() probe.Config {
	config := probe.DefaultConfig()
	config.CeilingDatagram = 2048
	config.AttemptTimeout = 40 * time.Millisecond
	return config
}

func txDefinition(routeID string, maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key:             pathspec.Key{RouteID: routeID, Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4},
		Generation:      1,
		MaxDatagram:     maxDatagram,
		TransportHeader: 8,
		ApplicationHead: 36,
		CreatedAt:       time.Now().UTC(),
		EvidenceTTL:     time.Minute,
	}
}

type instrumentedRouter struct {
	Router
	closeCalls atomic.Int32
	closeErr   error
	label      string
}

func (r *instrumentedRouter) Close() error {
	r.closeCalls.Add(1)
	_ = r.Router.Close()
	if r.closeErr != nil {
		return r.closeErr
	}
	return nil
}

type routerRecorder struct {
	mu              sync.Mutex
	created         []*instrumentedRouter
	startFailGen    uint64
	closeFailSubstr string
	closeAllFail    bool
	blockStart      chan struct{}
	enterCh         chan struct{}
	enterOnce       sync.Once
}

func (f *routerRecorder) factory(config pathspec.RouterConfig) (Router, error) {
	if f.enterCh != nil {
		f.enterOnce.Do(func() { close(f.enterCh) })
	}
	if f.blockStart != nil {
		<-f.blockStart
	}
	if f.startFailGen != 0 && config.Definition.Generation == f.startFailGen {
		return nil, errors.New("injected router start failure")
	}
	real, err := pathspec.StartLoopbackRouter(config)
	if err != nil {
		return nil, err
	}
	router := &instrumentedRouter{Router: real, label: config.Definition.Identity().Canonical()}
	switch {
	case f.closeAllFail:
		router.closeErr = errors.New("injected shutdown close failure")
	case f.closeFailSubstr != "" && strings.Contains(router.label, f.closeFailSubstr):
		router.closeErr = errors.New("injected router close failure")
	}
	f.mu.Lock()
	f.created = append(f.created, router)
	f.mu.Unlock()
	return router, nil
}

func (f *routerRecorder) routers() []*instrumentedRouter {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*instrumentedRouter(nil), f.created...)
}

func newTxTestService(t *testing.T, log routetx.Log, recorder *routerRecorder) (*Service, *routerRecorder) {
	t.Helper()
	if recorder == nil {
		recorder = &routerRecorder{}
	}
	if log == nil {
		log = routetx.NewMemoryLog()
	}
	service, err := NewService(Options{ProbeConfig: txProbeConfig(), RouteLog: log, RouterFactory: recorder.factory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	return service, recorder
}

// failCommitLog fails the first COMMITTED append and otherwise delegates.
type failCommitLog struct {
	*routetx.MemoryLog
	failOnce atomic.Bool
}

func newFailCommitLog() *failCommitLog {
	log := &failCommitLog{MemoryLog: routetx.NewMemoryLog()}
	log.failOnce.Store(true)
	return log
}

func (l *failCommitLog) Append(record routetx.Record) error {
	if record.State == routetx.StateCommitted && l.failOnce.CompareAndSwap(true, false) {
		return errors.New("injected commit log failure")
	}
	return l.MemoryLog.Append(record)
}

func measureMustSucceed(t *testing.T, service *Service, key pathspec.Key, wantPublished int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proof, err := service.Measure(ctx, key)
	if err != nil {
		t.Fatalf("measure %s: %v", key.Canonical(), err)
	}
	if proof.PublishedDatagram != wantPublished {
		t.Fatalf("published=%d want %d", proof.PublishedDatagram, wantPublished)
	}
}

// ---- lifecycle atomicity ----

func TestExplicitTransactionPrepareCommitVisibility(t *testing.T) {
	service, recorder := newTxTestService(t, nil, nil)
	def := txDefinition("explicit-a", 1301)

	tx, err := service.BeginRouteChange(RouteChange{Kind: routetx.KindRegister, Definition: def})
	if err != nil {
		t.Fatal(err)
	}
	if len(service.Routes()) != 0 {
		t.Fatal("route visible after Begin before Prepare")
	}
	if err := tx.Prepare(); err != nil {
		t.Fatal(err)
	}
	if len(recorder.routers()) != 1 {
		t.Fatalf("expected one staged router, got %d", len(recorder.routers()))
	}
	if len(service.Routes()) != 0 {
		t.Fatal("route became visible during Prepare")
	}
	if _, ok := service.Route(def.Identity()); ok {
		t.Fatal("route lookup succeeded before Commit")
	}
	view, err := tx.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if tx.State() != routetx.StateCommitted {
		t.Fatalf("state=%s", tx.State())
	}
	if len(service.Routes()) != 1 {
		t.Fatalf("routes=%d after commit", len(service.Routes()))
	}
	if _, ok := service.Route(def.Identity()); !ok {
		t.Fatal("committed route not visible")
	}
	if view.Router == "" || view.Definition.Generation != 1 {
		t.Fatalf("bad committed view %#v", view)
	}
	measureMustSucceed(t, service, def.Key, 1301)

	records := service.txLog.(*routetx.MemoryLog).Records()
	if len(records) != 2 || records[0].State != routetx.StatePrepared || records[1].State != routetx.StateCommitted {
		t.Fatalf("log states=%#v", records)
	}
	txView := tx.TxView()
	if txView.State != routetx.StateCommitted || txView.NewIdentity != def.Identity().Canonical() {
		t.Fatalf("tx view=%#v", txView)
	}
}

func TestRegisterRouterStartFailureAbortsCleanly(t *testing.T) {
	recorder := &routerRecorder{startFailGen: 1}
	service, _ := newTxTestService(t, routetx.NewMemoryLog(), recorder)

	_, err := service.RegisterRoute(RegisterRouteRequest{Definition: txDefinition("fail-start", 1301)})
	if err == nil || !strings.Contains(err.Error(), "start route UDP router") {
		t.Fatalf("expected start failure, got %v", err)
	}
	if len(service.Routes()) != 0 {
		t.Fatal("failed registration left a visible route")
	}
	if len(recorder.routers()) != 0 {
		t.Fatal("factory failure must not leave a router handle")
	}
	views := service.RouteTransactions()
	if len(views) != 1 || views[0].State != routetx.StateAborted || views[0].AbortCause == "" {
		t.Fatalf("transaction not explained as aborted: %#v", views)
	}
	records := service.txLog.(*routetx.MemoryLog).Records()
	if len(records) != 2 || records[1].State != routetx.StateAborted {
		t.Fatalf("expected prepared+aborted log, got %#v", records)
	}
}

func TestRegisterBadListenLeavesNoPath(t *testing.T) {
	service, _ := newTxTestService(t, nil, nil)
	def := txDefinition("bad-listen", 1301)
	_, err := service.RegisterRoute(RegisterRouteRequest{Definition: def, Listen: "192.0.2.1:0"})
	if err == nil {
		t.Fatal("non-loopback listen accepted")
	}
	if len(service.Routes()) != 0 {
		t.Fatal("bad-listen registration left visible route")
	}
}

func TestCommitLogFailureClosesStagedRouter(t *testing.T) {
	log := newFailCommitLog()
	recorder := &routerRecorder{}
	service, _ := newTxTestService(t, log, recorder)

	_, err := service.RegisterRoute(RegisterRouteRequest{Definition: txDefinition("commit-fail", 1301)})
	if err == nil || !strings.Contains(err.Error(), "persist committed route transaction") {
		t.Fatalf("expected commit log failure, got %v", err)
	}
	if len(service.Routes()) != 0 {
		t.Fatal("committed-log failure left a visible route")
	}
	routers := recorder.routers()
	if len(routers) != 1 || routers[0].closeCalls.Load() != 1 {
		t.Fatalf("staged router not closed by abort: %#v", routers)
	}
	views := service.RouteTransactions()
	if len(views) != 1 || views[0].State != routetx.StateAborted {
		t.Fatalf("views=%#v", views)
	}
	// The failed COMMITTED append was never written; ABORTED was appended.
	records := log.MemoryLog.Records()
	if len(records) != 2 || records[0].State != routetx.StatePrepared || records[1].State != routetx.StateAborted {
		t.Fatalf("durable states=%#v", records)
	}
}

func TestTransitionFailureKeepsOldRouteFullyServable(t *testing.T) {
	recorder := &routerRecorder{}
	service, _ := newTxTestService(t, nil, recorder)
	old := txDefinition("trans-old", 1301)
	oldView, err := service.RegisterRoute(RegisterRouteRequest{Definition: old})
	if err != nil {
		t.Fatal(err)
	}
	measureMustSucceed(t, service, old.Key, 1301)
	oldRouter := recorder.routers()[0]

	next := old
	next.Key.RouteID = "trans-new"
	next.MaxDatagram = 1100
	_, err = service.TransitionRoute(TransitionRouteRequest{
		Current: old.Key, Next: next, Reason: "intentional prepare failure", Listen: "192.0.2.1:0",
	})
	if err == nil {
		t.Fatal("expected transition router start failure")
	}
	if len(service.Routes()) != 1 {
		t.Fatalf("route count=%d want 1 (old only)", len(service.Routes()))
	}
	current, ok := service.Route(old.Identity())
	if !ok || current.Definition.Key.RouteID != "trans-old" || current.Definition.Generation != 1 {
		t.Fatalf("old route not intact: %#v ok=%v", current, ok)
	}
	if oldRouter.closeCalls.Load() != 0 {
		t.Fatal("old router was closed despite failed transition")
	}
	// The old UDP process must still answer probes after the failed switch.
	entry := service.routeKeys[old.Key.Canonical()]
	if entry == nil {
		t.Fatal("old route entry missing from key index")
	}
	livenessCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	livenessDatagram := pathspec.ProbeDatagram{Version: 1, Path: old.Key.Digest(), Generation: 1, Nonce: "post-failure-liveness", Attempt: 9001, DeclaredSize: 1000}
	result, exchangeErr := entry.transport.Exchange(livenessCtx, livenessDatagram)
	if exchangeErr != nil {
		t.Fatalf("old router no longer servable after failed transition: %v", exchangeErr)
	}
	if result.Receipt == nil || result.Receipt.Claims.Kind != verify.ReceiptAck {
		t.Fatalf("expected ack from old router, got %+v", result.Receipt)
	}
	if len(recorder.routers()) != 1 {
		t.Fatalf("failed transition allocated a router: %d", len(recorder.routers()))
	}
	views := service.RouteTransactions()
	var sawAbortedTransition bool
	for _, view := range views {
		if view.Kind == routetx.KindTransition && view.State == routetx.StateAborted {
			sawAbortedTransition = true
		}
	}
	if !sawAbortedTransition {
		t.Fatalf("no aborted transition explained: %#v", views)
	}
	_ = oldView
}

func TestTransitionCommitReportsOldRouterCloseFailure(t *testing.T) {
	recorder := &routerRecorder{closeFailSubstr: "g=1"}
	service, _ := newTxTestService(t, nil, recorder)
	old := txDefinition("close-old", 1301)
	if _, err := service.RegisterRoute(RegisterRouteRequest{Definition: old}); err != nil {
		t.Fatal(err)
	}
	oldRouter := recorder.routers()[0]

	next := old
	next.Key.RouteID = "close-new"
	next.MaxDatagram = 1100
	view, err := service.TransitionRoute(TransitionRouteRequest{Current: old.Key, Next: next, Reason: "close failure injection"})
	if err != nil {
		t.Fatalf("commit must succeed despite old-router close error: %v", err)
	}
	if view.Transaction == nil || len(view.Transaction.CloseFailures) != 1 {
		t.Fatalf("close failure not explained in tx view: %#v", view.Transaction)
	}
	if !strings.Contains(view.Transaction.CloseFailures[0], "injected router close failure") {
		t.Fatalf("unexpected close detail: %s", view.Transaction.CloseFailures[0])
	}
	if oldRouter.closeCalls.Load() != 1 {
		t.Fatal("old router close was not attempted")
	}
	if len(service.Routes()) != 1 {
		t.Fatalf("routes=%d", len(service.Routes()))
	}
	newIdentity := view.Definition.Identity()
	if _, ok := service.Route(newIdentity); !ok {
		t.Fatal("new generation not visible after committed transition")
	}
	if _, ok := service.Route(old.Identity()); ok {
		t.Fatal("old generation still visible")
	}
	measureMustSucceed(t, service, next.Key, 1100)
}

func TestServiceCloseAggregatesAllRouterCloseFailures(t *testing.T) {
	recorder := &routerRecorder{closeAllFail: true}
	service, _ := newTxTestService(t, nil, recorder)
	if _, err := service.RegisterRoute(RegisterRouteRequest{Definition: txDefinition("close-a", 1301)}); err != nil {
		t.Fatal(err)
	}
	defB := txDefinition("close-b", 1200)
	defB.Key.Source = "127.0.0.1:3"
	defB.Key.Target = "127.0.0.1:4"
	if _, err := service.RegisterRoute(RegisterRouteRequest{Definition: defB}); err != nil {
		t.Fatal(err)
	}
	err := service.Close()
	if err == nil {
		t.Fatal("expected aggregated close error")
	}
	message := err.Error()
	for _, want := range []string{"close-a", "close-b", "injected shutdown close failure"} {
		if !strings.Contains(message, want) {
			t.Fatalf("close error %q missing %q", message, want)
		}
	}
	for _, router := range recorder.routers() {
		if router.closeCalls.Load() != 1 {
			t.Fatal("not every router was closed")
		}
	}
	// Cleanup hook calls Close again; the table is empty and it must be safe.
	if err := service.Close(); err != nil {
		t.Fatalf("second Close must be safe: %v", err)
	}
}

// ---- idempotency and duplicates ----

func TestIdempotentRegisterReplaysAndConflicts(t *testing.T) {
	recorder := &routerRecorder{}
	service, _ := newTxTestService(t, nil, recorder)
	def := txDefinition("idem-route", 1301)
	req := RegisterRouteRequest{Definition: def, IdempotencyKey: "key-1"}

	first, err := service.RegisterRoute(req)
	if err != nil {
		t.Fatal(err)
	}
	if first.Transaction == nil || first.Transaction.ID == "" {
		t.Fatalf("first response missing tx: %#v", first)
	}
	second, err := service.RegisterRoute(req)
	if err != nil {
		t.Fatal(err)
	}
	if second.Transaction == nil || second.Transaction.ID != first.Transaction.ID {
		t.Fatalf("replay returned different tx: first=%s second=%+v", first.Transaction.ID, second.Transaction)
	}
	if !second.Transaction.IdempotentReplay {
		t.Fatal("second call not marked as idempotent replay")
	}
	if len(recorder.routers()) != 1 {
		t.Fatalf("idempotent retry started %d routers", len(recorder.routers()))
	}

	conflicting := req
	conflicting.Definition = def
	conflicting.Definition.MaxDatagram = 1200
	_, err = service.RegisterRoute(conflicting)
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected idempotency conflict, got %v", err)
	}
	if len(recorder.routers()) != 1 {
		t.Fatal("conflicting key reuse must not allocate another router")
	}
}

func TestConcurrentDuplicateRequestsCoalesce(t *testing.T) {
	recorder := &routerRecorder{enterCh: make(chan struct{}), blockStart: make(chan struct{})}
	service, _ := newTxTestService(t, nil, recorder)
	def := txDefinition("conc-idem", 1301)
	req := RegisterRouteRequest{Definition: def, IdempotencyKey: "conc-key"}

	var wg sync.WaitGroup
	results := make([]RouteView, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results[index], errs[index] = service.RegisterRoute(req)
		}(i)
	}
	select {
	case <-recorder.enterCh:
	case <-time.After(5 * time.Second):
		t.Fatal("factory never entered")
	}
	// Give the follower time to park on the in-flight call.
	time.Sleep(50 * time.Millisecond)
	close(recorder.blockStart)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: %v", i, err)
		}
	}
	if results[0].Router != results[1].Router || results[0].Router == "" {
		t.Fatalf("concurrent results differ: %#v %#v", results[0], results[1])
	}
	if len(recorder.routers()) != 1 {
		t.Fatalf("concurrent duplicates started %d routers", len(recorder.routers()))
	}
}

func TestDuplicateRegisterWithoutKeyIsRejected(t *testing.T) {
	recorder := &routerRecorder{}
	service, _ := newTxTestService(t, nil, recorder)
	def := txDefinition("dup-route", 1301)
	if _, err := service.RegisterRoute(RegisterRouteRequest{Definition: def}); err != nil {
		t.Fatal(err)
	}
	_, err := service.RegisterRoute(RegisterRouteRequest{Definition: def})
	if err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate registration error=%v", err)
	}
	if len(service.Routes()) != 1 || len(recorder.routers()) != 1 {
		t.Fatal("duplicate registration mutated route set")
	}
}

// ---- old message leases ----

func setupMeasuredRoute(t *testing.T, service *Service, routeID string, max int) RouteView {
	t.Helper()
	view, err := service.RegisterRoute(RegisterRouteRequest{Definition: txDefinition(routeID, max)})
	if err != nil {
		t.Fatal(err)
	}
	measureMustSucceed(t, service, view.Definition.Key, max)
	return view
}

func TestTransitionWithActiveLeaseRetainsAndLaterReconciles(t *testing.T) {
	service, _ := newTxTestService(t, nil, nil)
	old := setupMeasuredRoute(t, service, "lease-a", 1301)
	oldID := old.Definition.Identity()

	payload := []byte("lease protection payload — the delivered message still references this generation")
	delivery, err := service.Deliver(FragmentRequest{Identity: oldID, MessageID: "lease-message", Data: payload}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !delivery.ByteEqual {
		t.Fatal("delivery did not reproduce bytes")
	}
	record, ok := service.store.Get(oldID)
	if !ok || record.DeliveryRefs["lease-message"] != 1 {
		t.Fatalf("lease not pinned: %#v ok=%v", record.DeliveryRefs, ok)
	}

	next := old.Definition
	next.Key.RouteID = "lease-b"
	next.MaxDatagram = 1100
	transitioned, err := service.TransitionRoute(TransitionRouteRequest{
		Current: old.Definition.Key, Next: next, Reason: "lease-aware transition",
	})
	if err != nil {
		t.Fatal(err)
	}
	disp := transitioned.Transaction.Evidence
	if disp == nil || disp.Action != EvidenceRetainedLease {
		t.Fatalf("expected retained_lease disposition, got %#v", disp)
	}
	if len(disp.Leases) != 1 || disp.Leases[0].MessageID != "lease-message" || disp.Leases[0].Refs != 1 {
		t.Fatalf("lease refs wrong: %#v", disp.Leases)
	}
	record, _ = service.store.Get(oldID)
	if !record.InvalidatedAt.IsZero() || record.DeliveryRefs["lease-message"] != 1 {
		t.Fatal("leased old evidence must remain active and pinned")
	}
	if _, ok := service.Route(oldID); ok {
		t.Fatal("old generation still in active table")
	}
	if _, ok := service.Route(transitioned.Definition.Identity()); !ok {
		t.Fatal("new generation missing")
	}
	report := service.Audit()
	if !report.Healthy {
		t.Fatalf("audit unhealthy while lease protects evidence: %#v", report.Findings)
	}

	// Releasing the lease drives deferred invalidation.
	if err := service.Acknowledge("lease-message"); err != nil {
		t.Fatal(err)
	}
	record, _ = service.store.Get(oldID)
	if record.InvalidatedAt.IsZero() {
		t.Fatal("old evidence not invalidated after lease release")
	}
	if !strings.Contains(record.InvalidReason, transitioned.Transaction.ID) {
		t.Fatalf("invalidation reason %q does not reference tx %s", record.InvalidReason, transitioned.Transaction.ID)
	}
	service.mu.RLock()
	_, retired := service.retired[oldID.Canonical()]
	service.mu.RUnlock()
	if retired {
		t.Fatal("retired entry was not cleared after reconciliation")
	}
	report = service.Audit()
	if !report.Healthy {
		t.Fatalf("audit unhealthy after reconciliation: %#v", report.Findings)
	}
}

func TestTransitionWithoutLeaseInvalidatesEvidenceImmediately(t *testing.T) {
	service, _ := newTxTestService(t, nil, nil)
	old := setupMeasuredRoute(t, service, "nolease-a", 1301)
	oldID := old.Definition.Identity()

	next := old.Definition
	next.Key.RouteID = "nolease-b"
	next.MaxDatagram = 1100
	transitioned, err := service.TransitionRoute(TransitionRouteRequest{
		Current: old.Definition.Key, Next: next, Reason: "no leases",
	})
	if err != nil {
		t.Fatal(err)
	}
	disp := transitioned.Transaction.Evidence
	if disp == nil || disp.Action != EvidenceInvalidated {
		t.Fatalf("expected immediate invalidation, got %#v", disp)
	}
	record, ok := service.store.Get(oldID)
	if !ok || record.InvalidatedAt.IsZero() {
		t.Fatal("old evidence not invalidated at commit")
	}
	if !strings.Contains(record.InvalidReason, transitioned.Transaction.ID) {
		t.Fatalf("reason=%q", record.InvalidReason)
	}
}

// ---- crash recovery ----

func appendCommittedPair(t *testing.T, log routetx.Log, record routetx.Record) {
	t.Helper()
	prepared := record.WithState(routetx.StatePrepared, record.CreatedAt)
	if err := log.Append(prepared); err != nil {
		t.Fatal(err)
	}
	committed := record.WithState(routetx.StateCommitted, record.UpdatedAt)
	if err := log.Append(committed); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverCommittedSequenceContinuesAndServes(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "route-tx.log")
	writer, err := routetx.NewFileLog(logPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0).UTC()
	oldDef := txDefinition("recover-a", 1301)
	oldDef.CreatedAt = base
	appendCommittedPair(t, writer, routetx.Record{
		Version: routetx.Version1, ID: "tx-reg-recover", Kind: routetx.KindRegister,
		CreatedAt: base, UpdatedAt: base, New: oldDef,
	})
	nextDef := oldDef
	nextDef.Key.RouteID = "recover-b"
	nextDef.Generation = 2
	nextDef.MaxDatagram = 1100
	nextDef.CreatedAt = base.Add(time.Second)
	oldCopy := oldDef
	appendCommittedPair(t, writer, routetx.Record{
		Version: routetx.Version1, ID: "tx-tr-recover", Kind: routetx.KindTransition,
		CreatedAt: base.Add(2 * time.Second), UpdatedAt: base.Add(2 * time.Second),
		Old: &oldCopy, New: nextDef, Reason: "crash before apply",
	})

	logHandle, err := routetx.NewFileLog(logPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	service, _ := newTxTestService(t, logHandle, nil)
	report, err := service.RecoverRouteTransactions()
	if err != nil {
		t.Fatal(err)
	}
	if report.Continued != 2 || report.RolledBack != 0 || report.Routes != 1 {
		t.Fatalf("recovery report=%#v", report)
	}
	routes := service.Routes()
	if len(routes) != 1 {
		t.Fatalf("routes=%d", len(routes))
	}
	if routes[0].Definition.Generation != 2 || routes[0].Definition.Key.RouteID != "recover-b" {
		t.Fatalf("reconstructed route=%#v", routes[0].Definition)
	}
	if routes[0].Router == "" {
		t.Fatal("recovered route has no router address")
	}
	measureMustSucceed(t, service, nextDef.Key, 1100)

	// Recovery is repeatable and converges on the same single route.
	again, err := service.RecoverRouteTransactions()
	if err != nil {
		t.Fatal(err)
	}
	if again.Routes != 1 || len(service.Routes()) != 1 {
		t.Fatalf("repeat recovery did not converge: %#v routes=%d", again, len(service.Routes()))
	}
}

func TestRecoverPreparedOnlyLogRollsBack(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "route-tx.log")
	writer, err := routetx.NewFileLog(logPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	def := txDefinition("ghost-route", 1301)
	if err := writer.Append(routetx.Record{
		Version: routetx.Version1, ID: "tx-ghost", Kind: routetx.KindRegister,
		State: routetx.StatePrepared, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), New: def,
	}); err != nil {
		t.Fatal(err)
	}
	logHandle, err := routetx.NewFileLog(logPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	service, _ := newTxTestService(t, logHandle, nil)
	report, err := service.RecoverRouteTransactions()
	if err != nil {
		t.Fatal(err)
	}
	if report.RolledBack != 1 || report.Continued != 0 || report.Routes != 0 {
		t.Fatalf("report=%#v", report)
	}
	if len(service.Routes()) != 0 {
		t.Fatal("prepared-only intent was applied")
	}
	records, torn, err := routetx.ReadFile(logPath)
	if err != nil || torn {
		t.Fatalf("reread: torn=%v err=%v", torn, err)
	}
	decisions := routetx.Fold(records)
	if len(decisions) != 1 || decisions[0].Action != routetx.ActionSettled {
		t.Fatalf("log not converged to aborted: %#v", decisions)
	}
}

func TestRecoverMixedCommittedAndPrepared(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "route-tx.log")
	writer, err := routetx.NewFileLog(logPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	committedDef := txDefinition("survives", 1301)
	appendCommittedPair(t, writer, routetx.Record{
		Version: routetx.Version1, ID: "tx-keep", Kind: routetx.KindRegister,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), New: committedDef,
	})
	preparedDef := txDefinition("rolls-back", 1301)
	if err := writer.Append(routetx.Record{
		Version: routetx.Version1, ID: "tx-drop", Kind: routetx.KindRegister,
		State: routetx.StatePrepared, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), New: preparedDef,
	}); err != nil {
		t.Fatal(err)
	}
	logHandle, _ := routetx.NewFileLog(logPath, 0o600)
	service, _ := newTxTestService(t, logHandle, nil)
	report, err := service.RecoverRouteTransactions()
	if err != nil {
		t.Fatal(err)
	}
	if report.Continued != 1 || report.RolledBack != 1 || report.Routes != 1 {
		t.Fatalf("report=%#v", report)
	}
	if _, ok := service.Route(committedDef.Identity()); !ok {
		t.Fatal("committed route missing after recovery")
	}
	if _, ok := service.Route(preparedDef.Identity()); ok {
		t.Fatal("prepared route must be rolled back")
	}
}

func TestRecoverLivePreparedTransactionAbortsStagedRouter(t *testing.T) {
	recorder := &routerRecorder{}
	log := routetx.NewMemoryLog()
	service, _ := newTxTestService(t, log, recorder)
	tx, err := service.BeginRouteChange(RouteChange{Kind: routetx.KindRegister, Definition: txDefinition("live-prepared", 1301)})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Prepare(); err != nil {
		t.Fatal(err)
	}
	staged := recorder.routers()[0]
	if staged.closeCalls.Load() != 0 {
		t.Fatal("staged router closed before recovery")
	}
	report, err := service.RecoverRouteTransactions()
	if err != nil {
		t.Fatal(err)
	}
	if report.RolledBack != 1 {
		t.Fatalf("report=%#v", report)
	}
	if staged.closeCalls.Load() != 1 {
		t.Fatal("recovery did not close the live staged router")
	}
	if len(service.Routes()) != 0 {
		t.Fatal("live prepared route became visible")
	}
	if tx.State() != routetx.StateAborted {
		t.Fatalf("tx state=%s", tx.State())
	}
}

// ---- HTTP surface ----

func TestHTTPTransactionEndpointsAndIdempotencyKey(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	api := API{Service: service, RequestTimeout: 5 * time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}

	// The existing fixture route produced a committed transaction.
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/routes/transactions", nil)
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("list transactions status=%d body=%s", resp.Code, resp.Body.String())
	}
	var listed struct {
		Transactions []TxView `json:"transactions"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Transactions) != 1 || listed.Transactions[0].State != routetx.StateCommitted {
		t.Fatalf("listed=%#v", listed.Transactions)
	}
	txID := listed.Transactions[0].ID

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/routes/transactions/"+txID, nil)
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("get transaction status=%d", resp.Code)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/routes/transactions/missing", nil)
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusNotFound {
		t.Fatalf("missing tx status=%d", resp.Code)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/routes/recover", nil)
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("recover status=%d body=%s", resp.Code, resp.Body.String())
	}

	// idempotency_key is accepted by the strict JSON decoder and replays.
	body := map[string]any{
		"idempotency_key": "http-idem-key",
		"definition": map[string]any{
			"key":        map[string]any{"route_id": "http-idem-route", "source": "127.0.0.1:10", "target": "127.0.0.1:11", "family": "ipv4"},
			"generation": 1, "max_datagram": 1301, "transport_header": 8, "application_header": 36,
		},
	}
	encoded, _ := json.Marshal(body)
	postOnce := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/v1/routes", strings.NewReader(string(encoded)))
		request.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(rec, request)
		return rec
	}
	first := postOnce()
	if first.Code != http.StatusCreated {
		t.Fatalf("first register status=%d body=%s", first.Code, first.Body.String())
	}
	var firstView RouteView
	if err := json.Unmarshal(first.Body.Bytes(), &firstView); err != nil {
		t.Fatal(err)
	}
	second := postOnce()
	if second.Code != http.StatusCreated {
		t.Fatalf("retry register status=%d body=%s", second.Code, second.Body.String())
	}
	var secondView RouteView
	if err := json.Unmarshal(second.Body.Bytes(), &secondView); err != nil {
		t.Fatal(err)
	}
	if firstView.Transaction == nil || secondView.Transaction == nil || firstView.Transaction.ID != secondView.Transaction.ID {
		t.Fatalf("idempotent HTTP replay ids differ: %+v %+v", firstView.Transaction, secondView.Transaction)
	}
	if !secondView.Transaction.IdempotentReplay {
		t.Fatal("HTTP retry was not flagged as replay")
	}
	_ = view
}

func TestTransactionViewsAreSortedAndStable(t *testing.T) {
	service, _ := newTxTestService(t, nil, nil)
	for i, id := range []string{"zeta", "alpha", "mid"} {
		def := txDefinition(fmt.Sprintf("sort-%s", id), 1301)
		if _, err := service.RegisterRoute(RegisterRouteRequest{Definition: def}); err != nil {
			t.Fatal(err)
		}
		_ = i
	}
	views := service.RouteTransactions()
	if len(views) != 3 {
		t.Fatalf("views=%d", len(views))
	}
	for i := 1; i < len(views); i++ {
		if views[i-1].CreatedAt.After(views[i].CreatedAt) {
			t.Fatal("transactions not sorted by time")
		}
	}
}
