package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

type pvStatusClock struct {
	mu sync.Mutex
	t  time.Time
}

func newPVStatusClock() *pvStatusClock {
	return &pvStatusClock{t: time.Unix(1700000000, 0).UTC()}
}

func (c *pvStatusClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t.UTC()
}

func (c *pvStatusClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func pvStatusBackoffConfig() probe.Config {
	cfg := probe.DefaultConfig()
	cfg.CeilingDatagram = 4096
	cfg.AttemptTimeout = 80 * time.Millisecond
	cfg.LossRetries = 1
	cfg.MaximumAttempts = 32
	cfg.EvidenceTTL = time.Hour
	cfg.ReceiptMaxAge = time.Hour
	cfg.Backoff = probe.BackoffPolicy{BlackholeRounds: 2, InitialDelay: time.Minute, MaxDelay: time.Hour, DelayFactor: 2}
	return cfg
}

func pvFindBackoffStatus(t *testing.T, status Status, canonical string) PathBackoffStatus {
	t.Helper()
	for _, entry := range status.Backoff {
		if entry.Identity.Canonical() == canonical {
			return entry
		}
	}
	t.Fatalf("no backoff status for %s in %#v", canonical, status.Backoff)
	return PathBackoffStatus{}
}

func TestPVStatusInterfaceTracksBackoffStagesAndRecovery(t *testing.T) {
	clock := newPVStatusClock()
	service, err := NewService(Options{Now: clock.Now, ProbeConfig: pvStatusBackoffConfig()})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	def := pathspec.Definition{
		Key:        pathspec.Key{RouteID: "backoff-status", Source: "127.0.0.1:7100", Target: "127.0.0.1:7200", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: 1437, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: clock.Now(), EvidenceTTL: time.Hour,
	}
	// Four planned drops: two per loss round (LossRetries=1 ends a round after
	// the second consecutive drop). Later attempts fall through to auto.
	actions := []pathspec.PlannedAction{
		{Attempt: 1, Action: pathspec.ActionDrop},
		{Attempt: 2, Action: pathspec.ActionDrop},
		{Attempt: 3, Action: pathspec.ActionDrop},
		{Attempt: 4, Action: pathspec.ActionDrop},
	}
	view, err := service.RegisterRoute(RegisterRouteRequest{Definition: def, Actions: actions})
	if err != nil {
		t.Fatal(err)
	}
	identity := view.Definition.Identity()
	canonical := identity.Canonical()
	router := service.routers[canonical]
	if router == nil {
		t.Fatal("router not registered under canonical identity")
	}

	api := API{Service: service, RequestTimeout: 5 * time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	getStatus := func() (Status, string, int) {
		req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status code=%d body=%s", rec.Code, rec.Body.String())
		}
		var status Status
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		return status, rec.Body.String(), rec.Code
	}
	getBackoffEndpoint := func() map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/v1/backoff", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("backoff endpoint code=%d body=%s", rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		return payload
	}

	// Round 1: brief loss -> transient, proven seed value retained, gate armed.
	first, err := service.Measure(context.Background(), view.Definition.Key)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != probe.StatusFallback || first.Backoff == nil || first.Backoff.Stage != cache.BackoffStageTransient {
		t.Fatalf("round1 proof unexpected: status=%s backoff=%#v", first.Status, first.Backoff)
	}
	if first.PublishedDatagram != 576 {
		t.Fatalf("fresh path published=%d want seed 576", first.PublishedDatagram)
	}
	if want := clock.Now().Add(time.Minute); !first.Backoff.NextAttemptAt.Equal(want) {
		t.Fatalf("next_attempt_at=%s want %s", first.Backoff.NextAttemptAt, want)
	}

	status, body, _ := getStatus()
	entry := pvFindBackoffStatus(t, status, canonical)
	if entry.Stage != cache.BackoffStageTransient || !entry.BackoffActive || entry.AttemptAllowed {
		t.Fatalf("status entry not transient/gated: %#v", entry)
	}
	if !entry.NextAttemptAt.Equal(clock.Now().Add(time.Minute)) {
		t.Fatalf("status next_attempt_at=%s", entry.NextAttemptAt)
	}
	if entry.WaitRemaining != time.Minute {
		t.Fatalf("wait_remaining=%s want 1m", entry.WaitRemaining)
	}
	if entry.Reason == "" || entry.PublishedDatagram != 576 || entry.ConservativeSeed != 576 {
		t.Fatalf("status entry missing reason/values: %#v", entry)
	}
	if !strings.Contains(body, `"next_attempt_at"`) || !strings.Contains(body, `"reason"`) {
		t.Fatalf("status JSON must expose next_attempt_at and reason: %s", body)
	}
	backoffPayload := getBackoffEndpoint()
	paths, _ := backoffPayload["paths"].([]any)
	if len(paths) != 1 {
		t.Fatalf("/v1/backoff paths=%v", backoffPayload["paths"])
	}

	// A gated HTTP measure returns a waiting proof and sends no UDP probes.
	measureBody, _ := json.Marshal(map[string]any{"key": view.Definition.Key})
	gatedReq := httptest.NewRequest(http.MethodPost, "/v1/probes", bytes.NewReader(measureBody))
	gatedRec := httptest.NewRecorder()
	handler.ServeHTTP(gatedRec, gatedReq)
	if gatedRec.Code != http.StatusOK {
		t.Fatalf("gated measure code=%d body=%s", gatedRec.Code, gatedRec.Body.String())
	}
	var gatedProof probe.Proof
	if err := json.Unmarshal(gatedRec.Body.Bytes(), &gatedProof); err != nil {
		t.Fatal(err)
	}
	if gatedProof.Status != probe.StatusWaiting || len(gatedProof.Attempts) != 0 {
		t.Fatalf("gated HTTP proof wrong: status=%s attempts=%d", gatedProof.Status, len(gatedProof.Attempts))
	}
	if gatedProof.Backoff == nil || gatedProof.Backoff.Stage != cache.BackoffStageTransient || gatedProof.Backoff.AttemptAllowed {
		t.Fatalf("gated HTTP backoff report wrong: %#v", gatedProof.Backoff)
	}
	if observations := len(router.Observations()); observations != 2 {
		t.Fatalf("gated measure produced %d router observations, want 2", observations)
	}

	// Reach the deadline; round 2 fails persistently -> black hole + seed.
	clock.Advance(time.Minute)
	blackhole, err := service.Measure(context.Background(), view.Definition.Key)
	if err != nil {
		t.Fatal(err)
	}
	if blackhole.Status != probe.StatusBlackhole || blackhole.PublishedDatagram != 576 {
		t.Fatalf("round2 proof wrong: status=%s pub=%d reason=%s", blackhole.Status, blackhole.PublishedDatagram, blackhole.FallbackReason)
	}
	if blackhole.Backoff == nil || blackhole.Backoff.Stage != cache.BackoffStageBlackhole || !blackhole.Backoff.DegradedToSeed {
		t.Fatalf("round2 backoff wrong: %#v", blackhole.Backoff)
	}
	if want := clock.Now().Add(2 * time.Minute); !blackhole.Backoff.NextAttemptAt.Equal(want) {
		t.Fatalf("blackhole next=%s want %s", blackhole.Backoff.NextAttemptAt, want)
	}
	status, _, _ = getStatus()
	entry = pvFindBackoffStatus(t, status, canonical)
	if entry.Stage != cache.BackoffStageBlackhole || !entry.DegradedToSeed || entry.AttemptAllowed {
		t.Fatalf("status should show blackhole gated: %#v", entry)
	}
	if entry.PublishedDatagram != 576 || entry.ProvenSafe != 576 {
		t.Fatalf("blackhole status values wrong: %#v", entry)
	}
	if observations := len(router.Observations()); observations != 4 {
		t.Fatalf("after round2 observations=%d want 4", observations)
	}

	// Open the blackhole retry window; auto router now answers trusted
	// receipts and the path re-converges to 1437/1438 and clears the stage.
	clock.Advance(2 * time.Minute)
	recovered, err := service.Measure(context.Background(), view.Definition.Key)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Status != probe.StatusProven {
		t.Fatalf("recovery proof status=%s reason=%s", recovered.Status, recovered.FallbackReason)
	}
	if recovered.PublishedDatagram != 1437 || recovered.ProvenSafe != 1437 || recovered.ProvenTooBig != 1438 {
		t.Fatalf("recovery bounds wrong: pub=%d safe=%d toobig=%d", recovered.PublishedDatagram, recovered.ProvenSafe, recovered.ProvenTooBig)
	}
	if recovered.Backoff == nil || recovered.Backoff.Stage != cache.BackoffStageHealthy {
		t.Fatalf("recovery stage not cleared: %#v", recovered.Backoff)
	}
	if err := probe.RequireValidProof(recovered); err != nil {
		t.Fatalf("recovered proof audit invalid: %v", err)
	}

	status, _, _ = getStatus()
	entry = pvFindBackoffStatus(t, status, canonical)
	if entry.Stage != cache.BackoffStageHealthy || !entry.AttemptAllowed || !entry.NextAttemptAt.IsZero() {
		t.Fatalf("status should show healthy due path: %#v", entry)
	}
	if entry.PublishedDatagram != 1437 {
		t.Fatalf("healthy status published=%d want 1437", entry.PublishedDatagram)
	}

	// /v1/routes exposes the same persisted stage through the evidence record.
	routesReq := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
	routesRec := httptest.NewRecorder()
	handler.ServeHTTP(routesRec, routesReq)
	if routesRec.Code != http.StatusOK {
		t.Fatalf("routes code=%d body=%s", routesRec.Code, routesRec.Body.String())
	}
	var routesPayload struct {
		Routes []RouteView `json:"routes"`
	}
	if err := json.Unmarshal(routesRec.Body.Bytes(), &routesPayload); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, route := range routesPayload.Routes {
		if route.Definition.Identity().Canonical() != canonical || route.Evidence == nil {
			continue
		}
		found = true
		if route.Evidence.Backoff.Stage != cache.BackoffStageHealthy || route.Evidence.PublishedDatagram != 1437 {
			t.Fatalf("route evidence backoff not recovered: %#v pub=%d", route.Evidence.Backoff, route.Evidence.PublishedDatagram)
		}
	}
	if !found {
		t.Fatal("routes response did not include the measured route evidence")
	}
}

func TestPVProbeConfigDecodesBackoffBlock(t *testing.T) {
	raw := `{"version":1,"probe":{"backoff":{"blackhole_rounds":3,"initial_delay":"5s","max_delay":"2m","delay_factor":3}}}`
	config, err := LoadConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	backoff := config.ProbeConfig().Backoff
	if backoff.BlackholeRounds != 3 || backoff.InitialDelay != 5*time.Second || backoff.MaxDelay != 2*time.Minute || backoff.DelayFactor != 3 {
		t.Fatalf("backoff config not mapped: %#v", backoff)
	}
	// Default config still carries the policy when the block is absent.
	defaults := DefaultFileConfig().ProbeConfig().Backoff
	if defaults.BlackholeRounds <= 0 || defaults.InitialDelay <= 0 || defaults.MaxDelay <= 0 || defaults.DelayFactor <= 0 {
		t.Fatalf("default backoff policy incomplete: %#v", defaults)
	}
}
