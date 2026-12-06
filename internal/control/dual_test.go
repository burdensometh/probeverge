package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"probeverge/internal/dualpath"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

func dualTestService(t *testing.T) *Service {
	t.Helper()
	config := probe.DefaultConfig()
	config.CeilingDatagram = 2048
	config.AttemptTimeout = 40 * time.Millisecond
	service, err := NewService(Options{ProbeConfig: config})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func dualDef(routeID string, maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key: pathspec.Key{
			RouteID: routeID, Source: "127.0.0.1:41000", Target: "127.0.0.1:42000", Family: pathspec.FamilyIPv4,
		},
		Generation: 1, MaxDatagram: maxDatagram, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Now().UTC(), EvidenceTTL: time.Minute,
	}
}

func TestDualPathEndToEndProbeSelectDeliverFailover(t *testing.T) {
	service := dualTestService(t)
	defer service.Close()

	// Two candidates for the same logical target: alpha proves a larger safe
	// datagram than beta.
	view, err := service.dual.CreateGroup("pair",
		DualCandidateSpec{Label: "alpha", Definition: dualDef("loop-alpha", 1400)},
		DualCandidateSpec{Label: "beta", Definition: dualDef("loop-beta", 1100)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Candidates) != 2 {
		t.Fatalf("candidate count=%d", len(view.Candidates))
	}

	probed, err := service.dual.ProbeBoth(context.Background(), "pair")
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range probed.Candidates {
		if candidate.State != dualpath.StateProven {
			t.Fatalf("candidate %s not proven: %s", candidate.Label, candidate.Reason)
		}
	}

	// First selection must pick alpha (larger proven payload).
	identity, decision, err := service.dual.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Key.RouteID != "loop-alpha" || decision.Kind != dualpath.DecisionSelect {
		t.Fatalf("unexpected initial selection: %+v kind=%s", identity, decision.Kind)
	}

	// Start a message on alpha and bind it.
	firstData := []byte("message that starts on the larger alpha path")
	first, err := service.dual.DeliverForMessage(DualFragmentRequest{
		Group: "pair", MessageID: "msg-alpha", Data: firstData,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Delivery.ByteEqual || first.Identity.Key.RouteID != "loop-alpha" {
		t.Fatalf("first delivery wrong: %#v", first)
	}

	// Alpha fails. Its evidence remains pinned by msg-alpha, but new traffic
	// must move to beta.
	if _, err := service.dual.MarkFailed("pair", "alpha", "simulated router failure"); err != nil {
		t.Fatal(err)
	}
	switched, switchEvent, err := service.dual.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if switched.Key.RouteID != "loop-beta" || switchEvent.Kind != dualpath.DecisionSwitch {
		t.Fatalf("failover wrong: %+v event=%s", switched, switchEvent.Kind)
	}

	// The in-flight message keeps alpha's original path evidence.
	if identity, ok := service.dual.manager.LookupMessage("pair", "msg-alpha"); !ok || identity.Key.RouteID != "loop-alpha" {
		t.Fatal("in-flight message lost its original path binding")
	}

	// A new message selects beta and delivers correctly.
	secondData := []byte("a second message that must travel on beta after failover")
	second, err := service.dual.DeliverForMessage(DualFragmentRequest{
		Group: "pair", MessageID: "msg-beta", Data: secondData,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Delivery.ByteEqual || second.Identity.Key.RouteID != "loop-beta" {
		t.Fatalf("second delivery did not fail over: %#v", second)
	}
	if second.ReusedBinding {
		t.Fatal("new message incorrectly reused a binding")
	}

	// Explanation must contain the full decision history with reasons.
	explanation, err := service.dual.Explain("pair")
	if err != nil {
		t.Fatal(err)
	}
	if len(explanation.Decisions) < 4 {
		t.Fatalf("too few decisions explained: %d", len(explanation.Decisions))
	}
	for _, candidate := range explanation.Candidates {
		if candidate.View.Label == "alpha" && candidate.Selectable {
			t.Fatal("failed alpha still reported selectable")
		}
		if candidate.View.Label == "beta" && (!candidate.Selectable || candidate.EvidenceReplay == nil || !candidate.EvidenceReplay.MatchesStore) {
			t.Fatal("beta selectability or evidence replay wrong")
		}
	}
}

func TestDualPathOneCandidateDropOnlyFallsBackToTrustedPeer(t *testing.T) {
	service := dualTestService(t)
	defer service.Close()

	// Alpha drops everything: its probes can never prove a bound, so beta must
	// win on trusted evidence alone.
	view, err := service.dual.CreateGroup("pair",
		DualCandidateSpec{
			Label: "alpha", Definition: dualDef("loop-alpha", 1400),
			Actions: []pathspec.PlannedAction{
				{Attempt: 1, Action: pathspec.ActionDrop},
				{Attempt: 2, Action: pathspec.ActionDrop},
				{Attempt: 3, Action: pathspec.ActionDrop},
				{Attempt: 4, Action: pathspec.ActionDrop},
			},
		},
		DualCandidateSpec{Label: "beta", Definition: dualDef("loop-beta", 1100)},
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = view
	probed, err := service.dual.ProbeBoth(context.Background(), "pair")
	if err != nil {
		t.Fatal(err)
	}
	var alpha dualpath.CandidateView
	for _, candidate := range probed.Candidates {
		if candidate.Label == "alpha" {
			alpha = candidate
		}
	}
	if alpha.State != dualpath.StateFailed {
		t.Fatalf("drop-only alpha state=%s, want failed", alpha.State)
	}
	identity, _, err := service.dual.Select("pair")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Key.RouteID != "loop-beta" {
		t.Fatalf("selected %s, want trusted beta", identity.Key.RouteID)
	}
}

func TestDualPathHTTPFlow(t *testing.T) {
	service := dualTestService(t)
	defer service.Close()
	api := API{Service: service, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}

	createBody, _ := json.Marshal(map[string]any{
		"name": "http-pair",
		"first": map[string]any{
			"label": "alpha",
			"definition": map[string]any{
				"key":        map[string]any{"route_id": "loop-alpha", "source": "127.0.0.1:41000", "target": "127.0.0.1:42000", "family": "ipv4"},
				"generation": 1, "max_datagram": 1400, "transport_header": 8, "application_header": 36, "evidence_ttl": 60000000000,
			},
		},
		"second": map[string]any{
			"label": "beta",
			"definition": map[string]any{
				"key":        map[string]any{"route_id": "loop-beta", "source": "127.0.0.1:41000", "target": "127.0.0.1:42000", "family": "ipv4"},
				"generation": 1, "max_datagram": 1100, "transport_header": 8, "application_header": 36, "evidence_ttl": 60000000000,
			},
		},
	})
	createReq := httptest.NewRequest(http.MethodPost, "/v1/dual/groups", bytes.NewReader(createBody))
	createResp := httptest.NewRecorder()
	handler.ServeHTTP(createResp, createReq)
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", createResp.Code, createResp.Body.String())
	}

	probeReq := httptest.NewRequest(http.MethodPost, "/v1/dual/groups/http-pair/probe", nil)
	probeResp := httptest.NewRecorder()
	handler.ServeHTTP(probeResp, probeReq)
	if probeResp.Code != http.StatusOK {
		t.Fatalf("probe status=%d body=%s", probeResp.Code, probeResp.Body.String())
	}

	selectReq := httptest.NewRequest(http.MethodPost, "/v1/dual/groups/http-pair/select", nil)
	selectResp := httptest.NewRecorder()
	handler.ServeHTTP(selectResp, selectReq)
	if selectResp.Code != http.StatusOK {
		t.Fatalf("select status=%d body=%s", selectResp.Code, selectResp.Body.String())
	}

	explainReq := httptest.NewRequest(http.MethodGet, "/v1/dual/groups/http-pair/explain", nil)
	explainResp := httptest.NewRecorder()
	handler.ServeHTTP(explainResp, explainReq)
	if explainResp.Code != http.StatusOK {
		t.Fatalf("explain status=%d body=%s", explainResp.Code, explainResp.Body.String())
	}
	var explanation dualpath.Explanation
	if err := json.Unmarshal(explainResp.Body.Bytes(), &explanation); err != nil {
		t.Fatal(err)
	}
	if len(explanation.Decisions) == 0 {
		t.Fatal("explain returned no decisions")
	}

	payload := base64.StdEncoding.EncodeToString([]byte("http dual path delivery payload"))
	deliverBody, _ := json.Marshal(map[string]any{"group": "http-pair", "message_id": "http-msg", "data_base64": payload})
	deliverReq := httptest.NewRequest(http.MethodPost, "/v1/dual/deliveries", bytes.NewReader(deliverBody))
	deliverResp := httptest.NewRecorder()
	handler.ServeHTTP(deliverResp, deliverReq)
	if deliverResp.Code != http.StatusOK {
		t.Fatalf("deliver status=%d body=%s", deliverResp.Code, deliverResp.Body.String())
	}
}
