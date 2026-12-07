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

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/verify"
)

func govReceiptClaims(pending cache.PendingAttempt, sequence uint64, at time.Time) verify.ReceiptClaims {
	return verify.ReceiptClaims{
		Version:      1,
		KeyID:        "gov-test",
		Path:         pending.Identity.Key.Digest(),
		Generation:   pending.Identity.Generation,
		Nonce:        pending.Nonce,
		DeclaredSize: pending.DatagramSize,
		Kind:         verify.ReceiptAck,
		IssuedUnixNS: at.UnixNano(),
		Sequence:     sequence,
	}
}

func govServeJSON(t *testing.T, handler http.Handler, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, reader)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// TestGovernanceHTTPEndpoints covers strict-JSON route registration with the
// governance block, the enriched probe response (legacy Proof fields kept at
// top level), the shard state field and the late-receipt/pending endpoints.
func TestGovernanceHTTPEndpoints(t *testing.T) {
	svc := newGovTestService(t, &cache.MemoryJournal{}, govTestConfig())
	api := API{Service: svc, RequestTimeout: 5 * time.Second, MaxBodyBytes: 1 << 20}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}

	def := govRouteDefinition("http-gov", "41040", "42040", 1301)
	registerBody := RegisterRouteRequest{Definition: def, Governance: govOpenPeak()}
	rec := govServeJSON(t, handler, http.MethodPost, "/v1/routes", registerBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var registered RouteView
	if err := json.Unmarshal(rec.Body.Bytes(), &registered); err != nil {
		t.Fatal(err)
	}
	if registered.Governance == nil || registered.Governance.EvidenceState != cache.EvidencePending {
		t.Fatalf("registered governance view=%#v", registered.Governance)
	}

	rec = govServeJSON(t, handler, http.MethodPost, "/v1/probes", map[string]any{"key": def.Key})
	if rec.Code != http.StatusOK {
		t.Fatalf("probe status=%d body=%s", rec.Code, rec.Body.String())
	}
	var probeBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &probeBody); err != nil {
		t.Fatal(err)
	}
	if probeBody["state"] != "completed" {
		t.Fatalf("probe state=%v body=%s", probeBody["state"], rec.Body.String())
	}
	// Legacy Proof fields remain at the top level of the response.
	if published, _ := probeBody["published_datagram"].(float64); published != 1301 {
		t.Fatalf("top-level published_datagram=%v", probeBody["published_datagram"])
	}
	if probeBody["evidence_state"] != cache.EvidenceProven {
		t.Fatalf("evidence_state=%v", probeBody["evidence_state"])
	}
	if rec.Header().Get("X-Probe-State") != "completed" {
		t.Fatalf("X-Probe-State=%q", rec.Header().Get("X-Probe-State"))
	}

	payload := base64.StdEncoding.EncodeToString([]byte("http shard must report proven"))
	rec = govServeJSON(t, handler, http.MethodPost, "/v1/fragments", map[string]any{
		"identity": def.Identity(), "data_base64": payload,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("fragment status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fragmentBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &fragmentBody); err != nil {
		t.Fatal(err)
	}
	if fragmentBody["evidence_state"] != cache.EvidenceProven {
		t.Fatalf("fragment evidence_state=%v body=%s", fragmentBody["evidence_state"], rec.Body.String())
	}
	if published, _ := fragmentBody["published_budget"].(float64); published != 1301 {
		t.Fatalf("fragment published_budget=%v", fragmentBody["published_budget"])
	}

	rec = govServeJSON(t, handler, http.MethodGet, "/v1/routes", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("routes status=%d", rec.Code)
	}
	var routesBody struct {
		Routes []RouteView `json:"routes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &routesBody); err != nil {
		t.Fatal(err)
	}
	var found *GovernanceView
	for i := range routesBody.Routes {
		if routesBody.Routes[i].Definition.Key.Canonical() == def.Key.Canonical() {
			found = routesBody.Routes[i].Governance
		}
	}
	if found == nil || found.EvidenceState != cache.EvidenceProven || !found.Budget.Unlimited {
		t.Fatalf("route governance not enriched: %#v", found)
	}

	// A budget-limited dropping route produces an open pending; the receipts
	// endpoint counts a valid late receipt and rejects the duplicate.
	lateDef := govRouteDefinition("http-late", "41041", "42041", 1437)
	lateGov := &GovernanceConfig{ProbeTimeBudget: Duration(5 * time.Millisecond)}
	if _, err := svc.RegisterRoute(RegisterRouteRequest{
		Definition: lateDef, Governance: lateGov,
		Actions: []pathspec.PlannedAction{{Attempt: 1, Action: pathspec.ActionDrop}},
	}); err != nil {
		t.Fatal(err)
	}
	lateReport, err := svc.Probe(context.Background(), lateDef.Key, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(lateReport.Pending) != 1 {
		t.Fatalf("late setup pending=%#v", lateReport.Pending)
	}
	pending := lateReport.Pending[0]
	receipt, err := svc.keys.Sign(govReceiptClaims(pending, 11, govFixedClock))
	if err != nil {
		t.Fatal(err)
	}
	rec = govServeJSON(t, handler, http.MethodPost, "/v1/probes/receipts", map[string]any{"receipt": receipt})
	if rec.Code != http.StatusOK {
		t.Fatalf("receipt status=%d body=%s", rec.Code, rec.Body.String())
	}
	var receiptResult govLateResult
	if err := json.Unmarshal(rec.Body.Bytes(), &receiptResult); err != nil {
		t.Fatal(err)
	}
	if !receiptResult.Accepted || receiptResult.State != "accepted" {
		t.Fatalf("receipt result=%#v", receiptResult)
	}
	rec = govServeJSON(t, handler, http.MethodPost, "/v1/probes/receipts", map[string]any{"receipt": receipt})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate receipt status=%d body=%s", rec.Code, rec.Body.String())
	}

	target := "/v1/probes/pending?route_id=" + lateDef.Key.RouteID +
		"&source=" + lateDef.Key.Source + "&target=" + lateDef.Key.Target + "&family=ipv4"
	rec = govServeJSON(t, handler, http.MethodGet, target, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("pending status=%d body=%s", rec.Code, rec.Body.String())
	}
	var pendingBody struct {
		Pending []cache.PendingAttempt `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pendingBody); err != nil {
		t.Fatal(err)
	}
	if len(pendingBody.Pending) != 1 || pendingBody.Pending[0].Nonce != pending.Nonce || pendingBody.Pending[0].State != cache.PendingAccepted {
		t.Fatalf("pending list=%#v", pendingBody.Pending)
	}

	rec = govServeJSON(t, handler, http.MethodGet, "/v1/governance/budgets", nil)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("entry_key")) {
		t.Fatalf("budgets endpoint status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// govLateResult mirrors probe.LateReceiptResult for JSON decoding in tests
// without importing the probe package alias noise.
type govLateResult struct {
	Accepted bool   `json:"accepted"`
	State    string `json:"state"`
	Detail   string `json:"detail,omitempty"`
}

// TestGovernanceHTTPRejectsInvalidGovernanceJSON ensures strict decoding and
// policy validation surface as 400/422 rather than a silent misconfiguration.
func TestGovernanceHTTPRejectsInvalidGovernanceJSON(t *testing.T) {
	svc := newGovTestService(t, &cache.MemoryJournal{}, govTestConfig())
	api := API{Service: svc, RequestTimeout: 5 * time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"definition": govRouteDefinition("bad-gov", "41042", "42042", 1301),
		"governance": map[string]any{
			"probe_time_budget": "not-a-duration",
		},
	}
	rec := govServeJSON(t, handler, http.MethodPost, "/v1/routes", body)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid governance status=%d body=%s", rec.Code, rec.Body.String())
	}

	badWindow := RegisterRouteRequest{
		Definition: govRouteDefinition("bad-window", "41043", "42043", 1301),
		Governance: &GovernanceConfig{LowPeak: &LowPeakConfig{Enabled: true, Windows: []LowPeakWindowConfig{{Start: "25:00", End: "06:00"}}}},
	}
	rec = govServeJSON(t, handler, http.MethodPost, "/v1/routes", badWindow)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad window status=%d body=%s", rec.Code, rec.Body.String())
	}
}
