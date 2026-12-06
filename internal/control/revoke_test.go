package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"probeverge/internal/assembly"
)

func x02ServeTestAPI(t *testing.T, service *Service) http.Handler {
	t.Helper()
	api := API{Service: service, RequestTimeout: 5 * time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func x02DecodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return payload
}

func TestHTTPRevokeFlowSeparatesOutcomesAndBlocksRetries(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	handler := x02ServeTestAPI(t, service)

	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	payload := []byte("the upper layer cancelled this reassembled message")
	delivery, err := service.Deliver(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "ctrl-revoke", Data: payload}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !delivery.ByteEqual {
		t.Fatalf("fixture delivery not byte-equal: %#v", delivery)
	}

	// Revoke through the canonical endpoint with a reason.
	revokeBody := `{"reason":"upper_layer_cancelled","detail":"consumer context canceled"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/assemblies/ctrl-revoke/revoke", strings.NewReader(revokeBody))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	revoked := x02DecodeJSONMap(t, rec)
	if revoked["state"] != string(assembly.StateRevoked) || revoked["message_id"] != "ctrl-revoke" {
		t.Fatalf("revoke response not terminal view: %#v", revoked)
	}
	if revoked["revoke_reason"] != "upper_layer_cancelled" || revoked["code"] != assembly.CodeMessageRevoked {
		t.Fatalf("revoke response missing reason/code: %#v", revoked)
	}
	if revoked["revoked_at"] == "" {
		t.Fatalf("revoke response missing revoked_at: %#v", revoked)
	}

	// The single-message query reports the revoked state and no bytes.
	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies/ctrl-revoke", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get message status=%d body=%s", rec.Code, rec.Body.String())
	}
	messageBody := x02DecodeJSONMap(t, rec)
	messageView, _ := messageBody["message"].(map[string]any)
	if messageView["state"] != "revoked" || messageView["revoke_reason"] != "upper_layer_cancelled" {
		t.Fatalf("message view not revoked: %#v", messageBody)
	}
	if messageBody["data_base64"] != "" {
		t.Fatalf("revoked message returned delivered bytes: %q", messageBody["data_base64"])
	}

	// Separate collection queries.
	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies/revoked", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoked list status=%d", rec.Code)
	}
	revokedList := x02DecodeJSONMap(t, rec)
	revokedArr, _ := revokedList["messages"].([]any)
	if len(revokedArr) != 1 {
		t.Fatalf("revoked list len=%d body=%s", len(revokedArr), rec.Body.String())
	}
	firstRevoked, _ := revokedArr[0].(map[string]any)
	if firstRevoked["message_id"] != "ctrl-revoke" || firstRevoked["revoke_reason"] != "upper_layer_cancelled" {
		t.Fatalf("revoked list entry wrong: %#v", firstRevoked)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies/delivered", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delivered list status=%d", rec.Code)
	}
	deliveredList := x02DecodeJSONMap(t, rec)
	if arr, _ := deliveredList["messages"].([]any); len(arr) != 0 {
		t.Fatalf("revoked message leaked into delivered query: %#v", deliveredList["messages"])
	}

	// Query-parameter outcome filter behaves the same way.
	for _, path := range []string{"/v1/assemblies?outcome=revoked", "/v1/assemblies?state=revoked", "/v1/revocations"} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		body := x02DecodeJSONMap(t, rec)
		arr, _ := body["messages"].([]any)
		if path == "/v1/revocations" {
			if revArr, ok := body["revocations"].([]any); ok {
				arr = revArr
			}
		}
		if len(arr) != 1 {
			t.Fatalf("%s expected 1 revoked entry, body=%s", path, rec.Body.String())
		}
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies?outcome=delivered", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	deliveredFiltered := x02DecodeJSONMap(t, rec)
	if arr, _ := deliveredFiltered["messages"].([]any); len(arr) != 0 {
		t.Fatalf("delivered filter leaked revoked: %#v", deliveredFiltered["messages"])
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies?outcome=bogus", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid outcome status=%d", rec.Code)
	}

	// A network retry of an original frame through the accept endpoint must
	// produce the revoked conflict receipt, never a new acceptance/completion.
	acceptBody, err := json.Marshal(acceptRequest{Identity: view.Definition.Identity(), Frame: delivery.Frames[0]})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/assemblies/accept", bytes.NewReader(acceptBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("retry accept status=%d body=%s", rec.Code, rec.Body.String())
	}
	var retryReceipt assembly.Receipt
	if err := json.Unmarshal(rec.Body.Bytes(), &retryReceipt); err != nil {
		t.Fatal(err)
	}
	if retryReceipt.State != assembly.StateRevoked || retryReceipt.Code != assembly.CodeMessageRevoked {
		t.Fatalf("retry receipt wrong: %#v", retryReceipt)
	}

	// Duplicate revocation via the canonical route is idempotent and keeps the
	// first reason.
	req = httptest.NewRequest(http.MethodPost, "/v1/assemblies/ctrl-revoke/revoke", strings.NewReader(`{"reason":"duplicate_revoke"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	dup := x02DecodeJSONMap(t, rec)
	if dup["revoke_reason"] != "upper_layer_cancelled" || dup["state"] != "revoked" {
		t.Fatalf("duplicate revoke overwrote verdict: %#v", dup)
	}

	// Cancellation-spelling route and alias body fields converge on the same
	// immutable terminal state.
	req = httptest.NewRequest(http.MethodPost, "/v1/assemblies/ctrl-revoke/cancel", strings.NewReader(`{"cancel_reason":"via_cancel_alias"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel alias status=%d body=%s", rec.Code, rec.Body.String())
	}
	cancelBody := x02DecodeJSONMap(t, rec)
	if cancelBody["revoke_reason"] != "upper_layer_cancelled" {
		t.Fatalf("cancel alias changed reason: %#v", cancelBody)
	}

	// Collection-style revocation endpoint.
	req = httptest.NewRequest(http.MethodPost, "/v1/revocations", strings.NewReader(`{"message_id":"ctrl-revoke","reason":"via_collection"}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revocations POST status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Acknowledging a revoked message is a conflict and must not release the
	// lease or change the state.
	req = httptest.NewRequest(http.MethodPost, "/v1/assemblies/ctrl-revoke/ack", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("ack after revoke status=%d", rec.Code)
	}

	// Re-opening through the production delivery path (newly split frames with
	// the same message id) still yields only revoked receipts.
	reopened, err := service.Deliver(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "ctrl-revoke", Data: payload}, nil)
	if err != nil {
		t.Fatalf("re-delivery returned error: %v", err)
	}
	if reopened.ByteEqual {
		t.Fatal("re-delivery of revoked message reported byte equality")
	}
	for _, receipt := range reopened.Receipts {
		if receipt.State != assembly.StateRevoked {
			t.Fatalf("reopened delivery receipt not revoked: %#v", receipt)
		}
	}
	if viewAfter, _, ok := service.Message("ctrl-revoke"); !ok || viewAfter.State != assembly.StateRevoked {
		t.Fatalf("message changed after re-delivery: ok=%v view=%#v", ok, viewAfter)
	}

	// The audit must remain healthy: the revoked view still holds its evidence
	// lease and the cache record still lists the reference (the Clone deep-copy
	// preserves DeliveryRefs through List/Get).
	report := service.Audit()
	if !report.Healthy {
		for _, finding := range report.Findings {
			t.Logf("finding: %s %s %s", finding.Severity, finding.Code, finding.Detail)
		}
		t.Fatal("audit unhealthy after revoke")
	}
	if report.MessageStates[assembly.StateRevoked] != 1 {
		t.Fatalf("audit revoked state count=%d", report.MessageStates[assembly.StateRevoked])
	}

	// Service-level separate queries agree with HTTP.
	if len(service.RevokedMessages()) != 1 || service.RevokedMessages()[0].RevokeReason != "upper_layer_cancelled" {
		t.Fatalf("service RevokedMessages mismatch: %#v", service.RevokedMessages())
	}
	if len(service.DeliveredMessages()) != 0 {
		t.Fatalf("service DeliveredMessages leaked revoked: %#v", service.DeliveredMessages())
	}
	if rev, ok := service.Revocation("ctrl-revoke"); !ok || rev.Reason != "upper_layer_cancelled" {
		t.Fatalf("service Revocation mismatch: %#v ok=%v", rev, ok)
	}
}

func TestHTTPRevokeUnknownMessageReturnsNotFound(t *testing.T) {
	service, _ := testService(t)
	defer service.Close()
	handler := x02ServeTestAPI(t, service)

	req := httptest.NewRequest(http.MethodPost, "/v1/assemblies/missing/revoke", strings.NewReader(`{"reason":"x"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown revoke status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/revocations", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("revocation without id status=%d", rec.Code)
	}
}

func TestServiceRevokeAliasAndReasonFilters(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Deliver(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "alias-msg", Data: []byte("alias-check")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !delivery.ByteEqual {
		t.Fatalf("alias fixture delivery failed: %#v", delivery)
	}
	if err := service.Cancel("alias-msg"); err != nil {
		t.Fatalf("Cancel alias failed: %v", err)
	}
	views := service.ListAssemblies(assembly.MessageQuery{Outcome: assembly.OutcomeRevoked, Reason: string(assembly.RevokeReasonUpperCancelled)})
	if len(views) != 1 || views[0].MessageID != "alias-msg" {
		t.Fatalf("cancel reason filter mismatch: %#v", views)
	}
	if err := service.RevokeWithDetail("alias-msg", "upper_layer_cancelled", "again"); err != nil {
		t.Fatalf("idempotent revoke with detail failed: %v", err)
	}
}
