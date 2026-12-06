package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"probeverge/internal/assembly"
)

// TestX02RevokeAliasSurface exercises every compatibility spelling exposed by
// the revocation feature: variadic service/manager calls, the noun-style
// revocation route, the collection-style assembly route and the status query
// alias. It also guards ServeMux route coexistence with /v1/assemblies/{id}.
func TestX02RevokeAliasSurface(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	handler := x02ServeTestAPI(t, service)
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Deliver(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "alias-surface", Data: []byte("alias surface payload")}, nil)
	if err != nil || !delivery.ByteEqual {
		t.Fatalf("delivery failed: err=%v delivery=%#v", err, delivery)
	}

	// Variadic zero-reason service call uses the default cause.
	if err := service.Revoke("alias-surface"); err != nil {
		t.Fatalf("variadic service Revoke without reason failed: %v", err)
	}
	view1, _, ok := service.Message("alias-surface")
	if !ok || view1.State != assembly.StateRevoked || view1.Reason != string(assembly.DefaultRevokeReason) {
		t.Fatalf("variadic revoke result wrong: ok=%v view=%#v", ok, view1)
	}

	// Noun-style sub-resource POST converges on the same terminal state.
	req := httptest.NewRequest(http.MethodPost, "/v1/assemblies/alias-surface/revocation", strings.NewReader(`{"reason":"noun_route"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST .../revocation status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := x02DecodeJSONMap(t, rec)
	if body["state"] != "revoked" || body["revoke_reason"] != string(assembly.DefaultRevokeReason) {
		t.Fatalf("noun route changed immutable reason: %#v", body)
	}

	// Collection-style route under /v1/assemblies/revoke with message_id.
	service2, view2 := testService(t)
	defer service2.Close()
	handler2 := x02ServeTestAPI(t, service2)
	if _, err := service2.Measure(context.Background(), view2.Definition.Key); err != nil {
		t.Fatal(err)
	}
	if _, err := service2.Deliver(FragmentRequest{Identity: view2.Definition.Identity(), MessageID: "collection-alias", Data: []byte("collection")}, nil); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/assemblies/revoke", strings.NewReader(`{"message_id":"collection-alias","revocation_reason":"via_assemblies_revoke"}`))
	rec = httptest.NewRecorder()
	handler2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/assemblies/revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	coll := x02DecodeJSONMap(t, rec)
	if coll["state"] != "revoked" || coll["revocation_reason"] != "via_assemblies_revoke" {
		t.Fatalf("collection revoke response wrong: %#v", coll)
	}

	// The status query alias filters by state.
	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies?status=revoked", nil)
	rec = httptest.NewRecorder()
	handler2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status filter status=%d", rec.Code)
	}
	filtered := x02DecodeJSONMap(t, rec)
	arr, _ := filtered["messages"].([]any)
	if len(arr) != 1 || arr[0].(map[string]any)["message_id"] != "collection-alias" {
		t.Fatalf("status=revoked filter wrong: %#v", filtered["messages"])
	}

	// The wildcard GET detail route still resolves the literal id-shaped path
	// for a normal message and does not shadow /revoked or /delivered.
	req = httptest.NewRequest(http.MethodGet, "/v1/assemblies/collection-alias", nil)
	rec = httptest.NewRecorder()
	handler2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detail status=%d body=%s", rec.Code, rec.Body.String())
	}
}
