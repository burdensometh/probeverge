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

	"probeverge/internal/budget"
)

func TestPVServiceFragmentCarriesVersionedContract(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := service.Measure(ctx, view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("pv-contract-"), 200)
	delivery, err := service.Fragment(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "pv-ctrl", Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if delivery.BudgetContract.Version != budget.CurrentVersion {
		t.Fatalf("delivery contract version=%d", delivery.BudgetContract.Version)
	}
	if delivery.BudgetContract.Overhead() != 64 || delivery.PayloadCapacity != 1301-64 {
		t.Fatalf("delivery budget arithmetic wrong: contract=%#v cap=%d", delivery.BudgetContract, delivery.PayloadCapacity)
	}
	if len(delivery.Frames) == 0 || delivery.Frames[0].Header.ContractVersion != budget.VersionV2 {
		t.Fatalf("frames do not carry contract version: %#v", delivery.Frames)
	}
	for _, frame := range delivery.Frames {
		if len(frame.Payload)+delivery.ProtocolOverhead > delivery.PublishedBudget {
			t.Fatal("frame exceeds published budget under shared contract")
		}
	}

	// The routes view exposes the same versioned contract.
	routes := service.Routes()
	if len(routes) != 1 || routes[0].BudgetContract.Version != budget.VersionV2 || routes[0].BudgetContract.Overhead() != 64 {
		t.Fatalf("route view contract missing: %#v", routes)
	}

	// HTTP surface: routes JSON and fragment JSON both expose the contract.
	api := API{Service: service, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("routes status=%d body=%s", rec.Code, rec.Body.String())
	}
	var routesBody struct {
		Routes []RouteView `json:"routes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &routesBody); err != nil {
		t.Fatal(err)
	}
	if routesBody.Routes[0].BudgetContract.Version != budget.VersionV2 {
		t.Fatalf("http routes contract=%#v", routesBody.Routes[0].BudgetContract)
	}

	payload := base64.StdEncoding.EncodeToString(data[:64])
	body, _ := json.Marshal(map[string]any{"identity": view.Definition.Identity(), "message_id": "pv-http", "data_base64": payload})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fragments", bytes.NewReader(body))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fragment status=%d body=%s", rec.Code, rec.Body.String())
	}
	var httpDelivery Delivery
	if err := json.Unmarshal(rec.Body.Bytes(), &httpDelivery); err != nil {
		t.Fatal(err)
	}
	if httpDelivery.BudgetContract.Version != budget.VersionV2 || httpDelivery.Frames[0].Header.ContractVersion != budget.VersionV2 {
		t.Fatalf("http delivery contract not versioned: %#v frame=%#v", httpDelivery.BudgetContract, httpDelivery.Frames[0].Header)
	}
}

func TestPVHTTPAcceptRejectsContractVersionMismatch(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := service.Measure(ctx, view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Fragment(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "pv-mismatch", Data: []byte("pv-mismatch-payload-bytes")})
	if err != nil {
		t.Fatal(err)
	}
	frame := delivery.Frames[0]
	// Present the same bytes/ranges under a different budget contract version.
	frame.Header.ContractVersion = budget.VersionV1
	acceptBody, err := json.Marshal(acceptRequest{Identity: view.Definition.Identity(), Frame: frame})
	if err != nil {
		t.Fatal(err)
	}
	api := API{Service: service, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/assemblies/accept", bytes.NewReader(acceptBody))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for contract mismatch, got %d body=%s", rec.Code, rec.Body.String())
	}
	var receipt pvAssemblyReceiptShape
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.State != "rejected" || receipt.Code != "contract_version_mismatch" {
		t.Fatalf("unexpected rejection body: %s", rec.Body.String())
	}
	// The rejected frame must not have created a queryable message.
	if _, _, ok := service.Message("pv-mismatch"); ok {
		t.Fatal("mismatched frame created an assembly message")
	}
}

// pvAssemblyReceiptShape mirrors assembly.Receipt's external JSON for assertions.
type pvAssemblyReceiptShape struct {
	MessageID string `json:"message_id"`
	State     string `json:"state"`
	Code      string `json:"code"`
	Detail    string `json:"detail,omitempty"`
}
