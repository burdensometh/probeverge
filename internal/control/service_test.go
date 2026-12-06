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
	"probeverge/internal/probe"
)

func testService(t *testing.T) (*Service, RouteView) {
	t.Helper()
	config := probe.DefaultConfig()
	config.CeilingDatagram = 2048
	config.AttemptTimeout = 40 * time.Millisecond
	service, err := NewService(Options{ProbeConfig: config})
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.RegisterRoute(RegisterRouteRequest{Definition: pathspec.Definition{
		Key:        pathspec.Key{RouteID: "http", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: 1301, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Now().UTC(), EvidenceTTL: time.Minute,
	}})
	if err != nil {
		service.Close()
		t.Fatal(err)
	}
	return service, view
}

func TestServiceMeasureFragmentDeliver(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	proof, err := service.Measure(context.Background(), view.Definition.Key)
	if err != nil {
		t.Fatal(err)
	}
	if proof.PublishedDatagram != 1301 {
		t.Fatalf("published=%d", proof.PublishedDatagram)
	}
	data := make([]byte, 5000)
	for i := range data {
		data[i] = byte((i * 17) % 251)
	}
	delivery, err := service.Deliver(FragmentRequest{Identity: view.Definition.Identity(), MessageID: "service-message", Data: data}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !delivery.ByteEqual || len(delivery.Frames) < 2 {
		t.Fatalf("unexpected delivery %#v", delivery)
	}
	if err := service.Acknowledge(delivery.MessageID); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPRejectsUnknownFieldsAndServesFlow(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	api := API{Service: service, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewRequest(http.MethodPost, "/v1/probes", bytes.NewBufferString(`{"key":{},"surprise":true}`))
	badResponse := httptest.NewRecorder()
	handler.ServeHTTP(badResponse, bad)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("bad request status=%d", badResponse.Code)
	}
	measureBody, _ := json.Marshal(map[string]any{"key": view.Definition.Key})
	measureRequest := httptest.NewRequest(http.MethodPost, "/v1/probes", bytes.NewReader(measureBody))
	measureResponse := httptest.NewRecorder()
	handler.ServeHTTP(measureResponse, measureRequest)
	if measureResponse.Code != http.StatusOK {
		t.Fatalf("measure status=%d body=%s", measureResponse.Code, measureResponse.Body.String())
	}
	payload := base64.StdEncoding.EncodeToString([]byte("the exact bytes must return"))
	deliveryBody, _ := json.Marshal(map[string]any{"identity": view.Definition.Identity(), "message_id": "http-message", "data_base64": payload})
	deliveryRequest := httptest.NewRequest(http.MethodPost, "/v1/deliveries", bytes.NewReader(deliveryBody))
	deliveryResponse := httptest.NewRecorder()
	handler.ServeHTTP(deliveryResponse, deliveryRequest)
	if deliveryResponse.Code != http.StatusOK {
		t.Fatalf("delivery status=%d body=%s", deliveryResponse.Code, deliveryResponse.Body.String())
	}
}

func TestSnapshotV3RestoreVerifiesRecoveredInterval(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	snapshot := service.Snapshot()
	if snapshot.Version != 3 {
		t.Fatalf("snapshot version=%d want 3", snapshot.Version)
	}
	if len(snapshot.Records) != 1 || snapshot.Records[0].KeyGeneration == "" {
		t.Fatalf("snapshot records missing key generation %#v", snapshot.Records)
	}
	restored, err := NewService(Options{ProbeConfig: probe.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Restore(snapshot); err != nil {
		t.Fatal(err)
	}
	again := restored.Snapshot()
	if len(again.Records) != 1 {
		t.Fatalf("restored %d records", len(again.Records))
	}
	before, err := cache.RecoverInterval(snapshot.Records[0])
	if err != nil {
		t.Fatal(err)
	}
	after, err := cache.RecoverInterval(again.Records[0])
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("recovered interval %#v differs from pre-restore replay %#v", after, before)
	}
	tampered := snapshot
	tampered.Records[0].ProvenSafe += 100
	if err := restored.Restore(tampered); err == nil {
		t.Fatal("restore accepted a record whose bounds contradict its evidence")
	}
}

func TestTransitionPreventsOldGenerationFragmentation(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	next := view.Definition
	next.Key.RouteID = "http-next"
	next.MaxDatagram = 1100
	transitioned, err := service.TransitionRoute(TransitionRouteRequest{Current: view.Definition.Key, Next: next, Reason: "fixture route switch"})
	if err != nil {
		t.Fatal(err)
	}
	if transitioned.Definition.Generation != 2 {
		t.Fatalf("generation=%d", transitioned.Definition.Generation)
	}
	if _, err := service.Fragment(FragmentRequest{Identity: view.Definition.Identity(), Data: []byte("old")}); err == nil {
		t.Fatal("old route generation still fragmented data")
	}
}
