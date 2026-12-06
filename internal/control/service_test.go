package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"probeverge/internal/fragment"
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

func TestServiceStreamsSummaryThenFrames(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 5000)
	for i := range data {
		data[i] = byte((i * 13) % 251)
	}
	var events []StreamEvent
	summary, err := service.StreamFragments(context.Background(), StreamRequest{Identity: view.Definition.Identity(), MessageID: "stream-1"}, bytes.NewReader(data), func(event StreamEvent) error {
		events = append(events, event)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0].Type != StreamEventPrepared || events[0].Summary == nil {
		t.Fatalf("first event is not the prepared summary: %#v", events)
	}
	if summary.MessageDigest != fragment.Digest(data) || summary.FrameCount != len(events)-1 {
		t.Fatalf("summary=%#v events=%d", summary, len(events))
	}
	for _, event := range events[1:] {
		if event.Type != StreamEventFrame || event.Frame == nil {
			t.Fatalf("unexpected event %#v", event)
		}
		if event.Frame.Header.MessageDigest != summary.MessageDigest || event.Frame.Header.PublishedBudget != summary.PublishedBudget {
			t.Fatalf("frame disagrees with prepared summary: %#v", event.Frame.Header)
		}
	}
}

func TestServiceStreamDeliversAndResumesSameContract(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4000)
	for i := range data {
		data[i] = byte((i * 7) % 251)
	}
	var frames []fragment.Frame
	var prepared StreamSummary
	_, err := service.StreamFragments(context.Background(), StreamRequest{Identity: view.Definition.Identity(), MessageID: "resume"}, bytes.NewReader(data), func(event StreamEvent) error {
		if event.Type == StreamEventPrepared {
			prepared = *event.Summary
		}
		if event.Type == StreamEventFrame {
			frames = append(frames, *event.Frame)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) < 2 {
		t.Fatalf("frames=%d", len(frames))
	}
	// Accept only the first half of the message, then republish a larger safe
	// datagram and resume the partial message with its original contract.
	first, err := service.Accept(frames[0], view.Definition.Identity())
	if err != nil || first.State == "rejected" {
		t.Fatalf("first frame %#v %v", first, err)
	}
	record, err := service.store.Current(view.Definition.Identity())
	if err != nil {
		t.Fatal(err)
	}
	// Republish a smaller, still-proven-safe value. The resumed message must
	// keep the larger budget it already started with.
	smaller := record.ProvenSafe - 64
	if smaller < record.ConservativeSeed {
		t.Fatalf("fixture cannot republish a smaller value: safe=%d seed=%d", record.ProvenSafe, record.ConservativeSeed)
	}
	if _, err := service.store.Publish(view.Definition.Identity(), smaller, time.Minute); err != nil {
		t.Fatal(err)
	}
	budget, err := service.fragmentBudget(view.Definition.Identity(), "resume")
	if err != nil {
		t.Fatal(err)
	}
	if budget.PublishedDatagram != prepared.PublishedBudget {
		t.Fatalf("resumed budget=%d prepared=%d", budget.PublishedDatagram, prepared.PublishedBudget)
	}
	frames, err = fragment.Split(data, budget, fragment.SplitOptions{MessageID: "resume"})
	if err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames[1:] {
		receipt, err := service.Accept(frame, view.Definition.Identity())
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == "rejected" {
			t.Fatalf("resumed frame rejected: %#v", receipt)
		}
	}
	completed, _, ok := service.Message("resume")
	if !ok || completed.State != "complete" {
		t.Fatalf("message did not complete: %#v", completed)
	}
}

func TestHTTPStreamDeliverEmitsSummaryFramesAndReceipts(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	api := API{Service: service, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 6000)
	for i := range data {
		data[i] = byte((i * 11) % 251)
	}
	key := view.Definition.Key
	query := "route_id=" + key.RouteID + "&source=" + key.Source + "&target=" + key.Target + "&family=" + string(key.Family) + "&generation=1&message_id=http-stream"
	request := httptest.NewRequest(http.MethodPost, "/v1/streams/deliver?"+query, bytes.NewReader(data))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("stream status=%d body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "application/x-ndjson" {
		t.Fatalf("content-type=%q", got)
	}
	decoder := json.NewDecoder(response.Body)
	var events []StreamEvent
	for decoder.More() {
		var event StreamEvent
		if err := decoder.Decode(&event); err != nil {
			t.Fatalf("decode event: %v", err)
		}
		events = append(events, event)
	}
	if len(events) == 0 || events[0].Type != StreamEventPrepared {
		t.Fatalf("first event=%#v", events)
	}
	if events[0].Summary.MessageDigest != fragment.Digest(data) {
		t.Fatalf("summary digest=%q", events[0].Summary.MessageDigest)
	}
	seenFrame, seenReceipt, seenComplete := 0, 0, 0
	for _, event := range events {
		switch event.Type {
		case StreamEventFrame:
			seenFrame++
			if event.Frame.Header.MessageDigest != events[0].Summary.MessageDigest {
				t.Fatalf("frame digest drifted")
			}
		case StreamEventReceipt:
			seenReceipt++
		case StreamEventComplete:
			seenComplete++
			if !event.ByteEqual || event.CompletedDigest != events[0].Summary.MessageDigest {
				t.Fatalf("completion=%#v", event)
			}
		}
	}
	if seenFrame != events[0].Summary.FrameCount || seenReceipt != seenFrame || seenComplete != 1 {
		t.Fatalf("frames=%d receipts=%d complete=%d want %d", seenFrame, seenReceipt, seenComplete, events[0].Summary.FrameCount)
	}
}

func TestHTTPStreamRejectsUnknownRouteBeforeStreaming(t *testing.T) {
	service, _ := testService(t)
	defer service.Close()
	api := API{Service: service, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/streams?route_id=missing&source=127.0.0.1:1&target=127.0.0.1:2&family=ipv4&generation=1", bytes.NewReader([]byte("anything")))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("error content-type=%q", got)
	}
}

func TestStreamStopsWhenDownstreamFails(t *testing.T) {
	service, view := testService(t)
	defer service.Close()
	if _, err := service.Measure(context.Background(), view.Definition.Key); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 8000)
	for i := range data {
		data[i] = byte((i * 3) % 251)
	}
	emitted := 0
	_, err := service.StreamFragments(context.Background(), StreamRequest{Identity: view.Definition.Identity(), MessageID: "backpressure"}, bytes.NewReader(data), func(event StreamEvent) error {
		emitted++
		if event.Type == StreamEventFrame {
			return errors.New("downstream stopped reading")
		}
		return nil
	})
	if err == nil {
		t.Fatal("downstream failure was ignored")
	}
	if emitted != 2 {
		t.Fatalf("emitted %d events, want prepared then one frame", emitted)
	}
	if _, ok := service.assembly.View("backpressure"); ok {
		t.Fatal("stopped stream still registered assembly state")
	}
}
