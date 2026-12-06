package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

type API struct {
	Service        *Service
	RequestTimeout time.Duration
	MaxBodyBytes   int64
}

func (a API) Handler() (http.Handler, error) {
	if a.Service == nil {
		return nil, errors.New("api service is required")
	}
	if a.RequestTimeout <= 0 {
		a.RequestTimeout = 5 * time.Second
	}
	if a.MaxBodyBytes <= 0 {
		a.MaxBodyBytes = 8 << 20
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.health)
	mux.HandleFunc("GET /v1/status", a.status)
	mux.HandleFunc("GET /v1/routes", a.routes)
	mux.HandleFunc("POST /v1/routes", a.registerRoute)
	mux.HandleFunc("POST /v1/routes/transition", a.transitionRoute)
	mux.HandleFunc("POST /v1/probes", a.measure)
	mux.HandleFunc("POST /v1/fragments", a.split)
	mux.HandleFunc("POST /v1/streams", a.stream)
	mux.HandleFunc("POST /v1/streams/deliver", a.streamDeliver)
	mux.HandleFunc("POST /v1/deliveries", a.deliver)
	mux.HandleFunc("POST /v1/assemblies/accept", a.accept)
	mux.HandleFunc("GET /v1/assemblies/{id}", a.message)
	mux.HandleFunc("POST /v1/assemblies/{id}/ack", a.acknowledge)
	mux.HandleFunc("POST /v1/cleanup", a.cleanup)
	mux.HandleFunc("GET /v1/snapshot", a.snapshot)
	mux.HandleFunc("GET /v1/audit", a.audit)
	return a.withMiddleware(mux), nil
}

func (a API) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Streams are intentionally long-lived: bounding them with the request
		// timeout would cut a slow downstream mid-message. They still stop on
		// client cancellation through r.Context(). The stream handlers choose
		// their own content type: JSON for an error, NDJSON once streaming starts.
		if !strings.HasPrefix(r.URL.Path, "/v1/streams") {
			ctx, cancel := context.WithTimeout(r.Context(), a.RequestTimeout)
			defer cancel()
			r = r.WithContext(ctx)
			w.Header().Set("Content-Type", "application/json")
		}
		next.ServeHTTP(w, r)
	})
}

func (a API) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "routes": len(a.Service.Routes())})
}

func (a API) status(w http.ResponseWriter, r *http.Request) {
	recent, err := ParseIntQuery(r, "recent", 5)
	if err != nil || recent < 0 || recent > 100 {
		writeProblem(w, http.StatusBadRequest, "invalid_recent", errors.New("recent must be in 0..100"))
		return
	}
	largest, err := ParseIntQuery(r, "largest", 5)
	if err != nil || largest < 0 || largest > 100 {
		writeProblem(w, http.StatusBadRequest, "invalid_largest", errors.New("largest must be in 0..100"))
		return
	}
	status := a.Service.Status(recent, largest)
	code := http.StatusOK
	if !status.Healthy {
		code = http.StatusConflict
	}
	writeJSON(w, code, status)
}

func (a API) routes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"routes": a.Service.Routes()})
}

func (a API) registerRoute(w http.ResponseWriter, r *http.Request) {
	var request RegisterRouteRequest
	if !a.decode(w, r, &request) {
		return
	}
	view, err := a.Service.RegisterRoute(request)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "register_route", err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (a API) transitionRoute(w http.ResponseWriter, r *http.Request) {
	var request TransitionRouteRequest
	if !a.decode(w, r, &request) {
		return
	}
	view, err := a.Service.TransitionRoute(request)
	if err != nil {
		writeProblem(w, http.StatusConflict, "transition_route", err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

type measureRequest struct {
	Key pathspec.Key `json:"key"`
}

func (a API) measure(w http.ResponseWriter, r *http.Request) {
	var request measureRequest
	if !a.decode(w, r, &request) {
		return
	}
	proof, err := a.Service.Measure(r.Context(), request.Key)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "measure", err)
		return
	}
	writeJSON(w, http.StatusOK, proof)
}

type dataRequest struct {
	Identity  pathspec.Identity `json:"identity"`
	MessageID string            `json:"message_id,omitempty"`
	Data      string            `json:"data_base64"`
	Order     []int             `json:"order,omitempty"`
}

func (request dataRequest) decode() (FragmentRequest, error) {
	data, err := base64.StdEncoding.DecodeString(request.Data)
	if err != nil {
		return FragmentRequest{}, fmt.Errorf("decode data_base64: %w", err)
	}
	return FragmentRequest{Identity: request.Identity, MessageID: request.MessageID, Data: data}, nil
}

func (a API) split(w http.ResponseWriter, r *http.Request) {
	var request dataRequest
	if !a.decode(w, r, &request) {
		return
	}
	decoded, err := request.decode()
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "decode_data", err)
		return
	}
	delivery, err := a.Service.Fragment(decoded)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "fragment", err)
		return
	}
	writeJSON(w, http.StatusOK, delivery)
}

func (a API) deliver(w http.ResponseWriter, r *http.Request) {
	var request dataRequest
	if !a.decode(w, r, &request) {
		return
	}
	decoded, err := request.decode()
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "decode_data", err)
		return
	}
	delivery, err := a.Service.Deliver(decoded, request.Order)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "deliver", err)
		return
	}
	writeJSON(w, http.StatusOK, delivery)
}

func (a API) stream(w http.ResponseWriter, r *http.Request) {
	a.serveStream(w, r, false)
}

func (a API) streamDeliver(w http.ResponseWriter, r *http.Request) {
	a.serveStream(w, r, true)
}

// serveStream writes ordered NDJSON events: a prepared summary first, then one
// frame per record, and for delivery one receipt per accepted frame followed by
// a completion record. The response is flushed after every event, so a slow
// reader throttles frame creation through the synchronous sink. Client
// disconnects cancel r.Context(), which stops the splitter and removes its
// spool.
func (a API) serveStream(w http.ResponseWriter, r *http.Request, deliver bool) {
	w.Header().Set("Content-Type", "application/json")
	request, err := streamRequestFromQuery(r)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "stream_request", err)
		return
	}
	if err := a.Service.ValidateStream(request); err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "stream_start", err)
		return
	}
	if limit := a.Service.StreamLimit(); limit > 0 && r.ContentLength > limit {
		writeProblem(w, http.StatusRequestEntityTooLarge, "stream_too_large", fmt.Errorf("declared message %d exceeds stream limit %d", r.ContentLength, limit))
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeProblem(w, http.StatusInternalServerError, "stream_unsupported", errors.New("response writer cannot stream"))
		return
	}
	// A stream can legitimately outlive the server's fixed read/write deadlines
	// on a large message or a slow receiver. Clearing both leaves cancellation
	// to the client connection, which still aborts the splitter.
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Time{})
	_ = controller.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(w)
	emit := func(event StreamEvent) error {
		if err := encoder.Encode(event); err != nil {
			return err
		}
		flusher.Flush()
		return r.Context().Err()
	}
	if deliver {
		_, err = a.Service.StreamDeliver(r.Context(), request, r.Body, emit)
	} else {
		_, err = a.Service.StreamFragments(r.Context(), request, r.Body, emit)
	}
	if err != nil && r.Context().Err() == nil {
		_ = encoder.Encode(StreamEvent{Type: StreamEventError, Error: err.Error()})
		flusher.Flush()
	}
}

func streamRequestFromQuery(r *http.Request) (StreamRequest, error) {
	query := r.URL.Query()
	request := StreamRequest{
		Identity: pathspec.Identity{
			Key: pathspec.Key{
				RouteID: query.Get("route_id"),
				Source:  query.Get("source"),
				Target:  query.Get("target"),
				Family:  pathspec.Family(query.Get("family")),
			},
			Generation: parseGeneration(query.Get("generation")),
		},
		MessageID: query.Get("message_id"),
		Contract:  query.Get("contract"),
	}
	if err := request.Identity.Validate(); err != nil {
		return StreamRequest{}, err
	}
	if raw := query.Get("buffer_size"); raw != "" {
		size, err := strconv.Atoi(raw)
		if err != nil || size < 4096 {
			return StreamRequest{}, errors.New("buffer_size must be an integer of at least 4096")
		}
		request.BufferSize = size
	}
	return request, nil
}

func parseGeneration(raw string) uint64 {
	value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0
	}
	return value
}

type acceptRequest struct {
	Identity pathspec.Identity `json:"identity"`
	Frame    fragment.Frame    `json:"frame"`
}

func (a API) accept(w http.ResponseWriter, r *http.Request) {
	var request acceptRequest
	if !a.decode(w, r, &request) {
		return
	}
	receipt, err := a.Service.Accept(request.Frame, request.Identity)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "accept", err)
		return
	}
	status := http.StatusAccepted
	if receipt.State == "complete" {
		status = http.StatusOK
	}
	if receipt.State == "rejected" {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, receipt)
}

func (a API) message(w http.ResponseWriter, r *http.Request) {
	view, data, ok := a.Service.Message(r.PathValue("id"))
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", errors.New("message not found"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": view, "data_base64": base64.StdEncoding.EncodeToString(data)})
}

func (a API) acknowledge(w http.ResponseWriter, r *http.Request) {
	if err := a.Service.Acknowledge(r.PathValue("id")); err != nil {
		writeProblem(w, http.StatusConflict, "acknowledge", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": r.PathValue("id")})
}

func (a API) cleanup(w http.ResponseWriter, _ *http.Request) {
	result, err := a.Service.Cleanup()
	if err != nil {
		writeProblem(w, http.StatusConflict, "cleanup", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a API) snapshot(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.Service.Snapshot())
}

func (a API) audit(w http.ResponseWriter, _ *http.Request) {
	report := a.Service.Audit()
	status := http.StatusOK
	if !report.Healthy {
		status = http.StatusConflict
	}
	writeJSON(w, status, report)
}

func (a API) decode(w http.ResponseWriter, r *http.Request, target any) bool {
	reader := http.MaxBytesReader(w, r.Body, a.MaxBodyBytes)
	defer reader.Close()
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_json", err)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeProblem(w, http.StatusBadRequest, "trailing_json", errors.New("request must contain one JSON value"))
		return false
	}
	return true
}

func writeProblem(w http.ResponseWriter, status int, code string, err error) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "detail": err.Error(), "status": status}})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func ParseIntQuery(r *http.Request, name string, fallback int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return value, nil
}
