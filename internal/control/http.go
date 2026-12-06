package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"probeverge/internal/assembly"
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
	mux.HandleFunc("POST /v1/deliveries", a.deliver)
	mux.HandleFunc("POST /v1/assemblies/accept", a.accept)
	mux.HandleFunc("GET /v1/assemblies", a.listAssemblies)
	mux.HandleFunc("GET /v1/assemblies/delivered", a.deliveredAssemblies)
	mux.HandleFunc("GET /v1/assemblies/revoked", a.revokedAssemblies)
	mux.HandleFunc("GET /v1/assemblies/{id}", a.message)
	mux.HandleFunc("GET /v1/assemblies/{id}/revocation", a.revocationView)
	mux.HandleFunc("POST /v1/assemblies/{id}/revocation", a.revokeAssembly)
	mux.HandleFunc("POST /v1/assemblies/{id}/revoke", a.revokeAssembly)
	mux.HandleFunc("POST /v1/assemblies/{id}/cancel", a.revokeAssembly)
	mux.HandleFunc("POST /v1/assemblies/{id}/abort", a.revokeAssembly)
	mux.HandleFunc("POST /v1/assemblies/revoke", a.createRevocation)
	mux.HandleFunc("POST /v1/assemblies/{id}/ack", a.acknowledge)
	mux.HandleFunc("GET /v1/revocations", a.revokedAssemblies)
	mux.HandleFunc("POST /v1/revocations", a.createRevocation)
	mux.HandleFunc("POST /v1/cleanup", a.cleanup)
	mux.HandleFunc("GET /v1/snapshot", a.snapshot)
	mux.HandleFunc("GET /v1/audit", a.audit)
	return a.withMiddleware(mux), nil
}

func (a API) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), a.RequestTimeout)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r.WithContext(ctx))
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
	if receipt.State == assembly.StateComplete {
		status = http.StatusOK
	}
	if receipt.State == assembly.StateRejected {
		status = http.StatusUnprocessableEntity
	}
	if receipt.State == assembly.StateRevoked {
		// The message is a permanent terminal tombstone; a retried fragment is
		// a conflict against that verdict, never a new acceptance.
		status = http.StatusConflict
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

// revokeRequestJSON accepts the canonical reason field plus the common
// cancellation/alias spellings so clients and replayed callers can use either
// vocabulary. Unknown fields are tolerated here because this endpoint models
// a terminal action whose body may come from different upper layers.
type revokeRequestJSON struct {
	MessageID          string             `json:"message_id"`
	ID                 string             `json:"id"`
	Reason             string             `json:"reason"`
	RevokeReason       string             `json:"revoke_reason"`
	RevocationReason   string             `json:"revocation_reason"`
	CancelReason       string             `json:"cancel_reason"`
	CancellationReason string             `json:"cancellation_reason"`
	Cause              string             `json:"cause"`
	Detail             string             `json:"detail"`
	ReasonDetail       string             `json:"reason_detail"`
	Note               string             `json:"note"`
	RevokedBy          string             `json:"revoked_by"`
	CancelledBy        string             `json:"cancelled_by"`
	Operator           string             `json:"operator"`
	Identity           *pathspec.Identity `json:"identity"`
	Generation         uint64             `json:"generation"`
	MessageDigest      string             `json:"message_digest"`
	Digest             string             `json:"digest"`
	Budget             int                `json:"published_budget"`
}

func (b revokeRequestJSON) normalized() RevokeRequest {
	reason := firstNonEmptyJSONString(b.Reason, b.RevokeReason, b.RevocationReason, b.CancelReason, b.CancellationReason, b.Cause)
	detail := firstNonEmptyJSONString(b.Detail, b.ReasonDetail, b.Note)
	by := firstNonEmptyJSONString(b.RevokedBy, b.CancelledBy, b.Operator)
	digest := firstNonEmptyJSONString(b.MessageDigest, b.Digest)
	return RevokeRequest{
		Reason: reason, Detail: detail, RevokedBy: by, Identity: b.Identity,
		Generation: b.Generation, MessageDigest: digest, Budget: b.Budget,
	}
}

func firstNonEmptyJSONString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// decodeRevokeBody reads a revocation body, allowing an empty body (the
// manager applies the standard upper-layer-cancelled reason) and ignoring
// unknown alias fields.
func (a API) decodeRevokeBody(w http.ResponseWriter, r *http.Request) (revokeRequestJSON, bool) {
	reader := http.MaxBytesReader(w, r.Body, a.MaxBodyBytes)
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_json", err)
		return revokeRequestJSON{}, false
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return revokeRequestJSON{}, true
	}
	var body revokeRequestJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&body); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_json", err)
		return revokeRequestJSON{}, false
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		writeProblem(w, http.StatusBadRequest, "trailing_json", errors.New("request must contain one JSON value"))
		return revokeRequestJSON{}, false
	}
	return body, true
}

// writeRevokeView writes the terminal view with its fields flattened at the
// top level (so callers decoding a MessageView or a Receipt both work) and the
// stable receipt code alongside them.
func writeRevokeView(w http.ResponseWriter, view assembly.MessageView) {
	raw, err := json.Marshal(view)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "encode", err)
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		writeProblem(w, http.StatusInternalServerError, "encode", err)
		return
	}
	payload["code"] = assembly.CodeMessageRevoked
	payload["revoked"] = true
	writeJSON(w, http.StatusOK, payload)
}

func (a API) revokeAssembly(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	body, ok := a.decodeRevokeBody(w, r)
	if !ok {
		return
	}
	view, err := a.Service.RevokeRequest(id, body.normalized())
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, assembly.ErrMessageNotFound) {
			status = http.StatusNotFound
		}
		writeProblem(w, status, "revoke", err)
		return
	}
	writeRevokeView(w, view)
}

func (a API) createRevocation(w http.ResponseWriter, r *http.Request) {
	body, ok := a.decodeRevokeBody(w, r)
	if !ok {
		return
	}
	id := firstNonEmptyJSONString(body.MessageID, body.ID)
	if id == "" {
		writeProblem(w, http.StatusBadRequest, "invalid_revocation", errors.New("message_id is required"))
		return
	}
	view, err := a.Service.RevokeRequest(id, body.normalized())
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, assembly.ErrMessageNotFound) {
			status = http.StatusNotFound
		}
		writeProblem(w, status, "revoke", err)
		return
	}
	writeRevokeView(w, view)
}

func (a API) revocationView(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	revocation, ok := a.Service.Revocation(id)
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", errors.New("revocation not found"))
		return
	}
	view, _, exists := a.Service.Message(id)
	if !exists {
		writeProblem(w, http.StatusNotFound, "not_found", errors.New("message not found"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revocation": revocation, "message": view})
}

func (a API) listAssemblies(w http.ResponseWriter, r *http.Request) {
	query := assembly.MessageQuery{}
	params := r.URL.Query()
	if state := strings.TrimSpace(firstQueryValue(params, "state", "status")); state != "" {
		query.State = assembly.State(strings.ToLower(state))
	}
	if outcome := strings.TrimSpace(params.Get("outcome")); outcome != "" {
		switch assembly.Outcome(strings.ToLower(outcome)) {
		case assembly.OutcomeDelivered:
			query.Outcome = assembly.OutcomeDelivered
		case assembly.OutcomeRevoked:
			query.Outcome = assembly.OutcomeRevoked
		case "complete":
			query.Outcome = assembly.OutcomeDelivered
		case "cancelled", "canceled":
			query.Outcome = assembly.OutcomeRevoked
		default:
			writeProblem(w, http.StatusBadRequest, "invalid_outcome", errors.New("outcome must be delivered or revoked"))
			return
		}
	}
	if reason := strings.TrimSpace(params.Get("reason")); reason != "" {
		query.Reason = reason
	}
	if rawLimit := strings.TrimSpace(params.Get("limit")); rawLimit != "" {
		limit, err := strconv.Atoi(rawLimit)
		if err != nil || limit < 0 {
			writeProblem(w, http.StatusBadRequest, "invalid_limit", errors.New("limit must be a non-negative integer"))
			return
		}
		query.Limit = limit
	}
	views := a.Service.ListAssemblies(query)
	writeJSON(w, http.StatusOK, map[string]any{"messages": views, "count": len(views)})
}

func (a API) deliveredAssemblies(w http.ResponseWriter, _ *http.Request) {
	views := a.Service.DeliveredMessages()
	writeJSON(w, http.StatusOK, map[string]any{"outcome": string(assembly.OutcomeDelivered), "messages": views, "count": len(views)})
}

func (a API) revokedAssemblies(w http.ResponseWriter, _ *http.Request) {
	views := a.Service.RevokedMessages()
	// The duplicated array keys let clients written against either the
	// "messages" or "revocations" collection name decode the same result.
	writeJSON(w, http.StatusOK, map[string]any{"outcome": string(assembly.OutcomeRevoked), "messages": views, "revocations": views, "count": len(views)})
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

// firstQueryValue returns the first non-empty query value among the given keys,
// allowing callers to use either the canonical parameter name or an alias.
func firstQueryValue(values url.Values, keys ...string) string {
	for _, key := range keys {
		if raw := strings.TrimSpace(values.Get(key)); raw != "" {
			return raw
		}
	}
	return ""
}
