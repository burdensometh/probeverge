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

	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
	"probeverge/internal/verify"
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
	mux.HandleFunc("POST /v1/probes/receipts", a.submitLateReceipt)
	mux.HandleFunc("GET /v1/probes/pending", a.pendingProbes)
	mux.HandleFunc("GET /v1/governance/budgets", a.governanceBudgets)
	mux.HandleFunc("POST /v1/fragments", a.split)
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
	Key           pathspec.Key `json:"key"`
	WaitForWindow bool         `json:"wait_for_window,omitempty"`
}

// measureResponse keeps the historical Proof fields at the top level while
// adding the governance state, budget and pending attribution.
type measureResponse struct {
	probe.Proof
	State         string                 `json:"state"`
	EvidenceState string                 `json:"evidence_state"`
	AlreadyProven bool                   `json:"already_proven,omitempty"`
	EntryKey      string                 `json:"entry_key,omitempty"`
	Budget        *BudgetView            `json:"budget,omitempty"`
	LowPeak       *probe.WindowStatus    `json:"low_peak,omitempty"`
	Pending       []cache.PendingAttempt `json:"pending,omitempty"`
	Waited        time.Duration          `json:"waited,omitempty"`
	Reason        string                 `json:"reason,omitempty"`
}

func (a API) measure(w http.ResponseWriter, r *http.Request) {
	var request measureRequest
	if !a.decode(w, r, &request) {
		return
	}
	report, err := a.Service.Probe(r.Context(), request.Key, request.WaitForWindow)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "measure", err)
		return
	}
	response := measureResponse{
		State:         string(report.State),
		EvidenceState: report.EvidenceState,
		AlreadyProven: report.AlreadyProven,
		EntryKey:      report.EntryKey,
		LowPeak:       report.Window,
		Pending:       report.Pending,
		Waited:        report.Waited,
		Reason:        report.Reason,
	}
	if report.Proof != nil {
		response.Proof = *report.Proof
	}
	if report.Budget != nil {
		remaining, unlimited := report.Budget.Remaining()
		response.Budget = &BudgetView{
			EntryKey: report.Budget.EntryKey, Epoch: report.Budget.Epoch,
			Total: Duration(report.Budget.Total), Consumed: Duration(report.Budget.Consumed),
			Remaining: Duration(remaining), Unlimited: unlimited, Exhausted: report.Budget.Exhausted(),
		}
	}
	w.Header().Set("X-Probe-State", string(report.State))
	writeJSON(w, http.StatusOK, response)
}

type receiptRequest struct {
	Receipt verify.SignedReceipt `json:"receipt"`
}

func (a API) submitLateReceipt(w http.ResponseWriter, r *http.Request) {
	var request receiptRequest
	if !a.decode(w, r, &request) {
		return
	}
	result, err := a.Service.SubmitLateReceipt(request.Receipt)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "late_receipt", err)
		return
	}
	status := http.StatusOK
	if !result.Accepted {
		status = http.StatusConflict
	}
	writeJSON(w, status, result)
}

func (a API) pendingProbes(w http.ResponseWriter, r *http.Request) {
	key := pathspec.Key{
		RouteID: r.URL.Query().Get("route_id"),
		Source:  r.URL.Query().Get("source"),
		Target:  r.URL.Query().Get("target"),
		Family:  pathspec.Family(r.URL.Query().Get("family")),
	}
	if err := key.Validate(); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_key", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entry_key": key.Canonical(),
		"pending":   a.Service.PendingAttempts(key),
	})
}

func (a API) governanceBudgets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"accounts": a.Service.GovernanceAccounts()})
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
