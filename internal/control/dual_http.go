package control

import (
	"encoding/base64"
	"errors"
	"net/http"

	"probeverge/internal/dualpath"
)

type dualCreateRequest struct {
	Name   string            `json:"name"`
	First  DualCandidateSpec `json:"first"`
	Second DualCandidateSpec `json:"second"`
}

func (a API) dualCreate(w http.ResponseWriter, r *http.Request) {
	var request dualCreateRequest
	if !a.decode(w, r, &request) {
		return
	}
	view, err := a.Service.dual.CreateGroup(request.Name, request.First, request.Second)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "dual_create", err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (a API) dualList(w http.ResponseWriter, _ *http.Request) {
	names := a.Service.dual.Groups()
	groups := make([]dualpath.GroupView, 0, len(names))
	for _, name := range names {
		if view, ok := a.Service.dual.View(name); ok {
			groups = append(groups, view)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (a API) dualView(w http.ResponseWriter, r *http.Request) {
	view, ok := a.Service.dual.View(r.PathValue("name"))
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", errors.New("dualpath group not found"))
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (a API) dualProbe(w http.ResponseWriter, r *http.Request) {
	view, err := a.Service.dual.ProbeBoth(r.Context(), r.PathValue("name"))
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "dual_probe", err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (a API) dualSelect(w http.ResponseWriter, r *http.Request) {
	identity, decision, err := a.Service.dual.Select(r.PathValue("name"))
	if err != nil {
		writeProblem(w, http.StatusConflict, "dual_select", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"identity": identity, "decision": decision})
}

type dualFailRequest struct {
	Label  string `json:"label"`
	Reason string `json:"reason"`
}

func (a API) dualFail(w http.ResponseWriter, r *http.Request) {
	var request dualFailRequest
	if !a.decode(w, r, &request) {
		return
	}
	view, err := a.Service.dual.MarkFailed(r.PathValue("name"), request.Label, request.Reason)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "dual_fail", err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (a API) dualExplain(w http.ResponseWriter, r *http.Request) {
	explanation, err := a.Service.dual.Explain(r.PathValue("name"))
	if err != nil {
		writeProblem(w, http.StatusNotFound, "not_found", err)
		return
	}
	writeJSON(w, http.StatusOK, explanation)
}

type dualDeliveryRequest struct {
	Group      string `json:"group"`
	MessageID  string `json:"message_id,omitempty"`
	DataBase64 string `json:"data_base64"`
	Order      []int  `json:"order,omitempty"`
}

func (a API) dualDeliver(w http.ResponseWriter, r *http.Request) {
	var request dualDeliveryRequest
	if !a.decode(w, r, &request) {
		return
	}
	data, err := base64.StdEncoding.DecodeString(request.DataBase64)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "decode_data", err)
		return
	}
	delivery, err := a.Service.dual.DeliverForMessage(
		DualFragmentRequest{Group: request.Group, MessageID: request.MessageID, Data: data},
		request.Order,
	)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "dual_deliver", err)
		return
	}
	writeJSON(w, http.StatusOK, delivery)
}
