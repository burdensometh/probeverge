package control

import (
	"context"
	"errors"
	"fmt"

	"probeverge/internal/cache"
	"probeverge/internal/dualpath"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

// DualService exposes two-candidate routing on top of the existing single-path
// product. The two candidates reuse the same routers, evidence store and probe
// engine, but each owns an isolated evidence record: nothing proven on one
// candidate is ever borrowed by the other.
type DualService struct {
	service *Service
	manager *dualpath.Manager
}

// storeEvidence adapts the cache store to the selector's evidence interface.
type storeEvidence struct{ store *cache.Store }

func (s storeEvidence) Current(identity pathspec.Identity) (cache.Record, error) {
	return s.store.Current(identity)
}

// serviceProber adapts the single-flight probe service to the dualpath prober.
type serviceProber struct{ probes *probe.Service }

func (p serviceProber) Measure(ctx context.Context, def pathspec.Definition, transport probe.Transport) (probe.Proof, error) {
	return p.probes.Measure(ctx, def, transport)
}

// NewDualService builds the two-candidate facade for an existing product
// service.
func NewDualService(service *Service) (*DualService, error) {
	if service == nil {
		return nil, errors.New("dual service requires a product service")
	}
	manager, err := dualpath.NewManager(serviceProber{probes: service.probes}, storeEvidence{store: service.store}, service.now)
	if err != nil {
		return nil, err
	}
	return &DualService{service: service, manager: manager}, nil
}

// DualCandidateSpec is one candidate in a create request.
type DualCandidateSpec struct {
	Label      string                   `json:"label"`
	Definition pathspec.Definition      `json:"definition"`
	Listen     string                   `json:"listen,omitempty"`
	Actions    []pathspec.PlannedAction `json:"actions,omitempty"`
}

// CreateGroup registers two real loopback routers and binds them as the
// candidate pair for one logical target.
func (d *DualService) CreateGroup(name string, first, second DualCandidateSpec) (dualpath.GroupView, error) {
	firstView, err := d.service.RegisterRoute(RegisterRouteRequest{
		Definition: first.Definition, Listen: first.Listen, Actions: first.Actions,
	})
	if err != nil {
		return dualpath.GroupView{}, fmt.Errorf("register candidate %q: %w", first.Label, err)
	}
	secondView, err := d.service.RegisterRoute(RegisterRouteRequest{
		Definition: second.Definition, Listen: second.Listen, Actions: second.Actions,
	})
	if err != nil {
		return dualpath.GroupView{}, fmt.Errorf("register candidate %q: %w", second.Label, err)
	}
	firstTransport, ok := d.service.transportFor(firstView.Definition.Identity())
	if !ok {
		return dualpath.GroupView{}, errors.New("first candidate has no active transport")
	}
	secondTransport, ok := d.service.transportFor(secondView.Definition.Identity())
	if !ok {
		return dualpath.GroupView{}, errors.New("second candidate has no active transport")
	}
	view, err := d.manager.CreateGroup(name,
		dualpath.CandidateSpec{Label: first.Label, Definition: firstView.Definition, Transport: firstTransport},
		dualpath.CandidateSpec{Label: second.Label, Definition: secondView.Definition, Transport: secondTransport},
	)
	if err != nil {
		return dualpath.GroupView{}, err
	}
	return view, nil
}

// ProbeBoth measures both candidates concurrently and returns the resulting
// view.
func (d *DualService) ProbeBoth(ctx context.Context, name string) (dualpath.GroupView, error) {
	return d.manager.ProbeBoth(ctx, name)
}

// Select runs a fresh routing decision for new traffic.
func (d *DualService) Select(name string) (pathspec.Identity, dualpath.DecisionEvent, error) {
	return d.manager.Select(name)
}

// MarkFailed removes one candidate from selection.
func (d *DualService) MarkFailed(name, label, reason string) (dualpath.GroupView, error) {
	return d.manager.MarkFailed(name, label, reason)
}

// Explain returns the full candidate basis and decision history.
func (d *DualService) Explain(name string) (dualpath.Explanation, error) {
	return d.manager.Explain(name)
}

// View returns the current group state.
func (d *DualService) View(name string) (dualpath.GroupView, bool) { return d.manager.View(name) }

// Groups lists the group names.
func (d *DualService) Groups() []string { return d.manager.Groups() }

// DualFragmentRequest splits a new message on whichever proven path the
// selector currently prefers, then binds the message to that path.
type DualFragmentRequest struct {
	Group     string `json:"group"`
	MessageID string `json:"message_id,omitempty"`
	Data      []byte `json:"data"`
}

// DualDelivery is the result of routing one message through a candidate path.
type DualDelivery struct {
	Group         string                 `json:"group"`
	MessageID     string                 `json:"message_id"`
	Identity      pathspec.Identity      `json:"identity"`
	Decision      dualpath.DecisionEvent `json:"decision"`
	ReusedBinding bool                   `json:"reused_binding"`
	Delivery      Delivery               `json:"delivery"`
}

// FragmentForMessage selects (or reuses the binding of) a path for the message
// and splits the bytes with that path's current evidence.
func (d *DualService) FragmentForMessage(request DualFragmentRequest) (DualDelivery, error) {
	messageID := request.MessageID
	if messageID == "" {
		id, err := fragment.NewMessageID()
		if err != nil {
			return DualDelivery{}, err
		}
		messageID = id
	}
	identity, decision, reused, err := d.manager.SelectForMessage(request.Group, messageID)
	if err != nil {
		return DualDelivery{}, err
	}
	delivery, err := d.service.Fragment(FragmentRequest{Identity: identity, MessageID: messageID, Data: request.Data})
	if err != nil {
		return DualDelivery{}, err
	}
	if !reused {
		if err := d.manager.BindMessage(request.Group, messageID, identity); err != nil {
			return DualDelivery{}, err
		}
	}
	return DualDelivery{
		Group: request.Group, MessageID: messageID, Identity: identity,
		Decision: decision, ReusedBinding: reused, Delivery: delivery,
	}, nil
}

// DeliverForMessage splits and feeds the frames through the production
// assembly path on the path the message is bound to.
func (d *DualService) DeliverForMessage(request DualFragmentRequest, order []int) (DualDelivery, error) {
	messageID := request.MessageID
	if messageID == "" {
		id, err := fragment.NewMessageID()
		if err != nil {
			return DualDelivery{}, err
		}
		messageID = id
	}
	identity, decision, reused, err := d.manager.SelectForMessage(request.Group, messageID)
	if err != nil {
		return DualDelivery{}, err
	}
	delivery, err := d.service.Deliver(FragmentRequest{Identity: identity, MessageID: messageID, Data: request.Data}, order)
	if err != nil {
		return DualDelivery{}, err
	}
	if !reused {
		if err := d.manager.BindMessage(request.Group, messageID, identity); err != nil {
			return DualDelivery{}, err
		}
	}
	return DualDelivery{
		Group: request.Group, MessageID: messageID, Identity: identity,
		Decision: decision, ReusedBinding: reused, Delivery: delivery,
	}, nil
}

// ReleaseMessage unbinds a message after its evidence lease is released.
func (d *DualService) ReleaseMessage(group, messageID string) {
	d.manager.ReleaseBinding(group, messageID)
}

// transportFor looks up the active transport for a route identity.
func (s *Service) transportFor(identity pathspec.Identity) (probe.Transport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	transport, ok := s.transports[identity.Canonical()]
	if !ok {
		return nil, false
	}
	copyTransport := transport
	return copyTransport, true
}
