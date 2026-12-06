// Package dualpath maintains two local candidate paths for one logical target.
// Probing for the candidates proceeds in parallel, but path selection only
// trusts evidence that belongs to the candidate's current generation and that
// carries at least one signed receipt. Every candidate owns an isolated
// evidence record, so an unproven value observed on a failed path can never
// influence the surviving path. Every selection, switch and failure is
// recorded as an explainable decision event.
package dualpath

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

// CandidateState is the lifecycle state of one local candidate path.
type CandidateState string

const (
	// StateProbing means the candidate has not yet produced a trusted proof.
	StateProbing CandidateState = "probing"
	// StateProven means the candidate has a current-generation trusted proof.
	StateProven CandidateState = "proven"
	// StateFailed means the candidate path is unusable. Its unproven values
	// are retained on its own record but never offered to another candidate.
	StateFailed CandidateState = "failed"
)

// LogicalTarget identifies the destination that both candidates serve. The
// route ID deliberately is not part of the target: two candidates differ by
// route ID while sharing the same logical endpoints.
type LogicalTarget struct {
	Source string          `json:"source"`
	Target string          `json:"target"`
	Family pathspec.Family `json:"family"`
}

// NewLogicalTarget derives the shared logical target of a route definition.
func NewLogicalTarget(def pathspec.Definition) LogicalTarget {
	return LogicalTarget{Source: def.Key.Source, Target: def.Key.Target, Family: def.Key.Family}
}

func (t LogicalTarget) validate() error {
	// Route ID is irrelevant to the logical target; supply a placeholder so
	// the existing strict endpoint validation applies unchanged.
	key := pathspec.Key{RouteID: "logical-target", Source: t.Source, Target: t.Target, Family: t.Family}
	return key.Validate()
}

// Canonical is the stable storage key for the logical target.
func (t LogicalTarget) Canonical() string {
	return strings.Join([]string{string(t.Family), t.Source, t.Target}, "|")
}

// Candidate is one local path serving a logical target. The identity points at
// one exact path generation; the evidence record for that identity is owned by
// this candidate and never shared with the sibling candidate. The definition
// supplies the header overhead used to turn a published datagram into payload.
type Candidate struct {
	Label      string              `json:"label"`
	Definition pathspec.Definition `json:"definition"`
	State      CandidateState      `json:"state"`
	Proof      *probe.Proof        `json:"proof,omitempty"`
	Reason     string              `json:"reason,omitempty"`
	UpdatedAt  time.Time           `json:"updated_at"`
}

// Identity returns the candidate's exact path generation.
func (c Candidate) Identity() pathspec.Identity { return c.Definition.Identity() }

// PublishedPayload is the usable message payload (published datagram minus the
// path header budget). It returns zero until a trusted proof exists.
func (c Candidate) PublishedPayload() int {
	if c.Proof == nil {
		return 0
	}
	payload := c.Proof.PublishedDatagram - c.Definition.PacketOverhead()
	if payload < 0 {
		return 0
	}
	return payload
}

// Group is the pair of candidates for one logical target.
type Group struct {
	Name       string               `json:"name"`
	Target     LogicalTarget        `json:"target"`
	Candidates map[string]Candidate `json:"candidates"`
	CreatedAt  time.Time            `json:"created_at"`
	UpdatedAt  time.Time            `json:"updated_at"`
}

// CandidateView is an externally visible candidate state.
type CandidateView struct {
	Label             string             `json:"label"`
	Identity          pathspec.Identity  `json:"identity"`
	State             CandidateState     `json:"state"`
	Reason            string             `json:"reason,omitempty"`
	PublishedDatagram int                `json:"published_datagram,omitempty"`
	PayloadCapacity   int                `json:"payload_capacity,omitempty"`
	ProvenSafe        int                `json:"proven_safe,omitempty"`
	ProvenTooBig      int                `json:"proven_too_big,omitempty"`
	ProofStatus       probe.ResultStatus `json:"proof_status,omitempty"`
	TrustedReceipts   int                `json:"trusted_receipts,omitempty"`
	Attempts          int                `json:"attempts,omitempty"`
	UpdatedAt         time.Time          `json:"updated_at"`
}

// GroupView is the externally visible state of a candidate pair.
type GroupView struct {
	Name          string                       `json:"name"`
	Target        LogicalTarget                `json:"target"`
	Candidates    []CandidateView              `json:"candidates"`
	Preferred     string                       `json:"preferred_label,omitempty"`
	BoundMessages map[string]pathspec.Identity `json:"bound_messages,omitempty"`
	CreatedAt     time.Time                    `json:"created_at"`
	UpdatedAt     time.Time                    `json:"updated_at"`
}

// DecisionKind enumerates the explainable routing decisions.
type DecisionKind string

const (
	// DecisionCreated records the construction of the candidate pair.
	DecisionCreated DecisionKind = "group_created"
	// DecisionProbe records the per-candidate outcome of a parallel probe.
	DecisionProbe DecisionKind = "probe_outcome"
	// DecisionSelect is the first routing choice among proven candidates.
	DecisionSelect DecisionKind = "select"
	// DecisionSwitch reroutes new traffic after the previously selected path
	// stopped being selectable.
	DecisionSwitch DecisionKind = "switch"
	// DecisionUnchanged records a selection call that kept the current path.
	DecisionUnchanged DecisionKind = "unchanged"
	// DecisionFail marks one candidate as unusable.
	DecisionFail DecisionKind = "candidate_failed"
)

// DecisionEvent explains one selection or fallback. CandidateSnapshots is an
// ordered (label-sorted) copy taken at decision time, so the event remains
// interpretable after later state changes.
type DecisionEvent struct {
	Sequence           int64           `json:"sequence"`
	At                 time.Time       `json:"at"`
	Kind               DecisionKind    `json:"kind"`
	Group              string          `json:"group"`
	SelectedLabel      string          `json:"selected_label,omitempty"`
	PreviousLabel      string          `json:"previous_label,omitempty"`
	FailedLabel        string          `json:"failed_label,omitempty"`
	Reason             string          `json:"reason"`
	PublishedDatagram  int             `json:"published_datagram,omitempty"`
	PayloadCapacity    int             `json:"payload_capacity,omitempty"`
	CandidateSnapshots []CandidateView `json:"candidate_snapshots"`
}

// Prober runs the existing per-path measurement machinery. The concrete
// implementation supplies the transport that belongs to the candidate.
type Prober interface {
	Measure(ctx context.Context, def pathspec.Definition, transport probe.Transport) (probe.Proof, error)
}

// EvidenceReader exposes only the current-generation evidence the selector is
// allowed to trust. Implementations must return an error for missing,
// invalidated or expired records.
type EvidenceReader interface {
	Current(identity pathspec.Identity) (cache.Record, error)
}

// Manager owns the candidate pairs. It is safe for concurrent use.
type Manager struct {
	mu       sync.Mutex
	groups   map[string]*groupState
	prober   Prober
	evidence EvidenceReader
	now      func() time.Time
	sequence int64
}

type groupState struct {
	group        Group
	transports   map[string]probe.Transport
	selected     string
	lastSelected string
	messages     map[string]pathspec.Identity
	events       []DecisionEvent
}

// NewManager builds a Manager. The evidence reader guarantees that only
// current-generation records participate in selection.
func NewManager(prober Prober, evidence EvidenceReader, now func() time.Time) (*Manager, error) {
	if prober == nil {
		return nil, errors.New("dualpath manager requires a prober")
	}
	if evidence == nil {
		return nil, errors.New("dualpath manager requires an evidence reader")
	}
	if now == nil {
		now = time.Now
	}
	return &Manager{groups: make(map[string]*groupState), prober: prober, evidence: evidence, now: now}, nil
}

// CandidateSpec defines one member of a new candidate pair.
type CandidateSpec struct {
	Label      string
	Definition pathspec.Definition
	Transport  probe.Transport
}

func (s CandidateSpec) validate() error {
	if strings.TrimSpace(s.Label) == "" {
		return errors.New("candidate label is required")
	}
	if err := s.Definition.Validate(); err != nil {
		return fmt.Errorf("candidate %q: %w", s.Label, err)
	}
	if s.Transport == nil {
		return fmt.Errorf("candidate %q requires a transport", s.Label)
	}
	return nil
}

// CreateGroup registers exactly two local candidates for one logical target.
// The candidates must share source/target/family and differ by route ID. Both
// start in the probing state; neither carries a selectable value yet.
func (m *Manager) CreateGroup(name string, first, second CandidateSpec) (GroupView, error) {
	if strings.TrimSpace(name) == "" {
		return GroupView{}, errors.New("group name is required")
	}
	if err := first.validate(); err != nil {
		return GroupView{}, err
	}
	if err := second.validate(); err != nil {
		return GroupView{}, err
	}
	target := NewLogicalTarget(first.Definition)
	if NewLogicalTarget(second.Definition).Canonical() != target.Canonical() {
		return GroupView{}, errors.New("candidates must serve one logical target (same source, target and family)")
	}
	if err := target.validate(); err != nil {
		return GroupView{}, err
	}
	if first.Definition.Key.Canonical() == second.Definition.Key.Canonical() {
		return GroupView{}, errors.New("candidates must be distinct route keys")
	}
	if first.Label == second.Label {
		return GroupView{}, errors.New("candidate labels must be distinct")
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.groups[name]; exists {
		return GroupView{}, fmt.Errorf("dualpath group %q already exists", name)
	}
	state := &groupState{
		group: Group{
			Name: name, Target: target, CreatedAt: now, UpdatedAt: now,
			Candidates: map[string]Candidate{
				first.Label:  {Label: first.Label, Definition: first.Definition, State: StateProbing, UpdatedAt: now},
				second.Label: {Label: second.Label, Definition: second.Definition, State: StateProbing, UpdatedAt: now},
			},
		},
		transports: map[string]probe.Transport{first.Label: first.Transport, second.Label: second.Transport},
		messages:   make(map[string]pathspec.Identity),
	}
	m.groups[name] = state
	m.recordLocked(state, DecisionCreated, "", "", "", "two local candidates registered for logical target", 0, 0)
	return m.viewLocked(state), nil
}

type probeOutcome struct {
	label string
	def   pathspec.Definition
	proof probe.Proof
	err   error
}

// ProbeBoth drives both candidates concurrently. Each candidate writes only to
// its own isolated evidence record through the prober; the manager never
// copies a bound or published value between candidates.
func (m *Manager) ProbeBoth(ctx context.Context, name string) (GroupView, error) {
	m.mu.Lock()
	state, ok := m.groups[name]
	if !ok {
		m.mu.Unlock()
		return GroupView{}, fmt.Errorf("unknown dualpath group %q", name)
	}
	labels := make([]string, 0, len(state.group.Candidates))
	defs := make(map[string]pathspec.Definition, len(labels))
	for label, candidate := range state.group.Candidates {
		labels = append(labels, label)
		defs[label] = candidate.Definition
	}
	m.mu.Unlock()
	sort.Strings(labels)

	outcomes := make([]probeOutcome, len(labels))
	var wg sync.WaitGroup
	for index, label := range labels {
		index, label := index, label
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.mu.Lock()
			transport := state.transports[label]
			m.mu.Unlock()
			proof, err := m.prober.Measure(ctx, defs[label], transport)
			outcomes[index] = probeOutcome{label: label, def: defs[label], proof: proof, err: err}
		}()
	}
	wg.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, outcome := range outcomes {
		m.applyOutcomeLocked(state, outcome)
	}
	state.group.UpdatedAt = m.now().UTC()
	return m.viewLocked(state), nil
}

func (m *Manager) applyOutcomeLocked(state *groupState, outcome probeOutcome) {
	candidate := state.group.Candidates[outcome.label]
	now := m.now().UTC()
	switch {
	case outcome.err != nil:
		candidate.State = StateFailed
		candidate.Proof = nil
		candidate.Reason = "probe error: " + outcome.err.Error()
		candidate.UpdatedAt = now
		state.group.Candidates[outcome.label] = candidate
		m.recordLocked(state, DecisionFail, "", "", outcome.label, candidate.Reason, 0, 0)
		m.recordLocked(state, DecisionProbe, "", "", outcome.label, "candidate produced no trusted proof: "+candidate.Reason, 0, 0)
	case !hasTrustedProof(outcome.proof):
		candidate.State = StateFailed
		candidate.Proof = nil
		candidate.Reason = "probe finished without a signed ack or too_big receipt"
		candidate.UpdatedAt = now
		state.group.Candidates[outcome.label] = candidate
		m.recordLocked(state, DecisionFail, "", "", outcome.label, candidate.Reason, 0, 0)
		m.recordLocked(state, DecisionProbe, "", "", outcome.label, "drops and untrusted receipts cannot advance any bound", 0, 0)
	default:
		proof := outcome.proof
		candidate.State = StateProven
		candidate.Proof = &proof
		candidate.Reason = ""
		candidate.UpdatedAt = now
		state.group.Candidates[outcome.label] = candidate
		m.recordLocked(state, DecisionProbe, "", "", outcome.label,
			fmt.Sprintf("trusted proof published datagram %d (safe=%d, receipts=%d)", proof.PublishedDatagram, proof.ProvenSafe, countTrustedReceipts(proof)),
			proof.PublishedDatagram, candidate.PublishedPayload())
	}
}

// hasTrustedProof reports whether the proof carries at least one signed
// ack/too_big outcome. Fallback runs that only observed drops or untrusted
// receipts must not be treated as proven paths.
func hasTrustedProof(proof probe.Proof) bool {
	return countTrustedReceipts(proof) > 0
}

func countTrustedReceipts(proof probe.Proof) int {
	count := 0
	for _, attempt := range proof.Attempts {
		if attempt.Outcome == cache.OutcomeAck || attempt.Outcome == cache.OutcomeTooBig {
			count++
		}
	}
	return count
}

// MarkFailed takes a candidate out of selection, for example after its router
// has died. The candidate's own evidence is left untouched (any in-flight
// message lease still pins it), but no new message may select it and its
// unproven observations are never offered to the sibling candidate.
func (m *Manager) MarkFailed(name, label, reason string) (GroupView, error) {
	if strings.TrimSpace(reason) == "" {
		return GroupView{}, errors.New("failure reason is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[name]
	if !ok {
		return GroupView{}, fmt.Errorf("unknown dualpath group %q", name)
	}
	candidate, ok := state.group.Candidates[label]
	if !ok {
		return GroupView{}, fmt.Errorf("group %q has no candidate %q", name, label)
	}
	now := m.now().UTC()
	candidate.State = StateFailed
	candidate.Reason = reason
	candidate.UpdatedAt = now
	state.group.Candidates[label] = candidate
	state.group.UpdatedAt = now
	m.recordLocked(state, DecisionFail, "", state.selected, label, reason, 0, 0)
	if state.selected == label {
		// Retain the previous selection in lastSelected so the next selection
		// is explained as a switch rather than a first-time choice.
		state.lastSelected = state.selected
		state.selected = ""
	}
	return m.viewLocked(state), nil
}

// selectableCandidate is one proven candidate whose evidence is still current.
type selectableCandidate struct {
	label   string
	record  cache.Record
	payload int
}

// Select chooses the path for a new message: among candidates that are proven
// on their current generation, it picks the largest published payload,
// breaking ties by label for deterministic, explainable output. It never
// returns an unproven or failed candidate.
func (m *Manager) Select(name string) (pathspec.Identity, DecisionEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[name]
	if !ok {
		return pathspec.Identity{}, DecisionEvent{}, fmt.Errorf("unknown dualpath group %q", name)
	}
	candidate, event, err := m.selectLocked(state)
	if err != nil {
		return pathspec.Identity{}, DecisionEvent{}, err
	}
	return candidate.Identity(), event, nil
}

func (m *Manager) selectLocked(state *groupState) (Candidate, DecisionEvent, error) {
	eligible, err := m.eligibleLocked(state)
	if err != nil {
		return Candidate{}, DecisionEvent{}, err
	}
	if len(eligible) == 0 {
		return Candidate{}, DecisionEvent{}, errors.New("no candidate carries a current-generation trusted proof")
	}
	best := eligible[0]
	for _, item := range eligible[1:] {
		if item.payload > best.payload || (item.payload == best.payload && item.label < best.label) {
			best = item
		}
	}
	candidate := state.group.Candidates[best.label]
	previous := state.selected
	if previous == "" {
		// A failover cleared selected but retained the prior choice.
		previous = state.lastSelected
	}
	kind := DecisionSelect
	reason := fmt.Sprintf("selected proven path with largest payload: %d bytes vs alternatives", best.payload)
	if state.selected != "" {
		if previous == candidate.Label {
			kind = DecisionUnchanged
			reason = fmt.Sprintf("current path remains the largest proven payload: %d bytes", best.payload)
		} else {
			kind = DecisionSwitch
			reason = fmt.Sprintf("previous path %q is no longer selectable; switched to proven path %q with payload %d", previous, candidate.Label, best.payload)
		}
	} else if state.lastSelected != "" && state.lastSelected != candidate.Label {
		kind = DecisionSwitch
		reason = fmt.Sprintf("previous path %q is no longer selectable; switched to proven path %q with payload %d", state.lastSelected, candidate.Label, best.payload)
	}
	state.selected = candidate.Label
	state.lastSelected = candidate.Label
	event := m.recordLocked(state, kind, candidate.Label, previous, "", reason, candidate.Proof.PublishedDatagram, best.payload)
	return candidate, event, nil
}

// eligibleLocked returns the candidates allowed to participate in routing:
// proven state, a current-generation active evidence record, and a published
// datagram that still lies inside the proven interval.
func (m *Manager) eligibleLocked(state *groupState) ([]selectableCandidate, error) {
	labels := make([]string, 0, len(state.group.Candidates))
	for label := range state.group.Candidates {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	eligible := make([]selectableCandidate, 0, len(labels))
	for _, label := range labels {
		candidate := state.group.Candidates[label]
		if candidate.State != StateProven || candidate.Proof == nil {
			continue
		}
		record, err := m.evidence.Current(candidate.Identity())
		if err != nil {
			// Expired, invalidated or missing: the proof is no longer current.
			continue
		}
		if record.Identity.Generation != candidate.Identity().Generation {
			continue
		}
		if record.PublishedDatagram <= 0 || record.PublishedDatagram > record.ProvenSafe {
			continue
		}
		payload := record.PublishedDatagram - candidate.Definition.PacketOverhead()
		if payload <= 0 {
			continue
		}
		eligible = append(eligible, selectableCandidate{label: label, record: record, payload: payload})
	}
	return eligible, nil
}

// BindMessage records that a message has started on the chosen path. Its
// frames keep that path generation's evidence for their whole life, even if a
// later selection switches new traffic to the sibling path.
func (m *Manager) BindMessage(group, messageID string, identity pathspec.Identity) error {
	if strings.TrimSpace(messageID) == "" {
		return errors.New("message id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[group]
	if !ok {
		return fmt.Errorf("unknown dualpath group %q", group)
	}
	if _, exists := state.messages[messageID]; exists {
		return fmt.Errorf("message %q is already bound to a path", messageID)
	}
	found := false
	for _, candidate := range state.group.Candidates {
		if candidate.Identity().Canonical() == identity.Canonical() {
			if candidate.State != StateProven {
				return fmt.Errorf("candidate %q is %s and cannot carry new messages", candidate.Label, candidate.State)
			}
			found = true
			break
		}
	}
	if !found {
		return errors.New("identity is not a candidate of the group")
	}
	if _, err := m.evidence.Current(identity); err != nil {
		return fmt.Errorf("cannot bind to non-current evidence: %w", err)
	}
	state.messages[messageID] = identity
	state.group.UpdatedAt = m.now().UTC()
	return nil
}

// LookupMessage returns the path evidence identity chosen when the message
// started. In-flight messages continue to use that original path regardless of
// later selection switches.
func (m *Manager) LookupMessage(group, messageID string) (pathspec.Identity, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[group]
	if !ok {
		return pathspec.Identity{}, false
	}
	identity, ok := state.messages[messageID]
	return identity, ok
}

// SelectForMessage returns the original binding for a started message and only
// runs a fresh selection for unbound new messages. The boolean reports whether
// an existing binding was reused.
func (m *Manager) SelectForMessage(group, messageID string) (pathspec.Identity, DecisionEvent, bool, error) {
	m.mu.Lock()
	state, ok := m.groups[group]
	if !ok {
		m.mu.Unlock()
		return pathspec.Identity{}, DecisionEvent{}, false, fmt.Errorf("unknown dualpath group %q", group)
	}
	if identity, bound := state.messages[messageID]; bound {
		m.mu.Unlock()
		return identity, DecisionEvent{}, true, nil
	}
	m.mu.Unlock()
	identity, event, err := m.Select(group)
	return identity, event, false, err
}

// ReleaseBinding removes a message binding after its evidence lease is gone.
func (m *Manager) ReleaseBinding(group, messageID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[group]
	if !ok {
		return
	}
	delete(state.messages, messageID)
}

// View returns the externally visible state of a group.
func (m *Manager) View(name string) (GroupView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.groups[name]
	if !ok {
		return GroupView{}, false
	}
	return m.viewLocked(state), true
}

// Groups lists the known group names in sorted order.
func (m *Manager) Groups() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.groups))
	for name := range m.groups {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (m *Manager) viewLocked(state *groupState) GroupView {
	labels := make([]string, 0, len(state.group.Candidates))
	for label := range state.group.Candidates {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	views := make([]CandidateView, 0, len(labels))
	for _, label := range labels {
		views = append(views, m.candidateViewLocked(state.group.Candidates[label]))
	}
	bound := make(map[string]pathspec.Identity, len(state.messages))
	for id, identity := range state.messages {
		bound[id] = identity
	}
	return GroupView{
		Name: state.group.Name, Target: state.group.Target, Candidates: views,
		Preferred: state.selected, BoundMessages: bound,
		CreatedAt: state.group.CreatedAt, UpdatedAt: state.group.UpdatedAt,
	}
}

func (m *Manager) candidateViewLocked(candidate Candidate) CandidateView {
	view := CandidateView{
		Label: candidate.Label, Identity: candidate.Identity(), State: candidate.State,
		Reason: candidate.Reason, UpdatedAt: candidate.UpdatedAt,
	}
	if candidate.Proof != nil {
		view.PublishedDatagram = candidate.Proof.PublishedDatagram
		view.PayloadCapacity = candidate.PublishedPayload()
		view.ProvenSafe = candidate.Proof.ProvenSafe
		view.ProvenTooBig = candidate.Proof.ProvenTooBig
		view.ProofStatus = candidate.Proof.Status
		view.TrustedReceipts = countTrustedReceipts(*candidate.Proof)
		view.Attempts = len(candidate.Proof.Attempts)
	}
	return view
}

func (m *Manager) recordLocked(state *groupState, kind DecisionKind, selected, previous, failed, reason string, published, payload int) DecisionEvent {
	m.sequence++
	labels := make([]string, 0, len(state.group.Candidates))
	for label := range state.group.Candidates {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	snapshots := make([]CandidateView, 0, len(labels))
	for _, label := range labels {
		snapshots = append(snapshots, m.candidateViewLocked(state.group.Candidates[label]))
	}
	event := DecisionEvent{
		Sequence: m.sequence, At: m.now().UTC(), Kind: kind, Group: state.group.Name,
		SelectedLabel: selected, PreviousLabel: previous, FailedLabel: failed, Reason: reason,
		PublishedDatagram: published, PayloadCapacity: payload, CandidateSnapshots: snapshots,
	}
	state.events = append(state.events, event)
	state.group.UpdatedAt = event.At
	return event
}
