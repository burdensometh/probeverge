package pathspec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Family identifies the packet family whose overhead participates in the
// datagram budget. ProbeVerge intentionally models only loopback IPv4 and IPv6.
type Family string

const (
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

func (f Family) Validate() error {
	switch f {
	case FamilyIPv4, FamilyIPv6:
		return nil
	default:
		return fmt.Errorf("unsupported route family %q", f)
	}
}

func (f Family) IPHeaderBytes() int {
	if f == FamilyIPv6 {
		return 40
	}
	return 20
}

// Key is stable only for one concrete simulated route. Generation is kept
// outside the key so evidence from older generations remains inspectable.
type Key struct {
	RouteID string `json:"route_id"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	Family  Family `json:"family"`
}

func (k Key) Validate() error {
	if strings.TrimSpace(k.RouteID) == "" {
		return errors.New("route id is required")
	}
	if err := k.Family.Validate(); err != nil {
		return err
	}
	for label, raw := range map[string]string{"source": k.Source, "target": k.Target} {
		host, port, err := net.SplitHostPort(raw)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("%s must be a host:port address: %q", label, raw)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("%s must use loopback IP: %q", label, raw)
		}
		if k.Family == FamilyIPv4 && ip.To4() == nil {
			return fmt.Errorf("%s is not ipv4: %q", label, raw)
		}
		if k.Family == FamilyIPv6 && (ip.To4() != nil || ip.To16() == nil) {
			return fmt.Errorf("%s is not ipv6: %q", label, raw)
		}
	}
	return nil
}

func (k Key) Canonical() string {
	return strings.Join([]string{string(k.Family), k.RouteID, k.Source, k.Target}, "|")
}

func (k Key) Digest() string {
	sum := sha256.Sum256([]byte(k.Canonical()))
	return hex.EncodeToString(sum[:])
}

type Definition struct {
	Key             Key           `json:"key"`
	Generation      uint64        `json:"generation"`
	MaxDatagram     int           `json:"max_datagram"`
	TransportHeader int           `json:"transport_header"`
	ApplicationHead int           `json:"application_header"`
	CreatedAt       time.Time     `json:"created_at"`
	EvidenceTTL     time.Duration `json:"evidence_ttl"`
}

func (d Definition) Validate() error {
	if err := d.Key.Validate(); err != nil {
		return err
	}
	if d.Generation == 0 {
		return errors.New("generation must be positive")
	}
	if d.MaxDatagram <= 0 || d.MaxDatagram > 65535 {
		return fmt.Errorf("max datagram must be in 1..65535, got %d", d.MaxDatagram)
	}
	if d.TransportHeader < 0 || d.ApplicationHead < 0 {
		return errors.New("header sizes must be non-negative")
	}
	if d.PacketOverhead() >= d.MaxDatagram {
		return fmt.Errorf("headers consume entire datagram: overhead=%d max=%d", d.PacketOverhead(), d.MaxDatagram)
	}
	if d.EvidenceTTL < 0 {
		return errors.New("evidence ttl cannot be negative")
	}
	return nil
}

func (d Definition) PacketOverhead() int {
	return d.Key.Family.IPHeaderBytes() + d.TransportHeader + d.ApplicationHead
}

func (d Definition) MaxPayload() int {
	return d.MaxDatagram - d.PacketOverhead()
}

func (d Definition) Identity() Identity {
	return Identity{Key: d.Key, Generation: d.Generation}
}

type Identity struct {
	Key        Key    `json:"key"`
	Generation uint64 `json:"generation"`
}

func (i Identity) Validate() error {
	if err := i.Key.Validate(); err != nil {
		return err
	}
	if i.Generation == 0 {
		return errors.New("generation must be positive")
	}
	return nil
}

func (i Identity) Canonical() string {
	return fmt.Sprintf("%s|g=%d", i.Key.Canonical(), i.Generation)
}

type Change struct {
	Before Definition `json:"before"`
	After  Definition `json:"after"`
	Reason string     `json:"reason"`
	At     time.Time  `json:"at"`
}

// Registry owns current route generations. It preserves history so callers can
// explain why old evidence was invalidated rather than silently overwriting it.
type Registry struct {
	mu      sync.RWMutex
	current map[string]Definition
	history map[string][]Change
	now     func() time.Time
}

func NewRegistry(now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{current: make(map[string]Definition), history: make(map[string][]Change), now: now}
}

func (r *Registry) Register(def Definition) (Definition, error) {
	if def.Generation == 0 {
		def.Generation = 1
	}
	if def.CreatedAt.IsZero() {
		def.CreatedAt = r.now().UTC()
	}
	if err := def.Validate(); err != nil {
		return Definition{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id := def.Key.Canonical()
	if _, exists := r.current[id]; exists {
		return Definition{}, fmt.Errorf("route already registered: %s", id)
	}
	r.current[id] = def
	return def, nil
}

// PlanTransition validates a transition against the current registry and
// resolves the exact after-definition (assigned generation and timestamp)
// without mutating registry state. The transaction layer persists this
// resolved intent before allocating resources, so crash recovery can replay
// the identical operation.
func (r *Registry) PlanTransition(old Key, next Definition, reason string) (Definition, Change, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.planTransitionLocked(old, next, reason)
}

// Transition creates a new generation. The key may change when the route ID or
// family changes, but source/target must continue to describe the same logical
// loopback endpoints.
func (r *Registry) Transition(old Key, next Definition, reason string) (Change, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	after, change, err := r.planTransitionLocked(old, next, reason)
	if err != nil {
		return Change{}, err
	}
	oldID := old.Canonical()
	nextID := after.Key.Canonical()
	delete(r.current, oldID)
	r.current[nextID] = after
	r.history[change.Before.Key.Source+"->"+change.Before.Key.Target] = append(r.history[change.Before.Key.Source+"->"+change.Before.Key.Target], change)
	return change, nil
}

// planTransitionLocked performs validation and builds the prospective change.
// Callers must hold r.mu (read or write lock).
func (r *Registry) planTransitionLocked(old Key, next Definition, reason string) (Definition, Change, error) {
	if strings.TrimSpace(reason) == "" {
		return Definition{}, Change{}, errors.New("transition reason is required")
	}
	oldID := old.Canonical()
	current, ok := r.current[oldID]
	if !ok {
		return Definition{}, Change{}, fmt.Errorf("unknown current route: %s", oldID)
	}
	if next.Key.Source != current.Key.Source || next.Key.Target != current.Key.Target {
		return Definition{}, Change{}, errors.New("transition cannot change logical source or target")
	}
	next.Generation = current.Generation + 1
	if next.CreatedAt.IsZero() {
		next.CreatedAt = r.now().UTC()
	}
	if err := next.Validate(); err != nil {
		return Definition{}, Change{}, err
	}
	nextID := next.Key.Canonical()
	if other, exists := r.current[nextID]; exists && nextID != oldID {
		return Definition{}, Change{}, fmt.Errorf("target route key already active at generation %d", other.Generation)
	}
	change := Change{Before: current, After: next, Reason: reason, At: r.now().UTC()}
	return next, change, nil
}

func (r *Registry) Current(key Key) (Definition, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	def, ok := r.current[key.Canonical()]
	return def, ok
}

func (r *Registry) ByLogicalEndpoints(source, target string) []Definition {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Definition
	for _, def := range r.current {
		if def.Key.Source == source && def.Key.Target == target {
			out = append(out, def)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key.Canonical() < out[j].Key.Canonical() })
	return out
}

func (r *Registry) History(source, target string) []Change {
	r.mu.RLock()
	defer r.mu.RUnlock()
	items := r.history[source+"->"+target]
	return append([]Change(nil), items...)
}
