package pathspec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"probeverge/internal/verify"
)

type RouterAction string

const (
	ActionAuto    RouterAction = "auto"
	ActionAck     RouterAction = "ack"
	ActionDrop    RouterAction = "drop"
	ActionTooBig  RouterAction = "too_big"
	ActionDelay   RouterAction = "delay"
	ActionCorrupt RouterAction = "corrupt"
)

type PlannedAction struct {
	Attempt uint64        `json:"attempt"`
	Action  RouterAction  `json:"action"`
	Delay   time.Duration `json:"delay,omitempty"`
}

func (a PlannedAction) Validate() error {
	if a.Attempt == 0 {
		return errors.New("planned attempt must be positive")
	}
	switch a.Action {
	case ActionAuto, ActionAck, ActionDrop, ActionTooBig, ActionDelay, ActionCorrupt:
	default:
		return fmt.Errorf("unknown router action %q", a.Action)
	}
	if a.Action == ActionDelay && a.Delay <= 0 {
		return errors.New("delay action requires positive delay")
	}
	if a.Action != ActionDelay && a.Delay != 0 {
		return errors.New("only delay action may specify delay")
	}
	return nil
}

type ActionPlan struct {
	items map[uint64]PlannedAction
}

func NewActionPlan(actions []PlannedAction) (ActionPlan, error) {
	plan := ActionPlan{items: make(map[uint64]PlannedAction, len(actions))}
	for _, action := range actions {
		if err := action.Validate(); err != nil {
			return ActionPlan{}, err
		}
		if _, exists := plan.items[action.Attempt]; exists {
			return ActionPlan{}, fmt.Errorf("duplicate action for attempt %d", action.Attempt)
		}
		plan.items[action.Attempt] = action
	}
	return plan, nil
}

func (p ActionPlan) For(attempt uint64) PlannedAction {
	if action, ok := p.items[attempt]; ok {
		return action
	}
	return PlannedAction{Attempt: attempt, Action: ActionAuto}
}

func (p ActionPlan) Actions() []PlannedAction {
	items := make([]PlannedAction, 0, len(p.items))
	for _, action := range p.items {
		items = append(items, action)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Attempt < items[j].Attempt })
	return items
}

type ProbeDatagram struct {
	Version      int    `json:"version"`
	Path         string `json:"path"`
	Generation   uint64 `json:"generation"`
	Nonce        string `json:"nonce"`
	Attempt      uint64 `json:"attempt"`
	DeclaredSize int    `json:"declared_size"`
	Padding      string `json:"padding,omitempty"`
}

func (d ProbeDatagram) Validate() error {
	if d.Version != 1 {
		return fmt.Errorf("unsupported probe datagram version %d", d.Version)
	}
	if strings.TrimSpace(d.Path) == "" || strings.TrimSpace(d.Nonce) == "" {
		return errors.New("path and nonce are required")
	}
	if d.Generation == 0 || d.Attempt == 0 || d.DeclaredSize <= 0 {
		return errors.New("generation, attempt and declared size must be positive")
	}
	return nil
}

type RouterObservation struct {
	Attempt      uint64       `json:"attempt"`
	DeclaredSize int          `json:"declared_size"`
	Action       RouterAction `json:"action"`
	At           time.Time    `json:"at"`
	Remote       string       `json:"remote"`
}

type LoopbackRouter struct {
	def          Definition
	conn         *net.UDPConn
	keyring      *verify.Keyring
	plan         ActionPlan
	now          func() time.Time
	sequence     atomic.Uint64
	mu           sync.Mutex
	observations []RouterObservation
	closed       chan struct{}
	closeOnce    sync.Once
	closeErr     error
}

type RouterConfig struct {
	Definition Definition
	Listen     string
	Keyring    *verify.Keyring
	Plan       ActionPlan
	Now        func() time.Time
}

func StartLoopbackRouter(config RouterConfig) (*LoopbackRouter, error) {
	if err := config.Definition.Validate(); err != nil {
		return nil, err
	}
	if config.Keyring == nil {
		return nil, errors.New("router keyring is required")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	listen := config.Listen
	if listen == "" {
		if config.Definition.Key.Family == FamilyIPv6 {
			listen = "[::1]:0"
		} else {
			listen = "127.0.0.1:0"
		}
	}
	addr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return nil, fmt.Errorf("resolve loopback router address: %w", err)
	}
	if addr.IP == nil || !addr.IP.IsLoopback() {
		return nil, fmt.Errorf("router may only listen on loopback, got %q", listen)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen loopback router: %w", err)
	}
	router := &LoopbackRouter{def: config.Definition, conn: conn, keyring: config.Keyring, plan: config.Plan, now: config.Now, closed: make(chan struct{})}
	go router.serve()
	return router, nil
}

func (r *LoopbackRouter) Address() string { return r.conn.LocalAddr().String() }

func (r *LoopbackRouter) Definition() Definition { return r.def }

// Close stops the router socket. The first close performs the shutdown and
// records the underlying error; subsequent calls return that same outcome so
// callers (transaction commit, abort and service shutdown) can report an
// explainable close result instead of a fresh nil.
func (r *LoopbackRouter) Close() error {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.closeErr = r.conn.Close()
	})
	return r.closeErr
}

// CloseError returns the error recorded by the first Close call, if any.
func (r *LoopbackRouter) CloseError() error { return r.closeErr }

func (r *LoopbackRouter) Observations() []RouterObservation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RouterObservation(nil), r.observations...)
}

func (r *LoopbackRouter) serve() {
	buffer := make([]byte, 65535)
	for {
		n, remote, err := r.conn.ReadFromUDP(buffer)
		if err != nil {
			select {
			case <-r.closed:
				return
			default:
				continue
			}
		}
		packet := append([]byte(nil), buffer[:n]...)
		go r.handle(packet, remote)
	}
}

func (r *LoopbackRouter) handle(packet []byte, remote *net.UDPAddr) {
	var datagram ProbeDatagram
	action := ActionDrop
	if err := json.Unmarshal(packet, &datagram); err == nil && datagram.Validate() == nil {
		planned := r.plan.For(datagram.Attempt)
		action = planned.Action
		if action == ActionAuto {
			if datagram.DeclaredSize > r.def.MaxDatagram {
				action = ActionTooBig
			} else {
				action = ActionAck
			}
		}
		if action == ActionDelay {
			time.Sleep(planned.Delay)
			if datagram.DeclaredSize > r.def.MaxDatagram {
				action = ActionTooBig
			} else {
				action = ActionAck
			}
		}
	}
	r.mu.Lock()
	r.observations = append(r.observations, RouterObservation{Attempt: datagram.Attempt, DeclaredSize: datagram.DeclaredSize, Action: action, At: r.now().UTC(), Remote: remote.String()})
	r.mu.Unlock()
	if action == ActionDrop || datagram.Validate() != nil {
		return
	}
	kind := verify.ReceiptAck
	observedMax := 0
	if action == ActionTooBig {
		kind = verify.ReceiptTooBig
		observedMax = r.def.MaxDatagram
		if observedMax >= datagram.DeclaredSize {
			observedMax = datagram.DeclaredSize - 1
		}
	}
	claims := verify.ReceiptClaims{
		Version: 1, Path: datagram.Path, Generation: datagram.Generation,
		Nonce: datagram.Nonce, DeclaredSize: datagram.DeclaredSize,
		ObservedMax: observedMax, Kind: kind, IssuedUnixNS: r.now().UTC().UnixNano(),
		Sequence: r.sequence.Add(1),
	}
	receipt, err := r.keyring.Sign(claims)
	if err != nil {
		return
	}
	if action == ActionCorrupt {
		receipt.Signature = "corrupt-" + receipt.Signature
	}
	encoded, err := verify.EncodeReceipt(receipt)
	if err != nil {
		return
	}
	_, _ = r.conn.WriteToUDP(encoded, remote)
}

type UDPTransport struct {
	Address string
	Timeout time.Duration
}

type TransportResult struct {
	Receipt *verify.SignedReceipt
	Elapsed time.Duration
	Bytes   int
}

func (t UDPTransport) Exchange(ctx context.Context, datagram ProbeDatagram) (TransportResult, error) {
	if err := datagram.Validate(); err != nil {
		return TransportResult{}, err
	}
	addr, err := net.ResolveUDPAddr("udp", t.Address)
	if err != nil {
		return TransportResult{}, fmt.Errorf("resolve router: %w", err)
	}
	if addr.IP == nil || !addr.IP.IsLoopback() {
		return TransportResult{}, errors.New("probe transport only permits loopback targets")
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return TransportResult{}, fmt.Errorf("dial router: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(t.Timeout)
	if t.Timeout <= 0 {
		deadline = time.Now().Add(time.Second)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return TransportResult{}, err
	}
	encoded, err := json.Marshal(datagram)
	if err != nil {
		return TransportResult{}, err
	}
	started := time.Now()
	if _, err := conn.Write(encoded); err != nil {
		return TransportResult{}, fmt.Errorf("write probe: %w", err)
	}
	buffer := make([]byte, 65535)
	n, err := conn.Read(buffer)
	elapsed := time.Since(started)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return TransportResult{Elapsed: elapsed, Bytes: len(encoded)}, context.DeadlineExceeded
		}
		return TransportResult{Elapsed: elapsed, Bytes: len(encoded)}, fmt.Errorf("read receipt: %w", err)
	}
	receipt, err := verify.DecodeReceipt(buffer[:n])
	if err != nil {
		return TransportResult{Elapsed: elapsed, Bytes: len(encoded)}, err
	}
	return TransportResult{Receipt: &receipt, Elapsed: elapsed, Bytes: len(encoded)}, nil
}
