package control

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/cache"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

type Duration time.Duration

func (d *Duration) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		*d = 0
		return nil
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(data, &raw); err != nil {
			return errors.New("duration must be a string such as 250ms or 10m")
		}
		value, err := time.ParseDuration(raw)
		if err != nil {
			return err
		}
		*d = Duration(value)
		return nil
	}
	// Also accept a bare JSON number interpreted as nanoseconds, matching
	// time.Duration's native JSON encoding.
	var nanos int64
	if err := json.Unmarshal(trimmed, &nanos); err != nil {
		return errors.New("duration must be a string such as 250ms or a nanosecond number")
	}
	*d = Duration(time.Duration(nanos))
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

type FileConfig struct {
	Version  int                `json:"version"`
	HTTP     HTTPConfig         `json:"http"`
	Receipt  ReceiptConfig      `json:"receipt"`
	Probe    ProbeFileConfig    `json:"probe"`
	Assembly AssemblyFileConfig `json:"assembly"`
	Journal  JournalConfig      `json:"journal"`
	Routes   []RouteConfig      `json:"routes"`
}

type HTTPConfig struct {
	Listen         string   `json:"listen"`
	RequestTimeout Duration `json:"request_timeout"`
	MaxBodyBytes   int64    `json:"max_body_bytes"`
}

type ReceiptConfig struct {
	KeyID  string `json:"key_id"`
	KeyHex string `json:"key_hex,omitempty"`
}

type ProbeFileConfig struct {
	ConservativeDatagram int      `json:"conservative_datagram"`
	CeilingDatagram      int      `json:"ceiling_datagram"`
	LossRetries          int      `json:"loss_retries"`
	MaximumAttempts      int      `json:"maximum_attempts"`
	EvidenceTTL          Duration `json:"evidence_ttl"`
	ReceiptMaxAge        Duration `json:"receipt_max_age"`
	AttemptTimeout       Duration `json:"attempt_timeout"`
	GrowthNumerator      int      `json:"growth_numerator"`
	GrowthDenominator    int      `json:"growth_denominator"`
	MinimumStep          int      `json:"minimum_step"`
}

type AssemblyFileConfig struct {
	MaxMessages       int      `json:"max_messages"`
	MaxBufferedBytes  int      `json:"max_buffered_bytes"`
	MaxMessageBytes   int      `json:"max_message_bytes"`
	MaxFramesPerMsg   int      `json:"max_frames_per_message"`
	IdleTimeout       Duration `json:"idle_timeout"`
	CompletedKeepTime Duration `json:"completed_keep_time"`
}

type JournalConfig struct {
	Path string `json:"path,omitempty"`
}

type RouteConfig struct {
	RouteID           string                   `json:"route_id"`
	Source            string                   `json:"source"`
	Target            string                   `json:"target"`
	Family            pathspec.Family          `json:"family"`
	MaxDatagram       int                      `json:"max_datagram"`
	TransportHeader   int                      `json:"transport_header"`
	ApplicationHeader int                      `json:"application_header"`
	EvidenceTTL       Duration                 `json:"evidence_ttl"`
	Listen            string                   `json:"listen,omitempty"`
	Actions           []pathspec.PlannedAction `json:"actions,omitempty"`
	Governance        *GovernanceConfig        `json:"governance,omitempty"`
}

// LowPeakWindowConfig is the JSON/string-duration friendly form of one daily
// low-peak window. Clock strings are "HH:MM" or "HH:MM:SS".
type LowPeakWindowConfig struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Days  []int  `json:"days,omitempty"`
}

type LowPeakConfig struct {
	Enabled  bool                  `json:"enabled"`
	Timezone string                `json:"timezone,omitempty"`
	Windows  []LowPeakWindowConfig `json:"windows"`
}

// GovernanceConfig configures the per-route probe time budget and low-peak
// gate. All durations use the same string form as the rest of the config
// (for example "2s" or "250ms").
type GovernanceConfig struct {
	ProbeTimeBudget   Duration       `json:"probe_time_budget,omitempty"`
	LateReceiptWindow Duration       `json:"late_receipt_window,omitempty"`
	WaitForWindow     bool           `json:"wait_for_window,omitempty"`
	MaxWait           Duration       `json:"max_wait,omitempty"`
	LowPeak           *LowPeakConfig `json:"low_peak,omitempty"`
}

// Policy converts the transport-friendly configuration into the probe domain
// policy and validates it.
func (c GovernanceConfig) Policy() (probe.GovernancePolicy, error) {
	policy := probe.GovernancePolicy{
		Budget:            time.Duration(c.ProbeTimeBudget),
		LateReceiptWindow: time.Duration(c.LateReceiptWindow),
		WaitForWindow:     c.WaitForWindow,
		MaxWait:           time.Duration(c.MaxWait),
	}
	if c.LowPeak != nil {
		policy.LowPeak = probe.LowPeakPolicy{Enabled: c.LowPeak.Enabled, Timezone: c.LowPeak.Timezone}
		for _, window := range c.LowPeak.Windows {
			policy.LowPeak.Windows = append(policy.LowPeak.Windows, probe.LowPeakWindow{
				Start: window.Start, End: window.End, Days: append([]int(nil), window.Days...),
			})
		}
	}
	if err := policy.Validate(); err != nil {
		return probe.GovernancePolicy{}, err
	}
	return policy, nil
}

func DefaultFileConfig() FileConfig {
	probeConfig := probe.DefaultConfig()
	limits := assembly.DefaultLimits()
	return FileConfig{
		Version:  1,
		HTTP:     HTTPConfig{Listen: "127.0.0.1:8088", RequestTimeout: Duration(10 * time.Second), MaxBodyBytes: 16 << 20},
		Receipt:  ReceiptConfig{KeyID: "local-v1"},
		Probe:    ProbeFileConfig{ConservativeDatagram: probeConfig.ConservativeDatagram, CeilingDatagram: probeConfig.CeilingDatagram, LossRetries: probeConfig.LossRetries, MaximumAttempts: probeConfig.MaximumAttempts, EvidenceTTL: Duration(probeConfig.EvidenceTTL), ReceiptMaxAge: Duration(probeConfig.ReceiptMaxAge), AttemptTimeout: Duration(probeConfig.AttemptTimeout), GrowthNumerator: probeConfig.Strategy.GrowthNumerator, GrowthDenominator: probeConfig.Strategy.GrowthDenominator, MinimumStep: probeConfig.Strategy.MinimumStep},
		Assembly: AssemblyFileConfig{MaxMessages: limits.MaxMessages, MaxBufferedBytes: limits.MaxBufferedBytes, MaxMessageBytes: limits.MaxMessageBytes, MaxFramesPerMsg: limits.MaxFramesPerMsg, IdleTimeout: Duration(limits.IdleTimeout), CompletedKeepTime: Duration(limits.CompletedKeepTime)},
	}
}

func LoadConfig(reader io.Reader) (FileConfig, error) {
	data, err := io.ReadAll(io.LimitReader(reader, 4<<20))
	if err != nil {
		return FileConfig{}, err
	}
	config := DefaultFileConfig()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&config); err != nil {
		return FileConfig{}, fmt.Errorf("decode config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return FileConfig{}, errors.New("config must contain one JSON value")
	}
	if err := config.Validate(); err != nil {
		return FileConfig{}, err
	}
	return config, nil
}

func LoadConfigFile(path string) (FileConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return FileConfig{}, err
	}
	defer file.Close()
	return LoadConfig(file)
}

func (c FileConfig) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if c.HTTP.Listen == "" || time.Duration(c.HTTP.RequestTimeout) <= 0 || c.HTTP.MaxBodyBytes <= 0 {
		return errors.New("invalid HTTP configuration")
	}
	if c.Receipt.KeyID == "" {
		return errors.New("receipt key id is required")
	}
	if c.Receipt.KeyHex != "" {
		key, err := hex.DecodeString(c.Receipt.KeyHex)
		if err != nil || len(key) < 16 {
			return errors.New("receipt key hex must encode at least 16 bytes")
		}
	}
	if err := c.ProbeConfig().Validate(); err != nil {
		return fmt.Errorf("probe config: %w", err)
	}
	if err := c.AssemblyLimits().Validate(); err != nil {
		return fmt.Errorf("assembly config: %w", err)
	}
	seen := make(map[string]struct{}, len(c.Routes))
	for i, route := range c.Routes {
		definition := route.Definition(time.Unix(1, 0).UTC())
		if err := definition.Validate(); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		key := definition.Key.Canonical()
		if _, ok := seen[key]; ok {
			return fmt.Errorf("routes[%d]: duplicate route %s", i, key)
		}
		seen[key] = struct{}{}
		if _, err := pathspec.NewActionPlan(route.Actions); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		if route.Governance != nil {
			if _, err := route.Governance.Policy(); err != nil {
				return fmt.Errorf("routes[%d] governance: %w", i, err)
			}
		}
	}
	return nil
}

func (c FileConfig) ProbeConfig() probe.Config {
	return probe.Config{ConservativeDatagram: c.Probe.ConservativeDatagram, CeilingDatagram: c.Probe.CeilingDatagram, LossRetries: c.Probe.LossRetries, MaximumAttempts: c.Probe.MaximumAttempts, EvidenceTTL: time.Duration(c.Probe.EvidenceTTL), ReceiptMaxAge: time.Duration(c.Probe.ReceiptMaxAge), AttemptTimeout: time.Duration(c.Probe.AttemptTimeout), Strategy: probe.Strategy{GrowthNumerator: c.Probe.GrowthNumerator, GrowthDenominator: c.Probe.GrowthDenominator, MinimumStep: c.Probe.MinimumStep}}
}

func (c FileConfig) AssemblyLimits() assembly.Limits {
	return assembly.Limits{MaxMessages: c.Assembly.MaxMessages, MaxBufferedBytes: c.Assembly.MaxBufferedBytes, MaxMessageBytes: c.Assembly.MaxMessageBytes, MaxFramesPerMsg: c.Assembly.MaxFramesPerMsg, IdleTimeout: time.Duration(c.Assembly.IdleTimeout), CompletedKeepTime: time.Duration(c.Assembly.CompletedKeepTime)}
}

func (r RouteConfig) Definition(now time.Time) pathspec.Definition {
	return pathspec.Definition{Key: pathspec.Key{RouteID: r.RouteID, Source: r.Source, Target: r.Target, Family: r.Family}, Generation: 1, MaxDatagram: r.MaxDatagram, TransportHeader: r.TransportHeader, ApplicationHead: r.ApplicationHeader, CreatedAt: now, EvidenceTTL: time.Duration(r.EvidenceTTL)}
}

func (c FileConfig) Start(now func() time.Time) (*Service, []RouteView, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	if now == nil {
		now = time.Now
	}
	var journal cache.Journal = cache.NopJournal{}
	if c.Journal.Path != "" {
		fileJournal, err := cache.NewFileJournal(c.Journal.Path, 0o600)
		if err != nil {
			return nil, nil, err
		}
		journal = fileJournal
	}
	var key []byte
	if c.Receipt.KeyHex != "" {
		key, _ = hex.DecodeString(c.Receipt.KeyHex)
	}
	service, err := NewService(Options{Now: now, Journal: journal, ReceiptKeyID: c.Receipt.KeyID, ReceiptKey: key, ProbeConfig: c.ProbeConfig(), Limits: c.AssemblyLimits()})
	if err != nil {
		return nil, nil, err
	}
	views := make([]RouteView, 0, len(c.Routes))
	for _, route := range c.Routes {
		var governance *GovernanceConfig
		if route.Governance != nil {
			governance = route.Governance
		}
		view, err := service.RegisterRoute(RegisterRouteRequest{
			Definition: route.Definition(now().UTC()), Listen: route.Listen, Actions: route.Actions, Governance: governance,
		})
		if err != nil {
			service.Close()
			return nil, nil, err
		}
		views = append(views, view)
	}
	return service, views, nil
}
