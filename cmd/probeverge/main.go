package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"probeverge/internal/cache"
	"probeverge/internal/control"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

const usage = `ProbeVerge measures safe datagram sizes on an owned loopback route and
binds message fragmentation to the resulting path generation.

Usage:
  probeverge serve [flags]
  probeverge recover [flags]
  probeverge demo [flags]
  probeverge sample-v1 [flags]
  probeverge replay [flags]
  probeverge bench [flags]
  probeverge validate-config [flags]

Receiver recovery:
  probeverge serve --state-dir ./var/state
  writes evidence.journal and assembly.journal under the state directory and
  replays unfinished messages on every restart. Recovery blocks with a clear
  error when a recovered interval's original evidence commit is missing.

No command sends traffic outside loopback.`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "recover":
		err = recoverCommand(os.Args[2:])
	case "demo":
		err = demo(os.Args[2:])
	case "sample-v1":
		err = sampleV1(os.Args[2:])
	case "replay":
		err = replay(os.Args[2:])
	case "bench":
		err = bench(os.Args[2:])
	case "validate-config":
		err = validateConfig(os.Args[2:])
	case "help", "-h", "--help":
		fmt.Println(usage)
		return
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Printf("probeverge: %v", err)
		os.Exit(1)
	}
}

func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := flags.String("config", "", "optional strict JSON service configuration")
	listen := flags.String("listen", "127.0.0.1:8088", "HTTP loopback listen address")
	journalPath := flags.String("journal", "", "optional evidence journal path")
	assemblyJournalPath := flags.String("assembly-journal", "", "optional durable assembly event log path (enables restart recovery)")
	stateDir := flags.String("state-dir", "", "directory holding evidence.journal and assembly.journal when explicit paths are omitted")
	autoRoute := flags.Bool("auto-route", true, "register a demo loopback route at startup")
	maxDatagram := flags.Int("route-max", 1437, "demo route maximum datagram")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *configPath != "" {
		config, err := control.LoadConfigFile(*configPath)
		if err != nil {
			return err
		}
		service, routes, err := config.Start(time.Now)
		if err != nil {
			return err
		}
		defer service.Close()
		log.Printf("loaded %d configured loopback route(s)", len(routes))
		return runHTTP(service, config.HTTP.Listen, time.Duration(config.HTTP.RequestTimeout), config.HTTP.MaxBodyBytes)
	}
	evidencePath, assemblyPath, err := resolveStatePaths(*stateDir, *journalPath, *assemblyJournalPath)
	if err != nil {
		return err
	}
	var journal cache.Journal = cache.NopJournal{}
	if evidencePath != "" {
		fileJournal, err := cache.NewFileJournal(evidencePath, 0o600)
		if err != nil {
			return err
		}
		journal = fileJournal
	}
	service, err := control.NewService(control.Options{
		Journal:             journal,
		EvidenceJournalPath: evidencePath,
		AssemblyJournalPath: assemblyPath,
	})
	if err != nil {
		// A blocked recovery (missing original evidence commit) fails the
		// process explicitly instead of starting with an empty receiver.
		return fmt.Errorf("receiver recovery failed: %w", err)
	}
	defer service.Close()
	if *autoRoute {
		if _, err := service.RegisterRoute(control.RegisterRouteRequest{Definition: defaultDefinition(*maxDatagram)}); err != nil {
			return err
		}
	}
	return runHTTP(service, *listen, 10*time.Second, 16<<20)
}

// resolveStatePaths applies --state-dir defaults. Explicit --journal and
// --assembly-journal win over the derived state-directory locations.
func resolveStatePaths(stateDir, journalPath, assemblyPath string) (evidencePath, assemblyLogPath string, err error) {
	evidencePath = journalPath
	assemblyLogPath = assemblyPath
	if stateDir == "" {
		return evidencePath, assemblyLogPath, nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create state directory: %w", err)
	}
	if evidencePath == "" {
		evidencePath = filepath.Join(stateDir, "evidence.journal")
	}
	if assemblyLogPath == "" {
		assemblyLogPath = filepath.Join(stateDir, "assembly.journal")
	}
	return evidencePath, assemblyLogPath, nil
}

// recoverCommand verifies and replays durable receiver state without serving
// HTTP. It exits non-zero (via main's error logging) when recovery is blocked.
func recoverCommand(args []string) error {
	flags := flag.NewFlagSet("recover", flag.ContinueOnError)
	journalPath := flags.String("journal", "", "evidence journal path")
	assemblyJournalPath := flags.String("assembly-journal", "", "assembly event log path")
	stateDir := flags.String("state-dir", "", "state directory containing evidence.journal and assembly.journal")
	if err := flags.Parse(args); err != nil {
		return err
	}
	evidencePath, assemblyPath, err := resolveStatePaths(*stateDir, *journalPath, *assemblyJournalPath)
	if err != nil {
		return err
	}
	if assemblyPath == "" {
		return errors.New("recover requires --assembly-journal or --state-dir")
	}
	var journal cache.Journal = cache.NopJournal{}
	if evidencePath != "" {
		fileJournal, err := cache.NewFileJournal(evidencePath, 0o600)
		if err != nil {
			return err
		}
		journal = fileJournal
	}
	service, err := control.NewService(control.Options{
		Journal:             journal,
		EvidenceJournalPath: evidencePath,
		AssemblyJournalPath: assemblyPath,
	})
	if err != nil {
		return fmt.Errorf("recovery blocked: %w", err)
	}
	defer service.Close()
	report, err := service.Recover()
	if err != nil {
		return fmt.Errorf("recovery blocked: %w", err)
	}
	return writePretty(os.Stdout, report)
}

func runHTTP(service *control.Service, listen string, requestTimeout time.Duration, maxBodyBytes int64) error {
	addr, err := net.ResolveTCPAddr("tcp", listen)
	if err != nil {
		return err
	}
	if addr.IP == nil || !addr.IP.IsLoopback() {
		return errors.New("HTTP service may only listen on loopback")
	}
	api := control.API{Service: service, RequestTimeout: requestTimeout, MaxBodyBytes: maxBodyBytes}
	handler, err := api.Handler()
	if err != nil {
		return err
	}
	server := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	log.Printf("ProbeVerge listening on http://%s with %d active route(s)", listen, len(service.Routes()))
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-stop:
		log.Printf("received %s; shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func validateConfig(args []string) error {
	flags := flag.NewFlagSet("validate-config", flag.ContinueOnError)
	path := flags.String("in", "configs/demo.json", "configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	config, err := control.LoadConfigFile(*path)
	if err != nil {
		return err
	}
	routes := make([]map[string]any, 0, len(config.Routes))
	for _, route := range config.Routes {
		definition := route.Definition(time.Unix(1, 0).UTC())
		routes = append(routes, map[string]any{
			"identity": definition.Identity(), "max_datagram": definition.MaxDatagram,
			"overhead": definition.PacketOverhead(), "max_payload": definition.MaxPayload(),
			"planned_actions": len(route.Actions),
		})
	}
	return writePretty(os.Stdout, map[string]any{
		"valid": true, "source": *path, "version": config.Version,
		"http_listen": config.HTTP.Listen, "route_count": len(routes), "routes": routes,
		"receipt_key_id": config.Receipt.KeyID, "receipt_key_supplied": config.Receipt.KeyHex != "",
	})
}

func demo(args []string) error {
	flags := flag.NewFlagSet("demo", flag.ContinueOnError)
	maxDatagram := flags.Int("route-max", 1437, "simulated route maximum datagram")
	bytesCount := flags.Int("bytes", 8193, "deterministic payload size")
	interleaveLoss := flags.Bool("interleave-loss", true, "drop one probe before returning explicit too-big evidence")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *bytesCount < 0 {
		return errors.New("bytes must be non-negative")
	}
	config := probe.DefaultConfig()
	config.CeilingDatagram = 4096
	config.AttemptTimeout = 80 * time.Millisecond
	service, err := control.NewService(control.Options{ProbeConfig: config})
	if err != nil {
		return err
	}
	defer service.Close()
	var actions []pathspec.PlannedAction
	if *interleaveLoss {
		actions = append(actions, pathspec.PlannedAction{Attempt: 2, Action: pathspec.ActionDrop})
	}
	view, err := service.RegisterRoute(control.RegisterRouteRequest{Definition: defaultDefinition(*maxDatagram), Actions: actions})
	if err != nil {
		return err
	}
	proof, err := service.Measure(context.Background(), view.Definition.Key)
	if err != nil {
		return err
	}
	payload := deterministicPayload(*bytesCount)
	delivery, err := service.Deliver(control.FragmentRequest{Identity: view.Definition.Identity(), MessageID: "demo-message", Data: payload}, nil)
	if err != nil {
		return err
	}
	if !delivery.ByteEqual {
		return errors.New("demo delivery did not reproduce original bytes")
	}
	result := map[string]any{
		"route": view.Definition, "proof": proof,
		"fragmentation": map[string]any{
			"message_id": delivery.MessageID, "original_bytes": len(payload),
			"original_digest": delivery.OriginalDigest, "frame_count": len(delivery.Frames),
			"published_datagram": delivery.PublishedBudget, "payload_capacity": delivery.PayloadCapacity,
			"completed_digest": delivery.CompletedDigest, "byte_equal": delivery.ByteEqual,
		},
		"assembly_receipts": delivery.Receipts,
	}
	return writePretty(os.Stdout, result)
}

func sampleV1(args []string) error {
	flags := flag.NewFlagSet("sample-v1", flag.ContinueOnError)
	out := flags.String("out", "fixtures/evidence-v1.json", "legacy sample destination")
	if err := flags.Parse(args); err != nil {
		return err
	}
	legacy := cache.SnapshotV1{
		Version: 1, CreatedUnix: 1732924800,
		Route:      pathspec.Key{RouteID: "legacy-loop", Source: "127.0.0.1:41000", Target: "127.0.0.1:42000", Family: pathspec.FamilyIPv4},
		Generation: 1, SafeSize: 1200, UpperFailure: 1438,
		Attempts: []cache.EvidenceV1{
			{Number: 1, Nonce: "legacy-0001", Size: 1200, Result: "ok", Unix: 1732924801},
			{Number: 2, Nonce: "legacy-0002", Size: 1800, Result: "large", Unix: 1732924802},
		},
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	file, err := os.Create(*out)
	if err != nil {
		return err
	}
	if err := cache.WriteLegacyV1(file, legacy); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	fmt.Println(*out)
	return nil
}

func replay(args []string) error {
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	in := flags.String("in", "fixtures/evidence-v1.json", "v1 or v2 snapshot")
	out := flags.String("out", "", "optional migrated v2 destination")
	if err := flags.Parse(args); err != nil {
		return err
	}
	file, err := os.Open(*in)
	if err != nil {
		return err
	}
	snapshot, err := cache.ReadSnapshot(file)
	file.Close()
	if err != nil {
		return err
	}
	if *out != "" {
		if err := cache.WriteSnapshotFile(*out, snapshot); err != nil {
			return err
		}
	}
	return writePretty(os.Stdout, map[string]any{"source": *in, "version": snapshot.Version, "records": snapshot.Records, "migrated_output": *out})
}

func bench(args []string) error {
	flags := flag.NewFlagSet("bench", flag.ContinueOnError)
	messageBytes := flags.Int("bytes", 16<<20, "deterministic message bytes")
	capacity := flags.Int("capacity", 257, "payload bytes per fragment")
	rounds := flags.Int("rounds", 3, "repeat count")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *messageBytes <= 0 || *capacity <= 0 || *rounds <= 0 {
		return errors.New("bytes, capacity and rounds must be positive")
	}
	identity := pathspec.Identity{Key: pathspec.Key{RouteID: "bench", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 1}
	budget := fragment.Budget{Identity: identity, PublishedDatagram: *capacity + 64, ProtocolOverhead: 64, PayloadCapacity: *capacity, EvidenceUpdatedAt: time.Now().UTC()}
	payload := deterministicPayload(*messageBytes)
	type row struct {
		Round       int    `json:"round"`
		Frames      int    `json:"frames"`
		SplitNS     int64  `json:"split_ns"`
		ReferenceNS int64  `json:"reference_ns"`
		ByteEqual   bool   `json:"byte_equal"`
		Digest      string `json:"digest"`
	}
	rows := make([]row, 0, *rounds)
	for round := 1; round <= *rounds; round++ {
		started := time.Now()
		frames, err := fragment.Split(payload, budget, fragment.SplitOptions{MessageID: fmt.Sprintf("bench-%d", round)})
		if err != nil {
			return err
		}
		splitDuration := time.Since(started)
		started = time.Now()
		reference, err := fragment.JoinReference(frames)
		if err != nil {
			return err
		}
		referenceDuration := time.Since(started)
		rows = append(rows, row{Round: round, Frames: len(frames), SplitNS: splitDuration.Nanoseconds(), ReferenceNS: referenceDuration.Nanoseconds(), ByteEqual: bytes.Equal(reference, payload), Digest: fragment.Digest(reference)})
	}
	return writePretty(os.Stdout, map[string]any{"workload": map[string]any{"bytes": *messageBytes, "capacity": *capacity, "rounds": *rounds}, "results": rows, "correctness_reference": "independent ordered byte join plus sha256"})
}

func defaultDefinition(maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key:        pathspec.Key{RouteID: "loop-a", Source: "127.0.0.1:41000", Target: "127.0.0.1:42000", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: maxDatagram, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Now().UTC(), EvidenceTTL: 10 * time.Minute,
	}
}

func deterministicPayload(size int) []byte {
	data := make([]byte, size)
	seed := sha256.Sum256([]byte("probeverge-deterministic-payload"))
	for i := range data {
		data[i] = seed[i%len(seed)] ^ byte((i*31+i/7)%251)
	}
	return data
}

func writePretty(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
