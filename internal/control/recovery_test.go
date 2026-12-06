package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"probeverge/internal/assembly"
	"probeverge/internal/cache"
	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

type recoveryEnv struct {
	dir          string
	evidencePath string
	assemblyPath string
	def          pathspec.Definition
	dataPartial  []byte
	dataComplete []byte
}

func newRecoveryEnv(t *testing.T) *recoveryEnv {
	t.Helper()
	dir := t.TempDir()
	return &recoveryEnv{
		dir:          dir,
		evidencePath: filepath.Join(dir, "evidence.journal"),
		assemblyPath: filepath.Join(dir, "assembly.journal"),
		def: pathspec.Definition{
			Key:        pathspec.Key{RouteID: "rec-e2e", Source: "127.0.0.1:14101", Target: "127.0.0.1:14201", Family: pathspec.FamilyIPv4},
			Generation: 1, MaxDatagram: 1301, TransportHeader: 8, ApplicationHead: 36,
			CreatedAt: time.Now().UTC(), EvidenceTTL: time.Hour,
		},
		dataPartial:  recoveryTestBytes(4000, 1),
		dataComplete: recoveryTestBytes(1500, 2),
	}
}

func recoveryTestBytes(n int, seed byte) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(int(seed)*31 + i*17 + i/97)
	}
	return data
}

func (e *recoveryEnv) options(limits assembly.Limits) Options {
	fj, err := cache.NewFileJournal(e.evidencePath, 0o600)
	if err != nil {
		panic(err)
	}
	cfg := probe.DefaultConfig()
	cfg.CeilingDatagram = 2048
	cfg.AttemptTimeout = 40 * time.Millisecond
	cfg.EvidenceTTL = time.Hour
	return Options{
		Now:                 time.Now,
		Journal:             fj,
		EvidenceJournalPath: e.evidencePath,
		AssemblyJournalPath: e.assemblyPath,
		ProbeConfig:         cfg,
		Limits:              limits,
	}
}

func (e *recoveryEnv) start(t *testing.T, limits assembly.Limits) *Service {
	t.Helper()
	svc, err := NewService(e.options(limits))
	if err != nil {
		t.Fatalf("start service: %v", err)
	}
	view, err := svc.RegisterRoute(RegisterRouteRequest{Definition: e.def})
	if err != nil {
		svc.Close()
		t.Fatalf("register route: %v", err)
	}
	if _, err := svc.Measure(context.Background(), view.Definition.Key); err != nil {
		svc.Close()
		t.Fatalf("measure: %v", err)
	}
	return svc
}

func (e *recoveryEnv) restart(t *testing.T, limits assembly.Limits) *Service {
	t.Helper()
	svc, err := NewService(e.options(limits))
	if err != nil {
		t.Fatalf("restart service recovery: %v", err)
	}
	if _, err := svc.RegisterRoute(RegisterRouteRequest{Definition: e.def}); err != nil {
		svc.Close()
		t.Fatalf("reregister route after restart: %v", err)
	}
	return svc
}

func (e *recoveryEnv) frames(t *testing.T, svc *Service, messageID string, data []byte) []fragment.Frame {
	t.Helper()
	delivery, err := svc.Fragment(FragmentRequest{Identity: e.def.Identity(), MessageID: messageID, Data: data})
	if err != nil {
		t.Fatalf("fragment %s: %v", messageID, err)
	}
	return delivery.Frames
}

// TestServiceRestartContinuesPartialAndReturnsCompleted exercises the full
// restart contract through the production Service wiring and real journal files.
func TestServiceRestartContinuesPartialAndReturnsCompleted(t *testing.T) {
	env := newRecoveryEnv(t)
	limits := assembly.DefaultLimits()

	first := env.start(t, limits)
	partialFrames := env.frames(t, first, "e2e-partial", env.dataPartial)
	completeFrames := env.frames(t, first, "e2e-complete", env.dataComplete)
	if len(partialFrames) < 3 || len(completeFrames) < 2 {
		t.Fatalf("frame counts partial=%d complete=%d", len(partialFrames), len(completeFrames))
	}
	// Partial message: accept only the first and third frame.
	for _, idx := range []int{0, 2} {
		receipt, err := first.Accept(partialFrames[idx], env.def.Identity())
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == assembly.StateRejected {
			t.Fatalf("partial frame %d rejected: %#v", idx, receipt)
		}
	}
	// Completed-but-unacknowledged message: feed every frame in reverse order.
	for i := len(completeFrames) - 1; i >= 0; i-- {
		receipt, err := first.Accept(completeFrames[i], env.def.Identity())
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == assembly.StateRejected {
			t.Fatalf("complete frame %d rejected: %#v", i, receipt)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second := env.restart(t, limits)
	defer second.Close()

	// The partial interval set survived and matches the pre-restart ranges.
	view, data, ok := second.Message("e2e-partial")
	if !ok {
		t.Fatal("partial message not recovered")
	}
	if view.State != assembly.StateCollecting {
		t.Fatalf("partial state=%s want collecting", view.State)
	}
	var expectedCovered int
	for _, idx := range []int{0, 2} {
		expectedCovered += partialFrames[idx].Header.End - partialFrames[idx].Header.Offset
	}
	if view.Covered != expectedCovered {
		t.Fatalf("recovered covered=%d want %d", view.Covered, expectedCovered)
	}
	if data != nil {
		t.Fatal("collecting message must not expose completed bytes")
	}
	// Continue the unfinished message after restart.
	for _, frame := range partialFrames[1:] {
		receipt, err := second.Accept(frame, env.def.Identity())
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == assembly.StateRejected {
			t.Fatalf("remaining frame rejected after restart: %#v", receipt)
		}
	}
	_, recoveredPartial, ok := second.Message("e2e-partial")
	if !ok || !bytes.Equal(recoveredPartial, env.dataPartial) {
		t.Fatal("partial message did not complete with identical bytes after restart")
	}

	// The completed-unacked message returns the exact same result.
	completeView, recoveredComplete, ok := second.Message("e2e-complete")
	if !ok {
		t.Fatal("completed message not recovered")
	}
	if completeView.State != assembly.StateComplete || completeView.Covered != len(env.dataComplete) {
		t.Fatalf("completed view wrong: %#v", completeView)
	}
	if !bytes.Equal(recoveredComplete, env.dataComplete) {
		t.Fatal("completed message bytes differ after restart")
	}
	if completeView.MessageDigest != fragment.Digest(env.dataComplete) {
		t.Fatal("completed digest not preserved")
	}

	// Both deliveries still hold evidence leases reconstructed from the journal.
	record, exists := second.store.Get(env.def.Identity())
	if !exists {
		t.Fatal("evidence record missing after replay")
	}
	if record.DeliveryRefs["e2e-partial"] == 0 || record.DeliveryRefs["e2e-complete"] == 0 {
		t.Fatalf("delivery refs not reconstructed: %#v", record.DeliveryRefs)
	}
	if _, err := second.store.Invalidate(env.def.Identity(), "restart route change"); err == nil {
		t.Fatal("active unacked deliveries must block path-record cleanup/invalidation")
	}

	// Acknowledging the completed message releases only its lease; a repeated
	// submission returns the same completion and never grows the buffer.
	bufferedBefore := second.assembly.Stats(0).BufferedBytes
	if err := second.Acknowledge("e2e-complete"); err != nil {
		t.Fatal(err)
	}
	dupReceipt, err := second.Accept(completeFrames[0], env.def.Identity())
	if err != nil {
		t.Fatal(err)
	}
	if dupReceipt.State != assembly.StateComplete || dupReceipt.Code != "already_complete" {
		t.Fatalf("post-ack duplicate receipt=%#v", dupReceipt)
	}
	if second.assembly.Stats(0).BufferedBytes != bufferedBefore {
		t.Fatal("duplicate submission changed buffered bytes")
	}
	record, _ = second.store.Get(env.def.Identity())
	if record.DeliveryRefs["e2e-complete"] != 0 {
		t.Fatalf("acked lease not released: %#v", record.DeliveryRefs)
	}
	if record.DeliveryRefs["e2e-partial"] == 0 {
		t.Fatal("other message lease was released incorrectly")
	}
	// The audit view must be consistent after recovery: restored leases and
	// evidence references agree and no message lacks its path record.
	audit := second.Audit()
	if !audit.Healthy {
		for _, finding := range audit.Findings {
			t.Logf("audit finding: %s %s %s", finding.Severity, finding.Code, finding.Detail)
		}
		t.Fatal("audit unhealthy after restart recovery")
	}
	// Ack the finished partial too; now the path record may be invalidated.
	if err := second.Acknowledge("e2e-partial"); err != nil {
		t.Fatal(err)
	}
	if _, err := second.store.Invalidate(env.def.Identity(), "restart route change"); err != nil {
		t.Fatalf("released path record should be cleanable: %v", err)
	}

	// HTTP surface: GET the recovered completed bytes and the recovery report.
	api := API{Service: second, RequestTimeout: time.Second}
	handler, err := api.Handler()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/assemblies/e2e-complete", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET message status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(payload.DataBase64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, env.dataComplete) {
		t.Fatal("HTTP returned different completed bytes after restart")
	}
	recReq := httptest.NewRequest(http.MethodGet, "/v1/recovery", nil)
	recResp := httptest.NewRecorder()
	handler.ServeHTTP(recResp, recReq)
	if recResp.Code != http.StatusOK {
		t.Fatalf("GET /v1/recovery status=%d body=%s", recResp.Code, recResp.Body.String())
	}
}

// TestServiceRestartBlocksWhenOriginalEvidenceCommitMissing verifies the
// fail-closed recovery gate at the Service/CLI wiring level, including the
// case where a replacement current evidence journal exists.
func TestServiceRestartBlocksWhenOriginalEvidenceCommitMissing(t *testing.T) {
	env := newRecoveryEnv(t)
	limits := assembly.DefaultLimits()
	first := env.start(t, limits)
	frames := env.frames(t, first, "blocked-msg", env.dataPartial)
	if _, err := first.Accept(frames[0], env.def.Identity()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Accept(frames[1], env.def.Identity()); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// Sabotage 1: the original evidence journal is gone.
	if err := os.Remove(env.evidencePath); err != nil {
		t.Fatal(err)
	}
	_, err := NewService(env.options(limits))
	var blocked *assembly.RecoveryBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("expected blocking recovery error, got %T: %v", err, err)
	}
	if blocked.Code != assembly.RecoveryCodeEvidenceMissing {
		t.Fatalf("block code=%q", blocked.Code)
	}

	// Sabotage 2: a replacement journal with a current-looking record for the
	// same identity but different commits/budget must NOT be substituted.
	fj, err := cache.NewFileJournal(env.evidencePath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	replacement := cache.NewStore(time.Now, fj)
	if _, err := replacement.Seed(env.def.Identity(), 576, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := replacement.Publish(env.def.Identity(), 576, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, err = NewService(env.options(limits))
	if !errors.As(err, &blocked) {
		t.Fatalf("replacement current path was accepted instead of blocking: %v", err)
	}
	if blocked.Code != assembly.RecoveryCodeEvidenceMissing && blocked.Code != assembly.RecoveryCodeEvidenceMismatch {
		t.Fatalf("unexpected block code %q", blocked.Code)
	}
}

// TestServiceAckedReleaseTombstoneSurvivesRestart verifies that cleanup
// release markers become durable tombstones across another restart and that
// repeated submission never re-occupies the buffer.
func TestServiceAckedReleaseTombstoneSurvivesRestart(t *testing.T) {
	env := newRecoveryEnv(t)
	limits := assembly.DefaultLimits()
	limits.CompletedKeepTime = 0 // evict immediately after ack

	first := env.start(t, limits)
	frames := env.frames(t, first, "tomb-msg", env.dataComplete)
	for _, frame := range frames {
		receipt, err := first.Accept(frame, env.def.Identity())
		if err != nil {
			t.Fatal(err)
		}
		if receipt.State == assembly.StateRejected {
			t.Fatalf("frame rejected: %#v", receipt)
		}
	}
	if err := first.Acknowledge("tomb-msg"); err != nil {
		t.Fatal(err)
	}
	cleanup, err := first.Cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if len(cleanup.Removed) != 1 {
		t.Fatalf("cleanup=%#v", cleanup)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second := env.restart(t, limits)
	defer second.Close()
	report, err := second.Recover()
	if err != nil {
		t.Fatalf("tombstone recovery: %v", err)
	}
	if report.Tombstones != 1 || report.Messages != 0 {
		t.Fatalf("recovery report=%#v", report.RecoveryReport)
	}
	if len(second.assembly.List()) != 0 || second.assembly.Stats(0).BufferedBytes != 0 {
		t.Fatal("tombstoned message occupies state/buffer after restart")
	}
	receipt, err := second.Accept(frames[0], env.def.Identity())
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != assembly.StateReleased || receipt.Code != "message_released" {
		t.Fatalf("resubmit after restart receipt=%#v", receipt)
	}
	if second.assembly.Stats(0).BufferedBytes != 0 {
		t.Fatal("resubmission re-occupied buffer after restart")
	}

	// A third process restart still honors the durable release tombstone.
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	third := env.restart(t, limits)
	defer third.Close()
	if !third.assembly.IsTombstone("tomb-msg") {
		t.Fatal("tombstone did not survive a second restart")
	}
	receipt, err = third.Accept(frames[0], env.def.Identity())
	if err != nil {
		t.Fatal(err)
	}
	if receipt.State != assembly.StateReleased {
		t.Fatalf("third restart resubmit receipt=%#v", receipt)
	}
}
