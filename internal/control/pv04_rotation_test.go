package control

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
	"probeverge/internal/verify"
)

func pv04RotationTestService(t *testing.T, statePath string) (*Service, RouteView) {
	t.Helper()
	config := probe.DefaultConfig()
	config.CeilingDatagram = 2048
	config.AttemptTimeout = 40 * time.Millisecond
	service, err := NewService(Options{ProbeConfig: config, KeyStatePath: statePath, KeyGrace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.RegisterRoute(RegisterRouteRequest{Definition: pathspec.Definition{
		Key:        pathspec.Key{RouteID: "rot", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4},
		Generation: 1, MaxDatagram: 1301, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Now().UTC(), EvidenceTTL: time.Minute,
	}})
	if err != nil {
		_ = service.Close()
		t.Fatal(err)
	}
	return service, view
}

func pv04ServeJSON(t *testing.T, handler http.Handler, method, target string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = bytes.NewReader(nil)
	}
	request := httptest.NewRequest(method, target, reader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func pv04FindKeyInfo(view verify.KeyringView, id string) (verify.KeyInfo, bool) {
	for _, info := range view.Keys {
		if info.ID == id {
			return info, true
		}
	}
	return verify.KeyInfo{}, false
}

// TestKeyRotationHTTPEndpointsAuditAndRestart exercises the whole online
// rotation contract through the HTTP API, the probe/audit path and a real
// service restart that reloads key generations and grace deadlines.
func TestPv04KeyRotationHTTPEndpointsAuditAndRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "keys", "receipt-state.json")
	service, view := pv04RotationTestService(t, statePath)
	defer service.Close()
	handler, err := (API{Service: service, RequestTimeout: 2 * time.Second}).Handler()
	if err != nil {
		t.Fatal(err)
	}

	// A receipt signed by the bootstrap generation before any rotation.
	oldReceipt, err := service.keys.Sign(verify.ReceiptClaims{
		Version: 1, Path: "legacy-path", Generation: 1, Nonce: "pre-rotation-nonce",
		DeclaredSize: 1301, Kind: verify.ReceiptAck, IssuedUnixNS: time.Now().UnixNano(), Sequence: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if oldReceipt.Claims.KeyGeneration != 1 {
		t.Fatalf("bootstrap gen=%d", oldReceipt.Claims.KeyGeneration)
	}

	// GET /v1/keys reports the initial generation.
	recorder := pv04ServeJSON(t, handler, http.MethodGet, "/v1/keys", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /v1/keys status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var initial verify.KeyringView
	if err := json.Unmarshal(recorder.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	if initial.ActiveKeyID != "local-v1" || initial.ActiveGeneration != 1 {
		t.Fatalf("initial keyring view=%#v", initial)
	}

	key2 := []byte("abcdef0123456789abcdef0123456789")
	rotateBody, _ := json.Marshal(map[string]any{
		"key_id": "local-v2", "key_hex": hex.EncodeToString(key2),
		"grace": "1h", "reason": "online rotation under test",
	})
	recorder = pv04ServeJSON(t, handler, http.MethodPost, "/v1/keys/rotate", rotateBody)
	if recorder.Code != http.StatusOK {
		t.Fatalf("rotate status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var rotated struct {
		Rotation verify.RotationResult `json:"rotation"`
		Keyring  verify.KeyringView    `json:"keyring"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.Rotation.Record.NewGeneration != 2 || rotated.Keyring.ActiveKeyID != "local-v2" {
		t.Fatalf("rotation response=%#v", rotated.Rotation.Record)
	}
	oldInfo, ok := pv04FindKeyInfo(rotated.Keyring, "local-v1")
	if !ok || oldInfo.Status != verify.KeyStatusGrace || oldInfo.GraceUntil.IsZero() {
		t.Fatalf("old key view after rotation=%#v ok=%v", oldInfo, ok)
	}
	firstDeadline := oldInfo.GraceUntil

	// Strict JSON decoding still applies to the rotation endpoint.
	bad := pv04ServeJSON(t, handler, http.MethodPost, "/v1/keys/rotate", []byte(`{"key_id":"local-v4","unexpected":true}`))
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", bad.Code, bad.Body.String())
	}
	badKey := pv04ServeJSON(t, handler, http.MethodPost, "/v1/keys/rotate", []byte(`{"key_id":"local-x","key_hex":"010203"}`))
	if badKey.Code != http.StatusBadRequest {
		t.Fatalf("short key status=%d body=%s", badKey.Code, badKey.Body.String())
	}

	// A measurement after rotation is signed only by generation 2 and the
	// proof attempts carry the key generation and acceptance reason.
	proof, err := service.Measure(context.Background(), view.Definition.Key)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Status != probe.StatusProven || proof.PublishedDatagram != 1301 {
		t.Fatalf("unexpected proof status=%s published=%d", proof.Status, proof.PublishedDatagram)
	}
	if len(proof.Attempts) == 0 {
		t.Fatal("proof has no attempts")
	}
	for _, attempt := range proof.Attempts {
		if attempt.ReceiptKeyGeneration != 2 || attempt.ReceiptKeyID != "local-v2" {
			t.Fatalf("attempt %d used key %s gen %d", attempt.Number, attempt.ReceiptKeyID, attempt.ReceiptKeyGeneration)
		}
		if attempt.AcceptanceReason != verify.CodeAcceptedActive {
			t.Fatalf("attempt %d reason=%s", attempt.Number, attempt.AcceptanceReason)
		}
	}

	// The audit report names the key generation and reason for every verdict.
	auditRecorder := pv04ServeJSON(t, handler, http.MethodGet, "/v1/audit", nil)
	if auditRecorder.Code != http.StatusOK {
		t.Fatalf("audit status=%d body=%s", auditRecorder.Code, auditRecorder.Body.String())
	}
	var report AuditReport
	if err := json.Unmarshal(auditRecorder.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Healthy {
		t.Fatalf("audit unhealthy: %#v", report.Findings)
	}
	if report.Keyring.ActiveKeyID != "local-v2" || report.Keyring.ActiveGeneration != 2 {
		t.Fatalf("audit keyring=%#v", report.Keyring)
	}
	var foundActiveCheck bool
	for _, check := range report.Keyring.RecentChecks {
		if check.KeyID == "local-v2" && check.KeyGeneration == 2 && check.Code == verify.CodeAcceptedActive && check.Accepted {
			foundActiveCheck = true
		}
	}
	if !foundActiveCheck {
		t.Fatalf("audit checks lack gen-2 accepted verdict: %#v", report.Keyring.RecentChecks)
	}
	var pathSummary *PathAuditSummary
	for i := range report.PathSummaries {
		if report.PathSummaries[i].Identity.Canonical() == view.Definition.Identity().Canonical() {
			pathSummary = &report.PathSummaries[i]
		}
	}
	if pathSummary == nil {
		t.Fatal("audit missing path summary")
	}
	if pathSummary.LatestReceiptKeyGeneration != 2 || pathSummary.LatestAcceptanceReason != verify.CodeAcceptedActive {
		t.Fatalf("path summary key provenance=%#v", pathSummary)
	}

	// A second rotation must not move the first generation's deadline.
	key3 := []byte("fedcba9876543210fedcba9876543210")
	rotate3, _ := json.Marshal(map[string]any{
		"key_id": "local-v3", "key_hex": hex.EncodeToString(key3), "grace": "1h",
	})
	recorder = pv04ServeJSON(t, handler, http.MethodPost, "/v1/keys/rotate", rotate3)
	if recorder.Code != http.StatusOK {
		t.Fatalf("second rotate status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var second struct {
		Keyring verify.KeyringView `json:"keyring"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	oldAfterSecond, ok := pv04FindKeyInfo(second.Keyring, "local-v1")
	if !ok || !oldAfterSecond.GraceUntil.Equal(firstDeadline) {
		t.Fatalf("first deadline shortened/moved: before=%s after=%#v", firstDeadline, oldAfterSecond)
	}
	v2Info, ok := pv04FindKeyInfo(second.Keyring, "local-v2")
	if !ok || v2Info.Status != verify.KeyStatusGrace {
		t.Fatalf("local-v2 should be in grace: %#v", v2Info)
	}

	// The state file is owner-only and contains all generations/deadlines.
	fileInfo, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode=%o", fileInfo.Mode().Perm())
	}

	// Restart the service against the same state file: generations and
	// deadlines are restored, and the pre-rotation receipt is still accepted
	// inside its preserved grace window but rejected past the deadline.
	restarted, restartView := pv04RotationTestService(t, statePath)
	defer restarted.Close()
	restartedView := restarted.KeyringView()
	if restartedView.ActiveKeyID != "local-v3" || restartedView.ActiveGeneration != 3 {
		t.Fatalf("restart keyring active=%s gen=%d", restartedView.ActiveKeyID, restartedView.ActiveGeneration)
	}
	restartedOld, ok := pv04FindKeyInfo(restartedView, "local-v1")
	if !ok || !restartedOld.GraceUntil.Equal(firstDeadline) {
		t.Fatalf("restart did not preserve k1 deadline: %#v", restartedOld)
	}
	verdict, err := restarted.keys.VerifyDetailed(oldReceipt, verify.VerifyOptions{Now: time.Now().UTC()})
	if err != nil || !verdict.Accepted || verdict.Code != verify.CodeAcceptedGrace || verdict.KeyGeneration != 1 {
		t.Fatalf("post-restart old receipt verdict=%#v err=%v", verdict, err)
	}
	expiredVerdict, err := restarted.keys.VerifyDetailed(oldReceipt, verify.VerifyOptions{Now: firstDeadline.Add(time.Second)})
	if err == nil || expiredVerdict.Code != verify.CodeRejectedGrace {
		t.Fatalf("post-restart deadline enforcement verdict=%#v err=%v", expiredVerdict, err)
	}

	// The restarted service can measure with the restored active generation.
	proof2, err := restarted.Measure(context.Background(), restartView.Definition.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range proof2.Attempts {
		if attempt.ReceiptKeyGeneration != 3 || attempt.AcceptanceReason != verify.CodeAcceptedActive {
			t.Fatalf("post-restart attempt %d key=%d reason=%s", attempt.Number, attempt.ReceiptKeyGeneration, attempt.AcceptanceReason)
		}
	}
}

// TestKeyRotationGeneratesMaterialWhenOmitted verifies the rotation endpoint
// can mint a key and the returned hex is usable by a fresh keyring load.
func TestPv04KeyRotationGeneratesMaterialWhenOmitted(t *testing.T) {
	service, _ := pv04RotationTestService(t, filepath.Join(t.TempDir(), "state.json"))
	defer service.Close()
	result, err := service.RotateKeys(RotateKeysRequest{KeyID: "auto-gen", Grace: time.Minute, Reason: "mint"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Generated || len(result.NewKeyHex) != 64 {
		t.Fatalf("generated result=%#v", result)
	}
	material, err := hex.DecodeString(result.NewKeyHex)
	if err != nil || len(material) != 32 {
		t.Fatal(err)
	}
	if service.keys.ActiveID() != "auto-gen" {
		t.Fatalf("active=%s", service.keys.ActiveID())
	}
}
