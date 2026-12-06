package verify

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	pv04RotKey1 = []byte("0123456789abcdef0123456789abcdef")
	pv04RotKey2 = []byte("abcdef0123456789abcdef0123456789")
	pv04RotKey3 = []byte("fedcba9876543210fedcba9876543210")
)

func pv04RotClaims(id string, issued time.Time, seq uint64, size int, kind ReceiptKind) ReceiptClaims {
	return ReceiptClaims{
		Version: 1, Path: "path-digest", Generation: 1, Nonce: "nonce-" + id,
		DeclaredSize: size, Kind: kind, IssuedUnixNS: issued.UnixNano(), Sequence: seq,
	}
}

// TestRotationGraceWindowCoversPreRotationReceipts is the core requirement:
// a receipt signed by the old generation before rotation still adjudicates
// under accepted_grace_key while the deadline is running; new signatures use
// the new generation and adjudicate as accepted_active_key.
func TestPv04RotationGraceWindowCoversPreRotationReceipts(t *testing.T) {
	t0 := time.Unix(1_000_000, 0).UTC()
	clock := t0
	kr, err := NewKeyringWithClock("k1", pv04RotKey1, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	oldReceipt, err := kr.Sign(pv04RotClaims("k1", t0, 1, 1400, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	if oldReceipt.Claims.KeyID != "k1" || oldReceipt.Claims.KeyGeneration != 1 {
		t.Fatalf("bootstrap receipt identity=%s gen=%d", oldReceipt.Claims.KeyID, oldReceipt.Claims.KeyGeneration)
	}

	res, err := kr.RotateWith(RotationParams{NewKeyID: "k2", NewKey: pv04RotKey2, Grace: time.Hour, At: t0, Reason: "scheduled rotation"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Record.PreviousGeneration != 1 || res.Record.NewGeneration != 2 || !res.Record.GraceUntil.Equal(t0.Add(time.Hour)) {
		t.Fatalf("unexpected rotation record: %#v", res.Record)
	}
	if kr.ActiveID() != "k2" || kr.ActiveGeneration() != 2 {
		t.Fatalf("active after rotate=%s gen=%d", kr.ActiveID(), kr.ActiveGeneration())
	}

	// Old receipt verified well inside the grace window, using generation 1.
	mid := t0.Add(30 * time.Minute)
	verdict, err := kr.VerifyDetailed(oldReceipt, VerifyOptions{Now: mid, MaxAge: 0})
	if err != nil {
		t.Fatalf("old receipt inside grace rejected: %v", err)
	}
	if !verdict.Accepted || verdict.Code != CodeAcceptedGrace || verdict.KeyGeneration != 1 || verdict.KeyID != "k1" {
		t.Fatalf("old verdict=%#v", verdict)
	}

	// A new attempt is signed exclusively by the new active generation.
	clock = t0.Add(time.Minute)
	newReceipt, err := kr.Sign(pv04RotClaims("k2", clock, 2, 1400, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	if newReceipt.Claims.KeyID != "k2" || newReceipt.Claims.KeyGeneration != 2 {
		t.Fatalf("new receipt identity=%s gen=%d", newReceipt.Claims.KeyID, newReceipt.Claims.KeyGeneration)
	}
	verdict, err = kr.VerifyDetailed(newReceipt, VerifyOptions{Now: clock})
	if err != nil {
		t.Fatalf("new receipt rejected: %v", err)
	}
	if verdict.Code != CodeAcceptedActive || verdict.KeyGeneration != 2 {
		t.Fatalf("new verdict=%#v", verdict)
	}

	// After the immutable grace deadline the old generation is refused, while
	// the active generation keeps working.
	after := t0.Add(time.Hour + time.Second)
	if _, err := kr.VerifyDetailed(oldReceipt, VerifyOptions{Now: after}); err == nil {
		t.Fatal("old key accepted after grace deadline")
	} else {
		t.Logf("post-grace rejection: %v", err)
	}
	graceVerdict, gerr := kr.VerifyDetailed(oldReceipt, VerifyOptions{Now: after})
	if gerr == nil || graceVerdict.Code != CodeRejectedGrace {
		t.Fatalf("expected %s verdict, got %#v err=%v", CodeRejectedGrace, graceVerdict, gerr)
	}
	if _, err := kr.VerifyDetailed(newReceipt, VerifyOptions{Now: after}); err != nil {
		t.Fatalf("active key rejected after old grace deadline: %v", err)
	}

	// The adjudication trail records key generation and reason codes.
	checks := kr.Checks(0)
	if len(checks) < 4 {
		t.Fatalf("audit checks=%d want >=4", len(checks))
	}
	var sawGrace, sawExpiry bool
	for _, check := range checks {
		if check.KeyID == "k1" && check.Code == CodeAcceptedGrace && check.KeyGeneration == 1 {
			sawGrace = true
		}
		if check.KeyID == "k1" && check.Code == CodeRejectedGrace && check.KeyGeneration == 1 {
			sawExpiry = true
		}
	}
	if !sawGrace || !sawExpiry {
		t.Fatalf("audit trail missing grace accept/expiry: %#v", checks)
	}
}

// TestRepeatedRotationsPreserveEarlierDeadlines proves that a second rotation
// does not shorten the first generation's fixed window: k1's deadline stays
// t0+G and remains valid up to that instant even though k2 was rotated out
// half a grace later and received its own full window.
func TestPv04RepeatedRotationsPreserveEarlierDeadlines(t *testing.T) {
	t0 := time.Unix(2_000_000, 0).UTC()
	kr, err := NewKeyringWithClock("k1", pv04RotKey1, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	k1Receipt, err := kr.Sign(pv04RotClaims("k1", t0, 1, 1200, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.RotateWith(RotationParams{NewKeyID: "k2", NewKey: pv04RotKey2, Grace: time.Hour, At: t0}); err != nil {
		t.Fatal(err)
	}
	// k2 receipt exists while k2 is active (before the second rotation).
	t1 := t0.Add(30 * time.Minute)
	k2Receipt, err := kr.Sign(pv04RotClaims("k2", t1, 2, 1200, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.RotateWith(RotationParams{NewKeyID: "k3", NewKey: pv04RotKey3, Grace: time.Hour, At: t1, Reason: "second rotation"}); err != nil {
		t.Fatal(err)
	}

	states := kr.KeyStates(t1, false)
	byID := make(map[string]KeyInfo, len(states))
	for _, info := range states {
		byID[info.ID] = info
	}
	d1 := t0.Add(time.Hour)
	d2 := t1.Add(time.Hour)
	if !byID["k1"].GraceUntil.Equal(d1) {
		t.Fatalf("k1 deadline moved: got %s want %s", byID["k1"].GraceUntil, d1)
	}
	if !byID["k2"].GraceUntil.Equal(d2) {
		t.Fatalf("k2 deadline wrong: got %s want %s", byID["k2"].GraceUntil, d2)
	}
	if byID["k3"].Status != KeyStatusActive {
		t.Fatalf("k3 status=%s", byID["k3"].Status)
	}

	// At t0+59m k1's original window is still open despite the extra rotation.
	justBeforeD1 := d1.Add(-time.Minute)
	if v, err := kr.VerifyDetailed(k1Receipt, VerifyOptions{Now: justBeforeD1}); err != nil || v.Code != CodeAcceptedGrace {
		t.Fatalf("k1 window shortened by repeated rotation: v=%#v err=%v", v, err)
	}
	// Just past d1 but before d2: k1 expired, k2 still in its own full window.
	between := d1.Add(time.Minute)
	if v, err := kr.VerifyDetailed(k1Receipt, VerifyOptions{Now: between}); err == nil || v.Code != CodeRejectedGrace {
		t.Fatalf("k1 should be expired at %s: v=%#v err=%v", between, v, err)
	}
	if v, err := kr.VerifyDetailed(k2Receipt, VerifyOptions{Now: between}); err != nil || v.Code != CodeAcceptedGrace || v.KeyGeneration != 2 {
		t.Fatalf("k2 window not honored: v=%#v err=%v", v, err)
	}
	// Past both deadlines only the active k3 verifies (sign a k3 receipt).
	k3Receipt, err := kr.Sign(pv04RotClaims("k3", t1, 3, 1200, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	pastD2 := d2.Add(time.Second)
	if _, err := kr.VerifyDetailed(k2Receipt, VerifyOptions{Now: pastD2}); err == nil {
		t.Fatal("k2 accepted past its own deadline")
	}
	if v, err := kr.VerifyDetailed(k3Receipt, VerifyOptions{Now: pastD2}); err != nil || v.Code != CodeAcceptedActive {
		t.Fatalf("active k3 failed after old deadlines: v=%#v err=%v", v, err)
	}
}

// TestKeyringStatePersistsGenerationsAndDeadlines across a restart: a fresh
// keyring opened on the same state file restores active generation, materials
// and every grace deadline, and adjudicates old receipts exactly as before.
func TestPv04KeyringStatePersistsGenerationsAndDeadlines(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "keyring", "receipt-keys.json")
	t0 := time.Unix(3_000_000, 0).UTC()

	first, err := OpenKeyring(statePath, "local-v1", pv04RotKey1, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	k1Receipt, err := first.Sign(pv04RotClaims("local-v1", t0, 1, 1500, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.RotateWith(RotationParams{NewKeyID: "local-v2", NewKey: pv04RotKey2, Grace: 10 * time.Minute, At: t0}); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(2 * time.Minute)
	k2Receipt, err := first.Sign(pv04RotClaims("local-v2", t1, 2, 1500, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.RotateWith(RotationParams{NewKeyID: "local-v3", NewKey: pv04RotKey3, Grace: 10 * time.Minute, At: t1}); err != nil {
		t.Fatal(err)
	}
	k3Receipt, err := first.Sign(pv04RotClaims("local-v3", t1, 3, 1500, ReceiptAck))
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state file perm=%o want 0600", perm)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var persisted KeyringState
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.Active != "local-v3" || persisted.NextGeneration != 3 || len(persisted.Keys) != 3 {
		t.Fatalf("persisted state=%#v", persisted)
	}
	d1 := t0.Add(10 * time.Minute)
	d2 := t1.Add(10 * time.Minute)
	deadlines := map[string]time.Time{}
	for _, key := range persisted.Keys {
		deadlines[key.ID] = key.GraceUntil
		if _, err := hex.DecodeString(key.KeyHex); err != nil {
			t.Fatalf("key %s hex: %v", key.ID, err)
		}
	}
	if !deadlines["local-v1"].Equal(d1) || !deadlines["local-v2"].Equal(d2) {
		t.Fatalf("persisted deadlines %v", deadlines)
	}

	// Simulate restart: new keyring from the same file; bootstrap fallback key
	// must be ignored in favor of persisted material and deadlines.
	restarted, err := OpenKeyring(statePath, "ignored-v0", []byte("00000000000000000000000000000000"), func() time.Time { return t1 })
	if err != nil {
		t.Fatal(err)
	}
	if restarted.ActiveID() != "local-v3" || restarted.ActiveGeneration() != 3 {
		t.Fatalf("restart active=%s gen=%d", restarted.ActiveID(), restarted.ActiveGeneration())
	}

	// Within the preserved windows old receipts still verify with old gens.
	if v, err := restarted.VerifyDetailed(k1Receipt, VerifyOptions{Now: t0.Add(9 * time.Minute)}); err != nil || v.Code != CodeAcceptedGrace || v.KeyGeneration != 1 {
		t.Fatalf("post-restart k1 verdict=%#v err=%v", v, err)
	}
	if v, err := restarted.VerifyDetailed(k2Receipt, VerifyOptions{Now: t0.Add(11 * time.Minute)}); err != nil || v.Code != CodeAcceptedGrace || v.KeyGeneration != 2 {
		t.Fatalf("post-restart k2 verdict=%#v err=%v", v, err)
	}
	if _, err := restarted.VerifyDetailed(k1Receipt, VerifyOptions{Now: d1.Add(time.Second)}); err == nil {
		t.Fatal("restarted ring accepted k1 past preserved deadline")
	}
	if v, err := restarted.VerifyDetailed(k3Receipt, VerifyOptions{Now: d2.Add(time.Hour)}); err != nil || v.Code != CodeAcceptedActive || v.KeyGeneration != 3 {
		t.Fatalf("post-restart active k3 verdict=%#v err=%v", v, err)
	}

	// Re-rotating after restart keeps using monotonic generation numbering.
	res, err := restarted.RotateWith(RotationParams{NewKeyID: "", NewKey: nil, Grace: time.Minute, At: t1.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Record.NewGeneration != 4 || res.Record.NewKeyID != "local-v4" || !res.Generated {
		t.Fatalf("post-restart auto rotation=%#v", res.Record)
	}
}

// TestRotationPersistFailureRollsBack ensures an unwritable state path fails
// the rotation and leaves the active generation and windows untouched.
func TestPv04RotationPersistFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(blocker, "keys.json") // parent is a regular file
	kr, err := OpenKeyring(statePath, "k1", pv04RotKey1, nil)
	if err == nil {
		t.Fatal("expected initial state creation to fail")
	}
	// OpenKeyring failed, so build an in-memory ring and point it at the bad
	// path to exercise Rotate's rollback path directly.
	kr, err = NewKeyring("k1", pv04RotKey1)
	if err != nil {
		t.Fatal(err)
	}
	kr.statePath = statePath
	before := kr.KeyStates(time.Now(), false)
	_, err = kr.RotateWith(RotationParams{NewKeyID: "k2", NewKey: pv04RotKey2, Grace: time.Hour})
	if err == nil {
		t.Fatal("expected persistence failure")
	}
	if kr.ActiveID() != "k1" {
		t.Fatalf("active changed after failed rotation: %s", kr.ActiveID())
	}
	after := kr.KeyStates(time.Now(), false)
	if len(after) != len(before) || after[0].ID != "k1" || after[0].Status != KeyStatusActive {
		t.Fatalf("ring not rolled back: before=%#v after=%#v", before, after)
	}
}

// TestRotateRejectsShortMaterialAndDuplicateMismatch covers validation.
func TestPv04RotateRejectsInvalidParams(t *testing.T) {
	kr, err := NewKeyring("k1", pv04RotKey1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.RotateWith(RotationParams{NewKeyID: "k2", NewKey: []byte("too-short"), Grace: time.Minute}); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := kr.RotateWith(RotationParams{NewKeyID: "k1", NewKey: pv04RotKey2, Grace: time.Minute}); err == nil {
		t.Fatal("same id with different material accepted")
	}
	if _, err := kr.RotateWith(RotationParams{NewKeyID: "k2", NewKey: pv04RotKey2, Grace: -1}); err == nil {
		t.Fatal("negative grace accepted")
	}
	// Unknown key on verify is reported with its own code.
	ghostClaims := pv04RotClaims("ghost", time.Now(), 1, 1, ReceiptAck)
	ghostClaims.KeyID = "ghost"
	fake := SignedReceipt{Claims: ghostClaims, Signature: "aa"}
	v, err := kr.VerifyDetailed(fake, VerifyOptions{Now: time.Now()})
	if err == nil || v.Code != CodeRejectedUnknown {
		t.Fatalf("unknown key verdict=%#v err=%v", v, err)
	}
}
