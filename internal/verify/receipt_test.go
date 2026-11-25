package verify

import (
	"testing"
	"time"
)

func TestReceiptBindingRejectsLateNonce(t *testing.T) {
	keyring, err := NewKeyring("k1", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0).UTC()
	receipt, err := keyring.Sign(ReceiptClaims{Version: 1, Path: "path", Generation: 2, Nonce: "old", DeclaredSize: 1400, Kind: ReceiptAck, IssuedUnixNS: now.UnixNano(), Sequence: 8})
	if err != nil {
		t.Fatal(err)
	}
	err = keyring.Verify(receipt, VerifyOptions{Now: now, MaxAge: time.Minute, ExpectedPath: "path", ExpectedGen: 2, ExpectedNonce: "new", ExpectedSize: 1400, MinimumSequence: 8})
	if err == nil {
		t.Fatal("expected nonce mismatch")
	}
}

func TestReceiptTamperAndRetirement(t *testing.T) {
	keyring, _ := NewKeyring("old", []byte("0123456789abcdef0123456789abcdef"))
	now := time.Unix(200, 0).UTC()
	receipt, _ := keyring.Sign(ReceiptClaims{Version: 1, Path: "p", Generation: 1, Nonce: "n", DeclaredSize: 1500, ObservedMax: 1437, Kind: ReceiptTooBig, IssuedUnixNS: now.UnixNano(), Sequence: 1})
	receipt.Claims.ObservedMax = 1436
	if err := keyring.Verify(receipt, VerifyOptions{Now: now}); err == nil {
		t.Fatal("tampered receipt passed")
	}
	if err := keyring.Add("new", []byte("abcdef0123456789abcdef0123456789"), true); err != nil {
		t.Fatal(err)
	}
	if err := keyring.Retire("old", now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	receipt, _ = keyring.Sign(ReceiptClaims{Version: 1, Path: "p", Generation: 1, Nonce: "n", DeclaredSize: 1300, Kind: ReceiptAck, IssuedUnixNS: now.UnixNano(), Sequence: 2})
	if receipt.Claims.KeyID != "new" {
		t.Fatal("new active key not used")
	}
}
