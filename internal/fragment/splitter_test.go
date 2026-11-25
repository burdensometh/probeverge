package fragment

import (
	"bytes"
	"testing"
	"time"

	pathspec "probeverge/internal/path"
)

func testBudget() Budget {
	return Budget{Identity: pathspec.Identity{Key: pathspec.Key{RouteID: "r", Source: "127.0.0.1:1", Target: "127.0.0.1:2", Family: pathspec.FamilyIPv4}, Generation: 3}, PublishedDatagram: 320, ProtocolOverhead: 64, PayloadCapacity: 256, EvidenceUpdatedAt: time.Now().UTC()}
}

func TestSplitHasExactRangesAndReferenceJoin(t *testing.T) {
	data := make([]byte, 1025)
	for i := range data {
		data[i] = byte(i % 251)
	}
	frames, err := Split(data, testBudget(), SplitOptions{MessageID: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 5 {
		t.Fatalf("frames=%d want 5", len(frames))
	}
	for i, frame := range frames {
		if frame.Header.Index != i || frame.Header.Count != 5 {
			t.Fatalf("bad index/count for frame %d", i)
		}
		if len(frame.Payload)+64 > 320 {
			t.Fatalf("frame %d exceeds budget", i)
		}
		encoded, err := Encode(frame)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(decoded.Payload, frame.Payload) {
			t.Fatalf("round-trip frame %d mismatch", i)
		}
	}
	joined, err := JoinReference(frames)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(joined, data) {
		t.Fatal("reference join changed bytes")
	}
}

func TestJoinRejectsGapAndPayloadCorruption(t *testing.T) {
	frames, err := Split([]byte("abcdefghijklmnopqrstuvwxyz"), Budget{Identity: testBudget().Identity, PublishedDatagram: 74, ProtocolOverhead: 64, PayloadCapacity: 10, EvidenceUpdatedAt: time.Now()}, SplitOptions{MessageID: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JoinReference([]Frame{frames[0], frames[2]}); err == nil {
		t.Fatal("gap accepted")
	}
	frames[1].Payload[0] ^= 0xff
	if _, err := JoinReference(frames); err == nil {
		t.Fatal("corrupt payload accepted")
	}
}

func TestEmptyMessageStillCarriesContract(t *testing.T) {
	frames, err := Split(nil, testBudget(), SplitOptions{MessageID: "empty"})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 || frames[0].Header.Total != 0 || len(frames[0].Payload) != 0 {
		t.Fatalf("unexpected empty frames %#v", frames)
	}
	joined, err := JoinReference(frames)
	if err != nil {
		t.Fatal(err)
	}
	if len(joined) != 0 {
		t.Fatal("empty join returned bytes")
	}
}
