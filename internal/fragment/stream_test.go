package fragment

import (
	"bytes"
	"context"
	"testing"
)

func TestSplitReaderMatchesInMemorySplit(t *testing.T) {
	data := make([]byte, 4097)
	for i := range data {
		data[i] = byte((i * 19) % 251)
	}
	budget := testBudget()
	var streamed []Frame
	result, err := SplitReader(context.Background(), bytes.NewReader(data), budget, StreamOptions{MessageID: "stream", BufferSize: 4096, MaxBytes: 5000}, func(frame Frame) error { streamed = append(streamed, frame); return nil })
	if err != nil {
		t.Fatal(err)
	}
	inMemory, err := Split(data, budget, SplitOptions{MessageID: "stream"})
	if err != nil {
		t.Fatal(err)
	}
	if result.FrameCount != len(inMemory) || len(streamed) != len(inMemory) {
		t.Fatalf("frame counts result=%d streamed=%d memory=%d", result.FrameCount, len(streamed), len(inMemory))
	}
	for i := range streamed {
		if streamed[i].Header != inMemory[i].Header || !bytes.Equal(streamed[i].Payload, inMemory[i].Payload) {
			t.Fatalf("frame %d differs", i)
		}
	}
}

func TestSplitReaderRejectsLimitBeforeEmitting(t *testing.T) {
	emitted := 0
	_, err := SplitReader(context.Background(), bytes.NewReader(make([]byte, 5000)), testBudget(), StreamOptions{MessageID: "large", BufferSize: 4096, MaxBytes: 1000}, func(frame Frame) error { emitted++; return nil })
	if err == nil {
		t.Fatal("oversized stream accepted")
	}
	if emitted != 0 {
		t.Fatalf("emitted %d frames before rejecting source", emitted)
	}
}
