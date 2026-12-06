package fragment

import (
	"bytes"
	"context"
	"errors"
	"os"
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

func TestSplitReaderReportsPreparedBeforeFirstFrame(t *testing.T) {
	var events []string
	var prepared StreamResult
	result, err := SplitReader(context.Background(), bytes.NewReader(make([]byte, 1000)), testBudget(), StreamOptions{
		MessageID: "prepared", BufferSize: 4096, MaxBytes: 5000,
		OnPrepared: func(summary StreamResult) error {
			prepared = summary
			events = append(events, "prepared")
			return nil
		},
	}, func(frame Frame) error {
		events = append(events, "frame")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0] != "prepared" {
		t.Fatalf("events=%v want prepared first", events)
	}
	if prepared.MessageDigest != result.MessageDigest || prepared.TotalBytes != result.TotalBytes || prepared.FrameCount != result.FrameCount {
		t.Fatalf("prepared summary %#v does not match result %#v", prepared, result)
	}
	if len(prepared.MessageDigest) != 64 {
		t.Fatalf("prepared digest=%q", prepared.MessageDigest)
	}
}

func TestSplitReaderCancelStopsFramesAndRemovesSpool(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tempDir := t.TempDir()
	emitted := 0
	_, err := SplitReader(ctx, bytes.NewReader(make([]byte, 5000)), testBudget(), StreamOptions{MessageID: "cancel", BufferSize: 4096, MaxBytes: 6000, TempDir: tempDir}, func(frame Frame) error {
		emitted++
		if emitted == 1 {
			cancel()
			return ctx.Err()
		}
		return nil
	})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel error=%v", err)
	}
	if emitted != 1 {
		t.Fatalf("emitted %d frames after cancellation, want 1", emitted)
	}
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("spool files remain after cancellation: %v", entries)
	}
}

func TestSplitReaderPreparedFailureEmitsNoFrames(t *testing.T) {
	emitted := 0
	_, err := SplitReader(context.Background(), bytes.NewReader(make([]byte, 1000)), testBudget(), StreamOptions{
		MessageID: "prepared-fail", BufferSize: 4096, MaxBytes: 5000,
		OnPrepared: func(StreamResult) error { return errors.New("digest refused") },
	}, func(frame Frame) error { emitted++; return nil })
	if err == nil {
		t.Fatal("preparation failure ignored")
	}
	if emitted != 0 {
		t.Fatalf("emitted %d frames despite preparation failure", emitted)
	}
}
