package assembly

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"probeverge/internal/fragment"
	pathspec "probeverge/internal/path"
)

const SnapshotVersion = 1

type Snapshot struct {
	Version   int               `json:"version"`
	CreatedAt time.Time         `json:"created_at"`
	Messages  []MessageSnapshot `json:"messages"`
}

type MessageSnapshot struct {
	MessageID  string            `json:"message_id"`
	Identity   pathspec.Identity `json:"identity"`
	State      State             `json:"state"`
	Contract   string            `json:"contract"`
	Total      int               `json:"total"`
	Count      int               `json:"count"`
	Digest     string            `json:"digest"`
	Budget     int               `json:"budget"`
	Frames     []fragment.Frame  `json:"frames"`
	Duplicates int               `json:"duplicates"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

func (s Snapshot) Validate() error {
	if s.Version != SnapshotVersion {
		return fmt.Errorf("unsupported assembly snapshot version %d", s.Version)
	}
	if s.CreatedAt.IsZero() {
		return errors.New("assembly snapshot creation time is required")
	}
	seen := make(map[string]struct{}, len(s.Messages))
	for i, message := range s.Messages {
		if err := message.Validate(); err != nil {
			return fmt.Errorf("messages[%d]: %w", i, err)
		}
		if _, ok := seen[message.MessageID]; ok {
			return fmt.Errorf("duplicate message %q", message.MessageID)
		}
		seen[message.MessageID] = struct{}{}
	}
	return nil
}

func (s MessageSnapshot) Validate() error {
	if s.MessageID == "" || s.Contract == "" || s.Digest == "" {
		return errors.New("message id, contract and digest are required")
	}
	if err := s.Identity.Validate(); err != nil {
		return err
	}
	if s.State != StateCollecting && s.State != StateComplete {
		return fmt.Errorf("snapshot cannot restore state %q", s.State)
	}
	if s.Total < 0 || s.Count <= 0 || s.Budget <= 0 || s.Duplicates < 0 {
		return errors.New("invalid message dimensions")
	}
	if s.CreatedAt.IsZero() || s.UpdatedAt.Before(s.CreatedAt) {
		return errors.New("invalid message snapshot times")
	}
	seen := make(map[int]struct{}, len(s.Frames))
	for i, frame := range s.Frames {
		if err := frame.ValidateShape(); err != nil {
			return fmt.Errorf("frame[%d]: %w", i, err)
		}
		if frame.Header.MessageID != s.MessageID || frame.Header.Contract != s.Contract || frame.Header.Total != s.Total || frame.Header.Count != s.Count || frame.Header.MessageDigest != s.Digest || frame.Header.PublishedBudget != s.Budget {
			return fmt.Errorf("frame[%d] disagrees with message contract", i)
		}
		if frame.Header.PathDigest != s.Identity.Key.Digest() || frame.Header.Generation != s.Identity.Generation {
			return fmt.Errorf("frame[%d] disagrees with path identity", i)
		}
		if _, ok := seen[frame.Header.Offset]; ok {
			return fmt.Errorf("duplicate frame offset %d", frame.Header.Offset)
		}
		seen[frame.Header.Offset] = struct{}{}
	}
	return nil
}

func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	snapshot := Snapshot{Version: SnapshotVersion, CreatedAt: m.now().UTC()}
	ids := make([]string, 0, len(m.messages))
	for id := range m.messages {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		state := m.messages[id]
		if state.state != StateCollecting && state.state != StateComplete {
			continue
		}
		item := MessageSnapshot{MessageID: id, Identity: state.identity, State: state.state, Contract: state.contract, Total: state.total, Count: state.count, Digest: state.digest, Budget: state.publishedBudget, Duplicates: state.duplicates, CreatedAt: state.createdAt, UpdatedAt: state.updatedAt}
		offsets := make([]int, 0, len(state.pieces))
		for offset := range state.pieces {
			offsets = append(offsets, offset)
		}
		sort.Ints(offsets)
		for _, offset := range offsets {
			item.Frames = append(item.Frames, cloneFrame(state.pieces[offset]))
		}
		snapshot.Messages = append(snapshot.Messages, item)
	}
	return snapshot
}

type RestoreResult struct {
	Messages int `json:"messages"`
	Frames   int `json:"frames"`
	Complete int `json:"complete"`
}

// Restore replays accepted frames through the current policy instead of
// trusting serialized coverage. It is intended for a fresh Manager.
func (m *Manager) Restore(snapshot Snapshot) (RestoreResult, error) {
	if err := snapshot.Validate(); err != nil {
		return RestoreResult{}, err
	}
	m.mu.Lock()
	if len(m.messages) != 0 || m.bufferedBytes != 0 {
		m.mu.Unlock()
		return RestoreResult{}, errors.New("assembly restore requires an empty manager")
	}
	m.mu.Unlock()
	var result RestoreResult
	for _, message := range snapshot.Messages {
		for _, frame := range message.Frames {
			receipt, err := m.Accept(frame, message.Identity)
			if err != nil {
				return result, err
			}
			if receipt.State == StateRejected {
				return result, fmt.Errorf("restore of %s rejected frame [%d,%d): %s", message.MessageID, frame.Header.Offset, frame.Header.End, receipt.Code)
			}
			result.Frames++
		}
		result.Messages++
		if view, ok := m.View(message.MessageID); ok && view.State == StateComplete {
			result.Complete++
		}
	}
	return result, nil
}
