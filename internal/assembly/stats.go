package assembly

import (
	"sort"
	"time"
)

type Stats struct {
	At               time.Time     `json:"at"`
	Messages         int           `json:"messages"`
	Collecting       int           `json:"collecting"`
	Complete         int           `json:"complete"`
	Rejected         int           `json:"rejected"`
	BufferedBytes    int           `json:"buffered_bytes"`
	CoveredBytes     int           `json:"covered_bytes"`
	DeclaredBytes    int           `json:"declared_bytes"`
	UniqueFrames     int           `json:"unique_frames"`
	DuplicateFrames  int           `json:"duplicate_frames"`
	EvidenceLeases   int           `json:"evidence_leases"`
	OldestCollecting time.Duration `json:"oldest_collecting"`
	LargestMessages  []SizeRank    `json:"largest_messages,omitempty"`
}

type SizeRank struct {
	MessageID string `json:"message_id"`
	State     State  `json:"state"`
	Declared  int    `json:"declared"`
	Covered   int    `json:"covered"`
	Frames    int    `json:"frames"`
}

func (m *Manager) Stats(top int) Stats {
	if top < 0 {
		top = 0
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	stats := Stats{At: now, Messages: len(m.messages), BufferedBytes: m.bufferedBytes}
	for id, state := range m.messages {
		switch state.state {
		case StateCollecting:
			stats.Collecting++
			age := now.Sub(state.createdAt)
			if age > stats.OldestCollecting {
				stats.OldestCollecting = age
			}
		case StateComplete:
			stats.Complete++
		case StateRejected:
			stats.Rejected++
		}
		stats.CoveredBytes += state.intervals.Covered()
		stats.DeclaredBytes += state.total
		stats.UniqueFrames += len(state.pieces)
		stats.DuplicateFrames += state.duplicates
		if state.leaseHeld {
			stats.EvidenceLeases++
		}
		stats.LargestMessages = append(stats.LargestMessages, SizeRank{MessageID: id, State: state.state, Declared: state.total, Covered: state.intervals.Covered(), Frames: len(state.pieces)})
	}
	sort.Slice(stats.LargestMessages, func(i, j int) bool {
		if stats.LargestMessages[i].Declared != stats.LargestMessages[j].Declared {
			return stats.LargestMessages[i].Declared > stats.LargestMessages[j].Declared
		}
		return stats.LargestMessages[i].MessageID < stats.LargestMessages[j].MessageID
	})
	if top == 0 {
		stats.LargestMessages = nil
	} else if len(stats.LargestMessages) > top {
		stats.LargestMessages = stats.LargestMessages[:top]
	}
	return stats
}
