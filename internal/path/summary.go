package pathspec

import (
	"sort"
	"time"
)

type RouterSummary struct {
	Route        Identity             `json:"route"`
	Address      string               `json:"address"`
	Observations int                  `json:"observations"`
	ByAction     map[RouterAction]int `json:"by_action"`
	MinimumSize  int                  `json:"minimum_size,omitempty"`
	MaximumSize  int                  `json:"maximum_size,omitempty"`
	FirstAt      time.Time            `json:"first_at,omitempty"`
	LastAt       time.Time            `json:"last_at,omitempty"`
	Recent       []RouterObservation  `json:"recent,omitempty"`
}

func (r *LoopbackRouter) Summary(recent int) RouterSummary {
	if recent < 0 {
		recent = 0
	}
	observations := r.Observations()
	summary := RouterSummary{Route: r.def.Identity(), Address: r.Address(), Observations: len(observations), ByAction: make(map[RouterAction]int)}
	for index, observation := range observations {
		summary.ByAction[observation.Action]++
		if index == 0 || observation.DeclaredSize < summary.MinimumSize {
			summary.MinimumSize = observation.DeclaredSize
		}
		if observation.DeclaredSize > summary.MaximumSize {
			summary.MaximumSize = observation.DeclaredSize
		}
		if index == 0 || observation.At.Before(summary.FirstAt) {
			summary.FirstAt = observation.At
		}
		if observation.At.After(summary.LastAt) {
			summary.LastAt = observation.At
		}
	}
	if recent > 0 && len(observations) > 0 {
		sort.Slice(observations, func(i, j int) bool { return observations[i].At.Before(observations[j].At) })
		start := len(observations) - recent
		if start < 0 {
			start = 0
		}
		summary.Recent = observations[start:]
	}
	return summary
}
