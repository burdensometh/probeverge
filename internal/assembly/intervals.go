package assembly

import (
	"errors"
	"fmt"
	"sort"
)

type Interval struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

func (i Interval) Validate() error {
	if i.Start < 0 || i.End < i.Start {
		return fmt.Errorf("invalid interval [%d,%d)", i.Start, i.End)
	}
	return nil
}

func (i Interval) Length() int { return i.End - i.Start }

type IntervalSet struct {
	items []Interval
}

type InsertResult struct {
	Added     bool `json:"added"`
	Duplicate bool `json:"duplicate"`
	Overlap   bool `json:"overlap"`
	Covered   int  `json:"covered"`
}

func (s *IntervalSet) Insert(next Interval) (InsertResult, error) {
	if err := next.Validate(); err != nil {
		return InsertResult{}, err
	}
	if next.Length() == 0 {
		if len(s.items) == 0 && next.Start == 0 {
			s.items = append(s.items, next)
			return InsertResult{Added: true, Covered: 0}, nil
		}
		return InsertResult{}, errors.New("zero-length interval is only valid as the first empty message range")
	}
	index := sort.Search(len(s.items), func(i int) bool { return s.items[i].Start >= next.Start })
	if index < len(s.items) && s.items[index] == next {
		return InsertResult{Duplicate: true, Covered: s.Covered()}, nil
	}
	if index > 0 && s.items[index-1] == next {
		return InsertResult{Duplicate: true, Covered: s.Covered()}, nil
	}
	if index > 0 && s.items[index-1].End > next.Start {
		return InsertResult{Overlap: true, Covered: s.Covered()}, nil
	}
	if index < len(s.items) && next.End > s.items[index].Start {
		return InsertResult{Overlap: true, Covered: s.Covered()}, nil
	}
	s.items = append(s.items, Interval{})
	copy(s.items[index+1:], s.items[index:])
	s.items[index] = next
	return InsertResult{Added: true, Covered: s.Covered()}, nil
}

func (s *IntervalSet) Covered() int {
	total := 0
	for _, item := range s.items {
		total += item.Length()
	}
	return total
}

func (s *IntervalSet) Complete(total int) bool {
	if total == 0 {
		return len(s.items) == 1 && s.items[0].Start == 0 && s.items[0].End == 0
	}
	if len(s.items) == 0 || s.items[0].Start != 0 || s.items[len(s.items)-1].End != total {
		return false
	}
	cursor := 0
	for _, item := range s.items {
		if item.Start != cursor {
			return false
		}
		cursor = item.End
	}
	return cursor == total
}

func (s *IntervalSet) Missing(total int) []Interval {
	if total < 0 {
		return nil
	}
	var missing []Interval
	cursor := 0
	for _, item := range s.items {
		if item.Start > cursor {
			missing = append(missing, Interval{Start: cursor, End: item.Start})
		}
		if item.End > cursor {
			cursor = item.End
		}
	}
	if cursor < total {
		missing = append(missing, Interval{Start: cursor, End: total})
	}
	return missing
}

func (s *IntervalSet) Items() []Interval { return append([]Interval(nil), s.items...) }
