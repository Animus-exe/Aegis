package aegis

import (
	"slices"
	"strings"
	"time"
)

// Site totals are committed with the same replica sequence as the incident
// evidence. Keep them independent of the current process and policy revision.
type dailyTraffic struct {
	ARTEX            int64  `json:"artex"`
	WebEvents        int64  `json:"webEvents"`
	ServerEvents     int64  `json:"serverEvents"`
	DatabaseEvents   int64  `json:"databaseEvents"`
	Date             string `json:"date"`
	Requests         int64  `json:"requests"`
	Forwarded        int64  `json:"forwarded"`
	Rejected         int64  `json:"rejected"`
	Observed         int64  `json:"observed"`
	UpstreamFailures int64  `json:"upstreamFailures"`
}

func (s *defenseMemory) addDay(t collectedTrace) {
	day := t.Last.UTC().Format(time.DateOnly)
	idx, found := slices.BinarySearchFunc(s.Daily, day, func(d dailyTraffic, v string) int {
		return strings.Compare(d.Date, v)
	})
	if !found {
		s.Daily = slices.Insert(s.Daily, idx, dailyTraffic{Date: day})
	}
	d := &s.Daily[idx]
	switch t.Action {
	case "audit", "audit_failure":
		kind, _, _ := strings.Cut(t.scope, "/")
		switch kind {
		case "web":
			d.WebEvents += int64(t.Count)
		case "server":
			d.ServerEvents += int64(t.Count)
		case "database":
			d.DatabaseEvents += int64(t.Count)
		}
	case "artex":
		d.ARTEX += int64(t.Count)
	case "request":
		d.Requests += int64(t.Count)
	case "forwarded":
		d.Forwarded += int64(t.Count)
	case "blocked":
		d.Rejected += int64(t.Count)
	case "observed":
		d.Observed += int64(t.Count)
	case "upstream_failure":
		d.UpstreamFailures += int64(t.Count)
	}
}

func (s *defenseMemory) validDays() bool {
	if len(s.Daily) > s.RetentionDays+1 {
		return false
	}
	last := ""
	for _, d := range s.Daily {
		if _, err := time.Parse(time.DateOnly, d.Date); err != nil || d.Date <= last ||
			min(d.ARTEX, d.WebEvents, d.ServerEvents, d.DatabaseEvents, d.Requests, d.Forwarded, d.Rejected, d.Observed, d.UpstreamFailures) < 0 {
			return false
		}
		last = d.Date
	}
	return true
}
