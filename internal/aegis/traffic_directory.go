package aegis

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

const directoryPageSize = 10

type directoryQuery struct {
	ViewID   string `json:"viewId"`
	Snapshot string `json:"snapshot"`
	Filter   string `json:"filter"`
	Order    string `json:"order"`
	Search   string `json:"search"`
	Offset   int    `json:"offset"`
}

func (q directoryQuery) valid() bool {
	if q.Offset < 0 || q.Offset%directoryPageSize != 0 || len(q.Search) > 45 {
		return false
	}
	switch q.Filter {
	case "", "all", "returning", "flagged", "high":
	default:
		return false
	}
	switch q.Order {
	case "", "flagged", "returns", "high", "last", "events", "days":
		return true
	}
	return false
}

type ipSummary struct {
	Source      string    `json:"source"`
	Events      int       `json:"events"`
	Returns     int       `json:"returns"`
	Days        int       `json:"days"`
	Flagged     int       `json:"flagged"`
	High        int       `json:"high"`
	TopSignal   string    `json:"topSignal"`
	SignalCount int       `json:"signalCount"`
	Last        time.Time `json:"last"`
}

type directoryTotals struct {
	All       int `json:"all"`
	Returning int `json:"returning"`
	Flagged   int `json:"flagged"`
	High      int `json:"high"`
}

type directoryPage struct {
	PageSize    int             `json:"pageSize"`
	Snapshot    string          `json:"snapshot"`
	Totals      directoryTotals `json:"totals"`
	MostReturns []ipSummary     `json:"mostReturns"`
	MostFlagged []ipSummary     `json:"mostFlagged"`
	Matches     int             `json:"matches"`
	Offset      int             `json:"offset"`
	Entries     []ipSummary     `json:"entries"`
}

// Keep one short-lived snapshot per archive, shared by the private console's
// pages. A scan runs only on demand and never holds up the writer or /api/status.
type ipDirectory struct {
	mu      sync.Mutex
	current *directorySnapshot
}

type directorySnapshot struct {
	at     time.Time
	ready  chan struct{}
	cancel context.CancelFunc
	expiry *time.Timer
	err    error

	mu      sync.Mutex // protects sorting after the scan completes
	order   string
	entries []ipSummary
	summary directoryPage
}

func (d *ipDirectory) clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.current; s != nil {
		s.cancel()
		s.expiry.Stop()
		d.current = nil
	}
}

// A pending scan can span multiple short HTTP requests on a busy archive.
// An obsolete snapshot must never silently move an IP across a page boundary.
func (h *ipHistory) directorySnapshot(now time.Time, snapshot string) *directorySnapshot {
	d := &h.directory
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.current; s != nil {
		if snapshot != "" {
			if snapshot != s.summary.Snapshot {
				return nil
			}
			return s
		}
		select {
		case <-s.ready:
			if s.err == nil && now.Equal(s.at) {
				return s
			}
			s.expiry.Stop()
		default:
			return s
		}
	} else if snapshot != "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	s := &directorySnapshot{at: now.UTC(), ready: make(chan struct{}), cancel: cancel}
	s.summary.Snapshot = s.at.Format(time.RFC3339Nano)
	d.current = s
	s.expiry = time.AfterFunc(5*time.Minute, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.current == s {
			d.current = nil
		}
	})
	go func() {
		defer close(s.ready)
		defer cancel()
		s.err = s.scan(ctx, h)
	}()
	return s
}

func (s *directorySnapshot) scan(ctx context.Context, h *ipHistory) error {
	if err := h.flush(ctx); err != nil {
		return err
	}
	// In source_time index order we need only the previous observation and
	// one signal histogram. Never read the event payloads or the live ring.
	rows, err := h.db.QueryContext(ctx, `SELECT source,seen,severity,signal FROM events INDEXED BY source_time
  WHERE seen>? AND seen<=? ORDER BY source,seen,id`, s.at.Add(-historyAge).UnixNano(), s.at.UnixNano())
	if err != nil {
		return err
	}
	defer rows.Close()
	var item ipSummary
	signals := make(map[string]int)
	s.summary.MostFlagged = []ipSummary{}
	s.summary.MostReturns = []ipSummary{}
	add := func() {
		if item.Events == 0 {
			return
		}
		s.entries = append(s.entries, item)
		t := &s.summary.Totals
		t.All++
		if item.Returns > 0 {
			t.Returning++
			s.summary.MostReturns = directoryLeader(s.summary.MostReturns, item, "returns")
		}
		if item.Flagged > 0 {
			t.Flagged++
			s.summary.MostFlagged = directoryLeader(s.summary.MostFlagged, item, "flagged")
		}
		if item.High > 0 {
			t.High++
		}
	}
	for rows.Next() {
		var ip, level, signal string
		var seen int64
		if err := rows.Scan(&ip, &seen, &level, &signal); err != nil {
			return err
		}
		if item.Source != ip {
			add()
			clear(signals)
			item = ipSummary{Source: ip}
		}
		at := time.Unix(0, seen).UTC()
		if item.Events != 0 && at.Sub(item.Last) >= visitGap {
			item.Returns++
		}
		if item.Events == 0 || at.YearDay() != item.Last.YearDay() {
			item.Days++
		}
		item.Last = at
		item.Events++
		if level == "high" {
			item.High++
		}
		if level != "info" {
			item.Flagged++
			signals[signal]++
			if n := signals[signal]; n > item.SignalCount || n == item.SignalCount && signal < item.TopSignal {
				item.TopSignal, item.SignalCount = signal, n
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	add()
	return nil
}

func compareIPs(a, b ipSummary, order string) int {
	var n int
	switch order {
	case "returns":
		n = cmp.Or(cmp.Compare(b.Returns, a.Returns), cmp.Compare(b.Days, a.Days))
	case "days":
		n = cmp.Or(cmp.Compare(b.Days, a.Days), cmp.Compare(b.Returns, a.Returns))
	case "high":
		n = cmp.Or(cmp.Compare(b.High, a.High), cmp.Compare(b.Flagged, a.Flagged))
	case "events":
		n = cmp.Compare(b.Events, a.Events)
	case "last":
	default:
		n = cmp.Or(cmp.Compare(b.Flagged, a.Flagged), cmp.Compare(b.High, a.High))
	}
	return cmp.Or(n, b.Last.Compare(a.Last), cmp.Compare(a.Source, b.Source))
}

func directoryLeader(leaders []ipSummary, item ipSummary, order string) []ipSummary {
	for i := range leaders {
		if compareIPs(item, leaders[i], order) < 0 {
			leaders = slices.Insert(leaders, i, item)
			return leaders[:min(3, len(leaders))]
		}
	}
	if len(leaders) < 3 {
		return append(leaders, item)
	}
	return leaders
}

func (s *directorySnapshot) page(q directoryQuery) directoryPage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.Order == "" {
		q.Order = "flagged"
	}
	if q.Order != s.order {
		slices.SortFunc(s.entries, func(a, b ipSummary) int { return compareIPs(a, b, q.Order) })
		s.order = q.Order
	}
	p := s.summary
	p.PageSize = directoryPageSize
	p.Entries = make([]ipSummary, 0, directoryPageSize)
	term := strings.ToLower(strings.TrimSpace(q.Search))
	exact := normalizeAddress(term)
	for _, ip := range s.entries {
		if q.Filter == "returning" && ip.Returns == 0 || q.Filter == "flagged" && ip.Flagged == 0 ||
			q.Filter == "high" && ip.High == 0 {
			continue
		}
		if exact != "" && ip.Source != exact || exact == "" && !strings.Contains(ip.Source, term) {
			continue
		}
		// Keep the last available page if a changed filter has fewer results.
		if p.Matches <= q.Offset && p.Matches%directoryPageSize == 0 {
			p.Offset = p.Matches
			p.Entries = p.Entries[:0]
		}
		if len(p.Entries) < directoryPageSize {
			p.Entries = append(p.Entries, ip)
		}
		p.Matches++
	}
	return p
}
