package aegis

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// A sandbox trial belongs to one public request. Its first enforcing rule
// wins. It enters the timeline only after all mandatory checks have passed.
type sandboxTrial struct {
	timeline *sandboxTimeline
	revision uint64
	at       time.Time
	reason   string
}

func (t *sandboxTrial) wouldBlock(reason string) bool {
	if t == nil {
		return false
	}
	if t.reason == "" {
		t.reason = reason
	}
	return true
}

type sandboxBucket struct {
	Start      time.Time        `json:"start"`
	Reviewed   int64            `json:"reviewed"`
	WouldBlock int64            `json:"wouldBlock"`
	Rules      map[string]int64 `json:"rules,omitempty"`
	Routes     map[string]int64 `json:"routes,omitempty"`
}

func addCounts(dst *map[string]int64, src map[string]int64) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[string]int64)
	}
	for key, n := range src {
		(*dst)[key] += n
	}
}

func (b *sandboxBucket) add(other sandboxBucket) {
	b.Reviewed += other.Reviewed
	b.WouldBlock += other.WouldBlock
	addCounts(&b.Rules, other.Rules)
	addCounts(&b.Routes, other.Routes)
}

type sandboxEvent struct {
	At     time.Time `json:"at"`
	Rule   string    `json:"rule"`
	Route  string    `json:"route"`
	Method string    `json:"method"`
	Family string    `json:"family"`
}

type sandboxReport struct {
	Revision   uint64          `json:"revision"`
	Active     bool            `json:"active"`
	Until      *time.Time      `json:"until,omitempty"`
	Persistent bool            `json:"persistent"`
	SaveFailed bool            `json:"saveFailed"`
	Hours      []sandboxBucket `json:"hours"`
	Days       []sandboxBucket `json:"days"`
	Recent     []sandboxEvent  `json:"recent"`
}

const (
	sandboxHours = 7 * 24
	// A site can change its 64 route IDs during the same hour across restarts.
	maxSandboxRoutes = 64
	sandboxOverflow  = "(other routes)"
)

type sandboxTimeline struct {
	mu                sync.Mutex
	revision          uint64
	until             time.Time
	buckets           [sandboxHours]sandboxBucket
	recent            [64]sandboxEvent
	next              int
	file              stateFile
	site              string
	dirty, saveFailed bool
	saveMu            sync.Mutex
	digest            [sha256.Size]byte
}

// Keep the live switch process-local. Restart always restores enforcement.
func (s *sandboxTimeline) activeLocked(now time.Time) bool {
	if !s.until.IsZero() && !now.Before(s.until) {
		s.until = time.Time{}
		s.revision++
	}
	return !s.until.IsZero()
}

func (s *sandboxTimeline) change(now time.Time, revision uint64, hours int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	active := s.activeLocked(now)
	if s.revision != revision || active != (hours == 0) || hours != 0 && hours != 24 && hours != 168 {
		return false
	}
	s.until = time.Time{}
	if hours != 0 {
		s.until = now.UTC().Add(time.Duration(hours) * time.Hour)
	}
	s.revision++
	return true
}

func (s *sandboxTimeline) active(now time.Time) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeLocked(now)
}

func (s *sandboxTimeline) begin(now time.Time) *sandboxTrial {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.activeLocked(now) {
		return nil
	}
	return &sandboxTrial{timeline: s, revision: s.revision, at: now.UTC()}
}

func sandboxSlot(hour time.Time) int {
	return int((hour.Unix()/3600%sandboxHours + sandboxHours) % sandboxHours)
}

func (t *sandboxTrial) forwarded(g *guard, route *Route, method, family string, source ...uint64) {
	if t == nil {
		return
	}
	s := t.timeline
	if t.reason != "" {
		// Preserve existing observed counters, without counting hypothetical
		// refusals as real rejections.
		var id uint64
		if len(source) > 0 {
			id = source[0]
		}
		g.recordSource(t.reason, false, route, id)
	}
	if s == nil {
		return
	}
	id := "(site)"
	if route != nil {
		id = route.ID
	}
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		method = "other"
	}
	switch family {
	case "artex", "norma":
	default:
		family = "unlabelled"
	}
	hour := t.at.Truncate(time.Hour)
	s.mu.Lock()
	defer s.mu.Unlock()
	b := &s.buckets[sandboxSlot(hour)]
	if b.Start.After(hour) {
		return
	}
	if !b.Start.Equal(hour) {
		*b = sandboxBucket{Start: hour}
	}
	b.Reviewed++
	s.dirty = true
	if t.reason == "" {
		return
	}
	b.WouldBlock++
	if b.Rules == nil {
		b.Rules = map[string]int64{}
		b.Routes = map[string]int64{}
	}
	b.Rules[t.reason]++
	if b.Routes[id] == 0 && len(b.Routes) >= maxSandboxRoutes {
		b.Routes[sandboxOverflow]++
	} else {
		b.Routes[id]++
	}
	s.recent[s.next] = sandboxEvent{t.at, t.reason, id, method, family}
	s.next = (s.next + 1) % len(s.recent)
}

func (s *sandboxTimeline) report(now time.Time) *sandboxReport {
	if s == nil {
		return nil
	}
	now = now.UTC()
	end := now.Truncate(time.Hour)
	firstHour := end.Add(-23 * time.Hour)
	firstDay := now.Truncate(24 * time.Hour).Add(-6 * 24 * time.Hour)
	s.mu.Lock()
	defer s.mu.Unlock()
	active := s.activeLocked(now)
	r := &sandboxReport{
		Revision: s.revision, Active: active, Persistent: s.file != "", SaveFailed: s.saveFailed,
		Hours: make([]sandboxBucket, 24), Days: make([]sandboxBucket, 7), Recent: []sandboxEvent{},
	}
	if active {
		until := s.until
		r.Until = &until
	}
	for i := range r.Hours {
		r.Hours[i].Start = firstHour.Add(time.Duration(i) * time.Hour)
	}
	for i := range r.Days {
		r.Days[i].Start = firstDay.Add(time.Duration(i) * 24 * time.Hour)
	}
	for _, b := range s.buckets {
		if b.Start.Before(firstDay) || b.Start.After(end) {
			continue
		}
		r.Days[int(b.Start.Sub(firstDay)/(24*time.Hour))].add(b)
		if !b.Start.Before(firstHour) {
			r.Hours[int(b.Start.Sub(firstHour)/time.Hour)].add(b)
		}
	}
	for i := range len(s.recent) {
		e := s.recent[(s.next+len(s.recent)-1-i)%len(s.recent)]
		if !e.At.Before(firstDay) && !e.At.After(now) {
			r.Recent = append(r.Recent, e)
		}
	}
	slices.SortStableFunc(r.Recent, func(a, b sandboxEvent) int { return b.At.Compare(a.At) })
	return r
}

var errSandboxFile = errors.New("check dashboard.sandboxFile, its private directory and the configured site")

type sandboxHistory struct {
	Site  string          `json:"site"`
	Hours []sandboxBucket `json:"hours"`
}

func validSandboxCounts(counts map[string]int64, total int64, rules bool) bool {
	if len(counts) > maxSandboxRoutes && (rules || len(counts) != maxSandboxRoutes+1 || counts[sandboxOverflow] == 0) {
		return false
	}
	for name, n := range counts {
		if n <= 0 || n > total {
			return false
		}
		total -= n
		if rules {
			switch name {
			case "client_policy", "agent_cooldown", "probing_cooldown", "access_cooldown", "route_group_cooldown",
				"route_activity_pacing", "route_activity_cooldown",
				"client_rate", "site_rate", "route_client_rate", "route_sustained_rate", "route_aggregate_rate",
				"route_group_client_rate", "route_group_aggregate_rate", "scraping_cooldown", "scraping_pacing",
				"scraping_pause", "scraping_challenge", "ai_cooldown", "ai_pacing":
			default:
				return false
			}
		} else if name != "(site)" && name != sandboxOverflow && !validID(name) {
			return false
		}
	}
	return total == 0
}

func (c *Config) loadSandbox(ctx context.Context, now time.Time) (*sandboxTimeline, error) {
	if c.Mode != "enforce" || !c.publicDashboard() {
		return nil, nil
	}
	s := &sandboxTimeline{file: stateFile(c.Dashboard.SandboxFile), site: fmt.Sprintf("%x", sha256.Sum256([]byte(c.PublicOrigin)))}
	if s.file == "" {
		return s, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := s.file.Update(ctx, func(raw []byte) ([]byte, error) {
		s.digest = sha256.Sum256(raw)
		if raw == nil {
			return nil, nil
		}
		var h sandboxHistory
		fields, err := decodeObject(raw, &h)
		if err != nil || !json.Valid(raw) || len(fields) != 2 || h.Site != s.site || len(h.Hours) > sandboxHours {
			return nil, errSandboxFile
		}
		end := now.UTC().Truncate(time.Hour)
		for _, b := range h.Hours {
			if b.Start.IsZero() || !b.Start.Equal(b.Start.Truncate(time.Hour)) || b.Reviewed < 1 || b.Reviewed > 1<<52 || b.WouldBlock < 0 || b.WouldBlock > b.Reviewed ||
				!validSandboxCounts(b.Rules, b.WouldBlock, true) || !validSandboxCounts(b.Routes, b.WouldBlock, false) {
				return nil, errSandboxFile
			}
			if b.Start.After(end) || end.Sub(b.Start) >= sandboxHours*time.Hour {
				s.dirty = true
				continue
			}
			slot := sandboxSlot(b.Start)
			if !s.buckets[slot].Start.IsZero() {
				return nil, errSandboxFile
			}
			s.buckets[slot] = b
		}
		return nil, nil
	})
	if err != nil {
		return nil, errSandboxFile
	}
	return s, nil
}

// Checkpoint only aggregate counts. Snapshot under the request lock, then
// perform file IO independently. Do not overwrite another instance's history.
func (s *sandboxTimeline) flush(now time.Time) error {
	if s == nil || s.file == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	end := now.UTC().Truncate(time.Hour)
	for i, b := range s.buckets {
		if b.Reviewed != 0 && end.Sub(b.Start) >= sandboxHours*time.Hour {
			s.buckets[i] = sandboxBucket{}
			s.dirty = true
		}
	}
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	h := sandboxHistory{Site: s.site, Hours: []sandboxBucket{}}
	for _, b := range s.buckets {
		if b.Reviewed != 0 {
			b.Rules = maps.Clone(b.Rules)
			b.Routes = maps.Clone(b.Routes)
			h.Hours = append(h.Hours, b)
		}
	}
	s.dirty = false
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var next [sha256.Size]byte
	err := s.file.Update(ctx, func(raw []byte) ([]byte, error) {
		if sha256.Sum256(raw) != s.digest {
			return nil, errSandboxFile
		}
		data, err := json.Marshal(h)
		next = sha256.Sum256(data)
		return data, err
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveFailed = err != nil
	if err != nil {
		s.dirty = true
		return errSandboxFile
	}
	s.digest = next
	return nil
}
