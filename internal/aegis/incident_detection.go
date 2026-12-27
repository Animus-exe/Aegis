package aegis

import (
	"encoding/binary"
	"errors"
	"hash/maphash"
	"slices"
	"strings"
	"time"
)

type IncidentThresholds struct {
	Misses               int `json:"misses"`
	ProtectedPaths       int `json:"protectedPaths"`
	Denials              int `json:"denials"`
	PasswordFailures     int `json:"passwordFailures"`
	HighPasswordFailures int `json:"highPasswordFailures"`
	WindowSeconds        int `json:"windowSeconds"`
}

func defaultThresholds() IncidentThresholds {
	return IncidentThresholds{Misses: 8, ProtectedPaths: 4, Denials: 5, PasswordFailures: 5, HighPasswordFailures: 12, WindowSeconds: 120}
}

func (t *IncidentThresholds) UnmarshalJSON(raw []byte) error {
	*t = defaultThresholds()
	if _, err := decodeObject(raw, t); err != nil {
		return err
	}
	if t.WindowSeconds < 1 || t.WindowSeconds > 600 {
		return errors.New("windowSeconds must be 1 to 600")
	}
	for _, v := range []int{t.Misses, t.ProtectedPaths, t.Denials, t.PasswordFailures, t.HighPasswordFailures} {
		if v < 1 || v > 10000 {
			return errors.New("incident counts must be 1 to 10000")
		}
	}
	if t.PasswordFailures < 2 || t.HighPasswordFailures < t.PasswordFailures {
		return errors.New("require 2 <= passwordFailures <= highPasswordFailures")
	}
	return nil
}

func (i *IntelligenceConfig) thresholds() IncidentThresholds {
	if i != nil && i.Thresholds != nil {
		return *i.Thresholds
	}
	return defaultThresholds()
}

func (t IncidentThresholds) window() time.Duration {
	return time.Duration(t.WindowSeconds) * time.Second
}

// No network identifiers are serialized. A worker's random seed and the sets
// themselves live only in RAM. Multiple workers cannot deduplicate each other.
const maxIncidentSources = 1024

type sourceSet map[uint64]struct{}

func (s *sourceSet) add(key uint64) {
	if key == 0 || len(*s) >= maxIncidentSources {
		return
	}
	if *s == nil {
		*s = make(sourceSet)
	}
	(*s)[key] = struct{}{}
}

func (s *sourceSet) merge(other sourceSet) {
	for k := range other {
		s.add(k)
	}
}

func (i *incident) addSources(s sourceSet) {
	if len(s) == 0 {
		return
	}
	n := len(i.local)
	if i.Sources > n {
		i.SourcesApproximate = true
	}
	i.local.merge(s)
	i.Sources += len(i.local) - n
	if i.Sources >= maxIncidentSources {
		i.Sources = maxIncidentSources
		i.SourcesApproximate = true
	}
}

func (c *evidenceCollector) key(value string) uint64 {
	if value == "" {
		return 0
	}
	return maphash.String(c.seed, value) | 1
}

// An explicit list replaces name recognition. Group by canonical page even
// when a single public route fronts the whole application. Never inspect the
// query, form, authorization header, cookie, or response body.
func (i *IntelligenceConfig) loginPage(route *Route, path string) bool {
	if route != nil && route.Access == "private" {
		return false
	}
	if i != nil && i.PasswordRoutes != nil {
		return route != nil && slices.Contains(i.PasswordRoutes, route.ID)
	}
	loginName := func(v string) bool {
		switch strings.ToLower(v) {
		case "login", "log-in", "log_in", "signin", "sign-in", "sign_in", "authenticate", "wp-login.php":
			return true
		}
		return false
	}
	path = strings.TrimSuffix(path, "/")
	return route != nil && loginName(route.ID) || loginName(path[strings.LastIndexByte(path, '/')+1:])
}

type failureWindow struct {
	first   time.Time
	count   int
	sources sourceSet
}

// Keep the pre-threshold failures local. On crossing the threshold release
// the whole count once, then just the increments. The worker can poll at any
// point without splitting the window or counting a denial twice.
func (g *guard) failureTracker() *evidenceCollector {
	if g.intelligence != nil {
		return &g.intelligence.collector
	}
	if g.traffic != nil {
		return &g.traffic.liveFailures
	}
	return nil
}

func (c *evidenceCollector) failure(now time.Time, route *Route, scope string, page, source uint64, thresholds IncidentThresholds) (string, bool, int) {
	key := sampleKey{scope: scope, minute: now.Unix() / 60 * 60, code: "password_guessing", action: "signal"}
	if route != nil {
		key.route = route.ID
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := string(binary.BigEndian.AppendUint64(nil, page))
	row, ok := c.failures.rows[id]
	expired := func(w failureWindow) bool { return now.Sub(w.first) >= thresholds.window() }
	if !ok || expired(row) {
		if !ok && !c.failures.makeRoom(expired) {
			c.dropped.Add(1)
			return "", false, 0
		}
		row = failureWindow{first: now}
	}
	row.count++
	if c.rows != nil {
		row.sources.add(source)
	}
	trigger := row.count == thresholds.PasswordFailures
	if c.rows != nil && row.count >= thresholds.PasswordFailures {
		first, n := now, 1
		if trigger {
			first, n = row.first, row.count
		}
		c.addLocked(key, first, now, n, row.sources, 0)
		if t, ok := c.rows[key]; ok {
			t.peak = max(t.peak, row.count)
			c.rows[key] = t
		}
		row.sources = nil
	}
	c.failures.set(id, row)
	if row.count >= thresholds.HighPasswordFailures {
		return "high", trigger, row.count
	}
	if row.count >= thresholds.PasswordFailures {
		return "medium", trigger, row.count
	}
	return "", false, row.count
}
