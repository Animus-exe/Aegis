package aegis

import (
	"errors"
	"hash/maphash"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Mix the two existing failure classes only within the matched public route.
// Pure misses and pure denials keep their own configured limits.
const (
	activityWindow   = 30 * time.Second
	activityInterval = 2 * time.Second
	activityCooldown = 15 * time.Second
)

type activityPolicy struct {
	ip, session int
	enforce     bool
}

func (c *Config) compileActivity(r *Route) error {
	r.activity = nil
	if r.AccessProbing == nil || r.RouteActivity == "off" {
		return nil
	}
	both := c.Probing.Action == "throttle" && r.AccessProbing.Action == "throttle"
	if r.RouteActivity == "throttle" && !both {
		return errors.New("routeActivity throttle requires probing and accessProbing to throttle")
	}
	// Keep a minimum of two distinct paths for a visitor, and a strictly
	// higher IP threshold. More restrictive independent policies still win.
	ip := max(3, min(c.Probing.DistinctPaths, r.AccessProbing.DistinctPaths))
	r.activity = &activityPolicy{ip: ip, session: max(2, ip/2),
		enforce: both && r.RouteActivity != "observe" && c.Mode == "enforce"}
	return nil
}

type activityPath struct {
	digest uint64
	at     time.Time
	denied bool
}

type activityHistory struct {
	paths    []activityPath
	expires  time.Time
	watching bool
	next     time.Time // earliest paced admission
	until    time.Time // fixed cooldown deadline
	early    int
}

type activityTracker struct {
	mu                  sync.Mutex
	last                time.Time
	seed                maphash.Seed
	addresses, sessions clientTable[*activityHistory]
	clean               clientTable[cleanSession]
	incomplete          map[*activityPolicy]time.Time
	preview             *activityTracker
	revision            uint64
}

func newActivityTracker(c *Config) *activityTracker {
	for i := range c.Routes {
		if c.Routes[i].activity != nil {
			return makeActivityTracker(c.MaxTrackedClients)
		}
	}
	return nil
}

func makeActivityTracker(maxClients int) *activityTracker {
	return &activityTracker{seed: maphash.MakeSeed(),
		addresses:  newClientTable[*activityHistory](maxClients),
		sessions:   newClientTable[*activityHistory](maxClients),
		clean:      newClientTable[cleanSession](maxClients),
		incomplete: make(map[*activityPolicy]time.Time)}
}

// Sandbox evidence must not reject live traffic after the preview ends.
// Each guard owns its histories even when a reload retains the timeline.
func (d *activityTracker) forTrial(t *sandboxTrial) *activityTracker {
	if t == nil || t.timeline == nil {
		return d
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.revision < d.revision {
		return nil
	}
	if d.preview == nil || d.revision != t.revision {
		d.preview = makeActivityTracker(d.addresses.max)
		d.revision = t.revision
	}
	return d.preview
}

// Both scopes are checked before consuming a paced slot. A request refused
// for one visitor cannot consume another visitor's shared slot.
type activityAttempt struct {
	tracker *activityTracker
	accessAttempt
	ipPaced, sessionPaced bool
}

func (h *activityHistory) active(now time.Time) bool {
	return h != nil && h.expires.After(now)
}

func (h *activityHistory) wait(now time.Time, countRetry bool) time.Time {
	if !h.active(now) {
		return time.Time{}
	}
	if h.until.After(now) {
		return h.until
	}
	if h.next.After(now) {
		if countRetry {
			h.early++
			if h.early >= 3 {
				h.block(now)
				return h.until
			}
		}
		return h.next
	}
	return time.Time{}
}

func (h *activityHistory) block(now time.Time) {
	end := now.Add(activityCooldown)
	// Keep the last failure's expiry for clean-session eligibility. It
	// must never extend the actual refusal deadline.
	if end.After(h.expires) {
		h.expires = end
	}
	*h = activityHistory{until: end, expires: h.expires}
}

func (h *activityHistory) take(now time.Time) bool {
	if !h.active(now) || h.next.IsZero() {
		return false
	}
	h.next = now.Add(activityInterval)
	return true
}

func (d *activityTracker) admit(a *activityAttempt, now time.Time) (string, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	ip, session := d.addresses.rows[a.address], d.sessions.rows[a.session]
	if a.session != "" {
		if prior := d.clean.rows[a.session]; prior.address == a.address && prior.expires.After(now) {
			ip = nil
		}
	}
	// Respect the longer deadline, but never escalate the shared limit
	// for a retry already refused by the narrower session limit.
	deadline := session.wait(now, true)
	if other := ip.wait(now, deadline.IsZero()); other.After(deadline) {
		deadline = other
	}
	if !deadline.IsZero() {
		reason := "route_activity_pacing"
		if ip != nil && ip.until.After(now) || session != nil && session.until.After(now) {
			reason = "route_activity_cooldown"
		}
		return reason, int((deadline.Sub(now) + time.Second - 1) / time.Second)
	}
	a.ipPaced, a.sessionPaced = ip.take(now), session.take(now)
	return "", 0
}

func (g *requestGuard) admitActivity(w http.ResponseWriter, route *Route, access accessAttempt, visitor string, trial *sandboxTrial) bool {
	if trial != nil && trial.reason != "" {
		return true
	}
	d := g.activity.forTrial(trial)
	if d == nil {
		return true
	}
	// Reuse the verified visitor without enabling issuance for a new route.
	if visitor != "" && access.session == "" {
		access.session = g.access.key(route.ID, visitor)
	}
	a := activityAttempt{tracker: d, accessAttempt: access}
	reason, retry := d.admit(&a, g.now())
	if retry == 0 {
		g.attempt = a
		return true
	}
	if !route.activity.enforce {
		g.record(reason, false, route)
		return true
	}
	if trial.wouldBlock(reason) {
		return true
	}
	g.refuse(w, http.StatusTooManyRequests, reason, retry, route)
	return false
}

func (g *requestGuard) recordActivity(route *Route, path string, status int, trial *sandboxTrial) {
	a := g.attempt
	d := a.tracker
	if d == nil || trial != nil && trial.reason != "" {
		return
	}
	switch status {
	case 401, 403, 404, 405:
		digest := maphash.String(d.seed, pathKey(path))
		matched, full := d.failure(a, route.activity, digest, status == 401 || status == 403, g.now())
		if matched {
			g.signalRoute("route_activity", route)
		}
		if full {
			g.signalRoute("route_activity_table_full", route)
		}
	default:
		if status >= 200 && status < 300 && (a.session != "" || a.ipPaced) && d.success(a, route.activity, g.now()) {
			g.signalRoute("route_activity_table_full", route)
		}
	}
}

func (d *activityTracker) success(a activityAttempt, p *activityPolicy, now time.Time) (full bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	ip, session := d.addresses.rows[a.address], d.sessions.rows[a.session]
	// A timely successful request ends pacing, never a cooldown. Retain
	// recent failures so that a single success cannot buy clean status.
	if a.ipPaced && ip.active(now) && ip.until.IsZero() {
		ip.next, ip.early = time.Time{}, 0
	}
	if a.sessionPaced && session.active(now) && session.until.IsZero() {
		session.next, session.early = time.Time{}, 0
	}
	if a.session == "" || session.active(now) || d.incomplete[p].After(now) ||
		ip.active(now) && (!ip.next.IsZero() || ip.until.After(now)) {
		return false
	}
	if _, ok := d.clean.rows[a.session]; !ok && !d.clean.makeRoom(func(v cleanSession) bool { return !v.expires.After(now) }) {
		return true
	}
	d.clean.set(a.session, cleanSession{address: a.address, expires: now.Add(activityWindow)})
	return false
}

func (d *activityTracker) failure(a activityAttempt, p *activityPolicy, digest uint64, denied bool, now time.Time) (matched, full bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	event := activityPath{digest: digest, at: now, denied: denied}
	add := func(table *clientTable[*activityHistory], key string, n int, paced bool) bool {
		h := table.rows[key]
		if h == nil {
			if !table.makeRoom(func(old *activityHistory) bool { return !old.active(now) }) {
				return false
			}
			h = &activityHistory{}
			table.set(key, h)
		}
		if h.add(event, n, paced) {
			matched = true
		}
		return true
	}
	full = !add(&d.addresses, a.address, p.ip, a.ipPaced)
	if a.session != "" {
		if _, ok := d.clean.rows[a.session]; ok {
			d.clean.set(a.session, cleanSession{})
		}
		if !add(&d.sessions, a.session, p.session, a.sessionPaced) {
			// We cannot establish which new session was responsible.
			d.incomplete[p] = now.Add(activityWindow)
			full = true
		}
	}
	return matched, full
}

// Window entries are ordered by last occurrence. A duplicate refreshes its
// timestamp but never advances the escalation. Cap storage even for a long
// sequence of just one kind, which the independent controls handle.
func (h *activityHistory) add(event activityPath, threshold int, paced bool) bool {
	now := event.at
	if h.until.After(now) {
		h.expires = now.Add(activityWindow)
		return false
	}
	if !h.active(now) || !h.until.IsZero() {
		*h = activityHistory{}
	}
	cutoff := now.Add(-activityWindow)
	var duplicate bool
	h.paths = slices.DeleteFunc(h.paths, func(old activityPath) bool {
		if !old.at.After(cutoff) {
			return true
		}
		if old.digest == event.digest {
			duplicate = true
			return true
		}
		return false
	})
	// One new distinct outcome must confirm the first mixed signal. If the
	// earlier sample has expired, start a new observation instead.
	if len(h.paths) < threshold && !duplicate {
		h.watching = false
	}
	if len(h.paths) == 64 {
		h.paths = slices.Delete(h.paths, 0, 1)
	}
	h.paths = append(h.paths, event)
	h.expires = now.Add(activityWindow)
	mixed := slices.ContainsFunc(h.paths, func(old activityPath) bool { return old.denied != event.denied })
	if len(h.paths) < threshold || !mixed {
		h.watching = false
		h.next, h.early = time.Time{}, 0
		return false
	}
	if duplicate {
		return false
	}
	if paced && !h.next.IsZero() {
		h.block(now)
		return false
	}
	if !h.next.IsZero() {
		return false
	}
	if h.watching {
		h.next = now.Add(activityInterval)
		return false
	}
	h.watching = true
	return true
}
