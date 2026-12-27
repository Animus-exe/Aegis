package aegis

import (
	"encoding/binary"
	"errors"
	"hash/maphash"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Only denials from the application count here. Signed visitors always
// contribute to the address threshold, even when continuity is enabled.
type AccessProbePolicy struct {
	Action                string `json:"action"`
	DistinctPaths         int    `json:"distinctPaths"`
	SessionDistinctPaths  int    `json:"sessionDistinctPaths,omitempty"`
	PreserveCleanSessions bool   `json:"preserveCleanSessions,omitempty"`
	WindowSeconds         int    `json:"windowSeconds"`
	CooldownSeconds       int    `json:"cooldownSeconds"`
}

func (p *AccessProbePolicy) signed() bool {
	return p != nil && p.SessionDistinctPaths > 0
}

func defaultAccessProbing() AccessProbePolicy {
	return AccessProbePolicy{Action: "observe", DistinctPaths: 24, WindowSeconds: 90, CooldownSeconds: 15}
}

func (p *AccessProbePolicy) UnmarshalJSON(data []byte) error {
	*p = defaultAccessProbing()
	fields, err := decodeObject(data, p)
	if err != nil {
		return err
	}
	switch {
	case p.Action != "observe" && p.Action != "throttle":
		return errors.New("action must be observe or throttle")
	case p.DistinctPaths < 2 || p.DistinctPaths > 64:
		return errors.New("distinctPaths must be 2 to 64")
	case fields["sessionDistinctPaths"] && (p.SessionDistinctPaths < 2 || p.SessionDistinctPaths > p.DistinctPaths):
		return errors.New("sessionDistinctPaths must be 2 to distinctPaths")
	case p.PreserveCleanSessions && !p.signed():
		return errors.New("preserveCleanSessions requires sessionDistinctPaths")
	case p.WindowSeconds < 1 || p.WindowSeconds > 3600:
		return errors.New("windowSeconds must be 1 to 3600")
	case p.CooldownSeconds < 1 || p.CooldownSeconds > 600:
		return errors.New("cooldownSeconds must be 1 to 600")
	}
	return nil
}

type deniedPath struct {
	digest uint64
	at     time.Time
}

type accessHistory struct {
	paths       []deniedPath
	expires     time.Time // last denial + window, or end of cooldown when paths is empty
	deniedUntil time.Time // a short session cooldown may end while its denials still count at the address
}

// One recently successful address per route-scoped signed session. Both the
// table key and address are process-keyed digests. Regular browsing cannot
// consume slots reserved for denials.
type cleanSession struct {
	address string
	expires time.Time
}

type accessTracker struct {
	mu        sync.Mutex
	last      time.Time
	seed      maphash.Seed
	addresses clientTable[*accessHistory]
	sessions  clientTable[*accessHistory]
	clean     clientTable[cleanSession]
	// At most one deadline per configured policy. When a session denial
	// could not be recorded, wait for that window before new grants.
	incomplete map[*AccessProbePolicy]time.Time
}

func newAccessTracker(c *Config) *accessTracker {
	var d *accessTracker
	for _, route := range c.Routes {
		if route.AccessProbing == nil {
			continue
		}
		if d == nil {
			d = &accessTracker{seed: maphash.MakeSeed(), addresses: newClientTable[*accessHistory](c.MaxTrackedClients)}
		}
		if route.AccessProbing.signed() && d.sessions.rows == nil {
			d.sessions = newClientTable[*accessHistory](c.MaxTrackedClients)
		}
		if route.AccessProbing.PreserveCleanSessions {
			d.clean = newClientTable[cleanSession](c.MaxTrackedClients)
			d.incomplete = make(map[*AccessProbePolicy]time.Time)
			break
		}
	}
	return d
}

func (d *accessTracker) usesSessions() bool {
	return d != nil && d.sessions.rows != nil
}

// Preserve the identities admitted at the start of the request, even if the
// visitor cookie expires during an upload. Never retain raw addresses or URLs.
type accessAttempt struct {
	address, session string
}

func (d *accessTracker) key(route, subject string) string {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], maphash.String(d.seed, route+"\x00"+subject))
	return string(b[:])
}

func (h *accessHistory) retry(now time.Time) int {
	if h == nil || len(h.paths) != 0 || !h.expires.After(now) {
		return 0
	}
	return int((h.expires.Sub(now) + time.Second - 1) / time.Second)
}

func (d *accessTracker) retryAfter(a accessAttempt, now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	address := d.addresses.rows[a.address].retry(now)
	session := d.sessions.rows[a.session].retry(now)
	if address > 0 && a.session != "" {
		if prior := d.clean.rows[a.session]; prior.address == a.address && prior.expires.After(now) {
			return session
		}
	}
	return max(address, session)
}

// A returned, verified cookie and a successful response on this route must
// precede an address cooldown. Neither a new cookie nor a late 2xx can earn
// continuity during the restriction. This never relaxes any other policy.
func (d *accessTracker) success(a accessAttempt, p *AccessProbePolicy, now time.Time) {
	if !p.PreserveCleanSessions || a.session == "" || a.address == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	if d.addresses.rows[a.address].retry(now) > 0 || d.incomplete[p].After(now) {
		return
	}
	if h := d.sessions.rows[a.session]; h != nil && (h.expires.After(now) || h.deniedUntil.After(now)) {
		return
	}
	if _, ok := d.clean.rows[a.session]; !ok && !d.clean.makeRoom(func(old cleanSession) bool { return !old.expires.After(now) }) {
		return
	}
	d.clean.set(a.session, cleanSession{a.address, now.Add(time.Duration(p.WindowSeconds) * time.Second)})
}

func (g *requestGuard) admitAccess(w http.ResponseWriter, route *Route, client, visitor string, trial *sandboxTrial) (accessAttempt, bool) {
	if route == nil || route.AccessProbing == nil {
		return accessAttempt{}, true
	}
	a := accessAttempt{address: g.access.key(route.ID, client)}
	if route.AccessProbing.signed() && visitor != "" {
		a.session = g.access.key(route.ID, visitor)
	}
	if retry := g.access.retryAfter(a, g.now()); retry > 0 {
		if g.config.Mode == "enforce" && route.AccessProbing.Action == "throttle" {
			if !trial.wouldBlock("access_cooldown") {
				g.refuse(w, http.StatusTooManyRequests, "access_cooldown", retry, route)
				return a, false
			}
		} else {
			g.record("access_cooldown", false, route)
		}
		// Enforcement would not have reached the origin. Ignore this
		// response in both histories while preserving cookie handling.
		a.address = ""
	}
	return a, true
}

// Retain just the most recent timestamp per distinct path in the sliding
// window. Repeated denials at one endpoint can never reach the threshold.
// Hold the lock across both scopes, but report signals only after unlocking.
func (d *accessTracker) denied(a accessAttempt, p *AccessProbePolicy, path string, now time.Time) (triggered, full bool) {
	digest := maphash.String(d.seed, path)
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	window := time.Duration(p.WindowSeconds) * time.Second
	cutoff := now.Add(-window)
	add := func(table *clientTable[*accessHistory], key string, threshold int) {
		h := table.rows[key]
		if h == nil {
			if !table.makeRoom(func(old *accessHistory) bool { return !old.expires.After(now) && !old.deniedUntil.After(now) }) {
				full = true
				return
			}
			h = &accessHistory{}
			table.set(key, h)
		} else if h.retry(now) > 0 {
			return // Neither in-flight responses nor shadow retries extend a cooldown.
		}
		h.paths = slices.DeleteFunc(h.paths, func(item deniedPath) bool {
			return item.digest == digest || !item.at.After(cutoff)
		})
		if len(h.paths)+1 >= threshold {
			h.paths = nil
			h.expires = now.Add(time.Duration(p.CooldownSeconds) * time.Second)
			triggered = true
			return
		}
		h.paths = append(h.paths, deniedPath{digest, now})
		h.expires = now.Add(window)
	}
	add(&d.addresses, a.address, p.DistinctPaths)
	if a.session != "" {
		add(&d.sessions, a.session, p.SessionDistinctPaths)
		if p.PreserveCleanSessions {
			// Even one denial invalidates prior success, including during
			// an address cooldown or when the denial table is full.
			if _, ok := d.clean.rows[a.session]; ok {
				d.clean.set(a.session, cleanSession{})
			}
			if h := d.sessions.rows[a.session]; h != nil {
				h.deniedUntil = now.Add(window)
			} else {
				d.incomplete[p] = now.Add(window)
			}
		}
	}
	return triggered, full
}
