package aegis

import (
	"encoding/binary"
	"errors"
	"hash/maphash"
	"net/http"
	"sync"
	"time"
)

// A group can temporarily limit a client after repeated violations of
// different kinds. A single broken field in a legitimate client should
// not, by itself, create a cooldown.
type ViolationPolicy struct {
	Action          string `json:"action"`
	Threshold       int    `json:"threshold"`
	WindowSeconds   int    `json:"windowSeconds"`
	CooldownSeconds int    `json:"cooldownSeconds"`
}

func (v *ViolationPolicy) UnmarshalJSON(data []byte) error {
	*v = ViolationPolicy{Action: "observe", Threshold: 6, WindowSeconds: 60, CooldownSeconds: 45}
	if _, err := decodeObject(data, v); err != nil {
		return err
	}
	switch {
	case v.Action != "observe" && v.Action != "throttle":
		return errors.New("violations action must be observe or throttle")
	case v.Threshold < 2 || v.Threshold > 100:
		return errors.New("violations threshold must be 2 to 100")
	case v.WindowSeconds < 1 || v.WindowSeconds > 3600 || v.CooldownSeconds < 1 || v.CooldownSeconds > 600:
		return errors.New("violations windowSeconds must be 1 to 3600 and cooldownSeconds 1 to 600")
	}
	return nil
}

type violationWindow struct {
	first          string // fixed category only
	mixed          bool
	count          int
	expires, until time.Time
}

type violationTracker struct {
	mu       sync.Mutex
	last     time.Time
	seed     maphash.Seed
	policies map[string]*ViolationPolicy
	rows     clientTable[violationWindow]
}

func newViolationTracker(c *Config) *violationTracker {
	var v *violationTracker
	for _, group := range c.BudgetGroups {
		if group.Violations == nil {
			continue
		}
		if v == nil {
			v = &violationTracker{seed: maphash.MakeSeed(), policies: make(map[string]*ViolationPolicy), rows: newClientTable[violationWindow](c.MaxTrackedClients)}
		}
		v.policies[group.ID] = group.Violations
	}
	return v
}

func (v *violationTracker) key(group, client string) string {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], maphash.String(v.seed, group+"\x00"+client))
	return string(buf[:])
}

func (v *violationTracker) add(p *ViolationPolicy, key, kind string, now time.Time) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	now = advanceClock(&v.last, now)
	row, ok := v.rows.rows[key]
	if !ok && !v.rows.makeRoom(func(other violationWindow) bool { return !other.expires.After(now) }) {
		return "violation_table_full"
	}
	if row.until.After(now) {
		return ""
	}
	if !row.expires.After(now) {
		row = violationWindow{first: kind, expires: now.Add(time.Duration(p.WindowSeconds) * time.Second)}
	}
	row.count = min(row.count+1, p.Threshold)
	row.mixed = row.mixed || row.first != kind
	if row.mixed && row.count >= p.Threshold {
		end := now.Add(time.Duration(p.CooldownSeconds) * time.Second)
		v.rows.set(key, violationWindow{expires: end, until: end})
		return "mixed_violations"
	}
	v.rows.set(key, row)
	return ""
}

func (g *requestGuard) violation(client string, route *Route, kind string) {
	v := g.violations
	if v == nil || route == nil {
		return
	}
	if p := v.policies[route.BudgetGroup]; p != nil {
		if kind == "contract_media" {
			kind = "contract_body"
		}
		g.signalRoute(v.add(p, v.key(route.BudgetGroup, client), kind, g.now()), route)
	}
}

func (g *requestGuard) groupCooldown(w http.ResponseWriter, client string, route *Route, trial *sandboxTrial) bool {
	v := g.violations
	if v == nil || route == nil {
		return false
	}
	p := v.policies[route.BudgetGroup]
	if p == nil {
		return false
	}
	key := v.key(route.BudgetGroup, client)
	v.mu.Lock()
	now := advanceClock(&v.last, g.now())
	until := v.rows.rows[key].until
	v.mu.Unlock()
	if !until.After(now) {
		return false
	}
	const reason = "route_group_cooldown"
	if p.Action == "throttle" && g.config.Mode == "enforce" {
		if trial.wouldBlock(reason) {
			return false
		}
		retry := int((until.Sub(now) + time.Second - 1) / time.Second)
		g.refuse(w, http.StatusTooManyRequests, reason, retry, route)
		return true
	}
	g.record(reason, false, route)
	return false
}
