package aegis

import (
	"crypto/sha256"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// clientTable keeps a rotating cursor so a new identity can never trigger a
// scan of the entire client population. Each table has its own capacity.
type clientTable[T any] struct {
	rows map[string]T
	keys []string
	next int
	max  int
}

func newClientTable[T any](max int) clientTable[T] {
	return clientTable[T]{rows: make(map[string]T), max: max}
}

func (t *clientTable[T]) makeRoom(expired func(T) bool) bool {
	if len(t.keys) < t.max {
		return true
	}
	for range min(64, len(t.keys)) {
		i := t.next
		t.next = (i + 1) % len(t.keys)
		key := t.keys[i]
		if expired(t.rows[key]) {
			delete(t.rows, key)
			last := len(t.keys) - 1
			t.keys[i] = t.keys[last]
			t.keys = t.keys[:last]
			return true
		}
	}
	return false
}

func (t *clientTable[T]) set(key string, value T) {
	if _, ok := t.rows[key]; !ok {
		t.keys = append(t.keys, key)
	}
	t.rows[key] = value
}

type credit struct {
	tokens float64
	at     time.Time
}

type budget struct {
	rate   Rate
	reason string
	shared bool
	table  clientTable[credit]
}

// Routes may draw different amounts from the same group budget. Bind the
// cost to each route while keeping a single token balance per budget.
type budgetCharge struct {
	*budget
	cost float64
}

func (b *budget) available(c credit, now time.Time) float64 {
	return min(b.rate.Capacity, c.tokens+now.Sub(c.at).Seconds()*b.rate.RefillPerSecond)
}

// Prepare a debit without committing it. A different bucket can still refuse
// the request. Only fully replenished rows can be reclaimed.
func (b budgetCharge) check(key string, now time.Time) (remaining float64, retry int) {
	tokens := b.rate.Capacity
	if c, ok := b.table.rows[key]; ok {
		tokens = b.available(c, now)
	} else if !b.table.makeRoom(func(c credit) bool {
		return b.available(c, now) >= b.rate.Capacity
	}) {
		return 0, 1
	}
	if tokens < b.cost {
		return 0, max(1, int(math.Ceil((b.cost-tokens)/b.rate.RefillPerSecond)))
	}
	return tokens - b.cost, 0
}

// Rate limits control how often requests start. Group capacity bounds work
// in flight across member routes, even if a request outlives several refills.
type groupLimits struct {
	budgets []*budget
	active  int
	max     int
}

type routeLimits struct {
	budgets []budgetCharge
	group   *groupLimits
	active  int
	max     int
	release func()
}

func (s *routeLimits) addBudget(b *budget, cost int) {
	s.budgets = append(s.budgets, budgetCharge{b, float64(cost)})
}

type probeWindow struct {
	paths        [][sha256.Size]byte
	expires      time.Time
	blockedUntil time.Time
}

// Identities are fixed at admission. Signed visitors still contribute to the
// ordinary address history. Their own history is scoped to one public route.
type probeAttempt struct {
	shield           *decoyShield
	address, session string
	threshold        int
}

func probeFor(client, visitor string, route *Route) probeAttempt {
	a := probeAttempt{address: probeKey(client, route)}
	if route != nil && route.ProbeSessionDistinctPaths > 0 {
		a.threshold = route.ProbeSessionDistinctPaths
		if visitor != "" {
			key := sha256.Sum256([]byte(route.ID + "\x00" + visitor))
			a.session = string(key[:])
		}
	}
	return a
}

type admissionCapacity struct {
	mu     sync.Mutex
	active int
}

type limits struct {
	*admissionCapacity
	last    time.Time
	enforce bool
	max     int
	site    *routeLimits
	routes  map[string]*routeLimits

	probeMu       sync.Mutex
	probeLast     time.Time
	policy        ProbePolicy
	probes        clientTable[probeWindow]
	probeSessions clientTable[probeWindow]
}

func newLimits(c *Config) *limits {
	l := &limits{
		admissionCapacity: &admissionCapacity{},
		enforce:           c.Mode == "enforce",
		max:               c.MaxConcurrent,
		routes:            make(map[string]*routeLimits),
		policy:            c.Probing,
		probes:            newClientTable[probeWindow](c.MaxTrackedClients),
	}
	newBudget := func(rate Rate, reason string, shared bool) *budget {
		size := c.MaxTrackedClients
		if shared {
			size = 1
		}
		return &budget{rate, reason, shared, newClientTable[credit](size)}
	}
	// Bind once per route. Each admitted request defers this callback once.
	newState := func(maxConcurrent int) *routeLimits {
		state := &routeLimits{max: maxConcurrent}
		state.release = func() {
			l.mu.Lock()
			l.active--
			state.active--
			if state.group != nil {
				state.group.active--
			}
			l.mu.Unlock()
		}
		return state
	}
	l.site = newState(0)
	l.site.addBudget(newBudget(c.ClientRate, "client_rate", false), 1)
	l.site.addBudget(newBudget(c.SiteRate, "site_rate", true), 1)
	groups := make(map[string]*groupLimits, len(c.BudgetGroups))
	for _, g := range c.BudgetGroups {
		group := &groupLimits{max: g.MaxConcurrent}
		if g.ClientRate != nil {
			group.budgets = append(group.budgets, newBudget(*g.ClientRate, "route_group_client_rate", false))
		}
		if g.AggregateRate != nil {
			group.budgets = append(group.budgets, newBudget(*g.AggregateRate, "route_group_aggregate_rate", true))
		}
		groups[g.ID] = group
	}
	for _, r := range c.Routes {
		if r.ProbeSessionDistinctPaths > 0 && l.probeSessions.rows == nil {
			l.probeSessions = newClientTable[probeWindow](c.MaxTrackedClients)
		}
		state := newState(r.MaxConcurrent)
		if r.ClientRate != nil {
			state.addBudget(newBudget(*r.ClientRate, "route_client_rate", false), r.Cost)
		}
		if r.SustainedRate != nil {
			state.addBudget(newBudget(*r.SustainedRate, "route_sustained_rate", false), r.Cost)
		}
		if r.AggregateRate != nil {
			state.addBudget(newBudget(*r.AggregateRate, "route_aggregate_rate", true), r.Cost)
		}
		if group := groups[r.BudgetGroup]; group != nil {
			for _, b := range group.budgets {
				state.addBudget(b, r.Cost)
			}
			if group.max > 0 {
				state.group = group
			}
		}
		state.budgets = append(state.budgets, l.site.budgets...)
		l.routes[r.ID] = state
	}
	return l
}

// Goroutines can arrive at the lock in a different order than they read the
// clock. Reordering must not refill buckets twice or revive a cooldown.
func advanceClock(last *time.Time, now time.Time) time.Time {
	if now.After(*last) {
		*last = now
	}
	return *last
}

func (l *limits) charge(state *routeLimits, client string, now time.Time) (string, int) {
	var debits [7]struct { // Up to three route, two group and two global budgets.
		key       string
		remaining float64
	}
	for i, b := range state.budgets {
		key := client
		if b.shared {
			key = ""
		}
		remaining, retry := b.check(key, now)
		if retry > 0 {
			return b.reason, retry
		}
		debits[i].key, debits[i].remaining = key, remaining
	}
	if l.active < l.max {
		for i, b := range state.budgets {
			b.table.set(debits[i].key, credit{debits[i].remaining, now})
		}
	}
	return "", 0
}

// Admission, debits and reservations are one transaction. A nil release means
// rejection. Observe mode returns the shadow decision alongside a reservation
// unless the hard site capacity is exhausted.
func (l *limits) acquire(client string, route *Route, now time.Time, denied bool) (release func(), reason string, retryAfter int) {
	return l.acquireTrial(client, route, now, denied, nil)
}

// Hard concurrency ceilings and protected paths always apply. A request
// already matched by an earlier rule would never have spent rate credits.
func (l *limits) acquireTrial(client string, route *Route, now time.Time, denied bool, trial *sandboxTrial) (release func(), reason string, retryAfter int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now = advanceClock(&l.last, now)
	state := l.site
	if route != nil {
		state = l.routes[route.ID]
	}
	switch {
	case denied:
		reason = "protected_path"
	case state.max > 0 && state.active >= state.max:
		reason, retryAfter = "route_capacity", 1
	case state.group != nil && state.group.active >= state.group.max:
		reason, retryAfter = "route_group_capacity", 1
	case trial == nil || trial.reason == "":
		reason, retryAfter = l.charge(state, client, now)
		if reason != "" && trial.wouldBlock(reason) {
			reason, retryAfter = "", 0
		}
	}
	if reason != "" && route != nil && route.MonitorOnly && trial.wouldBlock(reason) {
		reason, retryAfter = "", 0
	}
	if l.enforce && reason != "" && (route == nil || !route.MonitorOnly) {
		return nil, reason, retryAfter
	}
	if l.active >= l.max {
		return nil, "capacity", 1
	}
	l.active++
	state.active++
	if state.group != nil {
		state.group.active++
	}
	return state.release, reason, retryAfter
}

// Update both histories under one lock. A full visitor table must never
// consume an address slot or prevent a real miss counting at that address.
func (l *limits) recordMisses(a probeAttempt, path string, now time.Time) (address, session string) {
	path, _, _ = strings.Cut(path, "?")
	digest := sha256.Sum256([]byte(path))
	l.probeMu.Lock()
	defer l.probeMu.Unlock()
	now = advanceClock(&l.probeLast, now)
	address = l.addMiss(&l.probes, a.address, digest, l.policy.DistinctPaths, now)
	if a.session != "" {
		session = l.addMiss(&l.probeSessions, a.session, digest, a.threshold, now)
	}
	return address, session
}

// Retain just digests of distinct paths until the first signal, then keep
// the deadlines alone. Caller holds probeMu.
func (l *limits) addMiss(table *clientTable[probeWindow], key string, digest [sha256.Size]byte, threshold int, now time.Time) string {
	row, found := table.rows[key]
	if !found || !now.Before(row.expires) {
		if !found && !table.makeRoom(func(w probeWindow) bool { return !now.Before(w.expires) }) {
			return "probing_table_full"
		}
		table.set(key, probeWindow{
			paths:   [][sha256.Size]byte{digest},
			expires: now.Add(time.Duration(l.policy.WindowSeconds) * time.Second),
		})
		return ""
	}
	if row.paths == nil || slices.Contains(row.paths, digest) {
		return ""
	}
	row.paths = append(row.paths, digest)
	if len(row.paths) < threshold {
		table.set(key, row)
		return ""
	}
	row.paths = nil
	if l.policy.Action == "throttle" {
		row.blockedUntil = now.Add(time.Duration(l.policy.CooldownSeconds) * time.Second)
		if row.blockedUntil.After(row.expires) {
			row.expires = row.blockedUntil
		}
	}
	table.set(key, row)
	return "reconnaissance_like"
}

func (l *limits) probeRetry(client string, a probeAttempt, now time.Time) int {
	l.probeMu.Lock()
	defer l.probeMu.Unlock()
	now = advanceClock(&l.probeLast, now)
	until := l.probes.rows[client].blockedUntil
	if a.address != client {
		if local := l.probes.rows[a.address].blockedUntil; local.After(until) {
			until = local
		}
	}
	if a.session != "" {
		if signed := l.probeSessions.rows[a.session].blockedUntil; signed.After(until) {
			until = signed
		}
	}
	if !until.After(now) {
		return 0
	}
	return int(math.Ceil(until.Sub(now).Seconds()))
}
