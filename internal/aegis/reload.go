package aegis

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"
)

// A request pins one immutable policy until the response finishes. Only the
// short acquire operation runs under the swap lock. A slow upload must not
// hold up admission under the new policy.
type liveProxy struct {
	mu      sync.Mutex
	current *runningPolicy
	console sync.RWMutex
	dash    *dashboard
}

type runningPolicy struct {
	g                             *guard
	transferredHistory            bool
	requests                      sync.WaitGroup
	stopAI, stopRepo, stopTraffic func()
	stopHistory                   func() error
	stopNotifications             func(bool)
}

func (p *liveProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	active := p.current
	active.requests.Add(1)
	p.mu.Unlock()
	defer active.requests.Done()
	active.g.ServeHTTP(w, r)
}

func (p *liveProxy) dashboardHTTP(w http.ResponseWriter, r *http.Request) {
	p.console.RLock()
	defer p.console.RUnlock()
	p.dash.ServeHTTP(w, r)
}

func startPolicy(ctx context.Context, g *guard, d *dashboard) *runningPolicy {
	a := &runningPolicy{g: g}
	var repo *repositoryMonitor
	if d != nil {
		repo, a.stopRepo = startRepository(ctx, g.config.Dashboard.Repository, g.ai)
		if d.g != nil && d.g.dashboardDigest != g.dashboardDigest {
			d.auth.sessions = nil
		}
		d.g, d.repository = g, repo
	}
	if g.intelligence != nil {
		a.stopHistory = g.intelligence.start(repo)
	}
	a.stopAI = g.startAI(ctx)
	a.stopTraffic = g.startTraffic(ctx)
	if g.notifier != nil {
		a.stopNotifications = g.notifier.start(ctx, g, repo)
	}
	return a
}

func (a *runningPolicy) stopWorkers(shutdown bool) {
	if a.stopNotifications != nil {
		a.stopNotifications(shutdown)
	}
	a.stopTraffic()
	a.stopAI()
	if a.stopRepo != nil {
		a.stopRepo()
	}
}

func (a *runningPolicy) flush() error {
	g := a.g
	g.transport.CloseIdleConnections()
	err := g.sandbox.flush(g.now())
	if !a.transferredHistory {
		err = errors.Join(err, g.ipHistory.close())
	}
	if a.stopHistory != nil && a.stopHistory() != nil {
		err = errors.Join(err, errors.New("could not flush defensive history"))
	}
	return err
}

// Share the site ceiling and process totals across overlapping generations.
// Removed routes cannot be reintroduced by completions under the old policy.
func (g *guard) inheritRuntime(old *guard) {
	g.limits.admissionCapacity = old.limits.admissionCapacity
	old.mu.Lock()
	routes := g.m.RouteLimits
	for id := range routes {
		if prior, ok := old.m.RouteLimits[id]; ok {
			routes[id] = prior
		}
	}
	old.m.RouteLimits = routes
	g.processCounters = old.processCounters
	old.mu.Unlock()
	// Pick up unread records after the old reader exits. A credential or
	// visibility change always starts a fresh view with a new random seed.
	if g.traffic != nil && old.traffic != nil && g.dashboardDigest == old.dashboardDigest &&
		g.config.ipHistoryPath() == old.config.ipHistoryPath() &&
		len(g.traffic.entries) == len(old.traffic.entries) && g.traffic.retention == old.traffic.retention &&
		g.traffic.showIPs == old.traffic.showIPs && g.config.Intelligence.thresholds() == old.config.Intelligence.thresholds() {
		a, b := g.config.Dashboard.Traffic, old.config.Dashboard.Traffic
		if a == nil && b == nil || a != nil && b != nil && slices.Equal(a.Inputs, b.Inputs) {
			g.traffic = old.traffic
		}
	}
	if g.events != nil && old.events != nil {
		g.events = old.events
	}
	if g.sandbox != nil && old.sandbox != nil && g.sandbox.file == old.sandbox.file {
		g.sandbox = old.sandbox
	}
	if g.ai != nil && old.ai != nil {
		old.ai.mu.Lock()
		g.ai.day, g.ai.today, g.ai.recent = old.ai.day, old.ai.today, slices.Clone(old.ai.recent)
		old.ai.mu.Unlock()
	}
}

func (p *liveProxy) reload(ctx context.Context, c *Config) (<-chan error, error) {
	old := p.current
	prev := old.g.config
	if c.ListenPort != prev.ListenPort || c.PublicOrigin != prev.PublicOrigin || c.TimeoutMs != prev.TimeoutMs ||
		c.MaxConcurrent != prev.MaxConcurrent || (c.Dashboard != nil) != (prev.Dashboard != nil) ||
		c.Dashboard != nil && c.Dashboard.Port != prev.Dashboard.Port {
		return nil, errors.New("listener, public origin, timeout and site concurrency changes require a restart")
	}
	// Serialize dashboard file changes with credential and decoy loading.
	// The proxy continues to serve throughout validation.
	p.console.Lock()
	defer p.console.Unlock()
	g, err := newGuard(c)
	if err != nil {
		return nil, errors.New("check credentials and local state files")
	}
	if w := g.intelligence; w != nil {
		check, cancel := context.WithTimeout(ctx, 4*time.Second)
		err = w.transact(check, func(*defenseMemory, time.Time) (bool, error) { return false, nil })
		cancel()
		if err != nil {
			g.transport.CloseIdleConnections()
			return nil, errors.New("cannot validate defensive history")
		}
	}
	if ctx.Err() != nil {
		g.transport.CloseIdleConnections()
		return nil, ctx.Err()
	}

	if c.ipHistoryPath() == prev.ipHistoryPath() {
		g.ipHistory = old.g.ipHistory
		old.transferredHistory = true
	} else {
		g.ipHistory, err = c.openIPHistory(g.now())
		if err != nil {
			g.transport.CloseIdleConnections()
			return nil, err
		}
	}
	old.stopWorkers(false)
	g.inheritRuntime(old.g)
	next := startPolicy(ctx, g, p.dash)
	p.mu.Lock()
	p.current = next
	p.mu.Unlock()

	// One retiring generation at most. Its final batch includes requests
	// that were already in progress at the time of the swap.
	retired := make(chan error, 1)
	go func() {
		old.requests.Wait()
		retired <- old.flush()
	}()
	return retired, nil
}
