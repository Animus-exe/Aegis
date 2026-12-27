package aegis

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"aegis/honey"
	"aegis/honey/decoys"
)

// Reservations return the ordinary local 404 unless the operator explicitly
// mounts synthetic responses. A hit alone cannot establish client identity.
type AgentCanaryPolicy struct {
	Decoys          *DecoyPolicy `json:"decoys,omitempty"`
	Paths           []string     `json:"paths,omitempty"`
	Directories     []string     `json:"directories,omitempty"`
	CooldownSeconds int          `json:"cooldownSeconds,omitempty"`
	matcher         honey.Matcher
}

func (p *AgentCanaryPolicy) UnmarshalJSON(data []byte) error {
	*p = AgentCanaryPolicy{}
	if _, err := decodeObject(data, p); err != nil {
		return err
	}
	if p.CooldownSeconds < 0 || p.CooldownSeconds > 300 || (p.CooldownSeconds == 0 && p.Decoys == nil && len(p.Paths)+len(p.Directories) == 0) {
		return errors.New("agentCanary requires reserved paths, directories, decoys or a session cooldown of 1 to 300 seconds")
	}
	return nil
}

func (c *Config) compileAgentCanary() error {
	p := c.AgentCanary
	if p == nil {
		return nil
	}
	if p.CooldownSeconds > 0 && !strings.HasPrefix(c.PublicOrigin, "https://") {
		return errors.New("agentCanary.cooldownSeconds requires HTTPS")
	}
	paths, directories := p.Paths, p.Directories
	if d := p.Decoys; d != nil {
		if d.Level == "guarded" && !c.canGuardDecoys() {
			return errors.New("guarded decoys require HTTPS and enforcement")
		}
		exact, dirs := decoys.Reservations(d.Prefix, d.ServeRobots)
		paths = slices.Concat(paths, exact)
		directories = slices.Concat(directories, dirs)
	}
	matcher, err := honey.Compile(paths, directories, c.canaryKey)
	if err != nil {
		return err
	}
	// Checking a directory root alone misses routes and denied prefixes
	// nested beneath it. Check both directions before taking any traffic.
	for _, denied := range c.denied {
		if matcher.Match(denied) == honey.DirectoryHit {
			return errors.New("agentCanary directory cannot contain a denied prefix")
		}
	}
	for i := range c.Routes {
		if matcher.Match(c.Routes[i].key) == honey.DirectoryHit {
			return errors.New("agentCanary directory cannot contain a configured route")
		}
	}
	p.matcher = matcher
	return nil
}

func (c *Config) canaryKey(raw string) (string, error) {
	path, target, err := canonicalTarget(raw)
	if err != nil || path != target || strings.HasSuffix(path, "/") || len(path) > 256 {
		return "", errors.New("agentCanary reservations must be non-root paths up to 256 bytes without queries or trailing slashes")
	}
	if c.isDenied(path) {
		return "", errors.New("agentCanary cannot reserve denied paths")
	}
	key := pathKey(path)
	if r := c.matchRoute(path); r != nil && (r.Access == "private" || r.key == key || r.Contract != nil && r.Contract.Segments != nil) {
		return "", errors.New("agentCanary cannot shadow a private route, route root or contracted path")
	}
	return key, nil
}

type agentSessions struct {
	mu     sync.Mutex
	limits clientTable[honey.Cooldown]
}

func newAgentSessions(maxClients int) *agentSessions {
	return &agentSessions{limits: newClientTable[honey.Cooldown](maxClients)}
}

func (a *agentSessions) retryAfter(id string, now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.limits.rows[id].RetryAfter(now)
}

// Only the nonce from a signed visitor cookie can identify a session.
func (a *agentSessions) record(id string, now time.Time, hold time.Duration, decoy, artex bool) (signal string, paired bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	limit, exists := a.limits.rows[id]
	if !exists && !a.limits.makeRoom(func(l honey.Cooldown) bool { return l.RetryAfter(now) == 0 }) {
		return "agent_table_full", false
	}
	started, paired := limit.Record(now, hold, decoy, artex)
	a.limits.set(id, limit)
	if started {
		signal = "agent_session_limited"
	}
	return signal, paired
}

// Reserve canaries even in observation mode, just like unlisted paths.
// Only enforce-mode public traffic can start or receive a session limit.
func (g *requestGuard) agentControl(w http.ResponseWriter, r *http.Request, client, path string, artexBlocked bool, route *Route, rt *decoyRuntime, family string, trial *sandboxTrial) bool {
	p := rt.policy
	if p == nil {
		return false
	}
	var key, kind, code string
	if p.Decoys != nil || len(p.Paths)+len(p.Directories) != 0 {
		key = pathKey(path)
		code = p.matcher.Match(key)
		if d := p.Decoys; d != nil && code != "" {
			kind = decoys.Lookup(d.key, key, d.ServeRobots)
			if !rt.settings.Enabled && (kind != "" || d.key != "/" && covers(d.key, key)) {
				g.refuse(w, http.StatusNotFound, "route_not_found", 0, route)
				return true
			}
			if kind != "" {
				code = kind
			}
		}
	}
	hit := code != "" && kind != decoys.Robots
	if hit {
		g.signalRoute(code, route)
	}
	if g.agentSessions != nil && rt.hold > 0 {
		now := g.now()
		id := g.visitors.read(r.Header, now)
		if hit || artexBlocked {
			if honey.Eligible(r.Header, g.config.PublicOrigin) {
				if id == "" {
					id = g.visitors.issue(w.Header(), now)
				}
				signal, paired := g.agentSessions.record(id, now, time.Duration(rt.hold)*time.Second, hit, artexBlocked)
				g.signalRoute(signal, route)
				if paired {
					g.signalRoute("artex_canary_match", route)
				}
			}
		} else if id != "" {
			if retry := g.agentSessions.retryAfter(id, now); retry > 0 && !trial.wouldBlock("agent_cooldown") {
				g.refuse(w, http.StatusTooManyRequests, "agent_cooldown", retry, route)
				return true
			}
		}
	}
	if code == "" {
		return false
	}
	status, outcome, stage := http.StatusNotFound, "", 0
	if kind != "" && rt.server != nil {
		status, outcome, stage = g.serveDecoy(w, r, client, key, kind, route, rt.server)
	} else {
		g.refuse(w, http.StatusNotFound, "route_not_found", 0, route)
	}
	if hit && g.decoys.analytics != nil {
		g.decoys.analytics.record(g.now(), code, decoyFamily(family, r.Header), r.Method, status, outcome, stage)
	}
	return true
}
