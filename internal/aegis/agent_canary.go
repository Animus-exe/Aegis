package aegis

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Paths are operator-reserved exact routes. A hit is a local policy signal,
// never a verified tool identity. The proxy sends no content to an agent
// other than its ordinary refusal and never requests a task description.
type AgentCanaryPolicy struct {
	Paths           []string `json:"paths,omitempty"`
	CooldownSeconds int      `json:"cooldownSeconds,omitempty"`
	keys            map[string]bool
}

func (p *AgentCanaryPolicy) UnmarshalJSON(data []byte) error {
	*p = AgentCanaryPolicy{}
	if _, err := decodeObject(data, p); err != nil {
		return err
	}
	if p.CooldownSeconds < 0 || p.CooldownSeconds > 300 || (p.CooldownSeconds == 0 && len(p.Paths) == 0) {
		return errors.New("agentCanary requires reserved paths or a session cooldown of 1 to 300 seconds")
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
	if len(p.Paths) > 32 {
		return errors.New("agentCanary allows at most 32 reserved paths")
	}
	p.keys = make(map[string]bool, len(p.Paths))
	for _, raw := range p.Paths {
		path, target, err := canonicalTarget(raw)
		if err != nil || path != target || strings.HasSuffix(path, "/") || len(path) > 256 {
			return errors.New("agentCanary paths must be non-root paths up to 256 bytes without queries or trailing slashes")
		}
		key := pathKey(path)
		if p.keys[key] || c.isDenied(path) {
			return errors.New("agentCanary paths must be distinct and outside denied prefixes")
		}
		if r := c.matchRoute(path); r != nil && (r.Access == "private" || r.key == key || r.Contract != nil && r.Contract.Segments != nil) {
			return errors.New("agentCanary cannot shadow a private route, route root or contracted path")
		}
		p.keys[key] = true
	}
	return nil
}

type agentSessions struct {
	mu     sync.Mutex
	limits clientTable[agentLimit]
}

type agentLimit struct {
	until        time.Time
	decoy, artex bool
}

// Remember only a signed random visitor nonce. Repeated hits do not extend
// an active timeout. Never substitute an IP address when identity is absent.
func (a *agentSessions) apply(id string, now time.Time, hold time.Duration, decoy, artex bool) (retry int, signal string, paired bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	limit, exists := a.limits.rows[id]
	if !now.Before(limit.until) {
		if hold == 0 {
			return 0, "", false
		}
		if !exists && !a.limits.makeRoom(func(l agentLimit) bool { return !now.Before(l.until) }) {
			return 0, "agent_table_full", false
		}
		limit = agentLimit{until: now.Add(hold)}
		signal = "agent_session_limited"
	}
	if decoy || artex {
		alreadyPaired := limit.decoy && limit.artex
		limit.decoy = limit.decoy || decoy
		limit.artex = limit.artex || artex
		paired = limit.decoy && limit.artex && !alreadyPaired
		a.limits.set(id, limit)
	}
	return int(math.Ceil(limit.until.Sub(now).Seconds())), signal, paired
}

// Reserve canaries even in observation mode, just like unlisted paths.
// Only enforce-mode public traffic can start or receive a session limit.
func (g *guard) agentControl(w http.ResponseWriter, r *http.Request, path string, artexBlocked bool, route *Route) bool {
	p := g.config.AgentCanary
	if p == nil {
		return false
	}
	hit := len(p.keys) > 0 && p.keys[pathKey(path)]
	if hit {
		g.signalRoute("agent_canary", route)
	}
	if g.agentSessions != nil {
		now := g.now()
		id := g.visitors.read(r.Header, now)
		if hit || artexBlocked {
			// Ignore browser cross-site navigations and speculative fetches
			// for session penalties. The triggering request still stops here.
			site := r.Header.Get("Sec-Fetch-Site")
			origin := r.Header.Get("Origin")
			if (site == "" || site == "none" || site == "same-origin") &&
				(origin == "" || origin == g.config.PublicOrigin) &&
				r.Header.Get("Purpose") == "" && r.Header.Get("Sec-Purpose") == "" {
				if id == "" {
					id = g.visitors.issue(w.Header(), now)
				}
				_, signal, paired := g.agentSessions.apply(id, now, time.Duration(p.CooldownSeconds)*time.Second, hit, artexBlocked)
				g.signalRoute(signal, route)
				if paired {
					g.signalRoute("artex_canary_match", route)
				}
			}
		} else if id != "" {
			if retry, _, _ := g.agentSessions.apply(id, now, 0, false, false); retry > 0 {
				g.refuse(w, http.StatusTooManyRequests, "agent_cooldown", retry, route)
				return true
			}
		}
	}
	if hit {
		g.refuse(w, http.StatusNotFound, "route_not_found", 0, route)
		return true
	}
	return false
}
