package honey

import (
	"math"
	"net/http"
	"time"
)

// Eligible excludes speculative fetches and explicit cross-origin requests
// from session penalties. The decoy still responds locally to these visits.
func Eligible(h http.Header, publicOrigin string) bool {
	if len(h.Values("Sec-Fetch-Site")) > 1 || len(h.Values("Origin")) > 1 ||
		len(h.Values("Purpose")) != 0 || len(h.Values("Sec-Purpose")) != 0 {
		return false
	}
	site, origin := h.Get("Sec-Fetch-Site"), h.Get("Origin")
	return (site == "" || site == "none" || site == "same-origin") &&
		(origin == "" || origin == publicOrigin)
}

// Cooldown stores only the deadline and which triggers occurred. Each
// instance belongs to one signed session and is updated under the guard lock.
type Cooldown struct {
	until        time.Time
	decoy, artex bool
}

// RetryAfter returns zero outside the window, otherwise whole seconds rounded up.
func (c Cooldown) RetryAfter(now time.Time) int {
	if !now.Before(c.until) {
		return 0
	}
	return int(math.Ceil(c.until.Sub(now).Seconds()))
}

// Record never extends an active window. Notify only on the first combination
// of a decoy hit and a blocked ARTEX indicator in this window.
func (c *Cooldown) Record(now time.Time, hold time.Duration, decoy, artex bool) (started, paired bool) {
	if hold <= 0 || (!decoy && !artex) {
		return false, false
	}
	if !now.Before(c.until) {
		*c = Cooldown{until: now.Add(hold)}
		started = true
	}
	alreadyPaired := c.decoy && c.artex
	c.decoy = c.decoy || decoy
	c.artex = c.artex || artex
	return started, c.decoy && c.artex && !alreadyPaired
}
