package aegis

import "time"

type protectionStatus struct {
	Level              string `json:"level"`
	ChallengeAvailable bool   `json:"challengeAvailable"`
	ChallengesEnabled  bool   `json:"challengesEnabled"`
}

func (p *ScrapePolicy) hasChallenge() bool {
	return p != nil && (p.BurstChallenge || p.AIChallenge)
}

func (c *Config) challengeAvailable() bool {
	if c.Mode == "monitor" || c.ProtectionLevel != "strong" {
		return false
	}
	for _, r := range c.Routes {
		if r.Scraping.hasChallenge() {
			return true
		}
	}
	return false
}

func (d *scrapeDetector) challengesEnabled() bool {
	return d != nil && d.challengeGeneration.Load()%2 == 1
}

func (g *guard) protection() protectionStatus {
	return protectionStatus{Level: g.config.ProtectionLevel, ChallengeAvailable: g.config.challengeAvailable(), ChallengesEnabled: g.scraping.challengesEnabled()}
}

// The local console and opt-in shared controls apply the same change. Odd generations
// enable checks. Changing generations retires every old ticket and pending
// recommendation without scanning histories or replacing rate budgets.
func (g *guard) setChallenges(enable bool) bool {
	d := g.scraping
	if !g.config.challengeAvailable() || d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.challengesEnabled() != enable {
		d.challengeGeneration.Add(1)
		if enable {
			g.signalRoute("challenges_enabled", nil)
		} else {
			g.signalRoute("challenges_disabled", nil)
		}
	}
	return true
}

// Called with d.mu held. Standalone pauses are separate from confirmation.
func (d *scrapeDetector) beginBurst(p *ScrapePolicy, row *readHistory, sample []pageRead, q *readingProfile, now time.Time, primary time.Duration) {
	if row.pause != nil && row.pause.rearm.After(now) {
		return
	}
	if !p.hasChallenge() {
		if p.BurstPause {
			row.pause = newBurstPause(sample, now, primary)
		}
		return
	}
	if !d.challengesEnabled() {
		return
	}
	b := newBurstPause(sample, now, primary)
	b.generation = d.challengeGeneration.Load()
	row.pause = b
	if p.BurstChallenge {
		b.armChallenge(now, row.expires)
	} else {
		b.review = &challengeReview{generation: b.generation, current: &d.challengeGeneration}
		q.review = b.review
	}
}
