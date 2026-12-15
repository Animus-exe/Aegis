package aegis

import (
	"context"
	"encoding/json"
	"sync/atomic"
)

// A capability for exactly one local pause. The worker has no detector,
// visitor, request or form access. Only admission can issue a challenge.
type challengeReview struct {
	state      atomic.Uint32
	generation uint64
	current    *atomic.Uint64
}

func (r *challengeReview) retired() bool {
	return r != nil && r.current != nil && r.generation != r.current.Load()
}

const (
	reviewPending uint32 = iota
	reviewApproved
	reviewClosed
)

const readingReviewPrompt = `Decide if a rapid burst of public page reads merits an anonymous confirmation form instead of the ordinary two-second pause. The site allows anonymous reading. Consider only these anonymous numeric counters. No decision can identify a person, authorize access, impose a ban or exempt a reader from rate limits.
recentPages and uniquePages count HTML reads and distinct pages. spanMs and meanGapMs measure duration and spacing in milliseconds. gapVariationPct is relative variation. rapidGapsPct counts the percent of gaps at most 500ms. sessionHints approximates distinct client hints, not people. signedSession indicates anonymous cookie continuity. sustained marks longer reading. priorSuccesses counts earlier successes including the start of this burst. successes counts successes after the incident started. collection counts local reading signals.
Choose challenge for a continuing, highly regular sequence of many distinct pages at a pace far faster than reading, even though restored tabs can look identical. This only requests anonymous interaction. Choose watch for recovery, varied intervals, many repeated pages, mixed visitor hints or weak evidence. Do not infer intent. Score how appropriate the intervention is, not how certain you are that the visitor is automated.
Return only a JSON object with action ("watch" or "challenge") and confidence in that action (integer 0 to 100).`

func (p *aiProvider) reviewReading(ctx context.Context, e aiEvidence) (aiVerdict, error) {
	counts, err := json.Marshal(e)
	if err != nil {
		return aiVerdict{}, errAIUnavailable
	}
	body, err := p.complete(ctx, readingReviewPrompt, counts)
	if err != nil {
		return aiVerdict{}, err
	}
	return parseReviewChoice(body, "challenge")
}

func (m *aiMonitor) readingRecommendation(j aiJob, v aiVerdict) (string, string) {
	p := j.route.Scraping
	e := j.evidence
	// This separate decision can only replace an already pending local
	// pause. It cannot change the pacing/cooldown evidence requirements.
	switch {
	case v.Action == "watch":
		return "watch", "reading_watch"
	case v.Action != "challenge" || j.window.advisory || p == nil || !p.AIChallenge || !p.BurstPause ||
		e.Collection == 0 || e.Sustained != 0 || e.SessionHints != 1 || e.RapidGapsPct < 90 ||
		e.GapVariationPct > 10 || e.UniquePages < max(20, (p.DistinctPages+1)/2) ||
		e.UniquePages*100 < e.RecentPages*95 || e.UniquePages > e.RecentPages:
		return "unconfirmed", "insufficient_signals"
	case v.Confidence < m.cfg.Confidence:
		return "unconfirmed", "low_confidence"
	case !m.enforce || p.Action != "throttle":
		return "observed", "observe_only"
	case j.challenge.retired() || !j.challenge.state.CompareAndSwap(reviewPending, reviewApproved):
		return "expired", "burst_ended"
	}
	return "challenge", "challenge"
}
