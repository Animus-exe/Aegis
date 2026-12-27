package aegis

import (
	"hash/maphash"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	burstWait  = 2 * time.Second
	burstLimit = 12 * time.Second
)

// Only an early, regular HTML sample on an opted-in route allocates state.
// Keep a small list of withheld page digests so another tab cannot push
// back a reader's retry. No client, URL, timer or credential is retained.
type burstPause struct {
	generation       uint64
	challenge        *readingChallenge
	review           *challengeReview
	section          uint64
	scoped           bool
	last, end, rearm time.Time
	pending          []pendingRead
	// Bound how long the forced gap can affect the reading detector.
	resumeAt, preserveUntil time.Time
}

type pendingRead struct {
	page uint64
	at   time.Time
}

// Use the same normalization as route matching. A key belongs to the
// existing per-route history and never leaves the process.
func (d *scrapeDetector) pauseSection(path string) uint64 {
	key := pathKey(path)
	return maphash.String(d.seed, key[:strings.LastIndexByte(key, '/')+1])
}

func newBurstPause(sample []pageRead, now time.Time, primary time.Duration) *burstPause {
	p := &burstPause{last: now, end: now.Add(burstLimit), rearm: now.Add(max(primary, burstLimit))}
	// When the burst spans directories there is no single section to
	// isolate. Retain the original route boundary in that case.
	p.section = sample[0].section
	for _, read := range sample[1:] {
		if read.section != p.section {
			return p
		}
	}
	p.scoped = true
	return p
}

// A quiet interval or a compliant same-page retry ends the pause. The
// absolute end never moves, even when an entire network shares a history.
func (d *scrapeDetector) pauseAdmission(a readAttempt, page uint64, now time.Time, target string) (pause, resumed bool, form challengeForm) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	row := d.table(a).rows[a.key]
	if row == nil || row.pause == nil || !row.expires.After(now) {
		return false, false, form
	}
	p := row.pause
	if p.generation != 0 && p.generation != d.challengeGeneration.Load() {
		row.pause = nil
		return false, false, form
	}
	if p.end.IsZero() || p.scoped && a.section != p.section {
		return false, false, form
	}
	if p.review != nil && p.review.state.Load() == reviewApproved && now.Before(p.end) && now.Sub(p.last) < burstWait {
		p.review = nil
		p.pending = nil
		p.armChallenge(now, row.expires)
	}
	if p.challenge != nil {
		return false, false, p.readingForm(row, a, page, target, now)
	}
	if !now.Before(p.end) || now.Sub(p.last) >= burstWait {
		resumed = len(p.pending) > 0 && now.Before(p.end)
		p.finish(a.at)
		return false, resumed, form
	}
	// A revisit doesn't add to collection and doesn't advance the timer.
	for _, read := range row.reads {
		if page == read.page {
			return false, false, form
		}
	}
	for _, entry := range p.pending {
		if entry.page == page {
			if now.Sub(entry.at) >= burstWait {
				p.finish(a.at)
				return false, true, form
			}
			// An early retry cannot invalidate the advertised retry time.
			return true, false, form
		}
	}
	if len(p.pending) < 64 {
		p.pending = append(p.pending, pendingRead{page: page, at: now})
	} else {
		// An untracked page must also be able to honor Retry-After.
		// At capacity, shorten the deadline rather than extending it.
		if due := now.Add(burstWait); due.Before(p.end) {
			p.end = due
		}
	}
	p.last = now
	return true, false, form
}

func (p *burstPause) finish(start time.Time) {
	if p.review != nil {
		p.review.state.Store(reviewClosed)
		p.review = nil
	}
	if len(p.pending) > 0 {
		p.resumeAt = start
		p.preserveUntil = p.end.Add(burstWait)
	}
	p.end, p.pending = time.Time{}, nil
}

func (g *requestGuard) pauseRead(w http.ResponseWriter, r *http.Request, route *Route, a readAttempt, path, target string, trial *sandboxTrial) bool {
	p := route.Scraping
	_, query, _ := strings.Cut(target, "?")
	page := g.scraping.pageID(p, path, query)
	pause, resumed, form := g.scraping.pauseAdmission(a, page, g.now(), target)
	if form.remaining > 0 {
		return g.challengeReading(w, r, route, form, target, trial)
	}
	if resumed {
		g.signalRoute("scraping_resumed", route)
	}
	if !pause {
		return false
	}
	if g.config.Mode != "enforce" || p.Action != "throttle" {
		g.record("scraping_pause", false, route)
		return false
	}
	if trial.wouldBlock("scraping_pause") {
		return false
	}
	// Only document requests receive a self-reloading page. Do not embed
	// the request URL, create a redirect endpoint or replay a request body.
	if r.ContentLength == 0 && acceptsPausePage(r) {
		g.record("scraping_pause", true, route)
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "private, no-store")
		h.Set("Retry-After", "2")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(pauseHTML))
	} else {
		g.refuse(w, http.StatusTooManyRequests, "scraping_pause", int(burstWait/time.Second), route)
	}
	return true
}

func acceptsPausePage(r *http.Request) bool {
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" && dest != "document" {
		return false
	}
	for _, value := range r.Header.Values("Accept") {
		for part := range strings.SplitSeq(value, ",") {
			if kind, params, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && kind == "text/html" {
				raw, ok := params["q"]
				if !ok {
					return true
				}
				quality, err := strconv.ParseFloat(raw, 64)
				return err == nil && quality > 0 && quality <= 1
			}
		}
	}
	return false
}

const pauseHTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="2">
<title>Resuming your reading</title>
<style>
body{margin:0;display:grid;min-height:100vh;place-items:center;background:#f6f7f4;color:#102c34;font:1rem/1.6 system-ui,sans-serif}
main{max-width:30rem;margin:2rem}h1{font-size:clamp(1.6rem,5vw,2.1rem);line-height:1.16;letter-spacing:-.03em}
a{display:inline-block;margin-top:.5rem;padding:.7rem 1.1rem;border-radius:.45rem;background:#116454;color:white;font-weight:600}
a:focus-visible{outline:3px solid #102c34;outline-offset:4px}
</style></head>
<body><main><h1>Resuming your reading</h1>
<p>Several pages opened at once. This page will try again in two seconds. If it stays here, use the link below.</p>
<a href="">Continue reading</a></main></body></html>`
