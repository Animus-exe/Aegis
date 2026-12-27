package aegis

import (
	"encoding/binary"
	"hash/maphash"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A bounded rolling history of successful HTML reads. Keys and page identities
// are process-local digests. No URL, query string, cookie or address is logged.
type pageRead struct {
	section  uint64
	hint     uint64
	at       time.Time
	page     uint64
	issuedTo string // process-local visitor digest for an unconfirmed read
}
type readHistory struct {
	pause      *burstPause
	early      bool
	watchUntil time.Time
	rapidBurst bool
	pace       pacing
	cooldown   time.Duration
	reads      []pageRead
	expires    time.Time
	until      time.Time
}

type scrapeDetector struct {
	challengeGeneration atomic.Uint64
	seed                maphash.Seed
	mu                  sync.Mutex
	last                time.Time
	rows                clientTable[*readHistory]
	unconfirmed         clientTable[*readHistory]
	visitors            *visitorSigner
}

func newScrapeDetector(c *Config) *scrapeDetector {
	var d *scrapeDetector
	for _, r := range c.Routes {
		if r.Scraping == nil {
			continue
		}
		if d == nil {
			d = &scrapeDetector{seed: maphash.MakeSeed(), rows: newClientTable[*readHistory](c.MaxTrackedClients)}
		}
		if r.Scraping.VisitorCookie && d.visitors == nil {
			d.visitors = newVisitorSigner()
			d.unconfirmed = newClientTable[*readHistory](c.MaxTrackedClients)
		}
	}
	if d != nil && c.ProtectionLevel == "strong" && c.AnonymousChallenges {
		d.challengeGeneration.Store(1)
	}
	return d
}

type readAttempt struct {
	section  uint64
	hint     uint64
	key      string
	at       time.Time
	issue    bool
	address  string // same-route address digest for a returning visitor
	issuedTo string
}

func (d *scrapeDetector) historyKey(routeID, identity string) string {
	digest := maphash.String(d.seed, routeID+"\x00"+identity)
	var key [8]byte
	binary.LittleEndian.PutUint64(key[:], digest)
	return string(key[:])
}

// Use the same namespace for admissions, issued cookies and first-page
// claims. Route IDs cannot contain NUL. Never retain a raw directory name.
func (a readAttempt) namespace(route *Route) string {
	if route.Scraping.Scope != "section" {
		return route.ID
	}
	var section [8]byte
	binary.LittleEndian.PutUint64(section[:], a.section)
	return route.ID + "\x00" + string(section[:])
}

func (d *scrapeDetector) identify(r *http.Request, route *Route, client, path string, now time.Time) readAttempt {
	a := readAttempt{at: now}
	if p := route.Scraping; p.Scope == "section" || p.BurstPause || p.BurstChallenge {
		a.section = d.pauseSection(path)
	}
	scope := a.namespace(route)
	a.key = d.historyKey(scope, "ip:"+client)
	// An untrusted diversity hint can only add a bounded grace period.
	// It never changes the identity used by the limiter.
	a.hint = maphash.String(d.seed, r.UserAgent())
	if route.Scraping.VisitorCookie {
		if id := d.visitors.read(r.Header, now); id != "" {
			a.hint = 0
			a.address = a.key
			a.key = d.historyKey(scope, "visit:"+id)
		} else {
			a.issue = true
		}
	}
	return a
}

func (d *scrapeDetector) pageID(p *ScrapePolicy, path, rawQuery string) uint64 {
	var h maphash.Hash
	h.SetSeed(d.seed)
	h.WriteString(path)
	if len(p.PageKeys) > 0 {
		values, _ := url.ParseQuery(rawQuery)
		for _, key := range p.PageKeys {
			// Length-prefix a single value per configured key, in policy order.
			value := values.Get(key)
			var length [4]byte
			binary.BigEndian.PutUint32(length[:], uint32(len(value)))
			h.Write(length[:])
			h.WriteString(value)
		}
	}
	return h.Sum64()
}

func htmlPage(response *http.Response) bool {
	if response.StatusCode != http.StatusOK {
		return false
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	return err == nil && (media == "text/html" || media == "application/xhtml+xml")
}

func (d *scrapeDetector) table(a readAttempt) *clientTable[*readHistory] {
	if a.issue {
		return &d.unconfirmed
	}
	return &d.rows
}

func (d *scrapeDetector) retryAfter(a readAttempt, now time.Time) int {
	wait, _, _ := d.admission(a, now)
	return wait
}

func (d *scrapeDetector) admission(a readAttempt, now time.Time) (int, string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	row := d.table(a).rows[a.key]
	if row == nil {
		return 0, "", false
	}
	if row.until.After(now) {
		return int((row.until.Sub(now) + time.Second - 1) / time.Second), "scraping_cooldown", false
	}
	if wait := row.pace.wait(now); wait > 0 {
		if row.pace.early < 3 {
			return wait, "scraping_pacing", false
		}
		row.until = now.Add(row.cooldown)
		row.expires = row.until
		row.pace = pacing{}
		if !a.issue {
			row.reads = nil
		}
		return int(row.cooldown / time.Second), "scraping_cooldown", true
	}
	return 0, "", false
}

// Keep the issuing page with the visitor who returned its signed cookie.
// A client without storage consumes one address row per configured scope.
// d.mu covers both the removal and insertion.
func (d *scrapeDetector) claim(a readAttempt, now time.Time, span time.Duration) (pageRead, bool) {
	src := d.unconfirmed.rows[a.address]
	if src != nil && src.expires.After(now) {
		for i, r := range src.reads {
			if r.issuedTo != a.key {
				continue
			}
			src.reads = slices.Delete(src.reads, i, i+1)
			// Preserve a running anonymous cooldown even if all the
			// corresponding visits have subsequently been confirmed.
			if !src.until.After(now) && !src.pace.until.After(now) {
				src.expires = src.until
				if n := len(src.reads); n > 0 {
					src.expires = src.reads[n-1].at.Add(span)
				}
			}
			r.issuedTo, r.hint = "", 0
			return r, true
		}
	}
	return pageRead{}, false
}

// Successful responses may finish out of order. Keep the latest request
// starts so a queue draining quickly cannot create a spurious burst.
func (row *readHistory) insert(event pageRead, limit int, cutoff time.Time) {
	reads := row.reads
	start := 0
	for start < len(reads) && !reads[start].at.After(cutoff) {
		start++
	}
	if start == 0 && len(reads) == limit {
		if event.at.Before(reads[0].at) {
			return
		}
		start++
	}
	if start > 0 {
		reads = slices.Delete(reads, 0, start)
	}
	i := len(reads)
	for i > 0 && event.at.Before(reads[i-1].at) {
		i--
	}
	row.reads = slices.Insert(reads, i, event)
}

func recent(reads []pageRead, count int, cutoff time.Time) []pageRead {
	reads = reads[max(0, len(reads)-count-count/4):]
	for len(reads) > 0 && !reads[0].at.After(cutoff) {
		reads = reads[1:]
	}
	return reads
}

// A cooldown is absolute. Refusals and late responses do not extend it.
func (d *scrapeDetector) record(p *ScrapePolicy, a readAttempt, page uint64, now time.Time) string {
	return d.observe(p, a, page, now, new(readingProfile))
}

func (d *scrapeDetector) observe(p *ScrapePolicy, a readAttempt, page uint64, now time.Time, profile *readingProfile) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	short, long := p.DistinctPages, p.Sustained.DistinctPages
	if a.issue {
		short = p.AnonymousPages
		long = max(short, long)
	}
	primary := time.Duration(p.WindowSeconds) * time.Second
	span := max(primary, time.Duration(p.Sustained.WindowSeconds)*time.Second)
	cutoff := now.Add(-span)
	if !a.at.After(cutoff) {
		return ""
	}
	table := d.table(a)
	row := table.rows[a.key]
	if row == nil {
		if !table.makeRoom(func(old *readHistory) bool { return !now.Before(old.expires) }) {
			return "scraping_table_full"
		}
		row = &readHistory{}
		table.set(a.key, row)
	}
	if row.until.After(now) || row.until.After(a.at) || row.pace.until.After(now) || row.pace.until.After(a.at) {
		return ""
	}
	// Anonymous issuance records survive only to allow verified visitors
	// to claim their own page during a cooldown. Start fresh on expiry.
	// Resuming at a reading pace after a short burst (e.g. restoring tabs)
	// should not spend the remaining grace on old tabs. Only an unpaced,
	// predominantly rapid sample can end this way. Long steady reads cannot.
	resumed := row.rapidBurst && len(row.reads) > 0 && a.at.Sub(row.reads[len(row.reads)-1].at) >= 2*time.Second
	if b := row.pause; b != nil && b.generation != 0 && b.generation != d.challengeGeneration.Load() {
		row.pause = nil
	}
	// A successful trip to another section during an outstanding pause
	// must not reset the accumulated reading budget.
	if b := row.pause; b != nil && (len(b.pending) > 0 || b.challenge != nil) && b.end.After(a.at) {
		resumed = false
	}
	// Do not reward a pause we requested with a fresh collection budget.
	// An older response can arrive after the retry was admitted. Only
	// reads started at or after resumption may consume the exception.
	if b := row.pause; b != nil && !b.preserveUntil.IsZero() {
		if !a.at.After(b.preserveUntil) {
			resumed = false
		}
		if !a.at.Before(b.resumeAt) {
			b.preserveUntil = time.Time{}
		}
	}
	if !row.expires.After(now) || !row.pace.until.IsZero() || resumed {
		row.reads = nil
		row.pace = pacing{}
		row.watchUntil = time.Time{}
		row.rapidBurst = false
		row.early = false
	}
	limit := max(short, long)
	if p.Adaptive {
		limit *= 2
	} else if p.Graduated {
		limit += max(2, limit/2)
	}
	limit += limit / 4
	if a.address != "" && len(row.reads) == 0 && row.until.IsZero() {
		if first, ok := d.claim(a, now, span); ok && first.at.After(cutoff) {
			row.insert(first, limit, cutoff)
		}
	}
	row.insert(pageRead{at: a.at, page: page, issuedTo: a.issuedTo, hint: a.hint, section: a.section}, limit, cutoff)
	row.expires = row.reads[len(row.reads)-1].at.Add(span)
	reason, cooldown := "scraping_like", p.CooldownSeconds
	sample := recent(row.reads, short, now.Add(-primary))
	if !collectionPattern(sample, short, primary) {
		matched := false
		if p.Adaptive && long > 0 {
			long, matched = steadyThreshold(row.reads, long, primary)
		}
		if !matched && (long == 0 || !sustainedPattern(row.reads, long, primary)) {
			// Rapid tabs and a collector can look identical. Only a route
			// opting into a retry can interrupt this smaller sample.
			if p.Adaptive && !row.watchUntil.After(now) && len(sample) >= max(20, (short+1)/2) {
				q := summarizeReads(sample, false)
				if q.unique >= max(20, (short+1)/2) && q.rapidPct >= 90 && uniformReader(q) {
					row.watchUntil, row.rapidBurst, row.early = now.Add(primary), true, true
					d.beginBurst(p, row, sample, &q, now, primary)
					*profile = q
					return "scraping_early"
				}
			}
			return ""
		}
		reason, cooldown = "scraping_sustained", p.Sustained.CooldownSeconds
	}
	slow := reason == "scraping_sustained"
	if slow {
		sample = row.reads
	} else if p.Graduated {
		sample = recent(row.reads, limit, now.Add(-primary))
	}
	*profile = summarizeReads(sample, slow)
	if p.Graduated {
		// A short burst may be a restored window. Reassess continued
		// distinct reads before pacing, then require repeated early retries.
		watching := row.watchUntil.After(now)
		row.rapidBurst = !slow && profile.rapidPct >= 75
		if slow {
			row.watchUntil = now.Add(span)
		} else {
			row.watchUntil = now.Add(primary)
		}
		early := row.early
		row.early = false
		if !watching {
			// Strong's 20-page threshold coincides with the earliest
			// signal. Keep its normal pacing budget after confirmation.
			if !slow && short == 20 && p.BurstChallenge && profile.rapidPct >= 90 && uniformReader(*profile) {
				d.beginBurst(p, row, sample, profile, now, primary)
			}
			return reason
		}
		if early && !slow {
			return "scraping_confirmed"
		}
		minimum, grace, gap := short, max(2, short/8), 2*time.Second
		if slow {
			minimum, grace, gap = long, 2, 6*time.Second
		} else if row.rapidBurst {
			// A single browser and a whole office can look identical.
			// Grant a bounded allowance only for a rapid burst.
			grace = max(grace, p.BurstGracePages)
		}
		if profile.hints >= 4 {
			grace = max(grace, minimum/2)
			if p.Adaptive && diverseReaders(sample) {
				grace = max(grace, minimum)
			}
		}
		if profile.unique < minimum+grace {
			return ""
		}
		row.cooldown = time.Duration(cooldown) * time.Second
		row.pace = startPacing(now, gap)
		row.expires = row.pace.until
		return "scraping_paced"
	}
	if !a.issue {
		row.reads = nil
	}
	row.until = now.Add(time.Duration(cooldown) * time.Second)
	row.expires = row.until
	return reason
}

// For an earlier decision require a long, uninterrupted run with at least
// sixteen intervals, no revisits, little timing variation and a single
// hint. A tap through tabs cannot qualify. Recheck at every new page.
func steadyThreshold(reads []pageRead, threshold int, primary time.Duration) (int, bool) {
	strict := max(17, (threshold+2)/3)
	ordinary := max(20, (threshold+1)/2)
	if len(reads) < strict || strict >= threshold {
		return threshold, false
	}
	span := reads[len(reads)-1].at.Sub(reads[0].at)
	if span < min(primary, 30*time.Second) {
		return threshold, false
	}
	p := summarizeReads(reads, true)
	if span >= max(primary/2, 30*time.Second) && p.hints == 1 && p.unique == p.pages &&
		p.variation <= 5 && p.meanGapMs > 500 && p.meanGapMs <= 5000 && p.rapidPct == 0 {
		return strict, true
	}
	if ordinary < threshold && p.unique >= ordinary && span >= primary && uniformReader(p) {
		return ordinary, true
	}
	return threshold, false
}

// Look for steady collection over a longer interval. Require a high share
// of distinct pages, and a gap standard deviation at most 25% of the mean.
func sustainedPattern(reads []pageRead, threshold int, primary time.Duration) bool {
	if len(reads) < threshold {
		return false
	}
	gaps := len(reads) - 1
	span := reads[gaps].at.Sub(reads[0].at)
	if span < primary {
		return false
	}
	mean := float64(span) / float64(gaps)
	var squared float64
	for i := 1; i < len(reads); i++ {
		diff := float64(reads[i].at.Sub(reads[i-1].at)) - mean
		squared += diff * diff
	}
	if 16*squared > float64(gaps)*mean*mean {
		return false
	}
	distinct := make(map[uint64]struct{}, len(reads))
	for _, r := range reads {
		distinct[r.page] = struct{}{}
	}
	return len(distinct) >= threshold && 10*len(distinct) >= 9*len(reads)
}

func collectionPattern(reads []pageRead, threshold int, window time.Duration) bool {
	if len(reads) < threshold {
		return false
	}
	distinct := make(map[uint64]struct{}, len(reads))
	gaps := len(reads) - 1
	period := reads[gaps].at.Sub(reads[0].at) / time.Duration(gaps)
	fastLimit := window / time.Duration(2*threshold)
	rapid, regular := 0, 0
	for i, r := range reads {
		distinct[r.page] = struct{}{}
		if i == 0 {
			continue
		}
		gap := r.at.Sub(reads[i-1].at)
		if gap <= fastLimit {
			rapid++
		}
		delta := gap - period
		if delta < 0 {
			delta = -delta
		}
		if delta <= period*15/100 {
			regular++
		}
	}
	return len(distinct) >= threshold && (rapid*4 >= gaps*3 || regular*5 >= gaps*4)
}

// Only opted-in public GET routes reach this check. Shadow either policy
// independently so a site can measure impact with its other protections on.
func (g *requestGuard) admitRead(w http.ResponseWriter, r *http.Request, route *Route, client, path string, trial *sandboxTrial) (readAttempt, bool) {
	if route == nil || route.Scraping == nil || r.Method != http.MethodGet {
		return readAttempt{}, true
	}
	now := g.now()
	a := g.scraping.identify(r, route, client, path, now)
	if retry, reason, escalated := g.scraping.admission(a, now); retry > 0 {
		if escalated && trial == nil {
			g.signalRoute("scraping_blocked", route)
		}
		if g.config.Mode == "enforce" && route.Scraping.Action == "throttle" {
			if trial.wouldBlock(reason) {
				return a, true
			}
			g.refuse(w, 429, reason, retry, route)
			return a, false
		}
		g.record(reason, false, route)
	}
	return a, true
}

func (g *requestGuard) recordRead(a readAttempt, route *Route, path, target string, res *http.Response) (string, readingProfile) {
	var profile readingProfile
	if a.key == "" || !htmlPage(res) {
		return "", profile
	}
	now := g.now()
	_, query, _ := strings.Cut(target, "?")
	id := g.scraping.pageID(route.Scraping, path, query)
	reason := g.scraping.observe(route.Scraping, a, id, now, &profile)
	confirmed := reason == "scraping_confirmed"
	if confirmed {
		reason = "scraping_like"
	}
	g.signalRoute(reason, route)
	if reason == "scraping_sustained" {
		g.signalRoute("scraping_like", route)
	}
	if a.issue && (reason == "scraping_like" || reason == "scraping_sustained") {
		g.signalRoute("scraping_anonymous", route)
	}
	if reason == "scraping_paced" {
		return "continued", profile
	}
	if reason == "scraping_like" || reason == "scraping_sustained" || reason == "scraping_early" {
		if profile.hints >= 4 {
			g.signalRoute("scraping_shared", route)
		}
		if confirmed {
			if route.Scraping.BurstGracePages > 0 {
				return "continued", profile
			}
			return "", profile
		}
		return "collection", profile
	}
	return "", profile
}
