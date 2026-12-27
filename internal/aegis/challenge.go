package aegis

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const challengeLifetime = 2 * time.Minute
const challengeBodyLimit = 25 << 10

// One bounded record per active reading burst. It never contains a URL,
// credential, submitted answer or IP. Removing the history revokes every form.
type readingChallenge struct {
	key       [32]byte
	channel   string
	failures  int
	retryAt   time.Time
	presented bool
}

type challengeForm struct {
	ticket, code, channel string
	remaining             int
}

func (b *burstPause) armChallenge(now, expires time.Time) {
	b.end = now.Add(challengeLifetime)
	if expires.Before(b.end) {
		b.end = expires
	}
	b.challenge = &readingChallenge{channel: rand.Text()}
	rand.Read(b.challenge.key[:])
}

// A fresh key belongs to exactly one history and burst. Bind the form to
// the page including its original query and the requesting browser hint.
// The public code checks an explicit interaction, not proof of humanity.
func (c *readingChallenge) form(target string, hint uint64, remaining int) challengeForm {
	mac := hmac.New(sha256.New, c.key[:])
	var identity [8]byte
	binary.BigEndian.PutUint64(identity[:], hint)
	mac.Write(identity[:])
	mac.Write([]byte(target))
	tag := mac.Sum(nil)
	mac.Reset()
	mac.Write(tag)
	code := binary.BigEndian.Uint32(mac.Sum(nil)) % 10000
	return challengeForm{base64.RawURLEncoding.EncodeToString(tag), fmt.Sprintf("%04d", code), c.channel, remaining}
}

func waitSeconds(d time.Duration) int {
	return max(1, int((d+time.Second-1)/time.Second))
}

func (b *burstPause) readingForm(row *readHistory, a readAttempt, page uint64, target string, now time.Time) challengeForm {
	c := b.challenge
	// A reader who had already stopped before a first prompt needs no
	// intervention. Once issued, a wait or reload cannot answer the form.
	if !b.end.After(now) || !c.presented && now.Sub(b.last) >= burstWait {
		b.challenge = nil
		b.end = time.Time{}
		return challengeForm{}
	}
	for _, read := range row.reads {
		if read.page == page {
			return challengeForm{}
		}
	}
	c.presented = true
	return c.form(target, a.hint, waitSeconds(b.end.Sub(now)))
}

func (g *requestGuard) challengeReading(w http.ResponseWriter, r *http.Request, route *Route, form challengeForm, target string, trial *sandboxTrial) bool {
	if g.config.Mode != "enforce" || route.Scraping.Action != "throttle" {
		g.record("scraping_challenge", false, route)
		return false
	}
	if trial.wouldBlock("scraping_challenge") {
		return false
	}
	if r.ContentLength == 0 && acceptsPausePage(r) {
		g.record("scraping_challenge", true, route)
		w.Header().Set("Retry-After", strconv.Itoa(form.remaining))
		writeChallengePage(w, 429, target, form.ticket, form.code, form.channel, false)
	} else {
		g.refuse(w, 429, "scraping_challenge", form.remaining, route)
	}
	return true
}

// Verification is atomic with removing the challenge. Concurrent requests
// cannot reuse a form. Invalid tickets cannot consume another reader's tries.
func (d *scrapeDetector) answerReading(a readAttempt, target, ticket, answer string, now time.Time) (challengeForm, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now = advanceClock(&d.last, now)
	row := d.table(a).rows[a.key]
	if row == nil || !row.expires.After(now) || row.pause == nil {
		return challengeForm{}, 409
	}
	b := row.pause
	c := b.challenge
	if c == nil || b.generation != d.challengeGeneration.Load() || !c.presented || !b.end.After(now) || b.scoped && b.section != a.section {
		return challengeForm{}, 409
	}
	form := c.form(target, a.hint, waitSeconds(b.end.Sub(now)))
	if !hmac.Equal([]byte(ticket), []byte(form.ticket)) {
		return challengeForm{}, 403
	}
	if c.retryAt.After(now) {
		return challengeForm{remaining: waitSeconds(c.retryAt.Sub(now))}, 429
	}
	if !hmac.Equal([]byte(form.code), []byte(answer)) {
		rand.Read(c.key[:])
		c.failures++
		if c.failures%5 == 0 {
			c.retryAt = now.Add(10 * time.Second)
			if c.retryAt.After(b.end) {
				c.retryAt = b.end
			}
			return challengeForm{remaining: waitSeconds(c.retryAt.Sub(now))}, 429
		}
		return c.form(target, a.hint, form.remaining), 422
	}
	b.challenge = nil
	b.end = time.Time{}
	// The verification delay must not reset the route's reading budget.
	b.resumeAt, b.preserveUntil = a.at, now.Add(burstLimit)
	return form, 200
}

func (g *requestGuard) verifyReading(w http.ResponseWriter, r *http.Request, route *Route, client, path string) {
	const invalid = "scraping_challenge_invalid"
	reject := func(status int) { g.refuse(w, status, invalid, 0, route) }
	if g.config.Mode != "enforce" || route.Scraping.Action != "throttle" ||
		len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != g.config.PublicOrigin ||
		(r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
		reject(403)
		return
	}
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		reject(415)
		return
	}
	limit := min(int64(challengeBodyLimit), g.config.MaxBodyBytes)
	if r.ContentLength > limit {
		reject(413)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(g.timeout))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	_ = controller.SetReadDeadline(time.Time{})
	if err != nil || len(r.Trailer) != 0 {
		reject(400)
		return
	}
	fields, err := url.ParseQuery(string(raw))
	if err != nil || len(fields["target"]) != 1 || len(fields["ticket"]) != 1 || len(fields["answer"]) != 1 ||
		(len(fields) != 3 && !(len(fields) == 4 && len(fields["notify"]) == 1 && fields.Get("notify") == "1")) {
		reject(400)
		return
	}
	original := fields.Get("target")
	originalPath, target, err := canonicalTarget(original)
	if err != nil || target != original || originalPath != path || g.config.matchRoute(originalPath) != route {
		reject(400)
		return
	}
	now := g.now()
	a := g.scraping.identify(r, route, client, path, now)
	form, status := g.scraping.answerReading(a, target, fields.Get("ticket"), fields.Get("answer"), now)
	switch status {
	case 200:
		g.signalRoute("scraping_verified", route)
		if fields.Get("notify") == "1" {
			writeChallengeSuccess(w, target, form.channel)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusSeeOther)
	case 422:
		g.record(invalid, true, route)
		writeChallengePage(w, status, target, form.ticket, form.code, form.channel, true)
	case 429:
		g.refuse(w, status, invalid, form.remaining, route)
	default:
		reject(status)
	}
}
