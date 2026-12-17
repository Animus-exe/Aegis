package aegis

import (
	"context"
	"encoding/binary"
	"hash/maphash"
	"slices"
	"sync"
	"time"
)

// The only visitor-derived model input. This type deliberately has no strings,
// identifiers, headers, free text, arbitrary fields or timestamps.
type aiEvidence struct {
	PriorSuccesses  int `json:"priorSuccesses"`
	RecentPages     int `json:"recentPages"`
	UniquePages     int `json:"uniquePages"`
	SpanMs          int `json:"spanMs"`
	MeanGapMs       int `json:"meanGapMs"`
	GapVariationPct int `json:"gapVariationPct"`
	RapidGapsPct    int `json:"rapidGapsPct"`
	SessionHints    int `json:"sessionHints"`
	SignedSession   int `json:"signedSession"`
	Sustained       int `json:"sustained"`
	ReviewNumber    int `json:"reviewNumber"`
	PaceRefusals    int `json:"paceRefusals"`
	Requests        int `json:"requests"`
	Successes       int `json:"successes"`
	OriginMiss      int `json:"originMiss"`
	OriginDenied    int `json:"originDenied"`
	ProtectedPath   int `json:"protectedPath"`
	Method          int `json:"method"`
	Contract        int `json:"contract"`
	ClientLimit     int `json:"clientLimit"`
	Collection      int `json:"collection"`
	DistinctPaths   int `json:"distinctPaths"`
	WindowSeconds   int `json:"windowSeconds"`
	APIRoute        int `json:"apiRoute,omitempty"`
	DatabaseRoute   int `json:"databaseRoute,omitempty"`
	Capacity        int `json:"capacity,omitempty"`
	Pressure        int `json:"pressure,omitempty"`
	PressureWindows int `json:"pressureWindows,omitempty"`
	PressureSpanMs  int `json:"pressureSpanMs,omitempty"`
}

func (e aiEvidence) suspicious() int {
	return e.OriginMiss + e.OriginDenied + e.ProtectedPath + e.Method + e.Contract + e.ClientLimit + e.Collection
}

// A single outdated form can repeatedly fail both its verb and schema.
// Do not promote this ambiguous input alone to an alert or restriction.
func (e aiEvidence) ambiguousInputs() bool {
	n := e.Method + e.Contract
	return n > 0 && n < 8 && e.DistinctPaths == 1 && n == e.suspicious()
}

// Missing assets cannot turn an isolated access denial and a single
// invalid request into independent evidence of persistent violations.
// Repeated broken form submissions also need evidence of persistence.
func (e aiEvidence) watchOnly() bool {
	if e.ambiguousInputs() {
		return e.Method >= 2 && e.Contract >= 2
	}
	return e.OriginDenied == 1 && e.Method+e.Contract == 1 &&
		e.ProtectedPath == 0 && e.Collection == 0 && e.ClientLimit == 0
}

// A single kind of failure, missing assets, failed sign-ins or a busy client
// alone cannot authorize an AI cooldown, even with a 100-confidence verdict.
func (e aiEvidence) corroborated() bool {
	kinds := 0
	for _, n := range [...]int{e.OriginMiss, e.OriginDenied, e.ProtectedPath, e.Method, e.Contract, e.ClientLimit, e.Collection} {
		if n > 0 {
			kinds++
		}
	}
	// Exact paths can never produce two different paths. Require repeated
	// independent method and input rejections before reviewing those.
	breadth := e.DistinctPaths >= 2 || e.Method >= 3 && e.Contract >= 3
	return kinds >= 2 && breadth && e.suspicious() >= 4 &&
		e.ProtectedPath+e.Method+e.Contract+e.Collection >= 1 && e.Successes <= e.suspicious()
}

type aiWindow struct {
	advisory       bool
	reviewed       aiEvidence
	evidence       aiEvidence
	paths          [16]uint64
	expires, until time.Time
	escalated      bool
	lastSignals    int
	pace           pacing
}

type aiJob struct {
	provider  *aiProvider
	remaining time.Duration
	reuse     *aiVerdict
	challenge *challengeReview
	route     *Route
	key       string
	window    *aiWindow
	evidence  aiEvidence
	deadline  time.Time
}
type aiDecision struct {
	Reused         bool       `json:"reused,omitempty"`
	ViolationsOnly bool       `json:"violationsOnly,omitempty"`
	Assessment     string     `json:"assessment,omitempty"`
	Check          string     `json:"check,omitempty"`
	Advisory       bool       `json:"advisory,omitempty"`
	Until          *time.Time `json:"until,omitempty"`
	At             time.Time  `json:"at"`
	Route          string     `json:"route"`
	Outcome        string     `json:"outcome"`
	Confidence     int        `json:"confidence"`
	Evidence       aiEvidence `json:"evidence"`
}
type aiStatus struct {
	Agents          [agentCount]agentStatus `json:"agents"`
	Action          string                  `json:"action"`
	Provider        string                  `json:"provider"`
	Model           string                  `json:"model"`
	Health          string                  `json:"health"`
	PausedUntil     *time.Time              `json:"pausedUntil,omitempty"`
	CallsToday      int                     `json:"callsToday"`
	DailyLimit      int                     `json:"dailyLimit"`
	MinuteLimit     int                     `json:"minuteLimit"`
	QueueDepth      int                     `json:"queueDepth"`
	ActiveCooldowns int                     `json:"activeCooldowns"`
	ActivePacing    int                     `json:"activePacing"`
	Decisions       []aiDecision            `json:"decisions"`
}

const (
	aiConcurrency = 2
	aiJobLifetime = 15 * time.Second
)

type aiMonitor struct {
	mu                sync.Mutex
	seed              maphash.Seed
	rows              clientTable[*aiWindow]
	pressure          *aiWindow
	pressureHistory   pressureHistory
	reviews           reviewMemo
	history           clientTable[successHistory]
	boundaries        clientTable[boundaryHistory]
	pacing            map[*aiWindow]time.Time
	cfg               *AIConfig
	enforce           bool
	provider          *aiProvider
	cancelProvider    context.CancelFunc
	advisory          *aiProvider
	decoyAdvisor      agentStatus
	counters          *counters
	jobs              chan aiJob
	wake              chan struct{}
	running           map[string]bool
	repository        bool
	investigating     bool
	agents            [agentCount]agentStatus
	last, paused, day time.Time
	failure           string
	timedOut          bool
	today             int
	recent            []time.Time
	cooldowns         []time.Time
	decisions         []aiDecision
}

func newAIMonitor(c *Config, counts *counters, key string) *aiMonitor {
	if c.AI == nil {
		return nil
	}
	m := &aiMonitor{seed: maphash.MakeSeed(), agents: configuredAgents(c), rows: newClientTable[*aiWindow](c.MaxTrackedClients),
		boundaries: newClientTable[boundaryHistory](c.MaxTrackedClients),
		history:    newClientTable[successHistory](c.MaxTrackedClients), pacing: make(map[*aiWindow]time.Time),
		cfg: c.AI, enforce: c.Mode == "enforce" && c.AI.Action == "throttle",
		counters: counts, jobs: make(chan aiJob, 16), wake: make(chan struct{}, 1), running: make(map[string]bool)}
	if c.AI.DashboardFile == "" {
		m.provider = newAIProvider(c.AI, key)
	} else if key != "" {
		m.switchProvider(newAIProvider(c.AI, key))
	}
	return m
}

// Install a validated dashboard provider as one immutable generation. Workers
// keep their old slot until they exit, but cannot publish a superseded result.
// Local policy, counters and spending limits survive all credential changes.
func (m *aiMonitor) switchProvider(p *aiProvider) {
	m.mu.Lock()
	previous := m.provider
	if m.cancelProvider != nil {
		m.cancelProvider()
		m.cancelProvider = nil
	}
	model := ""
	if p != nil {
		active := *p
		active.lifetime, m.cancelProvider = context.WithCancel(context.Background())
		m.provider = &active
		model = active.model
	} else {
		m.provider = nil
		// Disconnect explicitly retires AI limits. Replacing credentials
		// leaves existing short restrictions to expire on schedule.
		m.rows = newClientTable[*aiWindow](m.rows.max)
		m.boundaries = newClientTable[boundaryHistory](m.boundaries.max)
		m.history = newClientTable[successHistory](m.history.max)
		clear(m.pacing)
		m.cooldowns = nil
	}
	for len(m.jobs) > 0 {
		<-m.jobs
		m.agents[trafficAgent].skip("canceled")
	}
	m.pressure = nil
	m.reviews = reviewMemo{}
	m.decisions = nil
	m.paused, m.failure, m.timedOut = time.Time{}, "", false
	for i := range m.agents {
		if m.agents[i].Enabled {
			m.agents[i].Model = model
			m.agents[i].LastOutcome = ""
		}
	}
	m.mu.Unlock()
	if previous != nil {
		previous.close()
	}
}

// The first byte is a scope tag, followed by a process-keyed digest. A
// visitor token is never interpreted as an IP or used to grant access.
const signedScope byte = 'v'

func (m *aiMonitor) scopedIdentity(route *Route, scope byte, client string) string {
	var b [9]byte
	b[0] = scope
	binary.LittleEndian.PutUint64(b[1:], maphash.String(m.seed, route.ID+"\x00"+client))
	return string(b[:])
}

func (m *aiMonitor) identity(route *Route, client string) string {
	return m.scopedIdentity(route, 'i', client)
}

func (m *aiMonitor) admit(route *Route, key string, now time.Time) (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = advanceClock(&m.last, now)
	row := m.rows.rows[key]
	if row == nil {
		return "", 0
	}
	if row.until.After(now) {
		return "ai_cooldown", int((row.until.Sub(now) + time.Second - 1) / time.Second)
	}
	if wait := row.pace.wait(now); wait > 0 {
		if row.pace.early == 3 {
			row.evidence.PaceRefusals = row.pace.early
			m.submit(route, key, row, now)
		}
		return "ai_pacing", wait
	}
	return "", 0
}

func (m *aiMonitor) reviewsReading(kind string, profiles ...readingProfile) bool {
	return m.cfg.ReviewReading || kind == "collection" && len(profiles) > 0 && profiles[0].review != nil
}

// Successful activity lives in a separate bounded table. An incident gets
// only the count preceding it. Subsequent successes are counter-evidence.
func (m *aiMonitor) record(route *Route, key, path, kind string, now time.Time, profiles ...readingProfile) {
	if key == "" {
		return
	}
	// A successful page remains counter-evidence by default. An explicit
	// Strong verification candidate has its own restricted review path.
	if (kind == "collection" || kind == "continued") && !m.reviewsReading(kind, profiles...) {
		kind = "success"
	}
	var digest uint64
	if kind != "success" {
		digest = maphash.String(m.seed, path)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.provider == nil {
		return
	}
	now = advanceClock(&m.last, now)
	row := m.rows.rows[key]
	if kind == "success" {
		// Ordinary reads never create incidents or add distinct paths.
		if row != nil && row.expires.After(now) && !row.until.After(now) {
			row.evidence.Requests++
			row.evidence.Successes++
		}
		m.addSuccess(key, now)
		return
	}
	if kind == "collection" || kind == "continued" {
		// Collection markers come from successful HTML responses. Capture
		// the preceding count before adding the current read.
		defer m.addSuccess(key, now)
	}
	if row == nil || !row.expires.After(now) {
		if row == nil && !m.rows.makeRoom(func(r *aiWindow) bool { return !r.expires.After(now) }) {
			m.counters.signalRoute("ai_table_full", route)
			return
		}
		row = &aiWindow{expires: now.Add(time.Minute), evidence: aiEvidence{WindowSeconds: 60, PriorSuccesses: m.previous(key, now)}}
		row.evidence.classify(route)
		if key[0] == signedScope {
			row.evidence.SignedSession = 1
		}
		m.rows.set(key, row)
	}
	if row.until.After(now) {
		return
	}
	e := &row.evidence
	e.Requests++
	switch kind {
	case "miss":
		e.OriginMiss++
	case "denied":
		e.OriginDenied++
	case "protected_path":
		e.ProtectedPath++
	case "method":
		e.Method++
	case "contract":
		e.Contract++
	case "limit":
		e.ClientLimit++
		e.Pressure = 1
	case "collection", "continued":
		e.Collection++
		if len(profiles) > 0 {
			p := profiles[0]
			e.RecentPages, e.UniquePages, e.SpanMs = p.pages, p.unique, p.spanMs
			e.MeanGapMs, e.GapVariationPct, e.RapidGapsPct = p.meanGapMs, p.variation, p.rapidPct
			e.SessionHints, e.Sustained = p.hints, p.sustained
		}
	default:
		return
	}
	if e.DistinctPaths < len(row.paths) && !slices.Contains(row.paths[:e.DistinctPaths], digest) {
		row.paths[e.DistinctPaths] = digest
		e.DistinctPaths++
	}
	// Review a new stage or materially stronger evidence. Keep a hard
	// per-incident ceiling in addition to the process-wide call budgets.
	if row.pace.until.After(now) {
		return
	}
	e.PaceRefusals = 0
	confirmed := e.corroborated()
	initial := e.ReviewNumber == 0 && (e.Collection > 0 || e.ProtectedPath >= 3 || e.suspicious() >= 6 && e.DistinctPaths >= 4)
	stronger := confirmed && (!row.escalated || e.suspicious() >= row.lastSignals+4)
	// Revisit an ambiguous sample as soon as persistent activity clears
	// both the ambiguity check and the configured enforcement minimum.
	if m.cfg.ReviewAccess && confirmed && row.reviewed.watchOnly() && !e.watchOnly() && e.suspicious() >= m.cfg.MinSignals {
		stronger = true
	}
	changed := row.changed(kind)
	denials := m.cfg.ReviewAccess && kind == "denied" && e.repeatedAccess(e.OriginDenied, row.reviewed.OriginDenied)
	policy := e.classified() && (kind == "method" || kind == "contract") && e.Method+e.Contract >= 3 && row.reviewed.Method+row.reviewed.Contract < 3
	if e.classified() && kind != "protected_path" && !confirmed && e.Method+e.Contract+e.ClientLimit < 3 {
		changed = false
	}
	pressure := kind == "limit" && row.reviewed.ClientLimit == 0 && (changed || e.ClientLimit >= 5)
	if e.classified() && e.ReviewNumber > 0 && m.enforce {
		// Keep the second review for actionable evidence and the third
		// for early retries. A first alert can precede the minimum.
		if e.ReviewNumber >= 2 || !confirmed || e.suspicious() < m.cfg.MinSignals {
			return
		}
		stronger = stronger || row.reviewed.suspicious() < m.cfg.MinSignals
	}
	if !initial && !stronger && !changed && !denials && !policy && !pressure && kind != "continued" {
		return
	}
	row.escalated = row.escalated || confirmed
	var candidate *challengeReview
	if kind == "collection" && len(profiles) > 0 {
		candidate = profiles[0].review
	}
	if m.queueReview(route, key, row, now, candidate) {
		m.signalClass(route, *e)
		if pressure {
			m.counters.signalRoute("ai_pressure_review", route)
		}
		if changed {
			m.counters.signalRoute("ai_reassessment", route)
		}
		if denials {
			m.counters.signalRoute("ai_access_review", route)
		}
	}
}

func (m *aiMonitor) submit(route *Route, key string, row *aiWindow, now time.Time) bool {
	return m.queueReview(route, key, row, now, nil)
}

func (m *aiMonitor) queueReview(route *Route, key string, row *aiWindow, now time.Time, candidate *challengeReview) bool {
	if m.provider == nil || row.evidence.ReviewNumber >= 3 {
		return false
	}
	// Count attempts even when the queue is full to bound work in a surge.
	row.evidence.ReviewNumber++
	row.lastSignals = row.evidence.suspicious()
	job := aiJob{challenge: candidate, route: route, key: key, window: row, evidence: row.evidence, deadline: now.Add(aiJobLifetime)}
	if candidate != nil {
		job.deadline = now.Add(burstLimit)
	}
	select {
	case m.jobs <- job:
		row.reviewed = row.evidence
		m.counters.signalRoute("ai_queued", route)
		m.notify()
		return true
	default:
		m.agents[trafficAgent].skip("queue_full")
		m.counters.signalRoute("ai_queue_full", route)
		return false
	}
}

func (m *aiMonitor) fresh(j aiJob, now time.Time) bool {
	if j.key == pressureKey {
		return j.deadline.After(now) && j.window.expires.After(now) && m.pressure == j.window
	}
	return j.deadline.After(now) && j.window.expires.After(now) && m.rows.rows[j.key] == j.window &&
		(j.evidence.PaceRefusals == 0 || j.window.pace.until.After(now))
}

func (m *aiMonitor) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// All reviewers reserve under m.mu just before dispatch. Failed calls
// consume the same rolling and daily budgets as successful calls.
func (m *aiMonitor) reserveCall(now time.Time) string {
	if m.provider == nil || m.paused.After(now) {
		return "paused"
	}
	day := now.UTC().Truncate(24 * time.Hour)
	if day.After(m.day) {
		m.today = 0
		m.day = day
	}
	for len(m.recent) > 0 && !m.recent[0].After(now.Add(-time.Minute)) {
		m.recent = m.recent[1:]
	}
	if m.today >= m.cfg.DailyLimit || len(m.recent) >= m.cfg.MinuteLimit {
		return "budget"
	}
	m.today++
	m.recent = append(m.recent, now)
	return ""
}

// Keep all pending jobs in the original bounded queue. A single rotation
// under m.mu selects the first free scope and preserves the relative order
// of every other job, including follow-ups for an active scope.
func (m *aiMonitor) next(now time.Time) (job aiJob, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.running) >= aiConcurrency || m.advisory != nil && len(m.running) >= aiConcurrency-1 {
		return
	}
	now = advanceClock(&m.last, now)
	// A scope waiting on an identical request from another scope must
	// not dispatch its second review ahead of its first.
	deferred := make(map[string]bool)
	for n := len(m.jobs); n > 0; n-- {
		j := <-m.jobs
		switch {
		case ok || m.running[j.key] || deferred[j.key]:
			m.jobs <- j
		case j.challenge.retired() || !m.fresh(j, now):
			m.agents[trafficAgent].skip("expired")
			m.counters.signalRoute("ai_expired", j.route)
		case j.challenge == nil && m.reviews.busy(j.evidence):
			deferred[j.key] = true
			m.jobs <- j
		default:
			if j.challenge == nil {
				j.reuse = m.reviews.get(j.evidence, now)
			}
			if j.reuse == nil {
				if reason := m.reserveCall(now); reason != "" {
					m.agents[trafficAgent].skip(reason)
					m.counters.signalRoute("ai_"+reason, j.route)
					continue
				}
				if j.challenge == nil {
					m.reviews.begin(j.evidence)
				}
				m.agents[trafficAgent].Calls++
				m.counters.signalRoute("ai_calls", j.route)
			} else {
				m.agents[trafficAgent].Reused++
				m.counters.signalRoute("ai_reused", j.route)
			}
			// Snapshot the remaining policy time under the monitor lock.
			// Time spent in the queue counts against this job's lifetime.
			j.provider = m.provider
			j.remaining = min(j.deadline.Sub(now), j.window.expires.Sub(now))
			if j.evidence.PaceRefusals > 0 {
				j.remaining = min(j.remaining, j.window.pace.until.Sub(now))
			}
			m.running[j.key] = true
			job, ok = j, true
		}
	}
	if ok && len(m.jobs) > 0 {
		m.notify()
	}
	return
}

// Repository reviews are optional and have lower priority than traffic.
// A scan can use at most one slot and cannot displace a queued review.
func (m *aiMonitor) reserveRepository(now time.Time) string {
	return m.reserveAdvisory(repositoryAgent, now)
}

func (m *aiMonitor) finishRepository(now time.Time, err error) bool {
	return m.finishAdvisory(repositoryAgent, now, err)
}

// A previously dispatched call may complete after another triggers
// backoff. Neither a success nor a shorter pause clears a longer pause.
func (m *aiMonitor) providerFailure(now time.Time, err error) string {
	outcome, delay := "unavailable", 30*time.Second
	// One slow reply must not silence subsequent, independent reviews.
	// No retry is submitted. A second consecutive timeout opens the
	// normal circuit breaker, and longer auth/quota pauses always hold.
	previousTimeout := m.timedOut
	m.timedOut = err == errAITimeout
	if m.timedOut && !previousTimeout {
		return outcome
	}
	switch err {
	case errAIAuth:
		outcome, delay = "auth", 15*time.Minute
	case errAIQuota:
		outcome, delay = "quota", 5*time.Minute
	case errAIResponse:
		outcome = "invalid"
	}
	if end := now.Add(delay); end.After(m.paused) {
		m.failure, m.paused = outcome, end
	}
	return outcome
}

func (m *aiMonitor) finish(j aiJob, v aiVerdict, err error, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.running, j.key)
	if j.provider != nil && j.provider != m.provider {
		m.agents[trafficAgent].skip("canceled")
		m.notify()
		return
	}
	now = advanceClock(&m.last, now)
	outcome, check := "watch", "model_watch"
	var end *time.Time
	flagged := v.Assessment == "suspicious" || v.Assessment == "likely_abuse"
	if err == errAIExpired {
		outcome, check = "expired", "expired"
	} else if err != nil {
		outcome = m.providerFailure(now, err)
		check = "provider_error"
		if err == errAITimeout {
			check = "timeout"
			m.counters.signalRoute("ai_timeout", j.route)
		}
	} else {
		if j.reuse == nil {
			m.timedOut = false
		}
		switch {
		case !m.fresh(j, now):
			outcome, check = "expired", "expired"
		case j.challenge != nil:
			outcome, check = m.readingRecommendation(j, v)
		case j.evidence.watchOnly() && (flagged || v.Action == "throttle" && j.evidence.suspicious() >= m.cfg.MinSignals):
			// A legacy unclassified throttle below the configured minimum
			// keeps its existing below-minimum refusal reason.
			check = "ambiguous"
		case v.Action == "watch" && flagged:
			check = "monitor"
		case v.Action == "throttle":
			switch {
			case j.window.advisory:
				outcome, check = "unconfirmed", "advisory"
			case v.Confidence < m.cfg.Confidence:
				outcome, check = "unconfirmed", "low_confidence"
			case !j.evidence.corroborated():
				outcome, check = "unconfirmed", "insufficient_signals"
			case j.evidence.suspicious() < m.cfg.MinSignals:
				outcome, check = "unconfirmed", "below_minimum"
			case !j.window.evidence.corroborated() || j.window.evidence.suspicious() < m.cfg.MinSignals:
				outcome, check = "unconfirmed", "recovered"
			case !m.enforce:
				outcome, check = "observed", "observe_only"
			case j.evidence.PaceRefusals < 3 && j.window.pace.until.After(now):
				outcome, check = "expired", "expired"
			case j.evidence.PaceRefusals < 3:
				// First qualified recommendation limits pace. Only a later
				// independently qualified review of retries can suspend access.
				j.window.pace = startPacing(now, 2*time.Second)
				j.window.evidence.PaceRefusals = 0
				m.active(now)
				m.pacing[j.window] = j.window.pace.until
				if j.window.pace.until.After(j.window.expires) {
					j.window.expires = j.window.pace.until
				}
				expires := j.window.pace.until.UTC()
				outcome, check, end = "paced", "pacing", &expires
			default:
				outcome, check = "throttled", "cooldown"
				until := now.Add(time.Duration(m.cfg.Cooldown) * time.Second)
				expires := until.UTC()
				end = &expires
				m.active(now)
				m.cooldowns = append(m.cooldowns, until)
				delete(m.pacing, j.window)
				m.rows.set(j.key, &aiWindow{until: until, expires: until})
			}
		}
	}
	if j.challenge == nil && j.reuse == nil {
		m.reviews.complete(j.evidence, v, now, err == nil && outcome != "expired")
	}
	if check == "ambiguous" {
		m.counters.signalRoute("ai_ambiguous", j.route)
	} else if err == nil && outcome != "expired" && flagged {
		m.counters.signalRoute("ai_"+v.Assessment, j.route)
	}
	routeID := ""
	if j.route != nil {
		routeID = j.route.ID
	}
	limited := (outcome == "paced" || outcome == "throttled") && !m.fullScope(j.key)
	m.decisions = append(m.decisions, aiDecision{Reused: j.reuse != nil, ViolationsOnly: limited, Assessment: v.Assessment, Check: check, Advisory: j.window.advisory, Until: end, At: now.UTC(),
		Route: routeID, Outcome: outcome, Confidence: v.Confidence, Evidence: j.evidence})
	if len(m.decisions) > aiDecisionCapacity {
		m.decisions = m.decisions[1:]
	}
	m.agents[trafficAgent].finish(outcome, err)
	m.counters.signalRoute("ai_"+outcome, j.route)
}

// Workers have a process lifetime independent of visitor connections.
// Shutdown cancels the in-flight HTTP requests and abandons queued work.
func (g *guard) startAI(parent context.Context) func() {
	m := g.ai
	if m == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	for range aiConcurrency {
		workers.Go(func() {
			for ctx.Err() == nil {
				job, ok := m.next(g.now())
				if !ok {
					select {
					case <-ctx.Done():
						return
					case <-m.wake:
						continue
					}
				}
				var verdict aiVerdict
				var err error
				if job.reuse != nil {
					verdict = *job.reuse
				} else {
					call, stop := context.WithTimeout(ctx, job.remaining)
					if job.challenge != nil {
						verdict, err = job.provider.reviewReading(call, job.evidence)
					} else {
						verdict, err = job.provider.review(call, job.evidence)
					}
					if call.Err() == context.DeadlineExceeded {
						// The evidence expired. This says nothing about the
						// health of the provider, even for a queued job.
						verdict, err = aiVerdict{}, errAIExpired
					}
					stop()
				}
				if ctx.Err() == nil {
					m.finish(job, verdict, err, g.now())
				}
			}
		})
	}
	return func() {
		cancel()
		workers.Wait()
		m.mu.Lock()
		p := m.provider
		clear(m.running)
		clear(m.reviews.pending)
		for len(m.jobs) > 0 {
			<-m.jobs
		}
		m.mu.Unlock()
		if p != nil {
			p.close()
		}
	}
}

// Fixed-duration timers expire in insertion order. Count them without
// scanning the client table or retaining any client identifiers.
func (m *aiMonitor) active(now time.Time) int {
	for row, end := range m.pacing {
		if !end.After(now) {
			delete(m.pacing, row)
		}
	}
	for len(m.cooldowns) > 0 && !m.cooldowns[0].After(now) {
		m.cooldowns = m.cooldowns[1:]
	}
	return len(m.cooldowns)
}

func (m *aiMonitor) status(now time.Time) aiStatus {
	if m == nil {
		return aiStatus{Action: "off", Health: "off", Decisions: []aiDecision{}, Agents: configuredAgents(nil)}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now = advanceClock(&m.last, now)
	s := aiStatus{Action: m.cfg.Action, Provider: m.cfg.Provider, Model: m.cfg.Model, Health: "ready", DailyLimit: m.cfg.DailyLimit, MinuteLimit: m.cfg.MinuteLimit, QueueDepth: len(m.jobs), Decisions: append([]aiDecision{}, m.decisions...)}
	if !m.enforce {
		s.Action = "observe"
	}
	if m.cfg.DashboardFile != "" {
		if m.provider == nil {
			s.Provider, s.Model, s.Action, s.Health = "", "", "off", "off"
		} else {
			s.Provider, s.Model = m.provider.provider, m.provider.model
		}
	}
	if m.paused.After(now) {
		end := m.paused.UTC()
		s.PausedUntil = &end
		s.Health = m.failure
	}
	if m.day.Equal(now.UTC().Truncate(24 * time.Hour)) {
		s.CallsToday = m.today
	}
	s.ActiveCooldowns = m.active(now)
	s.ActivePacing = len(m.pacing)
	s.Agents = m.agents
	if s.Action == "off" {
		for i := range s.Agents {
			s.Agents[i].Enabled = false
			s.Agents[i].Model = ""
		}
	}
	s.Agents[trafficAgent].Active = len(m.running)
	slices.Reverse(s.Decisions)
	return s
}
