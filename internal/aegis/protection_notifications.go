package aegis

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

const notificationPoll = 30 * time.Second

// Compare states, not counters. A burst of identical events should yield a
// single change notice. The next summary includes the full counter deltas.
type protectionState struct {
	mode, level, challenges, decoys string
	traffic, priority, posture      string
	ai                              string
	limited                         bool
}

func (g *guard) currentMode(now time.Time) string {
	if g.config.logsOnly {
		return "logs-only"
	}
	if g.sandbox.active(now) {
		return "sandbox"
	}
	return g.config.Mode
}

func (g *guard) notificationState(now time.Time, repo *repositoryMonitor) protectionState {
	p := g.protection()
	s := protectionState{mode: g.currentMode(now), level: p.Level, decoys: "off", challenges: "off", ai: "off"}
	if p.ChallengesEnabled {
		s.challenges = "on"
	}
	if rt := g.decoys.current.Load(); rt != nil && rt.settings.Enabled {
		s.decoys = rt.settings.Level
	}
	// Read only the decisions needed for the same assessment as the dashboard.
	// A background status poll must not advance the AI admission clock.
	var ai aiStatus
	if m := g.ai; m != nil {
		m.mu.Lock()
		ai.Decisions = slices.Clone(m.decisions)
		m.mu.Unlock()
		slices.Reverse(ai.Decisions)
		if h := g.protectionHealth(now); h != nil {
			s.ai = h.Mode + " · " + h.State
			if h.Reason != "" {
				s.ai += " (" + h.Reason + ")"
			}
		}
	}
	events := g.events.snapshot()
	d := assessDefense(now, repo.snapshot(), events, ai)
	d.includeMonitored(now, g.traffic.snapshot(now), s.mode == "logs-only" || s.mode == "monitor")
	s.traffic, s.posture, s.limited = d.Traffic, d.Posture, d.Truncated
	for _, event := range events.Entries {
		if !event.At.Before(now.Add(-defenseWindow)) && !event.At.After(now) && priorityRank(event.Severity) > priorityRank(s.priority) {
			s.priority = event.Severity
		}
	}
	return s
}

func priorityRank(severity string) int {
	switch severity {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

type notificationReason struct {
	action, code string
	rank         int
	count        int64
}

// Use lifetime counters for totals even if events rolled out of the journal.
// Only emit reason codes explicitly recognized by the protection log.
func notificationActivity(current, previous Metrics) string {
	var reasons []notificationReason
	delta := func(action string, after, before map[string]int64) int64 {
		var sum int64
		for code, count := range after {
			n := count - before[code]
			if n <= 0 {
				continue
			}
			severity := protectionSeverity(code, action)
			if severity != "" {
				reasons = append(reasons, notificationReason{action, code, priorityRank(severity), n})
			}
			sum += n
		}
		return sum
	}
	blocked := delta("blocked", current.Rejected, previous.Rejected)
	observed := delta("observed", current.Observed, previous.Observed)
	delta("signal", current.Signals, previous.Signals)
	slices.SortFunc(reasons, func(a, b notificationReason) int {
		return cmp.Or(cmp.Compare(b.rank, a.rank), cmp.Compare(b.count, a.count), cmp.Compare(a.code, b.code), cmp.Compare(a.action, b.action))
	})
	var text strings.Builder
	fmt.Fprintf(&text, "%d requests · %d blocked · %d observed · %d upstream failures",
		current.Requests-previous.Requests, blocked, observed, current.UpstreamFailures-previous.UpstreamFailures)
	for _, r := range reasons[:min(4, len(reasons))] {
		fmt.Fprintf(&text, "\n%s · %s × %d", r.action, r.code, r.count)
	}
	return text.String()
}

func (s protectionState) message(title string, now, since time.Time, current, previous Metrics) string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s · %s\nProtection %s · %s · challenges %s · decoys %s\nAI reviews %s",
		title, now.UTC().Format(time.RFC3339), s.mode, s.level, s.challenges, s.decoys, s.ai)
	fmt.Fprintf(&text, "\nTraffic (5 min) %s", strings.ReplaceAll(s.traffic, "_", " "))
	if s.priority != "" {
		fmt.Fprintf(&text, " · %s review priority", s.priority)
	}
	if s.limited {
		text.WriteString(" · partial history")
	}
	if s.posture != "unchecked" {
		fmt.Fprintf(&text, "\nSite checks %s", strings.ReplaceAll(s.posture, "_", " "))
	}
	if !since.IsZero() || current.Requests > 0 {
		period := "Since startup"
		if !since.IsZero() {
			period = "Last " + now.Sub(since).Round(time.Second).String()
		}
		fmt.Fprintf(&text, "\n%s · %s", period, notificationActivity(current, previous))
	}
	return text.String()
}

// One worker owns the cursor. Keep the last acknowledged totals on failure
// and retry with a fresh summary instead of queueing messages during outages.
type notificationCursor struct {
	last, retry time.Time
	backoff     time.Duration
	state       protectionState
	totals      Metrics
}

func (n *notifier) update(ctx context.Context, g *guard, repo *repositoryMonitor, cur *notificationCursor, stopping bool) {
	now := g.now().UTC()
	if !stopping && now.Before(cur.retry) {
		return
	}
	if n.cfg.Mode == "high" {
		if !stopping {
			n.alertHigh(ctx, g.intelligence, cur, now)
		}
		return
	}
	state := g.notificationState(now, repo)
	title := "Protection update"
	switch {
	case stopping:
		title = "Proxy stopped"
	case !cur.retry.IsZero():
		title = "Current status"
	case cur.last.IsZero():
		title = "Proxy started"
	case state != cur.state:
	case n.cfg.SummaryMinutes > 0 && now.Sub(cur.last) >= time.Duration(n.cfg.SummaryMinutes)*time.Minute:
		title = "Protection summary"
	default:
		return
	}
	g.mu.Lock()
	totals := g.totalsLocked()
	g.mu.Unlock()
	err := n.post(ctx, state.message(title, now, cur.last, totals, cur.totals))
	n.recordDelivery(cur, now, state, totals, err)
}

func (n *notifier) recordDelivery(cur *notificationCursor, now time.Time, state protectionState, totals Metrics, err error) {
	status := *n.status()
	if err != nil {
		status.Failed++
		status.LastError = err.Error()
		cur.backoff = min(5*time.Minute, max(notificationPoll, cur.backoff*2))
		cur.retry = now.Add(cur.backoff)
	} else {
		status.Sent++
		status.LastSentAt, status.LastError = &now, ""
		*cur = notificationCursor{last: now, state: state, totals: totals}
	}
	n.delivery.Store(&status)
}

// No chat calls run on request handlers or the metrics reporting loop.
func (n *notifier) start(parent context.Context, g *guard, repo *repositoryMonitor) func(bool) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	var cur notificationCursor
	go func() {
		defer close(done)
		poll := notificationPoll
		if n.cfg.Mode == "high" {
			poll = 2 * time.Second
		}
		ticker := time.NewTicker(poll)
		defer ticker.Stop()
		for ctx.Err() == nil {
			n.update(ctx, g, repo, &cur, false)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func(shutdown bool) {
		cancel()
		<-done
		if !shutdown {
			return
		}
		final, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		n.update(final, g, repo, &cur, true)
	}
}
