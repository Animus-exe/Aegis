package aegis

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

// Shared across replicas and restarts. Keep delivery bookkeeping out of
// reports and don't invalidate an operator's review revision on delivery.
type incidentDelivery struct {
	Sent  bool      `json:"sent"`
	Lease string    `json:"lease,omitempty"`
	After time.Time `json:"after"`
}

func (d *incidentDelivery) valid() bool {
	if d.Sent {
		return d.Lease == "" && d.After.IsZero()
	}
	return (d.Lease == "" || validID(d.Lease)) && !d.After.IsZero()
}

func (s *defenseMemory) nextAlert(policy string, now time.Time) *incident {
	for _, i := range s.Cases {
		if i.Policy != policy || !i.open(now) || i.Alert != nil && (i.Alert.Sent || now.Before(i.Alert.After)) {
			continue
		}
		if level, _ := i.priority(); level == "high" {
			return i
		}
	}
	return nil
}

// Use only fixed codes, counts and a random incident ID. Route names,
// public origins and instance names remain in the local operator report.
func (i *incident) alertMessage(now time.Time) string {
	report := i.report(now)
	label := strings.ReplaceAll(i.Trigger, "_", " ")
	if auditScope(i.Scope) {
		label = i.auditLabel()
	}
	if i.Trigger == "password_guessing" {
		label = "Possible password guessing"
	}
	sources := "source count unavailable"
	if i.Sources != 0 {
		sources = counted(i.Sources, "source")
		if i.SourcesApproximate {
			sources += " (estimated)"
		}
	}
	return fmt.Sprintf("High severity · %s · %s\n%s · %s · %s\n%s", label, i.ID,
		counted(i.Evidence.Events, "event"), sources, strings.ReplaceAll(report.Reason, "_", " "), report.NextStep)
}

func (n *notifier) alertHigh(ctx context.Context, w *intelligenceEngine, cur *notificationCursor, now time.Time) {
	snap := w.cache.Load()
	if snap == nil || snap.data.nextAlert(w.policy, now) == nil {
		return
	}
	// A stale snapshot can only initiate a check. Re-evaluate severity
	// under the shared transaction and send only after the lease commits.
	lease := rand.Text()
	var id, message string
	claim, cancel := context.WithTimeout(ctx, 4*time.Second)
	err := w.transact(claim, func(s *defenseMemory, at time.Time) (bool, error) {
		id = ""
		i := s.nextAlert(w.policy, at)
		if i == nil {
			return false, nil
		}
		i.Alert = &incidentDelivery{Lease: lease, After: at.Add(30 * time.Second)}
		id, message = i.ID, i.alertMessage(at)
		return true, nil
	})
	cancel()
	if err != nil || id == "" {
		return
	}
	err = n.post(ctx, message)
	n.recordDelivery(cur, now, protectionState{}, Metrics{}, err)
	// Complete an acknowledged delivery even if shutdown raced the POST.
	save, done := context.WithTimeout(context.Background(), 4*time.Second)
	defer done()
	_ = w.transact(save, func(s *defenseMemory, at time.Time) (bool, error) {
		i := s.find(id)
		if i == nil || i.Alert == nil || i.Alert.Lease != lease {
			return false, nil
		}
		i.Alert = &incidentDelivery{Sent: err == nil}
		if err != nil {
			i.Alert.After = at.Add(cur.backoff)
		}
		return true, nil
	})
}
