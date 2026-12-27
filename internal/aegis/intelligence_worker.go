package aegis

import (
	"context"
	"crypto/rand"
	"errors"
	"hash/maphash"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type memorySnapshot struct {
	data   *defenseMemory
	synced time.Time
}

type investigationJob struct {
	id, lease string
	evidence  incidentEvidence
}

type intelligenceEngine struct {
	collector    evidenceCollector
	g            *guard
	store        stateBackend
	policy, boot string
	gate         chan struct{}
	cache        atomic.Pointer[memorySnapshot]
	degraded     atomic.Bool
	jobs         chan investigationJob
	busy         atomic.Bool
	// The single polling worker owns the outbox. Retain a failed batch under
	// its original sequence even when a successful write loses its response.
	// Protected by gate. A lost acknowledgement may still have committed
	// this snapshot. Carry local sets forward only for the matching sequence.
	attempt *defenseMemory
	pending *evidenceBatch
	seq     uint64
}

func newIntelligenceEngine(g *guard, store stateBackend) *intelligenceEngine {
	return &intelligenceEngine{
		collector: evidenceCollector{seed: maphash.MakeSeed(), failures: newClientTable[failureWindow](min(g.config.MaxTrackedClients, 4096)), rows: make(map[sampleKey]collectedTrace), instance: g.config.Intelligence.Instance},
		g:         g, store: store, policy: policyRevision(g.config), boot: rand.Text(), gate: make(chan struct{}, 1), jobs: make(chan investigationJob, 1),
	}
}

// Merge only local working sets into freshly validated storage. Never
// mutate a published snapshot or share a set between transaction attempts.
func (s *defenseMemory) inheritSources(previous *defenseMemory, now time.Time) {
	byID := map[string]sourceSet{}
	for _, i := range slices.Concat(previous.Cases, previous.Pending) {
		if i.open(now) {
			byID[i.ID] = i.local
		}
	}
	for _, i := range slices.Concat(s.Cases, s.Pending) {
		i.local = maps.Clone(byID[i.ID])
	}
	for k, b := range s.Baselines {
		if old := previous.Baselines[k]; old != nil && len(old.local) > 0 {
			b.local = map[int64]sourceSet{}
			for _, p := range b.Pending {
				b.local[p.Start] = maps.Clone(old.local[p.Start])
			}
		}
	}
}

// Publish only the committed snapshot. The transform can be repeated when a
// peer wins a conditional write, and must never perform external actions.
func (w *intelligenceEngine) transact(ctx context.Context, fn func(*defenseMemory, time.Time) (bool, error)) error {
	select {
	case w.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-w.gate }()
	var committed *memorySnapshot
	err := w.store.Update(ctx, func(raw []byte) ([]byte, error) {
		now := w.g.now().UTC()
		s, err := loadMemory(raw, w.g.config, now)
		if err != nil {
			return nil, err
		}
		if w.attempt != nil && s.Members[w.boot].Sequence == w.attempt.Members[w.boot].Sequence {
			s.inheritSources(w.attempt, now)
		} else if prev := w.cache.Load(); prev != nil {
			s.inheritSources(prev.data, now)
		}
		write, err := fn(s, now)
		if err != nil {
			return nil, err
		}
		committed = &memorySnapshot{s, now}
		if !write {
			return nil, nil
		}
		return marshalMemory(s)
	})
	if err != nil {
		if !errors.Is(err, errNoIncident) && !errors.Is(err, errReviewConflict) {
			if committed != nil {
				w.attempt = committed.data
			}
			w.degraded.Store(true)
		}
		return err
	}
	w.attempt = nil
	w.cache.Store(committed)
	w.degraded.Store(false)
	if w.g.config.Intelligence.ShareChallenges {
		enabled := w.g.config.AnonymousChallenges
		if choice := committed.data.Switch; choice != nil && choice.Policy == w.policy {
			enabled = choice.Enabled
		}
		w.g.setChallenges(enabled)
	}
	return nil
}

func (w *intelligenceEngine) tick(ctx context.Context, repo *repositoryMonitor, stopping bool) error {
	if w.pending == nil {
		w.seq++
		w.pending = &evidenceBatch{rows: w.collector.take(), seq: w.seq}
	}
	cfg := w.g.config
	var high int
	if cfg.Dashboard != nil && cfg.Dashboard.Repository != nil && cfg.Dashboard.Repository.AIReview {
		if r := repo.snapshot(); r != nil && r.State == "complete" {
			high = r.High
		}
	}
	var job *investigationJob
	err := w.transact(ctx, func(s *defenseMemory, now time.Time) (bool, error) {
		job = nil
		m, exists := s.Members[w.boot]
		if !exists && len(s.Members) >= 256 {
			return false, errors.New("replica capacity reached")
		}
		if exists && m.Sequence >= w.pending.seq {
			return false, nil
		}
		if len(w.pending.rows) == 0 && exists && !stopping && now.Sub(m.Last) < 10*time.Second {
			// Read shared controls on every poll. No disk write on idle polls.
			return false, nil
		}
		s.Members[w.boot] = replica{cfg.Intelligence.Instance, w.policy, w.pending.seq, now, stopping}
		s.ingest(cfg, w.policy, w.pending.rows, now)
		if !stopping && cfg.AI != nil && cfg.AI.ReviewIncidents && !w.busy.Load() &&
			(cfg.AI.DashboardFile == "" || w.g.ai.canInvestigate()) {
			job = s.claimInvestigation(w.policy, cfg.Intelligence.Instance, high, now)
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	w.pending = nil
	if job != nil {
		w.busy.Store(true)
		w.jobs <- *job
	}
	return nil
}

// A persisted lease prevents two nodes from sending the same review. A
// fresh worker may take over after a crash. Only one review is in flight per
// node, with bounded retries for a busy provider and no enforcement access.
func (s *defenseMemory) claimInvestigation(policy, instance string, high int, now time.Time) *investigationJob {
	for _, i := range s.Cases {
		if i.Policy != policy || auditScope(i.Scope) || !i.open(now) {
			continue
		}
		e := i.Evidence
		if e.AccessDenials+e.Pressure+e.PolicyViolations+e.Collection+e.BaselineAlerts == 0 {
			continue
		}
		if e.Events < 3 && e.BaselineAlerts == 0 && i.Codes["database_exposure"] == 0 {
			continue
		}
		if a := i.Investigation; a != nil {
			if a.State != "pending" && a.State != "deferred" || now.Sub(a.Started) < 30*time.Second {
				continue
			}
		}
		e.HighFindings = high
		lease := rand.Text()
		i.Investigation = &investigation{State: "pending", Owner: instance, Lease: lease, Started: now, Input: e}
		i.Revision++
		return &investigationJob{i.ID, lease, e}
	}
	return nil
}

func (w *intelligenceEngine) finishInvestigation(ctx context.Context, job investigationJob, advice incidentAdvice, result error) error {
	return w.transact(ctx, func(s *defenseMemory, now time.Time) (bool, error) {
		i := s.find(job.id)
		if i == nil || i.Investigation == nil || i.Investigation.Lease != job.lease {
			return false, nil
		}
		a := i.Investigation
		a.Lease = ""
		switch {
		case !i.open(now) || now.Sub(a.Started) > 30*time.Second:
			a.State = "superseded"
		case errors.Is(result, errAgentBusy) || errors.Is(result, errAgentPaused) || errors.Is(result, errAgentBudget):
			a.State = "deferred"
		case result != nil || !validIncidentAdvice(advice):
			a.State = "failed"
		default:
			a.State = "complete"
			a.Advice = &advice
		}
		i.Revision++
		return true, nil
	})
}

func (w *intelligenceEngine) start(repo *repositoryMonitor) func() error {
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	workers.Go(func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for ctx.Err() == nil {
			poll, done := context.WithTimeout(ctx, 4*time.Second)
			_ = w.tick(poll, repo, false)
			done()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	if w.g.config.AI != nil && w.g.config.AI.ReviewIncidents {
		workers.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-w.jobs:
					a, err := w.g.ai.investigate(ctx, job.evidence)
					save, done := context.WithTimeout(ctx, 4*time.Second)
					_ = w.finishInvestigation(save, job, a, err)
					done()
					w.busy.Store(false)
				}
			}
		})
	}
	return func() error {
		cancel()
		workers.Wait()
		flush, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if w.pending != nil {
			if err := w.tick(flush, repo, true); err != nil {
				return err
			}
		}
		return w.tick(flush, repo, true)
	}
}
