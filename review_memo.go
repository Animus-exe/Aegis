package main

import "time"

// The provider, prompt and model are fixed for the lifetime of a monitor.
// A cache entry contains only the exact numeric input and validated verdict.
// Admission state and decisions are always recomputed for the current scope.
// All accesses take place under aiMonitor.mu.
const reviewLifetime = 5 * time.Minute
const reviewCapacity = 64

type memoEntry struct {
	verdict aiVerdict
	until   time.Time
}

type reviewMemo struct {
	pending map[aiEvidence]bool
	entries map[aiEvidence]memoEntry
}

func (c *reviewMemo) busy(e aiEvidence) bool { return c.pending[e] }

func (c *reviewMemo) begin(e aiEvidence) {
	if c.pending == nil {
		c.pending = make(map[aiEvidence]bool)
	}
	c.pending[e] = true
}

func (c *reviewMemo) get(e aiEvidence, now time.Time) *aiVerdict {
	if v, ok := c.entries[e]; ok && v.until.After(now) {
		return &v.verdict
	}
	return nil
}

func (c *reviewMemo) complete(e aiEvidence, v aiVerdict, now time.Time, valid bool) {
	if !c.pending[e] {
		return
	}
	delete(c.pending, e)
	// Legacy two-field replies do not carry a classification.
	if !valid || v.Assessment == "" {
		return
	}
	if c.entries == nil {
		c.entries = make(map[aiEvidence]memoEntry)
	}
	if len(c.entries) >= reviewCapacity {
		var oldest aiEvidence
		var deadline time.Time
		for k, item := range c.entries {
			if deadline.IsZero() || item.until.Before(deadline) {
				oldest, deadline = k, item.until
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[e] = memoEntry{v, now.Add(reviewLifetime)}
}

// An address can represent many visitors. By default only an Aegis-signed
// anonymous session can be restricted before the local policy checks.
func (m *aiMonitor) fullScope(key string) bool {
	return len(key) > 0 && key[0] == signedScope || m.cfg.AllowAddressEnforcement
}
