package aegis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync"
	"time"
	"unicode"
)

type RepositoryConfig struct {
	Path            string `json:"path"`
	IntervalSeconds int    `json:"intervalSeconds,omitempty"`
	SARIFFile       string `json:"sarifFile,omitempty"`
	ServerSARIFFile string `json:"serverSarifFile,omitempty"`
	AIReview        bool   `json:"aiReview,omitempty"`
}

func validSARIFPath(name string) bool {
	return fs.ValidPath(name) && !strings.ContainsAny(name, ":\\") && strings.IndexFunc(name, unicode.IsControl) < 0 &&
		(strings.HasSuffix(name, ".sarif") || strings.HasSuffix(name, ".sarif.json"))
}

func (c *RepositoryConfig) validate() error {
	if !secretPath(c.Path) {
		return errors.New("repository.path must be a clean, absolute directory other than the filesystem root")
	}
	if c.IntervalSeconds < 60 || c.IntervalSeconds > 86400 {
		return errors.New("repository.intervalSeconds must be 60 to 86400")
	}
	if c.SARIFFile != "" && !validSARIFPath(c.SARIFFile) {
		return errors.New("sarifFile must be a relative .sarif or .sarif.json path inside the repository")
	}
	if c.ServerSARIFFile != "" {
		if !validSARIFPath(c.ServerSARIFFile) {
			return errors.New("serverSarifFile must be a relative .sarif or .sarif.json path inside the repository")
		}
		if c.ServerSARIFFile == c.SARIFFile {
			return errors.New("source and server SARIF reports must be different files")
		}
	}
	return nil
}
func (c *RepositoryConfig) UnmarshalJSON(raw []byte) error {
	*c = RepositoryConfig{IntervalSeconds: 900}
	if _, err := decodeObject(raw, c); err != nil {
		return err
	}
	return c.validate()
}

type repoFinding struct {
	New      bool   `json:"new,omitempty"`
	Severity string `json:"severity"`
	Rule     string `json:"rule"`
	File     string `json:"file"`
	Advice   string `json:"advice"`
	Source   string `json:"source"`
	Line     int    `json:"line,omitempty"`
}

type repositoryStatus struct {
	WindowsUpdates    []windowsUpdateCheck `json:"windowsUpdates,omitempty"`
	WindowsUnverified bool                 `json:"windowsUnverified,omitempty"`
	Changes           *repositoryChanges   `json:"changes,omitempty"`
	State             string               `json:"state"`
	Running           bool                 `json:"running"`
	CheckedAt         *time.Time           `json:"checkedAt,omitempty"`
	NextCheck         *time.Time           `json:"nextCheck,omitempty"`
	ReportAt          *time.Time           `json:"reportAt,omitempty"`
	ServerReportAt    *time.Time           `json:"serverReportAt,omitempty"`
	Entries           int                  `json:"entries"`
	FilesChecked      int                  `json:"filesChecked"`
	Total             int                  `json:"total"`
	Skipped           int                  `json:"skipped"`
	High              int                  `json:"high"`
	Medium            int                  `json:"medium"`
	Low               int                  `json:"low"`
	Findings          []repoFinding        `json:"findings"`
	Issues            []string             `json:"issues,omitempty"`
	AIReview          *repositoryReview    `json:"aiReview,omitempty"`
}

func checkRepository(parent context.Context, cfg *RepositoryConfig) repositoryStatus {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	result := inspectRepository(ctx, cfg)
	now := time.Now().UTC()
	result.CheckedAt = &now
	if result.Findings == nil {
		result.Findings = []repoFinding{}
	}
	checkDate := func(report *time.Time, warning string) {
		if report == nil || now.Sub(*report) <= 24*time.Hour && !report.After(now.Add(5*time.Minute)) {
			return
		}
		result.Issues = append(result.Issues, warning)
		if result.State == "complete" {
			result.State = "partial"
		}
	}
	checkDate(result.ReportAt, "Check the source SARIF report date. Use a fresh report for the current revision.")
	checkDate(result.ServerReportAt, "Check the server SARIF report date. Use a fresh report for the deployed configuration.")
	result.finishWindowsChecks()
	return result
}

func cliRepository(ctx context.Context, args []string, out io.Writer) error {
	cfg := RepositoryConfig{Path: args[0], IntervalSeconds: 900}
	if len(args) == 3 && args[1] == "--server-sarif" {
		cfg.ServerSARIFFile = args[2]
	} else if len(args) >= 2 {
		cfg.SARIFFile = args[1]
		if len(args) == 3 {
			cfg.ServerSARIFFile = args[2]
		}
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	result := checkRepository(ctx, &cfg)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		return err
	}
	if result.State != "complete" {
		return errors.New("repository check incomplete, see issues in the report")
	}
	return nil
}

// One scanner owns each checkout. Only completed snapshots reach the status
// API. Neither a poll nor a visitor request waits for disk I/O.
type repositoryMonitor struct {
	mu         sync.Mutex
	last       repositoryStatus
	manual     chan struct{}
	allowAfter time.Time
}

func (m *repositoryMonitor) snapshot() *repositoryStatus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.last
	if s.AIReview.retired() {
		s.AIReview = &repositoryReview{State: "paused"}
	}
	return &s
}

func (m *repositoryMonitor) begin() {
	m.last.Running = true
	if m.last.AIReview != nil {
		m.last.AIReview = &repositoryReview{State: "pending"}
	}
}

func (m *repositoryMonitor) request(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.Before(m.allowAfter) {
		return int((m.allowAfter.Sub(now) + time.Second - 1) / time.Second)
	}
	if m.last.Running {
		return 3
	}
	m.begin()
	m.allowAfter = now.Add(30 * time.Second)
	m.manual <- struct{}{}
	return 0
}

func startRepository(parent context.Context, cfg *RepositoryConfig, provider ...*aiMonitor) (*repositoryMonitor, func()) {
	if cfg == nil {
		return nil, func() {}
	}
	m := &repositoryMonitor{manual: make(chan struct{}, 1), last: repositoryStatus{State: "pending", Running: true, Findings: []repoFinding{}}}
	var reviewer repositoryReviewer
	if cfg.AIReview {
		m.last.AIReview = &repositoryReview{State: "pending"}
		if len(provider) == 1 {
			reviewer.ai = provider[0]
		}
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		interval := time.Duration(cfg.IntervalSeconds) * time.Second
		var baseline findingBaseline
		for ctx.Err() == nil {
			result := checkRepository(ctx, cfg)
			baseline.compare(&result)
			next := result.CheckedAt.Add(interval)
			result.NextCheck = &next
			if cfg.AIReview {
				// Publish the new local findings before any provider I/O. The
				// worker owns this pass until the matching review finishes.
				m.mu.Lock()
				m.last = result
				m.last.AIReview = &repositoryReview{State: "pending"}
				m.last.Running = true
				m.mu.Unlock()
				result.AIReview = reviewer.review(ctx, result)
			}
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			m.last = result
			m.mu.Unlock()
			timer := time.NewTimer(time.Until(next))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-m.manual:
				timer.Stop()
			case <-timer.C:
				m.mu.Lock()
				// A simultaneous manual check can use this same pass.
				select {
				case <-m.manual:
				default:
				}
				m.begin()
				m.mu.Unlock()
			}
		}
	}()
	return m, func() { cancel(); <-done }
}
