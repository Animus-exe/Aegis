package aegis

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aegis/honey/decoys"
)

// The original site policy stays immutable. Each request takes one snapshot,
// including the matcher, renderer and admission policy for this revision.
type decoyControl struct {
	current   atomic.Pointer[decoyRuntime]
	change    sync.Mutex
	pool      decoys.Capacity
	analytics *decoyAnalytics
}
type decoySettings struct {
	Revision  uint64 `json:"revision"`
	Enabled   bool   `json:"enabled"`
	Prefix    string `json:"prefix"`
	Level     string `json:"level"`
	Intensity string `json:"intensity"`
}
type decoyRuntime struct {
	settings decoySettings
	policy   *AgentCanaryPolicy
	server   *decoys.Server
	shield   *decoyShield
	hold     int
}
type decoyShield struct {
	tracker *accessTracker
	policy  AccessProbePolicy
}
type decoyPreset struct {
	Bits, MaxBits, Rounds, Delay, MaxDelay, Drip, Session, Paths, Pause int
}

var decoyPresets = map[string]decoyPreset{
	"low":    {12, 16, 5000, 50, 500, 2, 10, 24, 5},
	"medium": {18, 22, 25000, 150, 1500, 5, 30, 16, 10},
	"high":   {22, 26, 100000, 300, 3000, 10, 60, 10, 15},
}

func (c *Config) publicDashboard() bool {
	return !c.logsOnly && c.Dashboard != nil && (c.Routes == nil || slices.ContainsFunc(c.Routes, func(r Route) bool { return r.Access == "public" }))
}

func (c *Config) canGuardDecoys() bool {
	return c.Mode == "enforce" && strings.HasPrefix(c.PublicOrigin, "https://")
}

func (c *Config) initialDecoys() decoySettings {
	s := decoySettings{Level: "interactive", Intensity: "medium"}
	if p := c.AgentCanary; p != nil && p.Decoys != nil {
		s.Enabled, s.Prefix = true, p.Decoys.Prefix
		s.Level, s.Intensity = p.Decoys.Level, p.Decoys.Intensity
	}
	return s
}

func validDecoyChoice(level, intensity string) bool {
	_, known := decoyPresets[intensity]
	return (level == "monitor" || level == "interactive" || level == "guarded") &&
		(known || intensity == "custom" && level == "interactive")
}

func (c *Config) decoyRuntime(s decoySettings, timeout time.Duration, pool *decoys.Capacity) (*decoyRuntime, error) {
	rt := &decoyRuntime{settings: s, policy: c.AgentCanary}
	if rt.policy != nil {
		rt.hold = rt.policy.CooldownSeconds
	}
	if !s.Enabled && s.Prefix == "" {
		return rt, nil
	}
	if !validDecoyChoice(s.Level, s.Intensity) || s.Level == "guarded" && !c.canGuardDecoys() {
		return nil, errors.New("choose a supported level and intensity. Guarded requires HTTPS and enforcement")
	}
	var p AgentCanaryPolicy
	if rt.policy != nil {
		p = *rt.policy
	}
	var d DecoyPolicy
	if p.Decoys != nil {
		d = *p.Decoys
		if d.Prefix != s.Prefix {
			return nil, errors.New("the configured mount must stay reserved")
		}
	} else {
		if s.Prefix == "/" || s.Intensity == "custom" {
			return nil, errors.New("choose a dedicated directory and preset")
		}
		raw, _ := json.Marshal(map[string]string{"prefix": s.Prefix})
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, err
		}
		if d.key == "/robots.txt" {
			return nil, errors.New("keep the existing crawler policy")
		}
		// A directory already reserved for local 404s can be upgraded in place.
		p.Directories = slices.DeleteFunc(slices.Clone(p.Directories), func(raw string) bool {
			key, err := c.canaryKey(raw)
			return err == nil && key == d.key
		})
	}
	rt.settings.Prefix = d.Prefix
	d.Level, d.Intensity = s.Level, s.Intensity
	p.Decoys = &d
	copyConfig := *c
	copyConfig.AgentCanary = &p
	if err := copyConfig.compileAgentCanary(); err != nil {
		return nil, err
	}
	rt.policy = &p
	if !s.Enabled || s.Level == "monitor" {
		return rt, nil
	}
	if preset, ok := decoyPresets[s.Intensity]; ok {
		// Operator-supplied resource ceilings still apply to every preset.
		d.PowMaxBits = min(preset.MaxBits, d.PowMaxBits)
		d.PowMinBits = min(preset.Bits, d.PowMaxBits, d.PowMinBits)
		d.HashRounds = min(preset.Rounds, d.HashRounds)
		d.MaxDripSeconds = min(preset.Drip, d.MaxDripSeconds)
		d.BaseDelayMs = min(preset.Delay, d.BaseDelayMs)
		d.MaxDelayMs = min(preset.MaxDelay, d.MaxDelayMs)
		if s.Level == "guarded" {
			if rt.hold == 0 {
				rt.hold = preset.Session
			}
			rt.shield = &decoyShield{
				tracker: &accessTracker{seed: maphash.MakeSeed(), addresses: newClientTable[*accessHistory](c.MaxTrackedClients)},
				policy:  AccessProbePolicy{Action: "throttle", DistinctPaths: preset.Paths, WindowSeconds: 60, CooldownSeconds: preset.Pause},
			}
		}
	}
	rt.server = d.server(timeout, pool)
	return rt, nil
}

// Count distinct missing and denied public paths independently of decoy
// engagement, client labels and cookie retention. Keep only keyed digests.
func (s *decoyShield) attempt(client string) accessAttempt {
	return accessAttempt{address: s.tracker.key("public", client)}
}
func (s *decoyShield) denied(g *requestGuard, client, path string) {
	if s == nil {
		return
	}
	triggered, full := s.tracker.denied(s.attempt(client), &s.policy, pathKey(path), g.now())
	if triggered {
		g.signal("decoy_probe_limit")
	}
	if full {
		g.signal("decoy_probe_table_full")
	}
}

var (
	errDecoyStore    = errors.New("check the private dashboard.decoyFile, site and reserved directory")
	errDecoyRevision = errors.New("decoy settings changed. Refresh before applying")
)

type savedDecoys struct {
	Site     string        `json:"site"`
	Settings decoySettings `json:"settings"`
}

func (c *Config) decoyFile() string {
	if c.Dashboard == nil {
		return ""
	}
	return c.Dashboard.DecoyFile
}

func (c *Config) validateDashboardFiles() error {
	var files []string
	if a := c.AI; a != nil {
		files = append(files, a.KeyFile, a.DashboardFile)
	}
	if i := c.Intelligence; i != nil {
		files = append(files, i.TokenFile, i.File, i.File+".lock")
	}
	if n := c.Notifications; n != nil {
		if slices.Contains(files, n.SecretFile) || c.Dashboard != nil && n.SecretFile == c.Dashboard.TokenFile {
			return errors.New("use a dedicated notifications.secretFile")
		}
		files = append(files, n.SecretFile)
	}
	if c.Dashboard == nil {
		return nil
	}
	files = append(files, c.Dashboard.TokenFile)
	if t := c.Dashboard.Traffic; t != nil {
		for _, input := range t.Inputs {
			if slices.Contains(files, input.File) {
				return errors.New("use a separate file for each traffic input, credential and state file")
			}
			files = append(files, input.File)
		}
	}
	for _, file := range []string{c.decoyFile(), c.Dashboard.SandboxFile} {
		if file == "" {
			continue
		}
		if !secretPath(file) || slices.Contains(files, file) || slices.Contains(files, file+".lock") {
			return errors.New("dashboard.decoyFile and dashboard.sandboxFile require separate, clean absolute paths")
		}
		files = append(files, file, file+".lock")
	}
	if t := c.Dashboard.Traffic; t != nil && t.HistoryFile != "" {
		for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
			if slices.Contains(files, t.HistoryFile+suffix) {
				return errors.New("use a separate dashboard.traffic.historyFile and SQLite sidecars")
			}
		}
	}
	return nil
}

func (c *Config) readDecoyState(raw []byte) (decoySettings, error) {
	if raw == nil {
		return c.initialDecoys(), nil
	}
	var saved savedDecoys
	if len(raw) > 4096 || !json.Valid(raw) {
		return decoySettings{}, errDecoyStore
	}
	fields, err := decodeObject(raw, &saved)
	if err != nil || len(fields) != 2 || saved.Site != fmt.Sprintf("%x", sha256.Sum256([]byte(c.PublicOrigin))) ||
		saved.Settings.Prefix == "" || saved.Settings.Revision == 0 || !c.publicDashboard() {
		return decoySettings{}, errDecoyStore
	}
	return saved.Settings, nil
}

func (c *Config) loadDecoyRuntime(ctx context.Context, timeout time.Duration, pool *decoys.Capacity) (*decoyRuntime, error) {
	if c.logsOnly {
		return nil, nil
	}
	s := c.initialDecoys()
	if file := c.decoyFile(); file != "" {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		err := stateFile(file).Update(ctx, func(raw []byte) ([]byte, error) {
			var err error
			s, err = c.readDecoyState(raw)
			return nil, err
		})
		if err != nil {
			return nil, errDecoyStore
		}
	}
	return c.decoyRuntime(s, timeout, pool)
}

func (g *guard) saveDecoys(ctx context.Context, s decoySettings) error {
	if !g.config.publicDashboard() {
		return errors.New("decoy changes require a dashboard and a public site")
	}
	if !g.decoys.change.TryLock() {
		return errDecoyRevision
	}
	defer g.decoys.change.Unlock()
	prior := g.decoys.current.Load()
	if prior == nil || prior.settings.Revision != s.Revision {
		return errDecoyRevision
	}
	// A disabled mount stays reserved. Never route an old challenge POST to
	// the application as a side effect of switching off generated content.
	if s.Prefix == "" || prior.settings.Prefix != "" && s.Prefix != prior.settings.Prefix || !s.Enabled && prior.settings.Prefix == "" {
		return errors.New("select an unused mount or retain the current one")
	}
	s.Revision++
	next, err := g.config.decoyRuntime(s, g.timeout, &g.decoys.pool)
	if err != nil {
		return err
	}
	if prior.shield != nil && next.shield != nil {
		next.shield.tracker = prior.shield.tracker
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if file := g.config.decoyFile(); file != "" {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		err := stateFile(file).Update(ctx, func(raw []byte) ([]byte, error) {
			old, err := g.config.readDecoyState(raw)
			if err != nil {
				return nil, err
			}
			if old != prior.settings {
				return nil, errDecoyRevision
			}
			return json.Marshal(savedDecoys{fmt.Sprintf("%x", sha256.Sum256([]byte(g.config.PublicOrigin))), next.settings})
		})
		if errors.Is(err, errDecoyRevision) {
			return errDecoyRevision
		}
		if err != nil {
			return errDecoyStore
		}
	}
	g.decoys.current.Store(next)
	if s.Enabled {
		g.signal("decoys_enabled")
	} else {
		g.signal("decoys_disabled")
	}
	return nil
}
