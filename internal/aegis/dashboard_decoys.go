package aegis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

const decoyPath = "/api/decoys"
const decoySuggestPath = decoyPath + "/suggest"

type guardedLimits struct {
	Distinct int `json:"distinct"`
	Pause    int `json:"pause"`
	Session  int `json:"session"`
}

type decoyStatus struct {
	Limits          map[string]guardedLimits `json:"limits"`
	Settings        decoySettings            `json:"settings"`
	Managed         bool                     `json:"managed"`
	Persistent      bool                     `json:"persistent"`
	CanGuard        bool                     `json:"canGuard"`
	CustomAvailable bool                     `json:"customAvailable"`
	CooldownSeconds int                      `json:"cooldownSeconds"`
	Analytics       decoyReport              `json:"analytics"`
}

func (g *guard) decoyStatus(now time.Time) decoyStatus {
	c := g.config
	s := decoyStatus{Settings: c.initialDecoys(), Managed: c.publicDashboard(), Persistent: c.decoyFile() != "", CanGuard: c.canGuardDecoys(), Analytics: g.decoys.analytics.snapshot(now)}
	if rt := g.decoys.current.Load(); rt != nil {
		s.Settings = rt.settings
	}
	if p := c.AgentCanary; p != nil {
		s.CustomAvailable = p.Decoys != nil
		s.CooldownSeconds = p.CooldownSeconds
	}
	s.Limits = make(map[string]guardedLimits, len(decoyPresets))
	for name, preset := range decoyPresets {
		session := s.CooldownSeconds
		if session == 0 {
			session = preset.Session
		}
		s.Limits[name] = guardedLimits{Distinct: preset.Paths, Pause: preset.Pause, Session: session}
	}
	return s
}

func (d *dashboard) changeDecoys(w http.ResponseWriter, r *http.Request) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	var s decoySettings
	if err != nil || json.Unmarshal(body, &s) != nil {
		settingsError(w, 400, "Provide all five decoy settings as JSON.")
		return
	}
	switch err := d.g.saveDecoys(r.Context(), s); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errDecoyRevision):
		settingsError(w, 409, "Settings changed. Check the latest values before applying.")
	case errors.Is(err, errDecoyStore):
		settingsError(w, 503, "Check the private decoy state file and site configuration.")
	default:
		settingsError(w, 422, "Check the level and intensity. Use an unused directory outside private, denied or contracted paths. An existing reservation cannot move.")
	}
}

const decoyAdvicePrompt = `Recommend one defensive decoy preset for a human operator. Return only a JSON object with
level (monitor, interactive or guarded), intensity (low, medium or high), reason (baseline, activity, probing or capacity).
Monitor records local 404 responses. Interactive serves synthetic content. Guarded adds temporary client limits that may
affect shared addresses. Higher intensity increases challenge cost and tightens limits. Prefer monitor low for limited data.
Use baseline for an initial recommendation. Use activity only with hits15m, capacity only with limited15m, and probing
only with probeSignals. Use guarded only when canGuard is 1 and probeSignals is positive. Counters without 15m are
since startup. Client labels are unverified. Do not treat a label alone as malicious.`

type decoyAdvice struct {
	Level     string `json:"level"`
	Intensity string `json:"intensity"`
	Reason    string `json:"reason"`
}

func parseDecoyAdvice(data []byte, counts map[string]int64) (decoyAdvice, error) {
	raw, err := parseAIContent(data)
	if err != nil {
		return decoyAdvice{}, err
	}
	var a decoyAdvice
	fields, err := decodeObject(raw, &a)
	validReason := a.Reason == "baseline" || a.Reason == "activity" && counts["hits15m"] > 0 || a.Reason == "capacity" && counts["limited15m"] > 0 || a.Reason == "probing" && counts["probeSignals"] > 0
	if err != nil || len(fields) != 3 || !validReason || !validDecoyChoice(a.Level, a.Intensity) || a.Intensity == "custom" ||
		a.Level == "guarded" && (counts["canGuard"] != 1 || counts["probeSignals"] == 0) {
		return decoyAdvice{}, errAIResponse
	}
	return a, nil
}

func (d *dashboard) suggestDecoys(w http.ResponseWriter, r *http.Request) {
	g := d.g
	m := g.ai
	if m == nil || !g.config.publicDashboard() {
		settingsError(w, 503, "Connect an AI provider on a site with public routes first.")
		return
	}
	switch m.reserveAdvisory(decoyAdvisor, time.Now()) {
	case "":
	case "paused":
		settingsError(w, 503, "Connect a provider or wait for it to resume.")
		return
	case "budget":
		settingsError(w, 429, "The shared AI call budget is exhausted.")
		return
	default:
		settingsError(w, 409, "The AI reviewer is busy. Try again shortly.")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(aiJobLifetime + time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), aiJobLifetime)
	defer cancel()
	hits := g.decoys.analytics.snapshot(g.now())
	metrics := g.snapshot()
	counts := map[string]int64{
		"canGuard": 0, "requests": metrics.Requests, "hits15m": hits.All.Hits, "labelled15m": hits.Agents.Hits,
		"solved15m": hits.All.Solved, "limited15m": hits.All.Limited,
		"probeSignals": metrics.Signals["access_probing"] + metrics.Signals["reconnaissance_like"] + metrics.Signals["decoy_probe_limit"],
	}
	if g.config.canGuardDecoys() {
		counts["canGuard"] = 1
	}
	input, _ := json.Marshal(counts)
	data, err := m.advisory.complete(ctx, decoyAdvicePrompt, input)
	var a decoyAdvice
	if err == nil {
		a, err = parseDecoyAdvice(data, counts)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if !m.finishAdvisory(decoyAdvisor, time.Now(), err) || err != nil {
		settingsError(w, 502, "No valid recommendation was returned. Your settings are unchanged.")
		return
	}
	if code := d.authorize(r, true); code != 0 {
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(a)
}

// Setup advice is on demand and shares the lower priority review slot.
// Keep its counters separate from the three continuously configured roles.
const decoyAdvisor = agentCount

func (m *aiMonitor) advisoryStats(role int) *agentStatus {
	if role == decoyAdvisor {
		return &m.decoyAdvisor
	}
	return &m.agents[role]
}

func (s *decoySettings) UnmarshalJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid settings")
	}
	fields, err := decodeObject(data, s)
	if err != nil || len(fields) != 5 {
		return errors.New("invalid settings")
	}
	return nil
}
