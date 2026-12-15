package aegis

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type providerSettings struct {
	Managed   bool `json:"managed"`
	Connected bool `json:"connected"`
	Roles     int  `json:"roles"`
}

func (d *dashboard) providerSettings(ai aiStatus) providerSettings {
	a := d.g.config.AI
	s := providerSettings{Managed: a != nil && a.DashboardFile != "", Connected: ai.Provider != ""}
	for _, role := range configuredAgents(d.g.config) {
		if role.Enabled {
			s.Roles++
		}
	}
	return s
}

// Serialize changes independently of status polling, traffic and the normal
// review queue. Bound explicit checks separately so an exhausted traffic budget
// never prevents replacing a broken credential or disconnecting.
type providerManager struct {
	mu     sync.Mutex
	checks []time.Time
	client func(*AIConfig, string) *aiProvider
}

func (m *providerManager) reserve(now time.Time) int {
	for len(m.checks) > 0 && !m.checks[0].After(now.Add(-time.Minute)) {
		m.checks = m.checks[1:]
	}
	if len(m.checks) >= 3 {
		return 1 + int(m.checks[0].Add(time.Minute).Sub(now)/time.Second)
	}
	m.checks = append(m.checks, now)
	return 0
}

func settingsError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// ServeHTTP has already checked Host, Origin, method, authentication and
// the session CSRF token. Neither a URL nor a credential path is accepted.
func (d *dashboard) changeProvider(w http.ResponseWriter, r *http.Request) {
	c := d.g.config
	if c.AI == nil || c.AI.DashboardFile == "" || d.g.ai == nil {
		settingsError(w, 403, "Enable ai.dashboardFile in the server configuration first.")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	var input struct {
		Action   string `json:"action"`
		Provider string `json:"provider"`
		Model    string `json:"model"`
		Key      string `json:"key"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	defer clear(body)
	if err != nil || !utf8.Valid(body) || !json.Valid(body) {
		settingsError(w, 400, "Invalid provider request.")
		return
	}
	fields, err := decodeObject(body, &input)
	if err != nil || !(input.Action == "disconnect" && len(fields) == 1 || input.Action == "connect" && len(fields) == 4) {
		settingsError(w, 400, "Choose a provider and enter a model ID and API key.")
		return
	}
	m := &d.settings
	if !m.mu.TryLock() {
		settingsError(w, 409, "Another provider change is in progress.")
		return
	}
	defer m.mu.Unlock()
	var binding *providerBinding
	var provider *aiProvider
	digest := d.g.dashboardDigest
	const storageError = "Check the private provider file and state directory on the server."
	if input.Action == "connect" {
		binding = &providerBinding{Provider: input.Provider, Model: input.Model, Key: input.Key}
		if !c.acceptsBinding(*binding, digest) {
			settingsError(w, 400, "Check the provider, model ID and API key. Use a dedicated key for this provider.")
			return
		}
		old, err := c.readDashboardProvider(digest)
		if err != nil {
			settingsError(w, 503, storageError)
			return
		}
		if old != nil && (old.Provider != binding.Provider && old.Key == binding.Key || strings.Contains(binding.Model, old.Key)) {
			settingsError(w, 400, "Enter a model ID and a dedicated API key for this provider.")
			return
		}
		if wait := m.reserve(time.Now()); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			settingsError(w, 429, "Three connection checks per minute are allowed. Wait a minute and try again.")
			return
		}
		// Only this authenticated operation can exceed the dashboard's
		// normal five-second write deadline. Each role also has a timeout.
		const deadline = 45 * time.Second
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(deadline + time.Second))
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		active := c.effectiveProvider(localSecrets{provider: input.Provider, model: input.Model})
		provider = m.client(active.AI, input.Key)
		if err := provider.checkRoles(ctx, configuredAgents(active), io.Discard); err != nil {
			provider.close()
			// checkRoles returns only fixed local role names and advice.
			settingsError(w, 502, err.Error())
			return
		}
	}
	// A logout or expiry during a slow connection check cancels the change.
	if code := d.authorize(r, true); code != 0 || r.Context().Err() != nil {
		if provider != nil {
			provider.close()
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err := c.saveDashboardProvider(r.Context(), digest, binding); err != nil {
		if provider != nil {
			provider.close()
		}
		settingsError(w, 503, storageError)
		return
	}
	d.g.ai.switchProvider(provider)
	w.WriteHeader(http.StatusNoContent)
}
