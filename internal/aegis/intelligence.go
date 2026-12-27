package aegis

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Explicit opt-in. A site's shared history is separate from its admission
// tables and contains no request paths, addresses, bodies or credentials.
type IntelligenceConfig struct {
	Thresholds      *IncidentThresholds `json:"thresholds,omitempty"`
	PasswordRoutes  []string            `json:"passwordRoutes,omitempty"`
	ShareChallenges bool                `json:"shareChallenges,omitempty"`
	Instance        string              `json:"instance"`
	File            string              `json:"file,omitempty"`
	Endpoint        string              `json:"endpoint,omitempty"`
	TokenFile       string              `json:"tokenFile,omitempty"`
	RetentionDays   int                 `json:"retentionDays,omitempty"`
}

func (i *IntelligenceConfig) UnmarshalJSON(raw []byte) error {
	*i = IntelligenceConfig{RetentionDays: 30}
	if _, err := decodeObject(raw, i); err != nil {
		return err
	}
	if !validID(i.Instance) || i.RetentionDays < 1 || i.RetentionDays > 365 {
		return errors.New("use a short instance ID and retentionDays from 1 to 365")
	}
	return validateStateBackend(i.File, i.Endpoint, i.TokenFile)
}

func (c *Config) validateIntelligence() error {
	i := c.Intelligence
	if i == nil {
		if c.Notifications != nil && c.Notifications.Mode == "high" {
			return errors.New("high severity notifications require intelligence")
		}
		if c.AI != nil && c.AI.ReviewIncidents {
			return errors.New("ai.reviewIncidents requires intelligence")
		}
		return nil
	}
	if err := checkList(i.PasswordRoutes, "intelligence.passwordRoutes"); err != nil {
		return err
	}
	for _, id := range i.PasswordRoutes {
		if !slices.ContainsFunc(c.Routes, func(r Route) bool { return r.ID == id && r.Access == "public" }) {
			return errors.New("intelligence.passwordRoutes must reference public route IDs")
		}
	}
	if i.ShareChallenges && (!c.challengeAvailable() || c.Mode != "enforce") {
		return errors.New("shareChallenges requires enforce mode and eligible Strong reading routes")
	}
	if i.Endpoint != "" {
		normalized, err := parseOrigin(i.Endpoint)
		if err != nil {
			return err
		}
		i.Endpoint = normalized
		target, _ := url.Parse(normalized)
		for _, raw := range []string{c.PublicOrigin, c.UpstreamOrigin} {
			u, _ := url.Parse(raw)
			if strings.TrimSuffix(target.Hostname(), ".") == strings.TrimSuffix(u.Hostname(), ".") && target.Port() == u.Port() {
				return errors.New("keep coordination separate from application traffic")
			}
		}
		if target.Hostname() == loopback && (target.Port() == fmt.Sprint(c.ListenPort) || c.Dashboard != nil && target.Port() == fmt.Sprint(c.Dashboard.Port)) {
			return errors.New("use a separate coordinator port")
		}
	}
	for _, p := range []string{i.File, i.TokenFile} {
		if p != "" && (c.AI != nil && (c.AI.KeyFile == p || c.AI.DashboardFile == p) || c.Dashboard != nil && c.Dashboard.TokenFile == p) {
			return errors.New("keep state, dashboard credentials and provider credentials separate")
		}
	}
	if c.AI != nil && i.File != "" && c.AI.DashboardFile == i.File+".lock" {
		return errors.New("keep the provider file separate from the history lock")
	}
	return nil
}

func (c *Config) checkCoordinationSecret(s localSecrets) error {
	if c.Intelligence == nil || c.Intelligence.Endpoint == "" {
		return nil
	}
	token, err := readCoordinatorToken(c.Intelligence.TokenFile)
	if err != nil {
		return err
	}
	return c.checkCoordinatorIdentity(token, s)
}

func (c *Config) checkCoordinatorIdentity(token string, s localSecrets) error {
	sum := sha256.Sum256([]byte(token))
	if token == s.key || sum == s.dashboard {
		return errors.New("use a separate coordination token")
	}
	for _, cred := range c.Credentials {
		if cred.digest == sum {
			return errors.New("coordination token must differ from gateway credentials")
		}
	}
	return nil
}

func (c *Config) intelligenceBackend() (stateBackend, error) {
	i := c.Intelligence
	if i == nil {
		return nil, errors.New("enable intelligence for this site first")
	}
	store, err := newStateBackend(i.File, i.Endpoint, i.TokenFile)
	if err != nil {
		return nil, err
	}
	if client, ok := store.(*coordinatorClient); ok {
		// Check the exact bytes that will be used on the wire.
		s, err := c.loadSecrets()
		if err != nil {
			return nil, err
		}
		if err = c.checkCoordinatorIdentity(client.token, s); err != nil {
			return nil, err
		}
	}
	return store, nil
}

// A fingerprint lets operators spot divergent policies across replicas.
// Host-local paths, listener addresses and all credential material are excluded.
func policyRevision(c *Config) string {
	p := *c
	p.Notifications = nil
	p.Intelligence, p.Dashboard, p.Credentials = nil, nil, nil
	p.ListenPort, p.UpstreamOrigin = 0, ""
	if p.AI != nil {
		a := *p.AI
		a.KeyFile, a.DashboardFile = "", ""
		p.AI = &a
	}
	// Method scopes are policy, while gateway secrets and expiry dates
	// can rotate independently on each machine. Preserve old fingerprints
	// when there are no scopes.
	scopes := make(map[string][]string)
	for _, cred := range c.Credentials {
		if cred.Methods != nil {
			scopes[cred.ID] = slices.Sorted(slices.Values(cred.Methods))
		}
	}
	var thresholds *IncidentThresholds
	var passwordRoutes *[]string
	if i := c.Intelligence; i != nil {
		thresholds = i.Thresholds
		if i.PasswordRoutes != nil {
			passwordRoutes = &i.PasswordRoutes
		}
	}
	data, _ := json.Marshal(struct {
		Thresholds     *IncidentThresholds `json:"thresholds,omitempty"`
		PasswordRoutes *[]string           `json:"passwordRoutes,omitempty"`
		*Config
		Scopes map[string][]string `json:"credentialMethods,omitempty"`
	}{thresholds, passwordRoutes, &p, scopes})
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte(version+"\n"), data...)))[:16]
}

func siteDigest(c *Config) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(c.PublicOrigin))) }
