package aegis

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type AIConfig struct {
	TimeoutSeconds          int      `json:"timeoutSeconds"`
	MinSignals              int      `json:"minSignals"`
	Reassess                bool     `json:"reassess,omitempty"`
	ReviewAccess            bool     `json:"reviewAccess,omitempty"`
	ReviewReading           bool     `json:"reviewReading,omitempty"`
	ReviewIncidents         bool     `json:"reviewIncidents,omitempty"`
	IncidentModel           string   `json:"incidentModel,omitempty"`
	RepositoryModel         string   `json:"repositoryModel,omitempty"`
	AllowAddressEnforcement bool     `json:"allowAddressEnforcement,omitempty"`
	SessionCookie           bool     `json:"sessionCookie,omitempty"`
	Action                  string   `json:"action"`
	Provider                string   `json:"provider,omitempty"`
	Model                   string   `json:"model,omitempty"`
	Endpoint                string   `json:"endpoint,omitempty"`
	KeyFile                 string   `json:"keyFile,omitempty"`
	DashboardFile           string   `json:"dashboardFile,omitempty"`
	RouteIDs                []string `json:"routeIds,omitempty"`
	Confidence              int      `json:"minConfidence"`
	Cooldown                int      `json:"cooldownSeconds"`
	MinuteLimit             int      `json:"maxCallsPerMinute"`
	DailyLimit              int      `json:"maxCallsPerDay"`
}

type DashboardConfig struct {
	Traffic     *TrafficConfig    `json:"traffic,omitempty"`
	SandboxFile string            `json:"sandboxFile,omitempty"`
	DecoyFile   string            `json:"decoyFile,omitempty"`
	Repository  *RepositoryConfig `json:"repository,omitempty"`
	Port        int               `json:"port"`
	TokenFile   string            `json:"tokenFile"`
}

func secretPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && strings.IndexFunc(path, unicode.IsControl) < 0
}

func (d *DashboardConfig) UnmarshalJSON(data []byte) error {
	*d = DashboardConfig{Port: 8788}
	fields, err := decodeObject(data, d)
	if err != nil {
		return err
	}
	if fields["sandboxFile"] && !secretPath(d.SandboxFile) {
		return errors.New("use an absolute dashboard.sandboxFile path")
	}
	if fields["decoyFile"] && !secretPath(d.DecoyFile) {
		return errors.New("use an absolute dashboard.decoyFile path")
	}
	if !secretPath(d.TokenFile) || d.Port < 1024 || d.Port > 65535 {
		return errors.New("supply an absolute dashboard tokenFile and a port in 1024..65535")
	}
	return nil
}

var modelID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)
var completionPath = regexp.MustCompile(`^(/[a-zA-Z0-9_-]+)*/chat/completions$`)

// Model IDs appear on the dashboard. Reject URLs and common API key
// prefixes even when an operator configures a compatible endpoint.
func validModelID(id string) bool {
	return modelID.MatchString(id) && !strings.Contains(id, "://") && !strings.HasPrefix(strings.ToLower(id), "sk-")
}

func (a *AIConfig) UnmarshalJSON(data []byte) error {
	*a = AIConfig{Provider: "deepseek", Confidence: 90, MinSignals: 8, TimeoutSeconds: aiTimeoutSeconds, Cooldown: 60, MinuteLimit: 6, DailyLimit: 200}
	fields, err := decodeObject(data, a)
	if err != nil {
		return err
	}
	switch {
	case a.Action != "observe" && a.Action != "throttle":
		return errors.New("select observe or throttle explicitly, or omit ai to disable reviews")
	case fields["dashboardFile"] && !secretPath(a.DashboardFile):
		return errors.New("dashboardFile must be a clean absolute path")
	case !fields["dashboardFile"] && !secretPath(a.KeyFile):
		return errors.New("keyFile must be a clean absolute path")
	case a.Confidence < 80 || a.Confidence > 100:
		return errors.New("minConfidence must be 80 to 100")
	case a.MinSignals < 4 || a.MinSignals > 16:
		return errors.New("minSignals must be 4 to 16")
	case a.TimeoutSeconds < 1 || a.TimeoutSeconds > aiTimeoutSeconds:
		return errors.New("timeoutSeconds must be 1 to " + strconv.Itoa(aiTimeoutSeconds))
	case a.Cooldown < 5 || a.Cooldown > 300:
		return errors.New("cooldownSeconds must be 5 to 300")
	case a.MinuteLimit < 1 || a.MinuteLimit > 60 || a.DailyLimit < 1 || a.DailyLimit > 10000:
		return errors.New("set maxCallsPerMinute to 1..60 and maxCallsPerDay to 1..10000")
	case a.RouteIDs != nil && len(a.RouteIDs) == 0:
		return errors.New("routeIds must contain at least one public route ID")
	}
	if err := checkList(a.RouteIDs, "routeIds"); err != nil {
		return err
	}
	if a.DashboardFile != "" {
		for _, field := range []string{"provider", "model", "keyFile", "endpoint", "repositoryModel", "incidentModel"} {
			if fields[field] {
				return errors.New("dashboardFile manages the provider, credential and model for all enabled roles")
			}
		}
		a.Provider = ""
		return nil
	}
	switch a.Provider {
	case "chatgpt":
		a.Provider = "openai"
	case "claude":
		a.Provider = "anthropic"
	}
	switch a.Provider {
	case "openai", "anthropic":
		if a.Endpoint != "" || !validModelID(a.Model) {
			return errors.New("use an explicit API model ID and the built-in provider endpoint")
		}
	case "deepseek":
		if a.Model == "" {
			a.Model = "deepseek-flash"
		}
		if a.Endpoint != "" || a.Model != "deepseek-flash" && a.Model != "deepseek-v4-pro" {
			return errors.New("use deepseek-flash or deepseek-v4-pro with the built-in endpoint")
		}
	case "compatible":
		u, err := url.Parse(a.Endpoint)
		if err != nil || u.Scheme != "https" || u.User != nil || strings.ContainsAny(a.Endpoint, "?#%\\") || !completionPath.MatchString(u.Path) || !validModelID(a.Model) {
			return errors.New("compatible requires a model and an HTTPS endpoint ending in /chat/completions without credentials, query or fragment")
		}
		origin, err := parseOrigin("https://" + u.Host)
		if err != nil {
			return errors.New("invalid provider host")
		}
		a.Endpoint = origin + u.Path
	default:
		return errors.New("provider must be openai, anthropic, deepseek or compatible")
	}
	for field, model := range map[string]string{"incidentModel": a.IncidentModel, "repositoryModel": a.RepositoryModel} {
		if fields[field] && (!validModelID(model) || a.Provider == "deepseek" && model != "deepseek-flash" && model != "deepseek-v4-pro") {
			return fmt.Errorf("%s must be a valid model ID for the configured provider", field)
		}
	}
	return nil
}

func (a *AIConfig) providerURL() string {
	switch a.Provider {
	case "openai":
		return openAIEndpoint
	case "anthropic":
		return anthropicEndpoint
	case "deepseek":
		return deepSeekEndpoint
	case "compatible":
		return a.Endpoint
	}
	return ""
}

func (a *AIConfig) covers(r *Route) bool {
	return a != nil && r != nil && r.Access == "public" && (a.RouteIDs == nil || slices.Contains(a.RouteIDs, r.ID))
}

func (c *Config) validateOperations() error {
	if err := c.validateDashboardFiles(); err != nil {
		return err
	}
	if d := c.Dashboard; d != nil {
		if d.Repository != nil && d.Repository.AIReview && c.AI == nil {
			return errors.New("dashboard.repository.aiReview requires a configured ai provider")
		}
		u, _ := url.Parse(c.UpstreamOrigin)
		host := strings.TrimSuffix(u.Hostname(), ".")
		if d.Port == c.ListenPort || u.Port() == strconv.Itoa(d.Port) && (host == loopback || host == "localhost" || host == "0.0.0.0") {
			return errors.New("use a dedicated dashboard port")
		}
	}
	if a := c.AI; a != nil {
		if a.SessionCookie && !strings.HasPrefix(c.PublicOrigin, "https://") {
			return errors.New("ai.sessionCookie requires a public HTTPS origin")
		}
		if a.DashboardFile != "" && c.Dashboard == nil {
			return errors.New("ai.dashboardFile requires a private dashboard")
		}
		if c.Dashboard != nil && (a.KeyFile == c.Dashboard.TokenFile || a.DashboardFile == c.Dashboard.TokenFile) {
			return errors.New("use separate dashboard and AI credentials")
		}
		if a.DashboardFile == "" && !c.separateProvider(a.providerURL()) {
			return errors.New("use a separate inference service")
		}
		selected := 0
		for i := range c.Routes {
			if a.covers(&c.Routes[i]) {
				selected++
			}
		}
		if selected == 0 && (!a.ReviewAccess || len(c.Routes) == 0) || a.RouteIDs != nil && selected != len(a.RouteIDs) {
			return errors.New("ai requires named public routes and routeIds may reference only those routes")
		}
	}
	return nil
}

func (c *Config) separateProvider(endpoint string) bool {
	target, err := url.Parse(endpoint)
	if err != nil || target.Hostname() == "" {
		return false
	}
	for _, raw := range []string{c.UpstreamOrigin, c.PublicOrigin} {
		origin, err := url.Parse(raw)
		if err != nil || strings.EqualFold(strings.TrimSuffix(target.Hostname(), "."), strings.TrimSuffix(origin.Hostname(), ".")) && target.Port() == origin.Port() {
			return false
		}
	}
	return true
}

// Secret bytes never become part of Config, a log message or dashboard data.
type localSecrets struct {
	key             string
	provider, model string
	dashboard       [sha256.Size]byte
}

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{12,512}={0,2}$`)

func readKey(in io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(in, 520))
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if err != nil || len(s) > 512 || !keyPattern.MatchString(s) {
		return "", errors.New("expected one bearer key of 12 to 512 characters")
	}
	return s, nil
}

func storeSecret(file, key string) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("cannot create credential file, use a new writable path")
	}
	_, err = fmt.Fprintln(f, key)
	if errors.Join(err, f.Close()) != nil {
		_ = os.Remove(file)
		return errors.New("could not save credential")
	}
	return nil
}

func writeAIKey(file string, in io.Reader) error {
	if f, ok := in.(*os.File); ok {
		if info, err := f.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("pipe a key from a secret manager or redirect a protected file to stdin")
		}
	}
	key, err := readKey(in)
	if err != nil {
		return err
	}
	return storeSecret(file, key)
}

func writeDashboardToken(file string) error {
	var b [32]byte
	rand.Read(b[:])
	return storeSecret(file, base64.RawURLEncoding.EncodeToString(b[:]))
}

func (c *Config) readSecret(file string) (string, error) {
	return c.readCredential(file, readKey)
}

func (c *Config) readCredential(file string, parse func(io.Reader) (string, error)) (string, error) {
	invalid := errors.New("use a readable regular credential file with 0600 or 0640 permissions and a dedicated secret")
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0137 != 0 {
		return "", invalid
	}
	f, err := os.Open(file)
	if err != nil {
		return "", invalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0137 != 0 {
		return "", invalid
	}
	key, err := parse(f)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(key))
	for _, cred := range c.Credentials {
		if digest == cred.digest {
			return "", invalid
		}
	}
	return key, nil
}

func (c *Config) loadSecrets() (localSecrets, error) {
	var s localSecrets
	if c.AI != nil && c.AI.DashboardFile == "" {
		key, err := c.readSecret(c.AI.KeyFile)
		if err != nil {
			return s, fmt.Errorf("AI key: %w", err)
		}
		s.key = key
	}
	if c.Dashboard != nil {
		token, err := c.readSecret(c.Dashboard.TokenFile)
		if err != nil {
			return s, fmt.Errorf("dashboard token: %w", err)
		}
		b, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(b) != 32 || token == s.key {
			return s, errors.New("generate a separate dashboard token with --dashboard-token")
		}
		s.dashboard = sha256.Sum256([]byte(token))
		if c.AI != nil && c.AI.DashboardFile != "" {
			saved, err := c.readDashboardProvider(s.dashboard)
			if err != nil {
				return s, err
			}
			if saved != nil {
				s.key, s.provider, s.model = saved.Key, saved.Provider, saved.Model
			}
		}
	}
	return s, nil
}
