package aegis

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

type Config struct {
	Notifications       *NotificationConfig   `json:"notifications,omitempty"`
	Intelligence        *IntelligenceConfig   `json:"intelligence,omitempty"`
	ProtectionLevel     string                `json:"protectionLevel,omitempty"`
	AnonymousChallenges bool                  `json:"anonymousChallenges,omitempty"`
	AI                  *AIConfig             `json:"ai,omitempty"`
	Dashboard           *DashboardConfig      `json:"dashboard,omitempty"`
	Mode                string                `json:"mode"`
	ListenPort          int                   `json:"listenPort"`
	PublicOrigin        string                `json:"publicOrigin"`
	UpstreamOrigin      string                `json:"upstreamOrigin"`
	TrustedProxies      []string              `json:"trustedProxies,omitempty"`
	DenyPrefixes        []string              `json:"denyPrefixes"`
	ClientRate          Rate                  `json:"clientRate"`
	SiteRate            Rate                  `json:"siteRate"`
	MaxTrackedClients   int                   `json:"maxTrackedClients"`
	MaxConcurrent       int                   `json:"maxConcurrent"`
	MaxBodyBytes        int64                 `json:"maxBodyBytes"`
	TimeoutMs           int                   `json:"timeoutMs"`
	Probing             ProbePolicy           `json:"probing"`
	ClientIndicators    ClientIndicatorPolicy `json:"clientIndicators"`
	AgentCanary         *AgentCanaryPolicy    `json:"agentCanary,omitempty"`
	Credentials         []Credential          `json:"credentials,omitempty"`
	Routes              []Route               `json:"routes,omitempty"`
	BudgetGroups        []BudgetGroup         `json:"budgetGroups,omitempty"`
	StrictPublicRoutes  bool                  `json:"strictPublicRoutes,omitempty"`
	NoStoreAppSessions  bool                  `json:"noStoreAppSessions,omitempty"`

	logsOnly bool
	denied   []string
	grants   map[*Route][]*Credential
}

type ClientIndicatorPolicy struct {
	ARTEXAssessment string `json:"artexAssessment"`
	ARTEXEnrich     string `json:"artexEnrich"`
	ARTEXFramework  string `json:"artexFramework"`
	NormaWebFetch   string `json:"normaWebFetch"`
}

func defaultClientIndicators() ClientIndicatorPolicy {
	// Keep authorized assessments and shared WebFetch clients observable on
	// existing sites. New starter policies explicitly choose enforcement.
	return ClientIndicatorPolicy{ARTEXEnrich: "block", ARTEXAssessment: "observe", ARTEXFramework: "observe", NormaWebFetch: "observe"}
}

func (p *ClientIndicatorPolicy) UnmarshalJSON(data []byte) error {
	*p = defaultClientIndicators()
	if _, err := decodeObject(data, p); err != nil {
		return err
	}
	for _, action := range []string{p.ARTEXEnrich, p.ARTEXAssessment, p.ARTEXFramework, p.NormaWebFetch} {
		if action != "observe" && action != "block" && action != "off" {
			return errors.New("client indicator actions must be observe, block or off")
		}
	}
	return nil
}

type ProbePolicy struct {
	Action          string `json:"action"`
	DistinctPaths   int    `json:"distinctPaths"`
	WindowSeconds   int    `json:"windowSeconds"`
	CooldownSeconds int    `json:"cooldownSeconds"`
}

type ScrapePolicy struct {
	Scope           string          `json:"scope,omitempty"`
	AIChallenge     bool            `json:"aiChallenge,omitempty"`
	BurstChallenge  bool            `json:"burstChallenge,omitempty"`
	BurstPause      bool            `json:"burstPause,omitempty"`
	BurstGracePages int             `json:"burstGracePages,omitempty"`
	Adaptive        bool            `json:"adaptive,omitempty"`
	Graduated       bool            `json:"graduated,omitempty"`
	Action          string          `json:"action"`
	DistinctPages   int             `json:"distinctPages"`
	WindowSeconds   int             `json:"windowSeconds"`
	CooldownSeconds int             `json:"cooldownSeconds"`
	PageKeys        []string        `json:"pageKeys,omitempty"`
	VisitorCookie   bool            `json:"visitorCookie,omitempty"`
	AnonymousPages  int             `json:"anonymousPages,omitempty"`
	Sustained       SustainedPolicy `json:"sustained"`
}

type SustainedPolicy struct {
	DistinctPages   int `json:"distinctPages"`
	WindowSeconds   int `json:"windowSeconds"`
	CooldownSeconds int `json:"cooldownSeconds"`
}

type Rate struct {
	Capacity        float64 `json:"capacity"`
	RefillPerSecond float64 `json:"refillPerSecond"`
}

type Route struct {
	MonitorOnly               bool               `json:"monitorOnly,omitempty"`
	Contract                  *RequestContract   `json:"contract,omitempty"`
	BudgetGroup               string             `json:"budgetGroup,omitempty"`
	ID                        string             `json:"id"`
	Prefix                    string             `json:"prefix"`
	Match                     string             `json:"match,omitempty"`
	Access                    string             `json:"access"`
	SecurityClass             string             `json:"securityClass,omitempty"`
	AllowPublicData           bool               `json:"allowPublicData,omitempty"`
	ProbeScope                string             `json:"probeScope,omitempty"`
	ProbeSessionDistinctPaths int                `json:"probeSessionDistinctPaths,omitempty"`
	AccessProbing             *AccessProbePolicy `json:"accessProbing,omitempty"`
	RouteActivity             string             `json:"routeActivity,omitempty"`
	Scraping                  *ScrapePolicy      `json:"scraping,omitempty"`
	Methods                   []string           `json:"methods"`
	CredentialIDs             []string           `json:"credentialIds,omitempty"`
	ClientRate                *Rate              `json:"clientRate,omitempty"`
	SustainedRate             *Rate              `json:"sustainedRate,omitempty"`
	AggregateRate             *Rate              `json:"aggregateRate,omitempty"`
	Cost                      int                `json:"cost,omitempty"`
	MaxConcurrent             int                `json:"maxConcurrent,omitempty"`

	key      string
	activity *activityPolicy
}

type Credential struct {
	ID          string    `json:"id"`
	TokenSHA256 string    `json:"tokenSha256"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Methods     []string  `json:"methods,omitempty"`
	digest      [sha256.Size]byte
}

// Walk object fields one at a time. The default JSON decoder silently accepts
// case-insensitive keys, repeated fields and nulls that leave defaults in place.
// Only fields with explicit JSON tags are configurable.
func decodeObject(data []byte, dst any) (map[string]bool, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	v := reflect.ValueOf(dst).Elem()
	fields := make(map[string]int)
	for i := 0; i < v.NumField(); i++ {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		if name != "" {
			fields[name] = i
		}
	}
	seen := make(map[string]bool)
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, errors.New("invalid JSON key")
		}
		name, _ := key.(string)
		i, ok := fields[name]
		if !ok {
			return nil, fmt.Errorf("unsupported %s key %q", v.Type().Name(), name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate key %s", name)
		}
		seen[name] = true
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil || bytes.Equal(raw, []byte("null")) {
			return nil, fmt.Errorf("invalid value for %s", name)
		}
		if err := json.Unmarshal(raw, v.Field(i).Addr().Interface()); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return seen, nil
}

func parseConfig(data []byte) (*Config, error) {
	return parseProfile(data, false)
}

func parseProfile(data []byte, monitorOnly bool) (*Config, error) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, errors.New("configuration must contain valid UTF-8 JSON")
	}
	c := &Config{
		ProtectionLevel: "custom",
		Mode:            "observe", ListenPort: 8787,
		ClientRate: Rate{90, 15}, SiteRate: Rate{400, 100},
		MaxTrackedClients: 10000, MaxConcurrent: 32,
		MaxBodyBytes: 1 << 20, TimeoutMs: 15000,
		Probing:          ProbePolicy{"observe", 8, 30, 30},
		ClientIndicators: defaultClientIndicators(),
	}
	if _, err := decodeObject(data, c); err != nil {
		return nil, err
	}
	switch {
	case c.ProtectionLevel != "strong" && c.ProtectionLevel != "balanced" && c.ProtectionLevel != "cautious" && c.ProtectionLevel != "custom":
		return nil, errors.New("protectionLevel must be cautious, balanced, strong or custom")
	case c.AnonymousChallenges && c.ProtectionLevel != "strong":
		return nil, errors.New("anonymousChallenges requires the strong protection level")
	case c.Mode != "observe" && c.Mode != "enforce" && c.Mode != "monitor":
		return nil, errors.New("mode must be observe, monitor or enforce")
	case c.ListenPort < 1 || c.ListenPort > 65535:
		return nil, errors.New("listenPort must be 1 to 65535")
	case c.MaxTrackedClients < 1 || c.MaxTrackedClients > 100000:
		return nil, errors.New("maxTrackedClients must be 1 to 100000")
	case c.MaxConcurrent < 1 || c.MaxConcurrent > 1024:
		return nil, errors.New("maxConcurrent must be 1 to 1024")
	case c.MaxBodyBytes < 0 || c.MaxBodyBytes > 16<<20:
		return nil, errors.New("maxBodyBytes must be 0 to 16777216")
	case c.TimeoutMs < 1 || c.TimeoutMs > 120000:
		return nil, errors.New("timeoutMs must be 1 to 120000")
	}
	if monitorOnly {
		c.Mode = "monitor"
	}
	if c.Mode == "monitor" && c.AnonymousChallenges {
		return nil, errors.New("disable anonymousChallenges for monitor mode")
	}
	var err error
	if c.PublicOrigin, err = parseOrigin(c.PublicOrigin); err != nil {
		return nil, fmt.Errorf("publicOrigin: %w", err)
	}
	if c.UpstreamOrigin, err = parseOrigin(c.UpstreamOrigin); err != nil {
		return nil, fmt.Errorf("upstreamOrigin: %w", err)
	}
	for i, peer := range c.TrustedProxies {
		c.TrustedProxies[i] = normalizeAddress(peer)
	}
	if err := checkList(c.TrustedProxies, "trustedProxies"); err != nil {
		return nil, err
	}
	if c.DenyPrefixes == nil {
		c.DenyPrefixes = []string{"/.env", "/.git"}
	}
	for i, raw := range c.DenyPrefixes {
		p, target, err := canonicalTarget(raw)
		if err != nil || p != target || strings.HasSuffix(p, "/") {
			return nil, errors.New("denyPrefixes must contain non-root paths without queries or trailing slashes")
		}
		c.DenyPrefixes[i] = p
		c.denied = append(c.denied, pathKey(p))
	}
	if err := checkList(c.denied, "denyPrefixes"); err != nil {
		return nil, err
	}
	if err := c.compileRoutes(); err != nil {
		return nil, err
	}
	if err := c.compileAgentCanary(); err != nil {
		return nil, err
	}
	if c.AnonymousChallenges && !c.challengeAvailable() {
		return nil, errors.New("anonymousChallenges requires a dedicated public reading route with burstChallenge or aiChallenge")
	}
	if err := c.validateGroups(); err != nil {
		return nil, err
	}
	if err := c.validateOperations(); err != nil {
		return nil, err
	}
	if err := c.validateIntelligence(); err != nil {
		return nil, err
	}
	if c.StrictPublicRoutes {
		if c.Mode != "enforce" || len(c.Routes) == 0 {
			return nil, errors.New("strictPublicRoutes requires enforce mode and an explicit route list")
		}
		for _, r := range c.Routes {
			if r.MonitorOnly {
				return nil, errors.New("strictPublicRoutes cannot include monitorOnly routes")
			}
			if r.Access == "public" && (r.Contract == nil || r.Contract.Action != "reject" || r.Match != "exact" && r.Contract.Segments == nil) {
				return nil, fmt.Errorf("strictPublicRoutes: public route %s requires a rejecting contract and an exact path or explicit segments", r.ID)
			}
		}
	}
	return c, nil
}

func (p *ProbePolicy) UnmarshalJSON(data []byte) error {
	if _, err := decodeObject(data, p); err != nil {
		return err
	}
	switch {
	case p.Action != "observe" && p.Action != "throttle":
		return errors.New("action must be observe or throttle")
	case p.DistinctPaths < 2 || p.DistinctPaths > 64:
		return errors.New("distinctPaths must be 2 to 64")
	case p.WindowSeconds < 1 || p.WindowSeconds > 3600:
		return errors.New("windowSeconds must be 1 to 3600")
	case p.CooldownSeconds < 1 || p.CooldownSeconds > 3600:
		return errors.New("cooldownSeconds must be 1 to 3600")
	}
	return nil
}

func (s *SustainedPolicy) UnmarshalJSON(data []byte) error {
	// Only missing fields can remain zero for the parent to default.
	*s = SustainedPolicy{}
	fields, err := decodeObject(data, s)
	if err != nil {
		return err
	}
	switch {
	case fields["distinctPages"] && (s.DistinctPages < 6 || s.DistinctPages > 100):
		return errors.New("distinctPages must be 6 to 100")
	case fields["windowSeconds"] && (s.WindowSeconds < 6 || s.WindowSeconds > 3600):
		return errors.New("windowSeconds must be 6 to 3600")
	case fields["cooldownSeconds"] && (s.CooldownSeconds < 1 || s.CooldownSeconds > 600):
		return errors.New("cooldownSeconds must be 1 to 600")
	}
	return nil
}

func (p *ScrapePolicy) UnmarshalJSON(data []byte) error {
	// An omitted route policy stays nil. An empty object only observes.
	*p = ScrapePolicy{Action: "observe", DistinctPages: 20, WindowSeconds: 30, CooldownSeconds: 30}
	fields, err := decodeObject(data, p)
	if err != nil {
		return err
	}
	switch {
	case fields["scope"] && p.Scope != "route" && p.Scope != "section":
		return errors.New("scope must be route or section")
	case p.Adaptive && !p.Graduated:
		return errors.New("adaptive requires graduated pacing")
	case p.BurstPause && (!p.Adaptive || p.DistinctPages <= 20):
		return errors.New("burstPause requires adaptive and more than 20 distinctPages")
	case p.BurstChallenge && (p.BurstPause || !p.Adaptive || p.DistinctPages < 20):
		return errors.New("burstChallenge requires adaptive, at least 20 distinctPages and burstPause off")
	case p.AIChallenge && !p.BurstPause:
		return errors.New("aiChallenge requires burstPause for local protection during review")
	case fields["burstGracePages"] && (!p.Adaptive || p.BurstGracePages < 1 || p.BurstGracePages > p.DistinctPages):
		return errors.New("burstGracePages requires adaptive and must be 1 to distinctPages")
	case p.Action != "observe" && p.Action != "throttle":
		return errors.New("action must be observe or throttle")
	case p.DistinctPages < 6 || p.DistinctPages > 100:
		return errors.New("distinctPages must be 6 to 100")
	case p.WindowSeconds < 5 || p.WindowSeconds > 600:
		return errors.New("windowSeconds must be 5 to 600")
	case p.CooldownSeconds < 1 || p.CooldownSeconds > 300:
		return errors.New("cooldownSeconds must be 1 to 300")
	case len(p.PageKeys) > 4:
		return errors.New("pageKeys allows at most 4 query parameter names")
	case fields["anonymousPages"] && !p.VisitorCookie:
		return errors.New("anonymousPages requires visitorCookie")
	case fields["anonymousPages"] && (p.AnonymousPages < p.DistinctPages || p.AnonymousPages > 100):
		return errors.New("anonymousPages must be at least distinctPages and at most 100")
	}
	if err := checkList(p.PageKeys, "pageKeys"); err != nil {
		return err
	}
	for _, key := range p.PageKeys {
		if !validID(key) {
			return errors.New("invalid pageKeys query parameter name")
		}
	}
	// Derive missing values only after reading the entire primary policy, so
	// explicit overrides take precedence regardless of JSON field order.
	if p.VisitorCookie && !fields["anonymousPages"] {
		p.AnonymousPages = max(40, p.DistinctPages)
	}
	s := &p.Sustained
	if s.DistinctPages == 0 {
		s.DistinctPages = max(32, p.DistinctPages)
	}
	if s.WindowSeconds == 0 {
		s.WindowSeconds = max(180, 2*p.WindowSeconds)
	}
	if s.CooldownSeconds == 0 {
		s.CooldownSeconds = max(120, p.CooldownSeconds)
	}
	if s.DistinctPages < p.DistinctPages {
		return errors.New("sustained.distinctPages must be at least distinctPages")
	}
	if s.WindowSeconds <= p.WindowSeconds {
		return errors.New("sustained.windowSeconds must exceed windowSeconds")
	}
	return nil
}

func (r *Rate) UnmarshalJSON(data []byte) error {
	*r = Rate{} // An explicit rate must set both fields.
	if _, err := decodeObject(data, r); err != nil {
		return err
	}
	if r.Capacity < 1 || r.Capacity > 1e6 {
		return errors.New("capacity must be 1 to 1000000")
	}
	if r.RefillPerSecond < 0.1 || r.RefillPerSecond > 1e6 {
		return errors.New("refillPerSecond must be 0.1 to 1000000")
	}
	return nil
}

func normalizeAddress(value string) string {
	if len(value) > 45 {
		return ""
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func parseOrigin(raw string) (string, error) {
	invalid := errors.New("expected an HTTP(S) origin without credentials, path, query or fragment")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		(u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, "%?#\\") ||
		strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if strings.HasPrefix(u.Host, "[") != ip.Is6() {
			return "", invalid
		}
		ip = ip.Unmap()
		host = ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) > 253 || strings.HasPrefix(u.Host, "[") || strings.Trim(host, "0123456789.") == "" {
			return "", invalid
		}
		for _, label := range strings.Split(host, ".") {
			if !hostLabel.MatchString(label) {
				return "", invalid
			}
		}
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", invalid
		}
		if !(u.Scheme == "https" && port == 443 || u.Scheme == "http" && port == 80) {
			host += ":" + strconv.Itoa(port)
		}
	}
	return u.Scheme + "://" + host, nil
}

func checkList(values []string, label string) error {
	if len(values) > 128 {
		return fmt.Errorf("%s allows at most 128 entries", label)
	}
	seen := make(map[string]bool)
	for _, v := range values {
		if v == "" || seen[v] {
			return fmt.Errorf("%s contains invalid or duplicate entries", label)
		}
		seen[v] = true
	}
	return nil
}

var (
	idPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	utcPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

func validID(s string) bool { return idPattern.MatchString(s) }

func (c *Credential) UnmarshalJSON(data []byte) error {
	var record struct {
		ID          string   `json:"id"`
		TokenSHA256 string   `json:"tokenSha256"`
		ExpiresAt   string   `json:"expiresAt"`
		Methods     []string `json:"methods"`
	}
	if _, err := decodeObject(data, &record); err != nil {
		return err
	}
	if record.Methods != nil {
		if err := validateMethods(record.Methods); err != nil {
			return fmt.Errorf("credential %w", err)
		}
	}
	c.Methods = record.Methods
	c.ID = record.ID
	if !validID(c.ID) {
		return errors.New("invalid credential id")
	}
	c.TokenSHA256 = record.TokenSHA256
	if len(c.TokenSHA256) != sha256.Size*2 || strings.ToLower(c.TokenSHA256) != c.TokenSHA256 {
		return errors.New("tokenSha256 must be a lowercase SHA-256 hex digest")
	}
	if _, err := hex.Decode(c.digest[:], []byte(c.TokenSHA256)); err != nil {
		return errors.New("invalid tokenSha256")
	}
	expiry, err := time.Parse(time.RFC3339Nano, record.ExpiresAt)
	if err != nil || !utcPattern.MatchString(record.ExpiresAt) {
		return errors.New("expiresAt must be a UTC timestamp ending in Z")
	}
	c.ExpiresAt = expiry
	return nil
}

func validMethod(method string) bool {
	switch method {
	case "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE",
		"ACL", "BIND", "CHECKOUT", "COPY", "LINK", "LOCK", "M-SEARCH", "MERGE",
		"MKACTIVITY", "MKCALENDAR", "MKCOL", "MOVE", "NOTIFY", "PROPFIND", "PROPPATCH",
		"PURGE", "QUERY", "REBIND", "REPORT", "SEARCH", "SOURCE", "SUBSCRIBE", "UNBIND",
		"UNLINK", "UNLOCK", "UNSUBSCRIBE":
		return true
	}
	return false
}

func validateMethods(methods []string) error {
	if len(methods) == 0 {
		return errors.New("methods must be nonempty")
	}
	if err := checkList(methods, "methods"); err != nil {
		return err
	}
	for _, m := range methods {
		if !validMethod(m) {
			return errors.New("expected supported uppercase HTTP methods")
		}
	}
	return nil
}

func (r *Route) UnmarshalJSON(data []byte) error {
	*r = Route{Match: "prefix"}
	fields, err := decodeObject(data, r)
	if err != nil {
		return err
	}
	if !validID(r.ID) {
		return errors.New("invalid route id")
	}
	if r.MonitorOnly && r.Access != "public" {
		return errors.New("monitorOnly applies only to public routes")
	}
	if fields["securityClass"] && r.SecurityClass != "api" && r.SecurityClass != "database" {
		return errors.New("securityClass must be api or database")
	}
	if fields["allowPublicData"] && (r.SecurityClass != "database" || r.Access != "public") {
		return errors.New("allowPublicData is only valid on public database routes")
	}
	p, target, err := canonicalTarget(r.Prefix)
	if err != nil || p != target || (p != "/" && strings.HasSuffix(p, "/")) {
		return errors.New("route prefix must be a path with no query or trailing slash")
	}
	r.Prefix, r.key = p, pathKey(p)
	if r.Match != "exact" && r.Match != "prefix" {
		return errors.New("route match must be exact or prefix")
	}
	if r.AccessProbing != nil && (r.Access != "public" || r.Match != "prefix") {
		return errors.New("accessProbing requires a public prefix route")
	}
	if fields["routeActivity"] {
		if r.AccessProbing == nil {
			return errors.New("routeActivity requires accessProbing on a public prefix")
		}
		switch r.RouteActivity {
		case "off", "observe", "throttle":
		default:
			return errors.New("routeActivity must be off, observe or throttle")
		}
	}
	if fields["probeSessionDistinctPaths"] {
		if r.Access != "public" || r.Match != "prefix" {
			return errors.New("probeSessionDistinctPaths requires a public prefix route")
		}
		if r.ProbeSessionDistinctPaths < 2 {
			return errors.New("probeSessionDistinctPaths must be at least 2")
		}
	}
	if err := validateMethods(r.Methods); err != nil {
		return fmt.Errorf("route %w", err)
	}
	if r.Scraping != nil {
		if r.Access != "public" || !slices.Contains(r.Methods, "GET") {
			return errors.New("scraping requires a public route with GET")
		}
		if (r.Scraping.BurstChallenge || r.Scraping.AIChallenge) && slices.Contains(r.Methods, "POST") {
			return errors.New("reading verification needs a dedicated route without application POSTs")
		}
		if r.Match == "exact" && r.Scraping.Scope == "section" {
			return errors.New("scraping.scope section requires a prefix route")
		}
		if r.Match == "exact" && len(r.Scraping.PageKeys) == 0 {
			return errors.New("scraping on an exact route requires nonempty pageKeys")
		}
	}
	if fields["budgetGroup"] && !validID(r.BudgetGroup) {
		return errors.New("budgetGroup must be a valid group ID")
	}
	if r.Contract != nil {
		if err := r.Contract.validate(r); err != nil {
			return fmt.Errorf("route %s contract: %w", r.ID, err)
		}
	}
	hasRates := r.ClientRate != nil || r.SustainedRate != nil || r.AggregateRate != nil || r.BudgetGroup != ""
	switch r.Access {
	case "private":
		if hasRates || fields["cost"] || fields["maxConcurrent"] || fields["probeScope"] {
			return errors.New("route limits are only allowed on public routes")
		}
		if len(r.CredentialIDs) == 0 {
			return errors.New("private routes require nonempty credentialIds")
		}
		return checkList(r.CredentialIDs, "credentialIds")
	case "public":
		if fields["probeScope"] && r.ProbeScope != "site" && r.ProbeScope != "route" {
			return errors.New("probeScope must be site or route")
		}
		if fields["credentialIds"] {
			return errors.New("public routes cannot have credentialIds")
		}
		if fields["maxConcurrent"] && (r.MaxConcurrent < 1 || r.MaxConcurrent > 1024) {
			return errors.New("route maxConcurrent must be 1 to 1024")
		}
		if !fields["cost"] {
			r.Cost = 1
		} else if !hasRates || r.Cost < 1 || r.Cost > 1e6 {
			return errors.New("route cost requires a rate budget and must be 1 to 1000000")
		}
		for _, rate := range []*Rate{r.ClientRate, r.SustainedRate, r.AggregateRate} {
			if rate != nil && float64(r.Cost) > rate.Capacity {
				return errors.New("cost must fit every rate capacity")
			}
		}
	default:
		return errors.New("route access must be public or private")
	}
	return nil
}

func (c *Config) compileRoutes() error {
	if len(c.Credentials) > 128 {
		return errors.New("at most 128 credentials allowed")
	}
	if c.Routes == nil {
		if len(c.Credentials) != 0 {
			return errors.New("credentials require an explicit routes allowlist")
		}
		return nil
	}
	if len(c.Routes) == 0 || len(c.Routes) > 64 {
		return errors.New("routes must contain 1 to 64 entries")
	}
	credentials := make(map[string]*Credential)
	digests := make(map[string]bool)
	for i := range c.Credentials {
		cred := &c.Credentials[i]
		if credentials[cred.ID] != nil || digests[cred.TokenSHA256] {
			return errors.New("credentials must have unique ids and digests")
		}
		credentials[cred.ID], digests[cred.TokenSHA256] = cred, true
	}
	// Longest matching path wins, with exact rules ahead of prefixes at a tie.
	slices.SortFunc(c.Routes, func(a, b Route) int {
		if len(a.key) == len(b.key) {
			return strings.Compare(a.Match, b.Match)
		}
		return len(b.key) - len(a.key)
	})
	c.grants = make(map[*Route][]*Credential)
	for i := range c.Routes {
		r := &c.Routes[i]
		if err := c.compileActivity(r); err != nil {
			return fmt.Errorf("route %s: %w", r.ID, err)
		}
		if r.ProbeSessionDistinctPaths > c.Probing.DistinctPaths {
			return fmt.Errorf("route %s: probeSessionDistinctPaths must not exceed probing.distinctPaths", r.ID)
		}
		if r.ProbeSessionDistinctPaths != 0 && !strings.HasPrefix(c.PublicOrigin, "https://") {
			return fmt.Errorf("route %s: probeSessionDistinctPaths requires an HTTPS publicOrigin", r.ID)
		}
		if r.AccessProbing.signed() && !strings.HasPrefix(c.PublicOrigin, "https://") {
			return fmt.Errorf("route %s: accessProbing.sessionDistinctPaths requires an HTTPS publicOrigin", r.ID)
		}
		if r.Scraping != nil && r.Scraping.VisitorCookie && !strings.HasPrefix(c.PublicOrigin, "https://") {
			return fmt.Errorf("route %s: scraping.visitorCookie requires an HTTPS publicOrigin", r.ID)
		}
		if r.Scraping != nil && r.Scraping.AIChallenge && !c.AI.covers(r) {
			return fmt.Errorf("route %s: aiChallenge requires AI coverage of this public route", r.ID)
		}
		if r.Scraping != nil && (r.Scraping.BurstChallenge || r.Scraping.AIChallenge) && c.MaxBodyBytes < 256 {
			return fmt.Errorf("route %s: reading verification needs room for a form in maxBodyBytes", r.ID)
		}
		for _, id := range r.CredentialIDs {
			if credentials[id] == nil {
				return errors.New("credentialIds must reference configured credentials")
			}
			c.grants[r] = append(c.grants[r], credentials[id])
		}
		for j := range c.Routes {
			if i == j {
				continue
			}
			other := &c.Routes[j]
			if r.ID == other.ID || (r.key == other.key && r.Match == other.Match) {
				return errors.New("routes need unique ids and unique normalized paths per match type")
			}
			if r.Access == "public" && other.Access == "private" && other.matches(r.key) {
				return errors.New("public routes cannot be at or under a private rule that covers them")
			}
		}
	}
	return nil
}

// Use the same escaped path for forwarding and admission. Leave signed query
// bytes intact and refuse separators or syntax interpreted differently by apps.
func canonicalTarget(raw string) (path, target string, err error) {
	const maxLen = 8192
	invalid := errors.New("invalid or ambiguous request target")
	if len(raw) == 0 || len(raw) > maxLen || raw[0] != '/' {
		return "", "", invalid
	}
	for i := range len(raw) {
		if b := raw[i]; b <= ' ' || b == 127 || b == '#' || b == '\\' {
			return "", "", invalid
		}
	}
	rawPath, query, _ := strings.Cut(raw, "?")
	if decoded, err := url.PathUnescape(query); err != nil || !utf8.ValidString(decoded) {
		return "", "", invalid
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil || !utf8.ValidString(decoded) || strings.Count(rawPath, "/") != strings.Count(decoded, "/") ||
		strings.Contains(decoded, "//") || strings.ContainsAny(decoded, "\\%?#;") {
		return "", "", invalid
	}
	for segment := range strings.SplitSeq(decoded, "/") {
		if segment == "." || segment == ".." {
			return "", "", invalid
		}
	}
	const digits = "0123456789ABCDEF"
	var escaped strings.Builder
	for i := range len(decoded) {
		b := decoded[i]
		if b < ' ' || b == 127 {
			return "", "", invalid
		}
		if ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9') ||
			strings.IndexByte("/-_.!~*'()", b) >= 0 {
			escaped.WriteByte(b)
		} else {
			escaped.WriteByte('%')
			escaped.WriteByte(digits[b>>4])
			escaped.WriteByte(digits[b&15])
		}
	}
	path = escaped.String()
	target = path + raw[len(rawPath):]
	if len(target) > maxLen {
		return "", "", invalid
	}
	return path, target, nil
}

func pathKey(path string) string {
	decoded, _ := url.PathUnescape(path) // caller passed a canonical path
	if len(decoded) > 1 {
		decoded = strings.TrimSuffix(decoded, "/")
	}
	return norm.NFC.String(strings.ToLower(norm.NFC.String(decoded)))
}

func covers(prefix, key string) bool {
	return prefix == "/" || key == prefix || (len(key) > len(prefix) && key[len(prefix)] == '/' && strings.HasPrefix(key, prefix))
}

func (r *Route) matches(key string) bool {
	if r.Match == "exact" {
		return r.key == key
	}
	return covers(r.key, key)
}

func (c *Config) matchRoute(path string) *Route {
	key := pathKey(path)
	for i := range c.Routes {
		if c.Routes[i].matches(key) {
			return &c.Routes[i]
		}
	}
	return nil
}

func (c *Config) isDenied(path string) bool {
	key := pathKey(path)
	for _, prefix := range c.denied {
		if covers(prefix, key) {
			return true
		}
	}
	return false
}

func (c *Config) authenticate(route *Route, method, token string, now time.Time) bool {
	grants := c.grants[route]
	if len(grants) == 0 || len(token) != 43 {
		return false
	}
	var raw [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(token))
	if err != nil || n != len(raw) {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	allowed := 0
	for _, credential := range grants {
		match := subtle.ConstantTimeCompare(digest[:], credential.digest[:])
		// A credential may narrow a route's methods. The route's own
		// allowlist is always checked separately, including for older grants.
		if now.Before(credential.ExpiresAt) && (credential.Methods == nil || slices.Contains(credential.Methods, method)) {
			allowed |= match
		}
	}
	return allowed == 1
}
