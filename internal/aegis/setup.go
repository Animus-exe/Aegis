package aegis

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const setupDashboardToken = "/etc/aegis/dashboard.token"

type setupOptions struct {
	autonomous             *autonomousOptions
	repoPath               string
	level, action, keyFile string
	provider, model        string
	dashboard              bool
	readingPrefix          string
	challenges             bool
}

// Setup accepts one answer per line. A blank line accepts a displayed
// default. EOF on a required answer aborts before credential creation.
func setup(args []string, in io.Reader, out, prompts io.Writer) error {
	var policyFile, tokenFile string
	scope := "The whole site is public. Use a route policy to require credentials on sensitive paths.\n" +
		"Cautious observes bulk HTML reads. Balanced and strong throttle them without cookies.\n" +
		"Repeated 401 or 403 responses across distinct paths can pause all methods on this route for the same IP.\n"
	if len(args) >= 3 {
		policyFile = args[2]
		scope = "Your strict route policy controls access, collection checks and group limits. These rules stay unchanged.\n"
	}
	if len(args) == 4 {
		tokenFile = args[3]
	}

	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 4096)
	ask := func(prompt, fallback string) (string, error) {
		if _, err := fmt.Fprint(prompts, prompt); err != nil {
			return "", err
		}
		if !lines.Scan() || !utf8.Valid(lines.Bytes()) {
			return "", errors.New("setup requires one complete UTF-8 answer per prompt")
		}
		answer := strings.TrimSpace(lines.Text())
		if answer == "" {
			return fallback, nil
		}
		return answer, nil
	}
	var opts setupOptions
	var err error
	opts.level, err = ask(scope+`All levels enforce protected paths, access rules and rate limits.
  cautious    Observe client indicators and probes. Allow larger bursts.
  balanced    Block ARTEX labels and framework headers and throttle repeated probes.
  strong      Also block the shared Norma marker and tighten limits.
Shared networks and fast readers are more likely to be throttled at stronger levels.
Protection level [balanced] > `, "balanced")
	if err != nil {
		return err
	}
	if opts.level != "cautious" && opts.level != "balanced" && opts.level != "strong" {
		return errors.New("choose cautious, balanced or strong")
	}
	choice, err := ask(`Optional AI review sends numeric counts of repeated access failures and request pressure
to your provider, including denied private requests and rate limits. Reading reviews are off by default.
A custom aiChallenge route can send reading counts when anonymous verification is on.
Visitor IPs, URLs, request bodies and visitor credentials are excluded.
Setup makes no API calls. Paid reviews are limited to 6 per minute and 200 per day per process.
  off         Use local checks alone.
  observe     Record recommendations.
  throttle    Pace policy violations or apply a 60-second cooldown after local checks.
              Valid reads remain available on shared addresses. Signed sessions can be limited individually.
Enter a provider and action, such as "openai observe" or "anthropic throttle".
Providers are deepseek (deepseek-flash), openai (chatgpt) and anthropic (claude).
An action alone selects DeepSeek.
AI review [off] > `, "off")
	if err != nil {
		return err
	}
	opts.action = "off"
	choice = strings.ToLower(choice)
	if choice != "off" {
		parts := strings.Fields(choice)
		if len(parts) == 1 {
			parts = []string{"deepseek", parts[0]}
		}
		if len(parts) != 2 || parts[1] != "observe" && parts[1] != "throttle" {
			return errors.New("choose off or a provider followed by observe or throttle")
		}
		opts.action = parts[1]
		var name string
		switch parts[0] {
		case "deepseek":
			opts.provider, name, opts.model = "deepseek", "DeepSeek", "deepseek-flash"
		case "openai", "chatgpt":
			opts.provider, name = "openai", "OpenAI"
		case "anthropic", "claude":
			opts.provider, name = "anthropic", "Anthropic"
		default:
			return errors.New("choose deepseek, openai or anthropic")
		}
		if opts.model == "" {
			opts.model, err = ask("Enter the "+name+" API model ID available to your account. Keep the API key private.\nModel ID > ", "")
			if err != nil {
				return err
			}
			if !validModelID(opts.model) {
				return errors.New("enter a valid API model ID")
			}
		}
		opts.keyFile, err = ask("Enter only the absolute path of a private API key file. Never paste a key here.\nKey file [/etc/aegis/ai.key] > ", "/etc/aegis/ai.key")
		if err != nil {
			return err
		}
		if !secretPath(opts.keyFile) {
			return errors.New("use a clean absolute path for the AI key file")
		}
		confirm := "Allow paid " + name + " reviews in observation mode?"
		if opts.action == "throttle" {
			confirm = "Allow paid " + name + " reviews and automatic temporary blocks?"
		}
		consent, err := ask(confirm+" Type yes to continue > ", "")
		if err != nil {
			return err
		}
		if consent != "yes" {
			return errors.New("setup cancelled before enabling AI review")
		}
	}
	dashboard, err := ask("Enable authenticated loopback dashboard on 127.0.0.1:8788? Choose yes, repo (include local repository checks), or no [no] > ", "no")
	if err != nil {
		return err
	}
	if dashboard != "yes" && dashboard != "no" && dashboard != "repo" {
		return errors.New("choose yes, repo or no for the dashboard")
	}
	opts.dashboard = dashboard != "no"
	if dashboard == "repo" {
		opts.repoPath, err = ask("Absolute path of the guarded site's local checkout (read-only checks every 15 minutes) > ", "")
		if err != nil {
			return err
		}
		if !secretPath(opts.repoPath) {
			return errors.New("enter an absolute repository directory other than the filesystem root")
		}
	}
	if opts.level == "strong" && policyFile == "" {
		// Older noninteractive setups end after the dashboard answers.
		// Only an explicit prefix adds a dedicated read-only rule.
		if _, err := fmt.Fprint(prompts, "Optional anonymous verification is off. To make it available, enter a public HTML prefix reserved for GET and HEAD only, such as /book. Leave blank for no form.\nReading prefix [none] > "); err != nil {
			return err
		}
		if lines.Scan() {
			opts.readingPrefix = strings.TrimSpace(lines.Text())
		}
		if lines.Err() != nil || !utf8.ValidString(opts.readingPrefix) {
			return errors.New("invalid reading prefix")
		}
		if opts.readingPrefix != "" {
			if !strings.HasPrefix(opts.readingPrefix, "/") || opts.readingPrefix == "/" {
				return errors.New("use a dedicated public reading prefix below /")
			}
			answer, err := ask("Enable anonymous verification for rapid bursts on that prefix at startup? [no] > ", "no")
			if err != nil || answer != "no" && answer != "yes" {
				return errors.New("choose yes or no for anonymous verification")
			}
			opts.challenges = answer == "yes"
		}
	}
	var dashboardFile string
	if opts.dashboard {
		dashboardFile = setupDashboardToken
	}
	if tokenFile != "" {
		gateway, err := filepath.Abs(tokenFile)
		if err != nil || gateway == dashboardFile || gateway == opts.keyFile {
			return errors.New("use a separate gateway token file")
		}
	}
	if dashboardFile != "" && dashboardFile == opts.keyFile {
		return errors.New("use separate dashboard token and AI key files")
	}
	if opts.action != "off" {
		if _, err := fmt.Fprintln(prompts, "If needed, pipe your key to aegis --set-ai-key <file>. Grant the Aegis service read access."); err != nil {
			return err
		}
	}
	if opts.dashboard {
		if _, err := fmt.Fprintln(prompts, "Run aegis --dashboard-token", dashboardFile, "and grant the Aegis service read access."); err != nil {
			return err
		}
	}
	return initialize(args[0], args[1], tokenFile, policyFile, &opts, out)
}

// Expand presets into ordinary editable settings. Explicit routes remain
// raw until validation so duplicate keys and invalid contracts are caught.
func (o setupOptions) apply(cfg map[string]any, customRoutes bool) error {
	cfg["protectionLevel"] = o.level
	if o.level == "strong" {
		cfg["anonymousChallenges"] = o.challenges
	}
	rate := Rate{90, 15}
	indicators := ClientIndicatorPolicy{ARTEXEnrich: "block", ARTEXAssessment: "block", ARTEXFramework: "block", NormaWebFetch: "observe"}
	probes := ProbePolicy{"throttle", 16, 30, 30}
	reads := ScrapePolicy{
		Graduated: true, Adaptive: true,
		BurstGracePages: 25,
		Action:          "throttle", DistinctPages: 50, WindowSeconds: 60, CooldownSeconds: 30,
		Sustained: SustainedPolicy{50, 180, 180},
	}
	switch o.level {
	case "cautious":
		rate = Rate{120, 20}
		indicators.ARTEXEnrich, indicators.ARTEXAssessment, indicators.ARTEXFramework = "observe", "observe", "observe"
		probes.Action, reads.Action = "observe", "observe"
	case "strong":
		rate = Rate{60, 10}
		reads.BurstGracePages, reads.Sustained.CooldownSeconds = 0, 120
		indicators.NormaWebFetch = "block"
		probes = ProbePolicy{"throttle", 8, 30, 60}
		reads.DistinctPages, reads.WindowSeconds, reads.Sustained.DistinctPages = 20, 30, 32
	}
	cfg["clientRate"], cfg["clientIndicators"], cfg["probing"] = rate, indicators, probes
	if !customRoutes {
		routes, _ := cfg["routes"].([]any)
		if len(routes) != 1 {
			return errors.New("setup expects one public starter route")
		}
		route, ok := routes[0].(map[string]any)
		if !ok || route["access"] != "public" || route["prefix"] != "/" {
			return errors.New("setup expects a public root route")
		}
		access := defaultAccessProbing()
		access.Action = probes.Action
		if o.level == "strong" {
			access.DistinctPaths = 12
		}
		if o.autonomous != nil {
			// Slow a single visitor before their misses affect a shared network.
			route["probeSessionDistinctPaths"] = 8
			// The application owns all routes. Keep limits on one directory
			// from interfering with other sections and signed readers.
			reads.Scope, reads.VisitorCookie, reads.AnonymousPages = "section", true, 50
			reads.BurstPause, reads.BurstGracePages = true, 8
			reads.CooldownSeconds, reads.Sustained.CooldownSeconds = 15, 30
			access.SessionDistinctPaths = 12
			access.PreserveCleanSessions = true
		}
		route["accessProbing"] = access
		route["scraping"] = reads
		if o.level == "strong" && o.readingPrefix != "" {
			reads.BurstChallenge = true
			cfg["routes"] = append(routes, map[string]any{
				"id": "reading", "access": "public", "prefix": o.readingPrefix,
				"methods": []string{"GET", "HEAD"}, "scraping": reads, "accessProbing": access,
			})
		}
	}
	if o.action != "off" {
		cfg["ai"] = map[string]any{
			"reassess": true, "reviewAccess": true, "reviewReading": false,
			"action": o.action, "provider": o.provider, "model": o.model, "keyFile": o.keyFile,
		}
	}
	if o.autonomous != nil {
		o.autonomous.apply(cfg)
	}
	if o.dashboard {
		d := DashboardConfig{Port: 8788, TokenFile: setupDashboardToken}
		if o.repoPath != "" {
			d.Repository = &RepositoryConfig{Path: o.repoPath, IntervalSeconds: 900}
		}
		cfg["dashboard"] = d
	}
	return nil
}
