package aegis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"aegis/examples"
)

const version = "0.25.0"
const loopback = "127.0.0.1"
const usage = `aegis — HTTP protection proxy
  aegis --init-autonomous --help                             Configure AI traffic protection for your site
  aegis --check-server [--private-only | --monitor-only | --logs-only] <config.json>  Validate deployment and credentials offline
  aegis --test-notifications <config.json>                   Send one test message to the configured chat
  aegis --check-provider <config.json>                       Send synthetic reviews to configured models (may incur charges)
  aegis --server [--private-only | --monitor-only | --logs-only] <config.json>        Start with deployment checks, SIGHUP to reload
                                                             --monitor-only observes public policy matches
                                                             --logs-only serves only the private dashboard
                                                             --private-only requires private routes and no interactive decoys
  aegis --simulate <current.json> <candidate.json> <scenarios.json>
                                                             Compare synthetic requests offline
  aegis --coordinator <coordinator.json>                      Serve shared defensive state
  aegis --incidents <config.json> [id]                        Print the site report or one incident as JSON
  aegis --feedback <config.json> <id> <verdict>               Mark confirmed, false_positive or unreviewed
  aegis --setup <publicOrigin> <upstreamOrigin> [policy.json [token-file]]
                                                             Choose protection, AI review and dashboard settings
  aegis --set-ai-key <file>                                  Save a piped API key in a new 0600 file
  aegis --dashboard-token <file>                             Generate a login token in a new 0600 file
  aegis --check-repo <absolute-directory> [source.sarif [server.sarif]]
                                                             Check local policies and optional relative SARIF reports
  aegis --check-repo <absolute-directory> --server-sarif <server.sarif>
                                                             Include deployed Windows update findings without a source report
  aegis --init <publicOrigin> <upstreamOrigin>                Print a public server configuration
  aegis --init-private <publicOrigin> <upstreamOrigin> <file> Print a private configuration and save a 7-day token
  aegis --init-strict <publicOrigin> <upstreamOrigin> <policy.json> [token-file]
                                                             Validate a route list and create its server configuration
  aegis --credential <id> [days]                             Print a secret token and a scoped credential record
  aegis --check <config.json>                                Validate a local configuration
  aegis <config.json>                                        Start on loopback
  aegis --version                                            Print the release version`

func validateConfig(data []byte, server bool) (*Config, error) {
	return validateDeployment(data, server, false)
}

func validateDeployment(data []byte, server, monitorOnly bool) (*Config, error) {
	c, err := parseProfile(data, monitorOnly)
	if err != nil {
		return nil, err
	}
	upstream, err := url.Parse(c.UpstreamOrigin)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSuffix(upstream.Hostname(), ".")
	addr, _ := netip.ParseAddr(host)
	port := upstream.Port()
	if port == "" {
		port = "80"
		if upstream.Scheme == "https" {
			port = "443"
		}
	}
	if port == strconv.Itoa(c.ListenPort) && (host == "localhost" || addr.IsLoopback() || addr.IsUnspecified()) {
		return nil, errors.New("upstreamOrigin points back to the aegis listener")
	}
	if !server {
		return c, nil
	}
	public, err := url.Parse(c.PublicOrigin)
	if err != nil {
		return nil, err
	}
	publicHost := strings.TrimSuffix(public.Hostname(), ".")
	switch {
	case c.Mode != "enforce" && c.Mode != "monitor":
		return nil, errors.New("the server profile requires enforce mode or explicit --monitor-only")
	case public.Scheme != "https" || publicHost == "example.com":
		return nil, errors.New("set publicOrigin to your site's HTTPS origin")
	case host == publicHost:
		return nil, errors.New("use a separate private upstreamOrigin")
	case upstream.Scheme == "http" && host != loopback && host != "::1":
		return nil, errors.New("use HTTP on 127.0.0.1 or [::1], or a verified HTTPS upstream")
	case !slices.Equal(c.TrustedProxies, []string{loopback}):
		return nil, errors.New(`the server profile requires trustedProxies set to ["127.0.0.1"]`)
	}
	return c, nil
}

type issuedCredential struct {
	Token      string     `json:"token"`
	Credential Credential `json:"credential"`
}

func issueCredential(id, lifetime string) (issuedCredential, error) {
	var result issuedCredential
	if !validID(id) {
		return result, errors.New("supply a short credential ID")
	}
	days, err := strconv.Atoi(lifetime)
	if err != nil || days < 1 || days > 365 || strconv.Itoa(days) != lifetime {
		return result, errors.New("use a lifetime of 1 to 365 days")
	}
	var secret [32]byte
	rand.Read(secret[:])
	result.Token = base64.RawURLEncoding.EncodeToString(secret[:])
	result.Credential = Credential{
		ID: id, TokenSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(result.Token))),
		ExpiresAt: time.Now().UTC().Truncate(time.Millisecond).Add(time.Duration(days) * 24 * time.Hour),
	}
	return result, nil
}

// Import only route policy fields. Keep raw nested objects intact until
// validateConfig checks duplicates, types and references in the final config.
func strictRoutes(cfg map[string]any, file string) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("read route policy: %w", err)
	}
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return errors.New("route policy must be one UTF-8 JSON object")
	}
	var policy struct {
		Strict bool            `json:"strictPublicRoutes"`
		Routes json.RawMessage `json:"routes"`
		Groups json.RawMessage `json:"budgetGroups"`
	}
	fields, err := decodeObject(raw, &policy)
	if err != nil {
		return err
	}
	if !fields["routes"] || fields["strictPublicRoutes"] && !policy.Strict {
		return errors.New("strict initialization requires routes and cannot disable strictPublicRoutes")
	}
	cfg["routes"] = policy.Routes
	cfg["strictPublicRoutes"] = true
	if policy.Groups != nil {
		cfg["budgetGroups"] = policy.Groups
	}
	return nil
}

func initialize(public, upstream, tokenFile, policyFile string, options *setupOptions, out io.Writer) error {
	var cfg map[string]any
	if err := json.Unmarshal(examples.ServerConfig, &cfg); err != nil {
		return err
	}
	cfg["publicOrigin"], cfg["upstreamOrigin"] = public, upstream
	if policyFile != "" {
		if err := strictRoutes(cfg, policyFile); err != nil {
			return err
		}
	}
	if options != nil {
		if err := options.apply(cfg, policyFile != ""); err != nil {
			return err
		}
	}
	var token string
	if tokenFile != "" {
		issued, err := issueCredential("gateway", "7")
		if err != nil {
			return err
		}
		token = issued.Token
		cfg["credentials"] = []Credential{issued.Credential}
		// A private starter must cover the whole site even if a distributor
		// customizes the public template.
		if policyFile == "" {
			cfg["routes"] = []Route{{
				ID: "site", Prefix: "/", Access: "private",
				Methods:       []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
				CredentialIDs: []string{issued.Credential.ID},
			}}
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	validated, err := validateConfig(data, true)
	if err != nil {
		return err
	}
	if options != nil && options.autonomous != nil && !slices.ContainsFunc(validated.Routes, func(r Route) bool {
		return validated.AI.covers(&r)
	}) {
		return errors.New("autonomous traffic protection requires a public route; use --init-strict for private-only sites")
	}
	if tokenFile != "" {
		if len(validated.grants) == 0 {
			return errors.New("omit token-file when the policy has no private route")
		}
		f, err := os.OpenFile(tokenFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("create a new token file: %w", err)
		}
		_, writeErr := fmt.Fprintln(f, token)
		if err = errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(out, string(data))
	return err
}

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	return runWithInput(ctx, args, os.Stdin, out, stderr)
}

func runWithInput(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command := args[0]
	switch {
	case command == "--simulate" && len(args) == 4:
		return simulatePolicies(ctx, args[1:], out)
	case command == "--coordinator" && len(args) == 2:
		return serveCoordinator(ctx, args[1], stderr)
	case command == "--incidents" && (len(args) == 2 || len(args) == 3), command == "--feedback" && len(args) == 4:
		return intelligenceCLI(ctx, args, out)
	case len(args) == 1 && (command == "--help" || command == "-h"):
		_, err := fmt.Fprintln(out, usage)
		return err
	case command == "--version" && len(args) == 1:
		_, err := fmt.Fprintln(out, version)
		return err
	case command == "--credential" && (len(args) == 2 || len(args) == 3):
		days := "1"
		if len(args) == 3 {
			days = args[2]
		}
		issued, err := issueCredential(args[1], days)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(issued)
	case command == "--setup" && len(args) >= 3 && len(args) <= 5 && !slices.Contains(args, ""):
		return setup(args[1:], in, out, stderr)
	case command == "--set-ai-key" && len(args) == 2 && args[1] != "":
		return writeAIKey(args[1], in)
	case command == "--dashboard-token" && len(args) == 2 && args[1] != "":
		return writeDashboardToken(args[1])
	case command == "--check-repo" && len(args) >= 2 && len(args) <= 4 && !slices.Contains(args, ""):
		return cliRepository(ctx, args[1:], out)
	case command == "--init" && len(args) == 3:
		return initialize(args[1], args[2], "", "", nil, out)
	case command == "--init-private" && len(args) == 4 && args[3] != "":
		return initialize(args[1], args[2], args[3], "", nil, out)
	case command == "--init-strict" && (len(args) == 4 || len(args) == 5 && args[4] != "") && args[3] != "":
		tokenFile := ""
		if len(args) == 5 {
			tokenFile = args[4]
		}
		return initialize(args[1], args[2], tokenFile, args[3], nil, out)
	case command == "--init-autonomous":
		return initAutonomous(args[1:], out)
	}

	file := command
	providerCheck := command == "--check-provider"
	notificationTest := command == "--test-notifications"
	server := command == "--server" || command == "--check-server" || providerCheck
	check := command == "--check" || command == "--check-server" || providerCheck || notificationTest
	privateOnly := (command == "--server" || command == "--check-server") && len(args) == 3 && args[1] == "--private-only"
	monitorOnly := (command == "--server" || command == "--check-server") && len(args) == 3 && args[1] == "--monitor-only"
	logsOnly := (command == "--server" || command == "--check-server") && len(args) == 3 && args[1] == "--logs-only"
	if privateOnly || monitorOnly || logsOnly {
		file = args[2]
	} else if (server || check) && len(args) == 2 {
		file = args[1]
	} else if len(args) != 1 {
		return errors.New(usage)
	}
	if file == "" || strings.HasPrefix(file, "-") {
		return errors.New(usage)
	}
	load := func() (*Config, error) {
		c, err := readDeployment(file, server, privateOnly, monitorOnly || logsOnly)
		if err == nil && logsOnly {
			if c.Dashboard == nil || c.Dashboard.Traffic == nil || len(c.Dashboard.Traffic.Inputs) == 0 {
				return nil, errors.New("--logs-only requires dashboard.traffic.inputs")
			}
			c.logsOnly = true
		}
		return c, err
	}
	c, err := load()
	if err != nil {
		return err
	}
	if check {
		if err := checkHistoryPath(c.ipHistoryPath(), false); err != nil {
			return err
		}
		if _, err := c.loadSandbox(ctx, time.Now()); err != nil {
			return err
		}
		if c.decoyFile() != "" {
			if _, err := c.loadDecoyRuntime(ctx, time.Duration(c.TimeoutMs)*time.Millisecond, nil); err != nil {
				return err
			}
		}
		secrets, err := c.loadSecrets()
		if err != nil {
			return err
		}
		if err := c.checkCoordinationSecret(secrets); err != nil {
			return err
		}
		n, err := c.loadNotifier()
		if err != nil {
			return err
		}
		if notificationTest {
			if n == nil {
				return errors.New("configure notifications first")
			}
			if err := n.post(ctx, "Test message from the protection log"); err != nil {
				return fmt.Errorf("notification test failed: %w", err)
			}
			_, err = fmt.Fprintln(out, "Test message sent to", n.cfg.Provider)
			return err
		}
		if providerCheck {
			return checkProvider(ctx, c, secrets, out)
		}
		if privateOnly {
			_, err = fmt.Fprintln(out, "Configuration valid (enforce mode, private routes only).")
			return err
		}
		mode := c.Mode
		if c.logsOnly {
			mode = "logs-only"
		}
		_, err = fmt.Fprintf(out, "Configuration valid (%s mode).\n", mode)
		return err
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	return serveReloadable(ctx, c, out, stderr, reload, load)
}

func readDeployment(file string, server, privateOnly, monitorOnly bool) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	c, err := validateDeployment(data, server, monitorOnly)
	if err != nil {
		return nil, err
	}
	// Keep the service's privacy requirement independent of the policy
	// file being deployed. Unlisted paths already fail closed with a route list.
	if privateOnly && c.Mode != "enforce" {
		return nil, errors.New("--private-only requires enforce mode")
	}
	if privateOnly && c.AgentCanary != nil && c.AgentCanary.Decoys != nil {
		return nil, errors.New("--private-only requires disabling public interactive decoys")
	}
	if privateOnly && (len(c.Routes) == 0 || slices.ContainsFunc(c.Routes, func(r Route) bool {
		return r.Access != "private"
	})) {
		return nil, errors.New("--private-only requires an explicit route list with every route private")
	}
	return c, nil
}

// Main runs the Aegis command-line interface.
func Main() {
	// net/http can send unsolicited upstream bytes to the default logger.
	// Keep only the explicit startup messages and aggregate counters.
	log.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
