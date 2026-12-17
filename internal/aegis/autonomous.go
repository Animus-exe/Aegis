package aegis

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const autonomousUsage = `aegis --init-autonomous --public https://SITE --upstream http://127.0.0.1:PORT
    (--dashboard-file /var/lib/aegis/provider.json |
     --provider openai|anthropic|deepseek|compatible --model MODEL)
    (--app-auth | --policy /absolute/routes.json [--gateway-token /new/token])
    [--endpoint https://HOST/v1/chat/completions]  Required only for compatible
    [--key-file /etc/aegis/ai.key]               Read the credential at startup
    [--history /var/lib/aegis/history.json]      Keep aggregate incidents for 30 days
    [--decoy-file /var/lib/aegis/decoys.json]   Persist dashboard decoy settings
    [--sandbox-file /var/lib/aegis/sandbox.json] Keep sandbox hourly counts for seven days
    [--instance edge-1] [--dashboard-token /absolute/token]
    [--agent-canary /unused-path]               Reserve one unused path and apply a 30-second public session cooldown
    [--observe]                                Observe AI recommendations while local rules enforce

--dashboard-file, --decoy-file and --sandbox-file require --dashboard-token. Connect a provider in the dashboard
after startup. Local rules remain active before connecting and after disconnecting.
--app-auth forwards permitted paths to the application for authentication.
It limits repeated access denials and paces bulk HTML reads by directory.
--policy imports a strict route list. Private routes need a new 7-day gateway token.
Use absolute file paths. Supply secrets separately, never as command arguments.
Writes server JSON to stdout. No network calls. Use --check-server before starting.`

type autonomousOptions struct {
	endpoint, dashboard, history, instance, dashboardFile, decoyFile, sandboxFile string
	canaryPath                                                                    string
}

func initAutonomous(args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "--help" {
		_, err := fmt.Fprintln(out, autonomousUsage)
		return err
	}
	settings := map[string]string{
		"--key-file": "/etc/aegis/ai.key", "--history": "/var/lib/aegis/history.json", "--instance": "edge-1",
	}
	seen := make(map[string]bool)
	for len(args) > 0 {
		name := args[0]
		args = args[1:]
		if seen[name] {
			return errors.New("repeated --init-autonomous option")
		}
		seen[name] = true
		switch name {
		case "--app-auth", "--observe":
			continue
		case "--public", "--upstream", "--provider", "--model", "--endpoint", "--agent-canary",
			"--key-file", "--dashboard-file", "--history", "--instance", "--dashboard-token", "--decoy-file", "--sandbox-file", "--policy", "--gateway-token":
			if len(args) == 0 || strings.HasPrefix(args[0], "-") || strings.TrimSpace(args[0]) == "" || !utf8.ValidString(args[0]) {
				return fmt.Errorf("missing or invalid value for %s", name)
			}
			settings[name], args = args[0], args[1:]
		default:
			return errors.New("unknown option or positional argument, see --init-autonomous --help")
		}
	}
	required := []string{"--public", "--upstream"}
	if seen["--dashboard-file"] {
		if seen["--key-file"] || seen["--provider"] || seen["--model"] || seen["--endpoint"] {
			return errors.New("choose dashboard setup or file-based provider settings")
		}
		delete(settings, "--key-file")
		required = append(required, "--dashboard-token")
	} else {
		required = append(required, "--provider", "--model")
	}
	if seen["--sandbox-file"] && !seen["--dashboard-token"] {
		return errors.New("--sandbox-file requires --dashboard-token")
	}
	if seen["--decoy-file"] && !seen["--dashboard-token"] {
		return errors.New("--decoy-file requires --dashboard-token")
	}
	for _, name := range required {
		if !seen[name] {
			return fmt.Errorf("%s is required, see --init-autonomous --help", name)
		}
	}
	if seen["--app-auth"] == seen["--policy"] || seen["--app-auth"] && seen["--gateway-token"] {
		return errors.New("choose --app-auth or --policy, with --gateway-token only for a policy with private routes")
	}
	if (settings["--provider"] == "compatible") != seen["--endpoint"] {
		return errors.New("supply --endpoint only and always for the compatible provider")
	}
	files := map[string]bool{settings["--history"] + ".lock": true}
	if seen["--sandbox-file"] {
		files[settings["--sandbox-file"]+".lock"] = true
	}
	if seen["--decoy-file"] {
		files[settings["--decoy-file"]+".lock"] = true
	}
	for _, name := range []string{"--sandbox-file", "--decoy-file", "--key-file", "--dashboard-file", "--history", "--policy", "--gateway-token", "--dashboard-token"} {
		if path := settings[name]; path != "" {
			if !secretPath(path) || files[path] {
				return fmt.Errorf("use a separate, clean absolute file path for %s", name)
			}
			files[path] = true
		}
	}
	opts := setupOptions{
		level: "balanced", action: "throttle", keyFile: settings["--key-file"],
		provider: settings["--provider"], model: settings["--model"],
		autonomous: &autonomousOptions{
			canaryPath: settings["--agent-canary"],
			decoyFile:  settings["--decoy-file"], sandboxFile: settings["--sandbox-file"],
			dashboardFile: settings["--dashboard-file"],
			endpoint:      settings["--endpoint"], dashboard: settings["--dashboard-token"],
			instance: settings["--instance"], history: settings["--history"],
		},
	}
	if seen["--observe"] {
		opts.action = "observe"
	}
	return initialize(settings["--public"], settings["--upstream"], settings["--gateway-token"], settings["--policy"], &opts, out)
}

func (a *autonomousOptions) apply(cfg map[string]any) {
	if a.canaryPath != "" {
		cfg["agentCanary"] = AgentCanaryPolicy{Paths: []string{a.canaryPath}, CooldownSeconds: 30}
	}
	ai := cfg["ai"].(map[string]any)
	if a.dashboardFile != "" {
		delete(ai, "keyFile")
		delete(ai, "provider")
		delete(ai, "model")
		ai["dashboardFile"] = a.dashboardFile
	}
	ai["sessionCookie"], ai["reviewIncidents"] = true, true
	ai["allowAddressEnforcement"] = false
	ai["maxCallsPerMinute"], ai["maxCallsPerDay"] = 6, 200
	ai["minConfidence"], ai["minSignals"], ai["cooldownSeconds"] = 90, 8, 60
	if a.endpoint != "" {
		ai["endpoint"] = a.endpoint
	}
	cfg["intelligence"] = IntelligenceConfig{Instance: a.instance, File: a.history, RetentionDays: 30}
	if a.dashboard != "" {
		cfg["dashboard"] = DashboardConfig{Port: 8788, TokenFile: a.dashboard, DecoyFile: a.decoyFile, SandboxFile: a.sandboxFile}
	}
}
