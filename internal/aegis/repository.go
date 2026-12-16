package aegis

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	repoEntries    = 10_000
	repoDepth      = 24
	repoInputBytes = 4 << 20
	repoReadBudget = 16 << 20
	repoDisplay    = 100
)

type repoInspection struct {
	repositoryStatus
	ctx       context.Context
	root      *os.Root
	remaining int64
}

func (s *repoInspection) issue(message string) {
	if !slices.Contains(s.Issues, message) {
		s.Issues = append(s.Issues, message)
	}
	s.State = "partial"
}

func (s *repoInspection) cancelled() bool {
	if s.ctx.Err() == nil {
		return false
	}
	s.issue("Repository check interrupted or timed out.")
	return true
}

// Restrict displayed metadata even when it comes from a local report. No
// snippets, messages, dependency URLs or scanner-provided guidance are used.
var repoDisplayPath = regexp.MustCompile(`^[a-zA-Z0-9_.@()+/ -]{1,240}$`)
var repoRule = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./-]{0,95}$`)

func (s *repoInspection) finding(f repoFinding) {
	switch f.Severity {
	case "high":
		s.High++
	case "medium":
		s.Medium++
	default:
		s.Low++
	}
	s.Total++
	if f.File != "" && (!fs.ValidPath(f.File) || !repoDisplayPath.MatchString(f.File)) {
		f.File, f.Line = "", 0
		s.issue("Some file names were omitted.")
	}
	// Keep the most important findings, even when the report starts with notes.
	idx, _ := slices.BinarySearchFunc(s.Findings, f, func(a, b repoFinding) int {
		rank := func(v string) int {
			switch v {
			case "high":
				return 0
			case "medium":
				return 1
			default:
				return 2
			}
		}
		return cmp.Or(cmp.Compare(rank(a.Severity), rank(b.Severity)), cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Source, b.Source))
	})
	if len(s.Findings) == repoDisplay {
		s.issue("Only the first 100 findings by severity are displayed.")
		if idx >= repoDisplay {
			return
		}
		s.Findings = s.Findings[:repoDisplay-1]
	}
	s.Findings = slices.Insert(s.Findings, idx, f)
}

func inspectRepository(ctx context.Context, cfg *RepositoryConfig) repositoryStatus {
	s := repoInspection{ctx: ctx, remaining: repoReadBudget, repositoryStatus: repositoryStatus{State: "complete", Findings: []repoFinding{}}}
	if s.cancelled() {
		return s.repositoryStatus
	}
	unavailable := repositoryStatus{State: "unavailable", Findings: []repoFinding{}, Issues: []string{"Repository directory is unavailable."}}
	if cfg == nil || !secretPath(cfg.Path) {
		return unavailable
	}
	info, err := os.Lstat(cfg.Path)
	if err != nil || !info.IsDir() {
		return unavailable
	}
	s.root, err = os.OpenRoot(cfg.Path)
	if err != nil {
		return unavailable
	}
	defer s.root.Close()
	actual, err := s.root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		return unavailable
	}
	s.permissions(".", actual)
	s.WindowsUpdates = windowsUpdateChecks()
	// Explicit reports share the same size, run and result limits. Read
	// both before optional lockfiles so one failure does not hide the other.
	var budget sarifBudget
	if cfg.SARIFFile != "" {
		s.sarif(cfg.SARIFFile, false, &budget)
	}
	if cfg.ServerSARIFFile != "" {
		if cfg.ServerSARIFFile == cfg.SARIFFile {
			s.issue("Source and server SARIF reports must be different files.")
		} else {
			s.sarif(cfg.ServerSARIFFile, true, &budget)
		}
	}
	s.walk(".", 0, actual)
	if s.FilesChecked == 0 {
		s.issue("No regular files checked.")
	}
	return s.repositoryStatus
}

func (s *repoInspection) permissions(name string, info fs.FileInfo) {
	if info.Mode().Perm()&0002 != 0 {
		s.finding(repoFinding{Severity: "high", Source: "local", File: name, Rule: "world-writable", Advice: "Review ownership and remove write access for other users."})
	}
}

func repoExcluded(name string) bool {
	switch name {
	case ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "target", "out", "coverage", ".next", ".nuxt", ".cache", ".venv", "venv", "__pycache__":
		return true
	}
	return false
}

// Use bounded directory batches. A single wide directory must not force a
// full read or sort before the entry and cancellation limits take effect.
func (s *repoInspection) walk(dir string, depth int, expected fs.FileInfo) {
	if s.cancelled() {
		return
	}
	if depth > repoDepth {
		s.Skipped++
		s.issue("Repository depth limit reached.")
		return
	}
	f, err := s.root.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		s.Skipped++
		s.issue("Some directories could not be read.")
		return
	}
	defer f.Close()
	if actual, err := f.Stat(); err != nil || !os.SameFile(expected, actual) {
		s.Skipped++
		s.issue("Some directories changed during the check.")
		return
	}
	for {
		names, err := f.Readdirnames(64)
		for _, base := range names {
			if s.cancelled() {
				return
			}
			if s.Entries >= repoEntries {
				s.issue("Repository entry limit reached.")
				return
			}
			s.Entries++
			name := path.Join(dir, base)
			info, err := s.root.Lstat(name)
			if err != nil {
				s.Skipped++
				s.issue("Some entries could not be inspected.")
				continue
			}
			switch {
			case info.IsDir() && repoExcluded(base), info.Mode()&os.ModeSymlink != 0:
				s.Skipped++
			case info.IsDir():
				s.permissions(name, info)
				s.walk(name, depth+1, info)
			case info.Mode().IsRegular():
				s.FilesChecked++
				s.windowsFileHint(base)
				s.permissions(name, info)
				switch base {
				case "package.json":
					s.manifest(name, dir)
				case "package-lock.json", "npm-shrinkwrap.json":
					s.lock(name)
				default:
					if repoComposeName.MatchString(base) {
						s.compose(name)
					}
				}
			default:
				s.Skipped++
			}
		}
		if err != nil {
			if err != io.EOF {
				s.issue("Some directories could not be read.")
			}
			return
		}
	}
}

// Refuse symlinks even if they point back inside the checkout. OpenRoot
// confines resolution and the descriptor check detects file replacements.
func (s *repoInspection) read(name string) ([]byte, fs.FileInfo) {
	if !fs.ValidPath(name) || strings.Contains(name, `\`) || strings.Count(name, "/") > repoDepth || s.cancelled() {
		return nil, nil
	}
	var info fs.FileInfo
	var err error
	p := ""
	for base := range strings.SplitSeq(name, "/") {
		p = path.Join(p, base)
		info, err = s.root.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, nil
		}
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		return nil, nil
	}
	limit := min(s.remaining, int64(repoInputBytes))
	if limit <= 0 || actual.Size() > limit {
		s.issue("Repository input size limit reached.")
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	s.remaining -= int64(len(raw))
	if err != nil || int64(len(raw)) != actual.Size() || !utf8.Valid(raw) || s.cancelled() {
		return nil, nil
	}
	return raw, actual
}

func (s *repoInspection) manifest(name, dir string) {
	var m struct{ Dependencies, DevDependencies, OptionalDependencies map[string]json.RawMessage }
	b, _ := s.read(name)
	if len(b) == 0 || bytes.Equal(bytes.TrimSpace(b), []byte("null")) || json.Unmarshal(b, &m) != nil {
		s.issue("Some JavaScript manifests could not be read or parsed.")
		return
	}
	if len(m.Dependencies)+len(m.DevDependencies)+len(m.OptionalDependencies) == 0 {
		return
	}
	// Workspace members may share one lockfile at the repository root.
	for !s.cancelled() {
		for _, file := range []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"} {
			if info, err := s.root.Lstat(path.Join(dir, file)); err == nil && info.Mode().IsRegular() {
				return
			}
		}
		if dir == "." {
			s.finding(repoFinding{Source: "local", Rule: "js-lock-missing", Severity: "medium", File: name, Advice: "Check in a lockfile for the project or workspace and use reproducible installs."})
			return
		}
		dir = path.Dir(dir)
	}
}

func (s *repoInspection) lock(name string) {
	var lock struct {
		LockfileVersion int
		Packages        map[string]struct{ Resolved, Integrity string }
	}
	b, _ := s.read(name)
	if json.Unmarshal(b, &lock) != nil || lock.Packages == nil || lock.LockfileVersion < 2 || lock.LockfileVersion > 3 {
		s.issue("Some npm lockfiles were unreadable or outside supported versions 2 and 3.")
		return
	}
	// Report once per lock and rule. Never expose package names or URLs.
	var insecure, missing bool
	for _, pkg := range lock.Packages {
		if s.cancelled() {
			return
		}
		url := strings.ToLower(strings.TrimSpace(pkg.Resolved))
		insecure = insecure || strings.HasPrefix(url, "http://")
		if (strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://")) && strings.TrimSpace(pkg.Integrity) == "" {
			missing = true
		}
	}
	if insecure {
		s.finding(repoFinding{Source: "local", Rule: "npm-insecure-transport", Severity: "high", File: name, Advice: "Use a trusted HTTPS package registry and regenerate the lockfile."})
	}
	if missing {
		s.finding(repoFinding{Source: "local", Rule: "npm-integrity-missing", Severity: "medium", File: name, Advice: "Review remote package archives without integrity hashes and regenerate the lockfile."})
	}
}

type sarifBudget struct {
	first         fs.FileInfo
	runs, results int
}

type sarifRun struct {
	Results     json.RawMessage
	Invocations []struct {
		ExecutionSuccessful *bool
		EndTimeUTC          string
	}
}

type sarifResult struct {
	RuleID, Level, Kind, BaselineState string
	Properties                         json.RawMessage
	Suppressions                       []struct{ Status string }
	Locations                          json.RawMessage
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct{ URI string }
		Region           struct{ StartLine int }
	}
}

// The enclosing json.Unmarshal validates syntax. Stream arrays so a large
// report of small records cannot allocate an unbounded slice of structs.
func repoArray[T any](raw []byte, each func(T) bool) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('[') {
		return false
	}
	for d.More() {
		var item T
		if d.Decode(&item) != nil || !each(item) {
			return false
		}
	}
	return true
}

func (s *repoInspection) sarif(name string, server bool, budget *sarifBudget) {
	label := "Source SARIF"
	if server {
		label = "Server SARIF"
	}
	if !validSARIFPath(name) {
		s.issue(label + " file path is invalid.")
		return
	}
	raw, info := s.read(name)
	if info == nil {
		s.issue(label + " report is missing or unreadable.")
		return
	}
	// Different relative names can identify the same file on disk.
	if budget.first != nil && os.SameFile(budget.first, info) {
		s.issue("Source and server SARIF reports must be different files.")
		return
	}
	budget.first = info
	var report struct {
		Version string
		Runs    json.RawMessage
	}
	if json.Unmarshal(raw, &report) != nil || report.Version != "2.1.0" {
		s.issue(label + " report is invalid or unsupported.")
		return
	}
	before := budget.runs
	now := time.Now().UTC()
	ok := repoArray(report.Runs, func(run sarifRun) bool {
		budget.runs++
		if budget.runs > 100 || s.cancelled() {
			return false
		}
		for _, inv := range run.Invocations {
			if inv.ExecutionSuccessful != nil && !*inv.ExecutionSuccessful {
				s.issue(label + " analysis did not finish successfully.")
			}
			// Copying an old inventory can give it a new file timestamp.
			if server && inv.EndTimeUTC != "" {
				ended, err := time.Parse(time.RFC3339Nano, inv.EndTimeUTC)
				if err != nil || now.Sub(ended) > 24*time.Hour || ended.After(now.Add(5*time.Minute)) {
					s.issue("Check the server SARIF analysis time. Refresh the deployed host inventory.")
				}
			}
		}
		return repoArray(run.Results, func(r sarifResult) bool {
			budget.results++
			if budget.results > repoEntries || s.cancelled() {
				return false
			}
			s.result(r, server)
			return true
		})
	})
	if !ok || budget.runs == before {
		s.issue(label + " report is incomplete or exceeds the combined limits.")
		return
	}
	at := info.ModTime().UTC()
	if server {
		s.ServerReportAt = &at
	} else {
		s.ReportAt = &at
	}
}

func (s *repoInspection) result(r sarifResult, server bool) {
	if r.RuleID == "" && r.Level == "" && r.Kind == "" && len(r.Locations) == 0 {
		s.issue("Some SARIF results were incomplete.")
		return
	}
	if r.BaselineState == "absent" {
		return
	}
	for _, suppression := range r.Suppressions {
		if suppression.Status != "rejected" {
			return
		}
	}
	var update *windowsUpdateCheck
	if server {
		update = s.windowsResult(&r)
	}
	if r.Kind == "pass" || r.Kind == "notApplicable" {
		return
	}
	if update != nil {
		r.RuleID = update.CVE
	}
	f := repoFinding{Source: "sarif", Severity: "medium", Rule: r.RuleID, Advice: "Review this finding in the local analysis report and verify the recommended change."}
	if server {
		f.Source = "server-sarif"
		f.Advice = "Review the server configuration report and verify the setting against the deployed service."
	}
	if !repoRule.MatchString(f.Rule) || !fs.ValidPath(f.Rule) {
		f.Rule = "sarif-result"
		s.issue("Some SARIF rule identifiers were omitted.")
	}
	switch r.Level {
	case "error":
		f.Severity = "high"
	case "warning", "":
	case "note", "none":
		f.Severity = "low"
	default:
		s.issue("Some SARIF severity levels were unrecognized.")
	}
	if update != nil {
		f.Advice = update.Advice
		if r.Kind == "" || r.Kind == "fail" {
			f.Severity = "high"
		}
	}
	if len(r.Locations) != 0 {
		d := json.NewDecoder(bytes.NewReader(r.Locations))
		var loc sarifLocation
		if token, err := d.Token(); err != nil || token != json.Delim('[') || d.More() && d.Decode(&loc) != nil {
			s.issue("Some SARIF locations were invalid.")
		} else {
			f.File = strings.TrimPrefix(loc.PhysicalLocation.ArtifactLocation.URI, "./")
			if f.File != "" {
				f.Line = max(0, loc.PhysicalLocation.Region.StartLine)
			}
		}
	}
	s.finding(f)
}

// Only literal fields of named Compose documents are inspected. Never
// expand variables, resolve includes, open env_file entries or run Compose.
var repoComposeName = regexp.MustCompile(`^(docker-)?compose(\.(staging|production|prod))?(\.(example|sample))?\.(json|yaml|yml)$`)

var composeDatabasePorts = map[string]int{"postgres": 5432, "mysql": 3306, "mariadb": 3306, "redis": 6379, "mongo": 27017}

func composeExample(name string) bool {
	stem := strings.TrimSuffix(name, path.Ext(name))
	if strings.HasSuffix(stem, ".example") || strings.HasSuffix(stem, ".sample") {
		return true
	}
	for part := range strings.SplitSeq(path.Dir(name), "/") {
		switch part {
		case "example", "examples", "sample", "samples", "fixture", "fixtures":
			return true
		}
	}
	return false
}

func (s *repoInspection) compose(name string) {
	var doc struct{ Services map[string]json.RawMessage }
	raw, info := s.read(name)
	if info == nil {
		s.issue("Some Compose files could not be read.")
		return
	}
	if path.Ext(name) != ".json" {
		var ok bool
		raw, ok = s.composeJSON(raw)
		if !ok {
			return
		}
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Services) == 0 || len(doc.Services) > 256 {
		s.issue("Some Compose files were invalid or outside the supported format.")
		return
	}
	// One finding per rule and file. Service labels and config values are private.
	example := composeExample(name)
	reported := make(map[string]bool)
	report := func(rule, level, advice string) {
		if reported[rule] {
			return
		}
		reported[rule] = true
		if example {
			level = "low"
			rule = "example-" + rule
			advice = "Example only. " + advice
		}
		s.finding(repoFinding{Source: "local", Rule: rule, Severity: level, File: name, Advice: advice})
	}
	for _, data := range doc.Services {
		if s.cancelled() {
			return
		}
		var service struct {
			Image              string
			Ports, Environment json.RawMessage
			Privileged         json.RawMessage `json:"privileged"`
			SecurityOpt        json.RawMessage `json:"security_opt"`
		}
		if len(data) == 0 || data[0] != '{' || json.Unmarshal(data, &service) != nil {
			s.issue("Some Compose services could not be inspected.")
			continue
		}
		switch string(service.Privileged) {
		case "true":
			report("compose-privileged", "high", "Remove privileged mode. Grant only the capabilities and device access the service requires.")
		case "", "false":
		default:
			s.issue("Some Compose privilege settings were unresolved or outside the supported format.")
		}
		if len(service.SecurityOpt) > 0 {
			unconfined, ok := s.composeSecurityOptions(service.SecurityOpt)
			if !ok {
				s.issue("Some Compose security options were unresolved or outside the supported format.")
			}
			if unconfined {
				report("compose-unconfined", "medium", "Restore the default AppArmor or seccomp profile or use a narrowly scoped profile for the service.")
			}
		}
		// Match the known image and its standard container port together. A
		// publication alone says nothing about an external firewall or live site.
		image, _, _ := strings.Cut(service.Image, "@")
		image, _, _ = strings.Cut(image, ":")
		image = strings.TrimPrefix(strings.TrimPrefix(image, "docker.io/"), "library/")
		if strings.Contains(image, "$") && len(service.Ports) > 0 {
			s.issue("Some image names for published ports were unresolved.")
		}
		dbPort := composeDatabasePorts[image]
		if dbPort != 0 && len(service.Ports) > 0 {
			count := 0
			if !repoArray(service.Ports, func(item json.RawMessage) bool {
				count++
				if count > 256 || s.cancelled() {
					return false
				}
				exposed, ok := composeBinding(item, dbPort)
				if !ok {
					s.issue("Some database port bindings could not be evaluated.")
				}
				if exposed {
					report("db-public-binding", "high", "Review database port publication. Prefer an internal network or an explicit loopback binding.")
				}
				return true
			}) {
				s.issue("Some database port lists were invalid or too large.")
			}
		}
		env, ok := composeFlags(service.Environment)
		if !ok {
			s.issue("Some Compose policy settings were unresolved or outside the supported format.")
		}
		if image == "postgres" && env["POSTGRES_HOST_AUTH_METHOD"] == "trust" || env["DB_AUTH"] == "false" {
			report("db-auth-disabled", "high", "Review the database authentication setting. Require authentication and verify access controls on the deployed database.")
		}
		if env["PGSSLMODE"] == "disable" || env["DB_TLS"] == "false" {
			report("db-tls-disabled", "medium", "Review the database transport setting. Require TLS with server identity verification for network connections.")
		}
		staging := strings.Contains(path.Base(name), ".staging.") || env["APP_ENV"] == "staging" || env["NODE_ENV"] == "staging" || env["ENVIRONMENT"] == "staging"
		if staging && (env["PUBLIC"] == "true" || env["PUBLIC_ACCESS"] == "true") {
			if env["DEBUG"] == "true" || env["APP_DEBUG"] == "true" {
				report("staging-public-debug", "high", "Disable debug mode before allowing public staging access.")
			}
			if env["AUTH_ENABLED"] == "false" || env["REQUIRE_AUTH"] == "false" {
				report("staging-public-no-auth", "high", "Restrict staging access or require authentication before publishing.")
			}
		}
	}
}

// Inspect exact list entries only. Never open named profiles or interpolate
// variables. An unresolved entry cannot hide a separate literal finding.
func (s *repoInspection) composeSecurityOptions(raw json.RawMessage) (bool, bool) {
	var unconfined, unresolved bool
	count := 0
	ok := repoArray(raw, func(item json.RawMessage) bool {
		count++
		if count > 256 || s.cancelled() {
			return false
		}
		var option string
		if json.Unmarshal(item, &option) != nil || strings.TrimSpace(option) == "" || strings.Contains(option, "$") {
			unresolved = true
			return true
		}
		switch option {
		case "apparmor:unconfined", "apparmor=unconfined", "seccomp:unconfined", "seccomp=unconfined":
			unconfined = true
		}
		return true
	})
	return unconfined, ok && !unresolved
}

// Accept short string mappings and long objects with a literal target.
// The returned booleans mean a broad binding was declared and parsing succeeded.
func composeBinding(raw json.RawMessage, dbPort int) (bool, bool) {
	if len(raw) == 0 {
		return false, false
	}
	var host, target string
	switch raw[0] {
	case '{':
		var item struct {
			Target json.RawMessage
			HostIP string `json:"host_ip"`
		}
		if json.Unmarshal(raw, &item) != nil {
			return false, false
		}
		host, target = item.HostIP, strings.Trim(string(item.Target), `"`)
	case '"':
		var short string
		if json.Unmarshal(raw, &short) != nil {
			return false, false
		}
		ports, proto, _ := strings.Cut(short, "/")
		if proto != "" && proto != "tcp" && proto != "udp" {
			return false, false
		}
		target = ports
		if i := strings.LastIndex(ports, ":"); i >= 0 {
			published := ports[:i]
			target = ports[i+1:]
			if j := strings.LastIndex(published, ":"); j >= 0 {
				host, published = published[:j], published[j+1:]
			}
			if port, err := strconv.ParseUint(published, 10, 16); err != nil || port == 0 {
				return false, false
			}
		}
	default:
		target = string(raw)
	}
	port, err := strconv.ParseUint(target, 10, 16)
	if err != nil || port == 0 {
		return false, false
	}
	if int(port) != dbPort {
		return false, true
	}
	if host == "" {
		return true, true
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false, false
	}
	addr = addr.Unmap()
	return addr.IsUnspecified() || addr.IsGlobalUnicast() && !addr.IsPrivate(), true
}

// Keep a fixed set of application flags. Unknown names and values are never
// passed to the dashboard, used as paths or interpreted as commands.
func composeFlags(raw json.RawMessage) (map[string]string, bool) {
	flags := map[string]string{}
	if len(raw) == 0 {
		return flags, true
	}
	known := func(key string) bool {
		switch key {
		case "POSTGRES_HOST_AUTH_METHOD", "DB_AUTH", "PGSSLMODE", "DB_TLS", "APP_ENV", "NODE_ENV", "ENVIRONMENT", "PUBLIC", "PUBLIC_ACCESS", "DEBUG", "APP_DEBUG", "AUTH_ENABLED", "REQUIRE_AUTH":
			return true
		}
		return false
	}
	ok := true
	set := func(key, value string) {
		if !known(key) {
			return
		}
		if value == "" || strings.Contains(value, "$") {
			ok = false
		}
		flags[key] = strings.ToLower(strings.TrimSpace(value))
	}
	if raw[0] == '[' {
		count := 0
		valid := repoArray(raw, func(pair string) bool {
			count++
			if count > 1024 {
				return false
			}
			key, value, _ := strings.Cut(pair, "=")
			set(key, value)
			return true
		})
		return flags, ok && valid
	}
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || len(entries) > 1024 {
		return flags, false
	}
	for key, b := range entries {
		if !known(key) {
			continue
		}
		var v string
		if string(b) == "true" || string(b) == "false" {
			v = string(b)
		} else if json.Unmarshal(b, &v) != nil {
			ok = false
			continue
		}
		set(key, v)
	}
	return flags, ok
}
