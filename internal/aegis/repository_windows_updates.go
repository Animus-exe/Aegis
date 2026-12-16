package aegis

import (
	"encoding/json"
	"strings"
)

// Release dates are separate for Windows and .NET. A reported pass for one
// component never authorizes deriving a pass for another component or host.
type windowsUpdateCheck struct {
	CVE       string `json:"cve"`
	Component string `json:"component"`
	Status    string `json:"status"`
	Advice    string `json:"advice"`
	Hint      string `json:"hint,omitempty"`
}

func windowsUpdateChecks() []windowsUpdateCheck {
	return []windowsUpdateCheck{
		{CVE: "CVE-2026-142748", Component: "NemesIIS · classic ASP.NET", Status: "unknown",
			Advice: "Verify the December 8, 2026 .NET Framework security update or a superseding fix and a full server restart. The Windows update alone does not cover this CVE."},
		{CVE: "CVE-2026-145705", Component: "IIS2Bleed · HTTP.sys", Status: "unknown",
			Advice: "Verify the December 8, 2026 Windows cumulative update or a superseding update. Investigate possible exposure of sensitive data if compromise is suspected."},
		{CVE: "CVE-2026-105519", Component: "IIS access restrictions", Status: "unknown",
			Advice: "Prioritize the December 10, 2026 out-of-band Windows update or a superseding fix. Verify restart completion per Microsoft guidance. The December 8 Windows update alone is insufficient."},
	}
}

// Only filenames are considered. Never read web.config, keys or application
// code, and never assume that a source file identifies the deployed runtime.
func (s *repoInspection) windowsFileHint(base string) {
	lower := strings.ToLower(base)
	switch {
	case lower == "web.config":
		s.WindowsUpdates[2].Hint = "A web.config file suggests IIS. Confirm the deployed host."
	case lower == "global.asax", strings.HasSuffix(lower, ".aspx"), strings.HasSuffix(lower, ".asmx"), strings.HasSuffix(lower, ".ashx"):
		s.WindowsUpdates[0].Hint = "Classic ASP.NET files found. Confirm the deployed runtime."
	}
}

// Only structured server results can describe the host. Findings take
// precedence over affirmative results when several runs cover the same CVE.
func (s *repoInspection) windowsResult(r *sarifResult) *windowsUpdateCheck {
	var props struct {
		CVE             string `json:"cve"`
		RestartRequired bool   `json:"restartRequired"`
	}
	invalid := len(r.Properties) > 0 && json.Unmarshal(r.Properties, &props) != nil
	var match *windowsUpdateCheck
	for i := range s.WindowsUpdates {
		c := &s.WindowsUpdates[i]
		if strings.EqualFold(r.RuleID, c.CVE) {
			match = c
			if props.CVE != "" && !strings.EqualFold(props.CVE, c.CVE) {
				invalid = true
			}
			break
		}
		if strings.EqualFold(props.CVE, c.CVE) {
			match = c
		}
	}
	if match == nil {
		return nil
	}
	if invalid {
		s.issue("Conflicting or invalid Windows update metadata. Review the server report.")
	}
	if props.RestartRequired {
		r.Kind = "fail"
	}
	c := match
	switch {
	case r.Kind == "fail" || r.Kind == "":
		if props.RestartRequired {
			if c.Status != "reported" {
				c.Status = "restart_required"
			}
		} else {
			c.Status = "reported"
		}
	case c.Status == "reported" || c.Status == "restart_required":
		// Preserve an open finding regardless of the order of reports.
	case r.Kind == "pass" && (c.Status == "unknown" || c.Status == "pass_reported"):
		c.Status = "pass_reported"
	case r.Kind == "notApplicable" && (c.Status == "unknown" || c.Status == "not_applicable_reported"):
		c.Status = "not_applicable_reported"
	default:
		c.Status = "review"
	}
	return c
}

func (s *repositoryStatus) finishWindowsChecks() {
	complete := s.State == "complete" && s.ServerReportAt != nil
	var relevant, unresolved bool
	for i := range s.WindowsUpdates {
		c := &s.WindowsUpdates[i]
		if !complete {
			switch c.Status {
			case "pass_reported", "not_applicable_reported":
				c.Status = "unknown"
			case "reported", "restart_required":
				c.Status = "review"
			}
		}
		relevant = relevant || c.Hint != "" || (c.Status != "unknown" && c.Status != "not_applicable_reported")
		unresolved = unresolved || c.Status == "unknown" || c.Status == "review"
	}
	// A complete checkout inspection can still lack host patch evidence.
	// Keep the source baseline usable without implying full host coverage.
	s.WindowsUnverified = relevant && unresolved
}
