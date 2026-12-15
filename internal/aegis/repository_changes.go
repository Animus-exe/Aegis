package aegis

// Findings are bounded by repoDisplay. Compare only complete, untruncated
// passes. A missing report cannot make an existing finding look resolved.
type findingBaseline map[repoFinding]int
type repositoryChanges struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	NewHigh int `json:"newHigh"`
}

func (previous *findingBaseline) compare(s *repositoryStatus) {
	if s.State != "complete" || len(s.Issues) > 0 || len(s.Findings) != s.Total || s.Total > repoDisplay {
		return
	}
	next := make(findingBaseline, s.Total)
	changes := repositoryChanges{}
	for i, f := range s.Findings {
		f.New = false
		next[f]++
		if (*previous)[f] > 0 {
			(*previous)[f]--
		} else if *previous != nil {
			s.Findings[i].New = true
			changes.Added++
			if f.Severity == "high" {
				changes.NewHigh++
			}
		}
	}
	if *previous != nil {
		for _, n := range *previous {
			changes.Removed += n
		}
		s.Changes = &changes
	}
	*previous = next
}

// Advice can break ties. A populated lower-severity group cannot displace
// a higher-severity source or server finding.
func (e repositoryEvidence) topSeverity(category string) bool {
	groups := map[string]repositoryCounts{"permissions": e.Permissions, "dependencies": e.Dependencies, "database": e.Database,
		"staging": e.Staging, "examples": e.Examples, "sarif": e.SARIF, "server": e.Server}
	chosen := groups[category]
	for _, g := range groups {
		if g.High > 0 && chosen.High == 0 || g.Medium > 0 && chosen.High+chosen.Medium == 0 {
			return false
		}
	}
	return chosen != (repositoryCounts{})
}
