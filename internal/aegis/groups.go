package aegis

import (
	"errors"
	"fmt"
)

// BudgetGroup pools limits across public routes. The cost of a request is
// determined by the matched route, even when several routes share a group.
type BudgetGroup struct {
	ID            string           `json:"id"`
	ClientRate    *Rate            `json:"clientRate,omitempty"`
	AggregateRate *Rate            `json:"aggregateRate,omitempty"`
	MaxConcurrent int              `json:"maxConcurrent,omitempty"`
	Violations    *ViolationPolicy `json:"violations,omitempty"`
}

func (g *BudgetGroup) UnmarshalJSON(data []byte) error {
	*g = BudgetGroup{}
	fields, err := decodeObject(data, g)
	if err != nil {
		return err
	}
	if !validID(g.ID) {
		return errors.New("invalid budget group id")
	}
	if g.ClientRate == nil && g.AggregateRate == nil {
		return errors.New("budget group requires clientRate or aggregateRate")
	}
	if fields["maxConcurrent"] && (g.MaxConcurrent < 1 || g.MaxConcurrent > 1024) {
		return errors.New("budget group maxConcurrent must be 1 to 1024")
	}
	return nil
}

func (c *Config) validateGroups() error {
	if len(c.BudgetGroups) > 32 {
		return errors.New("at most 32 budget groups allowed")
	}
	groups := make(map[string]BudgetGroup, len(c.BudgetGroups))
	for _, g := range c.BudgetGroups {
		if _, exists := groups[g.ID]; exists {
			return errors.New("budget groups need unique ids")
		}
		groups[g.ID] = g
	}
	used := make(map[string]bool)
	for _, r := range c.Routes {
		if r.BudgetGroup == "" {
			continue
		}
		if r.Access != "public" {
			return errors.New("budgetGroup requires a public route")
		}
		g, ok := groups[r.BudgetGroup]
		if !ok {
			return fmt.Errorf("route %s: budgetGroup must reference a configured group", r.ID)
		}
		for _, rate := range []*Rate{g.ClientRate, g.AggregateRate} {
			if rate != nil && float64(r.Cost) > rate.Capacity {
				return fmt.Errorf("route %s: cost must fit every capacity in group %s", r.ID, g.ID)
			}
		}
		used[g.ID] = true
	}
	for _, g := range c.BudgetGroups {
		if !used[g.ID] {
			return fmt.Errorf("budget group %s has no routes", g.ID)
		}
	}
	return nil
}
