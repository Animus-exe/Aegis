package main

import (
	"net/http"
	"strings"
)

// These are untrusted HTTP product identifiers. Count a signal once per
// request even when a header is repeated. Never retain raw headers.
func (g *guard) clientIndicator(h http.Header) string {
	p := g.config.ClientIndicators
	var enrich, norma bool
	for _, value := range h.Values("User-Agent") {
		product := strings.Trim(value, " \t")
		if end := strings.IndexAny(product, " \t"); end >= 0 {
			product = product[:end]
		}
		switch {
		case strings.EqualFold(product, "artex-enrich/1.0"):
			enrich = true
		case strings.EqualFold(product, "norma/0.4"):
			norma = true
		}
	}
	decision := ""
	match := func(found bool, action, signal string) {
		if !found || action == "off" {
			return
		}
		g.signal(signal)
		if action == "block" && g.config.Mode == "enforce" {
			decision = "block"
		} else if decision == "" {
			decision = "observe"
		}
	}
	match(enrich, p.ARTEXEnrich, "artex_enrich")
	match(norma, p.NormaWebFetch, "norma_webfetch")
	return decision
}
