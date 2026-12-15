package aegis

import (
	"net/http"
	"regexp"
	"strings"
)

// RFC 9110 §10.1.5 defines product-version as a nonempty HTTP token.
var productVersion = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// These are untrusted HTTP product identifiers. Count a signal once per
// request even when a header is repeated. Never retain raw headers.
func (g *guard) clientIndicator(h http.Header) string {
	p := g.config.ClientIndicators
	var assessment, enrich, norma bool
	for _, value := range h.Values("User-Agent") {
		product := strings.Trim(value, " \t")
		if end := strings.IndexAny(product, " \t"); end >= 0 {
			product = product[:end]
		}
		name, version, _ := strings.Cut(product, "/")
		switch {
		case strings.EqualFold(name, "artex-assessment") && productVersion.MatchString(version):
			assessment = true
		case strings.EqualFold(name, "artex-enrich") && productVersion.MatchString(version):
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
	match(assessment, p.ARTEXAssessment, "artex_assessment")
	match(enrich, p.ARTEXEnrich, "artex_enrich")
	match(norma, p.NormaWebFetch, "norma_webfetch")
	return decision
}
