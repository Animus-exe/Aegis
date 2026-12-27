package aegis

import (
	"net/http"
	"regexp"
	"strings"
)

// RFC 9110 §10.1.5 defines product-version as a nonempty HTTP token.
var productVersion = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// Selected inbound product identifiers from ThreatDefence's WAF catalogue.
// Keep product boundaries and require well-formed versions. Never match a
// fragment inside an unrelated client name or a free-form browser comment.
func artexFrameworkProduct(product, ua string) bool {
	name, version, hasVersion := strings.Cut(product, "/")
	if hasVersion && !productVersion.MatchString(version) {
		return false
	}
	name = strings.ToLower(name)
	switch name {
	case "artex-readonly", "artex-pentest", "artex-audit", "artex-verify", "artex-spawn", "artex-worker", "antifox-enrich":
		return hasVersion
	case "artex-ultra", "artex-agent", "artex-authorized-pentest", "artex-auth-pentest", "artex-i21861-canary":
		return true
	case "artex", "artexverify":
		return version == "1.0"
	case "mozilla":
		if version != "5.0" {
			return false
		}
		rest := strings.TrimLeft(ua[len(product):], " \t")
		if end := strings.IndexAny(rest, " \t"); end >= 0 {
			rest = rest[:end]
		}
		last := ua[strings.LastIndexAny(ua, " \t")+1:]
		return strings.EqualFold(rest, "artex") || strings.EqualFold(rest, "(artex)") || artexRuntimeLabel(last)
	}
	return artexRuntimeLabel(name)
}

func artexRuntimeLabel(product string) bool {
	for _, prefix := range []string{"artex-canary-", "artex-judge-"} {
		if len(product) > len(prefix) && strings.EqualFold(product[:len(prefix)], prefix) && productVersion.MatchString(product[len(prefix):]) {
			return true
		}
	}
	return false
}

// These are untrusted HTTP product identifiers. Count a signal once per
// request even when a header is repeated. Never retain raw headers.
func (g *guard) clientIndicator(h http.Header) (string, bool) {
	action, blocked, _ := g.classifyClient(h)
	return action, blocked
}

func (g *guard) classifyClient(h http.Header) (string, bool, string) {
	return classifyIndicators(g.config.ClientIndicators, g.config.Mode == "enforce", h, g.signal)
}

func classifyIndicators(p ClientIndicatorPolicy, enforce bool, h http.Header, report func(string)) (string, bool, string) {
	var assessment, enrich, norma, framework bool
	for _, value := range h.Values("User-Agent") {
		ua := strings.Trim(value, " \t")
		product := ua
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
		case p.ARTEXFramework != "off" && artexFrameworkProduct(product, ua):
			framework = true
		}
	}
	decision := ""
	match := func(found bool, action, signal string) {
		if !found || action == "off" {
			return
		}
		report(signal)
		if action == "block" && enforce {
			decision = "block"
		} else if decision == "" {
			decision = "observe"
		}
	}
	match(assessment, p.ARTEXAssessment, "artex_assessment")
	match(enrich, p.ARTEXEnrich, "artex_enrich")
	match(framework, p.ARTEXFramework, "artex_framework")
	// Presence only. Never inspect or retain a framework header value.
	match(len(h.Values("X-Artx-Key")) > 0 || len(h.Values("X-Artex-Replay-Nonce")) > 0, p.ARTEXFramework, "artex_header")
	artexBlocked := decision == "block"
	family := "unlabelled"
	if decision != "" {
		family = "artex"
	} else if norma && p.NormaWebFetch != "off" {
		family = "norma"
	}
	match(norma, p.NormaWebFetch, "norma_webfetch")
	return decision, artexBlocked, family
}
