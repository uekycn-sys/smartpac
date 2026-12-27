package rewrite

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
)

var (
	reCSSURL    = regexp.MustCompile(`(?i)url\(\s*(['"]?)([^'")]+)(['"]?)\s*\)`)
	reCSSImport = regexp.MustCompile(`(?i)@import\s+(['"])([^'"]+)(['"])`)
	reJSQuoted  = regexp.MustCompile(`(['"` + "`" + `])(https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[^'"` + "`" + `\\\s]*)?)(['"` + "`" + `])`)
)

// Non-network namespace/spec hosts commonly embedded in JS bundles.
var ignoredJSHosts = map[string]struct{}{
	"www.w3.org":          {},
	"w3.org":              {},
	"schema.org":          {},
	"www.schema.org":      {},
	"xmlns.com":           {},
	"purl.org":            {},
	"creativecommons.org": {},
	"localhost":           {},
	"127.0.0.1":           {},
	"::1":                 {},
}

func RewriteCSS(css string, current *url.URL, reg *domainmap.Registry) string {
	css = reCSSURL.ReplaceAllStringFunc(css, func(m string) string {
		sub := reCSSURL.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		rewritten := reg.RewriteURL(sub[2], current)
		return "url(" + sub[1] + rewritten + sub[3] + ")"
	})
	css = reCSSImport.ReplaceAllStringFunc(css, func(m string) string {
		sub := reCSSImport.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		rewritten := reg.RewriteURL(sub[2], current)
		return "@import " + sub[1] + rewritten + sub[3]
	})
	return css
}

func RewriteJS(js string, current *url.URL, reg *domainmap.Registry) string {
	primaryOrigin := ""
	if p := reg.Primary(); p != nil {
		primaryOrigin = strings.ToLower(p.Scheme + "://" + p.Host)
	}
	known := reg.Snapshot()
	rewritten := reJSQuoted.ReplaceAllStringFunc(js, func(m string) string {
		sub := reJSQuoted.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		raw := sub[2]
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return m
		}
		if _, skip := ignoredJSHosts[strings.ToLower(u.Hostname())]; skip {
			return m
		}
		// Avoid rewriting bare origin strings (commonly used in postMessage or origin checks).
		if u.Path == "" && u.RawQuery == "" && u.Fragment == "" {
			return m
		}
		origin := strings.ToLower(u.Scheme + "://" + u.Host)
		_, isKnown := known[origin]
		if (primaryOrigin != "" && origin == primaryOrigin) || isKnown {
			return sub[1] + reg.RewriteURL(raw, current) + sub[3]
		}
		return m
	})
	return RewriteJSLocation(rewritten)
}