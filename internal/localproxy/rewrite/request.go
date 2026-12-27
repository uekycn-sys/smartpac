package rewrite

import (
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
)

var proxyRevealHeaders = []string{
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Real-IP",
	"True-Client-IP",
	"CF-Connecting-IP",
	"X-Client-IP",
	"Client-IP",
	"X-Originating-IP",
	"X-Cluster-Client-IP",
	"Proxy-Connection",
	"Via",
	"Forwarded",
}

func PrepareUpstreamRequest(in *http.Request, upstream *url.URL, reg *domainmap.Registry) (*http.Request, error) {
	target := *upstream
	rewriteQueryLocalURLs(&target, reg)

	out, err := http.NewRequestWithContext(in.Context(), in.Method, target.String(), in.Body)
	if err != nil {
		return nil, err
	}

	out.Header = in.Header.Clone()
	out.ContentLength = in.ContentLength
	out.Host = upstream.Host
	out.Header.Set("Host", upstream.Host)

	for _, h := range proxyRevealHeaders {
		out.Header.Del(h)
	}
	// Avoid stale 304 responses reusing HTML/JS rewritten by an earlier proxy state.
	out.Header.Del("If-None-Match")
	out.Header.Del("If-Modified-Since")

	// Restrict Accept-Encoding to codecs ReadBody/CanDecodeEncoding can decode
	// so upstream br/zstd responses do not bypass HTML/CSS/JS rewriting and hook.js injection.
	if ae := in.Header.Get("Accept-Encoding"); ae != "" {
		out.Header.Set("Accept-Encoding", "gzip, deflate")
	}

	var refererUpstream *url.URL
	if ref := in.Header.Get("Referer"); ref != "" {
		if resolved, ok := reg.ResolveLocalURL(ref); ok {
			refererUpstream = resolved
			out.Header.Set("Referer", resolved.String())
		} else if reg.IsLocalURL(ref) {
			out.Header.Del("Referer")
		}
	}

	var originUpstream *url.URL
	if orig := in.Header.Get("Origin"); orig != "" {
		if resolved, ok := reg.ResolveLocalURL(orig); ok {
			originUpstream = &url.URL{Scheme: resolved.Scheme, Host: resolved.Host}
		} else if refererUpstream != nil {
			originUpstream = &url.URL{Scheme: refererUpstream.Scheme, Host: refererUpstream.Host}
		} else {
			originUpstream = &url.URL{Scheme: upstream.Scheme, Host: upstream.Host}
		}
		out.Header.Set("Origin", originUpstream.Scheme+"://"+originUpstream.Host)
	}

	// Recompute Sec-Fetch-Site so third-party origins mapped to localhost do not
	// contradict Referer/Origin headers with "same-origin".
	if sfs := in.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "none" {
		src := refererUpstream
		if src == nil {
			src = originUpstream
		}
		if src != nil {
			out.Header.Set("Sec-Fetch-Site", computeFetchSite(src, upstream))
		}
	}

	return out, nil
}

func rewriteQueryLocalURLs(u *url.URL, reg *domainmap.Registry) {
	if u.RawQuery == "" {
		return
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return
	}
	changed := false
	for k, vals := range q {
		for i, v := range vals {
			if reg.IsLocalURL(v) {
				if resolved, ok := reg.ResolveLocalURL(v); ok {
					vals[i] = resolved.String()
					changed = true
				}
			}
		}
		q[k] = vals
	}
	if changed {
		u.RawQuery = q.Encode()
	}
}

func isLocalURL(raw, localBase string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme+"://"+u.Host, localBase)
}

func computeFetchSite(src, dst *url.URL) string {
	if strings.EqualFold(src.Scheme, dst.Scheme) && strings.EqualFold(src.Host, dst.Host) {
		return "same-origin"
	}
	srcETLD, err1 := publicsuffix.EffectiveTLDPlusOne(src.Hostname())
	dstETLD, err2 := publicsuffix.EffectiveTLDPlusOne(dst.Hostname())
	if err1 == nil && err2 == nil && strings.EqualFold(srcETLD, dstETLD) && strings.EqualFold(src.Scheme, dst.Scheme) {
		return "same-site"
	}
	return "cross-site"
}