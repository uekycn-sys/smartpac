package rewrite

import (
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
)

const MaxRewriteBytes = 16 * 1024 * 1024

var strippedRespHeaders = []string{
	"Content-Security-Policy",
	"Content-Security-Policy-Report-Only",
	"Strict-Transport-Security",
	"Cross-Origin-Opener-Policy",
	"Cross-Origin-Embedder-Policy",
	"Cross-Origin-Resource-Policy",
	"X-Frame-Options",
	"Set-Cookie",
}

func ApplyResponseHeaders(dst, src http.Header, upstream *url.URL, reg *domainmap.Registry, mirroredCookies []*http.Cookie, preserveEncoding bool, reqOrigin string) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	for _, h := range strippedRespHeaders {
		dst.Del(h)
	}
	if !preserveEncoding {
		dst.Del("Content-Length")
		dst.Del("Content-Encoding")
		dst.Set("Cache-Control", "no-store")
	}
	if loc := src.Get("Location"); loc != "" {
		dst.Set("Location", reg.RewriteURL(loc, upstream))
	}
	if acao := src.Get("Access-Control-Allow-Origin"); acao != "" {
		allowCreds := strings.EqualFold(src.Get("Access-Control-Allow-Credentials"), "true")
		if acao == "*" && !allowCreds {
			dst.Set("Access-Control-Allow-Origin", "*")
		} else if reqOrigin != "" && reg.IsLocalURL(reqOrigin) {
			dst.Set("Access-Control-Allow-Origin", reqOrigin)
			addVaryHeader(dst, "Origin")
		} else {
			dst.Set("Access-Control-Allow-Origin", reg.LocalBase())
		}
	}
	for _, c := range mirroredCookies {
		dst.Add("Set-Cookie", c.String())
	}
}

func CanDecodeEncoding(encoding string) bool {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	return enc == "" || enc == "identity" || enc == "gzip" || enc == "deflate"
}

func ReadBody(resp *http.Response, limit int64) ([]byte, bool, error) {
	var r io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, false, err
		}
		defer gz.Close()
		r = gz
	case "deflate":
		zr, err := zlib.NewReader(resp.Body)
		if err != nil {
			return nil, false, err
		}
		defer zr.Close()
		r = zr
	}
	lr := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

func addVaryHeader(h http.Header, token string) {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

func IsTextRewritable(contentType string) (isHTML, isCSS, isJS, isJSON bool) {
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "text/html"):
		return true, false, false, false
	case strings.Contains(ct, "text/css"):
		return false, true, false, false
	case strings.Contains(ct, "javascript"):
		return false, false, true, false
	case strings.Contains(ct, "application/json"):
		return false, false, false, true
	default:
		return false, false, false, false
	}
}