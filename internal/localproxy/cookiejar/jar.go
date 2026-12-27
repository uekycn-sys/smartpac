package cookiejar

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

type cookieMeta struct {
	domain string
	path   string
	name   string
}

type Manager struct {
	mu      sync.RWMutex
	jar     *cookiejar.Jar
	tracked map[string]map[cookieMeta]struct{}
}

func New() (*Manager, error) {
	j, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, err
	}
	return &Manager{
		jar:     j,
		tracked: make(map[string]map[cookieMeta]struct{}),
	}, nil
}

func (m *Manager) Reset() error {
	j, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.jar = j
	m.tracked = make(map[string]map[cookieMeta]struct{})
	m.mu.Unlock()
	return nil
}

// ResetOrigin clears cookies tracked for the given upstream origin without affecting other origins.
func (m *Manager) ResetOrigin(upstream *url.URL) error {
	if upstream == nil || upstream.Host == "" {
		return fmt.Errorf("invalid upstream origin")
	}
	originKey := normalizeOriginKey(upstream)
	originURL := normalizeOriginURL(upstream, "/")
	expiredAt := time.Unix(1, 0)

	m.mu.Lock()
	defer m.mu.Unlock()

	if metas, ok := m.tracked[originKey]; ok {
		for meta := range metas {
			p := meta.path
			if p == "" {
				p = "/"
			}
			target := normalizeOriginURL(upstream, p)
			m.jar.SetCookies(target, []*http.Cookie{{
				Name:    meta.name,
				Value:   "",
				Domain:  meta.domain,
				Path:    p,
				MaxAge:  -1,
				Expires: expiredAt,
			}})
		}
		delete(m.tracked, originKey)
	}

	defPath := defaultCookiePath(upstream.Path)
	for _, c := range m.jar.Cookies(originURL) {
		m.jar.SetCookies(originURL, []*http.Cookie{{
			Name:    c.Name,
			Value:   "",
			Path:    "/",
			MaxAge:  -1,
			Expires: expiredAt,
		}})
		if defPath != "/" {
			target := normalizeOriginURL(upstream, defPath)
			m.jar.SetCookies(target, []*http.Cookie{{
				Name:    c.Name,
				Value:   "",
				Path:    defPath,
				MaxAge:  -1,
				Expires: expiredAt,
			}})
		}
	}
	return nil
}

// Import parses a raw Cookie header string (stripping optional "Cookie:" prefix and newlines)
// into the server-side jar for upstream, returning only imported cookie names (never values).
func (m *Manager) Import(upstream *url.URL, raw string) ([]string, error) {
	if upstream == nil || upstream.Host == "" {
		return nil, fmt.Errorf("invalid upstream origin")
	}
	normRaw := strings.ReplaceAll(raw, "\r\n", "\n")
	normRaw = strings.ReplaceAll(normRaw, "\r", "\n")

	lines := strings.Split(normRaw, "\n")
	indexByName := make(map[string]int)
	cookies := make([]*http.Cookie, 0)
	names := make([]string, 0)

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if len(trimmed) >= len("cookie:") && strings.EqualFold(trimmed[:len("cookie:")], "cookie:") {
			trimmed = strings.TrimSpace(trimmed[len("cookie:"):])
		}
		if trimmed == "" {
			continue
		}
		for _, part := range strings.Split(trimmed, ";") {
			seg := strings.TrimSpace(part)
			if seg == "" {
				continue
			}
			name, value, ok := strings.Cut(seg, "=")
			if !ok {
				return nil, fmt.Errorf("invalid cookie entry: missing '=' separator")
			}
			name = strings.TrimSpace(name)
			value = strings.TrimSpace(value)
			if !isValidCookieName(name) {
				return nil, fmt.Errorf("invalid cookie name")
			}
			if idx, exists := indexByName[name]; exists {
				cookies[idx].Value = value
			} else {
				indexByName[name] = len(cookies)
				cookies = append(cookies, &http.Cookie{
					Name:  name,
					Value: value,
					Path:  "/",
				})
				names = append(names, name)
			}
		}
	}

	if len(cookies) == 0 {
		return nil, fmt.Errorf("no valid cookies provided")
	}
	sort.Strings(names)

	originKey := normalizeOriginKey(upstream)
	originURL := normalizeOriginURL(upstream, "/")
	m.mu.Lock()
	m.jar.SetCookies(originURL, cookies)
	for _, c := range cookies {
		m.trackCookieLocked(originKey, cookieMeta{
			domain: "",
			path:   "/",
			name:   c.Name,
		})
	}
	m.mu.Unlock()
	return names, nil
}

func (m *Manager) Inject(req *http.Request, upstream *url.URL) {
	clientCookies := req.Cookies()

	m.mu.RLock()
	cookies := m.jar.Cookies(upstream)
	m.mu.RUnlock()

	req.Header.Del("Cookie")
	if len(cookies) == 0 && len(clientCookies) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(cookies))
	parts := make([]string, 0, len(cookies)+len(clientCookies))
	for _, c := range cookies {
		seen[c.Name] = struct{}{}
		parts = append(parts, c.Name+"="+c.Value)
	}
	// Preserve browser-side JS-written cookies (e.g. captcha signatures) not in the server jar.
	for _, c := range clientCookies {
		if _, exists := seen[c.Name]; exists {
			continue
		}
		seen[c.Name] = struct{}{}
		parts = append(parts, c.Name+"="+c.Value)
	}
	req.Header.Set("Cookie", strings.Join(parts, "; "))
}

// CookieNames returns the names of cookies stored for the given upstream origin
// without exposing any cookie values.
func (m *Manager) CookieNames(upstream *url.URL) []string {
	if upstream == nil || upstream.Host == "" {
		return nil
	}
	m.mu.RLock()
	cookies := m.jar.Cookies(upstream)
	m.mu.RUnlock()
	if len(cookies) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(cookies))
	names := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if _, ok := seen[c.Name]; ok {
			continue
		}
		seen[c.Name] = struct{}{}
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return names
}

// Capture saves all Set-Cookie headers into the real-origin jar and returns
// non-HttpOnly cookies stripped of Secure/Domain for optional JS mirroring.
func (m *Manager) Capture(resp *http.Response, upstream *url.URL) []*http.Cookie {
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		return nil
	}
	originKey := normalizeOriginKey(upstream)
	m.mu.Lock()
	m.jar.SetCookies(upstream, cookies)
	for _, c := range cookies {
		p := c.Path
		if p == "" {
			p = defaultCookiePath(upstream.Path)
		}
		m.trackCookieLocked(originKey, cookieMeta{
			domain: c.Domain,
			path:   p,
			name:   c.Name,
		})
	}
	m.mu.Unlock()

	var mirrored []*http.Cookie
	for _, c := range cookies {
		if c.HttpOnly {
			continue
		}
		mirrored = append(mirrored, &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Path:     "/",
			SameSite: http.SameSiteLaxMode,
			MaxAge:   c.MaxAge,
			Expires:  c.Expires,
		})
	}
	return mirrored
}

func (m *Manager) trackCookieLocked(originKey string, meta cookieMeta) {
	if m.tracked == nil {
		m.tracked = make(map[string]map[cookieMeta]struct{})
	}
	if m.tracked[originKey] == nil {
		m.tracked[originKey] = make(map[cookieMeta]struct{})
	}
	m.tracked[originKey][meta] = struct{}{}
}

func normalizeOriginKey(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func normalizeOriginURL(u *url.URL, path string) *url.URL {
	if path == "" {
		path = "/"
	}
	return &url.URL{
		Scheme: strings.ToLower(u.Scheme),
		Host:   strings.ToLower(u.Host),
		Path:   path,
	}
}

func defaultCookiePath(reqPath string) string {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
		return "/"
	}
	if i := strings.LastIndex(reqPath, "/"); i > 0 {
		return reqPath[:i]
	}
	return "/"
}

func isValidCookieName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
		switch b {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}