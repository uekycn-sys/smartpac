package domainmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	ExtPrefix    = "/__ext/"
	WSPrefix     = "/__ws/"
	SourceManual = "manual"
	SourceAuto   = "auto"
)

var (
	_, cgnatCIDR, _       = net.ParseCIDR("100.64.0.0/10")
	_, thisNetworkCIDR, _ = net.ParseCIDR("0.0.0.0/8")
)

type SiteEntry struct {
	ID          string `json:"id"`
	Origin      string `json:"origin"`
	LocalOrigin string `json:"localOrigin"`
	Source      string `json:"source,omitempty"`
}

type persistedSite struct {
	Origin string `json:"origin"`
	Source string `json:"source,omitempty"`
}

type Registry struct {
	mu            sync.RWMutex
	primary       *url.URL
	localBase     string
	localScheme   string
	localHostname string
	localPort     string
	localHost     string
	persistPath   string
	byOrigin      map[string]string
	byID          map[string]*url.URL
	bySource      map[string]string
}

func parseLocalBase(localBase string) (cleanBase, scheme, hostname, port, host string) {
	cleanBase = strings.TrimRight(strings.TrimSpace(localBase), "/")
	scheme = "http"
	hostname = "localhost"
	port = ""
	host = "localhost"
	lu, err := url.Parse(cleanBase)
	if err == nil && lu.Host != "" {
		if lu.Scheme != "" {
			scheme = strings.ToLower(lu.Scheme)
		}
		hostname = strings.ToLower(lu.Hostname())
		port = lu.Port()
		host = strings.ToLower(lu.Host)
	}
	return
}

func New(primary *url.URL, localBase string) *Registry {
	cleanBase, scheme, hostname, port, host := parseLocalBase(localBase)
	return &Registry{
		primary:       normalizeOriginURL(primary),
		localBase:     cleanBase,
		localScheme:   scheme,
		localHostname: hostname,
		localPort:     port,
		localHost:     host,
		byOrigin:      make(map[string]string),
		byID:          make(map[string]*url.URL),
		bySource:      make(map[string]string),
	}
}

func (r *Registry) SetLocalBase(localBase string) {
	cleanBase, scheme, hostname, port, host := parseLocalBase(localBase)
	r.mu.Lock()
	r.localBase = cleanBase
	r.localScheme = scheme
	r.localHostname = hostname
	r.localPort = port
	r.localHost = host
	r.mu.Unlock()
}

func (r *Registry) Primary() *url.URL {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.primary == nil {
		return nil
	}
	cp := *r.primary
	return &cp
}

func (r *Registry) LocalBase() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.localBase
}

func (r *Registry) LocalOriginForID(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.localOriginForIDLocked(id)
}

func (r *Registry) localOriginForIDLocked(id string) string {
	if id == "" {
		return r.localBase
	}
	return r.localScheme + "://" + id + "." + r.localHost
}

func (r *Registry) MatchLocalHost(host string) (id string, isLocal bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", false
	}
	u, err := url.Parse("http://" + h)
	if err != nil {
		return "", false
	}
	hn := strings.ToLower(u.Hostname())
	port := u.Port()

	r.mu.RLock()
	localPort := r.localPort
	localHostname := r.localHostname
	r.mu.RUnlock()

	if localPort != "" && port != "" && port != localPort {
		return "", false
	}
	if hn == localHostname {
		return "", true
	}
	suffix := "." + localHostname
	if strings.HasSuffix(hn, suffix) {
		sub := strings.TrimSuffix(hn, suffix)
		if sub != "" && !strings.Contains(sub, ".") {
			return sub, true
		}
	}
	return "", false
}

func (r *Registry) IsLocalURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	_, ok := r.MatchLocalHost(u.Host)
	return ok
}

func ValidateTargetOrigin(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("origin is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid origin URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("only http:// and https:// origins are allowed")
	}
	if u.User != nil {
		return nil, fmt.Errorf("origin must not contain user credentials")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("origin must include a valid host")
	}
	if portStr := u.Port(); portStr != "" {
		portNum, perr := strconv.Atoi(portStr)
		if perr != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("origin port is invalid")
		}
	}
	if isBlockedTargetHost(u.Hostname()) {
		return nil, fmt.Errorf("loopback and private/internal addresses are not allowed")
	}
	return normalizeOriginURL(u), nil
}

func normalizeSource(source string) string {
	if strings.EqualFold(strings.TrimSpace(source), SourceManual) {
		return SourceManual
	}
	return SourceAuto
}

func (r *Registry) Register(u *url.URL) string {
	id, _, _, err := r.RegisterOriginWithSource(u, SourceAuto)
	if err != nil || id == "" {
		return ""
	}
	return ExtPrefix + id
}

func (r *Registry) RegisterOrigin(u *url.URL) (string, string, *url.URL, error) {
	return r.RegisterOriginWithSource(u, SourceManual)
}

func (r *Registry) RegisterOriginWithSource(u *url.URL, source string) (string, string, *url.URL, error) {
	if u == nil {
		return "", "", nil, fmt.Errorf("origin is required")
	}
	norm, err := ValidateTargetOrigin(u.String())
	if err != nil {
		return "", "", nil, err
	}
	src := normalizeSource(source)
	originKey := norm.Scheme + "://" + norm.Host

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.primary != nil && sameOrigin(norm, r.primary) {
		return "", r.localBase, norm, nil
	}
	if id, ok := r.byOrigin[originKey]; ok {
		if src == SourceManual && r.bySource[id] != SourceManual {
			prevSrc, hadSrc := r.bySource[id]
			r.bySource[id] = SourceManual
			if err := r.saveLocked(); err != nil {
				if hadSrc {
					r.bySource[id] = prevSrc
				} else {
					delete(r.bySource, id)
				}
				return "", "", nil, err
			}
		}
		return id, r.localOriginForIDLocked(id), norm, nil
	}

	sum := sha256.Sum256([]byte(originKey))
	baseID := hex.EncodeToString(sum[:])[:8]
	id := baseID
	for i := 1; ; i++ {
		existing, exists := r.byID[id]
		if !exists {
			break
		}
		if sameOrigin(existing, norm) {
			r.byOrigin[originKey] = id
			if src == SourceManual && r.bySource[id] != SourceManual {
				r.bySource[id] = SourceManual
			}
			return id, r.localOriginForIDLocked(id), norm, nil
		}
		id = fmt.Sprintf("%s-%d", baseID, i)
	}

	r.byOrigin[originKey] = id
	r.byID[id] = norm
	r.bySource[id] = src
	if err := r.saveLocked(); err != nil {
		delete(r.byOrigin, originKey)
		delete(r.byID, id)
		delete(r.bySource, id)
		return "", "", nil, err
	}
	return id, r.localOriginForIDLocked(id), norm, nil
}

func (r *Registry) SourceOfID(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if src, ok := r.bySource[id]; ok && src != "" {
		return src
	}
	return SourceManual
}

func (r *Registry) RemoveID(id string) (*url.URL, bool, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, false, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	existing, ok := r.byID[cleanID]
	if !ok {
		return nil, false, nil
	}
	originKey := existing.Scheme + "://" + existing.Host
	prevID, hadOrigin := r.byOrigin[originKey]
	prevSrc, hadSrc := r.bySource[cleanID]

	delete(r.byID, cleanID)
	delete(r.byOrigin, originKey)
	delete(r.bySource, cleanID)
	if err := r.saveLocked(); err != nil {
		r.byID[cleanID] = existing
		if hadOrigin {
			r.byOrigin[originKey] = prevID
		}
		if hadSrc {
			r.bySource[cleanID] = prevSrc
		}
		return nil, false, err
	}
	cp := *existing
	return &cp, true, nil
}

func (r *Registry) RemoveIDs(ids []string) ([]*url.URL, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	type backupEntry struct {
		id        string
		url       *url.URL
		originKey string
		prevID    string
		hadOrigin bool
		prevSrc   string
		hadSrc    bool
	}
	seen := make(map[string]struct{}, len(ids))
	backups := make([]backupEntry, 0, len(ids))
	removed := make([]*url.URL, 0, len(ids))

	for _, rawID := range ids {
		cleanID := strings.TrimSpace(rawID)
		if cleanID == "" {
			continue
		}
		if _, dup := seen[cleanID]; dup {
			continue
		}
		seen[cleanID] = struct{}{}
		existing, ok := r.byID[cleanID]
		if !ok {
			continue
		}
		originKey := existing.Scheme + "://" + existing.Host
		prevID, hadOrigin := r.byOrigin[originKey]
		prevSrc, hadSrc := r.bySource[cleanID]
		backups = append(backups, backupEntry{
			id:        cleanID,
			url:       existing,
			originKey: originKey,
			prevID:    prevID,
			hadOrigin: hadOrigin,
			prevSrc:   prevSrc,
			hadSrc:    hadSrc,
		})
		delete(r.byID, cleanID)
		delete(r.byOrigin, originKey)
		delete(r.bySource, cleanID)
		cp := *existing
		removed = append(removed, &cp)
	}
	if len(backups) == 0 {
		return nil, nil
	}
	if err := r.saveLocked(); err != nil {
		for _, b := range backups {
			r.byID[b.id] = b.url
			if b.hadOrigin {
				r.byOrigin[b.originKey] = b.prevID
			}
			if b.hadSrc {
				r.bySource[b.id] = b.prevSrc
			}
		}
		return nil, err
	}
	return removed, nil
}

func (r *Registry) ClearAll() ([]*url.URL, error) {
	return r.clearLocked("")
}

func (r *Registry) ClearBySource(source string) ([]*url.URL, error) {
	return r.clearLocked(normalizeSource(source))
}

func (r *Registry) clearLocked(filterSource string) ([]*url.URL, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	type backupEntry struct {
		id        string
		url       *url.URL
		originKey string
		prevID    string
		hadOrigin bool
		prevSrc   string
		hadSrc    bool
	}
	var backups []backupEntry
	var removed []*url.URL

	for id, existing := range r.byID {
		src := r.bySource[id]
		if src == "" {
			src = SourceManual
		}
		if filterSource != "" && src != filterSource {
			continue
		}
		originKey := existing.Scheme + "://" + existing.Host
		prevID, hadOrigin := r.byOrigin[originKey]
		prevSrc, hadSrc := r.bySource[id]
		backups = append(backups, backupEntry{
			id:        id,
			url:       existing,
			originKey: originKey,
			prevID:    prevID,
			hadOrigin: hadOrigin,
			prevSrc:   prevSrc,
			hadSrc:    hadSrc,
		})
		cp := *existing
		removed = append(removed, &cp)
	}
	if len(backups) == 0 {
		return nil, nil
	}
	for _, b := range backups {
		delete(r.byID, b.id)
		delete(r.byOrigin, b.originKey)
		delete(r.bySource, b.id)
	}
	if err := r.saveLocked(); err != nil {
		for _, b := range backups {
			r.byID[b.id] = b.url
			if b.hadOrigin {
				r.byOrigin[b.originKey] = b.prevID
			}
			if b.hadSrc {
				r.bySource[b.id] = b.prevSrc
			}
		}
		return nil, err
	}
	return removed, nil
}

func (r *Registry) ListSites() []SiteEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]SiteEntry, 0, len(r.byID))
	for id, u := range r.byID {
		src := r.bySource[id]
		if src == "" {
			src = SourceManual
		}
		out = append(out, SiteEntry{
			ID:          id,
			Origin:      u.Scheme + "://" + u.Host,
			LocalOrigin: r.localOriginForIDLocked(id),
			Source:      src,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Origin != out[j].Origin {
			return out[i].Origin < out[j].Origin
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (r *Registry) SetPersistFile(path string) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.persistPath = cleanPath
	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return
	}

	var savedV2 map[string]persistedSite
	if err := json.Unmarshal(data, &savedV2); err == nil {
		for id, entry := range savedV2 {
			cleanID := strings.TrimSpace(id)
			if cleanID == "" {
				continue
			}
			norm, err := ValidateTargetOrigin(entry.Origin)
			if err != nil {
				continue
			}
			originKey := norm.Scheme + "://" + norm.Host
			src := SourceManual
			if strings.EqualFold(strings.TrimSpace(entry.Source), SourceAuto) {
				src = SourceAuto
			}
			if _, exists := r.byID[cleanID]; !exists {
				r.byID[cleanID] = norm
				r.bySource[cleanID] = src
			}
			if _, exists := r.byOrigin[originKey]; !exists {
				r.byOrigin[originKey] = cleanID
			}
		}
		return
	}

	var savedLegacy map[string]string
	if err := json.Unmarshal(data, &savedLegacy); err != nil {
		return
	}
	for id, rawOrigin := range savedLegacy {
		cleanID := strings.TrimSpace(id)
		if cleanID == "" {
			continue
		}
		norm, err := ValidateTargetOrigin(rawOrigin)
		if err != nil {
			continue
		}
		originKey := norm.Scheme + "://" + norm.Host
		if _, exists := r.byID[cleanID]; !exists {
			r.byID[cleanID] = norm
			r.bySource[cleanID] = SourceManual
		}
		if _, exists := r.byOrigin[originKey]; !exists {
			r.byOrigin[originKey] = cleanID
		}
	}
}

func (r *Registry) saveLocked() error {
	if r.persistPath == "" {
		return nil
	}
	out := make(map[string]persistedSite, len(r.byID))
	for id, u := range r.byID {
		src := r.bySource[id]
		if src == "" {
			src = SourceManual
		}
		out[id] = persistedSite{
			Origin: u.Scheme + "://" + u.Host,
			Source: src,
		}
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(r.persistPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmpFile, err := os.CreateTemp(dir, ".localproxy-sites-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, r.persistPath); err != nil {
		_ = os.Remove(r.persistPath)
		if rerr := os.Rename(tmp, r.persistPath); rerr != nil {
			return err
		}
	}
	cleanupTmp = false
	return nil
}

func (r *Registry) LookupID(id string) (*url.URL, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.byID[id]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

func (r *Registry) Snapshot() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.byOrigin))
	for k, v := range r.byOrigin {
		out[k] = v
	}
	return out
}

func (r *Registry) ResolveRequest(req *http.Request) (*url.URL, string, bool) {
	if id, isLocal := r.MatchLocalHost(req.Host); isLocal && id != "" {
		base, ok := r.LookupID(id)
		if !ok {
			return nil, id, false
		}
		base.Path = req.URL.Path
		base.RawPath = req.URL.RawPath
		base.RawQuery = req.URL.RawQuery
		return base, id, true
	}
	return r.resolvePath(req.URL.Path, req.URL.RawPath, req.URL.RawQuery)
}

func (r *Registry) ResolveLocalURL(raw string) (*url.URL, bool) {
	if raw == "" {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	if u.Host != "" {
		id, isLocal := r.MatchLocalHost(u.Host)
		if !isLocal {
			return nil, false
		}
		if id != "" {
			base, ok := r.LookupID(id)
			if !ok {
				return nil, false
			}
			base.Path = u.Path
			base.RawPath = u.RawPath
			base.RawQuery = u.RawQuery
			return base, true
		}
	}
	upstream, _, ok := r.resolvePath(u.Path, u.RawPath, u.RawQuery)
	return upstream, ok
}

func (r *Registry) resolvePath(path, rawPath, rawQuery string) (*url.URL, string, bool) {
	var prefix string
	switch {
	case strings.HasPrefix(path, ExtPrefix):
		prefix = ExtPrefix
	case strings.HasPrefix(path, WSPrefix):
		prefix = WSPrefix
	default:
		u := r.Primary()
		if u == nil {
			return nil, "", false
		}
		u.Path = path
		u.RawPath = rawPath
		u.RawQuery = rawQuery
		return u, "", true
	}

	rest := strings.TrimPrefix(path, prefix)
	id := rest
	subPath := "/"
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		id = rest[:idx]
		subPath = rest[idx:]
	}
	base, ok := r.LookupID(id)
	if !ok {
		return nil, id, false
	}
	// Collapse accidental leading double slashes (e.g. "/__ext/<id>//api" -> "/api").
	subPath = "/" + strings.TrimLeft(subPath, "/")
	base.Path = subPath
	base.RawQuery = rawQuery
	return base, id, true
}

func (r *Registry) RewriteURL(raw string, currentUpstream *url.URL) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return raw
	}
	lower := strings.ToLower(trimmed)
	for _, skip := range []string{"data:", "blob:", "mailto:", "javascript:", "about:", "tel:"} {
		if strings.HasPrefix(lower, skip) {
			return raw
		}
	}
	if strings.HasPrefix(trimmed, ExtPrefix) || strings.HasPrefix(trimmed, WSPrefix) || strings.HasPrefix(trimmed, "/__localproxy__/") {
		return raw
	}

	base := currentUpstream
	if base == nil {
		base = r.Primary()
	}

	var parsed *url.URL
	var err error
	if strings.HasPrefix(trimmed, "//") {
		scheme := "https"
		if base != nil && base.Scheme != "" {
			scheme = base.Scheme
		}
		parsed, err = url.Parse(scheme + ":" + trimmed)
	} else {
		parsed, err = url.Parse(trimmed)
	}
	if err != nil {
		return raw
	}

	// Keep already-local proxy URLs untouched (primary or any <id>.localhost subdomain).
	if parsed.IsAbs() {
		if _, isLocal := r.MatchLocalHost(parsed.Host); isLocal {
			return raw
		}
	}

	// In subdomain mode, relative URLs stay on the current upstream's own local subdomain.
	if !parsed.IsAbs() {
		return raw
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return raw
	}
	if isBlockedTargetHost(parsed.Hostname()) {
		return raw
	}

	return r.toLocal(parsed, base)
}

func (r *Registry) toLocal(u, currentUpstream *url.URL) string {
	var b strings.Builder
	primary := r.Primary()
	if primary != nil && sameOrigin(u, primary) {
		if currentUpstream != nil && !sameOrigin(currentUpstream, primary) {
			b.WriteString(r.LocalBase())
		}
		if u.Path == "" {
			b.WriteByte('/')
		} else {
			b.WriteString(u.EscapedPath())
		}
	} else {
		prefix := r.Register(u)
		if prefix == "" {
			return u.String()
		}
		id := strings.TrimPrefix(prefix, ExtPrefix)
		b.WriteString(r.LocalOriginForID(id))
		if u.Path == "" {
			b.WriteByte('/')
		} else {
			b.WriteString(u.EscapedPath())
		}
	}
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(u.RawQuery)
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(u.Fragment)
	}
	return b.String()
}

func isBlockedTargetHost(host string) bool {
	hn := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if hn == "" || hn == "localhost" || strings.HasSuffix(hn, ".localhost") || strings.HasSuffix(hn, ".local") {
		return true
	}
	if strings.Contains(hn, "%") {
		return true
	}
	if ip := net.ParseIP(hn); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
			if (cgnatCIDR != nil && cgnatCIDR.Contains(ip)) || (thisNetworkCIDR != nil && thisNetworkCIDR.Contains(ip)) {
				return true
			}
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return true
		}
	}
	return false
}

func normalizeOriginURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "" {
		scheme = "https"
	}
	hostname := strings.ToLower(strings.TrimRight(u.Hostname(), "."))
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	host := hostname
	if port != "" {
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	return &url.URL{
		Scheme: scheme,
		Host:   host,
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}