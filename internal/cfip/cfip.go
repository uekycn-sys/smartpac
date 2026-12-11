package cfip

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultCIDRs lists Cloudflare's official IPv4 CIDR ranges (https://www.cloudflare.com/ips-v4).
var DefaultCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
}

// DefaultScanCIDRs excludes Cloudflare NS/WARP/restricted Error-1034 ranges
// (173.245.48.0/20, 108.162.192.0/18, 162.159.0.0/16) when sampling proxy edge IPs.
var DefaultScanCIDRs = []string{
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"162.158.0.0/16",
	"141.101.64.0/18",
	"188.114.96.0/20",
	"190.93.240.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"131.0.72.0/22",
}

var (
	defaultParsedCIDRs     []*net.IPNet
	defaultParsedScanCIDRs []*net.IPNet
)

func init() {
	defaultParsedCIDRs = parseCIDRList(DefaultCIDRs)
	defaultParsedScanCIDRs = parseCIDRList(DefaultScanCIDRs)
}

func parseCIDRList(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, netw, err := net.ParseCIDR(s); err == nil {
			out = append(out, netw)
		}
	}
	return out
}

// Options configures Cloudflare optimal IP discovery and failover.
type Options struct {
	Enabled          bool
	SampleCount      int
	Concurrency      int
	Timeout          time.Duration
	TopCount         int
	RefreshInterval  time.Duration
	CacheFile        string
	TestHost         string
	CustomCIDRs      []string
	GoogleTestRounds int
	GoogleTestCount  int
	PoolMaxSize      int
}

func (o Options) withDefaults() Options {
	if o.SampleCount <= 0 {
		o.SampleCount = 256
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 64
	}
	if o.Timeout <= 0 {
		o.Timeout = 2200 * time.Millisecond
	}
	if o.TopCount <= 0 {
		o.TopCount = 15
	}
	if o.RefreshInterval <= 0 {
		o.RefreshInterval = 60 * time.Minute
	}
	if o.CacheFile == "" {
		o.CacheFile = ".cf-optimal-ips.json"
	}
	if o.TestHost == "" {
		o.TestHost = "speed.cloudflare.com"
	}
	if o.GoogleTestRounds <= 0 {
		o.GoogleTestRounds = 4
	}
	if o.GoogleTestCount <= 0 {
		o.GoogleTestCount = 20
	}
	if o.PoolMaxSize <= 0 {
		o.PoolMaxSize = 64
	}
	return o
}

// IPResult stores benchmark results for a single Cloudflare edge IP.
type IPResult struct {
	IP              string  `json:"ip"`
	CIDR            string  `json:"cidr,omitempty"`
	LatencyMs       int64   `json:"latencyMs"`
	Colo            string  `json:"colo,omitempty"`
	CountryCode     string  `json:"countryCode,omitempty"`
	Location        string  `json:"location,omitempty"`
	GeminiSafe      string  `json:"geminiSafe,omitempty"`
	LossRate        float64 `json:"lossRate"`
	GoogleLatencyMs int64   `json:"googleLatencyMs,omitempty"`
	GoogleJitterMs  int64   `json:"googleJitterMs,omitempty"`
	ProxyLossRate   float64 `json:"proxyLossRate,omitempty"`
	ProxyTested     bool    `json:"proxyTested,omitempty"`
	GeminiStatus    string  `json:"geminiStatus,omitempty"`
	GeminiRegion    string  `json:"geminiRegion,omitempty"`
	GeminiChecked   bool    `json:"geminiChecked,omitempty"`
	Score           float64 `json:"score,omitempty"`
	FromPool        bool    `json:"fromPool,omitempty"`
	TestedAt        string  `json:"testedAt"`
}

// PoolEntry stores long-lived historical performance for an elite cached Cloudflare IP.
type PoolEntry struct {
	IP               string  `json:"ip"`
	CIDR             string  `json:"cidr,omitempty"`
	Colo             string  `json:"colo,omitempty"`
	CountryCode      string  `json:"countryCode,omitempty"`
	Location         string  `json:"location,omitempty"`
	Score            float64 `json:"score"`
	LatencyMs        int64   `json:"latencyMs"`
	GoogleLatencyMs  int64   `json:"googleLatencyMs,omitempty"`
	GoogleJitterMs   int64   `json:"googleJitterMs,omitempty"`
	ProxyLossRate    float64 `json:"proxyLossRate,omitempty"`
	GeminiStatus     string  `json:"geminiStatus,omitempty"`
	GeminiRegion     string  `json:"geminiRegion,omitempty"`
	GeminiSafe       string  `json:"geminiSafe,omitempty"`
	GeminiChecked    bool    `json:"geminiChecked,omitempty"`
	ProxyTested      bool    `json:"proxyTested,omitempty"`
	SuccessCount     int     `json:"successCount"`
	ConsecutiveFails int     `json:"consecutiveFails"`
	LastTestedAt     string  `json:"lastTestedAt"`
	LastGoodAt       string  `json:"lastGoodAt"`
}

// Snapshot exposes current Cloudflare optimal IP state for the dashboard API.
type Snapshot struct {
	Enabled                bool       `json:"enabled"`
	Scanning               bool       `json:"scanning"`
	ScanPhase              string     `json:"scanPhase,omitempty"`
	TestHost               string     `json:"testHost,omitempty"`
	CurrentIP              string     `json:"currentIP"`
	CurrentColo            string     `json:"currentColo,omitempty"`
	CurrentCountryCode     string     `json:"currentCountryCode,omitempty"`
	CurrentLocation        string     `json:"currentLocation,omitempty"`
	CurrentGeminiSafe      string     `json:"currentGeminiSafe,omitempty"`
	CurrentGeminiStatus    string     `json:"currentGeminiStatus,omitempty"`
	CurrentGeminiRegion    string     `json:"currentGeminiRegion,omitempty"`
	CurrentGeminiChecked   bool       `json:"currentGeminiChecked,omitempty"`
	CurrentLatencyMs       *int64     `json:"currentLatencyMs,omitempty"`
	CurrentGoogleLatencyMs *int64     `json:"currentGoogleLatencyMs,omitempty"`
	ManualOverride         bool       `json:"manualOverride"`
	LastUpdated            *string    `json:"lastUpdated,omitempty"`
	LastError              string     `json:"lastError,omitempty"`
	TestedCount            int        `json:"testedCount"`
	CIDRCount              int        `json:"cidrCount"`
	PoolSize               int        `json:"poolSize"`
	ProxyProbeEnabled      bool       `json:"proxyProbeEnabled"`
	Candidates             []IPResult `json:"candidates"`
}

type persistedState struct {
	TestHost       string      `json:"testHost,omitempty"`
	CurrentIP      string      `json:"currentIP"`
	ManualOverride bool        `json:"manualOverride,omitempty"`
	LastUpdated    *string     `json:"lastUpdated,omitempty"`
	TestedCount    int         `json:"testedCount,omitempty"`
	Candidates     []IPResult  `json:"candidates"`
	Pool           []PoolEntry `json:"pool,omitempty"`
}

// IsCloudflareIP reports whether ip belongs to Cloudflare's official IPv4 CIDR ranges.
func IsCloudflareIP(ip net.IP) bool {
	return isIPInNets(ip, defaultParsedCIDRs)
}

// IsCloudflareIPString reports whether s parses as an IP inside Cloudflare's official IPv4 CIDR ranges.
func IsCloudflareIPString(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	return IsCloudflareIP(ip)
}

func isIPInNets(ip net.IP, nets []*net.IPNet) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip4) {
			return true
		}
	}
	return false
}

// IsCloudflareHost resolves host (if not already an IP literal) and reports whether it belongs to Cloudflare.
func IsCloudflareHost(ctx context.Context, host string) (bool, error) {
	return isHostInNets(ctx, host, defaultParsedCIDRs)
}

func isHostInNets(ctx context.Context, host string, nets []*net.IPNet) (bool, error) {
	clean := strings.TrimSpace(host)
	clean = strings.Trim(clean, "[]")
	if clean == "" {
		return false, nil
	}
	if ip := net.ParseIP(clean); ip != nil {
		return isIPInNets(ip, nets), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", clean)
	if err != nil {
		return false, err
	}
	for _, ip := range ips {
		if isIPInNets(ip, nets) {
			return true, nil
		}
	}
	return false, nil
}

// Manager discovers, benchmarks, persists, and rotates Cloudflare optimal edge IPs.
type Manager struct {
	mu             sync.RWMutex
	opts           Options
	cidrs          []*net.IPNet
	scanCIDRs      []*net.IPNet
	scanning       bool
	scanPhase      string
	currentIP      string
	manualOverride bool
	lastUpdated    *string
	lastError      string
	testedCount    int
	candidates     []IPResult
	pool               map[string]*PoolEntry
	failCounts         map[string]int
	failedUntil        map[string]time.Time
	onIPChange         func(oldIP, newIP string)
	onIPChangeDetailed func(oldIP, newIP, reason string)
	proxyDialer        func(ctx context.Context, cfIP, network, address string) (net.Conn, error)
	optsChangedCh  chan struct{}

	// test hooks (zero values in production)
	probePort          string
	insecureSkipVerify bool
	lookupHostFn       func(ctx context.Context, host string) (bool, error)
	googleTestURL      string
	geminiTestURL      string
	googleRoundDelay   time.Duration
}

// NewManager creates a Manager and loads any persisted optimal IP cache from disk.
func NewManager(opts Options) *Manager {
	opts = opts.withDefaults()
	cidrs, scanCIDRs := buildCIDRSets(opts.CustomCIDRs)

	m := &Manager{
		opts:             opts,
		cidrs:            cidrs,
		scanCIDRs:        scanCIDRs,
		pool:             make(map[string]*PoolEntry),
		failCounts:       make(map[string]int),
		failedUntil:      make(map[string]time.Time),
		optsChangedCh:    make(chan struct{}, 1),
		probePort:        "443",
		googleTestURL:    defaultGoogleProbeURL,
		geminiTestURL:    defaultGeminiCheckURL,
		googleRoundDelay: 200 * time.Millisecond,
	}
	m.loadCache()
	return m
}

func buildCIDRSets(customCIDRs []string) (allCIDRs []*net.IPNet, scanCIDRs []*net.IPNet) {
	allCIDRs = append([]*net.IPNet(nil), defaultParsedCIDRs...)
	scanCIDRs = append([]*net.IPNet(nil), defaultParsedScanCIDRs...)
	if len(customCIDRs) > 0 {
		custom := parseCIDRList(customCIDRs)
		allCIDRs = append(allCIDRs, custom...)
		scanCIDRs = append(scanCIDRs, custom...)
	}
	return allCIDRs, scanCIDRs
}

// UpdateOptions dynamically updates Cloudflare optimal IP settings in a thread-safe way.
func (m *Manager) UpdateOptions(opts Options) {
	opts = opts.withDefaults()
	cidrs, scanCIDRs := buildCIDRSets(opts.CustomCIDRs)

	m.mu.Lock()
	wasEnabled := m.opts.Enabled
	if opts.CacheFile == "" {
		opts.CacheFile = m.opts.CacheFile
	}
	if opts.TestHost == "" {
		opts.TestHost = m.opts.TestHost
	}
	m.opts = opts
	m.cidrs = cidrs
	m.scanCIDRs = scanCIDRs
	for i := range m.candidates {
		m.enrichResultLocked(&m.candidates[i])
	}
	m.mu.Unlock()

	select {
	case m.optsChangedCh <- struct{}{}:
	default:
	}

	if opts.Enabled && (!wasEnabled || m.needsInitialScan()) {
		m.TriggerScan()
	}
}

// MatchCIDR returns the matching CIDR string for ipStr, or "".
func (m *Manager) MatchCIDR(ipStr string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.matchCIDRLocked(ipStr)
}

func (m *Manager) matchCIDRLocked(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	for _, n := range m.scanCIDRs {
		if n.Contains(ip4) {
			return n.String()
		}
	}
	for _, n := range m.cidrs {
		if n.Contains(ip4) {
			return n.String()
		}
	}
	return ""
}

func (m *Manager) enrichResultLocked(r *IPResult) {
	if r == nil {
		return
	}
	if r.CIDR == "" {
		r.CIDR = m.matchCIDRLocked(r.IP)
	}
	if info, ok := LookupColo(r.Colo); ok {
		r.CountryCode = info.CountryCode
		r.Location = FormatLocation(info)
	}
	if r.GeminiChecked {
		switch r.GeminiStatus {
		case "available":
			r.GeminiSafe = "safe"
		case "restricted", "blocked", "unstable":
			r.GeminiSafe = "restricted"
		default:
			if GeminiSafety(r.CountryCode) == "restricted" {
				r.GeminiSafe = "restricted"
			} else {
				r.GeminiSafe = "unknown"
			}
		}
	} else {
		r.GeminiSafe = GeminiSafety(r.CountryCode)
	}
	if !r.FromPool && m.pool != nil {
		if _, ok := m.pool[r.IP]; ok {
			r.FromPool = true
		}
	}
}

// SetTestHost dynamically updates the SNI/Host used for /cdn-cgi/trace probing.
func (m *Manager) SetTestHost(host string) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return
	}
	m.mu.Lock()
	m.opts.TestHost = trimmed
	m.mu.Unlock()
}

func (m *Manager) getTestHost() string {
	m.mu.RLock()
	h := m.opts.TestHost
	m.mu.RUnlock()
	if h == "" {
		return "speed.cloudflare.com"
	}
	return h
}

// SetOnIPChange registers a callback invoked when the active optimal IP changes.
func (m *Manager) SetOnIPChange(fn func(oldIP, newIP string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onIPChange = fn
}

// SetOnIPChangeDetailed registers a callback invoked with the change reason
// ("manual", "failover", "scan", "scan_unhealthy") when the active optimal IP changes.
func (m *Manager) SetOnIPChangeDetailed(fn func(oldIP, newIP, reason string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onIPChangeDetailed = fn
}

func (m *Manager) emitIPChange(oldIP, newIP, reason string, cb func(string, string), cbDetailed func(string, string, string)) {
	if oldIP == newIP {
		return
	}
	if cb != nil {
		go cb(oldIP, newIP)
	}
	if cbDetailed != nil {
		go cbDetailed(oldIP, newIP, reason)
	}
}

// SetProxyDialer registers a dialer used to benchmark candidate IPs through the real proxy tunnel.
func (m *Manager) SetProxyDialer(fn func(ctx context.Context, cfIP, network, address string) (net.Conn, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyDialer = fn
}

// IsCloudflareHost checks whether host (IP or domain) points to Cloudflare IP ranges.
func (m *Manager) IsCloudflareHost(ctx context.Context, host string) (bool, error) {
	m.mu.RLock()
	fn := m.lookupHostFn
	cidrs := m.cidrs
	m.mu.RUnlock()
	if fn != nil {
		return fn(ctx, host)
	}
	return isHostInNets(ctx, host, cidrs)
}

// CurrentIP returns the currently selected optimal IP, or "" if disabled/unavailable.
func (m *Manager) CurrentIP() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.opts.Enabled {
		return ""
	}
	return m.currentIP
}

// geminiTier classifies a candidate IP into a 4-tier Gemini-first preference order:
// 0 = verified Gemini available (GeminiChecked && GeminiStatus == "available")
// 1 = inferred Gemini safe (!GeminiChecked && GeminiSafe == "safe")
// 2 = other non-restricted (GeminiSafe != "restricted" && GeminiStatus != "restricted" && GeminiStatus != "blocked")
// 3 = restricted/blocked fallback (last resort only)
func geminiTier(c IPResult) int {
	if c.GeminiChecked {
		switch c.GeminiStatus {
		case "available":
			return 0
		case "restricted", "blocked", "unstable":
			return 3
		default:
			if c.GeminiSafe == "restricted" {
				return 3
			}
			return 2
		}
	}
	if c.GeminiSafe == "restricted" {
		return 3
	}
	if c.GeminiSafe == "safe" {
		return 1
	}
	return 2
}

// GeminiPreferredIPs returns up to limit non-cooled-down candidate IPs other than excludeIP,
// ordered strictly by Gemini support tier (verified available > inferred safe > non-restricted > fallback)
// while preserving candidate score ordering within each tier.
func (m *Manager) GeminiPreferredIPs(excludeIP string, limit int) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.opts.Enabled {
		return nil
	}
	return m.geminiPreferredIPsLocked(excludeIP, limit, time.Now())
}

func (m *Manager) geminiPreferredIPsLocked(excludeIP string, limit int, now time.Time) []string {
	if limit <= 0 {
		limit = 4
	}
	isCooledDown := func(ip string) bool {
		until, ok := m.failedUntil[ip]
		return !ok || !now.Before(until)
	}

	var out []string
	seen := make(map[string]struct{})
	for tier := 0; tier <= 3 && len(out) < limit; tier++ {
		for _, c := range m.candidates {
			if c.IP == "" || c.IP == excludeIP || !isCooledDown(c.IP) {
				continue
			}
			if _, dup := seen[c.IP]; dup {
				continue
			}
			if geminiTier(c) == tier {
				seen[c.IP] = struct{}{}
				out = append(out, c.IP)
				if len(out) >= limit {
					break
				}
			}
		}
	}
	return out
}

// BackupIP returns the highest-scoring non-cooled-down candidate IP other than excludeIP,
// preferring Gemini-available and non-restricted Gemini regions. Returns "" if no suitable backup exists.
func (m *Manager) BackupIP(excludeIP string) string {
	ips := m.GeminiPreferredIPs(excludeIP, 1)
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// Start runs an initial scan if needed and schedules periodic background refreshes until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	m.mu.RLock()
	enabled := m.opts.Enabled
	interval := m.opts.RefreshInterval
	m.mu.RUnlock()

	if enabled && m.needsInitialScan() {
		m.TriggerScan()
	}

	if interval <= 0 {
		interval = 60 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.optsChangedCh:
			m.mu.RLock()
			nextInterval := m.opts.RefreshInterval
			m.mu.RUnlock()
			if nextInterval <= 0 {
				nextInterval = 60 * time.Minute
			}
			ticker.Reset(nextInterval)
		case <-ticker.C:
			m.mu.RLock()
			en := m.opts.Enabled
			m.mu.RUnlock()
			if en {
				m.TriggerScan()
			}
		}
	}
}

func (m *Manager) needsInitialScan() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.currentIP == "" || len(m.candidates) == 0 || m.lastUpdated == nil {
		return true
	}
	ts, err := time.Parse(time.RFC3339, *m.lastUpdated)
	if err != nil {
		return true
	}
	return time.Since(ts) > m.opts.RefreshInterval
}

// TriggerScan launches an asynchronous full Cloudflare optimal IP scan if one is not already running.
func (m *Manager) TriggerScan() bool {
	return m.triggerScanMode(false)
}

// TriggerPoolScan launches an asynchronous fast re-benchmark of the elite cached pool.
// If the pool is empty, it falls back to a full scan.
func (m *Manager) TriggerPoolScan() bool {
	return m.triggerScanMode(true)
}

func (m *Manager) triggerScanMode(poolOnly bool) bool {
	m.mu.Lock()
	if !m.opts.Enabled || m.scanning {
		m.mu.Unlock()
		return false
	}
	if poolOnly && len(m.pool) == 0 && m.currentIP == "" {
		poolOnly = false
	}
	m.scanning = true
	m.scanPhase = "edge"
	m.lastError = ""
	m.mu.Unlock()

	go func() {
		m.runScanWithEscalation(context.Background(), poolOnly, poolOnly)
	}()
	return true
}

// SelectIP manually pins a specific IPv4 address (or clears manual override when ip == "").
func (m *Manager) SelectIP(ip string) error {
	trimmed := strings.TrimSpace(ip)
	if trimmed != "" {
		parsed := net.ParseIP(trimmed)
		if parsed == nil || parsed.To4() == nil {
			return fmt.Errorf("invalid IPv4 address %q", ip)
		}
		trimmed = parsed.To4().String()
	}

	m.mu.Lock()
	oldIP := m.currentIP
	if trimmed == "" {
		m.manualOverride = false
		if len(m.candidates) > 0 {
			m.currentIP = m.candidates[0].IP
		} else {
			m.currentIP = ""
		}
	} else {
		m.manualOverride = true
		m.currentIP = trimmed
		m.failCounts[trimmed] = 0
		delete(m.failedUntil, trimmed)
	}
	newIP := m.currentIP
	cb := m.onIPChange
	cbDetailed := m.onIPChangeDetailed
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	m.emitIPChange(oldIP, newIP, "manual", cb, cbDetailed)
	return nil
}

// ReportSuccess resets the consecutive failure counter and cooldown for ip.
func (m *Manager) ReportSuccess(ip string) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	delete(m.failCounts, ip)
	delete(m.failedUntil, ip)
	m.mu.Unlock()
}

// ReportFailure records a dial failure for ip and rotates to the next candidate after 3 consecutive failures.
func (m *Manager) ReportFailure(ip string) {
	if ip == "" {
		return
	}

	var oldIP, newIP string
	var cb func(string, string)
	var cbDetailed func(string, string, string)
	triggerRescan := false

	m.mu.Lock()
	if !m.opts.Enabled {
		m.mu.Unlock()
		return
	}
	now := time.Now()
	m.failCounts[ip]++
	if ip == m.currentIP && m.failCounts[ip] >= 3 {
		oldIP = m.currentIP
		m.failCounts[ip] = 0
		m.failedUntil[oldIP] = now.Add(5 * time.Minute)
		m.manualOverride = false
		if entry, ok := m.pool[oldIP]; ok {
			entry.ConsecutiveFails++
			entry.Score += 400
			if entry.ConsecutiveFails >= 3 {
				delete(m.pool, oldIP)
			}
		}

		// Rotate to the best remaining candidate IP using 4-tier Gemini-first priority:
		// 1) verified Gemini available > inferred safe > non-restricted > restricted fallback
		// 2) if all candidates are cooled down, trigger rescan and pick earliest cooldown expiry
		nextIP := ""
		if preferred := m.geminiPreferredIPsLocked(oldIP, 1, now); len(preferred) > 0 {
			nextIP = preferred[0]
		}
		if nextIP == "" {
			var earliest time.Time
			for _, cand := range m.candidates {
				if cand.IP == oldIP {
					continue
				}
				until := m.failedUntil[cand.IP]
				if nextIP == "" || until.Before(earliest) {
					nextIP = cand.IP
					earliest = until
				}
			}
			if len(m.candidates) > 0 {
				triggerRescan = true
			}
		}
		if nextIP != "" {
			m.currentIP = nextIP
			newIP = nextIP
			cb = m.onIPChange
			cbDetailed = m.onIPChangeDetailed
			_ = m.saveCacheLocked()
		} else {
			triggerRescan = true
		}
	}
	m.mu.Unlock()

	if newIP != "" && newIP != oldIP {
		log.Printf("[cfip] rotated optimal IP after failures: %s -> %s", oldIP, newIP)
		m.emitIPChange(oldIP, newIP, "failover", cb, cbDetailed)
	}
	if triggerRescan {
		m.TriggerScan()
	}
}

// Snapshot returns a copy of the current CF optimal IP status.
func (m *Manager) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cands := make([]IPResult, len(m.candidates))
	copy(cands, m.candidates)

	var colo, countryCode, location, geminiSafe, geminiStatus, geminiRegion string
	var geminiChecked bool
	var lat, googleLat *int64
	for _, c := range cands {
		if c.IP == m.currentIP {
			colo = c.Colo
			countryCode = c.CountryCode
			location = c.Location
			geminiSafe = c.GeminiSafe
			geminiStatus = c.GeminiStatus
			geminiRegion = c.GeminiRegion
			geminiChecked = c.GeminiChecked
			v := c.LatencyMs
			lat = &v
			if c.ProxyTested && c.GoogleLatencyMs > 0 {
				gv := c.GoogleLatencyMs
				googleLat = &gv
			}
			break
		}
	}
	if geminiSafe == "" && m.currentIP != "" {
		geminiSafe = GeminiSafety(countryCode)
	}

	return Snapshot{
		Enabled:                m.opts.Enabled,
		Scanning:               m.scanning,
		ScanPhase:              m.scanPhase,
		TestHost:               m.opts.TestHost,
		CurrentIP:              m.currentIP,
		CurrentColo:            colo,
		CurrentCountryCode:     countryCode,
		CurrentLocation:        location,
		CurrentGeminiSafe:      geminiSafe,
		CurrentGeminiStatus:    geminiStatus,
		CurrentGeminiRegion:    geminiRegion,
		CurrentGeminiChecked:   geminiChecked,
		CurrentLatencyMs:       lat,
		CurrentGoogleLatencyMs: googleLat,
		ManualOverride:         m.manualOverride,
		LastUpdated:            m.lastUpdated,
		LastError:              m.lastError,
		TestedCount:            m.testedCount,
		CIDRCount:              len(m.scanCIDRs),
		PoolSize:               len(m.pool),
		ProxyProbeEnabled:      m.proxyDialer != nil,
		Candidates:             cands,
	}
}

func (m *Manager) runScan(ctx context.Context, poolOnly bool) {
	m.runScanWithEscalation(ctx, poolOnly, false)
}

func (m *Manager) runScanWithEscalation(ctx context.Context, poolOnly, allowEscalate bool) {
	samples, poolSet := m.sampleCandidateIPs(poolOnly)
	stage1 := m.probeBatch(ctx, samples)

	sort.Slice(stage1, func(i, j int) bool {
		if stage1[i].LatencyMs != stage1[j].LatencyMs {
			return stage1[i].LatencyMs < stage1[j].LatencyMs
		}
		return stage1[i].IP < stage1[j].IP
	})

	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)

	if len(stage1) == 0 {
		m.mu.Lock()
		if poolOnly {
			testedSet := make(map[string]bool, len(samples))
			for _, ip := range samples {
				testedSet[ip] = true
			}
			m.updatePoolLocked(nil, testedSet, now, false)
		}
		if allowEscalate && ctx.Err() == nil {
			m.boostPeakScanOptionsLocked()
			m.scanPhase = "edge"
			m.mu.Unlock()
			log.Printf("[cfip] pool scan found 0 reachable IPs, escalating to full CIDR scan")
			m.runScanWithEscalation(ctx, false, false)
			return
		}
		m.scanning = false
		m.scanPhase = ""
		m.testedCount = len(samples)
		m.lastError = "未探测到可用的 Cloudflare 优选 IP"
		m.mu.Unlock()
		return
	}

	m.mu.RLock()
	topCount := m.opts.TopCount
	currentIP := m.currentIP
	proxyDialer := m.proxyDialer
	googleRounds := m.opts.GoogleTestRounds
	googleCount := m.opts.GoogleTestCount
	googleURL := m.googleTestURL
	geminiURL := m.geminiTestURL
	roundDelay := m.googleRoundDelay
	insecureSkip := m.insecureSkipVerify
	for i := range stage1 {
		m.enrichResultLocked(&stage1[i])
		if poolSet[stage1[i].IP] {
			stage1[i].FromPool = true
		}
	}
	m.mu.RUnlock()

	// Stage 2: pick diverse candidates + healthy pool entries and re-probe twice more (3 total samples).
	stage2Limit := max(24, topCount*2)
	diverseStage1 := selectDiverseResults(stage1, stage2Limit, max(3, stage2Limit/3))
	selectedStage2 := make(map[string]bool, len(diverseStage1))
	for _, r := range diverseStage1 {
		selectedStage2[r.IP] = true
	}
	// Ensure healthy pool IPs from stage1 are also included in stage2 re-probing.
	for _, r := range stage1 {
		if len(diverseStage1) >= stage2Limit+8 {
			break
		}
		if r.FromPool && !selectedStage2[r.IP] {
			diverseStage1 = append(diverseStage1, r)
			selectedStage2[r.IP] = true
		}
	}

	topN := len(diverseStage1)
	topIPs := make([]string, topN)
	firstRound := make(map[string]IPResult, topN)
	for i := 0; i < topN; i++ {
		topIPs[i] = diverseStage1[i].IP
		firstRound[diverseStage1[i].IP] = diverseStage1[i]
	}

	type agg struct {
		sumMs int64
		ok    int
		colo  string
	}
	stats := make(map[string]*agg, topN)
	for _, ip := range topIPs {
		r := firstRound[ip]
		stats[ip] = &agg{sumMs: r.LatencyMs, ok: 1, colo: r.Colo}
	}

	for round := 0; round < 2; round++ {
		roundRes := m.probeBatch(ctx, topIPs)
		for _, r := range roundRes {
			st := stats[r.IP]
			if st == nil {
				continue
			}
			st.sumMs += r.LatencyMs
			st.ok++
			if st.colo == "" && r.Colo != "" {
				st.colo = r.Colo
			}
		}
	}

	allResults := make([]IPResult, 0, topN)
	for _, ip := range topIPs {
		st := stats[ip]
		if st.ok == 0 {
			continue
		}
		avgMs := st.sumMs / int64(st.ok)
		if avgMs < 1 {
			avgMs = 1
		}
		lossRate := float64(3-st.ok) / 3.0
		allResults = append(allResults, IPResult{
			IP:        ip,
			LatencyMs: avgMs,
			Colo:      st.colo,
			LossRate:  lossRate,
			FromPool:  poolSet[ip],
			TestedAt:  nowISO,
		})
	}

	sort.Slice(allResults, func(i, j int) bool {
		if allResults[i].LossRate != allResults[j].LossRate {
			return allResults[i].LossRate < allResults[j].LossRate
		}
		if allResults[i].LatencyMs != allResults[j].LatencyMs {
			return allResults[i].LatencyMs < allResults[j].LatencyMs
		}
		return allResults[i].IP < allResults[j].IP
	})

	// Enrich Stage 2 results before Stage 3 so diversity selection has CIDR, Colo, CountryCode, and GeminiSafe.
	m.mu.RLock()
	for i := range allResults {
		m.enrichResultLocked(&allResults[i])
	}
	m.mu.RUnlock()

	// Stage 3: Multi-round real proxy Google speed test + Gemini region check on diverse top candidates.
	if proxyDialer != nil && len(allResults) > 0 {
		m.mu.Lock()
		m.scanPhase = "google"
		m.mu.Unlock()

		probeLimit := min(max(googleCount, topCount), len(allResults))
		diverseForProbe := selectDiverseResults(allResults, probeLimit, max(3, probeLimit/3))
		indexByIP := make(map[string]int, len(allResults))
		for i, r := range allResults {
			indexByIP[r.IP] = i
		}
		probeIndices := make([]int, 0, probeLimit+1)
		inProbe := make(map[int]bool, probeLimit+1)
		for _, r := range diverseForProbe {
			if idx, ok := indexByIP[r.IP]; ok && !inProbe[idx] {
				probeIndices = append(probeIndices, idx)
				inProbe[idx] = true
			}
		}
		if currentIP != "" {
			if idx, ok := indexByIP[currentIP]; ok && !inProbe[idx] {
				probeIndices = append(probeIndices, idx)
				inProbe[idx] = true
			}
		}

		const googleConc = 3
		jobs := make(chan int, len(probeIndices))
		for _, idx := range probeIndices {
			jobs <- idx
		}
		close(jobs)

		var wg sync.WaitGroup
		workers := min(googleConc, len(probeIndices))
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if ctx.Err() != nil {
						return
					}
					ip := allResults[idx].IP
					dialFn := func(dCtx context.Context, network, address string) (net.Conn, error) {
						return proxyDialer(dCtx, ip, network, address)
					}
					med, jit, pLoss, okCnt := probeGoogleMultiRound(
						ctx, dialFn, googleURL, googleRounds, 5*time.Second, roundDelay, insecureSkip,
					)
					allResults[idx].ProxyTested = true
					allResults[idx].GoogleLatencyMs = med
					allResults[idx].GoogleJitterMs = jit
					allResults[idx].ProxyLossRate = pLoss
					if okCnt > 0 {
						gem := checkGemini(ctx, dialFn, geminiURL, insecureSkip)
						allResults[idx].GeminiChecked = true
						allResults[idx].GeminiStatus = gem.Status
						allResults[idx].GeminiRegion = gem.Region
					}
				}
			}()
		}
		wg.Wait()
	}

	applyColoGeminiContamination(allResults)

	m.mu.RLock()
	for i := range allResults {
		m.enrichResultLocked(&allResults[i])
		allResults[i].Score = computeScore(allResults[i])
	}
	m.mu.RUnlock()

	sortResultsByScore(allResults)

	var finalResults []IPResult
	if proxyDialer != nil {
		var proxyReachable, others []IPResult
		for _, r := range allResults {
			if r.ProxyTested && r.ProxyLossRate < 1.0 {
				proxyReachable = append(proxyReachable, r)
			} else {
				others = append(others, r)
			}
		}
		finalResults = selectDiverseResults(proxyReachable, topCount, max(3, topCount/3))
		if len(finalResults) < topCount && len(others) > 0 {
			needed := topCount - len(finalResults)
			backfill := selectDiverseResults(others, needed, max(3, needed/3))
			selectedIPs := make(map[string]bool, len(finalResults)+len(backfill))
			for _, r := range finalResults {
				selectedIPs[r.IP] = true
			}
			for _, r := range backfill {
				if !selectedIPs[r.IP] {
					finalResults = append(finalResults, r)
					selectedIPs[r.IP] = true
				}
			}
		}
		sortResultsByScore(finalResults)
	} else {
		finalResults = selectDiverseResults(allResults, topCount, max(3, topCount/3))
	}

	// Stage 4: any displayed candidate that was never proxy-tested (backfill or
	// pool entries outside the diverse probe set) gets a real proxy probe too.
	if proxyDialer != nil {
		var pending []int
		for i := range finalResults {
			if !finalResults[i].ProxyTested {
				pending = append(pending, i)
			}
		}
		if len(pending) > 0 && ctx.Err() == nil {
			m.mu.Lock()
			m.scanPhase = "google"
			m.mu.Unlock()

			jobs := make(chan int, len(pending))
			for _, i := range pending {
				jobs <- i
			}
			close(jobs)
			var wg sync.WaitGroup
			workers := min(3, len(pending))
			wg.Add(workers)
			for w := 0; w < workers; w++ {
				go func() {
					defer wg.Done()
					for i := range jobs {
						if ctx.Err() != nil {
							return
						}
						ip := finalResults[i].IP
						dialFn := func(dCtx context.Context, network, address string) (net.Conn, error) {
							return proxyDialer(dCtx, ip, network, address)
						}
						med, jit, pLoss, okCnt := probeGoogleMultiRound(
							ctx, dialFn, googleURL, googleRounds, 5*time.Second, roundDelay, insecureSkip,
						)
						finalResults[i].ProxyTested = true
						finalResults[i].GoogleLatencyMs = med
						finalResults[i].GoogleJitterMs = jit
						finalResults[i].ProxyLossRate = pLoss
						if okCnt > 0 {
							gem := checkGemini(ctx, dialFn, geminiURL, insecureSkip)
							finalResults[i].GeminiChecked = true
							finalResults[i].GeminiStatus = gem.Status
							finalResults[i].GeminiRegion = gem.Region
						}
					}
				}()
			}
			wg.Wait()

			byIP := make(map[string]int, len(allResults))
			for i, r := range allResults {
				byIP[r.IP] = i
			}
			for _, r := range finalResults {
				if j, ok := byIP[r.IP]; ok {
					allResults[j] = r
				}
			}
			applyColoGeminiContamination(allResults)
			m.mu.RLock()
			for i := range allResults {
				m.enrichResultLocked(&allResults[i])
				allResults[i].Score = computeScore(allResults[i])
			}
			m.mu.RUnlock()
			for i := range finalResults {
				if j, ok := byIP[finalResults[i].IP]; ok {
					finalResults[i] = allResults[j]
				} else {
					m.mu.RLock()
					m.enrichResultLocked(&finalResults[i])
					m.mu.RUnlock()
					finalResults[i].Score = computeScore(finalResults[i])
				}
			}
			sortResultsByScore(finalResults)
		}
	}

	stage1OK := make(map[string]bool, len(stage1))
	for _, r := range stage1 {
		stage1OK[r.IP] = true
	}
	testedSet := make(map[string]bool, len(samples))
	for _, ip := range samples {
		testedSet[ip] = true
	}

	if poolOnly && allowEscalate && ctx.Err() == nil && shouldEscalatePoolScan(finalResults) {
		m.mu.Lock()
		m.updatePoolLocked(allResults, testedSet, now, proxyDialer != nil)
		m.boostPeakScanOptionsLocked()
		m.scanPhase = "edge"
		m.mu.Unlock()
		log.Printf("[cfip] pool scan yielded degraded/insufficient IPs (count=%d), escalating to full CIDR scan", len(finalResults))
		m.runScanWithEscalation(ctx, false, false)
		return
	}

	m.mu.Lock()
	oldIP := m.currentIP
	nowWall := time.Now()
	for ip, until := range m.failedUntil {
		if !nowWall.Before(until) {
			delete(m.failedUntil, ip)
		}
	}
	for _, r := range allResults {
		if r.ProxyTested && r.ProxyLossRate < 1.0 {
			delete(m.failedUntil, r.IP)
		}
	}
	m.updatePoolLocked(allResults, testedSet, now, proxyDialer != nil)
	for i := range finalResults {
		if _, ok := m.pool[finalResults[i].IP]; ok {
			finalResults[i].FromPool = true
		}
	}
	m.candidates = finalResults
	m.testedCount = len(samples)
	m.lastUpdated = &nowISO
	m.lastError = ""
	m.scanning = false
	m.scanPhase = ""

	changeReason := "scan"
	if len(finalResults) > 0 {
		if m.manualOverride && m.currentIP != "" && stage1OK[m.currentIP] {
			// Keep healthy manually pinned IP
		} else {
			m.manualOverride = false
			nextIP, currentUnhealthy := pickBestAutoIPWithStickiness(finalResults, m.currentIP)
			m.currentIP = nextIP
			if currentUnhealthy {
				changeReason = "scan_unhealthy"
			}
		}
	}
	newIP := m.currentIP
	cb := m.onIPChange
	cbDetailed := m.onIPChangeDetailed
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	if len(finalResults) > 0 {
		best := finalResults[0]
		for _, c := range finalResults {
			if c.IP == newIP {
				best = c
				break
			}
		}
		log.Printf("[cfip] scan complete (%d/%d reachable, pool=%d): selected=%s (edge=%dms, google=%dms±%dms, gemini=%s/%s, colo=%s)",
			len(stage1), len(samples), len(m.pool), best.IP, best.LatencyMs, best.GoogleLatencyMs, best.GoogleJitterMs, best.GeminiStatus, best.GeminiRegion, best.Colo)
	}
	if newIP != "" {
		m.emitIPChange(oldIP, newIP, changeReason, cb, cbDetailed)
	}
}

func (m *Manager) boostPeakScanOptionsLocked() {
	if m.opts.SampleCount < 256 {
		m.opts.SampleCount = 256
	}
	if m.opts.Concurrency < 64 {
		m.opts.Concurrency = 64
	}
	if m.opts.Timeout < 2200*time.Millisecond {
		m.opts.Timeout = 2200 * time.Millisecond
	}
}

func shouldEscalatePoolScan(results []IPResult) bool {
	if len(results) == 0 {
		return true
	}
	healthyGemini := 0
	var bestEdge int64 = -1
	var bestGoogle int64 = -1
	for _, r := range results {
		if r.ProxyTested && r.ProxyLossRate >= 1.0 {
			continue
		}
		if bestEdge < 0 || r.LatencyMs < bestEdge {
			bestEdge = r.LatencyMs
		}
		if r.ProxyTested && r.GoogleLatencyMs > 0 && (bestGoogle < 0 || r.GoogleLatencyMs < bestGoogle) {
			bestGoogle = r.GoogleLatencyMs
		}
		if r.GeminiSafe != "restricted" && r.GeminiStatus != "restricted" && r.GeminiStatus != "blocked" && r.LatencyMs <= 450 {
			healthyGemini++
		}
	}
	if healthyGemini < 2 {
		return true
	}
	if bestEdge > 450 {
		return true
	}
	if bestGoogle > 1100 {
		return true
	}
	return false
}

func computeScore(r IPResult) float64 {
	if r.ProxyTested {
		if r.ProxyLossRate >= 1.0 {
			return 20000.0 + float64(r.LatencyMs)
		}
		score := float64(r.GoogleLatencyMs) +
			float64(r.GoogleJitterMs)*0.5 +
			r.ProxyLossRate*2500.0 +
			r.LossRate*800.0 +
			float64(r.LatencyMs)*0.15
		if r.GeminiChecked {
			switch r.GeminiStatus {
			case "available":
				score -= 40.0
			case "unstable":
				score += 1400.0
			case "restricted":
				score += 1500.0
			case "blocked":
				score += 2000.0
			default:
				score += 600.0
			}
		} else if r.GeminiSafe == "restricted" {
			score += 800.0
		}
		return score
	}
	// Keep untested IPs behind reachable proxy-tested IPs, but ahead of 100%-loss proxy IPs.
	score := 10000.0 + float64(r.LatencyMs) + r.LossRate*1500.0
	if r.GeminiSafe == "restricted" {
		score += 800.0
	}
	return score
}

func sortResultsByScore(items []IPResult) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Score != items[j].Score {
			return items[i].Score < items[j].Score
		}
		if items[i].ProxyLossRate != items[j].ProxyLossRate {
			return items[i].ProxyLossRate < items[j].ProxyLossRate
		}
		if items[i].LossRate != items[j].LossRate {
			return items[i].LossRate < items[j].LossRate
		}
		if items[i].LatencyMs != items[j].LatencyMs {
			return items[i].LatencyMs < items[j].LatencyMs
		}
		return items[i].IP < items[j].IP
	})
}

func slash24Key(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", ip4[0], ip4[1], ip4[2])
}

func selectDiverseResults(sorted []IPResult, limit, maxPerCIDR int) []IPResult {
	if limit <= 0 || len(sorted) == 0 {
		return nil
	}
	if len(sorted) <= limit {
		out := make([]IPResult, len(sorted))
		copy(out, sorted)
		return out
	}

	selected := make([]IPResult, 0, limit)
	usedIP := make(map[string]bool, limit)
	usedSlash24 := make(map[string]bool, limit)
	cidrCounts := make(map[string]int, 16)

	canAdd := func(r IPResult, enforceCIDR, enforceSlash24 bool) bool {
		if usedIP[r.IP] {
			return false
		}
		if enforceCIDR && r.CIDR != "" && cidrCounts[r.CIDR] >= maxPerCIDR {
			return false
		}
		if enforceSlash24 {
			if s24 := slash24Key(r.IP); s24 != "" && usedSlash24[s24] {
				return false
			}
		}
		return true
	}

	add := func(r IPResult) {
		selected = append(selected, r)
		usedIP[r.IP] = true
		if r.CIDR != "" {
			cidrCounts[r.CIDR]++
		}
		if s24 := slash24Key(r.IP); s24 != "" {
			usedSlash24[s24] = true
		}
	}

	// Pass 1a: Best IP per distinct Colo.
	seenColo := make(map[string]bool)
	for _, r := range sorted {
		if len(selected) >= limit {
			break
		}
		if r.Colo == "" || seenColo[r.Colo] {
			continue
		}
		seenColo[r.Colo] = true
		if canAdd(r, true, false) {
			add(r)
		}
	}

	// Pass 1b: Best IP per distinct CIDR.
	for _, r := range sorted {
		if len(selected) >= limit {
			break
		}
		if r.CIDR == "" || cidrCounts[r.CIDR] > 0 {
			continue
		}
		if canAdd(r, true, false) {
			add(r)
		}
	}

	// Pass 2: Fill remaining slots respecting per-CIDR cap and distinct /24 prefixes.
	for _, enforceS24 := range []bool{true, false} {
		for _, r := range sorted {
			if len(selected) >= limit {
				break
			}
			if canAdd(r, true, enforceS24) {
				add(r)
			}
		}
	}

	// Pass 3: Relax per-CIDR cap if still under limit.
	for _, r := range sorted {
		if len(selected) >= limit {
			break
		}
		if canAdd(r, false, false) {
			add(r)
		}
	}

	sortResultsByScore(selected)
	return selected
}

// applyColoGeminiContamination detects Cloudflare PoPs (Colos) whose shared egress IP pool
// is contaminated with Gemini-restricted or blocked regions, and downgrades "available" results
// in those Colos to "unstable" so they are not selected as reliable Gemini nodes.
func applyColoGeminiContamination(results []IPResult) {
	type coloStats struct {
		checkedIPs       int
		restrictedIPs    int
		blockedIPs       int
		restrictedRegion string
	}
	statsByColo := make(map[string]*coloStats)
	for _, r := range results {
		if !r.GeminiChecked || strings.TrimSpace(r.Colo) == "" {
			continue
		}
		colo := strings.ToUpper(strings.TrimSpace(r.Colo))
		st := statsByColo[colo]
		if st == nil {
			st = &coloStats{}
			statsByColo[colo] = st
		}
		st.checkedIPs++
		switch r.GeminiStatus {
		case "restricted":
			st.restrictedIPs++
			if st.restrictedRegion == "" && r.GeminiRegion != "" {
				st.restrictedRegion = r.GeminiRegion
			}
		case "blocked":
			st.blockedIPs++
		}
	}

	contaminated := make(map[string]string)
	for colo, st := range statsByColo {
		if st.restrictedIPs >= 1 || st.blockedIPs >= 2 ||
			(st.blockedIPs >= 1 && st.checkedIPs >= 2 && float64(st.blockedIPs)/float64(st.checkedIPs) >= 0.34) {
			contaminated[colo] = st.restrictedRegion
		}
	}
	if len(contaminated) == 0 {
		return
	}

	for i := range results {
		if !results[i].GeminiChecked || strings.TrimSpace(results[i].Colo) == "" {
			continue
		}
		colo := strings.ToUpper(strings.TrimSpace(results[i].Colo))
		rr, ok := contaminated[colo]
		if !ok {
			continue
		}
		if results[i].GeminiStatus == "available" {
			results[i].GeminiStatus = "unstable"
			if rr != "" && !strings.Contains(results[i].GeminiRegion, rr) {
				if results[i].GeminiRegion == "" {
					results[i].GeminiRegion = rr
				} else {
					results[i].GeminiRegion = results[i].GeminiRegion + "/" + rr
				}
			}
		}
	}
}

func pickBestAutoIP(results []IPResult) string {
	if len(results) == 0 {
		return ""
	}
	var usable []IPResult
	for _, r := range results {
		if r.ProxyTested && r.ProxyLossRate >= 1.0 {
			continue
		}
		usable = append(usable, r)
	}
	if len(usable) == 0 {
		usable = results
	}

	bestTier := geminiTier(usable[0])
	for _, r := range usable[1:] {
		if t := geminiTier(r); t < bestTier {
			bestTier = t
		}
	}

	var best *IPResult
	for i := range usable {
		if geminiTier(usable[i]) != bestTier {
			continue
		}
		if best == nil || usable[i].Score < best.Score {
			best = &usable[i]
		}
	}
	if best != nil {
		return best.IP
	}
	return usable[0].IP
}

func pickBestAutoIPWithStickiness(results []IPResult, currentIP string) (ip string, currentUnhealthy bool) {
	bestIP := pickBestAutoIP(results)
	if bestIP == "" {
		return "", false
	}
	if currentIP == "" {
		return bestIP, true
	}

	var cur, best *IPResult
	for i := range results {
		if results[i].IP == currentIP {
			cur = &results[i]
		}
		if results[i].IP == bestIP {
			best = &results[i]
		}
	}
	if cur == nil {
		return bestIP, true
	}
	if (cur.ProxyTested && cur.ProxyLossRate >= 0.25) || cur.GeminiSafe == "restricted" ||
		(best != nil && geminiTier(*cur) > geminiTier(*best)) {
		return bestIP, true
	}
	if best != nil && best.IP != cur.IP && best.Score < cur.Score*0.85 && (cur.Score-best.Score) >= 100.0 {
		return bestIP, false
	}
	return currentIP, false
}

func (m *Manager) updatePoolLocked(results []IPResult, testedSet map[string]bool, now time.Time, proxyProbeEnabled bool) {
	if m.pool == nil {
		m.pool = make(map[string]*PoolEntry)
	}
	nowISO := now.Format(time.RFC3339)
	const ewmaAlpha = 0.6

	hasProxyReachable := false
	if proxyProbeEnabled {
		for _, r := range results {
			if r.ProxyTested && r.ProxyLossRate < 1.0 {
				hasProxyReachable = true
				break
			}
		}
	}

	healthySeen := make(map[string]bool, len(results))
	for _, r := range results {
		var healthy bool
		if hasProxyReachable {
			healthy = r.LossRate < 1.0 && r.ProxyTested && r.ProxyLossRate < 1.0
		} else {
			healthy = r.LossRate < 1.0 && (!r.ProxyTested || r.ProxyLossRate < 1.0)
		}
		if !healthy {
			continue
		}
		healthySeen[r.IP] = true
		geminiRestricted := r.GeminiChecked && r.GeminiSafe == "restricted"
		if entry, exists := m.pool[r.IP]; exists {
			entry.CIDR = r.CIDR
			entry.Colo = r.Colo
			entry.CountryCode = r.CountryCode
			entry.Location = r.Location
			entry.LatencyMs = r.LatencyMs
			if r.ProxyTested {
				entry.GoogleLatencyMs = r.GoogleLatencyMs
				entry.GoogleJitterMs = r.GoogleJitterMs
				entry.ProxyLossRate = r.ProxyLossRate
				entry.ProxyTested = true
			}
			if r.GeminiChecked {
				entry.GeminiStatus = r.GeminiStatus
				entry.GeminiRegion = r.GeminiRegion
				entry.GeminiChecked = true
			}
			entry.GeminiSafe = r.GeminiSafe
			if entry.Score > 0 {
				entry.Score = ewmaAlpha*r.Score + (1.0-ewmaAlpha)*entry.Score
			} else {
				entry.Score = r.Score
			}
			entry.LastTestedAt = nowISO
			if geminiRestricted {
				if r.IP != m.currentIP {
					delete(m.pool, r.IP)
				} else {
					entry.ConsecutiveFails++
				}
			} else {
				entry.SuccessCount++
				entry.ConsecutiveFails = 0
				entry.LastGoodAt = nowISO
			}
		} else if !geminiRestricted {
			m.pool[r.IP] = &PoolEntry{
				IP:              r.IP,
				CIDR:            r.CIDR,
				Colo:            r.Colo,
				CountryCode:     r.CountryCode,
				Location:        r.Location,
				Score:           r.Score,
				LatencyMs:       r.LatencyMs,
				GoogleLatencyMs: r.GoogleLatencyMs,
				GoogleJitterMs:  r.GoogleJitterMs,
				ProxyLossRate:   r.ProxyLossRate,
				GeminiStatus:    r.GeminiStatus,
				GeminiRegion:    r.GeminiRegion,
				GeminiSafe:      r.GeminiSafe,
				GeminiChecked:   r.GeminiChecked,
				ProxyTested:     r.ProxyTested,
				SuccessCount:    1,
				LastTestedAt:    nowISO,
				LastGoodAt:      nowISO,
			}
		}
	}

	const maxPoolAge = 7 * 24 * time.Hour
	for ip, entry := range m.pool {
		if testedSet[ip] && !healthySeen[ip] {
			entry.ConsecutiveFails++
			entry.Score += 400
			entry.LastTestedAt = nowISO
		}
		if ip == m.currentIP {
			continue
		}
		if entry.ConsecutiveFails >= 3 {
			delete(m.pool, ip)
			continue
		}
		if ts, err := time.Parse(time.RFC3339, entry.LastGoodAt); err == nil && now.Sub(ts) > maxPoolAge {
			delete(m.pool, ip)
		}
	}

	maxSize := m.opts.PoolMaxSize
	if maxSize <= 0 {
		maxSize = 64
	}
	if len(m.pool) > maxSize {
		entries := make([]*PoolEntry, 0, len(m.pool))
		for _, e := range m.pool {
			entries = append(entries, e)
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IP == m.currentIP {
				return true
			}
			if entries[j].IP == m.currentIP {
				return false
			}
			return entries[i].Score < entries[j].Score
		})
		for i := maxSize; i < len(entries); i++ {
			delete(m.pool, entries[i].IP)
		}
	}
}

func (m *Manager) probeBatch(ctx context.Context, ips []string) []IPResult {
	if len(ips) == 0 {
		return nil
	}
	m.mu.RLock()
	conc := m.opts.Concurrency
	m.mu.RUnlock()
	if conc <= 0 {
		conc = 48
	}
	workers := min(conc, len(ips))
	jobs := make(chan string, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var mu sync.Mutex
	results := make([]IPResult, 0, len(ips))
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				if res, err := m.probeOneIP(ctx, ip); err == nil {
					mu.Lock()
					results = append(results, res)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func (m *Manager) probeOneIP(ctx context.Context, ip string) (IPResult, error) {
	start := time.Now()
	m.mu.RLock()
	timeout := m.opts.Timeout
	probePort := m.probePort
	insecureSkip := m.insecureSkipVerify
	testHost := m.opts.TestHost
	m.mu.RUnlock()
	if timeout <= 0 {
		timeout = 1800 * time.Millisecond
	}
	if testHost == "" {
		testHost = "speed.cloudflare.com"
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := &net.Dialer{Timeout: timeout}
	rawConn, err := d.DialContext(probeCtx, "tcp", net.JoinHostPort(ip, probePort))
	if err != nil {
		return IPResult{}, err
	}
	defer rawConn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         testHost,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: insecureSkip,
	})
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return IPResult{}, err
	}
	defer tlsConn.Close()

	req := fmt.Sprintf("GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nUser-Agent: smartpac-cfip/1.0\r\nConnection: close\r\n\r\n", testHost)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return IPResult{}, err
	}

	br := bufio.NewReaderSize(tlsConn, 4096)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return IPResult{}, err
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.") || !strings.Contains(statusLine, " 200 ") {
		return IPResult{}, fmt.Errorf("unexpected HTTP status %q", strings.TrimSpace(statusLine))
	}

	// Skip headers
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return IPResult{}, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(br, 4096))
	colo := extractTraceField(string(bodyBytes), "colo")

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return IPResult{
		IP:        ip,
		LatencyMs: ms,
		Colo:      colo,
		TestedAt:  time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func extractTraceField(body, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func (m *Manager) sampleCandidateIPs(poolOnly bool) ([]string, map[string]bool) {
	m.mu.RLock()
	sampleCount := m.opts.SampleCount
	if sampleCount <= 0 {
		sampleCount = 208
	}
	currentIP := m.currentIP
	poolEntries := make([]*PoolEntry, 0, len(m.pool))
	for _, e := range m.pool {
		poolEntries = append(poolEntries, e)
	}
	prevCands := make([]IPResult, len(m.candidates))
	copy(prevCands, m.candidates)
	scanCIDRs := make([]*net.IPNet, len(m.scanCIDRs))
	copy(scanCIDRs, m.scanCIDRs)
	m.mu.RUnlock()

	sort.Slice(poolEntries, func(i, j int) bool {
		return poolEntries[i].Score < poolEntries[j].Score
	})

	poolSet := make(map[string]bool, len(poolEntries)+1)
	seen := make(map[string]struct{}, sampleCount+16)
	seenSlash24 := make(map[string]struct{}, sampleCount+16)
	out := make([]string, 0, sampleCount+16)

	addIP := func(ip string) bool {
		if ip == "" {
			return false
		}
		if _, ok := seen[ip]; ok {
			return false
		}
		seen[ip] = struct{}{}
		if s24 := slash24Key(ip); s24 != "" {
			seenSlash24[s24] = struct{}{}
		}
		out = append(out, ip)
		return true
	}

	if currentIP != "" {
		addIP(currentIP)
	}
	for _, e := range poolEntries {
		poolSet[e.IP] = true
		if len(out) >= sampleCount && !poolOnly {
			break
		}
		addIP(e.IP)
	}
	if poolOnly && len(out) > 0 {
		return out, poolSet
	}

	// If pool is empty (fresh start), seed from previous candidates if any.
	if len(poolEntries) == 0 {
		for _, c := range prevCands {
			if len(out) >= sampleCount {
				break
			}
			addIP(c.IP)
		}
	}

	if len(scanCIDRs) == 0 {
		return out, poolSet
	}

	// 25% of remaining sample budget: /24 neighborhood exploration around top pool & Asia-Pacific IPs.
	remaining := sampleCount - len(out)
	if remaining > 0 && len(poolEntries) > 0 {
		neighborBudget := remaining / 4
		var seedPrefixes []string
		seenPrefix := make(map[string]bool)
		// Prioritize Asia-Pacific pool entries first, then top-scored pool entries.
		for _, wantAPAC := range []bool{true, false} {
			for _, e := range poolEntries {
				if e.GeminiSafe == "restricted" {
					continue
				}
				if wantAPAC && !IsAsiaPacificCountry(e.CountryCode) {
					continue
				}
				if s24 := slash24Key(e.IP); s24 != "" && !seenPrefix[s24] {
					seenPrefix[s24] = true
					seedPrefixes = append(seedPrefixes, s24)
					if len(seedPrefixes) >= 12 {
						break
					}
				}
			}
			if len(seedPrefixes) >= 12 {
				break
			}
		}
		if len(seedPrefixes) > 0 && neighborBudget > 0 {
			addedNeighbor := 0
			for round := 0; addedNeighbor < neighborBudget && round < 4; round++ {
				for _, prefix := range seedPrefixes {
					if addedNeighbor >= neighborBudget || len(out) >= sampleCount {
						break
					}
					for attempt := 0; attempt < 6; attempt++ {
						ip := fmt.Sprintf("%s.%d", prefix, 1+rand.IntN(254))
						if _, dup := seen[ip]; !dup && addIP(ip) {
							addedNeighbor++
							break
						}
					}
				}
			}
		}
	}

	// 75% of remaining budget: uniform round-robin exploration across all scanCIDRs.
	rand.Shuffle(len(scanCIDRs), func(i, j int) {
		scanCIDRs[i], scanCIDRs[j] = scanCIDRs[j], scanCIDRs[i]
	})

	maxRounds := (sampleCount/len(scanCIDRs) + 3) * 2
	for round := 0; len(out) < sampleCount && round < maxRounds; round++ {
		addedThisRound := false
		for _, n := range scanCIDRs {
			if len(out) >= sampleCount {
				break
			}
			var picked string
			for attempt := 0; attempt < 6; attempt++ {
				ip := randomUsableIP(n)
				if ip == "" {
					break
				}
				if _, dup := seen[ip]; dup {
					continue
				}
				if s24 := slash24Key(ip); s24 != "" {
					if _, dup24 := seenSlash24[s24]; dup24 && attempt < 4 {
						continue
					}
				}
				picked = ip
				break
			}
			if picked != "" && addIP(picked) {
				addedThisRound = true
			}
		}
		if !addedThisRound {
			break
		}
	}
	return out, poolSet
}

func randomUsableIP(n *net.IPNet) string {
	ip4 := n.IP.To4()
	if ip4 == nil {
		return ""
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones >= 31 {
		return ""
	}
	base := binary.BigEndian.Uint32(ip4)
	hostCount := uint32(1) << (32 - ones)
	if hostCount <= 2 {
		return ""
	}

	for attempt := 0; attempt < 8; attempt++ {
		offset := 1 + rand.Uint32N(hostCount-2)
		candidate := base + offset
		lastOctet := byte(candidate)
		if lastOctet == 0 || lastOctet == 255 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], candidate)
		return net.IP(b[:]).String()
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], base+1)
	return net.IP(b[:]).String()
}

func (m *Manager) loadCache() {
	m.mu.RLock()
	cacheFile := m.opts.CacheFile
	testHost := m.opts.TestHost
	m.mu.RUnlock()
	if cacheFile == "" {
		return
	}
	raw, err := os.ReadFile(cacheFile)
	if err != nil {
		return
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if (st.TestHost != "" && st.TestHost != testHost) || (st.TestHost == "" && testHost != "speed.cloudflare.com") {
		return
	}
	m.mu.Lock()
	m.currentIP = st.CurrentIP
	m.manualOverride = st.ManualOverride
	m.lastUpdated = st.LastUpdated
	m.testedCount = st.TestedCount
	m.candidates = st.Candidates
	if m.pool == nil {
		m.pool = make(map[string]*PoolEntry)
	}
	if len(st.Pool) > 0 {
		for i := range st.Pool {
			e := st.Pool[i]
			if e.IP != "" {
				cp := e
				m.pool[e.IP] = &cp
			}
		}
	} else if len(st.Candidates) > 0 {
		nowISO := time.Now().UTC().Format(time.RFC3339)
		for _, c := range st.Candidates {
			if c.IP == "" {
				continue
			}
			score := c.Score
			if score == 0 {
				score = computeScore(c)
			}
			lastAt := c.TestedAt
			if lastAt == "" {
				lastAt = nowISO
			}
			m.pool[c.IP] = &PoolEntry{
				IP:           c.IP,
				CIDR:         c.CIDR,
				Colo:         c.Colo,
				CountryCode:  c.CountryCode,
				Location:     c.Location,
				Score:        score,
				LatencyMs:    c.LatencyMs,
				GeminiSafe:   c.GeminiSafe,
				SuccessCount: 1,
				LastTestedAt: lastAt,
				LastGoodAt:   lastAt,
			}
		}
	}
	for i := range m.candidates {
		m.enrichResultLocked(&m.candidates[i])
	}
	m.mu.Unlock()
}

func (m *Manager) saveCacheLocked() error {
	if m.opts.CacheFile == "" {
		return nil
	}
	poolSlice := make([]PoolEntry, 0, len(m.pool))
	for _, e := range m.pool {
		poolSlice = append(poolSlice, *e)
	}
	sort.Slice(poolSlice, func(i, j int) bool {
		return poolSlice[i].Score < poolSlice[j].Score
	})
	st := persistedState{
		TestHost:       m.opts.TestHost,
		CurrentIP:      m.currentIP,
		ManualOverride: m.manualOverride,
		LastUpdated:    m.lastUpdated,
		TestedCount:    m.testedCount,
		Candidates:     m.candidates,
		Pool:           poolSlice,
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(m.opts.CacheFile)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp := m.opts.CacheFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.opts.CacheFile); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(m.opts.CacheFile)
			return os.Rename(tmp, m.opts.CacheFile)
		}
		return err
	}
	return nil
}

// ParseLatencyMs parses a latency string (helper for tests/diagnostics).
func ParseLatencyMs(s string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
}
