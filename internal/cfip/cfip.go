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

// DefaultCIDRsV6 lists Cloudflare's official IPv6 CIDR ranges (https://www.cloudflare.com/ips-v6).
var DefaultCIDRsV6 = []string{
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// DefaultScanCIDRsV6 excludes the legacy infrastructure range (2400:cb00::/32)
// when sampling IPv6 proxy edge IPs.
var DefaultScanCIDRsV6 = []string{
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

const (
	defaultGeminiCacheTTL              = 3 * time.Hour
	defaultGeminiEarlyStopCount        = 5
	defaultGeminiEarlyStopMaxLatencyMs = 1200
	defaultGeminiMaxLiveProbes         = 12
	defaultGeminiMaxLiveProbesForce    = 20
	defaultIPv6ProbeCacheTTL           = 5 * time.Minute
	defaultIPv6ProbeTimeout            = 1200 * time.Millisecond
)

var (
	defaultParsedCIDRs       []*net.IPNet
	defaultParsedScanCIDRs   []*net.IPNet
	defaultParsedCIDRsV6     []*net.IPNet
	defaultParsedScanCIDRsV6 []*net.IPNet
	defaultParsedAllCIDRs    []*net.IPNet
	cfDNSv6Prefix            *net.IPNet
)

func init() {
	defaultParsedCIDRs = parseCIDRList(DefaultCIDRs)
	defaultParsedScanCIDRs = parseCIDRList(DefaultScanCIDRs)
	defaultParsedCIDRsV6 = parseCIDRList(DefaultCIDRsV6)
	defaultParsedScanCIDRsV6 = parseCIDRList(DefaultScanCIDRsV6)
	defaultParsedAllCIDRs = make([]*net.IPNet, 0, len(defaultParsedCIDRs)+len(defaultParsedCIDRsV6))
	defaultParsedAllCIDRs = append(defaultParsedAllCIDRs, defaultParsedCIDRs...)
	defaultParsedAllCIDRs = append(defaultParsedAllCIDRs, defaultParsedCIDRsV6...)
	_, cfDNSv6Prefix, _ = net.ParseCIDR("2606:4700:4700::/48")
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
	IPv6Enabled      bool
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
	IPVersion       int     `json:"ipVersion,omitempty"`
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
	GeminiCheckedAt string  `json:"geminiCheckedAt,omitempty"`
	GeminiCached    bool    `json:"geminiCached,omitempty"`
	Score           float64 `json:"score,omitempty"`
	FromPool        bool    `json:"fromPool,omitempty"`
	TestedAt        string  `json:"testedAt"`
}

// PoolEntry stores long-lived historical performance for an elite cached Cloudflare IP.
type PoolEntry struct {
	IP               string  `json:"ip"`
	IPVersion        int     `json:"ipVersion,omitempty"`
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
	GeminiCheckedAt  string  `json:"geminiCheckedAt,omitempty"`
	ProxyTested      bool    `json:"proxyTested,omitempty"`
	SuccessCount     int     `json:"successCount"`
	ConsecutiveFails int     `json:"consecutiveFails"`
	LastTestedAt     string  `json:"lastTestedAt"`
	LastGoodAt       string  `json:"lastGoodAt"`
}

// Snapshot exposes current Cloudflare optimal IP state for the dashboard API.
type Snapshot struct {
	Enabled                bool       `json:"enabled"`
	IPv6Enabled            bool       `json:"ipv6Enabled"`
	IPv6Available          bool       `json:"ipv6Available"`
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

func ipVersionOf(ip net.IP) int {
	if ip == nil {
		return 0
	}
	if ip.To4() != nil {
		return 4
	}
	if ip.To16() != nil {
		return 6
	}
	return 0
}

func ipVersionString(ipStr string) int {
	clean := strings.Trim(strings.TrimSpace(ipStr), "[]")
	if clean == "" {
		return 0
	}
	return ipVersionOf(net.ParseIP(clean))
}

// IsCloudflareIP reports whether ip belongs to Cloudflare's official IPv4 or IPv6 CIDR ranges.
func IsCloudflareIP(ip net.IP) bool {
	return isIPInNets(ip, defaultParsedAllCIDRs)
}

// IsCloudflareIPString reports whether s parses as an IP inside Cloudflare's official IPv4 or IPv6 CIDR ranges.
func IsCloudflareIPString(s string) bool {
	clean := strings.Trim(strings.TrimSpace(s), "[]")
	ip := net.ParseIP(clean)
	if ip == nil {
		return false
	}
	return IsCloudflareIP(ip)
}

func isIPInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		for _, n := range nets {
			if n.IP.To4() != nil && n.Contains(ip4) {
				return true
			}
		}
		return false
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	for _, n := range nets {
		if n.IP.To4() == nil && n.Contains(ip16) {
			return true
		}
	}
	return false
}

// IsCloudflareHost resolves host (if not already an IP literal) across IPv4 and IPv6
// and reports whether it belongs to Cloudflare.
func IsCloudflareHost(ctx context.Context, host string) (bool, error) {
	return isHostInNets(ctx, host, defaultParsedAllCIDRs)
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
	type lookupRes struct {
		ips []net.IP
		err error
	}
	ch := make(chan lookupRes, 2)
	for _, network := range []string{"ip4", "ip6"} {
		go func(netw string) {
			ips, err := net.DefaultResolver.LookupIP(ctx, netw, clean)
			ch <- lookupRes{ips: ips, err: err}
		}(network)
	}
	var firstErr error
	anyOK := false
	for i := 0; i < 2; i++ {
		res := <-ch
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		anyOK = true
		for _, ip := range res.ips {
			if isIPInNets(ip, nets) {
				return true, nil
			}
		}
	}
	if !anyOK && firstErr != nil {
		return false, firstErr
	}
	return false, nil
}

// Manager discovers, benchmarks, persists, and rotates Cloudflare optimal edge IPs.
type Manager struct {
	mu                 sync.RWMutex
	opts               Options
	cidrs              []*net.IPNet
	scanCIDRs          []*net.IPNet
	scanCIDRsV6        []*net.IPNet
	ipv6Available      bool
	ipv6CheckedAt      time.Time
	scanning           bool
	scanPhase          string
	currentIP          string
	manualOverride     bool
	lastUpdated        *string
	lastError          string
	testedCount        int
	candidates         []IPResult
	pool               map[string]*PoolEntry
	failCounts         map[string]int
	failedUntil        map[string]time.Time
	onIPChange         func(oldIP, newIP string)
	onIPChangeDetailed func(oldIP, newIP, reason string)
	proxyDialer        func(ctx context.Context, cfIP, network, address string) (net.Conn, error)
	optsChangedCh      chan struct{}

	// test hooks and tuning knobs (zero values use production defaults)
	probePort            string
	insecureSkipVerify   bool
	lookupHostFn         func(ctx context.Context, host string) (bool, error)
	ipv6ProbeFn          func(ctx context.Context) bool
	geminiCheckFn        func(ctx context.Context, dialFn func(ctx context.Context, network, address string) (net.Conn, error), targetURL string, insecureSkipVerify bool) GeminiCheckResult
	googleTestURL        string
	geminiTestURL        string
	googleRoundDelay     time.Duration
	geminiCacheTTL       time.Duration
	geminiEarlyStopCount int
	geminiMaxLiveProbes  int
}

// NewManager creates a Manager and loads any persisted optimal IP cache from disk.
func NewManager(opts Options) *Manager {
	opts = opts.withDefaults()
	cidrs, scanCIDRs, scanCIDRsV6 := buildCIDRSets(opts.CustomCIDRs)

	m := &Manager{
		opts:                 opts,
		cidrs:                cidrs,
		scanCIDRs:            scanCIDRs,
		scanCIDRsV6:          scanCIDRsV6,
		pool:                 make(map[string]*PoolEntry),
		failCounts:           make(map[string]int),
		failedUntil:          make(map[string]time.Time),
		optsChangedCh:        make(chan struct{}, 1),
		probePort:            "443",
		googleTestURL:        defaultGoogleProbeURL,
		geminiTestURL:        defaultGeminiCheckURL,
		googleRoundDelay:     200 * time.Millisecond,
		geminiCacheTTL:       defaultGeminiCacheTTL,
		geminiEarlyStopCount: defaultGeminiEarlyStopCount,
		geminiMaxLiveProbes:  defaultGeminiMaxLiveProbes,
	}
	m.loadCache()
	return m
}

func buildCIDRSets(customCIDRs []string) (allCIDRs []*net.IPNet, scanCIDRsV4 []*net.IPNet, scanCIDRsV6 []*net.IPNet) {
	allCIDRs = make([]*net.IPNet, 0, len(defaultParsedAllCIDRs)+len(customCIDRs))
	allCIDRs = append(allCIDRs, defaultParsedAllCIDRs...)
	scanCIDRsV4 = append([]*net.IPNet(nil), defaultParsedScanCIDRs...)
	scanCIDRsV6 = append([]*net.IPNet(nil), defaultParsedScanCIDRsV6...)
	if len(customCIDRs) > 0 {
		custom := parseCIDRList(customCIDRs)
		allCIDRs = append(allCIDRs, custom...)
		for _, n := range custom {
			if n.IP.To4() != nil {
				scanCIDRsV4 = append(scanCIDRsV4, n)
			} else {
				scanCIDRsV6 = append(scanCIDRsV6, n)
			}
		}
	}
	return allCIDRs, scanCIDRsV4, scanCIDRsV6
}

// UpdateOptions dynamically updates Cloudflare optimal IP settings in a thread-safe way.
func (m *Manager) UpdateOptions(opts Options) {
	opts = opts.withDefaults()
	cidrs, scanCIDRs, scanCIDRsV6 := buildCIDRSets(opts.CustomCIDRs)

	m.mu.Lock()
	wasEnabled := m.opts.Enabled
	wasIPv6 := m.opts.IPv6Enabled
	if opts.CacheFile == "" {
		opts.CacheFile = m.opts.CacheFile
	}
	if opts.TestHost == "" {
		opts.TestHost = m.opts.TestHost
	}
	m.opts = opts
	m.cidrs = cidrs
	m.scanCIDRs = scanCIDRs
	m.scanCIDRsV6 = scanCIDRsV6
	if !opts.IPv6Enabled {
		m.ipv6Available = false
		m.ipv6CheckedAt = time.Time{}
	} else if !wasIPv6 {
		m.ipv6CheckedAt = time.Time{}
	}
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
	clean := strings.Trim(strings.TrimSpace(ipStr), "[]")
	ip := net.ParseIP(clean)
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		for _, n := range m.scanCIDRs {
			if n.IP.To4() != nil && n.Contains(ip4) {
				return n.String()
			}
		}
		for _, n := range m.cidrs {
			if n.IP.To4() != nil && n.Contains(ip4) {
				return n.String()
			}
		}
		return ""
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	for _, n := range m.scanCIDRsV6 {
		if n.IP.To4() == nil && n.Contains(ip16) {
			return n.String()
		}
	}
	for _, n := range m.cidrs {
		if n.IP.To4() == nil && n.Contains(ip16) {
			return n.String()
		}
	}
	return ""
}

func (m *Manager) enrichResultLocked(r *IPResult) {
	if r == nil {
		return
	}
	if r.IPVersion == 0 {
		r.IPVersion = ipVersionString(r.IP)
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
	return m.triggerScanMode(false, false)
}

// TriggerForceScan launches an asynchronous full scan that bypasses Gemini TTL caching
// and refreshes local IPv6 connectivity detection.
func (m *Manager) TriggerForceScan() bool {
	return m.triggerScanMode(false, true)
}

// TriggerPoolScan launches an asynchronous fast re-benchmark of the elite cached pool.
// If the pool is empty, it falls back to a full scan.
func (m *Manager) TriggerPoolScan() bool {
	return m.triggerScanMode(true, false)
}

func (m *Manager) triggerScanMode(poolOnly, forceRefresh bool) bool {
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
		m.runScanWithOptions(context.Background(), poolOnly, poolOnly, forceRefresh)
	}()
	return true
}

// SelectIP manually pins a specific IPv4 or IPv6 address (or clears manual override when ip == "").
func (m *Manager) SelectIP(ip string) error {
	trimmed := strings.Trim(strings.TrimSpace(ip), "[]")
	if trimmed != "" {
		parsed := net.ParseIP(trimmed)
		if parsed == nil {
			return fmt.Errorf("invalid IP address %q", ip)
		}
		if ip4 := parsed.To4(); ip4 != nil {
			trimmed = ip4.String()
		} else {
			trimmed = parsed.String()
		}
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

	cidrCount := len(m.scanCIDRs)
	if m.opts.IPv6Enabled && m.ipv6Available {
		cidrCount += len(m.scanCIDRsV6)
	}

	return Snapshot{
		Enabled:                m.opts.Enabled,
		IPv6Enabled:            m.opts.IPv6Enabled,
		IPv6Available:          m.ipv6Available,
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
		CIDRCount:              cidrCount,
		PoolSize:               len(m.pool),
		ProxyProbeEnabled:      m.proxyDialer != nil,
		Candidates:             cands,
	}
}

func (m *Manager) detectIPv6Connectivity(ctx context.Context, forceRefresh bool) bool {
	m.mu.RLock()
	enabled := m.opts.IPv6Enabled
	cachedAvail := m.ipv6Available
	checkedAt := m.ipv6CheckedAt
	probeFn := m.ipv6ProbeFn
	m.mu.RUnlock()

	if !enabled {
		m.mu.Lock()
		m.ipv6Available = false
		m.mu.Unlock()
		return false
	}
	if !forceRefresh && !checkedAt.IsZero() && time.Since(checkedAt) < defaultIPv6ProbeCacheTTL {
		return cachedAvail
	}

	var avail bool
	if probeFn != nil {
		avail = probeFn(ctx)
	} else {
		avail = probePublicIPv6(ctx, defaultIPv6ProbeTimeout)
	}

	m.mu.Lock()
	m.ipv6Available = avail
	m.ipv6CheckedAt = time.Now()
	m.mu.Unlock()
	return avail
}

func probePublicIPv6(ctx context.Context, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = defaultIPv6ProbeTimeout
	}
	targets := []string{
		"[2606:4700:4700::1111]:443",
		"[2400:3200::1]:53",
		"[2001:4860:4860::8888]:443",
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resCh := make(chan bool, len(targets))
	for _, target := range targets {
		go func(addr string) {
			d := &net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(probeCtx, "tcp6", addr)
			if err == nil {
				_ = conn.Close()
				resCh <- true
				return
			}
			resCh <- false
		}(target)
	}

	for range targets {
		if <-resCh {
			cancel()
			return true
		}
	}
	return false
}

type geminiQuotaTracker struct {
	mu                sync.Mutex
	forceRefresh      bool
	now               time.Time
	ttl               time.Duration
	earlyStopTarget   int
	maxLiveProbes     int
	liveProbes        int
	tier0Count        int
	tier0Colos        map[string]struct{}
	tier0Prefixes     map[string]struct{}
	contaminatedColos map[string]string
	poolFresh         map[string]PoolEntry
}

func (m *Manager) newGeminiQuotaTrackerLocked(now time.Time, forceRefresh bool) *geminiQuotaTracker {
	ttl := m.geminiCacheTTL
	if ttl <= 0 {
		ttl = defaultGeminiCacheTTL
	}
	earlyStop := m.geminiEarlyStopCount
	if earlyStop <= 0 {
		earlyStop = defaultGeminiEarlyStopCount
	}
	maxProbes := m.geminiMaxLiveProbes
	if maxProbes <= 0 {
		maxProbes = defaultGeminiMaxLiveProbes
	}
	if forceRefresh && maxProbes < defaultGeminiMaxLiveProbesForce {
		maxProbes = defaultGeminiMaxLiveProbesForce
	}

	contaminated := make(map[string]string)
	poolFresh := make(map[string]PoolEntry, len(m.pool))
	for ip, e := range m.pool {
		if e == nil {
			continue
		}
		colo := strings.ToUpper(strings.TrimSpace(e.Colo))
		if e.GeminiChecked && colo != "" &&
			(e.GeminiStatus == "restricted" || e.GeminiStatus == "blocked" || e.GeminiStatus == "unstable") {
			contaminated[colo] = e.GeminiRegion
		}
		if e.GeminiChecked && e.GeminiStatus == "available" && e.GeminiCheckedAt != "" {
			poolFresh[ip] = *e
		}
	}

	return &geminiQuotaTracker{
		forceRefresh:      forceRefresh,
		now:               now,
		ttl:               ttl,
		earlyStopTarget:   earlyStop,
		maxLiveProbes:     maxProbes,
		tier0Colos:        make(map[string]struct{}),
		tier0Prefixes:     make(map[string]struct{}),
		contaminatedColos: contaminated,
		poolFresh:         poolFresh,
	}
}

func (t *geminiQuotaTracker) tryReuse(r IPResult) (status, region, checkedAt string, ok bool) {
	if t == nil || t.forceRefresh {
		return "", "", "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	entry, exists := t.poolFresh[r.IP]
	if !exists || !entry.GeminiChecked || entry.GeminiStatus != "available" || entry.GeminiCheckedAt == "" {
		return "", "", "", false
	}
	ts, err := time.Parse(time.RFC3339, entry.GeminiCheckedAt)
	if err != nil {
		return "", "", "", false
	}
	age := t.now.Sub(ts)
	if age < 0 || age > t.ttl {
		return "", "", "", false
	}

	colo := strings.ToUpper(strings.TrimSpace(r.Colo))
	if colo == "" {
		colo = strings.ToUpper(strings.TrimSpace(entry.Colo))
	}
	if colo != "" {
		if _, bad := t.contaminatedColos[colo]; bad {
			return "", "", "", false
		}
	}
	return entry.GeminiStatus, entry.GeminiRegion, entry.GeminiCheckedAt, true
}

func (t *geminiQuotaTracker) acquireLiveProbeSlot() bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.maxLiveProbes > 0 && t.liveProbes >= t.maxLiveProbes {
		return false
	}
	if !t.forceRefresh && t.earlyStopTarget > 0 && t.tier0Count >= t.earlyStopTarget {
		if len(t.tier0Colos) >= 2 || len(t.tier0Prefixes) >= 3 {
			return false
		}
	}
	t.liveProbes++
	return true
}

func (t *geminiQuotaTracker) record(r IPResult) {
	if t == nil || !r.GeminiChecked {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	colo := strings.ToUpper(strings.TrimSpace(r.Colo))
	switch r.GeminiStatus {
	case "restricted", "blocked":
		if colo != "" {
			t.contaminatedColos[colo] = r.GeminiRegion
		}
	case "available":
		if colo != "" {
			if _, bad := t.contaminatedColos[colo]; bad {
				return
			}
		}
		if r.ProxyLossRate < 1.0 && r.GoogleLatencyMs > 0 && r.GoogleLatencyMs <= defaultGeminiEarlyStopMaxLatencyMs {
			t.tier0Count++
			if colo != "" {
				t.tier0Colos[colo] = struct{}{}
			}
			if pk := prefixKey(r.IP); pk != "" {
				t.tier0Prefixes[pk] = struct{}{}
			}
		}
	}
}

func (m *Manager) runScan(ctx context.Context, poolOnly bool) {
	m.runScanWithOptions(ctx, poolOnly, false, false)
}

func (m *Manager) runScanWithOptions(ctx context.Context, poolOnly, allowEscalate, forceRefresh bool) {
	useIPv6 := m.detectIPv6Connectivity(ctx, forceRefresh)
	samples, poolSet := m.sampleCandidateIPsWithV6(poolOnly, useIPv6)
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
			m.runScanWithOptions(ctx, false, false, forceRefresh)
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
	geminiFn := m.geminiCheckFn
	if geminiFn == nil {
		geminiFn = checkGemini
	}
	geminiTracker := m.newGeminiQuotaTrackerLocked(now, forceRefresh)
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
						if st, reg, checkedAt, reused := geminiTracker.tryReuse(allResults[idx]); reused {
							allResults[idx].GeminiChecked = true
							allResults[idx].GeminiStatus = st
							allResults[idx].GeminiRegion = reg
							allResults[idx].GeminiCheckedAt = checkedAt
							allResults[idx].GeminiCached = true
							geminiTracker.record(allResults[idx])
						} else if geminiTracker.acquireLiveProbeSlot() {
							gem := geminiFn(ctx, dialFn, geminiURL, insecureSkip)
							allResults[idx].GeminiChecked = true
							allResults[idx].GeminiStatus = gem.Status
							allResults[idx].GeminiRegion = gem.Region
							allResults[idx].GeminiCheckedAt = nowISO
							allResults[idx].GeminiCached = false
							geminiTracker.record(allResults[idx])
						}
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
							if st, reg, checkedAt, reused := geminiTracker.tryReuse(finalResults[i]); reused {
								finalResults[i].GeminiChecked = true
								finalResults[i].GeminiStatus = st
								finalResults[i].GeminiRegion = reg
								finalResults[i].GeminiCheckedAt = checkedAt
								finalResults[i].GeminiCached = true
								geminiTracker.record(finalResults[i])
							} else if geminiTracker.acquireLiveProbeSlot() {
								gem := geminiFn(ctx, dialFn, geminiURL, insecureSkip)
								finalResults[i].GeminiChecked = true
								finalResults[i].GeminiStatus = gem.Status
								finalResults[i].GeminiRegion = gem.Region
								finalResults[i].GeminiCheckedAt = nowISO
								finalResults[i].GeminiCached = false
								geminiTracker.record(finalResults[i])
							}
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
		m.runScanWithOptions(ctx, false, false, forceRefresh)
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

func prefixKey(ipStr string) string {
	clean := strings.Trim(strings.TrimSpace(ipStr), "[]")
	ip := net.ParseIP(clean)
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("v4:%d.%d.%d", ip4[0], ip4[1], ip4[2])
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	return fmt.Sprintf("v6:%02x%02x:%02x%02x:%02x%02x",
		ip16[0], ip16[1], ip16[2], ip16[3], ip16[4], ip16[5])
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
	usedPrefix := make(map[string]bool, limit)
	cidrCounts := make(map[string]int, 16)

	canAdd := func(r IPResult, enforceCIDR, enforcePrefix bool) bool {
		if usedIP[r.IP] {
			return false
		}
		if enforceCIDR && r.CIDR != "" && cidrCounts[r.CIDR] >= maxPerCIDR {
			return false
		}
		if enforcePrefix {
			if pk := prefixKey(r.IP); pk != "" && usedPrefix[pk] {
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
		if pk := prefixKey(r.IP); pk != "" {
			usedPrefix[pk] = true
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
			if r.IPVersion != 0 {
				entry.IPVersion = r.IPVersion
			} else if entry.IPVersion == 0 {
				entry.IPVersion = ipVersionString(r.IP)
			}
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
				if r.GeminiCheckedAt != "" {
					entry.GeminiCheckedAt = r.GeminiCheckedAt
				} else if !r.GeminiCached {
					entry.GeminiCheckedAt = nowISO
				}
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
			ipVer := r.IPVersion
			if ipVer == 0 {
				ipVer = ipVersionString(r.IP)
			}
			gemAt := r.GeminiCheckedAt
			if r.GeminiChecked && gemAt == "" {
				gemAt = nowISO
			}
			m.pool[r.IP] = &PoolEntry{
				IP:              r.IP,
				IPVersion:       ipVer,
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
				GeminiCheckedAt: gemAt,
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
		IPVersion: ipVersionString(ip),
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
	useIPv6 := m.detectIPv6Connectivity(context.Background(), false)
	return m.sampleCandidateIPsWithV6(poolOnly, useIPv6)
}

func (m *Manager) sampleCandidateIPsWithV6(poolOnly, useIPv6 bool) ([]string, map[string]bool) {
	m.mu.RLock()
	sampleCount := m.opts.SampleCount
	if sampleCount <= 0 {
		sampleCount = 208
	}
	currentIP := m.currentIP
	poolEntries := make([]*PoolEntry, 0, len(m.pool))
	for _, e := range m.pool {
		if !useIPv6 && ipVersionString(e.IP) == 6 {
			continue
		}
		poolEntries = append(poolEntries, e)
	}
	prevCands := make([]IPResult, 0, len(m.candidates))
	for _, c := range m.candidates {
		if !useIPv6 && ipVersionString(c.IP) == 6 {
			continue
		}
		prevCands = append(prevCands, c)
	}
	scanCIDRsV4 := make([]*net.IPNet, len(m.scanCIDRs))
	copy(scanCIDRsV4, m.scanCIDRs)
	var scanCIDRsV6 []*net.IPNet
	if useIPv6 {
		scanCIDRsV6 = make([]*net.IPNet, len(m.scanCIDRsV6))
		copy(scanCIDRsV6, m.scanCIDRsV6)
	}
	m.mu.RUnlock()

	sort.Slice(poolEntries, func(i, j int) bool {
		return poolEntries[i].Score < poolEntries[j].Score
	})

	poolSet := make(map[string]bool, len(poolEntries)+1)
	seen := make(map[string]struct{}, sampleCount+16)
	seenPrefix := make(map[string]struct{}, sampleCount+16)
	out := make([]string, 0, sampleCount+16)

	addIP := func(ip string) bool {
		if ip == "" {
			return false
		}
		if _, ok := seen[ip]; ok {
			return false
		}
		seen[ip] = struct{}{}
		if pk := prefixKey(ip); pk != "" {
			seenPrefix[pk] = struct{}{}
		}
		out = append(out, ip)
		return true
	}

	if currentIP != "" && (useIPv6 || ipVersionString(currentIP) != 6) {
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

	if len(scanCIDRsV4) == 0 && len(scanCIDRsV6) == 0 {
		return out, poolSet
	}

	// 25% of remaining sample budget: /24 (IPv4) or /48 (IPv6) neighborhood exploration
	// around top pool & Asia-Pacific IPs.
	remaining := sampleCount - len(out)
	if remaining > 0 && len(poolEntries) > 0 {
		neighborBudget := remaining / 4
		var seedIPs []string
		seenSeedPrefix := make(map[string]bool)
		// Prioritize Asia-Pacific pool entries first, then top-scored pool entries.
		for _, wantAPAC := range []bool{true, false} {
			for _, e := range poolEntries {
				if e.GeminiSafe == "restricted" {
					continue
				}
				if wantAPAC && !IsAsiaPacificCountry(e.CountryCode) {
					continue
				}
				if pk := prefixKey(e.IP); pk != "" && !seenSeedPrefix[pk] {
					seenSeedPrefix[pk] = true
					seedIPs = append(seedIPs, e.IP)
					if len(seedIPs) >= 12 {
						break
					}
				}
			}
			if len(seedIPs) >= 12 {
				break
			}
		}
		if len(seedIPs) > 0 && neighborBudget > 0 {
			addedNeighbor := 0
			for round := 0; addedNeighbor < neighborBudget && round < 4; round++ {
				for _, seedIP := range seedIPs {
					if addedNeighbor >= neighborBudget || len(out) >= sampleCount {
						break
					}
					for attempt := 0; attempt < 6; attempt++ {
						ip := randomNeighborIP(seedIP)
						if ip == "" {
							break
						}
						if _, dup := seen[ip]; !dup && addIP(ip) {
							addedNeighbor++
							break
						}
					}
				}
			}
		}
	}

	sampleFromCIDRs := func(cidrs []*net.IPNet, budget int) {
		if len(cidrs) == 0 || budget <= 0 {
			return
		}
		rand.Shuffle(len(cidrs), func(i, j int) {
			cidrs[i], cidrs[j] = cidrs[j], cidrs[i]
		})
		added := 0
		maxRounds := (budget/len(cidrs) + 3) * 2
		for round := 0; added < budget && len(out) < sampleCount && round < maxRounds; round++ {
			addedThisRound := false
			for _, n := range cidrs {
				if added >= budget || len(out) >= sampleCount {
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
					if pk := prefixKey(ip); pk != "" {
						if _, dupPrefix := seenPrefix[pk]; dupPrefix && attempt < 4 {
							continue
						}
					}
					picked = ip
					break
				}
				if picked != "" && addIP(picked) {
					added++
					addedThisRound = true
				}
			}
			if !addedThisRound {
				break
			}
		}
	}

	// Remaining budget: ~25% IPv6 + ~75% IPv4 when dual-stack IPv6 is available; 100% IPv4 otherwise.
	remBudget := sampleCount - len(out)
	if remBudget > 0 {
		if useIPv6 && len(scanCIDRsV6) > 0 {
			v6Budget := remBudget / 4
			if len(scanCIDRsV4) == 0 {
				v6Budget = remBudget
			} else if v6Budget < len(scanCIDRsV6) && remBudget >= len(scanCIDRsV6)*2 {
				v6Budget = len(scanCIDRsV6)
			} else if v6Budget == 0 {
				v6Budget = 1
			}
			sampleFromCIDRs(scanCIDRsV6, v6Budget)
			sampleFromCIDRs(scanCIDRsV4, sampleCount-len(out))
			if len(out) < sampleCount {
				sampleFromCIDRs(scanCIDRsV6, sampleCount-len(out))
			}
		} else {
			sampleFromCIDRs(scanCIDRsV4, remBudget)
		}
	}
	return out, poolSet
}

func randomNeighborIP(seedIP string) string {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(seedIP), "[]"))
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", ip4[0], ip4[1], ip4[2], 1+rand.IntN(254))
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	var b [16]byte
	copy(b[:6], ip16[:6])
	for attempt := 0; attempt < 6; attempt++ {
		hi := rand.Uint64()
		lo := rand.Uint64()
		b[6] = byte(hi >> 8)
		b[7] = byte(hi)
		binary.BigEndian.PutUint64(b[8:16], lo)
		if lo == 0 || lo == ^uint64(0) {
			continue
		}
		cand := net.IP(b[:])
		if cfDNSv6Prefix != nil && cfDNSv6Prefix.Contains(cand) {
			continue
		}
		return cand.String()
	}
	b[15] = 1
	return net.IP(b[:]).String()
}

func randomUsableIP(n *net.IPNet) string {
	if n == nil {
		return ""
	}
	if ip4 := n.IP.To4(); ip4 != nil {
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

	ip16 := n.IP.To16()
	if ip16 == nil {
		return ""
	}
	ones, bits := n.Mask.Size()
	if bits != 128 || ones >= 127 {
		return ""
	}
	baseHi := binary.BigEndian.Uint64(ip16[0:8])
	baseLo := binary.BigEndian.Uint64(ip16[8:16])
	maskHi := binary.BigEndian.Uint64(n.Mask[0:8])
	maskLo := binary.BigEndian.Uint64(n.Mask[8:16])
	baseHi &= maskHi
	baseLo &= maskLo
	hostMaskHi := ^maskHi
	hostMaskLo := ^maskLo

	avoidDNS := cfDNSv6Prefix != nil && !cfDNSv6Prefix.Contains(n.IP)

	for attempt := 0; attempt < 12; attempt++ {
		rHi := rand.Uint64() & hostMaskHi
		rLo := rand.Uint64() & hostMaskLo
		if rHi == 0 && rLo == 0 {
			continue
		}
		if rHi == hostMaskHi && rLo == hostMaskLo {
			continue
		}
		var b [16]byte
		binary.BigEndian.PutUint64(b[0:8], baseHi|rHi)
		binary.BigEndian.PutUint64(b[8:16], baseLo|rLo)
		cand := net.IP(b[:])
		if avoidDNS && cfDNSv6Prefix.Contains(cand) {
			continue
		}
		return cand.String()
	}

	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], baseHi)
	binary.BigEndian.PutUint64(b[8:16], baseLo|1)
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
				if cp.IPVersion == 0 {
					cp.IPVersion = ipVersionString(cp.IP)
				}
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
			ipVer := c.IPVersion
			if ipVer == 0 {
				ipVer = ipVersionString(c.IP)
			}
			m.pool[c.IP] = &PoolEntry{
				IP:              c.IP,
				IPVersion:       ipVer,
				CIDR:            c.CIDR,
				Colo:            c.Colo,
				CountryCode:     c.CountryCode,
				Location:        c.Location,
				Score:           score,
				LatencyMs:       c.LatencyMs,
				GeminiSafe:      c.GeminiSafe,
				GeminiStatus:    c.GeminiStatus,
				GeminiRegion:    c.GeminiRegion,
				GeminiChecked:   c.GeminiChecked,
				GeminiCheckedAt: c.GeminiCheckedAt,
				SuccessCount:    1,
				LastTestedAt:    lastAt,
				LastGoodAt:      lastAt,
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
