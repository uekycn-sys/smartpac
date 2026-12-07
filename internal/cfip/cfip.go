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
	Enabled         bool
	SampleCount     int
	Concurrency     int
	Timeout         time.Duration
	TopCount        int
	RefreshInterval time.Duration
	CacheFile       string
	TestHost        string
	CustomCIDRs     []string
}

func (o Options) withDefaults() Options {
	if o.SampleCount <= 0 {
		o.SampleCount = 208
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 48
	}
	if o.Timeout <= 0 {
		o.Timeout = 1800 * time.Millisecond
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
	return o
}

// IPResult stores benchmark results for a single Cloudflare edge IP.
type IPResult struct {
	IP          string  `json:"ip"`
	CIDR        string  `json:"cidr,omitempty"`
	LatencyMs   int64   `json:"latencyMs"`
	Colo        string  `json:"colo,omitempty"`
	CountryCode string  `json:"countryCode,omitempty"`
	Location    string  `json:"location,omitempty"`
	GeminiSafe  string  `json:"geminiSafe,omitempty"`
	Crowded     bool    `json:"crowded,omitempty"`
	LossRate    float64 `json:"lossRate"`
	TestedAt    string  `json:"testedAt"`
}

// Snapshot exposes current Cloudflare optimal IP state for the dashboard API.
type Snapshot struct {
	Enabled            bool       `json:"enabled"`
	Scanning           bool       `json:"scanning"`
	TestHost           string     `json:"testHost,omitempty"`
	CurrentIP          string     `json:"currentIP"`
	CurrentColo        string     `json:"currentColo,omitempty"`
	CurrentCountryCode string     `json:"currentCountryCode,omitempty"`
	CurrentLocation    string     `json:"currentLocation,omitempty"`
	CurrentGeminiSafe  string     `json:"currentGeminiSafe,omitempty"`
	CurrentLatencyMs   *int64     `json:"currentLatencyMs,omitempty"`
	ManualOverride     bool       `json:"manualOverride"`
	LastUpdated        *string    `json:"lastUpdated,omitempty"`
	LastError          string     `json:"lastError,omitempty"`
	TestedCount        int        `json:"testedCount"`
	CIDRCount          int        `json:"cidrCount"`
	Candidates         []IPResult `json:"candidates"`
}

type persistedState struct {
	TestHost       string     `json:"testHost,omitempty"`
	CurrentIP      string     `json:"currentIP"`
	ManualOverride bool       `json:"manualOverride,omitempty"`
	LastUpdated    *string    `json:"lastUpdated,omitempty"`
	TestedCount    int        `json:"testedCount,omitempty"`
	Candidates     []IPResult `json:"candidates"`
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
	currentIP      string
	manualOverride bool
	lastUpdated    *string
	lastError      string
	testedCount    int
	candidates     []IPResult
	failCounts     map[string]int
	onIPChange     func(oldIP, newIP string)
	optsChangedCh  chan struct{}

	// test hooks (zero values in production)
	probePort          string
	insecureSkipVerify bool
	lookupHostFn       func(ctx context.Context, host string) (bool, error)
}

// NewManager creates a Manager and loads any persisted optimal IP cache from disk.
func NewManager(opts Options) *Manager {
	opts = opts.withDefaults()
	cidrs, scanCIDRs := buildCIDRSets(opts.CustomCIDRs)

	m := &Manager{
		opts:          opts,
		cidrs:         cidrs,
		scanCIDRs:     scanCIDRs,
		failCounts:    make(map[string]int),
		optsChangedCh: make(chan struct{}, 1),
		probePort:     "443",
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
	r.Crowded = IsCrowdedCIDR(r.CIDR)
	if info, ok := LookupColo(r.Colo); ok {
		r.CountryCode = info.CountryCode
		r.Location = FormatLocation(info)
		r.GeminiSafe = GeminiSafety(info.CountryCode)
	} else {
		r.GeminiSafe = GeminiSafety(r.CountryCode)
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

// TriggerScan launches an asynchronous Cloudflare optimal IP scan if one is not already running.
func (m *Manager) TriggerScan() bool {
	m.mu.Lock()
	if !m.opts.Enabled {
		m.mu.Unlock()
		return false
	}
	if m.scanning {
		m.mu.Unlock()
		return false
	}
	m.scanning = true
	m.lastError = ""
	m.mu.Unlock()

	go func() {
		m.runScan(context.Background())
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
	}
	newIP := m.currentIP
	cb := m.onIPChange
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	if oldIP != newIP && cb != nil {
		go cb(oldIP, newIP)
	}
	return nil
}

// ReportSuccess resets the consecutive failure counter for ip.
func (m *Manager) ReportSuccess(ip string) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	delete(m.failCounts, ip)
	m.mu.Unlock()
}

// ReportFailure records a dial failure for ip and rotates to the next candidate after 3 consecutive failures.
func (m *Manager) ReportFailure(ip string) {
	if ip == "" {
		return
	}

	var oldIP, newIP string
	var cb func(string, string)
	triggerRescan := false

	m.mu.Lock()
	if !m.opts.Enabled {
		m.mu.Unlock()
		return
	}
	m.failCounts[ip]++
	if ip == m.currentIP && m.failCounts[ip] >= 3 {
		oldIP = m.currentIP
		m.failCounts[ip] = 0
		m.manualOverride = false

		// Rotate to the next candidate IP.
		nextIP := ""
		for _, cand := range m.candidates {
			if cand.IP != oldIP {
				nextIP = cand.IP
				break
			}
		}
		if nextIP != "" {
			m.currentIP = nextIP
			newIP = nextIP
			cb = m.onIPChange
			_ = m.saveCacheLocked()
		} else {
			triggerRescan = true
		}
	}
	m.mu.Unlock()

	if newIP != "" && newIP != oldIP {
		log.Printf("[cfip] rotated optimal IP after failures: %s -> %s", oldIP, newIP)
		if cb != nil {
			go cb(oldIP, newIP)
		}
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

	var colo, countryCode, location, geminiSafe string
	var lat *int64
	for _, c := range cands {
		if c.IP == m.currentIP {
			colo = c.Colo
			countryCode = c.CountryCode
			location = c.Location
			geminiSafe = c.GeminiSafe
			v := c.LatencyMs
			lat = &v
			break
		}
	}
	if geminiSafe == "" && m.currentIP != "" {
		geminiSafe = GeminiSafety(countryCode)
	}

	return Snapshot{
		Enabled:            m.opts.Enabled,
		Scanning:           m.scanning,
		TestHost:           m.opts.TestHost,
		CurrentIP:          m.currentIP,
		CurrentColo:        colo,
		CurrentCountryCode: countryCode,
		CurrentLocation:    location,
		CurrentGeminiSafe:  geminiSafe,
		CurrentLatencyMs:   lat,
		ManualOverride:     m.manualOverride,
		LastUpdated:        m.lastUpdated,
		LastError:          m.lastError,
		TestedCount:        m.testedCount,
		CIDRCount:          len(m.scanCIDRs),
		Candidates:         cands,
	}
}

func (m *Manager) runScan(ctx context.Context) {
	samples := m.sampleCandidateIPs()
	stage1 := m.probeBatch(ctx, samples)

	sort.Slice(stage1, func(i, j int) bool {
		if stage1[i].LatencyMs != stage1[j].LatencyMs {
			return stage1[i].LatencyMs < stage1[j].LatencyMs
		}
		return stage1[i].IP < stage1[j].IP
	})

	nowISO := time.Now().UTC().Format(time.RFC3339)

	if len(stage1) == 0 {
		m.mu.Lock()
		m.scanning = false
		m.testedCount = len(samples)
		m.lastError = "未探测到可用的 Cloudflare 优选 IP"
		m.mu.Unlock()
		return
	}

	m.mu.RLock()
	topCount := m.opts.TopCount
	for i := range stage1 {
		m.enrichResultLocked(&stage1[i])
	}
	m.mu.RUnlock()

	// Stage 2: pick diverse candidates across PoPs and CIDRs and re-probe twice more (3 total samples).
	stage2Limit := max(26, topCount*2)
	diverseStage1 := selectDiverseResults(stage1, stage2Limit, 3, max(4, stage2Limit/3))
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
			TestedAt:  nowISO,
		})
	}

	m.mu.RLock()
	for i := range allResults {
		m.enrichResultLocked(&allResults[i])
	}
	m.mu.RUnlock()

	sort.Slice(allResults, func(i, j int) bool {
		if allResults[i].LossRate != allResults[j].LossRate {
			return allResults[i].LossRate < allResults[j].LossRate
		}
		if allResults[i].LatencyMs != allResults[j].LatencyMs {
			return allResults[i].LatencyMs < allResults[j].LatencyMs
		}
		return allResults[i].IP < allResults[j].IP
	})

	maxCrowded := max(2, topCount/5)
	finalResults := selectDiverseResults(allResults, topCount, 2, maxCrowded)

	stage1OK := make(map[string]bool, len(stage1))
	for _, r := range stage1 {
		stage1OK[r.IP] = true
	}

	m.mu.Lock()
	oldIP := m.currentIP
	m.candidates = finalResults
	m.testedCount = len(samples)
	m.lastUpdated = &nowISO
	m.lastError = ""
	m.scanning = false

	if len(finalResults) > 0 {
		if m.manualOverride && m.currentIP != "" && stage1OK[m.currentIP] {
			// Keep healthy manually pinned IP
		} else {
			m.manualOverride = false
			m.currentIP = pickBestAutoIP(finalResults)
		}
	}
	newIP := m.currentIP
	cb := m.onIPChange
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
		log.Printf("[cfip] scan complete (%d/%d reachable): selected=%s (%dms, colo=%s, loc=%s, cidr=%s)",
			len(stage1), len(samples), best.IP, best.LatencyMs, best.Colo, best.Location, best.CIDR)
	}
	if oldIP != newIP && newIP != "" && cb != nil {
		go cb(oldIP, newIP)
	}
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

func selectDiverseResults(sorted []IPResult, limit, maxPerCIDR, maxCrowded int) []IPResult {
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
	crowdedCount := 0

	canAdd := func(r IPResult, enforceCIDR, enforceCrowded, enforceSlash24 bool) bool {
		if usedIP[r.IP] {
			return false
		}
		if enforceCrowded && r.Crowded && crowdedCount >= maxCrowded {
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
		if r.Crowded {
			crowdedCount++
		}
		if s24 := slash24Key(r.IP); s24 != "" {
			usedSlash24[s24] = true
		}
	}

	// Pass 1a: Best IP per distinct Colo (preferring non-crowded within the same Colo).
	bestNonCrowdedByColo := make(map[string]IPResult)
	firstByColo := make(map[string]IPResult)
	coloOrder := make([]string, 0, 16)
	for _, r := range sorted {
		if r.Colo == "" {
			continue
		}
		if _, seen := firstByColo[r.Colo]; !seen {
			firstByColo[r.Colo] = r
			coloOrder = append(coloOrder, r.Colo)
		}
		if !r.Crowded {
			if _, seen := bestNonCrowdedByColo[r.Colo]; !seen {
				bestNonCrowdedByColo[r.Colo] = r
			}
		}
	}
	for _, colo := range coloOrder {
		if len(selected) >= limit {
			break
		}
		pick := firstByColo[colo]
		if nc, ok := bestNonCrowdedByColo[colo]; ok {
			pick = nc
		}
		if canAdd(pick, true, true, false) {
			add(pick)
		}
	}

	// Pass 1b: Best IP per distinct CIDR (preferring non-crowded CIDRs first).
	for _, wantCrowded := range []bool{false, true} {
		for _, r := range sorted {
			if len(selected) >= limit {
				break
			}
			if r.Crowded != wantCrowded || r.CIDR == "" || cidrCounts[r.CIDR] > 0 {
				continue
			}
			if canAdd(r, true, true, false) {
				add(r)
			}
		}
	}

	// Pass 2: Fill remaining slots respecting per-CIDR cap, crowded cap, and distinct /24 prefixes.
	for _, enforceS24 := range []bool{true, false} {
		for _, r := range sorted {
			if len(selected) >= limit {
				break
			}
			if canAdd(r, true, true, enforceS24) {
				add(r)
			}
		}
	}

	// Pass 3: Relax crowded cap, then relax per-CIDR cap if still under limit.
	for _, r := range sorted {
		if len(selected) >= limit {
			break
		}
		if canAdd(r, true, false, false) {
			add(r)
		}
	}
	for _, r := range sorted {
		if len(selected) >= limit {
			break
		}
		if canAdd(r, false, false, false) {
			add(r)
		}
	}

	sort.Slice(selected, func(i, j int) bool {
		if selected[i].LossRate != selected[j].LossRate {
			return selected[i].LossRate < selected[j].LossRate
		}
		if selected[i].LatencyMs != selected[j].LatencyMs {
			return selected[i].LatencyMs < selected[j].LatencyMs
		}
		return selected[i].IP < selected[j].IP
	})
	return selected
}

func pickBestAutoIP(results []IPResult) string {
	if len(results) == 0 {
		return ""
	}
	minLoss := results[0].LossRate
	for _, r := range results {
		if r.LossRate < minLoss {
			minLoss = r.LossRate
		}
	}

	var bestLoss []IPResult
	for _, r := range results {
		if r.LossRate == minLoss {
			bestLoss = append(bestLoss, r)
		}
	}
	if len(bestLoss) == 0 {
		return results[0].IP
	}

	var nonRestricted []IPResult
	for _, r := range bestLoss {
		if r.GeminiSafe != "restricted" {
			nonRestricted = append(nonRestricted, r)
		}
	}
	pool := bestLoss
	if len(nonRestricted) > 0 {
		pool = nonRestricted
	}

	fastest := pool[0]
	for _, r := range pool[1:] {
		if r.LatencyMs < fastest.LatencyMs {
			fastest = r
		}
	}
	if !fastest.Crowded {
		return fastest.IP
	}
	for _, r := range pool {
		if !r.Crowded && r.LatencyMs <= fastest.LatencyMs+60 {
			return r.IP
		}
	}
	return fastest.IP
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

func (m *Manager) sampleCandidateIPs() []string {
	m.mu.RLock()
	sampleCount := m.opts.SampleCount
	if sampleCount <= 0 {
		sampleCount = 208
	}
	currentIP := m.currentIP
	prevCands := make([]IPResult, len(m.candidates))
	copy(prevCands, m.candidates)
	scanCIDRs := make([]*net.IPNet, len(m.scanCIDRs))
	copy(scanCIDRs, m.scanCIDRs)
	m.mu.RUnlock()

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
	seededCIDR := make(map[string]bool)
	for _, c := range prevCands {
		if len(out) >= sampleCount {
			break
		}
		cidr := c.CIDR
		if cidr == "" {
			cidr = m.MatchCIDR(c.IP)
		}
		if cidr != "" && seededCIDR[cidr] {
			continue
		}
		if addIP(c.IP) && cidr != "" {
			seededCIDR[cidr] = true
		}
	}

	if len(scanCIDRs) == 0 {
		return out
	}

	// Shuffle CIDR order each scan, then sample uniformly round-robin across ALL CIDRs
	// while preferring distinct /24 subnets so 104.x ranges never crowd out other blocks.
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
	return out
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
	for i := range m.candidates {
		m.enrichResultLocked(&m.candidates[i])
	}
	m.mu.Unlock()
}

func (m *Manager) saveCacheLocked() error {
	if m.opts.CacheFile == "" {
		return nil
	}
	st := persistedState{
		TestHost:       m.opts.TestHost,
		CurrentIP:      m.currentIP,
		ManualOverride: m.manualOverride,
		LastUpdated:    m.lastUpdated,
		TestedCount:    m.testedCount,
		Candidates:     m.candidates,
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
