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
		o.SampleCount = 160
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 40
	}
	if o.Timeout <= 0 {
		o.Timeout = 1800 * time.Millisecond
	}
	if o.TopCount <= 0 {
		o.TopCount = 10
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
	IP        string  `json:"ip"`
	LatencyMs int64   `json:"latencyMs"`
	Colo      string  `json:"colo,omitempty"`
	LossRate  float64 `json:"lossRate"`
	TestedAt  string  `json:"testedAt"`
}

// Snapshot exposes current Cloudflare optimal IP state for the dashboard API.
type Snapshot struct {
	Enabled          bool       `json:"enabled"`
	Scanning         bool       `json:"scanning"`
	TestHost         string     `json:"testHost,omitempty"`
	CurrentIP        string     `json:"currentIP"`
	CurrentColo      string     `json:"currentColo,omitempty"`
	CurrentLatencyMs *int64     `json:"currentLatencyMs,omitempty"`
	ManualOverride   bool       `json:"manualOverride"`
	LastUpdated      *string    `json:"lastUpdated,omitempty"`
	LastError        string     `json:"lastError,omitempty"`
	TestedCount      int        `json:"testedCount"`
	Candidates       []IPResult `json:"candidates"`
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
	opts      Options
	cidrs     []*net.IPNet
	scanCIDRs []*net.IPNet

	mu             sync.RWMutex
	scanning       bool
	currentIP      string
	manualOverride bool
	lastUpdated    *string
	lastError      string
	testedCount    int
	candidates     []IPResult
	failCounts     map[string]int
	onIPChange     func(oldIP, newIP string)

	// test hooks (zero values in production)
	probePort          string
	insecureSkipVerify bool
	lookupHostFn       func(ctx context.Context, host string) (bool, error)
}

// NewManager creates a Manager and loads any persisted optimal IP cache from disk.
func NewManager(opts Options) *Manager {
	opts = opts.withDefaults()
	cidrs := append([]*net.IPNet(nil), defaultParsedCIDRs...)
	scanCIDRs := append([]*net.IPNet(nil), defaultParsedScanCIDRs...)
	if len(opts.CustomCIDRs) > 0 {
		custom := parseCIDRList(opts.CustomCIDRs)
		cidrs = append(cidrs, custom...)
		scanCIDRs = append(scanCIDRs, custom...)
	}

	m := &Manager{
		opts:       opts,
		cidrs:      cidrs,
		scanCIDRs:  scanCIDRs,
		failCounts: make(map[string]int),
		probePort:  "443",
	}
	m.loadCache()
	return m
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
	if m.lookupHostFn != nil {
		return m.lookupHostFn(ctx, host)
	}
	return isHostInNets(ctx, host, m.cidrs)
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
	if !m.opts.Enabled {
		return
	}

	if m.needsInitialScan() {
		m.TriggerScan()
	}

	if m.opts.RefreshInterval <= 0 {
		<-ctx.Done()
		return
	}

	ticker := time.NewTicker(m.opts.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.TriggerScan()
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
	if !m.opts.Enabled {
		return false
	}
	m.mu.Lock()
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
	if ip == "" || !m.opts.Enabled {
		return
	}

	var oldIP, newIP string
	var cb func(string, string)
	triggerRescan := false

	m.mu.Lock()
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

	var colo string
	var lat *int64
	for _, c := range cands {
		if c.IP == m.currentIP {
			colo = c.Colo
			v := c.LatencyMs
			lat = &v
			break
		}
	}

	return Snapshot{
		Enabled:          m.opts.Enabled,
		Scanning:         m.scanning,
		TestHost:         m.opts.TestHost,
		CurrentIP:        m.currentIP,
		CurrentColo:      colo,
		CurrentLatencyMs: lat,
		ManualOverride:   m.manualOverride,
		LastUpdated:      m.lastUpdated,
		LastError:        m.lastError,
		TestedCount:      m.testedCount,
		Candidates:       cands,
	}
}

func (m *Manager) runScan(ctx context.Context) {
	samples := m.sampleCandidateIPs()
	stage1 := m.probeBatch(ctx, samples)

	sort.Slice(stage1, func(i, j int) bool {
		return stage1[i].LatencyMs < stage1[j].LatencyMs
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

	// Stage 2: re-probe top candidates twice more (3 total samples) to evaluate jitter and packet loss.
	topN := min(12, len(stage1))
	topIPs := make([]string, topN)
	firstRound := make(map[string]IPResult, topN)
	for i := 0; i < topN; i++ {
		topIPs[i] = stage1[i].IP
		firstRound[stage1[i].IP] = stage1[i]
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

	finalResults := make([]IPResult, 0, topN)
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
		finalResults = append(finalResults, IPResult{
			IP:        ip,
			LatencyMs: avgMs,
			Colo:      st.colo,
			LossRate:  lossRate,
			TestedAt:  nowISO,
		})
	}

	sort.Slice(finalResults, func(i, j int) bool {
		if finalResults[i].LossRate != finalResults[j].LossRate {
			return finalResults[i].LossRate < finalResults[j].LossRate
		}
		if finalResults[i].LatencyMs != finalResults[j].LatencyMs {
			return finalResults[i].LatencyMs < finalResults[j].LatencyMs
		}
		return finalResults[i].IP < finalResults[j].IP
	})

	if len(finalResults) > m.opts.TopCount {
		finalResults = finalResults[:m.opts.TopCount]
	}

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
			m.currentIP = finalResults[0].IP
		}
	}
	newIP := m.currentIP
	cb := m.onIPChange
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	if len(finalResults) > 0 {
		log.Printf("[cfip] scan complete (%d/%d reachable): best=%s (%dms, colo=%s)",
			len(stage1), len(samples), finalResults[0].IP, finalResults[0].LatencyMs, finalResults[0].Colo)
	}
	if oldIP != newIP && newIP != "" && cb != nil {
		go cb(oldIP, newIP)
	}
}

func (m *Manager) probeBatch(ctx context.Context, ips []string) []IPResult {
	if len(ips) == 0 {
		return nil
	}
	workers := min(m.opts.Concurrency, len(ips))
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
	probeCtx, cancel := context.WithTimeout(ctx, m.opts.Timeout)
	defer cancel()

	d := &net.Dialer{Timeout: m.opts.Timeout}
	rawConn, err := d.DialContext(probeCtx, "tcp", net.JoinHostPort(ip, m.probePort))
	if err != nil {
		return IPResult{}, err
	}
	defer rawConn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	testHost := m.getTestHost()
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         testHost,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: m.insecureSkipVerify,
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
	seen := make(map[string]struct{}, m.opts.SampleCount+16)
	out := make([]string, 0, m.opts.SampleCount+16)

	addIP := func(ip string) {
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; ok {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}

	m.mu.RLock()
	if m.currentIP != "" {
		addIP(m.currentIP)
	}
	for i, c := range m.candidates {
		if i >= 10 {
			break
		}
		addIP(c.IP)
	}
	m.mu.RUnlock()

	if len(m.scanCIDRs) == 0 {
		return out
	}

	// Build CIDR weights capped to avoid one /13 completely starving smaller ranges.
	type weightedNet struct {
		net    *net.IPNet
		weight int
	}
	wnets := make([]weightedNet, 0, len(m.scanCIDRs))
	totalWeight := 0
	for _, n := range m.scanCIDRs {
		ones, bits := n.Mask.Size()
		if bits != 32 {
			continue
		}
		hostBits := bits - ones
		w := 1
		if hostBits > 8 {
			w = min(1<<(hostBits-8), 64)
		}
		wnets = append(wnets, weightedNet{net: n, weight: w})
		totalWeight += w
	}
	if len(wnets) == 0 {
		return out
	}

	// Guarantee at least one sample per CIDR first, then sample proportionally up to SampleCount.
	for _, wn := range wnets {
		if len(out) >= m.opts.SampleCount {
			break
		}
		if ip := randomUsableIP(wn.net); ip != "" {
			addIP(ip)
		}
	}

	maxAttempts := m.opts.SampleCount * 6
	for attempts := 0; len(out) < m.opts.SampleCount && attempts < maxAttempts; attempts++ {
		pick := rand.IntN(totalWeight)
		acc := 0
		var chosen *net.IPNet
		for _, wn := range wnets {
			acc += wn.weight
			if pick < acc {
				chosen = wn.net
				break
			}
		}
		if chosen == nil {
			chosen = wnets[0].net
		}
		if ip := randomUsableIP(chosen); ip != "" {
			addIP(ip)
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
	if m.opts.CacheFile == "" {
		return
	}
	raw, err := os.ReadFile(m.opts.CacheFile)
	if err != nil {
		return
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if (st.TestHost != "" && st.TestHost != m.opts.TestHost) || (st.TestHost == "" && m.opts.TestHost != "speed.cloudflare.com") {
		return
	}
	m.mu.Lock()
	m.currentIP = st.CurrentIP
	m.manualOverride = st.ManualOverride
	m.lastUpdated = st.LastUpdated
	m.testedCount = st.TestedCount
	m.candidates = st.Candidates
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
