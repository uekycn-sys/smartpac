package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"math"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultProbeInterval     = 30 * time.Second
	defaultProbeTimeout      = 4 * time.Second
	defaultFailoverTimeout   = 3500 * time.Millisecond
	defaultProbeTarget       = "https://www.gstatic.com/generate_204"
	maxHealthSamples         = 20
	sampleHalfLifeSeconds    = 180.0
	passiveSampleMinInterval = 2500 * time.Millisecond
	passiveSampleWeight      = 0.5
	maxFailoverAttempts      = 4
	switchDwellDuration      = 120 * time.Second
	qualitySwitchMargin      = 15.0
	universalFailProbeDelay  = 10 * time.Second
	streamFailWindow         = 20 * time.Second
	streamFailThreshold      = 2
	maxConcurrentHedges      = 3
	hedgeSwitchThreshold     = 5
)

// probeTLSConfigFn allows unit tests to inject a custom TLS config (e.g. httptest self-signed cert pool)
// while production probes use standard system certificate verification.
var probeTLSConfigFn func(serverName string) *tls.Config

// CFIPFailoverProvider supplies Gemini-preferred Cloudflare edge IPs and accepts per-IP health feedback.
type CFIPFailoverProvider interface {
	CurrentIP() string
	GeminiPreferredIPs(excludeIP string, limit int) []string
	ReportSuccess(ip string)
	ReportFailure(ip string)
}

// AutoSelectOptions configures automatic stability-first proxy selection and request failover.
type AutoSelectOptions struct {
	Enabled         bool
	ProbeInterval   time.Duration
	ProbeTimeout    time.Duration
	FailoverTimeout time.Duration
	ProbeTarget     string
}

func (o AutoSelectOptions) withDefaults() AutoSelectOptions {
	if o.ProbeInterval <= 0 {
		o.ProbeInterval = defaultProbeInterval
	}
	if o.ProbeTimeout <= 0 {
		o.ProbeTimeout = defaultProbeTimeout
	}
	if o.FailoverTimeout <= 0 {
		o.FailoverTimeout = defaultFailoverTimeout
	}
	if strings.TrimSpace(o.ProbeTarget) == "" {
		o.ProbeTarget = defaultProbeTarget
	}
	return o
}

// AutoSelectStatus exposes the live health, active score, and failover state for the dashboard API.
type AutoSelectStatus struct {
	Enabled              bool    `json:"enabled"`
	Probing              bool    `json:"probing"`
	NetworkHealth        string  `json:"networkHealth"`
	ActiveNode           string  `json:"activeNode"`
	ActiveScore          float64 `json:"activeScore"`
	LastProbeAt          *string `json:"lastProbeAt,omitempty"`
	LastSwitchAt         *string `json:"lastSwitchAt,omitempty"`
	LastSwitchReason     string  `json:"lastSwitchReason,omitempty"`
	FailoverCount        int64   `json:"failoverCount"`
	ProbeIntervalSeconds int     `json:"probeIntervalSeconds"`
	FailoverTimeoutMs    int     `json:"failoverTimeoutMs"`
}

type healthSample struct {
	ok        bool
	latencyMs int64
	weight    float64
	at        time.Time
}

type nodeHealth struct {
	samples             []healthSample
	recentStreamFails   []time.Time
	lastPassiveSampleAt time.Time
	score               float64
	successRate         float64
	hasSamples          bool
	avgLatencyMs        int64
	jitterMs            int64
	consecutiveOK       int
	consecutiveFails    int
	cooldownUntil       time.Time
	healthState         string
}

func newNodeHealth() nodeHealth {
	return nodeHealth{
		score:       80.0,
		successRate: 1.0,
		healthState: "unknown",
	}
}

func (h *nodeHealth) recordSuccess(latencyMs int64, now time.Time) {
	if latencyMs < 1 {
		latencyMs = 1
	}
	h.consecutiveOK++
	h.consecutiveFails = 0
	h.cooldownUntil = time.Time{}
	h.appendSample(healthSample{ok: true, latencyMs: latencyMs, weight: 1.0, at: now})
	h.recompute(now)
}

// recordPassiveSuccess records a throttled, lower-weight success sample from real traffic
// so bursts of concurrent browser connections do not flush the 20-sample health window.
func (h *nodeHealth) recordPassiveSuccess(latencyMs int64, now time.Time) bool {
	if !h.lastPassiveSampleAt.IsZero() && now.Sub(h.lastPassiveSampleAt) < passiveSampleMinInterval {
		return false
	}
	if latencyMs < 1 {
		latencyMs = 1
	}
	h.lastPassiveSampleAt = now
	h.consecutiveOK++
	h.consecutiveFails = 0
	h.cooldownUntil = time.Time{}
	h.appendSample(healthSample{ok: true, latencyMs: latencyMs, weight: passiveSampleWeight, at: now})
	h.recompute(now)
	return true
}

func (h *nodeHealth) recordFailure(now time.Time) {
	h.consecutiveOK = 0
	h.consecutiveFails++
	if h.consecutiveFails >= 2 {
		shift := h.consecutiveFails - 2
		if shift > 2 {
			shift = 2
		}
		cooldown := 30 * time.Second * time.Duration(1<<shift) // 30s -> 60s -> 120s
		h.cooldownUntil = now.Add(cooldown)
	}
	h.appendSample(healthSample{ok: false, weight: 1.0, at: now})
	h.recompute(now)
}

func (h *nodeHealth) appendSample(s healthSample) {
	h.samples = append(h.samples, s)
	if len(h.samples) > maxHealthSamples {
		h.samples = append([]healthSample(nil), h.samples[len(h.samples)-maxHealthSamples:]...)
	}
}

func (h *nodeHealth) isInCooldown(now time.Time) bool {
	return !h.cooldownUntil.IsZero() && now.Before(h.cooldownUntil)
}

func (h *nodeHealth) recompute(now time.Time) {
	if len(h.samples) == 0 {
		h.hasSamples = false
		h.score = 80.0
		h.successRate = 1.0
		h.avgLatencyMs = 0
		h.jitterMs = 0
		h.healthState = "unknown"
		return
	}

	h.hasSamples = true
	var totalWeight, okWeight float64
	var latSum, latWeight float64
	type latPt struct {
		ms int64
		w  float64
	}
	var lats []latPt

	for _, s := range h.samples {
		ageSec := now.Sub(s.at).Seconds()
		if ageSec < 0 {
			ageSec = 0
		}
		w := math.Exp(-ageSec / sampleHalfLifeSeconds)
		if w < 0.05 {
			w = 0.05
		}
		sw := s.weight
		if sw <= 0 {
			sw = 1.0
		}
		w *= sw
		totalWeight += w
		if s.ok {
			okWeight += w
			latSum += float64(s.latencyMs) * w
			latWeight += w
			lats = append(lats, latPt{ms: s.latencyMs, w: w})
		}
	}

	sr := 1.0
	if totalWeight > 0 {
		sr = okWeight / totalWeight
	}
	h.successRate = sr

	var avgMs float64
	if latWeight > 0 {
		avgMs = latSum / latWeight
		h.avgLatencyMs = int64(math.Round(avgMs))
		var devSum float64
		for _, lp := range lats {
			devSum += math.Abs(float64(lp.ms)-avgMs) * lp.w
		}
		h.jitterMs = int64(math.Round(devSum / latWeight))
	} else {
		h.avgLatencyMs = 0
		h.jitterMs = 0
	}

	stabilityScore := 75.0 * math.Pow(sr, 2.3)
	jitterPenalty := math.Min(12.0, float64(h.jitterMs)/35.0)

	speedScore := 0.0
	if latWeight > 0 {
		speedFactor := 1.0 - (avgMs-80.0)/1520.0
		if speedFactor < 0 {
			speedFactor = 0
		} else if speedFactor > 1 {
			speedFactor = 1
		}
		speedScore = 25.0 * speedFactor
	} else {
		speedScore = 12.0
	}

	failPenalty := 25.0 * float64(h.consecutiveFails)
	score := stabilityScore + speedScore - jitterPenalty - failPenalty
	if score < 0 {
		score = 0
	} else if score > 100 {
		score = 100
	}
	h.score = math.Round(score*10) / 10

	if h.isInCooldown(now) {
		h.healthState = "cooldown"
	} else if h.consecutiveFails > 0 || h.successRate < 0.85 || h.score < 60.0 {
		h.healthState = "degraded"
	} else {
		h.healthState = "healthy"
	}
}

type dialCandidate struct {
	node       *managedNode
	overrideIP string
}

func (c dialCandidate) key() string {
	return c.node.name + "\x00" + c.overrideIP
}

func isNodeCFOptimized(n *managedNode) (IPOverrideDialer, bool) {
	if n == nil || n.outbound == nil {
		return nil, false
	}
	iod, ok := n.outbound.(IPOverrideDialer)
	if !ok {
		return nil, false
	}
	if dp, ok := n.outbound.(DialInfoProvider); ok {
		_, cfOpt := dp.DialInfo()
		return iod, cfOpt
	}
	return nil, false
}

// SetCFIPProvider attaches a Cloudflare optimal IP provider for Gemini-preferred cross-IP failover.
func (m *Manager) SetCFIPProvider(p CFIPFailoverProvider) {
	m.mu.Lock()
	m.cfProvider = p
	m.mu.Unlock()
}

// SetAutoSelectOptions updates automatic proxy selection and failover settings live.
func (m *Manager) SetAutoSelectOptions(opts AutoSelectOptions) {
	opts = opts.withDefaults()
	m.mu.Lock()
	wasEnabled := m.autoSelect.Enabled
	m.autoSelect = opts
	if m.networkHealth == "" {
		m.networkHealth = "unknown"
	}
	m.mu.Unlock()

	select {
	case m.autoOptsCh <- struct{}{}:
	default:
	}

	if opts.Enabled && !wasEnabled {
		m.TriggerProbeAll()
	}
}

// SetAutoSelectEnabled toggles automatic proxy selection and failover.
func (m *Manager) SetAutoSelectEnabled(enabled bool) {
	m.mu.Lock()
	wasEnabled := m.autoSelect.Enabled
	m.autoSelect = m.autoSelect.withDefaults()
	m.autoSelect.Enabled = enabled
	m.mu.Unlock()

	select {
	case m.autoOptsCh <- struct{}{}:
	default:
	}

	if enabled && !wasEnabled {
		m.TriggerProbeAll()
	}
}

// AutoSelectStatus returns a snapshot of the automatic proxy selector state.
func (m *Manager) AutoSelectStatus() AutoSelectStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	opts := m.autoSelect.withDefaults()
	netHealth := m.networkHealth
	if netHealth == "" {
		netHealth = "unknown"
	}

	var activeScore float64
	activeName := m.activeName
	for _, n := range m.nodes {
		if n.name == activeName {
			activeScore = n.health.score
			break
		}
	}

	var lastProbeStr, lastSwitchStr *string
	if !m.lastProbeAt.IsZero() {
		s := m.lastProbeAt.UTC().Format(time.RFC3339)
		lastProbeStr = &s
	}
	if !m.lastSwitchAt.IsZero() {
		s := m.lastSwitchAt.UTC().Format(time.RFC3339)
		lastSwitchStr = &s
	}

	return AutoSelectStatus{
		Enabled:              opts.Enabled,
		Probing:              m.probing,
		NetworkHealth:        netHealth,
		ActiveNode:           activeName,
		ActiveScore:          activeScore,
		LastProbeAt:          lastProbeStr,
		LastSwitchAt:         lastSwitchStr,
		LastSwitchReason:     m.lastSwitchReason,
		FailoverCount:        m.failoverCount.Load(),
		ProbeIntervalSeconds: int(opts.ProbeInterval.Seconds()),
		FailoverTimeoutMs:    int(opts.FailoverTimeout.Milliseconds()),
	}
}

// StartAutoSelect runs periodic background health checks for all outbound nodes until ctx is cancelled.
func (m *Manager) StartAutoSelect(ctx context.Context) {
	m.mu.RLock()
	opts := m.autoSelect.withDefaults()
	m.mu.RUnlock()

	if opts.Enabled {
		go func() {
			pCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			m.ProbeAllNodes(pCtx)
		}()
	}

	ticker := time.NewTicker(opts.ProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.autoOptsCh:
			m.mu.RLock()
			next := m.autoSelect.withDefaults().ProbeInterval
			m.mu.RUnlock()
			ticker.Reset(next)
		case <-ticker.C:
			m.mu.RLock()
			enabled := m.autoSelect.Enabled
			m.mu.RUnlock()
			if enabled {
				pCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
				m.ProbeAllNodes(pCtx)
				cancel()
			}
		}
	}
}

// TriggerProbeAll starts a non-blocking background probe of all outbound nodes.
func (m *Manager) TriggerProbeAll() bool {
	m.mu.Lock()
	if m.probing {
		m.mu.Unlock()
		return false
	}
	m.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		m.ProbeAllNodes(ctx)
	}()
	return true
}

func (m *Manager) triggerRateLimitedProbe() {
	now := time.Now()
	m.mu.Lock()
	if m.probing || (!m.lastUniversalProbeAt.IsZero() && now.Sub(m.lastUniversalProbeAt) < universalFailProbeDelay) {
		m.mu.Unlock()
		return
	}
	m.lastUniversalProbeAt = now
	m.mu.Unlock()

	m.TriggerProbeAll()
}

type nodeProbeResult struct {
	node      *managedNode
	latencyMs int64
	err       error
}

// ProbeAllNodes concurrently probes every configured outbound node and updates stability scores,
// local-network / all-proxy-down status, and auto-switch decisions.
func (m *Manager) ProbeAllNodes(ctx context.Context) {
	m.mu.Lock()
	if m.probing {
		m.mu.Unlock()
		return
	}
	nodes := append([]*managedNode(nil), m.nodes...)
	opts := m.autoSelect.withDefaults()
	m.probing = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.probing = false
		m.mu.Unlock()
	}()

	if len(nodes) == 0 {
		m.mu.Lock()
		m.networkHealth = "unknown"
		m.lastProbeAt = time.Now()
		m.mu.Unlock()
		return
	}

	results := make([]nodeProbeResult, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, node *managedNode) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, opts.ProbeTimeout)
			defer cancel()
			ms, err := probeSingleOutbound(pCtx, node.outbound, opts.ProbeTarget)
			results[idx] = nodeProbeResult{node: node, latencyMs: ms, err: err}
		}(i, n)
	}
	wg.Wait()

	anySuccess := false
	for _, r := range results {
		if r.err == nil {
			anySuccess = true
			break
		}
	}

	now := time.Now()
	if !anySuccess {
		// All proxies failed: verify whether local internet connectivity itself is down.
		localOK := m.checkLocalNetwork(ctx)
		m.mu.Lock()
		m.lastProbeAt = now
		if !localOK {
			m.networkHealth = "local_offline"
			// Do not penalize proxy nodes or flap active node during local outage.
			m.mu.Unlock()
			log.Printf("[outbound] all proxies failed probe and local network is unreachable (local_offline); preserving node scores")
			return
		}
		m.networkHealth = "all_proxies_down"
		for _, r := range results {
			r.node.lastError = r.err.Error()
			r.node.health.recordFailure(now)
		}
		m.mu.Unlock()
		log.Printf("[outbound] all proxies failed probe while local network is online (all_proxies_down)")
		return
	}

	m.mu.Lock()
	m.lastProbeAt = now
	m.networkHealth = "ok"
	for _, r := range results {
		if r.err == nil {
			ms := r.latencyMs
			r.node.lastLatencyMs = &ms
			r.node.lastError = ""
			r.node.health.recordSuccess(ms, now)
		} else {
			r.node.lastError = r.err.Error()
			r.node.health.recordFailure(now)
		}
	}
	changed, oldName, newName := m.evaluateAutoSwitchLocked("probe", now)
	m.mu.Unlock()

	if changed {
		m.CloseIdleConnections()
		log.Printf("[outbound] auto-switched active node: %s -> %s (reason=probe)", oldName, newName)
	}
}

func (m *Manager) checkLocalNetwork(ctx context.Context) bool {
	m.mu.RLock()
	fn := m.localNetCheck
	m.mu.RUnlock()
	if fn != nil {
		return fn(ctx)
	}

	targets := []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:443"}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	resCh := make(chan bool, len(targets))
	for _, addr := range targets {
		go func(target string) {
			d := &net.Dialer{Timeout: 2 * time.Second}
			c, err := d.DialContext(checkCtx, "tcp", target)
			if err == nil {
				_ = c.Close()
				resCh <- true
				return
			}
			resCh <- false
		}(addr)
	}

	for range targets {
		if <-resCh {
			cancel()
			return true
		}
	}
	return false
}

type parsedProbeTarget struct {
	dialAddr   string
	hostHeader string
	serverName string
	method     string
	requestURI string
	useTLS     bool
}

func parseProbeTarget(raw string) parsedProbeTarget {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = defaultProbeTarget
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
			useTLS := strings.EqualFold(u.Scheme, "https")
			host := u.Hostname()
			port := u.Port()
			if port == "" {
				if useTLS {
					port = "443"
				} else {
					port = "80"
				}
			}
			hostHeader := u.Host
			if hostHeader == "" {
				hostHeader = host
			}
			reqURI := u.RequestURI()
			if reqURI == "" {
				reqURI = "/"
			}
			return parsedProbeTarget{
				dialAddr:   net.JoinHostPort(host, port),
				hostHeader: hostHeader,
				serverName: host,
				method:     "GET",
				requestURI: reqURI,
				useTLS:     useTLS,
			}
		}
	}

	targetHost, port, err := net.SplitHostPort(trimmed)
	dialAddr := trimmed
	if err != nil {
		targetHost = trimmed
		port = "80"
		dialAddr = net.JoinHostPort(targetHost, port)
	}
	method := "HEAD"
	reqURI := "/"
	if strings.EqualFold(targetHost, "www.gstatic.com") {
		method = "GET"
		reqURI = "/generate_204"
	}
	return parsedProbeTarget{
		dialAddr:   dialAddr,
		hostHeader: targetHost,
		serverName: targetHost,
		method:     method,
		requestURI: reqURI,
		useTLS:     false,
	}
}

func probeSingleOutbound(ctx context.Context, ob Outbound, targetAddr string) (int64, error) {
	pt := parseProbeTarget(targetAddr)
	reqLine := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", pt.method, pt.requestURI, pt.hostHeader)

	start := time.Now()
	conn, err := ob.DialContext(ctx, "tcp", pt.dialAddr)
	if err != nil {
		return 0, err
	}
	deadline := time.Now().Add(5 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if pt.useTLS {
		var tlsCfg *tls.Config
		if probeTLSConfigFn != nil {
			tlsCfg = probeTLSConfigFn(pt.serverName)
		} else {
			tlsCfg = &tls.Config{
				ServerName: pt.serverName,
				NextProtos: []string{"http/1.1"},
			}
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return 0, err
		}
		conn = tlsConn
		_ = conn.SetDeadline(deadline)
	}

	_, writeErr := conn.Write([]byte(reqLine))
	if writeErr == nil {
		buf := make([]byte, 32)
		n, readErr := conn.Read(buf)
		if readErr != nil && n == 0 {
			writeErr = readErr
		} else if n > 0 && !bytes.HasPrefix(bytes.ToUpper(buf[:n]), []byte("HTTP/")) {
			writeErr = fmt.Errorf("unexpected response: %q", string(buf[:n]))
		}
	}
	_ = conn.Close()
	if writeErr != nil {
		return 0, writeErr
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// buildDialCandidatesLocked builds an ordered list of up to maxFailoverAttempts (node, overrideIP) pairs
// combining cross-proxy fallback with Gemini-preferred Cloudflare IP fallback.
func (m *Manager) buildDialCandidatesLocked(now time.Time) []dialCandidate {
	if len(m.nodes) == 0 {
		return nil
	}

	var active *managedNode
	var others []*managedNode
	for _, n := range m.nodes {
		if n.name == m.activeName {
			active = n
		} else {
			others = append(others, n)
		}
	}
	if active == nil {
		active = m.nodes[0]
		if len(m.nodes) > 1 {
			others = append([]*managedNode(nil), m.nodes[1:]...)
		} else {
			others = nil
		}
	}

	sort.SliceStable(others, func(i, j int) bool {
		ci := others[i].health.isInCooldown(now)
		cj := others[j].health.isInCooldown(now)
		if ci != cj {
			return !ci // non-cooled-down first
		}
		if others[i].health.score != others[j].health.score {
			return others[i].health.score > others[j].health.score
		}
		return false
	})

	cf := m.cfProvider
	var candidates []dialCandidate
	seen := make(map[string]struct{})
	addCand := func(node *managedNode, ip string) {
		if node == nil || len(candidates) >= maxFailoverAttempts {
			return
		}
		c := dialCandidate{node: node, overrideIP: ip}
		k := c.key()
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		candidates = append(candidates, c)
	}

	addCFNodeWithGeminiIPs := func(node *managedNode, maxIPs int) {
		_, isCF := isNodeCFOptimized(node)
		if !isCF || cf == nil {
			addCand(node, "")
			return
		}
		curIP := cf.CurrentIP()
		added := 0
		if curIP != "" {
			addCand(node, curIP)
			added++
		}
		if added < maxIPs {
			for _, gip := range cf.GeminiPreferredIPs(curIP, maxIPs-added) {
				addCand(node, gip)
				added++
				if added >= maxIPs {
					break
				}
			}
		}
		if added == 0 {
			addCand(node, "")
		}
	}

	_, activeIsCF := isNodeCFOptimized(active)
	if !activeIsCF || cf == nil {
		// Active is non-CF (e.g. GCE-Hysteria2): try it first, then backup nodes (with Gemini-preferred CF IPs).
		addCand(active, "")
		for _, other := range others {
			addCFNodeWithGeminiIPs(other, 2)
		}
		return candidates
	}

	// Active is CF-optimized (e.g. bpb): try currentIP first.
	curIP := cf.CurrentIP()
	geminiBackups := cf.GeminiPreferredIPs(curIP, 2)
	if curIP != "" {
		addCand(active, curIP)
	} else if len(geminiBackups) > 0 {
		addCand(active, geminiBackups[0])
		geminiBackups = geminiBackups[1:]
	} else {
		addCand(active, "")
	}

	// Separate healthy other nodes from degraded/cooled-down ones.
	// During severe active-node congestion (>=900ms), also promote a non-cooled-down backup
	// node that is at least 2x faster and reasonably stable (>=72%) so requests do not stall
	// behind multiple slow CF IPs on the same congested route.
	activeCongested := active.health.avgLatencyMs >= 900
	var healthyOthers, degradedOthers []*managedNode
	for _, o := range others {
		inCooldown := o.health.isInCooldown(now)
		fastPeakRescue := activeCongested &&
			!inCooldown &&
			o.health.consecutiveFails == 0 &&
			o.health.successRate >= 0.72 &&
			o.health.avgLatencyMs > 0 &&
			o.health.avgLatencyMs*2 <= active.health.avgLatencyMs
		if !inCooldown && (o.health.score >= 60.0 || fastPeakRescue) {
			healthyOthers = append(healthyOthers, o)
		} else {
			degradedOthers = append(degradedOthers, o)
		}
	}

	// If another proxy is healthy, include it alongside the best Gemini backup IP;
	// otherwise prefer Gemini backup IPs on the active CF node before falling back to degraded nodes.
	if len(healthyOthers) > 0 {
		addCFNodeWithGeminiIPs(healthyOthers[0], 1)
		for _, gip := range geminiBackups {
			addCand(active, gip)
		}
		for _, o := range healthyOthers[1:] {
			addCFNodeWithGeminiIPs(o, 1)
		}
	} else {
		for _, gip := range geminiBackups {
			addCand(active, gip)
		}
	}
	for _, o := range degradedOthers {
		addCFNodeWithGeminiIPs(o, 1)
	}
	return candidates
}

// evaluateAutoSwitchLocked checks if activeName should switch based on stability-first health scores.
// Caller must hold m.mu.
func (m *Manager) evaluateAutoSwitchLocked(reason string, now time.Time) (changed bool, oldName, newName string) {
	if !m.autoSelect.Enabled || len(m.nodes) < 2 {
		return false, "", ""
	}
	if m.networkHealth == "local_offline" || m.networkHealth == "all_proxies_down" {
		return false, "", ""
	}

	var active *managedNode
	for _, n := range m.nodes {
		if n.name == m.activeName {
			active = n
			break
		}
	}
	if active == nil {
		return false, "", ""
	}

	var best *managedNode
	for _, n := range m.nodes {
		if n.health.isInCooldown(now) {
			continue
		}
		if best == nil || n.health.score > best.health.score {
			best = n
		}
	}
	if best == nil || best == active {
		return false, "", ""
	}

	emergency := active.health.isInCooldown(now) ||
		(active.health.consecutiveFails >= 1 && best.health.consecutiveFails == 0 && best.health.score >= active.health.score+5.0) ||
		(active.health.successRate < 0.85 && best.health.successRate >= 0.95 && best.health.consecutiveFails == 0)

	dwellElapsed := m.lastSwitchAt.IsZero() || now.Sub(m.lastSwitchAt) >= switchDwellDuration
	activeVerySlow := active.health.avgLatencyMs > 950 || active.health.jitterMs > 400
	activeStable := active.health.consecutiveFails == 0 && active.health.successRate >= 0.95
	requiredMargin := qualitySwitchMargin
	if active.health.avgLatencyMs > 1000 &&
		best.health.avgLatencyMs > 0 &&
		active.health.avgLatencyMs >= best.health.avgLatencyMs*2 &&
		best.health.successRate >= 0.80 {
		requiredMargin = 8.0
	}
	upgrade := dwellElapsed &&
		best.health.consecutiveOK >= 3 &&
		best.health.score >= active.health.score+requiredMargin &&
		(!activeStable || activeVerySlow)

	if !emergency && !upgrade {
		return false, "", ""
	}

	oldName = m.activeName
	newName = best.name
	m.activeName = newName
	m.lastSwitchAt = now
	m.lastSwitchReason = reason
	m.notifyChangeLocked()
	return true, oldName, newName
}

func (m *Manager) nodeHedgeHints(node *managedNode) (avgMs int64, jitterMs int64, degraded bool) {
	if node == nil {
		return 0, 0, false
	}
	m.mu.RLock()
	avgMs = node.health.avgLatencyMs
	jitterMs = node.health.jitterMs
	degraded = node.health.consecutiveFails > 0 || node.health.healthState == "degraded" || node.health.healthState == "cooldown"
	m.mu.RUnlock()
	return avgMs, jitterMs, degraded
}

func (m *Manager) tryAcquireHedgeSlot() bool {
	if m == nil {
		return true
	}
	if m.activeHedges.Add(1) > maxConcurrentHedges {
		m.activeHedges.Add(-1)
		return false
	}
	return true
}

func (m *Manager) releaseHedgeSlot() {
	if m == nil {
		return
	}
	m.activeHedges.Add(-1)
}

// shouldHedgeCandidate avoids speculative duplicate requests on the same healthy node
// (e.g. two CF IPs on the same congested route when TCP dial already succeeded), while
// still allowing cross-node hedging or hedging when the primary node is degraded.
func (m *Manager) shouldHedgeCandidate(primary, backup dialCandidate) bool {
	if m == nil || primary.node == nil || backup.node == nil {
		return true
	}
	if primary.node != backup.node {
		return true
	}
	m.mu.RLock()
	degraded := primary.node.health.consecutiveFails > 0 ||
		primary.node.health.healthState == "degraded" ||
		primary.node.health.healthState == "cooldown"
	m.mu.RUnlock()
	return degraded
}

func formatCandidateLabel(c dialCandidate) string {
	if c.node == nil {
		return ""
	}
	if c.overrideIP != "" {
		return c.node.name + "(" + c.overrideIP + ")"
	}
	return c.node.name
}

// recordStreamFailure tracks mid-stream transport failures that occur after initial handshake
// (e.g. QUIC/UDP packet loss resets) and penalizes the node when repeated failures occur.
func (m *Manager) recordStreamFailure(cand dialCandidate, err error) {
	if m == nil || cand.node == nil {
		return
	}
	now := time.Now()
	cf := m.cfProvider

	m.mu.Lock()
	if !m.autoSelect.Enabled {
		m.mu.Unlock()
		return
	}
	cutoff := now.Add(-streamFailWindow)
	kept := cand.node.health.recentStreamFails[:0]
	for _, ts := range cand.node.health.recentStreamFails {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	cand.node.health.recentStreamFails = kept
	if len(kept) < streamFailThreshold {
		m.mu.Unlock()
		return
	}
	cand.node.health.recentStreamFails = nil
	if err != nil {
		cand.node.lastError = err.Error()
	}
	cand.node.health.recordFailure(now)
	score := cand.node.health.score
	switched, oldName, newName := m.evaluateAutoSwitchLocked("stream_error", now)
	m.mu.Unlock()

	if cf != nil && cand.overrideIP != "" {
		cf.ReportFailure(cand.overrideIP)
	}
	log.Printf("[outbound] mid-stream failures detected on %s (%v); score=%.1f", formatCandidateLabel(cand), err, score)
	if switched {
		m.CloseIdleConnections()
		log.Printf("[outbound] auto-switched active node: %s -> %s (reason=stream_error)", oldName, newName)
	}
	m.triggerRateLimitedProbe()
}

// recordPassiveSuccess feeds a throttled real-traffic latency sample into nodeHealth.
func (m *Manager) recordPassiveSuccess(node *managedNode, latencyMs int64) {
	if m == nil || node == nil {
		return
	}
	now := time.Now()
	m.mu.Lock()
	if m.networkHealth == "all_proxies_down" || m.networkHealth == "local_offline" {
		m.networkHealth = "ok"
	}
	node.health.recordPassiveSuccess(latencyMs, now)
	m.mu.Unlock()
}

// recordFailoverOutcome attributes dial/first-exchange results without falsely penalizing nodes on universal failures.
func (m *Manager) recordFailoverOutcome(failed []dialCandidate, succeeded *dialCandidate, latencyMs int64) {
	now := time.Now()
	cf := m.cfProvider

	if succeeded == nil {
		// Universal failure across all attempted candidates: do not trip circuit breakers or flap active node.
		m.triggerRateLimitedProbe()
		return
	}

	// Report CF IP feedback when applicable.
	if cf != nil {
		for _, f := range failed {
			if f.overrideIP != "" {
				cf.ReportFailure(f.overrideIP)
			}
		}
		if succeeded.overrideIP != "" {
			cf.ReportSuccess(succeeded.overrideIP)
		}
	}

	var switched bool
	var oldName, newName string

	m.mu.Lock()
	if m.networkHealth == "all_proxies_down" || m.networkHealth == "local_offline" {
		m.networkHealth = "ok"
	}
	if len(failed) == 0 {
		// Normal business request succeeded on primary without failover:
		// record throttled passive telemetry so bursts do not flood the sliding window.
		succeeded.node.health.recordPassiveSuccess(latencyMs, now)
	} else {
		// Penalize only failed nodes that are distinct from the succeeding node
		// (same-node CF IP rotation should not mark the CF node itself as down).
		for _, f := range failed {
			if f.node == succeeded.node {
				continue
			}
			f.node.health.recordFailure(now)
		}
		succeeded.node.health.recordSuccess(latencyMs, now)
		m.failoverCount.Add(1)
		switched, oldName, newName = m.evaluateAutoSwitchLocked("failover", now)
	}
	m.mu.Unlock()

	if len(failed) > 0 {
		log.Printf("[outbound] request failover succeeded: %s -> %s (latency=%dms)", formatCandidateLabel(failed[0]), formatCandidateLabel(*succeeded), latencyMs)
	}
	if switched {
		m.CloseIdleConnections()
		log.Printf("[outbound] auto-switched active node: %s -> %s (reason=failover)", oldName, newName)
	}
}

// recordHedgeWin records a hedged race victory where the backup responded before the primary
// errored or timed out. Only prior hard failures are penalized; the slower primary is not
// marked as failed so healthy higher-latency nodes do not ping-pong.
func (m *Manager) recordHedgeWin(priorFailed []dialCandidate, slowPrimary dialCandidate, winner dialCandidate, latencyMs int64) {
	now := time.Now()
	cf := m.cfProvider

	if cf != nil {
		for _, f := range priorFailed {
			if f.overrideIP != "" {
				cf.ReportFailure(f.overrideIP)
			}
		}
		if winner.overrideIP != "" {
			cf.ReportSuccess(winner.overrideIP)
		}
	}

	var switched bool
	var oldName, newName string

	m.mu.Lock()
	if m.networkHealth == "all_proxies_down" || m.networkHealth == "local_offline" {
		m.networkHealth = "ok"
	}
	for _, f := range priorFailed {
		if f.node == winner.node {
			continue
		}
		f.node.health.recordFailure(now)
	}
	winner.node.health.recordSuccess(latencyMs, now)
	m.failoverCount.Add(1)

	if winner.node != nil && slowPrimary.node != nil && winner.node != slowPrimary.node {
		if m.lastHedgeWinnerNode == winner.node.name {
			m.consecutiveHedgeWins++
		} else {
			m.lastHedgeWinnerNode = winner.node.name
			m.consecutiveHedgeWins = 1
		}
		if m.consecutiveHedgeWins >= hedgeSwitchThreshold {
			m.consecutiveHedgeWins = 0
			switched, oldName, newName = m.evaluateAutoSwitchLocked("hedge_prefer", now)
		}
	} else {
		m.consecutiveHedgeWins = 0
		m.lastHedgeWinnerNode = ""
	}
	m.mu.Unlock()

	log.Printf("[outbound] hedged failover won: %s (slow) -> %s (latency=%dms)", formatCandidateLabel(slowPrimary), formatCandidateLabel(winner), latencyMs)
	if switched {
		m.CloseIdleConnections()
		log.Printf("[outbound] auto-switched active node: %s -> %s (reason=hedge_prefer)", oldName, newName)
	}
}
