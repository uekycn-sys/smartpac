package outbound

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ExitIPInfo describes the active outbound's public exit IP and geolocation metadata.
type ExitIPInfo struct {
	IP          string `json:"ip"`
	Node        string `json:"node"`
	LatencyMs   int64  `json:"latencyMs"`
	CountryCode string `json:"countryCode,omitempty"`
	Country     string `json:"country,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	GeminiSafe  string `json:"geminiSafe,omitempty"`
}

// NodeInfo describes a configured outbound node for display and API responses.
type NodeInfo struct {
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"`
	Address          string   `json:"address"`
	DialAddress      string   `json:"dialAddress,omitempty"`
	CFOptimized      bool     `json:"cfOptimized,omitempty"`
	Active           bool     `json:"active"`
	LastLatencyMs    *int64   `json:"lastLatencyMs"`
	LastError        string   `json:"lastError,omitempty"`
	Score            float64  `json:"score,omitempty"`
	SuccessRate      *float64 `json:"successRate,omitempty"`
	AvgLatencyMs     *int64   `json:"avgLatencyMs,omitempty"`
	JitterMs         *int64   `json:"jitterMs,omitempty"`
	ConsecutiveFails int      `json:"consecutiveFails,omitempty"`
	CooldownUntil    *string  `json:"cooldownUntil,omitempty"`
	HealthState      string   `json:"healthState,omitempty"`
}

type managedNode struct {
	name          string
	outbound      Outbound
	lastLatencyMs *int64
	lastError     string
	health        nodeHealth
}

type trackedConn struct {
	net.Conn
	mgr       *Manager
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		c.mgr.untrackConn(c)
	})
	return c.Conn.Close()
}

type trackedPacketConn struct {
	PacketConn
	mgr       *Manager
	closeOnce sync.Once
}

func (c *trackedPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.mgr.untrackPacketConn(c)
	})
	return c.PacketConn.Close()
}

// Manager manages multiple Outbound instances and routes DialContext calls to the active one.
type Manager struct {
	mu         sync.RWMutex
	nodes      []*managedNode
	activeName string
	onChange   func(activeName string, uris []string)

	connMu            sync.Mutex
	activeConns       map[*trackedConn]struct{}
	activePacketConns map[*trackedPacketConn]struct{}
	connResetters     []func()

	cfProvider           CFIPFailoverProvider
	autoSelect           AutoSelectOptions
	networkHealth        string
	probing              bool
	lastProbeAt          time.Time
	lastSwitchAt         time.Time
	lastSwitchReason     string
	lastUniversalProbeAt time.Time
	failoverCount        atomic.Int64
	activeHedges         atomic.Int32
	consecutiveHedgeWins int
	lastHedgeWinnerNode  string
	autoOptsCh           chan struct{}
	localNetCheck        func(ctx context.Context) bool
}

// NewManager creates an outbound Manager from a list of node URIs and an optional active node name.
func NewManager(uris []string, activeName string) (*Manager, error) {
	m := &Manager{
		activeConns:       make(map[*trackedConn]struct{}),
		activePacketConns: make(map[*trackedPacketConn]struct{}),
		networkHealth:     "unknown",
		autoOptsCh:        make(chan struct{}, 1),
	}
	for _, raw := range uris {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if _, err := m.AddURI(raw); err != nil {
			_ = m.Close()
			return nil, err
		}
	}
	if activeName != "" {
		if err := m.Select(activeName); err != nil {
			// Fall back to first node if requested active node is absent
			m.mu.Lock()
			if len(m.nodes) > 0 {
				m.activeName = m.nodes[0].name
			}
			m.mu.Unlock()
		}
	}
	return m, nil
}

// SetOnChange sets an optional callback invoked when nodes or active selection change.
func (m *Manager) SetOnChange(fn func(activeName string, uris []string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = fn
}

func (m *Manager) notifyChangeLocked() {
	if m.onChange == nil {
		return
	}
	uris := make([]string, len(m.nodes))
	for i, n := range m.nodes {
		uris[i] = n.outbound.RawURI()
	}
	cb := m.onChange
	active := m.activeName
	go cb(active, uris)
}

func (m *Manager) uniqueNameLocked(base, protocol, addr string) string {
	candidate := strings.TrimSpace(base)
	if candidate == "" {
		candidate = fmt.Sprintf("%s-%s", protocol, addr)
	}
	exists := func(name string) bool {
		for _, n := range m.nodes {
			if n.name == name {
				return true
			}
		}
		return false
	}
	if !exists(candidate) {
		return candidate
	}
	for i := 2; ; i++ {
		next := fmt.Sprintf("%s-%d", candidate, i)
		if !exists(next) {
			return next
		}
	}
}

// AddURI parses rawURI, constructs the outbound, and adds it to the manager.
func (m *Manager) AddURI(rawURI string) (NodeInfo, error) {
	ob, err := ParseAndCreate(rawURI)
	if err != nil {
		return NodeInfo{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	name := m.uniqueNameLocked(ob.Name(), ob.Protocol(), ob.Address())
	node := &managedNode{
		name:     name,
		outbound: ob,
		health:   newNodeHealth(),
	}
	m.nodes = append(m.nodes, node)
	if m.activeName == "" {
		m.activeName = name
	}
	info := m.toInfoLocked(node)
	m.notifyChangeLocked()
	return info, nil
}

// Remove removes an outbound node by name and closes it.
func (m *Manager) Remove(name string) error {
	m.mu.Lock()
	idx := -1
	for i, n := range m.nodes {
		if n.name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		m.mu.Unlock()
		return fmt.Errorf("outbound node %q not found", name)
	}
	removed := m.nodes[idx]
	m.nodes = append(m.nodes[:idx], m.nodes[idx+1:]...)
	wasActive := m.activeName == name
	if wasActive {
		if len(m.nodes) > 0 {
			m.activeName = m.nodes[0].name
		} else {
			m.activeName = ""
		}
	}
	m.notifyChangeLocked()
	m.mu.Unlock()

	if wasActive {
		m.ResetActiveConnections()
	}
	return removed.outbound.Close()
}

// Select switches the active outbound node by name and immediately closes stale connections.
func (m *Manager) Select(name string) error {
	_, err := m.SelectAndCount(name)
	return err
}

// SelectAndCount switches the active outbound node by name, closes existing active connections,
// and returns how many tracked connections were closed.
func (m *Manager) SelectAndCount(name string) (int, error) {
	m.mu.Lock()
	found := false
	changed := false
	for _, n := range m.nodes {
		if n.name == name {
			found = true
			if m.activeName != name {
				m.activeName = name
				changed = true
				m.lastSwitchAt = time.Now()
				m.lastSwitchReason = "manual"
				m.notifyChangeLocked()
			}
			break
		}
	}
	m.mu.Unlock()
	if !found {
		return 0, fmt.Errorf("outbound node %q not found", name)
	}
	if changed {
		return m.ResetActiveConnections(), nil
	}
	return 0, nil
}

// RegisterConnResetter registers a callback (e.g. closing idle HTTP transport pools) invoked on node/IP switch.
func (m *Manager) RegisterConnResetter(fn func()) {
	if fn == nil {
		return
	}
	m.connMu.Lock()
	m.connResetters = append(m.connResetters, fn)
	m.connMu.Unlock()
}

// CloseIdleConnections invokes registered resetters (e.g. closing idle HTTP transport pools)
// without closing live active connections.
func (m *Manager) CloseIdleConnections() {
	m.connMu.Lock()
	resetters := make([]func(), len(m.connResetters))
	copy(resetters, m.connResetters)
	m.connMu.Unlock()

	for _, fn := range resetters {
		fn()
	}
}

// ResetActiveConnections closes all tracked active outbound connections and notifies registered resetters.
func (m *Manager) ResetActiveConnections() int {
	m.connMu.Lock()
	conns := make([]*trackedConn, 0, len(m.activeConns))
	for tc := range m.activeConns {
		conns = append(conns, tc)
	}
	pconns := make([]*trackedPacketConn, 0, len(m.activePacketConns))
	for pc := range m.activePacketConns {
		pconns = append(pconns, pc)
	}
	m.activeConns = make(map[*trackedConn]struct{})
	m.activePacketConns = make(map[*trackedPacketConn]struct{})
	resetters := make([]func(), len(m.connResetters))
	copy(resetters, m.connResetters)
	m.connMu.Unlock()

	for _, tc := range conns {
		_ = tc.Conn.Close()
	}
	for _, pc := range pconns {
		_ = pc.PacketConn.Close()
	}
	for _, fn := range resetters {
		fn()
	}
	return len(conns) + len(pconns)
}

func (m *Manager) trackConn(conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	tc := &trackedConn{Conn: conn, mgr: m}
	m.connMu.Lock()
	if m.activeConns == nil {
		m.activeConns = make(map[*trackedConn]struct{})
	}
	m.activeConns[tc] = struct{}{}
	m.connMu.Unlock()
	return tc
}

func (m *Manager) untrackConn(tc *trackedConn) {
	m.connMu.Lock()
	delete(m.activeConns, tc)
	m.connMu.Unlock()
}

func (m *Manager) trackPacketConn(pc PacketConn) PacketConn {
	if pc == nil {
		return nil
	}
	tpc := &trackedPacketConn{PacketConn: pc, mgr: m}
	m.connMu.Lock()
	if m.activePacketConns == nil {
		m.activePacketConns = make(map[*trackedPacketConn]struct{})
	}
	m.activePacketConns[tpc] = struct{}{}
	m.connMu.Unlock()
	return tpc
}

func (m *Manager) untrackPacketConn(tpc *trackedPacketConn) {
	m.connMu.Lock()
	delete(m.activePacketConns, tpc)
	m.connMu.Unlock()
}

// Active returns the currently active Outbound, or nil if none is configured.
func (m *Manager) Active() Outbound {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.nodes {
		if n.name == m.activeName {
			return n.outbound
		}
	}
	if len(m.nodes) > 0 {
		return m.nodes[0].outbound
	}
	return nil
}

// ActiveInfo returns NodeInfo for the active outbound, if any.
func (m *Manager) ActiveInfo() (NodeInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.nodes {
		if n.name == m.activeName {
			return m.toInfoLocked(n), true
		}
	}
	return NodeInfo{}, false
}

// List returns metadata for all configured outbounds.
func (m *Manager) List() []NodeInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]NodeInfo, len(m.nodes))
	for i, n := range m.nodes {
		res[i] = m.toInfoLocked(n)
	}
	return res
}

func (m *Manager) toInfoLocked(n *managedNode) NodeInfo {
	info := NodeInfo{
		Name:             n.name,
		Protocol:         n.outbound.Protocol(),
		Address:          n.outbound.Address(),
		Active:           n.name == m.activeName,
		LastLatencyMs:    n.lastLatencyMs,
		LastError:        n.lastError,
		ConsecutiveFails: n.health.consecutiveFails,
		HealthState:      n.health.healthState,
	}
	if info.HealthState == "" {
		info.HealthState = "unknown"
	}
	if n.health.hasSamples {
		info.Score = n.health.score
		sr := float64(int(n.health.successRate*1000+0.5)) / 1000
		info.SuccessRate = &sr
		if n.health.avgLatencyMs > 0 {
			avg := n.health.avgLatencyMs
			info.AvgLatencyMs = &avg
			jit := n.health.jitterMs
			info.JitterMs = &jit
		}
	}
	if n.health.isInCooldown(time.Now()) {
		cu := n.health.cooldownUntil.UTC().Format(time.RFC3339)
		info.CooldownUntil = &cu
	}
	if dp, ok := n.outbound.(DialInfoProvider); ok {
		info.DialAddress, info.CFOptimized = dp.DialInfo()
	}
	return info
}

// ErrNoCFOutbound is returned when no configured outbound supports per-connection Cloudflare IP override.
var ErrNoCFOutbound = errors.New("no cloudflare-capable outbound node configured")

func (m *Manager) dialCandidateDirect(ctx context.Context, cand dialCandidate, network, address string) (net.Conn, error) {
	if cand.overrideIP != "" {
		if iod, ok := cand.node.outbound.(IPOverrideDialer); ok {
			return iod.DialContextWithIP(ctx, network, address, cand.overrideIP)
		}
	}
	return cand.node.outbound.DialContext(ctx, network, address)
}

// DialContext dials target address through the currently active outbound,
// or performs seamless dial + first-exchange failover across healthy proxies/Gemini-preferred CF IPs when autoSelect is enabled.
func (m *Manager) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	m.mu.RLock()
	autoEnabled := m.autoSelect.Enabled
	opts := m.autoSelect.withDefaults()
	var candidates []dialCandidate
	if autoEnabled {
		candidates = m.buildDialCandidatesLocked(time.Now())
	}
	m.mu.RUnlock()

	if !autoEnabled || len(candidates) <= 1 {
		ob := m.Active()
		if ob == nil {
			return nil, fmt.Errorf("no outbound proxy node configured")
		}
		conn, err := ob.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return m.trackConn(conn), nil
	}

	var failed []dialCandidate
	var lastErr error
	for i, cand := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx, cancel := context.WithTimeout(ctx, opts.FailoverTimeout)
		conn, err := m.dialCandidateDirect(attemptCtx, cand, network, address)
		cancel()
		if err != nil {
			failed = append(failed, cand)
			lastErr = err
			continue
		}

		remaining := candidates[i+1:]
		if len(remaining) == 0 {
			m.recordFailoverOutcome(failed, &cand, 0)
			return m.trackConn(conn), nil
		}

		fc := newFailoverConn(m, conn, cand, failed, remaining, address, opts.FailoverTimeout)
		return m.trackConn(fc), nil
	}

	// All candidates failed at dial time (universal failure).
	m.recordFailoverOutcome(failed, nil, 0)
	if lastErr == nil {
		lastErr = fmt.Errorf("all outbound proxy candidates failed")
	}
	return nil, lastErr
}

// DialPacket opens an upstream UDP packet connection using the active node if it implements
// PacketOutbound. When the active node does not support UDP (e.g. TCP-only VLESS) and autoSelect
// is enabled, it falls back to healthy UDP-capable nodes ordered by health score.
func (m *Manager) DialPacket(ctx context.Context) (PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	now := time.Now()
	m.mu.RLock()
	if len(m.nodes) == 0 {
		m.mu.RUnlock()
		return nil, fmt.Errorf("no outbound proxy node configured")
	}
	autoEnabled := m.autoSelect.Enabled

	var active *managedNode
	for _, n := range m.nodes {
		if n.name == m.activeName {
			active = n
			break
		}
	}
	if active == nil {
		active = m.nodes[0]
	}

	var candidates []PacketOutbound
	if po, ok := active.outbound.(PacketOutbound); ok {
		candidates = append(candidates, po)
	}

	if autoEnabled {
		var backups []*managedNode
		for _, n := range m.nodes {
			if n == active {
				continue
			}
			if _, ok := n.outbound.(PacketOutbound); !ok {
				continue
			}
			if n.health.isInCooldown(now) || n.health.healthState == "degraded" || n.health.consecutiveFails > 0 {
				continue
			}
			backups = append(backups, n)
		}
		sort.SliceStable(backups, func(i, j int) bool {
			return backups[i].health.score > backups[j].health.score
		})
		for _, b := range backups {
			candidates = append(candidates, b.outbound.(PacketOutbound))
		}
	}
	activeName := active.name
	activeProto := active.outbound.Protocol()
	m.mu.RUnlock()

	if len(candidates) == 0 {
		if autoEnabled {
			return nil, fmt.Errorf("active outbound %q (%s) does not support UDP and no healthy UDP-capable fallback node is available", activeName, activeProto)
		}
		return nil, fmt.Errorf("active outbound %q (%s) does not support UDP", activeName, activeProto)
	}

	var lastErr error
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pc, err := cand.DialPacket(ctx)
		if err == nil {
			return m.trackPacketConn(pc), nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// DialWithCFIP dials target address through a Cloudflare-capable outbound using a specific cfIP override.
// Connections opened here are not added to activeConns so candidate probing never interrupts user traffic.
func (m *Manager) DialWithCFIP(ctx context.Context, cfIP, network, address string) (net.Conn, error) {
	m.mu.RLock()
	var selected IPOverrideDialer
	for _, n := range m.nodes {
		if n.name == m.activeName {
			if d, ok := n.outbound.(IPOverrideDialer); ok {
				selected = d
			}
			break
		}
	}
	if selected == nil {
		for _, n := range m.nodes {
			if d, ok := n.outbound.(IPOverrideDialer); ok {
				selected = d
				break
			}
		}
	}
	m.mu.RUnlock()

	if selected == nil {
		return nil, ErrNoCFOutbound
	}
	return selected.DialContextWithIP(ctx, network, address, cfIP)
}

// CheckExitIP queries external IP echo endpoints using a fresh non-pooled connection through the active outbound.
func (m *Manager) CheckExitIP(ctx context.Context) (ip string, nodeName string, latencyMs int64, err error) {
	info, err := m.CheckExitIPInfo(ctx)
	if err != nil {
		if info != nil {
			return "", info.Node, 0, err
		}
		return "", "", 0, err
	}
	return info.IP, info.Node, info.LatencyMs, nil
}

// CheckExitIPInfo queries external geolocation/IP endpoints using a fresh non-pooled connection through the active outbound.
func (m *Manager) CheckExitIPInfo(ctx context.Context) (*ExitIPInfo, error) {
	m.mu.RLock()
	var ob Outbound
	var nodeName string
	for _, n := range m.nodes {
		if n.name == m.activeName {
			ob = n.outbound
			nodeName = n.name
			break
		}
	}
	if ob == nil && len(m.nodes) > 0 {
		ob = m.nodes[0].outbound
		nodeName = m.nodes[0].name
	}
	m.mu.RUnlock()

	if ob == nil {
		return nil, fmt.Errorf("no outbound proxy node configured")
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext:       ob.DialContext,
			DisableKeepAlives: true,
			Proxy:             nil,
		},
	}
	defer client.CloseIdleConnections()

	// 1. Try ip-api.com (Chinese country/city names + ISP + countryCode)
	start := time.Now()
	var lastErr error
	if info, err := queryIPAPI(ctx, client, nodeName, start); err == nil {
		return info, nil
	} else {
		lastErr = err
	}

	// 2. Fallback to ipwho.is
	if info, err := queryIPWhoIs(ctx, client, nodeName, start); err == nil {
		return info, nil
	} else {
		lastErr = err
	}

	// 3. Fallback to plain IP echo endpoints
	endpoints := []string{
		"http://api.ipify.org",
		"http://checkip.amazonaws.com",
	}
	for _, ep := range endpoints {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if rerr != nil {
			lastErr = rerr
			continue
		}
		req.Header.Set("User-Agent", "smartpac-exitcheck/1.0")
		resp, derr := client.Do(req)
		if derr != nil {
			lastErr = derr
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s returned HTTP %d", ep, resp.StatusCode)
			continue
		}
		candidate := strings.TrimSpace(string(body))
		if parsed := net.ParseIP(candidate); parsed != nil {
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return &ExitIPInfo{
				IP:         parsed.String(),
				Node:       nodeName,
				LatencyMs:  ms,
				GeminiSafe: exitGeminiSafety(""),
			}, nil
		}
		lastErr = fmt.Errorf("invalid IP response from %s: %q", ep, candidate)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("failed to determine exit IP")
	}
	return &ExitIPInfo{Node: nodeName}, lastErr
}

func queryIPAPI(ctx context.Context, client *http.Client, nodeName string, start time.Time) (*ExitIPInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,query&lang=zh-CN", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "smartpac-exitcheck/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ip-api returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Query       string `json:"query"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Status != "success" {
		return nil, fmt.Errorf("ip-api status=%q", payload.Status)
	}
	parsed := net.ParseIP(strings.TrimSpace(payload.Query))
	if parsed == nil {
		return nil, fmt.Errorf("ip-api invalid IP %q", payload.Query)
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	cc := strings.ToUpper(strings.TrimSpace(payload.CountryCode))
	return &ExitIPInfo{
		IP:          parsed.String(),
		Node:        nodeName,
		LatencyMs:   ms,
		CountryCode: cc,
		Country:     strings.TrimSpace(payload.Country),
		City:        strings.TrimSpace(payload.City),
		ISP:         strings.TrimSpace(payload.ISP),
		GeminiSafe:  exitGeminiSafety(cc),
	}, nil
}

func queryIPWhoIs(ctx context.Context, client *http.Client, nodeName string, start time.Time) (*ExitIPInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "smartpac-exitcheck/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ipwho.is returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Success     bool   `json:"success"`
		IP          string `json:"ip"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
		Connection  struct {
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&payload); err != nil {
		return nil, err
	}
	if !payload.Success {
		return nil, fmt.Errorf("ipwho.is success=false")
	}
	parsed := net.ParseIP(strings.TrimSpace(payload.IP))
	if parsed == nil {
		return nil, fmt.Errorf("ipwho.is invalid IP %q", payload.IP)
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	cc := strings.ToUpper(strings.TrimSpace(payload.CountryCode))
	return &ExitIPInfo{
		IP:          parsed.String(),
		Node:        nodeName,
		LatencyMs:   ms,
		CountryCode: cc,
		Country:     strings.TrimSpace(payload.Country),
		City:        strings.TrimSpace(payload.City),
		ISP:         strings.TrimSpace(payload.Connection.ISP),
		GeminiSafe:  exitGeminiSafety(cc),
	}, nil
}

func exitGeminiSafety(countryCode string) string {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc == "" {
		return "unknown"
	}
	switch cc {
	case "HK", "MO", "CN", "RU", "BY", "IR", "KP", "SY", "CU":
		return "restricted"
	default:
		return "safe"
	}
}

// TestLatency dials a target address (e.g. "www.gstatic.com:80") via the named node.
func (m *Manager) TestLatency(ctx context.Context, name, targetAddr string) (int64, error) {
	m.mu.RLock()
	var targetNode *managedNode
	for _, n := range m.nodes {
		if n.name == name {
			targetNode = n
			break
		}
	}
	m.mu.RUnlock()
	if targetNode == nil {
		return 0, fmt.Errorf("outbound node %q not found", name)
	}

	if targetAddr == "" {
		targetAddr = "www.gstatic.com:80"
	}
	targetHost, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		targetHost = targetAddr
	}
	reqLine := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
	if strings.EqualFold(targetHost, "www.gstatic.com") {
		reqLine = fmt.Sprintf("GET /generate_204 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
	}

	start := time.Now()
	conn, err := targetNode.outbound.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		m.mu.Lock()
		targetNode.lastError = err.Error()
		targetNode.health.recordFailure(time.Now())
		m.mu.Unlock()
		return 0, err
	}
	// Send minimal HTTP request to verify end-to-end tunnel stream actually flows.
	deadline := time.Now().Add(5 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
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
		m.mu.Lock()
		targetNode.lastError = writeErr.Error()
		targetNode.health.recordFailure(time.Now())
		m.mu.Unlock()
		return 0, writeErr
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	m.mu.Lock()
	targetNode.lastLatencyMs = &ms
	targetNode.lastError = ""
	targetNode.health.recordSuccess(ms, time.Now())
	m.mu.Unlock()
	return ms, nil
}

// Close closes all managed outbounds and active connections.
func (m *Manager) Close() error {
	m.ResetActiveConnections()

	m.mu.Lock()
	nodes := m.nodes
	m.nodes = nil
	m.activeName = ""
	m.mu.Unlock()

	var firstErr error
	for _, n := range nodes {
		if err := n.outbound.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
