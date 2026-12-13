package smartpac

import (
	"context"
	_ "embed"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/uekycn-sys/smartpac/internal/autostart"
	"github.com/uekycn-sys/smartpac/internal/cfip"
	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/inbound"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/mixed"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	"github.com/uekycn-sys/smartpac/internal/outbound/direct"
	"github.com/uekycn-sys/smartpac/internal/outbound/vless"
	"github.com/uekycn-sys/smartpac/internal/sysproxy"
)

const (
	maxLearnedHosts             = 2000
	directConnectTimeout        = 1200 * time.Millisecond
	tlsHandshakeFallbackTimeout = 1500 * time.Millisecond
	storeSaveDebounce           = 2 * time.Second
)

//go:embed dashboard.html
var dashboardHTML []byte

// StateSnapshot is returned by GET /api/state.
type StateSnapshot struct {
	Summary    StateSummary               `json:"summary"`
	Config     StateConfig                `json:"config"`
	Settings   *SettingsPayload           `json:"settings,omitempty"`
	Autostart  *autostart.Status          `json:"autostart,omitempty"`
	SysProxy   *sysproxy.Status           `json:"sysproxy,omitempty"`
	AutoSelect *outbound.AutoSelectStatus `json:"autoSelect,omitempty"`
	Outbounds  []outbound.NodeInfo        `json:"outbounds"`
	CFIP       *cfip.Snapshot             `json:"cfip,omitempty"`
	Domains    []DomainRow                `json:"domains"`
}

// SettingsPayload exposes editable configuration fields for the Web Dashboard.
type SettingsPayload struct {
	ProxyListen                    string   `json:"proxyListen"`
	PACListen                      string   `json:"pacListen,omitempty"`
	HTTPSListen                    string   `json:"httpsListen"`
	AuthUsername                   string   `json:"authUsername"`
	AuthPassword                   string   `json:"authPassword"`
	DirectTimeoutMs                int      `json:"directTimeoutMs"`
	ProxyTimeoutMs                 int      `json:"proxyTimeoutMs"`
	DirectSlowThresholdMs          int      `json:"directSlowThresholdMs"`
	CFEnabled                      bool     `json:"cfEnabled"`
	CFIPv6Enabled                  *bool    `json:"cfIPv6Enabled,omitempty"`
	CFSampleCount                  int      `json:"cfSampleCount"`
	CFTopCount                     int      `json:"cfTopCount"`
	CFRefreshIntervalMinutes       int      `json:"cfRefreshIntervalMinutes"`
	CFTestHost                     string   `json:"cfTestHost"`
	CFCustomCIDRs                  []string `json:"cfCustomCIDRs"`
	AutoSelectEnabled              bool     `json:"autoSelectEnabled"`
	AutoSelectProbeIntervalSeconds int      `json:"autoSelectProbeIntervalSeconds"`
	AutoSelectFailoverTimeoutMs    int      `json:"autoSelectFailoverTimeoutMs"`
}

// StateSummary aggregates learned domain counts and queue size.
type StateSummary struct {
	DirectCount   int     `json:"directCount"`
	ProxyCount    int     `json:"proxyCount"`
	QueueLength   int     `json:"queueLength"`
	TodayRequests int     `json:"todayRequests"`
	PACUpdatedAt  *string `json:"pacUpdatedAt"`
}

// StateConfig exposes listen addresses and local paths for the dashboard.
type StateConfig struct {
	Listen     string `json:"listen"`
	Upstream   string `json:"upstream"`
	HTTPS      string `json:"https,omitempty"`
	PACURL     string `json:"pacUrl,omitempty"`
	ConfigPath string `json:"configPath,omitempty"`
}

// DomainRow represents a single .com domain record in GET /api/state.
type DomainRow struct {
	Domain       string  `json:"domain"`
	ProbeHost    string  `json:"probeHost"`
	Route        *string `json:"route"`
	Status       string  `json:"status"`
	DirectMs     *int64  `json:"directMs"`
	ProxyMs      *int64  `json:"proxyMs"`
	Locked       bool    `json:"locked"`
	FailStreak   int     `json:"failStreak"`
	PendingRoute *string `json:"pendingRoute"`
	LastSeen     *string `json:"lastSeen"`
	LastChecked  *string `json:"lastChecked"`
}

type probeJob struct {
	host  string
	force bool
}

// Service implements the self-learning Smart PAC proxy, dual-channel prober, PAC compiler, and Web Dashboard.
type Service struct {
	cfg          *config.Config
	configPath   string
	outbounds    *outbound.Manager
	cfipMgr      *cfip.Manager
	autostartMgr *autostart.Manager
	sysProxyMgr  *sysproxy.Manager
	pacOpts      PACOptions

	mu                  sync.Mutex
	saveMu              sync.Mutex
	store               *Store
	probeQueue          []probeJob
	queuedSet           map[string]struct{}
	activeSet           map[string]struct{}
	pacTimer            *time.Timer
	saveTimer           *time.Timer
	pendingConfirmDelay time.Duration
	stopped             bool
	stopCh              chan struct{}
	stopOnce            sync.Once
	directDial          *net.Dialer
	proxyHandlr         *httpproxy.Handler
	mixedSrv            *mixed.Server
}

// NewService constructs a Smart PAC Service.
func NewService(cfg *config.Config, mgr *outbound.Manager) *Service {
	listenAddr := cfg.EffectiveListen()
	lnHost, lnPort := config.SplitHostPortOrDefault(listenAddr, "127.0.0.1", "1180")

	s := &Service{
		cfg:       cfg,
		outbounds: mgr,
		pacOpts: PACOptions{
			UpstreamHost: lnHost,
			UpstreamPort: lnPort,
			ListenHost:   lnHost,
			ListenPort:   lnPort,
		},
		store:               LoadStore(cfg.DataFile),
		queuedSet:           make(map[string]struct{}),
		activeSet:           make(map[string]struct{}),
		pendingConfirmDelay: 15 * time.Second,
		stopCh:              make(chan struct{}),
		directDial:          &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
	}

	var auth *httpproxy.Auth
	if cfg.AuthUsername != "" || cfg.AuthPassword != "" {
		auth = &httpproxy.Auth{Username: cfg.AuthUsername, Password: cfg.AuthPassword}
	}
	s.proxyHandlr = httpproxy.NewHandler(s.DialRouting, auth)
	s.mixedSrv = mixed.New(listenAddr, s.DialRouting, cfg.AuthUsername, cfg.AuthPassword, s)
	s.mixedSrv.SetPacketDialer(s.DialPacketRouting)
	return s
}

func (s *Service) Name() string       { return "smart-pac" }
func (s *Service) Protocol() string   { return "pac+http+socks5" }
func (s *Service) ListenAddr() string { return s.mixedSrv.ListenAddr() }

// SetCFIPManager attaches a Cloudflare optimal IP manager for API exposure and dashboard control.
func (s *Service) SetCFIPManager(m *cfip.Manager) {
	s.mu.Lock()
	s.cfipMgr = m
	s.mu.Unlock()
}

// SetConfigPath configures where dashboard settings and node changes are persisted.
func (s *Service) SetConfigPath(path string) {
	s.mu.Lock()
	s.configPath = path
	s.mu.Unlock()
}

// SetAutostartManager attaches an OS silent autostart manager.
func (s *Service) SetAutostartManager(m *autostart.Manager) {
	s.mu.Lock()
	s.autostartMgr = m
	s.mu.Unlock()
}

// SetSysProxyManager attaches an OS system PAC proxy manager.
func (s *Service) SetSysProxyManager(m *sysproxy.Manager) {
	s.mu.Lock()
	s.sysProxyMgr = m
	s.mu.Unlock()
}

// SyncOutboundsConfig updates cfg with node changes and saves config.json safely.
func (s *Service) SyncOutboundsConfig(activeName string, allURIs []string) {
	s.mu.Lock()
	s.cfg.ActiveNode = activeName
	s.cfg.Nodes = append([]string(nil), allURIs...)
	var cfMgr *cfip.Manager
	var cfTestHostEmpty bool
	if s.cfipMgr != nil {
		cfMgr = s.cfipMgr
		cfTestHostEmpty = s.cfg.CFOptimize == nil || strings.TrimSpace(s.cfg.CFOptimize.TestHost) == ""
	}
	cfgPath := s.configPath
	var saveErr error
	if cfgPath != "" {
		saveErr = s.cfg.Save(cfgPath)
	}
	s.mu.Unlock()

	if cfMgr != nil && cfTestHostEmpty {
		if host := vless.ExtractCFTestHost(allURIs); host != "" {
			cfMgr.SetTestHost(host)
		}
	}
	if saveErr != nil {
		log.Printf("[smartpac] warning: failed to save config %s: %v", cfgPath, saveErr)
	}
}

// CloseIdleConnections closes any idle pooled outbound HTTP connections held by the PAC HTTP proxy handler.
func (s *Service) CloseIdleConnections() {
	s.proxyHandlr.Close()
}

// DialRouting records the visit, updates/schedules probing, and dials DIRECT or via the active Outbound
// with live TCP + TLS ClientHello fallback when DIRECT fails.
func (s *Service) DialRouting(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host = address
		port = ""
	}
	exitType, category := s.handleProxyVisitDetailed(host)
	if category == "LOCAL" {
		return s.directDial.DialContext(ctx, network, address)
	}
	if exitType == "DIRECT" {
		if category != "LEARNABLE" || s.outbounds == nil {
			return s.directDial.DialContext(ctx, network, address)
		}
		directCtx, cancel := context.WithTimeout(ctx, directConnectTimeout)
		conn, directErr := s.directDial.DialContext(directCtx, network, address)
		cancel()
		if directErr != nil {
			s.RecordDirectFailure(host, directErr.Error())
			return s.outbounds.DialContext(ctx, network, address)
		}
		if port == "443" {
			return newTLSFallbackConn(conn, address, tlsHandshakeFallbackTimeout, s.outbounds.DialContext, func(reason string) {
				s.RecordDirectFailure(host, reason)
			}), nil
		}
		return conn, nil
	}

	if s.outbounds == nil {
		return s.directDial.DialContext(ctx, network, address)
	}
	conn, upErr := s.outbounds.DialContext(ctx, network, address)
	if upErr == nil {
		return conn, nil
	}
	if ctx.Err() == nil {
		if fbConn, fbErr := s.directDial.DialContext(ctx, network, address); fbErr == nil {
			return fbConn, nil
		}
	}
	return nil, upErr
}

// DialPacketRouting returns a routing PacketConn that sends each UDP datagram either DIRECT
// or via the upstream outbound Manager.DialPacket according to ClassifyHost / SmartPAC state.
func (s *Service) DialPacketRouting(ctx context.Context) (outbound.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &smartPacketConn{
		svc:    s,
		ctx:    ctx,
		done:   make(chan struct{}),
		recvCh: make(chan smartPacketMsg, 64),
	}, nil
}

type smartPacketMsg struct {
	data []byte
	addr net.Addr
}

type smartPacketConn struct {
	svc    *Service
	ctx    context.Context
	done   chan struct{}
	recvCh chan smartPacketMsg

	mu           sync.Mutex
	closed       bool
	directConn   outbound.PacketConn
	upstreamConn outbound.PacketConn
	wg           sync.WaitGroup
}

func (c *smartPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case msg := <-c.recvCh:
		n := copy(b, msg.data)
		return n, msg.addr, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *smartPacketConn) WriteTo(b []byte, addr string) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.mu.Unlock()

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	exitType, category := c.svc.handleProxyVisitDetailed(host)
	if category == "LOCAL" || exitType == "DIRECT" || c.svc.outbounds == nil {
		pc, derr := c.getOrInitDirect()
		if derr != nil {
			return 0, derr
		}
		return pc.WriteTo(b, addr)
	}

	pc, uerr := c.getOrInitUpstream()
	if uerr != nil {
		return 0, uerr
	}
	return pc.WriteTo(b, addr)
}

func (c *smartPacketConn) getOrInitDirect() (outbound.PacketConn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.directConn != nil {
		pc := c.directConn
		c.mu.Unlock()
		return pc, nil
	}
	c.mu.Unlock()

	pc, err := direct.New("").DialPacket(c.ctx)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if c.directConn != nil {
		existing := c.directConn
		c.mu.Unlock()
		_ = pc.Close()
		return existing, nil
	}
	c.directConn = pc
	c.wg.Add(1)
	go c.readLoop(pc)
	c.mu.Unlock()
	return pc, nil
}

func (c *smartPacketConn) getOrInitUpstream() (outbound.PacketConn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.upstreamConn != nil {
		pc := c.upstreamConn
		c.mu.Unlock()
		return pc, nil
	}
	c.mu.Unlock()

	pc, err := c.svc.outbounds.DialPacket(c.ctx)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if c.upstreamConn != nil {
		existing := c.upstreamConn
		c.mu.Unlock()
		_ = pc.Close()
		return existing, nil
	}
	c.upstreamConn = pc
	c.wg.Add(1)
	go c.readLoop(pc)
	c.mu.Unlock()
	return pc, nil
}

func (c *smartPacketConn) readLoop(pc outbound.PacketConn) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case c.recvCh <- smartPacketMsg{data: cp, addr: src}:
		case <-c.done:
			return
		}
	}
}

func (c *smartPacketConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	dc := c.directConn
	uc := c.upstreamConn
	c.mu.Unlock()

	var firstErr error
	if dc != nil {
		if err := dc.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if uc != nil {
		if err := uc.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	c.wg.Wait()
	return firstErr
}

// Start initializes the PAC file, starts periodic rechecks, and runs the PAC HTTP+Proxy listener.
func (s *Service) Start(ctx context.Context) error {
	_, _ = s.RebuildPACNow()

	s.RunPeriodicRecheckScan()
	go s.recheckLoop()

	return s.mixedSrv.Start(ctx)
}

// Close gracefully stops timers, background scans, and the HTTP/Proxy server.
func (s *Service) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})

	s.mu.Lock()
	s.stopped = true
	if s.pacTimer != nil {
		s.pacTimer.Stop()
		s.pacTimer = nil
	}
	if s.saveTimer != nil {
		s.saveTimer.Stop()
		s.saveTimer = nil
	}
	data, err := s.marshalStoreLocked()
	s.mu.Unlock()
	if err == nil {
		_ = s.writeStoreBytes(data)
	}

	s.proxyHandlr.Close()
	return s.mixedSrv.Close()
}

func (s *Service) recheckLoop() {
	interval := time.Duration(s.cfg.RecheckScanIntervalHours) * time.Hour
	if interval <= 0 {
		interval = 2 * time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.RunPeriodicRecheckScan()
		}
	}
}

// ServeHTTP handles both proxy requests (CONNECT / absolute HTTP URLs) and PAC/Dashboard HTTP routes.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || r.URL.IsAbs() {
		s.proxyHandlr.ServeHTTP(w, r)
		return
	}

	if !s.validateLocalSecurity(w, r) {
		return
	}

	switch r.URL.Path {
	case "/proxy.pac.txt", "/1180.pac.txt", "/pac":
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleGetPAC(w)
	case "/", "/index.html":
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		_, _ = w.Write(dashboardHTML)
	case "/api/state":
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, s.GetStateSnapshot())
	case "/api/lock":
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleAPILock(w, r)
	case "/api/recheck":
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleAPIRecheck(w, r)
	case "/api/recheck-slow":
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleAPIRecheckSlow(w)
	case "/api/rebuild":
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleAPIRebuild(w)
	case "/api/outbounds":
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		var list []outbound.NodeInfo
		if s.outbounds != nil {
			list = s.outbounds.List()
		}
		writeJSON(w, http.StatusOK, map[string]any{"outbounds": list})
	case "/api/outbounds/select":
		s.handleAPIOutboundSelect(w, r)
	case "/api/outbounds/test":
		s.handleAPIOutboundTest(w, r)
	case "/api/outbounds/add":
		s.handleAPIOutboundAdd(w, r)
	case "/api/outbounds/remove":
		s.handleAPIOutboundRemove(w, r)
	case "/api/outbounds/auto-select":
		s.handleAPIOutboundAutoSelect(w, r)
	case "/api/outbounds/probe-all":
		s.handleAPIOutboundProbeAll(w, r)
	case "/api/outbound/exit-ip":
		s.handleAPIOutboundExitIP(w, r)
	case "/api/cfip":
		s.handleAPICFIPStatus(w, r)
	case "/api/cfip/scan":
		s.handleAPICFIPScan(w, r)
	case "/api/cfip/select":
		s.handleAPICFIPSelect(w, r)
	case "/api/settings":
		s.handleAPISettings(w, r)
	case "/api/autostart":
		s.handleAPIAutostart(w, r)
	case "/api/sysproxy":
		s.handleAPISysProxy(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Service) handleGetPAC(w http.ResponseWriter) {
	pacBytes, err := os.ReadFile(s.cfg.PACFile)
	if err != nil {
		text, rerr := s.RebuildPACNow()
		if rerr != nil {
			s.mu.Lock()
			text = BuildPACContent(s.store, s.pacOpts)
			s.mu.Unlock()
		}
		pacBytes = []byte(text)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	_, _ = w.Write(pacBytes)
}

func (s *Service) handleAPILock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
		Route  string `json:"route"`
		Locked *bool  `json:"locked"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	info := ClassifyHost(body.Domain)
	if info.Host == "" || info.Category == "LOCAL" || info.Category == "PUBLIC_IP" || info.Category == "CN" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "仅支持锁定可学习域名或主机"})
		return
	}
	if info.Category == "SEED_SUBDOMAIN_DIRECT" || info.Category == "SEED_COM_DIRECT" || info.Category == "SEED_NON_CN_COM_DIRECT" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "内置底线种子域名不可覆盖"})
		return
	}
	if body.Route != "DIRECT" && body.Route != "PROXY" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "route 必须为 DIRECT 或 PROXY"})
		return
	}
	locked := true
	if body.Locked != nil {
		locked = *body.Locked
	}
	host := info.Host

	s.mu.Lock()
	existing := s.store.Domains[host]
	if existing == nil {
		existing = &DomainEntry{
			ProbeHost: host,
			LastSeen:  strPtr(time.Now().UTC().Format(time.RFC3339)),
		}
		s.store.Domains[host] = existing
	}
	existing.ProbeHost = host
	existing.Route = strPtr(body.Route)
	existing.Locked = locked
	existing.PendingRoute = nil
	s.pruneStoreLocked()
	_ = s.saveStoreSyncLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": host, "entry": existing})
}

func (s *Service) handleAPIRecheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	info := ClassifyHost(body.Domain)
	if info.Category != "LEARNABLE" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "仅支持对可学习主机触发复检"})
		return
	}
	host := info.Host

	s.mu.Lock()
	if s.store.Domains[host] == nil {
		s.store.Domains[host] = &DomainEntry{
			ProbeHost: host,
			LastSeen:  strPtr(time.Now().UTC().Format(time.RFC3339)),
		}
		s.pruneStoreLocked()
		_ = s.saveStoreSyncLocked()
	}
	queued := s.enqueueProbeLocked(host, true)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": host, "queued": queued})
}

func (s *Service) handleAPIRecheckSlow(w http.ResponseWriter) {
	queued := s.RecheckSlowDirectDomains()
	if queued == nil {
		queued = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"queued":  len(queued),
		"domains": queued,
	})
}

// RecheckSlowDirectDomains queues unlocked slow DIRECT or pending-flip hosts for immediate forced re-probing.
func (s *Service) RecheckSlowDirectDomains() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	var targets []string
	for domain, entry := range s.store.Domains {
		if entry == nil || entry.Locked {
			continue
		}
		if ClassifyHost(domain).Category != "LEARNABLE" {
			continue
		}
		hasPending := entry.PendingRoute != nil && *entry.PendingRoute != ""
		isSlowDirect := entry.Route != nil && *entry.Route == "DIRECT" && (entry.DirectMs == nil || *entry.DirectMs > 500)
		if hasPending || isSlowDirect {
			targets = append(targets, domain)
		}
	}
	sort.Strings(targets)

	var queued []string
	for _, domain := range targets {
		if s.enqueueProbeLocked(domain, true) {
			queued = append(queued, domain)
		}
	}
	return queued
}

func (s *Service) handleAPIRebuild(w http.ResponseWriter) {
	pacText, err := s.RebuildPACNow()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	updatedAt := s.store.PACUpdatedAt
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"pacBytes":  len(pacText),
		"updatedAt": updatedAt,
	})
}

func (s *Service) handleAPIOutboundSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	closed, err := s.outbounds.SelectAndCount(body.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "closedConns": closed})
}

func (s *Service) handleAPIOutboundExitIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	info, err := s.outbounds.CheckExitIPInfo(ctx)
	if err != nil {
		nodeName := ""
		if info != nil {
			nodeName = info.Node
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "node": nodeName})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"ip":          info.IP,
		"node":        info.Node,
		"latencyMs":   info.LatencyMs,
		"countryCode": info.CountryCode,
		"country":     info.Country,
		"city":        info.City,
		"isp":         info.ISP,
		"geminiSafe":  info.GeminiSafe,
	})
}

func (s *Service) handleAPICFIPStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	mgr := s.cfipMgr
	s.mu.Unlock()
	if mgr == nil {
		writeJSON(w, http.StatusOK, cfip.Snapshot{Enabled: false, Candidates: []cfip.IPResult{}})
		return
	}
	writeJSON(w, http.StatusOK, mgr.Snapshot())
}

func (s *Service) handleAPICFIPScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	mgr := s.cfipMgr
	s.mu.Unlock()
	if mgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Cloudflare 优选 IP 功能未初始化"})
		return
	}
	var body struct {
		Mode  string `json:"mode"`
		Force *bool  `json:"force,omitempty"`
	}
	_ = readJSONBody(r, &body)
	var started bool
	mode := strings.TrimSpace(body.Mode)
	if strings.EqualFold(mode, "pool") {
		started = mgr.TriggerPoolScan()
	} else if (body.Force != nil && *body.Force) || (body.Force == nil && strings.EqualFold(mode, "full")) {
		started = mgr.TriggerForceScan()
	} else {
		started = mgr.TriggerScan()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": started, "cfip": mgr.Snapshot()})
}

func (s *Service) handleAPICFIPSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	mgr := s.cfipMgr
	s.mu.Unlock()
	if mgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Cloudflare 优选 IP 功能未初始化"})
		return
	}
	var body struct {
		IP string `json:"ip"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := mgr.SelectIP(body.IP); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	closed := 0
	if s.outbounds != nil {
		closed = s.outbounds.ResetActiveConnections()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "closedConns": closed, "cfip": mgr.Snapshot()})
}

func (s *Service) handleAPIOutboundTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name   string `json:"name"`
		Target string `json:"target"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	ms, err := s.outbounds.TestLatency(ctx, body.Name, body.Target)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "latencyMs": ms})
}

func (s *Service) handleAPIOutboundAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		URI string `json:"uri"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	lines := strings.Split(body.URI, "\n")
	var added []outbound.NodeInfo
	var errs []string
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		info, err := s.outbounds.AddURI(line)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		added = append(added, info)
	}
	if len(added) == 0 {
		msg := "请输入有效的节点链接"
		if len(errs) > 0 {
			msg = strings.Join(errs, "; ")
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"node":   added[0],
		"nodes":  added,
		"added":  len(added),
		"errors": errs,
	})
}

func (s *Service) handleAPIOutboundRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.outbounds.Remove(body.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleAPIOutboundAutoSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.outbounds.SetAutoSelectEnabled(body.Enabled)

	s.mu.Lock()
	if s.cfg.AutoSelect == nil {
		s.cfg.AutoSelect = &config.AutoSelectConfig{}
	}
	en := body.Enabled
	s.cfg.AutoSelect.Enabled = &en
	cfgPath := s.configPath
	var saveErr error
	if cfgPath != "" {
		saveErr = s.cfg.Save(cfgPath)
	}
	s.mu.Unlock()

	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存配置失败: " + saveErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"autoSelect": s.outbounds.AutoSelectStatus(),
		"outbounds":  s.outbounds.List(),
	})
}

func (s *Service) handleAPIOutboundProbeAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.outbounds == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	s.outbounds.ProbeAllNodes(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"autoSelect": s.outbounds.AutoSelectStatus(),
		"outbounds":  s.outbounds.List(),
	})
}

// HandleProxyVisit classifies rawHost, updates counters/learners, and returns DIRECT or UPSTREAM.
func (s *Service) HandleProxyVisit(rawHost string) string {
	exitType, _ := s.handleProxyVisitDetailed(rawHost)
	return exitType
}

func (s *Service) handleProxyVisitDetailed(rawHost string) (exitType string, category string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	today := localDateKey(time.Now())
	if s.store.Stats.TodayDate != today {
		s.store.Stats.TodayDate = today
		s.store.Stats.TodayRequests = 0
	}
	s.store.Stats.TodayRequests++

	info := ClassifyHost(rawHost)
	if info.Category != "LEARNABLE" {
		s.scheduleStoreSaveLocked()
		return info.Exit, info.Category
	}

	host := info.Host
	nowISO := time.Now().UTC().Format(time.RFC3339)
	entry := s.store.Domains[host]
	if entry == nil {
		entry = &DomainEntry{
			ProbeHost: host,
			LastSeen:  strPtr(nowISO),
		}
		s.store.Domains[host] = entry
		s.pruneStoreLocked()
		s.scheduleStoreSaveLocked()
		s.enqueueProbeLocked(host, false)
		return "UPSTREAM", info.Category
	}

	entry.LastSeen = strPtr(nowISO)
	if entry.ProbeHost == "" {
		entry.ProbeHost = host
	}
	s.scheduleStoreSaveLocked()

	if entry.Route == nil || *entry.Route == "" {
		s.enqueueProbeLocked(host, false)
		return "UPSTREAM", info.Category
	}
	if *entry.Route == "DIRECT" {
		return "DIRECT", info.Category
	}
	return "UPSTREAM", info.Category
}

// RecordDirectFailure marks a learnable host as PROXY immediately after a live DIRECT TCP or TLS failure.
func (s *Service) RecordDirectFailure(rawHost, _ string) {
	host := NormalizeHost(rawHost)
	if host == "" || ClassifyHost(host).Category != "LEARNABLE" {
		return
	}

	nowISO := time.Now().UTC().Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()

	entry := s.store.Domains[host]
	if entry == nil {
		entry = &DomainEntry{
			ProbeHost: host,
			LastSeen:  strPtr(nowISO),
		}
		s.store.Domains[host] = entry
	}
	if entry.Locked {
		return
	}
	entry.ProbeHost = host
	entry.Route = strPtr("PROXY")
	entry.PendingRoute = nil
	entry.DirectMs = nil
	entry.FailStreak++
	entry.LastChecked = strPtr(nowISO)
	s.pruneStoreLocked()
	s.scheduleStoreSaveLocked()
}

func (s *Service) pruneStoreLocked() {
	if len(s.store.Domains) <= maxLearnedHosts {
		return
	}
	type evictCandidate struct {
		host     string
		lastSeen int64
	}
	var candidates []evictCandidate
	for host, entry := range s.store.Domains {
		if entry != nil && entry.Locked {
			continue
		}
		if _, ok := s.queuedSet[host]; ok {
			continue
		}
		if _, ok := s.activeSet[host]; ok {
			continue
		}
		var ts int64
		if entry != nil && entry.LastSeen != nil && *entry.LastSeen != "" {
			if parsed, err := time.Parse(time.RFC3339, *entry.LastSeen); err == nil {
				ts = parsed.UnixNano()
			}
		}
		candidates = append(candidates, evictCandidate{host: host, lastSeen: ts})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].lastSeen != candidates[j].lastSeen {
			return candidates[i].lastSeen < candidates[j].lastSeen
		}
		return candidates[i].host < candidates[j].host
	})
	excess := len(s.store.Domains) - maxLearnedHosts
	for i := 0; i < len(candidates) && i < excess; i++ {
		delete(s.store.Domains, candidates[i].host)
	}
}

// RebuildPACNow compiles the PAC file immediately and persists pacUpdatedAt.
func (s *Service) RebuildPACNow() (string, error) {
	s.mu.Lock()
	if s.pacTimer != nil {
		s.pacTimer.Stop()
		s.pacTimer = nil
	}
	pacText := BuildPACContent(s.store, s.pacOpts)
	if err := AtomicWriteFile(s.cfg.PACFile, []byte(pacText)); err != nil {
		s.mu.Unlock()
		return "", err
	}
	s.store.PACUpdatedAt = strPtr(time.Now().UTC().Format(time.RFC3339))
	data, err := s.marshalStoreLocked()
	s.mu.Unlock()
	if err != nil {
		return pacText, err
	}
	return pacText, s.writeStoreBytes(data)
}

func (s *Service) marshalStoreLocked() ([]byte, error) {
	data, err := json.MarshalIndent(s.store, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	return data, nil
}

func (s *Service) writeStoreBytes(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	return AtomicWriteFile(s.cfg.DataFile, data)
}

func (s *Service) saveStoreSyncLocked() error {
	if s.stopped {
		return nil
	}
	data, err := s.marshalStoreLocked()
	if err != nil {
		return err
	}
	return s.writeStoreBytes(data)
}

func (s *Service) scheduleStoreSaveLocked() {
	if s.stopped || s.saveTimer != nil {
		return
	}
	s.saveTimer = time.AfterFunc(storeSaveDebounce, func() {
		s.mu.Lock()
		s.saveTimer = nil
		if s.stopped {
			s.mu.Unlock()
			return
		}
		data, err := s.marshalStoreLocked()
		s.mu.Unlock()
		if err == nil {
			_ = s.writeStoreBytes(data)
		}
	})
}

func (s *Service) enqueueProbeLocked(rawHost string, force bool) bool {
	host := NormalizeHost(rawHost)
	if host == "" || ClassifyHost(host).Category != "LEARNABLE" {
		return false
	}
	if _, ok := s.queuedSet[host]; ok {
		return false
	}
	if _, ok := s.activeSet[host]; ok {
		return false
	}
	if entry := s.store.Domains[host]; !force && entry != nil && entry.Locked {
		return false
	}
	s.queuedSet[host] = struct{}{}
	s.probeQueue = append(s.probeQueue, probeJob{host: host, force: force})
	s.pumpProbeQueueLocked()
	return true
}

func (s *Service) pumpProbeQueueLocked() {
	for len(s.activeSet) < s.cfg.ProbeConcurrency && len(s.probeQueue) > 0 {
		job := s.probeQueue[0]
		s.probeQueue = s.probeQueue[1:]
		delete(s.queuedSet, job.host)
		s.activeSet[job.host] = struct{}{}

		go func(j probeJob) {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[smartpac] probe panic for %s: %v", j.host, r)
				}
				s.mu.Lock()
				delete(s.activeSet, j.host)
				s.pumpProbeQueueLocked()
				s.mu.Unlock()
			}()
			s.processProbeJob(j)
		}(job)
	}
}

func (s *Service) processProbeJob(job probeJob) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	existing := s.store.Domains[job.host]
	if existing == nil {
		existing = &DomainEntry{
			ProbeHost: job.host,
			LastSeen:  strPtr(time.Now().UTC().Format(time.RFC3339)),
		}
	}
	if !job.force && existing.Locked {
		s.mu.Unlock()
		return
	}
	targetHost := existing.ProbeHost
	if targetHost == "" {
		targetHost = job.host
	}
	s.mu.Unlock()

	var dialProxy inbound.DialFunc
	if s.outbounds != nil {
		dialProxy = s.outbounds.DialContext
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-s.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer cancel()

	directRes, proxyRes := RunDualChannelProbe(
		ctx,
		dialProxy,
		targetHost,
		targetHost,
		time.Duration(s.cfg.DirectTimeoutMs)*time.Millisecond,
		time.Duration(s.cfg.ProxyTimeoutMs)*time.Millisecond,
	)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	current := s.store.Domains[job.host]
	if current == nil {
		current = existing
	}
	verdict := EvaluateRouteWithOptions(current, directRes, proxyRes, EvaluateOptions{
		ForceImmediate:        job.force,
		DirectSlowThresholdMs: int64(s.cfg.DirectSlowThresholdMs),
	})
	nowISO := time.Now().UTC().Format(time.RFC3339)

	keepLocked := current.Locked
	nextRoute := verdict.Route
	nextPending := verdict.PendingRoute
	if keepLocked && current.Route != nil {
		nextRoute = *current.Route
		nextPending = nil
	}
	probeHost := current.ProbeHost
	if probeHost == "" {
		probeHost = job.host
	}
	lastSeen := current.LastSeen
	if lastSeen == nil {
		lastSeen = strPtr(nowISO)
	}

	s.store.Domains[job.host] = &DomainEntry{
		ProbeHost:    probeHost,
		Route:        strPtr(nextRoute),
		DirectMs:     verdict.DirectMs,
		ProxyMs:      verdict.ProxyMs,
		Locked:       keepLocked,
		FailStreak:   verdict.FailStreak,
		PendingRoute: nextPending,
		LastSeen:     lastSeen,
		LastChecked:  strPtr(nowISO),
	}
	s.pruneStoreLocked()
	s.scheduleStoreSaveLocked()
	if !keepLocked && nextPending != nil && *nextPending != "" {
		delay := s.pendingConfirmDelay
		if delay <= 0 {
			delay = 15 * time.Second
		}
		host := job.host
		time.AfterFunc(delay, func() {
			s.mu.Lock()
			if !s.stopped {
				if entry := s.store.Domains[host]; entry != nil && !entry.Locked && entry.PendingRoute != nil && *entry.PendingRoute != "" {
					s.enqueueProbeLocked(host, false)
				}
			}
			s.mu.Unlock()
		})
	}
}

// RunPeriodicRecheckScan schedules stale, pending-flip, slow-direct, or previously failed domains for re-probing.
func (s *Service) RunPeriodicRecheckScan() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	normalAge := time.Duration(s.cfg.RecheckNormalAgeDays) * 24 * time.Hour
	failedAge := time.Duration(s.cfg.RecheckFailedAgeHours) * time.Hour
	slowAge := time.Duration(s.cfg.RecheckSlowAgeHours) * time.Hour
	if slowAge <= 0 {
		slowAge = 12 * time.Hour
	}

	type candidate struct {
		domain   string
		priority bool
		age      time.Duration
	}
	var candidates []candidate

	for domain, entry := range s.store.Domains {
		if entry == nil || entry.Locked {
			continue
		}
		if _, ok := s.queuedSet[domain]; ok {
			continue
		}
		if _, ok := s.activeSet[domain]; ok {
			continue
		}
		var age time.Duration
		if entry.LastChecked != nil && *entry.LastChecked != "" {
			if parsed, err := time.Parse(time.RFC3339, *entry.LastChecked); err == nil {
				age = now.Sub(parsed)
			} else {
				age = 1000 * 24 * time.Hour
			}
		} else {
			age = 1000 * 24 * time.Hour
		}

		needPending := entry.PendingRoute != nil && *entry.PendingRoute != ""
		needMissing := entry.Route == nil || *entry.Route == "" || entry.LastChecked == nil
		needFail := entry.FailStreak > 0 && age > failedAge
		needSlowDirect := entry.Route != nil && *entry.Route == "DIRECT" &&
			(entry.DirectMs == nil || *entry.DirectMs > DefaultStabilityTriggerMs) &&
			age > slowAge
		needAge := age > normalAge
		if needPending || needMissing || needFail || needSlowDirect || needAge {
			candidates = append(candidates, candidate{
				domain:   domain,
				priority: needPending || needMissing,
				age:      age,
			})
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].priority != candidates[j].priority {
			return candidates[i].priority
		}
		return candidates[i].age > candidates[j].age
	})
	if len(candidates) > s.cfg.RecheckBatchLimit {
		candidates = candidates[:s.cfg.RecheckBatchLimit]
	}

	interval := time.Duration(s.cfg.RecheckEnqueueIntervalMs) * time.Millisecond
	for idx, item := range candidates {
		domain := item.domain
		delay := time.Duration(idx) * interval
		time.AfterFunc(delay, func() {
			s.mu.Lock()
			if !s.stopped {
				s.enqueueProbeLocked(domain, false)
			}
			s.mu.Unlock()
		})
	}
	return len(candidates)
}

// GetStateSnapshot returns the dashboard state snapshot.
func (s *Service) GetStateSnapshot() StateSnapshot {
	s.mu.Lock()
	domains := make([]string, 0, len(s.store.Domains))
	for d := range s.store.Domains {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	rows := make([]DomainRow, 0, len(domains))
	directCount := 0
	proxyCount := 0
	for _, domain := range domains {
		e := s.store.Domains[domain]
		if e == nil {
			continue
		}
		_, isActive := s.activeSet[domain]
		_, isQueued := s.queuedSet[domain]
		isProbing := isActive || isQueued

		status := "PROBING"
		if e.Route != nil && *e.Route != "" {
			if isProbing && !e.Locked {
				status = "PROBING"
			} else {
				status = *e.Route
			}
			if *e.Route == "DIRECT" {
				directCount++
			} else if *e.Route == "PROXY" {
				proxyCount++
			}
		}

		probeHost := e.ProbeHost
		if probeHost == "" {
			probeHost = domain
		}
		rows = append(rows, DomainRow{
			Domain:       domain,
			ProbeHost:    probeHost,
			Route:        e.Route,
			Status:       status,
			DirectMs:     e.DirectMs,
			ProxyMs:      e.ProxyMs,
			Locked:       e.Locked,
			FailStreak:   e.FailStreak,
			PendingRoute: e.PendingRoute,
			LastSeen:     e.LastSeen,
			LastChecked:  e.LastChecked,
		})
	}

	today := localDateKey(time.Now())
	todayRequests := 0
	if s.store.Stats.TodayDate == today {
		todayRequests = s.store.Stats.TodayRequests
	}
	queueLen := len(s.probeQueue) + len(s.activeSet)
	pacUpdatedAt := s.store.PACUpdatedAt
	cfMgr := s.cfipMgr
	asMgr := s.autostartMgr
	spMgr := s.sysProxyMgr
	settingsPayload := s.buildSettingsPayloadLocked()
	cfgPath := s.configPath
	listenAddr := s.cfg.EffectiveListen()
	httpsListen := s.cfg.HTTPSListen
	pacHost := s.pacOpts.ListenHost
	switch strings.TrimSpace(pacHost) {
	case "", "0.0.0.0", "::", "[::]":
		pacHost = "127.0.0.1"
	}
	pacURL := "http://" + net.JoinHostPort(pacHost, s.pacOpts.ListenPort) + "/proxy.pac.txt"
	s.mu.Unlock()

	var nodes []outbound.NodeInfo
	var autoStatus *outbound.AutoSelectStatus
	if s.outbounds != nil {
		nodes = s.outbounds.List()
		st := s.outbounds.AutoSelectStatus()
		autoStatus = &st
	}
	var cfSnap *cfip.Snapshot
	if cfMgr != nil {
		snap := cfMgr.Snapshot()
		cfSnap = &snap
	}
	var asStatus *autostart.Status
	if asMgr != nil {
		st := asMgr.Status()
		asStatus = &st
	}
	var spStatus *sysproxy.Status
	if spMgr != nil {
		st := spMgr.Status()
		spStatus = &st
	}

	return StateSnapshot{
		Summary: StateSummary{
			DirectCount:   directCount,
			ProxyCount:    proxyCount,
			QueueLength:   queueLen,
			TodayRequests: todayRequests,
			PACUpdatedAt:  pacUpdatedAt,
		},
		Config: StateConfig{
			Listen:     listenAddr,
			Upstream:   listenAddr,
			HTTPS:      httpsListen,
			PACURL:     pacURL,
			ConfigPath: cfgPath,
		},
		Settings:   settingsPayload,
		Autostart:  asStatus,
		SysProxy:   spStatus,
		AutoSelect: autoStatus,
		Outbounds:  nodes,
		CFIP:       cfSnap,
		Domains:    rows,
	}
}

func (s *Service) buildSettingsPayloadLocked() *SettingsPayload {
	if s.cfg == nil {
		return nil
	}
	cf := s.cfg.CFOptimize
	if cf == nil {
		cf = &config.CFOptimizeConfig{}
	}
	autoSel := s.cfg.AutoSelect
	if autoSel == nil {
		autoSel = &config.AutoSelectConfig{}
	}
	customCIDRs := make([]string, len(cf.CustomCIDRs))
	copy(customCIDRs, cf.CustomCIDRs)
	cfIPv6Enabled := s.cfg.CFIPv6Enabled()
	return &SettingsPayload{
		ProxyListen:                    s.cfg.EffectiveListen(),
		PACListen:                      "",
		HTTPSListen:                    s.cfg.HTTPSListen,
		AuthUsername:                   s.cfg.AuthUsername,
		AuthPassword:                   s.cfg.AuthPassword,
		DirectTimeoutMs:                s.cfg.DirectTimeoutMs,
		ProxyTimeoutMs:                 s.cfg.ProxyTimeoutMs,
		DirectSlowThresholdMs:          s.cfg.DirectSlowThresholdMs,
		CFEnabled:                      s.cfg.CFOptimizeEnabled(),
		CFIPv6Enabled:                  &cfIPv6Enabled,
		CFSampleCount:                  cf.SampleCount,
		CFTopCount:                     cf.TopCount,
		CFRefreshIntervalMinutes:       cf.RefreshIntervalMinutes,
		CFTestHost:                     cf.TestHost,
		CFCustomCIDRs:                  customCIDRs,
		AutoSelectEnabled:              s.cfg.AutoSelectEnabled(),
		AutoSelectProbeIntervalSeconds: autoSel.ProbeIntervalSeconds,
		AutoSelectFailoverTimeoutMs:    autoSel.FailoverTimeoutMs,
	}
}

func (s *Service) handleAPISettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		payload := s.buildSettingsPayloadLocked()
		cfgPath := s.configPath
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"configPath": cfgPath,
			"settings":   payload,
		})
	case http.MethodPost:
		var body SettingsPayload
		if err := readJSONBody(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		proxyListen := strings.TrimSpace(body.ProxyListen)
		if proxyListen == "" {
			proxyListen = strings.TrimSpace(body.PACListen)
		}
		if err := validateListenAddr("proxyListen", proxyListen); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if strings.TrimSpace(body.HTTPSListen) != "" {
			if err := validateListenAddr("httpsListen", body.HTTPSListen); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}

		var cleanedCIDRs []string
		for _, raw := range body.CFCustomCIDRs {
			c := strings.TrimSpace(raw)
			if c == "" {
				continue
			}
			if _, _, err := net.ParseCIDR(c); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无效的自定义 CIDR: " + c})
				return
			}
			cleanedCIDRs = append(cleanedCIDRs, c)
		}

		s.mu.Lock()
		restartRequired := proxyListen != s.cfg.EffectiveListen() ||
			strings.TrimSpace(body.HTTPSListen) != s.cfg.HTTPSListen ||
			body.AuthUsername != s.cfg.AuthUsername ||
			body.AuthPassword != s.cfg.AuthPassword

		s.cfg.ProxyListen = proxyListen
		s.cfg.PACListen = ""
		s.cfg.HTTPSListen = strings.TrimSpace(body.HTTPSListen)
		s.cfg.AuthUsername = body.AuthUsername
		s.cfg.AuthPassword = body.AuthPassword
		if body.DirectTimeoutMs > 0 {
			s.cfg.DirectTimeoutMs = body.DirectTimeoutMs
		}
		if body.ProxyTimeoutMs > 0 {
			s.cfg.ProxyTimeoutMs = body.ProxyTimeoutMs
		}
		if body.DirectSlowThresholdMs > 0 {
			s.cfg.DirectSlowThresholdMs = body.DirectSlowThresholdMs
		}
		if s.cfg.CFOptimize == nil {
			s.cfg.CFOptimize = &config.CFOptimizeConfig{}
		}
		enabled := body.CFEnabled
		s.cfg.CFOptimize.Enabled = &enabled
		if body.CFIPv6Enabled != nil {
			v6en := *body.CFIPv6Enabled
			s.cfg.CFOptimize.IPv6Enabled = &v6en
		}
		if body.CFSampleCount > 0 {
			s.cfg.CFOptimize.SampleCount = body.CFSampleCount
		}
		if body.CFTopCount > 0 {
			s.cfg.CFOptimize.TopCount = body.CFTopCount
		}
		if body.CFRefreshIntervalMinutes > 0 {
			s.cfg.CFOptimize.RefreshIntervalMinutes = body.CFRefreshIntervalMinutes
		}
		s.cfg.CFOptimize.TestHost = strings.TrimSpace(body.CFTestHost)
		s.cfg.CFOptimize.CustomCIDRs = cleanedCIDRs

		if s.cfg.AutoSelect == nil {
			s.cfg.AutoSelect = &config.AutoSelectConfig{}
		}
		autoEnabled := body.AutoSelectEnabled
		s.cfg.AutoSelect.Enabled = &autoEnabled
		if body.AutoSelectProbeIntervalSeconds > 0 {
			s.cfg.AutoSelect.ProbeIntervalSeconds = body.AutoSelectProbeIntervalSeconds
		}
		if body.AutoSelectFailoverTimeoutMs > 0 {
			s.cfg.AutoSelect.FailoverTimeoutMs = body.AutoSelectFailoverTimeoutMs
		}
		autoOpts := outbound.AutoSelectOptions{
			Enabled:         s.cfg.AutoSelectEnabled(),
			ProbeInterval:   time.Duration(s.cfg.AutoSelect.ProbeIntervalSeconds) * time.Second,
			ProbeTimeout:    time.Duration(s.cfg.AutoSelect.ProbeTimeoutMs) * time.Millisecond,
			FailoverTimeout: time.Duration(s.cfg.AutoSelect.FailoverTimeoutMs) * time.Millisecond,
			ProbeTarget:     s.cfg.AutoSelect.ProbeTarget,
		}

		if s.outbounds != nil {
			s.cfg.ActiveNode = ""
			if info, ok := s.outbounds.ActiveInfo(); ok {
				s.cfg.ActiveNode = info.Name
			}
		}

		cfgPath := s.configPath
		var saveErr error
		if cfgPath != "" {
			saveErr = s.cfg.Save(cfgPath)
		}

		cfMgr := s.cfipMgr
		testHost := s.cfg.CFOptimize.TestHost
		if testHost == "" && len(s.cfg.Nodes) > 0 {
			testHost = vless.ExtractCFTestHost(s.cfg.Nodes)
		}
		cfOpts := cfip.Options{
			Enabled:         s.cfg.CFOptimizeEnabled(),
			IPv6Enabled:     s.cfg.CFIPv6Enabled(),
			SampleCount:     s.cfg.CFOptimize.SampleCount,
			Concurrency:     s.cfg.CFOptimize.Concurrency,
			Timeout:         time.Duration(s.cfg.CFOptimize.TimeoutMs) * time.Millisecond,
			TopCount:        s.cfg.CFOptimize.TopCount,
			RefreshInterval: time.Duration(s.cfg.CFOptimize.RefreshIntervalMinutes) * time.Minute,
			CacheFile:       s.cfg.CFOptimize.CacheFile,
			TestHost:        testHost,
			CustomCIDRs:     cleanedCIDRs,
		}
		savedSettings := s.buildSettingsPayloadLocked()
		s.mu.Unlock()

		if saveErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存配置失败: " + saveErr.Error()})
			return
		}
		if s.outbounds != nil {
			s.outbounds.SetAutoSelectOptions(autoOpts)
		}
		if cfMgr != nil {
			cfMgr.UpdateOptions(cfOpts)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"restartRequired": restartRequired,
			"configPath":      cfgPath,
			"settings":        savedSettings,
		})
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func validateListenAddr(field, val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return &listenAddrError{field: field, value: val}
	}
	_, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" {
		return &listenAddrError{field: field, value: val}
	}
	return nil
}

type listenAddrError struct {
	field string
	value string
}

func (e *listenAddrError) Error() string {
	return e.field + " 地址格式无效（需为 host:port，例如 127.0.0.1:1180）: " + e.value
}

func (s *Service) handleAPIAutostart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	mgr := s.autostartMgr
	s.mu.Unlock()
	if mgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "开机自启管理器未初始化"})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	st, err := mgr.SetEnabled(body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "autostart": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "autostart": st})
}

func (s *Service) handleAPISysProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	mgr := s.sysProxyMgr
	s.mu.Unlock()
	if mgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "系统代理管理器未初始化"})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	st, err := mgr.SetEnabled(body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "sysproxy": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sysproxy": st})
}

func readJSONBody(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 64*1024)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

// validateLocalSecurity enforces DNS Rebinding protection for all local dashboard/API/PAC requests
// and CSRF protection for state-changing /api/* requests.
func (s *Service) validateLocalSecurity(w http.ResponseWriter, r *http.Request) bool {
	reqHost := strings.TrimSpace(r.Host)
	if !s.isAllowedLocalHost(reqHost) {
		http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
		return false
	}

	if strings.HasPrefix(r.URL.Path, "/api/") && isStateChangingMethod(r.Method) {
		if strings.TrimSpace(r.Header.Get("X-SmartPAC-Request")) != "1" {
			http.Error(w, "Forbidden: missing X-SmartPAC-Request header", http.StatusForbidden)
			return false
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !isSameOriginHeader(origin, reqHost) {
				http.Error(w, "Forbidden: cross-origin request rejected", http.StatusForbidden)
				return false
			}
		}
		if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
			if !isSameOriginHeader(referer, reqHost) {
				http.Error(w, "Forbidden: cross-origin referer rejected", http.StatusForbidden)
				return false
			}
		}
	}
	return true
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Service) isAllowedLocalHost(hostHeader string) bool {
	hostname := extractBareHostname(hostHeader)
	if hostname == "" {
		return false
	}
	switch hostname {
	case "127.0.0.1", "localhost", "::1":
		return true
	}

	s.mu.Lock()
	var listenAddr string
	if s.cfg != nil {
		listenAddr = s.cfg.EffectiveListen()
	}
	s.mu.Unlock()

	bindHost := extractBareHostname(listenAddr)
	if bindHost != "" && bindHost != "0.0.0.0" && bindHost != "::" && bindHost != "*" {
		if strings.EqualFold(hostname, bindHost) {
			return true
		}
	}
	return false
}

func extractBareHostname(hostport string) string {
	raw := strings.TrimSpace(hostport)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "[") {
		if h, _, err := net.SplitHostPort(raw); err == nil {
			return strings.ToLower(strings.Trim(h, "[]"))
		}
		if strings.HasSuffix(raw, "]") {
			return strings.ToLower(strings.Trim(raw, "[]"))
		}
		return ""
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.TrimRight(h, "."))
	}
	if strings.Contains(raw, ":") {
		// Bare IPv6 literal without brackets or malformed host:port
		if ip := net.ParseIP(raw); ip != nil {
			return strings.ToLower(raw)
		}
		return ""
	}
	return strings.ToLower(strings.TrimRight(raw, "."))
}

func isSameOriginHeader(headerVal, reqHost string) bool {
	if strings.EqualFold(headerVal, "null") {
		return false
	}
	u, err := url.Parse(headerVal)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return strings.EqualFold(canonicalHostPort(u.Host, scheme), canonicalHostPort(reqHost, scheme))
}

func canonicalHostPort(hostport, scheme string) string {
	raw := strings.TrimSpace(hostport)
	if raw == "" {
		return ""
	}
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	h, p, err := net.SplitHostPort(raw)
	if err != nil {
		h = strings.Trim(raw, "[]")
		p = defaultPort
	}
	h = strings.ToLower(strings.TrimRight(h, "."))
	return net.JoinHostPort(h, p)
}
