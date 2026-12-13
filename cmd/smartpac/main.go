package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/uekycn-sys/smartpac/internal/autostart"
	"github.com/uekycn-sys/smartpac/internal/cfip"
	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpsproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/mixed"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	"github.com/uekycn-sys/smartpac/internal/outbound/vless"
	"github.com/uekycn-sys/smartpac/internal/smartpac"
	"github.com/uekycn-sys/smartpac/internal/sysproxy"

	// Register built-in outbound protocols.
	_ "github.com/uekycn-sys/smartpac/internal/outbound/direct"
	_ "github.com/uekycn-sys/smartpac/internal/outbound/hysteria2"
	_ "github.com/uekycn-sys/smartpac/internal/outbound/vless"
)

var version = "0.2.0"

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func main() {
	defaultLogFile := ""
	if runtime.GOOS == "windows" {
		defaultLogFile = "smartpac.log"
	}

	var (
		configPath  string
		proxyListen string
		httpsListen string
		pacListen   string
		pacFile     string
		dataFile    string
		logFile     string
		initPAC     bool
		silent      bool
		showVersion bool
		uris        multiStringFlag
	)

	flag.StringVar(&configPath, "c", "", "Path to JSON config file (optional; defaults to auto-resolved config.json)")
	flag.Var(&uris, "u", "Outbound proxy URI (repeatable, e.g. vless://... or hysteria2://...)")
	flag.StringVar(&proxyListen, "proxy-listen", "", "Local SOCKS5/HTTP/HTTPS-CONNECT mixed proxy listen address (default 127.0.0.1:1180)")
	flag.StringVar(&httpsListen, "https-listen", "", "Optional local TLS-wrapped HTTPS proxy listen address (e.g. 127.0.0.1:1182)")
	flag.StringVar(&pacListen, "pac-listen", "", "Smart PAC learner + PAC HTTP + Dashboard listen address (default 127.0.0.1:1181)")
	flag.StringVar(&pacFile, "pac-file", "", "Generated ES5 PAC file path (default 1180.pac.txt)")
	flag.StringVar(&dataFile, "data-file", "", "Smart PAC state JSON file path (default .smart-pac-data.json)")
	flag.StringVar(&logFile, "log-file", defaultLogFile, "Optional log file path (defaults to smartpac.log on Windows)")
	flag.BoolVar(&initPAC, "init-pac", false, "Generate baseline PAC file and exit")
	flag.BoolVar(&silent, "silent", false, "Start silently in background without opening the web dashboard")
	flag.BoolVar(&showVersion, "version", false, "Print version and supported outbound protocols")
	flag.Parse()

	if showVersion {
		fmt.Printf("smartpac v%s (protocols: %s)\n", version, strings.Join(outbound.SupportedSchemes(), ", "))
		return
	}

	resolvedCfgPath, workDir, explicitCfg := config.ResolveDefaultConfigPath(configPath)
	if workDir != "" {
		_ = os.MkdirAll(workDir, 0755)
		_ = os.Chdir(workDir)
	}
	absCfgPath := resolvedCfgPath
	if resolvedCfgPath != "" {
		if abs, aerr := filepath.Abs(resolvedCfgPath); aerr == nil {
			absCfgPath = abs
		}
	}

	logOut := setupLogging(logFile)

	var (
		cfg *config.Config
		err error
	)
	if explicitCfg {
		cfg, err = config.Load(resolvedCfgPath)
	} else {
		cfg, _, err = config.LoadOrDefault(resolvedCfgPath)
	}
	if err != nil {
		log.Fatalf("[smartpac] failed to load config %q: %v", resolvedCfgPath, err)
	}

	if proxyListen != "" {
		cfg.ProxyListen = proxyListen
	}
	if httpsListen != "" {
		cfg.HTTPSListen = httpsListen
	}
	if pacListen != "" {
		cfg.PACListen = pacListen
	}
	if pacFile != "" {
		cfg.PACFile = pacFile
	}
	if dataFile != "" {
		cfg.DataFile = dataFile
	}
	if len(uris) > 0 {
		cfg.Nodes = append([]string(nil), uris...)
	}

	if initPAC {
		upHost, upPort := config.SplitHostPortOrDefault(cfg.ProxyListen, "127.0.0.1", "1180")
		lnHost, lnPort := config.SplitHostPortOrDefault(cfg.PACListen, "127.0.0.1", "1181")
		store := smartpac.LoadStore(cfg.DataFile)
		pacText := smartpac.BuildPACContent(store, smartpac.PACOptions{
			UpstreamHost: upHost,
			UpstreamPort: upPort,
			ListenHost:   lnHost,
			ListenPort:   lnPort,
		})
		if err := smartpac.AtomicWriteFile(cfg.PACFile, []byte(pacText)); err != nil {
			log.Fatalf("[smartpac] failed to write PAC file %q: %v", cfg.PACFile, err)
		}
		fmt.Printf("[smartpac] Initialized %s (%d bytes)\n", cfg.PACFile, len(pacText))
		return
	}

	lnHost, lnPort := config.SplitHostPortOrDefault(cfg.PACListen, "127.0.0.1", "1181")
	dashBase := "http://" + net.JoinHostPort(dashboardHost(lnHost), lnPort)
	pacURL := dashBase + "/1180.pac.txt"

	if !silent && isDashboardAlive(dashBase) {
		openBrowser(dashBase + "/")
		return
	}

	cfTestHost := strings.TrimSpace(cfg.CFOptimize.TestHost)
	if cfTestHost == "" {
		cfTestHost = vless.ExtractCFTestHost(cfg.Nodes)
	}
	cfipMgr := cfip.NewManager(cfip.Options{
		Enabled:         cfg.CFOptimizeEnabled(),
		SampleCount:     cfg.CFOptimize.SampleCount,
		Concurrency:     cfg.CFOptimize.Concurrency,
		Timeout:         time.Duration(cfg.CFOptimize.TimeoutMs) * time.Millisecond,
		TopCount:        cfg.CFOptimize.TopCount,
		RefreshInterval: time.Duration(cfg.CFOptimize.RefreshIntervalMinutes) * time.Minute,
		CacheFile:       cfg.CFOptimize.CacheFile,
		TestHost:        cfTestHost,
		CustomCIDRs:     cfg.CFOptimize.CustomCIDRs,
	})
	vless.SetCFIPResolver(cfipMgr)

	mgr, err := outbound.NewManager(cfg.Nodes, cfg.ActiveNode)
	if err != nil {
		log.Fatalf("[smartpac] failed to initialize outbounds: %v", err)
	}
	defer mgr.Close()

	cfipMgr.SetProxyDialer(mgr.DialWithCFIP)
	mgr.SetCFIPProvider(cfipMgr)
	mgr.SetAutoSelectOptions(outbound.AutoSelectOptions{
		Enabled:         cfg.AutoSelectEnabled(),
		ProbeInterval:   time.Duration(cfg.AutoSelect.ProbeIntervalSeconds) * time.Second,
		ProbeTimeout:    time.Duration(cfg.AutoSelect.ProbeTimeoutMs) * time.Millisecond,
		FailoverTimeout: time.Duration(cfg.AutoSelect.FailoverTimeoutMs) * time.Millisecond,
		ProbeTarget:     cfg.AutoSelect.ProbeTarget,
	})

	cfipMgr.SetOnIPChangeDetailed(func(oldIP, newIP, reason string) {
		if info, ok := mgr.ActiveInfo(); ok && info.CFOptimized {
			if reason == "scan" || reason == "failover" {
				mgr.CloseIdleConnections()
				log.Printf("[smartpac] CF optimal IP updated (%s -> %s, reason=%s), cleared idle connections (live streams preserved)", oldIP, newIP, reason)
				return
			}
			closed := mgr.ResetActiveConnections()
			log.Printf("[smartpac] CF optimal IP updated (%s -> %s, reason=%s), closed %d active connections", oldIP, newIP, reason, closed)
		}
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go cfipMgr.Start(ctx)
	go mgr.StartAutoSelect(ctx)

	// 1. Direct-to-outbound local proxy (SOCKS5 + HTTP + HTTPS CONNECT) on cfg.ProxyListen
	upstreamProxy := mixed.New(cfg.ProxyListen, mgr.DialContext, cfg.AuthUsername, cfg.AuthPassword, nil)
	upstreamProxy.SetPacketDialer(mgr.DialPacket)
	mgr.RegisterConnResetter(upstreamProxy.CloseIdleConnections)
	errCh := make(chan error, 3)
	go func() {
		if err := upstreamProxy.Start(ctx); err != nil {
			errCh <- fmt.Errorf("upstream proxy: %w", err)
		}
	}()

	// 2. Optional TLS-wrapped HTTPS proxy listener on cfg.HTTPSListen
	var tlsProxy *httpsproxy.Server
	if cfg.HTTPSListen != "" {
		var auth *httpproxy.Auth
		if cfg.AuthUsername != "" || cfg.AuthPassword != "" {
			auth = &httpproxy.Auth{Username: cfg.AuthUsername, Password: cfg.AuthPassword}
		}
		tlsProxy = httpsproxy.New(cfg.HTTPSListen, cfg.HTTPSCert, cfg.HTTPSKey, mgr.DialContext, auth)
		mgr.RegisterConnResetter(tlsProxy.CloseIdleConnections)
		go func() {
			if err := tlsProxy.Start(ctx); err != nil {
				errCh <- fmt.Errorf("https proxy: %w", err)
			}
		}()
	}

	// 3. Smart PAC Learner + PAC HTTP server + Web Dashboard on cfg.PACListen
	pacSvc := smartpac.NewService(cfg, mgr)
	pacSvc.SetCFIPManager(cfipMgr)
	pacSvc.SetConfigPath(absCfgPath)
	pacSvc.SetAutostartManager(autostart.New("SmartPAC", "", absCfgPath))
	pacSvc.SetSysProxyManager(sysproxy.New(pacURL))
	if absCfgPath != "" {
		mgr.SetOnChange(func(activeName string, allURIs []string) {
			pacSvc.SyncOutboundsConfig(activeName, allURIs)
		})
	}
	mgr.RegisterConnResetter(pacSvc.CloseIdleConnections)
	go func() {
		if err := pacSvc.Start(ctx); err != nil {
			errCh <- fmt.Errorf("smart-pac service: %w", err)
		}
	}()

	if !silent && (len(cfg.Nodes) == 0 || runtime.GOOS == "windows") {
		go openDashboardWhenReady(ctx, dashBase)
	}

	printBanner(logOut, cfg, mgr)

	var exitErr error
	select {
	case <-ctx.Done():
		log.Println("[smartpac] shutting down...")
	case err := <-errCh:
		log.Printf("[smartpac] server error: %v", err)
		exitErr = err
		stop()
	}

	_ = pacSvc.Close()
	_ = upstreamProxy.Close()
	if tlsProxy != nil {
		_ = tlsProxy.Close()
	}
	if exitErr != nil {
		_ = mgr.Close()
		os.Exit(1)
	}
}

type bestEffortMultiWriter []io.Writer

func (mw bestEffortMultiWriter) Write(p []byte) (int, error) {
	var firstErr error
	wroteAny := false
	for _, w := range mw {
		if w == nil {
			continue
		}
		if _, err := w.Write(p); err == nil {
			wroteAny = true
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if wroteAny {
		return len(p), nil
	}
	if firstErr != nil {
		return 0, firstErr
	}
	return len(p), nil
}

func setupLogging(logFile string) io.Writer {
	if strings.TrimSpace(logFile) == "" {
		return os.Stdout
	}
	const maxLogBytes = 5 * 1024 * 1024
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Stat(logFile); err == nil && info.Size() > maxLogBytes {
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(logFile, flags, 0o644)
	if err != nil {
		return os.Stdout
	}
	// Put log file first and ignore invalid stdio handle errors on Windows GUI builds (-H=windowsgui).
	log.SetOutput(bestEffortMultiWriter{f, os.Stderr})
	return bestEffortMultiWriter{f, os.Stdout}
}

func printBanner(w io.Writer, cfg *config.Config, mgr *outbound.Manager) {
	activeLabel := "(none — direct/add nodes in dashboard)"
	if info, ok := mgr.ActiveInfo(); ok {
		activeLabel = fmt.Sprintf("%s [%s -> %s]", info.Name, strings.ToUpper(info.Protocol), info.Address)
	}
	lnHost, lnPort := config.SplitHostPortOrDefault(cfg.PACListen, "127.0.0.1", "1181")
	pacBase := net.JoinHostPort(lnHost, lnPort)

	fmt.Fprintf(w, "smartpac v%s started\n", version)
	fmt.Fprintf(w, "  Active Outbound : %s (total nodes: %d)\n", activeLabel, len(mgr.List()))
	fmt.Fprintf(w, "  Local Proxy     : %s (SOCKS5 / HTTP / HTTPS CONNECT)\n", cfg.ProxyListen)
	if cfg.HTTPSListen != "" {
		fmt.Fprintf(w, "  HTTPS TLS Proxy : %s (HTTPS TLS proxy)\n", cfg.HTTPSListen)
	}
	fmt.Fprintf(w, "  Smart PAC Proxy : %s (Self-learning HTTP/HTTPS/SOCKS5)\n", cfg.PACListen)
	fmt.Fprintf(w, "  PAC URL         : http://%s/1180.pac.txt (file: %s)\n", pacBase, cfg.PACFile)
	fmt.Fprintf(w, "  Web Dashboard   : http://%s/\n", pacBase)
}

func dashboardHost(host string) string {
	switch strings.TrimSpace(host) {
	case "", "0.0.0.0", "::", "[::]":
		return "127.0.0.1"
	default:
		return host
	}
}

func isDashboardAlive(baseURL string) bool {
	client := &http.Client{
		Timeout:   400 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get(baseURL + "/api/state")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func openDashboardWhenReady(ctx context.Context, baseURL string) {
	client := &http.Client{
		Timeout:   400 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil},
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		resp, err := client.Get(baseURL + "/api/state")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				openBrowser(baseURL + "/")
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
	}
}
