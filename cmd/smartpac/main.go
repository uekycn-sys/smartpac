package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/uekycn-sys/smartpac/internal/cfip"
	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpsproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/mixed"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	"github.com/uekycn-sys/smartpac/internal/outbound/vless"
	"github.com/uekycn-sys/smartpac/internal/smartpac"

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
	var (
		configPath  string
		proxyListen string
		httpsListen string
		pacListen   string
		pacFile     string
		dataFile    string
		initPAC     bool
		showVersion bool
		uris        multiStringFlag
	)

	flag.StringVar(&configPath, "c", "", "Path to JSON config file (defaults to config.json if present)")
	flag.Var(&uris, "u", "Outbound proxy URI (repeatable, e.g. vless://... or hysteria2://...)")
	flag.StringVar(&proxyListen, "proxy-listen", "", "Local SOCKS5/HTTP/HTTPS-CONNECT mixed proxy listen address (default 127.0.0.1:1180)")
	flag.StringVar(&httpsListen, "https-listen", "", "Optional local TLS-wrapped HTTPS proxy listen address (e.g. 127.0.0.1:1182)")
	flag.StringVar(&pacListen, "pac-listen", "", "Smart PAC learner + PAC HTTP + Dashboard listen address (default 127.0.0.1:1181)")
	flag.StringVar(&pacFile, "pac-file", "", "Generated ES5 PAC file path (default 1180.pac.txt)")
	flag.StringVar(&dataFile, "data-file", "", "Smart PAC state JSON file path (default .smart-pac-data.json)")
	flag.BoolVar(&initPAC, "init-pac", false, "Generate baseline PAC file and exit")
	flag.BoolVar(&showVersion, "version", false, "Print version and supported outbound protocols")
	flag.Parse()

	if showVersion {
		fmt.Printf("smartpac v%s (protocols: %s)\n", version, strings.Join(outbound.SupportedSchemes(), ", "))
		return
	}

	resolvedCfgPath := configPath
	if resolvedCfgPath == "" {
		if _, err := os.Stat("config.json"); err == nil {
			resolvedCfgPath = "config.json"
		}
	}

	cfg, err := config.Load(resolvedCfgPath)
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

	cfipMgr.SetOnIPChange(func(oldIP, newIP string) {
		if info, ok := mgr.ActiveInfo(); ok && info.CFOptimized {
			closed := mgr.ResetActiveConnections()
			log.Printf("[smartpac] CF optimal IP updated (%s -> %s), closed %d active connections", oldIP, newIP, closed)
		}
	})

	if resolvedCfgPath != "" {
		mgr.SetOnChange(func(activeName string, allURIs []string) {
			cfg.ActiveNode = activeName
			cfg.Nodes = allURIs
			if strings.TrimSpace(cfg.CFOptimize.TestHost) == "" {
				if host := vless.ExtractCFTestHost(allURIs); host != "" {
					cfipMgr.SetTestHost(host)
				}
			}
			if err := cfg.Save(resolvedCfgPath); err != nil {
				log.Printf("[smartpac] warning: failed to save config %s: %v", resolvedCfgPath, err)
			}
		})
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go cfipMgr.Start(ctx)

	// 1. Direct-to-outbound local proxy (SOCKS5 + HTTP + HTTPS CONNECT) on cfg.ProxyListen
	upstreamProxy := mixed.New(cfg.ProxyListen, mgr.DialContext, cfg.AuthUsername, cfg.AuthPassword, nil)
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
	mgr.RegisterConnResetter(pacSvc.CloseIdleConnections)
	go func() {
		if err := pacSvc.Start(ctx); err != nil {
			errCh <- fmt.Errorf("smart-pac service: %w", err)
		}
	}()

	printBanner(cfg, mgr)

	select {
	case <-ctx.Done():
		log.Println("[smartpac] shutting down...")
	case err := <-errCh:
		log.Printf("[smartpac] server error: %v", err)
		stop()
	}

	_ = pacSvc.Close()
	_ = upstreamProxy.Close()
	if tlsProxy != nil {
		_ = tlsProxy.Close()
	}
}

func printBanner(cfg *config.Config, mgr *outbound.Manager) {
	activeLabel := "(none — direct/add nodes in dashboard)"
	if info, ok := mgr.ActiveInfo(); ok {
		activeLabel = fmt.Sprintf("%s [%s -> %s]", info.Name, strings.ToUpper(info.Protocol), info.Address)
	}
	lnHost, lnPort := config.SplitHostPortOrDefault(cfg.PACListen, "127.0.0.1", "1181")
	pacBase := net.JoinHostPort(lnHost, lnPort)

	fmt.Printf("smartpac v%s started\n", version)
	fmt.Printf("  Active Outbound : %s (total nodes: %d)\n", activeLabel, len(mgr.List()))
	fmt.Printf("  Local Proxy     : %s (SOCKS5 / HTTP / HTTPS CONNECT)\n", cfg.ProxyListen)
	if cfg.HTTPSListen != "" {
		fmt.Printf("  HTTPS TLS Proxy : %s (HTTPS TLS proxy)\n", cfg.HTTPSListen)
	}
	fmt.Printf("  Smart PAC Proxy : %s (Self-learning HTTP/HTTPS/SOCKS5)\n", cfg.PACListen)
	fmt.Printf("  PAC URL         : http://%s/1180.pac.txt (file: %s)\n", pacBase, cfg.PACFile)
	fmt.Printf("  Web Dashboard   : http://%s/\n", pacBase)
}
