package localproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/uekycn-sys/smartpac/internal/localproxy/audit"
	lpconfig "github.com/uekycn-sys/smartpac/internal/localproxy/config"
	"github.com/uekycn-sys/smartpac/internal/localproxy/cookiejar"
	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
	"github.com/uekycn-sys/smartpac/internal/localproxy/proxy"
)

const sitesFileName = ".localproxy-sites.json"

type Config struct {
	Listen          string
	DataDir         string
	EgressMode      string
	ProxyURL        string
	MirrorJSCookies bool
	Fingerprint     string
	LogPath         string
	SaveImages      bool
	SaveImagesDir   string
	SaveImagesMinKB int
	Sites           []string
	ReadOnly        bool
	NoJSHook        bool
	Insecure        bool
	DialContext     func(ctx context.Context, network, address string) (net.Conn, error)
}

type Site struct {
	ID          string   `json:"id"`
	Origin      string   `json:"origin"`
	LocalOrigin string   `json:"localOrigin"`
	Source      string   `json:"source,omitempty"`
	CookieCount int      `json:"cookieCount"`
	CookieNames []string `json:"cookieNames"`
}

type State struct {
	Running         bool   `json:"running"`
	Listen          string `json:"listen"`
	LocalBase       string `json:"localBase"`
	EgressMode      string `json:"egressMode"`
	ProxyURL        string `json:"proxyURL,omitempty"`
	HasDialCallback bool   `json:"hasDialCallback"`
	MirrorJSCookies bool   `json:"mirrorJSCookies"`
	Fingerprint     string `json:"fingerprint"`
	LogPath         string `json:"logPath,omitempty"`
	SaveImages      bool   `json:"saveImages"`
	SaveImagesDir   string `json:"saveImagesDir,omitempty"`
	SaveImagesMinKB int    `json:"saveImagesMinKB"`
	SitesFile       string `json:"sitesFile,omitempty"`
	LastError       string `json:"lastError,omitempty"`
	Sites           []Site `json:"sites"`
}

type Service struct {
	mu          sync.Mutex
	cfg         Config
	sitesFile   string
	reg         *domainmap.Registry
	jar         *cookiejar.Manager
	handler     *proxy.Handler
	logger      *audit.Logger
	server      *http.Server
	serveDone   chan struct{}
	boundListen string
	running     bool
	lastError   string
}

func New(cfg Config) (*Service, error) {
	jar, err := cookiejar.New()
	if err != nil {
		return nil, err
	}
	normCfg := normalizeConfig(cfg)
	sitesFile := ""
	if normCfg.DataDir != "" {
		sitesFile = filepath.Join(normCfg.DataDir, sitesFileName)
	}
	reg := domainmap.New(nil, lpconfig.DeriveLocalBase(normCfg.Listen))
	if sitesFile != "" {
		reg.SetPersistFile(sitesFile)
	}
	s := &Service{
		cfg:       normCfg,
		sitesFile: sitesFile,
		reg:       reg,
		jar:       jar,
	}
	for _, raw := range normCfg.Sites {
		if u, verr := domainmap.ValidateTargetOrigin(raw); verr == nil {
			_, _, _, _ = s.reg.RegisterOrigin(u)
		}
	}
	return s, nil
}

func normalizeConfig(cfg Config) Config {
	cfg.Listen = strings.TrimSpace(cfg.Listen)
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8080"
	}
	cfg.DataDir = strings.TrimSpace(cfg.DataDir)
	cfg.ProxyURL = strings.TrimSpace(cfg.ProxyURL)
	cfg.LogPath = strings.TrimSpace(cfg.LogPath)
	cfg.SaveImagesDir = strings.TrimSpace(cfg.SaveImagesDir)
	if cfg.SaveImagesMinKB < 0 {
		cfg.SaveImagesMinKB = 0
	}
	if mode, err := lpconfig.NormalizeEgressMode(cfg.EgressMode); err == nil {
		cfg.EgressMode = mode
	} else {
		cfg.EgressMode = lpconfig.EgressModeDirect
	}
	if strings.TrimSpace(cfg.Fingerprint) == "" {
		cfg.Fingerprint = "chrome"
	}
	cfg.Sites = append([]string(nil), cfg.Sites...)
	return cfg
}

func (s *Service) resolveSaveImagesDirLocked(dir, dataDir string) string {
	d := strings.TrimSpace(dir)
	if d == "" {
		if dataDir != "" {
			return filepath.Join(dataDir, "saved-images")
		}
		return ""
	}
	if !filepath.IsAbs(d) && dataDir != "" {
		return filepath.Join(dataDir, d)
	}
	return d
}

func (s *Service) buildInternalConfigLocked() *lpconfig.Config {
	logPath := s.cfg.LogPath
	if logPath != "" && !filepath.IsAbs(logPath) && s.cfg.DataDir != "" {
		logPath = filepath.Join(s.cfg.DataDir, logPath)
	}
	saveImagesDir := s.resolveSaveImagesDirLocked(s.cfg.SaveImagesDir, s.cfg.DataDir)
	return &lpconfig.Config{
		Listen:          s.cfg.Listen,
		LocalBase:       lpconfig.DeriveLocalBase(s.cfg.Listen),
		DataDir:         s.cfg.DataDir,
		ReadOnly:        s.cfg.ReadOnly,
		LogPath:         logPath,
		NoJSHook:        s.cfg.NoJSHook,
		Insecure:        s.cfg.Insecure,
		EgressMode:      s.cfg.EgressMode,
		ProxyURL:        s.cfg.ProxyURL,
		DialContext:     s.cfg.DialContext,
		MirrorJSCookies: s.cfg.MirrorJSCookies,
		Fingerprint:     s.cfg.Fingerprint,
		SaveImages:      s.cfg.SaveImages,
		SaveImagesDir:   saveImagesDir,
		SaveImagesMinKB: s.cfg.SaveImagesMinKB,
	}
}

func (s *Service) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}
	if _, port, err := net.SplitHostPort(s.cfg.Listen); err != nil || port == "" {
		errMsg := fmt.Sprintf("invalid listen address %q", s.cfg.Listen)
		s.lastError = errMsg
		return errors.New(errMsg)
	}

	lpCfg := s.buildInternalConfigLocked()
	s.reg.SetLocalBase(lpCfg.LocalBase)

	var logger *audit.Logger
	if lpCfg.LogPath != "" {
		l, err := audit.New(lpCfg.LogPath, "")
		if err != nil {
			s.lastError = err.Error()
			return err
		}
		logger = l
	}

	handler, err := proxy.New(lpCfg, s.reg, s.jar, logger)
	if err != nil {
		_ = logger.Close()
		s.lastError = err.Error()
		return err
	}

	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		handler.CloseIdleConnections()
		_ = logger.Close()
		s.lastError = err.Error()
		return err
	}

	boundAddr := ln.Addr().String()
	s.boundListen = boundAddr
	s.reg.SetLocalBase(lpconfig.DeriveLocalBase(boundAddr))

	srv := &http.Server{
		Addr:              boundAddr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	done := make(chan struct{})
	s.handler = handler
	s.logger = logger
	s.server = srv
	s.serveDone = done
	s.running = true
	s.lastError = ""

	go func(srv *http.Server, ln net.Listener, done chan struct{}) {
		defer close(done)
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.mu.Lock()
			if s.server == srv {
				s.running = false
				s.lastError = err.Error()
			}
			s.mu.Unlock()
		}
	}(srv, ln, done)
	return nil
}

func (s *Service) Stop() error {
	s.mu.Lock()
	srv := s.server
	done := s.serveDone
	handler := s.handler
	logger := s.logger
	listenCfg := s.cfg.Listen
	s.server = nil
	s.serveDone = nil
	s.handler = nil
	s.logger = nil
	s.boundListen = ""
	s.running = false
	s.reg.SetLocalBase(lpconfig.DeriveLocalBase(listenCfg))
	s.mu.Unlock()

	var firstErr error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := srv.Shutdown(ctx)
		cancel()
		if err != nil {
			_ = srv.Close()
			if !errors.Is(err, http.ErrServerClosed) {
				firstErr = err
			}
		}
		if done != nil {
			<-done
		}
	}
	if handler != nil {
		handler.SetLogger(nil)
		handler.CloseIdleConnections()
	}
	if logger != nil {
		if err := logger.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Service) State() State {
	s.mu.Lock()
	running := s.running
	listen := s.cfg.Listen
	if running && s.boundListen != "" {
		listen = s.boundListen
	}
	egressMode := s.cfg.EgressMode
	proxyURL := s.cfg.ProxyURL
	hasDial := s.cfg.DialContext != nil
	mirrorJS := s.cfg.MirrorJSCookies
	fingerprint := s.cfg.Fingerprint
	logPath := s.cfg.LogPath
	if logPath != "" && !filepath.IsAbs(logPath) && s.cfg.DataDir != "" {
		logPath = filepath.Join(s.cfg.DataDir, logPath)
	}
	saveImages := s.cfg.SaveImages
	saveImagesDir := s.cfg.SaveImagesDir
	saveImagesMinKB := s.cfg.SaveImagesMinKB
	sitesFile := s.sitesFile
	lastErr := s.lastError
	localBase := s.reg.LocalBase()
	s.mu.Unlock()

	entries := s.reg.ListSites()
	sites := make([]Site, 0, len(entries))
	for _, e := range entries {
		var names []string
		if u, err := url.Parse(e.Origin); err == nil {
			names = s.jar.CookieNames(u)
		}
		if names == nil {
			names = []string{}
		}
		sites = append(sites, Site{
			ID:          e.ID,
			Origin:      e.Origin,
			LocalOrigin: e.LocalOrigin,
			Source:      e.Source,
			CookieCount: len(names),
			CookieNames: names,
		})
	}
	return State{
		Running:         running,
		Listen:          listen,
		LocalBase:       localBase,
		EgressMode:      egressMode,
		ProxyURL:        proxyURL,
		HasDialCallback: hasDial,
		MirrorJSCookies: mirrorJS,
		Fingerprint:     fingerprint,
		LogPath:         logPath,
		SaveImages:      saveImages,
		SaveImagesDir:   saveImagesDir,
		SaveImagesMinKB: saveImagesMinKB,
		SitesFile:       sitesFile,
		LastError:       lastErr,
		Sites:           sites,
	}
}

func (s *Service) AddSite(origin string) (Site, error) {
	u, err := domainmap.ValidateTargetOrigin(origin)
	if err != nil {
		return Site{}, err
	}
	id, localOrigin, norm, err := s.reg.RegisterOrigin(u)
	if err != nil {
		return Site{}, err
	}
	names := s.jar.CookieNames(norm)
	if names == nil {
		names = []string{}
	}
	return Site{
		ID:          id,
		Origin:      norm.Scheme + "://" + norm.Host,
		LocalOrigin: localOrigin,
		Source:      s.reg.SourceOfID(id),
		CookieCount: len(names),
		CookieNames: names,
	}, nil
}

func (s *Service) RemoveSite(id string) error {
	removed, ok, err := s.reg.RemoveID(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("site %q not found", id)
	}
	_ = s.jar.ResetOrigin(removed)
	return nil
}

func (s *Service) RemoveSites(ids []string) (int, error) {
	removed, err := s.reg.RemoveIDs(ids)
	if err != nil {
		return 0, err
	}
	for _, u := range removed {
		_ = s.jar.ResetOrigin(u)
	}
	return len(removed), nil
}

func (s *Service) ClearSites(source string) (int, error) {
	var (
		removed []*url.URL
		err     error
	)
	if strings.TrimSpace(source) == "" {
		removed, err = s.reg.ClearAll()
		if err != nil {
			return 0, err
		}
		_ = s.jar.Reset()
		return len(removed), nil
	}
	removed, err = s.reg.ClearBySource(source)
	if err != nil {
		return 0, err
	}
	for _, u := range removed {
		_ = s.jar.ResetOrigin(u)
	}
	return len(removed), nil
}

func (s *Service) ImportCookies(origin, raw string) ([]string, error) {
	u, err := domainmap.ValidateTargetOrigin(origin)
	if err != nil {
		return nil, err
	}
	return s.jar.Import(u, raw)
}

func (s *Service) ResetCookies(origin string) error {
	if strings.TrimSpace(origin) == "" {
		return s.jar.Reset()
	}
	u, err := domainmap.ValidateTargetOrigin(origin)
	if err != nil {
		return err
	}
	return s.jar.ResetOrigin(u)
}

func (s *Service) SetEgressMode(mode string) error {
	norm, err := lpconfig.NormalizeEgressMode(mode)
	if err != nil {
		return err
	}
	s.mu.Lock()
	lpCfg := s.buildInternalConfigLocked()
	lpCfg.EgressMode = norm
	handler := s.handler
	s.mu.Unlock()

	if handler != nil {
		if err := handler.SetEgress(lpCfg); err != nil {
			s.mu.Lock()
			s.lastError = err.Error()
			s.mu.Unlock()
			return err
		}
	} else {
		if err := proxy.ValidateEgress(lpCfg); err != nil {
			s.mu.Lock()
			s.lastError = err.Error()
			s.mu.Unlock()
			return err
		}
	}
	s.mu.Lock()
	s.cfg.EgressMode = norm
	s.lastError = ""
	s.mu.Unlock()
	return nil
}

func (s *Service) Configure(cfg Config) error {
	norm := normalizeConfig(cfg)
	s.mu.Lock()
	prevDataDir := s.cfg.DataDir
	saveImagesDir := s.resolveSaveImagesDirLocked(norm.SaveImagesDir, norm.DataDir)
	lpCfg := &lpconfig.Config{
		Listen:          norm.Listen,
		LocalBase:       lpconfig.DeriveLocalBase(norm.Listen),
		DataDir:         norm.DataDir,
		ReadOnly:        norm.ReadOnly,
		LogPath:         norm.LogPath,
		NoJSHook:        norm.NoJSHook,
		Insecure:        norm.Insecure,
		EgressMode:      norm.EgressMode,
		ProxyURL:        norm.ProxyURL,
		DialContext:     norm.DialContext,
		MirrorJSCookies: norm.MirrorJSCookies,
		Fingerprint:     norm.Fingerprint,
		SaveImages:      norm.SaveImages,
		SaveImagesDir:   saveImagesDir,
		SaveImagesMinKB: norm.SaveImagesMinKB,
	}
	handler := s.handler
	running := s.running
	s.mu.Unlock()

	if handler != nil {
		if err := handler.SetEgress(lpCfg); err != nil {
			return err
		}
		handler.SetMirrorJSCookies(norm.MirrorJSCookies)
		handler.SetSaveImages(norm.SaveImages, saveImagesDir, norm.SaveImagesMinKB)
	} else if err := proxy.ValidateEgress(lpCfg); err != nil && norm.EgressMode == lpconfig.EgressModeProxy {
		return err
	}

	s.mu.Lock()
	s.cfg.Listen = norm.Listen
	s.cfg.DataDir = norm.DataDir
	s.cfg.EgressMode = norm.EgressMode
	s.cfg.ProxyURL = norm.ProxyURL
	s.cfg.MirrorJSCookies = norm.MirrorJSCookies
	s.cfg.Fingerprint = norm.Fingerprint
	s.cfg.LogPath = norm.LogPath
	s.cfg.SaveImages = norm.SaveImages
	s.cfg.SaveImagesDir = norm.SaveImagesDir
	s.cfg.SaveImagesMinKB = norm.SaveImagesMinKB
	s.cfg.ReadOnly = norm.ReadOnly
	s.cfg.NoJSHook = norm.NoJSHook
	s.cfg.Insecure = norm.Insecure
	s.cfg.DialContext = norm.DialContext
	if norm.DataDir != prevDataDir && norm.DataDir != "" {
		s.sitesFile = filepath.Join(norm.DataDir, sitesFileName)
		s.reg.SetPersistFile(s.sitesFile)
	}
	if !running {
		s.reg.SetLocalBase(lpconfig.DeriveLocalBase(norm.Listen))
	}
	s.lastError = ""
	s.mu.Unlock()
	return nil
}