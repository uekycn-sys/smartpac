package config

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/url"
	"strings"
)

const (
	EgressModeDirect = "direct"
	EgressModeProxy  = "proxy"
)

type Config struct {
	Target          *url.URL
	Listen          string
	LocalBase       string
	DataDir         string
	ReadOnly        bool
	LogPath         string
	NoJSHook        bool
	Insecure        bool
	EgressMode      string
	ProxyURL        string
	DialContext     func(ctx context.Context, network, address string) (net.Conn, error)
	MirrorJSCookies bool
	Fingerprint     string
	SaveImages      bool
	SaveImagesDir   string
	SaveImagesMinKB int
}

func NormalizeEgressMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", EgressModeDirect:
		return EgressModeDirect, nil
	case EgressModeProxy:
		return EgressModeProxy, nil
	default:
		return "", fmt.Errorf("invalid egressMode %q (must be %q or %q)", mode, EgressModeDirect, EgressModeProxy)
	}
}

func (c *Config) Normalize() {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = "127.0.0.1:8080"
	} else {
		c.Listen = strings.TrimSpace(c.Listen)
	}
	c.LocalBase = DeriveLocalBase(c.Listen)
	if mode, err := NormalizeEgressMode(c.EgressMode); err == nil {
		c.EgressMode = mode
	} else {
		c.EgressMode = EgressModeDirect
	}
	c.ProxyURL = strings.TrimSpace(c.ProxyURL)
	c.LogPath = strings.TrimSpace(c.LogPath)
	c.DataDir = strings.TrimSpace(c.DataDir)
	c.SaveImagesDir = strings.TrimSpace(c.SaveImagesDir)
	if c.SaveImagesMinKB < 0 {
		c.SaveImagesMinKB = 0
	}
	if strings.TrimSpace(c.Fingerprint) == "" {
		c.Fingerprint = "chrome"
	}
}

func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Target != nil {
		t := *c.Target
		cp.Target = &t
	}
	return &cp
}

func Parse(args []string) (*Config, error) {
	fs := flag.NewFlagSet("localproxy", flag.ContinueOnError)
	cfg := &Config{}

	fs.StringVar(&cfg.Listen, "listen", "127.0.0.1:8080", "local listen address")
	fs.BoolVar(&cfg.ReadOnly, "read-only", false, "allow only GET/HEAD/OPTIONS requests")
	fs.StringVar(&cfg.LogPath, "log", "", "optional path to write sanitized JSONL audit log")
	fs.BoolVar(&cfg.NoJSHook, "no-js-hook", false, "disable runtime fetch/XHR/WebSocket hook injection")
	fs.BoolVar(&cfg.Insecure, "insecure", false, "skip upstream TLS certificate verification")
	fs.StringVar(&cfg.ProxyURL, "proxy", "", "optional upstream HTTP/SOCKS5 proxy URL (defaults to env)")
	fs.BoolVar(&cfg.MirrorJSCookies, "mirror-js-cookies", true, "mirror non-HttpOnly cookies to browser without Secure/Domain")
	fs.StringVar(&cfg.Fingerprint, "fingerprint", "chrome", "upstream TLS/ALPN profile: chrome or off")

	var rawTarget string
	var flagArgs []string
	for _, a := range args {
		if rawTarget == "" && !strings.HasPrefix(a, "-") {
			rawTarget = a
			continue
		}
		flagArgs = append(flagArgs, a)
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	if rawTarget == "" {
		if fs.NArg() > 0 {
			rawTarget = fs.Arg(0)
		} else {
			return nil, fmt.Errorf("missing target domain or URL (usage: localproxy <domain/url> [flags])")
		}
	}

	if !strings.Contains(rawTarget, "://") {
		rawTarget = "https://" + rawTarget
	}
	u, err := url.Parse(rawTarget)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", rawTarget, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("target URL %q must include a host", rawTarget)
	}
	if u.Path == "" {
		u.Path = "/"
	}

	cfg.Target = u
	cfg.Normalize()
	return cfg, nil
}

func DeriveLocalBase(listen string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return "http://localhost:8080"
	}
	if port == "" {
		port = "8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "127.0.0.1" || host == "::1" {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port)
}