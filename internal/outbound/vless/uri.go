package vless

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Config holds parsed VLESS URI parameters.
type Config struct {
	RawURI       string
	Name         string
	UUID         [16]byte
	ServerHost   string
	ServerPort   string
	Encryption   string
	Security     string
	Type         string
	Host         string
	SNI          string
	WSPath       string
	MaxEarlyData int
	ALPN         []string
	Fingerprint  string // "chrome", "firefox", "safari", "ios", "randomized", "none", or "golang"
	Insecure     bool
	CFOptimize   string // "auto", "on", or "off"
}

// ServerAddr returns host:port for dialing the VLESS server directly.
func (c *Config) ServerAddr() string {
	return net.JoinHostPort(c.ServerHost, c.ServerPort)
}

// ParseURI parses a vless:// share URI into a Config.
func ParseURI(rawURI string) (*Config, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, fmt.Errorf("parse vless URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return nil, fmt.Errorf("invalid scheme %q for vless", u.Scheme)
	}
	if u.User == nil {
		return nil, fmt.Errorf("vless URI missing UUID")
	}
	uuidBytes, err := parseUUID(u.User.Username())
	if err != nil {
		return nil, err
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("vless URI missing server host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	q := u.Query()
	encryption := strings.ToLower(strings.TrimSpace(q.Get("encryption")))
	if encryption == "" {
		encryption = "none"
	}
	if encryption != "none" {
		return nil, fmt.Errorf("unsupported vless encryption %q (only \"none\" is supported)", encryption)
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	if security != "tls" && security != "none" {
		return nil, fmt.Errorf("unsupported vless security %q (supported: tls, none)", security)
	}

	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	if netType != "ws" && netType != "tcp" {
		return nil, fmt.Errorf("unsupported vless transport type %q (supported: ws, tcp)", netType)
	}

	wsHost := strings.TrimSpace(q.Get("host"))
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		if wsHost != "" {
			sni = wsHost
		} else {
			sni = host
		}
	}
	if wsHost == "" {
		wsHost = sni
	}

	rawPath := q.Get("path")
	if rawPath == "" {
		rawPath = "/"
	}
	wsPath, maxED := extractEarlyData(rawPath)

	var alpn []string
	if rawALPN := strings.TrimSpace(q.Get("alpn")); rawALPN != "" {
		for _, part := range strings.Split(rawALPN, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				alpn = append(alpn, trimmed)
			}
		}
	} else if netType == "ws" && security == "tls" {
		// Force HTTP/1.1 over TLS for WebSocket upgrade compatibility with CDNs like Cloudflare.
		alpn = []string{"http/1.1"}
	}

	fp := strings.ToLower(strings.TrimSpace(q.Get("fp")))
	if fp == "" {
		fp = "chrome"
	}
	switch fp {
	case "chrome", "firefox", "safari", "ios", "randomized", "none", "golang":
	default:
		return nil, fmt.Errorf("unsupported vless tls fingerprint %q (supported: chrome, firefox, safari, ios, randomized, none, golang)", fp)
	}

	insecureVal := strings.ToLower(strings.TrimSpace(q.Get("allowInsecure")))
	if insecureVal == "" {
		insecureVal = strings.ToLower(strings.TrimSpace(q.Get("insecure")))
	}
	insecure := insecureVal == "1" || insecureVal == "true"

	cfOpt := "auto"
	switch strings.ToLower(strings.TrimSpace(q.Get("cfip"))) {
	case "1", "true", "on":
		cfOpt = "on"
	case "0", "false", "off":
		cfOpt = "off"
	}

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("vless-%s:%s", host, port)
	}

	return &Config{
		RawURI:       strings.TrimSpace(rawURI),
		Name:         name,
		UUID:         uuidBytes,
		ServerHost:   host,
		ServerPort:   port,
		Encryption:   encryption,
		Security:     security,
		Type:         netType,
		Host:         wsHost,
		SNI:          sni,
		WSPath:       wsPath,
		MaxEarlyData: maxED,
		ALPN:         alpn,
		Fingerprint:  fp,
		Insecure:     insecure,
		CFOptimize:   cfOpt,
	}, nil
}

func parseUUID(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, fmt.Errorf("invalid UUID %q: expected 32 hex chars", s)
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return out, fmt.Errorf("invalid UUID %q: %w", s, err)
	}
	copy(out[:], b)
	return out, nil
}

// extractEarlyData strips ?ed=N (used by Xray/BPB-Worker-Panel) from the WebSocket path
// and returns the clean path along with the max early data byte threshold.
func extractEarlyData(rawPath string) (string, int) {
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	u, err := url.Parse(rawPath)
	if err != nil {
		return rawPath, 0
	}
	q := u.Query()
	edStr := q.Get("ed")
	if edStr == "" {
		return rawPath, 0
	}
	ed, err := strconv.Atoi(edStr)
	if err != nil || ed < 0 {
		ed = 0
	}
	q.Del("ed")
	u.RawQuery = q.Encode()
	clean := u.String()
	if clean == "" {
		clean = "/"
	}
	return clean, ed
}

// ExtractCFTestHost finds the first WS+TLS VLESS node's domain (SNI or Host) suitable for Cloudflare IP probing.
func ExtractCFTestHost(uris []string) string {
	for _, raw := range uris {
		cfg, err := ParseURI(raw)
		if err != nil {
			continue
		}
		if cfg.Type != "ws" || cfg.Security != "tls" || cfg.CFOptimize == "off" {
			continue
		}
		for _, candidate := range []string{cfg.SNI, cfg.Host, cfg.ServerHost} {
			c := strings.TrimSpace(candidate)
			if c != "" && net.ParseIP(c) == nil {
				return c
			}
		}
	}
	return ""
}
