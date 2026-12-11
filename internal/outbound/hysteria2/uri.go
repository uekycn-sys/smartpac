package hysteria2

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config holds parsed Hysteria2 URI parameters.
type Config struct {
	RawURI       string
	Name         string
	Auth         string
	ServerHost   string
	ServerPort   string
	MPort        string
	SNI          string
	Insecure     bool
	PinSHA256    []byte
	Obfs              string
	ObfsPassword      string
	HopInterval       time.Duration
	HopIntervalCustom bool
	UpBps             uint64
	DownBps      uint64
	FastOpen     bool
}

// ServerAddr returns the primary host:port or host:mport display string.
func (c *Config) ServerAddr() string {
	if c.MPort != "" {
		return net.JoinHostPort(c.ServerHost, c.MPort)
	}
	return net.JoinHostPort(c.ServerHost, c.ServerPort)
}

// SingleServerAddr returns host:port (using ServerPort).
func (c *Config) SingleServerAddr() string {
	return net.JoinHostPort(c.ServerHost, c.ServerPort)
}

// ParseURI parses a hysteria2:// or hy2:// share URI into a Config.
func ParseURI(rawURI string) (*Config, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, fmt.Errorf("parse hysteria2 URI: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "hysteria2" && scheme != "hy2" {
		return nil, fmt.Errorf("invalid scheme %q for hysteria2", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("hysteria2 URI missing server host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	var auth string
	if u.User != nil {
		// Hysteria2 URIs store either password as username or username:password in Userinfo.
		username := u.User.Username()
		if password, hasPass := u.User.Password(); hasPass {
			auth = username + ":" + password
		} else {
			auth = username
		}
	}

	q := u.Query()
	mport := strings.TrimSpace(q.Get("mport"))
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}

	insStr := strings.ToLower(strings.TrimSpace(q.Get("insecure")))
	if insStr == "" {
		insStr = strings.ToLower(strings.TrimSpace(q.Get("allowInsecure")))
	}
	insecure := insStr == "1" || insStr == "true"

	var pinBytes []byte
	if rawPin := strings.TrimSpace(q.Get("pinSHA256")); rawPin != "" {
		parsedPin, err := parseSHA256Pin(rawPin)
		if err != nil {
			return nil, fmt.Errorf("invalid pinSHA256: %w", err)
		}
		pinBytes = parsedPin
	}

	obfsType := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	obfsPass := q.Get("obfs-password")
	if obfsType != "" && obfsType != "salamander" {
		return nil, fmt.Errorf("unsupported hysteria2 obfs %q (supported: salamander)", obfsType)
	}

	hopInterval := 15 * time.Second
	hopCustom := false
	if rawHop := strings.TrimSpace(q.Get("hopInterval")); rawHop != "" {
		if d, err := time.ParseDuration(rawHop); err == nil && d >= 5*time.Second {
			hopInterval = d
			hopCustom = true
		}
	}

	upRaw := q.Get("upmbps")
	if strings.TrimSpace(upRaw) == "" {
		upRaw = q.Get("up")
	}
	downRaw := q.Get("downmbps")
	if strings.TrimSpace(downRaw) == "" {
		downRaw = q.Get("down")
	}
	upBps := parseBandwidthBps(upRaw)
	downBps := parseBandwidthBps(downRaw)

	fastOpen := true
	foRaw := strings.ToLower(strings.TrimSpace(q.Get("fastopen")))
	if foRaw == "" {
		foRaw = strings.ToLower(strings.TrimSpace(q.Get("fast_open")))
	}
	if foRaw == "0" || foRaw == "false" {
		fastOpen = false
	}

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("hy2-%s:%s", host, port)
	}

	return &Config{
		RawURI:       strings.TrimSpace(rawURI),
		Name:         name,
		Auth:         auth,
		ServerHost:   host,
		ServerPort:   port,
		MPort:        mport,
		SNI:          sni,
		Insecure:     insecure,
		PinSHA256:    pinBytes,
		Obfs:              obfsType,
		ObfsPassword:      obfsPass,
		HopInterval:       hopInterval,
		HopIntervalCustom: hopCustom,
		UpBps:             upBps,
		DownBps:      downBps,
		FastOpen:     fastOpen,
	}, nil
}

func parseBandwidthBps(raw string) uint64 {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0
	}
	multiplier := 1e6 / 8.0 // bare number defaults to Mbps
	suffixes := []struct {
		suffix string
		mult   float64
	}{
		{"gbps", 1e9 / 8.0},
		{"mbps", 1e6 / 8.0},
		{"kbps", 1e3 / 8.0},
		{"bps", 1.0 / 8.0},
		{"g", 1e9 / 8.0},
		{"m", 1e6 / 8.0},
		{"k", 1e3 / 8.0},
		{"b", 1.0 / 8.0},
	}
	for _, item := range suffixes {
		if strings.HasSuffix(s, item.suffix) {
			s = strings.TrimSpace(strings.TrimSuffix(s, item.suffix))
			multiplier = item.mult
			break
		}
	}
	val, err := strconv.ParseFloat(s, 64)
	if err != nil || val <= 0 {
		return 0
	}
	return uint64(val * multiplier)
}

func parseSHA256Pin(raw string) ([]byte, error) {
	cleaned := strings.TrimPrefix(strings.TrimSpace(raw), "sha256/")
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if len(cleaned) == 64 {
		b, err := hex.DecodeString(cleaned)
		if err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(cleaned); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("expected 32-byte SHA-256 digest in hex or base64")
}
