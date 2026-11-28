package hysteria2

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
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
	Obfs         string
	ObfsPassword string
	HopInterval  time.Duration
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

	hopInterval := 30 * time.Second
	if rawHop := strings.TrimSpace(q.Get("hopInterval")); rawHop != "" {
		if d, err := time.ParseDuration(rawHop); err == nil && d >= 5*time.Second {
			hopInterval = d
		}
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
		Obfs:         obfsType,
		ObfsPassword: obfsPass,
		HopInterval:  hopInterval,
	}, nil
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
