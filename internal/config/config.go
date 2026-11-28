package config

import (
	"encoding/json"
	"net"
	"os"
	"strconv"
	"strings"
)

// Config holds the runtime configuration for smartpac.
type Config struct {
	ProxyListen              string   `json:"proxyListen"`
	HTTPSListen              string   `json:"httpsListen,omitempty"`
	HTTPSCert                string   `json:"httpsCert,omitempty"`
	HTTPSKey                 string   `json:"httpsKey,omitempty"`
	PACListen                string   `json:"pacListen"`
	PACFile                  string   `json:"pacFile"`
	DataFile                 string   `json:"dataFile"`
	DirectTimeoutMs          int      `json:"directTimeoutMs"`
	ProxyTimeoutMs           int      `json:"proxyTimeoutMs"`
	ProbeConcurrency         int      `json:"probeConcurrency"`
	PACDebounceMs            int      `json:"pacDebounceMs"`
	RecheckScanIntervalHours int      `json:"recheckScanIntervalHours"`
	RecheckNormalAgeDays     int      `json:"recheckNormalAgeDays"`
	RecheckFailedAgeHours    int      `json:"recheckFailedAgeHours"`
	RecheckBatchLimit        int      `json:"recheckBatchLimit"`
	RecheckEnqueueIntervalMs int      `json:"recheckEnqueueIntervalMs"`
	ActiveNode               string   `json:"activeNode,omitempty"`
	Nodes                    []string `json:"nodes"`
	AuthUsername             string   `json:"authUsername,omitempty"`
	AuthPassword             string   `json:"authPassword,omitempty"`
}

// Default returns a Config populated with sensible defaults compatible with smart-pac.js.
func Default() *Config {
	return &Config{
		ProxyListen:              "127.0.0.1:1080",
		HTTPSListen:              "",
		PACListen:                "127.0.0.1:1082",
		PACFile:                  "1080.pac.txt",
		DataFile:                 ".smart-pac-data.json",
		DirectTimeoutMs:          3000,
		ProxyTimeoutMs:           4000,
		ProbeConcurrency:         3,
		PACDebounceMs:            2000,
		RecheckScanIntervalHours: 6,
		RecheckNormalAgeDays:     7,
		RecheckFailedAgeHours:    24,
		RecheckBatchLimit:        20,
		RecheckEnqueueIntervalMs: 500,
		Nodes:                    []string{},
	}
}

// Load reads configuration from a JSON file (if path is non-empty), then applies SMART_PAC_* env overrides.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, cfg); err != nil {
			return nil, err
		}
	}
	cfg.normalizeDefaults()
	cfg.applyEnv()
	return cfg, nil
}

// Save writes the configuration to path atomically.
func (c *Config) Save(path string) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) normalizeDefaults() {
	def := Default()
	if c.ProxyListen == "" {
		c.ProxyListen = def.ProxyListen
	}
	if c.PACListen == "" {
		c.PACListen = def.PACListen
	}
	if c.PACFile == "" {
		c.PACFile = def.PACFile
	}
	if c.DataFile == "" {
		c.DataFile = def.DataFile
	}
	if c.DirectTimeoutMs <= 0 {
		c.DirectTimeoutMs = def.DirectTimeoutMs
	}
	if c.ProxyTimeoutMs <= 0 {
		c.ProxyTimeoutMs = def.ProxyTimeoutMs
	}
	if c.ProbeConcurrency <= 0 {
		c.ProbeConcurrency = def.ProbeConcurrency
	}
	if c.PACDebounceMs <= 0 {
		c.PACDebounceMs = def.PACDebounceMs
	}
	if c.RecheckScanIntervalHours <= 0 {
		c.RecheckScanIntervalHours = def.RecheckScanIntervalHours
	}
	if c.RecheckNormalAgeDays <= 0 {
		c.RecheckNormalAgeDays = def.RecheckNormalAgeDays
	}
	if c.RecheckFailedAgeHours <= 0 {
		c.RecheckFailedAgeHours = def.RecheckFailedAgeHours
	}
	if c.RecheckBatchLimit <= 0 {
		c.RecheckBatchLimit = def.RecheckBatchLimit
	}
	if c.RecheckEnqueueIntervalMs <= 0 {
		c.RecheckEnqueueIntervalMs = def.RecheckEnqueueIntervalMs
	}
}

func (c *Config) applyEnv() {
	// Compatibility with smart-pac.js environment variables
	if host, port, ok := splitEnvHostPort("SMART_PAC_UPSTREAM_HOST", "SMART_PAC_UPSTREAM_PORT", c.ProxyListen); ok {
		c.ProxyListen = net.JoinHostPort(host, port)
	}
	if host, port, ok := splitEnvHostPort("SMART_PAC_LISTEN_HOST", "SMART_PAC_LISTEN_PORT", c.PACListen); ok {
		c.PACListen = net.JoinHostPort(host, port)
	}
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_PROXY_LISTEN")); v != "" {
		c.ProxyListen = v
	}
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_HTTPS_LISTEN")); v != "" {
		c.HTTPSListen = v
	}
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_PAC_LISTEN")); v != "" {
		c.PACListen = v
	}
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_FILE")); v != "" {
		c.PACFile = v
	}
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_DATA_FILE")); v != "" {
		c.DataFile = v
	}
	if v := envInt("SMART_PAC_DIRECT_TIMEOUT_MS"); v > 0 {
		c.DirectTimeoutMs = v
	}
	if v := envInt("SMART_PAC_PROXY_TIMEOUT_MS"); v > 0 {
		c.ProxyTimeoutMs = v
	}
	if v := envInt("SMART_PAC_PROBE_CONCURRENCY"); v > 0 {
		c.ProbeConcurrency = v
	}
	if v := envInt("SMART_PAC_DEBOUNCE_MS"); v > 0 {
		c.PACDebounceMs = v
	}
}

func splitEnvHostPort(hostKey, portKey, fallback string) (string, string, bool) {
	eh := strings.TrimSpace(os.Getenv(hostKey))
	ep := strings.TrimSpace(os.Getenv(portKey))
	if eh == "" && ep == "" {
		return "", "", false
	}
	fh, fp, err := net.SplitHostPort(fallback)
	if err != nil {
		fh, fp = "127.0.0.1", "1080"
	}
	if eh != "" {
		fh = eh
	}
	if ep != "" {
		fp = ep
	}
	return fh, fp, true
}

func envInt(key string) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

// SplitHostPortOrDefault splits host:port and falls back cleanly.
func SplitHostPortOrDefault(addr, defHost, defPort string) (string, string) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return defHost, defPort
	}
	if h == "" {
		h = defHost
	}
	if p == "" {
		p = defPort
	}
	return h, p
}
