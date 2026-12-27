package config

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CFOptimizeConfig controls automatic Cloudflare edge IP optimization ("优选 IP").
type CFOptimizeConfig struct {
	Enabled                *bool    `json:"enabled,omitempty"`
	IPv6Enabled            *bool    `json:"ipv6Enabled,omitempty"`
	SampleCount            int      `json:"sampleCount,omitempty"`
	Concurrency            int      `json:"concurrency,omitempty"`
	TimeoutMs              int      `json:"timeoutMs,omitempty"`
	TopCount               int      `json:"topCount,omitempty"`
	RefreshIntervalMinutes int      `json:"refreshIntervalMinutes,omitempty"`
	CacheFile              string   `json:"cacheFile,omitempty"`
	TestHost               string   `json:"testHost,omitempty"`
	CustomCIDRs            []string `json:"customCIDRs,omitempty"`
}

// AutoSelectConfig controls stability-first automatic proxy selection and seamless per-request failover.
type AutoSelectConfig struct {
	Enabled              *bool  `json:"enabled,omitempty"`
	ProbeIntervalSeconds int    `json:"probeIntervalSeconds,omitempty"`
	ProbeTimeoutMs       int    `json:"probeTimeoutMs,omitempty"`
	FailoverTimeoutMs    int    `json:"failoverTimeoutMs,omitempty"`
	ProbeTarget          string `json:"probeTarget,omitempty"`
}

// LocalProxyConfig controls the embedded, opt-in LocalProxy plugin.
type LocalProxyConfig struct {
	Enabled         *bool    `json:"enabled,omitempty"`
	Listen          string   `json:"listen,omitempty"`
	EgressMode      string   `json:"egressMode,omitempty"`
	ProxyURL        string   `json:"proxyURL,omitempty"`
	MirrorJSCookies *bool    `json:"mirrorJSCookies,omitempty"`
	Fingerprint     string   `json:"fingerprint,omitempty"`
	LogPath         string   `json:"logPath,omitempty"`
	Sites           []string `json:"sites,omitempty"`
}

// Config holds the runtime configuration for smartpac.
type Config struct {
	ProxyListen              string            `json:"proxyListen"`
	HTTPSListen              string            `json:"httpsListen,omitempty"`
	HTTPSCert                string            `json:"httpsCert,omitempty"`
	HTTPSKey                 string            `json:"httpsKey,omitempty"`
	PACListen                string            `json:"pacListen,omitempty"` // Legacy field merged into ProxyListen
	PACFile                  string            `json:"pacFile"`
	DataFile                 string            `json:"dataFile"`
	DirectTimeoutMs          int               `json:"directTimeoutMs"`
	ProxyTimeoutMs           int               `json:"proxyTimeoutMs"`
	ProbeConcurrency         int               `json:"probeConcurrency"`
	PACDebounceMs            int               `json:"pacDebounceMs"`
	RecheckScanIntervalHours int               `json:"recheckScanIntervalHours"`
	RecheckNormalAgeDays     int               `json:"recheckNormalAgeDays"`
	RecheckFailedAgeHours    int               `json:"recheckFailedAgeHours"`
	RecheckSlowAgeHours      int               `json:"recheckSlowAgeHours,omitempty"`
	RecheckBatchLimit        int               `json:"recheckBatchLimit"`
	RecheckEnqueueIntervalMs int               `json:"recheckEnqueueIntervalMs"`
	DirectSlowThresholdMs    int               `json:"directSlowThresholdMs,omitempty"`
	ActiveNode               string            `json:"activeNode,omitempty"`
	Nodes                    []string          `json:"nodes"`
	AuthUsername             string            `json:"authUsername,omitempty"`
	AuthPassword             string            `json:"authPassword,omitempty"`
	CFOptimize               *CFOptimizeConfig `json:"cfOptimize,omitempty"`
	AutoSelect               *AutoSelectConfig `json:"autoSelect,omitempty"`
	LocalProxy               *LocalProxyConfig `json:"localProxy,omitempty"`
}

// CFOptimizeEnabled reports whether Cloudflare optimal IP selection is enabled (defaults to true).
func (c *Config) CFOptimizeEnabled() bool {
	if c == nil || c.CFOptimize == nil || c.CFOptimize.Enabled == nil {
		return true
	}
	return *c.CFOptimize.Enabled
}

// CFIPv6Enabled reports whether Cloudflare dual-stack IPv6 optimal IP probing is enabled (defaults to true).
func (c *Config) CFIPv6Enabled() bool {
	if c == nil || c.CFOptimize == nil || c.CFOptimize.IPv6Enabled == nil {
		return true
	}
	return *c.CFOptimize.IPv6Enabled
}

// AutoSelectEnabled reports whether automatic proxy selection and failover is enabled (defaults to true).
func (c *Config) AutoSelectEnabled() bool {
	if c == nil || c.AutoSelect == nil || c.AutoSelect.Enabled == nil {
		return true
	}
	return *c.AutoSelect.Enabled
}

// LocalProxyEnabled reports whether the embedded LocalProxy plugin is enabled (defaults to false).
func (c *Config) LocalProxyEnabled() bool {
	if c == nil || c.LocalProxy == nil || c.LocalProxy.Enabled == nil {
		return false
	}
	return *c.LocalProxy.Enabled
}

// LocalProxyMirrorJSCookies reports whether non-HttpOnly cookies are mirrored to JS (defaults to true).
func (c *Config) LocalProxyMirrorJSCookies() bool {
	if c == nil || c.LocalProxy == nil || c.LocalProxy.MirrorJSCookies == nil {
		return true
	}
	return *c.LocalProxy.MirrorJSCookies
}

// Default returns a Config populated with sensible defaults.
func Default() *Config {
	return &Config{
		ProxyListen:              "127.0.0.1:1180",
		HTTPSListen:              "",
		PACListen:                "",
		PACFile:                  "proxy.pac.txt",
		DataFile:                 ".smart-pac-data.json",
		DirectTimeoutMs:          3000,
		ProxyTimeoutMs:           4000,
		ProbeConcurrency:         3,
		PACDebounceMs:            2000,
		RecheckScanIntervalHours: 2,
		RecheckNormalAgeDays:     7,
		RecheckFailedAgeHours:    24,
		RecheckSlowAgeHours:      12,
		RecheckBatchLimit:        20,
		RecheckEnqueueIntervalMs: 500,
		DirectSlowThresholdMs:    800,
		Nodes:                    []string{},
	}
}

func unmarshalConfigJSON(raw []byte, cfg *Config) error {
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawFields); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return err
	}
	hasProxyListen := false
	if v, ok := rawFields["proxyListen"]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && strings.TrimSpace(s) != "" {
			hasProxyListen = true
		}
	}
	if !hasProxyListen && strings.TrimSpace(cfg.PACListen) != "" {
		cfg.ProxyListen = strings.TrimSpace(cfg.PACListen)
	}
	cfg.PACListen = ""
	return nil
}

// Load reads configuration from a JSON file (if path is non-empty), then applies SMART_PAC_* env overrides.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := unmarshalConfigJSON(raw, cfg); err != nil {
			return nil, err
		}
	}
	cfg.normalizeDefaults()
	cfg.applyEnv()
	return cfg, nil
}

// LoadOrDefault reads configuration from path if it exists, otherwise returns defaults.
// The boolean return value indicates whether an existing file was loaded from disk.
func LoadOrDefault(path string) (*Config, bool, error) {
	cfg := Default()
	loaded := false
	if path != "" {
		raw, err := os.ReadFile(path)
		if err == nil {
			if uerr := unmarshalConfigJSON(raw, cfg); uerr != nil {
				return nil, false, uerr
			}
			loaded = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
	}
	cfg.normalizeDefaults()
	cfg.applyEnv()
	return cfg, loaded, nil
}

// ResolveDefaultConfigPath chooses the config file path and working directory for startup.
// When no explicit -c flag is provided, it supports zero-config startup by selecting an existing
// config.json or a writable default location next to the executable (or in UserConfigDir).
func ResolveDefaultConfigPath(explicitPath string) (cfgPath string, workDir string, explicit bool) {
	if strings.TrimSpace(explicitPath) != "" {
		return explicitPath, "", true
	}

	if _, err := os.Stat("config.json"); err == nil {
		return "config.json", "", false
	}

	var exeDir string
	if exePath, err := os.Executable(); err == nil {
		dir := filepath.Dir(exePath)
		if !isGoRunTempDir(dir) {
			exeDir = dir
		}
	}

	if exeDir != "" {
		candidate := filepath.Join(exeDir, "config.json")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, exeDir, false
		}
	}

	var userAppDir string
	if udir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(udir) != "" {
		userAppDir = filepath.Join(udir, "smartpac")
		candidate := filepath.Join(userAppDir, "config.json")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, userAppDir, false
		}
	}

	if exeDir != "" && isDirWritable(exeDir) {
		return filepath.Join(exeDir, "config.json"), exeDir, false
	}
	if userAppDir != "" {
		return filepath.Join(userAppDir, "config.json"), userAppDir, false
	}
	return "config.json", "", false
}

func isGoRunTempDir(dir string) bool {
	tmp := filepath.Clean(os.TempDir())
	clean := filepath.Clean(dir)
	if tmp == "" || tmp == "." {
		return false
	}
	rel, err := filepath.Rel(tmp, clean)
	if err != nil {
		return false
	}
	inTmp := rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
	return inTmp && strings.Contains(strings.ToLower(clean), "go-build")
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".smartpac-write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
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
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmpFile, err := os.CreateTemp(dir, ".smartpac-cfg-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(path)
			if rerr := os.Rename(tmp, path); rerr == nil {
				cleanupTmp = false
				return nil
			}
		}
		return err
	}
	cleanupTmp = false
	return nil
}

// EffectiveListen returns the unified local listen address, falling back to legacy PACListen or the default.
func (c *Config) EffectiveListen() string {
	if c != nil {
		if v := strings.TrimSpace(c.ProxyListen); v != "" {
			return v
		}
		if v := strings.TrimSpace(c.PACListen); v != "" {
			return v
		}
	}
	return "127.0.0.1:1180"
}

func (c *Config) normalizeDefaults() {
	def := Default()
	c.ProxyListen = strings.TrimSpace(c.ProxyListen)
	c.PACListen = strings.TrimSpace(c.PACListen)
	if c.ProxyListen == "" {
		if c.PACListen != "" {
			c.ProxyListen = c.PACListen
		} else {
			c.ProxyListen = def.ProxyListen
		}
	}
	c.PACListen = ""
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
	if c.RecheckSlowAgeHours <= 0 {
		c.RecheckSlowAgeHours = def.RecheckSlowAgeHours
	}
	if c.RecheckBatchLimit <= 0 {
		c.RecheckBatchLimit = def.RecheckBatchLimit
	}
	if c.RecheckEnqueueIntervalMs <= 0 {
		c.RecheckEnqueueIntervalMs = def.RecheckEnqueueIntervalMs
	}
	if c.DirectSlowThresholdMs <= 0 {
		c.DirectSlowThresholdMs = def.DirectSlowThresholdMs
	}
	if c.CFOptimize == nil {
		c.CFOptimize = &CFOptimizeConfig{}
	}
	if c.CFOptimize.SampleCount <= 0 {
		c.CFOptimize.SampleCount = 208
	}
	if c.CFOptimize.Concurrency <= 0 {
		c.CFOptimize.Concurrency = 48
	}
	if c.CFOptimize.TimeoutMs <= 0 {
		c.CFOptimize.TimeoutMs = 1800
	}
	if c.CFOptimize.TopCount <= 0 {
		c.CFOptimize.TopCount = 15
	}
	if c.CFOptimize.RefreshIntervalMinutes <= 0 {
		c.CFOptimize.RefreshIntervalMinutes = 60
	}
	if c.CFOptimize.CacheFile == "" {
		c.CFOptimize.CacheFile = ".cf-optimal-ips.json"
	}
	if c.AutoSelect == nil {
		c.AutoSelect = &AutoSelectConfig{}
	}
	if c.AutoSelect.ProbeIntervalSeconds <= 0 {
		c.AutoSelect.ProbeIntervalSeconds = 30
	}
	if c.AutoSelect.ProbeTimeoutMs <= 0 {
		c.AutoSelect.ProbeTimeoutMs = 4000
	}
	if c.AutoSelect.FailoverTimeoutMs <= 0 {
		c.AutoSelect.FailoverTimeoutMs = 3500
	}
	if strings.TrimSpace(c.AutoSelect.ProbeTarget) == "" {
		c.AutoSelect.ProbeTarget = "https://www.gstatic.com/generate_204"
	}
	if c.LocalProxy == nil {
		c.LocalProxy = &LocalProxyConfig{}
	}
	c.LocalProxy.Listen = strings.TrimSpace(c.LocalProxy.Listen)
	if c.LocalProxy.Listen == "" {
		c.LocalProxy.Listen = "127.0.0.1:8080"
	}
	switch strings.ToLower(strings.TrimSpace(c.LocalProxy.EgressMode)) {
	case "proxy":
		c.LocalProxy.EgressMode = "proxy"
	default:
		c.LocalProxy.EgressMode = "direct"
	}
	c.LocalProxy.ProxyURL = strings.TrimSpace(c.LocalProxy.ProxyURL)
	c.LocalProxy.Fingerprint = strings.TrimSpace(c.LocalProxy.Fingerprint)
	if c.LocalProxy.Fingerprint == "" {
		c.LocalProxy.Fingerprint = "chrome"
	}
	c.LocalProxy.LogPath = strings.TrimSpace(c.LocalProxy.LogPath)
}

func (c *Config) applyEnv() {
	// Compatibility with smart-pac.js and legacy dual-port environment variables.
	proxyEnvSet := false
	if host, port, ok := splitEnvHostPort("SMART_PAC_UPSTREAM_HOST", "SMART_PAC_UPSTREAM_PORT", c.ProxyListen); ok {
		c.ProxyListen = net.JoinHostPort(host, port)
		proxyEnvSet = true
	}
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_PROXY_LISTEN")); v != "" {
		c.ProxyListen = v
		proxyEnvSet = true
	}
	if !proxyEnvSet {
		if host, port, ok := splitEnvHostPort("SMART_PAC_LISTEN_HOST", "SMART_PAC_LISTEN_PORT", c.ProxyListen); ok {
			c.ProxyListen = net.JoinHostPort(host, port)
		}
		if v := strings.TrimSpace(os.Getenv("SMART_PAC_PAC_LISTEN")); v != "" {
			c.ProxyListen = v
		}
	}
	c.PACListen = ""
	if v := strings.TrimSpace(os.Getenv("SMART_PAC_HTTPS_LISTEN")); v != "" {
		c.HTTPSListen = v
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
	if v := envInt("SMART_PAC_DIRECT_SLOW_THRESHOLD_MS"); v > 0 {
		c.DirectSlowThresholdMs = v
	}
	if v := envInt("SMART_PAC_RECHECK_SLOW_AGE_HOURS"); v > 0 {
		c.RecheckSlowAgeHours = v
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
		fh, fp = "127.0.0.1", "1180"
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
