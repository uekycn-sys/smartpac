package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrDefaultAndSave(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nested", "config.json")

	cfg, loaded, err := LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrDefault missing failed: %v", err)
	}
	if loaded {
		t.Fatalf("expected loaded=false for missing file")
	}
	if cfg.ProxyListen != "127.0.0.1:1180" || cfg.PACListen != "" || cfg.PACFile != "proxy.pac.txt" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.CFOptimize == nil || cfg.CFOptimize.SampleCount != 208 || cfg.CFOptimize.TopCount != 15 {
		t.Fatalf("unexpected CF defaults: %+v", cfg.CFOptimize)
	}
	if !cfg.CFIPv6Enabled() {
		t.Fatalf("expected CFIPv6Enabled default to be true")
	}
	if !cfg.AutoSelectEnabled() {
		t.Fatalf("expected AutoSelectEnabled default to be true")
	}
	if cfg.AutoSelect == nil || cfg.AutoSelect.ProbeIntervalSeconds != 30 || cfg.AutoSelect.ProbeTimeoutMs != 4000 || cfg.AutoSelect.FailoverTimeoutMs != 3500 || cfg.AutoSelect.ProbeTarget != "https://www.gstatic.com/generate_204" {
		t.Fatalf("unexpected AutoSelect defaults: %+v", cfg.AutoSelect)
	}

	disabled := false
	cfg.CFOptimize.IPv6Enabled = &disabled
	cfg.AutoSelect.Enabled = &disabled
	cfg.AutoSelect.ProbeIntervalSeconds = 45
	cfg.AutoSelect.FailoverTimeoutMs = 2500
	cfg.ActiveNode = "TestNode"
	cfg.Nodes = []string{"direct://local#TestNode"}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded, loaded2, err := LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrDefault existing failed: %v", err)
	}
	if !loaded2 {
		t.Fatalf("expected loaded=true for saved file")
	}
	if reloaded.ActiveNode != "TestNode" || len(reloaded.Nodes) != 1 || reloaded.Nodes[0] != "direct://local#TestNode" {
		t.Fatalf("reloaded mismatch: %+v", reloaded)
	}
	if reloaded.CFIPv6Enabled() {
		t.Fatalf("expected reloaded CFIPv6Enabled=false")
	}
	if reloaded.AutoSelectEnabled() {
		t.Fatalf("expected reloaded AutoSelectEnabled=false")
	}
	if reloaded.AutoSelect.ProbeIntervalSeconds != 45 || reloaded.AutoSelect.FailoverTimeoutMs != 2500 {
		t.Fatalf("reloaded AutoSelect mismatch: %+v", reloaded.AutoSelect)
	}
}

func TestLegacyConfigAndEnvCompatibility(t *testing.T) {
	t.Run("legacy dual-port JSON keeps proxyListen and legacy pacFile", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		raw := `{
  "proxyListen": "127.0.0.1:1180",
  "pacListen": "127.0.0.1:1181",
  "pacFile": "1180.pac.txt"
}`
		if err := os.WriteFile(cfgPath, []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load legacy config failed: %v", err)
		}
		if cfg.ProxyListen != "127.0.0.1:1180" || cfg.PACListen != "" {
			t.Fatalf("unexpected listen fields: proxyListen=%q pacListen=%q", cfg.ProxyListen, cfg.PACListen)
		}
		if cfg.PACFile != "1180.pac.txt" {
			t.Fatalf("expected legacy pacFile preserved, got %q", cfg.PACFile)
		}
	})

	t.Run("legacy pacListen-only JSON migrates to proxyListen", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		raw := `{"pacListen": "127.0.0.1:1199"}`
		if err := os.WriteFile(cfgPath, []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load pacListen-only config failed: %v", err)
		}
		if cfg.ProxyListen != "127.0.0.1:1199" || cfg.PACListen != "" {
			t.Fatalf("expected pacListen migrated to ProxyListen, got %q / %q", cfg.ProxyListen, cfg.PACListen)
		}
	})

	t.Run("legacy SMART_PAC_PAC_LISTEN env fallback and precedence", func(t *testing.T) {
		t.Setenv("SMART_PAC_PAC_LISTEN", "127.0.0.1:1281")
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load with SMART_PAC_PAC_LISTEN failed: %v", err)
		}
		if cfg.ProxyListen != "127.0.0.1:1281" {
			t.Fatalf("expected SMART_PAC_PAC_LISTEN fallback, got %q", cfg.ProxyListen)
		}

		t.Setenv("SMART_PAC_PROXY_LISTEN", "127.0.0.1:1280")
		cfg2, err := Load("")
		if err != nil {
			t.Fatalf("Load with both envs failed: %v", err)
		}
		if cfg2.ProxyListen != "127.0.0.1:1280" {
			t.Fatalf("expected SMART_PAC_PROXY_LISTEN to take precedence, got %q", cfg2.ProxyListen)
		}
	})
}

func TestResolveDefaultConfigPath(t *testing.T) {
	t.Run("explicit path is preserved", func(t *testing.T) {
		cfgPath, workDir, explicit := ResolveDefaultConfigPath("/tmp/custom/config.json")
		if !explicit || cfgPath != "/tmp/custom/config.json" || workDir != "" {
			t.Fatalf("unexpected explicit result: cfgPath=%q workDir=%q explicit=%v", cfgPath, workDir, explicit)
		}
	})

	t.Run("empty path resolves to UserConfigDir/smartpac", func(t *testing.T) {
		udir, err := os.UserConfigDir()
		if err != nil || udir == "" {
			t.Skip("os.UserConfigDir unavailable in test env")
		}
		wantDir := filepath.Join(udir, "smartpac")
		wantCfg := filepath.Join(wantDir, "config.json")

		cfgPath, workDir, explicit := ResolveDefaultConfigPath("")
		if explicit {
			t.Fatalf("expected explicit=false")
		}
		if workDir != wantDir || cfgPath != wantCfg {
			t.Fatalf("got cfgPath=%q workDir=%q, want %q / %q", cfgPath, workDir, wantCfg, wantDir)
		}
	})
}
